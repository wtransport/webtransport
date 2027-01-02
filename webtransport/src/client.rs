//! WebTransport client.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};

use tokio::net;
use tokio::sync::{oneshot, watch};
use webtransport_protocol::{CommandError, Configuration as ProtocolConfiguration, Headers};
use webtransport_runtime::{Channels, Reactor};
use webtransport_transport::{ClientConfiguration, Configuration as TransportConfiguration, Event};

use crate::connection::Connection;
use crate::dispatcher::{self, Answer, CancelGuard, Command, CommandTx, Outcome};
use crate::error::Error;
use crate::session::Session;

const HTTPS_DEFAULT_PORT: u16 = 443;
const NAT64_PREFIX_LENGTHS: [usize; 6] = [4, 5, 6, 7, 8, 12];
const NAT64_WELL_KNOWN_IPV4_ADDRESSES: [Ipv4Addr; 2] =
    [Ipv4Addr::new(192, 0, 0, 170), Ipv4Addr::new(192, 0, 0, 171)];
const NAT64_WELL_KNOWN_IPV4_ONLY_NAME: &str = "ipv4only.arpa.";
const NAT64_WELL_KNOWN_PREFIX: (Ipv6Addr, usize) =
    (Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, 0, 0), 12);

/// Endpoint that creates connections.
#[derive(Debug)]
pub struct Client {
    closed: watch::Receiver<bool>,
    local_addresses: Vec<SocketAddr>,
    tx: CommandTx,
}

impl Client {
    /// Creates a client bound to wildcard addresses, within a Tokio runtime.
    pub fn new(
        protocol_configuration: &ProtocolConfiguration,
        transport_configuration: &TransportConfiguration,
        client_configuration: &ClientConfiguration,
    ) -> Result<Self, Error> {
        let channels = Channels::new();
        let reactor = Reactor::client(
            channels.event_rx,
            protocol_configuration,
            transport_configuration,
            client_configuration,
            channels.effect_tx,
        )?;
        let local_addresses = reactor.local_addresses().to_vec();
        let (tx, closed) = dispatcher::spawn(reactor, channels.effect_rx, channels.event_tx, None);

        Ok(Self {
            closed,
            local_addresses,
            tx,
        })
    }

    /// Closes the client and waits for its connections to terminate.
    pub async fn close(&self) {
        let (reply, answer) = oneshot::channel();

        if self.tx.send(Command::Shutdown { reply: Some(reply) }) {
            answer.await.ok();
        }
    }

    /// Creates a session on a new connection to the given URL.
    pub async fn connect(
        &self,
        url: &str,
        headers: Headers,
        wt_available_protocols: Option<Vec<String>>,
    ) -> Result<Session, Error> {
        if *self.closed.borrow() {
            return Err(Error::command(
                CommandError::Invalid,
                "wt_client validate failed",
            ));
        }

        let target = parse_url(url)?;
        let remote_addresses = resolve_host(&target.host, target.port).await?;
        let command_id = self.tx.command_id();
        let answer = self.tx.dispatch(Event::CreateConnection {
            authority: target.authority,
            command_id,
            remote_addresses,
            server_name: target.host,
        });
        let cancel_event = Event::CancelCreateConnectionCommand { command_id };
        let guard = CancelGuard::new(answer, Some(cancel_event), self.tx.clone());
        let connection = match guard.outcome().await {
            None | Some(Outcome::Returned) => {
                let mut closed = self.closed.clone();

                return Err(match closed.wait_for(|is_closed| *is_closed).await {
                    Err(_) => Error::reactor_aborted(),
                    Ok(_) => Error::command(CommandError::Invalid, "wt_client validate failed"),
                });
            }
            Some(Outcome::Completed(Answer::Connection(rx))) => {
                Connection::new(rx, self.tx.clone())
            }
            Some(Outcome::Completed(_)) => return Err(Error::effect_invalid()),
            Some(Outcome::Failed { error, reason }) => {
                return Err(Error::Command { error, reason });
            }
        };

        connection
            .create_session(&target.path, headers, wt_available_protocols)
            .await
    }

    /// Returns the addresses the client is bound to.
    pub fn local_addresses(&self) -> &[SocketAddr] {
        &self.local_addresses
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        self.tx.send(Command::Shutdown { reply: None });
    }
}

#[derive(Debug)]
struct ConnectionTarget {
    authority: String,
    host: String,
    path: String,
    port: u16,
}

async fn discover_nat64_prefixes() -> Vec<(Ipv6Addr, usize)> {
    let Ok(addresses) = net::lookup_host((NAT64_WELL_KNOWN_IPV4_ONLY_NAME, 0)).await else {
        return Vec::new();
    };
    let mut prefixes = Vec::new();

    for address in addresses {
        if let IpAddr::V6(ip_address) = address.ip()
            && let Some(prefix) = extract_nat64_prefix(ip_address)
            && !prefixes.contains(&prefix)
        {
            prefixes.push(prefix);
        }
    }

    prefixes
}

fn extract_nat64_prefix(ip_address: Ipv6Addr) -> Option<(Ipv6Addr, usize)> {
    let octets = ip_address.octets();
    let (head, tail) = octets.split_at(8);
    let (reserved, tail) = tail.split_first()?;

    if *reserved != 0 {
        return None;
    }

    let embedded = [head, tail].concat();

    NAT64_WELL_KNOWN_IPV4_ADDRESSES
        .iter()
        .find_map(|well_known_address| {
            let mut offsets = embedded
                .windows(4)
                .enumerate()
                .filter(|(_, window)| *window == well_known_address.octets())
                .map(|(offset, _)| offset);
            let offset = offsets.next().filter(|_| offsets.next().is_none())?;
            let prefix_length = if offset <= 8 { offset } else { offset + 1 };
            if !NAT64_PREFIX_LENGTHS.contains(&prefix_length) {
                return None;
            }

            let mut prefix = [0u8; 16];
            for (octet, value) in prefix.iter_mut().zip(octets).take(prefix_length) {
                *octet = value;
            }

            Some((Ipv6Addr::from(prefix), prefix_length))
        })
}

fn has_source_address(address: SocketAddr) -> bool {
    let local_address: SocketAddr = match address {
        SocketAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
        SocketAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
    };

    UdpSocket::bind(local_address).is_ok_and(|socket| socket.connect(address).is_ok())
}

fn parse_url(url: &str) -> Result<ConnectionTarget, Error> {
    let invalid = |reason| Error::command(CommandError::Invalid, reason);
    let is_unreserved = |character: char| {
        character.is_ascii_alphanumeric() || matches!(character, '-' | '.' | '_' | '~')
    };
    let is_sub_delimiter = |character: char| {
        matches!(
            character,
            '!' | '$' | '&' | '\'' | '(' | ')' | '*' | '+' | ',' | ';' | '='
        )
    };
    let is_valid = |component: &str, extra: &str| {
        let mut characters = component.chars();

        while let Some(character) = characters.next() {
            let is_allowed = if character == '%' {
                characters
                    .next()
                    .is_some_and(|digit| digit.is_ascii_hexdigit())
                    && characters
                        .next()
                        .is_some_and(|digit| digit.is_ascii_hexdigit())
            } else {
                is_unreserved(character) || is_sub_delimiter(character) || extra.contains(character)
            };
            if !is_allowed {
                return false;
            }
        }

        true
    };

    let (scheme, rest) = url
        .split_once("://")
        .filter(|(scheme, _)| !scheme.is_empty() && !scheme.contains([':', '/', '?', '#']))
        .ok_or_else(|| invalid("http_uri validate invalid"))?;
    let (rest, fragment) = match rest.split_once('#') {
        None => (rest, None),
        Some((rest, fragment)) => (rest, Some(fragment)),
    };
    let (rest, query) = match rest.split_once('?') {
        None => (rest, None),
        Some((rest, query)) => (rest, Some(query)),
    };
    let (authority, path) = match rest.find('/') {
        None => (rest, ""),
        Some(index) => rest.split_at(index),
    };
    let host_port = match authority.split_once('@') {
        None => authority,
        Some((user_information, host_port)) if is_valid(user_information, ":") => host_port,
        Some(_) => return Err(invalid("http_uri validate invalid")),
    };
    let (ip_literal, registered_name, port) = if let Some(rest) = host_port.strip_prefix('[') {
        let (ip_literal, port) = rest
            .split_once(']')
            .ok_or_else(|| invalid("http_uri validate invalid"))?;
        let port = match port.strip_prefix(':') {
            None if port.is_empty() => "",
            None => return Err(invalid("http_uri validate invalid")),
            Some(port) => port,
        };

        (Some(ip_literal), None, port)
    } else {
        let (registered_name, port) = host_port.split_once(':').unwrap_or((host_port, ""));

        (None, Some(registered_name), port)
    };

    if ip_literal.is_some_and(|ip_literal| {
        ip_literal.is_empty()
            || !ip_literal
                .chars()
                .all(|character| character.is_ascii_hexdigit() || matches!(character, '.' | ':'))
    }) || registered_name
        .is_some_and(|registered_name| registered_name.is_empty() || !is_valid(registered_name, ""))
        || !port.chars().all(|digit| digit.is_ascii_digit())
        || !is_valid(path, ":@/")
        || !query.is_none_or(|query| is_valid(query, ":@/?"))
        || !fragment.is_none_or(|fragment| is_valid(fragment, ":@/?"))
    {
        return Err(invalid("http_uri validate invalid"));
    }

    if !scheme.eq_ignore_ascii_case("https") {
        return Err(invalid("http_scheme validate invalid"));
    }

    let port = if port.is_empty() {
        HTTPS_DEFAULT_PORT
    } else {
        port.parse::<u16>()
            .ok()
            .filter(|port| *port != 0)
            .ok_or_else(|| invalid("http_port validate invalid"))?
    };

    let (host, mut authority) = match (ip_literal, registered_name) {
        (None, registered_name) => {
            let mut octets = Vec::new();
            let mut characters = registered_name.unwrap_or_default().bytes();

            while let Some(octet) = characters.next() {
                if octet == b'%' {
                    let digits = [
                        characters.next().unwrap_or_default(),
                        characters.next().unwrap_or_default(),
                    ];
                    let octet = str::from_utf8(&digits)
                        .ok()
                        .and_then(|digits| u8::from_str_radix(digits, 16).ok())
                        .ok_or_else(|| invalid("http_host validate invalid"))?;
                    octets.push(octet);
                } else {
                    octets.push(octet);
                }
            }

            let host = String::from_utf8(octets)
                .ok()
                .filter(|host| {
                    host.chars()
                        .all(|character| is_unreserved(character) || is_sub_delimiter(character))
                })
                .ok_or_else(|| invalid("http_host validate invalid"))?
                .to_ascii_lowercase();

            (host.clone(), host)
        }
        (Some(ip_literal), _) => {
            if ip_literal.parse::<Ipv6Addr>().is_err() {
                return Err(invalid("http_host validate invalid"));
            }
            let host = ip_literal.to_ascii_lowercase();
            let authority = format!("[{host}]");

            (host, authority)
        }
    };
    if port != HTTPS_DEFAULT_PORT {
        authority = format!("{authority}:{port}");
    }

    let mut path = if path.is_empty() {
        "/".to_owned()
    } else {
        remove_dot_segments(path)
    };
    if let Some(query) = query {
        path.push('?');
        path.push_str(query);
    }

    Ok(ConnectionTarget {
        authority,
        host,
        path,
        port,
    })
}

fn remove_dot_segments(path: &str) -> String {
    let mut output: Vec<&str> = Vec::new();

    for segment in path.split('/').skip(1) {
        if segment == ".." {
            output.pop();
        } else if segment != "." {
            output.push(segment);
        }
    }
    if path.ends_with("/.") || path.ends_with("/..") {
        output.push("");
    }

    format!("/{}", output.join("/"))
}

async fn resolve_host(host: &str, port: u16) -> Result<Vec<SocketAddr>, Error> {
    let addresses: Vec<SocketAddr> = match host.parse::<IpAddr>() {
        Err(_) => net::lookup_host((host, port)).await?.collect(),
        Ok(ip_address) if ip_address.is_unspecified() => {
            return Err(Error::command(
                CommandError::Invalid,
                "http_host validate invalid",
            ));
        }
        Ok(ip_address) => vec![SocketAddr::new(ip_address, port)],
    };
    let mut nat64_prefixes = None;
    let mut resolved_addresses = Vec::new();

    for address in addresses {
        let mut synthesized_addresses = Vec::new();

        if let IpAddr::V4(ip_address) = address.ip()
            && !has_source_address(address)
        {
            let prefixes = match &nat64_prefixes {
                None => nat64_prefixes.insert(discover_nat64_prefixes().await),
                Some(prefixes) => prefixes,
            };
            let is_global = !(ip_address.is_private()
                || ip_address.is_loopback()
                || ip_address.is_link_local()
                || ip_address.is_documentation()
                || matches!(
                    ip_address.octets(),
                    [0 | 240..=255, ..] | [100, 64..=127, ..] | [192, 0, 0, _] | [198, 18 | 19, ..]
                ));

            for prefix in prefixes {
                if *prefix != NAT64_WELL_KNOWN_PREFIX || is_global {
                    let ip_address = synthesize_nat64_address(*prefix, ip_address);

                    synthesized_addresses.push(SocketAddr::new(ip_address.into(), port));
                }
            }
        }
        if synthesized_addresses.is_empty() {
            synthesized_addresses.push(address);
        }

        for resolved_address in synthesized_addresses {
            if !resolved_addresses.contains(&resolved_address) {
                resolved_addresses.push(resolved_address);
            }
        }
    }

    Ok(resolved_addresses)
}

fn synthesize_nat64_address(prefix: (Ipv6Addr, usize), ip_address: Ipv4Addr) -> Ipv6Addr {
    let (prefix_address, prefix_length) = prefix;
    let mut octets = [0u8; 16];
    let embedded = prefix_address
        .octets()
        .into_iter()
        .take(prefix_length)
        .chain(ip_address.octets());
    let positions = (0..16).filter(|position| prefix_length == 12 || *position != 8);

    for (position, value) in positions.zip(embedded) {
        if let Some(octet) = octets.get_mut(position) {
            *octet = value;
        }
    }

    Ipv6Addr::from(octets)
}

#[cfg(test)]
mod tests;
