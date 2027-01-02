//! Transport constants.

pub(crate) const QUIC_MIN_UDP_PAYLOAD_SIZE_LIMIT: u64 = 1200;
pub(crate) const QUIC_UDP_PAYLOAD_SIZE_LIMIT: u64 = 65527;
pub(crate) const SHA256_DIGEST_SIZE: usize = 32;
pub(crate) const UDP_IPV4_PAYLOAD_SIZE_LIMIT: u64 = 65507;

#[cfg(test)]
mod tests;
