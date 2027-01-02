//! Unit tests for the `crate::constants` module.

use super::*;

#[test]
fn test_quic_udp_payload_size_range() {
    assert_eq!(QUIC_MIN_UDP_PAYLOAD_SIZE_LIMIT, 1200);
    assert_eq!(QUIC_UDP_PAYLOAD_SIZE_LIMIT, 65527);
    const { assert!(QUIC_MIN_UDP_PAYLOAD_SIZE_LIMIT < QUIC_UDP_PAYLOAD_SIZE_LIMIT) };
}

#[test]
fn test_sha256_digest_size() {
    assert_eq!(SHA256_DIGEST_SIZE, 32);
}

#[test]
fn test_udp_ipv4_payload_size_limit() {
    assert_eq!(UDP_IPV4_PAYLOAD_SIZE_LIMIT, 65507);
}
