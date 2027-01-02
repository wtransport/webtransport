//! Protocol constants.

use crate::types::{H3ErrorCode, QuicErrorCode};

/// HTTP/3 `H3_CLOSED_CRITICAL_STREAM` error code.
pub const ERR_H3_CLOSED_CRITICAL_STREAM: H3ErrorCode = H3ErrorCode::new(0x0104);
/// HTTP/3 `H3_CONNECT_ERROR` error code.
pub const ERR_H3_CONNECT_ERROR: H3ErrorCode = H3ErrorCode::new(0x010F);
/// HTTP/3 `H3_DATAGRAM_ERROR` error code.
pub const ERR_H3_DATAGRAM_ERROR: H3ErrorCode = H3ErrorCode::new(0x0033);
/// HTTP/3 `H3_EXCESSIVE_LOAD` error code.
pub const ERR_H3_EXCESSIVE_LOAD: H3ErrorCode = H3ErrorCode::new(0x0107);
/// HTTP/3 `H3_FRAME_ERROR` error code.
pub const ERR_H3_FRAME_ERROR: H3ErrorCode = H3ErrorCode::new(0x0106);
/// HTTP/3 `H3_FRAME_UNEXPECTED` error code.
pub const ERR_H3_FRAME_UNEXPECTED: H3ErrorCode = H3ErrorCode::new(0x0105);
/// HTTP/3 `H3_GENERAL_PROTOCOL_ERROR` error code.
pub const ERR_H3_GENERAL_PROTOCOL_ERROR: H3ErrorCode = H3ErrorCode::new(0x0101);
/// HTTP/3 reserved error code sent in place of `H3_NO_ERROR`.
pub const ERR_H3_GREASE: H3ErrorCode = H3ErrorCode::new(0x3FFF_FFFF_FFFF_FFFE);
/// HTTP/3 `H3_ID_ERROR` error code.
pub const ERR_H3_ID_ERROR: H3ErrorCode = H3ErrorCode::new(0x0108);
/// HTTP/3 `H3_INTERNAL_ERROR` error code.
pub const ERR_H3_INTERNAL_ERROR: H3ErrorCode = H3ErrorCode::new(0x0102);
/// HTTP/3 `H3_MESSAGE_ERROR` error code.
pub const ERR_H3_MESSAGE_ERROR: H3ErrorCode = H3ErrorCode::new(0x010E);
/// HTTP/3 `H3_MISSING_SETTINGS` error code.
pub const ERR_H3_MISSING_SETTINGS: H3ErrorCode = H3ErrorCode::new(0x010A);
/// HTTP/3 `H3_NO_ERROR` error code.
pub const ERR_H3_NO_ERROR: H3ErrorCode = H3ErrorCode::new(0x0100);
/// HTTP/3 `H3_REQUEST_CANCELLED` error code.
pub const ERR_H3_REQUEST_CANCELLED: H3ErrorCode = H3ErrorCode::new(0x010C);
/// HTTP/3 `H3_REQUEST_INCOMPLETE` error code.
pub const ERR_H3_REQUEST_INCOMPLETE: H3ErrorCode = H3ErrorCode::new(0x010D);
/// HTTP/3 `H3_REQUEST_REJECTED` error code.
pub const ERR_H3_REQUEST_REJECTED: H3ErrorCode = H3ErrorCode::new(0x010B);
/// HTTP/3 `H3_SETTINGS_ERROR` error code.
pub const ERR_H3_SETTINGS_ERROR: H3ErrorCode = H3ErrorCode::new(0x0109);
/// HTTP/3 `H3_STREAM_CREATION_ERROR` error code.
pub const ERR_H3_STREAM_CREATION_ERROR: H3ErrorCode = H3ErrorCode::new(0x0103);
/// HTTP/3 `H3_VERSION_FALLBACK` error code.
pub const ERR_H3_VERSION_FALLBACK: H3ErrorCode = H3ErrorCode::new(0x0110);
/// QPACK `QPACK_DECODER_STREAM_ERROR` error code.
pub const ERR_QPACK_DECODER_STREAM_ERROR: H3ErrorCode = H3ErrorCode::new(0x0202);
/// QPACK `QPACK_DECOMPRESSION_FAILED` error code.
pub const ERR_QPACK_DECOMPRESSION_FAILED: H3ErrorCode = H3ErrorCode::new(0x0200);
/// QPACK `QPACK_ENCODER_STREAM_ERROR` error code.
pub const ERR_QPACK_ENCODER_STREAM_ERROR: H3ErrorCode = H3ErrorCode::new(0x0201);
/// QUIC `AEAD_LIMIT_REACHED` error code.
pub const ERR_QUIC_AEAD_LIMIT_REACHED: QuicErrorCode = QuicErrorCode::new(0x0F);
/// QUIC `APPLICATION_ERROR` error code.
pub const ERR_QUIC_APPLICATION_ERROR: QuicErrorCode = QuicErrorCode::new(0x0C);
/// QUIC `CONNECTION_ID_LIMIT_ERROR` error code.
pub const ERR_QUIC_CONNECTION_ID_LIMIT_ERROR: QuicErrorCode = QuicErrorCode::new(0x09);
/// QUIC `CONNECTION_REFUSED` error code.
pub const ERR_QUIC_CONNECTION_REFUSED: QuicErrorCode = QuicErrorCode::new(0x02);
/// QUIC `CRYPTO_BUFFER_EXCEEDED` error code.
pub const ERR_QUIC_CRYPTO_BUFFER_EXCEEDED: QuicErrorCode = QuicErrorCode::new(0x0D);
/// First QUIC `CRYPTO_ERROR` error code.
pub const ERR_QUIC_CRYPTO_ERROR_FIRST: QuicErrorCode = QuicErrorCode::new(0x0100);
/// Last QUIC `CRYPTO_ERROR` error code.
pub const ERR_QUIC_CRYPTO_ERROR_LAST: QuicErrorCode = QuicErrorCode::new(0x01FF);
/// QUIC `FINAL_SIZE_ERROR` error code.
pub const ERR_QUIC_FINAL_SIZE_ERROR: QuicErrorCode = QuicErrorCode::new(0x06);
/// QUIC `FLOW_CONTROL_ERROR` error code.
pub const ERR_QUIC_FLOW_CONTROL_ERROR: QuicErrorCode = QuicErrorCode::new(0x03);
/// QUIC `FRAME_ENCODING_ERROR` error code.
pub const ERR_QUIC_FRAME_ENCODING_ERROR: QuicErrorCode = QuicErrorCode::new(0x07);
/// QUIC `INTERNAL_ERROR` error code.
pub const ERR_QUIC_INTERNAL_ERROR: QuicErrorCode = QuicErrorCode::new(0x01);
/// QUIC `INVALID_TOKEN` error code.
pub const ERR_QUIC_INVALID_TOKEN: QuicErrorCode = QuicErrorCode::new(0x0B);
/// QUIC `KEY_UPDATE_ERROR` error code.
pub const ERR_QUIC_KEY_UPDATE_ERROR: QuicErrorCode = QuicErrorCode::new(0x0E);
/// QUIC `NO_ERROR` error code.
pub const ERR_QUIC_NO_ERROR: QuicErrorCode = QuicErrorCode::new(0x00);
/// QUIC `NO_VIABLE_PATH` error code.
pub const ERR_QUIC_NO_VIABLE_PATH: QuicErrorCode = QuicErrorCode::new(0x10);
/// QUIC `PROTOCOL_VIOLATION` error code.
pub const ERR_QUIC_PROTOCOL_VIOLATION: QuicErrorCode = QuicErrorCode::new(0x0A);
/// QUIC `STREAM_LIMIT_ERROR` error code.
pub const ERR_QUIC_STREAM_LIMIT_ERROR: QuicErrorCode = QuicErrorCode::new(0x04);
/// QUIC `STREAM_STATE_ERROR` error code.
pub const ERR_QUIC_STREAM_STATE_ERROR: QuicErrorCode = QuicErrorCode::new(0x05);
/// QUIC `TRANSPORT_PARAMETER_ERROR` error code.
pub const ERR_QUIC_TRANSPORT_PARAMETER_ERROR: QuicErrorCode = QuicErrorCode::new(0x08);
/// WebTransport `WT_ALPN_ERROR` error code.
pub const ERR_WT_ALPN_ERROR: H3ErrorCode = H3ErrorCode::new(0x0817_B3DD);
/// First HTTP/3 error code reserved for WebTransport application errors.
pub const ERR_WT_APPLICATION_ERROR_FIRST: H3ErrorCode = H3ErrorCode::new(0x52E4_A40F_A8DB);
/// Last HTTP/3 error code reserved for WebTransport application errors.
pub const ERR_WT_APPLICATION_ERROR_LAST: H3ErrorCode = H3ErrorCode::new(0x52E5_AC98_3162);
/// WebTransport `WT_BUFFERED_STREAM_REJECTED` error code.
pub const ERR_WT_BUFFERED_STREAM_REJECTED: H3ErrorCode = H3ErrorCode::new(0x3994_BD84);
/// WebTransport `WT_FLOW_CONTROL_ERROR` error code.
pub const ERR_WT_FLOW_CONTROL_ERROR: H3ErrorCode = H3ErrorCode::new(0x045D_4487);
/// WebTransport `WT_REQUIREMENTS_NOT_MET` error code.
pub const ERR_WT_REQUIREMENTS_NOT_MET: H3ErrorCode = H3ErrorCode::new(0x212C_0D48);
/// WebTransport `WT_SESSION_GONE` error code.
pub const ERR_WT_SESSION_GONE: H3ErrorCode = H3ErrorCode::new(0x170D_7B68);
/// ALPN protocol identifier of HTTP/3.
pub const H3_ALPN_PROTOCOL_ID: &[u8] = b"h3";
/// Minimum initial data limit of unidirectional streams required by HTTP/3.
pub const H3_MIN_STREAM_DATA_UNI_LIMIT: u64 = 1024;
/// Minimum number of unidirectional streams required by HTTP/3.
pub const H3_MIN_UNIDIRECTIONAL_STREAM_COUNT: u64 = 3;
/// Bit of a stream identifier that marks a unidirectional stream.
pub const QUIC_STREAM_DIRECTION_MASK: u64 = 0x02;
/// Bit of a stream identifier that marks a server-initiated stream.
pub const QUIC_STREAM_INITIATOR_MASK: u64 = 0x01;
/// Number of stream types a stream identifier encodes.
pub const QUIC_STREAM_TYPE_COUNT: u64 = 4;
/// Largest value a variable-length integer encodes.
pub const QUIC_VARINT_LIMIT: u64 = (1 << 62) - 1;
/// Number of bidirectional streams a session request uses.
pub const WT_SESSION_CONNECT_STREAM_COUNT: u64 = 1;
/// Largest stream limit a session accepts.
pub const WT_STREAMS_LIMIT: u64 = 1 << 60;

pub(crate) const H3_FRAME_TYPE_CANCEL_PUSH: u64 = 0x03;
pub(crate) const H3_FRAME_TYPE_DATA: u64 = 0x00;
pub(crate) const H3_FRAME_TYPE_GOAWAY: u64 = 0x07;
pub(crate) const H3_FRAME_TYPE_HEADERS: u64 = 0x01;
pub(crate) const H3_FRAME_TYPE_MAX_PUSH_ID: u64 = 0x0D;
pub(crate) const H3_FRAME_TYPE_PUSH_PROMISE: u64 = 0x05;
pub(crate) const H3_FRAME_TYPE_RESERVED_CONTINUATION: u64 = 0x09;
pub(crate) const H3_FRAME_TYPE_RESERVED_PING: u64 = 0x06;
pub(crate) const H3_FRAME_TYPE_RESERVED_PRIORITY: u64 = 0x02;
pub(crate) const H3_FRAME_TYPE_RESERVED_WINDOW_UPDATE: u64 = 0x08;
pub(crate) const H3_FRAME_TYPE_SETTINGS: u64 = 0x04;
pub(crate) const H3_FRAME_TYPE_WT_STREAM: u64 = 0x41;
pub(crate) const H3_STREAM_TYPE_CONTROL: u64 = 0x00;
pub(crate) const H3_STREAM_TYPE_PUSH: u64 = 0x01;
pub(crate) const H3_STREAM_TYPE_QPACK_DECODER: u64 = 0x03;
pub(crate) const H3_STREAM_TYPE_QPACK_ENCODER: u64 = 0x02;
pub(crate) const H3_STREAM_TYPE_WEBTRANSPORT: u64 = 0x54;
pub(crate) const HTTP_CAPSULE_TYPE_DATAGRAM: u64 = 0x00;
pub(crate) const HTTP_CAPSULE_TYPE_WT_CLOSE_SESSION: u64 = 0x2843;
pub(crate) const HTTP_CAPSULE_TYPE_WT_DATA_BLOCKED: u64 = 0x190B_4D41;
pub(crate) const HTTP_CAPSULE_TYPE_WT_DRAIN_SESSION: u64 = 0x78AE;
pub(crate) const HTTP_CAPSULE_TYPE_WT_MAX_DATA: u64 = 0x190B_4D3D;
pub(crate) const HTTP_CAPSULE_TYPE_WT_MAX_STREAMS_BIDI: u64 = 0x190B_4D3F;
pub(crate) const HTTP_CAPSULE_TYPE_WT_MAX_STREAMS_UNI: u64 = 0x190B_4D40;
pub(crate) const HTTP_CAPSULE_TYPE_WT_MAX_STREAM_DATA: u64 = 0x190B_4D3E;
pub(crate) const HTTP_CAPSULE_TYPE_WT_STREAMS_BLOCKED_BIDI: u64 = 0x190B_4D43;
pub(crate) const HTTP_CAPSULE_TYPE_WT_STREAMS_BLOCKED_UNI: u64 = 0x190B_4D44;
pub(crate) const HTTP_CAPSULE_TYPE_WT_STREAM_DATA_BLOCKED: u64 = 0x190B_4D42;
pub(crate) const HTTP_STATUS_CODE_MISDIRECTED_REQUEST: u16 = 421;
pub(crate) const HTTP_STATUS_CODE_NOT_IMPLEMENTED: u16 = 501;
pub(crate) const HTTP_STATUS_CODE_OK: u16 = 200;
pub(crate) const HTTP_STATUS_CODE_TOO_MANY_REQUESTS: u16 = 429;
pub(crate) const SETTINGS_ENABLE_CONNECT_PROTOCOL: u64 = 0x08;
pub(crate) const SETTINGS_GREASE: u64 = 0x3FFF_FFFF_FFFF_FFFE;
pub(crate) const SETTINGS_H3_DATAGRAM: u64 = 0x33;
pub(crate) const SETTINGS_MAX_FIELD_SECTION_SIZE: u64 = 0x06;
pub(crate) const SETTINGS_QPACK_BLOCKED_STREAMS: u64 = 0x07;
pub(crate) const SETTINGS_QPACK_MAX_TABLE_CAPACITY: u64 = 0x01;
pub(crate) const SETTINGS_RESERVED_ENABLE_PUSH: u64 = 0x02;
pub(crate) const SETTINGS_RESERVED_INITIAL_WINDOW_SIZE: u64 = 0x04;
pub(crate) const SETTINGS_RESERVED_MAX_CONCURRENT_STREAMS: u64 = 0x03;
pub(crate) const SETTINGS_RESERVED_MAX_FRAME_SIZE: u64 = 0x05;
pub(crate) const SETTINGS_WT_ENABLED: u64 = 0x20B8_933B;
pub(crate) const SETTINGS_WT_INITIAL_MAX_DATA: u64 = 0x2B61;
pub(crate) const SETTINGS_WT_INITIAL_MAX_STREAMS_BIDI: u64 = 0x2B65;
pub(crate) const SETTINGS_WT_INITIAL_MAX_STREAMS_UNI: u64 = 0x2B64;
pub(crate) const WT_AVAILABLE_PROTOCOLS: &[u8] = b"wt-available-protocols";
pub(crate) const WT_CLOSE_REASON_SIZE_LIMIT: u64 = 1024;
pub(crate) const WT_EXPORTER_LABEL: &str = "EXPORTER-WebTransport";
pub(crate) const WT_PROTOCOL: &[u8] = b"wt-protocol";
pub(crate) const WT_UPGRADE_TOKEN: &[u8] = b"webtransport-h3";

#[cfg(test)]
mod tests;
