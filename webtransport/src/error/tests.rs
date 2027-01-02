//! Unit tests for the `crate::error` module.

use std::borrow::Cow;
use std::error;
use std::io::{self, ErrorKind};

use rstest::rstest;
use webtransport_protocol::CommandError;

use super::*;

#[test]
fn test_command_builds_command_error() {
    let error = Error::command(CommandError::Invalid, "wt_session validate failed");

    assert!(matches!(
        error,
        Error::Command {
            error: CommandError::Invalid,
            reason: Cow::Borrowed("wt_session validate failed"),
        }
    ));
}

#[rstest]
#[case::command(
    Error::command(CommandError::Cancelled, "wt_client validate failed"),
    "wt_client validate failed"
)]
#[case::internal(Error::reactor_aborted(), "runtime_reactor abort")]
#[case::io(
    Error::Io(io::Error::new(ErrorKind::AddrInUse, "address in use")),
    "address in use"
)]
fn test_display_formats_reason(#[case] error: Error, #[case] expected: &str) {
    let text = error.to_string();

    assert_eq!(text, expected);
}

#[test]
fn test_effect_invalid_builds_internal_error() {
    let error = Error::effect_invalid();

    assert!(matches!(
        error,
        Error::Internal { reason } if reason == "runtime_effect validate invalid"
    ));
}

#[test]
fn test_from_io_error_builds_io_error() {
    let error = Error::from(io::Error::from(ErrorKind::AddrInUse));

    assert!(matches!(error, Error::Io(e) if e.kind() == ErrorKind::AddrInUse));
}

#[test]
fn test_into_io_error_with_io_error_returns_inner_error() {
    let error = Error::Io(io::Error::from(ErrorKind::ConnectionReset));

    let io_error = io::Error::from(error);

    assert_eq!(io_error.kind(), ErrorKind::ConnectionReset);
    assert!(io_error.get_ref().is_none());
}

#[rstest]
#[case::command(Error::command(CommandError::Invalid, "wt_stream validate failed"))]
#[case::internal(Error::effect_invalid())]
fn test_into_io_error_wraps_error(#[case] error: Error) {
    let text = error.to_string();

    let io_error = io::Error::from(error);

    assert_eq!(io_error.kind(), ErrorKind::Other);
    assert_eq!(io_error.to_string(), text);
    assert!(
        io_error
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<Error>())
            .is_some()
    );
}

#[test]
fn test_reactor_aborted_builds_internal_error() {
    let error = Error::reactor_aborted();

    assert!(matches!(
        error,
        Error::Internal { reason } if reason == "runtime_reactor abort"
    ));
}

#[test]
fn test_source_of_command_error_returns_command_error() {
    let error = Error::command(CommandError::Invalid, "wt_session validate failed");

    let source = error::Error::source(&error);

    assert!(source.is_some_and(|source| {
        source
            .downcast_ref::<CommandError>()
            .is_some_and(|error| matches!(error, CommandError::Invalid))
    }));
}

#[test]
fn test_source_of_internal_error_returns_none() {
    let error = Error::reactor_aborted();

    let source = error::Error::source(&error);

    assert!(source.is_none());
}

#[test]
fn test_source_of_io_error_returns_io_error() {
    let error = Error::Io(io::Error::from(ErrorKind::AddrInUse));

    let source = error::Error::source(&error);

    assert!(source.is_some_and(|source| {
        source
            .downcast_ref::<io::Error>()
            .is_some_and(|error| error.kind() == ErrorKind::AddrInUse)
    }));
}
