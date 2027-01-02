//! WebTransport error.

use std::borrow::Cow;
use std::error;
use std::fmt::{self, Display, Formatter};
use std::io;

use webtransport_protocol::CommandError;

/// Failure of an operation.
#[derive(Debug)]
pub enum Error {
    /// The command failed.
    Command {
        /// Kind of the failure.
        error: CommandError,
        /// Cause of the failure.
        reason: Cow<'static, str>,
    },
    /// The library failed internally.
    Internal {
        /// Cause of the failure.
        reason: Cow<'static, str>,
    },
    /// The operating system reported an error.
    Io(io::Error),
}

impl Error {
    pub(crate) fn command(error: CommandError, reason: &'static str) -> Self {
        Self::Command {
            error,
            reason: Cow::Borrowed(reason),
        }
    }

    pub(crate) fn effect_invalid() -> Self {
        Self::Internal {
            reason: Cow::Borrowed("runtime_effect validate invalid"),
        }
    }

    pub(crate) fn reactor_aborted() -> Self {
        Self::Internal {
            reason: Cow::Borrowed("runtime_reactor abort"),
        }
    }
}

impl Display for Error {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Command { reason, .. } | Self::Internal { reason } => formatter.write_str(reason),
            Self::Io(error) => Display::fmt(error, formatter),
        }
    }
}

impl error::Error for Error {
    fn source(&self) -> Option<&(dyn error::Error + 'static)> {
        match self {
            Self::Command { error, .. } => Some(error),
            Self::Internal { .. } => None,
            Self::Io(error) => Some(error),
        }
    }
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<Error> for io::Error {
    fn from(error: Error) -> Self {
        match error {
            Error::Io(error) => error,
            error => Self::other(error),
        }
    }
}

#[cfg(test)]
mod tests;
