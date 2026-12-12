use std::io;

use thiserror::Error;

/// Errors that can occur when building or writing a Debian package.
#[derive(Debug, Error)]
pub enum Error {
    #[error(transparent)]
    Io(#[from] io::Error),

    #[error("modification time is before the UNIX epoch")]
    TimestampOutOfRange,
}
