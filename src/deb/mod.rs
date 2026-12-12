//! Builder for Debian (`.deb`) packages.

mod architecture;
mod builder;
mod error;

pub use self::architecture::Architecture;
pub use self::builder::{Builder, DependsBuilder, FileBuilder};
pub use self::error::Error;
