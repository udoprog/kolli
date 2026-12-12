//! Builder for Debian (`.deb`) packages.

mod architecture;
mod builder;

pub use self::architecture::Architecture;
pub use self::builder::{Builder, DependsBuilder, FileBuilder};
