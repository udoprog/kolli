//! Builder for RPM v4 (`.rpm`) packages.

mod builder;
mod constants;
mod cpio;
mod error;
mod header;
mod types;

pub use self::builder::{Builder, Compression, DependsBuilder, FileBuilder};
pub use self::error::Error;
