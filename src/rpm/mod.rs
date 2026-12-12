//! Reader and builder for RPM v4 (`.rpm`) packages.

mod builder;
mod constants;
mod cpio;
mod dependency;
mod files;
mod header;
mod payload;
mod reader;
mod tags;
mod types;

pub use self::builder::{Builder, Compression, DependsBuilder, FileBuilder};
pub use self::constants::{DependencyFlags, FileFlags};
pub use self::dependency::{Dependency, Relation};
pub use self::reader::{File, FileKind, Files, Reader};
