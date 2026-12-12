//! Reader and builder for Debian (`.deb`) packages.

mod architecture;
mod builder;
mod control;
mod entries;
mod reader;

pub use self::architecture::Architecture;
pub use self::builder::{Builder, DependsBuilder, FileBuilder};
pub use self::control::{Dependency, Depends, Relation};
pub use self::reader::{File, FileKind, Files, Reader};

#[cfg(test)]
pub(crate) use self::reader::tests::package as test_package;
