//! Builder for Windows Installer (`.msi`) packages.

mod builder;
mod cab;
mod cfb;
mod streamname;
mod stringpool;
mod summary;
mod table;

pub use self::builder::{Architecture, Builder, FileBuilder};
