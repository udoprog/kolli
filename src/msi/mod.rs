//! Builder for Windows Installer (`.msi`) packages.

mod builder;
mod cab;
mod cfb;
mod error;
mod streamname;
mod stringpool;
mod summary;
mod table;

pub use self::builder::{Architecture, Builder, FileBuilder};
pub use self::error::Error;
