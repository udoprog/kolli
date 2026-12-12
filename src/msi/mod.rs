//! Reader and builder for Windows Installer (`.msi`) packages.

mod builder;
mod cab;
mod cfb;
mod lzx;
mod reader;
mod streamname;
mod stringpool;
mod summary;
mod table;

pub use self::builder::{Architecture, Builder, FileBuilder};
pub use self::reader::{File, Files, Reader};

use crate::error::Message;

const fn invalid(reason: &'static str) -> Message {
    Message::InvalidPackage { reason }
}
