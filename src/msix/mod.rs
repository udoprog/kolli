//! Windows MSIX (`.msix`) packages.

mod builder;
mod manifest;
mod png;
mod reader;

pub use self::builder::{Architecture, Builder, FileBuilder};
pub use self::manifest::{PackageDependency, TargetDeviceFamily};
pub use self::reader::{File, FileKind, Files, Reader};
