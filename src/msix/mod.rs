//! Builder for Windows MSIX (`.msix`) packages.

mod builder;
mod png;

pub use self::builder::{Architecture, Builder, FileBuilder};
