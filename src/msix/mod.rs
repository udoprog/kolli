//! Windows MSIX (`.msix`) packages, and reading bundles (`.msixbundle`) of them.

mod builder;
mod bundle;
mod manifest;
mod png;
mod reader;

pub use self::builder::{Architecture, Builder, FileBuilder};
pub use self::bundle::{BundlePackage, BundleReader, PackageKind, Window, is_bundle};
pub use self::manifest::{PackageDependency, TargetDeviceFamily};
pub use self::reader::{File, FileKind, Files, Reader};
