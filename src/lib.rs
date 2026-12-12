//! [<img alt="github" src="https://img.shields.io/badge/github-udoprog/kolli-8da0cb?style=for-the-badge&logo=github" height="20">](https://github.com/udoprog/kolli)
//! [<img alt="crates.io" src="https://img.shields.io/crates/v/kolli.svg?style=for-the-badge&color=fc8d62&logo=rust" height="20">](https://crates.io/crates/kolli)
//! [<img alt="docs.rs" src="https://img.shields.io/badge/docs.rs-kolli-66c2a5?style=for-the-badge&logoColor=white&logo=data:image/svg+xml;base64,PHN2ZyByb2xlPSJpbWciIHhtbG5zPSJodHRwOi8vd3d3LnczLm9yZy8yMDAwL3N2ZyIgdmlld0JveD0iMCAwIDUxMiA1MTIiPjxwYXRoIGZpbGw9IiNmNWY1ZjUiIGQ9Ik00ODguNiAyNTAuMkwzOTIgMjE0VjEwNS41YzAtMTUtOS4zLTI4LjQtMjMuNC0zMy43bC0xMDAtMzcuNWMtOC4xLTMuMS0xNy4xLTMuMS0yNS4zIDBsLTEwMCAzNy41Yy0xNC4xIDUuMy0yMy40IDE4LjctMjMuNCAzMy43VjIxNGwtOTYuNiAzNi4yQzkuMyAyNTUuNSAwIDI2OC45IDAgMjgzLjlWMzk0YzAgMTMuNiA3LjcgMjYuMSAxOS45IDMyLjJsMTAwIDUwYzEwLjEgNS4xIDIyLjEgNS4xIDMyLjIgMGwxMDMuOS01MiAxMDMuOSA1MmMxMC4xIDUuMSAyMi4xIDUuMSAzMi4yIDBsMTAwLTUwYzEyLjItNi4xIDE5LjktMTguNiAxOS45LTMyLjJWMjgzLjljMC0xNS05LjMtMjguNC0yMy40LTMzLjd6TTM1OCAyMTQuOGwtODUgMzEuOXYtNjguMmw4NS0zN3Y3My4zek0xNTQgMTA0LjFsMTAyLTM4LjIgMTAyIDM4LjJ2LjZsLTEwMiA0MS40LTEwMi00MS40di0uNnptODQgMjkxLjFsLTg1IDQyLjV2LTc5LjFsODUtMzguOHY3NS40em0wLTExMmwtMTAyIDQxLjQtMTAyLTQxLjR2LS42bDEwMi0zOC4yIDEwMiAzOC4ydi42em0yNDAgMTEybC04NSA0Mi41di03OS4xbDg1LTM4Ljh2NzUuNHptMC0xMTJsLTEwMiA0MS40LTEwMi00MS40di0uNmwxMDItMzguMiAxMDIgMzguMnYuNnoiPjwvcGF0aD48L3N2Zz4K" height="20">](https://docs.rs/kolli)
//!
//! Read and write software packages.
//!
//! Packages are handled without calling out to the native packaging tools, so
//! a package for one system can be built or inspected on another.
//!
//! Every format has a `Builder` which writes packages and a `Reader` which
//! reads their metadata and streams the files in them. A package of any format
//! can be opened with [`Reader`], which detects what it is.
//!
//! <br>
//!
//! ## Usage
//!
//! Add `kolli` to your `Cargo.toml`:
//!
//! ```toml
//! [dependencies]
//! kolli = "0.2.1"
//! ```
//!
//! <br>
//!
//! ## Features
//!
//! Each package format is a module enabled by the feature of the same name.
//! All of them are enabled by default.
//!
//! * `deb` for Debian packages, see [`deb`].
//! * `msi` for Windows Installer packages, see [`msi`].
//! * `msix` for Windows MSIX packages and reading bundles of them, see [`msix`].
//! * `rpm` for RPM packages, see [`rpm`].
//!
//! <br>
//!
//! ## Examples
//!
//! Build an rpm:
//!
//! ```
//! # #[cfg(feature = "rpm")] {
//! use kolli::rpm::Builder;
//!
//! let mut builder = Builder::new("hello", "x86_64");
//! builder.version("1.2.3").license("MIT").description("Says hello");
//!
//! builder
//!     .insert_file("usr/bin/hello")
//!     .contents(b"#!/bin/sh\necho hello\n".to_vec())
//!     .mode(0o100755);
//!
//! builder.insert_depends("bash").ge("5.0");
//!
//! let mut out = Vec::new();
//! builder.write_to(&mut out)?;
//! # }
//! # Ok::<_, Box<dyn std::error::Error>>(())
//! ```
//!
//! Read a package of any format:
//!
//! ```no_run
//! # #[cfg(any(feature = "deb", feature = "msi", feature = "msix", feature = "rpm"))] {
//! use std::fs::File;
//! use std::io;
//!
//! use kolli::Reader;
//!
//! let mut reader = Reader::new(File::open("hello.rpm")?)?;
//! println!("{} for {}", reader.name(), reader.architecture());
//!
//! let mut files = reader.files()?;
//!
//! while let Some(mut file) = files.next_file()? {
//!     println!("{}: {} bytes", file.path(), file.size());
//!     io::copy(&mut file, &mut io::sink())?;
//! }
//! # }
//! # Ok::<_, Box<dyn std::error::Error>>(())
//! ```

#![warn(unreachable_pub)]
#![cfg_attr(docsrs, feature(doc_cfg))]

// Only the formats construct errors.
#[cfg_attr(
    not(any(feature = "deb", feature = "msi", feature = "msix", feature = "rpm")),
    allow(dead_code)
)]
mod error;
pub use self::error::Error;

mod format;
pub use self::format::Format;

#[cfg(any(feature = "deb", feature = "msi", feature = "msix", feature = "rpm"))]
mod reader;
#[cfg(any(feature = "deb", feature = "msi", feature = "msix", feature = "rpm"))]
#[cfg_attr(
    docsrs,
    doc(cfg(any(feature = "deb", feature = "msi", feature = "msix", feature = "rpm")))
)]
pub use self::reader::{File, FileKind, Files, Reader};

#[cfg(any(feature = "deb", feature = "rpm"))]
mod decompress;
#[cfg(any(feature = "deb", feature = "rpm"))]
mod path;

#[cfg(feature = "deb")]
#[cfg_attr(docsrs, doc(cfg(feature = "deb")))]
pub mod deb;
#[cfg(feature = "msi")]
#[cfg_attr(docsrs, doc(cfg(feature = "msi")))]
pub mod msi;
#[cfg(feature = "msix")]
#[cfg_attr(docsrs, doc(cfg(feature = "msix")))]
pub mod msix;
#[cfg(feature = "rpm")]
#[cfg_attr(docsrs, doc(cfg(feature = "rpm")))]
pub mod rpm;
