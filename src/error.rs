use std::io;
#[cfg(any(feature = "msi", feature = "msix", feature = "rpm"))]
use std::num::TryFromIntError;
use std::path::PathBuf;

pub(crate) use because::Context;

/// The error returned when reading or writing a package fails.
///
/// This only displays what went wrong at the outermost level. What caused it,
/// such as an [`io::Error`], is available through
/// [`source`][core::error::Error::source].
#[derive(because::Error)]
pub struct Error {
    message: Message,
    source: Option<Box<Source>>,
}

impl Error {
    /// Wrap this in an [`io::Error`], for use in implementations of
    /// [`io::Read`].
    #[cfg(any(feature = "deb", feature = "msi", feature = "rpm"))]
    pub(crate) fn into_io(self, kind: io::ErrorKind) -> io::Error {
        io::Error::new(kind, self)
    }

    #[cfg(test)]
    pub(crate) fn message(&self) -> &Message {
        &self.message
    }
}

#[derive(Debug, because::Source)]
enum Source {
    Error(Error),
    Io(io::Error),
    #[cfg(any(feature = "msi", feature = "msix", feature = "rpm"))]
    TryFromInt(TryFromIntError),
    #[cfg(any(feature = "deb", feature = "msix"))]
    ParseInt(std::num::ParseIntError),
    #[cfg(any(feature = "deb", feature = "rpm"))]
    SystemTime(std::time::SystemTimeError),
    #[cfg(any(feature = "deb", feature = "rpm"))]
    Utf8(std::str::Utf8Error),
    #[cfg(feature = "msix")]
    Xml(quick_xml::Error),
    #[cfg(feature = "msix")]
    Zip(zip::result::ZipError),
}

/// Everything an [`Error`] can say.
#[derive(because::Message)]
pub(crate) enum Message {
    #[message("reading file `{path}`")]
    ReadingFile { path: PathBuf },
    #[message("writing package")]
    WritingPackage,
    #[message("not a package of a known format")]
    UnknownFormat,
    #[cfg(not(all(feature = "deb", feature = "msi", feature = "msix", feature = "rpm")))]
    #[message("package needs the feature `{feature}`, which is not enabled")]
    DisabledFormat { feature: &'static str },
    #[cfg(any(feature = "deb", feature = "rpm"))]
    #[message("reading metadata of file `{path}`")]
    ReadingFileMetadata { path: PathBuf },
    #[cfg(any(feature = "deb", feature = "msix", feature = "rpm"))]
    #[message("adding `{path}` to the package")]
    AddingEntry { path: String },
    #[cfg(any(feature = "msi", feature = "msix", feature = "rpm"))]
    #[message("invalid {field} `{value}`: {reason}")]
    InvalidMetadata {
        field: &'static str,
        value: String,
        reason: &'static str,
    },
    #[cfg(any(feature = "msi", feature = "msix", feature = "rpm"))]
    #[message("invalid destination path `{path}`: {reason}")]
    InvalidDestinationPath { path: String, reason: &'static str },
    #[cfg(feature = "deb")]
    #[message("building control archive")]
    BuildingControlArchive,
    #[cfg(feature = "deb")]
    #[message("building data archive")]
    BuildingDataArchive,
    #[cfg(feature = "deb")]
    #[message("modification time is before the UNIX epoch")]
    TimestampBeforeEpoch,
    #[message("reading package")]
    ReadingPackage,
    #[cfg(feature = "deb")]
    #[message("reading control archive")]
    ReadingControl,
    #[cfg(any(feature = "deb", feature = "rpm"))]
    #[message("reading archive entry")]
    ReadingEntry,
    #[cfg(any(feature = "deb", feature = "rpm"))]
    #[message("decompressing package")]
    Decompressing,
    #[cfg(any(feature = "deb", feature = "msi", feature = "rpm"))]
    #[message("package is truncated")]
    Truncated,
    #[cfg(any(feature = "deb", feature = "msi", feature = "rpm"))]
    #[message("checksum mismatch")]
    ChecksumMismatch,
    #[cfg(any(feature = "deb", feature = "msi", feature = "rpm"))]
    #[message("invalid package: {reason}")]
    InvalidPackage { reason: &'static str },
    #[cfg(feature = "deb")]
    #[message("invalid control file: {reason}")]
    InvalidControl { reason: &'static str },
    #[cfg(any(feature = "deb", feature = "rpm"))]
    #[message("invalid dependency `{value}`")]
    InvalidDependency { value: String },
    #[cfg(any(feature = "deb", feature = "rpm"))]
    #[message("{what} is not valid UTF-8")]
    InvalidEncoding { what: &'static str },
    #[cfg(any(feature = "deb", feature = "rpm"))]
    #[message("{what} is larger than the limit of {limit} bytes")]
    TooLarge { what: &'static str, limit: u64 },
    #[cfg(feature = "deb")]
    #[message("missing package member `{name}`")]
    MissingMember { name: &'static str },
    #[cfg(any(feature = "deb", feature = "rpm"))]
    #[message("missing field `{name}`")]
    MissingField { name: &'static str },
    #[cfg(feature = "deb")]
    #[message("unsupported package format version `{version}`")]
    UnsupportedVersion { version: String },
    #[cfg(feature = "deb")]
    #[message("unsupported compression of package member `{member}`")]
    UnsupportedCompression { member: String },
    #[cfg(any(feature = "deb", feature = "rpm"))]
    #[message("unsupported archive entry: {reason}")]
    UnsupportedEntry { reason: &'static str },
    #[cfg(any(feature = "msi", feature = "rpm"))]
    #[message("too many files for the package format")]
    TooManyFiles,
    #[cfg(feature = "msi")]
    #[message("CAB archive size exceeds 4 GiB limit")]
    CabinetTooLarge,
    #[cfg(feature = "msi")]
    #[message("package is too large")]
    PackageTooLarge,
    #[cfg(feature = "msi")]
    #[message("value does not fit its column in table `{table}`")]
    InvalidTableValue { table: &'static str },
    #[cfg(feature = "msi")]
    #[message("files stored outside of a cabinet are not supported")]
    OutsideCabinet,
    #[cfg(feature = "msi")]
    #[message("cabinet `{name}` is outside of the package, which is not supported")]
    ExternalCabinet { name: String },
    #[cfg(feature = "msi")]
    #[message("missing cabinet `{name}`")]
    MissingCabinet { name: String },
    #[cfg(feature = "msi")]
    #[message("files split between several cabinets are not supported")]
    SplitCabinet,
    #[cfg(feature = "msi")]
    #[message("unsupported cabinet compression {name}")]
    UnsupportedCabinetCompression { name: &'static str },
    #[cfg(feature = "msix")]
    #[message("finishing MSIX archive")]
    FinishingZip,
    #[cfg(feature = "msix")]
    #[message("MSIX archive exceeds 4 GiB ZIP32 limit")]
    ZipTooLarge,
    #[cfg(feature = "msi")]
    #[message("package metadata is too large")]
    MetadataTooLarge,
    #[cfg(feature = "msi")]
    #[message("reading summary information")]
    ReadingSummary,
    #[cfg(feature = "msi")]
    #[message("reading table `{name}`")]
    ReadingTable { name: &'static str },
    #[cfg(feature = "msi")]
    #[message("text in unsupported code page {code_page}")]
    UnsupportedCodePage { code_page: u32 },
    #[cfg(feature = "msix")]
    #[message("reading {file}")]
    ReadingManifest { file: &'static str },
    #[cfg(feature = "msix")]
    #[message("invalid {file}: {reason}")]
    InvalidManifest {
        file: &'static str,
        reason: &'static str,
    },
    #[cfg(feature = "msix")]
    #[message("this is an MSIX bundle, which is opened with `msix::BundleReader`")]
    UnsupportedBundle,
    #[cfg(feature = "msix")]
    #[message("not an MSIX bundle")]
    NotBundle,
    #[cfg(feature = "msix")]
    #[message("invalid MSIX bundle: {reason}")]
    InvalidBundle { reason: &'static str },
    #[cfg(feature = "msix")]
    #[message("invalid package `{path}` in bundle: {reason}")]
    InvalidBundlePackage { path: String, reason: &'static str },
    #[cfg(feature = "msix")]
    #[message("cannot open package `{path}` in bundle: {reason}")]
    UnsupportedBundlePackage { path: String, reason: &'static str },
    #[cfg(feature = "msix")]
    #[message("opening package `{path}` in bundle")]
    OpeningBundlePackage { path: String },
    #[cfg(feature = "msix")]
    #[message("no package with index {index} in bundle")]
    MissingBundlePackage { index: usize },
    #[cfg(feature = "msix")]
    #[message("zip central directory is too large")]
    DirectoryTooLarge,
    #[cfg(feature = "msix")]
    #[message("file `{path}` is larger than its declared size")]
    LargerThanDeclared { path: String },
    #[cfg(feature = "msix")]
    #[message("file `{path}` is smaller than its declared size")]
    SmallerThanDeclared { path: String },
    #[cfg(feature = "rpm")]
    #[message("building header")]
    BuildingHeader,
    #[cfg(feature = "rpm")]
    #[message("header is too large")]
    HeaderTooLarge,
    #[cfg(feature = "rpm")]
    #[message("writing payload")]
    WritingPayload,
    #[cfg(feature = "rpm")]
    #[message("CPIO entry expected {expected} bytes, got {actual}")]
    InvalidEntrySize { expected: u64, actual: u64 },
    #[cfg(feature = "rpm")]
    #[message("CPIO entry size overflow")]
    EntryTooLarge,
    #[cfg(feature = "rpm")]
    #[message("invalid control character in {field}: {value:?}")]
    InvalidControlChar { field: &'static str, value: String },
    #[cfg(feature = "rpm")]
    #[message("invalid file mode: expected regular file mode, got 0o{mode:o}")]
    InvalidFileMode { mode: u16 },
    #[cfg(feature = "rpm")]
    #[message("timestamp out of range for RPM 32-bit unsigned timestamp")]
    TimestampOutOfRange,
    #[cfg(feature = "rpm")]
    #[message("unsupported payload `{format}`")]
    UnsupportedPayload { format: String },
}

#[cfg(test)]
mod tests {
    use core::error::Error as _;
    use std::io;

    use super::{Context, Error, Message};

    #[test]
    fn is_send_sync_static() {
        fn check<T: Send + Sync + 'static>() {}
        check::<Error>();
    }

    #[test]
    fn chains_sources() {
        let error = Err::<(), _>(io::Error::new(io::ErrorKind::NotFound, "gone"))
            .context(Message::ReadingFile { path: "a".into() })
            .context(Message::WritingPackage)
            .unwrap_err();

        assert!(matches!(error.message(), Message::WritingPackage));
        assert_eq!(error.to_string(), "writing package");

        let inner = error.source().unwrap();
        assert!(inner.is::<Error>());
        assert_eq!(inner.to_string(), "reading file `a`");

        let io = inner.source().unwrap();
        let io = io.downcast_ref::<io::Error>().unwrap();
        assert_eq!(io.kind(), io::ErrorKind::NotFound);
        assert_eq!(io.to_string(), "gone");
    }

    #[test]
    fn option_has_no_source() {
        let error = None::<()>.context(Message::WritingPackage).unwrap_err();
        assert_eq!(error.to_string(), "writing package");
        assert!(error.source().is_none());
        assert!(Some(1).context(Message::WritingPackage).is_ok());
    }
}
