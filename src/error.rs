use std::fmt;
use std::io;
#[cfg(any(feature = "msi", feature = "msix", feature = "rpm"))]
use std::num::TryFromIntError;
use std::path::PathBuf;

/// The error returned when reading or writing a package fails.
///
/// This only displays what went wrong at the outermost level. What caused it,
/// such as an [`io::Error`], is available through
/// [`source`][core::error::Error::source].
#[derive(Debug)]
pub struct Error {
    message: Message,
    source: Option<Box<Source>>,
}

impl Error {
    fn with_source(message: Message, source: Source) -> Self {
        Self {
            message,
            source: Some(Box::new(source)),
        }
    }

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

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.message.fmt(f)
    }
}

impl core::error::Error for Error {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match &**self.source.as_ref()? {
            Source::Error(error) => Some(error),
            Source::Io(error) => Some(error),
            #[cfg(any(feature = "msi", feature = "msix", feature = "rpm"))]
            Source::TryFromInt(error) => Some(error),
            #[cfg(any(feature = "deb", feature = "msix"))]
            Source::ParseInt(error) => Some(error),
            #[cfg(any(feature = "deb", feature = "rpm"))]
            Source::SystemTime(error) => Some(error),
            #[cfg(any(feature = "deb", feature = "rpm"))]
            Source::Utf8(error) => Some(error),
            #[cfg(feature = "msix")]
            Source::Xml(error) => Some(error),
            #[cfg(feature = "msix")]
            Source::Zip(error) => Some(error),
        }
    }
}

impl From<Message> for Error {
    fn from(message: Message) -> Self {
        Self {
            message,
            source: None,
        }
    }
}

#[derive(Debug)]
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

impl From<Error> for Source {
    fn from(error: Error) -> Self {
        Self::Error(error)
    }
}

impl From<io::Error> for Source {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

#[cfg(any(feature = "msi", feature = "msix", feature = "rpm"))]
impl From<TryFromIntError> for Source {
    fn from(error: TryFromIntError) -> Self {
        Self::TryFromInt(error)
    }
}

#[cfg(any(feature = "deb", feature = "msix"))]
impl From<std::num::ParseIntError> for Source {
    fn from(error: std::num::ParseIntError) -> Self {
        Self::ParseInt(error)
    }
}

#[cfg(any(feature = "deb", feature = "rpm"))]
impl From<std::time::SystemTimeError> for Source {
    fn from(error: std::time::SystemTimeError) -> Self {
        Self::SystemTime(error)
    }
}

#[cfg(any(feature = "deb", feature = "rpm"))]
impl From<std::str::Utf8Error> for Source {
    fn from(error: std::str::Utf8Error) -> Self {
        Self::Utf8(error)
    }
}

#[cfg(feature = "msix")]
impl From<quick_xml::Error> for Source {
    fn from(error: quick_xml::Error) -> Self {
        Self::Xml(error)
    }
}

#[cfg(feature = "msix")]
impl From<zip::result::ZipError> for Source {
    fn from(error: zip::result::ZipError) -> Self {
        Self::Zip(error)
    }
}

/// Everything an [`Error`] can say.
#[derive(Debug)]
pub(crate) enum Message {
    ReadingFile {
        path: PathBuf,
    },
    WritingPackage,
    UnknownFormat,
    #[cfg(not(all(feature = "deb", feature = "msi", feature = "msix", feature = "rpm")))]
    DisabledFormat {
        feature: &'static str,
    },
    #[cfg(any(feature = "deb", feature = "rpm"))]
    ReadingFileMetadata {
        path: PathBuf,
    },
    #[cfg(any(feature = "deb", feature = "msix", feature = "rpm"))]
    AddingEntry {
        path: String,
    },
    #[cfg(any(feature = "msi", feature = "msix", feature = "rpm"))]
    InvalidMetadata {
        field: &'static str,
        value: String,
        reason: &'static str,
    },
    #[cfg(any(feature = "msi", feature = "msix", feature = "rpm"))]
    InvalidDestinationPath {
        path: String,
        reason: &'static str,
    },
    #[cfg(feature = "deb")]
    BuildingControlArchive,
    #[cfg(feature = "deb")]
    BuildingDataArchive,
    #[cfg(feature = "deb")]
    TimestampBeforeEpoch,
    ReadingPackage,
    #[cfg(feature = "deb")]
    ReadingControl,
    #[cfg(any(feature = "deb", feature = "rpm"))]
    ReadingEntry,
    #[cfg(any(feature = "deb", feature = "rpm"))]
    Decompressing,
    #[cfg(any(feature = "deb", feature = "msi", feature = "rpm"))]
    Truncated,
    #[cfg(any(feature = "deb", feature = "msi", feature = "rpm"))]
    ChecksumMismatch,
    #[cfg(any(feature = "deb", feature = "msi", feature = "rpm"))]
    InvalidPackage {
        reason: &'static str,
    },
    #[cfg(feature = "deb")]
    InvalidControl {
        reason: &'static str,
    },
    #[cfg(any(feature = "deb", feature = "rpm"))]
    InvalidDependency {
        value: String,
    },
    #[cfg(any(feature = "deb", feature = "rpm"))]
    InvalidEncoding {
        what: &'static str,
    },
    #[cfg(any(feature = "deb", feature = "rpm"))]
    TooLarge {
        what: &'static str,
        limit: u64,
    },
    #[cfg(feature = "deb")]
    MissingMember {
        name: &'static str,
    },
    #[cfg(any(feature = "deb", feature = "rpm"))]
    MissingField {
        name: &'static str,
    },
    #[cfg(feature = "deb")]
    UnsupportedVersion {
        version: String,
    },
    #[cfg(feature = "deb")]
    UnsupportedCompression {
        member: String,
    },
    #[cfg(any(feature = "deb", feature = "rpm"))]
    UnsupportedEntry {
        reason: &'static str,
    },
    #[cfg(any(feature = "msi", feature = "rpm"))]
    TooManyFiles,
    #[cfg(feature = "msi")]
    CabinetTooLarge,
    #[cfg(feature = "msi")]
    PackageTooLarge,
    #[cfg(feature = "msi")]
    InvalidTableValue {
        table: &'static str,
    },
    #[cfg(feature = "msi")]
    OutsideCabinet,
    #[cfg(feature = "msi")]
    ExternalCabinet {
        name: String,
    },
    #[cfg(feature = "msi")]
    MissingCabinet {
        name: String,
    },
    #[cfg(feature = "msi")]
    SplitCabinet,
    #[cfg(feature = "msi")]
    UnsupportedCabinetCompression {
        name: &'static str,
    },
    #[cfg(feature = "msix")]
    FinishingZip,
    #[cfg(feature = "msix")]
    ZipTooLarge,
    #[cfg(feature = "msi")]
    MetadataTooLarge,
    #[cfg(feature = "msi")]
    ReadingSummary,
    #[cfg(feature = "msi")]
    ReadingTable {
        name: &'static str,
    },
    #[cfg(feature = "msi")]
    UnsupportedCodePage {
        code_page: u32,
    },
    #[cfg(feature = "msix")]
    ReadingManifest,
    #[cfg(feature = "msix")]
    InvalidManifest {
        reason: &'static str,
    },
    #[cfg(feature = "msix")]
    UnsupportedBundle,
    #[cfg(feature = "msix")]
    DirectoryTooLarge,
    #[cfg(feature = "msix")]
    LargerThanDeclared {
        path: String,
    },
    #[cfg(feature = "msix")]
    SmallerThanDeclared {
        path: String,
    },
    #[cfg(feature = "rpm")]
    BuildingHeader,
    #[cfg(feature = "rpm")]
    HeaderTooLarge,
    #[cfg(feature = "rpm")]
    WritingPayload,
    #[cfg(feature = "rpm")]
    InvalidEntrySize {
        expected: u64,
        actual: u64,
    },
    #[cfg(feature = "rpm")]
    EntryTooLarge,
    #[cfg(feature = "rpm")]
    InvalidControlChar {
        field: &'static str,
        value: String,
    },
    #[cfg(feature = "rpm")]
    InvalidFileMode {
        mode: u16,
    },
    #[cfg(feature = "rpm")]
    TimestampOutOfRange,
    #[cfg(feature = "rpm")]
    UnsupportedPayload {
        format: String,
    },
}

impl fmt::Display for Message {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ReadingFile { path } => write!(f, "reading file `{}`", path.display()),
            Self::WritingPackage => write!(f, "writing package"),
            Self::UnknownFormat => write!(f, "not a package of a known format"),
            #[cfg(not(all(feature = "deb", feature = "msi", feature = "msix", feature = "rpm")))]
            Self::DisabledFormat { feature } => {
                write!(
                    f,
                    "package needs the feature `{feature}`, which is not enabled"
                )
            }
            #[cfg(any(feature = "deb", feature = "rpm"))]
            Self::ReadingFileMetadata { path } => {
                write!(f, "reading metadata of file `{}`", path.display())
            }
            #[cfg(any(feature = "deb", feature = "msix", feature = "rpm"))]
            Self::AddingEntry { path } => write!(f, "adding `{path}` to the package"),
            #[cfg(any(feature = "msi", feature = "msix", feature = "rpm"))]
            Self::InvalidMetadata {
                field,
                value,
                reason,
            } => write!(f, "invalid {field} `{value}`: {reason}"),
            #[cfg(any(feature = "msi", feature = "msix", feature = "rpm"))]
            Self::InvalidDestinationPath { path, reason } => {
                write!(f, "invalid destination path `{path}`: {reason}")
            }
            #[cfg(feature = "deb")]
            Self::BuildingControlArchive => write!(f, "building control archive"),
            #[cfg(feature = "deb")]
            Self::BuildingDataArchive => write!(f, "building data archive"),
            #[cfg(feature = "deb")]
            Self::TimestampBeforeEpoch => {
                write!(f, "modification time is before the UNIX epoch")
            }
            Self::ReadingPackage => write!(f, "reading package"),
            #[cfg(feature = "deb")]
            Self::ReadingControl => write!(f, "reading control archive"),
            #[cfg(any(feature = "deb", feature = "rpm"))]
            Self::ReadingEntry => write!(f, "reading archive entry"),
            #[cfg(any(feature = "deb", feature = "rpm"))]
            Self::Decompressing => write!(f, "decompressing package"),
            #[cfg(any(feature = "deb", feature = "msi", feature = "rpm"))]
            Self::Truncated => write!(f, "package is truncated"),
            #[cfg(any(feature = "deb", feature = "msi", feature = "rpm"))]
            Self::ChecksumMismatch => write!(f, "checksum mismatch"),
            #[cfg(any(feature = "deb", feature = "msi", feature = "rpm"))]
            Self::InvalidPackage { reason } => write!(f, "invalid package: {reason}"),
            #[cfg(feature = "deb")]
            Self::InvalidControl { reason } => write!(f, "invalid control file: {reason}"),
            #[cfg(any(feature = "deb", feature = "rpm"))]
            Self::InvalidDependency { value } => write!(f, "invalid dependency `{value}`"),
            #[cfg(any(feature = "deb", feature = "rpm"))]
            Self::InvalidEncoding { what } => write!(f, "{what} is not valid UTF-8"),
            #[cfg(any(feature = "deb", feature = "rpm"))]
            Self::TooLarge { what, limit } => {
                write!(f, "{what} is larger than the limit of {limit} bytes")
            }
            #[cfg(feature = "deb")]
            Self::MissingMember { name } => write!(f, "missing package member `{name}`"),
            #[cfg(any(feature = "deb", feature = "rpm"))]
            Self::MissingField { name } => write!(f, "missing field `{name}`"),
            #[cfg(feature = "deb")]
            Self::UnsupportedVersion { version } => {
                write!(f, "unsupported package format version `{version}`")
            }
            #[cfg(feature = "deb")]
            Self::UnsupportedCompression { member } => {
                write!(f, "unsupported compression of package member `{member}`")
            }
            #[cfg(any(feature = "deb", feature = "rpm"))]
            Self::UnsupportedEntry { reason } => write!(f, "unsupported archive entry: {reason}"),
            #[cfg(any(feature = "msi", feature = "rpm"))]
            Self::TooManyFiles => write!(f, "too many files for the package format"),
            #[cfg(feature = "msi")]
            Self::PackageTooLarge => write!(f, "package is too large"),
            #[cfg(feature = "msi")]
            Self::InvalidTableValue { table } => {
                write!(f, "value does not fit its column in table `{table}`")
            }
            #[cfg(feature = "msi")]
            Self::CabinetTooLarge => write!(f, "CAB archive size exceeds 4 GiB limit"),
            #[cfg(feature = "msi")]
            Self::OutsideCabinet => {
                write!(f, "files stored outside of a cabinet are not supported")
            }
            #[cfg(feature = "msi")]
            Self::ExternalCabinet { name } => write!(
                f,
                "cabinet `{name}` is outside of the package, which is not supported"
            ),
            #[cfg(feature = "msi")]
            Self::MissingCabinet { name } => write!(f, "missing cabinet `{name}`"),
            #[cfg(feature = "msi")]
            Self::SplitCabinet => {
                write!(f, "files split between several cabinets are not supported")
            }
            #[cfg(feature = "msi")]
            Self::UnsupportedCabinetCompression { name } => {
                write!(f, "unsupported cabinet compression {name}")
            }
            #[cfg(feature = "msix")]
            Self::FinishingZip => write!(f, "finishing MSIX archive"),
            #[cfg(feature = "msix")]
            Self::ZipTooLarge => write!(f, "MSIX archive exceeds 4 GiB ZIP32 limit"),
            #[cfg(feature = "msi")]
            Self::MetadataTooLarge => write!(f, "package metadata is too large"),
            #[cfg(feature = "msi")]
            Self::ReadingSummary => write!(f, "reading summary information"),
            #[cfg(feature = "msi")]
            Self::ReadingTable { name } => write!(f, "reading table `{name}`"),
            #[cfg(feature = "msi")]
            Self::UnsupportedCodePage { code_page } => {
                write!(f, "text in unsupported code page {code_page}")
            }
            #[cfg(feature = "msix")]
            Self::ReadingManifest => write!(f, "reading AppxManifest.xml"),
            #[cfg(feature = "msix")]
            Self::InvalidManifest { reason } => write!(f, "invalid AppxManifest.xml: {reason}"),
            #[cfg(feature = "msix")]
            Self::UnsupportedBundle => write!(f, "MSIX bundles are not supported"),
            #[cfg(feature = "msix")]
            Self::DirectoryTooLarge => write!(f, "zip central directory is too large"),
            #[cfg(feature = "msix")]
            Self::LargerThanDeclared { path } => {
                write!(f, "file `{path}` is larger than its declared size")
            }
            #[cfg(feature = "msix")]
            Self::SmallerThanDeclared { path } => {
                write!(f, "file `{path}` is smaller than its declared size")
            }
            #[cfg(feature = "rpm")]
            Self::BuildingHeader => write!(f, "building header"),
            #[cfg(feature = "rpm")]
            Self::HeaderTooLarge => write!(f, "header is too large"),
            #[cfg(feature = "rpm")]
            Self::WritingPayload => write!(f, "writing payload"),
            #[cfg(feature = "rpm")]
            Self::InvalidEntrySize { expected, actual } => {
                write!(f, "CPIO entry expected {expected} bytes, got {actual}")
            }
            #[cfg(feature = "rpm")]
            Self::EntryTooLarge => write!(f, "CPIO entry size overflow"),
            #[cfg(feature = "rpm")]
            Self::InvalidControlChar { field, value } => {
                write!(f, "invalid control character in {field}: {value:?}")
            }
            #[cfg(feature = "rpm")]
            Self::InvalidFileMode { mode } => write!(
                f,
                "invalid file mode: expected regular file mode, got 0o{mode:o}"
            ),
            #[cfg(feature = "rpm")]
            Self::TimestampOutOfRange => write!(
                f,
                "timestamp out of range for RPM 32-bit unsigned timestamp"
            ),
            #[cfg(feature = "rpm")]
            Self::UnsupportedPayload { format } => write!(f, "unsupported payload `{format}`"),
        }
    }
}

/// Turns a failure into an [`Error`] with a message, keeping what failed as
/// its source.
pub(crate) trait Context<T>: Sized {
    fn with_context<F>(self, message: F) -> Result<T, Error>
    where
        F: FnOnce() -> Message;

    fn context(self, message: Message) -> Result<T, Error> {
        self.with_context(|| message)
    }
}

impl<T, E> Context<T> for Result<T, E>
where
    Source: From<E>,
{
    fn with_context<F>(self, message: F) -> Result<T, Error>
    where
        F: FnOnce() -> Message,
    {
        self.map_err(|error| Error::with_source(message(), Source::from(error)))
    }
}

impl<T> Context<T> for Option<T> {
    fn with_context<F>(self, message: F) -> Result<T, Error>
    where
        F: FnOnce() -> Message,
    {
        self.ok_or_else(|| Error::from(message()))
    }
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
