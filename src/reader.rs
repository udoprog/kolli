use std::io::{self, Read, Seek};

#[cfg(feature = "deb")]
use crate::deb;
use crate::error::Error;
#[cfg(not(all(feature = "deb", feature = "msi", feature = "msix", feature = "rpm")))]
use crate::error::Message;
use crate::format::Format;
#[cfg(feature = "msi")]
use crate::msi;
#[cfg(feature = "msix")]
use crate::msix;
#[cfg(feature = "rpm")]
use crate::rpm;

/// The memory which decompressing a package may use by default.
///
/// `xz -9` needs 65 MiB, and 128 MiB is the largest window `zstd` itself accepts
/// by default.
pub(crate) const DEFAULT_MEMORY_LIMIT: u64 = 128 * 1024 * 1024;

/// Run an expression on whichever format is inside.
macro_rules! each {
    ($kind:ident, $value:expr, $inner:ident => $expr:expr) => {
        match $value {
            #[cfg(feature = "deb")]
            $kind::Deb($inner) => $expr,
            #[cfg(feature = "msi")]
            $kind::Msi($inner) => $expr,
            #[cfg(feature = "msix")]
            $kind::Msix($inner) => $expr,
            #[cfg(feature = "rpm")]
            $kind::Rpm($inner) => $expr,
        }
    };
}

/// Reader of a package of any format.
///
/// This gives what the formats have in common. Use the reader of the format
/// for anything else, such as modes and dependencies, with
/// [`Format::detect`] to tell which one it is.
///
/// Files of an msi which are in cabinets outside of the package are listed, but
/// reading them is an error. The reader in [`msi`][crate::msi] can be given such
/// cabinets.
///
/// MSIX bundles are not opened, since which of the packages in one to use is up
/// to the caller. The [`msix`][crate::msix] module has a reader for them.
///
/// # Examples
///
/// ```
/// # #[cfg(feature = "rpm")] {
/// use std::io::{Cursor, Read};
///
/// use kolli::{Format, Reader, rpm};
///
/// let mut builder = rpm::Builder::new("hello", "x86_64");
/// builder.version("1.2.3");
/// builder.insert_file("etc/hello.conf").contents(b"hi".to_vec());
///
/// let mut package = Vec::new();
/// builder.write_to(&mut package)?;
///
/// let mut reader = Reader::new(Cursor::new(package))?;
/// assert_eq!(reader.format(), Format::Rpm);
/// assert_eq!(reader.name(), "hello");
///
/// let mut files = reader.files()?;
///
/// while let Some(mut file) = files.next_file()? {
///     if file.path() == "etc/hello.conf" {
///         let mut contents = String::new();
///         file.read_to_string(&mut contents)?;
///         assert_eq!(contents, "hi");
///     }
/// }
/// # }
/// # Ok::<_, Box<dyn std::error::Error>>(())
/// ```
pub struct Reader<R>
where
    R: Read,
{
    inner: ReaderInner<R>,
}

enum ReaderInner<R>
where
    R: Read,
{
    #[cfg(feature = "deb")]
    Deb(deb::Reader<R>),
    #[cfg(feature = "msi")]
    Msi(msi::Reader<R>),
    #[cfg(feature = "msix")]
    Msix(msix::Reader<R>),
    #[cfg(feature = "rpm")]
    Rpm(rpm::Reader<R>),
}

impl<R> Reader<R>
where
    R: Read + Seek,
{
    /// Detect the format of a package, open it and read its metadata.
    ///
    /// It's an error if the format is not known, or if the feature for it is
    /// not enabled.
    pub fn new(input: R) -> Result<Self, Error> {
        Self::with_memory_limit(input, DEFAULT_MEMORY_LIMIT)
    }

    /// Open a package like [`new`][Self::new], with a limit on the memory used
    /// to decompress it.
    ///
    /// The limit is in bytes, where [`new`][Self::new] uses 128 MiB. Packages
    /// which need more give an error, either here or when reading the files.
    /// Some large packages are compressed in a way which needs 257 MiB.
    ///
    /// For xz this is all the memory used by the decoder, and for zstd the size
    /// of the window. Nothing else is limited by it, so it makes no difference
    /// to an msi or msix.
    #[cfg_attr(not(any(feature = "deb", feature = "rpm")), allow(unused_variables))]
    pub fn with_memory_limit(mut input: R, memory_limit: u64) -> Result<Self, Error> {
        let inner = match Format::detect(&mut input)? {
            #[cfg(feature = "deb")]
            Format::Deb => ReaderInner::Deb(deb::Reader::with_memory_limit(input, memory_limit)?),
            #[cfg(feature = "msi")]
            Format::Msi => ReaderInner::Msi(msi::Reader::new(input)?),
            #[cfg(feature = "msix")]
            Format::Msix => ReaderInner::Msix(msix::Reader::new(input)?),
            #[cfg(feature = "rpm")]
            Format::Rpm => ReaderInner::Rpm(rpm::Reader::with_memory_limit(input, memory_limit)?),
            #[cfg(not(feature = "deb"))]
            Format::Deb => return Err(Message::DisabledFormat { feature: "deb" }.into()),
            #[cfg(not(feature = "msi"))]
            Format::Msi => return Err(Message::DisabledFormat { feature: "msi" }.into()),
            #[cfg(not(feature = "msix"))]
            Format::Msix => return Err(Message::DisabledFormat { feature: "msix" }.into()),
            #[cfg(not(feature = "rpm"))]
            Format::Rpm => return Err(Message::DisabledFormat { feature: "rpm" }.into()),
        };

        Ok(Self { inner })
    }

    /// The format of the package.
    pub fn format(&self) -> Format {
        match &self.inner {
            #[cfg(feature = "deb")]
            ReaderInner::Deb(..) => Format::Deb,
            #[cfg(feature = "msi")]
            ReaderInner::Msi(..) => Format::Msi,
            #[cfg(feature = "msix")]
            ReaderInner::Msix(..) => Format::Msix,
            #[cfg(feature = "rpm")]
            ReaderInner::Rpm(..) => Format::Rpm,
        }
    }

    /// The name of the package.
    pub fn name(&self) -> &str {
        each!(ReaderInner, &self.inner, reader => reader.name())
    }

    /// The version of the package, if it has one.
    ///
    /// What this holds depends on the format. For a deb it includes any epoch
    /// and revision, as in `1:1.2.3-1`. For an rpm it's without the epoch and
    /// release.
    pub fn version(&self) -> Option<&str> {
        match &self.inner {
            #[cfg(feature = "deb")]
            ReaderInner::Deb(reader) => reader.version(),
            #[cfg(feature = "msi")]
            ReaderInner::Msi(reader) => Some(reader.version()),
            #[cfg(feature = "msix")]
            ReaderInner::Msix(reader) => Some(reader.version()),
            #[cfg(feature = "rpm")]
            ReaderInner::Rpm(reader) => Some(reader.version()),
        }
    }

    /// The architecture as stored.
    ///
    /// Each format has its own names, such as `amd64` in a deb, `x86_64` in an
    /// rpm and `x64` in an msi or msix.
    pub fn architecture(&self) -> &str {
        each!(ReaderInner, &self.inner, reader => reader.architecture())
    }

    /// The description of the package as stored, if it has one.
    pub fn description(&self) -> Option<&str> {
        each!(ReaderInner, &self.inner, reader => reader.description())
    }

    /// Read the files which the package installs.
    ///
    /// Files which only describe the package are left out, such as the manifest
    /// of an msix, and so are those an rpm lists without installing them
    /// (`%ghost`).
    ///
    /// Only call this once. Calling it again continues after the last file read
    /// for a deb or rpm, and starts over for an msi or msix.
    pub fn files(&mut self) -> Result<Files<'_, R>, Error> {
        let inner = match &mut self.inner {
            #[cfg(feature = "deb")]
            ReaderInner::Deb(reader) => FilesInner::Deb(reader.files()?),
            #[cfg(feature = "msi")]
            ReaderInner::Msi(reader) => FilesInner::Msi(Box::new(reader.files()?)),
            #[cfg(feature = "msix")]
            ReaderInner::Msix(reader) => FilesInner::Msix(reader.files()?),
            #[cfg(feature = "rpm")]
            ReaderInner::Rpm(reader) => FilesInner::Rpm(reader.files()?),
        };

        Ok(Files { inner })
    }
}

/// The files of a package, see [`Reader::files`].
pub struct Files<'a, R>
where
    R: Read,
{
    inner: FilesInner<'a, R>,
}

enum FilesInner<'a, R>
where
    R: Read,
{
    #[cfg(feature = "deb")]
    Deb(deb::Files<'a, R>),
    #[cfg(feature = "msi")]
    Msi(Box<msi::Files<'a, R>>),
    #[cfg(feature = "msix")]
    Msix(msix::Files<'a, R>),
    #[cfg(feature = "rpm")]
    Rpm(rpm::Files<'a, R>),
}

impl<R> Files<'_, R>
where
    R: Read + Seek,
{
    /// Advance to the next file, or give `None` after the last one.
    ///
    /// The contents of the current file do not have to be read first.
    pub fn next_file(&mut self) -> Result<Option<File<'_, R>>, Error> {
        let inner = match &mut self.inner {
            #[cfg(feature = "deb")]
            FilesInner::Deb(files) => files.next_file()?.map(FileInner::Deb),
            #[cfg(feature = "msi")]
            FilesInner::Msi(files) => files.next_file()?.map(FileInner::Msi),
            #[cfg(feature = "msix")]
            FilesInner::Msix(files) => files.next_payload()?.map(FileInner::Msix),
            #[cfg(feature = "rpm")]
            FilesInner::Rpm(files) => files.next_installed()?.map(FileInner::Rpm),
        };

        Ok(inner.map(|inner| File { inner }))
    }
}

/// A file in a package, whose contents are read through [`Read`].
///
/// The [`io::Error`] for a malformed package is of the kind
/// [`InvalidData`][io::ErrorKind::InvalidData] or
/// [`UnexpectedEof`][io::ErrorKind::UnexpectedEof], and for contents stored in a
/// way which is not supported [`Unsupported`][io::ErrorKind::Unsupported]. All
/// of these wrap an [`Error`].
pub struct File<'a, R>
where
    R: Read,
{
    inner: FileInner<'a, R>,
}

enum FileInner<'a, R>
where
    R: Read,
{
    #[cfg(feature = "deb")]
    Deb(deb::File<'a, R>),
    #[cfg(feature = "msi")]
    Msi(msi::File<'a, R>),
    #[cfg(feature = "msix")]
    Msix(msix::File<'a, R>),
    #[cfg(feature = "rpm")]
    Rpm(rpm::File<'a, R>),
}

impl<R> File<'_, R>
where
    R: Read + Seek,
{
    /// The path of the file, without any leading `./` or `/`.
    ///
    /// For an msi this is under the target directory. Directories in a deb
    /// usually end with a `/`, and the root directory has an empty path.
    ///
    /// Paths are untrusted and may contain `..`.
    pub fn path(&self) -> &str {
        each!(FileInner, &self.inner, file => file.path())
    }

    /// The kind of the file, which is always [`FileKind::File`] for an msi or
    /// msix.
    pub fn kind(&self) -> FileKind<'_> {
        match &self.inner {
            #[cfg(feature = "deb")]
            FileInner::Deb(file) => match file.kind() {
                deb::FileKind::File => FileKind::File,
                deb::FileKind::Directory => FileKind::Directory,
                deb::FileKind::Symlink { target } => FileKind::Symlink { target },
                deb::FileKind::HardLink { target } => FileKind::HardLink { target },
                deb::FileKind::CharDevice | deb::FileKind::BlockDevice | deb::FileKind::Fifo => {
                    FileKind::Special
                }
            },
            #[cfg(feature = "msi")]
            FileInner::Msi(..) => FileKind::File,
            #[cfg(feature = "msix")]
            FileInner::Msix(..) => FileKind::File,
            #[cfg(feature = "rpm")]
            FileInner::Rpm(file) => match file.kind() {
                rpm::FileKind::File => FileKind::File,
                rpm::FileKind::Directory => FileKind::Directory,
                rpm::FileKind::Symlink { target } => FileKind::Symlink { target },
                rpm::FileKind::HardLink { target } => FileKind::HardLink { target },
                rpm::FileKind::CharDevice
                | rpm::FileKind::BlockDevice
                | rpm::FileKind::Fifo
                | rpm::FileKind::Socket => FileKind::Special,
            },
        }
    }

    /// The size of the contents in bytes.
    ///
    /// Only a [regular file][FileKind::File] has contents. This is zero for
    /// anything else, and nothing is read from it.
    pub fn size(&self) -> u64 {
        match self.kind() {
            FileKind::File => each!(FileInner, &self.inner, file => file.size()),
            _ => 0,
        }
    }
}

impl<R> Read for File<'_, R>
where
    R: Read + Seek,
{
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self.kind() {
            FileKind::File => each!(FileInner, &mut self.inner, file => file.read(buf)),
            _ => Ok(0),
        }
    }
}

/// The kind of a [`File`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum FileKind<'a> {
    /// A regular file.
    File,
    /// A directory.
    Directory,
    /// A symbolic link.
    Symlink {
        /// What the link points to, as stored.
        ///
        /// This is untrusted, and may be absolute or contain `..`.
        target: &'a str,
    },
    /// Another name for a file in the package, which has the contents.
    ///
    /// The other file comes earlier in a deb, and later in an rpm.
    HardLink {
        /// The [path][File::path] of the other file.
        ///
        /// This is untrusted, and may contain `..`.
        target: &'a str,
    },
    /// A device, named pipe or socket.
    Special,
}

#[cfg(test)]
mod tests {
    use std::io::{Cursor, Read};

    use super::Reader;
    #[cfg(any(feature = "deb", feature = "msi", feature = "rpm"))]
    use crate::Format;
    use crate::error::{Error, Message};

    /// The path, kind, size and contents of a file.
    type Entry = (String, String, u64, Vec<u8>);

    fn open(data: &[u8]) -> Result<Reader<Cursor<&[u8]>>, Error> {
        Reader::new(Cursor::new(data))
    }

    fn entries(reader: &mut Reader<Cursor<&[u8]>>) -> Vec<Entry> {
        let mut files = reader.files().unwrap();
        let mut out = Vec::new();

        while let Some(mut file) = files.next_file().unwrap() {
            let mut contents = Vec::new();
            file.read_to_end(&mut contents).unwrap();
            out.push((
                file.path().to_owned(),
                format!("{:?}", file.kind()),
                file.size(),
                contents,
            ));
        }

        assert!(files.next_file().unwrap().is_none());
        out
    }

    fn entry(path: &str, kind: &str, contents: &[u8]) -> Entry {
        let size = contents.len() as u64;
        (path.to_owned(), kind.to_owned(), size, contents.to_vec())
    }

    #[cfg(feature = "deb")]
    #[test]
    fn reads_a_deb() {
        use crate::deb::{Architecture, Builder};

        let mut builder = Builder::new("hello", Architecture::Amd64);
        builder.version("1:1.2.3-1").description("Says hello");
        builder.insert_file("hello").contents(b"hi".to_vec());

        let mut data = Vec::new();
        builder.write_to(&mut data).unwrap();

        let mut reader = open(&data).unwrap();
        assert_eq!(reader.format(), Format::Deb);
        assert_eq!(reader.name(), "hello");
        assert_eq!(reader.version(), Some("1:1.2.3-1"));
        assert_eq!(reader.architecture(), "amd64");
        assert_eq!(reader.description(), Some("Says hello"));

        let entries = entries(&mut reader);
        assert!(entries.contains(&entry("hello", "File", b"hi")));
    }

    #[cfg(feature = "deb")]
    #[test]
    fn reads_every_kind_in_a_deb() {
        use tar::EntryType;

        let mut builder = tar::Builder::new(Vec::new());

        for (path, kind, link, contents) in [
            ("./d/", EntryType::Directory, "", &b""[..]),
            ("./d/a", EntryType::Regular, "", b"abc"),
            ("./d/b", EntryType::Symlink, "../a", b""),
            ("./d/c", EntryType::Link, "./d/a", b""),
            ("./d/d", EntryType::Char, "", b""),
            ("./d/e", EntryType::Block, "", b""),
            ("./d/f", EntryType::Fifo, "", b""),
            ("./d/g", EntryType::Regular, "", b""),
        ] {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(kind);
            header.set_path(path).unwrap();
            if !link.is_empty() {
                header.set_link_name(link).unwrap();
            }
            header.set_size(contents.len() as u64);
            header.set_mode(0o644);
            header.set_mtime(0);
            header.set_uid(0);
            header.set_gid(0);
            header.set_cksum();
            builder.append(&header, contents).unwrap();
        }

        let data = crate::deb::test_package(&builder.into_inner().unwrap(), ".xz");

        assert_eq!(
            entries(&mut open(&data).unwrap()),
            [
                entry("d/", "Directory", b""),
                entry("d/a", "File", b"abc"),
                entry("d/b", r#"Symlink { target: "../a" }"#, b""),
                entry("d/c", r#"HardLink { target: "d/a" }"#, b""),
                entry("d/d", "Special", b""),
                entry("d/e", "Special", b""),
                entry("d/f", "Special", b""),
                entry("d/g", "File", b""),
            ]
        );
    }

    #[cfg(feature = "rpm")]
    #[test]
    fn reads_an_rpm() {
        use crate::rpm::Builder;

        let mut builder = Builder::new("hello", "x86_64");
        builder
            .version("1.2.3")
            .release("4")
            .description("Says hello");
        builder.insert_file("usr/hello").contents(b"hi".to_vec());

        let mut data = Vec::new();
        builder.write_to(&mut data).unwrap();

        let mut reader = open(&data).unwrap();
        assert_eq!(reader.format(), Format::Rpm);
        assert_eq!(reader.name(), "hello");
        assert_eq!(reader.version(), Some("1.2.3"));
        assert_eq!(reader.architecture(), "x86_64");
        assert_eq!(reader.description(), Some("Says hello"));
        assert!(entries(&mut reader).contains(&entry("usr/hello", "File", b"hi")));
    }

    /// The target of the symbolic link is stored as its contents, and the
    /// package also lists a ghost file.
    #[cfg(feature = "rpm")]
    #[test]
    fn reads_links_and_directories_in_an_rpm() {
        for stripped in [false, true] {
            let data = crate::rpm::test_sample("gzip", stripped);

            assert_eq!(
                entries(&mut open(&data).unwrap()),
                [
                    entry("d", "Directory", b""),
                    entry("d/a", "File", b"abc"),
                    entry("d/b", r#"Symlink { target: "a" }"#, b""),
                    entry("d/h1", r#"HardLink { target: "d/h2" }"#, b""),
                    entry("d/h2", "File", b"links"),
                ]
            );
        }
    }

    #[cfg(any(feature = "deb", feature = "rpm"))]
    #[test]
    fn memory_limit_is_passed_on() {
        let packages = [
            #[cfg(feature = "deb")]
            crate::deb::test_package(&[0; 1024], ".xz"),
            #[cfg(feature = "rpm")]
            crate::rpm::test_sample("xz", false),
        ];

        let is_read = |data: &[u8], memory_limit| {
            Reader::with_memory_limit(Cursor::new(data), memory_limit)
                .and_then(|mut reader| reader.files()?.next_file().map(drop))
                .is_ok()
        };

        for data in packages {
            assert!(is_read(&data, 16 << 20));
            assert!(!is_read(&data, 1 << 20));
        }
    }

    #[cfg(feature = "msi")]
    #[test]
    fn reads_an_msi() {
        use crate::msi::{Architecture, Builder};

        let mut builder = Builder::new("hello", Architecture::X64);
        builder.version("1.2.3").description("Says hello");
        builder
            .insert_file("bin/hello.exe")
            .contents(b"MZ".to_vec());

        let mut data = Vec::new();
        builder.write_to(&mut data).unwrap();

        let mut reader = open(&data).unwrap();
        assert_eq!(reader.format(), Format::Msi);
        assert_eq!(reader.name(), "hello");
        assert_eq!(reader.version(), Some("1.2.3"));
        assert_eq!(reader.architecture(), "x64");
        assert_eq!(reader.description(), Some("Says hello"));
        assert_eq!(
            entries(&mut reader),
            [entry("hello/bin/hello.exe", "File", b"MZ")]
        );
    }

    #[cfg(feature = "msix")]
    #[test]
    fn reads_an_msix() {
        use crate::msix::{Architecture, Builder};

        let mut builder = Builder::new("hello", Architecture::X64);
        builder.version("1.2.3").description("Says hello");
        builder.insert_file("a b.txt").contents(b"hi".to_vec());

        let mut data = Vec::new();
        builder.write_to(&mut data).unwrap();

        let mut reader = open(&data).unwrap();
        assert_eq!(reader.format(), crate::Format::Msix);
        assert_eq!(reader.name(), "hello");
        assert_eq!(reader.version(), Some("1.2.3.0"));
        assert_eq!(reader.architecture(), "x64");
        assert_eq!(reader.description(), Some("Says hello"));

        let mut entries = entries(&mut reader);
        entries.retain(|(path, ..)| !path.starts_with("Assets/"));
        assert_eq!(entries, [entry("a b.txt", "File", b"hi")]);
    }

    #[cfg(feature = "msix")]
    #[test]
    fn leaves_out_what_describes_an_msix() {
        let data = include_bytes!("../tests/data/msix/language-en.appx");
        let entries = entries(&mut open(data).unwrap());
        let paths = entries.iter().map(|e| e.0.as_str()).collect::<Vec<_>>();
        assert_eq!(paths, ["resources.pri"]);
    }

    #[cfg(feature = "msix")]
    #[test]
    fn other_zip_archives_are_an_error() {
        let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
        zip.start_file("a", zip::write::SimpleFileOptions::default())
            .unwrap();
        let data = zip.finish().unwrap().into_inner();

        let error = open(&data).err().unwrap();
        assert_eq!(
            error.to_string(),
            "invalid AppxManifest.xml: missing from the package"
        );
    }

    #[test]
    fn unknown_input_is_an_error() {
        for data in [&b""[..], b"PK", b"not a package"] {
            let error = open(data).err().unwrap();
            assert!(matches!(error.message(), Message::UnknownFormat));
        }
    }

    #[cfg(not(feature = "rpm"))]
    #[test]
    fn disabled_format_is_an_error() {
        let error = open(b"\xed\xab\xee\xdb").err().unwrap();
        assert!(matches!(
            error.message(),
            Message::DisabledFormat { feature: "rpm" }
        ));
    }
}
