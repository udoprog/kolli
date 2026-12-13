use std::io::{self, Cursor, Read};

use super::constants::*;
use super::dependency::{Dependency, DependencyTags};
use super::files::{FileList, FileType};
use super::payload::{Payload, info};
use super::tags::{Span, Tags, invalid, skip_signature};
use crate::decompress::{Compression, Decoder};
use crate::error::{Context, Error, Message};
use crate::path::relative;
use crate::reader::DEFAULT_MEMORY_LIMIT;

const REQUIRES: DependencyTags = DependencyTags {
    names: RPMTAG_REQUIRENAME,
    versions: RPMTAG_REQUIREVERSION,
    flags: RPMTAG_REQUIREFLAGS,
};

const PROVIDES: DependencyTags = DependencyTags {
    names: RPMTAG_PROVIDENAME,
    versions: RPMTAG_PROVIDEVERSION,
    flags: RPMTAG_PROVIDEFLAGS,
};

const CONFLICTS: DependencyTags = DependencyTags {
    names: RPMTAG_CONFLICTNAME,
    versions: RPMTAG_CONFLICTVERSION,
    flags: RPMTAG_CONFLICTFLAGS,
};

const OBSOLETES: DependencyTags = DependencyTags {
    names: RPMTAG_OBSOLETENAME,
    versions: RPMTAG_OBSOLETEVERSION,
    flags: RPMTAG_OBSOLETEFLAGS,
};

/// Reader of an RPM package.
///
/// The input is read once from start to end. Payloads using no compression,
/// gzip, xz and zstd are supported.
///
/// Signatures and digests are not verified, so nothing says that a package is
/// authentic or intact.
///
/// # Examples
///
/// ```
/// use std::io::Read;
///
/// use kolli::rpm::{Builder, Reader};
///
/// let mut builder = Builder::new("hello", "x86_64");
/// builder.version("1.2.3");
/// builder.insert_file("etc/hello.conf").contents(b"hi".to_vec());
///
/// let mut package = Vec::new();
/// builder.write_to(&mut package)?;
///
/// let mut reader = Reader::new(&package[..])?;
/// assert_eq!(reader.name(), "hello");
/// assert_eq!(reader.version(), "1.2.3");
/// assert_eq!(reader.release(), "1");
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
/// # Ok::<_, Box<dyn std::error::Error>>(())
/// ```
pub struct Reader<R>
where
    R: Read,
{
    tags: Tags,
    epoch: Option<u32>,
    /// The input after the header, until the files are asked for.
    input: Option<R>,
    data: Option<Data<R>>,
    memory_limit: u64,
}

struct Data<R>
where
    R: Read,
{
    files: FileList,
    payload: Payload<Input<R>>,
}

/// What was read of the payload to detect its compression is put back.
type Input<R> = Decoder<io::Chain<Cursor<Vec<u8>>, R>>;

impl<R> Reader<R>
where
    R: Read,
{
    /// Open a package and read its metadata.
    pub fn new(input: R) -> Result<Self, Error> {
        Self::with_memory_limit(input, DEFAULT_MEMORY_LIMIT)
    }

    /// Open a package with a limit on the memory used to decompress it.
    ///
    /// The limit is in bytes, where [`new`][Self::new] uses 128 MiB. Packages
    /// which need more give an error when reading the files. Some large packages
    /// are compressed in a way which needs 257 MiB.
    ///
    /// For xz this is all the memory used by the decoder, and for zstd the size
    /// of the window. Nothing else is limited by it.
    pub fn with_memory_limit(mut input: R, memory_limit: u64) -> Result<Self, Error> {
        let mut magic = [0; 4];
        input
            .read_exact(&mut magic)
            .context(Message::ReadingPackage)?;

        if magic != RPM_MAGIC {
            return Err(invalid("not an RPM package"));
        }

        // Everything else in the lead is obsolete.
        input
            .read_exact(&mut [0; 92])
            .context(Message::ReadingPackage)?;

        skip_signature(&mut input)?;
        let tags = Tags::read(&mut input)?;

        for (tag, name) in [
            (RPMTAG_NAME, "NAME"),
            (RPMTAG_VERSION, "VERSION"),
            (RPMTAG_RELEASE, "RELEASE"),
            (RPMTAG_ARCH, "ARCH"),
        ] {
            if tags.string(tag, "header")?.is_none_or(str::is_empty) {
                return Err(Message::MissingField { name }.into());
            }
        }

        // Checked here so that the getters can't fail.
        tags.string(RPMTAG_SUMMARY, "summary")?;
        tags.string(RPMTAG_DESCRIPTION, "description")?;
        tags.string(RPMTAG_LICENSE, "license")?;

        for dependencies in [REQUIRES, PROVIDES, CONFLICTS, OBSOLETES] {
            dependencies.check(&tags)?;
        }

        let epoch = tags
            .numbers(RPMTAG_EPOCH)?
            .and_then(|epoch| epoch.get(0))
            .map(u32::try_from)
            .transpose()
            .context(Message::InvalidPackage {
                reason: "epoch is out of range",
            })?;

        Ok(Self {
            tags,
            epoch,
            input: Some(input),
            data: None,
            memory_limit,
        })
    }

    fn string(&self, tag: u32) -> Option<&str> {
        self.tags
            .string(tag, "header")
            .ok()
            .flatten()
            .filter(|s| !s.is_empty())
    }

    /// The name of the package.
    pub fn name(&self) -> &str {
        self.string(RPMTAG_NAME).unwrap_or_default()
    }

    /// The epoch of the package, if it has one.
    ///
    /// A missing epoch is the same as one of zero when comparing versions.
    pub fn epoch(&self) -> Option<u32> {
        self.epoch
    }

    /// The version of the package, without the epoch and release.
    pub fn version(&self) -> &str {
        self.string(RPMTAG_VERSION).unwrap_or_default()
    }

    /// The release of the package, such as `1.fc43`.
    pub fn release(&self) -> &str {
        self.string(RPMTAG_RELEASE).unwrap_or_default()
    }

    /// The architecture as stored, such as `x86_64` or `noarch`.
    ///
    /// A source package has the architecture it was made on.
    pub fn architecture(&self) -> &str {
        self.string(RPMTAG_ARCH).unwrap_or_default()
    }

    /// The untranslated summary of the package, if it has one.
    pub fn summary(&self) -> Option<&str> {
        self.string(RPMTAG_SUMMARY)
    }

    /// The untranslated description of the package, if it has one.
    pub fn description(&self) -> Option<&str> {
        self.string(RPMTAG_DESCRIPTION)
    }

    /// The license of the package, if it has one.
    pub fn license(&self) -> Option<&str> {
        self.string(RPMTAG_LICENSE)
    }

    /// What the package requires.
    ///
    /// This includes the features needed of `rpm` itself, which have the flag
    /// [`RPMLIB`][DependencyFlags::RPMLIB].
    pub fn requires(&self) -> impl Iterator<Item = Dependency<'_>> {
        REQUIRES.iter(&self.tags)
    }

    /// What the package provides, which usually includes its own name.
    pub fn provides(&self) -> impl Iterator<Item = Dependency<'_>> {
        PROVIDES.iter(&self.tags)
    }

    /// What the package can't be installed together with.
    pub fn conflicts(&self) -> impl Iterator<Item = Dependency<'_>> {
        CONFLICTS.iter(&self.tags)
    }

    /// What the package replaces.
    pub fn obsoletes(&self) -> impl Iterator<Item = Dependency<'_>> {
        OBSOLETES.iter(&self.tags)
    }

    /// Read the files of the package.
    ///
    /// Each file is only read once, so calling this again continues after the
    /// last file read.
    pub fn files(&mut self) -> Result<Files<'_, R>, Error> {
        if let Some(input) = self.input.take() {
            let files = FileList::new(&self.tags)?;
            let input = open_payload(&self.tags, input, self.memory_limit)?;
            let payload = Payload::new(input, &files);
            self.data = Some(Data { files, payload });
        }

        match &mut self.data {
            Some(data) => Ok(Files {
                tags: &self.tags,
                data,
            }),
            None => Err(invalid("files could not be opened")),
        }
    }
}

fn open_payload<R>(tags: &Tags, mut input: R, memory_limit: u64) -> Result<Input<R>, Error>
where
    R: Read,
{
    let unsupported = |format: &str| Message::UnsupportedPayload {
        format: format.to_owned(),
    };

    if let Some(format) = tags.string(RPMTAG_PAYLOADFORMAT, "payload format")?
        && format != "cpio"
    {
        return Err(unsupported(format).into());
    }

    let mut start = Vec::new();

    let compression = match tags.string(RPMTAG_PAYLOADCOMPRESSOR, "payload compressor")? {
        Some("gzip") => Compression::Gzip,
        Some("xz") => Compression::Xz,
        Some("zstd") => Compression::Zstd,
        Some(format) => return Err(unsupported(format).into()),
        // This is either no compression, or gzip in packages from before there
        // were others.
        None => {
            (&mut input)
                .take(2)
                .read_to_end(&mut start)
                .context(Message::ReadingPackage)?;

            match start[..] {
                [0x1f, 0x8b] => Compression::Gzip,
                _ => Compression::None,
            }
        }
    };

    Decoder::new(Cursor::new(start).chain(input), compression, memory_limit)
}

/// The files of a package, see [`Reader::files`].
pub struct Files<'a, R>
where
    R: Read,
{
    tags: &'a Tags,
    data: &'a mut Data<R>,
}

impl<R> Files<'_, R>
where
    R: Read,
{
    /// Advance to the next file, skipping what is left of the current one.
    ///
    /// Files which are only listed in the package, such as those marked as
    /// `%ghost`, come after all others.
    ///
    /// Gives `None` after the last file, and after an error.
    pub fn next_file(&mut self) -> Result<Option<File<'_, R>>, Error> {
        self.next_where(|_| true)
    }

    /// Like [`Files::next_file`], but without files which are only listed.
    pub(crate) fn next_installed(&mut self) -> Result<Option<File<'_, R>>, Error> {
        self.next_where(|flags| !flags.contains(FileFlags::GHOST))
    }

    fn next_where(
        &mut self,
        filter: impl Fn(FileFlags) -> bool,
    ) -> Result<Option<File<'_, R>>, Error> {
        let Data { files, payload } = &mut *self.data;

        let (entry, info) = loop {
            let Some(entry) = payload.next_entry(self.tags, files)? else {
                return Ok(None);
            };

            let info = info(files, entry.index)?;

            if filter(info.flags) {
                break (entry, info);
            }
        };

        let (entry_type, link) = match (entry.link, info.file_type) {
            (Some(link), _) => (EntryType::HardLink, files.path(self.tags, link)),
            (None, FileType::Symlink) => (
                EntryType::Other(info.file_type),
                self.tags.text(info.link).to_owned(),
            ),
            (None, file_type) => (EntryType::Other(file_type), String::new()),
        };

        Ok(Some(File {
            path: files.path(self.tags, entry.index),
            entry_type,
            link,
            mode: info.mode,
            mtime: info.mtime,
            size: entry.size,
            flags: info.flags,
            user: info.user,
            group: info.group,
            tags: self.tags,
            payload,
        }))
    }
}

enum EntryType {
    HardLink,
    Other(FileType),
}

/// A file in a package.
///
/// The contents are read through the [`Read`] implementation. The
/// [`io::Error`] for a malformed package is of the kind
/// [`InvalidData`][io::ErrorKind::InvalidData] or
/// [`UnexpectedEof`][io::ErrorKind::UnexpectedEof], and wraps an [`Error`].
pub struct File<'a, R>
where
    R: Read,
{
    path: String,
    entry_type: EntryType,
    link: String,
    mode: u16,
    mtime: u32,
    size: u64,
    flags: FileFlags,
    user: Span,
    group: Span,
    tags: &'a Tags,
    payload: &'a mut Payload<Input<R>>,
}

impl<R> File<'_, R>
where
    R: Read,
{
    /// The path as stored, without any leading `./` or `/`.
    ///
    /// The root directory has an empty path.
    ///
    /// Paths are untrusted and may contain `..`.
    pub fn path(&self) -> &str {
        relative(&self.path)
    }

    /// The kind of the file.
    pub fn kind(&self) -> FileKind<'_> {
        match self.entry_type {
            EntryType::HardLink => FileKind::HardLink {
                target: relative(&self.link),
            },
            EntryType::Other(file_type) => match file_type {
                FileType::File => FileKind::File,
                FileType::Directory => FileKind::Directory,
                FileType::Symlink => FileKind::Symlink { target: &self.link },
                FileType::CharDevice => FileKind::CharDevice,
                FileType::BlockDevice => FileKind::BlockDevice,
                FileType::Fifo => FileKind::Fifo,
                FileType::Socket => FileKind::Socket,
            },
        }
    }

    /// The mode as stored, which has both the type and the permission bits.
    pub fn mode(&self) -> u32 {
        u32::from(self.mode)
    }

    /// The modification time in seconds since the UNIX epoch.
    pub fn mtime(&self) -> u64 {
        u64::from(self.mtime)
    }

    /// The size of the contents in bytes.
    ///
    /// This is zero for a file whose contents are not here, which is the case
    /// for a [hard link][FileKind::HardLink] and one marked as `%ghost`.
    pub fn size(&self) -> u64 {
        self.size
    }

    /// The flags of the file, such as whether it's a configuration file.
    pub fn flags(&self) -> FileFlags {
        self.flags
    }

    /// The name of the owning user, if stored.
    pub fn user(&self) -> Option<&str> {
        Some(self.tags.text(self.user)).filter(|s| !s.is_empty())
    }

    /// The name of the owning group, if stored.
    pub fn group(&self) -> Option<&str> {
        Some(self.tags.text(self.group)).filter(|s| !s.is_empty())
    }
}

impl<R> Read for File<'_, R>
where
    R: Read,
{
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.payload.read(buf)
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
    /// Another name for a file later in the package, which has the contents.
    HardLink {
        /// The [path][File::path] of the other file.
        ///
        /// This is untrusted, and may contain `..`.
        target: &'a str,
    },
    /// A character device.
    CharDevice,
    /// A block device.
    BlockDevice,
    /// A named pipe.
    Fifo,
    /// A socket.
    Socket,
}

#[cfg(test)]
pub(super) mod tests {
    use std::error::Error as _;
    use std::io::{ErrorKind, Read, Write};
    use std::time::{Duration, SystemTime};

    use super::super::cpio::{EntryBuilder, write_stripped_cpio, write_trailer};
    use super::super::header::{Header, IndexData, IndexEntry, Lead};
    use super::*;
    use crate::decompress::tests::{LARGE_MEMORY_LIMIT, large_xz, large_zstd};
    use crate::rpm::{Builder, Relation};

    const COMPRESSORS: [&str; 4] = ["", "gzip", "xz", "zstd"];

    #[derive(Debug, Clone, PartialEq)]
    struct ReadFile {
        path: String,
        kind: String,
        mode: u32,
        mtime: u64,
        flags: FileFlags,
        owner: (Option<String>, Option<String>),
        contents: Vec<u8>,
    }

    fn read_files(input: impl Read) -> Result<Vec<ReadFile>, Error> {
        read_all(Reader::new(input)?)
    }

    fn read_all(mut reader: Reader<impl Read>) -> Result<Vec<ReadFile>, Error> {
        let mut files = reader.files()?;
        let mut out = Vec::new();

        while let Some(mut file) = files.next_file()? {
            let mut contents = Vec::new();
            file.read_to_end(&mut contents)
                .context(Message::ReadingEntry)?;
            assert_eq!(file.size(), contents.len() as u64);

            out.push(ReadFile {
                path: file.path().to_owned(),
                kind: format!("{:?}", file.kind()),
                mode: file.mode(),
                mtime: file.mtime(),
                flags: file.flags(),
                owner: (
                    file.user().map(str::to_owned),
                    file.group().map(str::to_owned),
                ),
                contents,
            });
        }

        assert!(files.next_file()?.is_none());
        Ok(out)
    }

    fn compress(data: &[u8], compressor: &str) -> Vec<u8> {
        match compressor {
            "gzip" => {
                let mut e = flate2::write::GzEncoder::new(Vec::new(), Default::default());
                e.write_all(data).unwrap();
                e.finish().unwrap()
            }
            "xz" => {
                let mut e = liblzma::write::XzEncoder::new(Vec::new(), 6);
                e.write_all(data).unwrap();
                e.finish().unwrap()
            }
            "zstd" => {
                ruzstd::encoding::compress_to_vec(data, ruzstd::encoding::CompressionLevel::Fastest)
            }
            _ => data.to_vec(),
        }
    }

    fn string(value: &str) -> IndexData {
        IndexData::StringTag(value.to_owned())
    }

    fn strings(values: &[&str]) -> IndexData {
        IndexData::StringArray(values.iter().map(|s| (*s).to_owned()).collect())
    }

    /// Put together a package from the tags of its header and its payload.
    fn package(tags: &[(u32, IndexData)], payload: &[u8]) -> Vec<u8> {
        let mut entries = vec![
            IndexEntry::new(RPMTAG_NAME, string("hello")),
            IndexEntry::new(RPMTAG_VERSION, string("1.0")),
            IndexEntry::new(RPMTAG_RELEASE, string("1")),
            IndexEntry::new(RPMTAG_ARCH, string("noarch")),
        ];
        entries.retain(|e| tags.iter().all(|(tag, _)| *tag != e.tag));
        entries.extend(
            tags.iter()
                .map(|(tag, data)| IndexEntry::new(*tag, data.clone())),
        );

        let mut out = Vec::new();
        Lead::new("hello").write(&mut out).unwrap();
        Header::build_v4_signature(b"", 0, None)
            .unwrap()
            .write_signature(&mut out)
            .unwrap();
        Header::from_entries(entries, RPMTAG_HEADERIMMUTABLE)
            .unwrap()
            .write(&mut out)
            .unwrap();
        out.extend(payload);
        out
    }

    /// A directory, a file, a link to it, two hard links and a ghost file.
    fn file_tags() -> Vec<(u32, IndexData)> {
        vec![
            (RPMTAG_DIRNAMES, strings(&["/", "/d/"])),
            (
                RPMTAG_BASENAMES,
                strings(&["d", "a", "b", "ghost", "h1", "h2"]),
            ),
            (RPMTAG_DIRINDEXES, IndexData::Int32(vec![0, 1, 1, 1, 1, 1])),
            (
                RPMTAG_FILEMODES,
                IndexData::Int16(vec![
                    0o040755, 0o100644, 0o120777, 0o100600, 0o100644, 0o100644,
                ]),
            ),
            (
                RPMTAG_FILESIZES,
                IndexData::Int32(vec![4096, 3, 1, 99, 5, 5]),
            ),
            (
                RPMTAG_FILEMTIMES,
                IndexData::Int32(vec![1, 2, 3, 4, 5, u32::MAX]),
            ),
            (
                RPMTAG_FILEFLAGS,
                IndexData::Int32(vec![0, 1, 0, 1 << 6, 0, 0]),
            ),
            (RPMTAG_FILELINKTOS, strings(&["", "", "a", "", "", ""])),
            (RPMTAG_FILEINODES, IndexData::Int32(vec![1, 2, 3, 4, 5, 5])),
        ]
    }

    const CONTENTS: [(&str, u32, &[u8]); 5] = [
        ("./d", 0, b""),
        ("./d/a", 1, b"abc"),
        ("./d/b", 2, b"a"),
        ("./d/h1", 4, b""),
        ("./d/h2", 5, b"links"),
    ];

    fn archive(entries: &[(&str, u32, &[u8])], stripped: bool) -> Vec<u8> {
        let mut out = Vec::new();

        for (name, index, contents) in entries {
            let mut entry = match stripped {
                true => write_stripped_cpio(&mut out, *index, contents.len() as u64),
                false => EntryBuilder::new(name)
                    .write_cpio(&mut out, contents.len() as u32)
                    .unwrap(),
            };
            entry.write_all(contents).unwrap();
            entry.finish().unwrap();
        }

        write_trailer(&mut out).unwrap();
        out
    }

    pub(crate) fn sample(compressor: &str, stripped: bool) -> Vec<u8> {
        let mut tags = file_tags();

        if !compressor.is_empty() {
            tags.push((RPMTAG_PAYLOADCOMPRESSOR, string(compressor)));
        }

        package(&tags, &compress(&archive(&CONTENTS, stripped), compressor))
    }

    fn samples() -> impl Iterator<Item = Vec<u8>> {
        COMPRESSORS
            .into_iter()
            .flat_map(|c| [sample(c, false), sample(c, true)])
    }

    fn replace(tags: &mut Vec<(u32, IndexData)>, tag: u32, data: IndexData) {
        tags.retain(|(t, _)| *t != tag);
        tags.push((tag, data));
    }

    fn error_text(result: Result<Vec<ReadFile>, Error>) -> String {
        result.unwrap_err().to_string()
    }

    #[test]
    fn reads_what_the_builder_writes() {
        for compression in [
            super::super::Compression::None,
            super::super::Compression::Gzip,
        ] {
            let mut builder = Builder::new("hello", "x86_64");
            builder
                .version("1.2.3")
                .release("4.fc43")
                .license("MIT")
                .description("Says hello\n\nAt length.")
                .compression(compression);
            builder
                .insert_file("usr/bin/hello")
                .contents(b"#!/bin/sh\n".to_vec())
                .mode(0o100755)
                .mtime(SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000))
                .unwrap();
            builder
                .insert_file("empty")
                .mtime(SystemTime::UNIX_EPOCH)
                .unwrap();
            builder.insert_depends("bash").ge("5.0");
            builder.insert_depends("any");

            let mut out = Vec::new();
            builder.write_to(&mut out).unwrap();

            let reader = Reader::new(&out[..]).unwrap();
            assert_eq!(reader.name(), "hello");
            assert_eq!(reader.epoch(), None);
            assert_eq!(reader.version(), "1.2.3");
            assert_eq!(reader.release(), "4.fc43");
            assert_eq!(reader.architecture(), "x86_64");
            assert_eq!(reader.license(), Some("MIT"));
            assert_eq!(reader.summary(), Some("Says hello\n\nAt length."));
            assert_eq!(reader.description(), Some("Says hello\n\nAt length."));
            assert_eq!(reader.conflicts().count(), 0);
            assert_eq!(reader.obsoletes().count(), 0);

            let (rpmlib, requires) = reader
                .requires()
                .partition::<Vec<_>, _>(|d| d.flags().contains(DependencyFlags::RPMLIB));
            assert_eq!(rpmlib.len(), 3);
            let requires = requires
                .iter()
                .map(|d| (d.name(), d.version()))
                .collect::<Vec<_>>();
            assert_eq!(
                requires,
                [
                    ("any", None),
                    ("bash", Some((Relation::LaterOrEqual, "5.0")))
                ]
            );

            let provides = reader.provides().map(|d| d.to_string()).collect::<Vec<_>>();
            assert_eq!(
                provides,
                ["hello = 1.2.3-4.fc43", "hello(x86-64) = 1.2.3-4.fc43"]
            );

            let file = |path: &str, mode, mtime, contents: &[u8]| ReadFile {
                path: path.to_owned(),
                kind: "File".to_owned(),
                mode,
                mtime,
                flags: FileFlags::empty(),
                owner: (Some("root".to_owned()), Some("root".to_owned())),
                contents: contents.to_vec(),
            };

            assert_eq!(
                read_files(&out[..]).unwrap(),
                [
                    file("empty", 0o100644, 0, b""),
                    file("usr/bin/hello", 0o100755, 1_700_000_000, b"#!/bin/sh\n"),
                ]
            );
        }
    }

    #[test]
    fn optional_metadata() {
        let mut out = Vec::new();
        Builder::new("a", "noarch").write_to(&mut out).unwrap();
        let reader = Reader::new(&out[..]).unwrap();
        assert_eq!(reader.summary(), None);
        assert_eq!(reader.description(), None);
        assert_eq!(reader.license(), None);
        assert_eq!(read_files(&out[..]).unwrap(), []);
    }

    #[cfg(unix)]
    #[test]
    fn reads_what_rpmbuild_writes() {
        use std::process::Command;

        const SPEC: &str = r#"
Name: hello
Epoch: 2
Version: 1.0
Release: 3
Summary: Short
License: MIT
BuildArch: noarch
Requires: a >= 1:2.0, b
Requires(post): c
Provides: d = 4
Conflicts: e < 5
Obsoletes: f <= 6

%description
Long
description.

%install
mkdir -p %{buildroot}/usr/bin %{buildroot}/etc %{buildroot}/empty %{buildroot}/var
i=0; while [ $i -lt 20000 ]; do echo "line $i"; i=$((i + 1)); done > %{buildroot}/usr/bin/hello
ln %{buildroot}/usr/bin/hello %{buildroot}/usr/bin/other
ln %{buildroot}/usr/bin/hello %{buildroot}/usr/bin/third
ln -s hello %{buildroot}/usr/bin/link
echo config > %{buildroot}/etc/hello.conf
echo ghost > %{buildroot}/var/ghost

%files
%attr(755, root, root) /usr/bin/hello
%attr(755, root, root) /usr/bin/other
%attr(755, root, root) /usr/bin/third
/usr/bin/link
%config(noreplace) %attr(640, user, group) /etc/hello.conf
%dir %attr(750, root, root) /empty
%ghost /var/ghost
"#;

        if !Command::new("rpmbuild")
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
        {
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let spec = dir.path().join("hello.spec");
        std::fs::write(&spec, SPEC).unwrap();

        let contents = (0..20_000)
            .map(|i| format!("line {i}\n"))
            .collect::<String>()
            .into_bytes();

        // The later format always has stripped payload entries. Versions of
        // rpm which don't know of it ignore the setting.
        for format in ["4", "6"] {
            for (io, compressor) in [
                ("w.ufdio", None),
                ("w9.gzdio", Some("gzip")),
                ("w6.xzdio", Some("xz")),
                ("w19.zstdio", Some("zstd")),
            ] {
                let top = dir.path().join(format!("{format}-{io}"));
                let output = Command::new("rpmbuild")
                    .arg("-bb")
                    .args(["--define", &format!("_topdir {}", top.display())])
                    .args(["--define", &format!("_rpmformat {format}")])
                    .args(["--define", &format!("_binary_payload {io}")])
                    .arg(&spec)
                    .output()
                    .unwrap();
                assert!(output.status.success(), "{format} {io}: {output:?}");

                let path = top.join("RPMS/noarch/hello-1.0-3.noarch.rpm");
                let open = || std::fs::File::open(&path).unwrap();
                let reader = Reader::new(open()).unwrap();

                assert_eq!(
                    reader.tags.string(RPMTAG_PAYLOADCOMPRESSOR, "").unwrap(),
                    compressor
                );
                assert_eq!(reader.name(), "hello");
                assert_eq!(reader.epoch(), Some(2));
                assert_eq!(reader.version(), "1.0");
                assert_eq!(reader.release(), "3");
                assert_eq!(reader.architecture(), "noarch");
                assert_eq!(reader.summary(), Some("Short"));
                assert_eq!(reader.description(), Some("Long\ndescription."));
                assert_eq!(reader.license(), Some("MIT"));

                let requires = reader.requires().map(|d| d.to_string()).collect::<Vec<_>>();
                assert!(requires.iter().any(|d| d == "a >= 1:2.0"), "{requires:?}");
                assert!(requires.iter().any(|d| d == "b"), "{requires:?}");
                let post = reader.requires().find(|d| d.name() == "c").unwrap();
                assert!(post.flags().contains(DependencyFlags::SCRIPT_POST));
                assert!(reader.provides().any(|d| d.to_string() == "d = 4"));
                let conflicts = reader.conflicts().map(|d| d.to_string());
                assert_eq!(conflicts.collect::<Vec<_>>(), ["e < 5"]);
                let obsoletes = reader.obsoletes().map(|d| d.to_string());
                assert_eq!(obsoletes.collect::<Vec<_>>(), ["f <= 6"]);

                let files = read_files(open()).unwrap();
                let get = |path: &str| files.iter().find(|f| f.path == path).unwrap();
                assert_eq!(files.len(), 7);

                assert_eq!(get("empty").kind, "Directory");
                assert_eq!(get("empty").mode, 0o040750);
                assert_eq!(get("usr/bin/link").kind, r#"Symlink { target: "hello" }"#);

                let config = get("etc/hello.conf");
                assert_eq!(config.flags, FileFlags::CONFIG | FileFlags::NOREPLACE);
                assert_eq!(config.contents, b"config\n");
                assert_eq!(config.mode, 0o100640);
                assert!(config.mtime > 0);
                assert_eq!(
                    config.owner,
                    (Some("user".to_owned()), Some("group".to_owned()))
                );

                let ghost = files.last().unwrap();
                assert_eq!(ghost.path, "var/ghost");
                assert_eq!(ghost.kind, "File");
                assert_eq!(ghost.flags, FileFlags::GHOST);
                assert_eq!(ghost.contents, b"");

                let link = r#"HardLink { target: "usr/bin/third" }"#;
                assert_eq!(get("usr/bin/hello").kind, link);
                assert_eq!(get("usr/bin/other").kind, link);
                assert_eq!(get("usr/bin/third").kind, "File");
                assert_eq!(get("usr/bin/third").mode, 0o100755);
                assert!(get("usr/bin/third").contents == contents);
            }
        }
    }

    #[test]
    fn reads_every_kind_of_payload() {
        for input in samples() {
            let files = read_files(&input[..]).unwrap();
            let summary = files
                .iter()
                .map(|f| (f.path.as_str(), f.kind.as_str(), &f.contents[..]))
                .collect::<Vec<_>>();

            assert_eq!(
                summary,
                [
                    ("d", "Directory", &b""[..]),
                    ("d/a", "File", b"abc"),
                    ("d/b", r#"Symlink { target: "a" }"#, b""),
                    ("d/h1", r#"HardLink { target: "d/h2" }"#, b""),
                    ("d/h2", "File", b"links"),
                    ("d/ghost", "File", b""),
                ]
            );
            assert_eq!(files[1].flags, FileFlags::CONFIG);
            assert_eq!(files[4].mtime, u64::from(u32::MAX));
            assert_eq!(files[4].owner, (None, None));
        }
    }

    #[test]
    fn memory_limit_can_be_raised() {
        let expected = read_files(&sample("", false)[..]).unwrap();

        for (compressor, compress) in [
            ("xz", large_xz as fn(&[u8]) -> Vec<u8>),
            ("zstd", large_zstd),
        ] {
            let mut tags = file_tags();
            tags.push((RPMTAG_PAYLOADCOMPRESSOR, string(compressor)));
            let input = package(&tags, &compress(&archive(&CONTENTS, false)));

            assert!(Reader::new(&input[..]).is_ok());
            assert!(read_files(&input[..]).is_err());

            let reader = Reader::with_memory_limit(&input[..], LARGE_MEMORY_LIMIT).unwrap();
            assert_eq!(read_all(reader).unwrap(), expected);
        }
    }

    #[test]
    fn gzip_is_detected_without_a_compressor() {
        let payload = compress(&archive(&CONTENTS, false), "gzip");
        let files = read_files(&package(&file_tags(), &payload)[..]).unwrap();
        assert_eq!(files.len(), 6);
    }

    #[test]
    fn files_can_be_skipped() {
        let input = sample("xz", false);
        let mut reader = Reader::new(&input[..]).unwrap();
        let mut files = reader.files().unwrap();
        files.next_file().unwrap().unwrap();
        let mut file = files.next_file().unwrap().unwrap();
        file.read_exact(&mut [0; 1]).unwrap();
        assert_eq!(files.next_file().unwrap().unwrap().path(), "d/b");

        let mut files = reader.files().unwrap();
        assert_eq!(files.next_file().unwrap().unwrap().path(), "d/h1");
    }

    #[test]
    fn old_file_names() {
        let mut tags = file_tags();
        tags.retain(|(tag, _)| {
            ![RPMTAG_BASENAMES, RPMTAG_DIRNAMES, RPMTAG_DIRINDEXES].contains(tag)
        });
        let names = ["/d", "/d/a", "/d/b", "/d/ghost", "/d/h1", "/d/h2"];
        tags.push((RPMTAG_OLDFILENAMES, strings(&names)));

        // These packages have no leading `./` in the payload.
        let contents = CONTENTS.map(|(name, i, data)| (name.trim_start_matches("./"), i, data));
        let files = read_files(&package(&tags, &archive(&contents, false))[..]).unwrap();
        let paths = files.iter().map(|f| f.path.as_str()).collect::<Vec<_>>();
        assert_eq!(paths, ["d", "d/a", "d/b", "d/h1", "d/h2", "d/ghost"]);
    }

    #[test]
    fn truncated_packages_are_errors() {
        for input in samples() {
            for len in 0..input.len() {
                assert!(read_files(&input[..len]).is_err(), "{len}");
            }
        }
    }

    #[test]
    fn changed_packages_do_not_panic() {
        for mut input in samples() {
            for at in 0..input.len() {
                let original = input[at];

                for value in [
                    0,
                    0xff,
                    original ^ 1,
                    original ^ 0x80,
                    original.wrapping_add(1),
                ] {
                    input[at] = value;
                    let _ = read_files(&input[..]);
                }

                input[at] = original;
            }
        }
    }

    #[test]
    fn payload_must_match_the_header() {
        let read = |entries: &[_], stripped| {
            error_text(read_files(
                &package(&file_tags(), &archive(entries, stripped))[..],
            ))
        };

        for stripped in [false, true] {
            let mut entries = CONTENTS.to_vec();
            entries.push(("./d/unknown", 6, b""));
            assert!(read(&entries, stripped).contains("not in the header"));

            let mut entries = CONTENTS.to_vec();
            entries.push(CONTENTS[1]);
            assert!(read(&entries, stripped).contains("more than once"));

            assert!(read(&CONTENTS[1..], stripped).contains("missing from the payload"));
        }

        let mut entries = CONTENTS.to_vec();
        entries[1].2 = b"abcd";
        assert!(read(&entries, false).contains("differs from the header"));
    }

    #[test]
    fn file_tags_must_match_in_length() {
        for (tag, data) in file_tags() {
            let data = match data {
                _ if tag == RPMTAG_DIRNAMES => continue,
                IndexData::Int16(v) => IndexData::Int16(v[..5].to_vec()),
                IndexData::Int32(v) => IndexData::Int32(v[..5].to_vec()),
                IndexData::StringArray(v) => IndexData::StringArray(v[..5].to_vec()),
                _ => panic!("unexpected type of tag {tag}"),
            };

            let mut tags = file_tags();
            replace(&mut tags, tag, data);
            let input = package(&tags, &archive(&CONTENTS, false));
            let error = error_text(read_files(&input[..]));
            assert!(error.contains("differ in length"), "{tag}: {error}");
        }

        let mut tags = file_tags();
        replace(&mut tags, RPMTAG_DIRNAMES, strings(&["/"]));
        let input = package(&tags, &archive(&CONTENTS, false));
        assert!(error_text(read_files(&input[..])).contains("out of bounds"));
    }

    #[test]
    fn paths_are_limited() {
        let long = format!("/{}/", "a".repeat(5000));
        let mut tags = file_tags();
        replace(&mut tags, RPMTAG_DIRNAMES, strings(&["/", &long]));
        let error = read_files(&package(&tags, b"")[..]).unwrap_err();
        assert!(matches!(error.message(), Message::TooLarge { .. }));
    }

    #[test]
    fn header_size_is_limited() {
        let input = package(&[], b"");
        let header = (97..input.len())
            .find(|at| input[*at..].starts_with(&HEADER_MAGIC))
            .unwrap();

        // Both headers have the count at 8 and the size at 12.
        for at in [96, header] {
            for field in [8, 12] {
                let mut input = input.clone();
                input[at + field..][..4].fill(0xff);
                let error = Reader::new(&input[..]).err().unwrap();
                assert!(
                    matches!(
                        error.message(),
                        Message::TooLarge { .. } | Message::InvalidPackage { .. }
                    ),
                    "{error}"
                );
            }
        }
    }

    #[test]
    fn invalid_metadata() {
        for (tag, data) in [
            (RPMTAG_NAME, string("")),
            (RPMTAG_NAME, IndexData::Int32(vec![1])),
            (RPMTAG_EPOCH, string("1")),
            (RPMTAG_EPOCH, IndexData::Int64(vec![u64::MAX])),
            (RPMTAG_REQUIREVERSION, strings(&["1"])),
        ] {
            assert!(Reader::new(&package(&[(tag, data)], b"")[..]).is_err());
        }

        let dependency = |flags| {
            package(
                &[
                    (RPMTAG_REQUIRENAME, strings(&["a"])),
                    (RPMTAG_REQUIREVERSION, strings(&["1"])),
                    (RPMTAG_REQUIREFLAGS, IndexData::Int32(vec![flags])),
                ],
                b"",
            )
        };
        assert!(Reader::new(&dependency(1 << 1)[..]).is_ok());
        let error = Reader::new(&dependency(1 << 1 | 1 << 2)[..]).err().unwrap();
        assert!(matches!(error.message(), Message::InvalidDependency { .. }));
    }

    #[test]
    fn metadata_of_unsupported_payloads_can_be_read() {
        for (tag, format) in [
            (RPMTAG_PAYLOADCOMPRESSOR, "bzip2"),
            (RPMTAG_PAYLOADCOMPRESSOR, "lzma"),
            (RPMTAG_PAYLOADFORMAT, "drpm"),
        ] {
            let input = package(&[(tag, string(format))], b"");
            let mut reader = Reader::new(&input[..]).unwrap();
            assert_eq!(reader.name(), "hello");
            let error = reader.files().err().unwrap();
            assert_eq!(error.to_string(), format!("unsupported payload `{format}`"));
            assert!(reader.files().is_err());
        }
    }

    #[test]
    fn read_errors_wrap_the_library_error() {
        // Noise, so that the compressed size is about the same.
        let mut state = 1u32;
        let contents = (0..1_000_000)
            .map(|_| {
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                (state >> 24) as u8
            })
            .collect::<Vec<_>>();

        let check = |input: &[u8], kind| {
            let mut reader = Reader::new(input).unwrap();
            let mut files = reader.files().unwrap();
            let mut file = files.next_file().unwrap().unwrap();
            let error = io::copy(&mut file, &mut io::sink()).unwrap_err();
            assert_eq!(error.kind(), kind, "{error:?}");
            assert!(error.get_ref().unwrap().is::<Error>(), "{error:?}");
            assert!(files.next_file().is_err());
            assert!(files.next_file().unwrap().is_none());
        };

        for compressor in COMPRESSORS {
            let mut tags = vec![
                (RPMTAG_DIRNAMES, strings(&["/"])),
                (RPMTAG_BASENAMES, strings(&["a"])),
                (RPMTAG_DIRINDEXES, IndexData::Int32(vec![0])),
                (RPMTAG_FILEMODES, IndexData::Int16(vec![0o100644])),
                (RPMTAG_FILESIZES, IndexData::Int32(vec![1_000_000])),
                (RPMTAG_FILEMTIMES, IndexData::Int32(vec![0])),
            ];

            if !compressor.is_empty() {
                tags.push((RPMTAG_PAYLOADCOMPRESSOR, string(compressor)));
            }

            let payload = compress(&archive(&[("./a", 0, &contents)], false), compressor);
            let mut input = package(&tags, &payload);
            check(&input[..input.len() - 50_000], ErrorKind::UnexpectedEof);

            if !compressor.is_empty() {
                let at = input.len() - 100_000;
                input[at..at + 50_000].fill(0xff);
                check(&input, ErrorKind::InvalidData);
            }
        }
    }

    #[test]
    fn input_errors_are_kept() {
        struct Failing<'a>(&'a [u8]);

        impl Read for Failing<'_> {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                match self.0.read(buf)? {
                    0 => Err(io::Error::new(ErrorKind::ConnectionReset, "reset")),
                    n => Ok(n),
                }
            }
        }

        for input in samples() {
            let error = read_files(Failing(&input[..input.len() - 10])).unwrap_err();
            let mut source = error.source();

            while let Some(error) = source
                && error.to_string() != "reset"
            {
                source = error.source();
            }

            let error = source.unwrap().downcast_ref::<io::Error>().unwrap();
            assert_eq!(error.kind(), ErrorKind::ConnectionReset);
        }
    }

    #[test]
    fn reader_is_usable_across_threads() {
        fn check<T: Send>(_: T) {}
        check(Reader::new(Cursor::new(sample("zstd", false))).unwrap());
    }
}
