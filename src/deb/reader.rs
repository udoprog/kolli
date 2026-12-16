use std::io::{self, Read};

use super::Depends;
use super::control::Control;
use super::entries::{Entries, Entry, EntryKind};
use crate::decompress::{Compression, Decoder, skip, truncated};
use crate::error::{Context, Error, Message};
use crate::path::relative;
use crate::reader::DEFAULT_MEMORY_LIMIT;

/// Limit of the control file.
const MAX_CONTROL_SIZE: u64 = 4 * 1024 * 1024;

/// Limit of what is read of the `debian-binary` member.
const MAX_VERSION_SIZE: u64 = 64;

/// Reader of a Debian package.
///
/// The input is read once from start to end. Packages using no compression,
/// gzip, xz and zstd are supported.
///
/// # Examples
///
/// ```
/// use std::io::Read;
///
/// use kolli::deb::{Architecture, Builder, Reader};
///
/// let mut builder = Builder::new("hello", Architecture::Amd64);
/// builder.version("1.2.3-1");
/// builder.insert_file("etc/hello.conf").contents(b"hi".to_vec());
///
/// let mut package = Vec::new();
/// builder.write_to(&mut package)?;
///
/// let mut reader = Reader::new(&package[..])?;
/// assert_eq!(reader.name(), "hello");
/// assert_eq!(reader.version(), Some("1.2.3-1"));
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
    control: Control,
    /// The input after the control member, until the files are asked for.
    input: Option<R>,
    data: Option<Data<R>>,
    memory_limit: u64,
}

type Data<R> = Entries<Decoder<Member<R>>>;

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
    /// which need more give an error, either here or when reading the files.
    /// Some large packages are compressed in a way which needs 257 MiB.
    ///
    /// For xz this is all the memory used by the decoder, and for zstd the size
    /// of the window. Nothing else is limited by it.
    pub fn with_memory_limit(mut input: R, memory_limit: u64) -> Result<Self, Error> {
        let mut magic = [0; 8];
        input
            .read_exact(&mut magic)
            .context(Message::ReadingPackage)?;

        if magic != *b"!<arch>\n" {
            return Err(invalid("not a Debian package"));
        }

        read_version(&mut input)?;

        let (mut member, compression) = open_tar(&mut input, "control.tar")?;
        let decoder = Decoder::new(&mut member, compression, memory_limit)?;
        let control = read_control(decoder).context(Message::ReadingControl)?;
        member.finish()?;

        Ok(Self {
            control,
            input: Some(input),
            data: None,
            memory_limit,
        })
    }

    /// The name of the package.
    pub fn name(&self) -> &str {
        self.control.field("Package").unwrap_or_default()
    }

    /// The version of the package, if it has one.
    pub fn version(&self) -> Option<&str> {
        self.control.field("Version").filter(|v| !v.is_empty())
    }

    /// The architecture as stored, such as `amd64` or `all`.
    pub fn architecture(&self) -> &str {
        self.control.field("Architecture").unwrap_or_default()
    }

    /// The description of the package, if it has one.
    ///
    /// The first line is a summary. Any lines after it are the long part as
    /// stored, each indented by a space and with ` .` for an empty line.
    pub fn description(&self) -> Option<&str> {
        self.control.field("Description").filter(|d| !d.is_empty())
    }

    /// The dependencies in the `Depends` field.
    pub fn depends(&self) -> Result<impl Iterator<Item = Depends<'_>>, Error> {
        self.control.depends()
    }

    /// Get any field of the control file by its name, ignoring case.
    ///
    /// The value is given as stored, including the line breaks and indentation
    /// of one spanning several lines.
    pub fn field(&self, name: &str) -> Option<&str> {
        self.control.field(name)
    }

    /// Read the files of the package.
    ///
    /// Each file is only read once, so calling this again continues after the
    /// last file read.
    pub fn files(&mut self) -> Result<Files<'_, R>, Error> {
        if let Some(mut input) = self.input.take() {
            let (header, compression) = find_tar(&mut input, "data.tar")?;
            let member = Member::new(input, header.size);
            let decoder = Decoder::new(member, compression, self.memory_limit)?;
            self.data = Some(Entries::new(decoder));
        }

        match &mut self.data {
            Some(data) => Ok(Files { data }),
            None => Err(invalid("files could not be opened")),
        }
    }
}

/// The files of a package, see [`Reader::files`].
pub struct Files<'a, R>
where
    R: Read,
{
    data: &'a mut Data<R>,
}

impl<R> Files<'_, R>
where
    R: Read,
{
    /// Advance to the next file, skipping what is left of the current one.
    ///
    /// Gives `None` after the last file, and after an error.
    pub fn next_file(&mut self) -> Result<Option<File<'_, R>>, Error> {
        let Some(entry) = self.data.next_entry()? else {
            return Ok(None);
        };

        Ok(Some(File {
            entry,
            data: self.data,
        }))
    }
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
    entry: Entry,
    data: &'a mut Data<R>,
}

impl<R> File<'_, R>
where
    R: Read,
{
    /// The path as stored, without any leading `./` or `/`.
    ///
    /// The root directory has an empty path, and directories usually end with
    /// a `/`.
    ///
    /// Paths are untrusted and may contain `..`.
    pub fn path(&self) -> &str {
        relative(&self.entry.path)
    }

    /// The kind of the file.
    pub fn kind(&self) -> FileKind<'_> {
        match self.entry.kind {
            EntryKind::File => FileKind::File,
            EntryKind::Directory => FileKind::Directory,
            EntryKind::Symlink => FileKind::Symlink {
                target: &self.entry.link,
            },
            EntryKind::HardLink => FileKind::HardLink {
                target: relative(&self.entry.link),
            },
            EntryKind::CharDevice => FileKind::CharDevice,
            EntryKind::BlockDevice => FileKind::BlockDevice,
            EntryKind::Fifo => FileKind::Fifo,
        }
    }

    /// The mode as stored, which usually has only the permission bits.
    pub fn mode(&self) -> u32 {
        self.entry.mode
    }

    /// The modification time in seconds since the UNIX epoch.
    pub fn mtime(&self) -> u64 {
        self.entry.mtime
    }

    /// The size of the contents in bytes.
    pub fn size(&self) -> u64 {
        self.entry.size
    }

    /// The id of the owning user.
    pub fn uid(&self) -> u64 {
        self.entry.uid
    }

    /// The id of the owning group.
    pub fn gid(&self) -> u64 {
        self.entry.gid
    }

    /// The name of the owning user, if stored.
    pub fn user(&self) -> Option<&str> {
        Some(self.entry.user.as_str()).filter(|s| !s.is_empty())
    }

    /// The name of the owning group, if stored.
    pub fn group(&self) -> Option<&str> {
        Some(self.entry.group.as_str()).filter(|s| !s.is_empty())
    }
}

impl<R> Read for File<'_, R>
where
    R: Read,
{
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.data.read(buf)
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
    /// Another name for a file earlier in the package.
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
}

struct MemberHeader {
    name: String,
    size: u64,
}

impl MemberHeader {
    fn read(input: &mut impl Read) -> Result<Option<Self>, Error> {
        let mut header = Vec::new();
        input
            .take(60)
            .read_to_end(&mut header)
            .context(Message::ReadingPackage)?;

        if header.is_empty() {
            return Ok(None);
        }

        let Ok(header) = <[u8; 60]>::try_from(header) else {
            return Err(Message::Truncated.into());
        };

        if !header.ends_with(b"`\n") {
            return Err(invalid("invalid member header"));
        }

        let text = |range| {
            header
                .get(range)
                .and_then(|bytes| str::from_utf8(bytes).ok())
                .map(|text| text.trim_end_matches(' '))
                .ok_or_else(|| invalid("invalid member header"))
        };

        let name = text(0..16)?;
        let size = text(48..58)?;

        if !size.bytes().all(|b| b.is_ascii_digit()) {
            return Err(invalid("invalid member size"));
        }

        Ok(Some(Self {
            name: name.strip_suffix('/').unwrap_or(name).to_owned(),
            size: size.parse().context(Message::InvalidPackage {
                reason: "invalid member size",
            })?,
        }))
    }
}

/// The contents of a member, which fails if the input ends before it does.
struct Member<R> {
    input: R,
    remaining: u64,
    padded: bool,
}

impl<R> Member<R>
where
    R: Read,
{
    fn new(input: R, size: u64) -> Self {
        Self {
            input,
            remaining: size,
            padded: size % 2 == 1,
        }
    }

    /// Skip to the start of the next member.
    fn finish(mut self) -> Result<(), Error> {
        skip(&mut self.input, self.remaining).context(Message::ReadingPackage)?;

        if self.padded {
            // The padding may be missing after the last member.
            io::copy(&mut self.input.take(1), &mut io::sink()).context(Message::ReadingPackage)?;
        }

        Ok(())
    }
}

impl<R> Read for Member<R>
where
    R: Read,
{
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.remaining == 0 || buf.is_empty() {
            return Ok(0);
        }

        let n = (&mut self.input).take(self.remaining).read(buf)?;

        if n == 0 {
            return Err(truncated());
        }

        self.remaining = self.remaining.saturating_sub(n as u64);
        Ok(n)
    }
}

fn read_version(input: &mut impl Read) -> Result<(), Error> {
    const NAME: &str = "debian-binary";

    let header = MemberHeader::read(input)?.context(Message::MissingMember { name: NAME })?;

    if header.name != NAME {
        return Err(Message::MissingMember { name: NAME }.into());
    }

    let mut member = Member::new(input, header.size);
    let mut bytes = Vec::new();
    (&mut member)
        .take(MAX_VERSION_SIZE)
        .read_to_end(&mut bytes)
        .context(Message::ReadingPackage)?;
    member.finish()?;

    // Later minor versions may add more lines.
    let line = bytes.split(|b| *b == b'\n').next().unwrap_or_default();

    let is_supported = line
        .strip_prefix(b"2.")
        .is_some_and(|minor| !minor.is_empty() && minor.iter().all(u8::is_ascii_digit));

    if !is_supported {
        return Err(Message::UnsupportedVersion {
            version: String::from_utf8_lossy(line).into_owned(),
        }
        .into());
    }

    Ok(())
}

/// Find the next tar archive, which must be called `name` followed by the
/// extension of its compression.
fn find_tar(
    input: &mut impl Read,
    name: &'static str,
) -> Result<(MemberHeader, Compression), Error> {
    loop {
        let header = MemberHeader::read(input)?.context(Message::MissingMember { name })?;

        // Reserved for additions which can be ignored.
        if header.name.starts_with('_') {
            Member::new(&mut *input, header.size).finish()?;
            continue;
        }

        let compression = match header.name.strip_prefix(name) {
            Some("") => Compression::None,
            Some(".gz") => Compression::Gzip,
            Some(".xz") => Compression::Xz,
            Some(".zst") => Compression::Zstd,
            Some(..) => {
                return Err(Message::UnsupportedCompression {
                    member: header.name,
                }
                .into());
            }
            None => return Err(Message::MissingMember { name }.into()),
        };

        return Ok((header, compression));
    }
}

fn open_tar<'a, R>(
    input: &'a mut R,
    name: &'static str,
) -> Result<(Member<&'a mut R>, Compression), Error>
where
    R: Read,
{
    let (header, compression) = find_tar(input, name)?;
    Ok((Member::new(input, header.size), compression))
}

fn read_control(input: impl Read) -> Result<Control, Error> {
    let mut entries = Entries::new(input);
    let mut control = None;

    while let Some(entry) = entries.next_entry()? {
        if relative(&entry.path) != "control" || entry.kind != EntryKind::File {
            continue;
        }

        if control.is_some() {
            return Err(invalid("more than one control file"));
        }

        control = Some(entries.read_all("control file", MAX_CONTROL_SIZE)?);
    }

    Control::new(control.context(Message::MissingMember { name: "control" })?)
}

fn invalid(reason: &'static str) -> Error {
    Message::InvalidPackage { reason }.into()
}

#[cfg(test)]
pub(super) mod tests {
    use std::error::Error as _;
    use std::io::{Cursor, ErrorKind, Read, Write};
    use std::time::{Duration, SystemTime};

    use super::{FileKind, Reader};
    use crate::deb::{Architecture, Builder, Relation};
    use crate::decompress::tests::{LARGE_MEMORY_LIMIT, large_xz, large_zstd};
    use crate::error::{Context, Error, Message};

    const CONTROL: &str = "Package: hello\nVersion: 1.0\nArchitecture: all\n";

    const EXTENSIONS: [&str; 4] = ["", ".gz", ".xz", ".zst"];

    #[derive(Debug, PartialEq)]
    struct ReadFile {
        path: String,
        kind: String,
        mode: u32,
        mtime: u64,
        owner: (u64, u64, Option<String>, Option<String>),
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
                owner: (
                    file.uid(),
                    file.gid(),
                    file.user().map(str::to_owned),
                    file.group().map(str::to_owned),
                ),
                contents,
            });
        }

        assert!(files.next_file()?.is_none());
        Ok(out)
    }

    fn compress(data: &[u8], extension: &str) -> Vec<u8> {
        match extension {
            ".gz" => {
                let mut e = flate2::write::GzEncoder::new(Vec::new(), Default::default());
                e.write_all(data).unwrap();
                e.finish().unwrap()
            }
            ".xz" => {
                let mut e = liblzma::write::XzEncoder::new(Vec::new(), 6);
                e.write_all(data).unwrap();
                e.finish().unwrap()
            }
            ".zst" => {
                ruzstd::encoding::compress_to_vec(data, ruzstd::encoding::CompressionLevel::Fastest)
            }
            _ => data.to_vec(),
        }
    }

    fn archive(members: &[(&str, &[u8])]) -> Vec<u8> {
        let mut builder = ar::Builder::new(Vec::new());

        for (name, data) in members {
            let header = ar::Header::new(name.as_bytes().to_vec(), data.len() as u64);
            builder.append(&header, *data).unwrap();
        }

        builder.into_inner().unwrap()
    }

    fn header(entry_type: tar::EntryType, path: &str, size: u64) -> tar::Header {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(entry_type);
        header.set_path(path).unwrap();
        header.set_size(size);
        header.set_mode(0o644);
        header.set_mtime(1);
        header.set_uid(0);
        header.set_gid(0);
        header.set_cksum();
        header
    }

    fn control_tar() -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        let h = header(tar::EntryType::Regular, "control", CONTROL.len() as u64);
        builder.append(&h, CONTROL.as_bytes()).unwrap();
        builder.into_inner().unwrap()
    }

    pub(crate) fn package(data: &[u8], extension: &str) -> Vec<u8> {
        archive(&[
            ("debian-binary", b"2.0\n"),
            (
                &format!("control.tar{extension}"),
                &compress(&control_tar(), extension),
            ),
            (&format!("data.tar{extension}"), &compress(data, extension)),
        ])
    }

    /// A small archive with one of everything.
    fn data_tar() -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        let h = header(tar::EntryType::Directory, "usr/", 0);
        builder.append(&h, &[][..]).unwrap();
        let mut h = header(tar::EntryType::Regular, "x", 700);
        builder
            .append_data(&mut h, format!("usr/{}", "long/".repeat(30)), &[7; 700][..])
            .unwrap();
        let mut h = header(tar::EntryType::Symlink, "x", 0);
        builder
            .append_link(&mut h, "usr/link", "/target/".repeat(20))
            .unwrap();
        builder
            .append_pax_extensions([("path", "usr/ö".as_bytes()), ("mtime", b"12.5")])
            .unwrap();
        let h = header(tar::EntryType::Regular, "x", 3);
        builder.append(&h, &b"abc"[..]).unwrap();
        builder.into_inner().unwrap()
    }

    #[test]
    fn reads_what_the_builder_writes() {
        let mut builder = Builder::new("hello", Architecture::Amd64);
        builder
            .version("1:1.2.3-1")
            .description("Says hello\n At length.\n .\n Really.");
        builder
            .insert_file("usr/bin/hello")
            .contents(b"#!/bin/sh\n".to_vec())
            .mode(0o100755)
            .mtime(SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000))
            .unwrap();
        builder.insert_file("empty");
        builder.insert_depends("libc6").version(">= 2.34");
        builder.insert_depends("ca-certificates");

        let mut out = Vec::new();
        builder.write_to(&mut out).unwrap();

        let reader = Reader::new(&out[..]).unwrap();
        assert_eq!(reader.name(), "hello");
        assert_eq!(reader.version(), Some("1:1.2.3-1"));
        assert_eq!(reader.architecture(), "amd64");
        assert_eq!(
            reader.description(),
            Some("Says hello\n At length.\n .\n Really.")
        );
        assert_eq!(reader.field("installed-size"), Some("10"));
        assert_eq!(reader.field("Maintainer"), None);

        let depends = reader
            .depends()
            .unwrap()
            .flat_map(|d| d.alternatives())
            .map(|d| (d.name(), d.version()))
            .collect::<Vec<_>>();
        assert_eq!(
            depends,
            [
                ("libc6", Some((Relation::LaterOrEqual, "2.34"))),
                ("ca-certificates", None)
            ]
        );

        let file = |path: &str, kind: &str, mode, mtime, contents: &[u8]| ReadFile {
            path: path.to_owned(),
            kind: kind.to_owned(),
            mode,
            mtime,
            owner: (0, 0, None, None),
            contents: contents.to_vec(),
        };

        assert_eq!(
            read_files(&out[..]).unwrap(),
            [
                file("usr", "Directory", 0o755, 0, b""),
                file("usr/bin", "Directory", 0o755, 0, b""),
                file(
                    "usr/bin/hello",
                    "File",
                    0o100755,
                    1_700_000_000,
                    b"#!/bin/sh\n"
                ),
                file("empty", "File", 0o100644, 0, b""),
            ]
        );
    }

    #[test]
    fn version_and_description_are_optional() {
        let mut out = Vec::new();
        Builder::new("a", Architecture::Amd64)
            .write_to(&mut out)
            .unwrap();
        let reader = Reader::new(&out[..]).unwrap();
        assert_eq!(reader.version(), None);
        assert_eq!(reader.description(), None);
        assert_eq!(reader.depends().unwrap().count(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn reads_what_dpkg_deb_writes() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        use std::path::Path;
        use std::process::Command;

        if !Command::new("dpkg-deb")
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
        {
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        let long = format!("usr/share/{}file", "directory/".repeat(12));
        let long_target = "../".repeat(50);
        let data = (0..300_000u32)
            .flat_map(|n| n.wrapping_mul(2_654_435_761).to_le_bytes())
            .collect::<Vec<_>>();

        let write = |path: &str, contents: &[u8], mode| {
            let path = root.join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, contents).unwrap();
            std::fs::set_permissions(&path, PermissionsExt::from_mode(mode)).unwrap();
        };

        write(
            "DEBIAN/control",
            b"Package: hello\nVersion: 1.0-1\nArchitecture: all\nMaintainer: A <a@example.com>\nDepends: a | b (>= 1)\nDescription: Short\n Long\n",
            0o644,
        );
        std::fs::set_permissions(root.join("DEBIAN"), PermissionsExt::from_mode(0o755)).unwrap();
        write("usr/bin/hello", &data, 0o755);
        write(&long, b"long", 0o640);
        std::fs::create_dir(root.join("empty")).unwrap();
        std::fs::set_permissions(root.join("empty"), PermissionsExt::from_mode(0o750)).unwrap();
        symlink("hello", root.join("usr/bin/link")).unwrap();
        symlink(&long_target, root.join("usr/bin/long-link")).unwrap();
        std::fs::hard_link(root.join("usr/bin/hello"), root.join("usr/bin/other")).unwrap();

        for compression in ["none", "gzip", "xz", "zstd"] {
            let out = dir.path().join(format!("{compression}.deb"));
            let output = Command::new("dpkg-deb")
                .arg(format!("-Z{compression}"))
                .args(["--root-owner-group", "-b"])
                .args([&root, &out])
                .output()
                .unwrap();
            assert!(output.status.success(), "{compression}: {output:?}");
            check(&out, &long, &long_target, &data);
        }

        fn check(path: &Path, long: &str, long_target: &str, data: &[u8]) {
            let open = || std::fs::File::open(path).unwrap();
            let reader = Reader::new(open()).unwrap();
            assert_eq!(reader.name(), "hello");
            assert_eq!(reader.version(), Some("1.0-1"));
            assert_eq!(reader.architecture(), "all");
            assert_eq!(reader.description(), Some("Short\n Long"));
            assert_eq!(reader.depends().unwrap().count(), 1);

            let files = read_files(open()).unwrap();
            let get = |path: &str| files.iter().find(|f| f.path == path).unwrap();

            assert_eq!(get("").kind, "Directory");
            assert_eq!(get("empty/").kind, "Directory");
            assert_eq!(get("empty/").mode, 0o750);
            assert_eq!(get(long).contents, b"long");
            assert_eq!(get(long).mode, 0o640);
            assert!(get(long).mtime > 0);
            assert_eq!(
                get(long).owner,
                (0, 0, Some("root".to_owned()), Some("root".to_owned()))
            );
            assert_eq!(get("usr/bin/link").kind, r#"Symlink { target: "hello" }"#);
            assert_eq!(
                get("usr/bin/long-link").kind,
                format!("Symlink {{ target: {long_target:?} }}")
            );

            // Which of the two comes first depends on the order of the
            // directory.
            let (file, link) = match get("usr/bin/hello").kind.as_str() {
                "File" => ("usr/bin/hello", "usr/bin/other"),
                _ => ("usr/bin/other", "usr/bin/hello"),
            };
            assert!(get(file).contents == data);
            assert_eq!(get(link).kind, format!("HardLink {{ target: {file:?} }}"));
        }
    }

    #[test]
    fn reads_extension_headers() {
        for extension in EXTENSIONS {
            let files = read_files(&package(&data_tar(), extension)[..]).unwrap();
            let [dir, long, link, pax] = &files[..] else {
                panic!("{files:?}");
            };
            assert_eq!(dir.path, "usr/");
            assert_eq!(long.path, format!("usr/{}", "long/".repeat(30)));
            assert_eq!(
                link.kind,
                format!("Symlink {{ target: {:?} }}", "/target/".repeat(20))
            );
            assert_eq!((pax.path.as_str(), pax.mtime), ("usr/ö", 12));
            assert_eq!(pax.contents, b"abc");
        }
    }

    #[test]
    fn long_paths_are_not_split_inside_characters() {
        let path = format!("a{}", "ö".repeat(100));
        let mut builder = tar::Builder::new(Vec::new());
        let mut h = header(tar::EntryType::Symlink, "x", 0);
        builder.append_link(&mut h, &path, &path).unwrap();
        let data = builder.into_inner().unwrap();

        let files = read_files(&package(&data, "")[..]).unwrap();
        assert_eq!(files[0].path, path);
        assert_eq!(files[0].kind, format!("Symlink {{ target: {path:?} }}"));
    }

    #[test]
    fn memory_limit_can_be_raised() {
        let expected = read_files(&package(&data_tar(), "")[..]).unwrap();
        let (control, data) = (control_tar(), data_tar());

        for (extension, compress) in [
            ("xz", large_xz as fn(&[u8]) -> Vec<u8>),
            ("zst", large_zstd),
        ] {
            let package = |control: &[u8], control_extension: &str| {
                archive(&[
                    ("debian-binary", b"2.0\n"),
                    (&format!("control.tar{control_extension}"), control),
                    (&format!("data.tar.{extension}"), &compress(&data)),
                ])
            };

            let input = package(&control, "");
            assert!(Reader::new(&input[..]).is_ok());
            assert!(read_files(&input[..]).is_err());
            let reader = Reader::with_memory_limit(&input[..], LARGE_MEMORY_LIMIT).unwrap();
            assert_eq!(read_all(reader).unwrap(), expected);

            let input = package(&compress(&control), &format!(".{extension}"));
            assert!(Reader::new(&input[..]).is_err());
            let reader = Reader::with_memory_limit(&input[..], LARGE_MEMORY_LIMIT).unwrap();
            assert_eq!(read_all(reader).unwrap(), expected);
        }
    }

    #[test]
    fn files_can_be_skipped() {
        let input = package(&data_tar(), ".xz");
        let mut reader = Reader::new(&input[..]).unwrap();
        let mut files = reader.files().unwrap();
        files.next_file().unwrap().unwrap();
        let mut file = files.next_file().unwrap().unwrap();
        file.read_exact(&mut [0; 10]).unwrap();
        assert_eq!(files.next_file().unwrap().unwrap().path(), "usr/link");

        let mut files = reader.files().unwrap();
        assert_eq!(files.next_file().unwrap().unwrap().path(), "usr/ö");
        assert!(files.next_file().unwrap().is_none());
    }

    #[test]
    fn truncated_packages_are_errors() {
        for extension in EXTENSIONS {
            let input = package(&data_tar(), extension);
            // The padding of the last member may be missing.
            let end = input.len() - usize::from(input.ends_with(b"\n"));

            for len in 0..end {
                assert!(read_files(&input[..len]).is_err(), "{extension} at {len}");
            }
        }
    }

    #[test]
    fn changed_packages_do_not_panic() {
        for extension in EXTENSIONS {
            let mut input = package(&data_tar(), extension);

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
    fn changed_archives_do_not_panic() {
        // With checksums fixed up, so that what is behind them is reached.
        let original = data_tar();

        for block in (0..original.len()).step_by(512) {
            for at in block..block + 512 {
                for value in [0, b'7', 0x80, 0xff] {
                    let mut data = original.clone();
                    data[at] = value;
                    let mut header =
                        tar::Header::from_byte_slice(&data[block..block + 512]).clone();
                    header.set_cksum();
                    data[block..block + 512].copy_from_slice(header.as_bytes());
                    let _ = read_files(&package(&data, "")[..]);
                }
            }
        }
    }

    #[test]
    fn extension_headers_are_limited() {
        use tar::EntryType::{GNULongLink, GNULongName, XHeader};

        for entry_type in [GNULongName, GNULongLink, XHeader] {
            let size = 2 * 1024 * 1024;
            let mut data = header(entry_type, "x", size as u64).as_bytes().to_vec();
            data.resize(512 + size, b'a');
            let error = read_files(&package(&data, ".xz")[..]).err().unwrap();
            assert!(
                matches!(error.message(), Message::TooLarge { .. }),
                "{error}"
            );
        }
    }

    #[test]
    fn control_file_is_limited() {
        let size = 5 * 1024 * 1024;
        let mut control = header(tar::EntryType::Regular, "control", size)
            .as_bytes()
            .to_vec();
        control.resize(512 + size as usize, b'a');
        let input = archive(&[
            ("debian-binary", b"2.0\n"),
            ("control.tar.xz", &compress(&control, ".xz")),
        ]);
        let error = Reader::new(&input[..]).err().unwrap();
        assert!(matches!(error.message(), Message::ReadingControl));
        let error = error.source().unwrap().downcast_ref::<Error>().unwrap();
        assert!(
            matches!(error.message(), Message::TooLarge { .. }),
            "{error}"
        );
    }

    #[test]
    fn sparse_files_are_errors() {
        // A size which overflows the position of a reader adding to it.
        let mut h = header(tar::EntryType::GNUSparse, "x", u64::MAX - 1024);
        h.as_gnu_mut().unwrap().isextended[0] = 1;
        h.set_cksum();
        let error = read_files(&package(h.as_bytes(), "")[..]).err().unwrap();
        assert!(
            matches!(error.message(), Message::UnsupportedEntry { .. }),
            "{error}"
        );
    }

    #[test]
    fn blank_numeric_fields_are_zero() {
        // Old-style headers with the owner left out, as some packages have.
        fn blank(path: &str, contents: &[u8]) -> Vec<u8> {
            let mut header = tar::Header::new_old();
            header.set_path(path).unwrap();
            header.set_size(contents.len() as u64);
            header.set_mode(0o644);
            header.set_mtime(1);
            header.as_old_mut().gid = *b"        ";
            header.set_cksum();
            let mut data = header.as_bytes().to_vec();
            data.extend(contents);
            data.resize(data.len().next_multiple_of(512) + 1024, 0);
            data
        }

        let input = archive(&[
            ("debian-binary", b"2.0\n"),
            ("control.tar", &blank("./control", CONTROL.as_bytes())),
            ("data.tar", &blank("./usr/x", b"abc")),
        ]);
        let reader = Reader::new(&input[..]).unwrap();
        assert_eq!(reader.name(), "hello");
        let files = read_all(reader).unwrap();
        assert_eq!(files[0].path, "usr/x");
        assert_eq!(files[0].owner, (0, 0, None, None));
        assert_eq!(files[0].contents, b"abc");
    }

    #[test]
    fn pax_size_overrides_the_header() {
        let mut builder = tar::Builder::new(Vec::new());
        builder
            .append_pax_extensions([("size", &b"3"[..])])
            .unwrap();
        let mut data = builder.into_inner().unwrap();
        data.truncate(1024);
        data.extend(header(tar::EntryType::Regular, "a", 0).as_bytes());
        data.extend(b"abc");
        data.resize(2048, 0);
        data.extend(header(tar::EntryType::Regular, "b", 0).as_bytes());

        let files = read_files(&package(&data, "")[..]).unwrap();
        assert_eq!(files[0].contents, b"abc");
        assert_eq!(files[1].path, "b");
    }

    #[test]
    fn package_members() {
        let control = control_tar();
        let control = ("control.tar", &control[..]);
        let data = ("data.tar", &[0; 1024][..]);
        let version = ("debian-binary", &b"2.1\nmore\n"[..]);
        let extra = ("_extra", &b"odd"[..]);

        let read = |members: &[_]| read_files(&archive(members)[..]);

        assert!(read(&[version, extra, control, extra, data, extra]).is_ok());

        for members in [
            &[][..],
            &[control, data],
            &[version, data],
            &[version, data, control],
            &[version, control],
            &[version, ("other", b""), control, data],
            &[("debian-binary", b"3.0\n"), control, data],
            &[("debian-binary", b"2.\n"), control, data],
            &[version, control, ("data.tar.bz2", b"")],
        ] {
            assert!(read(members).is_err(), "{members:?}");
        }

        // The metadata can be read even if the files can't be.
        let input = archive(&[version, control, ("data.tar.lzma", b"")]);
        let mut reader = Reader::new(&input[..]).unwrap();
        assert_eq!(reader.name(), "hello");
        assert!(reader.files().is_err());
        assert!(reader.files().is_err());
    }

    #[test]
    fn reader_and_kind_are_usable_across_threads() {
        fn check<T: Send>(_: T) {}
        let input = package(&data_tar(), ".zst");
        check(Reader::new(Cursor::new(input)).unwrap());
        check(FileKind::File);
    }

    #[test]
    fn read_errors_wrap_the_library_error() {
        let check = |input: &[u8], kind| {
            let mut reader = Reader::new(input).unwrap();
            let mut files = reader.files().unwrap();
            let mut file = files.next_file().unwrap().unwrap();
            let error = std::io::copy(&mut file, &mut std::io::sink()).unwrap_err();
            assert_eq!(error.kind(), kind, "{error:?}");
            assert!(error.get_ref().unwrap().is::<Error>(), "{error:?}");
        };

        // Noise, so that the compressed size is about the same.
        let mut state = 1u32;
        let contents = (0..1_000_000)
            .map(|_| {
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                (state >> 24) as u8
            })
            .collect::<Vec<_>>();
        let mut data = header(tar::EntryType::Regular, "a", contents.len() as u64)
            .as_bytes()
            .to_vec();
        data.extend(contents);
        data.resize(data.len().next_multiple_of(512) + 1024, 0);

        for extension in EXTENSIONS {
            let input = package(&data, extension);
            check(&input[..input.len() - 50_000], ErrorKind::UnexpectedEof);

            // The member is whole, but what it has ends early.
            let compressed = compress(&data, extension);
            let input = archive(&[
                ("debian-binary", b"2.0\n"),
                ("control.tar", &control_tar()),
                (
                    &format!("data.tar{extension}"),
                    &compressed[..compressed.len() - 50_000],
                ),
            ]);
            check(&input, ErrorKind::UnexpectedEof);
        }

        for extension in [".gz", ".xz", ".zst"] {
            let mut input = package(&data, extension);
            let at = input.len() - 100_000;
            input[at..at + 50_000].fill(0xff);
            check(&input, ErrorKind::InvalidData);
        }
    }

    #[test]
    fn input_errors_are_kept() {
        struct Failing<'a>(&'a [u8]);

        impl Read for Failing<'_> {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                match self.0.read(buf)? {
                    0 => Err(std::io::Error::new(ErrorKind::ConnectionReset, "reset")),
                    n => Ok(n),
                }
            }
        }

        for extension in EXTENSIONS {
            let input = package(&data_tar(), extension);
            let error = read_files(Failing(&input[..input.len() - 60])).unwrap_err();
            let mut source = error.source();

            while let Some(error) = source
                && error.to_string() != "reset"
            {
                source = error.source();
            }

            let error = source.unwrap().downcast_ref::<std::io::Error>().unwrap();
            assert_eq!(error.kind(), ErrorKind::ConnectionReset, "{extension}");
        }
    }
}
