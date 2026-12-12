use std::io::{self, Read, Seek, SeekFrom};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use zip::ZipArchive;
use zip::read::ZipFile;

use super::manifest::{self, Manifest, PackageDependency, TargetDeviceFamily};
use crate::Error;
use crate::error::{Context, Message};

pub(super) const MANIFEST: &str = "AppxManifest.xml";
pub(super) const BUNDLE_MANIFEST: &str = "AppxMetadata/AppxBundleManifest.xml";

/// Largest manifest which is read, after decompression.
const MAX_MANIFEST_SIZE: u64 = 4 * 1024 * 1024;

/// Most that is read to open the zip archive, which bounds the size of the
/// central directory held in memory.
const MAX_DIRECTORY_SIZE: u64 = 32 * 1024 * 1024;

/// Reader of a Windows MSIX (`.msix` or `.appx`) package.
///
/// Neither the block map nor the signature of the package is verified, so
/// nothing read from it can be trusted to be what its publisher packaged.
/// Packages with a Windows 8 manifest are not supported.
///
/// A bundle (`.msixbundle` or `.appxbundle`) is an error here. Those hold several
/// packages, which are opened with [`BundleReader`][super::BundleReader].
///
/// # Examples
///
/// ```
/// use std::io::Cursor;
///
/// use kolli::msix::{Architecture, Builder, Reader};
///
/// let mut builder = Builder::new("hello", Architecture::X64);
/// builder.version("1.2.3");
/// builder.insert_file("hello.txt").contents(b"Hello".to_vec());
///
/// let mut package = Vec::new();
/// builder.write_to(&mut package)?;
///
/// let mut reader = Reader::new(Cursor::new(package))?;
/// assert_eq!(reader.name(), "hello");
/// assert_eq!(reader.version(), "1.2.3.0");
///
/// let mut files = reader.files()?;
///
/// while let Some(mut file) = files.next_file()? {
///     println!("{}: {} bytes", file.path(), file.size());
///     std::io::copy(&mut file, &mut std::io::sink())?;
/// }
/// # Ok::<_, Box<dyn std::error::Error>>(())
/// ```
pub struct Reader<R> {
    archive: ZipArchive<Source<R>>,
    manifest: Manifest,
}

impl<R> Reader<R>
where
    R: Read + Seek,
{
    /// Open a package and parse its `AppxManifest.xml`.
    pub fn new(input: R) -> Result<Self, Error> {
        Self::open(input)?.context(Message::UnsupportedBundle)
    }

    /// Open a package, or give `None` if it's a bundle.
    pub(super) fn open(input: R) -> Result<Option<Self>, Error> {
        let mut archive = open_archive(input)?;

        let Some(index) = archive.index_for_name(MANIFEST) else {
            if is_bundle_archive(&archive) {
                return Ok(None);
            }

            return Err(Message::InvalidManifest {
                file: MANIFEST,
                reason: "missing from the package",
            }
            .into());
        };

        let data = read_manifest(&mut archive, index, MANIFEST)?;
        let manifest = manifest::parse(&data)?;
        Ok(Some(Self { archive, manifest }))
    }

    /// The identity name of the package.
    pub fn name(&self) -> &str {
        &self.manifest.identity.name
    }

    /// The version of the package.
    pub fn version(&self) -> &str {
        &self.manifest.identity.version
    }

    /// The processor architecture as stored, such as `x64`. This is `neutral`
    /// if the manifest does not specify one.
    pub fn architecture(&self) -> &str {
        &self.manifest.identity.architecture
    }

    /// The distinguished name of the publisher.
    pub fn publisher(&self) -> &str {
        &self.manifest.identity.publisher
    }

    /// The name of the package as shown to users. This and the other
    /// properties may be a `ms-resource:` reference, which is not resolved.
    pub fn display_name(&self) -> Option<&str> {
        self.manifest.display_name.as_deref()
    }

    /// The name of the publisher as shown to users.
    pub fn publisher_display_name(&self) -> Option<&str> {
        self.manifest.publisher_display_name.as_deref()
    }

    /// The description of the package.
    pub fn description(&self) -> Option<&str> {
        self.manifest.description.as_deref()
    }

    /// The packages this package depends on.
    pub fn dependencies(&self) -> &[PackageDependency] {
        &self.manifest.dependencies
    }

    /// The device families the package targets.
    pub fn target_device_families(&self) -> &[TargetDeviceFamily] {
        &self.manifest.families
    }

    /// The files in the package, in the order they are listed in the zip
    /// archive.
    ///
    /// The contents of the files are not checked against the block map or the
    /// signature.
    pub fn files(&mut self) -> Result<Files<'_, R>, Error> {
        Ok(Files {
            archive: &mut self.archive,
            index: 0,
        })
    }
}

/// Open a zip archive, with a limit on the size of its central directory.
pub(super) fn open_archive<R>(input: R) -> Result<ZipArchive<Source<R>>, Error>
where
    R: Read + Seek,
{
    let budget = Arc::new(AtomicU64::new(MAX_DIRECTORY_SIZE));

    let archive = ZipArchive::new(Source {
        inner: input,
        budget: budget.clone(),
    })
    .context(Message::ReadingPackage)?;

    budget.store(u64::MAX, Ordering::Relaxed);
    Ok(archive)
}

/// Anything with the manifest of a package is taken for one, so that an archive
/// is never both.
pub(super) fn is_bundle_archive<R>(archive: &ZipArchive<Source<R>>) -> bool
where
    R: Read + Seek,
{
    archive.index_for_name(MANIFEST).is_none() && archive.index_for_name(BUNDLE_MANIFEST).is_some()
}

/// Read the manifest at `index`, where `file` is its name in errors.
pub(super) fn read_manifest<R>(
    archive: &mut ZipArchive<Source<R>>,
    index: usize,
    file: &'static str,
) -> Result<Vec<u8>, Error>
where
    R: Read + Seek,
{
    let mut data = Vec::new();

    archive
        .by_index(index)
        .context(Message::ReadingManifest { file })?
        .take(MAX_MANIFEST_SIZE + 1)
        .read_to_end(&mut data)
        .context(Message::ReadingManifest { file })?;

    if data.len() as u64 > MAX_MANIFEST_SIZE {
        return Err(Message::InvalidManifest {
            file,
            reason: "larger than 4 MiB",
        }
        .into());
    }

    Ok(data)
}

/// The files of a package, see [`Reader::files`].
pub struct Files<'a, R> {
    archive: &'a mut ZipArchive<Source<R>>,
    index: usize,
}

impl<R> Files<'_, R>
where
    R: Read + Seek,
{
    /// The next file, or `None` once all of them have been returned.
    pub fn next_file(&mut self) -> Result<Option<File<'_, R>>, Error> {
        self.next_where(|_| true)
    }

    pub(crate) fn next_payload(&mut self) -> Result<Option<File<'_, R>>, Error> {
        self.next_where(|kind| kind == FileKind::Payload)
    }

    fn next_where(
        &mut self,
        filter: impl Fn(FileKind) -> bool,
    ) -> Result<Option<File<'_, R>>, Error> {
        loop {
            let index = self.index;

            if index >= self.archive.len() {
                return Ok(None);
            }

            self.index = index.saturating_add(1);

            let entry = self
                .archive
                .by_index_data(index)
                .context(Message::ReadingPackage)?;

            if entry.is_dir() {
                continue;
            }

            let path = part_path(&entry.name().context(Message::ReadingPackage)?);
            let kind = FileKind::of(&path);

            if !filter(kind) {
                continue;
            }

            let inner = self
                .archive
                .by_index(index)
                .with_context(|| Message::ReadingFile {
                    path: path.clone().into(),
                })?;

            return Ok(Some(File {
                kind,
                path,
                remaining: inner.size(),
                inner,
            }));
        }
    }
}

/// What a file in a package is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum FileKind {
    /// A file which was packaged.
    Payload,
    /// `AppxManifest.xml`.
    Manifest,
    /// `AppxBlockMap.xml`.
    BlockMap,
    /// `[Content_Types].xml`.
    ContentTypes,
    /// `AppxSignature.p7x`.
    Signature,
    /// `AppxMetadata/CodeIntegrity.cat`.
    CodeIntegrity,
}

impl FileKind {
    fn of(path: &str) -> Self {
        let parts = [
            (MANIFEST, Self::Manifest),
            ("AppxBlockMap.xml", Self::BlockMap),
            ("[Content_Types].xml", Self::ContentTypes),
            ("AppxSignature.p7x", Self::Signature),
            ("AppxMetadata/CodeIntegrity.cat", Self::CodeIntegrity),
        ];

        parts
            .into_iter()
            .find(|(part, _)| part.eq_ignore_ascii_case(path))
            .map_or(Self::Payload, |(_, kind)| kind)
    }
}

/// A file in a package, whose contents are read through [`Read`].
///
/// Reading fails if the contents turn out not to have the declared size or
/// checksum, which is only known once the end of them is reached. The
/// [`io::Error`] for a malformed package is of the kind
/// [`InvalidData`][io::ErrorKind::InvalidData] or
/// [`UnexpectedEof`][io::ErrorKind::UnexpectedEof], and wraps an [`Error`].
pub struct File<'a, R>
where
    R: Read,
{
    path: String,
    kind: FileKind,
    remaining: u64,
    inner: ZipFile<'a, Source<R>>,
}

impl<R> File<'_, R>
where
    R: Read,
{
    /// The percent-decoded path of the file.
    ///
    /// The path comes from the package and is untrusted: it may for example
    /// contain `..` components, so check it before using it to write a file.
    pub fn path(&self) -> &str {
        &self.path
    }

    /// What the file is.
    pub fn kind(&self) -> FileKind {
        self.kind
    }

    /// The size of the contents as declared by the package.
    pub fn size(&self) -> u64 {
        self.inner.size()
    }

    /// The size the file takes up in the package.
    pub fn compressed_size(&self) -> u64 {
        self.inner.compressed_size()
    }
}

impl<R> Read for File<'_, R>
where
    R: Read,
{
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }

        let n = match self.inner.read(buf) {
            Ok(n) => n,
            Err(error) => {
                let kind = match error.kind() {
                    io::ErrorKind::InvalidData | io::ErrorKind::InvalidInput => {
                        io::ErrorKind::InvalidData
                    }
                    io::ErrorKind::UnexpectedEof => io::ErrorKind::UnexpectedEof,
                    // Errors from the input are passed on as they are.
                    _ => return Err(error),
                };

                return Err(error)
                    .with_context(|| Message::ReadingFile {
                        path: self.path.clone().into(),
                    })
                    .map_err(|error| io::Error::new(kind, error));
            }
        };

        let Some(remaining) = self.remaining.checked_sub(n as u64) else {
            let path = self.path.clone();
            return Err(malformed(
                io::ErrorKind::InvalidData,
                Message::LargerThanDeclared { path },
            ));
        };

        if n == 0 && remaining != 0 {
            let path = self.path.clone();
            return Err(malformed(
                io::ErrorKind::UnexpectedEof,
                Message::SmallerThanDeclared { path },
            ));
        }

        self.remaining = remaining;
        Ok(n)
    }
}

fn malformed(kind: io::ErrorKind, message: Message) -> io::Error {
    io::Error::new(kind, Error::from(message))
}

/// The input of a [`Reader`], which fails once more than its budget of bytes
/// has been read.
pub(super) struct Source<R> {
    inner: R,
    budget: Arc<AtomicU64>,
}

impl<R> Read for Source<R>
where
    R: Read,
{
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let budget = self.budget.load(Ordering::Relaxed);

        if budget == 0 && !buf.is_empty() {
            return Err(malformed(
                io::ErrorKind::InvalidData,
                Message::DirectoryTooLarge,
            ));
        }

        let len = usize::try_from(budget).map_or(buf.len(), |budget| budget.min(buf.len()));
        let n = self.inner.read(buf.get_mut(..len).unwrap_or_default())?;

        self.budget
            .store(budget.saturating_sub(n as u64), Ordering::Relaxed);

        Ok(n)
    }
}

impl<R> Seek for Source<R>
where
    R: Seek,
{
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.inner.seek(pos)
    }
}

/// The path of the file which a zip entry is named after.
///
/// A `%` which isn't followed by two hex digits is kept, as is the whole name
/// if decoding it doesn't result in UTF-8.
pub(super) fn part_path(name: &str) -> String {
    let mut decoded = Vec::with_capacity(name.len());
    let mut rest = name.as_bytes();

    while let Some((&byte, tail)) = rest.split_first() {
        if byte == b'%'
            && let [high, low, after @ ..] = tail
            && let Some(high) = char::from(*high).to_digit(16)
            && let Some(low) = char::from(*low).to_digit(16)
            && let Ok(value) = u8::try_from(high << 4 | low)
        {
            decoded.push(value);
            rest = after;
            continue;
        }

        decoded.push(byte);
        rest = tail;
    }

    let decoded = String::from_utf8(decoded).unwrap_or_else(|_| name.to_owned());
    let mut path = decoded.as_str();

    while let Some(rest) = path.strip_prefix("./").or_else(|| path.strip_prefix('/')) {
        path = rest;
    }

    path.to_owned()
}

#[cfg(test)]
pub(super) mod tests {
    use std::io::{Cursor, Write};

    use relative_path::RelativePath;
    use zip::write::SimpleFileOptions;
    use zip::{CompressionMethod, ZipWriter};

    use super::*;
    use crate::msix::{Architecture, Builder};

    /// Packages made by Microsoft's tools, see `tests/data/msix/README.md`.
    const LANGUAGE_EN: &[u8] = include_bytes!("../../tests/data/msix/language-en.appx");
    const TEST_WINDOWS: &[u8] = include_bytes!("../../tests/data/msix/TestWindows.msix");

    const NAMESPACE: &str = "http://schemas.microsoft.com/appx/manifest/foundation/windows10";

    type Entry = (String, FileKind, Vec<u8>);

    fn open(data: &[u8]) -> Result<Reader<Cursor<&[u8]>>, Error> {
        Reader::new(Cursor::new(data))
    }

    fn entries(reader: &mut Reader<Cursor<&[u8]>>) -> Vec<Entry> {
        let mut files = reader.files().unwrap();
        let mut out = Vec::new();

        while let Some(mut file) = files.next_file().unwrap() {
            let mut contents = Vec::new();
            file.read_to_end(&mut contents).unwrap();
            assert_eq!(file.size(), contents.len() as u64);
            out.push((file.path().to_owned(), file.kind(), contents));
        }

        out
    }

    fn zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
        let options = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);

        for (name, contents) in entries {
            zip.start_file(*name, options).unwrap();
            zip.write_all(contents).unwrap();
        }

        zip.finish().unwrap().into_inner()
    }

    fn manifest(body: &str) -> String {
        format!(
            r#"<Package xmlns="{NAMESPACE}"><Identity Name="a" Version="1.0.0.0" Publisher="CN=a"/>{body}</Package>"#
        )
    }

    /// A small package written by the builder.
    fn built() -> Vec<u8> {
        let mut builder = Builder::new("hello-tool", Architecture::Arm64);

        builder
            .version("1.2.3")
            .publisher("CN=\"A & B\" <ab>, O=Ünïcode")
            .publisher_display_name("A & B's <tools>")
            .display_name("Hello ✓")
            .description("  Says \"hello\"\n  to the world & more  ");

        builder
            .insert_binary(RelativePath::new("bin/hello.exe"))
            .contents(b"MZ".repeat(200));
        builder
            .insert_file(RelativePath::new("share/with space/ünï [1] 100%.txt"))
            .contents(b"hello\n".to_vec());
        builder.insert_file(RelativePath::new("share/empty"));

        // Replace the default assets to keep the package small.
        for asset in [
            "Assets/StoreLogo.png",
            "Assets/Square44x44Logo.png",
            "Assets/Square150x150Logo.png",
        ] {
            builder
                .insert_file(RelativePath::new(asset))
                .contents(b"png".to_vec());
        }

        let mut out = Vec::new();
        builder.write_to(&mut out).unwrap();
        out
    }

    #[test]
    fn reads_what_the_builder_writes() {
        let data = built();
        let mut reader = open(&data).unwrap();

        assert_eq!(reader.name(), "hello-tool");
        assert_eq!(reader.version(), "1.2.3.0");
        assert_eq!(reader.architecture(), "arm64");
        assert_eq!(reader.publisher(), "CN=\"A & B\" <ab>, O=Ünïcode");
        assert_eq!(reader.publisher_display_name(), Some("A & B's <tools>"));
        assert_eq!(reader.display_name(), Some("Hello ✓"));
        assert_eq!(
            reader.description(),
            Some("  Says \"hello\"\n  to the world & more  ")
        );
        assert!(reader.dependencies().is_empty());

        let [family] = reader.target_device_families() else {
            panic!("expected one device family");
        };

        assert_eq!(family.name(), "Windows.Desktop");
        assert_eq!(family.min_version(), Some("10.0.17763.0"));
        assert_eq!(family.max_version_tested(), Some("10.0.22621.0"));

        let entries = entries(&mut reader);

        let summary = entries
            .iter()
            .map(|(path, kind, _)| (path.as_str(), *kind))
            .collect::<Vec<_>>();

        assert_eq!(
            summary,
            [
                ("Assets/Square150x150Logo.png", FileKind::Payload),
                ("Assets/Square44x44Logo.png", FileKind::Payload),
                ("Assets/StoreLogo.png", FileKind::Payload),
                ("bin/hello.exe", FileKind::Payload),
                ("share/empty", FileKind::Payload),
                ("share/with space/ünï [1] 100%.txt", FileKind::Payload),
                ("AppxManifest.xml", FileKind::Manifest),
                ("AppxBlockMap.xml", FileKind::BlockMap),
                ("[Content_Types].xml", FileKind::ContentTypes),
            ]
        );

        let contents = |path: &str| &entries.iter().find(|e| e.0 == path).unwrap().2;

        assert_eq!(*contents("bin/hello.exe"), b"MZ".repeat(200));
        assert_eq!(*contents("share/with space/ünï [1] 100%.txt"), b"hello\n");
        assert_eq!(*contents("share/empty"), b"");
    }

    #[test]
    fn reads_a_signed_resource_package() {
        let mut reader = open(LANGUAGE_EN).unwrap();

        assert_eq!(reader.name(), "b12bc6ce-be37-44c5-b058-2b1cf98befd9");
        assert_eq!(reader.version(), "0.1.1.0");
        assert_eq!(reader.architecture(), "neutral");
        assert_eq!(
            reader.publisher(),
            "CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US"
        );
        assert_eq!(reader.display_name(), Some("PhotoLab"));
        assert_eq!(
            reader.publisher_display_name(),
            Some("Microsoft Corporation")
        );
        assert_eq!(reader.description(), None);
        assert_eq!(
            reader.target_device_families()[0].name(),
            "Windows.Universal"
        );

        let summary = entries(&mut reader)
            .into_iter()
            .map(|(path, kind, contents)| (path, kind, contents.len()))
            .collect::<Vec<_>>();

        let expected = [
            ("resources.pri", FileKind::Payload, 856),
            ("AppxManifest.xml", FileKind::Manifest, 821),
            ("AppxBlockMap.xml", FileKind::BlockMap, 447),
            ("[Content_Types].xml", FileKind::ContentTypes, 463),
            ("AppxSignature.p7x", FileKind::Signature, 1788),
        ];

        assert_eq!(
            summary,
            expected.map(|(path, kind, len)| (path.to_owned(), kind, len))
        );
    }

    #[test]
    fn reads_an_msix_with_several_device_families() {
        let mut reader = open(TEST_WINDOWS).unwrap();

        assert_eq!(reader.name(), "BestAppExtension");
        assert_eq!(reader.version(), "1.0.0.0");
        assert_eq!(reader.publisher(), "CN=awesomepublisher");
        assert_eq!(reader.display_name(), Some("Best App Extension"));
        assert_eq!(
            reader.description(),
            Some("This is an extension package to my app")
        );

        let families = reader
            .target_device_families()
            .iter()
            .map(TargetDeviceFamily::name)
            .collect::<Vec<_>>();

        assert_eq!(
            families,
            ["Windows8.Desktop", "Windows7.Desktop", "Windows.Universal"]
        );

        let entries = entries(&mut reader);
        assert_eq!(entries[0].0, "README.txt");
        assert_eq!(entries[0].2.len(), 59);
    }

    #[test]
    fn matches_by_namespace_and_resolves_references() {
        let xml = format!(
            r#"<?xml version="1.0"?>
<f:Package xmlns:f="{NAMESPACE}" xmlns:o="urn:other">
  <o:Identity Name="wrong"/>
  <f:Identity Name="a&amp;b" Version="1.0.0.0" Publisher="CN=&#x41;&apos;"/>
  <f:Properties>
    <o:Description>wrong</o:Description>
    <f:DisplayName>&lt;&#65;<![CDATA[&amp;]]>&gt;</f:DisplayName>
    <f:PublisherDisplayName/>
  </f:Properties>
  <f:Dependencies>
    <o:PackageDependency Name="wrong"/>
    <f:PackageDependency Name="Lib" MinVersion="14.0.0.0" Publisher="CN=Lib"/>
    <f:PackageDependency Name="Other"></f:PackageDependency>
  </f:Dependencies>
  <o:Properties><f:Description>wrong</f:Description></o:Properties>
</f:Package>"#
        );

        let data = zip(&[("AppxManifest.xml", xml.as_bytes())]);
        let reader = open(&data).unwrap();

        assert_eq!(reader.name(), "a&b");
        assert_eq!(reader.publisher(), "CN=A'");
        assert_eq!(reader.display_name(), Some("<A&amp;>"));
        assert_eq!(reader.publisher_display_name(), Some(""));
        assert_eq!(reader.description(), None);

        let [lib, other] = reader.dependencies() else {
            panic!("expected two dependencies");
        };

        assert_eq!(lib.name(), "Lib");
        assert_eq!(lib.min_version(), Some("14.0.0.0"));
        assert_eq!(lib.publisher(), Some("CN=Lib"));
        assert_eq!(other.name(), "Other");
        assert_eq!(other.min_version(), None);
        assert_eq!(other.publisher(), None);
    }

    #[test]
    fn reads_utf16_manifests() {
        let xml = manifest("<Properties><Description>✓ 𝄞</Description></Properties>");

        for bytes in [u16::to_le_bytes, u16::to_be_bytes] {
            let encoded = [0xfeff]
                .into_iter()
                .chain(xml.encode_utf16())
                .flat_map(bytes)
                .collect::<Vec<_>>();

            let data = zip(&[("AppxManifest.xml", &encoded)]);
            assert_eq!(open(&data).unwrap().description(), Some("✓ 𝄞"));
        }
    }

    #[test]
    fn decodes_part_names() {
        let xml = manifest("");

        let data = zip(&[
            ("AppxManifest.xml", xml.as_bytes()),
            ("VFS/Notepad%2B%2B/a%20b.txt", b""),
            ("%E0%A4%AE/shape%255B1%255D.svg", b""),
            ("100%/%zz/%4", b""),
            ("not-utf-8-%FF", b""),
            ("./dot", b""),
            ("/root", b""),
            ("%2E%2E/up", b""),
            ("AppxMetadata/CodeIntegrity.cat", b""),
        ]);

        let paths = entries(&mut open(&data).unwrap())
            .into_iter()
            .skip(1)
            .map(|(path, kind, _)| (path, kind == FileKind::Payload))
            .collect::<Vec<_>>();

        let expected = [
            ("VFS/Notepad++/a b.txt", true),
            ("म/shape%5B1%5D.svg", true),
            ("100%/%zz/%4", true),
            ("not-utf-8-%FF", true),
            ("dot", true),
            ("root", true),
            ("../up", true),
            ("AppxMetadata/CodeIntegrity.cat", false),
        ];

        assert_eq!(
            paths,
            expected.map(|(path, payload)| (path.to_owned(), payload))
        );
    }

    #[test]
    fn skips_directories_and_unread_contents() {
        let xml = manifest("");
        let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
        let options = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);

        zip.add_directory("dir", options).unwrap();

        for (name, contents) in [
            ("dir/a", &b"first"[..]),
            ("dir/b", b"second"),
            ("AppxManifest.xml", xml.as_bytes()),
        ] {
            zip.start_file(name, options).unwrap();
            zip.write_all(contents).unwrap();
        }

        let data = zip.finish().unwrap().into_inner();
        let mut reader = open(&data).unwrap();
        let mut files = reader.files().unwrap();

        let mut first = files.next_file().unwrap().unwrap();
        assert_eq!(first.path(), "dir/a");
        let mut byte = [0];
        first.read_exact(&mut byte).unwrap();
        drop(first);

        let mut second = files.next_file().unwrap().unwrap();
        assert_eq!(second.path(), "dir/b");
        assert!(second.compressed_size() > 0);
        let mut contents = String::new();
        second.read_to_string(&mut contents).unwrap();
        assert_eq!(contents, "second");
        drop(second);

        assert_eq!(
            files.next_file().unwrap().unwrap().path(),
            "AppxManifest.xml"
        );
        assert!(files.next_file().unwrap().is_none());
        assert!(files.next_file().unwrap().is_none());
    }

    #[test]
    fn rejects_contents_of_the_wrong_size() {
        let xml = manifest("");
        let payload = [b'x'; 100];

        for declared in [99u32, 101] {
            let mut data = zip(&[("AppxManifest.xml", xml.as_bytes()), ("a", &payload)]);

            // Change the uncompressed size in the central directory entry of
            // the last file.
            let entry = data.windows(4).rposition(|w| w == b"PK\x01\x02").unwrap();
            data[entry + 24..entry + 28].copy_from_slice(&declared.to_le_bytes());

            let mut reader = open(&data).unwrap();
            let mut files = reader.files().unwrap();
            files.next_file().unwrap().unwrap();
            let mut file = files.next_file().unwrap().unwrap();
            let error = file.read_to_end(&mut Vec::new()).unwrap_err();

            let kind = if declared < 100 {
                io::ErrorKind::InvalidData
            } else {
                io::ErrorKind::UnexpectedEof
            };

            assert_eq!(error.kind(), kind, "{declared}: {error}");
            assert!(error.get_ref().unwrap().is::<Error>(), "{error:?}");
        }
    }

    #[test]
    fn rejects_bad_packages() {
        let error = |data: &[u8]| open(data).err().expect("package to be rejected");

        assert!(matches!(error(b"").message(), Message::ReadingPackage));
        assert!(matches!(
            error(b"not a zip file").message(),
            Message::ReadingPackage
        ));

        let bundle = zip(&[("AppxMetadata/AppxBundleManifest.xml", b"<Bundle/>")]);
        assert!(matches!(
            error(&bundle).message(),
            Message::UnsupportedBundle
        ));

        assert_eq!(
            error(&zip(&[("a", b"")])).to_string(),
            "invalid AppxManifest.xml: missing from the package"
        );

        let large = manifest(&" ".repeat(MAX_MANIFEST_SIZE as usize));

        let manifests = [
            large,
            String::new(),
            String::from("<Package/>"),
            format!(r#"<Package xmlns="{NAMESPACE}"/>"#),
            format!(r#"<Package xmlns="{NAMESPACE}"><Identity Name="a"/></Package>"#),
            format!("<!DOCTYPE Package []>{}", manifest("")),
            format!("{}{}", manifest(""), manifest("")),
            manifest("<Identity Name=\"b\" Version=\"1\" Publisher=\"b\"/>"),
            manifest("<Properties><DisplayName>&unknown;</DisplayName></Properties>"),
            manifest("<Properties><DisplayName></Wrong></Properties>"),
            manifest("<Dependencies><PackageDependency/></Dependencies>"),
            manifest("").replace("CN=a", "&unknown;"),
            manifest("").replace("</Package>", ""),
            manifest(&"<a>".repeat(100_000)),
        ];

        for xml in manifests {
            let data = zip(&[("AppxManifest.xml", xml.as_bytes())]);
            let error = error(&data);

            assert!(
                matches!(
                    error.message(),
                    Message::InvalidManifest { .. } | Message::ReadingManifest { .. }
                ),
                "{error:?}"
            );
        }
    }

    #[test]
    fn limits_how_much_is_read_while_opening() {
        let mut source = Source {
            inner: &[0u8; 8][..],
            budget: Arc::new(AtomicU64::new(6)),
        };

        let mut buf = [0; 4];
        assert_eq!(source.read(&mut buf).unwrap(), 4);
        assert_eq!(source.read(&mut buf).unwrap(), 2);
        assert!(source.read(&mut buf).is_err());
    }

    /// Read everything which can be read, carrying on past errors.
    fn exercise(data: &[u8]) {
        let Ok(mut reader) = open(data) else {
            return;
        };

        let mut files = reader.files().unwrap();

        loop {
            match files.next_file() {
                Ok(Some(mut file)) => {
                    let _ = io::copy(&mut file, &mut io::sink());
                }
                Ok(None) => break,
                Err(..) => {}
            }
        }
    }

    /// Call `f` with every truncation of `data` and with changes to each of its
    /// bytes.
    pub(in crate::msix) fn corrupt(data: &[u8], f: impl Fn(&[u8])) {
        for len in 0..data.len() {
            f(&data[..len]);
        }

        let mut changed = data.to_vec();

        for (index, &byte) in data.iter().enumerate() {
            for value in [0x00, 0x01, 0x7f, 0xff, byte ^ 0x01, byte ^ 0x80] {
                changed[index] = value;
                f(&changed);
            }

            changed[index] = byte;
        }
    }

    #[test]
    fn survives_corrupt_packages() {
        for data in [LANGUAGE_EN, TEST_WINDOWS, &built()] {
            corrupt(data, exercise);
        }
    }

    #[test]
    fn survives_corrupt_manifests() {
        // Changes to a manifest inside a package are caught by its checksum, so
        // corrupt one before it is packaged.
        let xml = manifest(
            r#"<Properties><DisplayName>a&amp;&#65;<![CDATA[b]]></DisplayName></Properties><Dependencies><PackageDependency Name="b"/><!-- c --></Dependencies>"#,
        );

        corrupt(xml.as_bytes(), |data| {
            let _ = manifest::parse(data);
        });
    }
}
