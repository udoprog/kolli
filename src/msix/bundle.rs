use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::io::{self, Read, Seek, SeekFrom};

use quick_xml::events::BytesStart;
use zip::{CompressionMethod, ZipArchive};

use super::manifest::{self, Document, Problem, attribute, required};
use super::reader::{self, BUNDLE_MANIFEST, Reader, Source};
use crate::Error;
use crate::error::{Context, Message};

/// What the manifest is called in errors.
const FILE: &str = "AppxBundleManifest.xml";

/// The namespaces of the elements of a bundle manifest. Newer ones are mixed
/// with older ones in the same manifest, such as for stub packages.
const NAMESPACES: [&str; 5] = [
    "http://schemas.microsoft.com/appx/2013/bundle",
    "http://schemas.microsoft.com/appx/2016/bundle",
    "http://schemas.microsoft.com/appx/2017/bundle",
    "http://schemas.microsoft.com/appx/2018/bundle",
    "http://schemas.microsoft.com/appx/2019/bundle",
];

/// Most packages in a bundle, which is also the limit in Microsoft's schema.
const MAX_PACKAGES: usize = 10_000;

/// Check whether an input is an MSIX bundle (`.msixbundle` or `.appxbundle`)
/// rather than a package.
///
/// The input is left at its start. It's an error if it is not a zip archive,
/// which includes encrypted bundles (`.emsixbundle`).
///
/// # Examples
///
/// ```
/// use std::io::Cursor;
///
/// use kolli::msix::{self, Architecture, Builder};
///
/// let mut package = Vec::new();
/// Builder::new("hello", Architecture::X64).write_to(&mut package)?;
///
/// assert!(!msix::is_bundle(&mut Cursor::new(package))?);
/// # Ok::<_, Box<dyn std::error::Error>>(())
/// ```
pub fn is_bundle<R>(input: &mut R) -> Result<bool, Error>
where
    R: Read + Seek,
{
    let result = reader::open_archive(&mut *input).map(|a| reader::is_bundle_archive(&a));

    input
        .seek(SeekFrom::Start(0))
        .context(Message::ReadingPackage)?;

    result
}

/// Reader of a Windows MSIX bundle (`.msixbundle` or `.appxbundle`).
///
/// A bundle holds a package for each architecture, and may have resource
/// packages for languages and scales. Which of them to use is up to the caller.
/// They are read in place, so opening one doesn't load it into memory.
///
/// The bundle is untrusted. Where its manifest says that a package is has to
/// match the zip archive, but nothing verifies its block map or signature. The
/// checksum which the zip archive has for a whole package isn't verified either,
/// only those of the files in the package as they are read.
///
/// # Examples
///
/// ```no_run
/// use std::fs::File;
///
/// use kolli::msix::{BundleReader, PackageKind};
///
/// let mut bundle = BundleReader::new(File::open("hello.msixbundle")?)?;
///
/// let index = bundle.packages().iter().position(|package| {
///     package.kind() == PackageKind::Application
///         && package.architecture() == "x64"
///         && !package.is_stub()
/// });
///
/// if let Some(index) = index {
///     let mut reader = bundle.open_package(index)?;
///     let mut files = reader.files()?;
///
///     while let Some(file) = files.next_file()? {
///         println!("{}: {} bytes", file.path(), file.size());
///     }
/// }
/// # Ok::<_, Box<dyn std::error::Error>>(())
/// ```
pub struct BundleReader<R> {
    input: R,
    identity: Identity,
    packages: Vec<BundlePackage>,
}

impl<R> BundleReader<R>
where
    R: Read + Seek,
{
    /// Open a bundle and parse its `AppxBundleManifest.xml`.
    pub fn new(mut input: R) -> Result<Self, Error> {
        let mut archive = reader::open_archive(&mut input)?;

        let index = reader::is_bundle_archive(&archive)
            .then(|| archive.index_for_name(BUNDLE_MANIFEST))
            .flatten()
            .context(Message::NotBundle)?;

        let data = reader::read_manifest(&mut archive, index, FILE)?;
        let manifest = parse(&data)?;
        let packages = locate(&mut archive, manifest.packages)?;

        Ok(Self {
            input,
            identity: manifest.identity,
            packages,
        })
    }

    /// The identity name of the bundle.
    pub fn name(&self) -> &str {
        &self.identity.name
    }

    /// The version of the bundle, which may differ from that of its packages.
    pub fn version(&self) -> &str {
        &self.identity.version
    }

    /// The distinguished name of the publisher.
    pub fn publisher(&self) -> &str {
        &self.identity.publisher
    }

    /// The packages of the bundle, in the order its manifest lists them.
    pub fn packages(&self) -> &[BundlePackage] {
        &self.packages
    }

    /// Open the package at `index` in [`packages`][Self::packages].
    ///
    /// It's an error if the package is compressed, is itself a bundle or is
    /// stored outside of the bundle.
    ///
    /// What the package says about itself isn't compared with what the bundle
    /// says about it, so its [`architecture`][Reader::architecture] for example
    /// may be another one.
    pub fn open_package(&mut self, index: usize) -> Result<Reader<Window<&mut R>>, Error> {
        open(&mut self.input, &self.packages, index)
    }

    /// Open a package like [`open_package`][Self::open_package], and let it own
    /// the input.
    pub fn into_package(self, index: usize) -> Result<Reader<Window<R>>, Error> {
        open(self.input, &self.packages, index)
    }
}

fn open<R>(input: R, packages: &[BundlePackage], index: usize) -> Result<Reader<Window<R>>, Error>
where
    R: Read + Seek,
{
    let package = packages
        .get(index)
        .context(Message::MissingBundlePackage { index })?;

    let unsupported = |reason| Message::UnsupportedBundlePackage {
        path: package.file_name.clone(),
        reason,
    };

    let (start, len) = match package.location {
        Location::Stored { start, len } => (start, len),
        Location::Compressed => return Err(unsupported("it is compressed").into()),
        Location::Encrypted => return Err(unsupported("it is encrypted").into()),
        Location::Outside => return Err(unsupported("it is stored outside of the bundle").into()),
    };

    let opening = || Message::OpeningBundlePackage {
        path: package.file_name.clone(),
    };

    Reader::open(Window::new(input, start, len).with_context(opening)?)
        .with_context(opening)?
        .with_context(|| unsupported("it is itself a bundle"))
}

/// A package in a bundle.
#[derive(Clone, Debug)]
pub struct BundlePackage {
    file_name: String,
    kind: PackageKind,
    architecture: String,
    version: String,
    size: Option<u64>,
    stub: bool,
    location: Location,
}

impl BundlePackage {
    /// The file name of the package.
    ///
    /// This may be a path with several components, which are separated by `/`.
    /// None of them are `..`, and the path is never absolute.
    pub fn file_name(&self) -> &str {
        &self.file_name
    }

    /// What the package is for.
    pub fn kind(&self) -> PackageKind {
        self.kind
    }

    /// The processor architecture as stored, such as `x64`. This is `neutral` if
    /// the manifest does not specify one.
    pub fn architecture(&self) -> &str {
        &self.architecture
    }

    /// The version of the package.
    pub fn version(&self) -> &str {
        &self.version
    }

    /// The size of the package in bytes.
    ///
    /// If the package is compressed this is what it takes up in the bundle, and
    /// it's only missing for some packages stored outside of the bundle.
    pub fn size(&self) -> Option<u64> {
        self.size
    }

    /// Whether this is a stub, which is a smaller version of the application
    /// that can be installed in place of the full one.
    ///
    /// There may be a stub of the same architecture as a full package.
    pub fn is_stub(&self) -> bool {
        self.stub
    }
}

/// What a package in a bundle is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PackageKind {
    /// The application itself.
    Application,
    /// Resources used by the application, such as for a language or a scale.
    Resource,
}

#[derive(Clone, Copy, Debug)]
enum Location {
    Stored { start: u64, len: u64 },
    Compressed,
    Encrypted,
    Outside,
}

/// The part of a bundle which holds a package, as the input of its [`Reader`].
pub struct Window<R> {
    inner: R,
    start: u64,
    len: u64,
    position: u64,
}

impl<R> Window<R>
where
    R: Seek,
{
    fn new(mut inner: R, start: u64, len: u64) -> io::Result<Self> {
        inner.seek(SeekFrom::Start(start))?;

        Ok(Self {
            inner,
            start,
            len,
            position: 0,
        })
    }
}

impl<R> Read for Window<R>
where
    R: Read,
{
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let remaining = self.len.saturating_sub(self.position);
        let len = usize::try_from(remaining).map_or(buf.len(), |len| len.min(buf.len()));

        // Also where the position is past the end, which may be anywhere in the
        // inner input.
        if len == 0 {
            return Ok(0);
        }

        let n = self.inner.read(buf.get_mut(..len).unwrap_or_default())?;
        self.position = self.position.saturating_add(n as u64);
        Ok(n)
    }
}

impl<R> Seek for Window<R>
where
    R: Seek,
{
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        let position = match pos {
            SeekFrom::Start(position) => Some(position),
            SeekFrom::End(offset) => self.len.checked_add_signed(offset),
            SeekFrom::Current(offset) => self.position.checked_add_signed(offset),
        };

        let (position, absolute) = position
            .and_then(|position| Some((position, self.start.checked_add(position)?)))
            .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;

        self.inner.seek(SeekFrom::Start(absolute))?;
        self.position = position;
        Ok(position)
    }
}

/// Find the packages of a manifest in the bundle.
fn locate<R>(
    archive: &mut ZipArchive<Source<R>>,
    listed: Vec<Listed>,
) -> Result<Vec<BundlePackage>, Error>
where
    R: Read + Seek,
{
    if archive.has_duplicate_names() {
        return Err(Message::InvalidBundle {
            reason: "more than one file with the same name",
        }
        .into());
    }

    // Keeps a package from covering other files or the central directory, which
    // also is what keeps it inside of the input.
    if archive
        .has_overlapping_entries()
        .context(Message::ReadingPackage)?
    {
        return Err(Message::InvalidBundle {
            reason: "files overlap",
        }
        .into());
    }

    let mut entries = HashMap::with_capacity(listed.len());

    for package in &listed {
        if entries.insert(key(&package.file_name), None).is_some() {
            return Err(package.invalid("listed more than once"));
        }
    }

    for index in 0..archive.len() {
        let entry = archive
            .by_index_data(index)
            .context(Message::ReadingPackage)?;
        let path = reader::part_path(&entry.name().context(Message::ReadingPackage)?);

        if let Entry::Occupied(mut occupied) = entries.entry(key(&path))
            && occupied.insert(Some(index)).is_some()
        {
            return Err(Message::InvalidBundlePackage {
                path,
                reason: "more than one file with its name",
            }
            .into());
        }
    }

    let mut packages = Vec::with_capacity(listed.len());

    for package in listed {
        let index = entries.get(&key(&package.file_name)).copied().flatten();

        let location = match index {
            Some(index) => {
                let entry = archive
                    .by_index_raw(index)
                    .context(Message::ReadingPackage)?;

                let start = entry.data_start().context(Message::ReadingPackage)?;
                let len = entry.compressed_size();

                if package.offset != Some(start) {
                    return Err(package.invalid("`Offset` is not where it is stored"));
                }

                if package.size != Some(len) {
                    return Err(package.invalid("`Size` is not the size it is stored with"));
                }

                if entry.encrypted() {
                    Location::Encrypted
                } else if entry.compression() != CompressionMethod::Stored {
                    Location::Compressed
                } else if entry.size() != len {
                    return Err(package.invalid("stored with two different sizes"));
                } else {
                    Location::Stored { start, len }
                }
            }
            // Packages stored outside of the bundle have no offset.
            None if matches!(package.offset, None | Some(0)) => Location::Outside,
            None => return Err(package.invalid("missing from the bundle")),
        };

        packages.push(BundlePackage {
            file_name: package.file_name,
            kind: package.kind,
            architecture: package.architecture,
            version: package.version,
            size: package.size,
            stub: package.stub,
            location,
        });
    }

    Ok(packages)
}

/// What two file names have in common if they name the same file, since case
/// makes no difference to the names of files in a package.
fn key(path: &str) -> String {
    path.to_ascii_lowercase()
}

struct Manifest {
    identity: Identity,
    packages: Vec<Listed>,
}

struct Identity {
    name: String,
    version: String,
    publisher: String,
}

/// A package as the manifest describes it.
struct Listed {
    file_name: String,
    kind: PackageKind,
    architecture: String,
    version: String,
    offset: Option<u64>,
    size: Option<u64>,
    stub: bool,
}

impl Listed {
    fn parse(start: &BytesStart<'_>) -> Result<Self, Problem> {
        let file_name = required(start, "FileName", "`Package` has no `FileName`")?;

        Ok(Self {
            file_name: relative_path(&file_name)
                .ok_or(Problem::Invalid("`FileName` is not a relative path"))?,
            kind: match attribute(start, "Type")?.as_deref() {
                Some("application") => PackageKind::Application,
                Some("resource") | None => PackageKind::Resource,
                Some(..) => return Err(Problem::Invalid("unknown `Type` of `Package`")),
            },
            architecture: attribute(start, "Architecture")?
                .unwrap_or_else(|| String::from("neutral")),
            version: required(start, "Version", "`Package` has no `Version`")?,
            offset: number(start, "Offset", "`Offset` is not a number")?,
            size: number(start, "Size", "`Size` is not a number")?,
            stub: match attribute(start, "IsStub")?.as_deref().map(str::trim) {
                Some("true" | "1") => true,
                Some("false" | "0") | None => false,
                Some(..) => return Err(Problem::Invalid("`IsStub` is not a boolean")),
            },
        })
    }

    fn invalid(&self, reason: &'static str) -> Error {
        Message::InvalidBundlePackage {
            path: self.file_name.clone(),
            reason,
        }
        .into()
    }
}

fn number(
    start: &BytesStart<'_>,
    name: &str,
    reason: &'static str,
) -> Result<Option<u64>, Problem> {
    attribute(start, name)?
        .map(|value| value.trim().parse())
        .transpose()
        .map_err(|_| Problem::Invalid(reason))
}

/// Convert a file name to a path separated by `/`, if it's one which stays
/// inside of the directory it is relative to on any system.
fn relative_path(file_name: &str) -> Option<String> {
    let path = file_name.replace('\\', "/");

    // Windows ignores dots and spaces at the end of a component.
    let valid = path.split('/').all(|component| {
        !component.trim_matches(['.', ' ']).is_empty()
            && !component.contains(['<', '>', ':', '"', '|', '?', '*'])
            && !component.contains(char::is_control)
    });

    valid.then_some(path)
}

#[derive(Clone, Copy)]
enum Element {
    Bundle,
    Packages,
    Other,
}

#[derive(Default)]
struct Parser {
    bundle: bool,
    identity: Option<Identity>,
    packages: Vec<Listed>,
}

impl Document for Parser {
    type Element = Element;

    fn element(
        &mut self,
        parent: Option<Element>,
        namespace: Option<&str>,
        start: &BytesStart<'_>,
    ) -> Result<Element, Problem> {
        let name = start.local_name();
        let name = name.as_ref();
        let known = namespace.is_some_and(|namespace| NAMESPACES.contains(&namespace));

        let Some(parent) = parent else {
            if self.bundle || !known || name != "Bundle" {
                return Err(Problem::Invalid("expected a single `Bundle` root element"));
            }

            self.bundle = true;
            return Ok(Element::Bundle);
        };

        if !known {
            return Ok(Element::Other);
        }

        // The packages in an `OptionalBundle` belong to another bundle.
        Ok(match (parent, name) {
            (Element::Bundle, "Identity") => {
                if self.identity.is_some() {
                    return Err(Problem::Invalid("more than one `Identity`"));
                }

                self.identity = Some(Identity {
                    name: required(start, "Name", "`Identity` has no `Name`")?,
                    version: required(start, "Version", "`Identity` has no `Version`")?,
                    publisher: required(start, "Publisher", "`Identity` has no `Publisher`")?,
                });

                Element::Other
            }
            (Element::Bundle, "Packages") => Element::Packages,
            (Element::Packages, "Package") => {
                if self.packages.len() >= MAX_PACKAGES {
                    return Err(Problem::Invalid("more than 10000 packages"));
                }

                self.packages.push(Listed::parse(start)?);
                Element::Other
            }
            _ => Element::Other,
        })
    }
}

fn parse(data: &[u8]) -> Result<Manifest, Error> {
    let mut parser = Parser::default();
    manifest::read(data, FILE, &mut parser)?;

    let invalid = |reason| Message::InvalidManifest { file: FILE, reason };

    if parser.packages.is_empty() {
        return Err(invalid("no packages").into());
    }

    Ok(Manifest {
        identity: parser.identity.context(invalid("missing `Identity`"))?,
        packages: parser.packages,
    })
}

#[cfg(test)]
mod tests {
    use std::io::{Cursor, Write};

    use zip::ZipWriter;
    use zip::write::SimpleFileOptions;

    use super::reader::tests::corrupt;
    use super::*;
    use crate::msix::{Architecture, Builder};

    const IDENTITY: &str = r#"<Identity Name="hello" Version="2.0.0.0" Publisher="CN=a"/>"#;

    /// The parts of a `Package` element which tests replace.
    const X64: &str = r#"Type="application" Version="1.2.3.0" Architecture="x64""#;
    const ARM64: &str = r#"Type="application" Version="1.2.3.0" Architecture="arm64""#;

    fn open(data: &[u8]) -> Result<BundleReader<Cursor<&[u8]>>, Error> {
        BundleReader::new(Cursor::new(data))
    }

    #[track_caller]
    fn error(data: &[u8]) -> Error {
        open(data).err().expect("bundle to be rejected")
    }

    fn package(architecture: Architecture) -> Vec<u8> {
        let mut builder = Builder::new("hello", architecture);
        builder.version("1.2.3");
        builder
            .insert_file("hello.txt")
            .contents(b"Hello ".repeat(100));

        // Replace the default assets to keep the package small.
        for asset in [
            "Assets/StoreLogo.png",
            "Assets/Square44x44Logo.png",
            "Assets/Square150x150Logo.png",
        ] {
            builder.insert_file(asset).contents(b"png".to_vec());
        }

        let mut out = Vec::new();
        builder.write_to(&mut out).unwrap();
        out
    }

    fn zip(entries: &[(&str, &[u8], CompressionMethod)]) -> Vec<u8> {
        let mut zip = ZipWriter::new(Cursor::new(Vec::new()));

        for (name, contents, method) in entries {
            let options = SimpleFileOptions::default().compression_method(*method);
            zip.start_file(*name, options).unwrap();
            zip.write_all(contents).unwrap();
        }

        zip.finish().unwrap().into_inner()
    }

    fn manifest(packages: &str) -> String {
        format!(
            r#"<Bundle xmlns="{}" xmlns:b5="{}" SchemaVersion="5.0">{IDENTITY}<Packages>{packages}</Packages></Bundle>"#,
            NAMESPACES[0], NAMESPACES[4],
        )
    }

    /// Make a bundle of `files`, where `packages` is given where each of them is
    /// stored and returns the `Package` elements.
    fn bundle_with(
        files: &[(&str, &[u8], CompressionMethod)],
        packages: impl FnOnce(&[(u64, u64)]) -> String,
    ) -> Vec<u8> {
        let mut archive = ZipArchive::new(Cursor::new(zip(files))).unwrap();

        let ranges = (0..files.len())
            .map(|index| {
                let file = archive.by_index_raw(index).unwrap();
                (file.data_start().unwrap(), file.compressed_size())
            })
            .collect::<Vec<_>>();

        let xml = manifest(&packages(&ranges));
        let mut files = files.to_vec();
        files.push((BUNDLE_MANIFEST, xml.as_bytes(), CompressionMethod::Deflated));
        zip(&files)
    }

    fn element(name: &str, attributes: &str, (offset, size): (u64, u64)) -> String {
        format!(r#"<Package {attributes} FileName="{name}" Offset="{offset}" Size="{size}"/>"#)
    }

    /// A bundle with one package, whose element is changed by `change`.
    fn single(change: impl FnOnce(String, u64, u64) -> String) -> Vec<u8> {
        let package = package(Architecture::X64);

        bundle_with(
            &[("x64.msix", &package, CompressionMethod::Stored)],
            |ranges| {
                let (offset, size) = ranges[0];
                change(element("x64.msix", X64, ranges[0]), offset, size)
            },
        )
    }

    /// A bundle with two architectures and a resource package, which the
    /// manifest has in another order than the zip archive.
    fn bundle() -> Vec<u8> {
        let x64 = package(Architecture::X64);
        let arm64 = package(Architecture::Arm64);
        let resources = include_bytes!("../../tests/data/msix/language-en.appx");

        bundle_with(
            &[
                ("x64.msix", &x64, CompressionMethod::Stored),
                ("arm64.msix", &arm64, CompressionMethod::Stored),
                ("language-en.appx", resources, CompressionMethod::Stored),
            ],
            |ranges| {
                [
                    element("language-en.appx", r#"Version="0.1.1.0""#, ranges[2]),
                    element("arm64.msix", ARM64, ranges[1]),
                    element("x64.msix", X64, ranges[0]),
                ]
                .concat()
            },
        )
    }

    fn contents<R>(reader: &mut Reader<R>, path: &str) -> Vec<u8>
    where
        R: Read + Seek,
    {
        let mut files = reader.files().unwrap();

        while let Some(mut file) = files.next_file().unwrap() {
            if file.path() == path {
                let mut out = Vec::new();
                file.read_to_end(&mut out).unwrap();
                return out;
            }
        }

        panic!("missing {path}");
    }

    #[test]
    fn lists_and_opens_packages() {
        let data = bundle();
        let mut bundle = open(&data).unwrap();

        assert_eq!(bundle.name(), "hello");
        assert_eq!(bundle.version(), "2.0.0.0");
        assert_eq!(bundle.publisher(), "CN=a");

        let packages = bundle
            .packages()
            .iter()
            .map(|p| (p.file_name(), p.kind(), p.architecture(), p.version()))
            .collect::<Vec<_>>();

        assert_eq!(
            packages,
            [
                (
                    "language-en.appx",
                    PackageKind::Resource,
                    "neutral",
                    "0.1.1.0"
                ),
                ("arm64.msix", PackageKind::Application, "arm64", "1.2.3.0"),
                ("x64.msix", PackageKind::Application, "x64", "1.2.3.0"),
            ]
        );

        let size = package(Architecture::Arm64).len() as u64;
        assert_eq!(bundle.packages()[1].size(), Some(size));
        assert!(bundle.packages().iter().all(|p| !p.is_stub()));

        // In any order, and more than once.
        for (index, architecture) in [(2, "x64"), (1, "arm64"), (2, "x64")] {
            let mut reader = bundle.open_package(index).unwrap();
            assert_eq!(reader.name(), "hello");
            assert_eq!(reader.architecture(), architecture);
            assert_eq!(contents(&mut reader, "hello.txt"), b"Hello ".repeat(100));
        }

        let mut reader = bundle.open_package(0).unwrap();
        assert_eq!(reader.display_name(), Some("PhotoLab"));
        assert_eq!(contents(&mut reader, "resources.pri").len(), 856);

        let error = bundle.open_package(3).err().unwrap();
        assert!(matches!(
            error.message(),
            Message::MissingBundlePackage { index: 3 }
        ));

        let mut reader = bundle.into_package(1).unwrap();
        assert_eq!(reader.architecture(), "arm64");
        assert_eq!(contents(&mut reader, "hello.txt"), b"Hello ".repeat(100));
    }

    #[test]
    fn tells_bundles_from_packages() {
        let check = |data: &[u8]| {
            let mut input = Cursor::new(data);
            input.set_position(3);
            let result = is_bundle(&mut input);
            assert_eq!(input.position(), 0);
            result
        };

        let bundle = bundle();
        let package = package(Architecture::X64);

        assert!(check(&bundle).unwrap());
        assert!(!check(&package).unwrap());
        assert!(!check(&zip(&[("a", b"", CompressionMethod::Stored)])).unwrap());
        assert!(check(b"not a zip archive").is_err());

        assert!(matches!(error(&package).message(), Message::NotBundle));

        let error = Reader::new(Cursor::new(&bundle)).err().unwrap();
        assert!(matches!(error.message(), Message::UnsupportedBundle));

        let error = crate::Reader::new(Cursor::new(&bundle)).err().unwrap();
        assert!(matches!(error.message(), Message::UnsupportedBundle));
    }

    #[test]
    fn reads_stubs_and_encoded_names() {
        let x64 = package(Architecture::X64);

        let data = bundle_with(
            &[
                (
                    "AppxMetadata/Stub/a%20b.msix",
                    &x64,
                    CompressionMethod::Stored,
                ),
                (
                    "%E0%A4%AE%E0%A4%B9.msix",
                    &x64[..],
                    CompressionMethod::Stored,
                ),
            ],
            |ranges| {
                let stub = element(
                    r"AppxMetadata\Stub\a b.msix",
                    &format!(r#"{X64} IsStub="true""#),
                    ranges[0],
                )
                .replace("<Package", "<b5:Package");

                stub + &element("मह.msix", X64, ranges[1])
            },
        );

        let mut bundle = open(&data).unwrap();
        let [stub, full] = bundle.packages() else {
            panic!("expected two packages");
        };

        assert_eq!(stub.file_name(), "AppxMetadata/Stub/a b.msix");
        assert!(stub.is_stub());
        assert_eq!(full.file_name(), "मह.msix");
        assert!(!full.is_stub());

        assert!(bundle.open_package(0).is_ok());
        assert!(bundle.open_package(1).is_ok());
    }

    #[test]
    fn ignores_packages_of_optional_bundles() {
        let data = single(|element, _, _| {
            format!(
                r#"{element}</Packages><b5:OptionalBundle Name="b" Publisher="CN=a">{}</b5:OptionalBundle><Packages>"#,
                r#"<b5:Package Version="1.0.0.0" FileName="other.msix"/>"#,
            )
        });

        assert_eq!(open(&data).unwrap().packages().len(), 1);
    }

    #[test]
    fn lists_packages_which_cannot_be_opened() {
        let x64 = package(Architecture::X64);
        let nested = bundle();

        let data = bundle_with(
            &[
                ("compressed.msix", &x64, CompressionMethod::Deflated),
                ("nested.msixbundle", &nested, CompressionMethod::Stored),
                ("text.msix", b"not a package", CompressionMethod::Stored),
                ("empty.msix", b"", CompressionMethod::Stored),
            ],
            |ranges| {
                [
                    element("compressed.msix", X64, ranges[0]),
                    element("nested.msixbundle", X64, ranges[1]),
                    r#"<Package Version="1.0.0.0" FileName="outside.msix" Size="10"/>"#.into(),
                    r#"<Package Version="1.0.0.0" FileName="unknown.msix"/>"#.into(),
                    element("text.msix", X64, ranges[2]),
                    element("empty.msix", X64, ranges[3]),
                ]
                .concat()
            },
        );

        let mut bundle = open(&data).unwrap();
        let sizes = bundle
            .packages()
            .iter()
            .map(BundlePackage::size)
            .collect::<Vec<_>>();

        assert!(sizes[0].unwrap() < x64.len() as u64);
        assert_eq!(sizes[2..4], [Some(10), None]);

        for (index, expected) in [
            "cannot open package `compressed.msix` in bundle: it is compressed",
            "cannot open package `nested.msixbundle` in bundle: it is itself a bundle",
            "cannot open package `outside.msix` in bundle: it is stored outside of the bundle",
            "cannot open package `unknown.msix` in bundle: it is stored outside of the bundle",
            "opening package `text.msix` in bundle",
            "opening package `empty.msix` in bundle",
        ]
        .into_iter()
        .enumerate()
        {
            let error = bundle.open_package(index).err().unwrap();
            assert_eq!(error.to_string(), expected);
        }
    }

    #[test]
    fn rejects_encrypted_packages() {
        let mut data = single(|element, _, _| element);

        // Set the flag in both headers of the first file.
        let central = central(&data, "x64.msix");
        data[6] |= 1;
        data[central + 8] |= 1;

        let error = open(&data).unwrap().open_package(0).err().unwrap();
        assert_eq!(
            error.to_string(),
            "cannot open package `x64.msix` in bundle: it is encrypted"
        );
    }

    #[test]
    fn rejects_manifests_which_lie_about_packages() {
        type Change = fn(String, u64, u64) -> String;

        let changes: [(Change, &str); 11] = [
            (
                |e, offset, _| e.replace(&format!("\"{offset}\""), &format!("\"{}\"", offset + 1)),
                "`Offset` is not where it is stored",
            ),
            (
                |e, offset, _| e.replace(&format!("\"{offset}\""), "\"0\""),
                "`Offset` is not where it is stored",
            ),
            (
                |e, offset, _| e.replace(&format!("\"{offset}\""), &format!("\"{}\"", u64::MAX)),
                "`Offset` is not where it is stored",
            ),
            (
                |e, offset, _| e.replace(&format!("Offset=\"{offset}\""), ""),
                "`Offset` is not where it is stored",
            ),
            (
                |e, _, size| e.replace(&format!("\"{size}\""), &format!("\"{}\"", size + 1)),
                "`Size` is not the size it is stored with",
            ),
            (
                |e, _, size| e.replace(&format!("\"{size}\""), &format!("\"{}\"", size - 1)),
                "`Size` is not the size it is stored with",
            ),
            (
                |e, _, size| e.replace(&format!("\"{size}\""), &format!("\"{}\"", u64::MAX)),
                "`Size` is not the size it is stored with",
            ),
            (
                |e, _, size| e.replace(&format!("Size=\"{size}\""), ""),
                "`Size` is not the size it is stored with",
            ),
            (
                |e, _, _| e.replace("x64.msix", "arm64.msix"),
                "missing from the bundle",
            ),
            (|e, _, _| format!("{e}{e}"), "listed more than once"),
            (
                |e, _, _| format!("{e}{}", e.replace("x64.msix", "X64.msix")),
                "listed more than once",
            ),
        ];

        for (change, expected) in changes {
            let error = error(&single(change));

            assert!(
                matches!(error.message(), Message::InvalidBundlePackage { reason, .. } if *reason == expected),
                "{expected}: {error}"
            );
        }

        // The manifest itself, which is compressed.
        let error = error(&single(|e, _, _| e.replace("x64.msix", BUNDLE_MANIFEST)));
        assert!(matches!(
            error.message(),
            Message::InvalidBundlePackage { .. }
        ));
    }

    #[test]
    fn rejects_ambiguous_files() {
        let x64 = package(Architecture::X64);

        for other in ["X64.msix", "./x64.msix", "x64%2Emsix"] {
            let data = bundle_with(
                &[
                    ("x64.msix", &x64, CompressionMethod::Stored),
                    (other, &x64, CompressionMethod::Stored),
                ],
                |ranges| element("x64.msix", X64, ranges[0]),
            );

            assert!(matches!(
                error(&data).message(),
                Message::InvalidBundlePackage {
                    reason: "more than one file with its name",
                    ..
                }
            ));
        }

        // Rename the second of two files to the same name as the first.
        let mut data = bundle_with(
            &[
                ("x64.msix", &x64, CompressionMethod::Stored),
                ("y64.msix", &x64, CompressionMethod::Stored),
            ],
            |ranges| element("x64.msix", X64, ranges[0]),
        );

        let renamed = data
            .windows(8)
            .enumerate()
            .filter(|(_, w)| w == b"y64.msix")
            .map(|(at, _)| at)
            .collect::<Vec<_>>();

        for at in renamed {
            data[at] = b'x';
        }

        assert!(matches!(
            error(&data).message(),
            Message::InvalidBundle {
                reason: "more than one file with the same name"
            }
        ));
    }

    /// The last central directory entry of the file with the given name.
    fn central(data: &[u8], name: &str) -> usize {
        data.windows(4)
            .enumerate()
            .filter(|(_, w)| w == b"PK\x01\x02")
            .map(|(at, _)| at)
            .rfind(|&at| data[at + 46..].starts_with(name.as_bytes()))
            .unwrap()
    }

    #[test]
    fn rejects_packages_covering_other_files() {
        let grow = |by: u64| {
            let mut data = single(|element, _, size| {
                element.replace(&format!("\"{size}\""), &format!("\"{}\"", size + by))
            });

            let at = central(&data, "x64.msix");
            let size = package(Architecture::X64).len() as u64 + by;
            let size = u32::try_from(size).unwrap().to_le_bytes();
            data[at + 20..at + 24].copy_from_slice(&size);
            data[at + 24..at + 28].copy_from_slice(&size);
            data
        };

        assert!(open(&grow(0)).is_ok());

        // Into the next file, and past the end of the input.
        for by in [1, 100, 1 << 20, 1 << 31] {
            assert!(matches!(
                error(&grow(by)).message(),
                Message::InvalidBundle {
                    reason: "files overlap"
                }
            ));
        }
    }

    #[test]
    fn rejects_packages_of_two_sizes() {
        let mut data = single(|element, _, _| element);
        let at = central(&data, "x64.msix");
        data[at + 24] ^= 1;

        assert!(matches!(
            error(&data).message(),
            Message::InvalidBundlePackage {
                reason: "stored with two different sizes",
                ..
            }
        ));
    }

    #[test]
    fn rejects_bad_manifests() {
        let package = r#"<Package Version="1.0.0.0" FileName="a.msix"/>"#;

        let valid = manifest(package);
        assert_eq!(parse(valid.as_bytes()).ok().unwrap().packages.len(), 1);

        let manifests = [
            String::new(),
            String::from("<Bundle/>"),
            manifest(""),
            valid.replace(IDENTITY, ""),
            valid.replace(IDENTITY, &IDENTITY.repeat(2)),
            valid.replace("Name=\"hello\"", ""),
            valid.replace("Publisher=\"CN=a\"", ""),
            valid.replace("</Bundle>", ""),
            valid.replace("Bundle", "Package"),
            valid.replace(NAMESPACES[0], "urn:other"),
            format!("<!DOCTYPE Bundle []>{valid}"),
            format!("{valid}{valid}"),
            manifest(&package.replace("Version=\"1.0.0.0\"", "")),
            manifest(&package.replace("FileName=\"a.msix\"", "")),
            manifest(&package.replace("FileName", "Type=\"other\" FileName")),
            manifest(&package.replace("FileName", "IsStub=\"other\" FileName")),
            manifest(&package.replace("FileName", "Offset=\"-1\" FileName")),
            manifest(&package.replace("FileName", "Size=\"18446744073709551616\" FileName")),
        ];

        for xml in manifests {
            let data = zip(&[(BUNDLE_MANIFEST, xml.as_bytes(), CompressionMethod::Deflated)]);
            let error = error(&data);

            assert!(
                matches!(
                    error.message(),
                    Message::InvalidManifest { file: FILE, .. }
                        | Message::ReadingManifest { file: FILE }
                ),
                "{xml}: {error:?}"
            );
        }
    }

    #[test]
    fn limits_the_manifest() {
        let packages = |count: usize| {
            (0..count)
                .map(|n| format!(r#"<Package Version="1.0.0.0" FileName="{n}.msix"/>"#))
                .collect::<String>()
        };

        assert!(parse(manifest(&packages(MAX_PACKAGES)).as_bytes()).is_ok());

        let error = parse(manifest(&packages(MAX_PACKAGES + 1)).as_bytes());
        assert_eq!(
            error.err().unwrap().to_string(),
            "invalid AppxBundleManifest.xml: more than 10000 packages"
        );

        let large = manifest(&" ".repeat(4 * 1024 * 1024));
        let data = zip(&[(
            BUNDLE_MANIFEST,
            large.as_bytes(),
            CompressionMethod::Deflated,
        )]);
        assert_eq!(
            super::tests::error(&data).to_string(),
            "invalid AppxBundleManifest.xml: larger than 4 MiB"
        );
    }

    #[test]
    fn file_names_stay_inside() {
        for (name, expected) in [
            ("a.msix", Some("a.msix")),
            (r"a\b/c d.msix", Some("a/b/c d.msix")),
            ("..a", Some("..a")),
            ("", None),
            (".", None),
            ("..", None),
            (".. ", None),
            ("a/../b", None),
            (r"a\..\b", None),
            ("/a", None),
            (r"\\server\a", None),
            ("C:a", None),
            ("a//b", None),
            ("a/", None),
            ("a\0", None),
        ] {
            assert_eq!(relative_path(name).as_deref(), expected, "{name:?}");
        }
    }

    #[test]
    fn windows_stay_inside() {
        let mut window = Window::new(Cursor::new(b"0123456789"), 2, 5).unwrap();

        let mut out = String::new();
        window.read_to_string(&mut out).unwrap();
        assert_eq!(out, "23456");

        assert_eq!(window.seek(SeekFrom::End(-2)).unwrap(), 3);
        let mut buf = [0; 8];
        assert_eq!(window.read(&mut buf).unwrap(), 2);
        assert_eq!(&buf[..2], b"56");

        assert_eq!(window.seek(SeekFrom::Current(-4)).unwrap(), 1);
        assert_eq!(window.read(&mut buf[..1]).unwrap(), 1);
        assert_eq!(buf[0], b'3');

        assert_eq!(window.seek(SeekFrom::End(1)).unwrap(), 6);
        assert_eq!(window.read(&mut buf).unwrap(), 0);

        for pos in [
            SeekFrom::Current(-7),
            SeekFrom::End(-6),
            SeekFrom::Start(u64::MAX),
        ] {
            let error = window.seek(pos).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
            assert_eq!(window.stream_position().unwrap(), 6);
        }
    }

    /// Open everything which can be opened.
    fn exercise(data: &[u8]) -> bool {
        let Ok(mut bundle) = open(data) else {
            return false;
        };

        for index in 0..bundle.packages().len() {
            let Ok(mut reader) = bundle.open_package(index) else {
                continue;
            };

            let mut files = reader.files().unwrap();

            while let Ok(Some(mut file)) = files.next_file() {
                let _ = io::copy(&mut file, &mut io::sink());
            }
        }

        true
    }

    #[test]
    fn rejects_truncated_bundles() {
        let data = bundle();
        assert!(exercise(&data));

        // This includes where what's left ends with a whole package.
        for len in 0..data.len() {
            assert!(!exercise(&data[..len]), "{len}");
        }
    }

    #[test]
    fn survives_corrupt_bundles() {
        corrupt(&single(|element, _, _| element), |data| {
            exercise(data);
        });
    }

    #[test]
    fn survives_corrupt_manifests() {
        let xml = manifest(&element("a.msix", X64, (1, 2)));

        corrupt(xml.as_bytes(), |data| {
            let _ = parse(data);
        });
    }
}
