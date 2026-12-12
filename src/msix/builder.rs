use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::io::{Cursor, Write};
use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use relative_path::{RelativePath, RelativePathBuf};
use sha2::{Digest as _, Sha256};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

use super::png;
use crate::Error;
use crate::error::{Context, Message};

/// MSIX block map chunk size (64 KiB).
const BLOCK_SIZE: usize = 65_536;

/// Microsoft's reserved OID required in `Identity/@Publisher` to allow
/// installing an unsigned MSIX via `Add-AppxPackage -AllowUnsigned`.
const UNSIGNED_PUBLISHER_OID: &str = "OID.2.25.311729368913984317654407730594956997722=1";

/// Default visual asset paths emitted when the caller does not provide custom assets.
const STORE_LOGO_PATH: &str = "Assets/StoreLogo.png";
const SQUARE_44_LOGO_PATH: &str = "Assets/Square44x44Logo.png";
const SQUARE_150_LOGO_PATH: &str = "Assets/Square150x150Logo.png";

/// Target Windows architecture of an MSIX package.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Architecture {
    /// 64-bit x86 (`x64`).
    X64,
    /// 32-bit x86 (`x86`).
    X86,
    /// 64-bit ARM (`arm64`).
    Arm64,
    /// Architecture-independent (`neutral`).
    Neutral,
}

impl Architecture {
    fn manifest_name(self) -> &'static str {
        match self {
            Self::X64 => "x64",
            Self::X86 => "x86",
            Self::Arm64 => "arm64",
            Self::Neutral => "neutral",
        }
    }
}

impl fmt::Display for Architecture {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::X64 => f.write_str("x86_64"),
            Self::X86 => f.write_str("x86"),
            Self::Arm64 => f.write_str("aarch64"),
            Self::Neutral => f.write_str("neutral"),
        }
    }
}

/// Builder for a single file entry in an MSIX archive.
pub struct FileBuilder {
    path: RelativePathBuf,
    contents: Vec<u8>,
    is_binary: bool,
}

impl FileBuilder {
    fn new<P>(path: P, is_binary: bool) -> Self
    where
        P: AsRef<RelativePath>,
    {
        Self {
            path: path.as_ref().to_owned(),
            contents: Vec::new(),
            is_binary,
        }
    }

    /// Set the contents of the file from an in-memory buffer.
    pub fn contents(&mut self, contents: Vec<u8>) -> &mut Self {
        self.contents = contents;
        self
    }

    /// Read the file contents from a path on disk.
    pub fn from_path(&mut self, path: impl AsRef<Path>) -> Result<&mut Self, Error> {
        let path = path.as_ref();
        self.contents = fs::read(path).with_context(|| Message::ReadingFile {
            path: path.to_owned(),
        })?;
        Ok(self)
    }
}

/// Builder of a Windows MSIX (`.msix`) package.
pub struct Builder {
    name: String,
    arch: Architecture,
    version: String,
    publisher: Option<String>,
    publisher_display_name: Option<String>,
    display_name: Option<String>,
    description: String,
    allow_unsigned: Option<bool>,
    files: Vec<FileBuilder>,
}

impl Builder {
    /// Construct a new MSIX package builder.
    pub fn new<N>(name: N, arch: Architecture) -> Self
    where
        N: fmt::Display,
    {
        Self {
            name: name.to_string(),
            arch,
            version: "0.0.0.0".to_owned(),
            publisher: None,
            publisher_display_name: None,
            display_name: None,
            description: String::new(),
            allow_unsigned: None,
            files: Vec::new(),
        }
    }

    /// Set the version of the package (`major.minor.build` or `major.minor.build.revision`).
    ///
    /// A 3-part version such as `0.1.0` is normalized to `0.1.0.0`.
    pub fn version<V>(&mut self, version: V) -> &mut Self
    where
        V: fmt::Display,
    {
        self.version = version.to_string();
        self
    }

    /// Set the `Identity/@Publisher` distinguished name (e.g. `CN=Acme Corp`).
    ///
    /// When a custom publisher is set without calling [`Self::allow_unsigned`] with `true`,
    /// the unsigned OID is omitted so the package is ready for external signing
    /// with `signtool`.
    pub fn publisher<P>(&mut self, publisher: P) -> &mut Self
    where
        P: fmt::Display,
    {
        self.publisher = Some(publisher.to_string());
        self
    }

    /// Set `<PublisherDisplayName>` in `AppxManifest.xml`.
    pub fn publisher_display_name<P>(&mut self, name: P) -> &mut Self
    where
        P: fmt::Display,
    {
        self.publisher_display_name = Some(name.to_string());
        self
    }

    /// Set `<DisplayName>` in `AppxManifest.xml` (defaults to the package name).
    pub fn display_name<D>(&mut self, name: D) -> &mut Self
    where
        D: fmt::Display,
    {
        self.display_name = Some(name.to_string());
        self
    }

    /// Set the description of the package.
    pub fn description<D>(&mut self, description: D) -> &mut Self
    where
        D: fmt::Display,
    {
        self.description = description.to_string();
        self
    }

    /// Control whether Microsoft's unsigned-package OID is included in `Publisher`
    /// so the package can be installed with `Add-AppxPackage -AllowUnsigned`.
    ///
    /// Defaults to `true` when no custom [`Self::publisher`] is specified, and
    /// `false` when a custom publisher is specified.
    pub fn allow_unsigned(&mut self, allow: bool) -> &mut Self {
        self.allow_unsigned = Some(allow);
        self
    }

    /// Add an executable binary and register an `<Application>` + `AppExecutionAlias` for it.
    pub fn insert_binary<P>(&mut self, path: P) -> &mut FileBuilder
    where
        P: AsRef<RelativePath>,
    {
        self.files.push_mut(FileBuilder::new(path, true))
    }

    /// Add a regular payload file and return its associated builder.
    pub fn insert_file<P>(&mut self, path: P) -> &mut FileBuilder
    where
        P: AsRef<RelativePath>,
    {
        self.files.push_mut(FileBuilder::new(path, false))
    }

    /// Build and write the MSIX package to the given writer.
    ///
    /// Payload paths which only differ in ASCII case are duplicates, no segment
    /// of a path may end in `.`, and a file can't also be a directory of another
    /// one.
    pub fn write_to<O>(self, mut out: O) -> Result<(), Error>
    where
        O: Write,
    {
        validate_identity_name(&self.name)?;
        let version = normalize_version(&self.version)?;

        let allow_unsigned = self.allow_unsigned.unwrap_or(self.publisher.is_none());
        let base_publisher = match self.publisher {
            Some(p) => {
                if p.trim().is_empty() {
                    return Err(Message::InvalidMetadata {
                        field: "publisher",
                        value: p,
                        reason: "must not be empty",
                    }
                    .into());
                }
                p
            }
            None => format!("CN={}", self.name),
        };
        let publisher = if allow_unsigned && !base_publisher.contains(UNSIGNED_PUBLISHER_OID) {
            format!("{base_publisher}, {UNSIGNED_PUBLISHER_OID}")
        } else {
            base_publisher.clone()
        };

        let display_name = self.display_name.unwrap_or_else(|| self.name.clone());
        let publisher_display_name = self
            .publisher_display_name
            .unwrap_or_else(|| extract_cn(&base_publisher).unwrap_or(&self.name).to_owned());

        // Validate and collect payload files.
        let mut payload: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        let mut binaries: Vec<String> = Vec::new();
        // Part names are compared ignoring ASCII case.
        let mut names: BTreeSet<String> = BTreeSet::new();

        for file in self.files {
            let norm = file.path.normalize();
            let raw = norm.as_str().trim_start_matches('/');
            if raw.is_empty() || raw.starts_with("..") {
                return Err(Message::InvalidDestinationPath {
                    path: file.path.into_string(),
                    reason: "invalid relative path",
                }
                .into());
            }
            if raw.split('/').any(|segment| segment.ends_with('.')) {
                return Err(Message::InvalidDestinationPath {
                    path: raw.to_owned(),
                    reason: "path segment ends with `.`",
                }
                .into());
            }
            if is_reserved_path(raw) {
                return Err(Message::InvalidDestinationPath {
                    path: raw.to_owned(),
                    reason: "reserved MSIX metadata path",
                }
                .into());
            }
            if !names.insert(raw.to_ascii_lowercase()) {
                return Err(Message::InvalidDestinationPath {
                    path: raw.to_owned(),
                    reason: "duplicate file entry",
                }
                .into());
            }
            payload.insert(raw.to_owned(), file.contents);
            if file.is_binary {
                binaries.push(raw.to_owned());
            }
        }

        // Supply minimal valid PNG assets if the caller did not include them.
        for (path, size) in [
            (STORE_LOGO_PATH, 50),
            (SQUARE_44_LOGO_PATH, 44),
            (SQUARE_150_LOGO_PATH, 150),
        ] {
            if names.insert(path.to_ascii_lowercase()) {
                let png =
                    png::solid_rgba(size, size, [0x2B, 0x57, 0x9A, 0xFF]).with_context(|| {
                        Message::AddingEntry {
                            path: path.to_owned(),
                        }
                    })?;
                payload.insert(path.to_owned(), png);
            }
        }

        for path in payload.keys() {
            let mut name = path.to_ascii_lowercase();

            while let Some(at) = name.rfind('/') {
                name.truncate(at);

                if names.contains(&name) || is_reserved_path(&name) {
                    return Err(Message::InvalidDestinationPath {
                        path: path.to_owned(),
                        reason: "a directory in the path is also a file",
                    }
                    .into());
                }
            }
        }

        let manifest_xml = build_manifest_xml(
            &self.name,
            &publisher,
            &version,
            self.arch.manifest_name(),
            &display_name,
            &publisher_display_name,
            &self.description,
            &binaries,
        );

        let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
        let mut prev_end: u64 = 0;
        let mut blockmap_entries: Vec<BlockMapEntry> = Vec::new();
        let mut extensions: BTreeSet<String> = BTreeSet::new();
        // Parts which no extension default can cover.
        let mut extensionless: Vec<String> = Vec::new();

        let stored_opts =
            SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        let deflated_opts =
            SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);

        let mut add_blockmapped = |zip: &mut ZipWriter<Cursor<Vec<u8>>>,
                                   path: &str,
                                   data: &[u8]|
         -> Result<BlockMapEntry, Error> {
            let lfh_start = prev_end;
            let adding = || Message::AddingEntry {
                path: path.to_owned(),
            };
            zip.start_file(part_name(path), stored_opts)
                .with_context(adding)?;
            let data_start = zip.get_ref().with_context(adding)?.position();
            let lfh_size = data_start
                .checked_sub(lfh_start)
                .context(Message::ZipTooLarge)?;
            let lfh_size = u32::try_from(lfh_size).context(Message::ZipTooLarge)?;
            zip.write_all(data).with_context(adding)?;
            prev_end = zip.get_ref().with_context(adding)?.position();

            let blocks = data
                .chunks(BLOCK_SIZE)
                .map(|chunk| BASE64.encode(Sha256::digest(chunk)))
                .collect();

            Ok(BlockMapEntry {
                blockmap_name: path.replace('/', "\\"),
                uncompressed_size: data.len() as u64,
                lfh_size,
                blocks,
            })
        };

        let add_deflated = |zip: &mut ZipWriter<Cursor<Vec<u8>>>, path: &str, data: &str| {
            let adding = || Message::AddingEntry {
                path: path.to_owned(),
            };
            zip.start_file(path, deflated_opts).with_context(adding)?;
            zip.write_all(data.as_bytes()).with_context(adding)
        };

        // Write payload files first.
        for (path, data) in &payload {
            let part = part_name(path);

            match extension_of(&part) {
                Some(ext) => {
                    extensions.insert(ext);
                }
                None => extensionless.push(part),
            }

            blockmap_entries.push(add_blockmapped(&mut zip, path, data)?);
        }

        // Write AppxManifest.xml (included in AppxBlockMap.xml).
        blockmap_entries.push(add_blockmapped(
            &mut zip,
            "AppxManifest.xml",
            manifest_xml.as_bytes(),
        )?);

        // Write AppxBlockMap.xml and [Content_Types].xml (excluded from AppxBlockMap.xml).
        let blockmap_xml = build_blockmap_xml(&blockmap_entries);
        add_deflated(&mut zip, "AppxBlockMap.xml", &blockmap_xml)?;

        let content_types_xml = build_content_types_xml(&extensions, &extensionless);
        add_deflated(&mut zip, "[Content_Types].xml", &content_types_xml)?;

        let cursor = zip.finish().context(Message::FinishingZip)?;
        out.write_all(&cursor.into_inner())
            .context(Message::WritingPackage)
    }
}

struct BlockMapEntry {
    blockmap_name: String,
    uncompressed_size: u64,
    lfh_size: u32,
    blocks: Vec<String>,
}

fn validate_identity_name(name: &str) -> Result<(), Error> {
    if name.len() < 3 || name.len() > 50 {
        return Err(Message::InvalidMetadata {
            field: "name",
            value: name.to_owned(),
            reason: "MSIX Identity Name must be between 3 and 50 characters",
        }
        .into());
    }
    if name.starts_with('.') || name.ends_with('.') || name.contains("..") {
        return Err(Message::InvalidMetadata {
            field: "name",
            value: name.to_owned(),
            reason: "MSIX Identity Name must not start/end with `.` or contain `..`",
        }
        .into());
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return Err(Message::InvalidMetadata {
            field: "name",
            value: name.to_owned(),
            reason: "MSIX Identity Name may only contain ASCII letters, digits, `.` and `-`",
        }
        .into());
    }
    Ok(())
}

fn normalize_version(version: &str) -> Result<String, Error> {
    let parts: Vec<&str> = version.split('.').collect();
    if parts.len() != 3 && parts.len() != 4 {
        return Err(Message::InvalidMetadata {
            field: "version",
            value: version.to_owned(),
            reason: "expected 3 or 4 numeric dot-separated components",
        }
        .into());
    }
    let mut nums = [0u16; 4];
    for (num, part) in nums.iter_mut().zip(parts) {
        *num = part
            .parse::<u16>()
            .with_context(|| Message::InvalidMetadata {
                field: "version",
                value: version.to_owned(),
                reason: "each version component must be an integer in 0..=65535",
            })?;
    }
    Ok(format!("{}.{}.{}.{}", nums[0], nums[1], nums[2], nums[3]))
}

fn extract_cn(publisher: &str) -> Option<&str> {
    for part in publisher.split(',') {
        let trimmed = part.trim();
        if let Some(cn) = trimmed
            .strip_prefix("CN=")
            .or_else(|| trimmed.strip_prefix("cn="))
        {
            let cn = cn.trim();
            if !cn.is_empty() {
                return Some(cn);
            }
        }
    }
    None
}

fn is_reserved_path(path: &str) -> bool {
    path.eq_ignore_ascii_case("AppxManifest.xml")
        || path.eq_ignore_ascii_case("AppxBlockMap.xml")
        || path.eq_ignore_ascii_case("[Content_Types].xml")
        || path.eq_ignore_ascii_case("AppxSignature.p7x")
}

fn extension_of(path: &str) -> Option<String> {
    let file_name = path.rsplit('/').next()?;
    let (_, ext) = file_name.rsplit_once('.')?;
    if ext.is_empty() {
        None
    } else {
        Some(ext.to_ascii_lowercase())
    }
}

/// The name of the part a payload file is stored as, percent-encoding the same
/// characters as `MakeAppx` does.
fn part_name(path: &str) -> String {
    let mut name = String::with_capacity(path.len());
    for byte in path.bytes() {
        match byte {
            b' '
            | b'!'
            | b'#'
            | b'$'
            | b'%'
            | b'&'
            | b'\''
            | b'('
            | b')'
            | b'+'
            | b','
            | b';'
            | b'='
            | b'@'
            | b'['
            | b']'
            | b'^'
            | b'`'
            | b'{'
            | b'}'
            | 0x80.. => {
                name.push_str(&format!("%{byte:02X}"));
            }
            _ => name.push(char::from(byte)),
        }
    }
    name
}

/// Escape element content.
fn escape_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            // A literal carriage return is read back as a line feed.
            '\r' => out.push_str("&#13;"),
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Escape the value of an attribute.
fn escape_attribute(s: &str) -> String {
    // Literal tabs and line feeds in a value are read back as spaces. Escaping
    // the content never introduces either.
    escape_text(s).replace('\t', "&#9;").replace('\n', "&#10;")
}

#[allow(clippy::too_many_arguments)]
fn build_manifest_xml(
    name: &str,
    publisher: &str,
    version: &str,
    arch: &str,
    display_name: &str,
    publisher_display_name: &str,
    description: &str,
    binaries: &[String],
) -> String {
    let mut xml = String::new();
    xml.push_str("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n");
    xml.push_str(
        "<Package\n  \
         xmlns=\"http://schemas.microsoft.com/appx/manifest/foundation/windows10\"\n  \
         xmlns:uap=\"http://schemas.microsoft.com/appx/manifest/uap/windows10\"\n  \
         xmlns:uap5=\"http://schemas.microsoft.com/appx/manifest/uap/windows10/5\"\n  \
         xmlns:rescap=\"http://schemas.microsoft.com/appx/manifest/foundation/windows10/restrictedcapabilities\"\n  \
         IgnorableNamespaces=\"uap uap5 rescap\">\n",
    );
    xml.push_str(&format!(
        "  <Identity Name=\"{}\" Publisher=\"{}\" Version=\"{}\" ProcessorArchitecture=\"{}\" />\n",
        escape_attribute(name),
        escape_attribute(publisher),
        escape_attribute(version),
        escape_attribute(arch),
    ));
    xml.push_str("  <Properties>\n");
    xml.push_str(&format!(
        "    <DisplayName>{}</DisplayName>\n",
        escape_text(display_name)
    ));
    xml.push_str(&format!(
        "    <PublisherDisplayName>{}</PublisherDisplayName>\n",
        escape_text(publisher_display_name)
    ));
    if !description.is_empty() {
        xml.push_str(&format!(
            "    <Description>{}</Description>\n",
            escape_text(description)
        ));
    }
    xml.push_str("    <Logo>Assets\\StoreLogo.png</Logo>\n");
    xml.push_str("  </Properties>\n");
    xml.push_str("  <Dependencies>\n");
    xml.push_str(
        "    <TargetDeviceFamily Name=\"Windows.Desktop\" MinVersion=\"10.0.17763.0\" MaxVersionTested=\"10.0.22621.0\" />\n",
    );
    xml.push_str("  </Dependencies>\n");
    xml.push_str("  <Resources>\n");
    xml.push_str("    <Resource Language=\"en-US\" />\n");
    xml.push_str("  </Resources>\n");

    if !binaries.is_empty() {
        let app_desc = if description.is_empty() {
            display_name
        } else {
            description
        };
        xml.push_str("  <Applications>\n");
        for (idx, bin) in binaries.iter().enumerate() {
            let app_id = if idx == 0 {
                "App".to_owned()
            } else {
                format!("App{}", idx.saturating_add(1))
            };
            let exe_win = bin.replace('/', "\\");
            let alias = bin.rsplit('/').next().unwrap_or(bin.as_str());
            xml.push_str(&format!(
                "    <Application Id=\"{app_id}\" Executable=\"{}\" EntryPoint=\"Windows.FullTrustApplication\">\n",
                escape_attribute(&exe_win),
            ));
            xml.push_str(&format!(
                "      <uap:VisualElements DisplayName=\"{}\" Description=\"{}\" BackgroundColor=\"transparent\" Square150x150Logo=\"Assets\\Square150x150Logo.png\" Square44x44Logo=\"Assets\\Square44x44Logo.png\" />\n",
                escape_attribute(display_name),
                escape_attribute(app_desc),
            ));
            xml.push_str("      <Extensions>\n");
            xml.push_str("        <uap5:Extension Category=\"windows.appExecutionAlias\">\n");
            xml.push_str("          <uap5:AppExecutionAlias>\n");
            xml.push_str(&format!(
                "            <uap5:ExecutionAlias Alias=\"{}\" />\n",
                escape_attribute(alias),
            ));
            xml.push_str("          </uap5:AppExecutionAlias>\n");
            xml.push_str("        </uap5:Extension>\n");
            xml.push_str("      </Extensions>\n");
            xml.push_str("    </Application>\n");
        }
        xml.push_str("  </Applications>\n");
        xml.push_str("  <Capabilities>\n");
        xml.push_str("    <rescap:Capability Name=\"runFullTrust\" />\n");
        xml.push_str("  </Capabilities>\n");
    }

    xml.push_str("</Package>\n");
    xml
}

fn build_blockmap_xml(entries: &[BlockMapEntry]) -> String {
    let mut xml = String::new();
    xml.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"no\"?>\n");
    xml.push_str(
        "<BlockMap xmlns=\"http://schemas.microsoft.com/appx/2010/blockmap\" HashMethod=\"http://www.w3.org/2001/04/xmlenc#sha256\">\n",
    );
    for entry in entries {
        if entry.blocks.is_empty() {
            xml.push_str(&format!(
                "  <File Name=\"{}\" Size=\"{}\" LfhSize=\"{}\" />\n",
                escape_attribute(&entry.blockmap_name),
                entry.uncompressed_size,
                entry.lfh_size,
            ));
        } else {
            xml.push_str(&format!(
                "  <File Name=\"{}\" Size=\"{}\" LfhSize=\"{}\">\n",
                escape_attribute(&entry.blockmap_name),
                entry.uncompressed_size,
                entry.lfh_size,
            ));
            for hash_b64 in &entry.blocks {
                xml.push_str(&format!("    <Block Hash=\"{hash_b64}\" />\n"));
            }
            xml.push_str("  </File>\n");
        }
    }
    xml.push_str("</BlockMap>\n");
    xml
}

fn build_content_types_xml(extensions: &BTreeSet<String>, extensionless: &[String]) -> String {
    let mut xml = String::new();
    xml.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    xml.push_str(
        "<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">\n",
    );
    for ext in extensions {
        let content_type = match ext.as_str() {
            "png" => "image/png",
            "xml" => "application/xml",
            "exe" | "dll" => "application/x-msdownload",
            _ => "application/octet-stream",
        };
        xml.push_str(&format!(
            "  <Default Extension=\"{}\" ContentType=\"{content_type}\" />\n",
            escape_attribute(ext),
        ));
    }
    for part in extensionless {
        xml.push_str(&format!(
            "  <Override PartName=\"/{}\" ContentType=\"application/octet-stream\" />\n",
            escape_attribute(part),
        ));
    }
    xml.push_str(
        "  <Override PartName=\"/AppxManifest.xml\" ContentType=\"application/vnd.ms-appx.manifest+xml\" />\n",
    );
    xml.push_str(
        "  <Override PartName=\"/AppxBlockMap.xml\" ContentType=\"application/vnd.ms-appx.blockmap+xml\" />\n",
    );
    xml.push_str("</Types>\n");
    xml
}

#[cfg(test)]
mod tests {
    use std::io::{Cursor, Read};

    use quick_xml::XmlVersion;
    use quick_xml::events::Event;
    use relative_path::RelativePath;

    use super::*;
    use crate::msix::Reader;

    #[test]
    fn percent_encodes_part_names() {
        // Each path, its part name, and its name in the block map.
        let cases = [
            ("a b.txt", "a%20b.txt"),
            ("a%20b.txt", "a%2520b.txt"),
            ("#+[1].txt", "%23%2B%5B1%5D.txt"),
            (
                "!$&'(),;=@^`{}",
                "%21%24%26%27%28%29%2C%3B%3D%40%5E%60%7B%7D",
            ),
            (
                "dir name/räksmörgås 🦀",
                "dir%20name/r%C3%A4ksm%C3%B6rg%C3%A5s%20%F0%9F%A6%80",
            ),
            ("e.a b", "e.a%20b"),
        ];

        let mut builder = Builder::new("hello", Architecture::X64);

        for (path, _) in cases {
            builder.insert_file(path).contents(path.into());
        }

        let mut bytes = Vec::new();
        builder.write_to(&mut bytes).unwrap();

        let mut archive = ::zip::ZipArchive::new(Cursor::new(&bytes)).unwrap();

        let mut blockmap = String::new();
        archive
            .by_name("AppxBlockMap.xml")
            .unwrap()
            .read_to_string(&mut blockmap)
            .unwrap();

        for (path, part) in cases {
            assert!(archive.index_for_name(part).is_some(), "{part}");

            let name = escape_attribute(&path.replace('/', "\\"));
            let lfh_size = 30 + part.len();
            let entry = format!(
                "Name=\"{name}\" Size=\"{}\" LfhSize=\"{lfh_size}\"",
                path.len()
            );
            assert!(blockmap.contains(&entry), "{entry}\n{blockmap}");
        }

        let mut content_types = String::new();
        archive
            .by_name("[Content_Types].xml")
            .unwrap()
            .read_to_string(&mut content_types)
            .unwrap();
        assert!(content_types.contains("Extension=\"a%20b\""));

        let mut reader = Reader::new(Cursor::new(&bytes)).unwrap();
        let mut files = reader.files().unwrap();
        let mut read = BTreeMap::new();

        while let Some(mut file) = files.next_file().unwrap() {
            let mut contents = Vec::new();
            file.read_to_end(&mut contents).unwrap();
            read.insert(file.path().to_owned(), contents);
        }

        for (path, _) in cases {
            assert_eq!(
                read.get(path).map(Vec::as_slice),
                Some(path.as_bytes()),
                "{path}"
            );
        }
    }

    #[test]
    fn every_part_has_a_content_type() {
        let mut builder = Builder::new("hello", Architecture::X64);
        builder.insert_binary("bin/tool");

        for path in [
            "LICENSE",
            ".gitignore",
            "share/.hidden",
            "dir.d/README",
            "no ext/räk [1] \"&\" <2>",
        ] {
            builder.insert_file(path);
        }

        let mut bytes = Vec::new();
        builder.write_to(&mut bytes).unwrap();

        let mut archive = ::zip::ZipArchive::new(Cursor::new(&bytes)).unwrap();
        let mut content_types = String::new();
        archive
            .by_name("[Content_Types].xml")
            .unwrap()
            .read_to_string(&mut content_types)
            .unwrap();

        let mut xml = quick_xml::Reader::from_str(&content_types);
        let mut defaults = BTreeSet::new();
        let mut overrides = BTreeMap::new();

        loop {
            let element = match xml.read_event().unwrap() {
                Event::Empty(element) => element,
                Event::Eof => break,
                _ => continue,
            };

            let attribute = |name: &str| {
                element
                    .try_get_attribute(name)
                    .unwrap()
                    .unwrap()
                    .normalized_value(XmlVersion::Implicit1_0)
                    .unwrap()
                    .into_owned()
            };

            if element.name().as_ref() == "Default" {
                defaults.insert(attribute("Extension"));
            } else {
                let previous = overrides.insert(attribute("PartName"), attribute("ContentType"));
                assert_eq!(previous, None);
            }
        }

        for name in archive.file_names() {
            let name = name.unwrap();
            if name == "[Content_Types].xml" {
                continue;
            }

            let has_override = overrides.contains_key(&format!("/{name}"));
            let has_default = extension_of(&name).is_some_and(|ext| defaults.contains(&ext));
            assert!(has_override != has_default, "{name}: {content_types}");
        }

        for part in [
            "/LICENSE",
            "/bin/tool",
            "/dir.d/README",
            "/no%20ext/r%C3%A4k%20%5B1%5D%20\"%26\"%20<2>",
        ] {
            assert_eq!(
                overrides.get(part).map(String::as_str),
                Some("application/octet-stream"),
                "{part}"
            );
        }

        assert!(defaults.contains("gitignore"));
        assert!(defaults.contains("hidden"));
    }

    #[test]
    fn rejects_paths_differing_only_in_case() {
        for (first, second) in [
            ("LICENSE", "license"),
            ("share/Doc/a.txt", "share/doc/A.TXT"),
        ] {
            let mut builder = Builder::new("hello", Architecture::X64);
            builder.insert_file(first);
            builder.insert_binary(second);

            let error = builder.write_to(Vec::new()).unwrap_err();
            assert!(
                matches!(
                    error.message(),
                    Message::InvalidDestinationPath { path, .. } if path == second
                ),
                "{first}, {second}: {error}"
            );
        }
    }

    #[test]
    fn rejects_segments_ending_with_a_dot() {
        for path in ["trailing.", "dir./file", "a/.../b"] {
            let mut builder = Builder::new("hello", Architecture::X64);
            builder.insert_file(path);

            let error = builder.write_to(Vec::new()).unwrap_err();
            assert!(
                matches!(error.message(), Message::InvalidDestinationPath { .. }),
                "{path}: {error}"
            );
        }
    }

    #[test]
    fn rejects_files_which_are_also_directories() {
        for (first, second, rejected) in [
            ("a", "a/b", "a/b"),
            ("A/b/c", "a", "A/b/c"),
            ("a/b/c/d", "a/B", "a/b/c/d"),
            ("x", "appxmanifest.xml/y", "appxmanifest.xml/y"),
            ("x", "Assets/StoreLogo.png/y", "Assets/StoreLogo.png/y"),
            ("x", "assets", SQUARE_150_LOGO_PATH),
        ] {
            let mut builder = Builder::new("hello", Architecture::X64);
            builder.insert_file(first);
            builder.insert_file(second);

            let error = builder.write_to(Vec::new()).unwrap_err();
            assert!(
                matches!(
                    error.message(),
                    Message::InvalidDestinationPath { path, .. } if path == rejected
                ),
                "{first}, {second}: {error}"
            );
        }

        let mut builder = Builder::new("hello", Architecture::X64);
        builder.insert_file("a/b");
        builder.insert_file("a/bc");
        builder.insert_file("ab");
        builder.write_to(Vec::new()).unwrap();
    }

    #[test]
    fn default_assets_are_replaced_ignoring_case() {
        let paths = [
            "assets/storelogo.png",
            "ASSETS/SQUARE44X44LOGO.PNG",
            "Assets/square150x150logo.PNG",
        ];

        let mut builder = Builder::new("hello", Architecture::X64);

        for path in paths {
            builder.insert_file(path).contents(path.into());
        }

        let mut bytes = Vec::new();
        builder.write_to(&mut bytes).unwrap();

        let mut archive = ::zip::ZipArchive::new(Cursor::new(&bytes)).unwrap();

        for path in paths {
            let mut contents = String::new();
            archive
                .by_name(path)
                .unwrap()
                .read_to_string(&mut contents)
                .unwrap();
            assert_eq!(contents, path);
        }

        let assets = archive
            .file_names()
            .filter(|name| {
                name.as_ref()
                    .unwrap()
                    .to_ascii_lowercase()
                    .starts_with("assets/")
            })
            .count();
        assert_eq!(assets, paths.len());
    }

    #[test]
    fn whitespace_in_metadata_is_read_back() {
        let publisher = "CN=a\r\n\tb";
        let text = " a\r\nb\rc\n\td ";

        let mut builder = Builder::new("hello", Architecture::X64);
        builder
            .publisher(publisher)
            .display_name(text)
            .publisher_display_name(text)
            .description(text);
        builder.insert_binary("a.exe");

        let mut bytes = Vec::new();
        builder.write_to(&mut bytes).unwrap();

        let reader = Reader::new(Cursor::new(&bytes)).unwrap();
        assert_eq!(reader.publisher(), publisher);
        assert_eq!(reader.display_name(), Some(text));
        assert_eq!(reader.publisher_display_name(), Some(text));
        assert_eq!(reader.description(), Some(text));
    }

    #[test]
    fn escapes_attribute_whitespace() {
        assert_eq!(escape_attribute("\t\r\n&"), "&#9;&#13;&#10;&amp;");
        assert_eq!(escape_text("\t\r\n&"), "\t&#13;\n&amp;");
    }

    #[test]
    fn builds_valid_msix_with_blockmap_and_manifest() {
        // Larger than 64 KiB to exercise multi-block Deflate + BlockMap hashing.
        let big_payload: Vec<u8> = (0..150_000u32).map(|i| (i % 251) as u8).collect();

        let mut builder = Builder::new("hello-tool", Architecture::X64);
        builder.version("1.2.3").description("A greeting tool");
        builder
            .insert_binary(RelativePath::new("bin/hello.exe"))
            .contents(big_payload.clone());
        builder
            .insert_file(RelativePath::new("share/hello/readme.txt"))
            .contents(b"hello world\n".to_vec());
        builder
            .insert_file(RelativePath::new("share/hello/empty.dat"))
            .contents(Vec::new());

        let mut bytes = Vec::new();
        builder.write_to(&mut bytes).unwrap();

        let mut archive = ::zip::ZipArchive::new(Cursor::new(&bytes)).unwrap();

        let read_entry = |archive: &mut ::zip::ZipArchive<Cursor<&Vec<u8>>>, name: &str| {
            let mut f = archive.by_name(name).unwrap();
            let mut buf = Vec::new();
            f.read_to_end(&mut buf).unwrap();
            buf
        };

        // Payload round-trips identically through standard ZIP reader.
        assert_eq!(read_entry(&mut archive, "bin/hello.exe"), big_payload);
        assert_eq!(
            read_entry(&mut archive, "share/hello/readme.txt"),
            b"hello world\n"
        );
        assert_eq!(read_entry(&mut archive, "share/hello/empty.dat"), b"");

        // Default PNG assets are valid PNGs.
        for asset in [STORE_LOGO_PATH, SQUARE_44_LOGO_PATH, SQUARE_150_LOGO_PATH] {
            let png = read_entry(&mut archive, asset);
            assert_eq!(&png[..8], &[137, 80, 78, 71, 13, 10, 26, 10]);
        }

        // Manifest includes unsigned OID by default, 4-part version, and AppExecutionAlias.
        let manifest = String::from_utf8(read_entry(&mut archive, "AppxManifest.xml")).unwrap();
        assert!(manifest.contains("Name=\"hello-tool\""));
        assert!(manifest.contains(&format!(
            "Publisher=\"CN=hello-tool, {UNSIGNED_PUBLISHER_OID}\""
        )));
        assert!(manifest.contains("Version=\"1.2.3.0\""));
        assert!(manifest.contains("ProcessorArchitecture=\"x64\""));
        assert!(manifest.contains("Executable=\"bin\\hello.exe\""));
        assert!(manifest.contains("<uap5:ExecutionAlias Alias=\"hello.exe\" />"));
        assert!(manifest.contains("<rescap:Capability Name=\"runFullTrust\" />"));

        // BlockMap has 3 blocks for 150,000-byte file with matching SHA-256 hashes and LfhSize.
        let blockmap = String::from_utf8(read_entry(&mut archive, "AppxBlockMap.xml")).unwrap();
        assert!(blockmap.contains("Name=\"bin\\hello.exe\" Size=\"150000\" LfhSize=\"43\""));
        let expected_hash_0 = BASE64.encode(Sha256::digest(&big_payload[..65_536]));
        let expected_hash_1 = BASE64.encode(Sha256::digest(&big_payload[65_536..131_072]));
        let expected_hash_2 = BASE64.encode(Sha256::digest(&big_payload[131_072..]));
        assert!(blockmap.contains(&expected_hash_0));
        assert!(blockmap.contains(&expected_hash_1));
        assert!(blockmap.contains(&expected_hash_2));
        assert!(blockmap.contains("Name=\"share\\hello\\empty.dat\" Size=\"0\" LfhSize=\"51\" />"));
        assert!(!blockmap.contains("AppxBlockMap.xml"));
        assert!(!blockmap.contains("[Content_Types].xml"));

        // Content Types includes overrides and defaults.
        let content_types =
            String::from_utf8(read_entry(&mut archive, "[Content_Types].xml")).unwrap();
        assert!(content_types.contains("PartName=\"/AppxManifest.xml\""));
        assert!(content_types.contains("PartName=\"/AppxBlockMap.xml\""));
        assert!(content_types.contains("Extension=\"exe\""));
        assert!(content_types.contains("Extension=\"png\""));
    }

    #[test]
    fn custom_publisher_omits_unsigned_oid_by_default() {
        let mut builder = Builder::new("signed-app", Architecture::Arm64);
        builder
            .version("2.0.1.4")
            .publisher("CN=Acme Corp, O=Acme")
            .insert_binary(RelativePath::new("bin/signed-app.exe"))
            .contents(b"MZ".to_vec());

        let mut bytes = Vec::new();
        builder.write_to(&mut bytes).unwrap();

        let mut archive = ::zip::ZipArchive::new(Cursor::new(&bytes)).unwrap();
        let mut manifest = String::new();
        archive
            .by_name("AppxManifest.xml")
            .unwrap()
            .read_to_string(&mut manifest)
            .unwrap();

        assert!(manifest.contains("Publisher=\"CN=Acme Corp, O=Acme\""));
        assert!(!manifest.contains(UNSIGNED_PUBLISHER_OID));
        assert!(manifest.contains("<PublisherDisplayName>Acme Corp</PublisherDisplayName>"));
        assert!(manifest.contains("Version=\"2.0.1.4\""));
        assert!(manifest.contains("ProcessorArchitecture=\"arm64\""));
    }

    #[test]
    fn from_path_and_validation() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("app.exe");
        fs::write(&src, b"MZ-test").unwrap();

        let mut builder = Builder::new("app-test", Architecture::X86);
        builder.version("0.1.0");
        builder
            .insert_binary(RelativePath::new("bin/app.exe"))
            .from_path(&src)
            .unwrap();

        let mut bytes = Vec::new();
        builder.write_to(&mut bytes).unwrap();
        let mut archive = ::zip::ZipArchive::new(Cursor::new(&bytes)).unwrap();
        let mut extracted = Vec::new();
        archive
            .by_name("bin/app.exe")
            .unwrap()
            .read_to_end(&mut extracted)
            .unwrap();
        assert_eq!(extracted, b"MZ-test");

        let bad_name = Builder::new("ab", Architecture::X64);
        assert!(matches!(
            bad_name.write_to(Vec::new()).unwrap_err().message(),
            Message::InvalidMetadata { field: "name", .. }
        ));

        let mut bad_ver = Builder::new("valid-app", Architecture::X64);
        bad_ver.version("1.2");
        assert!(matches!(
            bad_ver.write_to(Vec::new()).unwrap_err().message(),
            Message::InvalidMetadata {
                field: "version",
                ..
            }
        ));

        let mut reserved = Builder::new("valid-app", Architecture::X64);
        reserved
            .insert_file(RelativePath::new("AppxManifest.xml"))
            .contents(b"x".to_vec());
        assert!(matches!(
            reserved.write_to(Vec::new()).unwrap_err().message(),
            Message::InvalidDestinationPath { .. }
        ));
    }
}
