use std::collections::HashMap;
use std::io::{self, Read, Seek};

use crate::Error;
use crate::error::{Context, Message};

use super::cab::Cabinet;
use super::cfb::{CompoundFile, OpenStream, PlainInput, ReadError, StreamInput};
use super::invalid;
use super::streamname::{self, SUMMARY_INFO_STREAM_NAME};
use super::stringpool::{StringRef, Strings};
use super::summary::Summary;
use super::table::{ColumnIndex, Database, Rows};

/// Upper limit of the size of the tables and strings which are read.
const MAX_METADATA_SIZE: u64 = 64 * 1024 * 1024;
/// Windows paths have at most 32767 UTF-16 units, each up to 3 bytes of UTF-8.
const MAX_PATH_SIZE: usize = 32767 * 3;
const MAX_DIRECTORY_DEPTH: usize = 256;
/// The `msidbFileAttributesNoncompressed` bit, for a file outside of cabinets.
const ATTRIBUTE_NONCOMPRESSED: u16 = 0x2000;

/// Reader of a Windows Installer (`.msi`) package.
///
/// Text is read in the UTF-8, Windows-1252 and ASCII code pages. With any other
/// code page, text that is not ASCII is an error.
///
/// The contents of files can be read from cabinets which are uncompressed or use
/// MSZIP or LZX. For those outside of the package, use
/// [`files_with_cabinets`][Reader::files_with_cabinets]. Other files are only
/// listed.
///
/// # Examples
///
/// ```
/// use std::io::{Cursor, Read};
///
/// use kolli::msi::{Architecture, Builder, Reader};
///
/// let mut builder = Builder::new("hello", Architecture::X64);
/// builder.version("1.2.3");
/// builder.insert_file("bin/hello.exe").contents(b"MZ".to_vec());
///
/// let mut package = Vec::new();
/// builder.write_to(&mut package)?;
///
/// let mut reader = Reader::new(Cursor::new(package))?;
/// assert_eq!(reader.name(), "hello");
/// assert_eq!(reader.version(), "1.2.3");
/// assert_eq!(reader.architecture(), "x64");
///
/// let mut files = reader.files()?;
///
/// while let Some(mut file) = files.next_file()? {
///     assert_eq!(file.path(), "hello/bin/hello.exe");
///     assert_eq!(file.size(), 2);
///
///     let mut contents = Vec::new();
///     file.read_to_end(&mut contents)?;
///     assert_eq!(contents, b"MZ");
/// }
/// # Ok::<_, Box<dyn std::error::Error>>(())
/// ```
pub struct Reader<R> {
    file: CompoundFile<R>,
    database: Database,
    name: String,
    version: String,
    manufacturer: String,
    product_code: String,
    upgrade_code: Option<String>,
    language: String,
    architecture: String,
    description: Option<String>,
}

impl<R> Reader<R>
where
    R: Read + Seek,
{
    /// Open a package and read its metadata.
    pub fn new(input: R) -> Result<Self, Error> {
        let mut budget = MAX_METADATA_SIZE;
        let mut file = CompoundFile::new(input)?;
        let database = Database::new(&mut file, &mut budget)?;

        let summary = file
            .read_stream(SUMMARY_INFO_STREAM_NAME, &mut budget)
            .context(Message::ReadingSummary)?
            .context(invalid("missing summary information"))?;
        let summary = Summary::decode(&summary).context(Message::ReadingSummary)?;

        // Such as `x64;1033`. Windows takes a missing platform as Intel, and
        // some packages have no template at all.
        let template = summary.template.unwrap_or_default();
        let architecture = match template.split(';').next() {
            None | Some("") => "Intel".to_owned(),
            Some(platform) => platform.to_owned(),
        };

        let properties = database
            .table(&mut file, "Property", &mut budget)?
            .context(invalid("missing Property table"))?;
        let key = properties.column("Property")?;
        let value = properties.column("Value")?;

        let mut name = None;
        let mut version = None;
        let mut manufacturer = None;
        let mut product_code = None;
        let mut upgrade_code = None;
        let mut language = None;

        for row in 0..properties.len() {
            let Some(key) = properties.string(row, key)? else {
                continue;
            };

            let out = match database.strings.bytes(key)? {
                b"ProductName" => &mut name,
                b"ProductVersion" => &mut version,
                b"Manufacturer" => &mut manufacturer,
                b"ProductCode" => &mut product_code,
                b"UpgradeCode" => &mut upgrade_code,
                b"ProductLanguage" => &mut language,
                _ => continue,
            };

            if let Some(value) = properties.string(row, value)? {
                *out = Some(database.strings.get(value)?);
            }
        }

        Ok(Self {
            file,
            database,
            name: name.context(invalid("missing ProductName"))?,
            version: version.context(invalid("missing ProductVersion"))?,
            manufacturer: manufacturer.context(invalid("missing Manufacturer"))?,
            product_code: product_code.context(invalid("missing ProductCode"))?,
            upgrade_code,
            language: language.context(invalid("missing ProductLanguage"))?,
            architecture,
            description: summary.comments,
        })
    }

    /// The files of the package, in the order they are stored.
    ///
    /// Files in cabinets outside of the package are listed, but reading them is
    /// an error.
    pub fn files(&mut self) -> Result<Files<'_, R>, Error> {
        self.list_files(None)
    }

    /// The files of the package like [`files`][Self::files], with `open` to open
    /// cabinets outside of it, such as `cab1.cab`.
    ///
    /// It is given the name of a cabinet as stored in the package, and gives
    /// `None` if there is no such cabinet. It is called once a file in the
    /// cabinet is read. The cabinet is then kept open until a file in another
    /// one is read. An error from it is the [source] of the error for the file.
    ///
    /// Names are untrusted. They may be absolute or contain path separators and
    /// `..`, so they must be checked before they are joined to a directory.
    ///
    /// [source]: std::error::Error::source
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use std::fs;
    /// use std::io;
    /// use std::path::Path;
    ///
    /// use kolli::msi::Reader;
    ///
    /// let directory = Path::new("installer");
    ///
    /// let mut open = |name: &str| {
    ///     // Only open what is directly in the directory.
    ///     if name.contains(['/', '\\', ':']) || name == ".." {
    ///         return Ok(None);
    ///     }
    ///
    ///     fs::File::open(directory.join(name)).map(Some)
    /// };
    ///
    /// let mut reader = Reader::new(fs::File::open(directory.join("setup.msi"))?)?;
    /// let mut files = reader.files_with_cabinets(&mut open)?;
    ///
    /// while let Some(mut file) = files.next_file()? {
    ///     io::copy(&mut file, &mut io::sink())?;
    /// }
    /// # Ok::<_, Box<dyn std::error::Error>>(())
    /// ```
    pub fn files_with_cabinets<'a, F>(&'a mut self, open: &'a mut F) -> Result<Files<'a, R>, Error>
    where
        F: FnMut(&str) -> io::Result<Option<R>> + Send + Sync,
    {
        self.list_files(Some(open))
    }

    fn list_files<'a>(
        &'a mut self,
        external: Option<&'a mut OpenExternal<'a, R>>,
    ) -> Result<Files<'a, R>, Error> {
        let list = FileList::new(&mut self.file, &self.database)?;

        Ok(Files {
            reader: self,
            list,
            index: 0,
            external,
            cabinet: None,
        })
    }
}

impl<R> Reader<R> {
    /// The name of the product.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The version of the product.
    pub fn version(&self) -> &str {
        &self.version
    }

    /// The manufacturer of the product.
    pub fn manufacturer(&self) -> &str {
        &self.manufacturer
    }

    /// The GUID of this release of the product.
    pub fn product_code(&self) -> &str {
        &self.product_code
    }

    /// The GUID shared by all releases of the product.
    pub fn upgrade_code(&self) -> Option<&str> {
        self.upgrade_code.as_deref()
    }

    /// The language of the product as a decimal identifier, such as `1033`.
    pub fn language(&self) -> &str {
        &self.language
    }

    /// The platform of the package, such as `x64`, `Intel` or `Arm64`.
    pub fn architecture(&self) -> &str {
        &self.architecture
    }

    /// The description of the package, which is the comments of its summary
    /// information.
    pub fn description(&self) -> Option<&str> {
        self.description.as_deref()
    }
}

struct Directory {
    parent: Option<StringRef>,
    name: Option<StringRef>,
}

struct FileList {
    rows: Rows,
    key: ColumnIndex,
    component: ColumnIndex,
    name: ColumnIndex,
    size: ColumnIndex,
    version: ColumnIndex,
    attributes: ColumnIndex,
    /// The sequence and row of each file, in order.
    order: Vec<(i32, usize)>,
    /// The directory of each component.
    components: HashMap<StringRef, StringRef>,
    directories: HashMap<StringRef, Directory>,
    /// The last sequence and cabinet of each media, in order.
    media: Vec<(i32, Option<StringRef>)>,
}

impl FileList {
    fn new<R>(file: &mut CompoundFile<R>, database: &Database) -> Result<Option<Self>, Error>
    where
        R: Read + Seek,
    {
        let mut budget = MAX_METADATA_SIZE;
        let strings = &database.strings;

        let Some(rows) = database.table(file, "File", &mut budget)? else {
            return Ok(None);
        };

        let sequence = rows.column("Sequence")?;
        let mut order = Vec::new();

        for row in 0..rows.len() {
            let sequence = rows
                .int(row, sequence)?
                .context(invalid("file without a sequence"))?;
            order.push((sequence, row));
        }

        order.sort_unstable();

        let mut components = HashMap::new();

        if let Some(rows) = database.table(file, "Component", &mut budget)? {
            let key = rows.column("Component")?;
            let directory = rows.column("Directory_")?;

            for row in 0..rows.len() {
                if let (Some(key), Some(directory)) =
                    (rows.string(row, key)?, rows.string(row, directory)?)
                {
                    components
                        .entry(strings.canonical(key)?)
                        .or_insert(strings.canonical(directory)?);
                }
            }
        }

        let mut directories = HashMap::new();

        if let Some(rows) = database.table(file, "Directory", &mut budget)? {
            let key = rows.column("Directory")?;
            let parent = rows.column("Directory_Parent")?;
            let name = rows.column("DefaultDir")?;

            for row in 0..rows.len() {
                let Some(key) = rows.string(row, key)? else {
                    continue;
                };

                let parent = match rows.string(row, parent)? {
                    Some(parent) => Some(strings.canonical(parent)?),
                    None => None,
                };
                let name = rows.string(row, name)?;

                directories
                    .entry(strings.canonical(key)?)
                    .or_insert(Directory { parent, name });
            }
        }

        let mut media = Vec::new();

        if let Some(rows) = database.table(file, "Media", &mut budget)? {
            let last = rows.column("LastSequence")?;
            let cabinet = rows.column("Cabinet")?;

            for row in 0..rows.len() {
                if let Some(last) = rows.int(row, last)? {
                    media.push((last, rows.string(row, cabinet)?));
                }
            }
        }

        media.sort_by_key(|(last, _)| *last);

        Ok(Some(Self {
            key: rows.column("File")?,
            component: rows.column("Component_")?,
            name: rows.column("FileName")?,
            size: rows.column("FileSize")?,
            version: rows.column("Version")?,
            attributes: rows.column("Attributes")?,
            rows,
            order,
            components,
            directories,
            media,
        }))
    }

    fn path(&self, strings: &Strings, row: usize) -> Result<String, Error> {
        let name = self
            .rows
            .string(row, self.name)?
            .context(invalid("file without a name"))?;
        let component = self
            .rows
            .string(row, self.component)?
            .context(invalid("file without a component"))?;
        let mut key = *self
            .components
            .get(&strings.canonical(component)?)
            .context(invalid("file in an unknown component"))?;

        let mut names = vec![long_name(&path_string(strings, name)?).to_owned()];
        let mut size = 0usize;

        for _ in 0..MAX_DIRECTORY_DEPTH {
            let directory = self
                .directories
                .get(&key)
                .context(invalid("component in an unknown directory"))?;

            // The root is the target directory, whatever it is called. It has no
            // parent, or is its own.
            let Some(parent) = directory.parent.filter(|parent| *parent != key) else {
                names.reverse();
                let path = names.join("/");
                return Ok(path.trim_start_matches('/').to_owned());
            };

            if let Some(name) = directory.name {
                // Such as `target:source`, where each is `short|long`.
                let name = path_string(strings, name)?;
                let name = long_name(name.split(':').next().unwrap_or_default());

                if !name.is_empty() && name != "." {
                    size = size.saturating_add(name.len());
                    names.push(name.to_owned());
                }
            }

            if size > MAX_PATH_SIZE {
                return Err(invalid("path is too long").into());
            }

            key = parent;
        }

        Err(invalid("directories are in a cycle or nested too deeply").into())
    }

    fn cabinet(&self, sequence: i32) -> Option<StringRef> {
        let index = self.media.partition_point(|(last, _)| *last < sequence);
        self.media.get(index).and_then(|(_, cabinet)| *cabinet)
    }
}

fn path_string(strings: &Strings, sref: StringRef) -> Result<String, Error> {
    if strings.bytes(sref)?.len() > MAX_PATH_SIZE {
        return Err(invalid("path is too long").into());
    }

    strings.get(sref)
}

fn long_name(name: &str) -> &str {
    name.split_once('|').map_or(name, |(_, long)| long)
}

/// Opens a cabinet outside of the package.
///
/// This is only ever borrowed. If [`Files`] owned it, then dropping that would
/// count as a use of the reader, which could not be used again before that.
type OpenExternal<'a, R> = dyn FnMut(&str) -> io::Result<Option<R>> + Send + Sync + 'a;

/// The files of a package, see [`Reader::files`].
pub struct Files<'a, R> {
    reader: &'a mut Reader<R>,
    list: Option<FileList>,
    index: usize,
    external: Option<&'a mut OpenExternal<'a, R>>,
    /// The cabinet last read from.
    cabinet: Option<OpenCabinet<R>>,
}

struct OpenCabinet<R> {
    /// As listed for the file.
    name: String,
    source: CabinetSource<R>,
    cabinet: Cabinet,
}

enum CabinetSource<R> {
    Embedded(OpenStream),
    External(R),
}

impl<R> Files<'_, R> {
    /// The next file, or `None` after the last one.
    ///
    /// The contents of the current file do not have to be read first.
    pub fn next_file(&mut self) -> Result<Option<File<'_, R>>, Error> {
        let Some(list) = &self.list else {
            return Ok(None);
        };

        let Some(&(sequence, row)) = list.order.get(self.index) else {
            return Ok(None);
        };

        self.index = self.index.saturating_add(1);

        let Reader { file, database, .. } = &mut *self.reader;
        let strings = &database.strings;
        let size = list
            .rows
            .int(row, list.size)?
            .and_then(|size| u64::try_from(size).ok())
            .context(invalid("bad file size"))?;

        Ok(Some(File {
            path: list.path(strings, row)?,
            size,
            version: match list.rows.string(row, list.version)? {
                Some(version) => Some(strings.get(version)?),
                None => None,
            },
            attributes: list.rows.int(row, list.attributes)?.unwrap_or(0) as u16,
            sequence,
            cabinet: match list.cabinet(sequence) {
                Some(cabinet) => Some(strings.get(cabinet)?),
                None => None,
            },
            key: match list.rows.string(row, list.key)? {
                Some(key) => strings.bytes(key)?,
                None => &[],
            },
            position: 0,
            input: file,
            external: match &mut self.external {
                Some(external) => Some(&mut **external),
                None => None,
            },
            open: &mut self.cabinet,
        }))
    }
}

/// A file in a package, whose contents are read through [`Read`].
///
/// The contents may be uncompressed or use MSZIP or LZX. Files which are not in
/// a cabinet, are split between several cabinets or use Quantum compression
/// cannot be read, and neither can those in a cabinet outside of the package
/// which was not opened through [`Reader::files_with_cabinets`]. This fails with
/// an [`io::Error`] of the kind
/// [`Unsupported`][io::ErrorKind::Unsupported]. For a malformed package it is
/// [`InvalidData`][io::ErrorKind::InvalidData] or
/// [`UnexpectedEof`][io::ErrorKind::UnexpectedEof]. All of these wrap an
/// [`Error`].
pub struct File<'a, R> {
    path: String,
    size: u64,
    version: Option<String>,
    attributes: u16,
    sequence: i32,
    cabinet: Option<String>,
    /// The name of the file in its cabinet.
    key: &'a [u8],
    position: u64,
    input: &'a mut CompoundFile<R>,
    external: Option<&'a mut OpenExternal<'a, R>>,
    open: &'a mut Option<OpenCabinet<R>>,
}

impl<R> File<'_, R> {
    /// The path of the file under the target directory.
    ///
    /// Standard folders such as `ProgramFiles64Folder` are only part of it when
    /// the package gives them a name.
    ///
    /// The path is not checked. It may contain `..` and must not be trusted
    /// when it is used to write files.
    pub fn path(&self) -> &str {
        &self.path
    }

    /// The size of the file in bytes.
    pub fn size(&self) -> u64 {
        self.size
    }

    /// The version of the file. It may also be the identifier of another file
    /// in the package, whose version is then used.
    pub fn version(&self) -> Option<&str> {
        self.version.as_deref()
    }

    /// The `msidbFileAttributes` bits of the file.
    pub fn attributes(&self) -> u16 {
        self.attributes
    }

    /// The position of the file in the cabinets of the package.
    pub fn sequence(&self) -> i32 {
        self.sequence
    }

    /// The cabinet listed for the file. One inside of the package starts with
    /// `#`.
    pub fn cabinet(&self) -> Option<&str> {
        self.cabinet.as_deref()
    }
}

impl<R> File<'_, R>
where
    R: Read + Seek,
{
    fn read_contents(&mut self, buf: &mut [u8]) -> Result<usize, ReadError> {
        let name = self
            .cabinet
            .as_deref()
            .filter(|_| self.attributes & ATTRIBUTE_NONCOMPRESSED == 0)
            .ok_or_else(|| ReadError::unsupported(Message::OutsideCabinet))?;

        let open = match self.open.take() {
            Some(open) if open.name == name => open,
            _ => match name.strip_prefix('#') {
                Some(stream) => {
                    let stream = self
                        .input
                        .stream(&streamname::encode(stream, false))?
                        .with_context(|| Message::MissingCabinet {
                            name: name.to_owned(),
                        })?;

                    OpenCabinet {
                        name: name.to_owned(),
                        cabinet: Cabinet::new(&mut StreamInput {
                            file: self.input,
                            stream: &stream,
                        })?,
                        source: CabinetSource::Embedded(stream),
                    }
                }
                None => {
                    let input = match &mut self.external {
                        Some(open) => open(name).map_err(ReadError::OpeningCabinet)?,
                        None => None,
                    };

                    let Some(mut input) = input else {
                        let name = name.to_owned();
                        return Err(ReadError::unsupported(Message::ExternalCabinet { name }));
                    };

                    OpenCabinet {
                        name: name.to_owned(),
                        cabinet: Cabinet::new(&mut PlainInput(&mut input))?,
                        source: CabinetSource::External(input),
                    }
                }
            },
        };

        let OpenCabinet {
            source, cabinet, ..
        } = self.open.insert(open);
        let entry = cabinet
            .entry(self.key)
            .context(invalid("file is missing from its cabinet"))?;

        if entry.size() != self.size {
            return Err(invalid("file has another size in its cabinet").into());
        }

        let n = match source {
            CabinetSource::Embedded(stream) => {
                let file = &mut *self.input;
                cabinet.read_at(&mut StreamInput { file, stream }, entry, self.position, buf)?
            }
            CabinetSource::External(input) => {
                cabinet.read_at(&mut PlainInput(input), entry, self.position, buf)?
            }
        };

        self.position = self.position.saturating_add(n as u64);
        Ok(n)
    }
}

impl<R> Read for File<'_, R>
where
    R: Read + Seek,
{
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }

        let error = match self.read_contents(buf) {
            Ok(n) => return Ok(n),
            Err(error) => error,
        };

        let message = Message::ReadingFile {
            path: self.path.clone().into(),
        };

        let (kind, result) = match error {
            ReadError::Input(error) => return Err(error),
            ReadError::OpeningCabinet(error) => (error.kind(), Err(error).context(message)),
            ReadError::Package(kind, error) => (kind, Err(error).context(message)),
        };

        result.map_err(|error| error.into_io(kind))
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;
    use crate::msi::cab::{self, CabFile};
    use crate::msi::cfb::{self, INSTALLER_CLSID, Stream};
    use crate::msi::stringpool::StringPool;
    use crate::msi::summary::SummaryInfo;
    use crate::msi::table::{Column, Table, Value};
    use crate::msi::{Architecture, Builder};

    /// Made by `wixl`, see `tests/data/msi/README.md`.
    const NATIVE: &[u8] = include_bytes!("../../tests/data/msi/native.msi");

    type Entry = (String, u64, Option<String>, u16, i32, Option<String>);

    /// The path of a file, with its contents or why they could not be read.
    type Contents = (String, io::Result<Vec<u8>>);

    fn list(package: &[u8]) -> Result<Vec<Entry>, Error> {
        let mut reader = Reader::new(Cursor::new(package))?;
        let mut files = reader.files()?;
        let mut out = Vec::new();

        while let Some(file) = files.next_file()? {
            out.push((
                file.path().to_owned(),
                file.size(),
                file.version().map(str::to_owned),
                file.attributes(),
                file.sequence(),
                file.cabinet().map(str::to_owned),
            ));
        }

        Ok(out)
    }

    fn contents(package: &[u8]) -> Result<Vec<Contents>, Error> {
        let mut reader = Reader::new(Cursor::new(package))?;
        let mut files = reader.files()?;
        let mut out = Vec::new();

        while let Some(mut file) = files.next_file()? {
            let mut data = Vec::new();
            let result = file.read_to_end(&mut data).map(|_| data);
            out.push((file.path().to_owned(), result));
        }

        Ok(out)
    }

    fn paths(package: &[u8]) -> Result<Vec<String>, Error> {
        Ok(list(package)?.into_iter().map(|entry| entry.0).collect())
    }

    fn package(
        directories: &[(&str, Option<&str>, &str)],
        files: &[(&str, &str, i32)],
        media: &[(i32, Option<&str>)],
        strings: usize,
    ) -> Vec<u8> {
        package_with_cabinets(directories, files, media, strings, Vec::new())
    }

    /// Write a package with the given directories, as `(id, parent, name)`,
    /// files, as `(directory, name, sequence)`, media, and cabinets, as
    /// `(name, data)`. The key of file `n` is `Fn` and its size is `n`.
    fn package_with_cabinets(
        directories: &[(&str, Option<&str>, &str)],
        files: &[(&str, &str, i32)],
        media: &[(i32, Option<&str>)],
        strings: usize,
        cabinets: Vec<(&str, Vec<u8>)>,
    ) -> Vec<u8> {
        let opt = |value: Option<&str>| value.map_or(Value::Null, Value::from);

        let mut property = Table::new(
            "Property",
            vec![Column::pk_str("Property", 72), Column::str("Value", 0)],
        );
        for (key, value) in [
            ("ProductName", "name"),
            ("ProductVersion", "1.0"),
            ("Manufacturer", "maker"),
            ("ProductCode", "{code}"),
            ("ProductLanguage", "1033"),
        ] {
            property.add_row(vec![key.into(), value.into()]);
        }
        for n in 0..strings {
            property.add_row(vec![format!("P{n}").into(), "x".into()]);
        }

        let mut directory = Table::new(
            "Directory",
            vec![
                Column::pk_str("Directory", 72),
                Column::opt_str("Directory_Parent", 72),
                Column::str("DefaultDir", 255),
            ],
        );
        for (id, parent, name) in directories {
            directory.add_row(vec![(*id).into(), opt(*parent), (*name).into()]);
        }

        let mut component = Table::new(
            "Component",
            vec![
                Column::pk_str("Component", 72),
                Column::str("Directory_", 72),
            ],
        );
        let mut file = Table::new(
            "File",
            vec![
                Column::pk_str("File", 72),
                Column::str("Component_", 72),
                Column::str("FileName", 255),
                Column::i32("FileSize"),
                Column::opt_str("Version", 72),
                Column::opt_i16("Attributes"),
                Column::i32("Sequence"),
            ],
        );
        for (n, (directory, name, sequence)) in files.iter().enumerate() {
            let id = format!("C{n}");
            component.add_row(vec![id.clone().into(), (*directory).into()]);
            file.add_row(vec![
                format!("F{n}").into(),
                id.into(),
                (*name).into(),
                (n as i32).into(),
                "1.2.3.4".into(),
                Value::Null,
                (*sequence).into(),
            ]);
        }

        let mut disks = Table::new(
            "Media",
            vec![
                Column::pk_i16("DiskId"),
                Column::i32("LastSequence"),
                Column::opt_str("Cabinet", 255),
            ],
        );
        for (n, (last, cabinet)) in media.iter().enumerate() {
            disks.add_row(vec![(n as i32 + 1).into(), (*last).into(), opt(*cabinet)]);
        }

        let tables = [property, directory, component, file, disks];
        let mut names = Table::new("_Tables", vec![Column::pk_str("Name", 64)]);
        let mut columns = Table::new(
            "_Columns",
            vec![
                Column::pk_str("Table", 64),
                Column::pk_i16("Number"),
                Column::str("Name", 64),
                Column::i16("Type"),
            ],
        );
        for table in &tables {
            names.add_row(vec![table.name.into()]);
            for (n, column) in table.columns.iter().enumerate() {
                columns.add_row(vec![
                    table.name.into(),
                    (n as i32 + 1).into(),
                    column.name.into(),
                    column.type_bits().into(),
                ]);
            }
        }

        let tables = tables.into_iter().chain([names, columns]);
        let mut pool = StringPool::new();
        let rows = tables
            .map(|table| (table.intern_rows(&mut pool).unwrap(), table))
            .collect::<Vec<_>>();
        let (pool_data, string_data) = pool.encode().unwrap();
        let mut streams = vec![("_StringPool", pool_data), ("_StringData", string_data)];
        for (rows, table) in rows {
            streams.push((
                table.name,
                table.encode_rows(rows, pool.long_string_refs()).unwrap(),
            ));
        }
        let mut streams = streams
            .into_iter()
            .map(|(name, data)| Stream {
                name: streamname::encode(name, true),
                data,
            })
            .collect::<Vec<_>>();
        streams.push(Stream {
            name: SUMMARY_INFO_STREAM_NAME.to_owned(),
            data: SummaryInfo::new("", "", "", "", "").encode().unwrap(),
        });
        streams.extend(cabinets.into_iter().map(|(name, data)| Stream {
            name: streamname::encode(name, false),
            data,
        }));

        let mut out = Vec::new();
        cfb::write_cfb(&mut out, INSTALLER_CLSID, streams).unwrap();
        out
    }

    fn built() -> Vec<u8> {
        let mut builder = Builder::new("hello-tool", Architecture::Arm64);
        builder
            .version("1.2.3")
            .manufacturer("Caf\u{e9}")
            .description("A greeting tool")
            .upgrade_code("{11111111-2222-3333-4444-555555555555}");
        builder
            .insert_file("bin/hello.exe")
            .contents(vec![b'X'; 5000]);
        builder
            .insert_file("etc/nested directory/long-config-name.toml")
            .contents(b"enabled = true\n".to_vec());
        builder.insert_file("empty").contents(Vec::new());

        let mut out = Vec::new();
        builder.write_to(&mut out).unwrap();
        out
    }

    #[test]
    fn builder_round_trip() {
        let package = built();
        let reader = Reader::new(Cursor::new(&package)).unwrap();
        assert_eq!(reader.name(), "hello-tool");
        assert_eq!(reader.version(), "1.2.3");
        assert_eq!(reader.manufacturer(), "Caf\u{e9}");
        assert_eq!(reader.description(), Some("A greeting tool"));
        assert_eq!(reader.architecture(), "Arm64");
        assert_eq!(reader.language(), "1033");
        assert_eq!(reader.product_code().len(), 38);
        assert_eq!(
            reader.upgrade_code(),
            Some("{11111111-2222-3333-4444-555555555555}")
        );

        let cabinet = Some("#files.cab".to_owned());
        let file = |path: &str, size, sequence| {
            (path.to_owned(), size, None, 512, sequence, cabinet.clone())
        };
        assert_eq!(
            list(&package).unwrap(),
            [
                file("hello-tool/bin/hello.exe", 5000, 1),
                file(
                    "hello-tool/etc/nested directory/long-config-name.toml",
                    15,
                    2
                ),
                file("hello-tool/empty", 0, 3),
            ]
        );
    }

    #[test]
    fn reads_a_native_package() {
        let reader = Reader::new(Cursor::new(NATIVE)).unwrap();
        assert_eq!(reader.name(), "Hello Native");
        assert_eq!(reader.version(), "1.2.3");
        assert_eq!(reader.manufacturer(), "Caf\u{e9} \u{d6}rebro");
        assert_eq!(reader.description(), Some("A package for testing"));
        assert_eq!(reader.architecture(), "x64");
        assert_eq!(reader.language(), "1033");
        assert_eq!(
            reader.product_code(),
            "{6F2A1C0E-58B4-4D0C-9B1E-0A7C3D5E9F11}"
        );
        assert_eq!(
            reader.upgrade_code(),
            Some("{B3C0A9D4-7E21-4F6B-8C55-1D2E3F405162}")
        );

        let file = |path: &str, size, sequence| {
            let path = format!("Hello Native/{path}");
            (
                path,
                size,
                None,
                512,
                sequence,
                Some("#files.cab".to_owned()),
            )
        };
        assert_eq!(
            list(NATIVE).unwrap(),
            [
                file("readme.txt", 12, 1),
                file("long data directory/numbers.txt", 38_893, 2),
                file("long data directory/caf\u{e9} menu.txt", 8, 3),
                file("long data directory/hello-config.toml", 19, 4),
            ]
        );
    }

    #[test]
    fn files_can_be_listed_again() {
        let mut reader = Reader::new(Cursor::new(built())).unwrap();
        assert!(reader.files().unwrap().next_file().unwrap().is_some());
        let mut files = reader.files().unwrap();
        let file = files.next_file().unwrap().unwrap();
        assert_eq!(file.path(), "hello-tool/bin/hello.exe");
    }

    #[test]
    fn directories_and_media() {
        let package = package(
            &[
                ("TARGETDIR", None, "SourceDir"),
                ("Same", Some("TARGETDIR"), "."),
                ("Moved", Some("Same"), "TGT|target dir:SRC|source dir"),
                ("Dot", Some("Moved"), ".:other"),
                ("Own", Some("Own"), "SourceDir"),
            ],
            &[
                ("Dot", "LONG~1.TXT|long name.txt", 3),
                ("TARGETDIR", "root.txt", 70_000),
                ("Own", "own.txt", 1),
                ("Same", "same.txt", 2),
            ],
            &[
                (70_000, None),
                (2, Some("#first.cab")),
                (3, Some("second.cab")),
            ],
            0,
        );

        let version = Some("1.2.3.4".to_owned());
        let file = |path: &str, size, sequence, cabinet: Option<&str>| {
            let cabinet = cabinet.map(str::to_owned);
            (path.to_owned(), size, version.clone(), 0, sequence, cabinet)
        };
        assert_eq!(
            list(&package).unwrap(),
            [
                file("own.txt", 2, 1, Some("#first.cab")),
                file("same.txt", 3, 2, Some("#first.cab")),
                file("target dir/long name.txt", 0, 3, Some("second.cab")),
                file("root.txt", 1, 70_000, None),
            ]
        );

        // A template without a platform is for Intel.
        let reader = Reader::new(Cursor::new(&package)).unwrap();
        assert_eq!(reader.architecture(), "Intel");
        assert_eq!(reader.description(), None);
        assert_eq!(reader.upgrade_code(), None);
    }

    #[test]
    fn missing_template() {
        let mut package = built();
        // The entry of the template in the directory of the summary, which
        // becomes one of an unknown property.
        let format = b"\xe0\x85\x9f\xf2\xf9\x4f\x68\x10\xab\x91\x08\x00\x2b\x27\xb3\xd9";
        let start = package.windows(16).position(|w| w == format).unwrap() + 20;
        let entry = package[start..]
            .chunks(8)
            .position(|entry| entry[..4] == [7, 0, 0, 0])
            .unwrap();
        package[start + entry * 8] = 100;

        let reader = Reader::new(Cursor::new(&package)).unwrap();
        assert_eq!(reader.name(), "hello-tool");
        assert_eq!(reader.architecture(), "Intel");
    }

    #[test]
    fn bad_directories() {
        let files = [("A", "file.txt", 1)];
        let cycle = [("A", Some("B"), "a"), ("B", Some("A"), "b")];
        assert!(paths(&package(&cycle, &files, &[], 0)).is_err());
        let cycle = [("A", Some("B"), "."), ("B", Some("A"), ".")];
        assert!(paths(&package(&cycle, &files, &[], 0)).is_err());
        let unknown = [("A", Some("B"), "a")];
        assert!(paths(&package(&unknown, &files, &[], 0)).is_err());
        assert!(paths(&package(&[], &files, &[], 0)).is_err());
    }

    #[test]
    fn long_string_references() {
        let package = package(
            &[("TARGETDIR", None, "SourceDir")],
            &[("TARGETDIR", "file.txt", 1)],
            &[],
            70_000,
        );
        assert_eq!(paths(&package).unwrap(), ["file.txt"]);
    }

    #[test]
    fn contents_round_trip() {
        let contents = contents(&built()).unwrap();
        let contents = contents.into_iter().map(|(_, result)| result.unwrap());
        assert_eq!(
            contents.collect::<Vec<_>>(),
            [vec![b'X'; 5000], b"enabled = true\n".to_vec(), Vec::new()]
        );
    }

    #[test]
    fn contents_of_a_native_package() {
        let contents = contents(NATIVE).unwrap();
        let contents = contents.into_iter().map(|(_, result)| result.unwrap());
        assert_eq!(
            contents.collect::<Vec<_>>(),
            [
                include_bytes!("../../tests/data/msi/readme.txt").to_vec(),
                include_bytes!("../../tests/data/msi/numbers.txt").to_vec(),
                include_bytes!("../../tests/data/msi/cafe.txt").to_vec(),
                include_bytes!("../../tests/data/msi/hello.toml").to_vec(),
            ]
        );
    }

    #[test]
    fn contents_may_be_skipped() {
        let mut reader = Reader::new(Cursor::new(NATIVE)).unwrap();
        let numbers = include_bytes!("../../tests/data/msi/numbers.txt");

        for _ in 0..2 {
            let mut files = reader.files().unwrap();
            files.next_file().unwrap().unwrap();

            let mut file = files.next_file().unwrap().unwrap();
            let mut part = [0; 100];
            file.read_exact(&mut part).unwrap();
            assert_eq!(part, numbers[..100]);

            files.next_file().unwrap().unwrap();
            let mut file = files.next_file().unwrap().unwrap();
            let mut contents = String::new();
            file.read_to_string(&mut contents).unwrap();
            assert_eq!(
                contents,
                include_str!("../../tests/data/msi/hello.toml"),
                "after skipping part of a file"
            );
        }
    }

    #[test]
    fn uncompressed_attribute() {
        let mut reader = Reader::new(Cursor::new(NATIVE)).unwrap();
        let mut files = reader.files().unwrap();
        let mut file = files.next_file().unwrap().unwrap();
        file.attributes |= ATTRIBUTE_NONCOMPRESSED;
        let error = file.read(&mut [0; 1]).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
    }

    #[test]
    fn several_cabinets() {
        let file = |name, data| CabFile { name, data };
        let first = cab::build(&[file("F2", b"22"), file("F1", b"1")]).unwrap();
        let second = cab::build(&[file("F3", b"333"), file("F5", b"5")]).unwrap();

        let package = package_with_cabinets(
            &[("TARGETDIR", None, "SourceDir")],
            &[
                ("TARGETDIR", "outside", 9),
                ("TARGETDIR", "1", 2),
                ("TARGETDIR", "2", 1),
                ("TARGETDIR", "3", 3),
                ("TARGETDIR", "absent", 4),
                ("TARGETDIR", "resized", 5),
                ("TARGETDIR", "external", 6),
                ("TARGETDIR", "missing", 7),
            ],
            &[
                (2, Some("#first.cab")),
                (5, Some("#second.cab")),
                (6, Some("third.cab")),
                (7, Some("#fourth.cab")),
                (9, None),
            ],
            0,
            vec![("first.cab", first), ("second.cab", second)],
        );

        let contents = contents(&package).unwrap();
        let contents = contents
            .into_iter()
            .map(|(path, result)| {
                let result = result.map_err(|error| {
                    let kind = error.kind();
                    let error = error.downcast::<Error>().unwrap();
                    assert_eq!(error.to_string(), format!("reading file `{path}`"));
                    let source = std::error::Error::source(&error).unwrap();
                    (kind, source.to_string())
                });
                (path, result)
            })
            .collect::<Vec<_>>();

        let ok = |path: &str, contents: &[u8]| (path.to_owned(), Ok(contents.to_vec()));
        let error =
            |path: &str, kind, message: &str| (path.to_owned(), Err((kind, message.to_owned())));
        assert_eq!(
            contents,
            [
                ok("2", b"22"),
                ok("1", b"1"),
                ok("3", b"333"),
                error(
                    "absent",
                    io::ErrorKind::InvalidData,
                    "invalid package: file is missing from its cabinet"
                ),
                error(
                    "resized",
                    io::ErrorKind::InvalidData,
                    "invalid package: file has another size in its cabinet"
                ),
                error(
                    "external",
                    io::ErrorKind::Unsupported,
                    "cabinet `third.cab` is outside of the package, which is not supported"
                ),
                error(
                    "missing",
                    io::ErrorKind::InvalidData,
                    "missing cabinet `#fourth.cab`"
                ),
                error(
                    "outside",
                    io::ErrorKind::Unsupported,
                    "files stored outside of a cabinet are not supported"
                ),
            ]
        );
    }

    /// The path of each file, with its contents or the kind and source of the
    /// error.
    type Outcomes = Vec<(String, Result<Vec<u8>, (io::ErrorKind, String)>)>;

    /// Read the files for which `read` gives `true`, with cabinets outside of
    /// the package, and give the names of those which were opened.
    fn external_contents(
        package: &[u8],
        cabinets: &[(&str, &[u8])],
        read: fn(&str) -> bool,
    ) -> (Outcomes, Vec<String>) {
        let mut opened = Vec::new();
        let mut open = |name: &str| {
            opened.push(name.to_owned());

            if name == "fails.cab" {
                return Err(io::Error::new(io::ErrorKind::PermissionDenied, "denied"));
            }

            let cabinet = cabinets.iter().find(|(other, _)| *other == name);
            Ok(cabinet.map(|(_, data)| Cursor::new(*data)))
        };

        let mut reader = Reader::new(Cursor::new(package)).unwrap();
        let mut files = reader.files_with_cabinets(&mut open).unwrap();
        let mut out = Vec::new();

        while let Some(mut file) = files.next_file().unwrap() {
            if !read(file.path()) {
                continue;
            }

            let path = file.path().to_owned();
            let mut data = Vec::new();
            let result = file.read_to_end(&mut data).map(|_| data);
            let result = result.map_err(|error| {
                let kind = error.kind();
                let error = error.downcast::<Error>().unwrap();
                assert_eq!(error.to_string(), format!("reading file `{path}`"));
                let source = std::error::Error::source(&error).unwrap();
                (kind, source.to_string())
            });
            out.push((path, result));
        }

        (out, opened)
    }

    #[test]
    fn external_cabinets() {
        let file = |name, data| CabFile { name, data };
        let one = cab::build(&[file("F2", b"22"), file("F1", b"1")]).unwrap();
        let two = cab::build(&[file("F3", b"333")]).unwrap();
        let lacking = cab::build(&[file("F3", b"333"), file("F8", b"8")]).unwrap();
        let inside = cab::build(&[file("F4", b"4444")]).unwrap();

        let package = package_with_cabinets(
            &[("TARGETDIR", None, "SourceDir")],
            &[
                ("TARGETDIR", "uncompressed", 20),
                ("TARGETDIR", "1", 2),
                ("TARGETDIR", "2", 1),
                ("TARGETDIR", "3", 4),
                ("TARGETDIR", "4", 3),
                ("TARGETDIR", "missing", 5),
                ("TARGETDIR", "fails", 6),
                ("TARGETDIR", "text", 7),
                ("TARGETDIR", "resized", 8),
                ("TARGETDIR", "absent", 9),
                ("TARGETDIR", "truncated", 10),
            ],
            &[
                (2, Some("one.cab")),
                (3, Some("#inside.cab")),
                (4, Some("../two.cab")),
                (5, Some("missing.cab")),
                (6, Some("fails.cab")),
                (7, Some("text.cab")),
                (9, Some("lacking.cab")),
                (10, Some("truncated.cab")),
                (20, None),
            ],
            0,
            vec![("inside.cab", inside)],
        );
        let cabinets = [
            ("one.cab", &one[..]),
            ("../two.cab", &two),
            ("text.cab", &[b'x'; 100]),
            ("lacking.cab", &lacking),
            ("truncated.cab", &one[..40]),
        ];

        let ok = |path: &str, contents: &[u8]| (path.to_owned(), Ok(contents.to_vec()));
        let error =
            |path: &str, kind, message: &str| (path.to_owned(), Err((kind, message.to_owned())));
        let invalid = io::ErrorKind::InvalidData;

        let (contents, opened) = external_contents(&package, &cabinets, |_| true);
        assert_eq!(
            contents,
            [
                ok("2", b"22"),
                ok("1", b"1"),
                ok("4", b"4444"),
                ok("3", b"333"),
                error(
                    "missing",
                    io::ErrorKind::Unsupported,
                    "cabinet `missing.cab` is outside of the package, which is not supported"
                ),
                error("fails", io::ErrorKind::PermissionDenied, "denied"),
                error("text", invalid, "invalid package: not a cabinet"),
                error(
                    "resized",
                    invalid,
                    "invalid package: file has another size in its cabinet"
                ),
                error(
                    "absent",
                    invalid,
                    "invalid package: file is missing from its cabinet"
                ),
                error(
                    "truncated",
                    io::ErrorKind::UnexpectedEof,
                    "package is truncated"
                ),
                error(
                    "uncompressed",
                    io::ErrorKind::Unsupported,
                    "files stored outside of a cabinet are not supported"
                ),
            ]
        );
        // Once for consecutive files, and only for those outside.
        assert_eq!(
            opened,
            [
                "one.cab",
                "../two.cab",
                "missing.cab",
                "fails.cab",
                "text.cab",
                "lacking.cab",
                "truncated.cab",
            ]
        );

        // A cabinet is not opened for files which are skipped.
        let (contents, opened) = external_contents(&package, &cabinets, |path| path == "3");
        assert_eq!(contents, [ok("3", b"333")]);
        assert_eq!(opened, ["../two.cab"]);

        let (_, opened) = external_contents(&package, &cabinets, |path| path == "4");
        assert!(opened.is_empty());
        let (_, opened) = external_contents(&package, &cabinets, |_| false);
        assert!(opened.is_empty());
    }

    /// The same cabinet gives the same contents inside and outside of a package,
    /// here with MSZIP.
    #[test]
    fn external_cabinet_of_a_native_package() {
        let mut file = CompoundFile::new(Cursor::new(NATIVE)).unwrap();
        let name = streamname::encode("files.cab", false);
        let cabinet = file.read_stream(&name, &mut { MAX_METADATA_SIZE });
        let cabinet = cabinet.unwrap().unwrap();

        // Drop the `#` by making the name in the string pool another one.
        let mut package = NATIVE.to_vec();
        let at = package
            .windows(10)
            .position(|w| w == b"#files.cab")
            .unwrap();
        package[at] = b'_';

        let (contents, opened) = external_contents(&package, &[("_files.cab", &cabinet)], |_| true);
        let expected = self::contents(NATIVE).unwrap().into_iter();
        let expected = expected.map(|(path, result)| (path, Ok(result.unwrap())));
        assert_eq!(contents, expected.collect::<Vec<_>>());
        assert_eq!(opened, ["_files.cab"]);

        for len in 0..cabinet.len() {
            let cabinets = [("_files.cab", &cabinet[..len])];
            let (contents, _) = external_contents(&package, &cabinets, |_| true);
            assert!(contents.iter().any(|(_, result)| result.is_err()), "{len}");
        }
    }

    #[test]
    fn files_do_not_hold_the_reader() {
        fn check<T: Send + Sync>(_: &T) {}

        let mut reader = Reader::new(Cursor::new(NATIVE)).unwrap();
        let mut open = |_: &str| Ok(None);
        let files = reader.files_with_cabinets(&mut open).unwrap();
        check(&files);
        // The reader can be used while `files` is in scope but no longer used.
        assert_eq!(reader.name(), "Hello Native");
    }

    #[test]
    fn truncated_packages() {
        for package in [&built()[..], NATIVE] {
            let expected = contents(package).unwrap();
            let mut failed = 0;

            for len in 0..package.len() {
                // Only the last sectors may be left out without being noticed.
                let Ok(contents) = contents(&package[..len]) else {
                    failed += 1;
                    continue;
                };

                assert_eq!(contents.len(), expected.len(), "{len}");

                for ((path, result), (expected_path, expected)) in contents.iter().zip(&expected) {
                    assert_eq!(path, expected_path, "{len}");

                    match result {
                        Ok(data) => assert!(data == expected.as_ref().unwrap(), "{len}"),
                        Err(error) => assert!(error.get_ref().unwrap().is::<Error>()),
                    }
                }
            }

            assert!(failed > package.len() / 2);
        }
    }

    fn change_bytes(package: &[u8], indexes: impl Iterator<Item = usize>, values: &[fn(u8) -> u8]) {
        let mut package = package.to_vec();

        for index in indexes {
            let byte = package[index];

            for value in values {
                package[index] = value(byte);

                for (_, result) in contents(&package).unwrap_or_default() {
                    if let Err(error) = result {
                        assert!(error.get_ref().unwrap().is::<Error>());
                    }
                }
            }

            package[index] = byte;
        }
    }

    #[test]
    fn changed_bytes() {
        let values: [fn(u8) -> u8; 4] = [|_| 0, |_| 0xff, |byte| byte ^ 1, |byte| byte ^ 0x80];
        let built = built();
        change_bytes(&built, 0..built.len(), &values);

        // This takes longer to read, so only try one value for each byte.
        std::thread::scope(|scope| {
            for (start, value) in values.iter().enumerate() {
                let indexes = (start..NATIVE.len()).step_by(values.len());
                scope.spawn(move || change_bytes(NATIVE, indexes, std::slice::from_ref(value)));
            }
        });
    }
}
