use std::collections::HashMap;
use std::io::{Read, Seek};
use std::marker::PhantomData;

use crate::Error;
use crate::error::{Context, Message};

use super::cfb::CompoundFile;
use super::invalid;
use super::streamname::SUMMARY_INFO_STREAM_NAME;
use super::stringpool::{StringRef, Strings};
use super::summary::Summary;
use super::table::{ColumnIndex, Database, Rows};

/// Upper limit of the size of the tables and strings which are read.
const MAX_METADATA_SIZE: u64 = 64 * 1024 * 1024;
/// Windows paths have at most 32767 UTF-16 units, each up to 3 bytes of UTF-8.
const MAX_PATH_SIZE: usize = 32767 * 3;
const MAX_DIRECTORY_DEPTH: usize = 256;

/// Reader of a Windows Installer (`.msi`) package.
///
/// Text is read in the UTF-8, Windows-1252 and ASCII code pages. With any other
/// code page, text that is not ASCII is an error.
///
/// # Examples
///
/// ```
/// use std::io::Cursor;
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
/// while let Some(file) = files.next_file()? {
///     assert_eq!(file.path(), "hello/bin/hello.exe");
///     assert_eq!(file.size(), 2);
/// }
/// # Ok::<_, kolli::Error>(())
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

        // Such as `x64;1033`. Windows takes a missing platform as Intel.
        let template = summary
            .template
            .context(invalid("missing template in the summary information"))?;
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
    pub fn files(&mut self) -> Result<Files<'_, R>, Error> {
        let list = FileList::new(&mut self.file, &self.database)?;

        Ok(Files {
            reader: self,
            list,
            index: 0,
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

/// The files of a package, see [`Reader::files`].
pub struct Files<'a, R> {
    reader: &'a mut Reader<R>,
    list: Option<FileList>,
    index: usize,
}

impl<R> Files<'_, R> {
    /// The next file, or `None` after the last one.
    pub fn next_file(&mut self) -> Result<Option<File<'_, R>>, Error> {
        let Some(list) = &self.list else {
            return Ok(None);
        };

        let Some(&(sequence, row)) = list.order.get(self.index) else {
            return Ok(None);
        };

        self.index = self.index.saturating_add(1);

        let strings = &self.reader.database.strings;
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
            _reader: PhantomData,
        }))
    }
}

/// A file in a package.
pub struct File<'a, R> {
    path: String,
    size: u64,
    version: Option<String>,
    attributes: u16,
    sequence: i32,
    cabinet: Option<String>,
    _reader: PhantomData<&'a mut Reader<R>>,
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

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;
    use crate::msi::cfb::{self, INSTALLER_CLSID, Stream};
    use crate::msi::streamname;
    use crate::msi::stringpool::StringPool;
    use crate::msi::summary::SummaryInfo;
    use crate::msi::table::{Column, Table, Value};
    use crate::msi::{Architecture, Builder};

    /// Made by `wixl`, see `tests/data/msi/README.md`.
    const NATIVE: &[u8] = include_bytes!("../../tests/data/msi/native.msi");

    type Entry = (String, u64, Option<String>, u16, i32, Option<String>);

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

    fn paths(package: &[u8]) -> Result<Vec<String>, Error> {
        Ok(list(package)?.into_iter().map(|entry| entry.0).collect())
    }

    /// Write a package with the given directories, as `(id, parent, name)`,
    /// files, as `(directory, name, sequence)`, and media.
    fn package(
        directories: &[(&str, Option<&str>, &str)],
        files: &[(&str, &str, i32)],
        media: &[(i32, Option<&str>)],
        strings: usize,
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
            .map(|table| (table.intern_rows(&mut pool), table))
            .collect::<Vec<_>>();
        let (pool_data, string_data) = pool.encode();
        let mut streams = vec![("_StringPool", pool_data), ("_StringData", string_data)];
        for (rows, table) in rows {
            streams.push((table.name, table.encode_rows(rows, pool.long_string_refs())));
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
            data: SummaryInfo::new("", "", "", "", "").encode(),
        });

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
    fn truncated_packages() {
        let package = built();
        let expected = paths(&package).unwrap();

        for len in 0..package.len() {
            // Only the last sectors may be left out without being noticed.
            if let Ok(paths) = paths(&package[..len]) {
                assert_eq!(paths, expected, "{len}");
            }
        }

        assert!(paths(&package[..package.len() / 2]).is_err());
    }

    #[test]
    fn changed_bytes() {
        let mut package = built();

        for index in 0..package.len() {
            let byte = package[index];

            for value in [0, 0xff, byte ^ 1, byte ^ 0x80] {
                package[index] = value;
                let _ = paths(&package);
            }

            package[index] = byte;
        }
    }
}
