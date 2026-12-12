//! MSI database table schema and columnar row serialization (adapted from `rust-msi`).

use std::io::{Read, Seek};

use crate::Error;
use crate::error::{Context, Message};

use super::cfb::{CompoundFile, u16_at, u32_at};
use super::invalid;
use super::streamname;
use super::stringpool::{StringPool, StringRef, Strings};

// Column type bitfield flags in `_Columns.Type`:
const COL_VALID_BIT: i32 = 0x0100;
const COL_LOCALIZABLE_BIT: i32 = 0x0200;
const COL_SHORT_BIT: i32 = 0x0400;
const COL_STRING_BIT: i32 = 0x0800;
const COL_NULLABLE_BIT: i32 = 0x1000;
const COL_PRIMARY_KEY_BIT: i32 = 0x2000;

#[derive(Clone, Copy, Debug)]
pub(crate) enum ColumnType {
    Int16,
    Int32,
    Str(usize),
}

impl ColumnType {
    fn base_bits(self) -> i32 {
        match self {
            Self::Int16 => COL_SHORT_BIT | 0x0002,
            Self::Int32 => 0x0004,
            Self::Str(max_len) => COL_STRING_BIT | COL_SHORT_BIT | (max_len as i32),
        }
    }

    /// Append a value, or give `None` if it is not one for this type.
    fn write_value(self, out: &mut Vec<u8>, value: ValueRef, long_refs: bool) -> Option<()> {
        match (self, value) {
            (Self::Int16, ValueRef::Null) => out.extend_from_slice(&0i16.to_le_bytes()),
            (Self::Int16, ValueRef::Int(n)) => {
                let encoded = i16::try_from(n).ok()? ^ -0x8000;
                out.extend_from_slice(&encoded.to_le_bytes());
            }
            (Self::Int32, ValueRef::Null) => out.extend_from_slice(&0i32.to_le_bytes()),
            (Self::Int32, ValueRef::Int(n)) => {
                let encoded = n ^ -0x8000_0000;
                out.extend_from_slice(&encoded.to_le_bytes());
            }
            (Self::Str(_), ValueRef::Null) => StringRef::write(out, None, long_refs),
            (Self::Str(_), ValueRef::Str(sref)) => StringRef::write(out, Some(sref), long_refs),
            (Self::Int16 | Self::Int32, ValueRef::Str(_)) | (Self::Str(_), ValueRef::Int(_)) => {
                return None;
            }
        }
        Some(())
    }
}

#[derive(Clone, Debug)]
pub(crate) struct Column {
    pub(crate) name: &'static str,
    pub(crate) coltype: ColumnType,
    pub(crate) primary_key: bool,
    pub(crate) nullable: bool,
    pub(crate) localizable: bool,
}

impl Column {
    pub(crate) const fn pk_str(name: &'static str, max_len: usize) -> Self {
        Self {
            name,
            coltype: ColumnType::Str(max_len),
            primary_key: true,
            nullable: false,
            localizable: false,
        }
    }

    pub(crate) const fn pk_i16(name: &'static str) -> Self {
        Self {
            name,
            coltype: ColumnType::Int16,
            primary_key: true,
            nullable: false,
            localizable: false,
        }
    }

    pub(crate) const fn str(name: &'static str, max_len: usize) -> Self {
        Self {
            name,
            coltype: ColumnType::Str(max_len),
            primary_key: false,
            nullable: false,
            localizable: false,
        }
    }

    pub(crate) const fn opt_str(name: &'static str, max_len: usize) -> Self {
        Self {
            name,
            coltype: ColumnType::Str(max_len),
            primary_key: false,
            nullable: true,
            localizable: false,
        }
    }

    pub(crate) const fn i16(name: &'static str) -> Self {
        Self {
            name,
            coltype: ColumnType::Int16,
            primary_key: false,
            nullable: false,
            localizable: false,
        }
    }

    pub(crate) const fn opt_i16(name: &'static str) -> Self {
        Self {
            name,
            coltype: ColumnType::Int16,
            primary_key: false,
            nullable: true,
            localizable: false,
        }
    }

    pub(crate) const fn i32(name: &'static str) -> Self {
        Self {
            name,
            coltype: ColumnType::Int32,
            primary_key: false,
            nullable: false,
            localizable: false,
        }
    }

    pub(crate) const fn localizable(mut self) -> Self {
        self.localizable = true;
        self
    }

    pub(crate) fn type_bits(&self) -> i32 {
        let mut bits = self.coltype.base_bits() | COL_VALID_BIT;
        if self.primary_key {
            bits |= COL_PRIMARY_KEY_BIT;
        }
        if self.nullable {
            bits |= COL_NULLABLE_BIT;
        }
        if self.localizable {
            bits |= COL_LOCALIZABLE_BIT;
        }
        bits
    }
}

#[derive(Clone, Debug)]
pub(crate) enum Value {
    Null,
    Int(i32),
    Str(String),
}

impl From<i32> for Value {
    fn from(v: i32) -> Self {
        Self::Int(v)
    }
}

impl From<&str> for Value {
    fn from(v: &str) -> Self {
        Self::Str(v.to_owned())
    }
}

impl From<String> for Value {
    fn from(v: String) -> Self {
        Self::Str(v)
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) enum ValueRef {
    Null,
    Int(i32),
    Str(StringRef),
}

pub(crate) struct Table {
    pub(crate) name: &'static str,
    pub(crate) columns: Vec<Column>,
    pub(crate) rows: Vec<Vec<Value>>,
}

impl Table {
    pub(crate) fn new(name: &'static str, columns: Vec<Column>) -> Self {
        Self {
            name,
            columns,
            rows: Vec::new(),
        }
    }

    pub(crate) fn add_row(&mut self, row: Vec<Value>) {
        self.rows.push(row);
    }

    /// Intern all string values in this table and return resolved rows.
    pub(crate) fn intern_rows(&self, pool: &mut StringPool) -> Result<Vec<Vec<ValueRef>>, Error> {
        self.rows
            .iter()
            .map(|row| {
                row.iter()
                    .map(|val| {
                        Ok(match val {
                            Value::Null => ValueRef::Null,
                            Value::Int(n) => ValueRef::Int(*n),
                            Value::Str(s) => ValueRef::Str(pool.intern(s.clone())?),
                        })
                    })
                    .collect()
            })
            .collect()
    }

    /// Serialize resolved rows in MSI columnar order (sorted by primary key / row order).
    pub(crate) fn encode_rows(
        &self,
        mut rows: Vec<Vec<ValueRef>>,
        long_refs: bool,
    ) -> Result<Vec<u8>, Error> {
        rows.sort();
        let mut out = Vec::new();
        for (col_idx, col) in self.columns.iter().enumerate() {
            for row in &rows {
                row.get(col_idx)
                    .filter(|_| row.len() == self.columns.len())
                    .and_then(|value| col.coltype.write_value(&mut out, *value, long_refs))
                    .context(Message::InvalidTableValue { table: self.name })?;
            }
        }
        Ok(out)
    }
}

#[derive(Clone, Copy)]
enum CellType {
    Int16,
    Int32,
    Str,
    /// Set when the row has a stream with the value.
    Binary,
}

impl CellType {
    fn from_bits(bits: i32) -> Result<Self, Error> {
        if bits & COL_STRING_BIT != 0 {
            return Ok(
                if bits & 0xffff & !COL_NULLABLE_BIT == COL_STRING_BIT | COL_VALID_BIT {
                    Self::Binary
                } else {
                    Self::Str
                },
            );
        }

        match bits & 0xff {
            1 | 2 => Ok(Self::Int16),
            4 => Ok(Self::Int32),
            _ => Err(invalid("bad column type").into()),
        }
    }

    fn width(self, long_refs: bool) -> usize {
        match self {
            Self::Int16 | Self::Binary => 2,
            Self::Int32 => 4,
            Self::Str => 2 + usize::from(long_refs),
        }
    }
}

struct CellColumn {
    name: String,
    ty: CellType,
    width: usize,
    /// Where the values of the column start.
    offset: usize,
}

/// The rows of a table being read.
pub(crate) struct Rows {
    data: Vec<u8>,
    len: usize,
    columns: Vec<CellColumn>,
}

/// The position of a column in [`Rows`].
#[derive(Clone, Copy)]
pub(crate) struct ColumnIndex(usize);

impl Rows {
    fn new(
        data: Vec<u8>,
        schema: impl IntoIterator<Item = (String, CellType)>,
        long_refs: bool,
    ) -> Result<Self, Error> {
        let mut columns = Vec::new();
        let mut row_size = 0usize;

        for (name, ty) in schema {
            let width = ty.width(long_refs);
            columns.push(CellColumn {
                name,
                ty,
                width,
                offset: row_size,
            });
            row_size = row_size.saturating_add(width);
        }

        let len = data.len().checked_div(row_size).unwrap_or(0);

        if len.checked_mul(row_size) != Some(data.len()) {
            return Err(invalid("table has a partial row").into());
        }

        for column in &mut columns {
            column.offset = column.offset.saturating_mul(len);
        }

        Ok(Self { data, len, columns })
    }

    pub(crate) fn len(&self) -> usize {
        self.len
    }

    pub(crate) fn column(&self, name: &str) -> Result<ColumnIndex, Error> {
        self.columns
            .iter()
            .position(|c| c.name == name)
            .map(ColumnIndex)
            .context(invalid("missing column in a table"))
    }

    fn cell(&self, row: usize, column: ColumnIndex) -> Result<ValueRef, Error> {
        let column = self
            .columns
            .get(column.0)
            .filter(|_| row < self.len)
            .context(invalid("table cell out of bounds"))?;
        let offset = row
            .saturating_mul(column.width)
            .saturating_add(column.offset);

        Ok(match column.ty {
            CellType::Int16 => match u16_at(&self.data, offset)? {
                0 => ValueRef::Null,
                n => ValueRef::Int(i32::from((n ^ 0x8000) as i16)),
            },
            CellType::Int32 => match u32_at(&self.data, offset)? {
                0 => ValueRef::Null,
                n => ValueRef::Int((n ^ 0x8000_0000) as i32),
            },
            CellType::Str => {
                let low = u32::from(u16_at(&self.data, offset)?);
                let high = match column.width {
                    3 => self.data.get(offset.saturating_add(2)).copied(),
                    _ => None,
                };
                let raw = low | u32::from(high.unwrap_or(0)) << 16;
                StringRef::from_raw(raw).map_or(ValueRef::Null, ValueRef::Str)
            }
            CellType::Binary => ValueRef::Null,
        })
    }

    pub(crate) fn int(&self, row: usize, column: ColumnIndex) -> Result<Option<i32>, Error> {
        match self.cell(row, column)? {
            ValueRef::Null => Ok(None),
            ValueRef::Int(n) => Ok(Some(n)),
            ValueRef::Str(_) => Err(invalid("string in place of a number").into()),
        }
    }

    pub(crate) fn string(
        &self,
        row: usize,
        column: ColumnIndex,
    ) -> Result<Option<StringRef>, Error> {
        match self.cell(row, column)? {
            ValueRef::Null => Ok(None),
            ValueRef::Str(sref) => Ok(Some(sref)),
            ValueRef::Int(_) => Err(invalid("number in place of a string").into()),
        }
    }
}

/// The strings and the schema of a package being read.
pub(crate) struct Database {
    pub(crate) strings: Strings,
    tables: Rows,
    columns: Rows,
}

impl Database {
    pub(crate) fn new<R>(file: &mut CompoundFile<R>, budget: &mut u64) -> Result<Self, Error>
    where
        R: Read + Seek,
    {
        let mut read = |name: &'static str| {
            file.read_stream(&streamname::encode(name, true), budget)
                .with_context(|| Message::ReadingTable { name })?
                .context(invalid("not an installer database"))
        };

        let strings = Strings::decode(&read("_StringPool")?, read("_StringData")?)?;
        let long_refs = strings.long_refs();

        let tables = Rows::new(
            read("_Tables")?,
            [("Name".to_owned(), CellType::Str)],
            long_refs,
        )?;
        let columns = Rows::new(
            read("_Columns")?,
            [
                ("Table".to_owned(), CellType::Str),
                ("Number".to_owned(), CellType::Int16),
                ("Name".to_owned(), CellType::Str),
                ("Type".to_owned(), CellType::Int16),
            ],
            long_refs,
        )?;

        Ok(Self {
            strings,
            tables,
            columns,
        })
    }

    fn is_name(&self, sref: Option<StringRef>, name: &str) -> Result<bool, Error> {
        Ok(match sref {
            Some(sref) => self.strings.bytes(sref)? == name.as_bytes(),
            None => false,
        })
    }

    /// Read a table, or `None` if the package does not have it.
    pub(crate) fn table<R>(
        &self,
        file: &mut CompoundFile<R>,
        name: &'static str,
        budget: &mut u64,
    ) -> Result<Option<Rows>, Error>
    where
        R: Read + Seek,
    {
        let mut exists = false;

        for row in 0..self.tables.len() {
            if self.is_name(self.tables.string(row, ColumnIndex(0))?, name)? {
                exists = true;
                break;
            }
        }

        if !exists {
            return Ok(None);
        }

        let mut schema = Vec::new();

        for row in 0..self.columns.len() {
            if !self.is_name(self.columns.string(row, ColumnIndex(0))?, name)? {
                continue;
            }

            let (Some(number), Some(column), Some(bits)) = (
                self.columns.int(row, ColumnIndex(1))?,
                self.columns.string(row, ColumnIndex(2))?,
                self.columns.int(row, ColumnIndex(3))?,
            ) else {
                return Err(invalid("bad column in a table").into());
            };

            if schema.len() >= usize::from(u8::MAX) {
                return Err(invalid("too many columns in a table").into());
            }

            schema.push((number, column, CellType::from_bits(bits)?));
        }

        schema.sort_by_key(|(number, ..)| *number);

        if !schema
            .iter()
            .map(|(number, ..)| *number)
            .eq(1..=schema.len() as i32)
        {
            return Err(invalid("bad column numbers in a table").into());
        }

        let schema = schema
            .into_iter()
            .map(|(_, name, ty)| Ok((self.strings.get(name)?, ty)))
            .collect::<Result<Vec<_>, Error>>()?;

        // A table without rows has no stream.
        let data = file
            .read_stream(&streamname::encode(name, true), budget)
            .with_context(|| Message::ReadingTable { name })?
            .unwrap_or_default();

        let rows = Rows::new(data, schema, self.strings.long_refs())
            .with_context(|| Message::ReadingTable { name })?;
        Ok(Some(rows))
    }
}

#[cfg(test)]
mod tests {
    use super::{Column, Table, Value};
    use crate::error::Message;
    use crate::msi::stringpool::StringPool;

    #[test]
    fn column_type_bits_match_windows_installer_schema() {
        assert_eq!(Column::pk_str("Property", 72).type_bits(), 0x2d48);
        assert_eq!(Column::str("Value", 0).localizable().type_bits(), 0x0f00);
        assert_eq!(
            Column::str("FileName", 255).localizable().type_bits(),
            0x0fff
        );
        assert_eq!(Column::opt_str("Version", 72).type_bits(), 0x1d48);
        assert_eq!(Column::i16("Sequence").type_bits(), 0x0502);
        assert_eq!(Column::opt_i16("Attributes").type_bits(), 0x1502);
        assert_eq!(Column::pk_i16("DiskId").type_bits(), 0x2502);
        assert_eq!(Column::i32("FileSize").type_bits(), 0x0104);
    }

    #[test]
    fn rows_must_match_the_columns() {
        let encode = |row| {
            let columns = vec![Column::pk_i16("A"), Column::opt_str("B", 8)];
            let mut table = Table::new("Test", columns);
            table.add_row(row);
            let rows = table.intern_rows(&mut StringPool::new()).unwrap();
            table.encode_rows(rows, false)
        };

        let bytes = encode(vec![Value::from(1), Value::from("x")]).unwrap();
        assert_eq!(bytes, [0x01, 0x80, 0x01, 0x00]);

        for row in [
            vec![Value::from("x"), Value::Null],
            vec![Value::from(1), Value::from(1)],
            vec![Value::from(0x8000), Value::Null],
            vec![Value::from(1)],
            vec![Value::from(1), Value::Null, Value::Null],
        ] {
            let error = encode(row).unwrap_err();
            assert!(matches!(
                error.message(),
                Message::InvalidTableValue { table: "Test" }
            ));
        }
    }
}
