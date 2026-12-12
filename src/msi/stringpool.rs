//! MSI `_StringPool` and `_StringData` serialization (adapted from `rust-msi`).

use std::collections::HashMap;

use crate::Error;
use crate::error::{Context, Message};

use super::cfb::{u16_at, u32_at};
use super::invalid;

/// Windows-1252 ANSI code page (`CP_ACP` / Western European, matching `1033` en-US).
///
/// Windows Installer does not support UTF-8 (65001) in `SummaryInformation` and
/// fails to open packages with error 1620 if `PID_CODEPAGE` / `_StringPool` use 65001.
pub(crate) const CODEPAGE_WINDOWS_1252: u32 = 1252;

/// Encode a UTF-8 string into Windows-1252 bytes.
pub(crate) fn encode_cp1252(s: &str) -> Vec<u8> {
    if s.is_ascii() {
        return s.as_bytes().to_vec();
    }
    s.chars()
        .map(|c| match c as u32 {
            0x00..=0x7F | 0xA0..=0xFF => c as u8,
            _ => b'?',
        })
        .collect()
}

const LONG_STRING_REFS_BIT: u32 = 0x8000_0000;

/// A 1-based reference into the MSI string pool.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub(crate) struct StringRef(u32);

impl StringRef {
    pub(crate) fn from_raw(raw: u32) -> Option<Self> {
        (raw != 0).then_some(Self(raw))
    }

    pub(crate) fn write(out: &mut Vec<u8>, sref: Option<Self>, long_refs: bool) {
        let num = sref.map_or(0, |s| s.0);
        if long_refs {
            out.extend_from_slice(&(num as u16).to_le_bytes());
            out.push(((num >> 16) & 0xff) as u8);
        } else {
            out.extend_from_slice(&(num as u16).to_le_bytes());
        }
    }
}

/// Deduplicating MSI string pool.
pub(crate) struct StringPool {
    strings: Vec<(String, u16)>,
    index: HashMap<String, u32>,
}

impl StringPool {
    pub(crate) fn new() -> Self {
        Self {
            strings: Vec::new(),
            index: HashMap::new(),
        }
    }

    pub(crate) fn long_string_refs(&self) -> bool {
        self.strings.len() > u16::MAX as usize
    }

    /// Intern a string, incrementing its refcount, and return its 1-based `StringRef`.
    pub(crate) fn intern(&mut self, value: impl Into<String>) -> Result<StringRef, Error> {
        let value = value.into();
        if let Some(&id) = self.index.get(&value) {
            let index = (id as usize).checked_sub(1);
            if let Some((_, refcount)) = index.and_then(|index| self.strings.get_mut(index)) {
                *refcount = refcount.saturating_add(1);
            }
            return Ok(StringRef(id));
        }

        let id = u32::try_from(self.strings.len().saturating_add(1))
            .context(Message::MetadataTooLarge)?;
        self.index.insert(value.clone(), id);
        self.strings.push((value, 1));
        Ok(StringRef(id))
    }

    /// Serialize into `(_StringPool bytes, _StringData bytes)`.
    pub(crate) fn encode(&self) -> Result<(Vec<u8>, Vec<u8>), Error> {
        let mut pool = Vec::new();
        let mut data = Vec::new();

        let header = if self.long_string_refs() {
            CODEPAGE_WINDOWS_1252 | LONG_STRING_REFS_BIT
        } else {
            CODEPAGE_WINDOWS_1252
        };
        pool.extend_from_slice(&header.to_le_bytes());

        for (s, refcount) in &self.strings {
            let bytes = encode_cp1252(s);
            let len = bytes.len();
            if let Ok(len) = u16::try_from(len) {
                pool.extend_from_slice(&len.to_le_bytes());
                pool.extend_from_slice(&refcount.to_le_bytes());
            } else {
                let len = u32::try_from(len).context(Message::MetadataTooLarge)?;
                pool.extend_from_slice(&0u16.to_le_bytes());
                pool.extend_from_slice(&refcount.to_le_bytes());
                pool.extend_from_slice(&len.to_le_bytes());
            }
            data.extend_from_slice(&bytes);
        }

        Ok((pool, data))
    }
}

const CODEPAGE_UTF8: u32 = 65001;

/// Windows-1252 characters for the bytes `0x80..=0x9F`. The unassigned ones are
/// the control characters of the same value, as on Windows.
const CP1252_HIGH: [char; 32] = [
    '\u{20ac}', '\u{81}', '\u{201a}', '\u{192}', '\u{201e}', '\u{2026}', '\u{2020}', '\u{2021}',
    '\u{2c6}', '\u{2030}', '\u{160}', '\u{2039}', '\u{152}', '\u{8d}', '\u{17d}', '\u{8f}',
    '\u{90}', '\u{2018}', '\u{2019}', '\u{201c}', '\u{201d}', '\u{2022}', '\u{2013}', '\u{2014}',
    '\u{2dc}', '\u{2122}', '\u{161}', '\u{203a}', '\u{153}', '\u{9d}', '\u{17e}', '\u{178}',
];

/// Decode a string. Every code page Windows Installer uses is a superset of
/// ASCII, so one which is not supported only matters for other characters.
pub(crate) fn decode_string(code_page: u32, bytes: &[u8]) -> Result<String, Error> {
    match code_page {
        CODEPAGE_WINDOWS_1252 => Ok(bytes
            .iter()
            .map(|&b| {
                let high = b.checked_sub(0x80).map(usize::from);
                let high = high.and_then(|index| CP1252_HIGH.get(index));
                high.copied().unwrap_or(char::from(b))
            })
            .collect()),
        CODEPAGE_UTF8 => str::from_utf8(bytes)
            .map(str::to_owned)
            .ok()
            .context(invalid("string is not UTF-8")),
        _ => str::from_utf8(bytes)
            .ok()
            .filter(|s| s.is_ascii())
            .map(str::to_owned)
            .context(Message::UnsupportedCodePage { code_page }),
    }
}

struct PoolEntry {
    offset: usize,
    len: usize,
    /// The first string with the same contents, since a string may be repeated
    /// once its reference count is full.
    canonical: StringRef,
}

/// The strings of a package being read.
pub(crate) struct Strings {
    code_page: u32,
    long_refs: bool,
    entries: Vec<PoolEntry>,
    data: Vec<u8>,
}

impl Strings {
    pub(crate) fn decode(pool: &[u8], data: Vec<u8>) -> Result<Self, Error> {
        let header = u32_at(pool, 0)?;
        let mut entries = Vec::new();
        let mut seen = HashMap::new();
        let mut position = 4usize;
        let mut offset = 0usize;

        while position < pool.len() {
            let mut len = usize::from(u16_at(pool, position)?);
            let refcount = u16_at(pool, position.saturating_add(2))?;
            position = position.saturating_add(4);

            if len == 0 && refcount != 0 {
                len = u32_at(pool, position)? as usize;
                position = position.saturating_add(4);
            }

            let id = u32::try_from(entries.len().saturating_add(1))
                .context(Message::MetadataTooLarge)?;
            let end = offset
                .checked_add(len)
                .context(invalid("string out of bounds"))?;
            let bytes = data
                .get(offset..end)
                .context(invalid("string out of bounds"))?;

            entries.push(PoolEntry {
                offset,
                len,
                canonical: *seen.entry(bytes).or_insert(StringRef(id)),
            });
            offset = end;
        }

        Ok(Self {
            code_page: header & !LONG_STRING_REFS_BIT,
            long_refs: header & LONG_STRING_REFS_BIT != 0,
            entries,
            data,
        })
    }

    pub(crate) fn long_refs(&self) -> bool {
        self.long_refs
    }

    fn entry(&self, sref: StringRef) -> Result<&PoolEntry, Error> {
        (sref.0 as usize)
            .checked_sub(1)
            .and_then(|index| self.entries.get(index))
            .context(invalid("string reference out of bounds"))
    }

    /// The reference to use when comparing strings by reference.
    pub(crate) fn canonical(&self, sref: StringRef) -> Result<StringRef, Error> {
        Ok(self.entry(sref)?.canonical)
    }

    pub(crate) fn bytes(&self, sref: StringRef) -> Result<&[u8], Error> {
        let entry = self.entry(sref)?;
        self.data
            .get(entry.offset..entry.offset.saturating_add(entry.len))
            .context(invalid("string out of bounds"))
    }

    pub(crate) fn get(&self, sref: StringRef) -> Result<String, Error> {
        decode_string(self.code_page, self.bytes(sref)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pool_round_trip() {
        let long = "x".repeat(70_000);
        let mut pool = StringPool::new();
        let a = pool.intern("Caf\u{e9}").unwrap();
        let b = pool.intern(long.clone()).unwrap();
        let c = pool.intern("last").unwrap();
        let (pool, data) = pool.encode().unwrap();

        let strings = Strings::decode(&pool, data).unwrap();
        assert!(!strings.long_refs());
        assert_eq!(strings.get(a).unwrap(), "Caf\u{e9}");
        assert_eq!(strings.get(b).unwrap(), long);
        assert_eq!(strings.get(c).unwrap(), "last");
        assert!(strings.get(StringRef(4)).is_err());
    }

    #[test]
    fn unused_and_repeated_entries() {
        let pool = [
            &[0xe4, 4, 0, 0x80][..],
            &[1, 0, 1, 0],
            &[0, 0, 0, 0],
            &[1, 0, 1, 0],
        ];
        let strings = Strings::decode(&pool.concat(), b"aa".to_vec()).unwrap();
        assert!(strings.long_refs());
        assert_eq!(strings.canonical(StringRef(3)).unwrap(), StringRef(1));
        assert_eq!(strings.get(StringRef(2)).unwrap(), "");
    }

    #[test]
    fn code_pages() {
        assert_eq!(
            decode_string(1252, b"\x80\x81\x9f\xe9").unwrap(),
            "\u{20ac}\u{81}\u{178}\u{e9}"
        );
        assert_eq!(
            decode_string(65001, "\u{65e5}".as_bytes()).unwrap(),
            "\u{65e5}"
        );
        assert!(decode_string(65001, b"\xff").is_err());

        for code_page in [0, 932, 1250, 20127] {
            assert_eq!(decode_string(code_page, b"ascii").unwrap(), "ascii");
            let error = decode_string(code_page, "\u{e9}".as_bytes()).unwrap_err();
            assert_eq!(
                error.to_string(),
                format!("text in unsupported code page {code_page}")
            );
        }
    }
}
