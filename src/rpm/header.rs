use std::io::{self, Write};

use sha1::{Digest as _, Sha1};
use sha2::Sha256;

use super::constants::*;
use crate::error::{Context, Error, Message};

/// Legacy 96-byte RPM lead section.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Lead {
    magic: [u8; 4],
    major: u8,
    minor: u8,
    package_type: u16,
    arch: u16,
    name: [u8; 66],
    os: u16,
    signature_type: u16,
    reserved: [u8; 16],
}

impl Lead {
    pub(crate) fn new(name: &str) -> Self {
        let mut name_arr = [0u8; 66];

        // The last byte is always a NUL.
        for (out, byte) in name_arr.iter_mut().zip(name.bytes().take(65)) {
            *out = byte;
        }

        Self {
            magic: RPM_MAGIC,
            major: 3,
            minor: 0,
            package_type: 0,
            arch: 0,
            name: name_arr,
            os: 1,
            signature_type: 5,
            reserved: [0u8; 16],
        }
    }

    pub(crate) fn write(&self, out: &mut impl Write) -> io::Result<()> {
        out.write_all(&self.magic)?;
        out.write_all(&[self.major, self.minor])?;
        out.write_all(&self.package_type.to_be_bytes())?;
        out.write_all(&self.arch.to_be_bytes())?;
        out.write_all(&self.name)?;
        out.write_all(&self.os.to_be_bytes())?;
        out.write_all(&self.signature_type.to_be_bytes())?;
        out.write_all(&self.reserved)?;
        Ok(())
    }
}

/// An RPM header (used for both the signature header and the main package header).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Header {
    pub(crate) num_entries: u32,
    pub(crate) data_section_size: u32,
    pub(crate) index_entries: Vec<IndexEntry>,
    pub(crate) store: Vec<u8>,
}

impl Header {
    /// Build a header from unsorted entries, prepending the immutable region tag.
    pub(crate) fn from_entries(
        mut entries: Vec<IndexEntry>,
        region_tag: u32,
    ) -> Result<Self, Error> {
        entries.sort_by_key(|e| e.tag);

        let mut store = Vec::new();
        for entry in &mut entries {
            align_store(&mut store, entry.data.alignment());
            entry.offset = i32::try_from(store.len()).context(Message::HeaderTooLarge)?;
            entry.data.append(&mut store);
        }

        let region = create_region_tag(region_tag, entries.len(), store.len())?;
        region.data.append(&mut store);
        entries.insert(0, region);

        Ok(Self {
            num_entries: u32::try_from(entries.len()).context(Message::HeaderTooLarge)?,
            data_section_size: u32::try_from(store.len()).context(Message::HeaderTooLarge)?,
            index_entries: entries,
            store,
        })
    }

    /// Build the RPM v4 signature header for a serialized main header and payload length.
    pub(crate) fn build_v4_signature(
        header_bytes: &[u8],
        payload_len: usize,
        reserved_space: Option<u32>,
    ) -> Result<Self, Error> {
        let mut entries = Vec::new();

        let sha1_hex = encode_hex(&Sha1::digest(header_bytes));
        entries.push(IndexEntry::new(
            RPMSIGTAG_SHA1,
            IndexData::StringTag(sha1_hex),
        ));

        let sha256_hex = encode_hex(&Sha256::digest(header_bytes));
        entries.push(IndexEntry::new(
            RPMSIGTAG_SHA256,
            IndexData::StringTag(sha256_hex),
        ));

        let content_len = (header_bytes.len() as u64).saturating_add(payload_len as u64);
        if let Ok(len32) = u32::try_from(content_len) {
            entries.push(IndexEntry::new(
                RPMSIGTAG_SIZE,
                IndexData::Int32(vec![len32]),
            ));
        } else {
            entries.push(IndexEntry::new(
                RPMSIGTAG_LONGSIZE,
                IndexData::Int64(vec![content_len]),
            ));
        }

        if let Some(size) = reserved_space {
            entries.push(IndexEntry::new(
                RPMSIGTAG_RESERVEDSPACE,
                IndexData::Bin(vec![0u8; size as usize]),
            ));
        }

        Self::from_entries(entries, HEADER_SIGNATURES)
    }

    pub(crate) fn write(&self, out: &mut impl Write) -> io::Result<()> {
        out.write_all(&HEADER_MAGIC)?;
        out.write_all(&[1u8])?; // header version 1
        out.write_all(&[0u8; 4])?; // reserved
        out.write_all(&self.num_entries.to_be_bytes())?;
        out.write_all(&self.data_section_size.to_be_bytes())?;

        for entry in &self.index_entries {
            out.write_all(entry.index_bytes().as_flattened())?;
        }

        out.write_all(&self.store)?;
        Ok(())
    }

    /// Write a signature header followed by 8-byte alignment padding.
    pub(crate) fn write_signature(&self, out: &mut impl Write) -> io::Result<()> {
        self.write(out)?;
        let padding = ((8 - (self.data_section_size % 8)) % 8) as usize;
        if padding > 0 {
            out.write_all(&vec![0; padding])?;
        }
        Ok(())
    }
}

fn create_region_tag(tag: u32, records: usize, offset: usize) -> Result<IndexEntry, Error> {
    // The size of the index including the region itself, negated.
    let index_offset = i32::try_from(records)
        .ok()
        .and_then(|records| records.checked_add(1))
        .and_then(|records| records.checked_mul(-(INDEX_ENTRY_SIZE as i32)))
        .context(Message::HeaderTooLarge)?;

    let inner = IndexEntry {
        tag,
        data: IndexData::Bin(Vec::new()),
        offset: index_offset,
        num_items: INDEX_ENTRY_SIZE,
    };

    let data = IndexData::Bin(inner.index_bytes().as_flattened().to_vec());
    let num_items = data.num_items();

    Ok(IndexEntry {
        tag,
        data,
        offset: i32::try_from(offset).context(Message::HeaderTooLarge)?,
        num_items,
    })
}

/// A single entry in an RPM header index table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct IndexEntry {
    pub(crate) tag: u32,
    pub(crate) data: IndexData,
    pub(crate) offset: i32,
    pub(crate) num_items: u32,
}

impl IndexEntry {
    pub(crate) fn new(tag: u32, data: IndexData) -> Self {
        let num_items = data.num_items();
        Self {
            tag,
            data,
            offset: 0,
            num_items,
        }
    }

    fn index_bytes(&self) -> [[u8; 4]; 4] {
        [
            self.tag.to_be_bytes(),
            self.data.type_as_u32().to_be_bytes(),
            self.offset.to_be_bytes(),
            self.num_items.to_be_bytes(),
        ]
    }
}

/// Typed value stored in an RPM header data store.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum IndexData {
    Int16(Vec<u16>),
    Int32(Vec<u32>),
    Int64(Vec<u64>),
    StringTag(String),
    Bin(Vec<u8>),
    StringArray(Vec<String>),
    I18NString(Vec<String>),
}

impl IndexData {
    fn alignment(&self) -> usize {
        match self {
            IndexData::Int16(_) => 2,
            IndexData::Int32(_) => 4,
            IndexData::Int64(_) => 8,
            _ => 1,
        }
    }

    fn append(&self, store: &mut Vec<u8>) {
        match self {
            IndexData::Int16(items) => store.extend(items.iter().flat_map(|n| n.to_be_bytes())),
            IndexData::Int32(items) => store.extend(items.iter().flat_map(|n| n.to_be_bytes())),
            IndexData::Int64(items) => store.extend(items.iter().flat_map(|n| n.to_be_bytes())),
            IndexData::StringTag(s) => {
                store.extend_from_slice(s.as_bytes());
                store.push(0);
            }
            IndexData::Bin(bytes) => store.extend_from_slice(bytes),
            IndexData::StringArray(items) | IndexData::I18NString(items) => {
                for item in items {
                    store.extend_from_slice(item.as_bytes());
                    store.push(0);
                }
            }
        }
    }

    pub(crate) fn num_items(&self) -> u32 {
        match self {
            IndexData::Int16(v) => v.len() as u32,
            IndexData::Int32(v) => v.len() as u32,
            IndexData::Int64(v) => v.len() as u32,
            IndexData::StringTag(_) => 1,
            IndexData::Bin(v) => v.len() as u32,
            IndexData::StringArray(v) | IndexData::I18NString(v) => v.len() as u32,
        }
    }

    pub(crate) fn type_as_u32(&self) -> u32 {
        match self {
            IndexData::Int16(_) => 3,
            IndexData::Int32(_) => 4,
            IndexData::Int64(_) => 5,
            IndexData::StringTag(_) => 6,
            IndexData::Bin(_) => 7,
            IndexData::StringArray(_) => 8,
            IndexData::I18NString(_) => 9,
        }
    }
}

fn align_store(store: &mut Vec<u8>, alignment: usize) {
    while !store.len().is_multiple_of(alignment) {
        store.push(0);
    }
}

pub(crate) fn encode_hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .flat_map(|b| [b >> 4, b & 0x0f])
        .filter_map(|digit| char::from_digit(u32::from(digit), 16))
        .collect()
}
