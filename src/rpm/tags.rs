use std::io::Read;

use super::constants::{HEADER_MAGIC, INDEX_ENTRY_SIZE};
use crate::decompress::skip;
use crate::error::{Context, Error, Message};

// The limits of `rpm` itself.
const MAX_INDEX_COUNT: u32 = 65_535;
const MAX_STORE_SIZE: u32 = 256 * 1024 * 1024;

const INT16: u32 = 3;
const INT32: u32 = 4;
const INT64: u32 = 5;
const STRING: u32 = 6;
const STRING_ARRAY: u32 = 8;
const I18N_STRING: u32 = 9;

/// The tags of a header, whose values are only parsed when asked for.
pub(super) struct Tags {
    index: Vec<Tag>,
    store: Vec<u8>,
}

struct Tag {
    tag: u32,
    kind: u32,
    offset: u32,
    count: u32,
}

impl Tags {
    pub(super) fn read(input: &mut impl Read) -> Result<Self, Error> {
        let (count, size) = read_intro(input)?;

        let index = read_vec(input, count.saturating_mul(INDEX_ENTRY_SIZE))?
            .as_chunks::<16>()
            .0
            .iter()
            .map(|entry| {
                let (fields, _) = entry.as_chunks::<4>();
                let mut fields = fields.iter().map(|field| u32::from_be_bytes(*field));
                let mut next = || fields.next().unwrap_or_default();

                Tag {
                    tag: next(),
                    kind: next(),
                    offset: next(),
                    count: next(),
                }
            })
            .collect();

        let store = read_vec(input, size)?;
        Ok(Self { index, store })
    }

    fn find(&self, tag: u32) -> Option<&Tag> {
        self.index.iter().find(|t| t.tag == tag)
    }

    /// The value of a string, or the first of several.
    ///
    /// For a translated string, that is the one which isn't translated.
    pub(super) fn string(&self, tag: u32, what: &'static str) -> Result<Option<&str>, Error> {
        match self.strings(tag, what)? {
            Some(mut strings) => strings.next().transpose(),
            None => Ok(None),
        }
    }

    pub(super) fn strings(
        &self,
        tag: u32,
        what: &'static str,
    ) -> Result<Option<Strings<'_>>, Error> {
        let Some(tag) = self.find(tag) else {
            return Ok(None);
        };

        let count = match tag.kind {
            STRING => 1,
            STRING_ARRAY | I18N_STRING => tag.count,
            _ => return Err(invalid("unexpected type of header tag")),
        };

        Ok(Some(Strings {
            rest: self.store.get(tag.offset as usize..).ok_or_else(outside)?,
            position: tag.offset,
            remaining: count,
            what,
        }))
    }

    pub(super) fn numbers(&self, tag: u32) -> Result<Option<Numbers<'_>>, Error> {
        let Some(tag) = self.find(tag) else {
            return Ok(None);
        };

        let width = match tag.kind {
            INT16 => 2,
            INT32 => 4,
            INT64 => 8,
            _ => return Err(invalid("unexpected type of header tag")),
        };

        let bytes = (tag.count as usize)
            .checked_mul(width)
            .and_then(|len| self.store.get(tag.offset as usize..)?.get(..len))
            .ok_or_else(outside)?;

        Ok(Some(Numbers { bytes, width }))
    }

    pub(super) fn text(&self, span: Span) -> &str {
        let start = span.start as usize;

        self.store
            .get(start..start.saturating_add(span.len as usize))
            .and_then(|bytes| str::from_utf8(bytes).ok())
            .unwrap_or_default()
    }
}

/// Where a string is in the store.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct Span {
    pub(super) start: u32,
    pub(super) len: u32,
}

impl Span {
    /// Split in two, the first having a length of `at`.
    pub(super) fn split_at(self, at: usize) -> (Self, Self) {
        let at = u32::try_from(at).unwrap_or(u32::MAX).min(self.len);

        let first = Self {
            start: self.start,
            len: at,
        };

        let second = Self {
            start: self.start.saturating_add(at),
            len: self.len.saturating_sub(at),
        };

        (first, second)
    }
}

pub(super) struct Strings<'a> {
    rest: &'a [u8],
    position: u32,
    remaining: u32,
    what: &'static str,
}

impl<'a> Strings<'a> {
    pub(super) fn len(&self) -> usize {
        self.remaining as usize
    }

    pub(super) fn next_span(&mut self) -> Option<Result<(Span, &'a str), Error>> {
        self.remaining = self.remaining.checked_sub(1)?;
        let result = self.advance();

        if result.is_err() {
            self.remaining = 0;
        }

        Some(result)
    }

    fn advance(&mut self) -> Result<(Span, &'a str), Error> {
        let end = self.rest.iter().position(|b| *b == 0);
        let (string, rest) = end
            .and_then(|end| self.rest.split_at_checked(end))
            .ok_or_else(|| invalid("unterminated string in header"))?;

        let string =
            str::from_utf8(string).context(Message::InvalidEncoding { what: self.what })?;
        let len = u32::try_from(string.len()).map_err(|_| outside())?;

        let span = Span {
            start: self.position,
            len,
        };

        self.rest = rest.get(1..).unwrap_or_default();
        self.position = self.position.saturating_add(len).saturating_add(1);
        Ok((span, string))
    }
}

impl<'a> Iterator for Strings<'a> {
    type Item = Result<&'a str, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        Some(self.next_span()?.map(|(_, string)| string))
    }
}

#[derive(Clone, Copy)]
pub(super) struct Numbers<'a> {
    bytes: &'a [u8],
    width: usize,
}

impl Numbers<'_> {
    pub(super) fn len(&self) -> usize {
        self.bytes.len().checked_div(self.width).unwrap_or_default()
    }

    pub(super) fn get(&self, index: usize) -> Option<u64> {
        let start = index.checked_mul(self.width)?;
        let bytes = self.bytes.get(start..)?.get(..self.width)?;
        Some(bytes.iter().fold(0, |n, b| (n << 8) | u64::from(*b)))
    }
}

/// Skip the signature header, and the padding which follows only that one.
pub(super) fn skip_signature(input: &mut impl Read) -> Result<(), Error> {
    let (count, size) = read_intro(input)?;

    let len = u64::from(count)
        .saturating_mul(u64::from(INDEX_ENTRY_SIZE))
        .saturating_add(u64::from(size).next_multiple_of(8));

    skip(input, len).context(Message::ReadingPackage)
}

/// Read the number of index entries and the size of the store.
fn read_intro(input: &mut impl Read) -> Result<(u32, u32), Error> {
    let mut intro = [0; 16];
    input
        .read_exact(&mut intro)
        .context(Message::ReadingPackage)?;

    let [
        m0,
        m1,
        m2,
        version,
        _,
        _,
        _,
        _,
        c0,
        c1,
        c2,
        c3,
        s0,
        s1,
        s2,
        s3,
    ] = intro;

    if [m0, m1, m2] != HEADER_MAGIC || version != 1 {
        return Err(invalid("invalid header"));
    }

    let count = u32::from_be_bytes([c0, c1, c2, c3]);
    let size = u32::from_be_bytes([s0, s1, s2, s3]);

    if count > MAX_INDEX_COUNT {
        return Err(invalid("too many header tags"));
    }

    if size > MAX_STORE_SIZE {
        return Err(Message::TooLarge {
            what: "header",
            limit: u64::from(MAX_STORE_SIZE),
        }
        .into());
    }

    Ok((count, size))
}

/// Read exactly `len` bytes, only allocating for what has been read.
fn read_vec(input: &mut impl Read, len: u32) -> Result<Vec<u8>, Error> {
    let mut bytes = Vec::new();
    input
        .take(u64::from(len))
        .read_to_end(&mut bytes)
        .context(Message::ReadingPackage)?;

    if bytes.len() < len as usize {
        return Err(Message::Truncated.into());
    }

    Ok(bytes)
}

fn outside() -> Error {
    invalid("header tag is out of bounds")
}

pub(super) fn invalid(reason: &'static str) -> Error {
    Message::InvalidPackage { reason }.into()
}
