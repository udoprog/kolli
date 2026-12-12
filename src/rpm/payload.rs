use std::io::{self, Read};

use super::constants::FileFlags;
use super::cpio::{MAGIC_NEWC, MAGIC_STRIPPED, TRAILER_NAME};
use super::files::{FileInfo, FileList, FileType, MAX_PATH_LEN, path_too_long};
use super::tags::{Tags, invalid};
use crate::decompress::{skip, truncated};
use crate::error::{Context, Error, Message};

/// Like newc but with a checksum, which `rpm` also ignores.
const MAGIC_CRC: &[u8] = b"070702";

/// The entries of a cpio archive, followed by the files which are only in the
/// header.
pub(super) struct Payload<R> {
    input: R,
    /// Unread contents of the current entry.
    remaining: u64,
    /// What follows the contents, up to the next entry.
    padding: u64,
    /// Which files have been given.
    seen: Vec<bool>,
    state: State,
}

enum State {
    Entries,
    /// The first file which may not have been given.
    Missing(usize),
    Done,
}

pub(super) struct Entry {
    /// Index of the file in the header.
    pub(super) index: usize,
    pub(super) size: u64,
    /// The file which has the contents, if this is a hard link without them.
    pub(super) link: Option<usize>,
}

impl<R> Payload<R>
where
    R: Read,
{
    pub(super) fn new(input: R, files: &FileList) -> Self {
        Self {
            input,
            remaining: 0,
            padding: 0,
            seen: vec![false; files.len()],
            state: State::Entries,
        }
    }

    /// Advance to the next entry. There are no more entries after an error.
    pub(super) fn next_entry(
        &mut self,
        tags: &Tags,
        files: &FileList,
    ) -> Result<Option<Entry>, Error> {
        let result = self.advance(tags, files);

        if !matches!(result, Ok(Some(..))) {
            self.state = State::Done;
            self.remaining = 0;
        }

        result
    }

    fn advance(&mut self, tags: &Tags, files: &FileList) -> Result<Option<Entry>, Error> {
        if let State::Entries = self.state {
            skip(&mut self.input, self.remaining).context(Message::ReadingEntry)?;
            self.remaining = 0;
            skip(&mut self.input, self.padding).context(Message::ReadingEntry)?;
            self.padding = 0;

            if let Some((index, size)) = self.read_header(tags, files)? {
                return self.entry(files, index, size).map(Some);
            }

            // Reading to the end checks the checksums of the compressed data,
            // and that it isn't truncated.
            io::copy(&mut self.input, &mut io::sink()).context(Message::ReadingEntry)?;
            self.state = State::Missing(0);
        }

        let State::Missing(start) = self.state else {
            return Ok(None);
        };

        let Some((index, _)) = self
            .seen
            .iter()
            .enumerate()
            .skip(start)
            .find(|(_, seen)| !**seen)
        else {
            return Ok(None);
        };

        if !info(files, index)?.flags.contains(FileFlags::GHOST) {
            return Err(invalid("file is missing from the payload"));
        }

        self.state = State::Missing(index.saturating_add(1));

        Ok(Some(Entry {
            index,
            size: 0,
            link: None,
        }))
    }

    /// Read the header of an entry up to its contents, giving the index of the
    /// file and the size, if the format has it.
    fn read_header(
        &mut self,
        tags: &Tags,
        files: &FileList,
    ) -> Result<Option<(usize, Option<u64>)>, Error> {
        let magic = self.read_array::<6>()?;

        if magic == MAGIC_STRIPPED {
            let index = hex(&self.read_array::<8>()?)?;
            skip(&mut self.input, 2).context(Message::ReadingEntry)?;
            return Ok(Some((index as usize, None)));
        }

        if magic != MAGIC_NEWC && magic != MAGIC_CRC {
            return Err(invalid("invalid payload entry"));
        }

        let fields = self.read_array::<104>()?;
        let mut fields = fields.as_chunks::<8>().0.iter().map(hex);
        let mut field = |n| {
            fields
                .nth(n)
                .unwrap_or_else(|| Err(invalid("invalid payload entry")))
        };
        let size = field(6)?;
        let name_size = field(4)?;

        // With a leading `./` and the terminating NUL.
        if name_size as usize > MAX_PATH_LEN.saturating_add(3) {
            return Err(path_too_long());
        }

        let mut name = Vec::new();
        (&mut self.input)
            .take(u64::from(name_size))
            .read_to_end(&mut name)
            .context(Message::ReadingEntry)?;

        if name.len() < name_size as usize {
            return Err(Message::Truncated.into());
        }

        let name = name
            .strip_suffix(b"\0")
            .ok_or_else(|| invalid("invalid payload entry"))?;
        let name = str::from_utf8(name).context(Message::InvalidEncoding { what: "file path" })?;

        // The header is 110 bytes.
        let padding = padding(u64::from(name_size).saturating_add(110));
        skip(&mut self.input, padding).context(Message::ReadingEntry)?;

        if name == TRAILER_NAME {
            return Ok(None);
        }

        let index = files
            .find(tags, name)
            .ok_or_else(|| invalid("payload has a file which is not in the header"))?;

        Ok(Some((index, Some(u64::from(size)))))
    }

    fn entry(&mut self, files: &FileList, index: usize, size: Option<u64>) -> Result<Entry, Error> {
        let info = info(files, index)?;

        match self.seen.get_mut(index) {
            Some(seen) if !*seen => *seen = true,
            _ => return Err(invalid("payload has a file more than once")),
        }

        let mut link = None;

        let size = match (info.file_type, size) {
            (FileType::File, None | Some(0)) if info.last_link.is_some() => {
                link = info.last_link;
                0
            }
            (FileType::File, Some(size)) if size != info.size => {
                return Err(invalid("size of a file differs from the header"));
            }
            // The target of a symbolic link is also stored as its contents.
            (FileType::File | FileType::Symlink, None) => info.size,
            (_, size) => size.unwrap_or_default(),
        };

        self.padding = padding(size);

        if info.file_type == FileType::File {
            self.remaining = size;

            return Ok(Entry { index, size, link });
        }

        self.padding = self.padding.saturating_add(size);

        Ok(Entry {
            index,
            size: 0,
            link,
        })
    }

    fn read_array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        let mut bytes = [0; N];
        self.input
            .read_exact(&mut bytes)
            .context(Message::ReadingEntry)?;
        Ok(bytes)
    }
}

/// Reads the contents of the current entry.
impl<R> Read for Payload<R>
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

pub(super) fn info(files: &FileList, index: usize) -> Result<&FileInfo, Error> {
    files
        .get(index)
        .ok_or_else(|| invalid("payload has a file which is not in the header"))
}

fn padding(len: u64) -> u64 {
    (4 - len % 4) % 4
}

fn hex(digits: &[u8; 8]) -> Result<u32, Error> {
    digits
        .iter()
        .try_fold(0u32, |n, digit| {
            Some((n << 4) | char::from(*digit).to_digit(16)?)
        })
        .ok_or_else(|| invalid("invalid payload entry"))
}
