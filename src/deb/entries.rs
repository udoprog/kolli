use std::io::{self, Read};

use tar::{EntryType, Header, PaxExtensions};

use crate::decompress::{skip, truncated};
use crate::error::{Context, Error, Message};

const BLOCK_SIZE: u64 = 512;

const INVALID_HEADER: Message = Message::InvalidPackage {
    reason: "invalid archive header",
};

const INVALID_EXTENSION: Message = Message::InvalidPackage {
    reason: "invalid archive extension header",
};

/// Limit of a GNU long name or a set of PAX records.
const MAX_EXTENSION_SIZE: u64 = 1024 * 1024;

pub(super) struct Entry {
    pub(super) kind: EntryKind,
    pub(super) path: String,
    pub(super) link: String,
    pub(super) mode: u32,
    pub(super) mtime: u64,
    pub(super) size: u64,
    pub(super) uid: u64,
    pub(super) gid: u64,
    pub(super) user: String,
    pub(super) group: String,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum EntryKind {
    File,
    Directory,
    Symlink,
    HardLink,
    CharDevice,
    BlockDevice,
    Fifo,
}

impl EntryKind {
    fn new(entry_type: EntryType) -> Result<Self, Error> {
        Ok(match entry_type {
            EntryType::Regular | EntryType::Continuous => Self::File,
            EntryType::Directory => Self::Directory,
            EntryType::Symlink => Self::Symlink,
            EntryType::Link => Self::HardLink,
            EntryType::Char => Self::CharDevice,
            EntryType::Block => Self::BlockDevice,
            EntryType::Fifo => Self::Fifo,
            EntryType::GNUSparse => {
                return Err(Message::UnsupportedEntry {
                    reason: "sparse file",
                }
                .into());
            }
            _ => {
                return Err(Message::UnsupportedEntry {
                    reason: "unknown type",
                }
                .into());
            }
        })
    }
}

/// The entries of a tar archive.
///
/// This is used over [`tar::Archive`] since that reads long names and PAX
/// records of any size into memory, can overflow on sparse files, and doesn't
/// give access to what follows the last entry.
pub(super) struct Entries<R> {
    input: R,
    /// Unread contents of the current entry.
    remaining: u64,
    /// Padding after the contents of the current entry.
    padding: u64,
    done: bool,
}

impl<R> Entries<R>
where
    R: Read,
{
    pub(super) fn new(input: R) -> Self {
        Self {
            input,
            remaining: 0,
            padding: 0,
            done: false,
        }
    }

    /// Advance to the next entry. There are no more entries after an error.
    pub(super) fn next_entry(&mut self) -> Result<Option<Entry>, Error> {
        if self.done {
            return Ok(None);
        }

        let result = self.advance();
        self.done = !matches!(result, Ok(Some(..)));

        if self.done {
            self.remaining = 0;
        }

        result
    }

    /// Read the rest of the current entry into memory.
    pub(super) fn read_all(&mut self, what: &'static str, limit: u64) -> Result<Vec<u8>, Error> {
        if self.remaining > limit {
            return Err(Message::TooLarge { what, limit }.into());
        }

        let mut bytes = Vec::new();
        self.read_to_end(&mut bytes)
            .context(Message::ReadingEntry)?;
        Ok(bytes)
    }

    fn advance(&mut self) -> Result<Option<Entry>, Error> {
        let mut path = None;
        let mut link = None;
        let mut pax = None;

        loop {
            skip(&mut self.input, self.remaining).context(Message::ReadingEntry)?;
            self.remaining = 0;
            skip(&mut self.input, self.padding).context(Message::ReadingEntry)?;
            self.padding = 0;

            let Some(header) = self.read_header()? else {
                if path.is_some() || link.is_some() || pax.is_some() {
                    return Err(invalid("archive ends with an extension header"));
                }

                // Reading to the end checks the checksums of the compressed
                // data, and that it isn't truncated.
                io::copy(&mut self.input, &mut io::sink()).context(Message::ReadingEntry)?;
                return Ok(None);
            };

            let entry_type = header.entry_type();
            self.start(header.entry_size().context(INVALID_HEADER)?);

            let extension = match entry_type {
                EntryType::GNULongName => &mut path,
                EntryType::GNULongLink => &mut link,
                EntryType::XHeader => &mut pax,
                EntryType::XGlobalHeader => continue,
                _ => return self.entry(&header, path, link, pax).map(Some),
            };

            if extension.is_some() {
                return Err(invalid("repeated extension header"));
            }

            *extension = Some(self.read_all("archive extension header", MAX_EXTENSION_SIZE)?);
        }
    }

    fn start(&mut self, size: u64) {
        self.remaining = size;
        self.padding = (BLOCK_SIZE - size % BLOCK_SIZE) % BLOCK_SIZE;
    }

    fn read_header(&mut self) -> Result<Option<Header>, Error> {
        let mut header = Header::new_old();
        let mut block = Vec::new();
        (&mut self.input)
            .take(BLOCK_SIZE)
            .read_to_end(&mut block)
            .context(Message::ReadingEntry)?;

        if block.iter().all(|b| *b == 0) && matches!(block.len(), 0 | 512) {
            return Ok(None);
        }

        let Ok(block) = <[u8; 512]>::try_from(block) else {
            return Err(Message::Truncated.into());
        };

        *header.as_mut_bytes() = block;

        // The checksum is made with its own field as spaces.
        let sum = block
            .iter()
            .enumerate()
            .map(|(i, b)| match i {
                148..156 => u32::from(b' '),
                _ => u32::from(*b),
            })
            .sum::<u32>();

        if header.cksum().context(INVALID_HEADER)? != sum {
            return Err(invalid("archive header checksum mismatch"));
        }

        Ok(Some(header))
    }

    fn entry(
        &mut self,
        header: &Header,
        path: Option<Vec<u8>>,
        link: Option<Vec<u8>>,
        pax: Option<Vec<u8>>,
    ) -> Result<Entry, Error> {
        let kind = EntryKind::new(header.entry_type())?;
        let fields = header.as_old();
        let mut mtime = blank_or(&fields.mtime, header.mtime())?;
        let mut uid = blank_or(&fields.uid, header.uid())?;
        let mut gid = blank_or(&fields.gid, header.gid())?;

        // These are only decoded once it's known which are used. One too long
        // for the header is cut short there, possibly inside of a character.
        let header_path = header.path_bytes();
        let header_link = header.link_name_bytes().unwrap_or_default();
        let mut path_bytes = &header_path[..];
        let mut link_bytes = &header_link[..];
        let mut user = header.username_bytes().unwrap_or_default();
        let mut group = header.groupname_bytes().unwrap_or_default();

        for extension in PaxExtensions::new(pax.as_deref().unwrap_or_default()) {
            let extension = extension.context(INVALID_EXTENSION)?;
            let value = extension.value_bytes();

            match extension.key_bytes() {
                b"path" => path_bytes = value,
                b"linkpath" => link_bytes = value,
                b"uname" => user = value,
                b"gname" => group = value,
                b"size" => self.start(number(value)?),
                b"uid" => uid = number(value)?,
                b"gid" => gid = number(value)?,
                b"mtime" => {
                    // Fractions of a second are dropped.
                    let seconds = value.split(|b| *b == b'.').next().unwrap_or_default();
                    mtime = number(seconds)?;
                }
                key if key.starts_with(b"GNU.sparse.") => {
                    return Err(Message::UnsupportedEntry {
                        reason: "sparse file",
                    }
                    .into());
                }
                _ => {}
            }
        }

        if let Some(path) = &path {
            path_bytes = until_nul(path);
        }

        if let Some(link) = &link {
            link_bytes = until_nul(link);
        }

        let mut entry = Entry {
            kind,
            path: utf8("path", path_bytes)?,
            link: utf8("link target", link_bytes)?,
            mode: blank_or(&fields.mode, header.mode())?,
            mtime,
            size: self.remaining,
            uid,
            gid,
            user: utf8("user name", user)?,
            group: utf8("group name", group)?,
        };

        // Old archives mark directories only by the trailing slash.
        if entry.kind == EntryKind::File && entry.path.ends_with('/') {
            entry.kind = EntryKind::Directory;
        }

        Ok(entry)
    }
}

/// Reads the contents of the current entry.
impl<R> Read for Entries<R>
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

fn invalid(reason: &'static str) -> Error {
    Message::InvalidPackage { reason }.into()
}

fn utf8(what: &'static str, bytes: &[u8]) -> Result<String, Error> {
    let string = str::from_utf8(bytes).context(Message::InvalidEncoding { what })?;
    Ok(string.to_owned())
}

fn number(value: &[u8]) -> Result<u64, Error> {
    str::from_utf8(value)
        .context(INVALID_EXTENSION)?
        .parse()
        .context(INVALID_EXTENSION)
}

/// Some writers leave numeric fields blank, which other readers take as zero.
fn blank_or<T: Default>(field: &[u8], value: io::Result<T>) -> Result<T, Error> {
    if field.iter().all(|b| matches!(b, b' ' | 0)) {
        return Ok(T::default());
    }

    value.context(INVALID_HEADER)
}

fn until_nul(bytes: &[u8]) -> &[u8] {
    bytes.split(|b| *b == 0).next().unwrap_or_default()
}
