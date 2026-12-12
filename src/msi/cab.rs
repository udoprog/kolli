//! Minimal Microsoft Cabinet (MS-CAB) archive writer (`COMP_TYPE_NONE`), and a
//! reader of uncompressed, MSZIP and LZX cabinets.

use std::collections::HashMap;
use std::io::Read;

use flate2::{Decompress, FlushDecompress, Status};

use crate::Error;
use crate::error::{Context, Message};

use super::cfb::{ReadAt, ReadError, u16_at, u32_at};
use super::invalid;
use super::lzx::{Lzx, WindowSize};

const CFHEADER_SIZE: usize = 36;
const CFFOLDER_SIZE: usize = 8;
const CFDATA_BLOCK_SIZE: usize = 32_768;

pub(crate) struct CabFile<'a> {
    pub(crate) name: &'a str,
    pub(crate) data: &'a [u8],
}

/// Build an uncompressed MS-CAB archive containing `files` in order.
pub(crate) fn build(files: &[CabFile<'_>]) -> Result<Vec<u8>, Error> {
    let file_count = u16::try_from(files.len()).context(Message::TooManyFiles)?;
    let mut folder_data = Vec::new();
    let mut file_entries = Vec::new();

    for file in files {
        let uoff = u32::try_from(folder_data.len()).context(Message::CabinetTooLarge)?;
        let cb_file = u32::try_from(file.data.len()).context(Message::CabinetTooLarge)?;
        folder_data.extend_from_slice(file.data);

        // CFFILE (16 bytes + NUL-terminated name)
        file_entries.extend_from_slice(&cb_file.to_le_bytes());
        file_entries.extend_from_slice(&uoff.to_le_bytes());
        file_entries.extend_from_slice(&0u16.to_le_bytes()); // iFolder
        file_entries.extend_from_slice(&0x21u16.to_le_bytes()); // DOS date (1980-01-01)
        file_entries.extend_from_slice(&0u16.to_le_bytes()); // DOS time
        file_entries.extend_from_slice(&0x20u16.to_le_bytes()); // attribs = archive
        file_entries.extend_from_slice(file.name.as_bytes());
        file_entries.push(0);
    }

    let mut cfdata_bytes = Vec::new();
    let mut cfdata_count: u16 = 0;

    for chunk in folder_data.chunks(CFDATA_BLOCK_SIZE) {
        let cb_data = chunk.len() as u16;
        let [low, high] = cb_data.to_le_bytes();
        let header_tail = [low, high, low, high];
        let csum = cab_checksum(&header_tail, cab_checksum(chunk, 0));

        cfdata_bytes.extend_from_slice(&csum.to_le_bytes());
        cfdata_bytes.extend_from_slice(&header_tail);
        cfdata_bytes.extend_from_slice(chunk);
        cfdata_count = cfdata_count
            .checked_add(1)
            .context(Message::CabinetTooLarge)?;
    }

    let coff_files = (CFHEADER_SIZE + CFFOLDER_SIZE) as u32;
    let coff_cab_start = coff_files
        .checked_add(u32::try_from(file_entries.len()).context(Message::CabinetTooLarge)?)
        .context(Message::CabinetTooLarge)?;
    let cb_cabinet = coff_cab_start
        .checked_add(u32::try_from(cfdata_bytes.len()).context(Message::CabinetTooLarge)?)
        .context(Message::CabinetTooLarge)?;

    let mut out = Vec::with_capacity(cb_cabinet as usize);

    // CFHEADER (36 bytes)
    out.extend_from_slice(b"MSCF");
    out.extend_from_slice(&0u32.to_le_bytes()); // reserved1
    out.extend_from_slice(&cb_cabinet.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // reserved2
    out.extend_from_slice(&coff_files.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // reserved3
    out.push(3); // versionMinor
    out.push(1); // versionMajor
    out.extend_from_slice(&1u16.to_le_bytes()); // cFolders
    out.extend_from_slice(&file_count.to_le_bytes()); // cFiles
    out.extend_from_slice(&0u16.to_le_bytes()); // flags
    out.extend_from_slice(&0u16.to_le_bytes()); // setID
    out.extend_from_slice(&0u16.to_le_bytes()); // iCabinet

    // CFFOLDER (8 bytes)
    out.extend_from_slice(&coff_cab_start.to_le_bytes());
    out.extend_from_slice(&cfdata_count.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // COMP_TYPE_NONE

    out.extend_from_slice(&file_entries);
    out.extend_from_slice(&cfdata_bytes);

    Ok(out)
}

/// Standard MS-CAB `CSUMCompute` 32-bit XOR checksum.
pub(crate) fn cab_checksum(data: &[u8], mut seed: u32) -> u32 {
    let (chunks, rem) = data.as_chunks::<4>();
    for &chunk in chunks {
        seed ^= u32::from_le_bytes(chunk);
    }
    let mut tail = 0u32;
    for &b in rem {
        tail = (tail << 8) | u32::from(b);
    }
    seed ^ tail
}

const FLAG_PREVIOUS: u16 = 1;
const FLAG_NEXT: u16 = 2;
const FLAG_RESERVE: u16 = 4;

/// Folder indexes from here on are for files continued from the previous or in
/// the next cabinet.
const FOLDER_CONTINUED: u16 = 0xFFFD;

const COMPRESSION_MASK: u16 = 0xF;
/// The size of the window as a power of two, in the high byte.
const LZX_WINDOW_MASK: u8 = 0x1F;

/// Upper limit of the strings in the headers, without the NUL.
const MAX_STRING_SIZE: usize = 255;
/// How far back MSZIP data may refer, across blocks.
const WINDOW_SIZE: usize = 32 * 1024;

#[derive(Clone, Copy)]
struct Folder {
    /// The offset of the first data block.
    offset: u32,
    blocks: u16,
    compression: u16,
}

/// Where the contents of a file are.
#[derive(Clone, Copy)]
pub(crate) struct Entry {
    folder: u16,
    offset: u32,
    size: u32,
}

impl Entry {
    pub(crate) fn size(&self) -> u64 {
        u64::from(self.size)
    }
}

/// Reader of a cabinet, which is given the same input each time.
pub(crate) struct Cabinet {
    folders: Vec<Folder>,
    entries: HashMap<Vec<u8>, Entry>,
    /// The size of the reserved area in each data block.
    block_reserve: usize,
    /// The folder last read from.
    current: Option<FolderReader>,
}

impl Cabinet {
    pub(crate) fn new(input: &mut impl ReadAt) -> Result<Self, ReadError> {
        let mut headers = Headers {
            input,
            position: 0,
            buffer: Vec::new(),
            consumed: 0,
        };

        let header = headers.array::<CFHEADER_SIZE>()?;

        if !header.starts_with(b"MSCF") {
            return Err(invalid("not a cabinet").into());
        }

        let files_offset = u32_at(&header, 16)?;
        let folder_count = u16_at(&header, 26)?;
        let file_count = u16_at(&header, 28)?;
        let flags = u16_at(&header, 30)?;

        let mut folder_reserve = 0;
        let mut block_reserve = 0;

        if flags & FLAG_RESERVE != 0 {
            let [low, high, folder, block] = headers.array()?;
            headers.take(usize::from(u16::from_le_bytes([low, high])))?;
            folder_reserve = usize::from(folder);
            block_reserve = usize::from(block);
        }

        for flag in [FLAG_PREVIOUS, FLAG_NEXT] {
            if flags & flag != 0 {
                // The names of the cabinet and of its disk.
                headers.string()?;
                headers.string()?;
            }
        }

        let mut folders = Vec::new();

        for _ in 0..folder_count {
            let folder = headers.array::<CFFOLDER_SIZE>()?;
            headers.take(folder_reserve)?;
            folders.push(Folder {
                offset: u32_at(&folder, 0)?,
                blocks: u16_at(&folder, 4)?,
                compression: u16_at(&folder, 6)?,
            });
        }

        headers.seek(u64::from(files_offset));
        let mut entries = HashMap::new();

        for _ in 0..file_count {
            let entry = headers.array::<16>()?;
            let name = headers.string()?;
            entries.entry(name).or_insert(Entry {
                size: u32_at(&entry, 0)?,
                offset: u32_at(&entry, 4)?,
                folder: u16_at(&entry, 8)?,
            });
        }

        Ok(Self {
            folders,
            entries,
            block_reserve,
            current: None,
        })
    }

    pub(crate) fn entry(&self, name: &[u8]) -> Option<Entry> {
        self.entries.get(name).copied()
    }

    /// Read some of a file, or nothing at the end of it.
    ///
    /// Going backwards in a folder, or to another one, starts over from the
    /// first block of the folder.
    pub(crate) fn read_at(
        &mut self,
        input: &mut impl ReadAt,
        entry: Entry,
        position: u64,
        buf: &mut [u8],
    ) -> Result<usize, ReadError> {
        let remaining = entry.size().saturating_sub(position);
        let want = usize::try_from(remaining).map_or(buf.len(), |n| n.min(buf.len()));

        if want == 0 {
            return Ok(0);
        }

        if entry.folder >= FOLDER_CONTINUED {
            return Err(ReadError::unsupported(Message::SplitCabinet));
        }

        let position = u64::from(entry.offset).saturating_add(position);

        let reader = match self.current.take() {
            Some(reader) if reader.index == entry.folder && reader.start <= position => reader,
            _ => {
                let folder = self
                    .folders
                    .get(usize::from(entry.folder))
                    .context(invalid("file in an unknown cabinet folder"))?;
                FolderReader::new(entry.folder, *folder)?
            }
        };

        let reader = self.current.insert(reader);

        loop {
            let mut available = usize::try_from(position.saturating_sub(reader.start))
                .ok()
                .and_then(|offset| reader.block.get(offset..))
                .unwrap_or_default();

            if !available.is_empty() {
                let buf = buf.get_mut(..want).unwrap_or_default();
                return available.read(buf).map_err(ReadError::Input);
            }

            reader.next_block(input, self.block_reserve, position)?;
        }
    }
}

/// Reads the headers of a cabinet in order.
struct Headers<'a, I> {
    input: &'a mut I,
    /// The position in the input after `buffer`.
    position: u64,
    buffer: Vec<u8>,
    consumed: usize,
}

impl<I> Headers<'_, I>
where
    I: ReadAt,
{
    fn seek(&mut self, position: u64) {
        self.position = position;
        self.buffer.clear();
        self.consumed = 0;
    }

    /// Read more into the buffer, which fails at the end of the input.
    fn fill(&mut self) -> Result<(), ReadError> {
        self.buffer.drain(..self.consumed.min(self.buffer.len()));
        self.consumed = 0;

        let mut part = [0; 4096];
        let n = self.input.read_at(self.position, &mut part)?;

        if n == 0 {
            return Err(ReadError::truncated());
        }

        self.buffer
            .extend_from_slice(part.get(..n).unwrap_or_default());
        self.position = self.position.saturating_add(n as u64);
        Ok(())
    }

    fn take(&mut self, len: usize) -> Result<&[u8], ReadError> {
        while self.buffer.len().saturating_sub(self.consumed) < len {
            self.fill()?;
        }

        let start = self.consumed;
        self.consumed = start.saturating_add(len);
        Ok(self.buffer.get(start..self.consumed).unwrap_or_default())
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], ReadError> {
        self.take(N)?
            .first_chunk()
            .copied()
            .ok_or_else(ReadError::truncated)
    }

    fn string(&mut self) -> Result<Vec<u8>, ReadError> {
        let mut out = Vec::new();

        loop {
            match self.array()? {
                [0] => return Ok(out),
                [_] if out.len() >= MAX_STRING_SIZE => {
                    return Err(invalid("string in a cabinet is too long").into());
                }
                [byte] => out.push(byte),
            }
        }
    }
}

/// Reads the blocks of a folder in order.
///
/// This only changes once a block has been read, so that a failed read can be
/// tried again.
struct FolderReader {
    index: u16,
    /// The offset in the cabinet of the next block.
    next: u64,
    /// The number of blocks left.
    blocks: u16,
    /// The offset in the folder of `block`.
    start: u64,
    block: Vec<u8>,
    decoder: Decoder,
}

enum Decoder {
    Uncompressed,
    Mszip(Inflate),
    /// The decoder is made once there is a block, as its window is large.
    Lzx(WindowSize, Option<Box<Lzx>>),
}

impl FolderReader {
    fn new(index: u16, folder: Folder) -> Result<Self, ReadError> {
        let decoder = match folder.compression & COMPRESSION_MASK {
            0 => Decoder::Uncompressed,
            1 => Decoder::Mszip(Inflate::new()),
            2 => {
                let message = Message::UnsupportedCabinetCompression { name: "Quantum" };
                return Err(ReadError::unsupported(message));
            }
            3 => {
                let [_, bits] = folder.compression.to_le_bytes();
                let size = WindowSize::from_bits(u16::from(bits & LZX_WINDOW_MASK))
                    .context(invalid("bad LZX window size of a cabinet folder"))?;
                Decoder::Lzx(size, None)
            }
            _ => return Err(invalid("unknown cabinet compression").into()),
        };

        Ok(Self {
            index,
            next: u64::from(folder.offset),
            blocks: folder.blocks,
            start: 0,
            block: Vec::new(),
            decoder,
        })
    }

    /// Advance to the next block. An uncompressed one which ends before
    /// `position` is not read.
    fn next_block(
        &mut self,
        input: &mut impl ReadAt,
        reserve: usize,
        position: u64,
    ) -> Result<(), ReadError> {
        let Some(blocks) = self.blocks.checked_sub(1) else {
            return Err(invalid("file ends after its cabinet folder").into());
        };

        let mut header = [0; 8];
        input.read_exact_at(self.next, &mut header)?;

        let checksum = u32_at(&header, 0)?;
        let stored = usize::from(u16_at(&header, 4)?);
        let size = usize::from(u16_at(&header, 6)?);

        if size == 0 {
            return Err(ReadError::unsupported(Message::SplitCabinet));
        }

        let uncompressed = matches!(self.decoder, Decoder::Uncompressed);

        if size > CFDATA_BLOCK_SIZE || (uncompressed && stored != size) {
            return Err(invalid("bad size of a cabinet data block").into());
        }

        let start = self.start.saturating_add(self.block.len() as u64);
        let after_header = self.next.saturating_add(header.len() as u64);
        let next = after_header.saturating_add(reserve.saturating_add(stored) as u64);

        if uncompressed && start.saturating_add(size as u64) <= position {
            self.start = start.saturating_add(size as u64);
            self.block.clear();
            self.next = next;
            self.blocks = blocks;
            return Ok(());
        }

        // Both are limited by the size of their fields.
        let mut reserved = vec![0; reserve];
        let mut data = vec![0; stored];
        input.read_exact_at(after_header, &mut reserved)?;
        input.read_exact_at(after_header.saturating_add(reserve as u64), &mut data)?;

        if checksum != 0 {
            let mut sizes = header.get(4..).unwrap_or_default().to_vec();
            sizes.extend_from_slice(&reserved);

            if cab_checksum(&sizes, cab_checksum(&data, 0)) != checksum {
                return Err(Message::ChecksumMismatch.into());
            }
        }

        self.block = match &mut self.decoder {
            Decoder::Uncompressed => data,
            Decoder::Mszip(inflate) => inflate.block(&data, size)?,
            Decoder::Lzx(window, lzx) => lzx
                .get_or_insert_with(|| Box::new(Lzx::new(*window)))
                .decompress_next(&data, size)
                .map_err(|error| invalid(error.reason()))?,
        };
        self.start = start;
        self.next = next;
        self.blocks = blocks;
        Ok(())
    }
}

/// Decompresses MSZIP blocks.
struct Inflate {
    stream: Decompress,
    /// The end of what was decompressed before.
    window: Vec<u8>,
}

impl Inflate {
    fn new() -> Self {
        Self {
            stream: Decompress::new(false),
            window: Vec::new(),
        }
    }

    fn block(&mut self, data: &[u8], size: usize) -> Result<Vec<u8>, Error> {
        let data = data
            .strip_prefix(b"CK")
            .context(invalid("missing signature of an MSZIP block"))?;

        // Each block is a deflate stream of its own which may refer to the data
        // of those before it. That is made available by first decompressing it
        // as a block which is stored as it is.
        self.stream.reset(false);

        if !self.window.is_empty() {
            let len = u16::try_from(self.window.len()).context(invalid("bad MSZIP window"))?;
            let mut stored = vec![0];
            stored.extend_from_slice(&len.to_le_bytes());
            stored.extend_from_slice(&(!len).to_le_bytes());
            stored.extend_from_slice(&self.window);

            let (out, _) = self.run(&stored, self.window.len())?;

            if out != self.window {
                return Err(invalid("bad MSZIP window").into());
            }
        }

        let (out, ended) = self.run(data, size)?;

        if !ended || out.len() != size {
            return Err(invalid("bad size of an MSZIP block").into());
        }

        self.window.extend_from_slice(&out);
        let excess = self.window.len().saturating_sub(WINDOW_SIZE);
        self.window.drain(..excess);
        Ok(out)
    }

    /// Decompress up to one byte more than `size`, and whether that was all of
    /// the stream.
    fn run(&mut self, mut input: &[u8], size: usize) -> Result<(Vec<u8>, bool), Error> {
        let mut out = vec![0; size.saturating_add(1)];
        let mut len = 0usize;

        let ended = loop {
            let before = (self.stream.total_in(), self.stream.total_out());
            let status = self
                .stream
                .decompress(
                    input,
                    out.get_mut(len..).unwrap_or_default(),
                    FlushDecompress::None,
                )
                .ok()
                .context(invalid("bad MSZIP data"))?;

            let read = self.stream.total_in().saturating_sub(before.0) as usize;
            let written = self.stream.total_out().saturating_sub(before.1) as usize;
            input = input.get(read..).unwrap_or_default();
            len = len.saturating_add(written);

            if matches!(status, Status::StreamEnd) {
                break true;
            }

            if read == 0 && written == 0 {
                break false;
            }
        };

        out.truncate(len);
        Ok((out, ended))
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::io::{self, Cursor, Seek, SeekFrom};
    use std::rc::Rc;

    use flate2::{Compress, Compression, FlushCompress};

    use super::*;
    use crate::msi::cfb::{
        CompoundFile, INSTALLER_CLSID, OpenStream, Stream, StreamInput, write_cfb,
    };
    use crate::msi::lzx::encode;

    /// The compressed data of a block, and its size once decompressed.
    type Block = (Vec<u8>, usize);

    /// Data which can only be compressed by referring to the previous block,
    /// from the second one on.
    fn repeated(len: usize) -> Vec<u8> {
        let mut state = 1u32;
        let block = (0..32_000).map(|_| {
            state = state.wrapping_mul(1_103_515_245).wrapping_add(12345);
            (state >> 16) as u8
        });
        let block = block.collect::<Vec<_>>();
        block.into_iter().cycle().take(len).collect()
    }

    fn uncompressed(data: &[u8]) -> Vec<Block> {
        let blocks = data.chunks(CFDATA_BLOCK_SIZE);
        blocks.map(|data| (data.to_vec(), data.len())).collect()
    }

    fn mszip(data: &[u8]) -> Vec<Block> {
        let mut compress = Compress::new(Compression::best(), false);

        let blocks = data.chunks(CFDATA_BLOCK_SIZE).map(|data| {
            let mut out = Vec::with_capacity(data.len() * 2 + 100);
            compress
                .compress_vec(data, &mut out, FlushCompress::Sync)
                .unwrap();
            // An empty last block to end the stream, which keeps the window of
            // the compressor.
            let block = [b"CK", &out[..], &[1, 0, 0, 0xff, 0xff]].concat();
            (block, data.len())
        });
        blocks.collect()
    }

    /// Compress what [`repeated`] gives, with a window of 128 KiB.
    fn lzx(data: &[u8]) -> Vec<Block> {
        let mut tokens = Vec::new();
        let mut position = 0;

        while position < data.len() {
            let block = CFDATA_BLOCK_SIZE - position % CFDATA_BLOCK_SIZE;
            let len = block.min(data.len() - position).min(257);

            if position < 32_000 || len < 2 {
                tokens.push(encode::Token::Literal(data[position]));
                position += 1;
            } else {
                tokens.push(encode::Token::Match(32_000, len as u16));
                position += len;
            }
        }

        let size = WindowSize::from_bits(17).unwrap();
        encode::encode(size, None, &[encode::Block::Verbatim(&tokens)])
    }

    /// Write a cabinet with the given folders, as `(compression, blocks)`, and
    /// files, as `(name, folder, offset, size)`.
    fn cabinet(
        folders: &[(u16, Vec<Block>)],
        files: &[(&str, u16, usize, usize)],
        flags: u16,
    ) -> Vec<u8> {
        let reserve = |len: usize| match flags & FLAG_RESERVE {
            0 => Vec::new(),
            _ => vec![0xa5; len],
        };

        let mut optional = Vec::new();
        if flags & FLAG_RESERVE != 0 {
            optional.extend_from_slice(&[10, 0, 3, 8]);
            optional.extend(reserve(10));
        }
        if flags & FLAG_PREVIOUS != 0 {
            optional.extend_from_slice(b"before.cab\0disk 1\0");
        }
        if flags & FLAG_NEXT != 0 {
            optional.extend_from_slice(b"after.cab\0\0");
        }

        let mut entries = Vec::new();
        for (name, folder, offset, size) in files {
            entries.extend_from_slice(&(*size as u32).to_le_bytes());
            entries.extend_from_slice(&(*offset as u32).to_le_bytes());
            entries.extend_from_slice(&folder.to_le_bytes());
            entries.extend_from_slice(&[0; 6]);
            entries.extend_from_slice(name.as_bytes());
            entries.push(0);
        }

        let files_offset =
            CFHEADER_SIZE + optional.len() + folders.len() * (CFFOLDER_SIZE + reserve(3).len());
        let data_offset = files_offset + entries.len();

        let mut table = Vec::new();
        let mut data = Vec::new();
        for (compression, blocks) in folders {
            table.extend_from_slice(&((data_offset + data.len()) as u32).to_le_bytes());
            table.extend_from_slice(&(blocks.len() as u16).to_le_bytes());
            table.extend_from_slice(&compression.to_le_bytes());
            table.extend(reserve(3));

            for (block, size) in blocks {
                let mut sizes = Vec::new();
                sizes.extend_from_slice(&(block.len() as u16).to_le_bytes());
                sizes.extend_from_slice(&(*size as u16).to_le_bytes());
                sizes.extend(reserve(8));
                let checksum = cab_checksum(&sizes, cab_checksum(block, 0));
                data.extend_from_slice(&checksum.to_le_bytes());
                data.extend(sizes);
                data.extend_from_slice(block);
            }
        }

        let mut out = b"MSCF\0\0\0\0".to_vec();
        out.extend_from_slice(&((data_offset + data.len()) as u32).to_le_bytes());
        out.extend_from_slice(&[0; 4]);
        out.extend_from_slice(&(files_offset as u32).to_le_bytes());
        out.extend_from_slice(&[0, 0, 0, 0, 3, 1]);
        out.extend_from_slice(&(folders.len() as u16).to_le_bytes());
        out.extend_from_slice(&(files.len() as u16).to_le_bytes());
        out.extend_from_slice(&flags.to_le_bytes());
        out.extend_from_slice(&[0; 4]);
        [out, optional, table, entries, data].concat()
    }

    /// Counts what is read, and fails when asked to.
    struct Input {
        inner: Cursor<Vec<u8>>,
        read: Rc<Cell<usize>>,
        fail: Rc<Cell<Option<io::ErrorKind>>>,
    }

    impl Read for Input {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if let Some(kind) = self.fail.take() {
                return Err(io::Error::new(kind, "input"));
            }

            let n = self.inner.read(buf)?;
            self.read.set(self.read.get() + n);
            Ok(n)
        }
    }

    impl Seek for Input {
        fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
            self.inner.seek(position)
        }
    }

    struct Fixture {
        file: CompoundFile<Input>,
        stream: OpenStream,
        cabinet: Cabinet,
        read: Rc<Cell<usize>>,
        fail: Rc<Cell<Option<io::ErrorKind>>>,
    }

    impl Fixture {
        fn new(cabinet: Vec<u8>) -> Result<Self, ReadError> {
            let mut out = Vec::new();
            let stream = Stream {
                name: "cab".to_owned(),
                data: cabinet,
            };
            write_cfb(&mut out, INSTALLER_CLSID, vec![stream]).unwrap();

            let read = Rc::new(Cell::new(0));
            let fail = Rc::new(Cell::new(None));
            let mut file = CompoundFile::new(Input {
                inner: Cursor::new(out),
                read: read.clone(),
                fail: fail.clone(),
            })
            .unwrap();
            let stream = file.stream("cab").unwrap().unwrap();
            let cabinet = Cabinet::new(&mut StreamInput {
                file: &mut file,
                stream: &stream,
            })?;

            Ok(Self {
                file,
                stream,
                cabinet,
                read,
                fail,
            })
        }

        fn read(&mut self, name: &str) -> Result<Vec<u8>, ReadError> {
            let entry = self.cabinet.entry(name.as_bytes()).unwrap();
            let mut out = Vec::new();
            let mut part = [0; 10_000];
            let mut input = StreamInput {
                file: &mut self.file,
                stream: &self.stream,
            };

            loop {
                let position = out.len() as u64;
                match self
                    .cabinet
                    .read_at(&mut input, entry, position, &mut part)?
                {
                    0 => return Ok(out),
                    n => out.extend_from_slice(&part[..n]),
                }
            }
        }
    }

    fn message(result: Result<Vec<u8>, ReadError>) -> (io::ErrorKind, String) {
        match result.unwrap_err() {
            ReadError::Package(kind, error) => (kind, error.to_string()),
            error => panic!("{error:?}"),
        }
    }

    #[test]
    fn folders_and_reserved_areas() {
        let a = repeated(100_000);
        let b = a.iter().rev().copied().collect::<Vec<_>>();
        let folders = [(1, mszip(&a)), (0x1103, lzx(&a))];

        for (_, blocks) in &folders {
            assert!(blocks[1].0.len() < 1000, "refers to the first block");
        }

        for (flags, folder) in (0..8).flat_map(|flags| folders.each_ref().map(|f| (flags, f))) {
            let cabinet = cabinet(
                &[folder.clone(), (0, uncompressed(&b))],
                &[
                    ("first", 0, 0, 40_000),
                    ("empty", 0, 40_000, 0),
                    ("second", 0, 40_000, 60_000),
                    ("third", 1, 0, 1),
                    ("fourth", 1, 1, 99_999),
                ],
                flags,
            );
            let mut fixture = Fixture::new(cabinet).unwrap();

            // In order, and then backwards.
            for order in [[0, 1, 2, 3, 4], [4, 3, 2, 1, 0]] {
                for index in order {
                    let (name, expected) = [
                        ("first", &a[..40_000]),
                        ("empty", &[]),
                        ("second", &a[40_000..]),
                        ("third", &b[..1]),
                        ("fourth", &b[1..]),
                    ][index];
                    assert!(fixture.read(name).unwrap() == expected, "{flags} {name}");
                }
            }

            assert!(fixture.cabinet.entry(b"other").is_none());
        }
    }

    #[test]
    fn mszip_window() {
        let data = repeated(CFDATA_BLOCK_SIZE);
        let mut blocks = mszip(&data);
        // A match of 258 bytes which are 32768 bytes back.
        blocks.push((b"CK\x1b\xbd\xff\x1f\0".to_vec(), 258));

        let file = [("a", 0, CFDATA_BLOCK_SIZE, 258)];
        let cabinet = cabinet(&[(1, blocks)], &file, 0);
        assert_eq!(
            Fixture::new(cabinet).unwrap().read("a").unwrap(),
            data[..258]
        );
    }

    #[test]
    fn reads_a_folder_once() {
        let data = repeated(CFDATA_BLOCK_SIZE * 20);
        let names = (0..640).map(|n| format!("F{n}")).collect::<Vec<_>>();
        let files = names.iter().enumerate();
        let files = files.map(|(n, name)| (name.as_str(), 0, n * 1024, 1024));
        let files = files.collect::<Vec<_>>();

        for folder in [
            (1, mszip(&data)),
            (0x1103, lzx(&data)),
            (0, uncompressed(&data)),
        ] {
            let size = folder.1.iter().map(|(data, _)| data.len() + 8).sum();
            let mut fixture = Fixture::new(cabinet(&[folder], &files, 0)).unwrap();
            fixture.read.set(0);

            for (n, name) in names.iter().enumerate() {
                let expected = &data[n * 1024..][..1024];
                assert!(fixture.read(name).unwrap() == expected, "{name}");
            }

            assert_eq!(fixture.read.get(), size);
        }

        // Uncompressed blocks before the file are not read.
        let folder = (0, uncompressed(&data));
        let mut fixture = Fixture::new(cabinet(&[folder], &files, 0)).unwrap();
        fixture.read.set(0);
        assert!(fixture.read("F639").unwrap() == data[639 * 1024..]);
        assert_eq!(fixture.read.get(), CFDATA_BLOCK_SIZE + 20 * 8);
    }

    #[test]
    fn checksums() {
        let blocks = vec![(b"contents".to_vec(), 8)];
        let mut data = cabinet(&[(0, blocks)], &[("a", 0, 0, 8)], FLAG_RESERVE);
        let block = data.len() - 8 - 8 - 8;

        // The reserved area is part of what is checked.
        for index in [block + 8, data.len() - 1] {
            data[index] ^= 1;
            let result = Fixture::new(data.clone()).unwrap().read("a");
            assert_eq!(
                message(result),
                (io::ErrorKind::InvalidData, "checksum mismatch".to_owned())
            );
            data[index] ^= 1;
        }

        data[block..block + 4].fill(0);
        *data.last_mut().unwrap() = b'!';
        let contents = Fixture::new(data).unwrap().read("a").unwrap();
        assert_eq!(contents, b"content!");
    }

    #[test]
    fn unsupported_cabinets() {
        let read = |compression, folder, size| {
            let blocks = vec![(b"data".to_vec(), size)];
            let data = cabinet(&[(compression, blocks)], &[("a", folder, 0, 4)], 0);
            message(Fixture::new(data).unwrap().read("a"))
        };

        let split = "files split between several cabinets are not supported";
        for (compression, folder, size, expected) in [
            (0x0e72, 0, 4, "unsupported cabinet compression Quantum"),
            (0, 0xfffd, 4, split),
            (0, 0xfffe, 4, split),
            (0, 0xffff, 4, split),
            (0, 0, 0, split),
        ] {
            assert_eq!(
                read(compression, folder, size),
                (io::ErrorKind::Unsupported, expected.to_owned())
            );
        }
    }

    #[test]
    fn malformed_cabinets() {
        let deflated = mszip(b"data").remove(0).0;
        let unterminated = deflated[..deflated.len() - 5].to_vec();

        for (compression, block, size) in [
            // An unknown compression.
            (4, b"data".to_vec(), 4),
            // Sizes which do not match.
            (0, b"data".to_vec(), 5),
            (1, deflated.clone(), 3),
            (1, deflated.clone(), 5),
            (1, deflated.clone(), CFDATA_BLOCK_SIZE + 1),
            (1, unterminated, 4),
            (1, b"CK\xff\xff".to_vec(), 4),
            (1, b"CK".to_vec(), 4),
            (1, b"C".to_vec(), 4),
            (1, deflated[2..].to_vec(), 4),
            (0x1103, b"data".to_vec(), 4),
            (0x1103, Vec::new(), 4),
            (0x1103, lzx(b"data").remove(0).0, 5),
            // Windows of 16 KiB, 4 MiB and one byte.
            (0x0e03, lzx(b"data").remove(0).0, 4),
            (0x1603, lzx(b"data").remove(0).0, 4),
            (0x0003, lzx(b"data").remove(0).0, 4),
        ] {
            let data = cabinet(&[(compression, vec![(block, size)])], &[("a", 0, 0, 3)], 0);
            let (kind, _) = message(Fixture::new(data).unwrap().read("a"));
            assert_eq!(kind, io::ErrorKind::InvalidData, "{compression} {size}");
        }

        // A file in an unknown folder, and one which ends after its folder.
        for file in [("a", 1, 0, 4), ("a", 0, 1, 4), ("a", 0, 1000, 4)] {
            let data = cabinet(&[(0, uncompressed(b"data"))], &[file], 0);
            let (kind, _) = message(Fixture::new(data).unwrap().read("a"));
            assert_eq!(kind, io::ErrorKind::InvalidData);
        }

        let long = "x".repeat(MAX_STRING_SIZE);
        assert!(Fixture::new(cabinet(&[], &[(&long, 0, 0, 0)], 0)).is_ok());
        let long = "x".repeat(MAX_STRING_SIZE + 1);
        assert!(Fixture::new(cabinet(&[], &[(&long, 0, 0, 0)], 0)).is_err());
        assert!(Fixture::new(b"MSCE".repeat(20)).is_err());
    }

    #[test]
    fn truncated_and_changed_cabinets() {
        let data = repeated(40_000)[31_000..].to_vec();
        let folders = [(1, mszip(&data)), (0, uncompressed(&data[..100]))];
        let files = [("a", 0, 10, 8000), ("b", 1, 1, 99)];
        let expected = [&data[10..8010], &data[1..100]];
        let cabinet = cabinet(&folders, &files, FLAG_RESERVE | FLAG_NEXT);

        for len in 1..cabinet.len() {
            let Ok(mut fixture) = Fixture::new(cabinet[..len].to_vec()) else {
                continue;
            };

            assert_eq!(fixture.read("a").ok().as_deref(), {
                let end = cabinet.len() - 8 - 8 - 100;
                (len >= end).then_some(expected[0])
            });
            let (kind, _) = message(fixture.read("b"));
            assert_eq!(kind, io::ErrorKind::UnexpectedEof);
        }

        let mut cabinet = cabinet;

        for index in 0..cabinet.len() {
            let byte = cabinet[index];

            for value in [0, 0xff, byte ^ 1, byte ^ 0x80] {
                cabinet[index] = value;

                if let Ok(mut fixture) = Fixture::new(cabinet.clone()) {
                    for name in ["a", "b"] {
                        if fixture.cabinet.entry(name.as_bytes()).is_some() {
                            let _ = fixture.read(name);
                        }
                    }
                }
            }

            cabinet[index] = byte;
        }
    }

    #[test]
    fn corrupt_lzx_block() {
        let data = repeated(100_000);
        let mut blocks = lzx(&data);
        // The end of the second of four blocks, which no longer has a match.
        blocks[1].0.truncate(100);
        let files = [
            ("before", 0, 0, 1000),
            ("bad", 0, 40_000, 1000),
            ("after", 0, 80_000, 1000),
        ];
        let mut fixture = Fixture::new(cabinet(&[(0x1103, blocks)], &files, 0)).unwrap();

        // Trying again, or reading what comes after, does not give bad data.
        for _ in 0..2 {
            for name in ["bad", "bad", "after"] {
                let (kind, _) = message(fixture.read(name));
                assert_eq!(kind, io::ErrorKind::InvalidData, "{name}");
            }

            assert!(fixture.read("before").unwrap() == data[..1000]);
        }
    }

    #[test]
    fn input_errors() {
        let data = repeated(100_000);

        for folder in [(1, mszip(&data)), (0x1103, lzx(&data))] {
            let cabinet = cabinet(&[folder], &[("a", 0, 0, data.len())], 0);
            check_input_errors(Fixture::new(cabinet).unwrap(), &data);
        }
    }

    fn check_input_errors(mut fixture: Fixture, data: &[u8]) {
        let entry = fixture.cabinet.entry(b"a").unwrap();
        let mut out = Vec::new();
        let mut part = [0; 10_000];

        // Reading can continue after a failure.
        while out.len() < data.len() {
            fixture.fail.set(Some(io::ErrorKind::TimedOut));

            let mut read = || {
                let position = out.len() as u64;
                let Fixture {
                    file,
                    stream,
                    cabinet,
                    ..
                } = &mut fixture;
                cabinet.read_at(
                    &mut StreamInput { file, stream },
                    entry,
                    position,
                    &mut part,
                )
            };

            let n = match read() {
                Err(ReadError::Input(error)) => {
                    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
                    assert_eq!(error.to_string(), "input");
                    read().unwrap()
                }
                result => result.unwrap(),
            };

            out.extend_from_slice(&part[..n]);
        }

        assert!(out == data);

        fixture.fail.set(Some(io::ErrorKind::Interrupted));
        assert!(fixture.read("a").unwrap() == data);
    }
}
