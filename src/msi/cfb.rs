//! Minimal MS-CFB v3 (Compound File Binary) writer supporting regular streams,
//! mini-streams (< 4096 bytes), FAT, DIFAT chaining, and a balanced RB-tree directory,
//! and a reader of v3 and v4 files.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::io::{self, Read, Seek, SeekFrom, Write};

use crate::Error;
use crate::error::{Context, Message};

use super::invalid;

const CFB_MAGIC: [u8; 8] = [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
const SECTOR_SIZE: usize = 512;
const MINI_SECTOR_SIZE: usize = 64;
const MINI_STREAM_CUTOFF: usize = 4096;
const ENTRIES_PER_FAT: usize = SECTOR_SIZE / 4; // 128
const ENTRIES_PER_DIR_SECTOR: usize = SECTOR_SIZE / 128; // 4
const HEADER_DIFAT_COUNT: usize = 109;
const DIFAT_ENTRIES_PER_SECTOR: usize = ENTRIES_PER_FAT - 1; // 127

const MAXREGSECT: u32 = 0xFFFF_FFFA;
const DIFSECT: u32 = 0xFFFF_FFFC;
const FATSECT: u32 = 0xFFFF_FFFD;
const ENDOFCHAIN: u32 = 0xFFFF_FFFE;
const FREESECT: u32 = 0xFFFF_FFFF;
const NOSTREAM: u32 = 0xFFFF_FFFF;

/// MSI Installer CLSID (`000C1084-0000-0000-C000-000000000046`, mixed-endian).
pub(crate) const INSTALLER_CLSID: [u8; 16] = [
    0x84, 0x10, 0x0C, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
];

pub(crate) struct Stream {
    pub(crate) name: String,
    pub(crate) data: Vec<u8>,
}

struct DirNode {
    name_utf16: Vec<u16>,
    obj_type: u8,
    color: u8, // 0 = red, 1 = black
    left: u32,
    right: u32,
    child: u32,
    clsid: [u8; 16],
    start_sector: u32,
    size: u64,
}

fn cfb_name_cmp(a: &[u16], b: &[u16]) -> Ordering {
    a.len().cmp(&b.len()).then_with(|| {
        for (&ca, &cb) in a.iter().zip(b.iter()) {
            let ua = char::from_u32(u32::from(ca)).map_or(ca, |c| c.to_ascii_uppercase() as u16);
            let ub = char::from_u32(u32::from(cb)).map_or(cb, |c| c.to_ascii_uppercase() as u16);
            match ua.cmp(&ub) {
                Ordering::Equal => continue,
                ord => return ord,
            }
        }
        Ordering::Equal
    })
}

/// Write a complete MS-CFB v3 container with `root_clsid` and flat root `streams`.
pub(crate) fn write_cfb(
    out: &mut impl Write,
    root_clsid: [u8; 16],
    mut streams: Vec<Stream>,
) -> io::Result<()> {
    // Sort streams in MS-CFB directory order (UTF-16 length, then case-insensitive UTF-16).
    streams.sort_by(|a, b| {
        let au: Vec<u16> = a.name.encode_utf16().collect();
        let bu: Vec<u16> = b.name.encode_utf16().collect();
        cfb_name_cmp(&au, &bu)
    });

    // Build mini-stream & mini-FAT for streams < 4096 bytes.
    let mut mini_stream = Vec::new();
    let mut mini_fat: Vec<u32> = Vec::new();
    let mut regular_sectors: Vec<Vec<u8>> = Vec::new();
    let mut fat: Vec<u32> = Vec::new();

    let mut alloc_regular_chain = |data: &[u8]| -> u32 {
        if data.is_empty() {
            return ENDOFCHAIN;
        }
        let start = regular_sectors.len() as u32;
        let chunks: Vec<&[u8]> = data.chunks(SECTOR_SIZE).collect();
        for (i, chunk) in chunks.iter().enumerate() {
            let mut sector = vec![0u8; SECTOR_SIZE];
            sector[..chunk.len()].copy_from_slice(chunk);
            regular_sectors.push(sector);
            if i + 1 < chunks.len() {
                fat.push(start + i as u32 + 1);
            } else {
                fat.push(ENDOFCHAIN);
            }
        }
        start
    };

    let mut stream_locations: Vec<(u32, u64)> = Vec::with_capacity(streams.len());

    for stream in &streams {
        let len = stream.data.len();
        if len == 0 {
            stream_locations.push((ENDOFCHAIN, 0));
        } else if len < MINI_STREAM_CUTOFF {
            let start = mini_fat.len() as u32;
            let chunks: Vec<&[u8]> = stream.data.chunks(MINI_SECTOR_SIZE).collect();
            for (i, chunk) in chunks.iter().enumerate() {
                mini_stream.extend_from_slice(chunk);
                let pad = MINI_SECTOR_SIZE - chunk.len();
                mini_stream.resize(mini_stream.len() + pad, 0);
                if i + 1 < chunks.len() {
                    mini_fat.push(start + i as u32 + 1);
                } else {
                    mini_fat.push(ENDOFCHAIN);
                }
            }
            stream_locations.push((start, len as u64));
        } else {
            let start = alloc_regular_chain(&stream.data);
            stream_locations.push((start, len as u64));
        }
    }

    // Allocate mini-stream in regular sectors.
    let mini_stream_start = alloc_regular_chain(&mini_stream);
    let mini_stream_size = mini_stream.len() as u64;

    // Allocate mini-FAT sectors.
    let (mini_fat_start, mini_fat_sectors) = if mini_fat.is_empty() {
        (ENDOFCHAIN, 0u32)
    } else {
        let mut mini_fat_bytes = Vec::with_capacity(mini_fat.len() * 4);
        for &entry in &mini_fat {
            mini_fat_bytes.extend_from_slice(&entry.to_le_bytes());
        }
        let pad_entries = (ENTRIES_PER_FAT - (mini_fat.len() % ENTRIES_PER_FAT)) % ENTRIES_PER_FAT;
        for _ in 0..pad_entries {
            mini_fat_bytes.extend_from_slice(&FREESECT.to_le_bytes());
        }
        let count = (mini_fat_bytes.len() / SECTOR_SIZE) as u32;
        let start = alloc_regular_chain(&mini_fat_bytes);
        (start, count)
    };

    // Build directory nodes: index 0 = Root Entry, indices 1..=N = streams.
    let mut nodes: Vec<DirNode> = Vec::with_capacity(streams.len() + 1);
    nodes.push(DirNode {
        name_utf16: "Root Entry".encode_utf16().collect(),
        obj_type: 5, // Root Storage
        color: 1,    // Black
        left: NOSTREAM,
        right: NOSTREAM,
        child: NOSTREAM,
        clsid: root_clsid,
        start_sector: mini_stream_start,
        size: mini_stream_size,
    });

    for (stream, (start, size)) in streams.iter().zip(stream_locations) {
        nodes.push(DirNode {
            name_utf16: stream.name.encode_utf16().collect(),
            obj_type: 2, // Stream
            color: 1,
            left: NOSTREAM,
            right: NOSTREAM,
            child: NOSTREAM,
            clsid: [0u8; 16],
            start_sector: start,
            size,
        });
    }

    if !streams.is_empty() {
        let max_depth = usize::BITS - streams.len().leading_zeros();
        let root_child = build_rb_tree(&mut nodes, 1, streams.len(), 1, max_depth);
        nodes[0].child = root_child;
    }

    // Serialize directory sectors.
    let dir_sector_count = nodes.len().div_ceil(ENTRIES_PER_DIR_SECTOR);
    let mut dir_bytes = Vec::with_capacity(dir_sector_count * SECTOR_SIZE);
    for node in &nodes {
        write_dir_entry(&mut dir_bytes, node);
    }
    dir_bytes.resize(dir_sector_count * SECTOR_SIZE, 0);
    // Mark unused directory slots with NOSTREAM siblings/child.
    let rem_slots = dir_sector_count * ENTRIES_PER_DIR_SECTOR - nodes.len();
    for slot in 0..rem_slots {
        let base = (nodes.len() + slot) * 128;
        dir_bytes[base + 68..base + 72].copy_from_slice(&NOSTREAM.to_le_bytes());
        dir_bytes[base + 72..base + 76].copy_from_slice(&NOSTREAM.to_le_bytes());
        dir_bytes[base + 76..base + 80].copy_from_slice(&NOSTREAM.to_le_bytes());
    }
    let dir_start = alloc_regular_chain(&dir_bytes);

    // Solve fixed-point for number of FAT and DIFAT sectors.
    let data_sectors = regular_sectors.len();
    let mut fat_sector_count = 1usize;
    let mut difat_sector_count = 0usize;
    loop {
        let total = data_sectors + fat_sector_count + difat_sector_count;
        let needed_fat = total.div_ceil(ENTRIES_PER_FAT).max(1);
        let needed_difat = needed_fat
            .saturating_sub(HEADER_DIFAT_COUNT)
            .div_ceil(DIFAT_ENTRIES_PER_SECTOR);
        if needed_fat == fat_sector_count && needed_difat == difat_sector_count {
            break;
        }
        fat_sector_count = needed_fat;
        difat_sector_count = needed_difat;
    }

    let fat_start_sector = regular_sectors.len() as u32;
    fat.extend(std::iter::repeat_n(FATSECT, fat_sector_count));
    let difat_start_sector = if difat_sector_count > 0 {
        fat_start_sector + fat_sector_count as u32
    } else {
        ENDOFCHAIN
    };
    fat.extend(std::iter::repeat_n(DIFSECT, difat_sector_count));
    debug_assert!((fat.len() as u32) <= MAXREGSECT);

    // Pad FAT to full sector boundary.
    fat.resize(fat_sector_count * ENTRIES_PER_FAT, FREESECT);

    // Build 512-byte CFB header.
    let mut header = vec![0u8; SECTOR_SIZE];
    header[0..8].copy_from_slice(&CFB_MAGIC);
    // bytes 8..24: CLSID = 0
    header[24..26].copy_from_slice(&0x003Eu16.to_le_bytes()); // minor version
    header[26..28].copy_from_slice(&0x0003u16.to_le_bytes()); // major version = 3
    header[28..30].copy_from_slice(&0xFFFEu16.to_le_bytes()); // little-endian
    header[30..32].copy_from_slice(&9u16.to_le_bytes()); // sector shift = 512
    header[32..34].copy_from_slice(&6u16.to_le_bytes()); // mini sector shift = 64
    // bytes 34..40: reserved = 0
    // bytes 40..44: num dir sectors = 0 (v3)
    header[44..48].copy_from_slice(&(fat_sector_count as u32).to_le_bytes());
    header[48..52].copy_from_slice(&dir_start.to_le_bytes());
    // bytes 52..56: transaction signature = 0
    header[56..60].copy_from_slice(&(MINI_STREAM_CUTOFF as u32).to_le_bytes());
    header[60..64].copy_from_slice(&mini_fat_start.to_le_bytes());
    header[64..68].copy_from_slice(&mini_fat_sectors.to_le_bytes());
    header[68..72].copy_from_slice(&difat_start_sector.to_le_bytes());
    header[72..76].copy_from_slice(&(difat_sector_count as u32).to_le_bytes());

    for i in 0..HEADER_DIFAT_COUNT {
        let val = if i < fat_sector_count {
            fat_start_sector + i as u32
        } else {
            FREESECT
        };
        let off = 76 + i * 4;
        header[off..off + 4].copy_from_slice(&val.to_le_bytes());
    }

    // Write header, data sectors, FAT sectors, and DIFAT sectors.
    out.write_all(&header)?;
    for sector in &regular_sectors {
        out.write_all(sector)?;
    }
    for chunk in fat.as_chunks::<ENTRIES_PER_FAT>().0 {
        for &entry in chunk {
            out.write_all(&entry.to_le_bytes())?;
        }
    }
    for d in 0..difat_sector_count {
        let mut sector = Vec::with_capacity(SECTOR_SIZE);
        for slot in 0..DIFAT_ENTRIES_PER_SECTOR {
            let fat_idx = HEADER_DIFAT_COUNT + d * DIFAT_ENTRIES_PER_SECTOR + slot;
            let val = if fat_idx < fat_sector_count {
                fat_start_sector + fat_idx as u32
            } else {
                FREESECT
            };
            sector.extend_from_slice(&val.to_le_bytes());
        }
        let next = if d + 1 < difat_sector_count {
            difat_start_sector + d as u32 + 1
        } else {
            ENDOFCHAIN
        };
        sector.extend_from_slice(&next.to_le_bytes());
        out.write_all(&sector)?;
    }

    Ok(())
}

/// Build a valid balanced red-black tree over `nodes[lo..=hi]`, returning the subtree root index.
fn build_rb_tree(nodes: &mut [DirNode], lo: usize, hi: usize, depth: u32, max_depth: u32) -> u32 {
    let mid = lo + (hi - lo) / 2;
    let left = if mid > lo {
        build_rb_tree(nodes, lo, mid - 1, depth + 1, max_depth)
    } else {
        NOSTREAM
    };
    let right = if mid < hi {
        build_rb_tree(nodes, mid + 1, hi, depth + 1, max_depth)
    } else {
        NOSTREAM
    };

    // Color nodes at the deepest level red (except the root) so every root-to-leaf path
    // has the exact same black-height.
    nodes[mid].left = left;
    nodes[mid].right = right;
    nodes[mid].color = if depth > 1 && depth == max_depth {
        0
    } else {
        1
    };
    mid as u32
}

fn write_dir_entry(out: &mut Vec<u8>, node: &DirNode) {
    let start = out.len();
    // 64 bytes UTF-16LE name (max 31 chars + NUL)
    let name_len = node.name_utf16.len().min(31);
    for &unit in &node.name_utf16[..name_len] {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out.extend_from_slice(&0u16.to_le_bytes()); // NUL terminator
    out.resize(start + 64, 0);

    let byte_len = ((name_len + 1) * 2) as u16;
    out.extend_from_slice(&byte_len.to_le_bytes()); // 64..66
    out.push(node.obj_type); // 66
    out.push(node.color); // 67
    out.extend_from_slice(&node.left.to_le_bytes()); // 68..72
    out.extend_from_slice(&node.right.to_le_bytes()); // 72..76
    out.extend_from_slice(&node.child.to_le_bytes()); // 76..80
    out.extend_from_slice(&node.clsid); // 80..96
    out.extend_from_slice(&0u32.to_le_bytes()); // 96..100 state bits
    out.extend_from_slice(&0u64.to_le_bytes()); // 100..108 creation time
    out.extend_from_slice(&0u64.to_le_bytes()); // 108..116 modified time
    out.extend_from_slice(&node.start_sector.to_le_bytes()); // 116..120
    out.extend_from_slice(&node.size.to_le_bytes()); // 120..128
    debug_assert_eq!(out.len() - start, 128);
}

/// Upper limit of the entries held of the FAT and of the mini FAT.
const MAX_FAT_ENTRIES: usize = 16 * 1024 * 1024;
/// Upper limit of the sectors held of the directory, in bytes.
const MAX_DIRECTORY_SIZE: usize = 16 * 1024 * 1024;
/// How much is read at a time of a stream which is read whole.
const READ_SIZE: usize = 32 * 1024;

struct Entry {
    start: u32,
    size: u64,
}

/// Reader of the streams in the root storage of a compound file.
pub(crate) struct CompoundFile<R> {
    input: R,
    sector_size: usize,
    fat: Vec<u32>,
    mini_fat: Vec<u32>,
    /// The sectors of the mini stream, in order.
    mini_sectors: Vec<u32>,
    mini_size: u64,
    streams: BTreeMap<String, Entry>,
}

impl<R> CompoundFile<R>
where
    R: Read + Seek,
{
    pub(crate) fn new(mut input: R) -> Result<Self, Error> {
        let len = input
            .seek(SeekFrom::End(0))
            .context(Message::ReadingPackage)?;
        input
            .seek(SeekFrom::Start(0))
            .context(Message::ReadingPackage)?;

        let mut header = [0u8; SECTOR_SIZE];
        input
            .read_exact(&mut header)
            .context(Message::ReadingPackage)?;

        if !header.starts_with(&CFB_MAGIC) {
            return Err(invalid("not a compound file").into());
        }

        let sector_size = match (u16_at(&header, 26)?, u16_at(&header, 30)?) {
            (3, 9) => 512usize,
            (4, 12) => 4096,
            _ => return Err(invalid("unsupported compound file version").into()),
        };

        if u16_at(&header, 28)? != 0xFFFE
            || u16_at(&header, 32)? != 6
            || u32_at(&header, 56)? as usize != MINI_STREAM_CUTOFF
        {
            return Err(invalid("unsupported compound file layout").into());
        }

        let sectors = usize::try_from(len.div_ceil(sector_size as u64).saturating_sub(1))
            .context(Message::MetadataTooLarge)?;

        if sectors > MAX_FAT_ENTRIES {
            return Err(Message::MetadataTooLarge.into());
        }

        let mut this = Self {
            input,
            sector_size,
            fat: Vec::new(),
            mini_fat: Vec::new(),
            mini_sectors: Vec::new(),
            mini_size: 0,
            streams: BTreeMap::new(),
        };

        this.read_fat(&header, sectors)?;

        let directory = chain(&this.fat, u32_at(&header, 48)?)?;
        let directory = this.read_sectors(&directory, MAX_DIRECTORY_SIZE)?;

        if u32_at(&header, 64)? != 0 {
            let mini_fat = chain(&this.fat, u32_at(&header, 60)?)?;
            let mini_fat = this.read_sectors(&mini_fat, MAX_FAT_ENTRIES * 4)?;
            this.mini_fat = u32s(&mini_fat).collect();
        }

        this.read_directory(&directory)?;
        Ok(this)
    }

    fn read_fat(&mut self, header: &[u8], sectors: usize) -> Result<(), Error> {
        let mut ids = header
            .get(76..)
            .map(|b| u32s(b).collect::<Vec<_>>())
            .unwrap_or_default();
        let mut next = u32_at(header, 68)?;
        let mut visited = 0usize;

        loop {
            for id in ids.drain(..) {
                // Entries past the end of the file are never used.
                if self.fat.len() >= sectors {
                    self.fat.truncate(sectors);
                    return Ok(());
                }

                if id != FREESECT {
                    let sector = self.read_sector(id)?;
                    self.fat.extend(u32s(&sector));
                }
            }

            if next == ENDOFCHAIN || next == FREESECT {
                self.fat.truncate(sectors);
                return Ok(());
            }

            visited = visited.saturating_add(1);

            if visited > sectors {
                return Err(invalid("cycle in the DIFAT").into());
            }

            let sector = self.read_sector(next)?;
            ids.extend(u32s(&sector));
            next = ids.pop().unwrap_or(ENDOFCHAIN);
        }
    }

    fn read_directory(&mut self, directory: &[u8]) -> Result<(), Error> {
        let entries = directory.as_chunks::<128>().0;
        let root = entries
            .first()
            .filter(|e| e.get(66) == Some(&5))
            .context(invalid("missing root directory entry"))?;

        self.mini_size = self.entry_size(root)?;

        if self.mini_size > 0 {
            self.mini_sectors = chain(&self.fat, u32_at(root, 116)?)?;
        }

        // Only the siblings below the root are followed, since nested storages
        // may use the same stream names.
        let mut visited = vec![false; entries.len()];
        let mut pending = vec![u32_at(root, 76)?];

        while let Some(id) = pending.pop() {
            if id == NOSTREAM {
                continue;
            }

            let (Some(entry), Some(visited)) =
                (entries.get(id as usize), visited.get_mut(id as usize))
            else {
                return Err(invalid("directory entry out of bounds").into());
            };

            if std::mem::replace(visited, true) {
                return Err(invalid("cycle in the directory").into());
            }

            pending.push(u32_at(entry, 68)?);
            pending.push(u32_at(entry, 72)?);

            if entry.get(66) != Some(&2) {
                continue;
            }

            let name = usize::from(u16_at(entry, 64)?)
                .checked_sub(2)
                .filter(|len| *len <= 62)
                .and_then(|len| entry.get(..len))
                .context(invalid("bad directory entry name"))?;
            let name = name
                .as_chunks::<2>()
                .0
                .iter()
                .map(|b| u16::from_le_bytes(*b));
            let name = char::decode_utf16(name)
                .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
                .collect::<String>();

            let start = u32_at(entry, 116)?;
            let size = self.entry_size(entry)?;
            self.streams.entry(name).or_insert(Entry { start, size });
        }

        Ok(())
    }

    fn entry_size(&self, entry: &[u8]) -> Result<u64, Error> {
        let low = u64::from(u32_at(entry, 120)?);

        // Version 3 files may have garbage in the upper half.
        if self.sector_size == SECTOR_SIZE {
            return Ok(low);
        }

        Ok(low | u64::from(u32_at(entry, 124)?) << 32)
    }

    fn sector_offset(&self, id: u32) -> u64 {
        (u64::from(id) + 1) * self.sector_size as u64
    }

    fn read_sector(&mut self, id: u32) -> Result<Vec<u8>, Error> {
        let offset = self.sector_offset(id);
        let mut sector = vec![0; self.sector_size];
        self.input
            .seek(SeekFrom::Start(offset))
            .context(Message::ReadingPackage)?;
        self.input
            .read_exact(&mut sector)
            .context(Message::ReadingPackage)?;
        Ok(sector)
    }

    fn read_sectors(&mut self, ids: &[u32], limit: usize) -> Result<Vec<u8>, Error> {
        if ids.len().saturating_mul(self.sector_size) > limit {
            return Err(Message::MetadataTooLarge.into());
        }

        let mut out = Vec::new();

        for id in ids {
            out.extend(self.read_sector(*id)?);
        }

        Ok(out)
    }

    /// Open the stream with the given encoded name.
    pub(crate) fn stream(&self, name: &str) -> Result<Option<OpenStream>, Error> {
        let Some(&Entry { start, size }) = self.streams.get(name) else {
            return Ok(None);
        };

        let mini = size < MINI_STREAM_CUTOFF as u64;
        let mut sectors = Vec::new();

        if size > 0 {
            let (fat, unit) = if mini {
                (&self.mini_fat, MINI_SECTOR_SIZE)
            } else {
                (&self.fat, self.sector_size)
            };

            sectors = chain(fat, start)?;

            if (sectors.len() as u64) < size.div_ceil(unit as u64) {
                return Err(invalid("stream is shorter than its size").into());
            }
        }

        Ok(Some(OpenStream {
            mini,
            sectors,
            size,
        }))
    }

    /// Read some of a stream, or nothing at the end of it.
    pub(crate) fn read_at(
        &mut self,
        stream: &OpenStream,
        position: u64,
        buf: &mut [u8],
    ) -> Result<usize, ReadError> {
        let remaining = stream.size.saturating_sub(position);
        let want = usize::try_from(remaining).map_or(buf.len(), |n| n.min(buf.len()));

        if want == 0 {
            return Ok(0);
        }

        let unit = match stream.mini {
            true => MINI_SECTOR_SIZE,
            false => self.sector_size,
        } as u64;
        let offset = position % unit;
        let sectors = usize::try_from(position / unit)
            .ok()
            .and_then(|index| stream.sectors.get(index..))
            .unwrap_or_default();
        let (&first, rest) = sectors
            .split_first()
            .context(invalid("stream is shorter than its size"))?;

        let mut available = unit - offset;

        let start = if stream.mini {
            let position = u64::from(first) * unit + offset;
            let size = self.sector_size as u64;
            let sector = usize::try_from(position / size)
                .ok()
                .filter(|_| position < self.mini_size)
                .and_then(|index| self.mini_sectors.get(index))
                .context(invalid("stream is outside of the mini stream"))?;
            self.sector_offset(*sector) + position % size
        } else {
            // Read adjacent sectors at once.
            let mut last = first;

            for &next in rest {
                if available >= want as u64 || last.checked_add(1) != Some(next) {
                    break;
                }

                last = next;
                available = available.saturating_add(unit);
            }

            self.sector_offset(first) + offset
        };

        let len = usize::try_from(available).map_or(want, |n| n.min(want));
        let buf = buf.get_mut(..len).unwrap_or_default();
        self.input
            .seek(SeekFrom::Start(start))
            .map_err(ReadError::Input)?;

        loop {
            match self.input.read(buf) {
                Ok(0) => return Err(ReadError::truncated()),
                Ok(n) => return Ok(n),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(ReadError::Input(error)),
            }
        }
    }

    /// Fill `buf` from a stream.
    pub(crate) fn read_exact_at(
        &mut self,
        stream: &OpenStream,
        mut position: u64,
        mut buf: &mut [u8],
    ) -> Result<(), ReadError> {
        while !buf.is_empty() {
            let n = self.read_at(stream, position, buf)?;

            if n == 0 {
                return Err(ReadError::truncated());
            }

            position = position.saturating_add(n as u64);
            buf = buf.get_mut(n..).unwrap_or_default();
        }

        Ok(())
    }

    /// Read a whole stream, taking its size from `budget`.
    pub(crate) fn read_stream(
        &mut self,
        name: &str,
        budget: &mut u64,
    ) -> Result<Option<Vec<u8>>, Error> {
        let Some(stream) = self.stream(name)? else {
            return Ok(None);
        };

        *budget = budget
            .checked_sub(stream.size)
            .context(Message::MetadataTooLarge)?;

        let mut out = Vec::new();
        let mut part = vec![0; READ_SIZE];

        loop {
            let n = match self.read_at(&stream, out.len() as u64, &mut part) {
                Ok(0) => return Ok(Some(out)),
                Ok(n) => n,
                Err(ReadError::Input(error)) => {
                    return Err(error).context(Message::ReadingPackage);
                }
                Err(ReadError::Package(_, error)) => return Err(error),
            };

            out.extend_from_slice(part.get(..n).unwrap_or_default());
        }
    }
}

/// The sectors of a stream, with which parts of it can be read in any order.
pub(crate) struct OpenStream {
    mini: bool,
    sectors: Vec<u32>,
    size: u64,
}

/// Why reading a stream failed, which keeps errors of the input apart from
/// those of the package.
#[derive(Debug)]
pub(crate) enum ReadError {
    Input(io::Error),
    Package(io::ErrorKind, Error),
}

impl ReadError {
    pub(crate) fn truncated() -> Self {
        Self::Package(io::ErrorKind::UnexpectedEof, Message::Truncated.into())
    }

    pub(crate) fn unsupported(message: Message) -> Self {
        Self::Package(io::ErrorKind::Unsupported, message.into())
    }
}

impl From<Error> for ReadError {
    fn from(error: Error) -> Self {
        Self::Package(io::ErrorKind::InvalidData, error)
    }
}

impl From<Message> for ReadError {
    fn from(message: Message) -> Self {
        Error::from(message).into()
    }
}

fn next_sector(fat: &[u32], id: u32) -> Result<Option<u32>, Error> {
    match fat.get(id as usize) {
        Some(&ENDOFCHAIN) => Ok(None),
        Some(&next) if next <= MAXREGSECT => Ok(Some(next)),
        _ => Err(invalid("bad sector in a chain").into()),
    }
}

/// The sectors of a chain. One longer than the table has a cycle.
fn chain(fat: &[u32], start: u32) -> Result<Vec<u32>, Error> {
    let mut out = Vec::new();
    let mut next = (start != ENDOFCHAIN).then_some(start);

    while let Some(id) = next {
        if out.len() >= fat.len() {
            return Err(invalid("cycle in a sector chain").into());
        }

        next = next_sector(fat, id)?;
        out.push(id);
    }

    Ok(out)
}

fn u32s(bytes: &[u8]) -> impl Iterator<Item = u32> + '_ {
    bytes
        .as_chunks::<4>()
        .0
        .iter()
        .map(|b| u32::from_le_bytes(*b))
}

pub(crate) fn u16_at(bytes: &[u8], offset: usize) -> Result<u16, Error> {
    bytes
        .get(offset..)
        .and_then(|b| b.first_chunk())
        .map(|b| u16::from_le_bytes(*b))
        .context(invalid("unexpected end of data"))
}

pub(crate) fn u32_at(bytes: &[u8], offset: usize) -> Result<u32, Error> {
    bytes
        .get(offset..)
        .and_then(|b| b.first_chunk())
        .map(|b| u32::from_le_bytes(*b))
        .context(invalid("unexpected end of data"))
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    fn pattern(len: usize) -> Vec<u8> {
        (0..len).map(|n| (n / 7 + n / 512) as u8).collect()
    }

    fn write(streams: &[(&str, &[u8])]) -> Vec<u8> {
        let streams = streams.iter().map(|(name, data)| Stream {
            name: (*name).to_owned(),
            data: data.to_vec(),
        });
        let mut out = Vec::new();
        write_cfb(&mut out, INSTALLER_CLSID, streams.collect()).unwrap();
        out
    }

    fn read(file: &[u8], name: &str) -> Result<Option<Vec<u8>>, Error> {
        CompoundFile::new(Cursor::new(file))?.read_stream(name, &mut u64::MAX.clone())
    }

    fn put(file: &mut [u8], offset: usize, value: u32) {
        file[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    /// A version 4 file with a regular and a mini stream.
    fn version_4(big: &[u8], small: &[u8]) -> Vec<u8> {
        const SIZE: usize = 4096;
        let big_sectors = big.len().div_ceil(SIZE);

        // FAT, directory, mini FAT, mini stream and then the regular stream.
        let mut file = vec![0; SIZE * (5 + big_sectors)];
        file[..8].copy_from_slice(&CFB_MAGIC);
        put(&mut file, 24, 0x0004_003e);
        put(&mut file, 28, 0x000c_fffe);
        put(&mut file, 32, 6);
        put(&mut file, 40, 1);
        put(&mut file, 44, 1);
        put(&mut file, 48, 1);
        put(&mut file, 56, MINI_STREAM_CUTOFF as u32);
        put(&mut file, 60, 2);
        put(&mut file, 64, 1);
        put(&mut file, 68, ENDOFCHAIN);
        file[76..512].fill(0xff);
        put(&mut file, 76, 0);

        file[SIZE..SIZE * 2].fill(0xff);
        put(&mut file, SIZE, FATSECT);
        for sector in 1..4 + big_sectors {
            let last = sector < 4 || sector == 3 + big_sectors;
            let next = if last { ENDOFCHAIN } else { sector as u32 + 1 };
            put(&mut file, SIZE + sector * 4, next);
        }

        let mini_sectors = small.len().div_ceil(MINI_SECTOR_SIZE);
        file[SIZE * 3..SIZE * 4].fill(0xff);
        for sector in 0..mini_sectors {
            let last = sector + 1 == mini_sectors;
            let next = if last { ENDOFCHAIN } else { sector as u32 + 1 };
            put(&mut file, SIZE * 3 + sector * 4, next);
        }

        let node = |name: &str, obj_type, right, child, start_sector, size| DirNode {
            name_utf16: name.encode_utf16().collect(),
            obj_type,
            color: 1,
            left: NOSTREAM,
            right,
            child,
            clsid: [0; 16],
            start_sector,
            size,
        };
        let mini_size = (mini_sectors * MINI_SECTOR_SIZE) as u64;
        let mut directory = Vec::new();
        for node in [
            node("Root Entry", 5, NOSTREAM, 1, 3, mini_size),
            node("big", 2, 2, NOSTREAM, 4, big.len() as u64),
            node("small", 2, NOSTREAM, NOSTREAM, 0, small.len() as u64),
        ] {
            write_dir_entry(&mut directory, &node);
        }
        file[SIZE * 2..SIZE * 2 + directory.len()].copy_from_slice(&directory);

        file[SIZE * 4..SIZE * 4 + small.len()].copy_from_slice(small);
        file[SIZE * 5..SIZE * 5 + big.len()].copy_from_slice(big);
        file
    }

    #[test]
    fn stream_sizes() {
        for len in [0, 1, 63, 64, 65, 512, 4095, 4096, 4097, 70_000] {
            let data = pattern(len);
            let file = write(&[("a", &pattern(100)), ("data", &data), ("z", b"last")]);
            assert_eq!(read(&file, "data").unwrap().unwrap(), data, "{len}");
            assert_eq!(read(&file, "z").unwrap().unwrap(), b"last");
            assert!(read(&file, "missing").unwrap().is_none());
        }
    }

    #[test]
    fn difat_sectors() {
        // The header only has room for the FAT of about 7 MB.
        let data = pattern(16 * 1024 * 1024);
        let file = write(&[("data", &data)]);
        assert_ne!(u32_at(&file, 72).unwrap(), 0);
        assert!(read(&file, "data").unwrap().unwrap() == data);

        // Make the last DIFAT sector follow itself.
        let mut file = file;
        let next = file.len() - 4;
        let last = (file.len() / SECTOR_SIZE - 2) as u32;
        put(&mut file, next, last);
        let start = next + 4 - SECTOR_SIZE;
        file[start..next].fill(0xff);
        assert!(read(&file, "data").is_err());
    }

    #[test]
    fn version_4_sectors() {
        for (big, small) in [(4096, 1), (20_000, 4095)] {
            let (big, small) = (pattern(big), pattern(small));
            let file = version_4(&big, &small);
            assert_eq!(read(&file, "big").unwrap().unwrap(), big);
            assert_eq!(read(&file, "small").unwrap().unwrap(), small);
        }
    }

    #[test]
    fn reads_in_parts() {
        for len in [4000, 70_000] {
            let data = pattern(len);
            let file = write(&[("data", &data)]);
            let mut file = CompoundFile::new(Cursor::new(file)).unwrap();
            let stream = file.stream("data").unwrap().unwrap();

            for size in [1, 63, 64, 100, 512, 5000] {
                let mut part = vec![0; size];
                let mut out = Vec::new();

                loop {
                    match file.read_at(&stream, out.len() as u64, &mut part).unwrap() {
                        0 => break,
                        n => out.extend_from_slice(&part[..n]),
                    }
                }

                assert!(out == data, "{len} in parts of {size}");
            }

            for at in [len - 100, 511, 64, 0] {
                let mut part = [0; 100];
                file.read_exact_at(&stream, at as u64, &mut part).unwrap();
                assert_eq!(part, data[at..at + 100]);
            }

            let error = file.read_exact_at(&stream, len as u64 - 99, &mut [0; 100]);
            assert!(matches!(
                error,
                Err(ReadError::Package(io::ErrorKind::UnexpectedEof, _))
            ));
            assert_eq!(file.read_at(&stream, u64::MAX, &mut [0; 1]).unwrap(), 0);
        }
    }

    #[test]
    fn cyclic_chains() {
        let file = write(&[("data", &pattern(70_000))]);
        let fat = (u32_at(&file, 76).unwrap() as usize + 1) * SECTOR_SIZE;

        // The stream starts in the first sector.
        let mut cyclic = file.clone();
        put(&mut cyclic, fat + 20 * 4, 3);
        assert!(read(&cyclic, "data").is_err());

        let directory = u32_at(&file, 48).unwrap();
        let mut cyclic = file.clone();
        put(&mut cyclic, fat + directory as usize * 4, directory);
        assert!(read(&cyclic, "data").is_err());

        // A chain which ends before the size of its stream.
        let mut short = file.clone();
        put(&mut short, fat + 20 * 4, ENDOFCHAIN);
        assert!(read(&short, "data").is_err());

        let file = write(&[("data", &pattern(1000))]);
        let fat = (u32_at(&file, 60).unwrap() as usize + 1) * SECTOR_SIZE;
        let mut cyclic = file.clone();
        put(&mut cyclic, fat + 4, 0);
        assert!(read(&cyclic, "data").is_err());
    }

    #[test]
    fn cyclic_directory() {
        let mut file = write(&[("a", b"1"), ("b", b"2"), ("c", b"3")]);
        let directory = (u32_at(&file, 48).unwrap() as usize + 1) * SECTOR_SIZE;
        let child = u32_at(&file, directory + 76).unwrap();
        let left = u32_at(&file, directory + child as usize * 128 + 68).unwrap();
        put(&mut file, directory + left as usize * 128 + 68, child);
        assert!(read(&file, "a").is_err());
    }
}
