//! Writes LZX streams for tests. This compresses nothing by itself: the blocks
//! and what is in them are given.

use super::WindowSize;
use super::block::LENGTH_ELEMENTS;

const CHUNK_SIZE: usize = 32 * 1024;

pub(in crate::msi) enum Block<'a> {
    Verbatim(&'a [Token]),
    Aligned(&'a [Token]),
    /// The recent offsets after the block, and its data.
    Uncompressed([u32; 3], &'a [u8]),
}

#[derive(Debug, Clone, Copy)]
pub(in crate::msi) enum Token {
    Literal(u8),
    /// A match by its offset and length.
    Match(u32, u16),
    /// A match by the index of a recent offset, and its length.
    Recent(u16, u16),
}

impl Token {
    pub(super) fn len(self) -> usize {
        match self {
            Token::Literal(_) => 1,
            Token::Match(_, len) | Token::Recent(_, len) => len.into(),
        }
    }

    /// The elements in the main and length trees, and the position footer as
    /// its value and size.
    fn elements(self) -> (u16, Option<u16>, (u32, u32)) {
        let (slot, len, footer) = match self {
            Token::Literal(byte) => return (byte.into(), None, (0, 0)),
            Token::Recent(index, len) => (index, len, (0, 0)),
            Token::Match(offset, len) => {
                let mut slot = 3;
                let mut base = 3;
                let bits = |slot: u16| match slot {
                    0..4 => 0,
                    slot => u32::from((slot - 2) / 2).min(17),
                };

                while base + (1 << bits(slot)) <= offset + 2 {
                    base += 1 << bits(slot);
                    slot += 1;
                }

                (slot, len, (offset + 2 - base, bits(slot)))
            }
        };

        assert!((2..=257).contains(&len));
        let main = 256 + slot * 8 + (len - 2).min(7);
        (main, len.checked_sub(9), footer)
    }
}

pub(in crate::msi) fn literals(data: &[u8]) -> Vec<Token> {
    data.iter().copied().map(Token::Literal).collect()
}

/// The chunks of a stream with the given blocks, and their decompressed sizes.
pub(in crate::msi) fn encode(
    window: WindowSize,
    translation_size: Option<u32>,
    blocks: &[Block<'_>],
) -> Vec<(Vec<u8>, usize)> {
    let mut out = Encoder {
        chunks: Vec::new(),
        bytes: Vec::new(),
        word: 0,
        bits: 0,
        size: 0,
    };

    out.write(translation_size.is_some().into(), 1);
    if let Some(size) = translation_size {
        out.write(size, 32);
    }

    let mut main_lengths = vec![0; window.main_elements()];
    let mut length_lengths = vec![0; LENGTH_ELEMENTS];

    for block in blocks {
        out.next_chunk();

        let (kind, tokens) = match block {
            Block::Verbatim(tokens) => (1, tokens),
            Block::Aligned(tokens) => (2, tokens),
            Block::Uncompressed(recent, data) => {
                out.uncompressed(*recent, data);
                continue;
            }
        };

        out.write(kind, 3);
        out.write(tokens.iter().map(|token| token.len() as u32).sum(), 24);

        // A tree needs two elements or more.
        let mut main = vec![0, 1];
        let mut length = Vec::new();

        for token in *tokens {
            let elements = token.elements();
            main.push(elements.0);
            length.extend(elements.1);
        }

        if !length.is_empty() {
            length.extend([0, 1]);
        }

        let aligned = [2, 3, 3, 3, 3, 3, 4, 4];
        let main = path_lengths(window.main_elements(), &main);
        let length = path_lengths(LENGTH_ELEMENTS, &length);

        if kind == 2 {
            for &length in &aligned {
                out.write(length.into(), 3);
            }
        }

        out.path_lengths(&main_lengths[..256], &main[..256]);
        out.path_lengths(&main_lengths[256..], &main[256..]);
        out.path_lengths(&length_lengths, &length);

        for token in *tokens {
            out.next_chunk();

            let (main_element, length_element, (footer, bits)) = token.elements();
            out.element(&main, main_element);
            if let Some(element) = length_element {
                out.element(&length, element);
            }

            if kind == 2 && bits >= 3 {
                out.write(footer >> 3, bits - 3);
                out.element(&aligned, (footer & 7) as u16);
            } else {
                out.write(footer, bits);
            }

            out.size += token.len();
        }

        main_lengths = main;
        length_lengths = length;
    }

    out.finish_chunk();
    out.chunks
}

/// Path lengths for a tree with the given elements, which are as equal as
/// possible.
fn path_lengths(count: usize, elements: &[u16]) -> Vec<u8> {
    let mut elements = elements.to_vec();
    elements.sort_unstable();
    elements.dedup();

    let mut out = vec![0; count];
    let largest = elements.len().next_power_of_two();

    for (n, element) in elements.iter().enumerate() {
        let shorter = n < largest - elements.len();
        out[usize::from(*element)] = largest.ilog2() as u8 - u8::from(shorter);
    }

    out
}

struct Encoder {
    chunks: Vec<(Vec<u8>, usize)>,
    bytes: Vec<u8>,
    word: u16,
    bits: u32,
    /// The decompressed size of the current chunk.
    size: usize,
}

impl Encoder {
    fn write(&mut self, value: u32, bits: u32) {
        for bit in (0..bits).rev() {
            self.word = self.word << 1 | (value >> bit & 1) as u16;
            self.bits += 1;

            if self.bits == 16 {
                self.bytes.extend_from_slice(&self.word.to_le_bytes());
                self.bits = 0;
            }
        }
    }

    /// Write the canonical code of an element.
    fn element(&mut self, path_lengths: &[u8], element: u16) {
        let element = usize::from(element);
        let length = path_lengths[element];
        assert_ne!(length, 0);

        let before = path_lengths.iter().enumerate().filter(|(n, other)| {
            **other != 0 && (**other < length || (**other == length && *n < element))
        });
        let code = before.map(|(_, other)| 1u32 << (16 - other)).sum::<u32>();
        self.write(code >> (16 - length), length.into());
    }

    fn path_lengths(&mut self, previous: &[u8], lengths: &[u8]) {
        // The elements of the pretree, each with the value and size of what
        // follows it.
        let mut codes = Vec::new();
        let mut n = 0;

        while n < lengths.len() {
            let length = lengths[n];
            let run = lengths[n..].iter().take_while(|l| **l == length).count();
            let delta = u16::from((17 + previous[n] - length) % 17);

            n += match (length, run) {
                (0, 20..) => {
                    let run = run.min(51);
                    codes.push((18, run as u32 - 20, 5));
                    run
                }
                (0, 4..) => {
                    codes.push((17, run as u32 - 4, 4));
                    run
                }
                (_, 4..) => {
                    let run = run.min(5);
                    codes.push((19, run as u32 - 4, 1));
                    codes.push((delta, 0, 0));
                    run
                }
                _ => {
                    codes.push((delta, 0, 0));
                    1
                }
            };
        }

        let mut elements = codes.iter().map(|code| code.0).collect::<Vec<_>>();
        elements.extend([0, 1]);
        let pretree = path_lengths(20, &elements);

        for &length in &pretree {
            self.write(length.into(), 4);
        }

        for (element, value, bits) in codes {
            self.element(&pretree, element);
            self.write(value, bits);
        }
    }

    fn uncompressed(&mut self, recent: [u32; 3], mut data: &[u8]) {
        self.write(3, 3);
        self.write(data.len() as u32, 24);
        // At least one bit of padding.
        self.write(0, 16 - self.bits);
        self.bytes.extend(recent.map(u32::to_le_bytes).concat());
        let padded = !data.len().is_multiple_of(2);

        while !data.is_empty() {
            self.next_chunk();
            let (part, rest) = data.split_at(data.len().min(CHUNK_SIZE - self.size));
            self.bytes.extend_from_slice(part);
            self.size += part.len();
            data = rest;
        }

        if padded {
            self.bytes.push(0);
        }
    }

    /// Start a new chunk if the current one is full.
    fn next_chunk(&mut self) {
        assert!(self.size <= CHUNK_SIZE, "match crosses the end of a chunk");

        if self.size == CHUNK_SIZE {
            self.finish_chunk();
        }
    }

    fn finish_chunk(&mut self) {
        if self.bits != 0 {
            self.write(0, 16 - self.bits);
        }

        let chunk = std::mem::take(&mut self.bytes);
        self.chunks.push((chunk, std::mem::take(&mut self.size)));
    }
}
