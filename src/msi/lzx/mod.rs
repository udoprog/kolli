//! A decoder of LZX as used in cabinets.
//!
//! This is a modified copy of the decoder in [`lzxd`] 0.2.7, Copyright (c) 2020
//! Lonami, which is licensed under either of the Apache License, Version 2.0 or
//! the MIT license, see `LICENSE-APACHE` and `LICENSE-MIT` in this directory.
//!
//! It has been changed to:
//!
//! * Give an error for any corrupt data, where it could panic or refer to data
//!   before the start of the stream.
//! * Translate a call to the start of the stream, for which the stored address
//!   is zero.
//! * Skip the padding of an uncompressed block which is at the end of a chunk.
//! * Only support what is used by cabinets.
//!
//! [`lzxd`]: https://crates.io/crates/lzxd

mod bitstream;
mod block;
#[cfg(test)]
pub(super) mod encode;
#[cfg(test)]
mod tests;
mod tree;
mod window;

use self::bitstream::Bitstream;
use self::block::{Block, Decoded, Kind};
use self::tree::CanonicalTree;
use self::window::Window;
pub(super) use self::window::WindowSize;

/// Calls are not translated from here on.
const TRANSLATION_END: u64 = 1 << 30;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DecodeFailed {
    OverreadBlock,
    OverreadChunk,
    UnexpectedEof,
    InvalidBlock,
    InvalidBlockSize,
    InvalidPretreeElement,
    InvalidPretreeRle,
    InvalidPathLengths,
    InvalidOffset,
    EmptyTree,
    /// The data before this failed to decode.
    Failed,
}

impl DecodeFailed {
    pub(super) const fn reason(self) -> &'static str {
        match self {
            Self::OverreadBlock => "LZX match ends after its block",
            Self::OverreadChunk => "LZX match ends after its cabinet data block",
            Self::UnexpectedEof => "LZX data ends early",
            Self::InvalidBlock => "unknown type of an LZX block",
            Self::InvalidBlockSize => "empty LZX block",
            Self::InvalidPretreeElement | Self::InvalidPretreeRle | Self::InvalidPathLengths => {
                "bad LZX tree"
            }
            Self::InvalidOffset => "LZX match refers to data before the start",
            Self::EmptyTree => "empty LZX tree",
            Self::Failed => "bad LZX data",
        }
    }
}

struct DecoderState {
    window_size: WindowSize,
    /// The path lengths of the last trees, which those of the next ones are
    /// relative to.
    main_tree: CanonicalTree,
    length_tree: CanonicalTree,
    /// The three most recent match offsets.
    r: [u32; 3],
}

/// Decompresses the chunks of a stream in order.
pub(super) struct Lzx {
    window: Window,
    state: DecoderState,
    /// The offset in the decompressed data of the next chunk.
    chunk_offset: u64,
    /// The first chunk has additional data.
    first_chunk_read: bool,
    current_block: Option<Block>,
    /// Whether the byte which pads an uncompressed block is yet to be skipped.
    padding: bool,
    /// The size given for the translation of calls, when that is enabled.
    translation_size: Option<i32>,
    failed: bool,
}

impl Lzx {
    pub(super) fn new(window_size: WindowSize) -> Self {
        Self {
            window: Window::new(window_size),
            state: DecoderState {
                window_size,
                main_tree: CanonicalTree::new(window_size.main_elements()),
                length_tree: CanonicalTree::new(block::LENGTH_ELEMENTS),
                r: [1, 1, 1],
            },
            chunk_offset: 0,
            first_chunk_read: false,
            current_block: None,
            padding: false,
            translation_size: None,
            failed: false,
        }
    }

    /// Decompress the next chunk, which has `size` bytes once decompressed.
    ///
    /// Nothing more can be decompressed after a failure.
    pub(super) fn decompress_next(
        &mut self,
        chunk: &[u8],
        size: usize,
    ) -> Result<Vec<u8>, DecodeFailed> {
        if std::mem::replace(&mut self.failed, true) {
            return Err(DecodeFailed::Failed);
        }

        let out = self.decompress(chunk, size)?;
        self.failed = false;
        Ok(out)
    }

    fn decompress(&mut self, chunk: &[u8], size: usize) -> Result<Vec<u8>, DecodeFailed> {
        // Every chunk starts at a new word.
        let mut bitstream = Bitstream::new(chunk);

        if !self.first_chunk_read {
            self.first_chunk_read = true;

            if bitstream.read_bits(1)? != 0 {
                self.translation_size = Some(bitstream.read_bits(32)?.cast_signed());
            }
        }

        let mut remaining = size;

        while remaining > 0 {
            if self.padding {
                bitstream.skip_byte();
                self.padding = false;
            }

            let block = match &mut self.current_block {
                Some(block) => block,
                empty => empty.insert(Block::read(&mut bitstream, &mut self.state)?),
            };

            let advance = match block.decode_element(&mut bitstream, &mut self.state.r)? {
                Decoded::Single(value) => {
                    self.window.push(value);
                    1
                }
                Decoded::Match { offset, length } => {
                    self.window.copy_from_self(offset, length)?;
                    length
                }
                Decoded::Read(length) => {
                    let data = bitstream
                        .read_raw(length.min(remaining))
                        .ok_or(DecodeFailed::UnexpectedEof)?;
                    self.window.extend(data);
                    data.len()
                }
            };

            remaining = remaining
                .checked_sub(advance)
                .ok_or(DecodeFailed::OverreadChunk)?;
            block.remaining = block
                .remaining
                .checked_sub(advance)
                .ok_or(DecodeFailed::OverreadBlock)?;

            if block.remaining == 0 {
                // The padding may also be at the start of the next chunk.
                self.padding = matches!(block.kind, Kind::Uncompressed { padded: true })
                    && !bitstream.skip_byte();
                self.current_block = None;
            }
        }

        let mut out = self.window.last(size);

        if let Some(translation_size) = self.translation_size
            && self.chunk_offset < TRANSLATION_END
        {
            translate_calls(&mut out, self.chunk_offset as i32, translation_size);
        }

        self.chunk_offset = self.chunk_offset.saturating_add(size as u64);
        Ok(out)
    }
}

/// Calls in x86 code, which start with `0xE8`, are stored with the absolute
/// address they go to. Make those relative again.
fn translate_calls(data: &mut [u8], chunk_offset: i32, translation_size: i32) {
    // Calls this close to the end of a chunk are not translated.
    let end = data.len().saturating_sub(10);
    let mut position = 0usize;

    while let Some(found) = data
        .get(position..end)
        .and_then(|data| data.iter().position(|&byte| byte == 0xE8))
    {
        let call = position.saturating_add(found);
        let address = call.saturating_add(1);

        if let Some(bytes) = data
            .get_mut(address..)
            .and_then(|data| data.first_chunk_mut::<4>())
        {
            let current = chunk_offset.wrapping_add(call as i32);
            let absolute = i32::from_le_bytes(*bytes);

            if absolute >= current.wrapping_neg() && absolute < translation_size {
                let relative = if absolute >= 0 {
                    absolute.wrapping_sub(current)
                } else {
                    absolute.wrapping_add(translation_size)
                };

                *bytes = relative.to_le_bytes();
            }
        }

        position = address.saturating_add(4);
    }
}
