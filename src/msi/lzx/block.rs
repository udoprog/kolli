// Modified from lzxd 0.2.7, see `mod.rs`.

use super::bitstream::Bitstream;
use super::tree::Tree;
use super::{DecodeFailed, DecoderState};

/// The elements in the tree of match lengths.
pub(super) const LENGTH_ELEMENTS: usize = 249;

/// How many bits follow each position slot.
const FOOTER_BITS: [u32; 50] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13, 14, 14, 15, 15, 16, 16, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17,
];

/// What those bits are added to.
const BASE_POSITION: [u32; 50] = [
    0, 1, 2, 3, 4, 6, 8, 12, 16, 24, 32, 48, 64, 96, 128, 192, 256, 384, 512, 768, 1024, 1536,
    2048, 3072, 4096, 6144, 8192, 12288, 16384, 24576, 32768, 49152, 65536, 98304, 131072, 196608,
    262144, 393216, 524288, 655360, 786432, 917504, 1048576, 1179648, 1310720, 1441792, 1572864,
    1703936, 1835008, 1966080,
];

pub(super) enum Decoded {
    Single(u8),
    Match {
        offset: usize,
        length: usize,
    },
    /// Up to this many bytes which are stored as they are.
    Read(usize),
}

pub(super) enum Kind {
    Verbatim {
        main_tree: Tree,
        length_tree: Option<Tree>,
    },
    AlignedOffset {
        aligned_offset_tree: Tree,
        main_tree: Tree,
        length_tree: Option<Tree>,
    },
    Uncompressed {
        /// Whether a byte follows, so that the next block starts at a word.
        padded: bool,
    },
}

/// The block being decoded, which may continue in the next chunk.
pub(super) struct Block {
    /// How much is left of the decompressed data.
    pub(super) remaining: usize,
    pub(super) kind: Kind,
}

impl Block {
    pub(super) fn read(
        bitstream: &mut Bitstream<'_>,
        state: &mut DecoderState,
    ) -> Result<Self, DecodeFailed> {
        let kind = bitstream.read_bits(3)?;
        let size = bitstream.read_bits(24)?;

        if size == 0 {
            return Err(DecodeFailed::InvalidBlockSize);
        }

        let kind = match kind {
            1 => {
                let (main_tree, length_tree) = read_main_and_length_trees(bitstream, state)?;

                Kind::Verbatim {
                    main_tree,
                    length_tree,
                }
            }
            2 => {
                let aligned_offset_tree = Tree::read(bitstream, 8, 3)?;
                let (main_tree, length_tree) = read_main_and_length_trees(bitstream, state)?;

                Kind::AlignedOffset {
                    aligned_offset_tree,
                    main_tree,
                    length_tree,
                }
            }
            3 => {
                bitstream.align()?;

                for r in &mut state.r {
                    *r = bitstream.read_u32_le()?;
                }

                Kind::Uncompressed {
                    padded: size % 2 != 0,
                }
            }
            _ => return Err(DecodeFailed::InvalidBlock),
        };

        Ok(Block {
            remaining: size as usize,
            kind,
        })
    }

    pub(super) fn decode_element(
        &self,
        bitstream: &mut Bitstream<'_>,
        r: &mut [u32; 3],
    ) -> Result<Decoded, DecodeFailed> {
        match &self.kind {
            Kind::Verbatim {
                main_tree,
                length_tree,
            } => decode_element(bitstream, r, None, main_tree, length_tree.as_ref()),
            Kind::AlignedOffset {
                aligned_offset_tree,
                main_tree,
                length_tree,
            } => decode_element(
                bitstream,
                r,
                Some(aligned_offset_tree),
                main_tree,
                length_tree.as_ref(),
            ),
            Kind::Uncompressed { .. } => Ok(Decoded::Read(self.remaining)),
        }
    }
}

fn read_main_and_length_trees(
    bitstream: &mut Bitstream<'_>,
    state: &mut DecoderState,
) -> Result<(Tree, Option<Tree>), DecodeFailed> {
    let main_elements = state.window_size.main_elements();

    // Bytes and matches each have a pretree of their own.
    for range in [0..256, 256..main_elements] {
        state
            .main_tree
            .update_range_with_pretree(bitstream, range)?;
    }

    state
        .length_tree
        .update_range_with_pretree(bitstream, 0..LENGTH_ELEMENTS)?;

    Ok((
        state.main_tree.create_instance()?,
        state.length_tree.create_instance_allow_empty()?,
    ))
}

fn decode_element(
    bitstream: &mut Bitstream<'_>,
    r: &mut [u32; 3],
    aligned_offset_tree: Option<&Tree>,
    main_tree: &Tree,
    length_tree: Option<&Tree>,
) -> Result<Decoded, DecodeFailed> {
    let main_element = main_tree.decode_element(bitstream)?;

    let Some(main_element) = main_element.checked_sub(256) else {
        return Ok(Decoded::Single(main_element as u8));
    };

    let mut length = usize::from(main_element % 8).saturating_add(2);

    if main_element % 8 == 7 {
        let footer = length_tree
            .ok_or(DecodeFailed::EmptyTree)?
            .decode_element(bitstream)?;
        length = length.saturating_add(usize::from(footer));
    }

    let [r0, r1, r2] = *r;

    // The first three are the most recent offsets, of which the one used is
    // swapped with the first.
    let offset = match main_element / 8 {
        0 => r0,
        1 => {
            *r = [r1, r0, r2];
            r1
        }
        2 => {
            *r = [r2, r1, r0];
            r2
        }
        position_slot => {
            let slot = usize::from(position_slot);
            let (Some(&base), Some(&bits)) = (BASE_POSITION.get(slot), FOOTER_BITS.get(slot))
            else {
                return Err(DecodeFailed::InvalidOffset);
            };

            let footer = match aligned_offset_tree {
                Some(tree) if bits >= 3 => {
                    let verbatim = bitstream.read_bits(bits.saturating_sub(3))?;
                    let aligned = tree.decode_element(bitstream)?;
                    verbatim.unbounded_shl(3) | u32::from(aligned)
                }
                _ => bitstream.read_bits(bits)?,
            };

            let offset = base.saturating_add(footer).saturating_sub(2);
            *r = [offset, r0, r1];
            offset
        }
    };

    Ok(Decoded::Match {
        offset: offset as usize,
        length,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn position_slots() {
        let mut base = 0;

        for (slot, (bits, position)) in FOOTER_BITS.into_iter().zip(BASE_POSITION).enumerate() {
            let expected = match slot as u32 {
                0..4 => 0,
                slot => ((slot - 2) / 2).min(17),
            };
            assert_eq!((bits, position), (expected, base));
            base += 1 << bits;
        }

        assert_eq!(base, 1 << 21);
    }
}
