// Modified from lzxd 0.2.7, see `mod.rs`.

use std::ops::Range;

use super::DecodeFailed;
use super::bitstream::Bitstream;

/// The path lengths which a [`Tree`] is made from.
///
/// Each is at most 16, and zero for an element which is not in the tree.
pub(super) struct CanonicalTree {
    path_lengths: Vec<u8>,
}

pub(super) struct Tree {
    path_lengths: Vec<u8>,
    largest_length: u32,
    /// The element for every combination of as many bits as the largest length.
    elements: Vec<u16>,
}

impl CanonicalTree {
    pub(super) fn new(count: usize) -> Self {
        Self {
            path_lengths: vec![0; count],
        }
    }

    /// Make the tree, or nothing if it has no elements.
    pub(super) fn create_instance_allow_empty(&self) -> Result<Option<Tree>, DecodeFailed> {
        let largest_length = self.path_lengths.iter().copied().max().unwrap_or_default();

        if largest_length == 0 {
            return Ok(None);
        }

        let size = 1usize.unbounded_shl(u32::from(largest_length));
        let mut elements = Vec::with_capacity(size);

        for length in 1..=largest_length {
            let amount = size.unbounded_shr(u32::from(length));

            for (element, _) in self
                .path_lengths
                .iter()
                .enumerate()
                .filter(|(_, path_length)| **path_length == length)
            {
                let end = elements.len().saturating_add(amount);

                if end > size {
                    return Err(DecodeFailed::InvalidPathLengths);
                }

                elements.resize(end, element as u16);
            }
        }

        // Some bits would have no element.
        if elements.len() != size {
            return Err(DecodeFailed::InvalidPathLengths);
        }

        Ok(Some(Tree {
            path_lengths: self.path_lengths.clone(),
            largest_length: u32::from(largest_length),
            elements,
        }))
    }

    pub(super) fn create_instance(&self) -> Result<Tree, DecodeFailed> {
        self.create_instance_allow_empty()?
            .ok_or(DecodeFailed::EmptyTree)
    }

    /// Read the path lengths in `range`, which are stored relative to the
    /// current ones and compressed with a tree of their own.
    pub(super) fn update_range_with_pretree(
        &mut self,
        bitstream: &mut Bitstream<'_>,
        range: Range<usize>,
    ) -> Result<(), DecodeFailed> {
        let pretree = Tree::read(bitstream, 20, 4)?;
        let mut i = range.start;

        while i < range.end {
            let current = self.path_lengths.get(i).copied().unwrap_or_default();
            let code = pretree.decode_element(bitstream)?;

            let (count, length) = match code {
                // Elements which are not in the tree.
                17 => (bitstream.read_bits(4)?.saturating_add(4), 0),
                18 => (bitstream.read_bits(5)?.saturating_add(20), 0),
                // Elements of the same length.
                19 => {
                    let count = bitstream.read_bits(1)?.saturating_add(4);
                    let code = pretree.decode_element(bitstream)?;
                    (count, apply_delta(current, code)?)
                }
                code => (1, apply_delta(current, code)?),
            };

            let end = i.saturating_add(count as usize);

            self.path_lengths
                .get_mut(i..end)
                .ok_or(DecodeFailed::InvalidPretreeRle)?
                .fill(length);
            i = end;
        }

        Ok(())
    }
}

fn apply_delta(length: u8, code: u16) -> Result<u8, DecodeFailed> {
    let delta = 17u16
        .checked_sub(code)
        .filter(|delta| *delta > 0)
        .ok_or(DecodeFailed::InvalidPretreeElement)?;
    Ok((u16::from(length).saturating_add(delta) % 17) as u8)
}

impl Tree {
    /// Read a tree whose path lengths are stored with `bits` each.
    pub(super) fn read(
        bitstream: &mut Bitstream<'_>,
        count: usize,
        bits: u32,
    ) -> Result<Self, DecodeFailed> {
        let mut tree = CanonicalTree::new(count);

        for length in &mut tree.path_lengths {
            *length = bitstream.read_bits(bits)? as u8;
        }

        tree.create_instance()
    }

    pub(super) fn decode_element(
        &self,
        bitstream: &mut Bitstream<'_>,
    ) -> Result<u16, DecodeFailed> {
        // There may be less bits than this left at the end of a chunk.
        let index = bitstream.peek_bits(self.largest_length);

        let element = *self
            .elements
            .get(index as usize)
            .ok_or(DecodeFailed::InvalidPathLengths)?;
        let length = *self
            .path_lengths
            .get(usize::from(element))
            .ok_or(DecodeFailed::InvalidPathLengths)?;

        bitstream.skip_bits(u32::from(length))?;
        Ok(element)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree(path_lengths: &[u8]) -> Result<Option<Tree>, DecodeFailed> {
        let path_lengths = path_lengths.to_vec();
        CanonicalTree { path_lengths }.create_instance_allow_empty()
    }

    #[test]
    fn decode_simple_table() {
        let tree = tree(&[6, 5, 1, 3, 4, 6, 2, 0]).unwrap().unwrap();
        let runs = [(2, 32), (6, 16), (3, 8), (4, 4), (1, 2), (0, 1), (5, 1)];
        let expected = runs.map(|(value, count)| vec![value; count]).concat();
        assert_eq!(tree.elements, expected);
    }

    #[test]
    fn decode_elements() {
        let tree = tree(&[6, 5, 1, 3, 4, 6, 2, 0]).unwrap().unwrap();
        let mut bitstream = Bitstream::new(&[0x5b, 0xda, 0x3f, 0xf8]);
        bitstream.read_bits(11).unwrap();

        for element in [3, 5, 6, 2] {
            assert_eq!(tree.decode_element(&mut bitstream), Ok(element));
        }
    }

    #[test]
    fn longest_paths() {
        let mut lengths = (1..=16).collect::<Vec<u8>>();
        lengths.push(16);
        let tree = tree(&lengths).unwrap().unwrap();
        assert_eq!(tree.elements.len(), 1 << 16);

        let mut bitstream = Bitstream::new(&[0xff, 0xff, 0xfe, 0xff, 0xff, 0x7f]);
        for element in [16, 15, 0] {
            assert_eq!(tree.decode_element(&mut bitstream), Ok(element));
        }
        // The bits left are not enough for an element.
        let result = tree.decode_element(&mut bitstream);
        assert_eq!(result, Err(DecodeFailed::UnexpectedEof));
    }

    #[test]
    fn bad_path_lengths() {
        assert!(tree(&[0, 0]).unwrap().is_none());

        for lengths in [&[1][..], &[1, 2], &[1, 1, 1], &[1, 2, 2, 16], &[16]] {
            let result = tree(lengths).map(|_| ());
            assert_eq!(result, Err(DecodeFailed::InvalidPathLengths));
        }
    }
}
