// Modified from lzxd 0.2.7, see `mod.rs`.

use super::DecodeFailed;

/// The size of the window, of those a cabinet can have.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::msi) struct WindowSize {
    size: usize,
    position_slots: usize,
}

impl WindowSize {
    pub(in crate::msi) const fn from_bits(bits: u16) -> Option<Self> {
        let (size, position_slots) = match bits {
            15 => (0x0000_8000, 30),
            16 => (0x0001_0000, 32),
            17 => (0x0002_0000, 34),
            18 => (0x0004_0000, 36),
            19 => (0x0008_0000, 38),
            20 => (0x0010_0000, 42),
            21 => (0x0020_0000, 50),
            _ => return None,
        };

        Some(Self {
            size,
            position_slots,
        })
    }

    /// The elements in the main tree, which are all bytes and the matches.
    pub(super) const fn main_elements(self) -> usize {
        self.position_slots.saturating_mul(8).saturating_add(256)
    }
}

/// The end of what was decompressed, in a buffer which wraps around.
pub(super) struct Window {
    /// The size of this is a power of two.
    buffer: Vec<u8>,
    pos: usize,
    /// How much of the buffer has been written to.
    filled: usize,
}

impl Window {
    pub(super) fn new(size: WindowSize) -> Self {
        Self {
            buffer: vec![0; size.size],
            pos: 0,
            filled: 0,
        }
    }

    /// The position `offset` bytes before the current one.
    fn before(&self, offset: usize) -> usize {
        self.pos.wrapping_sub(offset) & self.buffer.len().saturating_sub(1)
    }

    fn advance(&mut self, len: usize) {
        self.pos = self.pos.wrapping_add(len) & self.buffer.len().saturating_sub(1);
        self.filled = self.filled.saturating_add(len).min(self.buffer.len());
    }

    pub(super) fn push(&mut self, value: u8) {
        if let Some(byte) = self.buffer.get_mut(self.pos) {
            *byte = value;
        }

        self.advance(1);
    }

    pub(super) fn copy_from_self(
        &mut self,
        offset: usize,
        length: usize,
    ) -> Result<(), DecodeFailed> {
        if offset == 0 || offset > self.filled {
            return Err(DecodeFailed::InvalidOffset);
        }

        // The fast path is for when neither the source nor the destination wrap
        // around, and they do not overlap.
        let start = self.before(offset);

        if let Some((before, after)) = self.buffer.split_at_mut_checked(self.pos)
            && let Some(from) = before.get(start..start.saturating_add(length))
            && let Some(to) = after.get_mut(..length)
        {
            copy(to, from);
            self.advance(length);
            return Ok(());
        }

        for _ in 0..length {
            let value = self.buffer.get(self.before(offset)).copied();
            self.push(value.unwrap_or_default());
        }

        Ok(())
    }

    /// Add data which is not larger than the window.
    pub(super) fn extend(&mut self, data: &[u8]) {
        let end = self.buffer.len().saturating_sub(self.pos).min(data.len());
        let (first, second) = data.split_at_checked(end).unwrap_or_default();

        copy(self.buffer.get_mut(self.pos..).unwrap_or_default(), first);
        copy(&mut self.buffer, second);
        self.advance(data.len());
    }

    /// The last bytes, which are not more than the size of the window.
    pub(super) fn last(&self, len: usize) -> Vec<u8> {
        let start = self.before(len);

        if let Some(data) = self.buffer.get(start..self.pos)
            && data.len() == len
        {
            return data.to_vec();
        }

        let end = self.buffer.get(start..).unwrap_or_default();
        let start = self.buffer.get(..self.pos).unwrap_or_default();
        [end, start].concat()
    }
}

/// Copy as much as fits.
fn copy(to: &mut [u8], from: &[u8]) {
    for (to, from) in to.iter_mut().zip(from) {
        *to = *from;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SIZE: usize = 0x8000;

    fn window() -> Window {
        Window::new(WindowSize::from_bits(15).unwrap())
    }

    /// A window of which all has been written to, and the data last added.
    fn filled(pos: usize) -> (Window, Vec<u8>) {
        let data = (0..SIZE + pos).map(|n| (n % 251) as u8);
        let data = data.collect::<Vec<_>>();
        let mut window = window();
        window.extend(&data[..SIZE]);
        window.extend(&data[SIZE..]);
        assert_eq!(window.pos, pos);
        (window, data[pos..].to_vec())
    }

    #[test]
    fn sizes() {
        for bits in 0..=0x1f {
            let size = WindowSize::from_bits(bits);
            assert_eq!(size.is_some(), (15..=21).contains(&bits));

            if let Some(size) = size {
                assert_eq!(size.size, 1 << bits);
                assert_eq!(Window::new(size).buffer.len(), 1 << bits);
            }
        }
    }

    #[test]
    fn offsets() {
        let mut window = window();
        let invalid = Err(DecodeFailed::InvalidOffset);
        assert_eq!(window.copy_from_self(1, 2), invalid);
        window.extend(b"abc");

        for offset in [0, 4, SIZE, SIZE + 3, u32::MAX as usize] {
            assert_eq!(window.copy_from_self(offset, 2), invalid, "{offset}");
        }

        window.copy_from_self(3, 2).unwrap();
        assert_eq!(window.last(5), b"abcab");
        window.copy_from_self(2, 5).unwrap();
        assert_eq!(window.last(10), b"abcabababa");

        let (mut window, _) = filled(1);
        assert_eq!(window.copy_from_self(SIZE + 1, 2), invalid);
        assert_eq!(window.copy_from_self(SIZE, 2), Ok(()));
    }

    #[test]
    fn wraps_around() {
        for pos in [0, 1, 2, 100, SIZE - 257, SIZE - 2, SIZE - 1] {
            for offset in [1, 2, 3, 99, 257, 300, SIZE - 1, SIZE] {
                for length in [2, 3, 256, 257] {
                    let (mut window, mut data) = filled(pos);
                    window.copy_from_self(offset, length).unwrap();
                    for _ in 0..length {
                        data.push(data[data.len() - offset]);
                    }

                    for len in [0, 1, length, 1000, SIZE] {
                        let expected = &data[data.len() - len..];
                        assert!(window.last(len) == expected, "{pos} {offset} {length}");
                    }
                }
            }
        }
    }
}
