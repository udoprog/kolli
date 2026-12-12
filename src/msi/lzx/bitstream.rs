// Modified from lzxd 0.2.7, see `mod.rs`.

use super::DecodeFailed;

/// Reads bits from little-endian words of 16 bits, the highest bit first.
pub(super) struct Bitstream<'a> {
    buffer: &'a [u8],
    /// What is left of the last word read, in the highest bits.
    n: u16,
    /// How many bits are left in `n`, which is less than 16.
    remaining: u32,
}

impl<'a> Bitstream<'a> {
    pub(super) fn new(buffer: &'a [u8]) -> Self {
        Self {
            buffer,
            n: 0,
            remaining: 0,
        }
    }

    /// The next bits, which are zero after the end. At most 16 of them.
    pub(super) fn peek_bits(&self, bits: u32) -> u32 {
        let next = self
            .buffer
            .first_chunk()
            .map_or(0, |word| u16::from_le_bytes(*word));
        let n = u32::from(self.n).unbounded_shl(16)
            | u32::from(next).unbounded_shl(16u32.saturating_sub(self.remaining));
        n.unbounded_shr(32u32.saturating_sub(bits))
    }

    /// Skip at most 16 bits.
    pub(super) fn skip_bits(&mut self, bits: u32) -> Result<(), DecodeFailed> {
        if let Some(remaining) = self.remaining.checked_sub(bits) {
            self.n = self.n.unbounded_shl(bits);
            self.remaining = remaining;
            return Ok(());
        }

        let (word, buffer) = self
            .buffer
            .split_first_chunk()
            .ok_or(DecodeFailed::UnexpectedEof)?;
        let bits = bits.saturating_sub(self.remaining);
        self.n = u16::from_le_bytes(*word).unbounded_shl(bits);
        self.remaining = 16u32.saturating_sub(bits);
        self.buffer = buffer;
        Ok(())
    }

    /// Read at most 32 bits.
    pub(super) fn read_bits(&mut self, bits: u32) -> Result<u32, DecodeFailed> {
        let high_bits = bits.saturating_sub(16);
        let low_bits = bits.min(16);

        let high = self.peek_bits(high_bits);
        self.skip_bits(high_bits)?;
        let low = self.peek_bits(low_bits);
        self.skip_bits(low_bits)?;
        Ok(high.unbounded_shl(16) | low)
    }

    pub(super) fn read_u32_le(&mut self) -> Result<u32, DecodeFailed> {
        let low = self.read_bits(16)?;
        let high = self.read_bits(16)?;
        Ok(high.unbounded_shl(16) | low)
    }

    /// Skip to the next word, which is a whole one if already at the start of
    /// it.
    pub(super) fn align(&mut self) -> Result<(), DecodeFailed> {
        if self.remaining == 0 {
            self.skip_bits(16)?;
        }

        self.n = 0;
        self.remaining = 0;
        Ok(())
    }

    /// Read bytes as they are, which has to be from the start of a word.
    pub(super) fn read_raw(&mut self, len: usize) -> Option<&'a [u8]> {
        let (data, buffer) = self.buffer.split_at_checked(len)?;
        self.buffer = buffer;
        Some(data)
    }

    /// Skip a byte, and whether there was one.
    pub(super) fn skip_byte(&mut self) -> bool {
        self.read_raw(1).is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_sequential() {
        // 0 to 10 in as few bits as each needs: 0, 1, 10, 11, 100 and so on.
        let ns = [0b0110_1110_0101_1101u16, 0b1110_0010_0110_1000];
        let bytes = ns.map(u16::to_le_bytes).concat();
        let mut bitstream = Bitstream::new(&bytes);

        for (value, bits) in [1, 1, 2, 2, 3, 3, 3, 3, 4, 4, 4].into_iter().enumerate() {
            assert_eq!(bitstream.read_bits(bits), Ok(value as u32));
        }

        assert_eq!(bitstream.read_bits(2), Ok(0));
        assert_eq!(bitstream.read_bits(0), Ok(0));
        assert_eq!(bitstream.read_bits(1), Err(DecodeFailed::UnexpectedEof));
    }

    #[test]
    fn read_any_size() {
        let value = 0x1234_5678_9abc_def0u64;
        let words = [value >> 48, value >> 32, value >> 16, value];
        let bytes = words.map(|word| (word as u16).to_le_bytes()).concat();

        for offset in 0..=32 {
            for bits in 0..=32 {
                let mut bitstream = Bitstream::new(&bytes);
                bitstream.read_bits(offset).unwrap();
                let expected = (value << offset).unbounded_shr(64 - bits) as u32;

                if bits <= 16 {
                    assert_eq!(bitstream.peek_bits(bits), expected);
                }
                assert_eq!(bitstream.read_bits(bits), Ok(expected), "{offset} {bits}");
            }
        }
    }

    #[test]
    fn read_32le() {
        let mut bitstream = Bitstream::new(&[0x56, 0x78, 0x12, 0x34]);
        assert_eq!(bitstream.read_u32_le(), Ok(0x3412_7856));
    }

    #[test]
    fn align() {
        let bytes = [0x00, 0x20, 0xff, 0xff, 0x00, 0x60, b'a', b'b', b'c'];
        let mut bitstream = Bitstream::new(&bytes);

        assert_eq!(bitstream.read_bits(3), Ok(1));
        bitstream.align().unwrap();
        // This skips a whole word.
        bitstream.align().unwrap();
        assert_eq!(bitstream.read_bits(3), Ok(3));
        bitstream.align().unwrap();
        assert_eq!(bitstream.read_raw(4), None);
        assert_eq!(bitstream.read_raw(2), Some(&b"ab"[..]));
        // There is only half a word left.
        assert_eq!(bitstream.peek_bits(16), 0);
        assert_eq!(bitstream.align(), Err(DecodeFailed::UnexpectedEof));
        assert!(bitstream.skip_byte());
        assert!(!bitstream.skip_byte());
    }
}
