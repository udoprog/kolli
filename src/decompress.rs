//! Decompression of package payloads, with a limit on the memory used.

use std::io::{self, BufRead, BufReader, Read};

use flate2::read::MultiGzDecoder;
use liblzma::read::XzDecoder;
use liblzma::stream::{CONCATENATED, Stream};
use ruzstd::decoding::errors::{FrameDecoderError, ReadFrameHeaderError};
use ruzstd::decoding::{BlockDecodingStrategy, FrameDecoder};

use crate::error::{Context, Error, Message};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Compression {
    None,
    Gzip,
    Xz,
    Zstd,
}

/// Decompresses its input.
///
/// Errors of the input are passed on as they are. Others are of the kind
/// `InvalidData` or `UnexpectedEof` and wrap an [`Error`].
pub(crate) struct Decoder<R>
where
    R: Read,
{
    inner: Inner<Input<R>>,
}

enum Inner<R>
where
    R: Read,
{
    None(BufReader<R>),
    Gzip(Box<MultiGzDecoder<R>>),
    Xz(XzDecoder<R>),
    Zstd(Box<ZstdDecoder<R>>),
}

impl<R> Decoder<R>
where
    R: Read,
{
    /// The memory limit is for the whole decoder of xz, and the window of zstd.
    pub(crate) fn new(
        input: R,
        compression: Compression,
        memory_limit: u64,
    ) -> Result<Self, Error> {
        let input = Input {
            input,
            error: None,
            ended: false,
        };

        let inner = match compression {
            Compression::None => Inner::None(BufReader::new(input)),
            Compression::Gzip => Inner::Gzip(Box::new(MultiGzDecoder::new(input))),
            Compression::Xz => {
                let stream = Stream::new_stream_decoder(memory_limit, CONCATENATED)
                    .map_err(io::Error::from)
                    .context(Message::Decompressing)?;
                Inner::Xz(XzDecoder::new_stream(input, stream))
            }
            Compression::Zstd => Inner::Zstd(Box::new(ZstdDecoder::new(input, memory_limit))),
        };

        Ok(Self { inner })
    }

    fn input_mut(&mut self) -> &mut Input<R> {
        match &mut self.inner {
            Inner::None(r) => r.get_mut(),
            Inner::Gzip(r) => r.get_mut(),
            Inner::Xz(r) => r.get_mut(),
            Inner::Zstd(r) => r.input.get_mut(),
        }
    }
}

impl<R> Read for Decoder<R>
where
    R: Read,
{
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let result = match &mut self.inner {
            Inner::None(r) => r.read(buf),
            Inner::Gzip(r) => r.read(buf),
            Inner::Xz(r) => r.read(buf),
            Inner::Zstd(r) => r.read(buf),
        };

        let error = match result {
            Err(error) if error.kind() != io::ErrorKind::Interrupted => error,
            result => return result,
        };

        let input = self.input_mut();

        if let Some(error) = input.error.take() {
            return Err(error);
        }

        let kind = match input.ended {
            true => io::ErrorKind::UnexpectedEof,
            false => io::ErrorKind::InvalidData,
        };

        Err(error)
            .context(Message::Decompressing)
            .map_err(|error| error.into_io(kind))
    }
}

/// The compressed input.
///
/// This keeps its errors, since a decoder may wrap them in its own, and whether
/// the decoder tried to read past the end.
struct Input<R> {
    input: R,
    error: Option<io::Error>,
    ended: bool,
}

impl<R> Read for Input<R>
where
    R: Read,
{
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self.input.read(buf) {
            Ok(n) => {
                self.ended = n == 0 && !buf.is_empty();
                Ok(n)
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => Err(error),
            Err(error) => {
                let kind = error.kind();
                self.error = Some(error);
                Err(kind.into())
            }
        }
    }
}

/// Decodes every frame of the input, where `ruzstd` only decodes one.
struct ZstdDecoder<R> {
    input: BufReader<R>,
    window_limit: u64,
    frame: Option<FrameDecoder>,
    failed: bool,
}

impl<R> ZstdDecoder<R>
where
    R: Read,
{
    fn new(input: R, window_limit: u64) -> Self {
        Self {
            input: BufReader::new(input),
            window_limit,
            frame: None,
            failed: false,
        }
    }

    fn read_frames(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let Some(frame) = &mut self.frame else {
                if self.input.fill_buf()?.is_empty() {
                    return Ok(0);
                }

                self.frame = self.next_frame()?;
                continue;
            };

            if frame.can_collect() > 0 {
                return frame.read(buf);
            }

            if !frame.is_finished() {
                frame
                    .decode_blocks(&mut self.input, BlockDecodingStrategy::UptoBlocks(1))
                    .map_err(invalid_data)?;
                continue;
            }

            let expected = frame.get_checksum_from_data();

            if expected.is_some() && expected != frame.get_calculated_checksum() {
                return Err(invalid_data(Error::from(Message::ChecksumMismatch)));
            }

            self.frame = None;
        }
    }

    /// Start on the next frame, or give `None` if it was a skippable one.
    fn next_frame(&mut self) -> io::Result<Option<FrameDecoder>> {
        // A reused decoder allocates the whole window up front, while a new one
        // grows it as data is decoded.
        let mut frame = FrameDecoder::new();
        frame.set_max_window_size(self.window_limit);

        match frame.init(&mut self.input) {
            Ok(()) => Ok(Some(frame)),
            Err(FrameDecoderError::ReadFrameHeaderError(ReadFrameHeaderError::SkipFrame {
                length,
                ..
            })) => {
                skip(&mut self.input, u64::from(length))?;
                Ok(None)
            }
            Err(error) => Err(invalid_data(error)),
        }
    }
}

impl<R> Read for ZstdDecoder<R>
where
    R: Read,
{
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }

        // The state of the frame decoder is unspecified after an error.
        if self.failed {
            return Err(io::ErrorKind::InvalidData.into());
        }

        let result = self.read_frames(buf);
        self.failed = result.is_err();
        result
    }
}

fn invalid_data(error: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}

/// Read and discard exactly `len` bytes.
pub(crate) fn skip(input: impl Read, len: u64) -> io::Result<()> {
    if io::copy(&mut input.take(len), &mut io::sink())? < len {
        return Err(truncated());
    }

    Ok(())
}

/// The error for input which ends too early.
pub(crate) fn truncated() -> io::Error {
    Error::from(Message::Truncated).into_io(io::ErrorKind::UnexpectedEof)
}

#[cfg(test)]
pub(crate) mod tests {
    use std::io::{Read, Write};

    use liblzma::stream::{Check, Filters, LzmaOptions, PRESET_EXTREME, Stream};
    use ruzstd::encoding::{CompressionLevel, compress_to_vec};

    use super::{Compression, Decoder};
    use crate::reader::DEFAULT_MEMORY_LIMIT;

    /// Enough for [`large_xz`] and [`large_zstd`], which need more than the
    /// default.
    pub(crate) const LARGE_MEMORY_LIMIT: u64 = 257 << 20;

    /// Compress with a dictionary of 256 MiB.
    pub(crate) fn large_xz(data: &[u8]) -> Vec<u8> {
        let mut options = LzmaOptions::new_preset(0).unwrap();
        options.dict_size(256 << 20);
        let mut filters = Filters::new();
        filters.lzma2(&options);
        let stream = Stream::new_stream_encoder(&filters, Check::Crc64).unwrap();
        let mut e = liblzma::write::XzEncoder::new_stream(Vec::new(), stream);
        e.write_all(data).unwrap();
        e.finish().unwrap()
    }

    /// Store in a frame with a window of 256 MiB.
    pub(crate) fn large_zstd(data: &[u8]) -> Vec<u8> {
        zstd_frame(18 << 3, data)
    }

    /// A window descriptor followed by a last, raw block.
    fn zstd_frame(window: u8, data: &[u8]) -> Vec<u8> {
        assert!(data.len() <= 128 * 1024);
        let mut out = vec![0x28, 0xb5, 0x2f, 0xfd, 0, window];
        out.extend_from_slice(&((data.len() as u32) << 3 | 1).to_le_bytes()[..3]);
        out.extend_from_slice(data);
        out
    }

    fn decode(input: &[u8], compression: Compression) -> std::io::Result<Vec<u8>> {
        decode_with(input, compression, DEFAULT_MEMORY_LIMIT)
    }

    fn decode_with(
        input: &[u8],
        compression: Compression,
        memory_limit: u64,
    ) -> std::io::Result<Vec<u8>> {
        let mut out = Vec::new();
        Decoder::new(input, compression, memory_limit)
            .unwrap()
            .read_to_end(&mut out)?;
        Ok(out)
    }

    fn gzip(data: &[u8]) -> Vec<u8> {
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        e.write_all(data).unwrap();
        e.finish().unwrap()
    }

    fn xz(data: &[u8], preset: u32) -> Vec<u8> {
        let stream = Stream::new_easy_encoder(preset, Check::Crc64).unwrap();
        let mut e = liblzma::write::XzEncoder::new_stream(Vec::new(), stream);
        e.write_all(data).unwrap();
        e.finish().unwrap()
    }

    fn zstd(data: &[u8]) -> Vec<u8> {
        compress_to_vec(data, CompressionLevel::Fastest)
    }

    #[test]
    fn reads_concatenated_streams() {
        let skippable = [0x50, 0x2a, 0x4d, 0x18, 3, 0, 0, 0, 1, 2, 3];

        let cases = [
            (
                Compression::Gzip,
                [gzip(b"one "), gzip(b""), gzip(b"two")].concat(),
            ),
            (
                Compression::Xz,
                [xz(b"one ", 6), xz(b"", 6), xz(b"two", 9 | PRESET_EXTREME)].concat(),
            ),
            (
                Compression::Zstd,
                [
                    skippable.to_vec(),
                    zstd(b"one "),
                    skippable.to_vec(),
                    zstd(b""),
                    zstd(b"two"),
                ]
                .concat(),
            ),
            (Compression::None, b"one two".to_vec()),
        ];

        for (compression, input) in cases {
            let out = decode(&input, compression).unwrap();
            assert_eq!(out, b"one two", "{compression:?}");
        }
    }

    #[test]
    fn xz_memory_is_limited() {
        let input = large_xz(b"data");
        assert!(decode(&input, Compression::Xz).is_err());

        let out = decode_with(&input, Compression::Xz, LARGE_MEMORY_LIMIT).unwrap();
        assert_eq!(out, b"data");

        let input = xz(b"data", 6);
        assert!(decode_with(&input, Compression::Xz, 1 << 20).is_err());
        assert!(decode_with(&input, Compression::Xz, 0).is_err());
    }

    #[test]
    fn zstd_window_is_limited() {
        let at_default = zstd_frame(17 << 3, b"x");
        assert_eq!(decode(&at_default, Compression::Zstd).unwrap(), b"x");
        assert!(decode_with(&at_default, Compression::Zstd, (128 << 20) - 1).is_err());

        let input = large_zstd(b"data");
        assert!(decode(&input, Compression::Zstd).is_err());

        let out = decode_with(&input, Compression::Zstd, LARGE_MEMORY_LIMIT).unwrap();
        assert_eq!(out, b"data");
    }

    #[test]
    fn rejects_zstd_checksum_mismatch() {
        let mut input = zstd(b"some data");
        assert!(decode(&input, Compression::Zstd).is_ok());
        *input.last_mut().unwrap() ^= 1;
        assert!(decode(&input, Compression::Zstd).is_err());
    }
}
