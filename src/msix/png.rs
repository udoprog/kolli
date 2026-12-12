//! Minimal PNG encoder and IEEE CRC-32 helper for default MSIX visual assets.

use std::io::{self, Write};

use flate2::Compression;
use flate2::write::ZlibEncoder;

/// Compute standard IEEE 802.3 CRC-32 (used by both ZIP and PNG).
pub(crate) fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// Generate a valid solid-color RGBA PNG of `(width, height)` pixels.
pub(crate) fn solid_rgba(width: u32, height: u32, rgba: [u8; 4]) -> io::Result<Vec<u8>> {
    let mut row = vec![0]; // filter type = None
    for _ in 0..width {
        row.extend_from_slice(&rgba);
    }

    let mut raw = Vec::new();
    for _ in 0..height {
        raw.extend_from_slice(&row);
    }

    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(&raw)?;
    let compressed = encoder.finish()?;

    let mut out = Vec::new();
    out.extend_from_slice(&[137, 80, 78, 71, 13, 10, 26, 10]); // PNG signature

    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.push(8); // bit depth
    ihdr.push(6); // color type = RGBA
    ihdr.push(0); // compression
    ihdr.push(0); // filter
    ihdr.push(0); // interlace
    write_chunk(&mut out, b"IHDR", &ihdr)?;
    write_chunk(&mut out, b"IDAT", &compressed)?;
    write_chunk(&mut out, b"IEND", &[])?;
    Ok(out)
}

fn write_chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) -> io::Result<()> {
    let len = u32::try_from(data.len()).map_err(io::Error::other)?;
    let mut body = kind.to_vec();
    body.extend_from_slice(data);

    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&body);
    out.extend_from_slice(&crc32(&body).to_be_bytes());
    Ok(())
}
