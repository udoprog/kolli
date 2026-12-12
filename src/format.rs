use std::io::{Read, Seek, SeekFrom};

use crate::error::{Context, Error, Message};

/// The class of the root storage which tells a Windows Installer package from
/// other compound files, `000C1084-0000-0000-C000-000000000046`.
const MSI_CLSID: [u8; 16] = [
    0x84, 0x10, 0x0c, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
];

/// The format of a package.
///
/// Every format is here, whichever features are enabled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Format {
    /// A Debian package.
    Deb,
    /// A Windows Installer package.
    Msi,
    /// A Windows MSIX package.
    Msix,
    /// An RPM package.
    Rpm,
}

impl Format {
    /// Detect the format of a package from its contents.
    ///
    /// The input is read from its start, and is left there. It's an error if
    /// the format is not known.
    ///
    /// This only looks for what identifies a format, so the package may still
    /// turn out to be malformed. Other `ar` archives than Debian packages and
    /// other compound files than Windows Installer packages are told apart, but
    /// any zip archive is taken for an MSIX package. Whether it has a manifest
    /// is checked once it's opened.
    ///
    /// That includes MSIX bundles, which hold several packages and can't be
    /// opened as one. With the `msix` feature, `msix::is_bundle` tells whether
    /// an input is a bundle.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::io::Cursor;
    ///
    /// use kolli::Format;
    ///
    /// let mut input = Cursor::new(b"!<arch>\ndebian-binary   ");
    /// assert_eq!(Format::detect(&mut input)?, Format::Deb);
    /// # Ok::<_, kolli::Error>(())
    /// ```
    pub fn detect<R>(input: &mut R) -> Result<Self, Error>
    where
        R: Read + Seek,
    {
        let start = read_at(input, 0, 512)?;

        let format = if start.starts_with(b"\xed\xab\xee\xdb") {
            Some(Self::Rpm)
        } else if start.starts_with(b"PK\x03\x04") {
            Some(Self::Msix)
        } else if let Some(member) = start.strip_prefix(b"!<arch>\n") {
            is_debian_binary(member).then_some(Self::Deb)
        } else if start.starts_with(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1") {
            is_msi(input, &start)?.then_some(Self::Msi)
        } else {
            None
        };

        input
            .seek(SeekFrom::Start(0))
            .context(Message::ReadingPackage)?;

        format.context(Message::UnknownFormat)
    }
}

/// Read up to `len` bytes, or fewer if the input ends.
fn read_at<R>(input: &mut R, offset: u64, len: u64) -> Result<Vec<u8>, Error>
where
    R: Read + Seek,
{
    let mut out = Vec::new();
    input
        .seek(SeekFrom::Start(offset))
        .context(Message::ReadingPackage)?;
    input
        .take(len)
        .read_to_end(&mut out)
        .context(Message::ReadingPackage)?;
    Ok(out)
}

fn is_debian_binary(member: &[u8]) -> bool {
    let name = member.get(..16).unwrap_or_default().trim_ascii_end();
    name.strip_suffix(b"/").unwrap_or(name) == b"debian-binary"
}

/// Check the class of the root storage, which is the first entry of the
/// directory.
fn is_msi<R>(input: &mut R, header: &[u8]) -> Result<bool, Error>
where
    R: Read + Seek,
{
    let sector_size = match header.get(30..32) {
        Some([9, 0]) => 512,
        Some([12, 0]) => 4096,
        _ => return Ok(false),
    };

    let Some(sector) = header.get(48..).and_then(|bytes| bytes.first_chunk()) else {
        return Ok(false);
    };

    // The header takes up the first sector.
    let offset = u64::from(u32::from_le_bytes(*sector))
        .saturating_add(1)
        .saturating_mul(sector_size);

    let root = read_at(input, offset, 128)?;
    Ok(root.get(80..96) == Some(&MSI_CLSID[..]))
}

#[cfg(test)]
mod tests {
    use std::io::{Cursor, Seek};

    use super::Format;
    use crate::error::{Error, Message};

    const MSI: &[u8] = include_bytes!("../tests/data/msi/native.msi");
    const MSIX: &[u8] = include_bytes!("../tests/data/msix/language-en.appx");

    fn detect(data: &[u8]) -> Result<Format, Error> {
        let mut input = Cursor::new(data);
        input.set_position(3);
        let result = Format::detect(&mut input);
        assert_eq!(input.stream_position().unwrap(), 0);
        result
    }

    #[track_caller]
    fn unknown(data: &[u8]) {
        let error = detect(data).unwrap_err();
        assert!(matches!(error.message(), Message::UnknownFormat));
    }

    /// Where the class of the root storage is.
    fn clsid(msi: &[u8]) -> usize {
        let sector = u32::from_le_bytes(msi[48..52].try_into().unwrap());
        (sector as usize + 1) * 512 + 80
    }

    #[test]
    fn detects_every_format() {
        for (data, format) in [
            (&b"!<arch>\ndebian-binary   1342943816  "[..], Format::Deb),
            (b"!<arch>\ndebian-binary/  1342943816  ", Format::Deb),
            (MSI, Format::Msi),
            (MSIX, Format::Msix),
            (b"\xed\xab\xee\xdb\x03\x00", Format::Rpm),
        ] {
            assert_eq!(detect(data).unwrap(), format);
        }
    }

    #[test]
    fn unknown_input() {
        unknown(b"");
        unknown(b"P");
        unknown(b"\xed\xab\xee");
        unknown(b"!<arch>\n");
        unknown(b"!<arch>\ndebian-bin");
        unknown(b"#!/bin/sh\necho debian-binary\n");
        unknown(&[0; 4096]);
    }

    #[test]
    fn other_ar_archives_are_unknown() {
        unknown(b"!<arch>\nlib.o/          0           0     0     644     0         `\n");
        unknown(b"!<arch>\ndebian-binary2  0           0     0     644     0         `\n");
    }

    #[test]
    fn other_compound_files_are_unknown() {
        let at = clsid(MSI);

        // A Word document, and one without a class.
        for class in [
            *b"\x06\x09\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46",
            [0; 16],
        ] {
            let mut data = MSI.to_vec();
            data[at..at + 16].copy_from_slice(&class);
            unknown(&data);
        }
    }

    #[test]
    fn malformed_compound_files_are_unknown() {
        for len in [8, 31, 50, 512, clsid(MSI) + 15] {
            unknown(&MSI[..len]);
        }

        let mut data = MSI.to_vec();
        data[48..52].fill(0xff);
        unknown(&data);

        let mut data = MSI.to_vec();
        data[30] = 63;
        unknown(&data);
    }
}
