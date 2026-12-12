use super::encode::{Block, Token, encode, literals};
use super::{DecodeFailed, Lzx, WindowSize};

fn window(bits: u16) -> WindowSize {
    WindowSize::from_bits(bits).unwrap()
}

fn decode(window: WindowSize, chunks: &[(Vec<u8>, usize)]) -> Result<Vec<u8>, DecodeFailed> {
    let mut lzx = Lzx::new(window);
    let mut out = Vec::new();

    for (chunk, size) in chunks {
        let data = lzx.decompress_next(chunk, *size)?;
        assert_eq!(data.len(), *size);
        out.extend(data);
    }

    Ok(out)
}

fn noise(len: usize) -> Vec<u8> {
    let mut state = 1u32;
    let bytes = (0..len).map(|_| {
        state = state.wrapping_mul(1_103_515_245).wrapping_add(12345);
        (state >> 16) as u8
    });
    bytes.collect()
}

/// What the blocks stand for.
fn contents(blocks: &[Block<'_>]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut recent = [1, 1, 1];

    for block in blocks {
        let tokens = match block {
            Block::Verbatim(tokens) | Block::Aligned(tokens) => *tokens,
            Block::Uncompressed(offsets, data) => {
                recent = *offsets;
                out.extend_from_slice(data);
                continue;
            }
        };

        for &token in tokens {
            let len = match token {
                Token::Literal(byte) => {
                    out.push(byte);
                    continue;
                }
                Token::Match(offset, len) => {
                    recent = [offset, recent[0], recent[1]];
                    len
                }
                Token::Recent(index, len) => {
                    recent.swap(0, index.into());
                    len
                }
            };

            for _ in 0..len {
                out.push(out[out.len() - recent[0] as usize]);
            }
        }
    }

    out
}

#[test]
fn blocks() {
    let noise = noise(70_001);
    let mut tokens = literals(b"some text, ");
    tokens.extend([
        Token::Match(11, 9),
        Token::Match(1, 2),
        Token::Match(2, 3),
        Token::Recent(2, 8),
        Token::Recent(1, 10),
        Token::Recent(0, 257),
        Token::Match(300, 256),
        Token::Literal(0xff),
    ]);

    let blocks = [
        Block::Verbatim(&tokens),
        Block::Aligned(&tokens),
        // This spans several chunks, and the next block is not at a word.
        Block::Uncompressed([7, 500, 30_000], &noise),
        Block::Aligned(&[Token::Recent(2, 5), Token::Recent(1, 100)]),
        Block::Uncompressed([3, 2, 1], b"even"),
        Block::Verbatim(&[Token::Recent(1, 4)]),
        Block::Verbatim(&tokens),
    ];
    let expected = contents(&blocks);

    for bits in 15..=21 {
        let chunks = encode(window(bits), None, &blocks);
        assert_eq!(chunks.len(), 3);
        assert!(decode(window(bits), &chunks).unwrap() == expected, "{bits}");
    }
}

#[test]
fn compressed_block_in_several_chunks() {
    let matches = |count| (0..count).map(|n| Token::Match(900 + n, 131));
    let mut tokens = literals(&noise(1000));
    tokens.extend(matches(242));
    // Matches do not cross the end of a chunk.
    tokens.extend(literals(&noise(0x8000 - 1000 - 242 * 131)));
    tokens.extend(matches(200));

    for block in [Block::Verbatim(&tokens), Block::Aligned(&tokens)] {
        let chunks = encode(window(17), Some(1 << 20), std::slice::from_ref(&block));
        assert_eq!(chunks.len(), 2);
        assert!(decode(window(17), &chunks).unwrap() == contents(&[block]));
    }
}

#[test]
fn furthest_offsets() {
    for bits in 15..=21 {
        let size = 1usize << bits;
        let data = noise(size);
        // Every size of footer, up to the largest offset which can be stored.
        let offsets = (0..bits).map(|bit| (1 << bit) + 1);
        let offsets = offsets.chain([size as u32 - 3]);
        let tokens = offsets.map(|offset| Token::Match(offset, 20));
        let tokens = tokens.collect::<Vec<_>>();

        let blocks = [
            Block::Uncompressed([1, 1, 1], &data),
            Block::Verbatim(&tokens),
            Block::Aligned(&tokens),
        ];

        let chunks = encode(window(bits), None, &blocks);
        let out = decode(window(bits), &chunks).unwrap();
        assert!(out == contents(&blocks), "{bits}");
    }
}

#[test]
fn padding_at_the_end_of_a_chunk() {
    let data = noise(0x8000 - 3);
    let blocks = [
        Block::Verbatim(&literals(b"abc")),
        Block::Uncompressed([1, 1, 1], &data),
        Block::Verbatim(&literals(b"def")),
    ];
    let expected = [&b"abc"[..], &data, b"def"].concat();

    let mut chunks = encode(window(15), None, &blocks);
    assert_eq!(chunks.len(), 2);
    assert!(decode(window(15), &chunks).unwrap() == expected);

    // It may also be at the start of the next one.
    assert_eq!(chunks[0].0.pop(), Some(0));
    chunks[1].0.insert(0, 0);
    assert!(decode(window(15), &chunks).unwrap() == expected);
}

/// `Lzxd` 0.2.7 tests the same stream.
#[test]
fn translates_calls() {
    let text = b"This file has an E8 byte to test E8 translation, X";
    let mut data = [0x5B, 0x80, 0x80, 0x8D, 0x00, 0x30, 0x80, 0x0A].to_vec();
    data.extend([0x18, 0, 0, 0, 1, 0, 0, 0, 5, 0, 0, 0]);
    data.extend_from_slice(text);
    data.extend([b'd'; 96]);
    let call = data.len();
    data.extend(b"\xE8\x7B\0\0\0\xE8\x7B\0\0\0dddddddddddd");
    let size = data.len() - 20;

    let out = decode(window(15), &[(data, size)]).unwrap();
    assert_eq!(&out[..50], text);
    let expected = b"\xE8\xE9\xFF\xFF\xFF\xE8\xE4\xFF\xFF\xFFdddddddddddd";
    assert_eq!(&out[call - 20..], expected);
}

/// Calls as they are stored and once translated, as the address or the distance
/// after `0xE8`.
fn check_calls(start: usize, size: u32, calls: &[(i32, i32)]) {
    let before = vec![0; start];
    let mut stored = before.clone();
    let mut expected = before;

    for (from, to) in calls {
        stored.push(0xE8);
        stored.extend(from.to_le_bytes());
        expected.push(0xE8);
        expected.extend(to.to_le_bytes());
    }

    stored.extend([0; 5]);
    expected.extend([0; 5]);

    let blocks = [Block::Uncompressed([1, 1, 1], &stored)];
    let chunks = encode(window(16), Some(size), &blocks);
    let out = decode(window(16), &chunks).unwrap();
    assert_eq!(out[start..], expected[start..]);
}

#[test]
fn call_addresses() {
    // Each is five bytes after the one before.
    check_calls(
        1000,
        5000,
        &[
            (1234, 234),
            (0, -1005),
            (4999, 3989),
            (5000, 5000),
            (-1, 4999),
            (-1025, 3975),
            (-1031, -1031),
            (i32::MIN, i32::MIN),
            (i32::MAX, i32::MAX),
            // The last is too close to the end.
            (1045, 0),
            (1045, 1045),
        ],
    );

    // In the second chunk, where distances are from the start of the first.
    check_calls(40_000, 50_000, &[(0, -40_000), (41_000, 995), (7, 7)]);

    // Sizes which translate little or nothing.
    check_calls(100, 0, &[(50, 50), (-50, -50), (1, 1)]);
    check_calls(100, u32::MAX, &[(50, 50), (-1, -1), (-100, -101), (1, 1)]);
    check_calls(0, 10, &[(0, 0), (0, -5), (0, 0)]);
}

#[test]
fn calls_at_the_end_of_a_chunk() {
    // The bytes of a call may be in two chunks, and are then left as they are.
    for start in 0x8000 - 12..0x8000 {
        let mut stored = vec![0; start];
        stored.extend([0xE8, 0, 0x10, 0, 0]);
        stored.extend([0; 100]);
        let mut expected = stored.clone();

        if start < 0x8000 - 10 {
            let distance = 0x1000 - start as i32;
            expected[start + 1..start + 5].copy_from_slice(&distance.to_le_bytes());
        }

        let blocks = [Block::Uncompressed([1, 1, 1], &stored)];
        let chunks = encode(window(15), Some(1 << 20), &blocks);
        assert!(decode(window(15), &chunks).unwrap() == expected, "{start}");
    }
}

#[test]
fn no_calls_after_a_gigabyte() {
    let mut stored = vec![0; 0x8000];
    stored[..5].copy_from_slice(&[0xE8, 0, 0x10, 0, 0]);
    let blocks = [Block::Uncompressed([1, 1, 1], &stored)];
    let chunks = encode(window(15), Some(1 << 20), &blocks);

    for (offset, distance) in [
        ((1 << 30) - 0x8000, 0x1000 - (1 << 30) + 0x8000),
        (1 << 30, 0x1000),
    ] {
        let mut lzx = Lzx::new(window(15));
        lzx.chunk_offset = offset;
        let out = lzx.decompress_next(&chunks[0].0, 0x8000).unwrap();
        assert_eq!(out[1..5], i32::to_le_bytes(distance));
    }
}

#[test]
fn matches_before_the_start() {
    let decode = |blocks: &[Block<'_>]| {
        let chunks = encode(window(15), None, blocks);
        decode(window(15), &chunks).map(|_| ())
    };
    assert_eq!(
        decode(&[Block::Verbatim(&[Token::Recent(0, 2)])]),
        Err(DecodeFailed::InvalidOffset)
    );

    let tokens = [Token::Literal(1), Token::Match(2, 2)];
    for block in [Block::Verbatim(&tokens), Block::Aligned(&tokens)] {
        assert_eq!(decode(&[block]), Err(DecodeFailed::InvalidOffset));
    }

    for (offset, expected) in [
        (4, Ok(())),
        (0, Err(DecodeFailed::InvalidOffset)),
        (5, Err(DecodeFailed::InvalidOffset)),
        // Larger than the window, and than the window and the position in it.
        (0x8001, Err(DecodeFailed::InvalidOffset)),
        (0x8005, Err(DecodeFailed::InvalidOffset)),
        (u32::MAX, Err(DecodeFailed::InvalidOffset)),
    ] {
        let blocks = [
            Block::Uncompressed([offset, 1, 1], b"data"),
            Block::Verbatim(&[Token::Recent(0, 2)]),
        ];
        assert_eq!(decode(&blocks), expected, "{offset}");
    }
}

#[test]
fn bad_sizes() {
    let tokens = [literals(b"abcd"), vec![Token::Match(2, 100)]].concat();
    let blocks = [Block::Verbatim(&tokens), Block::Verbatim(&literals(b"ef"))];
    let (chunk, size) = encode(window(15), None, &blocks).remove(0);
    let decode = |size| decode(window(15), &[(chunk.clone(), size)]).map(|data| data.len());

    assert_eq!(decode(size), Ok(size));
    assert_eq!(decode(4), Ok(4));
    assert_eq!(decode(5), Err(DecodeFailed::OverreadChunk));
    assert_eq!(decode(103), Err(DecodeFailed::OverreadChunk));
    assert!(decode(size + 1).is_err());

    // A match which is longer than its block, whose size is after four bits.
    let mut chunk = encode(window(15), None, &[Block::Verbatim(&tokens)]).remove(0);
    chunk.0[2] -= 0x10;
    chunk.1 = 110;
    let result = self::decode(window(15), &[chunk]);
    assert_eq!(result, Err(DecodeFailed::OverreadBlock));

    let empty = encode(window(15), None, &[Block::Uncompressed([1, 1, 1], b"")]).remove(0);
    let result = self::decode(window(15), &[(empty.0, 1)]);
    assert_eq!(result, Err(DecodeFailed::InvalidBlockSize));

    // Blocks of one byte, the last two with a tree which has no elements.
    for (kind, expected) in [
        (0, DecodeFailed::InvalidBlock),
        (4, DecodeFailed::InvalidBlock),
        (7, DecodeFailed::InvalidBlock),
        (1, DecodeFailed::EmptyTree),
        (2, DecodeFailed::EmptyTree),
    ] {
        let mut chunk = vec![0; 200];
        chunk[1] = kind << 4;
        chunk[2] = 0x10;
        let result = self::decode(window(15), &[(chunk, 1)]);
        assert_eq!(result, Err(expected), "{kind}");
    }
}

#[test]
fn nothing_after_a_failure() {
    let blocks = [
        Block::Verbatim(&literals(&[b'a'; 0x8000])),
        Block::Verbatim(&literals(b"b")),
    ];
    let chunks = encode(window(15), None, &blocks);
    let mut lzx = Lzx::new(window(15));
    let cut = &chunks[0].0[..100];

    let result = lzx.decompress_next(cut, 0x8000);
    assert_eq!(result, Err(DecodeFailed::UnexpectedEof));

    for (chunk, size) in &chunks {
        let result = lzx.decompress_next(chunk, *size);
        assert_eq!(result, Err(DecodeFailed::Failed));
    }
}

#[test]
fn truncated_and_changed_streams() {
    let mut tokens = literals(b"abc");
    tokens.extend([Token::Match(3, 20), Token::Match(20, 5)]);
    let blocks = [
        Block::Verbatim(&tokens),
        Block::Uncompressed([4, 5, 6], b"stored as it is"),
        Block::Aligned(&tokens),
    ];
    let (chunk, size) = encode(window(15), Some(1000), &blocks).remove(0);
    let decode = |chunk: &[u8]| decode(window(15), &[(chunk.to_vec(), size)]);
    assert!(decode(&chunk).is_ok());

    for len in 0..chunk.len() {
        assert!(decode(&chunk[..len]).is_err(), "{len}");
    }

    let mut changed = chunk.clone();

    for index in 0..chunk.len() {
        for value in 0..=255 {
            changed[index] = value;
            let _ = decode(&changed);
        }

        changed[index] = chunk[index];
    }
}
