//! Gzip (RFC 1952) and the compression that it uses (RFC 1951), as far as the
//! suite needs them. [`wrap`] stores bytes without compressing them, and
//! [`unwrap`] reads files that others compressed.

/// The maximum size of a compressed answer after decompression.
const LARGEST: usize = 64 << 20;

/// Returns a valid gzip file that stores the bytes without compression.
#[must_use]
pub fn wrap(bytes: &[u8]) -> Vec<u8> {
    let mut out = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 255];
    let mut chunks = bytes.chunks(0xffff).peekable();
    if chunks.peek().is_none() {
        out.extend([1, 0, 0, 0xff, 0xff]);
    }
    while let Some(chunk) = chunks.next() {
        out.push(u8::from(chunks.peek().is_none()));
        let length = u16::try_from(chunk.len()).unwrap_or(u16::MAX);
        out.extend(length.to_le_bytes());
        out.extend((!length).to_le_bytes());
        out.extend(chunk);
    }
    out.extend(crc(bytes).to_le_bytes());
    out.extend(size(bytes).to_le_bytes());
    out
}

/// Returns the content of a gzip file.
///
/// # Errors
/// If the bytes aren't exactly one gzip file, if its header has optional parts
/// other than a file name, if its checksum or length is wrong, or if its
/// content is larger than 64 MiB.
pub fn unwrap(bytes: &[u8]) -> Result<Vec<u8>, String> {
    if bytes.len() < 18 || bytes[..3] != [0x1f, 0x8b, 8] {
        return Err("not a gzip file".into());
    }
    let flags = bytes[3];
    if flags & !0b1000 != 0 {
        return Err(format!("gzip flags {flags:#04x} aren't supported"));
    }
    let mut start = 10;
    if flags & 0b1000 != 0 {
        let name = bytes[start..].iter().position(|b| *b == 0);
        start += name.ok_or("gzip file name without an end")? + 1;
    }
    let mut bits = Bits {
        bytes,
        at: start * 8,
    };
    let out = inflate(&mut bits)?;
    let end = bits.at.div_ceil(8);
    let Some(trailer) = bytes.get(end..end + 8) else {
        return Err("gzip file without its checksum".into());
    };
    if bytes.len() != end + 8 {
        return Err("bytes after the gzip file".into());
    }
    let (sum, length) = trailer.split_at(4);
    if sum != crc(&out).to_le_bytes() || length != size(&out).to_le_bytes() {
        return Err("wrong gzip checksum or length".into());
    }
    Ok(out)
}

/// Returns the length modulo 2^32, as the gzip format requires.
fn size(bytes: &[u8]) -> u32 {
    u32::try_from(bytes.len() & 0xffff_ffff).unwrap_or(0)
}

fn crc(bytes: &[u8]) -> u32 {
    let mut sum = u32::MAX;
    for byte in bytes {
        sum ^= u32::from(*byte);
        for _ in 0..8 {
            sum = (sum >> 1) ^ (0xedb8_8320 & (sum & 1).wrapping_neg());
        }
    }
    !sum
}

struct Bits<'a> {
    bytes: &'a [u8],
    /// The position of the next bit.
    at: usize,
}

impl Bits<'_> {
    fn bit(&mut self) -> Result<usize, String> {
        let byte = self
            .bytes
            .get(self.at / 8)
            .ok_or("the gzip file ends early")?;
        let bit = (byte >> (self.at % 8)) & 1;
        self.at += 1;
        Ok(bit.into())
    }

    fn number(&mut self, bits: usize) -> Result<usize, String> {
        let mut number = 0;
        for place in 0..bits {
            number |= self.bit()? << place;
        }
        Ok(number)
    }
}

/// A Huffman code: the number of symbols of each length, and the symbols in the
/// order of their codes.
struct Code {
    counts: [usize; 16],
    symbols: Vec<usize>,
}

impl Code {
    fn new(lengths: &[usize]) -> Code {
        let mut counts = [0; 16];
        let mut symbols = Vec::new();
        for (length, count) in counts.iter_mut().enumerate().skip(1) {
            for (symbol, _) in lengths.iter().enumerate().filter(|(_, l)| **l == length) {
                *count += 1;
                symbols.push(symbol);
            }
        }
        Code { counts, symbols }
    }

    fn read(&self, bits: &mut Bits) -> Result<usize, String> {
        let (mut code, mut first, mut index) = (0, 0, 0);
        for count in &self.counts[1..] {
            code |= bits.bit()?;
            if code < first + count {
                return Ok(self.symbols[index + code - first]);
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        Err("a gzip code that isn't one".into())
    }
}

fn inflate(bits: &mut Bits) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let last = bits.bit()? == 1;
        match bits.number(2)? {
            0 => {
                bits.at = bits.at.next_multiple_of(8);
                let length = bits.number(16)?;
                if bits.number(16)? != length ^ 0xffff {
                    return Err("a stored gzip block with a wrong length".into());
                }
                let start = bits.at / 8;
                let block = bits.bytes.get(start..start + length);
                out.extend(block.ok_or("the gzip file ends early")?);
                bits.at += length * 8;
            }
            1 => {
                let mut lengths = [8; 288];
                lengths[144..256].fill(9);
                lengths[256..280].fill(7);
                block(bits, &mut out, &Code::new(&lengths), &Code::new(&[5; 30]))?;
            }
            2 => {
                let (literals, distances) = codes(bits)?;
                block(bits, &mut out, &literals, &distances)?;
            }
            _ => return Err("a gzip block of no known type".into()),
        }
        if out.len() > LARGEST {
            return Err("a gzip file that holds more than 64 MiB".into());
        }
        if last {
            return Ok(out);
        }
    }
}

/// Reads the two codes at the start of a block that has its own Huffman codes.
fn codes(bits: &mut Bits) -> Result<(Code, Code), String> {
    const ORDER: [usize; 19] = [
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
    ];
    let literals = bits.number(5)? + 257;
    let distances = bits.number(5)? + 1;
    let used = bits.number(4)? + 4;
    let mut lengths = [0; 19];
    for place in &ORDER[..used] {
        lengths[*place] = bits.number(3)?;
    }
    let code = Code::new(&lengths);
    let mut lengths = Vec::new();
    while lengths.len() < literals + distances {
        let (value, times) = match code.read(bits)? {
            16 => {
                let before = lengths.last().ok_or("a gzip repeat of nothing")?;
                (*before, bits.number(2)? + 3)
            }
            17 => (0, bits.number(3)? + 3),
            18 => (0, bits.number(7)? + 11),
            length => (length, 1),
        };
        lengths.resize(lengths.len() + times, value);
    }
    if lengths.len() != literals + distances {
        return Err("a gzip repeat past the end".into());
    }
    Ok((
        Code::new(&lengths[..literals]),
        Code::new(&lengths[literals..]),
    ))
}

fn block(
    bits: &mut Bits,
    out: &mut Vec<u8>,
    literals: &Code,
    distances: &Code,
) -> Result<(), String> {
    const LENGTHS: [usize; 29] = [
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115,
        131, 163, 195, 227, 258,
    ];
    const DISTANCES: [usize; 30] = [
        1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
        2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
    ];
    loop {
        let symbol = literals.read(bits)?;
        if let Ok(byte) = u8::try_from(symbol) {
            out.push(byte);
        } else if symbol == 256 {
            return Ok(());
        } else {
            let place = symbol - 257;
            let base = LENGTHS.get(place).ok_or("a gzip length that isn't one")?;
            let extra = if place < 8 || place == 28 {
                0
            } else {
                place / 4 - 1
            };
            let length = base + bits.number(extra)?;
            let place = distances.read(bits)?;
            let base = DISTANCES
                .get(place)
                .ok_or("a gzip distance that isn't one")?;
            let extra = (place / 2).saturating_sub(1);
            let distance = base + bits.number(extra)?;
            if distance > out.len() {
                return Err("a gzip copy from before the start".into());
            }
            for _ in 0..length {
                out.push(out[out.len() - distance]);
            }
        }
        if out.len() > LARGEST {
            return Err("a gzip file that holds more than 64 MiB".into());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{crc, unwrap, wrap};

    /// The checksum is the usual test value of CRC-32, which RFC 1952 uses. The
    /// file is from Python's `gzip.compress`.
    #[test]
    fn reads_what_others_wrote() {
        assert_eq!(crc(b"123456789"), 0xcbf4_3926);
        let fixed = [
            0x1f, 0x8b, 0x8, 0x0, 0x0, 0x0, 0x0, 0x0, 0x2, 0xff, 0xcb, 0x48, 0xcd, 0xc9, 0xc9,
            0x57, 0xc8, 0x40, 0x90, 0x0, 0x80, 0x88, 0xf9, 0xe5, 0x11, 0x0, 0x0, 0x0,
        ];
        assert_eq!(unwrap(&fixed).as_deref(), Ok(&b"hello hello hello"[..]));
    }

    /// A block that has its own Huffman codes, also from Python.
    #[test]
    fn reads_a_block_with_its_own_codes() {
        let squares: Vec<_> = (0..200).map(|n| (n * n).to_string()).collect();
        let hex = include_str!("../tests/squares.hex").trim();
        let pairs = (0..hex.len()).step_by(2).map(|i| &hex[i..i + 2]);
        let bytes: Vec<_> = pairs
            .filter_map(|p| u8::from_str_radix(p, 16).ok())
            .collect();
        assert_eq!(unwrap(&bytes), Ok(squares.join(" ").into_bytes()));
    }

    #[test]
    fn reads_what_it_wrote() {
        for length in [0, 1, 0xffff, 0x1_0000, 200_000] {
            let bytes = vec![7; length];
            assert_eq!(unwrap(&wrap(&bytes)), Ok(bytes));
        }
    }

    #[test]
    fn refuses_a_changed_file() {
        let good = wrap(b"some text");
        // The other bits of the byte at 10 are padding, which `unwrap` doesn't
        // read.
        for place in (0..3).chain(11..good.len()) {
            let mut bad = good.clone();
            bad[place] ^= 0x10;
            assert!(unwrap(&bad).is_err(), "byte {place}");
        }
        for length in 0..good.len() {
            assert!(unwrap(&good[..length]).is_err(), "{length} bytes");
        }
        assert!(unwrap(&[good.as_slice(), b"x"].concat()).is_err());
    }
}
