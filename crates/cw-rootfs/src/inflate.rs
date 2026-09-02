//! DEFLATE (RFC 1951) and gzip (RFC 1952) decoding.
//!
//! Alpine ships its rootfs as `.tar.gz`, so exactly one compression format has
//! to work. Implementing it costs a few hundred lines and buys a tree with no
//! third-party code in it at all — see `PROTOTYPE.md` "Dependency policy".
//!
//! The decoder follows the canonical-Huffman approach of zlib's `puff.c`:
//! decode bit by bit against per-length code counts. That is slower than a
//! lookup-table decoder and much easier to verify; a 4 MB rootfs decompresses
//! in well under a second either way.

use core::ops::Range;

use cw_core::{Error, Result};

const MAX_BITS: usize = 15;
const MAX_SYMBOLS: usize = 288;

/// Reads bits least-significant-first, as DEFLATE requires.
struct BitReader<'a> {
    data: &'a [u8],
    /// Next byte to consume.
    pos: usize,
    /// Bits buffered from bytes already consumed.
    bits: u32,
    count: u32,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            bits: 0,
            count: 0,
        }
    }

    fn need(&mut self, n: u32) -> Result<()> {
        while self.count < n {
            let byte = *self
                .data
                .get(self.pos)
                .ok_or_else(|| Error::malformed("deflate stream", "ran out of input"))?;
            self.pos += 1;
            self.bits |= (byte as u32) << self.count;
            self.count += 8;
        }
        Ok(())
    }

    fn take(&mut self, n: u32) -> Result<u32> {
        if n == 0 {
            return Ok(0);
        }
        self.need(n)?;
        let v = self.bits & ((1u32 << n) - 1);
        self.bits >>= n;
        self.count -= n;
        Ok(v)
    }

    fn bit(&mut self) -> Result<u32> {
        self.take(1)
    }

    /// Drop buffered bits and resume at the next byte boundary.
    fn align(&mut self) {
        let whole = self.count / 8;
        self.pos -= whole as usize;
        self.bits = 0;
        self.count = 0;
    }
}

/// A canonical Huffman decoding table.
struct Huffman {
    /// `count[n]` = how many codes have length `n`.
    count: [u16; MAX_BITS + 1],
    /// Symbols ordered by code length, then by symbol value.
    symbol: Vec<u16>,
}

impl Huffman {
    fn new(lengths: &[u16]) -> Result<Self> {
        let mut count = [0u16; MAX_BITS + 1];
        for &l in lengths {
            if l as usize > MAX_BITS {
                return Err(Error::malformed("deflate stream", "code length over 15"));
            }
            count[l as usize] += 1;
        }
        // Codes of length 0 are absent, not a length.
        count[0] = 0;

        // Reject an over-subscribed code; an incomplete one is legal only when
        // it holds a single symbol (the distance table of a literal-only
        // block).
        let mut left = 1i32;
        for n in &count[1..=MAX_BITS] {
            left <<= 1;
            left -= *n as i32;
            if left < 0 {
                return Err(Error::malformed(
                    "deflate stream",
                    "over-subscribed Huffman code",
                ));
            }
        }

        let mut offs = [0u16; MAX_BITS + 2];
        for len in 1..=MAX_BITS {
            offs[len + 1] = offs[len] + count[len];
        }
        let mut symbol = vec![0u16; lengths.len()];
        for (sym, &len) in lengths.iter().enumerate() {
            if len != 0 {
                symbol[offs[len as usize] as usize] = sym as u16;
                offs[len as usize] += 1;
            }
        }
        Ok(Self { count, symbol })
    }

    fn decode(&self, r: &mut BitReader<'_>) -> Result<u16> {
        let mut code = 0i32;
        let mut first = 0i32;
        let mut index = 0i32;
        for len in 1..=MAX_BITS {
            code |= r.bit()? as i32;
            let count = self.count[len] as i32;
            if code - first < count {
                return Ok(self.symbol[(index + (code - first)) as usize]);
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        Err(Error::malformed("deflate stream", "invalid Huffman code"))
    }
}

const LENGTH_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LENGTH_EXTRA: [u16; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u16; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];
/// The order code lengths appear in a dynamic block's header.
const CODE_LENGTH_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

/// Decompress a raw DEFLATE stream.
pub fn inflate(data: &[u8]) -> Result<Vec<u8>> {
    inflate_with_consumed(data).map(|(output, _)| output)
}

fn inflate_with_consumed(data: &[u8]) -> Result<(Vec<u8>, usize)> {
    let mut r = BitReader::new(data);
    let initial_capacity = data
        .len()
        .checked_mul(4)
        .ok_or_else(|| Error::malformed("deflate stream", "initial capacity overflow"))?;
    let mut out = Vec::new();
    out.try_reserve(initial_capacity)
        .map_err(|_| Error::malformed("deflate stream", "cannot reserve output buffer"))?;
    loop {
        let last = r.bit()?;
        match r.take(2)? {
            0 => stored(&mut r, &mut out)?,
            1 => {
                let (lit, dist) = fixed_tables()?;
                block(&mut r, &mut out, &lit, &dist)?;
            }
            2 => {
                let (lit, dist) = dynamic_tables(&mut r)?;
                block(&mut r, &mut out, &lit, &dist)?;
            }
            _ => return Err(Error::malformed("deflate stream", "reserved block type 3")),
        }
        if last == 1 {
            break;
        }
    }
    Ok((out, r.pos))
}

fn stored(r: &mut BitReader<'_>, out: &mut Vec<u8>) -> Result<()> {
    r.align();
    let hdr = r
        .data
        .get(r.pos..r.pos + 4)
        .ok_or_else(|| Error::malformed("deflate stream", "truncated stored block header"))?;
    let len = u16::from_le_bytes([hdr[0], hdr[1]]) as usize;
    let nlen = u16::from_le_bytes([hdr[2], hdr[3]]);
    if nlen != !(len as u16) {
        return Err(Error::malformed(
            "deflate stream",
            "stored block length check failed",
        ));
    }
    r.pos += 4;
    let body = r
        .data
        .get(r.pos..r.pos + len)
        .ok_or_else(|| Error::malformed("deflate stream", "truncated stored block"))?;
    out.extend_from_slice(body);
    r.pos += len;
    Ok(())
}

fn fixed_tables() -> Result<(Huffman, Huffman)> {
    let mut lengths = [0u16; MAX_SYMBOLS];
    for (sym, l) in lengths.iter_mut().enumerate() {
        *l = match sym {
            0..=143 => 8,
            144..=255 => 9,
            256..=279 => 7,
            _ => 8,
        };
    }
    let lit = Huffman::new(&lengths)?;
    let dist = Huffman::new(&[5u16; 30])?;
    Ok((lit, dist))
}

fn dynamic_tables(r: &mut BitReader<'_>) -> Result<(Huffman, Huffman)> {
    let hlit = r.take(5)? as usize + 257;
    let hdist = r.take(5)? as usize + 1;
    let hclen = r.take(4)? as usize + 4;
    if hlit > 286 || hdist > 30 {
        return Err(Error::malformed("deflate stream", "too many Huffman codes"));
    }

    let mut cl_lengths = [0u16; 19];
    for &idx in CODE_LENGTH_ORDER.iter().take(hclen) {
        cl_lengths[idx] = r.take(3)? as u16;
    }
    let cl = Huffman::new(&cl_lengths)?;

    let mut lengths = vec![0u16; hlit + hdist];
    let mut i = 0;
    while i < lengths.len() {
        let sym = cl.decode(r)?;
        match sym {
            0..=15 => {
                lengths[i] = sym;
                i += 1;
            }
            16 => {
                if i == 0 {
                    return Err(Error::malformed(
                        "deflate stream",
                        "repeat with no previous length",
                    ));
                }
                let prev = lengths[i - 1];
                let n = 3 + r.take(2)? as usize;
                fill(&mut lengths, &mut i, prev, n)?;
            }
            17 => {
                let n = 3 + r.take(3)? as usize;
                fill(&mut lengths, &mut i, 0, n)?;
            }
            18 => {
                let n = 11 + r.take(7)? as usize;
                fill(&mut lengths, &mut i, 0, n)?;
            }
            _ => return Err(Error::malformed("deflate stream", "bad code length symbol")),
        }
    }

    let lit = Huffman::new(&lengths[..hlit])?;
    let dist = Huffman::new(&lengths[hlit..])?;
    Ok((lit, dist))
}

fn fill(lengths: &mut [u16], i: &mut usize, value: u16, n: usize) -> Result<()> {
    if *i + n > lengths.len() {
        return Err(Error::malformed(
            "deflate stream",
            "code length repeat overflows",
        ));
    }
    lengths[*i..*i + n].fill(value);
    *i += n;
    Ok(())
}

fn block(r: &mut BitReader<'_>, out: &mut Vec<u8>, lit: &Huffman, dist: &Huffman) -> Result<()> {
    loop {
        let sym = lit.decode(r)?;
        match sym {
            0..=255 => out.push(sym as u8),
            256 => return Ok(()),
            257..=285 => {
                let idx = sym as usize - 257;
                let len = LENGTH_BASE[idx] as usize + r.take(LENGTH_EXTRA[idx] as u32)? as usize;
                let dsym = dist.decode(r)? as usize;
                if dsym >= DIST_BASE.len() {
                    return Err(Error::malformed(
                        "deflate stream",
                        "invalid distance symbol",
                    ));
                }
                let d = DIST_BASE[dsym] as usize + r.take(DIST_EXTRA[dsym] as u32)? as usize;
                if d > out.len() {
                    return Err(Error::malformed(
                        "deflate stream",
                        "back-reference points before the start of the output",
                    ));
                }
                // Copies may overlap (that is how runs are encoded), so this
                // has to be byte by byte.
                let start = out.len() - d;
                for k in 0..len {
                    let b = out[start + k];
                    out.push(b);
                }
            }
            _ => {
                return Err(Error::malformed(
                    "deflate stream",
                    "invalid literal/length symbol",
                ))
            }
        }
    }
}

// --- gzip container --------------------------------------------------------

const FHCRC: u8 = 1 << 1;
const FEXTRA: u8 = 1 << 2;
const FNAME: u8 = 1 << 3;
const FCOMMENT: u8 = 1 << 4;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GzipMember {
    /// Exact raw byte range in the concatenated input, including this member's
    /// header, compressed DEFLATE payload, and eight-byte trailer.
    pub compressed: Range<usize>,
    pub data: Vec<u8>,
}

/// Decompress exactly one gzip member, verifying its CRC32 and length trailer.
///
/// The trailer check is not optional: a truncated download that still inflates
/// would otherwise produce a silently incomplete rootfs.
pub fn gunzip(data: &[u8]) -> Result<Vec<u8>> {
    let mut members = gunzip_members(data)?;
    if members.len() != 1 {
        return Err(Error::malformed(
            "gzip stream",
            format!(
                "expected one member, found {}; use gunzip_members for multipart data",
                members.len()
            ),
        ));
    }
    Ok(members.remove(0).data)
}

/// Decompress every member of a concatenated gzip stream, retaining the exact
/// raw byte ranges. APK v2 uses one member each for signature, control, and
/// package data; its identity and data hashes cover those compressed ranges.
pub fn gunzip_members(data: &[u8]) -> Result<Vec<GzipMember>> {
    if data.is_empty() {
        return Err(Error::malformed("gzip stream", "contains no members"));
    }
    let mut members = Vec::new();
    let mut start = 0usize;
    while start < data.len() {
        let (member, end) = gunzip_member(data, start)?;
        members.push(member);
        start = end;
    }
    Ok(members)
}

fn gunzip_member(data: &[u8], start: usize) -> Result<(GzipMember, usize)> {
    if data.len().saturating_sub(start) < 18 {
        return Err(Error::malformed(
            "gzip stream",
            "too short to be a gzip file",
        ));
    }
    if data[start] != 0x1F || data[start + 1] != 0x8B {
        return Err(Error::malformed("gzip stream", "bad magic"));
    }
    if data[start + 2] != 8 {
        return Err(Error::malformed(
            "gzip stream",
            format!("compression method {} is not deflate", data[start + 2]),
        ));
    }
    let flags = data[start + 3];
    if flags & 0xE0 != 0 {
        return Err(Error::malformed("gzip stream", "reserved flags are set"));
    }
    let mut pos = start + 10;

    if flags & FEXTRA != 0 {
        let xlen = u16::from_le_bytes([
            *data.get(pos).ok_or_else(trunc)?,
            *data.get(pos + 1).ok_or_else(trunc)?,
        ]) as usize;
        pos = pos.checked_add(2 + xlen).ok_or_else(trunc)?;
    }
    for flag in [FNAME, FCOMMENT] {
        if flags & flag != 0 {
            let rest = data.get(pos..).ok_or_else(trunc)?;
            let end = rest.iter().position(|&b| b == 0).ok_or_else(trunc)?;
            pos += end + 1;
        }
    }
    if flags & FHCRC != 0 {
        pos = pos.checked_add(2).ok_or_else(trunc)?;
    }
    if data.len().saturating_sub(pos) < 8 {
        return Err(trunc());
    }

    let (out, compressed_len) = inflate_with_consumed(&data[pos..])?;
    let trailer = pos
        .checked_add(compressed_len)
        .ok_or_else(|| Error::malformed("gzip stream", "member range overflow"))?;
    let end = trailer
        .checked_add(8)
        .ok_or_else(|| Error::malformed("gzip stream", "member range overflow"))?;
    let tail = data.get(trailer..end).ok_or_else(trunc)?;

    let want_crc = u32::from_le_bytes([tail[0], tail[1], tail[2], tail[3]]);
    let want_len = u32::from_le_bytes([tail[4], tail[5], tail[6], tail[7]]);
    let got_crc = crc32(&out);
    if got_crc != want_crc {
        return Err(Error::malformed(
            "gzip stream",
            format!("CRC32 mismatch: got {got_crc:#010x}, expected {want_crc:#010x}"),
        ));
    }
    if out.len() as u32 != want_len {
        return Err(Error::malformed(
            "gzip stream",
            format!("length mismatch: got {}, expected {want_len}", out.len()),
        ));
    }
    Ok((
        GzipMember {
            compressed: start..end,
            data: out,
        },
        end,
    ))
}

fn trunc() -> Error {
    Error::malformed("gzip stream", "truncated header")
}

/// CRC-32 (the IEEE polynomial, as gzip and zip use).
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32_matches_the_known_check_value() {
        // The standard CRC-32 check value for "123456789".
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32(b""), 0);
    }

    #[test]
    fn stored_blocks_round_trip() {
        // One final stored block holding "hello".
        let mut z = vec![0x01, 0x05, 0x00, 0xFA, 0xFF];
        z.extend_from_slice(b"hello");
        assert_eq!(inflate(&z).unwrap(), b"hello");
    }

    #[test]
    fn stored_block_length_check_is_enforced() {
        let mut z = vec![0x01, 0x05, 0x00, 0x00, 0x00];
        z.extend_from_slice(b"hello");
        assert!(inflate(&z).is_err());
    }

    #[test]
    fn truncated_input_is_an_error_not_a_panic() {
        assert!(inflate(&[]).is_err());
        assert!(inflate(&[0x01, 0x05]).is_err());
        assert!(gunzip(&[0x1F, 0x8B]).is_err());
    }

    #[test]
    fn reserved_block_type_is_rejected() {
        // BFINAL=1, BTYPE=3
        assert!(inflate(&[0b111]).is_err());
    }

    #[test]
    fn bad_gzip_magic_is_rejected() {
        let mut buf = vec![0u8; 32];
        buf[0] = 0x1F;
        buf[1] = 0x00;
        assert!(gunzip(&buf).is_err());
    }

    fn stored_gzip(data: &[u8]) -> Vec<u8> {
        let len = u16::try_from(data.len()).unwrap();
        let mut gzip = vec![0x1F, 0x8B, 8, 0, 0, 0, 0, 0, 0, 0xFF];
        gzip.push(0x01); // BFINAL=1, BTYPE=stored, then byte alignment.
        gzip.extend_from_slice(&len.to_le_bytes());
        gzip.extend_from_slice(&(!len).to_le_bytes());
        gzip.extend_from_slice(data);
        gzip.extend_from_slice(&crc32(data).to_le_bytes());
        gzip.extend_from_slice(&(data.len() as u32).to_le_bytes());
        gzip
    }

    #[test]
    fn concatenated_members_retain_exact_compressed_ranges() {
        let first = stored_gzip(b"control");
        let second = stored_gzip(b"data");
        let mut apk = first.clone();
        apk.extend_from_slice(&second);

        let members = gunzip_members(&apk).unwrap();
        assert_eq!(members.len(), 2);
        assert_eq!(members[0].compressed, 0..first.len());
        assert_eq!(members[0].data, b"control");
        assert_eq!(members[1].compressed, first.len()..apk.len());
        assert_eq!(members[1].data, b"data");
        assert!(gunzip(&apk).is_err(), "single-member API must stay strict");
    }

    #[test]
    fn a_corrupt_member_in_a_multipart_stream_is_rejected() {
        let first = stored_gzip(b"control");
        let mut second = stored_gzip(b"data");
        let trailer = second.len() - 8;
        second[trailer] ^= 1;
        let mut apk = first;
        apk.extend_from_slice(&second);
        let error = gunzip_members(&apk).unwrap_err().to_string();
        assert!(error.contains("CRC32"), "{error}");
    }

    /// Round-trip against the system `gzip`, which is the only way to exercise
    /// dynamic Huffman blocks without hand-encoding one.
    #[cfg(unix)]
    fn gzip_via_system(data: &[u8]) -> Option<Vec<u8>> {
        use std::io::Write;
        use std::process::{Command, Stdio};
        let mut c = Command::new("gzip")
            .arg("-c")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        c.stdin.as_mut()?.write_all(data).ok()?;
        let out = c.wait_with_output().ok()?;
        out.status.success().then_some(out.stdout)
    }

    #[cfg(unix)]
    #[test]
    fn decompresses_what_the_system_gzip_produces() {
        // Repetitive text exercises back-references; the random-ish tail
        // exercises literals. Together they force a dynamic Huffman block.
        let mut input = Vec::new();
        for i in 0..2000u32 {
            input.extend_from_slice(format!("line {i}: the quick brown fox\n").as_bytes());
        }
        for i in 0..4096u32 {
            input.push((i.wrapping_mul(2654435761) >> 13) as u8);
        }
        let Some(gz) = gzip_via_system(&input) else {
            eprintln!("system gzip unavailable; skipping");
            return;
        };
        assert_eq!(gunzip(&gz).unwrap(), input);
    }

    #[cfg(unix)]
    #[test]
    fn detects_a_corrupted_payload_through_the_crc() {
        let input = b"the rootfs must not be silently truncated".repeat(64);
        let Some(mut gz) = gzip_via_system(&input) else {
            return;
        };
        // Flip a bit in the trailer's CRC.
        let n = gz.len();
        gz[n - 5] ^= 0x01;
        let err = gunzip(&gz).unwrap_err().to_string();
        assert!(err.contains("CRC32") || err.contains("length"), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn handles_an_empty_payload() {
        let Some(gz) = gzip_via_system(b"") else {
            return;
        };
        assert_eq!(gunzip(&gz).unwrap(), b"");
    }
}
