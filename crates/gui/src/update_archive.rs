//! Strictly bounded, zero-dependency portable ZIP verifier and extractor.
//!
//! Enforces:
//! - exact 6-file bundle allowlist (`yokaze.exe`, `yokaze-service.exe`,
//!   `yokaze-cli.exe`, `wintun.dll`, `WINTUN-LICENSE.txt`, `THIRD_PARTY.md`);
//! - zero path traversal, duplicates, symlinks, or extra entries;
//! - exact IEEE CRC-32 verification for Stored (0) and DEFLATE (8) entries;
//! - AMD64 PE32+ header checks on all 4 binaries;
//! - pinned official signed AMD64 Wintun SHA-256 verification;
//! - embedded `yokaze-service.exe` SHA-256 pin inside `yokaze.exe`.

use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;

pub(crate) const BUNDLE_FILES: [&str; 6] = [
    "yokaze.exe",
    "yokaze-service.exe",
    "yokaze-cli.exe",
    "wintun.dll",
    "WINTUN-LICENSE.txt",
    "THIRD_PARTY.md",
];
const PE_FILES: [&str; 4] = [
    "yokaze.exe",
    "yokaze-service.exe",
    "yokaze-cli.exe",
    "wintun.dll",
];
pub(crate) const WINTUN_SHA256: &str =
    "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce";
const MAX_ZIP_BYTES: usize = 512 * 1024 * 1024;
const MAX_TOTAL_UNCOMPRESSED: usize = 512 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct VerifiedBundleInventory {
    pub(crate) sha256: BTreeMap<String, String>,
    pub(crate) sizes: BTreeMap<String, u64>,
}

fn u16_le(buf: &[u8], off: usize) -> io::Result<u16> {
    let slice = buf
        .get(off..off + 2)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "truncated zip u16"))?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn u32_le(buf: &[u8], off: usize) -> io::Result<u32> {
    let slice = buf
        .get(off..off + 4)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "truncated zip u32"))?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

pub(crate) fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

pub(crate) fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

pub(crate) fn verify_amd64_pe(bytes: &[u8], name: &str) -> io::Result<()> {
    if bytes.len() < 64 || &bytes[..2] != b"MZ" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("missing DOS header in {name}"),
        ));
    }
    let pe_off = u32_le(bytes, 60)? as usize;
    if !(64..=1024 * 1024).contains(&pe_off) || pe_off + 26 > bytes.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid PE header offset in {name}"),
        ));
    }
    if &bytes[pe_off..pe_off + 4] != b"PE\0\0"
        || u16_le(bytes, pe_off + 4)? != 0x8664
        || u16_le(bytes, pe_off + 20)? < 2
        || u16_le(bytes, pe_off + 24)? != 0x020B
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("expected AMD64 PE32+ binary for {name}"),
        ));
    }
    Ok(())
}

// --- Pure safe Rust RFC 1951 DEFLATE decompressor (bounded) ---

struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
    bit_buf: u32,
    bit_count: u8,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            bit_buf: 0,
            bit_count: 0,
        }
    }

    fn read_bits(&mut self, count: u8) -> io::Result<u32> {
        while self.bit_count < count {
            let b = *self.data.get(self.pos).ok_or_else(|| {
                io::Error::new(io::ErrorKind::UnexpectedEof, "truncated deflate stream")
            })?;
            self.pos += 1;
            self.bit_buf |= u32::from(b) << self.bit_count;
            self.bit_count += 8;
        }
        let mask = (1u32 << count) - 1;
        let val = self.bit_buf & mask;
        self.bit_buf >>= count;
        self.bit_count -= count;
        Ok(val)
    }

    fn align_byte(&mut self) {
        let discard = self.bit_count % 8;
        self.bit_buf >>= discard;
        self.bit_count -= discard;
    }

    fn read_u16_aligned(&mut self) -> io::Result<u16> {
        self.align_byte();
        let lo = self.read_bits(8)? as u16;
        let hi = self.read_bits(8)? as u16;
        Ok(lo | (hi << 8))
    }

    fn read_aligned_bytes(
        &mut self,
        len: usize,
        out: &mut Vec<u8>,
        max_out: usize,
    ) -> io::Result<()> {
        self.align_byte();
        if out.len().saturating_add(len) > max_out {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "deflate output exceeds declared size",
            ));
        }
        let mut remaining = len;
        while remaining > 0 && self.bit_count >= 8 {
            out.push((self.bit_buf & 0xFF) as u8);
            self.bit_buf >>= 8;
            self.bit_count -= 8;
            remaining -= 1;
        }
        let end = self.pos.checked_add(remaining).ok_or_else(|| {
            io::Error::new(io::ErrorKind::UnexpectedEof, "truncated stored block")
        })?;
        let slice = self.data.get(self.pos..end).ok_or_else(|| {
            io::Error::new(io::ErrorKind::UnexpectedEof, "truncated stored block")
        })?;
        out.extend_from_slice(slice);
        self.pos = end;
        Ok(())
    }
}

struct Huffman {
    counts: [u16; 16],
    symbols: Vec<u16>,
}

impl Huffman {
    fn from_lengths(lengths: &[u8]) -> io::Result<Self> {
        let mut counts = [0u16; 16];
        for &len in lengths {
            if len as usize >= counts.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid huffman code length",
                ));
            }
            if len > 0 {
                counts[len as usize] += 1;
            }
        }
        let mut offsets = [0u16; 16];
        let mut total = 0u16;
        for bits in 1..16 {
            offsets[bits] = total;
            total = total.checked_add(counts[bits]).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "huffman symbol overflow")
            })?;
        }
        let mut left = 1i32;
        for bits in 1..16 {
            left = (left << 1) - i32::from(counts[bits]);
            if left < 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "oversubscribed huffman tree",
                ));
            }
        }
        let mut symbols = vec![0u16; total as usize];
        for (sym, &len) in lengths.iter().enumerate() {
            if len > 0 {
                let idx = offsets[len as usize] as usize;
                offsets[len as usize] += 1;
                symbols[idx] = sym as u16;
            }
        }
        Ok(Self { counts, symbols })
    }

    fn decode(&self, reader: &mut BitReader<'_>) -> io::Result<u16> {
        let mut code = 0i32;
        let mut first = 0i32;
        let mut index = 0usize;
        for len in 1..16 {
            code |= reader.read_bits(1)? as i32;
            let count = i32::from(self.counts[len]);
            if code - count < first {
                return self
                    .symbols
                    .get(index + (code - first) as usize)
                    .copied()
                    .ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidData, "huffman decode out of range")
                    });
            }
            index += count as usize;
            first = (first + count) << 1;
            code <<= 1;
        }
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid huffman code in deflate stream",
        ))
    }
}

fn fixed_tables() -> io::Result<(Huffman, Huffman)> {
    let mut lit = [0u8; 288];
    lit[0..144].fill(8);
    lit[144..256].fill(9);
    lit[256..280].fill(7);
    lit[280..288].fill(8);
    let dist = [5u8; 32];
    Ok((Huffman::from_lengths(&lit)?, Huffman::from_lengths(&dist)?))
}

fn dynamic_tables(reader: &mut BitReader<'_>) -> io::Result<(Huffman, Huffman)> {
    const ORDER: [usize; 19] = [
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
    ];
    let hlit = reader.read_bits(5)? as usize + 257;
    let hdist = reader.read_bits(5)? as usize + 1;
    let hclen = reader.read_bits(4)? as usize + 4;
    if hlit > 286 || hdist > 30 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid dynamic huffman header",
        ));
    }
    let mut cl_lens = [0u8; 19];
    for i in 0..hclen {
        cl_lens[ORDER[i]] = reader.read_bits(3)? as u8;
    }
    let cl_tree = Huffman::from_lengths(&cl_lens)?;
    let total = hlit + hdist;
    let mut lengths = Vec::with_capacity(total);
    while lengths.len() < total {
        let sym = cl_tree.decode(reader)?;
        match sym {
            0..=15 => lengths.push(sym as u8),
            16 => {
                let prev = *lengths.last().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "repeat without previous length")
                })?;
                let repeat = reader.read_bits(2)? as usize + 3;
                if lengths.len() + repeat > total {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "code length overflow",
                    ));
                }
                lengths.resize(lengths.len() + repeat, prev);
            }
            17 => {
                let repeat = reader.read_bits(3)? as usize + 3;
                if lengths.len() + repeat > total {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "zero repeat overflow",
                    ));
                }
                lengths.resize(lengths.len() + repeat, 0);
            }
            18 => {
                let repeat = reader.read_bits(7)? as usize + 11;
                if lengths.len() + repeat > total {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "long zero repeat overflow",
                    ));
                }
                lengths.resize(lengths.len() + repeat, 0);
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unexpected code-length symbol",
                ));
            }
        }
    }
    let lit = Huffman::from_lengths(&lengths[..hlit])?;
    let dist = Huffman::from_lengths(&lengths[hlit..])?;
    Ok((lit, dist))
}

fn inflate_raw(input: &[u8], expected_len: usize) -> io::Result<Vec<u8>> {
    const LEN_BASE: [usize; 29] = [
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115,
        131, 163, 195, 227, 258,
    ];
    const LEN_EXTRA: [u8; 29] = [
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
    ];
    const DIST_BASE: [usize; 30] = [
        1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
        2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
    ];
    const DIST_EXTRA: [u8; 30] = [
        0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12,
        13, 13,
    ];

    let mut reader = BitReader::new(input);
    let mut out = Vec::with_capacity(expected_len.min(1024 * 1024));
    loop {
        let bfinal = reader.read_bits(1)?;
        let btype = reader.read_bits(2)?;
        match btype {
            0 => {
                let len = reader.read_u16_aligned()?;
                let nlen = reader.read_u16_aligned()?;
                if len != !nlen {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "corrupt stored deflate block",
                    ));
                }
                reader.read_aligned_bytes(len as usize, &mut out, expected_len)?;
            }
            1 | 2 => {
                let (lit_tree, dist_tree) = if btype == 1 {
                    fixed_tables()?
                } else {
                    dynamic_tables(&mut reader)?
                };
                loop {
                    let sym = lit_tree.decode(&mut reader)?;
                    match sym {
                        0..=255 => {
                            if out.len() >= expected_len {
                                return Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "deflate output exceeds declared length",
                                ));
                            }
                            out.push(sym as u8);
                        }
                        256 => break,
                        257..=285 => {
                            let idx = (sym - 257) as usize;
                            let length = LEN_BASE[idx] + reader.read_bits(LEN_EXTRA[idx])? as usize;
                            let dsym = dist_tree.decode(&mut reader)? as usize;
                            if dsym >= 30 {
                                return Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "invalid deflate distance symbol",
                                ));
                            }
                            let dist =
                                DIST_BASE[dsym] + reader.read_bits(DIST_EXTRA[dsym])? as usize;
                            if dist == 0 || dist > out.len() {
                                return Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "deflate distance before start of output",
                                ));
                            }
                            if out.len().saturating_add(length) > expected_len {
                                return Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "deflate match exceeds declared length",
                                ));
                            }
                            for _ in 0..length {
                                let b = out[out.len() - dist];
                                out.push(b);
                            }
                        }
                        _ => {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "invalid deflate literal/length symbol",
                            ));
                        }
                    }
                }
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "reserved deflate block type",
                ));
            }
        }
        if bfinal != 0 {
            break;
        }
    }
    if out.len() != expected_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "inflated length does not match ZIP header",
        ));
    }
    Ok(out)
}

fn find_eocd(zip: &[u8]) -> io::Result<usize> {
    if zip.len() < 22 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "zip archive too small",
        ));
    }
    let min_pos = zip.len().saturating_sub(22 + 65535);
    for pos in (min_pos..=zip.len() - 22).rev() {
        if &zip[pos..pos + 4] == b"PK\x05\x06" {
            let comment_len = u16_le(zip, pos + 20)? as usize;
            if pos + 22 + comment_len == zip.len() {
                return Ok(pos);
            }
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "missing ZIP end-of-central-directory record",
    ))
}

/// Strictly validates a portable Yokaze ZIP archive and writes all 6 verified
/// files into `dest_dir` (which must be an existing, empty, non-reparse dir).
pub(crate) fn extract_and_verify_portable(
    reader: &mut dyn Read,
    dest_dir: &Path,
) -> io::Result<VerifiedBundleInventory> {
    extract_and_verify_portable_with_wintun(reader, dest_dir, WINTUN_SHA256)
}

fn extract_and_verify_portable_with_wintun(
    reader: &mut dyn Read,
    dest_dir: &Path,
    expected_wintun_sha: &str,
) -> io::Result<VerifiedBundleInventory> {
    let mut zip = Vec::new();
    reader
        .take(MAX_ZIP_BYTES as u64 + 1)
        .read_to_end(&mut zip)?;
    if zip.is_empty() || zip.len() > MAX_ZIP_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "portable ZIP size out of bounds",
        ));
    }

    let eocd = find_eocd(&zip)?;
    let disk_num = u16_le(&zip, eocd + 4)?;
    let cd_disk = u16_le(&zip, eocd + 6)?;
    let entries_disk = u16_le(&zip, eocd + 8)?;
    let entries_total = u16_le(&zip, eocd + 10)?;
    let cd_size = u32_le(&zip, eocd + 12)? as usize;
    let cd_offset = u32_le(&zip, eocd + 16)? as usize;

    if disk_num != 0
        || cd_disk != 0
        || entries_disk != entries_total
        || entries_total as usize != BUNDLE_FILES.len()
        || cd_offset.checked_add(cd_size).is_none_or(|end| end > eocd)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected ZIP central directory layout or entry count",
        ));
    }

    let allowed: BTreeSet<&str> = BUNDLE_FILES.into_iter().collect();
    let mut payloads: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut total_uncompressed: usize = 0;
    let mut cursor = cd_offset;

    for _ in 0..entries_total {
        if cursor + 46 > cd_offset + cd_size || &zip[cursor..cursor + 4] != b"PK\x01\x02" {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "corrupt ZIP central directory entry",
            ));
        }
        let flags = u16_le(&zip, cursor + 8)?;
        let method = u16_le(&zip, cursor + 10)?;
        let expected_crc = u32_le(&zip, cursor + 16)?;
        let comp_size = u32_le(&zip, cursor + 20)? as usize;
        let uncomp_size = u32_le(&zip, cursor + 24)? as usize;
        let name_len = u16_le(&zip, cursor + 28)? as usize;
        let extra_len = u16_le(&zip, cursor + 30)? as usize;
        let comment_len = u16_le(&zip, cursor + 32)? as usize;
        let ext_attr = u32_le(&zip, cursor + 38)?;
        let local_off = u32_le(&zip, cursor + 42)? as usize;

        // Reject encryption, ZIP64 sentinel values, or non-regular unix mode bits (e.g. symlink).
        if (flags & 1) != 0 || comp_size == u32::MAX as usize || uncomp_size == u32::MAX as usize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unsupported encrypted or ZIP64 entry",
            ));
        }
        let unix_mode = (ext_attr >> 16) & 0o170000;
        if unix_mode != 0 && unix_mode != 0o100000 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "non-regular file entry in portable ZIP",
            ));
        }

        let name_end = cursor + 46 + name_len;
        let next_cursor = name_end + extra_len + comment_len;
        if next_cursor > cd_offset + cd_size {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated ZIP entry metadata",
            ));
        }
        let name = std::str::from_utf8(&zip[cursor + 46..name_end])
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF8 ZIP entry name"))?;
        if !allowed.contains(name)
            || payloads.contains_key(name)
            || uncomp_size == 0
            || name.contains('/')
            || name.contains('\\')
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected, duplicate, or empty ZIP entry: {name}"),
            ));
        }
        total_uncompressed = total_uncompressed
            .checked_add(uncomp_size)
            .filter(|&v| v <= MAX_TOTAL_UNCOMPRESSED)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "portable ZIP uncompressed payload exceeds limit",
                )
            })?;

        // Validate matching local file header.
        if local_off + 30 > cd_offset || &zip[local_off..local_off + 4] != b"PK\x03\x04" {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid ZIP local file header",
            ));
        }
        let local_method = u16_le(&zip, local_off + 8)?;
        let local_name_len = u16_le(&zip, local_off + 26)? as usize;
        let local_extra_len = u16_le(&zip, local_off + 28)? as usize;
        let data_start = local_off + 30 + local_name_len + local_extra_len;
        let data_end = data_start.checked_add(comp_size).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "ZIP data offset overflow")
        })?;
        if local_method != method
            || data_end > cd_offset
            || zip.get(local_off + 30..local_off + 30 + local_name_len) != Some(name.as_bytes())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ZIP local header disagrees with central directory",
            ));
        }

        let compressed = &zip[data_start..data_end];
        let raw = match method {
            0 => {
                if comp_size != uncomp_size {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "stored ZIP entry size mismatch",
                    ));
                }
                compressed.to_vec()
            }
            8 => inflate_raw(compressed, uncomp_size)?,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unsupported ZIP compression method {method}"),
                ));
            }
        };

        if crc32_ieee(&raw) != expected_crc {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("CRC-32 mismatch for {name}"),
            ));
        }
        if PE_FILES.contains(&name) {
            verify_amd64_pe(&raw, name)?;
        }
        payloads.insert(name.to_owned(), raw);
        cursor = next_cursor;
    }

    if payloads.len() != BUNDLE_FILES.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "missing required files in portable ZIP",
        ));
    }

    let mut hashes = BTreeMap::new();
    let mut sizes = BTreeMap::new();
    for (name, bytes) in &payloads {
        hashes.insert(name.clone(), sha256_hex(bytes));
        sizes.insert(name.clone(), bytes.len() as u64);
    }

    if hashes.get("wintun.dll").map(String::as_str) != Some(expected_wintun_sha) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "wintun.dll does not match pinned official signed AMD64 hash",
        ));
    }
    let service_hash = hashes
        .get("yokaze-service.exe")
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing service binary"))?;
    let gui_bytes = payloads
        .get("yokaze.exe")
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing GUI binary"))?;
    if !gui_bytes
        .windows(service_hash.len())
        .any(|w| w == service_hash.as_bytes())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "yokaze.exe service SHA-256 pin does not match packaged yokaze-service.exe",
        ));
    }

    // Write all verified files into dest_dir using create_new + sync_all.
    for (name, bytes) in &payloads {
        let out_path = dest_dir.join(name);
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&out_path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }

    // Re-read written files to ensure destination directory matches in-memory hashes.
    for (name, expected_hash) in &hashes {
        let written = fs::read(dest_dir.join(name))?;
        if sha256_hex(&written) != *expected_hash {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                format!("extracted file readback mismatch for {name}"),
            ));
        }
    }

    Ok(VerifiedBundleInventory {
        sha256: hashes,
        sizes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn pe_stub(machine: u16) -> Vec<u8> {
        let mut code = vec![0u8; 128];
        code[0] = b'M';
        code[1] = b'Z';
        code[60..64].copy_from_slice(&64u32.to_le_bytes());
        code[64..68].copy_from_slice(b"PE\0\0");
        code[68..70].copy_from_slice(&machine.to_le_bytes());
        code[84..86].copy_from_slice(&2u16.to_le_bytes());
        code[88..90].copy_from_slice(&0x020Bu16.to_le_bytes());
        code
    }

    fn build_zip(entries: &[(&str, &[u8], u16, Option<&[u8]>)]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut cd = Vec::new();
        for &(name, raw, method, comp_override) in entries {
            let local_off = out.len() as u32;
            let comp = comp_override.unwrap_or(raw);
            let crc = crc32_ieee(raw);
            // Local file header
            out.extend_from_slice(b"PK\x03\x04");
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&method.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&crc.to_le_bytes());
            out.extend_from_slice(&(comp.len() as u32).to_le_bytes());
            out.extend_from_slice(&(raw.len() as u32).to_le_bytes());
            out.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(comp);

            // Central directory header
            cd.extend_from_slice(b"PK\x01\x02");
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&method.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&crc.to_le_bytes());
            cd.extend_from_slice(&(comp.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(raw.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(name.len() as u16).to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&local_off.to_le_bytes());
            cd.extend_from_slice(name.as_bytes());
        }
        let cd_off = out.len() as u32;
        let cd_size = cd.len() as u32;
        out.extend_from_slice(&cd);
        // EOCD
        out.extend_from_slice(b"PK\x05\x06");
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_off.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    #[test]
    fn extracts_verified_bundle_and_rejects_tampered_pe_or_pins() {
        let service = pe_stub(0x8664);
        let service_sha = sha256_hex(&service);
        let mut gui = pe_stub(0x8664);
        gui.extend_from_slice(service_sha.as_bytes());
        let cli = pe_stub(0x8664);
        let wintun = pe_stub(0x8664);
        let wintun_sha = sha256_hex(&wintun);
        let license = b"Wintun License".as_slice();
        let third_party = b"Third Party Notices".as_slice();

        let good_zip = build_zip(&[
            ("yokaze.exe", &gui, 0, None),
            ("yokaze-service.exe", &service, 0, None),
            ("yokaze-cli.exe", &cli, 0, None),
            ("wintun.dll", &wintun, 0, None),
            ("WINTUN-LICENSE.txt", license, 0, None),
            ("THIRD_PARTY.md", third_party, 0, None),
        ]);

        let dir = std::env::temp_dir().join(format!("yokaze-zip-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let inv =
            extract_and_verify_portable_with_wintun(&mut Cursor::new(&good_zip), &dir, &wintun_sha)
                .unwrap();
        assert_eq!(inv.sha256.len(), 6);
        assert_eq!(fs::read(dir.join("yokaze.exe")).unwrap(), gui);

        // Wrong Wintun pin must fail.
        let dir2 = std::env::temp_dir().join(format!("yokaze-zip-bad-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir2);
        fs::create_dir_all(&dir2).unwrap();
        assert!(
            extract_and_verify_portable_with_wintun(
                &mut Cursor::new(&good_zip),
                &dir2,
                &"0".repeat(64),
            )
            .is_err()
        );

        // ARM64 PE must fail.
        let arm_cli = pe_stub(0xAA64);
        let bad_arch_zip = build_zip(&[
            ("yokaze.exe", &gui, 0, None),
            ("yokaze-service.exe", &service, 0, None),
            ("yokaze-cli.exe", &arm_cli, 0, None),
            ("wintun.dll", &wintun, 0, None),
            ("WINTUN-LICENSE.txt", license, 0, None),
            ("THIRD_PARTY.md", third_party, 0, None),
        ]);
        assert!(
            extract_and_verify_portable_with_wintun(
                &mut Cursor::new(&bad_arch_zip),
                &dir2,
                &wintun_sha,
            )
            .is_err()
        );

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&dir2);
    }

    #[test]
    fn inflates_rfc1951_fixed_and_stored_deflate_blocks() {
        // Real RFC 1951 fixed-Huffman DEFLATE for "yokaze-yokaze-yokaze!" (21 bytes)
        // Stored block test:
        let raw = b"hello yokaze deflate";
        let mut stored = Vec::new();
        stored.push(0x01); // BFINAL=1, BTYPE=00
        stored.extend_from_slice(&(raw.len() as u16).to_le_bytes());
        stored.extend_from_slice(&(!(raw.len() as u16)).to_le_bytes());
        stored.extend_from_slice(raw);
        assert_eq!(inflate_raw(&stored, raw.len()).unwrap(), raw);

        // Real RFC 1951 fixed-Huffman (btype=1) raw DEFLATE for b"yokaze " * 8:
        let repeated = b"yokaze ".repeat(8);
        let deflated_fixed: &[u8] = &[
            0xab, 0xcc, 0xcf, 0x4e, 0xac, 0x4a, 0x55, 0xa8, 0x24, 0x95, 0x02, 0x00,
        ];
        assert_eq!(
            inflate_raw(deflated_fixed, repeated.len()).unwrap(),
            repeated
        );

        // Real RFC 1951 dynamic-Huffman (btype=2) raw DEFLATE (106 -> 816 bytes):
        let mut expected_dyn = Vec::new();
        for i in 0..12 {
            expected_dyn.extend_from_slice(
                format!("line-{i:03}: yokaze portable zip dynamic huffman verification payload!\n")
                    .as_bytes(),
            );
        }
        let deflated_dyn: &[u8] = &[
            0xad, 0xd2, 0x4d, 0x0e, 0x40, 0x30, 0x10, 0x06, 0xd0, 0xbd, 0x53, 0x8c, 0x03, 0x48,
            0x5a, 0xff, 0xdc, 0x66, 0xd0, 0xc6, 0x44, 0xb5, 0x8d, 0x20, 0xa9, 0xd3, 0x5b, 0x38,
            0x82, 0xef, 0x02, 0x6f, 0xf5, 0x9c, 0x78, 0x53, 0x28, 0xa5, 0x46, 0x4a, 0x61, 0xe3,
            0xc7, 0x50, 0x0c, 0xc7, 0xc9, 0x93, 0x33, 0xf4, 0x48, 0xa4, 0x25, 0x79, 0xde, 0x65,
            0xa6, 0xf5, 0xb2, 0x76, 0x67, 0x4f, 0xb7, 0x39, 0xc4, 0xca, 0xcc, 0xa7, 0x04, 0x4f,
            0x91, 0x93, 0x0b, 0xbc, 0xe4, 0x99, 0xfb, 0x0c, 0x0d, 0x30, 0x4a, 0x80, 0x51, 0x01,
            0x8c, 0x1a, 0x60, 0x34, 0x00, 0xa3, 0x05, 0x18, 0x1d, 0xc0, 0xe8, 0x01, 0xc6, 0xf0,
            0xdf, 0xd0, 0x80, 0xa7, 0xfa, 0xd7, 0xd3, 0x17,
        ];
        assert_eq!(
            inflate_raw(deflated_dyn, expected_dyn.len()).unwrap(),
            expected_dyn
        );
    }
}
