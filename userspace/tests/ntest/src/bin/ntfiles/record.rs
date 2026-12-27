// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The records the checks write, and the two directories of this row.

use azos_abi::invoke::ROOT_DIR_RESOURCE;
use azos_abi::syscall_nr::{STATFS_BYTES, STATFS_OFF_BFREE, STATFS_OFF_BSIZE, STATFS_OFF_FFREE, STATFS_OFF_TYPE};
use azos_libsys as sys;
use sys::fs;
use sys::targets::{Dir, File};
use sys::{CapRef, OpenFlags};

/// One record: a tag, a number, and bytes that only that pair gives. A zero record is no record.
pub const REC: usize = 64;

pub const RW: OpenFlags = OpenFlags::READ_WRITE;
pub const MAKE: OpenFlags = OpenFlags::READ_WRITE.union(OpenFlags::CREATE).union(OpenFlags::TRUNCATE);

/// File system types, as a statfs answers them.
const FAT32: u32 = 1;
const TMPFS: u32 = 2;

fn mix(tag: u8, seq: u32, i: usize) -> u8 {
    let x = u64::from(seq).wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ (u64::from(tag) << 56) ^ (i as u64).wrapping_mul(0x100_0000_01B3);
    (x >> ((i % 7) * 8)) as u8 ^ i as u8
}

pub fn rec(tag: u8, seq: u32) -> [u8; REC] {
    let mut r = [0u8; REC];
    r[0] = tag;
    r[1..5].copy_from_slice(&seq.to_le_bytes());
    for (i, b) in r.iter_mut().enumerate().skip(5) {
        *b = mix(tag, seq, i);
    }
    r
}

/// The tag and the number of a whole record.
pub fn parse(r: &[u8]) -> Option<(u8, u32)> {
    let tag = *r.first()?;
    if !tag.is_ascii_uppercase() || r.len() != REC {
        return None;
    }
    let seq = u32::from_le_bytes([r[1], r[2], r[3], r[4]]);
    (r[5..] == rec(tag, seq)[5..]).then_some((tag, seq))
}

pub fn is(r: &[u8], tag: u8, seq: u32) -> bool {
    parse(r) == Some((tag, seq))
}

/// The record at `slot`, or `None` when the read fails or comes back short.
pub fn read_rec(f: CapRef<'_, File>, slot: u64) -> Option<[u8; REC]> {
    let mut r = [0u8; REC];
    (fs::read_at(f, slot * REC as u64, &mut r) == Ok(REC)).then_some(r)
}

/// Does the file hold record (`tag`, `seq`) at `slot`?
pub fn holds(f: CapRef<'_, File>, slot: u64, tag: u8, seq: u32) -> bool {
    read_rec(f, slot).is_some_and(|r| is(&r, tag, seq))
}

pub fn write_rec(f: CapRef<'_, File>, slot: u64, tag: u8, seq: u32) -> bool {
    fs::write_at(f, slot * REC as u64, &rec(tag, seq)) == Ok(REC)
}

pub fn file_size(f: CapRef<'_, File>) -> Option<u64> {
    fs::stat(f).ok().map(|s| s.size)
}

/// A NUL-terminated name: `head` and the decimal digits of `n`.
pub fn numbered(out: &mut [u8; 16], head: u8, n: u32) -> &[u8] {
    out[0] = head;
    let mut at = 1;
    let mut unit = 1_000_000_000;
    while unit > 1 && n / unit == 0 {
        unit /= 10;
    }
    while unit != 0 {
        out[at] = b'0' + (n / unit % 10) as u8;
        at += 1;
        unit /= 10;
    }
    out[at] = 0;
    &out[..=at]
}

/// What a statfs says of the file system holding a directory.
pub struct Room {
    kind: u32,
    pub bytes: u64,
    pub entries: u64,
}

pub fn room(dir: CapRef<'_, Dir>) -> Option<Room> {
    let mut out = [0u8; STATFS_BYTES];
    fs::statfs_at(dir, b".\0", &mut out).ok()?;
    let u32_at = |o: usize| u32::from_le_bytes([out[o], out[o + 1], out[o + 2], out[o + 3]]);
    let u64_at = |o: usize| u64::from(u32_at(o)) | u64::from(u32_at(o + 4)) << 32;
    Some(Room {
        kind: u32_at(STATFS_OFF_TYPE),
        bytes: u64::from(u32_at(STATFS_OFF_BSIZE)).saturating_mul(u64_at(STATFS_OFF_BFREE)),
        entries: u64_at(STATFS_OFF_FFREE),
    })
}

/// The row's directory on a file system of type `kind`. The row grants one on each and no `/`, so neither names the other.
fn granted(kind: u32) -> Option<CapRef<'static, Dir>> {
    (1..fs::SEEDED_TREES).filter_map(|i| sys::caps::find::<Dir>(ROOT_DIR_RESOURCE + i).ok()).find(|&d| room(d).is_some_and(|r| r.kind == kind))
}

/// For each tree the row holds, its number and what its statfs answers: the file system's type, or the refusal's word.
pub fn say_trees() {
    for i in 1..fs::SEEDED_TREES {
        let Ok(d) = sys::caps::find::<Dir>(ROOT_DIR_RESOURCE + i) else { continue };
        let mut out = [0u8; STATFS_BYTES];
        let answer = match fs::statfs_at(d, b".\0", &mut out) {
            Ok(()) => i64::from(u32::from_le_bytes([out[STATFS_OFF_TYPE], out[STATFS_OFF_TYPE + 1], out[STATFS_OFF_TYPE + 2], out[STATFS_OFF_TYPE + 3]])),
            Err(e) => e.word() as i64,
        };
        say(b"files: names: tree, statfs ", &[i64::from(i), answer]);
    }
}

/// The scratch, on the RAM file system of `/tmp`.
pub fn ram_dir() -> Option<CapRef<'static, Dir>> {
    granted(TMPFS)
}

/// `/fat/NTEST.D`.
pub fn fat_dir() -> Option<CapRef<'static, Dir>> {
    granted(FAT32)
}

/// One line of the numbers a check decided on, for the log: `[NTEST] note <what>a b c`.
pub fn say(what: &[u8], numbers: &[i64]) {
    let mut l = ntest::Line::new();
    l.put(b"[NTEST] note ");
    l.put(what);
    for (i, &n) in numbers.iter().enumerate() {
        if i > 0 {
            l.put(b" ");
        }
        l.int(n);
    }
    l.end();
}
