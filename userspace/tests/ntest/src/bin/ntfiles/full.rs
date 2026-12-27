// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The RAM volume filled to its last entry and to its last byte.

use azos_abi::call_error::{FsError, IoError};
use azos_libsys as sys;
use ntest::Tap;
use sys::fs;
use sys::targets::{Dir, File};
use sys::{Cap, CapRef};

use crate::record::{file_size, holds, numbered, ram_dir, room, say, write_rec, MAKE, RW};

pub fn run(t: &mut Tap) {
    let Some(dir) = ram_dir() else {
        t.check(b"full: the row's directory on the RAM volume", false, -1);
        return;
    };
    entries(t, dir);
    data(t, dir);
}

/// Files are made until the mount's entry table is full: the next create is `NoSpace`, exactly as many were made as
/// statfs said, each made file reads back its own record, and the entries come back after the unlinks. Kernel fault: a
/// full table that hands out a used entry. Canary `tmpfs-bound-canary`.
fn entries(t: &mut Tap, dir: CapRef<'_, Dir>) {
    let free = room(dir).map_or(0, |r| r.entries);
    let mut name = [0u8; 16];
    let (mut made, mut refusal) = (0u32, 0isize);
    while refusal == 0 && u64::from(made) <= free {
        match fs::open_at(dir, numbered(&mut name, b'e', made), MAKE) {
            Ok(f) if write_rec(f.as_ref(), 0, b'E', made) => made += 1,
            Ok(_) => refusal = sys::E_INVAL,
            Err(e) => refusal = e.word(),
        }
    }
    t.check(b"entries: the create after the last free entry is NoSpace", refusal == FsError::NoSpace.word(), refusal);
    t.check(b"entries: as many files were made as statfs said were free", free > 0 && u64::from(made) == free, made as isize);
    let mut whole = 0u32;
    for i in 0..made {
        let f = fs::open_at(dir, numbered(&mut name, b'e', i), RW);
        whole += u32::from(f.is_ok_and(|f| holds(f.as_ref(), 0, b'E', i)));
    }
    t.check(b"entries: every file made before the refusal reads back whole", whole == made, whole as isize);
    for i in 0..made {
        let _ = fs::unlink_at(dir, numbered(&mut name, b'e', i));
    }
    let back = room(dir).map_or(0, |r| r.entries);
    t.check(b"entries: the entries come back after the unlinks", back == free, back as isize);
}

fn data_byte(file: usize, at: u64) -> u8 {
    ((at as u32).wrapping_mul(2_654_435_761) >> 13) as u8 ^ (file as u8).wrapping_mul(37) ^ (at >> 12) as u8
}

const CHUNK: usize = 4096;
/// Below the descriptors one task may hold (`FDS_PER_TASK`, half of `MAX_FDS`): every file stays open at once, and the size
/// of each makes the refusal come at the last file at the latest, so no open is refused before the volume is full.
const DATA_FILES: usize = {
    let per_task = azos_limits::MAX_FDS / 2;
    if per_task < 12 { per_task } else { 12 }
};

/// Files are written until a write is refused: the refusal is `NoSpace`, the mount took no more than statfs said was free,
/// every earlier file reads back whole at its size through its own handle, and the room comes back after the unlinks. The files
/// stay open, so `/tmp`, which drops a closed file to make room, may take none. Kernel faults: a refused or short write that frees
/// or changes an older file, an open file dropped for its room, a write past the stated room. Mutant: `evict_oldest` takes a file
/// with `refs`.
fn data(t: &mut Tap, dir: CapRef<'_, Dir>) {
    let free = room(dir).map_or(0, |r| r.bytes);
    let share = (DATA_FILES as u64).saturating_sub(2).max(1);
    let per = (free / share).max(256 * 1024).next_multiple_of(CHUNK as u64);
    let mut held = [const { None::<Cap<File>> }; DATA_FILES];
    let mut sizes = [0u64; DATA_FILES];
    let (mut taken, mut refusal, mut files) = (0u64, 0isize, 0usize);
    let mut name = [0u8; 16];
    let mut buf = [0u8; CHUNK];
    for (i, (slot, size)) in held.iter_mut().zip(&mut sizes).enumerate() {
        let f = match fs::open_at(dir, numbered(&mut name, b'd', i as u32), MAKE) {
            Ok(f) => &*slot.insert(f),
            Err(e) => {
                refusal = e.word();
                break;
            }
        };
        files = i + 1;
        while *size < per && refusal == 0 && taken <= free {
            for (k, b) in buf.iter_mut().enumerate() {
                *b = data_byte(i, *size + k as u64);
            }
            match fs::write_at(f.as_ref(), *size, &buf) {
                Ok(0) => refusal = sys::E_INVAL,
                Ok(n) => {
                    *size += n as u64;
                    taken += n as u64;
                }
                Err(e) => refusal = e.word(),
            }
        }
        if refusal != 0 || taken > free {
            break;
        }
    }
    say(b"files: full: statfs free ", &[free as i64, per as i64, taken as i64, files as i64, refusal as i64]);
    t.check(b"full: the write that does not fit is NoSpace", refusal == IoError::NoSpace.word(), refusal);
    t.check(b"full: the mount took no more than statfs said was free", taken > 0 && taken <= free, taken as isize);
    let mut whole = 0usize;
    for (i, (f, &size)) in held[..files].iter().zip(&sizes).enumerate() {
        let Some(f) = f else { continue };
        let mut at = 0u64;
        let mut same = file_size(f.as_ref()) == Some(size);
        while same && at < size {
            match fs::read_at(f.as_ref(), at, &mut buf) {
                Ok(n) if n > 0 => {
                    same = buf[..n].iter().enumerate().all(|(k, &b)| b == data_byte(i, at + k as u64));
                    at += n as u64;
                }
                _ => same = false,
            }
        }
        whole += usize::from(same);
    }
    t.check(b"full: every file written before the refusal reads back whole at its size", whole == files, whole as isize);
    drop(held);
    for i in 0..files {
        let _ = fs::unlink_at(dir, numbered(&mut name, b'd', i as u32));
    }
    let back = room(dir).map_or(0, |r| r.bytes);
    t.check(b"full: the room comes back after the unlinks", back >= free, back as isize);
}
