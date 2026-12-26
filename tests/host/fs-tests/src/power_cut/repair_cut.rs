// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Overwrite, rename, truncate, append and unlink, write-back and write-through: one device write or flush fails at each step in turn,
//! the next operations go on over it, and the power is cut at each step. The disk puts the writes between two flushes on the medium in any
//! order, and a flush that fails can lose any of them. No cut leaves two names on one chain, a name over a free cluster or a leak the mount
//! does not give back, and what a sync said is there is there.

use super::super::vfs::{self, FileSystem as _};
use super::*;
use fs_test_drivers::{
    disk_fault_armed, disk_flush_fail_nth, disk_flushes, disk_lossy, disk_stats, disk_write_fail_clear, disk_write_fail_nth,
};
use std::collections::HashSet;
use std::hash::{DefaultHasher, Hash as _, Hasher as _};

const A: [u8; 11] = *b"A       DAT";
const B: [u8; 11] = *b"B       DAT";
const OTHER: [u8; 11] = *b"OTHER   DAT";
const OTHER_LEN: usize = 100;
/// More steps than any operation here has.
const MAX_STEPS: u32 = 200;
/// The images [`failed_step_then_cut_recovers`] may mount before its run time is a problem.
const MAX_MOUNTS: usize = 60_000;

/// `Append` is to `OTHER`, the rest is done to `A`.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Op { Overwrite, Rename, OpenTruncate, Empty, Trim, Unlink, Append }

const OPS: [Op; 7] = [Op::Overwrite, Op::Rename, Op::OpenTruncate, Op::Empty, Op::Trim, Op::Unlink, Op::Append];
/// Those whose record is replayed.
const REPLAYED: [Op; 3] = [Op::Overwrite, Op::Rename, Op::OpenTruncate];

#[derive(Clone, Copy, Debug)]
enum Fault { Write(u32), Flush(u32) }

/// What a failed flush does to the writes it was for: nothing, or it keeps only those of a mask ([`disk_lossy`]).
const LOSSES: [Option<u64>; 4] = [None, Some(0), Some(0x5555_5555_5555_5555), Some(0xAAAA_AAAA_AAAA_AAAA)];

fn key(name: &[u8]) -> vfs::InodeKey {
    fat32::FAT32_FS.key_for(name).expect("a legal name")
}

fn old_a() -> Vec<u8> { pattern(700, 0x11) }
fn old_b() -> Vec<u8> { pattern(300, 0x44) }
fn other() -> Vec<u8> { pattern(OTHER_LEN + 2 * SECTOR, 0x99) }

/// `A` of two clusters, `B` and `OTHER` of one.
fn image() -> Vec<u8> {
    remount(fresh_image());
    for (name, data) in [(&A, old_a()), (&B, old_b()), (&OTHER, other()[..OTHER_LEN].to_vec())] {
        assert_eq!(crate::root_io::write_file(name, &data), Ok(()));
    }
    assert_eq!(fat32::fat32_sync(), Ok(()));
    disk_durable_image()
}

fn run(op: Op) -> bool {
    match op {
        Op::Overwrite => crate::root_io::write_file(&A, &pattern(200, 0x66)).is_ok(),
        Op::Rename => crate::root_io::rename(&B, &A).is_ok(),
        Op::OpenTruncate => fat32::fat32_open(fat32::Volume::assume_mounted(), b"/A.DAT",
            fat32::open_flags::WRITE | fat32::open_flags::TRUNCATE).is_ok_and(|f| fat32::fat32_close(f).is_ok()),
        Op::Empty => fat32::FAT32_FS.truncate(&key(b"A.DAT"), 0).is_ok(),
        Op::Trim => fat32::FAT32_FS.truncate(&key(b"A.DAT"), 100).is_ok(),
        Op::Unlink => crate::root_io::unlink_root(&A).is_ok(),
        Op::Append => append(),
    }
}

/// `OTHER` whole. Done again, it writes the same bytes.
fn append() -> bool {
    let rest = &other()[OTHER_LEN..];
    fat32::FAT32_FS.write_at(&key(b"OTHER.DAT"), OTHER_LEN as u64, rest) == Ok(rest.len())
}

/// What write-back queued goes out, the frees held for a flush too.
pub(super) fn settle() {
    for _ in 0..8 {
        if fat32::fat32_writeback_dirty().0 == 0 { break; }
        let _ = fat32::fat32_writeback_now();
    }
}

/// `A` after `op`. `None`: no such file.
fn new_a(op: Op) -> Option<Vec<u8>> {
    match op {
        Op::Overwrite => Some(pattern(200, 0x66)),
        Op::Rename => Some(old_b()),
        Op::OpenTruncate | Op::Empty => Some(Vec::new()),
        Op::Trim => Some(old_a()[..100].to_vec()),
        Op::Unlink => None,
        Op::Append => Some(old_a()),
    }
}

/// `then`: `A` was removed and `OTHER` grown after `op`.
fn legal(op: Op, then: bool) -> Result<(), String> {
    let (a, b, o) = (read_back(b"/A.DAT"), read_back(b"/B.DAT"), read_back(b"/OTHER.DAT"));
    let is_old = a.as_ref() == Some(&old_a());
    if !is_old && a != new_a(op) && !(then && a.is_none()) {
        return Err(format!("A holds {:?} bytes", a.map(|v| v.len())));
    }
    match &b {
        Some(d) if *d != old_b() => return Err(format!("B holds {} bytes", d.len())),
        Some(_) if op == Op::Rename && a == new_a(op) => return Err("two names on one chain".into()),
        None if op != Op::Rename || is_old => return Err("B is gone".into()),
        _ => {}
    }
    match o {
        Some(d) if d == other()[..OTHER_LEN] || (then || op == Op::Append) && d == other() => Ok(()),
        o => Err(format!("OTHER holds {:?} bytes", o.map(|v| v.len()))),
    }
}

/// Mount `img` after a cut: whatever it was, it is served, replayed and sound.
fn recovers(img: Vec<u8>, op: Op, then: bool) -> Result<(), String> {
    remount(img);
    let after = disk_durable_image();
    if fat32::fat32_read_only() { return Err(format!("served read-only: {:?}", mount_report())); }
    let j = &after[fat32::JOURNAL_SECTOR as usize * SECTOR..][..SECTOR];
    if j[..4] == *b"JRNL" && j[4] != 0 { return Err(format!("journal state {} left", j[4])); }
    match leaked(&after)? {
        l if l.is_empty() => legal(op, then),
        l => Err(format!("clusters {l:?} leaked")),
    }
}

/// The writes of `epoch` that `on_medium` names, by their place in it.
fn put(img: &mut [u8], epoch: &[LogEntry], on_medium: impl Fn(usize) -> bool) {
    for (i, e) in epoch.iter().enumerate() {
        if let (LogEntry::Write(s, d), true) = (e, on_medium(i)) { img[*s as usize * SECTOR..][..SECTOR].copy_from_slice(d); }
    }
}

/// What a cut may leave of `log`, the state before it first. Between two flushes a disk writes in any order: up to each write in turn, each
/// write alone, and each one missing, which shows any two that needed a flush between them. Three images for a write, not all subsets.
fn cuts(start: &[u8], log: &[LogEntry]) -> Vec<Vec<u8>> {
    let mut out = vec![start.to_vec()];
    let mut base = start.to_vec();
    for epoch in log.split(|e| !matches!(e, LogEntry::Write(..))) {
        for i in 0..epoch.len() {
            let orders: [&dyn Fn(usize) -> bool; 3] = [&|k: usize| k <= i, &|k: usize| k == i, &|k: usize| k != i];
            for on_medium in orders {
                let mut img = base.clone();
                put(&mut img, epoch, on_medium);
                out.push(img);
            }
        }
        put(&mut base, epoch, |_| true);
    }
    out
}

/// Not in `seen` yet. A mount makes the same of the same image, so one is judged once.
fn is_new(seen: &mut HashSet<u64>, img: &[u8]) -> bool {
    let mut h = DefaultHasher::new();
    img.hash(&mut h);
    seen.insert(h.finish())
}

pub(super) fn pending(img: &[u8]) -> bool {
    let j = &img[fat32::JOURNAL_SECTOR as usize * SECTOR..][..SECTOR];
    j[..4] == *b"JRNL" && j[4] == 1
}

fn inject(f: Fault) {
    match f {
        Fault::Write(n) => disk_write_fail_nth(n),
        Fault::Flush(n) => disk_flush_fail_nth(n),
    }
}

/// Mutant: `fat-trim-in-one-epoch`.
#[test]
fn every_cut_old_or_new() {
    let _g = serial();
    for through in [false, true] {
        let _wt = through.then(crate::write_through);
        for op in OPS {
            println!("{op:?}, write-through {through}");
            cut_everywhere(image(), || assert!(run(op), "{op:?}"), |_| legal(op, false).map_err(|why| format!("{op:?}: {why}")));
        }
    }
}

/// Another file can take a cluster once it is free, and a replay names the entry anew over a chain that must still be its own.
///
/// Mutants: `fat-old-chain-before-the-commit`, `fat-free-before-the-clear-is-durable`.
#[test]
fn no_pending_over_freed_chain() {
    let _g = serial();
    for through in [false, true] {
        let _wt = through.then(crate::write_through);
        for op in REPLAYED {
            remount(image());
            let start = disk_durable_image();
            let old = chain(&start, &A).expect("premise: A is sound");
            assert_eq!(old.len(), 2);
            let _ = disk_take_log();
            assert!(run(op), "{op:?}");
            settle();
            let states = crash_states(&start, &disk_take_log());
            assert!(states.iter().any(|(_, _, img)| pending(img)), "{op:?}: no cut left a record");
            assert!(states.iter().any(|(_, _, img)| old.iter().all(|&c| fat(img, c) == 0)), "{op:?}: the old chain was not freed");
            for (k, mask, img) in states.iter().filter(|(_, _, img)| pending(img)) {
                assert!(old.iter().all(|&c| fat(img, c) != 0),
                    "{op:?}, write-through {through}, cut in epoch {k} subset {mask:#b}: the record outlived the free of {old:?}");
            }
        }
    }
}

/// Mutant: `fat-strand-not-kept`.
#[test]
fn failed_step_then_cut_recovers() {
    let _g = serial();
    let mut mounts = 0;
    for through in [false, true] {
        let _wt = through.then(crate::write_through);
        let base = image();
        for op in OPS {
            remount(base.clone());
            let (writes, flushes) = (disk_stats().1, disk_flushes());
            assert!(run(op), "{op:?}");
            settle();
            let (writes, flushes) = (disk_stats().1 - writes, disk_flushes() - flushes);
            assert!((1..MAX_STEPS).contains(&writes) && (1..MAX_STEPS).contains(&flushes), "{op:?}: {writes} writes, {flushes} flushes");
            let mut seen = HashSet::new();
            let lost = (0..flushes).flat_map(|n| LOSSES.map(|keep| (Fault::Flush(n), keep)));
            for (fault, keep) in (0..writes).map(|n| (Fault::Write(n), None)).chain(lost) {
                let what = format!("{op:?}, write-through {through}, {fault:?} failed, kept {keep:x?}");
                remount(base.clone());
                let start = disk_durable_image();
                let _ = disk_take_log();
                if let Some(keep) = keep { disk_lossy(keep); }
                inject(fault);
                let _ = run(op);
                settle();
                disk_write_fail_clear();
                // What a user does next: neither may write over the record or into a cluster it frees.
                let _ = crate::root_io::unlink_root(&A);
                let durable = append() && fat32::fat32_sync().is_ok();
                settle();
                let end = disk_durable_image();
                for (at, img) in cuts(&start, &disk_take_log()).into_iter().enumerate() {
                    if !is_new(&mut seen, &img) { continue; }
                    mounts += 1;
                    if let Err(why) = recovers(img, op, true) { panic!("{what}, cut {at}: {why}"); }
                }
                if durable {
                    remount(end);
                    assert_eq!(read_back(b"/OTHER.DAT"), Some(other()), "{what}: the sync that passed lost bytes");
                }
            }
        }
    }
    println!("{mounts} cut images mounted");
    assert!(mounts < MAX_MOUNTS, "{mounts} mounts");
}

/// The mount that replays a record meets a failure itself: it serves the volume, and the next mount finishes.
#[test]
fn failed_replay_step_still_mounts() {
    let _g = serial();
    for through in [false, true] {
        let _wt = through.then(crate::write_through);
        for op in REPLAYED {
            remount(image());
            let start = disk_durable_image();
            let _ = disk_take_log();
            assert!(run(op), "{op:?}");
            settle();
            let mut seen = HashSet::new();
            let cut: Vec<_> = cuts(&start, &disk_take_log()).into_iter().filter(|img| pending(img) && is_new(&mut seen, img)).collect();
            assert!(cut.len() > 1, "{op:?}: a cut with the record alone, and one past the first entry");
            for img in &cut {
                let kinds = [(Fault::Write as fn(u32) -> Fault, None)].into_iter().chain(LOSSES.map(|keep| (Fault::Flush as fn(u32) -> Fault, keep)));
                for (kind, keep) in kinds {
                    for n in 0.. {
                        assert!(n < MAX_STEPS, "{op:?}: the mount has no end");
                        let what = format!("{op:?}, write-through {through}, {:?} failed, kept {keep:x?}", kind(n));
                        swap_medium(img.clone());
                        for s in 0..Geom::default().total_sectors as u32 { fat32::fat32_cache_invalidate(s); }
                        if let Some(keep) = keep { disk_lossy(keep); }
                        inject(kind(n));
                        assert_eq!(fat32::fat32_mount(), Ok(()), "{what}");
                        let past_the_end = disk_fault_armed();
                        disk_write_fail_clear();
                        if !fat32::fat32_read_only() {
                            if let Err(why) = legal(op, false) { panic!("{what}: {why}"); }
                        }
                        if let Err(why) = recovers(disk_durable_image(), op, false) { panic!("{what}, next mount: {why}"); }
                        if past_the_end { break; }
                    }
                }
            }
        }
    }
}
