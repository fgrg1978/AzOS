// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A file sector the device would not store moves, with the rest of its cluster, to a new cluster, and the old cluster is marked
//! bad in the FAT: no later mount reads what it held, and no allocation hands it out again.

use super::*;

/// Passes of [`remap_given_up`] that looked for what names a sector's cluster: each reads the whole FAT and walks the tree.
pub static GIVEN_UP_PASSES: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// Every sector given up so far moved. `cut`: one that cannot move ends its file before its cluster, where that
/// loses no other byte. `true` when a pass ran.
/// A sync after a pass that left a sector skips the next one until another sector is noted, or, if there was no room or the cluster
/// was held, until the FAT changes. Takes every write turn, then the mutation claim: the caller holds neither.
pub(super) fn remap_given_up(v: &'static Vol, cut: bool) -> bool {
    use core::sync::atomic::Ordering::{Acquire, Relaxed};
    if !v.given_up.any() || fat32_read_only_on(v) || cfg!(feature = "fat-bad-sector-stays-canary") { return false; }
    if !cut && v.given_up.stuck(v.free_gen.load(Acquire)) { return false; }
    let _raw = v.raw.all();
    let _m = mutation_claim(v);
    let noted = v.given_up.noted();
    GIVEN_UP_PASSES.fetch_add(1, Relaxed);
    let (mut left, mut waits_for_fat) = (false, false);
    for lba in v.given_up.sectors().into_iter().filter(|&s| s != 0) {
        // Moved already, with a neighbour in its cluster.
        let Some(bytes) = v.given_up.bytes_of(lba) else { continue };
        let done = Spot::of(v, lba).map_err(Stays::from).and_then(|at| {
            move_cluster(v, &at, lba, &bytes).or_else(|why| if cut { cut_before(v, &at).map_err(|()| why) } else { Err(why) })?;
            v.given_up.written(u64::from(at.first), at.spc);
            Ok(())
        });
        left |= done.is_err();
        waits_for_fat |= matches!(done, Err(Stays::NoRoom | Stays::Held));
    }
    if left { v.given_up.stuck_since(waits_for_fat.then(|| v.free_gen.load(Acquire)), noted); }
    true
}

/// Why a cluster did not move.
enum Stays {
    /// No free cluster: a free one changes that.
    NoRoom,
    /// In a chain held for a later free, which the medium may still name: its release marks the cluster bad.
    Held,
    /// Something did not read or write, or it is not one thing that names it. No write to the FAT changes that.
    Broken,
}

impl From<()> for Stays {
    fn from((): ()) -> Stays { Stays::Broken }
}

/// The cluster a data sector lies in.
struct Spot {
    cluster: u32,
    first: u32,
    spc: u32,
}

impl Spot {
    fn of(v: &'static Vol, lba: u64) -> Result<Spot, ()> {
        let (spc, data_start, data_clusters) = {
            let fv = v.fat32.lock();
            (fv.secs_per_clus, fv.data_start, fv.data_clusters)
        };
        if spc == 0 { return Err(()); }
        let rel = u32::try_from(lba).ok().and_then(|s| s.checked_sub(data_start)).ok_or(())?;
        if rel / spc >= data_clusters { return Err(()); }
        let cluster = rel / spc + FAT32_FIRST_DATA_CLUSTER;
        let first = cluster_first_sector(data_start, cluster, spc).ok_or(())?;
        Ok(Spot { cluster, first, spc })
    }
}

/// The one thing that names a cluster: the FAT entry before it, a directory entry `(sector, offset, size)` for the first of a chain,
/// or an open handle whose entry is still behind.
enum Link {
    Fat(u32),
    Entry(u32, u16, u32),
    Handle,
    Nothing,
}

/// `Broken`: two things name it (a damaged volume), so what is done for one would take it from the other, or not all could be read.
fn link_of(v: &'static Vol, cluster: u32) -> Result<Link, Stays> {
    if held_reaches(v, cluster)? { return Err(Stays::Held); }
    let handle = v.open_files.lock().iter().any(|e| e.in_use && e.first_cluster == cluster);
    match (fat_predecessor(v, cluster)?, entry_naming(v, cluster)?) {
        (Some(p), None) if !handle => Ok(Link::Fat(p)),
        (None, Some((s, o, size))) => Ok(Link::Entry(s, o, size)),
        (None, None) => Ok(if handle { Link::Handle } else { Link::Nothing }),
        _ => Err(Stays::Broken),
    }
}

/// A held chain reaches `cluster`, or one is being freed and may have. Its durable entry or a journal record may still name it.
fn held_reaches(v: &'static Vol, cluster: u32) -> Result<bool, ()> {
    let Some(before) = held_firsts(v) else { return Ok(true) };
    let (fat_sz32, data_clusters) = {
        let fv = v.fat32.lock();
        (fv.fat_sz32, fv.data_clusters)
    };
    for &first in before.iter().filter(|&&f| f != 0) {
        let mut walk = ChainWalk::for_volume(fat_sz32, data_clusters);
        let mut c = first;
        while (FAT32_FIRST_DATA_CLUSTER..FAT32_BAD).contains(&c) && walk.visit(c) {
            if c == cluster { return Ok(true); }
            c = fat32_next_cluster(v, c)?;
        }
    }
    // A release that began during the walk may have cut it short.
    Ok(held_firsts(v) != Some(before))
}

/// The epoch of a held chain being freed now: no release takes it again, no hold takes its slot, and the pass waits for it.
pub(super) const RELEASING: u64 = u64::MAX;

/// Frees the held chain at `first`, then gives its slot back.
pub(super) fn release_one(v: &'static Vol, first: u32) {
    leak_on_err(v, free_chain_unlocked(v, first));
    if let Some(s) = v.held.lock().iter_mut().find(|s| s.first == first && s.epoch == RELEASING) {
        *s = HeldChain { first: 0, clusters: 0, epoch: 0 };
    }
}

/// First clusters of the held chains. `None` while one is being freed.
fn held_firsts(v: &'static Vol) -> Option<[u32; HELD_SLOTS]> {
    let h = v.held.lock();
    if h.iter().any(|s| s.first != 0 && s.epoch == RELEASING) { return None; }
    let mut out = [0; HELD_SLOTS];
    for (o, s) in out.iter_mut().zip(h.iter()) { *o = s.first; }
    Some(out)
}

/// A freed cluster's FAT entry: bad when a sector of it was given up, so no allocation hands it out.
pub(super) fn freed_entry(v: &'static Vol, cluster: u32) -> u32 {
    if !v.given_up.any() { return 0; }
    let (spc, data_start) = {
        let fv = v.fat32.lock();
        (fv.secs_per_clus, fv.data_start)
    };
    match cluster_first_sector(data_start, cluster, spc) {
        Some(first) if v.given_up.covers(u64::from(first), spc) => FAT32_BAD,
        _ => 0,
    }
}

/// The handles that start at `old` start at `new`. One whose entry is behind writes `new` there on sync or close.
fn retarget_handles(v: &'static Vol, old: u32, new: u32) {
    for e in v.open_files.lock().iter_mut().filter(|e| e.in_use && e.first_cluster == old) {
        e.first_cluster = new;
    }
}

/// The data cluster whose FAT entry is `cluster`. `Err`: more than one. Reads the whole FAT, past the cache: a bad sector is rare.
fn fat_predecessor(v: &'static Vol, cluster: u32) -> Result<Option<u32>, ()> {
    let (fat_start, fat_sz32, data_clusters) = {
        let fv = v.fat32.lock();
        (fv.fat_start, fv.fat_sz32, fv.data_clusters)
    };
    let sectors = (data_clusters + FAT32_FIRST_DATA_CLUSTER).div_ceil(FAT32_ENTRIES_PER_SECTOR).min(fat_sz32);
    let mut buf = [0u8; SECTOR_SIZE];
    let mut found = None;
    for s in 0..sectors {
        read_sector_with(v, fat_start.checked_add(s).ok_or(())?, &mut buf, false)?;
        for p in s * FAT32_ENTRIES_PER_SECTOR..(s + 1) * FAT32_ENTRIES_PER_SECTOR {
            let data = p >= FAT32_FIRST_DATA_CLUSTER && p - FAT32_FIRST_DATA_CLUSTER < data_clusters;
            if data && p != cluster && fat_entry_in(&buf, p) & 0x0FFF_FFFF == cluster && found.replace(p).is_some() { return Err(()); }
        }
    }
    Ok(found)
}

/// The file entry whose chain starts at `cluster`, from the root down. `Err`: more than one, or a directory's. No more directories
/// than clusters: a crafted loop ends.
fn entry_naming(v: &'static Vol, cluster: u32) -> Result<Option<(u32, u16, u32)>, ()> {
    let (root, data_clusters) = {
        let fv = v.fat32.lock();
        (fv.root_cluster, fv.data_clusters)
    };
    let mut dirs = alloc::vec::Vec::new();
    dirs.try_reserve(1).map_err(|_| ())?;
    dirs.push(root);
    let mut left = data_clusters;
    let mut found = None;
    while let Some(dir) = dirs.pop() {
        left = left.checked_sub(1).ok_or(())?;
        for_each_child(v, dir, |sector, off, first, is_dir| {
            if first == cluster && (is_dir || found.replace((sector, off)).is_some()) { return Err(()); }
            if is_dir {
                dirs.try_reserve(1).map_err(|_| ())?;
                dirs.push(first);
            }
            Ok(())
        })?;
    }
    let Some((sector, off)) = found else { return Ok(None) };
    let mut buf = [0u8; SECTOR_SIZE];
    read_sector(v, sector, &mut buf)?;
    let at = off as usize + DIRENT_OFF_FILE_SIZE;
    let size = u32::from_le_bytes(buf[at..at + 4].try_into().map_err(|_| ())?);
    Ok(Some((sector, off, size)))
}

/// The cluster's bytes into a new one, the new one into the chain in its place, then the old one marked bad. Each step behind a
/// barrier, so a cut leaves the old chain, or the new one whole: never a link to bytes not yet there.
fn move_cluster(v: &'static Vol, at: &Spot, lba: u64, bytes: &[u8; SECTOR_SIZE]) -> Result<(), Stays> {
    let next = fat32_next_cluster(v, at.cluster)?;
    let link = link_of(v, at.cluster)?;
    // Freed, or a chain nothing names: nobody reads it, and nobody may be given it.
    if matches!(link, Link::Nothing) {
        if next != FAT32_BAD { fat32_write_fat_entry(v, at.cluster, FAT32_BAD)?; }
        return Ok(());
    }
    // Named, but free or bad in the FAT: a damaged volume.
    if next < FAT32_FIRST_DATA_CLUSTER || next == FAT32_BAD { return Err(Stays::Broken); }
    let new = fat32_alloc_cluster_on(v).map_err(|()| Stays::NoRoom)?;
    if copy_cluster(v, at, new, lba, bytes).is_err() {
        leak_on_err(v, fat32_write_fat_entry(v, new, 0));
        return Err(Stays::Broken);
    }
    let moved = (|| {
        journal_barrier_or_unsupported(v)?;
        fat32_write_fat_entry(v, new, next)?;
        journal_barrier_or_unsupported(v)?;
        match link {
            Link::Fat(p) => fat32_write_fat_entry(v, p, new)?,
            Link::Entry(sector, off, size) => {
                fat32_update_dirent_clus_size(v, sector, off, new, size)?;
                retarget_handles(v, at.cluster, new);
            }
            Link::Handle => retarget_handles(v, at.cluster, new),
            Link::Nothing => return Err(()),
        }
        journal_barrier_or_unsupported(v)?;
        forget_lines(v, at);
        fat32_write_fat_entry(v, at.cluster, FAT32_BAD)
    })();
    leak_on_err(v, moved);
    if moved.is_ok() { azos_records::kwarn!("[FAT32] sector {} is bad: cluster {} moved to {}", lba, at.cluster, new); }
    moved.map_err(Stays::from)
}

/// The old cluster's cached sectors, once the link to the new one is behind a barrier. Their bytes moved with the rest; a dirty one would
/// go to the bad sector, fail, and be given up again. One in a write-back run is let finish first.
fn forget_lines(v: &'static Vol, at: &Spot) {
    if !wb_active(v) { return; }
    let _wb = wb_claim(v);
    v.sector_cache.lock().invalidate_range(u64::from(at.first), u64::from(at.spc));
}

/// Newer bytes in the cache first, then the ones given up, then the device. A sector that does not read stops the move.
fn copy_cluster(v: &'static Vol, at: &Spot, new: u32, lba: u64, bytes: &[u8; SECTOR_SIZE]) -> Result<(), ()> {
    let data_start = v.fat32.lock().data_start;
    let to = cluster_first_sector(data_start, new, at.spc).ok_or(())?;
    let mut buf = [0u8; SECTOR_SIZE];
    for s in 0..at.spc {
        let from = at.first + s;
        if !v.sector_cache.lock().lookup(u64::from(from), &mut buf) {
            match v.given_up.bytes_of(u64::from(from)) {
                Some(b) => buf = b,
                None if u64::from(from) == lba => buf = *bytes,
                None => read_sector_with(v, from, &mut buf, false)?,
            }
        }
        write_data_sector(v, to + s, &buf)?;
    }
    Ok(())
}

/// No cluster took its place: the file ends before it, and it is marked bad. A read past the cut fails. Only where the file loses
/// nothing but the sectors given up: `Err` leaves it whole, with the device's old bytes in them.
fn cut_before(v: &'static Vol, at: &Spot) -> Result<(), ()> {
    match link_of(v, at.cluster).map_err(|_| ())? {
        Link::Fat(p) if only_given_up(v, at)? => fat32_write_fat_entry(v, p, FAT32_END_OF_CHAIN)?,
        Link::Nothing => {}
        // An entry with no cluster would be an empty file, with no error to its reader.
        Link::Fat(_) | Link::Entry(..) | Link::Handle => return Err(()),
    }
    journal_barrier_or_unsupported(v)?;
    // The given-up bytes are off the file now.
    for told in [&v.lost, &v.unwritten] { told.store(true, core::sync::atomic::Ordering::Relaxed); }
    fat32_write_fat_entry(v, at.cluster, FAT32_BAD)?;
    azos_records::kwarn!("[FAT32] sector {} is bad and no cluster took its place: the file ends before it", at.first);
    Ok(())
}

/// Every sector of the cluster was given up, and the chain ends there.
fn only_given_up(v: &'static Vol, at: &Spot) -> Result<bool, ()> {
    let ends = fat32_next_cluster(v, at.cluster)? >= FAT32_EOC;
    Ok(ends && (at.first..at.first + at.spc).all(|s| v.given_up.covers(u64::from(s), 1)))
}
