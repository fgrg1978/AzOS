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
    if !v.given_up.any() || writers_wait(v) || cfg!(feature = "fat-bad-sector-stays-canary") { return false; }
    if !cut && v.given_up.stuck(v.free_gen.load(Acquire)) { return false; }
    let _raw = v.raw.all();
    let _m = mutation_claim(v);
    let noted = v.given_up.noted();
    GIVEN_UP_PASSES.fetch_add(1, Relaxed);
    let (mut left, mut waits_for_fat) = (false, false);
    // One for all the sectors with no bytes: the medium's list says which they are, and it may be crafted.
    let told = Budget::for_volume(v, &|| true);
    for lba in v.given_up.sectors().into_iter().filter(|&s| s != 0) {
        let bytes = v.given_up.bytes_of(lba);
        // Moved already, with a neighbour in its cluster.
        if bytes.is_none() && !v.given_up.covers(lba, 1) { continue; }
        // An earlier mount's: its bytes are gone and its loss was told. The file keeps its length, for a write to land there.
        let cut = cut && bytes.is_some();
        let own = Budget::for_volume(v, &|| true);
        let walk = if bytes.is_some() { &own } else { &told };
        let done = Spot::of(v, lba).map_err(Stays::from).and_then(|at| {
            move_cluster(v, &at, lba, bytes.as_ref(), walk).or_else(|why| if cut { cut_before(v, &at).map_err(|()| why) } else { Err(why) })?;
            v.given_up.written(u64::from(at.first), at.spc);
            Ok(())
        });
        left |= done.is_err();
        waits_for_fat |= matches!(done, Err(Stays::NoRoom | Stays::Held));
    }
    if left { v.given_up.stuck_since(waits_for_fat.then(|| v.free_gen.load(Acquire)), noted); }
    true
}

/// What one walk may still look at: links of a chain, directory sectors with the entries in them, and runs of the FAT.
pub(super) struct Budget<'a> {
    left: core::cell::Cell<u32>,
    /// Device requests, where the walk has a number of its own for them.
    asks: core::cell::Cell<u32>,
    turn: Turn<'a>,
}

impl<'a> Budget<'a> {
    /// Directories that fill many sectors of a small volume.
    const SPARE: u32 = 4096;
    /// Clusters whose worth of walking a volume gets: its size is its own claim, and writers may be waiting.
    const CLUSTERS_MAX: u32 = 1 << 20;

    /// The chains of a sound volume share no cluster, so together they are no longer than its clusters. On a crafted one they may be.
    fn for_clusters(clusters: u32, turn: Turn<'a>) -> Budget<'a> {
        let steps = clusters.min(Self::CLUSTERS_MAX) * 2 + Self::SPARE;
        Budget { left: core::cell::Cell::new(steps), asks: core::cell::Cell::new(u32::MAX), turn }
    }

    pub(super) fn for_volume(v: &'static Vol, turn: Turn<'a>) -> Budget<'a> {
        Budget::for_clusters(v.fat32.lock().data_clusters, turn)
    }

    fn spend(&self) -> Result<(), ()> {
        self.left.set(self.left.get().checked_sub(1).ok_or(())?);
        self.ask()
    }

    /// For a walk that gets its steps as it goes, and may ask the device `asks` times.
    pub(super) fn asking(asks: u32, turn: Turn<'a>) -> Budget<'a> {
        Budget { left: core::cell::Cell::new(0), asks: core::cell::Cell::new(asks), turn }
    }

    /// One request that is not a step.
    pub(super) fn ask(&self) -> Result<(), ()> {
        let asks = self.asks.get().checked_sub(1).ok_or(())?;
        if !(self.turn)() { return Err(()); }
        self.asks.set(asks);
        Ok(())
    }

    /// No request is left.
    pub(super) fn asked_out(&self) -> bool {
        self.asks.get() == 0
    }

    /// The sectors of `clusters` more.
    pub(super) fn grant(&self, clusters: u32, spc: u32) {
        self.left.set(self.left.get().saturating_add(clusters.saturating_mul(spc)));
    }
}

/// Bytes of directories a walk of the tree keeps for later.
const WAITING_MAX: usize = 256 * 1024;

pub(super) fn wait_turn<T>(dirs: &mut alloc::vec::Vec<T>, dir: T) -> Result<(), ()> {
    if dirs.len() >= WAITING_MAX / core::mem::size_of::<T>() { return Err(()); }
    dirs.try_reserve(1).map_err(|_| ())?;
    dirs.push(dir);
    Ok(())
}

/// `f(sector, offset, first cluster, is a directory)` for each child `dir` names that has a chain: not "." or "..", not an empty
/// file. `Err`: a broken chain, a sector that does not read, `left` spent, or `f`'s own.
pub(super) fn for_each_child(
    v: &'static Vol, dir: u32, left: &Budget, mut f: impl FnMut(u32, u16, u32, bool) -> Result<(), ()>,
) -> Result<(), ()> {
    let (spc, data_start, fat_sz32, data_clusters) = {
        let fv = v.fat32.lock();
        (fv.secs_per_clus, fv.data_start, fv.fat_sz32, fv.data_clusters)
    };
    let mut walk = ChainWalk::for_volume(fat_sz32, data_clusters);
    let mut cluster = dir;
    loop {
        let valid = cluster >= FAT32_FIRST_DATA_CLUSTER && cluster - FAT32_FIRST_DATA_CLUSTER < data_clusters;
        if !valid || !walk.visit(cluster) { return Err(()); }
        let first = cluster_first_sector(data_start, cluster, spc).ok_or(())?;
        for s in 0..spc {
            left.spend()?;
            let mut buf = [0u8; SECTOR_SIZE];
            read_sector(v, first + s, &mut buf)?;
            for e in 0..DIRENTS_PER_SECTOR {
                let off = e * DIRENT_SIZE;
                let lead = buf[off];
                if lead == DIRENT_MARK_END { return Ok(()); }
                if lead == DIRENT_MARK_DELETED { continue; }
                let attr = buf[off + DIRENT_OFF_ATTR];
                if attr == ATTR_LFN || attr & ATTR_VOLUME_ID != 0 { continue; }
                let is_dir = attr & ATTR_DIRECTORY != 0;
                // "." and ".." are not children. Any other dot name is.
                let dot = |n: &[u8]| buf[off..off + 11] == *n;
                if is_dir
                    && (dot(b".          ") || dot(b"..         ")
                        || (cfg!(feature = "fat-low-hardening-canary") && lead == b'.'))
                {
                    continue;
                }
                let hi = u16::from_le_bytes([buf[off + DIRENT_OFF_FST_CLUS_HI], buf[off + DIRENT_OFF_FST_CLUS_HI + 1]]);
                let lo = u16::from_le_bytes([buf[off + DIRENT_OFF_FST_CLUS_LO], buf[off + DIRENT_OFF_FST_CLUS_LO + 1]]);
                let c = ((hi as u32) << 16) | lo as u32;
                // An empty file names no cluster.
                if c == 0 { continue; }
                f(first + s, off as u16, c, is_dir)?;
            }
        }
        let next = fat32_next_cluster(v, cluster)?;
        if next >= FAT32_EOC { return Ok(()); }
        // 0 (a free cluster) fails `valid` at the top.
        cluster = next;
    }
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
pub(super) struct Spot {
    pub(super) cluster: u32,
    first: u32,
    spc: u32,
}

impl Spot {
    pub(super) fn of(v: &'static Vol, lba: u64) -> Result<Spot, ()> {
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

/// `Broken`: two things name it (a damaged volume), so what is done for one would take it from the other, or not all could be read, or
/// `left` was spent first.
fn link_of(v: &'static Vol, cluster: u32, left: &Budget) -> Result<Link, Stays> {
    if held_reaches(v, cluster, left)? { return Err(Stays::Held); }
    let handle = v.open_files.lock().iter().any(|e| e.in_use && e.first_cluster == cluster);
    match (fat_predecessor(v, cluster, left)?, entry_naming(v, cluster, left)?) {
        (Some(p), None) if !handle => Ok(Link::Fat(p)),
        (None, Some((s, o, size))) => Ok(Link::Entry(s, o, size)),
        (None, None) => Ok(if handle { Link::Handle } else { Link::Nothing }),
        _ => Err(Stays::Broken),
    }
}

/// A held chain reaches `cluster`, or one is being freed and may have. Its durable entry or a journal record may still name it.
fn held_reaches(v: &'static Vol, cluster: u32, left: &Budget) -> Result<bool, ()> {
    let Some(before) = held_firsts(v) else { return Ok(true) };
    for &first in before.iter().filter(|&&f| f != 0) {
        if chain_any(v, first, left, |c| c == cluster)? { return Ok(true); }
    }
    // A release that began during the walk may have cut it short.
    Ok(held_firsts(v) != Some(before))
}

/// `f` for each cluster of the chain at `first`, until one answers `true`.
pub(super) fn chain_any(v: &'static Vol, first: u32, left: &Budget, mut f: impl FnMut(u32) -> bool) -> Result<bool, ()> {
    let mut walk = {
        let fv = v.fat32.lock();
        ChainWalk::for_volume(fv.fat_sz32, fv.data_clusters)
    };
    let mut c = first;
    while (FAT32_FIRST_DATA_CLUSTER..FAT32_BAD).contains(&c) && walk.visit(c) {
        left.spend()?;
        if f(c) { return Ok(true); }
        c = fat32_next_cluster(v, c)?;
    }
    Ok(false)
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
fn fat_predecessor(v: &'static Vol, cluster: u32, left: &Budget) -> Result<Option<u32>, ()> {
    let (fat_start, fat_sz32, data_clusters) = {
        let fv = v.fat32.lock();
        (fv.fat_start, fv.fat_sz32, fv.data_clusters)
    };
    let sectors = (data_clusters + FAT32_FIRST_DATA_CLUSTER).div_ceil(FAT32_ENTRIES_PER_SECTOR).min(fat_sz32);
    let mut heap = alloc::vec::Vec::new();
    let mut small = [0u8; 2 * SECTOR_SIZE];
    let (scratch, run) = check_scratch(&mut heap, &mut small);
    let mut found = None;
    for s in (0..sectors).step_by(run as usize) {
        left.spend()?;
        let n = run.min(sectors - s);
        let part = &mut scratch[..n as usize * SECTOR_SIZE];
        read_run_cached(v, fat_start.checked_add(s).ok_or(())?, n, part, false)?;
        for (p, entry) in (s * FAT32_ENTRIES_PER_SECTOR..).zip(part.as_chunks::<4>().0) {
            let data = p >= FAT32_FIRST_DATA_CLUSTER && p - FAT32_FIRST_DATA_CLUSTER < data_clusters;
            let next = u32::from_le_bytes(*entry) & 0x0FFF_FFFF;
            if data && p != cluster && next == cluster && found.replace(p).is_some() { return Err(()); }
        }
    }
    Ok(found)
}

/// The file entry whose chain starts at `cluster`, from the root down. `Err`: more than one, or a directory's, or `left` was spent.
fn entry_naming(v: &'static Vol, cluster: u32, left: &Budget) -> Result<Option<(u32, u16, u32)>, ()> {
    let mut dirs = alloc::vec::Vec::new();
    let root = v.fat32.lock().root_cluster;
    wait_turn(&mut dirs, root)?;
    let mut found = None;
    while let Some(dir) = dirs.pop() {
        for_each_child(v, dir, left, |sector, off, first, is_dir| {
            if first == cluster && (is_dir || found.replace((sector, off)).is_some()) { return Err(()); }
            if is_dir { wait_turn(&mut dirs, first)?; }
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
/// barrier, so a cut leaves the old chain, or the new one whole: never a link to bytes not yet there. `None`: the bytes are gone, and
/// only a cluster free or bad in the FAT is dealt with, if nothing names it.
fn move_cluster(v: &'static Vol, at: &Spot, lba: u64, bytes: Option<&[u8; SECTOR_SIZE]>, left: &Budget) -> Result<(), Stays> {
    let next = fat32_next_cluster(v, at.cluster)?;
    // In use, no allocation takes it, and there are no bytes to move: what names it is not worth a walk of the FAT and the tree.
    if bytes.is_none() && !matches!(next, 0 | FAT32_BAD) { return Err(Stays::Broken); }
    let link = link_of(v, at.cluster, left)?;
    // Freed, or a chain nothing names: nobody reads it, and nobody may be given it.
    if matches!(link, Link::Nothing) {
        if next != FAT32_BAD { fat32_write_fat_entry(v, at.cluster, FAT32_BAD)?; }
        return Ok(());
    }
    let Some(bytes) = bytes else { return Err(Stays::Broken) };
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
        chain_goes(v);
        forget_lines(v, at);
        fat32_write_fat_entry(v, at.cluster, FAT32_BAD)
    })();
    leak_on_err(v, moved);
    if moved.is_ok() { azos_records::kwarn!("[FAT32] sector {} is bad: cluster {} moved to {}", lba, at.cluster, new); }
    moved.map_err(Stays::from)
}

/// The cluster's cached sectors. For the old one, once the link to the new one is behind a barrier: their bytes moved with the rest, and a
/// dirty one would go to the bad sector, fail, and be given up again. One in a write-back run is let finish first.
fn forget_lines(v: &'static Vol, at: &Spot) {
    if !wb_active(v) { return; }
    let _wb = wb_claim(v);
    v.sector_cache.lock().invalidate_range(u64::from(at.first), u64::from(at.spc));
}

/// The bytes of `at` to the cluster `new`, which nothing names yet.
fn copy_cluster(v: &'static Vol, at: &Spot, new: u32, lba: u64, bytes: &[u8; SECTOR_SIZE]) -> Result<(), ()> {
    let data_start = v.fat32.lock().data_start;
    let to = Spot { cluster: new, first: cluster_first_sector(data_start, new, at.spc).ok_or(())?, spc: at.spc };
    // A deleted file's lines there would answer a read, or go out late and pass for a write.
    forget_lines(v, &to);
    let copied = copy_sectors(v, at, &to, lba, bytes);
    if copied.is_err() { v.given_up.written(u64::from(to.first), to.spc); }
    copied
}

/// Newer bytes in the cache first, then the ones given up, then the device. A sector an earlier mount lost is noted at its new place too,
/// where the device holds somebody else's bytes. Any other that does not read stops the move.
fn copy_sectors(v: &'static Vol, at: &Spot, to: &Spot, lba: u64, bytes: &[u8; SECTOR_SIZE]) -> Result<(), ()> {
    let mut buf = [0u8; SECTOR_SIZE];
    let mut told = false;
    for s in 0..at.spc {
        let from = at.first + s;
        if !v.sector_cache.lock().lookup(u64::from(from), &mut buf) {
            match v.given_up.bytes_of(u64::from(from)) {
                Some(b) => buf = b,
                None if u64::from(from) == lba => buf = *bytes,
                None if v.given_up.covers(u64::from(from), 1) => {
                    if !v.given_up.note_unsaved(u64::from(to.first + s)) { return Err(()); }
                    told = true;
                    continue;
                }
                None => read_sector_with(v, from, &mut buf, false)?,
            }
        }
        write_data_sector(v, to.first + s, &buf)?;
    }
    if told { list_ahead(v)?; }
    Ok(())
}

/// The list with the new places, durable before a chain reaches them: a cut in between must not show what the device holds there.
fn list_ahead(v: &'static Vol) -> Result<(), ()> {
    if !unsaved::write_list(v, &wb_claim(v)) { return Err(()); }
    match device_flush_raw(v) {
        Ok(()) | Err(FsError::Unsupported) => Ok(()),
        Err(_) => Err(()),
    }
}

/// No cluster took its place: the file ends before it, and it is marked bad. A read past the cut fails. Only where the file loses
/// nothing but the sectors given up: `Err` leaves it whole, and those sectors on the medium's list.
fn cut_before(v: &'static Vol, at: &Spot) -> Result<(), ()> {
    match link_of(v, at.cluster, &Budget::for_volume(v, &|| true)).map_err(|_| ())? {
        Link::Fat(p) if only_given_up(v, at)? => fat32_write_fat_entry(v, p, FAT32_END_OF_CHAIN)?,
        Link::Nothing => {}
        // An entry with no cluster would be an empty file, with no error to its reader.
        Link::Fat(_) | Link::Entry(..) | Link::Handle => return Err(()),
    }
    journal_barrier_or_unsupported(v)?;
    chain_goes(v);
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

#[cfg(test)]
mod tests {
    use super::*;

    /// A volume that claims many clusters gets no longer walk, and the largest FAT still fits in one, even sector by sector.
    ///
    /// **Mutant** `fat-walk-as-long-as-claimed`.
    #[test]
    fn claimed_size_buys_no_walk() {
        const MOST: u32 = 0x0FFF_FFF5;
        let steps = |clusters| Budget::for_clusters(clusters, &|| true).left.get();
        assert_eq!(steps(1000), 6096);
        assert_eq!(steps(MOST), steps(1 << 20));
        assert_eq!(steps(u32::MAX), 2_101_248);
        assert!(steps(MOST) > (MOST + FAT32_FIRST_DATA_CLUSTER).div_ceil(FAT32_ENTRIES_PER_SECTOR));
    }
}
