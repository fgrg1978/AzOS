// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Which clusters the tree of a volume names: what a check compares the FAT with, and what a journal record is judged by.

use super::*;
use alloc::vec::Vec;

const PART_WORDS: usize = 512;
/// Clusters one part of a set answers for: a page of bits.
const PART_CLUSTERS: usize = PART_WORDS * 64;
const PART_BYTES: usize = PART_WORDS * 8;
/// Bytes one walk may hold, its indexes too. A volume of 2 TiB in clusters of 32 KiB, all in use, needs 2048 parts (8 MiB), and as many
/// again if directories are waiting in every part of it.
const SHARE: usize = azos_limits::KERNEL_HEAP_SIZE_BYTES / 2;
/// What a walk leaves of the heap to everybody else, however little of its share it has.
const LEFT_FREE: usize = azos_limits::KERNEL_HEAP_SIZE_BYTES / 4;

/// Requests one walk may make besides one for each run of the FAT, which a sound disk in good order needs. A disk of one-sector clusters
/// can claim hours of them. Host tests lower it.
static ASKS_SPARE: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(ASKS_SPARE_MAX);
const ASKS_SPARE_MAX: u32 = 2 << 20;

/// Requests for the journal record a mount finds, on a removable disk: nobody sees it until they end, and the check that follows has its
/// own. A full disk of 256 GiB in good order needs half of them for its FAT.
const REPLAY_ASKS: u32 = 8192;

#[cfg(test)]
pub fn set_check_asks(spare: Option<u32>) {
    ASKS_SPARE.store(spare.unwrap_or(ASKS_SPARE_MAX), core::sync::atomic::Ordering::Relaxed);
}

/// The most clusters an internal volume is scanned for: the boot waits for it, and it is served without a scan too.
const BOOT_CLUSTERS_MAX: u32 = 1 << 23;

fn scanned(clusters: u32, removable: bool) -> bool {
    removable || clusters <= BOOT_CLUSTERS_MAX
}

fn heap_spares(bytes: usize) -> bool {
    azos_mm::kheap::free() >= LEFT_FREE + bytes
}

#[derive(Default)]
struct Part {
    bits: Vec<u64>,
    /// Bits that are 1.
    set: u32,
}

/// One bit per cluster. A part takes its page when its first cluster comes in, so an unused region of a large volume costs nothing, and
/// no page has to lie next to another.
struct ClusterSet {
    parts: Vec<Part>,
    /// No part before this one has a cluster.
    low: usize,
}

impl ClusterSet {
    fn new(clusters: u32) -> Option<ClusterSet> {
        let n = (clusters as usize).div_ceil(PART_CLUSTERS);
        let mut parts = Vec::new();
        parts.try_reserve_exact(n).ok()?;
        parts.resize_with(n, Part::default);
        Some(ClusterSet { parts, low: n })
    }

    /// Bytes of the index.
    fn index_bytes(clusters: u32) -> usize {
        (clusters as usize).div_ceil(PART_CLUSTERS) * core::mem::size_of::<Part>()
    }

    /// Whether `i` was in already. `Err`: `spare` or the heap has no page for its part.
    fn put(&mut self, i: usize, spare: &mut usize) -> Result<bool, ()> {
        let part = &mut self.parts[i / PART_CLUSTERS];
        if part.bits.is_empty() {
            let left = spare.checked_sub(1).ok_or(())?;
            if !heap_spares(PART_BYTES) { return Err(()); }
            part.bits.try_reserve_exact(PART_WORDS).map_err(|_| ())?;
            part.bits.resize(PART_WORDS, 0);
            *spare = left;
        }
        let (w, m) = (i % PART_CLUSTERS / 64, 1u64 << (i % 64));
        let was = part.bits[w] & m != 0;
        part.bits[w] |= m;
        part.set += u32::from(!was);
        self.low = self.low.min(i / PART_CLUSTERS);
        Ok(was)
    }

    fn has(&self, i: usize) -> bool {
        self.parts[i / PART_CLUSTERS].bits.get(i % PART_CLUSTERS / 64).is_some_and(|w| w & (1u64 << (i % 64)) != 0)
    }

    /// The lowest one, taken out. A part it leaves empty gives its page back.
    fn take(&mut self, spare: &mut usize) -> Option<usize> {
        self.low += self.parts[self.low..].iter().position(|part| part.set != 0)?;
        let part = &mut self.parts[self.low];
        let w = part.bits.iter().position(|&w| w != 0)?;
        let bit = part.bits[w].trailing_zeros() as usize;
        part.bits[w] &= part.bits[w] - 1;
        part.set -= 1;
        if part.set == 0 {
            part.bits = Vec::new();
            *spare += 1;
        }
        Some(self.low * PART_CLUSTERS + w * 64 + bit)
    }
}

/// The FAT, a run of sectors at a time: a chain is mostly in order, and a large volume has hundreds of thousands of FAT sectors.
pub(super) struct FatRun {
    buf: Vec<u8>,
    first: u32,
    sectors: u32,
    /// `write_gen` before the read: a write since may be to the FAT.
    gen: u32,
}

impl FatRun {
    pub(super) fn new() -> Option<FatRun> {
        let mut buf = Vec::new();
        let len = CHECK_RUN_SECTORS as usize * SECTOR_SIZE;
        buf.try_reserve_exact(len).ok()?;
        buf.resize(len, 0);
        Some(FatRun { buf, first: 0, sectors: 0, gen: 0 })
    }

    /// [`fat32_next_cluster`] of a cluster of the volume.
    pub(super) fn next(&mut self, v: &'static Vol, cluster: u32, left: &Budget) -> Result<u32, ()> {
        let sector = cluster / FAT32_ENTRIES_PER_SECTOR;
        let gen = v.write_gen.load(core::sync::atomic::Ordering::Acquire);
        if gen != self.gen || sector.checked_sub(self.first).is_none_or(|k| k >= self.sectors) {
            left.ask()?;
            self.sectors = 0;
            let (fat_start, fat_sz32) = {
                let fv = v.fat32.lock();
                (fv.fat_start, fv.fat_sz32)
            };
            let mut n = fat_sz32.saturating_sub(sector).min(CHECK_RUN_SECTORS);
            if n == 0 { return Err(()); }
            let at = fat_start.checked_add(sector).ok_or(())?;
            if read_run_cached(v, at, n, &mut self.buf[..n as usize * SECTOR_SIZE], true).is_err() {
                // A later sector of the run may be the bad one, and no chain there.
                n = 1;
                read_run_cached(v, at, n, &mut self.buf[..SECTOR_SIZE], true)?;
            }
            (self.first, self.sectors, self.gen) = (sector, n, gen);
        }
        let at = (cluster - self.first * FAT32_ENTRIES_PER_SECTOR) as usize * 4;
        let entry = self.buf[at..].first_chunk().ok_or(())?;
        Ok(u32::from_le_bytes(*entry) & 0x0FFF_FFFF)
    }
}

/// The clusters the tree names, as far as the walk came.
pub(super) struct Marks {
    named: ClusterSet,
    /// First clusters of the directories still to look in.
    dirs: ClusterSet,
    spare: usize,
    fat: FatRun,
    /// Data clusters: valid cluster numbers are `2 .. 2 + clusters`.
    pub(super) clusters: u32,
}

fn index(cluster: u32) -> usize {
    (cluster - FAT32_FIRST_DATA_CLUSTER) as usize
}

impl Marks {
    /// `None`: no memory, or an internal volume too large to be scanned.
    pub(super) fn of(v: &'static Vol) -> Option<Marks> {
        let clusters = v.fat32.lock().data_clusters;
        if !scanned(clusters, removable(v)) { return None; }
        let fixed = 2 * ClusterSet::index_bytes(clusters) + CHECK_RUN_SECTORS as usize * SECTOR_SIZE;
        let spare = SHARE.checked_sub(fixed)? / PART_BYTES;
        if !heap_spares(fixed) { return None; }
        Some(Marks { named: ClusterSet::new(clusters)?, dirs: ClusterSet::new(clusters)?, spare, fat: FatRun::new()?, clusters })
    }

    pub(super) fn valid(&self, c: u32) -> bool {
        c >= FAT32_FIRST_DATA_CLUSTER && c - FAT32_FIRST_DATA_CLUSTER < self.clusters
    }

    /// `c` must be `valid`.
    pub(super) fn get(&self, c: u32) -> bool {
        self.named.has(index(c))
    }

    /// Marks the chain at `first`. `Some(clusters)`: it shares none with another chain, and may be looked in; where it breaks off is counted
    /// in `rep` all the same. `Err`: a FAT sector does not read, no memory, or `left` was spent.
    fn chain(&mut self, v: &'static Vol, first: u32, left: &Budget, rep: &mut MountReport) -> Result<Option<u32>, ()> {
        let (mut c, mut long) = (first, 0u32);
        loop {
            if !self.valid(c) {
                rep.broken_chains += 1;
                return Ok((long != 0).then_some(long));
            }
            // A chain that comes back to itself ends here too.
            if self.named.put(index(c), &mut self.spare).map_err(|()| rep.limited = true)? {
                rep.cross_linked += 1;
                return Ok(None);
            }
            long += 1;
            let next = self.fat.next(v, c, left)?;
            // A FREE cluster ends the chain.
            if next == 0 { rep.broken_chains += 1; }
            if next == 0 || next >= FAT32_EOC { return Ok(Some(long)); }
            c = next;
        }
    }

    fn wait(&mut self, dir: u32, rep: &mut MountReport) -> Result<(), ()> {
        self.dirs.put(index(dir), &mut self.spare).map_err(|()| rep.limited = true)?;
        Ok(())
    }
}

/// For [`mark_tree`] in a check.
pub(super) fn check_budget<'a>(v: &'static Vol, turn: Turn<'a>) -> Budget<'a> {
    Budget::asking(check_asks(v), turn)
}

fn check_asks(v: &'static Vol) -> u32 {
    let runs = v.fat32.lock().fat_sz32.div_ceil(CHECK_RUN_SECTORS);
    runs.saturating_add(ASKS_SPARE.load(core::sync::atomic::Ordering::Relaxed))
}

/// Requests [`replay_budget`] has at first.
pub(super) fn replay_asks(v: &'static Vol) -> u32 {
    if removable(v) { REPLAY_ASKS } else { check_asks(v) }
}

/// For all that one journal record needs.
pub(super) fn replay_budget(v: &'static Vol) -> Budget<'static> {
    Budget::asking(replay_asks(v), &|| true)
}

/// Every chain the tree names, from the root down, into `marks`. A directory that shares a cluster is not looked in, so no cluster is
/// looked in twice. `Err`: not all of the tree was seen, for damage or, with `rep.limited`, for want of memory or of requests.
pub(super) fn mark_tree(v: &'static Vol, marks: &mut Marks, left: &Budget, rep: &mut MountReport) -> Result<(), ()> {
    let walked = walk_tree(v, marks, left, rep);
    rep.limited |= walked.is_err() && left.asked_out();
    walked
}

fn walk_tree(v: &'static Vol, marks: &mut Marks, left: &Budget, rep: &mut MountReport) -> Result<(), ()> {
    let (root, spc) = {
        let fv = v.fat32.lock();
        (fv.root_cluster, fv.secs_per_clus)
    };
    // The sectors of the directories marked, and no more if the device answers otherwise the second time.
    left.grant(marks.chain(v, root, left, rep)?.ok_or(())?, spc);
    marks.wait(root, rep)?;
    let mut skipped = false;
    while let Some(i) = marks.dirs.take(&mut marks.spare) {
        for_each_child(v, i as u32 + FAT32_FIRST_DATA_CLUSTER, left, |_, _, c, is_dir| {
            // Canary: a file's chain is not claimed (live data looks lost).
            if cfg!(feature = "fat-check-no-mark-canary") && !is_dir { return Ok(()); }
            match marks.chain(v, c, left, rep)? {
                _ if !is_dir => {}
                None => skipped = true,
                Some(long) => {
                    left.grant(long, spc);
                    marks.wait(c, rep)?;
                }
            }
            Ok(())
        })?;
    }
    if skipped { Err(()) } else { Ok(()) }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The most clusters FAT32 has: each has its own bit, only the parts in use take a page, and none is taken past the share.
    ///
    /// **Mutants** `fat-set-parts-share-bits`, `fat-set-takes-every-page`.
    #[test]
    fn largest_set_takes_few_pages() {
        const MOST: u32 = 0x0FFF_FFF5;
        let last = MOST as usize - 1;
        let mut set = ClusterSet::new(MOST).expect("the index fits");
        let mut spare = 3;
        for i in [0, PART_CLUSTERS, last] {
            assert_eq!(set.put(i, &mut spare), Ok(false), "{i}");
            assert_eq!(set.put(i, &mut spare), Ok(true), "{i}");
        }
        assert_eq!((spare, set.parts.iter().filter(|p| !p.bits.is_empty()).count()), (0, 3));
        for i in [1, 63, 64, PART_CLUSTERS - 1, PART_CLUSTERS + 1, 2 * PART_CLUSTERS, last - 1] {
            assert!(!set.has(i), "{i}");
        }
        assert_eq!(set.put(2 * PART_CLUSTERS, &mut spare), Err(()));
        assert!(set.has(0) && set.has(PART_CLUSTERS) && set.has(last));
    }

    /// The boot does not wait for a scan of more than 8,388,608 clusters. A removable disk is scanned whatever its size.
    ///
    /// **Mutant** `fat-boot-waits-for-a-large-scan`.
    #[test]
    fn large_boot_volume_unscanned() {
        let cases = [(8_388_608, false), (8_388_609, false), (8_388_609, true), (0x0FFF_FFF5, true)];
        assert_eq!(cases.map(|(clusters, removable)| scanned(clusters, removable)), [true, false, true, true]);
    }

    /// What waits comes out once, the lowest first, also one that came in below the last taken.
    ///
    /// **Mutant** `fat-set-only-goes-up`.
    #[test]
    fn lowest_waits_least() {
        let mut set = ClusterSet::new(3 * PART_CLUSTERS as u32).expect("the index fits");
        let mut spare = 3;
        let last = 3 * PART_CLUSTERS - 1;
        for i in [last, 70, 5, last, 6] { assert!(set.put(i, &mut spare).is_ok(), "{i}"); }
        assert_eq!([(); 5].map(|()| set.take(&mut spare)), [Some(5), Some(6), Some(70), Some(last), None]);
        for i in [last, 7] { assert_eq!(set.put(i, &mut spare), Ok(false), "{i}"); }
        assert_eq!([(); 3].map(|()| set.take(&mut spare)), [Some(7), Some(last), None]);
    }

    /// One page serves directory after directory, each in a region of its own.
    ///
    /// **Mutant** `fat-set-keeps-empty-pages`.
    #[test]
    fn emptied_part_returns_its_page() {
        let mut set = ClusterSet::new(4 * PART_CLUSTERS as u32).expect("the index fits");
        let mut spare = 1;
        for i in [5, PART_CLUSTERS, 3 * PART_CLUSTERS + 9, 5] {
            assert_eq!(set.put(i, &mut spare), Ok(false), "{i}");
            assert_eq!(set.put(i + 1, &mut spare), Ok(false), "{i}");
            assert_eq!((set.take(&mut spare), spare), (Some(i), 0));
            assert_eq!((set.take(&mut spare), spare), (Some(i + 1), 1));
            assert!(set.parts.iter().all(|p| p.bits.capacity() == 0), "{i}");
        }
    }
}
