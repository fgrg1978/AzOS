// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! When queued writes go to the device, who waits for them, and what a sector the device cannot store or read costs.

use super::*;

/// The sectors of a run that failed, one by one. One that fails while the device takes others is bad for good, and must not hold back what is
/// written after it: a file's bytes are given up, and told by the next sync. Structure is not, so it ends the volume's writes.
pub(super) fn write_singly(v: &'static Vol, run: &crate::bcache::Run, bytes: &[u8]) -> Result<(), FsError> {
    use core::sync::atomic::Ordering::Relaxed;
    for (k, sector) in bytes.chunks_exact(SECTOR_SIZE).enumerate() {
        let mut one = *run;
        (one.block, one.lba, one.blocks, one.sectors) = (run.block + k as u64, run.lba + k as u64, 1, 1);
        pi_io_probe();
        if v.dev().write_quiet(dev_lba(v, one.lba), 1, sector).is_ok() {
            stored(v, &one);
            continue;
        }
        if !takes_writes(v) { return Err(FsError::Io); }
        // The failure may be from before the device came back.
        if v.dev().write_quiet(dev_lba(v, one.lba), 1, sector).is_ok() {
            stored(v, &one);
            continue;
        }
        // Noted before the line goes: a read that misses the line then sees the note.
        let noted = v.given_up.note(one.lba, sector);
        if !noted || !v.sector_cache.lock().give_up(&one) {
            if noted { v.given_up.written(one.lba, 1); }
            journal_strand(v);
            return Err(FsError::Io);
        }
        // Lost and unwritten only if the remap neither moves it nor cuts it off before the unmount.
        v.wb_error.store(true, Relaxed);
        azos_records::kwarn!("[FAT32] sector {} cannot be written: a file's bytes are lost", one.lba);
    }
    Ok(())
}

fn stored(v: &'static Vol, one: &crate::bcache::Run) {
    v.given_up.written(one.lba, 1);
    v.sector_cache.lock().checkin(one, true);
}

/// Past this many, a sector is not given up: it strands the volume, and its bytes stay in RAM.
const GIVEN_UP_SLOTS: usize = 8;

/// File sectors whose bytes this mount gave up, with those bytes. Their cluster may already be in a chain and under a size on the
/// medium, while the device still holds what was there before, maybe a deleted file's: a read of one fails until a write lands
/// there or a sync moves its cluster. The medium keeps no list of them: unmount ends the file before
/// a sector that did not move, if nothing else of the file goes with it.
pub(super) struct GivenUp {
    count: core::sync::atomic::AtomicUsize,
    /// Sector 0 is free: it is never a file's.
    at: SpinLock<[(u64, [u8; SECTOR_SIZE]); GIVEN_UP_SLOTS]>,
    /// Sectors noted in a free slot so far.
    noted: core::sync::atomic::AtomicU32,
    /// [`stuck_key`] of a pass that left a sector where it was, `u64::MAX` when none did.
    stuck_at: core::sync::atomic::AtomicU64,
}

/// `free_gen` `None`: whatever the FAT holds.
const fn stuck_key(free_gen: Option<u32>, noted: u32) -> u64 {
    let fat = match free_gen {
        Some(g) => g,
        None => u32::MAX,
    };
    (fat as u64) << 32 | noted as u64
}

impl GivenUp {
    pub(super) const fn new() -> GivenUp {
        GivenUp {
            count: core::sync::atomic::AtomicUsize::new(0),
            at: SpinLock::new([(0, [0; SECTOR_SIZE]); GIVEN_UP_SLOTS]),
            noted: core::sync::atomic::AtomicU32::new(0),
            stuck_at: core::sync::atomic::AtomicU64::new(u64::MAX),
        }
    }

    /// The count [`GivenUp::stuck_since`] takes, read before the pass.
    pub(super) fn noted(&self) -> u32 {
        self.noted.load(core::sync::atomic::Ordering::Acquire)
    }

    /// A pass that began at `noted` left a sector unmoved, and only a FAT other than at `free_gen` may move it. `None`: no FAT will.
    pub(super) fn stuck_since(&self, free_gen: Option<u32>, noted: u32) {
        self.stuck_at.store(stuck_key(free_gen, noted), core::sync::atomic::Ordering::Release);
    }

    /// Nothing that could move a sector happened since a pass left one unmoved: another pass would fail the same way.
    pub(super) fn stuck(&self, free_gen: u32) -> bool {
        let at = self.stuck_at.load(core::sync::atomic::Ordering::Acquire);
        [Some(free_gen), None].into_iter().any(|g| at == stuck_key(g, self.noted()))
    }

    /// `false`: no room. Noted again, the newer bytes stay.
    fn note(&self, lba: u64, bytes: &[u8]) -> bool {
        let mut at = self.at.lock();
        let slot = match at.iter().position(|s| s.0 == lba) {
            Some(i) => i,
            None => {
                let Some(i) = at.iter().position(|s| s.0 == 0) else { return false };
                self.count.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                self.noted.fetch_add(1, core::sync::atomic::Ordering::AcqRel);
                i
            }
        };
        at[slot].0 = lba;
        at[slot].1.copy_from_slice(bytes);
        true
    }

    /// The device took `[first, first + count)`.
    pub(super) fn written(&self, first: u64, count: u32) {
        if self.count.load(core::sync::atomic::Ordering::Relaxed) == 0 { return; }
        let end = first.saturating_add(u64::from(count));
        for slot in self.at.lock().iter_mut().filter(|s| s.0 != 0 && (first..end).contains(&s.0)) {
            slot.0 = 0;
            self.count.fetch_sub(1, core::sync::atomic::Ordering::Relaxed);
        }
    }

    pub(super) fn covers(&self, first: u64, count: u32) -> bool {
        if self.count.load(core::sync::atomic::Ordering::Relaxed) == 0 { return false; }
        let end = first.saturating_add(u64::from(count));
        self.at.lock().iter().any(|s| s.0 != 0 && (first..end).contains(&s.0))
    }

    pub(super) fn any(&self) -> bool {
        self.count.load(core::sync::atomic::Ordering::Relaxed) != 0
    }

    /// The sectors noted now, 0 for a free slot.
    pub(super) fn sectors(&self) -> [u64; GIVEN_UP_SLOTS] {
        let mut out = [0; GIVEN_UP_SLOTS];
        for (o, s) in out.iter_mut().zip(self.at.lock().iter()) { *o = s.0; }
        out
    }

    pub(super) fn bytes_of(&self, lba: u64) -> Option<[u8; SECTOR_SIZE]> {
        if lba == 0 { return None; }
        self.at.lock().iter().find(|s| s.0 == lba).map(|s| s.1)
    }

    pub(super) fn reset(&self) {
        for s in self.at.lock().iter_mut() { s.0 = 0; }
        self.count.store(0, core::sync::atomic::Ordering::Relaxed);
        self.stuck_at.store(u64::MAX, core::sync::atomic::Ordering::Release);
    }
}

/// A run the device would not read whole. Newer bytes in the cache answer for a sector, so only one that has none fails.
pub(super) fn read_singly(v: &'static Vol, first: u32, dst: &mut [u8], retain: bool) -> Result<(), ()> {
    for (sector, part) in (first..).zip(dst.chunks_exact_mut(SECTOR_SIZE)) {
        read_sector_with(v, sector, part.try_into().map_err(|_| ())?, retain)?;
    }
    Ok(())
}

/// `dst` has just failed to read whole: what is before the first bad sector.
pub(super) fn read_before_error(
    v: &'static Vol, key: &crate::vfs::InodeKey, offset: u64, dst: &mut [u8],
) -> Result<usize, crate::vfs::FsErr> {
    crate::vfs::read_by_halves(offset, dst, SECTOR_SIZE, |at, part| {
        let Ok(at) = u32::try_from(at) else { return Ok(0) };
        read_named(v, key, at, part, false)
    })
}

/// Does the device take any write now? A sector nothing here writes goes back with the bytes it has.
fn takes_writes(v: &'static Vol) -> bool {
    const SPARE: u64 = JOURNAL_SECTOR as u64 + 1;
    let mut buf = [0u8; SECTOR_SIZE];
    dev_read(v, SPARE, 1, &mut buf).is_ok() && v.dev().write_quiet(dev_lba(v, SPARE), 1, &buf).is_ok()
}

#[inline]
pub fn fat32_writeback_tick(now_ms: u64) -> bool {
    fat32_writeback_tick_on(&BOOT, now_ms)
}

/// Write back and flush when the oldest dirty write is old enough, or the dirty share is past the watermark. A failure is kept for the next fsync or sync.
pub fn fat32_writeback_tick_on(v: &'static Vol, now_ms: u64) -> bool {
    use core::sync::atomic::Ordering::Relaxed;
    // Page cache first. A file it could not write stays for the next fsync or sync, not for the block cache's error flag.
    let paged = crate::vfs::page_cache_writeback_due(now_ms);
    if !v.knobs.writeback { return paged; }
    let (dirty, lines) = {
        let c = v.sector_cache.lock();
        (c.dirty_count(), c.line_count())
    };
    if dirty == 0 { return paged; }
    let since = v.wb_dirty_since.load(Relaxed);
    // Pages written this pass do not wait another age.
    let aged = paged || (since != 0
        && now_ms.saturating_sub(since) >= azos_limits::FS_WRITEBACK_MAX_AGE_MS as u64);
    if !aged && !wb_over_watermark(dirty, lines) { return paged; }
    if device_flush(v).is_err() {
        v.wb_error.store(true, Relaxed);
    }
    true
}

// A ticket, then the `fs-wb` task syncs and marks every ticket asked before the sync done.
// The asked count is read before the sync, so a write made before the ticket is in that flush.
// No `fs-wb` task: the asker syncs inline.

/// One flush on behalf of every ticket in `(done, upto]`.
fn flush_for_tickets(v: &'static Vol, upto: u64) {
    use core::sync::atomic::Ordering::SeqCst;
    let from = v.flush_done.load(SeqCst) + 1;
    // Not mounted is not a failure. A RAM descriptor's fsync is 0.
    if matches!(fat32_sync_checked_on(v), Err(e) if e != FsError::NotMounted) {
        v.flush_fail_lo.fetch_min(from, SeqCst);
        v.flush_fail_hi.fetch_max(upto, SeqCst);
    }
    v.flush_done.fetch_max(upto, SeqCst);
}

#[inline]
pub fn fat32_flush_request() -> u64 {
    fat32_flush_request_on(&BOOT)
}

/// Ticket for a flush of every write so far. Wakes `fs-wb`, or flushes inline when it is unset.
pub fn fat32_flush_request_on(v: &'static Vol) -> u64 {
    use core::sync::atomic::Ordering::SeqCst;
    let t = v.flush_asked.fetch_add(1, SeqCst) + 1;
    if v.knobs.writeback && WB_WAKE.is_set() {
        wb_wake();
    } else {
        flush_for_tickets(v, t);
    }
    t
}

#[inline]
pub fn fat32_flush_done(t: u64) -> Option<Result<(), FsError>> {
    fat32_flush_done_on(&BOOT, t)
}

/// `None` while ticket `t` is in flight. `Some(Err(Io))` when a flush covering it failed.
pub fn fat32_flush_done_on(v: &'static Vol, t: u64) -> Option<Result<(), FsError>> {
    use core::sync::atomic::Ordering::SeqCst;
    if v.flush_done.load(SeqCst) < t { return None; }
    if v.flush_fail_lo.load(SeqCst) <= t && t <= v.flush_fail_hi.load(SeqCst) {
        Some(Err(FsError::Io))
    } else {
        Some(Ok(()))
    }
}

#[inline]
pub fn fat32_flush_service() -> bool {
    fat32_flush_service_on(&BOOT)
}

/// One flush for every ticket asked so far. `false` when none are waiting.
pub fn fat32_flush_service_on(v: &'static Vol) -> bool {
    use core::sync::atomic::Ordering::SeqCst;
    let upto = v.flush_asked.load(SeqCst);
    if upto <= v.flush_done.load(SeqCst) { return false; }
    flush_for_tickets(v, upto);
    true
}

#[inline]
pub fn fat32_writeback_now() -> Result<(), FsError> {
    fat32_writeback_now_on(&BOOT)
}

/// Write every queued write back and flush the device. Does not settle the journal.
pub fn fat32_writeback_now_on(v: &'static Vol) -> Result<(), FsError> {
    device_flush(v)
}

/// A quarter of `FS_WRITEBACK_MAX_AGE_MS`, at least 1.
pub fn fat32_writeback_period_ms() -> u64 {
    (azos_limits::FS_WRITEBACK_MAX_AGE_MS as u64 / 4).max(1)
}

#[inline]
pub fn fat32_writeback_dirty() -> (usize, usize) {
    fat32_writeback_dirty_on(&BOOT)
}

/// `(dirty lines, lines)`.
pub fn fat32_writeback_dirty_on(v: &'static Vol) -> (usize, usize) {
    let c = v.sector_cache.lock();
    (c.dirty_count(), c.line_count())
}

pub(super) fn wb_over_watermark(dirty: usize, lines: usize) -> bool {
    dirty * 100 >= lines * azos_limits::FS_WRITEBACK_WATERMARK_PCT as usize
}
