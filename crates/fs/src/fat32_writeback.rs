// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! When queued writes go to the device, who waits for them, and what a sector the device cannot store or read costs.

use super::*;

/// The sectors of a run that failed, one by one. One that fails while the device takes others is bad for good, and must not hold back what is
/// written after it: a file's bytes are given up, and told by the next sync. Structure is not, so it ends the volume's writes.
pub(super) fn write_singly(v: &'static Vol, claim: &WbClaim, run: &crate::bcache::Run, bytes: &[u8]) -> Result<(), FsError> {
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
            if noted {
                v.given_up.written(one.lba, 1);
            } else if v.sector_cache.lock().holds_data(&one) {
                // No room for its bytes, which stay in RAM. The list may still have a place, so that the next mount does not show the old ones.
                v.given_up.note_unsaved(one.lba);
            }
            strand_listed(v, claim);
            return Err(FsError::Io);
        }
        // Lost and unwritten only if the remap neither moves it nor cuts it off before the unmount.
        v.wb_error.store(true, Relaxed);
        azos_records::kwarn!("[FAT32] sector {} cannot be written: a file's bytes are lost", one.lba);
    }
    Ok(())
}

/// The volume's writes end. The sectors given up since the medium's list was written go on it first, as nothing is written after.
fn strand_listed(v: &'static Vol, claim: &WbClaim) {
    if unsaved::owed(v) && unsaved::write_list(v, claim) { let _ = flush_quiet(v); }
    journal_strand(v);
}

fn stored(v: &'static Vol, one: &crate::bcache::Run) {
    v.given_up.written(one.lba, 1);
    v.sector_cache.lock().checkin(one, true);
}

/// Sectors one mount keeps the bytes of. Past this many, or past [`NOTED_SLOTS`] in all, a sector is not given up: it strands the
/// volume, and its bytes stay in RAM.
const GIVEN_UP_SLOTS: usize = 8;
/// Sectors noted at once, with those of earlier mounts: what fits on the medium's list.
pub(super) const NOTED_SLOTS: usize = 31;

struct Noted {
    /// Sector 0 is free: it is never a file's.
    sectors: [u64; NOTED_SLOTS],
    /// The bytes of those this mount gave up.
    bytes: [(u64, [u8; SECTOR_SIZE]); GIVEN_UP_SLOTS],
}

impl Noted {
    /// Where `lba` is, or a free place for it.
    fn place(&self, lba: u64) -> Option<usize> {
        let at = |lba| self.sectors.iter().position(|&s| s == lba);
        at(lba).or_else(|| at(0))
    }
}

/// File sectors whose bytes this mount gave up, with those bytes, and those an earlier mount did, without. Their cluster may already be in a chain and under a size on the
/// medium, while the device still holds what was there before, maybe a deleted file's: a read of one fails until a write lands
/// there or a sync moves its cluster. The unmount ends the file before a sector that did not move, if nothing else of the file goes
/// with it. The rest are on the medium's list ([`super::unsaved`]).
pub(super) struct GivenUp {
    count: core::sync::atomic::AtomicUsize,
    at: SpinLock<Noted>,
    /// Sectors noted so far, each once while its bytes wait.
    noted: core::sync::atomic::AtomicU32,
    /// [`stuck_key`] of a pass that left a sector where it was, `u64::MAX` when none did.
    stuck_at: core::sync::atomic::AtomicU64,
    /// The sectors the medium's list names.
    listed: SpinLock<[u64; NOTED_SLOTS]>,
    /// The list's sector, 0 for none, and the volume's serial number.
    list_place: SpinLock<(u32, u32)>,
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
            at: SpinLock::new(Noted { sectors: [0; NOTED_SLOTS], bytes: [(0, [0; SECTOR_SIZE]); GIVEN_UP_SLOTS] }),
            noted: core::sync::atomic::AtomicU32::new(0),
            stuck_at: core::sync::atomic::AtomicU64::new(u64::MAX),
            listed: SpinLock::new([0; NOTED_SLOTS]),
            list_place: SpinLock::new((0, 0)),
        }
    }

    pub(super) fn place_list(&self, sector: u32, volume: u32) {
        *self.list_place.lock() = (sector, volume);
    }

    pub(super) fn list_place(&self) -> Option<(u32, u32)> {
        Some(*self.list_place.lock()).filter(|p| p.0 != 0)
    }

    pub(super) fn listed(&self) -> [u64; NOTED_SLOTS] {
        *self.listed.lock()
    }

    pub(super) fn set_listed(&self, sectors: [u64; NOTED_SLOTS]) {
        *self.listed.lock() = sectors;
    }

    /// Not saved, and its bytes are not here: an earlier mount gave it up, or there is no room for them. `false`: no room, which the list alone never runs out of.
    pub(super) fn note_unsaved(&self, lba: u64) -> bool {
        let mut at = self.at.lock();
        let Some(i) = at.place(lba) else { return false };
        if at.sectors[i] == 0 { self.count.fetch_add(1, core::sync::atomic::Ordering::Relaxed); }
        at.sectors[i] = lba;
        true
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
        let Some(&bytes) = bytes.first_chunk() else { return false };
        let mut at = self.at.lock();
        let known = at.bytes.iter().position(|b| b.0 == lba);
        let (Some(i), Some(k)) = (at.place(lba), known.or_else(|| at.bytes.iter().position(|b| b.0 == 0))) else { return false };
        if at.sectors[i] == 0 { self.count.fetch_add(1, core::sync::atomic::Ordering::Relaxed); }
        if known.is_none() { self.noted.fetch_add(1, core::sync::atomic::Ordering::AcqRel); }
        at.sectors[i] = lba;
        at.bytes[k] = (lba, bytes);
        true
    }

    /// The device took `[first, first + count)`.
    pub(super) fn written(&self, first: u64, count: u32) {
        if self.count.load(core::sync::atomic::Ordering::Relaxed) == 0 { return; }
        let end = first.saturating_add(u64::from(count));
        let gone = |lba: u64| lba != 0 && (first..end).contains(&lba);
        let mut at = self.at.lock();
        for s in at.sectors.iter_mut().filter(|s| gone(**s)) {
            *s = 0;
            self.count.fetch_sub(1, core::sync::atomic::Ordering::Relaxed);
        }
        for b in at.bytes.iter_mut().filter(|b| gone(b.0)) { b.0 = 0; }
    }

    pub(super) fn covers(&self, first: u64, count: u32) -> bool {
        if self.count.load(core::sync::atomic::Ordering::Relaxed) == 0 { return false; }
        let end = first.saturating_add(u64::from(count));
        self.at.lock().sectors.iter().any(|&s| s != 0 && (first..end).contains(&s))
    }

    pub(super) fn any(&self) -> bool {
        self.count.load(core::sync::atomic::Ordering::Relaxed) != 0
    }

    /// Bytes written in this mount are not on the medium.
    pub(super) fn any_bytes(&self) -> bool {
        self.any() && self.at.lock().bytes.iter().any(|b| b.0 != 0)
    }

    /// The sectors noted now, 0 for a free slot.
    pub(super) fn sectors(&self) -> [u64; NOTED_SLOTS] {
        self.at.lock().sectors
    }

    pub(super) fn bytes_of(&self, lba: u64) -> Option<[u8; SECTOR_SIZE]> {
        if lba == 0 { return None; }
        self.at.lock().bytes.iter().find(|b| b.0 == lba).map(|b| b.1)
    }

    pub(super) fn reset(&self) {
        {
            let mut at = self.at.lock();
            at.sectors = [0; NOTED_SLOTS];
            for b in at.bytes.iter_mut() { b.0 = 0; }
        }
        self.set_listed([0; NOTED_SLOTS]);
        self.place_list(0, 0);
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

/// [`fat32_wb_pass_here_on`] for [`BOOT`].
#[inline]
pub fn fat32_wb_pass_here() -> bool {
    fat32_wb_pass_here_on(&BOOT)
}

/// The caller holds the write-back claim. A pass writes oldest epoch first, so a record waiting in the cache goes out with it.
pub fn fat32_wb_pass_here_on(v: &'static Vol) -> bool {
    use core::sync::atomic::Ordering::SeqCst;
    v.knobs.writeback && v.wb_busy.load(SeqCst) && v.wb_owner.load(SeqCst) == azos_sync::waitqueue::caller_tid()
}

/// Whether the request the caller is about to make goes out in the class of a durable record that waits. Inside a pass on [`BOOT`],
/// whoever runs it, the lines written are everybody's: only the first `most` bytes do, the run about to go counted, and the flush that
/// closes the pass. Outside one, what `carries` says of the caller.
pub fn fat32_request_serves_record(most: u64, pending: impl FnOnce() -> bool, carries: impl FnOnce() -> bool) -> bool {
    if !fat32_wb_pass_here() {
        return carries();
    }
    BOOT.wb_pass_bytes.load(core::sync::atomic::Ordering::Relaxed) <= most && pending()
}

/// The count of one pass's data. Dropped with the last run, however the pass ends: the flush after it is no data, and the next pass
/// starts from nothing.
pub(super) struct PassBytes(&'static Vol);

impl PassBytes {
    /// The caller holds the claim on `v`.
    pub(super) fn of(v: &'static Vol) -> Self {
        PassBytes(v)
    }

    pub(super) fn add(&self, bytes: usize) {
        self.0.wb_pass_bytes.fetch_add(bytes as u64, core::sync::atomic::Ordering::Relaxed);
    }
}

impl Drop for PassBytes {
    fn drop(&mut self) {
        self.0.wb_pass_bytes.store(0, core::sync::atomic::Ordering::Relaxed);
    }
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
