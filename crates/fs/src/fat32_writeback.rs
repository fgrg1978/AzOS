// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! When queued writes go to the device, who waits for them, and what a sector the device cannot store costs.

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
            v.sector_cache.lock().checkin(&one, true);
            continue;
        }
        if !takes_writes(v) { return Err(FsError::Io); }
        // The failure may be from before the device came back.
        if v.dev().write_quiet(dev_lba(v, one.lba), 1, sector).is_ok() {
            v.sector_cache.lock().checkin(&one, true);
            continue;
        }
        if !v.sector_cache.lock().give_up(&one) {
            journal_strand(v);
            return Err(FsError::Io);
        }
        for told in [&v.lost, &v.unwritten, &v.wb_error] { told.store(true, Relaxed); }
        azos_records::kwarn!("[FAT32] sector {} cannot be written: a file's bytes are lost", one.lba);
    }
    Ok(())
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
