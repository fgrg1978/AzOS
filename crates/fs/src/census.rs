// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `file-census` (vsbench diagnostic, off in every build that ships): per-open averages every [`EVERY`] backend opens.
//! Under `-icount shift=0` a guest nanosecond is one instruction. riscv64's 10 MHz timer counts in steps of 100.

pub const OPEN: usize = 0;
pub const STAT: usize = 1;
pub const ALLOC: usize = 2;
pub const FILL: usize = 3;
pub const READ: usize = 4;
pub const CLOSE: usize = 5;
pub const PATH: usize = 6;
pub const KEY: usize = 7;
pub const INODE: usize = 8;
pub const FD: usize = 9;
pub const DEV_READS: usize = 10;
pub const WRITE: usize = 11;
pub const TRUNC: usize = 12;
pub const W_LOOKUP: usize = 13;
pub const W_DATA: usize = 14;
pub const W_ENTRY: usize = 15;
pub const SLOTS: usize = 16;
pub const TIMED: usize = 10;
/// Operations per printed line (Kconfig `FILE_CENSUS_EVERY`, default 20).
pub const EVERY: u64 = azos_limits::FILE_CENSUS_EVERY as u64;

#[cfg(feature = "file-census")]
mod imp {
    use core::sync::atomic::{AtomicU64, Ordering};
    pub static ACC: [AtomicU64; super::SLOTS] = [const { AtomicU64::new(0) }; super::SLOTS];
    pub static N: AtomicU64 = AtomicU64::new(0);
    static CACHE0: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];
    const NAMES: [&str; super::TIMED] =
        ["open", "stat", "alloc", "fill", "read", "close", "path", "key", "inode", "fd"];

    #[inline(always)]
    pub fn now() -> u64 { azos_time::now() }
    #[inline(always)]
    pub fn add(i: usize, t0: u64, t1: u64) { ACC[i].fetch_add(t1.wrapping_sub(t0), Ordering::Relaxed); }
    #[inline(always)]
    pub fn count(i: usize) { ACC[i].fetch_add(1, Ordering::Relaxed); }

    /// Every [`EVERY`](super::EVERY) opens, print the averages and start again.
    pub fn open_done() {
        let n = N.fetch_add(1, Ordering::Relaxed) + 1;
        if n % super::EVERY != 0 { return; }
        let f = azos_time::TIMER_FREQ;
        let mut line = [0u64; super::TIMED];
        for (k, l) in line.iter_mut().enumerate() {
            *l = ACC[k].swap(0, Ordering::Relaxed).saturating_mul(1_000_000_000 / f) / super::EVERY;
        }
        let dev = ACC[super::DEV_READS].swap(0, Ordering::Relaxed);
        let st = crate::fat32::fat32_cache_counters();
        let (h, m) = (st.hits as u64, st.misses as u64);
        let dh = h.wrapping_sub(CACHE0[0].swap(h, Ordering::Relaxed));
        let dm = m.wrapping_sub(CACHE0[1].swap(m, Ordering::Relaxed));
        let e = super::EVERY;
        azos_records::kprintln!(
            "[FILE-CENSUS] opens={} avg_ns {}={} {}={} {}={} {}={} {}={} {}={} {}={} {}={} {}={} {}={} per_open hits={}.{:02} misses={}.{:02} dev_reads={}.{:02}",
            n, NAMES[0], line[0], NAMES[1], line[1], NAMES[2], line[2], NAMES[3], line[3],
            NAMES[4], line[4], NAMES[5], line[5], NAMES[6], line[6], NAMES[7], line[7],
            NAMES[8], line[8], NAMES[9], line[9],
            dh / e, (dh % e) * 100 / e, dm / e, (dm % e) * 100 / e, dev / e, (dev % e) * 100 / e,
        );
    }
    pub static NW: AtomicU64 = AtomicU64::new(0);
    /// Every [`EVERY`](super::EVERY) writes, print the write-phase averages.
    pub fn write_done() {
        let n = NW.fetch_add(1, Ordering::Relaxed) + 1;
        if n % super::EVERY != 0 { return; }
        let f = azos_time::TIMER_FREQ;
        let avg = |i: usize| ACC[i].swap(0, Ordering::Relaxed).saturating_mul(1_000_000_000 / f) / super::EVERY;
        azos_records::kprintln!(
            "[FILE-CENSUS-W] writes={} avg_ns write={} lookup={} data={} entry={} trunc={}",
            n, avg(super::WRITE), avg(super::W_LOOKUP), avg(super::W_DATA), avg(super::W_ENTRY), avg(super::TRUNC),
        );
    }
}
#[cfg(feature = "file-census")]
pub use imp::{add, count, now, open_done, write_done};

#[cfg(not(feature = "file-census"))]
#[inline(always)]
pub fn now() -> u64 { 0 }
#[cfg(not(feature = "file-census"))]
#[inline(always)]
pub fn add(_: usize, _: u64, _: u64) {}
#[cfg(not(feature = "file-census"))]
#[inline(always)]
pub fn count(_: usize) {}
#[cfg(not(feature = "file-census"))]
#[inline(always)]
pub fn open_done() {}
#[cfg(not(feature = "file-census"))]
#[inline(always)]
pub fn write_done() {}
