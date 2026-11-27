// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A task that blocks inside a syscall leaves its tag on the hart, so a resumed task can be counted under the old number.

use core::sync::atomic::{AtomicU16, AtomicU32, AtomicU64, Ordering::Relaxed};
use azos_arch_api::Cpu;

pub const NB: usize = 12;
pub const NT: usize = 1024;
pub const TAG_KERNEL: u16 = (NT - 1) as u16;
pub const FINE_MAX: usize = 2048;
const NF: usize = FINE_MAX / 8 + 1;
const HARTS: usize = azos_sync::isr_depth::MAX_HARTS;

static TAG: [AtomicU16; HARTS] = [const { AtomicU16::new(TAG_KERNEL) }; HARTS];
pub static CNT: [[AtomicU32; NB]; NT] = [const { [const { AtomicU32::new(0) }; NB] }; NT];
pub static FINE: [AtomicU32; NF] = [const { AtomicU32::new(0) }; NF];
pub static A_N: [AtomicU64; NB] = [const { AtomicU64::new(0) }; NB];
pub static A_T: [AtomicU64; NB] = [const { AtomicU64::new(0) }; NB];
pub static F_N: [AtomicU64; NB] = [const { AtomicU64::new(0) }; NB];
pub static F_T: [AtomicU64; NB] = [const { AtomicU64::new(0) }; NB];
pub static REFUSED: AtomicU64 = AtomicU64::new(0);
pub static IN_ISR: AtomicU64 = AtomicU64::new(0);
pub static BIG_ALIGN: AtomicU64 = AtomicU64::new(0);
/// Subtract this from the summed ticks. It is `now(); now()` with no allocator call.
pub static EMPTY_T: AtomicU64 = AtomicU64::new(0);
pub static EMPTY_N: AtomicU64 = AtomicU64::new(0);
pub static LIVE: AtomicU64 = AtomicU64::new(0);
pub static PEAK: AtomicU64 = AtomicU64::new(0);
static LAST_DUMP: AtomicU64 = AtomicU64::new(0);

#[inline(always)]
// percpu-hint: a statistic of the allocation census: a stale hart attributes one sample to another hart's syscall tag
fn hart() -> usize { azos_arch::ARCH.hart_id() }

#[inline(always)]
pub fn now() -> u64 { azos_arch::ARCH.now_ticks() }
#[inline(always)]
pub fn bucket(size: usize) -> usize {
    if size <= 8 { return 0; }
    let b = (usize::BITS - (size - 1).leading_zeros()) as usize - 3;
    if b >= NB { NB - 1 } else { b }
}

pub fn set_tag(nr: u64) {
    let h = hart();
    if h < HARTS { TAG[h].store((nr as usize % (NT - 1)) as u16, Relaxed); }
}

pub fn clear_tag() {
    let h = hart();
    if h < HARTS { TAG[h].store(TAG_KERNEL, Relaxed); }
}

pub fn on_alloc(size: usize, align: usize, t: u64, ok: bool) {
    let h = hart();
    let tag = if h < HARTS { TAG[h].load(Relaxed) as usize } else { NT - 1 };
    let b = bucket(size);
    CNT[tag][b].fetch_add(1, Relaxed);
    if size <= FINE_MAX { FINE[(size + 7) / 8].fetch_add(1, Relaxed); }
    A_N[b].fetch_add(1, Relaxed);
    A_T[b].fetch_add(t, Relaxed);
    if !ok { REFUSED.fetch_add(1, Relaxed); }
    if align > 16 { BIG_ALIGN.fetch_add(1, Relaxed); }
    if azos_sync::isr_depth::in_isr(h) { IN_ISR.fetch_add(1, Relaxed); }
    if ok {
        let live = LIVE.fetch_add(size as u64, Relaxed) + size as u64;
        PEAK.fetch_max(live, Relaxed);
    }
    let t0 = now();
    let t1 = now();
    EMPTY_T.fetch_add(t1.wrapping_sub(t0), Relaxed);
    EMPTY_N.fetch_add(1, Relaxed);
}

pub fn on_free(size: usize, t: u64) {
    let b = bucket(size);
    F_N[b].fetch_add(1, Relaxed);
    F_T[b].fetch_add(t, Relaxed);
    LIVE.fetch_sub(size as u64, Relaxed);
}

pub fn due(every: u64) -> bool {
    let n = now();
    let last = LAST_DUMP.load(Relaxed);
    n.wrapping_sub(last) >= every
        && LAST_DUMP.compare_exchange(last, n, Relaxed, Relaxed).is_ok()
}
