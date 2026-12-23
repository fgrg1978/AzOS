// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Probe sites in `.azos_keys` are rewritten once, on the boot CPU, before secondaries start. Orderings are never SeqCst.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CasOrder {
    Relaxed,
    /// Acquire on the failed read too.
    Acquire,
    /// Relaxed on the failed read. No store happened, so no Release half.
    Release,
    AcqRel,
}

impl CasOrder {
    #[inline(always)]
    pub const fn success(self) -> Ordering {
        match self {
            CasOrder::Relaxed => Ordering::Relaxed,
            CasOrder::Acquire => Ordering::Acquire,
            CasOrder::Release => Ordering::Release,
            CasOrder::AcqRel => Ordering::AcqRel,
        }
    }

    #[inline(always)]
    pub const fn failure(self) -> Ordering {
        match self {
            CasOrder::Relaxed | CasOrder::Release => Ordering::Relaxed,
            CasOrder::Acquire | CasOrder::AcqRel => Ordering::Acquire,
        }
    }
}

pub const RELAX_SPINS: u32 = azos_limits::SPIN_WAIT_RELAX_SPINS as u32;

/// Zacas `amocas` on riscv64, LSE `CAS*`/`SWP*` on aarch64.
pub const SITE_KEY_CAS: u32 = 65;
/// Zawrs `wrs.nto`.
pub const SITE_KEY_WAIT: u32 = 66;
/// Zihintpause `pause`.
pub const SITE_KEY_RELAX: u32 = 67;
pub const SITE_KIND_RV_ALT: u32 = 5;
pub const SITE_KIND_A64_ALT: u32 = 6;

pub trait SpinWait {
    #[inline(always)]
    fn cpu_relax(&self) {
        core::hint::spin_loop();
    }

    /// Never fails spuriously (`AtomicU32::compare_exchange`).
    #[inline(always)]
    fn cas32(&self, a: &AtomicU32, current: u32, new: u32, order: CasOrder) -> Result<u32, u32> {
        a.compare_exchange(current, new, order.success(), order.failure())
    }

    #[inline(always)]
    fn swap32(&self, a: &AtomicU32, new: u32, order: CasOrder) -> u32 {
        a.swap(new, order.success())
    }

    #[inline(always)]
    fn swap64(&self, a: &AtomicU64, new: u64, order: CasOrder) -> u64 {
        a.swap(new, order.success())
    }

    /// The slow path is out of line so the inline site keeps only the swap, the branch and one link register.
    #[inline(always)]
    fn tas_acquire32(&self, a: &AtomicU32) {
        if self.swap32(a, 1, CasOrder::Acquire) != 0 {
            tas_slow32(self, a);
        }
    }

    /// First step of a queued lock whose caller runs the slow half itself. 0: the lock is taken. Else the word the slow half starts from.
    #[inline(always)]
    fn qlock_start32(&self, a: &AtomicU32) -> u32 {
        a.fetch_or(1, Ordering::Acquire)
    }

    /// A CAS fast path that wrote nothing on failure passes the observed word with bit 0 set.
    #[inline(always)]
    fn qlock_acquire32(&self, a: &AtomicU32) {
        let old = self.qlock_start32(a);
        if old != 0 {
            // SAFETY: the symbol is the lock's slow half (azos_sync), with
            // this signature; `a` is a valid word.
            unsafe { azos_spin_mcs_slow32(a, old) }
        }
    }

    /// Byte store, not a sub-word AMO: the other three bytes change concurrently (RVWMO mixed-size, Armv8 byte single-copy atomicity, x86 TSO).
    #[inline(always)]
    fn unlock_low_byte32(&self, a: &AtomicU32) {
        a.fetch_and(!0xff, Ordering::Release);
    }

    /// Before the store that frees any lock: this CPU's device writes reach the device before the next holder's.
    /// `pinned`: the caller cannot change CPU. Nothing to do where a release store orders device writes too: aarch64 `stlr` (Device
    /// accesses are in its ordering) and x86_64 (stores retire in order, uncached ones included).
    #[inline(always)]
    fn order_device_writes(&self, pinned: bool) {
        let _ = pinned;
    }

    #[inline(always)]
    fn cas64(&self, a: &AtomicU64, current: u64, new: u64, order: CasOrder) -> Result<u64, u64> {
        a.compare_exchange(current, new, order.success(), order.failure())
    }

    /// May return early. Must not stall past another CPU's store to the word.
    #[inline(always)]
    fn wait_hint32(&self, a: &AtomicU32, expected: u32) {
        let _ = (a, expected);
        self.cpu_relax();
    }

    #[inline(always)]
    fn wait_hint64(&self, a: &AtomicU64, expected: u64) {
        let _ = (a, expected);
        self.cpu_relax();
    }

    /// A masked waiter must still answer an IPI the sender holds this lock for, or the two wait on each other.
    #[inline(always)]
    fn wait_service(&self) {}

    /// Reads are Relaxed. The caller orders what follows.
    #[inline(always)]
    fn wait_while32(&self, a: &AtomicU32, expected: u32) -> u32 {
        wait_while32(self, a, expected, &mut || {})
    }

    /// Calls `spin` once for each wait iteration, before the ISA relax or wait hint.
    #[inline(always)]
    fn wait_while32_observed(&self, a: &AtomicU32, expected: u32, spin: &mut impl FnMut()) -> u32
    where Self: Sized {
        wait_while32(self, a, expected, spin)
    }

    fn boot_site_wanted(&self, key: u32) -> bool {
        let _ = key;
        false
    }

    #[inline(always)]
    fn wait_while64(&self, a: &AtomicU64, expected: u64) -> u64 {
        let mut spins = 0u32;
        loop {
            let v = a.load(Ordering::Relaxed);
            if v != expected {
                return v;
            }
            if spins < RELAX_SPINS {
                spins += 1;
                self.cpu_relax();
            } else {
                if !cfg!(feature = "spin-service-canary") {
                    self.wait_service();
                }
                self.wait_hint64(a, expected);
            }
        }
    }
}

#[inline(always)]
fn wait_while32<S: SpinWait + ?Sized>(
    isa: &S, a: &AtomicU32, expected: u32, spin: &mut impl FnMut(),
) -> u32 {
    let mut spins = 0u32;
    loop {
        let v = a.load(Ordering::Relaxed);
        if v != expected {
            return v;
        }
        spin();
        if spins < RELAX_SPINS {
            spins += 1;
            isa.cpu_relax();
        } else {
            if !cfg!(feature = "spin-service-canary") {
                isa.wait_service();
            }
            isa.wait_hint32(a, expected);
        }
    }
}

extern "C" {
    pub fn azos_spin_mcs_slow32(a: &AtomicU32, old: u32);
}

#[inline(always)]
pub fn lock_slow32<S: SpinWait + ?Sized>(s: &S, a: &AtomicU32, old: u32) {
    if azos_limits::SPINLOCK_IMPL_MCS {
        // SAFETY: as in `qlock_acquire32`.
        unsafe { azos_spin_mcs_slow32(a, old) }
    } else {
        tas_slow32(s, a)
    }
}

#[inline(never)]
pub fn tas_slow32<S: SpinWait + ?Sized>(s: &S, a: &AtomicU32) {
    loop {
        s.wait_while32(a, 1);
        if s.swap32(a, 1, CasOrder::Acquire) == 0 {
            return;
        }
    }
}
