// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The writer's half of the stop. A stop stores the latch, orders it, then drives every output safe. A writer drives its output, orders that, then looks at the latch again.
//! `fence(SeqCst)` is `fence rw,rw` on riscv64: device I/O is outside it, so a register write may still be in flight when the next load runs. The device-order barrier below is the one name on the three ISAs.

#[cfg(not(target_os = "none"))]
use core::sync::atomic::AtomicU32;
#[cfg(target_has_atomic = "64")]
use core::sync::atomic::AtomicU64;
#[cfg(any(target_has_atomic = "64", not(target_os = "none")))]
use core::sync::atomic::Ordering;

#[cfg(not(target_os = "none"))]
pub static MB_CALLS: AtomicU32 = AtomicU32::new(0);

/// The instructions [`barrier_insn!`] takes. Another one does not compile.
#[doc(hidden)]
#[macro_export]
macro_rules! barrier_text {
    ("fence w, o") => { "fence w, o" };
    ("fence w, w") => { "fence w, w" };
    ("fence r, r") => { "fence r, r" };
    ("fence i, r") => { "fence i, r" };
    ("fence o, rw") => { "fence o, rw" };
    ("fence iorw, iorw") => { "fence iorw, iorw" };
    ("dmb oshst") => { "dmb oshst" };
    ("dmb oshld") => { "dmb oshld" };
    ("dmb osh") => { "dmb osh" };
    ("dsb ld") => { "dsb ld" };
    ("dsb sy") => { "dsb sy" };
}

#[doc(hidden)]
#[macro_export]
macro_rules! barrier_insn {
    ($text:tt) => {
        // SAFETY: a barrier; it touches no memory or register the caller sees.
        unsafe {
            core::arch::asm!($crate::barrier_text!($text), options(nostack, preserves_flags));
        }
    };
}

/// One ordering instruction by ISA: `$riscv`, `$arm`, or the expression `$other` elsewhere. The device and DMA barriers share it.
/// Not `nomem`: the compiler may not move an access across it either.
#[macro_export]
macro_rules! order_insn {
    ($riscv:tt, $arm:tt, $other:expr) => {{
        #[cfg(target_arch = "riscv64")]
        $crate::barrier_insn!($riscv);
        #[cfg(target_arch = "aarch64")]
        $crate::barrier_insn!($arm);
        #[cfg(not(any(target_arch = "aarch64", target_arch = "riscv64")))]
        {
            $other;
        }
    }};
}

/// Order every earlier access, device or memory, before every later one.
/// riscv64 `fence iorw,iorw`, aarch64 `dsb sy` (the write has reached the device), others the full fence.
#[inline(always)]
pub fn device_mb() {
    #[cfg(not(target_os = "none"))]
    MB_CALLS.fetch_add(1, Ordering::Relaxed);
    crate::order_insn!("fence iorw, iorw", "dsb sy", core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst));
}

/// What [`write_fenced`] asks of its `drive`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Drive {
    /// The output as the caller asked for it.
    Asked,
    /// The stop's level, written back over it.
    Safe,
}

/// The arming number a writer read before its first check. Every look at a write compares against it, never against a number read later: a permit from before a stop and its signed release stands for nothing.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Permit(u64);

impl Permit {
    /// `arming` is what the latch's `estop_arming` answered at the entry, before anything was decided.
    pub const fn at(arming: u64) -> Permit {
        Permit(arming)
    }

    pub const fn arming(self) -> u64 {
        self.0
    }

    /// Whether the arming number now is the one the permit was taken at.
    pub const fn holds(self, now: u64) -> bool {
        self.0 == now
    }
}

/// The arming number of the last write that moved a wheel or the payload, plus one. 0: none has.
#[cfg(target_has_atomic = "64")]
static MOVED_AT: AtomicU64 = AtomicU64::new(0);

/// A writer, before a write that moves its output. A permit from before a stop never takes the mark of a later write away.
#[inline]
#[cfg(target_has_atomic = "64")]
pub fn note_moving(permit: Permit) {
    let mark = permit.0.saturating_add(1);
    if MOVED_AT.load(Ordering::Relaxed) < mark {
        MOVED_AT.fetch_max(mark, Ordering::AcqRel);
    }
}

/// Whether an output has moved since the latch took the number `arming`. A pause between two moves does not end it: only the next stop does.
#[cfg(target_has_atomic = "64")]
pub fn moved_since(arming: u64) -> bool {
    MOVED_AT.load(Ordering::Acquire) == arming.saturating_add(1)
}

#[cfg(all(target_has_atomic = "64", not(any(target_os = "none", target_os = "azos"))))]
pub fn clear_moving_for_tests() {
    MOVED_AT.store(0, Ordering::Release);
}

crate::ro_hook! {
    /// Runs a closure with preemption off. The kernel installs it at boot; unset (host suites), the closure just runs.
    static CRITICAL: fn(&mut dyn FnMut());
}

pub fn set_critical(f: fn(&mut dyn FnMut())) {
    CRITICAL.set(f);
}

#[cfg(not(any(target_os = "none", target_os = "azos")))]
pub fn clear_critical_for_tests() {
    CRITICAL.clear_for_tests();
}

/// Write, order the write, look again. `drive` writes the output; `arming_now` reads the latch's arming number and `still` asks the rest of what permitted the write (the latch and halt rule).
/// Either the look sees the stop and the output goes back to [`Drive::Safe`], or the stop's own writes land after this one. The write and the look run with preemption off, so a task switched out between them cannot leave the write standing for a quantum.
/// Returns the answer of the last `drive` call, the retraction's when there was one, and whether the write stood.
pub fn write_fenced<R>(
    permit: Permit,
    arming_now: impl Fn() -> u64,
    still: impl Fn() -> bool,
    mut drive: impl FnMut(Drive) -> R,
) -> (R, bool) {
    let mut out: Option<(R, bool)> = None;
    let mut section = || {
        let mut last = drive(Drive::Asked);
        device_mb();
        #[cfg(feature = "stop-look-skipped-canary")]
        let ok = {
            let _ = (&arming_now, &still);
            true
        };
        #[cfg(not(feature = "stop-look-skipped-canary"))]
        let ok = permit.holds(arming_now()) && still();
        if !ok {
            last = drive(Drive::Safe);
        }
        out = Some((last, ok));
    };
    #[cfg(not(feature = "write-preemptible-canary"))]
    match CRITICAL.get() {
        Some(run) => run(&mut section),
        None => section(),
    }
    #[cfg(feature = "write-preemptible-canary")]
    section();
    match out {
        Some(done) => done,
        None => (drive(Drive::Safe), false),
    }
}
