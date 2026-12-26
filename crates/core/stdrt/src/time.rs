// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The vDSO clock, the absolute sleep, and the yield. Where ring 3 can read the
//! hardware counter, a clock read is not a syscall.
//!
//! The kernel serves four clocks (`azos_abi::time::ClockId`): the monotonic one,
//! and three that are that clock plus an offset the vDSO page publishes
//! (`REAL`, `TAI`, `BOOT`; [`clock_now`]). None of those reads is a syscall.

#[cfg(not(any(target_arch = "riscv64", target_arch = "aarch64", target_arch = "x86_64")))]
compile_error!("stdrt time: no counter read for this ISA: a new ISA names its `counter` here");

use crate::pure::rdtime_is_native;
use crate::sys::{invoke_values, syscall6};
use azos_abi::invoke as inv;
use azos_abi::syscall_nr::{SLEEP_RELATIVE, SYS_SLEEP_UNTIL, SYS_YIELD};
use azos_abi::time::{counter_ticks, ClockError, ClockId, ClockOffsets, ClockRateWords, ClockWords, CounterWords};
use azos_abi::vdso::{user_base, VDSO_CLOCK2_OFFSET, VDSO_CLOCK_WORDS_OFFSET, VDSO_COUNTER_BASE_OFFSET, VDSO_LAYOUT_VERSION_OFFSET};

/// A vDSO word, with no seqlock of its own.
pub(crate) fn page_u32(off: usize) -> u32 {
    // SAFETY: the page is mapped at the base for every user task.
    unsafe { core::ptr::read_volatile((user_base() + off) as *const u32) }
}

/// The layout version the page carries.
pub(crate) fn vdso_layout_version() -> u32 {
    page_u32(VDSO_LAYOUT_VERSION_OFFSET)
}

/// A seqlock-protected word on the vDSO page.
fn page_u64(off: usize) -> u64 {
    let seq = (user_base() + 8) as *const u32;
    let data = (user_base() + off) as *const u64;
    loop {
        // SAFETY: the page is mapped at the base for every user task.
        let s1 = unsafe { core::ptr::read_volatile(seq) };
        if s1 & 1 != 0 {
            core::hint::spin_loop();
            continue;
        }
        core::sync::atomic::fence(core::sync::atomic::Ordering::Acquire);
        let v = unsafe { core::ptr::read_volatile(data) };
        core::sync::atomic::fence(core::sync::atomic::Ordering::Acquire);
        if s1 == unsafe { core::ptr::read_volatile(seq) } {
            return v;
        }
        core::hint::spin_loop();
    }
}

/// The counter ring 3 reads: the RISC-V `time` CSR, the AArch64 virtual counter or the x86_64 TSC.
#[inline(always)]
fn counter() -> u64 {
    let c: u64;
    #[cfg(target_arch = "riscv64")]
    unsafe {
        core::arch::asm!("rdtime {}", out(reg) c, options(nomem, nostack));
    }
    #[cfg(target_arch = "aarch64")]
    // The `isb` orders the read after earlier instructions, as in the kernel's clock.
    unsafe {
        core::arch::asm!("isb", "mrs {}, cntvct_el0", out(reg) c, options(nostack, preserves_flags));
    }
    #[cfg(target_arch = "x86_64")]
    {
        let (lo, hi): (u32, u32);
        unsafe { core::arch::asm!("rdtsc", out("eax") lo, out("edx") hi, options(nomem, nostack)) };
        c = ((hi as u64) << 32) | lo as u64;
    }
    c
}

/// The clock's ticks read in ring 3 and scaled as the page says; `None` where the kernel must be asked.
/// AArch64 always may read the virtual counter; the vDSO flag is a statement of the others.
#[inline(always)]
fn native_ticks() -> Option<u64> {
    if !cfg!(target_arch = "aarch64") && !rdtime_is_native(page_u32(0), page_u32(12)) {
        return None;
    }
    // SAFETY: the page is mapped at the base for every user task; both word blocks lie in it.
    let (clock, scale) = unsafe {
        (
            &*((user_base() + VDSO_CLOCK_WORDS_OFFSET) as *const ClockWords),
            &*((user_base() + VDSO_COUNTER_BASE_OFFSET) as *const CounterWords),
        )
    };
    counter_ticks(clock, scale, counter)
}

/// `DOMAIN_UPTIME`, nanoseconds, through a trap, where ring 3 may not read the counter.
#[cold]
fn ns_trap() -> u64 {
    match invoke_values::<{ inv::DOMAIN_UPTIME }>(inv::DOMAIN_SELF.to_word(), [0; 4]) {
        (0, [ns, ..]) => ns,
        _ => 0,
    }
}

/// Monotonic nanoseconds since boot. 0 when the page publishes no timebase (no vDSO).
pub fn now_ns() -> u64 {
    if crate::pure::layout_served(vdso_layout_version()) { page_now_ns() } else { ns_trap() }
}

/// [`now_ns`] on a page whose layout major is this reader's.
fn page_now_ns() -> u64 {
    let hz = page_u64(32);
    if hz == 0 {
        return 0;
    }
    match native_ticks() {
        Some(t) => azos_abi::time::ticks_to_ns(t, hz),
        None => ns_trap(),
    }
}

/// Real, TAI, and boot offsets the kernel published. All zero when no vDSO is mapped (bad magic).
fn clock_offsets() -> ClockOffsets {
    // SAFETY: the page is mapped at the base for every user task and
    // the read only loads.
    unsafe {
        crate::pure::page_clock_offsets(
            core::ptr::read_volatile(user_base() as *const u32),
            &*((user_base() + VDSO_CLOCK_WORDS_OFFSET) as *const ClockWords),
            &*((user_base() + VDSO_CLOCK2_OFFSET) as *const ClockRateWords),
        )
    }
}

/// Nanoseconds on clock `id`. No trap beyond what [`now_ns`] already does; on a page of another layout major,
/// `MONO` is the call and the other clocks are `Unsupported`.
/// `REAL`, `TAI`, and `BOOT` are `MONO` plus the published offset, zero until a
/// time source sets it. A reserved id is `Unsupported`.
pub fn clock_now(id: ClockId) -> Result<u64, ClockError> {
    crate::pure::clock_now_checked(id, page_u32(VDSO_LAYOUT_VERSION_OFFSET), page_now_ns, ns_trap, clock_offsets)
}

/// Nanoseconds since the Unix epoch: monotonic time plus an offset a time source set.
/// Until that offset is set, this is 1970 plus the uptime. `std::time::SystemTime::now` reads this.
pub fn real_now_ns() -> u64 {
    clock_now(ClockId::REAL).unwrap_or(0)
}

/// Block until the monotonic clock reaches `deadline_ns`. Returns at once if it already has.
pub fn sleep_until(deadline_ns: u64) {
    sleep(deadline_ns, 0);
}

fn sleep(ns: u64, flags: u64) {
    // SAFETY: a plain call; the result (slept, overrun, refused) changes
    // nothing the caller can do.
    unsafe { syscall6(SYS_SLEEP_UNTIL, ns, flags, 0, 0, 0, 0) };
}

/// Sleep `ns` nanoseconds. A request to stop does not cut it short; a forced stop does.
pub fn rest(ns: u64) {
    sleep(ns, SLEEP_RELATIVE);
}

/// Yield the CPU.
pub fn yield_now() {
    // SAFETY: a plain call.
    unsafe { syscall6(SYS_YIELD, 0, 0, 0, 0, 0, 0) };
}
