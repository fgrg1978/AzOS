// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! aarch64 scheduler boot self-tests (Kconfig BOOT_SELFTESTS).

use crate::*;
use core::sync::atomic::{AtomicBool, AtomicU64};

/// Few iterations, inside the gate's bounded QEMU run. One observed preemption is the point.
#[cfg(target_arch = "aarch64")]
pub(crate) const PHASE3_TARGET_ITERS: u64 = 60;

/// Boot hart. The only one every `-smp` value has.
#[cfg(target_arch = "aarch64")]
pub(crate) const PHASE3_HART: i8 = 0;

/// Real spin, not `wfi`, so a tick can land mid-loop.
#[cfg(target_arch = "aarch64")]
const PHASE3_SPIN_COUNT: u64 = 600_000;

/// A spin's length depends on the host (TCG or an accelerator), so a task runs on past its
/// iterations until its peer advanced, giving up after this many fair-class peer waits.
#[cfg(target_arch = "aarch64")]
const PHASE3_GIVE_UP_BOUNDS: u64 = 16;

/// x20 canary patterns. A leak from the other task, or from neither, matches neither.
#[cfg(target_arch = "aarch64")]
const PHASE3_PATTERN_A: u64 = 0xA5A5_0000_0000_A001;
#[cfg(target_arch = "aarch64")]
const PHASE3_PATTERN_B: u64 = 0xB5B5_0000_0000_B002;

#[cfg(target_arch = "aarch64")]
static PHASE3_ITERS_A: AtomicU64 = AtomicU64::new(0);
#[cfg(target_arch = "aarch64")]
static PHASE3_ITERS_B: AtomicU64 = AtomicU64::new(0);

/// Spin-loop readback does not reach `context_switch.S`: trap entry already saved x20. The yield canary tests that file.
#[cfg(target_arch = "aarch64")]
static PHASE3_FP_MISMATCH_A: AtomicBool = AtomicBool::new(false);
#[cfg(target_arch = "aarch64")]
static PHASE3_FP_MISMATCH_B: AtomicBool = AtomicBool::new(false);

/// Yield canary: no trap frame in front of `task_yield`, so only `context_switch.S` can keep x20.
/// The spin-loop canary alone cannot make that claim.
#[cfg(target_arch = "aarch64")]
static PHASE3_YIELD_FP_MISMATCH_A: AtomicBool = AtomicBool::new(false);
#[cfg(target_arch = "aarch64")]
static PHASE3_YIELD_FP_MISMATCH_B: AtomicBool = AtomicBool::new(false);

/// Set only if the other task advanced before this one finished. Both counters finishing is not interleaving.
#[cfg(target_arch = "aarch64")]
static PHASE3_A_SAW_B_PROGRESS: AtomicBool = AtomicBool::new(false);
#[cfg(target_arch = "aarch64")]
static PHASE3_B_SAW_A_PROGRESS: AtomicBool = AtomicBool::new(false);

/// Spins a timer tick interrupted while the peer ran before the spin returned. IPIs and device interrupts do not count.
#[cfg(target_arch = "aarch64")]
static PHASE3_TIMER_PREEMPTS: AtomicU64 = AtomicU64::new(0);

#[cfg(target_arch = "aarch64")]
static PHASE3_FINISHERS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// One asm block, so the compiler cannot touch x20 between the write and the readback.
/// x20 because the kernel is soft-float (`aarch64-unknown-none-softfloat`) and kernel tasks may not hold FP state.
#[cfg(target_arch = "aarch64")]
#[inline(never)]
fn phase3_spin_with_x20(pattern: u64, spins: u64) -> u64 {
    let readback: u64;
    unsafe {
        core::arch::asm!(
            "mov x20, {pattern}",
            "mov {ctr}, {spins}",
            "20:",
            "subs {ctr}, {ctr}, #1",
            "b.ne 20b",
            "mov {out}, x20",
            pattern = in(reg) pattern,
            spins = in(reg) spins,
            ctr = out(reg) _,
            out = out(reg) readback,
            out("x20") _,
            options(nomem, nostack),
        );
    }
    readback
}

/// `asm!` `sym` needs an `extern "C"` item, and `task_yield` is a Rust fn.
#[cfg(target_arch = "aarch64")]
#[unsafe(no_mangle)]
extern "C" fn phase3_yield_shim() {
    azos_sched::task_yield();
}

/// The canary for `context_switch.S` x19-x28 save/restore. No trap frame on this path.
/// `clobber_abi("C")`: caller-saved registers may come back changed. x20 is callee-saved and must not.
#[cfg(target_arch = "aarch64")]
#[inline(never)]
fn phase3_probe_x20_across_yield(pattern: u64) -> u64 {
    let readback: u64;
    unsafe {
        core::arch::asm!(
            "mov x20, x9",
            "bl {yield_fn}",
            "mov x10, x20",
            in("x9") pattern,
            yield_fn = sym phase3_yield_shim,
            lateout("x10") readback,
            out("x20") _,
            clobber_abi("C"),
        );
    }
    readback
}

#[cfg(target_arch = "aarch64")]
fn phase3_spin_until_peer(
    pattern: u64,
    mine: &AtomicU64,
    peer: &AtomicU64,
    saw: &AtomicBool,
    mismatch: &AtomicBool,
) {
    let period = crate::entry::aarch64::TICK_PERIOD.load(Ordering::Relaxed);
    let wait = azos_sched::scheduler::fairq::peer_wait_bound(period);
    let give_up = azos_time::now().saturating_add(PHASE3_GIVE_UP_BOUNDS.saturating_mul(wait));
    let ticks = &crate::entry::aarch64::TICK_PER_HART[PHASE3_HART as usize];
    let saw_peer = azos_sched::eevdf_core::pace_until_peer(
        PHASE3_TARGET_ITERS,
        give_up,
        || {
            let cpu = azos_sched::smp::current_cpu_id();
            if cpu != PHASE3_HART as usize {
                kprintln!("[SCHED] FAILED: task with pattern {:#x} ran on hart {} (expected {})", pattern, cpu, PHASE3_HART);
                return None;
            }
            let ticks_before = ticks.load(Ordering::Acquire);
            let peer_before = peer.load(Ordering::Relaxed);
            if phase3_spin_with_x20(pattern, PHASE3_SPIN_COUNT) != pattern {
                mismatch.store(true, Ordering::Relaxed);
            }
            // A timer tick landed in this spin and the peer ran before the spin returned.
            if ticks.load(Ordering::Acquire) != ticks_before && peer.load(Ordering::Relaxed) != peer_before {
                PHASE3_TIMER_PREEMPTS.fetch_add(1, Ordering::Relaxed);
            }
            Some(mine.fetch_add(1, Ordering::Relaxed) + 1)
        },
        || peer.load(Ordering::Relaxed) > 0,
        azos_time::now,
    );
    if saw_peer {
        saw.store(true, Ordering::Relaxed);
    }
}

#[cfg(target_arch = "aarch64")]
pub(crate) fn phase3_task_a(_arg: usize) {
    phase3_spin_until_peer(PHASE3_PATTERN_A, &PHASE3_ITERS_A, &PHASE3_ITERS_B,
        &PHASE3_A_SAW_B_PROGRESS, &PHASE3_FP_MISMATCH_A);
    // After the preemption loop, so this yield is not part of that proof.
    let yield_readback = phase3_probe_x20_across_yield(PHASE3_PATTERN_A);
    if yield_readback != PHASE3_PATTERN_A {
        PHASE3_YIELD_FP_MISMATCH_A.store(true, Ordering::Relaxed);
    }
    phase3_task_done("A");
}

#[cfg(target_arch = "aarch64")]
pub(crate) fn phase3_task_b(_arg: usize) {
    phase3_spin_until_peer(PHASE3_PATTERN_B, &PHASE3_ITERS_B, &PHASE3_ITERS_A,
        &PHASE3_B_SAW_A_PROGRESS, &PHASE3_FP_MISMATCH_B);
    let yield_readback = phase3_probe_x20_across_yield(PHASE3_PATTERN_B);
    if yield_readback != PHASE3_PATTERN_B {
        PHASE3_YIELD_FP_MISMATCH_B.store(true, Ordering::Relaxed);
    }
    phase3_task_done("B");
}

/// The gate fails a row when a line starts with `FAILED:`.
#[cfg(target_arch = "aarch64")]
fn phase3_task_done(name: &str) {
    if PHASE3_FINISHERS.fetch_add(1, Ordering::AcqRel) == 0 {
        let _ = name;
        return;
    }

    let iters_a = PHASE3_ITERS_A.load(Ordering::Relaxed);
    let iters_b = PHASE3_ITERS_B.load(Ordering::Relaxed);
    let preempts = PHASE3_TIMER_PREEMPTS.load(Ordering::Relaxed);
    // The spin-loop canary and the yield canary (`context_switch.S` x19-x28) both have to pass.
    let fp_a_ok = !PHASE3_FP_MISMATCH_A.load(Ordering::Relaxed)
        && !PHASE3_YIELD_FP_MISMATCH_A.load(Ordering::Relaxed);
    let fp_b_ok = !PHASE3_FP_MISMATCH_B.load(Ordering::Relaxed)
        && !PHASE3_YIELD_FP_MISMATCH_B.load(Ordering::Relaxed);
    let interleaved = PHASE3_A_SAW_B_PROGRESS.load(Ordering::Relaxed)
        && PHASE3_B_SAW_A_PROGRESS.load(Ordering::Relaxed);

    kprintln!();
    if iters_a < PHASE3_TARGET_ITERS || iters_b < PHASE3_TARGET_ITERS {
        kprintln!("[SCHED] FAILED: task A ran {} times, task B ran {} times (need >= {} each)",
            iters_a, iters_b, PHASE3_TARGET_ITERS);
    } else if preempts == 0 {
        kprintln!("[SCHED] FAILED: task A and B both completed but no timer tick preempted a spin \
                   with the peer running in it");
    } else if !interleaved {
        kprintln!("[SCHED] FAILED: task A and B did not interleave — one ran to completion \
                   before the other made any progress (A_saw_B={} B_saw_A={})",
            PHASE3_A_SAW_B_PROGRESS.load(Ordering::Relaxed),
            PHASE3_B_SAW_A_PROGRESS.load(Ordering::Relaxed));
    } else if !fp_a_ok || !fp_b_ok {
        kprintln!("[SCHED] FAILED: x20 did not survive a context switch (task A ok={} task B ok={})",
            fp_a_ok, fp_b_ok);
    } else {
        kprintln!("[SCHED] task A ran {} times, task B ran {} times, interleaved", iters_a, iters_b);
        kprintln!("[SCHED] preemptions observed: {}", preempts);
        kprintln!("[SCHED] x20 survived every context switch on both tasks (task A, task B)");
    }
}

/// A few block-and-wake cycles for `find_best_cpu`, inside the gate's bounded QEMU run.
#[cfg(target_arch = "aarch64")]
const SMP_MIGRATE_PROBE_ITERS: u32 = 10;

#[cfg(target_arch = "aarch64")]
static SMP_MIGRATE_CPU_MASK: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// No runtime work-stealing. Each wake runs `find_best_cpu` again. The task prints the cores it actually saw.
#[cfg(target_arch = "aarch64")]
pub(crate) fn aarch64_migrate_probe_task(_arg: usize) {
    use azos_arch::{Cpu, ARCH};

    let mut mask: u32 = 0;
    for _ in 0..SMP_MIGRATE_PROBE_ITERS {
        let cpu = azos_sched::smp::current_cpu_id();
        if cpu < 32 {
            mask |= 1 << cpu;
        }
        let hz = azos_arch::timer::freq_hz();
        // ~50 ms (`hz / 20`): past the 100 Hz tick (~10 ms) so the timer wakes this task, and ten of them fit the gate's QEMU run.
        let delay_ticks = if hz == 0 { 1 } else { core::cmp::max(1, hz / 20) };
        let deadline = ARCH.now_ticks().wrapping_add(delay_ticks);
        azos_sched::task_block(azos_sched::WaitReason::Timer(deadline));
    }

    SMP_MIGRATE_CPU_MASK.store(mask, Ordering::Release);
    let distinct = mask.count_ones();
    if distinct > 1 {
        // MARKER, asserted by the gate.
        kprintln!("[SMP] smp-migrate-probe ran on {} distinct core(s) over its lifetime \
                   (mask={:#010b}) — a task migrated between cores", distinct, mask);
    } else {
        kprintln!("[SMP] smp-migrate-probe ran on {} core (mask={:#010b}) — no migration \
                   observed this run", distinct, mask);
    }
}
