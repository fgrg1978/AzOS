// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

// arm-tpidr-all-tasks: every task's aarch64 `TPIDR_EL0` is its own across a
// switch (relibc writes it from EL0), and a new task starts with 0, not the
// value its hart's previous task left (`fp::switch_thread_pointer`). Late:
// (1) two native kernel tasks pinned to one CPU each write their own value and
// take turns, sleeping while the other runs; each must read its own back
// every turn. (2) A task writes a value and ends; a new task on the same CPU
// must read 0. riscv64 (`tp`, in every trap frame) and x86_64 (FS base, which
// ring 3 can only zero: `fs_base_ktests` in `entry/x86_64/boot_hooks.rs`) have no EL0-written register
// to test this way. Canary
// cargo feature `tpidr-foreign-only-canary` (only a Linux task's is kept, the
// old rule): both `not ok`.
// arch-only: TPIDR_EL0 is aarch64's EL0-writable thread pointer (see above).

use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

const VALUE: [u64; 2] = [0x7d1d_0000_0000_0a01, 0x7d1d_0000_0000_0b02];
const ROUNDS: usize = 4;
/// Whose turn it is: task `i` checks at `2 * round + i`, then adds 1.
static STEP: AtomicUsize = AtomicUsize::new(0);
/// Tasks finished.
static DONE: AtomicUsize = AtomicUsize::new(0);
/// The first wrong value a task read back (0: none), or what the new
/// task found.
static SEEN: AtomicU64 = AtomicU64::new(0);

/// This CPU's `TPIDR_EL0` becomes `v`; returns what it held.
fn swap_tpidr_el0(v: u64) -> u64 {
    let old: u64;
    // SAFETY: the kernel never uses TPIDR_EL0; these test tasks own it
    // while they run.
    unsafe { core::arch::asm!("mrs {0}, TPIDR_EL0", "msr TPIDR_EL0, {1}", out(reg) old, in(reg) v) };
    old
}

fn take_turns(i: usize) {
    let mine = VALUE[i];
    swap_tpidr_el0(mine);
    for round in 0..ROUNDS {
        // Asleep, the other task runs on this CPU and writes its own.
        if crate::ktest::wait("", || STEP.load(Ordering::Acquire) == 2 * round + i).is_err() {
            break;
        }
        let got = swap_tpidr_el0(mine);
        if got != mine {
            let _ = SEEN.compare_exchange(0, got, Ordering::Relaxed, Ordering::Relaxed);
        }
        STEP.fetch_add(1, Ordering::Release);
    }
    DONE.fetch_add(1, Ordering::Release);
}

fn leave_value(_: usize) {
    swap_tpidr_el0(VALUE[0]);
    DONE.fetch_add(1, Ordering::Release);
}

fn read_value(_: usize) {
    SEEN.store(swap_tpidr_el0(0), Ordering::Relaxed);
    DONE.fetch_add(1, Ordering::Release);
}

fn spawn(name: &str, entry: fn(usize), arg: usize, cpu: i8) -> Result<(), &'static str> {
    azos_sched::try_task_create_init(name, entry, arg, azos_sched::DEFAULT_PRIORITY, cpu,
        azos_sched::filter::TaskInit::default())
        .map(|_| ())
        .ok_or("no slot for a test task")
}

azos_ktest::ktest_late! {
    fn native_tasks_keep_tpidr_el0() {
        let cpu = (azos_percpu::nr_cpu_ids() - 1) as i8;
        STEP.store(0, Ordering::Relaxed);
        DONE.store(0, Ordering::Relaxed);
        SEEN.store(0, Ordering::Relaxed);
        spawn("ktest-tp-a", take_turns, 0, cpu)?;
        spawn("ktest-tp-b", take_turns, 1, cpu)?;
        crate::ktest::wait("the two tasks did not finish within KTEST_LATE_TIMEOUT_MS",
            || DONE.load(Ordering::Acquire) == 2)?;
        if STEP.load(Ordering::Relaxed) != 2 * ROUNDS {
            return Err("the two tasks did not take every turn");
        }
        match SEEN.load(Ordering::Relaxed) {
            0 => Ok(()),
            v if VALUE.contains(&v) => Err("a native task read the other task's TPIDR_EL0"),
            _ => Err("a native task read a TPIDR_EL0 neither task wrote"),
        }
    }
}

azos_ktest::ktest_late! {
    fn new_task_starts_with_tpidr_el0_zero() {
        let cpu = (azos_percpu::nr_cpu_ids() - 1) as i8;
        DONE.store(0, Ordering::Relaxed);
        SEEN.store(u64::MAX, Ordering::Relaxed);
        spawn("ktest-tp-old", leave_value, 0, cpu)?;
        crate::ktest::wait("the first task did not finish within KTEST_LATE_TIMEOUT_MS",
            || DONE.load(Ordering::Acquire) == 1)?;
        spawn("ktest-tp-new", read_value, 0, cpu)?;
        crate::ktest::wait("the new task did not finish within KTEST_LATE_TIMEOUT_MS",
            || DONE.load(Ordering::Acquire) == 2)?;
        match SEEN.load(Ordering::Relaxed) {
            0 => Ok(()),
            v if v == VALUE[0] => Err("a new task started with the previous task's TPIDR_EL0"),
            _ => Err("a new task started with a TPIDR_EL0 nobody gave it"),
        }
    }
}
