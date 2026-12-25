// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

// The order between a writer's output write and a stop, on two CPUs: the writer runs `order::write_fenced`
// on CPU 0; on CPU 1 the stop takes the latch, fences and writes the output safe, as `estop::latch_and_stop` does.
// The latch and the output are relaxed atomics, so `device_mb` alone orders them. They stand for the kernel's:
// a ktest kernel has no signed release to lift its latch. Canary `stop-look-skipped-canary`: `not ok`.

use azos_common::order::{device_mb, write_fenced, Drive, Permit};
use azos_sync::SpinLock;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering::{Relaxed, SeqCst}};

/// More urgent than the runner, so neither side waits for it.
const PRIO: u32 = 3;
/// The first round lands the stop between the permit and the write; the others let the two race, for `RACE_MS` at most.
const ROUNDS: u32 = 2000;
const RACE_MS: u64 = 200;

/// The output as its device holds it: 1 driven, 0 safe.
static OUTPUT: AtomicU32 = AtomicU32::new(0);
static ARMING: AtomicU64 = AtomicU64::new(0);
static STEP: AtomicU32 = AtomicU32::new(IDLE);
static DONE: AtomicBool = AtomicBool::new(false);
static VERDICT: SpinLock<Result<(), &'static str>> = SpinLock::new(Ok(()));

const IDLE: u32 = 0;
const STOP_NOW: u32 = 1;
const STOPPED: u32 = 2;
const END: u32 = 3;

fn until(step: u32) -> bool {
    let end = azos_time::now() + azos_time::TIMER_FREQ;
    while STEP.load(SeqCst) != step {
        if azos_time::now() >= end {
            return false;
        }
        core::hint::spin_loop();
    }
    true
}

fn stopper(_: usize) {
    let end = azos_time::now() + azos_time::TIMER_FREQ * 10;
    loop {
        match STEP.load(SeqCst) {
            STOP_NOW => {
                ARMING.fetch_add(1, Relaxed);
                device_mb();
                OUTPUT.store(0, Relaxed);
                STEP.store(STOPPED, SeqCst);
            }
            END => return,
            _ if azos_time::now() >= end => return,
            _ => core::hint::spin_loop(),
        }
    }
}

fn late_writes() -> Result<(), &'static str> {
    let end = azos_time::now() + azos_time::TIMER_FREQ / 1000 * RACE_MS;
    for round in 0..ROUNDS {
        if round != 0 && azos_time::now() >= end {
            break;
        }
        OUTPUT.store(0, Relaxed);
        let permit = Permit::at(ARMING.load(Relaxed));
        let mut answered = true;
        let (_, stands) = write_fenced(permit, || ARMING.load(Relaxed), || true, |d| {
            if d == Drive::Asked {
                STEP.store(STOP_NOW, SeqCst);
                if round == 0 {
                    answered = until(STOPPED);
                }
            }
            OUTPUT.store((d == Drive::Asked) as u32, Relaxed);
        });
        if !answered || !until(STOPPED) {
            return Err("the stopping CPU never answered");
        }
        if OUTPUT.load(Relaxed) != 0 {
            return Err("a write outlasted the stop that came after its permit");
        }
        if round == 0 && stands {
            return Err("a write made after the stop was reported as standing");
        }
        STEP.store(IDLE, SeqCst);
    }
    Ok(())
}

fn writer(_: usize) {
    let r = late_writes();
    STEP.store(END, SeqCst);
    *VERDICT.lock() = r;
    DONE.store(true, SeqCst);
}

azos_ktest::ktest_late! {
    fn effect_a_late_write_never_outlasts_the_stop() {
        let (Some(first), Some(second)) = (crate::ktest::online_cpu(0), crate::ktest::online_cpu(1)) else {
            return azos_ktest::skip!("needs two CPUs online");
        };
        STEP.store(IDLE, SeqCst);
        DONE.store(false, SeqCst);
        azos_sched::task_create_affinity("stop-order-stop", stopper, 0, PRIO, second);
        azos_sched::task_create_affinity("stop-order-write", writer, 0, PRIO, first);
        crate::ktest::wait("the writer never finished", || DONE.load(SeqCst))?;
        *VERDICT.lock()
    }
}
