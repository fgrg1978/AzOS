// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `canary=panic-splice-fatal` is a mode, not a canary: the culprit reads its own slot's unmapped stack guard page, so the `[FATAL]` halt is judged. Same quiesce (`panic::halt_begin`) on every ISA.
//! `canary=panic-nested` is a mode too: the handler panics once more inside its report, after the hart/task line ([`panic_in_report`]). One line, no second report. `panic-nested-report` runs the report again.
//! `canary=panic-in-boot-hold` and `canary=panic-in-hold` are modes: a panic inside a UART hold, alone on the console ([`panic_in_hold`]).

use core::fmt::Write as _;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use azos_records::kprintln;
use azos_time::{now, TIMER_FREQ};

const CULPRIT_HART: i8 = 0;
const FLOOD_HART: i8 = 1;
const MASKED_HART: i8 = 2;
/// Bounds how long CPU 2 stays masked, so no watchdog or grace period notices it.
const MASKED_BEFORE: u32 = 20;
const FLOOD_BEFORE: u32 = 200;
/// Without the gap the TX ring is full at panic and the handler's flush parks the flooder before the report. The splice needs an empty ring and a writer mid-line. 100 us is still a flood (10 000 lines/s).
const FLOOD_GAP_US: u64 = 100;
/// Held across the panic so containment (preemption depth) fails under either policy and the reset path runs. `lock()`, not `lock_irqsave()`, leaves the UART TX interrupt on until the handler masks it.
static HELD: azos_sync::SpinLock<u32> = azos_sync::SpinLock::new(0);

static FLOODED: AtomicU32 = AtomicU32::new(0);
static MASKED: AtomicU32 = AtomicU32::new(0);

/// Create the flooder and the culprit.
pub fn spawn() {
    if canary!("panic-in-boot-hold") {
        panic_in_hold(0);
    }
    let alone = canary!("panic-in-hold");
    azos_sched::task_create_affinity("splice-panic", if alone { panic_in_hold } else { culprit_task }, 0,
        azos_sched::DEFAULT_PRIORITY, CULPRIT_HART);
    if alone {
        return;
    }
    azos_sched::task_create_affinity("splice-flood", flood_task, 0,
        azos_sched::DEFAULT_PRIORITY, FLOOD_HART);
    azos_sched::task_create_affinity("splice-masked", masked_task, 0,
        azos_sched::DEFAULT_PRIORITY, MASKED_HART);
    kprintln!("[PANIC-SPLICE] flooder on cpu {}, masked flooder on cpu {}, culprit on cpu {}",
        FLOOD_HART, MASKED_HART, CULPRIT_HART);
}

struct Line {
    buf: [u8; 96],
    len: usize,
}

impl core::fmt::Write for Line {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let b = s.as_bytes();
        let n = b.len().min(self.buf.len() - self.len);
        self.buf[self.len..self.len + n].copy_from_slice(&b[..n]);
        self.len += n;
        Ok(())
    }
}

fn flood_task(_: usize) {
    let mut n = 0u32;
    loop {
        if n % 2 == 0 {
            kprintln!("[FLOOD] {:06} kernel line, the quick brown fox jumps over the lazy dog", n);
        } else {
            let mut line = Line { buf: [0; 96], len: 0 };
            let _ = writeln!(line, "[FLOOD] {:06} ring-3 line, the quick brown fox jumps over the lazy dog", n);
            azos_console::uart::console_write_ring3(&line.buf[..line.len]);
        }
        n = n.wrapping_add(1);
        FLOODED.store(n, Ordering::Release);
        gap();
    }
}

fn gap() {
    let t0 = now();
    while now().wrapping_sub(t0) < FLOOD_GAP_US * (TIMER_FREQ / 1_000_000) {
        core::hint::spin_loop();
    }
}

fn wait_for_lines(count: &AtomicU32, n: u32) {
    let tick = TIMER_FREQ / 1000;
    while count.load(Ordering::Acquire) < n {
        let deadline = now() + tick;
        while now() < deadline {
            azos_sched::task_block(azos_sched::WaitReason::Timer(deadline));
        }
    }
}

fn masked_task(_: usize) {
    wait_for_lines(&FLOODED, FLOOD_BEFORE);
    let _ = {
        use azos_arch::Interrupts;
        azos_arch::ARCH.disable_all()
    };
    let mut n = 0u32;
    loop {
        kprintln!("[FLOOD] {:06} masked line, the quick brown fox jumps over the lazy dog", n);
        n = n.wrapping_add(1);
        MASKED.store(n, Ordering::Release);
        gap();
    }
}

fn culprit_task(_: usize) {
    wait_for_lines(&FLOODED, FLOOD_BEFORE);
    wait_for_lines(&MASKED, MASKED_BEFORE);
    kprintln!("[PANIC-SPLICE] culprit panicking, {} flood lines out",
        FLOODED.load(Ordering::Acquire));
    let g = HELD.lock();
    if *g == 0 && canary!("panic-splice-fatal") {
        kprintln!("[PANIC-SPLICE] culprit faulting in the kernel");
        // No kernel mapping covers a task stack's guard page, on any ISA.
        let bad = azos_sched::scheduler::stack_guard_addr(0) as *const u64;
        // SAFETY: none; the fault is the point. The read never returns.
        let _ = unsafe { core::ptr::read_volatile(bad) };
    }
    if *g == 0 {
        panic!("panic-splice-smoke: deliberate panic while another CPU floods the console");
    }
}

fn panic_in_hold(_: usize) {
    azos_config::CFG_PANIC_REBOOT_DELAY_MS.store(200, Ordering::Release);
    let _held = azos_console::uart::acquire();
    panic!("panic-splice-smoke: a panic inside a console hold");
}

/// A kernel line once the console claim is released, as the crash log's file system prints. Only in the two hold modes.
pub fn line_after_claim() {
    if canary!("panic-in-boot-hold") || canary!("panic-in-hold") {
        kprintln!("[PANIC-SPLICE] a kernel line after the claim");
    }
}

/// `canary=panic-nested`, panic there, once. Once, so that the
/// `panic-nested-report` canary's second report runs to its end.
pub fn panic_in_report() {
    static FIRED: AtomicBool = AtomicBool::new(false);
    if canary!("panic-nested") && !FIRED.swap(true, Ordering::AcqRel) {
        panic!("panic-splice-smoke: a panic inside the panic handler's report");
    }
}
