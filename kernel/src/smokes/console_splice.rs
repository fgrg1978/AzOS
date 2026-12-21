// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The ring-3 / kernel console splice smoke (`console-splice-smoke`).

use crate::*;

#[cfg(feature = "console-splice-smoke")]
static SPLICE_ACTIVE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// The writer waits for `splice-k`'s first line. A window where that printer never ran says nothing about splicing.
#[cfg(feature = "console-splice-smoke")]
static SPLICE_K_RUNNING: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

#[cfg(feature = "console-splice-smoke")]
static SPLICE_ISR_LINES: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// ISR `kprintln!` calls that have returned, deferred or on the wire, so the count can wait out in-flight lines.
#[cfg(feature = "console-splice-smoke")]
static SPLICE_ISR_PRINTED: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// `splice-k`'s line count once it has stopped. `u32::MAX` means still running.
#[cfg(feature = "console-splice-smoke")]
static SPLICE_K_DONE: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(u32::MAX);

#[cfg(feature = "console-splice-smoke")]
const SPLICE_LINES: u32 = 2000;

#[cfg(feature = "console-splice-smoke")]
const SPLICE_BOOT_SETTLE_MS: u64 = 2_000;
#[cfg(feature = "console-splice-smoke")]
const SPLICE_WAIT_MS: u64 = 30_000;

#[cfg(feature = "console-splice-smoke")]
pub(crate) fn console_splice_writer_task(_arg: usize) {
    use core::sync::atomic::Ordering;
    use azos_syscall::sleep::{sleep_ms, wait_until_ms};
    // Let boot finish printing, so the count is not mixed with boot lines.
    sleep_ms(SPLICE_BOOT_SETTLE_MS);
    kprintln!("[SPLICE] START lines={}", SPLICE_LINES);
    azos_console::uart::ring3_probe::reset();
    azos_console::uart::lock_probe::reset();
    SPLICE_ACTIVE.store(true, Ordering::SeqCst);
    if !wait_until_ms(SPLICE_WAIT_MS, 1, || SPLICE_K_RUNNING.load(Ordering::SeqCst)) {
        SPLICE_ACTIVE.store(false, Ordering::SeqCst);
        kprintln!("[SPLICE] FAIL splice-k never printed in {} ms", SPLICE_WAIT_MS);
        return;
    }
    let mut line = *b"[SPLICEU] n=0000 abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ END\n";
    for n in 0..SPLICE_LINES {
        let mut v = n;
        for k in (12..16).rev() {
            line[k] = b'0' + (v % 10) as u8;
            v /= 10;
        }
        azos_console::uart::console_write_ring3(&line);
    }
    SPLICE_ACTIVE.store(false, Ordering::SeqCst);
    // Read the counts only after the window's kernel lines have landed or been reported dropped.
    if !wait_until_ms(SPLICE_WAIT_MS, 1, || SPLICE_K_DONE.load(Ordering::SeqCst) != u32::MAX) {
        kprintln!("[SPLICE] FAIL splice-k did not stop in {} ms", SPLICE_WAIT_MS);
        return;
    }
    let k_lines = SPLICE_K_DONE.load(Ordering::SeqCst);
    if !wait_until_ms(SPLICE_WAIT_MS, 1, || {
        SPLICE_ISR_PRINTED.load(Ordering::SeqCst) == SPLICE_ISR_LINES.load(Ordering::SeqCst)
    }) {
        kprintln!("[SPLICE] FAIL an ISR line was still in flight after {} ms", SPLICE_WAIT_MS);
        return;
    }
    let (max_hold, holds, total_hold, max_call, calls, total_call) =
        azos_console::uart::ring3_probe::read();
    let (lk_max, lk_holds, lk_total, lk_bytes, lk_idle) = azos_console::uart::lock_probe::read();
    let (hwm, dropped_lines, deferred) = azos_console::uart::console_defer_stats();
    let (tx_async, tx_hwm, tx_irqs) = azos_console::uart::console_tx_stats();
    kprintln!("[SPLICE] DONE lines={} klines={} isr_lines={} defer_hwm={} defer_dropped_lines={} deferred_bytes={} ring3 holds={} max_hold_ticks={} total_hold_ticks={} calls={} max_call_ticks={} total_call_ticks={} uart_lock holds={} max_masked_ticks={} total_masked_ticks={} max_masked_wire_bytes={} idle_drains={} tick_hz={} tx_async={} tx_hwm={} tx_irqs={} max_masked_fill_bytes={}",
        SPLICE_LINES, k_lines, SPLICE_ISR_LINES.load(Ordering::Relaxed),
        hwm, dropped_lines, deferred,
        holds, max_hold, total_hold, calls, max_call, total_call,
        lk_holds, lk_max, lk_total, lk_bytes, lk_idle, azos_time::TIMER_FREQ,
        tx_async as u8, tx_hwm, tx_irqs, azos_console::uart::lock_probe::max_fill());
}

#[cfg(feature = "console-splice-smoke")]
pub(crate) fn console_splice_kprint_task(_arg: usize) {
    use core::sync::atomic::Ordering;
    // The writer raises the flag once, after its settle, so this wait is the settle plus the budget.
    if !azos_syscall::sleep::wait_until_ms(SPLICE_BOOT_SETTLE_MS + SPLICE_WAIT_MS, 1, || {
        SPLICE_ACTIVE.load(Ordering::SeqCst)
    }) {
        kprintln!("[SPLICE] FAIL splice-k: the writer never started");
        SPLICE_K_DONE.store(0, Ordering::SeqCst);
        return;
    }
    let mut n: u32 = 0;
    while SPLICE_ACTIVE.load(Ordering::SeqCst) {
        kprintln!("[SPLICEK] k={:05} ZYXWVUTSRQPONMLKJIHGFEDCBA9876543210zyxwvutsrqponmlkjihgfedcba KEND", n);
        n = n.wrapping_add(1);
        SPLICE_K_RUNNING.store(true, Ordering::SeqCst);
        // One ~100-byte line per ms, under the QEMU UART drain (~265 B/ms, from 241 µs / 64 B). While ring 3 holds the console, `kprintln!` is a memcpy, so an unpaced loop only measures the drop policy.
        let until = azos_time::now()
            + azos_time::TIMER_FREQ / 1_000;
        while azos_time::now() < until { core::hint::spin_loop(); }
    }
    SPLICE_K_DONE.store(n, Ordering::SeqCst);
}

#[cfg(feature = "console-splice-smoke")]
pub(crate) fn console_splice_isr_print() {
    use core::sync::atomic::Ordering;
    if SPLICE_ACTIVE.load(Ordering::Relaxed) {
        let n = SPLICE_ISR_LINES.fetch_add(1, Ordering::SeqCst);
        kprintln!("[SPLICEI] isr={:05} interrupt-context kernel line ------------------------------ IEND", n);
        SPLICE_ISR_PRINTED.fetch_add(1, Ordering::SeqCst);
    }
}
