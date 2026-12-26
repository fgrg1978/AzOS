// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The console over a controller's Debug Capability (Kconfig `USB_XHCI_DBC`), on the first controller that has one.
//! A task of its own moves it, so it goes on when the `usb` task does not. A halting kernel moves it itself, on the CPU that halts.
//! The tap only copies, `\n` as `\r\n`, over the oldest bytes when nobody reads. It may run in an interrupt handler or with locks held.

use core::sync::atomic::{AtomicBool, Ordering};

use azos_arch::Interrupts;
use azos_sync::SpinLock;
use azos_usb::backlog::Backlog;
use azos_usb::hw::Memory as _;
use azos_usb::xhci::dbc::{Dbc, Refused};

use super::host::{KMem, KRegs};
use super::KClock;
use crate::kprintln;

static OUT: SpinLock<Backlog<{ azos_limits::USB_XHCI_DBC_BYTES as usize }>> = SpinLock::new(Backlog::new());
static LINE: SpinLock<Option<Dbc<KRegs, KMem, KClock>>> = SpinLock::new(None);
/// The other machine stopped reading while this one halted.
static DEAF: AtomicBool = AtomicBool::new(false);

/// Queue `bytes` for the other machine. Any context.
pub(super) fn tee(bytes: &[u8]) {
    let mut out = OUT.lock_irqsave();
    for &b in bytes {
        put(&mut out, b);
    }
}

fn put(out: &mut Backlog<{ azos_limits::USB_XHCI_DBC_BYTES as usize }>, b: u8) {
    if b == b'\n' {
        out.push_over(b'\r');
    }
    out.push_over(b);
}

/// The kernel halts and `bytes` is what it says. What waited goes first. A lock somebody holds is left: its holder may never run again.
pub(super) fn last_words(bytes: &[u8]) {
    if DEAF.load(Ordering::Relaxed) {
        return;
    }
    let Some(mut out) = OUT.try_lock_irqsave() else { return };
    for &b in bytes {
        put(&mut out, b);
    }
    if let Some(d) = LINE.try_lock().as_mut().and_then(|line| line.as_mut()) {
        let sent = d.write_now(|b| out.take(b));
        DEAF.store(!sent && d.is_up(), Ordering::Relaxed);
    }
}

/// Try the controller at `regs`, which just started.
pub(super) fn offer(regs: KRegs, window: usize, mem: KMem, dma_mask: u64, what: &dyn core::fmt::Display) {
    if LINE.lock().is_some() {
        return;
    }
    match Dbc::new(regs, window, mem, KClock, dma_mask, azos_limits::USB_XHCI_DBC_INPUT) {
        Ok(d) => {
            *LINE.lock() = Some(d);
            kprintln!("[USB] {}: console on the debug capability{}", what, if azos_limits::USB_XHCI_DBC_INPUT { ", input too" } else { "" });
        }
        Err(Refused::Missing) => kprintln!("[USB] {}: no debug capability", what),
        Err(e) => azos_records::kwarn!("[USB] {}: debug capability not used: {:?}", what, e),
    }
}

/// Start the task that moves the line, if a controller has one.
pub(super) fn start() {
    if LINE.lock().is_some() {
        azos_sched::task_create("usb-dbc", task, 0, azos_sched::DEFAULT_PRIORITY);
    }
}

fn task(_arg: usize) {
    let mut was_up = false;
    loop {
        let mut typed = [0u8; azos_usb::xhci::dbc::PACKET as usize];
        let mut len = 0;
        let up = LINE.lock().as_mut().is_some_and(|d| {
            d.poll(
                |b| OUT.lock_irqsave().take(b),
                |b| {
                    typed[len..len + b.len()].copy_from_slice(b);
                    len += b.len();
                },
            );
            d.is_up()
        });
        if len != 0 {
            let irq = azos_arch::ARCH.disable_all();
            let woke = typed[..len].iter().fold(false, |w, &b| azos_console::uart::rx_push_line(b) | w);
            azos_arch::ARCH.restore(irq);
            if woke {
                crate::boot::console_rx_wake();
            }
        }
        if up != core::mem::replace(&mut was_up, up) {
            kprintln!("[USB] debug capability: {}", if up { "another machine reads the console" } else { "nobody reads it any more" });
        }
        // With nobody at the other end there is only a cable to notice.
        let ms = if up { azos_limits::USB_POLL_MS } else { azos_limits::USB_WATCHDOG_MS.max(azos_limits::USB_POLL_MS) };
        azos_syscall::sleep::sleep_ms(ms as u64);
    }
}
