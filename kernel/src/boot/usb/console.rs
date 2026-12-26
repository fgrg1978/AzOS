// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! USB serial console (Kconfig `USB_CDC_CONSOLE`).
//! Input is pushed with interrupts masked: the other producers take the RX ring's lock from an interrupt handler.
//! The tap only copies, `\n` as `\r\n`, at most 64 bytes per hold. It may run in an interrupt handler or with locks held.
//! A device plugged in after boot gets no output, and its input is the code the gate asks for, until it is let in.
//! A full ring drops the newest bytes and counts them. Nothing is printed under the lock. A line printed there comes back through the tap.

use core::sync::atomic::{AtomicBool, Ordering};

use azos_arch::Interrupts;
use azos_devif::uart::{Chunk, CHUNK_DATA};
use azos_sync::SpinLock;
use azos_syscall::devices::PortClient;
use azos_usb::backlog::Backlog;
use azos_usb::class::Claim;
use azos_usb::confirm::{Kind, Standing, Subject};

use super::gate::GATE;

const RING: usize = azos_limits::USB_CDC_CONSOLE_BYTES as usize;

const TEE_STEP: usize = 64;

/// The device on the line may use the console. Set by [`hear`], cleared before the line is withdrawn.
static BOUND: AtomicBool = AtomicBool::new(false);

static OUT: SpinLock<Backlog<RING>> = SpinLock::new(Backlog::new());

/// What a device that is not let in typed, for the `usb` task. What does not fit is lost: a code is six digits.
struct Typed {
    /// The device on the line.
    claim: Option<Claim>,
    buf: [u8; 16],
    len: usize,
}

static TYPED: SpinLock<Typed> = SpinLock::new(Typed { claim: None, buf: [0; 16], len: 0 });

/// In the `usb` task, each turn: pass on the code typed, and open the line once the gate trusts the device.
pub(super) fn hear() {
    if BOUND.load(Ordering::Relaxed) {
        return;
    }
    let (claim, buf, len) = {
        let mut t = TYPED.lock_irqsave();
        let Some(claim) = t.claim else { return };
        (claim, t.buf, core::mem::take(&mut t.len))
    };
    let mut g = GATE.lock();
    for &b in &buf[..len] {
        g.text(claim, b);
    }
    if g.meet(claim, Kind::Serial) == Standing::Trusted {
        OUT.lock_irqsave().clear();
        BOUND.store(true, Ordering::Release);
    }
}

/// Queue `bytes` for the line. Any context.
pub(super) fn tee(bytes: &[u8]) {
    if !BOUND.load(Ordering::Relaxed) {
        return;
    }
    for piece in bytes.chunks(TEE_STEP) {
        let mut r = OUT.lock_irqsave();
        for &b in piece {
            if b == b'\n' {
                r.push(b'\r');
            }
            r.push(b);
        }
    }
}

pub(super) struct Console;

/// The one client. The table keeps a reference to it.
pub(super) static CONSOLE: Console = Console;

/// Ask the gate for `who`. The line opens in [`hear`], with the ring empty, so a device does not get an earlier one's bytes.
pub(super) fn bind(who: &Subject) {
    GATE.lock().seen(who, super::now_ms());
    *TYPED.lock_irqsave() = Typed { claim: Some(who.claim), buf: [0; 16], len: 0 };
    hear();
}

pub(super) fn unbind() {
    BOUND.store(false, Ordering::Release);
    OUT.lock_irqsave().clear();
    let gone = TYPED.lock_irqsave().claim.take();
    if let Some(claim) = gone {
        GATE.lock().forget(claim);
    }
}

impl PortClient for Console {
    fn rx(&self, chunk: &Chunk) -> bool {
        if !BOUND.load(Ordering::Acquire) {
            let mut t = TYPED.lock_irqsave();
            let at = t.len;
            for (slot, &b) in t.buf[at..].iter_mut().zip(chunk.bytes()) {
                *slot = b;
            }
            t.len = (at + chunk.bytes().len()).min(t.buf.len());
            return true;
        }
        let irq = azos_arch::ARCH.disable_all();
        let mut woke = false;
        for &b in chunk.bytes() {
            woke |= azos_console::uart::rx_push_line(b);
        }
        azos_arch::ARCH.restore(irq);
        if woke {
            super::super::console_rx_wake();
        }
        true
    }

    fn tx(&self) -> Option<Chunk> {
        let mut d = [0u8; CHUNK_DATA];
        let n = OUT.lock_irqsave().take(&mut d);
        (n != 0).then(|| Chunk::new(&d[..n], 0))
    }

    fn lost(&self) -> u32 {
        OUT.lock_irqsave().lost()
    }
}
