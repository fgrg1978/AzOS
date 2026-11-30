// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! USB serial console (Kconfig `USB_CDC_CONSOLE`).
//! Input is pushed with interrupts masked: the other producers take the RX ring's lock from an interrupt handler.
//! The tap only copies, `\n` as `\r\n`, at most 64 bytes per hold. It may run in an interrupt handler or with locks held.
//! A full ring drops the newest bytes and counts them. Nothing is printed under the lock. A line printed there comes back through the tap.

use core::sync::atomic::{AtomicBool, Ordering};

use azos_arch::Interrupts;
use azos_devif::uart::{Chunk, CHUNK_DATA};
use azos_sync::SpinLock;
use azos_syscall::devices::PortClient;

const RING: usize = azos_limits::USB_CDC_CONSOLE_BYTES as usize;

const TEE_STEP: usize = 64;

/// Set after the table accepts the client, cleared before the line is withdrawn.
static BOUND: AtomicBool = AtomicBool::new(false);

struct Ring {
    buf: [u8; RING],
    head: usize,
    len: usize,
    lost: u32,
}

impl Ring {
    const fn new() -> Ring {
        Ring { buf: [0; RING], head: 0, len: 0, lost: 0 }
    }

    fn push(&mut self, b: u8) {
        if self.len == RING {
            self.lost = self.lost.wrapping_add(1);
            return;
        }
        self.buf[(self.head + self.len) % RING] = b;
        self.len += 1;
    }

    fn take(&mut self) -> Option<Chunk> {
        let n = self.len.min(CHUNK_DATA);
        if n == 0 {
            return None;
        }
        let mut d = [0u8; CHUNK_DATA];
        for (i, slot) in d[..n].iter_mut().enumerate() {
            *slot = self.buf[(self.head + i) % RING];
        }
        self.head = (self.head + n) % RING;
        self.len -= n;
        Some(Chunk::new(&d[..n], 0))
    }

    fn clear(&mut self) {
        self.head = 0;
        self.len = 0;
        self.lost = 0;
    }
}

static OUT: SpinLock<Ring> = SpinLock::new(Ring::new());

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

/// The ring starts empty, so a device plugged in later does not get an earlier one's bytes.
pub(super) fn bind() {
    OUT.lock_irqsave().clear();
    BOUND.store(true, Ordering::Release);
}

pub(super) fn unbind() {
    BOUND.store(false, Ordering::Release);
    OUT.lock_irqsave().clear();
}

impl PortClient for Console {
    fn rx(&self, chunk: &Chunk) -> bool {
        let irq = azos_arch::ARCH.disable_all();
        let mut woke = false;
        for &b in chunk.bytes() {
            woke |= azos_console::uart::rx_push(b);
        }
        azos_arch::ARCH.restore(irq);
        if woke {
            super::super::console_rx_wake();
        }
        true
    }

    fn tx(&self) -> Option<Chunk> {
        OUT.lock_irqsave().take()
    }

    fn lost(&self) -> u32 {
        OUT.lock_irqsave().lost
    }
}
