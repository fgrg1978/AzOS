// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Output side of a console device. Ring-3 writes dispatch through the one
//! method here (`azos_console::uart`).

pub trait Console: Send + Sync {
    /// Write the slice in FIFO-sized loads.
    ///
    /// The call can stall, so only the console owner makes it, with no lock
    /// held and interrupts left as the caller had them. After
    /// `azos_console::uart::enable_tx_irq` the platform UART copies into the
    /// TX ring and waits only while that ring is full. Until the interrupt
    /// is wired it spins on the transmit-ready bit between FIFO loads.
    ///
    /// `\n` to `\r\n` stays in `azos_console::uart::write_translated`, one
    /// level up. Otherwise each UART impl would keep its own copy.
    fn write_bytes(&self, bytes: &[u8]);
}
