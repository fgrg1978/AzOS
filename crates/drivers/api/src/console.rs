// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

pub trait Console: Send + Sync {
    /// Console owner only. Leave interrupts as they are and hold no locks: the call may stall.
    /// Before the TX IRQ is up it polls the FIFO. After that it waits for ring space. The caller translates newlines.
    fn write_bytes(&self, bytes: &[u8]);
}
