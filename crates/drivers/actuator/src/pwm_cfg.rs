// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `PWMCFG`, the one control register the channels of a SiFive-layout PWM share. Enable and scale are bits of it, so each change reads
//! it and writes it back: one at a time, or one change puts back what another took away. The panic's disable waits for nobody. It says
//! when it begins and when it is over, and a change that met one clears the enable again.

use azos_common::order::device_mb;
use azos_drvkit::Mmio;
use azos_sync::SpinLock;
use core::sync::atomic::{AtomicU32, Ordering};

pub const PWMCFG: usize = 0x00;
/// Continuous output, of every channel.
pub const CFG_EN_ALWAYS: u32 = 1 << 12;

pub struct SharedCfg {
    lock: SpinLock<()>,
    /// The disables of [`stop`](Self::stop) that began, and those that are over.
    began: AtomicU32,
    over: AtomicU32,
}

impl SharedCfg {
    pub const fn new() -> Self {
        SharedCfg { lock: SpinLock::new(()), began: AtomicU32::new(0), over: AtomicU32::new(0) }
    }

    /// Write what `to` makes of the register. Interrupts stay off until the look for a stop, so the interrupt that halts this CPU for a
    /// panic does not come between.
    pub fn change(&self, m: &impl Mmio, to: impl FnOnce(u32) -> u32) {
        let _one = self.lock.lock_irqsave();
        let over = self.over.load(Ordering::SeqCst);
        // A stop that is over by the count wrote before the read.
        device_mb();
        m.write32(PWMCFG, to(m.read32(PWMCFG)));
        // Either the stop's store comes after this one, or it is seen to have begun.
        device_mb();
        if self.began.load(Ordering::SeqCst) != over {
            disable(m);
        }
    }

    /// Clear the enable with no lock. One that never ends, on a CPU that halted in it, leaves the outputs off for good.
    pub fn stop(&self, m: &impl Mmio) {
        self.began.fetch_add(1, Ordering::SeqCst);
        device_mb();
        disable(m);
        device_mb();
        self.over.fetch_add(1, Ordering::SeqCst);
    }
}

fn disable(m: &impl Mmio) {
    m.write32(PWMCFG, m.read32(PWMCFG) & !CFG_EN_ALWAYS);
}
