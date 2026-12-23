// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The two bits of a function's configuration space the shared-line mediator reads and writes, through ECAM. A platform with the
//! port pair only, or a SoC host bridge, installs nothing: no function can be read there, so none shares a line.

use super::pci::KernelConfigSpace;
use azos_irq::intx::Pci2;
use azos_pci::{clear_command_bits, set_command_bits, Bdf, ConfigSpace, CMD_INTX_DISABLE, OFF_COMMAND, OFF_STATUS, OFF_VENDOR_ID};
use core::sync::atomic::{AtomicUsize, Ordering};

/// Interrupt Status in the Status register (PCI Local Bus 3.0, 6.2.3).
const STATUS_INTERRUPT: u16 = 1 << 3;

static ECAM: AtomicUsize = AtomicUsize::new(0);

struct Ecam;

static ACCESS: Ecam = Ecam;

fn access() -> &'static (dyn Pci2 + Sync) {
    &ACCESS
}

/// The ECAM the enumeration used, once it has run. 0 installs nothing.
pub(crate) fn install(ecam_base: usize) {
    if ecam_base != 0 {
        ECAM.store(ecam_base, Ordering::Release);
        azos_ipc::irq_shared::PCI.set(access);
    }
}

fn function(id: u32) -> (KernelConfigSpace, Bdf) {
    (KernelConfigSpace::ecam(ECAM.load(Ordering::Acquire)), Bdf::new((id >> 8) as u8, ((id >> 3) & 0x1f) as u8, (id & 7) as u8))
}

impl Pci2 for Ecam {
    fn interrupt_status(&self, id: u32) -> Option<bool> {
        let (cfg, bdf) = function(id);
        if cfg.read16(bdf, OFF_VENDOR_ID) == 0xFFFF {
            return None;
        }
        Some(cfg.read16(bdf, OFF_STATUS) & STATUS_INTERRUPT != 0)
    }

    fn interrupt_disable(&self, id: u32, off: bool) -> Option<bool> {
        let (mut cfg, bdf) = function(id);
        if cfg.read16(bdf, OFF_VENDOR_ID) == 0xFFFF {
            return None;
        }
        if off {
            set_command_bits(&mut cfg, bdf, CMD_INTX_DISABLE);
        } else {
            clear_command_bits(&mut cfg, bdf, CMD_INTX_DISABLE);
        }
        Some(cfg.read16(bdf, OFF_COMMAND) & CMD_INTX_DISABLE != 0)
    }
}
