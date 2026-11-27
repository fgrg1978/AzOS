// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Boot record of whether EL2 was kept, and the probe that the stub answers.

#[cfg(not(feature = "hyp-monitor"))]
use azos_arch::ext::hv::{self, Availability};
#[cfg(not(feature = "hyp-monitor"))]
use azos_records::kprintln;

/// With EL2 kept, the probe `HVC` runs here. A wrong stub stops the boot at this first use. A split image reports its monitor instead.
#[cfg(not(feature = "hyp-monitor"))]
pub(crate) fn report() {
    match hv::availability() {
        Availability::Resident => match hv::probe() {
            Some(abi) => {
                kprintln!("[BOOT] EL2:        kept; resident stub answers HVC (abi {})", abi);
                // Entering a guest needs the GICv3 virtual CPU interface: a
                // GICv2 machine keeps the stub (the host's PSCI goes through it)
                // and refuses guests.
                if azos_arch_api::Hypervisor::can_enter(&azos_arch::HvImpl) {
                    kprintln!("[BOOT] EL2:        guest entry ready (GICv3 virtual CPU interface)");
                } else {
                    kprintln!("[BOOT] EL2:        no guest entry (no GICv3 system-register interface)");
                }
            }
            None => kprintln!("[BOOT] EL2:        kept; the stub's probe HVC answered wrongly"),
        },
        Availability::Absent(reason) => {
            kprintln!("[BOOT] EL2:        none ({:?}); the hypervisor role degrades to none", reason)
        }
    }
    if let Some((esr, elr)) = hv::last_unhandled_trap() {
        kprintln!("[BOOT] EL2:        a PE is parked on an unhandled trap, ESR_EL2={:#x} ELR_EL2={:#x}", esr, elr);
    }
}
