// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_arch::ARCH;
use azos_arch_api::{IntrRemap, RemapMsg};
use azos_iommu::{Flavour, IntrMsi, IommuError};
use azos_sync::SpinLock;

use super::{Found, UNIT};
use crate::kprintln;

/// What the unit gave a requester for one vector.
#[derive(Clone, Copy)]
struct Route {
    rid: u32,
    dest: u32,
    msi: IntrMsi,
}

/// By vector: one IDT, so a vector names one entry.
static ROUTES: SpinLock<[Option<Route>; 256]> = SpinLock::new([const { None }; 256]);

fn entry(msi: IntrMsi) -> RemapMsg {
    RemapMsg { address: msi.address, data: msi.data, index: azos_iommu::vtd_ir::msi_index(msi.address) }
}

/// The entry of `vector` for `rid` delivering to `dest`: the one it has, else a new one (the old one of another
/// requester or destination is given back first).
fn router_route(rid: u32, vector: u8, dest: u32) -> Option<RemapMsg> {
    let unit = (*UNIT.lock())?.unit;
    let made: Result<RemapMsg, (&str, IommuError)> = {
        let mut routes = ROUTES.lock();
        let slot = &mut routes[vector as usize];
        let held = *slot;
        match held {
            Some(r) if r.rid == rid && r.dest == dest => Ok(entry(r.msi)),
            old => match old.map_or(Ok(()), |r| unit.intr_unroute(r.rid, r.msi)) {
                Err(e) => Err(("old entry not released", e)),
                Ok(()) => {
                    *slot = None;
                    unit.intr_route(rid, vector, dest).map_err(|e| ("no table entry", e)).map(|msi| {
                        *slot = Some(Route { rid, dest, msi });
                        entry(msi)
                    })
                }
            },
        }
    };
    match made {
        Ok(e) => Some(e),
        Err((what, e)) => {
            azos_records::kwarn!("[IR] {} for {:#06x} vector {}: {:?}", what, rid, vector, e);
            None
        }
    }
}

/// Give back the entry of `vector`; it stays recorded if the unit did not take it back.
fn router_unroute(vector: u8) {
    let Some(unit) = (*UNIT.lock()).map(|u| u.unit) else { return };
    let failed = {
        let mut routes = ROUTES.lock();
        let slot = &mut routes[vector as usize];
        match slot.take() {
            Some(r) => match unit.intr_unroute(r.rid, r.msi) {
                Ok(()) => None,
                Err(e) => {
                    *slot = Some(r);
                    Some((r.rid, e))
                }
            },
            None => None,
        }
    };
    if let Some((rid, e)) = failed {
        azos_records::kwarn!("[IR] entry of {:#06x} vector {} not released: {:?}", rid, vector, e);
    }
}

/// Enable remapping, route every IOAPIC pin through the table, then refuse compatibility-format interrupts. Stops at the
/// first failure with a line: the unit then keeps passing the old format, as before.
pub(super) fn init(f: &Found) {
    use azos_arch_api::isa::ExtPolicy;
    let policy = ExtPolicy::from_kconfig(azos_limits::X86_INTR_REMAP_NEVER, azos_limits::X86_INTR_REMAP_REQUIRE);
    if !matches!(f.flavour, Flavour::Vtd)
        || matches!(policy, ExtPolicy::Never)
        || crate::boot_hooks::interrupt_remapping() != azos_dma::InterruptRemapping::PresentOff
    {
        return;
    }
    if let Err(e) = f.unit.intr_remap_enable(ARCH.intr_remap_wide_ids()) {
        azos_records::kwarn!("[IR] interrupt remapping not enabled: {:?}", e);
        return;
    }
    if !ARCH.intr_remap_install(router_route, router_unroute) || !ARCH.intr_remap_set_on() {
        azos_records::kwarn!("[IR] the arch refused the remapping router");
        return;
    }
    if !ARCH.intr_remap_sources_closed() {
        azos_records::kwarn!("[IR] IOAPIC pin(s) not remappable: compatibility-format interrupts still pass");
        return;
    }
    match f.unit.intr_remap_seal() {
        Ok(()) => {
            super::super::SEALED.store(true, core::sync::atomic::Ordering::Release);
            kprintln!("[IR] interrupt remapping on: compatibility-format interrupts refused");
        }
        Err(e) => azos_records::kwarn!("[IR] compatibility-format interrupts not refused: {:?}", e),
    }
}
