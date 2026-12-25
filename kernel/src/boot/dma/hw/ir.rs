// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_arch::ARCH;
use azos_arch_api::{IntrRemap, RemapFormat, RemapMsg};
use azos_iommu::{ApicIds, Flavour, IntrMsi, IommuError, UnitHandle};
use azos_sync::SpinLock;

use super::{fleet, Fleet, Ids};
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

/// One machine has units of one maker.
fn entry(f: &Fleet<Ids>, msi: IntrMsi) -> RemapMsg {
    let (index, format) = if f.units().iter().any(|u| matches!(u.flavour, Flavour::AmdVi)) {
        (msi.data as u16, RemapFormat::Vector)
    } else {
        (azos_iommu::vtd_ir::msi_index(msi.address), RemapFormat::Index)
    };
    RemapMsg { address: msi.address, data: msi.data, index, format }
}

/// The entry of `vector` for `rid` delivering to `dest`: the one it has, else a new one (the old one of another
/// requester or destination is given back first).
fn router_route(rid: u32, vector: u8, dest: u32) -> Option<RemapMsg> {
    let unit = fleet()?;
    let made: Result<RemapMsg, (&str, IommuError)> = {
        let mut routes = ROUTES.lock();
        let slot = &mut routes[vector as usize];
        let held = *slot;
        match held {
            Some(r) if r.rid == rid && r.dest == dest => Ok(entry(&unit, r.msi)),
            old => match old.map_or(Ok(()), |r| unit.intr_unroute(r.rid, r.msi)) {
                Err(e) => Err(("old entry not released", e)),
                Ok(()) => {
                    *slot = None;
                    unit.intr_route(rid, vector, dest).map_err(|e| ("no table entry", e)).map(|msi| {
                        *slot = Some(Route { rid, dest, msi });
                        entry(&unit, msi)
                    })
                }
            },
        }
    };
    match made {
        Ok(e) => Some(e),
        Err((what, e)) => {
            azos_records::kwarn!("[IR] {} for {:#06x} vector {}, which gets no interrupt: {:?}", what, rid, vector, e);
            None
        }
    }
}

/// Give back the entry of `vector`; it stays recorded if the unit did not take it back.
fn router_unroute(vector: u8) {
    let Some(unit) = fleet() else { return };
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

/// Enable remapping in every unit that has it, route every IOAPIC pin through its unit's table, then refuse
/// compatibility-format interrupts there. The functions of a unit without it are not confined and get no message, by name. Stops at the first failure of
/// them all with a line: the units then keep passing the old format, as before.
pub(super) fn init(f: Fleet<Ids>, funcs: &[Option<azos_pci::FunctionInfo>]) {
    use azos_arch_api::isa::ExtPolicy;
    let policy = ExtPolicy::from_kconfig(azos_limits::X86_INTR_REMAP_NEVER, azos_limits::X86_INTR_REMAP_REQUIRE);
    if matches!(policy, ExtPolicy::Never)
        || crate::boot_hooks::interrupt_remapping() != azos_dma::InterruptRemapping::PresentOff
    {
        return;
    }
    let ids = ApicIds { x2apic: ARCH.intr_remap_wide_ids(), above_255: ARCH.intr_remap_far_ids() };
    if let Err(e) = f.intr_remap_enable(ids) {
        azos_records::kwarn!("[IR] interrupt remapping not enabled: {:?}", e);
        return;
    }
    if !ARCH.intr_remap_install(router_route, router_unroute) || !ARCH.intr_remap_set_on() {
        azos_records::kwarn!("[IR] the firmware does not say which requester an IOAPIC is: interrupts are not remapped");
        return;
    }
    if !ARCH.intr_remap_sources_closed() {
        azos_records::kwarn!("[IR] IOAPIC pin(s) not remappable: compatibility-format interrupts still pass");
        return;
    }
    match f.intr_remap_seal() {
        Ok(()) => {
            super::super::SEALED.store(true, core::sync::atomic::Ordering::Release);
            for info in funcs.iter().flatten().filter(|i| f.of(i.bdf.requester_id()).is_some_and(|u| !u.remaps())) {
                azos_records::kwarn!("[IR] {}: its IOMMU unit does not remap: no interrupt messages and no ring-3 driver", info.bdf);
            }
            kprintln!("[IR] interrupt remapping on: compatibility-format interrupts refused");
        }
        Err(e) => azos_records::kwarn!("[IR] compatibility-format interrupts not refused: {:?}", e),
    }
}
