// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_arch::ARCH;
use azos_arch_api::{IntrRemap, RemapFormat, RemapMsg};
use azos_iommu::{ApicIds, Flavour, IntrMsi, IommuError, UnitHandle};
use azos_sync::SpinLock;

use super::{fleet, Fleet, Ids};
use crate::kprintln;

mod routes;
use routes::{find, Route};

/// Each requester owns its mapping, including the native index returned by its unit.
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

/// Reuse the requester's entry or replace it when its destination changes.
fn router_route(rid: u32, vector: u8, dest: u32) -> Option<RemapMsg> {
    let unit = fleet()?;
    let made: Result<RemapMsg, (&str, IommuError)> = {
        let mut routes = ROUTES.lock_irqsave();
        let i = find(&*routes, Some(rid), vector)
            .or_else(|| routes.iter().position(Option::is_none))?;
        let slot = &mut routes[i];
        let held = *slot;
        match held {
            Some(r) if r.rid == rid && r.dest == dest => Ok(entry(&unit, r.msi)),
            old => match old.map_or(Ok(()), |r| unit.intr_unroute(r.rid, r.msi)) {
                Err(e) => Err(("old entry not released", e)),
                Ok(()) => {
                    *slot = None;
                    unit.intr_route(rid, vector, dest).map_err(|e| ("no table entry", e)).map(|msi| {
                        *slot = Some(Route { rid, vector, dest, msi });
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

/// The ring-3 identity stays reserved when its unit cannot retire the entry.
pub(crate) fn unroute_requester(rid: u32, vector: u8) -> bool {
    retire(Some(rid), vector)
}

/// Kernel pins and device routes hold globally allocated vectors.
fn router_unroute(vector: u8) {
    retire(None, vector);
}

fn retire(rid: Option<u32>, vector: u8) -> bool {
    let unit = fleet();
    let (rid, error) = {
        let mut routes = ROUTES.lock_irqsave();
        let Some(i) = find(&*routes, rid, vector) else { return true };
        let slot = &mut routes[i];
        let Some(r) = *slot else { return true };
        let Some(unit) = unit else { return false };
        match unit.intr_unroute(r.rid, r.msi) {
            Ok(()) => {
                *slot = None;
                return true;
            }
            Err(error) => (r.rid, error),
        }
    };
    azos_records::kwarn!("[IR] entry of {:#06x} vector {} not released: {:?}", rid, vector, error);
    false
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
