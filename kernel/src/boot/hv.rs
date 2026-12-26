// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Admit `[guest.NAME]` rows and install the monitor (Kconfig `VIRT`).
//! `HV_REQUIRE` stops the boot when this CPU cannot host guests.

use core::fmt::Write;

use azos_arch::HvImpl;
use azos_arch_api::{HvStatus, Hypervisor};
use azos_records::kprintln;
use azos_hv::admit::{admit, monitor_row, HostFacts, MonitorRow, VirtRole};

static HV: HvImpl = HvImpl;

const fn role() -> VirtRole {
    if azos_limits::VIRT_STATIC {
        VirtRole::Static
    } else if azos_limits::VIRT_HOSTED {
        VirtRole::Hosted
    } else {
        VirtRole::None
    }
}

/// Bit `n`: hart `n` of `num_cpus`.
fn online_mask(num_cpus: usize) -> u64 {
    if num_cpus >= 64 { u64::MAX } else { (1u64 << num_cpus) - 1 }
}

/// The harts the topology's deadline reservations were placed on.
fn rt_mask(topo: &azos_topology::Topology<'static>, num_cpus: usize) -> u64 {
    match topo.deadline_admission(num_cpus, azos_sched::classes::level_order()) {
        Ok(r) => r.placement[..(r.placed as usize).min(r.placement.len())]
            .iter()
            .fold(0u64, |m, &(_, cpu)| m | 1u64.checked_shl(cpu as u32).unwrap_or(0)),
        // Already admitted. An error means the CPU count changed. Reserve every hart so no guest runs.
        Err(_) => online_mask(num_cpus),
    }
}

fn guest_capacity_mib(topo: &azos_topology::Topology<'static>) -> Result<u64, azos_topology::AdmissionError> {
    let free = azos_topology::units_for(azos_mm::pmm::free_pages() as u64, azos_arch_api::PAGE_SIZE as u64);
    azos_hv::admit::guest_capacity_mib(topo, free, azos_topology::boot_admission::kernel_reserve_pages(), &|t| {
        t.name.as_bytes() == azos_topology::builder::TASK_VMMD_IMAGE
    })
}

/// Guest RAM is MemObj frames charged to `VMMD.ELF`'s Domain. Guests may use half of `MAX_MEMOBJS`, `MAX_MEMOBJ_PAGES` pages each.
fn max_guest_mib() -> u64 {
    let objects = (azos_limits::MAX_MEMOBJS as u64) / 2;
    (objects * azos_ipc::MAX_MEMOBJ_PAGES as u64 * azos_arch_api::PAGE_SIZE as u64) >> 20
}

/// Admit guest rows and install the monitor. `VMMD.ELF` is left out of the manager's plan when it has no guest to serve.
pub(crate) fn install_hv(num_cpus: usize) {
    let hosted = install_monitor(num_cpus);
    let Some(topo) = azos_topology::get() else { return };
    let image = azos_topology::builder::TASK_VMMD_IMAGE;
    let Some(i) = topo.tasks().iter().position(|r| r.name.as_bytes() == image) else { return };
    match monitor_row(topo.guests(), hosted) {
        MonitorRow::Start => {}
        MonitorRow::Unneeded => {
            super::launch::mark_unneeded(i);
            kprintln!("[HV] {} not needed: no guest is declared", image.escape_ascii());
        }
        MonitorRow::NoHost => {
            super::launch::mark_unstartable(i);
            azos_records::kwarn!("[HV] {} not started: this boot hosts none of the declared guests", image.escape_ascii());
        }
    }
}

fn install_monitor(num_cpus: usize) -> bool {
    let role = role();
    let status = HV.status();
    if let HvStatus::Absent(why) = status {
        if azos_limits::HV_REQUIRE {
            super::isa::refuse(|w| write!(w, "[HV] role {}: no hypervisor ({}) and HV_REQUIRE is set", role.name(), why));
        }
    }
    let Some(topo) = azos_topology::get() else { return false };
    let rows = topo.guests();
    if rows.is_empty() {
        kprintln!("[HV] role {}: {}; no [guest.*] row declared", role.name(), describe(status));
        return false;
    }
    // `VMMD.ELF` is charged the guests' RAM, so a short budget leaves a guest with partial RAM.
    let need = azos_topology::builder::vmmd_pages(rows);
    let have = topo
        .row_mem(azos_topology::builder::TASK_VMMD_IMAGE, None, azos_topology::RING3_DEFAULT_PAGES)
        .map_or(0, |m| m.limit as u64);
    if have < need {
        kprintln!(
            "[HV] role {}: guests NOT admitted ({} row(s)): the VMMD.ELF row budgets {} pages and its own frames plus the guests' RAM are {}",
            role.name(), rows.len(), have, need
        );
        return false;
    }
    let (online, rt) = (online_mask(num_cpus), rt_mask(topo, num_cpus));
    let free_mib = match guest_capacity_mib(topo) {
        Ok(mib) => mib,
        Err(e) => {
            kprintln!("[HV] role {}: guests NOT admitted ({} row(s)): the ring-3 rows alone do not fit: {:?}", role.name(), rows.len(), e);
            return false;
        }
    };
    let facts = HostFacts { role, hv: status, online, rt, free_mib, max_guest_mib: max_guest_mib() };
    match admit(rows, &facts) {
        Ok(plan) => match azos_syscall::vm::install(&HV, rows, &plan, online, rt) {
            Ok(()) => {
                kprintln!(
                    "[HV] role {}: {} guest(s) admitted: {} vCPU(s) on harts {:#x} (real-time harts {:#x} excluded), {} MiB",
                    role.name(), plan.guests, plan.vcpus, online & !rt, rt, plan.mem_mib
                );
                for (i, g) in rows.iter().enumerate() {
                    kprintln!(
                        "[HV] guest {} ({}): {} cpus, {} MiB, envelope {}, {} backend(s); endpoint vm.{}",
                        i, g.name.as_str(), g.cpus, g.mem_mib, g.envelope.as_str(), g.devices_len, i
                    );
                }
                true
            }
            Err(e) => {
                kprintln!("[HV] role {}: guests admitted but the monitor refused them: {:?}", role.name(), e);
                false
            }
        },
        Err(r) => {
            kprintln!("[HV] role {}: guests NOT admitted ({} row(s)): {:?}", role.name(), rows.len(), r);
            false
        }
    }
}

fn describe(s: HvStatus) -> &'static str {
    match s {
        HvStatus::Usable(k) => k.name(),
        HvStatus::Absent(why) => why,
    }
}
