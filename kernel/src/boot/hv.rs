// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Admit `[guest.NAME]` rows and install the monitor (Kconfig `VIRT`).
//! `HV_REQUIRE` stops the boot when this CPU cannot host guests.

use core::fmt::Write;

use azos_arch::HvImpl;
use azos_arch_api::{HvStatus, Hypervisor};
use azos_records::kprintln;
use azos_hv::admit::{admit, HostFacts, VirtRole};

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

/// Free MiB for guests. Ring-3 need counts every row as forking. Guest RAM is added back: `VMMD.ELF` budgets it and does not fork.
fn free_mib(topo: &azos_topology::Topology<'static>, rows: &[azos_topology::GuestSpec<'_>]) -> u64 {
    let page = azos_arch_api::PAGE_SIZE as u64;
    let free = azos_topology::units_for(azos_mm::pmm::free_pages() as u64, page);
    let reserve = azos_topology::boot_admission::kernel_reserve_pages();
    let is_vmmd = |t: &azos_topology::TaskSpec<'_>| t.name.as_bytes() == azos_topology::builder::TASK_VMMD_IMAGE;
    let need = match topo.memory_admission(free, reserve, azos_topology::RING3_DEFAULT_PAGES, &|t| !is_vmmd(t)) {
        Ok(m) => m.need,
        Err(_) => free,
    };
    let guests = azos_topology::builder::vmmd_pages(rows) - azos_topology::builder::VMMD_MEM_PAGES as u64;
    // Topology pages are 4 KiB.
    free.saturating_sub(need).saturating_add(guests) / 256
}

/// Guest RAM is MemObj frames charged to `VMMD.ELF`'s Domain. Guests may use half of `MAX_MEMOBJS`, `MAX_MEMOBJ_PAGES` pages each.
fn max_guest_mib() -> u64 {
    let objects = (azos_limits::MAX_MEMOBJS as u64) / 2;
    (objects * azos_ipc::MAX_MEMOBJ_PAGES as u64 * azos_arch_api::PAGE_SIZE as u64) >> 20
}

/// Admit guest rows and install the monitor. With none, leave `VMMD.ELF` unstarted: it would exit, restart until its budget gave up, and stall every `vmctl` importer.
pub(crate) fn install_hv(num_cpus: usize) {
    if install_monitor(num_cpus) {
        return;
    }
    let Some(topo) = azos_topology::get() else { return };
    if let Some(i) = topo.tasks().iter().position(|r| r.name.as_bytes() == azos_topology::builder::TASK_VMMD_IMAGE) {
        super::launch::mark_unstartable(i);
        kprintln!("[HV] {} not started: no monitor on this boot", azos_topology::builder::TASK_VMMD_IMAGE.escape_ascii());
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
    let facts = HostFacts { role, hv: status, online, rt, free_mib: free_mib(topo, rows), max_guest_mib: max_guest_mib() };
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
