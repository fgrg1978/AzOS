// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Can this machine, in this role, host the topology's guest rows? [`admit`] answers once, before any VM exists.

use azos_arch_api::HvStatus;
use azos_topology::{AdmissionError, GuestSpec, TaskSpec, Topology};

use crate::backend::Backend;
use crate::vm::{MAX_VCPUS, MAX_VMS};

/// MiB guests may take of `free` topology pages (4 KiB), `reserve` kept for the kernel. Ring-3 need counts every row as forking but the
/// monitor's, whose budget holds the guests' own RAM: that part is added back. A need the machine does not cover is a refusal, not a zero.
pub fn guest_capacity_mib(
    topo: &Topology<'_>,
    free: u64,
    reserve: u64,
    is_monitor: &dyn Fn(&TaskSpec<'_>) -> bool,
) -> Result<u64, AdmissionError> {
    let report = topo.memory_admission(free, reserve, azos_topology::RING3_DEFAULT_PAGES, &|t| !is_monitor(t))?;
    Ok(report.headroom / 256 + topo.guests().iter().map(|g| u64::from(g.mem_mib)).sum::<u64>())
}

/// What the boot does with the monitor's row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MonitorRow {
    Start,
    /// No guest is declared: the monitor would find nothing to serve.
    Unneeded,
    /// Guests are declared and this boot hosts none of them.
    NoHost,
}

/// `hosted`: the declared guests were admitted and installed.
pub const fn monitor_row(guests: &[GuestSpec<'_>], hosted: bool) -> MonitorRow {
    if guests.is_empty() {
        MonitorRow::Unneeded
    } else if hosted {
        MonitorRow::Start
    } else {
        MonitorRow::NoHost
    }
}

pub fn is_known_device(name: &[u8]) -> bool {
    Backend::from_name(name).is_some()
}

/// The hypervisor role of the image (Kconfig `VIRT`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VirtRole {
    None,
    /// vCPUs share harts.
    Hosted,
    /// One hart per vCPU, fixed at build time.
    Static,
}

impl VirtRole {
    pub const fn name(self) -> &'static str {
        match self {
            VirtRole::None => "none",
            VirtRole::Hosted => "hosted",
            VirtRole::Static => "static",
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct HostFacts {
    pub role: VirtRole,
    pub hv: HvStatus,
    /// Bit `n`: hart `n` is online.
    pub online: u64,
    /// Bit `n`: hart `n` holds a deadline reservation (the topology's real-time rows).
    pub rt: u64,
    /// MiB still free for guests, once the kernel's reserve is set aside.
    pub free_mib: u64,
    /// MiB of guest RAM the memory-object table can describe.
    pub max_guest_mib: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    RoleNone,
    /// The reason string from the probe.
    NoHypervisor(&'static str),
    TooManyVms { rows: usize, room: usize },
    TooManyVcpus { need: u32, room: usize },
    /// Every online hart holds a deadline reservation.
    NoHart,
    NotEnoughHarts { need: u32, have: u32 },
    Memory { need_mib: u64, free_mib: u64 },
    RamCeiling { need_mib: u64, max_mib: u64 },
    UnknownDevice { guest: u8, device: u8 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Admitted {
    pub guests: u8,
    pub vcpus: u16,
    pub mem_mib: u64,
    /// Harts a guest's vCPUs may run on. Hosted: the online harts that are not real-time. Static: that guest's own harts.
    pub affinity: [u64; MAX_VMS],
    /// Static only. vCPU `n` is pinned to the `n`-th hart of its mask, not free to use any of them.
    pub pinned: bool,
}

pub fn admit(rows: &[GuestSpec<'_>], facts: &HostFacts) -> Result<Admitted, Refusal> {
    let mut plan = Admitted { guests: 0, vcpus: 0, mem_mib: 0, affinity: [0; MAX_VMS], pinned: false };
    if rows.is_empty() {
        return Ok(plan);
    }
    if facts.role == VirtRole::None {
        return Err(Refusal::RoleNone);
    }
    if let HvStatus::Absent(why) = facts.hv {
        return Err(Refusal::NoHypervisor(why));
    }
    if rows.len() > MAX_VMS {
        return Err(Refusal::TooManyVms { rows: rows.len(), room: MAX_VMS });
    }
    let usable = facts.online & !facts.rt;
    if usable == 0 {
        return Err(Refusal::NoHart);
    }
    let vcpus: u32 = rows.iter().map(|r| r.cpus as u32).sum();
    if vcpus as usize > MAX_VCPUS {
        return Err(Refusal::TooManyVcpus { need: vcpus, room: MAX_VCPUS });
    }
    let mem: u64 = rows.iter().map(|r| r.mem_mib as u64).sum();
    if mem > facts.free_mib {
        return Err(Refusal::Memory { need_mib: mem, free_mib: facts.free_mib });
    }
    if mem > facts.max_guest_mib {
        return Err(Refusal::RamCeiling { need_mib: mem, max_mib: facts.max_guest_mib });
    }
    for (g, r) in rows.iter().enumerate() {
        for (d, name) in r.devices().iter().enumerate() {
            if !is_known_device(name.as_bytes()) {
                return Err(Refusal::UnknownDevice { guest: g as u8, device: d as u8 });
            }
        }
    }
    if facts.role == VirtRole::Static {
        let have = usable.count_ones();
        if vcpus > have {
            return Err(Refusal::NotEnoughHarts { need: vcpus, have });
        }
        plan.pinned = true;
        // Each guest takes the next free harts, lowest first.
        let mut free = usable;
        for (g, r) in rows.iter().enumerate() {
            for _ in 0..r.cpus {
                let h = free.trailing_zeros();
                free &= !(1u64 << h);
                plan.affinity[g] |= 1u64 << h;
            }
        }
    } else {
        for a in plan.affinity.iter_mut().take(rows.len()) {
            *a = usable;
        }
    }
    plan.guests = rows.len() as u8;
    plan.vcpus = vcpus as u16;
    plan.mem_mib = mem;
    Ok(plan)
}
