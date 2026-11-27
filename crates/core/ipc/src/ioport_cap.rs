// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `Cap<Device>` over an I/O port range (`ty::IOPORT`). Only `READ|WRITE`. A kernel-reserved port in the range refuses the grant.
//! 0x43 and 0x61 are granted: after `timer::calibrate` the kernel does not read PIT channel 0 or port 0x61. 0x40 and the CMOS pair stay reserved.

use azos_decision::{Rule, Verdict};

/// Third word of `Rule::Ring3Dma` for a port range over a bus-master I/O BAR or the ISA DMA controllers.
pub const WHY_IOPORT: u64 = 5;

/// Record id for the ISA DMA ports. They have no hardware-bus handle.
pub const ISA_DMA_DEVICE: u32 = u32::MAX;

use crate::cap::{targets, Cap, CapPerms};

/// Resource for `"<first>.<count>"` when it fits `ports` and `perms` is `READ|WRITE`. The bitmap opens `in` and `out` together.
pub fn ioport_resolve(spec: &str, perms: CapPerms, ports: u32) -> Option<u32> {
    if perms != CapPerms::RW {
        return None;
    }
    let (first, count) = spec.split_once('.')?;
    let (first, count) = (first.parse::<u32>().ok()?, count.parse::<u32>().ok()?);
    if count == 0 || first >= ports || count > ports - first {
        return None;
    }
    azos_abi::cap::ioport_range(first, count)
}

/// Record a refused open of `first..=last`: bus master `dev` is a kernel driver's (`Rule::Ring3Dma`, why 5).
pub fn record_open_refusal(tid: u32, dev: u32, first: u16, last: u16) {
    if !cfg!(feature = "ioport-open-silent-canary") {
        azos_decision::record(Rule::Ring3Dma, Verdict::Refuse, dev, [u64::from(tid), u64::from(first) | u64::from(last) << 16, WHY_IOPORT]);
    }
}

/// Grant `tid` the ports `"<first>.<count>"` names. `None` when the spec is refused, the kernel drives a port in the range, or the cap table is full.
pub fn ioport_grant_cap(tid: u32, spec: &str, perms: CapPerms) -> Option<Cap<targets::IoPorts>> {
    ioport_grant_in(tid, spec, perms, azos_arch_api::ioport::PORTS, azos_arch_api::ioport::reserved)
}

/// [`ioport_grant_cap`] over `ports` ports. `reserved` is the first kernel port in the range. That port refuses the grant (`Rule::IoportReserved`).
pub fn ioport_grant_in(
    tid: u32,
    spec: &str,
    perms: CapPerms,
    ports: u32,
    reserved: impl Fn(u16, u16) -> Option<u16>,
) -> Option<Cap<targets::IoPorts>> {
    let range = ioport_resolve(spec, perms, ports)?;
    let (first, last) = azos_abi::cap::ioport_bounds(range)?;
    if let Some(port) = reserved(first, last) {
        azos_decision::record(Rule::IoportReserved, Verdict::Refuse, tid, [first as u64, last as u64, port as u64]);
        return None;
    }
    // Writing a bus master's I/O BAR points it at memory. Every master in the range is asked, plus the ISA DMA ports ([`ISA_DMA_DEVICE`]).
    let range_word = u64::from(first) | u64::from(last) << 16;
    if !cfg!(feature = "ioport-master-canary") {
        let ask = |dev: u32, ring3_device: bool| crate::mmio_cap::master_window_ok(dev, ring3_device, tid, range_word, WHY_IOPORT);
        if azos_arch_api::ioport::isa_dma_over(first, last) && !ask(ISA_DMA_DEVICE, true) {
            return None;
        }
        let mut n = 0;
        while let Some((dev, ring3_device)) = azos_drv_bus::hwbus::io_bar_master(first, last, n) {
            if !ask(dev, ring3_device) {
                return None;
            }
            n += 1;
        }
    }
    crate::cap_store::grant::<targets::IoPorts>(tid, perms, range)
}
