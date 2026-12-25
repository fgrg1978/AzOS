// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `Cap<Device>` over an I/O port range (`ty::IOPORT`). Only `READ|WRITE`. A kernel-reserved port in the range refuses the grant.
//! 0x43 and 0x61 are granted: after `timer::calibrate` the kernel does not read PIT channel 0 or port 0x61. 0x40 and the CMOS pair stay reserved.

use azos_decision::{Rule, Verdict};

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

/// Record a refused open of `first..=last`: bus master `dev` is a kernel driver's (`Rule::Ring3Dma`).
pub fn record_open_refusal(tid: u32, dev: u32, first: u16, last: u16) {
    if !cfg!(feature = "ioport-open-silent-canary") {
        azos_decision::numbers::record_ring3_dma(Verdict::Refuse, dev, tid, range_word(first, last), azos_decision::numbers::DmaWhy::Ports);
    }
}

/// Grant `tid` the ports `"<first>.<count>"` or a device selector names. `None` when the spec is refused, the kernel drives a port in the range, or the cap table is full.
pub fn ioport_grant_cap(tid: u32, spec: &str, perms: CapPerms) -> Option<Cap<targets::IoPorts>> {
    ioport_grant_cap_classes(tid, spec, perms, 0)
}

/// [`ioport_grant_cap`] whose capability names the op classes of `classes` (bit n is class n).
pub fn ioport_grant_cap_classes(tid: u32, spec: &str, perms: CapPerms, classes: u64) -> Option<Cap<targets::IoPorts>> {
    if spec.contains(':') {
        let ports = azos_drv_bus::hwbus::resolve(spec).and_then(azos_drv_bus::hwbus::firmware_ports)?;
        return ioport_grant_firmware(tid, ports, perms, classes, azos_arch_api::ioport::PORTS, azos_arch_api::ioport::reserved);
    }
    // What the bus lists of the firmware's is asked for by its name: the same number is another thing on the next machine.
    let reserved = |first, last| azos_arch_api::ioport::reserved(first, last).or_else(|| azos_drv_bus::hwbus::firmware_port_in(first, last));
    ioport_grant_classes_in(tid, spec, perms, classes, azos_arch_api::ioport::PORTS, reserved)
}

/// Whether `first..=last` is free of the kernel's ports and of every port that commands DMA, asked of every grant wherever its range came from. `reserved` is
/// the first kernel port in a range. `master` says whether the holder of the range may command a bus master (`dev`, and whether ring 3 may have it), or the
/// ISA DMA controller ([`ISA_DMA_DEVICE`]); it records its refusal.
fn ports_clear(tid: u32, first: u16, last: u16, reserved: impl Fn(u16, u16) -> Option<u16>, master: impl Fn(u32, bool) -> bool) -> bool {
    if let Some(port) = reserved(first, last) {
        azos_decision::record(Rule::IoportReserved, Verdict::Refuse, tid, [first as u64, last as u64, port as u64]);
        return false;
    }
    if cfg!(feature = "ioport-master-canary") {
        return true;
    }
    if azos_arch_api::ioport::isa_dma_over(first, last) && !master(ISA_DMA_DEVICE, true) {
        return false;
    }
    // Writing a bus master's I/O BAR points it at memory. Every master in the range is asked.
    let mut n = 0;
    while let Some((dev, ring3_device)) = azos_drv_bus::hwbus::io_bar_master(first, last, n) {
        if !master(dev, ring3_device) {
            return false;
        }
        n += 1;
    }
    true
}

fn range_word(first: u16, last: u16) -> u64 {
    u64::from(first) | u64::from(last) << 16
}

/// `(first, last)` of the ACPI firmware's, which the bus listed for ring 3 from a table nobody checked. A bus master in the range is refused whatever the
/// policy: the row named the firmware's block and not that device.
pub fn ioport_grant_firmware(
    tid: u32,
    (first, last): (u16, u16),
    perms: CapPerms,
    classes: u64,
    ports: u32,
    reserved: impl Fn(u16, u16) -> Option<u16>,
) -> Option<Cap<targets::IoPorts>> {
    if perms != CapPerms::RW || u32::from(last) >= ports || last < first {
        return None;
    }
    let never = |dev: u32, _: bool| {
        azos_decision::numbers::record_ring3_dma(Verdict::Refuse, dev, tid, range_word(first, last), azos_decision::numbers::DmaWhy::Ports);
        false
    };
    if !cfg!(feature = "ioport-firmware-unchecked-canary") && !ports_clear(tid, first, last, reserved, never) {
        return None;
    }
    let range = azos_abi::cap::ioport_range(u32::from(first), u32::from(last - first) + 1)?;
    // Again under the table's lock, as [`ioport_grant_classes_in`]: here any bus master that came since is one too many.
    let still_clear = || {
        cfg!(any(feature = "ioport-firmware-unchecked-canary", feature = "grant-behind-arrival-canary"))
            || azos_drv_bus::hwbus::io_bar_master(first, last, 0).is_none()
    };
    crate::cap_store::grant_classes_live::<targets::IoPorts>(tid, perms, range, classes, &|_| still_clear())
}

/// [`ioport_grant_cap`] over `ports` ports. `reserved` is the first kernel port in the range. That port refuses the grant (`Rule::IoportReserved`).
pub fn ioport_grant_in(
    tid: u32,
    spec: &str,
    perms: CapPerms,
    ports: u32,
    reserved: impl Fn(u16, u16) -> Option<u16>,
) -> Option<Cap<targets::IoPorts>> {
    ioport_grant_classes_in(tid, spec, perms, 0, ports, reserved)
}

/// [`ioport_grant_in`] with the op classes of `classes`.
pub fn ioport_grant_classes_in(
    tid: u32,
    spec: &str,
    perms: CapPerms,
    classes: u64,
    ports: u32,
    reserved: impl Fn(u16, u16) -> Option<u16>,
) -> Option<Cap<targets::IoPorts>> {
    let range = ioport_resolve(spec, perms, ports)?;
    let (first, last) = azos_abi::cap::ioport_bounds(range)?;
    let policy = |dev: u32, ring3_device: bool| {
        crate::mmio_cap::master_window_ok(dev, ring3_device, tid, range_word(first, last), azos_decision::numbers::DmaWhy::Ports)
    };
    if !ports_clear(tid, first, last, reserved, policy) {
        return None;
    }
    // Again under the table's lock: a device that came since then has its ports taken back from every table, this one before or after.
    crate::cap_store::grant_classes_live::<targets::IoPorts>(tid, perms, range, classes, &|_| masters_admitted(first, last))
}

fn masters_admitted(first: u16, last: u16) -> bool {
    let mut masters = (0..).map_while(|n| azos_drv_bus::hwbus::io_bar_master(first, last, n));
    cfg!(feature = "ioport-master-canary") || cfg!(feature = "grant-behind-arrival-canary")
        || masters.all(|(dev, ring3_device)| crate::mmio_cap::master_admitted(dev, ring3_device))
}
