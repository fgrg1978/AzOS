// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use crate::cap::{targets, Cap, CapPerms};
use crate::cap_seed::seed_one_cap;
use crate::cap_store;
use crate::mmio_cap::{mmio_grant_cap, mmio_resolve, MmioMapError};
use azos_abi::cap::CapKind;
use azos_drv_bus::hwbus;

use super::cap_seed_bridge_tests::fresh_tid;
use crate::host_machine::machine;

const ACCESS_READ: u64 = CapPerms::READ.bits() as u64;
const ACCESS_RW: u64 = CapPerms::RW.bits() as u64;

const RTC: &str = "dt:google,goldfish-rtc";

fn handle(selector: &str) -> u32 {
    machine();
    hwbus::resolve(selector).unwrap_or_else(|| panic!("{selector} is on the machine"))
}

/// Does `tid` hold any `Device` capability at all?
fn holds_any_mmio(tid: u32) -> Option<bool> {
    cap_store::with_table(tid, |t| t.holds_kind_with(crate::cap::ty::MMIO, CapPerms::NONE))
}

#[test]
fn the_machine_is_what_these_tests_assume() {
    machine();
    let (rtc, uart, disk) = (handle(RTC), handle("dt:ns16550a"), handle("virtio:2"));
    assert_eq!(hwbus::user_window(rtc), Some((0x10_1000, 0x1000)), "the RTC nothing drives is mappable");
    assert_eq!(hwbus::user_window(uart), None, "the UART is the kernel's");
    assert_eq!(hwbus::user_window(disk), None, "so is the disk");
    assert_eq!(hwbus::user_window(handle("dt:vendor,nowindow")), None, "no window, nothing to map");
}

/// **A writable window on a device that masters the bus is granted only
/// where the kernel's policy says (an IOMMU confines it, or the build
/// accepts a kernel-trust driver); a read-only one, and a writable one on a
/// device that does not master the bus, are not asked about.**
///
/// **Canary.** `writable-master-canary`: the writable window is granted
/// with no policy installed.
#[test]
fn a_writable_window_on_a_bus_master_needs_the_policy() {
    let _g = crate::harness::serial();
    machine();
    let tid = fresh_tid();
    assert!(seed_one_cap(tid, CapKind::Device, CapPerms::RW, "mmio.dt:vendor,dmamaster").is_none(), "no policy: refused");
    assert!(seed_one_cap(tid, CapKind::Device, CapPerms::READ, "mmio.dt:vendor,dmamaster").is_some(), "read-only is granted");
    assert!(seed_one_cap(tid, CapKind::Device, CapPerms::RW, "mmio.dt:google,goldfish-rtc").is_some(), "no DMA: granted");
    crate::mmio_cap::set_writable_master_policy(|_| true);
    assert!(seed_one_cap(tid, CapKind::Device, CapPerms::RW, "mmio.dt:vendor,dmamaster").is_some(), "the policy admits it");
    crate::mmio_cap::set_writable_master_policy(|_| false);
}

/// **A writable window on a device-tree node nobody classified, or one the
/// table names a controller, needs the policy though the firmware gave the
/// node no DMA property; a known peripheral does not.** The K1's USB host
/// and the JH7110's AXI DMA engine carry none on a non-coherent SoC.
///
/// **Canary.** `writable-master-canary` (every grant passes) and hwbus's
/// `dt-unknown-peripheral-canary` (an unknown node reads as a peripheral).
#[test]
fn a_writable_window_on_an_unclassified_or_known_dt_master_needs_the_policy() {
    let _g = crate::harness::serial();
    machine();
    let tid = fresh_tid();
    for sel in ["mmio.dt:spacemit,k1-dwc3", "mmio.dt:snps,axi-dma-1.01a", "mmio.dt:vendor,unlisted"] {
        assert!(seed_one_cap(tid, CapKind::Device, CapPerms::RW, sel).is_none(), "{sel}: refused without the policy");
        assert!(seed_one_cap(tid, CapKind::Device, CapPerms::READ, sel).is_some(), "{sel}: read-only is granted");
    }
    assert!(seed_one_cap(tid, CapKind::Device, CapPerms::RW, "mmio.dt:google,goldfish-rtc").is_some(), "a known peripheral");
    crate::mmio_cap::set_writable_master_policy(|_| true);
    assert!(seed_one_cap(tid, CapKind::Device, CapPerms::RW, "mmio.dt:spacemit,k1-dwc3").is_some(), "the policy admits it");
    crate::mmio_cap::set_writable_master_policy(|_| false);
}

/// **A port grant over the I/O BAR of a bus master needs the same policy
/// as a writable window, and the refusal is recorded.** A legacy virtio
/// device's queue address, an IDE bus master's table pointer, are I/O
/// registers; a range that touches the BAR anywhere is refused, one beside
/// it is not.
///
/// **Canary.** `ioport-master-canary`: the BAR's ports are granted with no
/// policy.
#[test]
fn a_port_grant_over_a_bus_masters_io_bar_needs_the_policy() {
    use crate::ioport_cap::ioport_grant_in;
    use azos_decision::Rule;
    let _g = crate::harness::serial();
    machine();
    let tid = fresh_tid();
    let nowhere = |_: u16, _: u16| None;
    let refusals = |tid: u32| {
        let mut n = 0;
        azos_decision::for_each(|r| {
            if r.rule == Rule::Ring3Dma as u8 && r.n[0] == u64::from(tid) && r.n[2] == 5 {
                n += 1;
            }
        });
        n
    };
    for spec in ["768.32", "799.1", "767.2", "780.1"] {
        assert!(ioport_grant_in(tid, spec, CapPerms::RW, 1024, nowhere).is_none(), "{spec}: over the BAR");
    }
    crate::assert_recorded(refusals(tid), 4, "each refusal is recorded");
    for spec in ["800.8", "700.68"] {
        assert!(ioport_grant_in(tid, spec, CapPerms::RW, 1024, nowhere).is_some(), "{spec}: beside it");
    }
    crate::mmio_cap::set_writable_master_policy(|_| true);
    assert!(ioport_grant_in(tid, "768.32", CapPerms::RW, 1024, nowhere).is_some(), "the policy admits it");
    assert!(
        ioport_grant_in(tid, "512.32", CapPerms::RW, 1024, nowhere).is_none(),
        "a function a kernel driver owns is refused whatever the policy says"
    );
    // Every master the range touches is asked: the policy says yes for the
    // function at 0x300 only, and the range holds the one at 0x340 too.
    let first = handle("pci:1af4:1000");
    crate::mmio_cap::set_writable_master_policy(|h| h == hwbus::resolve("pci:1af4:1000").unwrap());
    assert!(ioport_grant_in(tid, "768.32", CapPerms::RW, 1024, nowhere).is_some(), "the one the policy admits");
    assert!(ioport_grant_in(tid, "768.96", CapPerms::RW, 1024, nowhere).is_none(), "a second master in the range");
    let _ = first;
    // The legacy ISA DMA controllers' ports have no BAR: the same policy asks.
    crate::mmio_cap::set_writable_master_policy(|_| false);
    for spec in ["0.32", "128.16", "192.32", "31.2"] {
        assert!(ioport_grant_in(tid, spec, CapPerms::RW, 1024, nowhere).is_none(), "{spec}: the ISA DMA ports");
    }
    crate::mmio_cap::set_writable_master_policy(|_| true);
    assert!(ioport_grant_in(tid, "0.32", CapPerms::RW, 1024, nowhere).is_some(), "the policy admits the ISA DMA ports");
    assert!(ioport_grant_in(tid, "33.2", CapPerms::RW, 1024, nowhere).is_some(), "the PIC is not a DMA controller");
    crate::mmio_cap::set_writable_master_policy(|_| false);
    crate::assert_recorded(refusals(tid), 5 + 1 + 4, "each refusal is recorded");
    // The open of ports a kernel driver took after the grant is refused and recorded too.
    crate::ioport_cap::record_open_refusal(tid, handle("pci:1af4:1000"), 0x300, 0x31f);
    crate::assert_recorded(refusals(tid), 5 + 1 + 4 + 1, "the open-time refusal is recorded");
}

/// A topology `irq.<selector>` grant mints the line the bus found for the
/// device the selector names, not a number the row wrote: the RTC's line
/// 11. A selector no device matches, and a device
/// with no line known, and a device a kernel driver owns, mint nothing.
///
/// **Canaries.** Mint `hwbus::line_of` of the handle + 1 in
/// `mmio_device_line`: the RTC's grant names line 12. Drop the
/// `hwbus::user_window` test there: the kernel UART's line is minted. Drop the
/// `mmio_line_free` test in `cap_seed::device_seed`: `irq.10` is minted.
#[test]
fn a_topology_irq_grant_by_selector_mints_the_devices_line() {
    machine();
    let tid = fresh_tid();
    let rtc = seed_one_cap(tid, CapKind::Device, CapPerms::READ, "irq.dt:google,goldfish-rtc").expect("the RTC's line");
    assert_eq!(cap_store::get(tid, Cap::<targets::Irq>::from_raw(rtc), CapPerms::READ), Ok(11));
    assert!(seed_one_cap(tid, CapKind::Device, CapPerms::READ, "irq.virtio:2").is_none(), "the kernel's disk's line");
    assert!(seed_one_cap(tid, CapKind::Device, CapPerms::READ, "irq.dt:vendor,absent").is_none(), "no such device");
    assert!(seed_one_cap(tid, CapKind::Device, CapPerms::READ, "irq.dt:vendor,nowindow").is_none(), "a device with no line");
    assert!(seed_one_cap(tid, CapKind::Device, CapPerms::READ, "irq.dt:ns16550a").is_none(), "the kernel's UART's line");
    assert!(seed_one_cap(tid, CapKind::Device, CapPerms::READ, "irq.10").is_none(), "the kernel's UART's line, by number");
    assert!(seed_one_cap(tid, CapKind::Device, CapPerms::READ, "irq.11").is_some(), "the RTC's line, by number");
}

/// **`irq.<selector>` mints no line a kernel device shares, and every
/// refused line grant is a decision record** (`line-grant`: the line and
/// why): the numeric form of a kernel device's line, a selector whose
/// device ring 3 may not have, and a selector whose line is shared. The
/// sharer has a window ring 3 may map, but its line is the kernel UART's too.
///
/// **Canaries.** `irq-selector-shared-canary`: the selector form skips the
/// shared-line test and mints line 10. `line-grant-silent-canary`: the
/// refusals write nothing.
#[test]
fn a_topology_irq_grant_by_selector_refuses_a_line_a_kernel_device_shares() {
    use azos_decision::Rule;
    machine();
    let tid = fresh_tid();
    assert!(hwbus::user_window(handle("dt:vendor,sharer")).is_some(), "the sharer is mappable");
    for target in ["irq.dt:vendor,sharer", "irq.10", "irq.dt:ns16550a", "irq.dt:no,such", "irq.dt:vendor,nowindow", "irq.9999999", "msi.1"] {
        assert!(seed_one_cap(tid, CapKind::Device, CapPerms::READ, target).is_none(), "{target}");
    }
    let mut got = Vec::new();
    azos_decision::for_each(|r| {
        if r.rule == Rule::LineGrant as u8 && r.subject == tid {
            got.push((r.n[0], r.n[2]));
        }
    });
    got.sort();
    crate::assert_recorded(
        got,
        vec![(0, 1), (0, 1), (0, 3), (1, 6), (10, 0), (10, 2), (9_999_999, 5)],
        "line and why of each refusal: the numeric form, a selector's device, its line, no device, the ranges",
    );
}

/// A topology `mmio.<selector>` grant mints a capability whose resource is
/// the device's HANDLE, with the permission declared, found by the same
/// presence test `cap_check` runs for `DOMAIN_MMIO_MAP`.
#[test]
fn a_topology_grant_mints_the_devices_handle_as_its_resource() {
    let tid = fresh_tid();
    let rtc = handle(RTC);
    let ro = seed_one_cap(tid, CapKind::Device, CapPerms::READ, "mmio.dt:google,goldfish-rtc")
        .expect("READ on the RTC mints");
    let rw = seed_one_cap(tid, CapKind::Device, CapPerms::RW, "mmio.dt:spacemit,k1-gpio")
        .expect("RW on a twin mints");
    assert_eq!(cap_store::get(tid, Cap::<targets::Mmio>::from_raw(ro), CapPerms::READ), Ok(rtc));
    assert_eq!(
        cap_store::get(tid, Cap::<targets::Mmio>::from_raw(rw), CapPerms::WRITE),
        Ok(handle("dt:spacemit,k1-gpio"))
    );
    let held = cap_store::with_table(tid, |t| {
        (
            t.holds_kind_resource_uncontained(crate::cap::ty::MMIO, rtc, CapPerms::READ),
            t.holds_kind_resource_uncontained(crate::cap::ty::MMIO, rtc, CapPerms::WRITE),
            t.holds_kind_resource_uncontained(crate::cap::ty::MMIO, 0x10_1000, CapPerms::READ),
        )
    });
    assert_eq!(held, Some((true, false, false)), "READ on the RTC, no WRITE, nothing at its address");
}

/// `#N` picks the Nth match in slot order, so two identical devices are
/// told apart by where the bus listed them; a count past the matches names
/// nothing.
#[test]
fn a_selector_counts_identical_devices_in_slot_order() {
    let tid = fresh_tid();
    let (a, b) = (handle("dt:spacemit,k1-gpio"), handle("dt:spacemit,k1-gpio#1"));
    assert_ne!(a, b);
    assert_eq!(hwbus::user_window(a), Some((0x2000_0000, 0x1000)));
    assert_eq!(hwbus::user_window(b), Some((0x2000_1000, 0x1000)));
    let h = seed_one_cap(tid, CapKind::Device, CapPerms::READ, "mmio.dt:spacemit,k1-gpio#1").unwrap();
    assert_eq!(cap_store::get(tid, Cap::<targets::Mmio>::from_raw(h), CapPerms::READ), Ok(b));
    assert!(hwbus::resolve("dt:spacemit,k1-gpio#2").is_none());
    assert!(seed_one_cap(tid, CapKind::Device, CapPerms::READ, "mmio.dt:spacemit,k1-gpio#2").is_none());
}

/// A selector mints nothing unless it names a device of this machine that
/// ring 3 may map, however it is spelled.
#[test]
fn minting_refuses_what_names_no_mappable_device() {
    machine();
    let tid = fresh_tid();
    for target in [
        "mmio.dt:no,such-device",   // nothing on the machine
        "mmio.dt:ns16550a",         // the kernel's UART
        "mmio.virtio:2",            // the kernel's disk
        "mmio.dt:vendor,nowindow",  // no window
        "mmio.pci:1af4:1041",       // not here
        "mmio.0",                   // an index is not a selector
        "mmio.4294967295",
        "mmio.dt:",
        "mmio.dt:spacemit,k1-gpio#x",
        "mmio.usb:1:2",
        "mmio",
        "mmio.",
    ] {
        assert!(
            seed_one_cap(tid, CapKind::Device, CapPerms::READ, target).is_none(),
            "`{target}` must not mint"
        );
    }
    assert_eq!(holds_any_mmio(tid), Some(false), "a refused grant minted something");
    // Positive control: the same minter, a device it may give.
    assert!(seed_one_cap(tid, CapKind::Device, CapPerms::READ, "mmio.dt:google,goldfish-rtc").is_some());
}

/// A grant no mapping could honour mints nothing: no READ (a mapping is
/// always readable), EXEC or DUP (a mapping is never executable, and
/// nothing delegates).
///
/// **Canary.** Make `mmio_grant_cap` skip `grant_fits`: the first
/// assertions go red.
#[test]
fn minting_refuses_a_permission_no_mapping_could_honour() {
    machine();
    let tid = fresh_tid();
    for (perms, what) in [
        (CapPerms::WRITE, "WRITE without READ"),
        (CapPerms::NONE, "no permission at all"),
        (CapPerms::ALL, "EXEC and DUP"),
        (CapPerms::from_bits_truncate(0b0101), "READ|EXEC"),
        (CapPerms::from_bits_truncate(0b1001), "READ|DUP"),
    ] {
        assert!(mmio_grant_cap(tid, RTC, perms).is_none(), "{what}");
    }
    assert_eq!(holds_any_mmio(tid), Some(false), "a refused grant minted something");
    // Positive controls: without them every line above is satisfied by a
    // minter that refuses everything.
    assert!(mmio_grant_cap(tid, RTC, CapPerms::READ).is_some());
    assert!(mmio_grant_cap(tid, RTC, CapPerms::RW).is_some());
}

/// `DOMAIN_MMIO_MAP`'s argument check: the window to map and whether it is
/// writable, or the errno. Asserted on the syscall return values, since
/// those are the ABI.
#[test]
fn map_arguments_resolve_to_the_window_or_the_errno() {
    let rtc = handle(RTC);
    assert_eq!(mmio_resolve(rtc as u64, ACCESS_READ), Ok((rtc, (0x10_1000, 0x1000), false)));
    assert_eq!(mmio_resolve(rtc as u64, ACCESS_RW), Ok((rtc, (0x10_1000, 0x1000), true)),
               "writing is the capability's to allow, not the device's");

    // A handle no live device has (past the table), one a kernel driver owns,
    // one with no window.
    for bad in [handle("dt:ns16550a"), handle("virtio:2"), handle("dt:vendor,nowindow"), hwbus::MAX_DEVICES as u32, u32::MAX] {
        assert_eq!(mmio_resolve(bad as u64, ACCESS_READ), Err(MmioMapError::BadIndex), "handle {bad:#x}");
    }
    assert_eq!(MmioMapError::BadIndex.status(), azos_abi::error::Status::Invalid);

    // Only READ and READ|WRITE: not zero, not WRITE alone, no EXEC or
    // DUP, nothing above the low nibble.
    for bad in [0u64, 0b0010, 0b0100, 0b0101, 0b0111, 0b1001, 0b1111, (1 << 32) | 1, u64::MAX] {
        assert_eq!(mmio_resolve(rtc as u64, bad), Err(MmioMapError::BadAccess), "access {bad:#x}");
    }
    assert_eq!(MmioMapError::BadAccess.status(), azos_abi::error::Status::Invalid);
}

/// **The alias the width closes.** The call takes a 64-bit register, and
/// a handle 4 GiB above a live one must name nothing.
///
/// **Canary.** Narrow `handle` to `u32` before the range check in
/// `mmio_resolve`: `rtc + 2^32` resolves to the RTC and this goes red.
#[test]
fn a_handle_above_32_bits_names_no_device() {
    let rtc = handle(RTC) as u64;
    for high in [1u64 << 32, (1 << 32) | rtc, rtc + (1 << 33), (1u64 << 63) | rtc] {
        assert_eq!(mmio_resolve(high, ACCESS_READ), Err(MmioMapError::BadIndex), "{high:#x}");
        assert_eq!(mmio_resolve(high, ACCESS_RW), Err(MmioMapError::BadIndex));
    }
}
