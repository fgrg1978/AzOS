// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use crate::cap::CapPerms;
use crate::cap_seed::seed_one_cap;
use crate::ioport_cap::ioport_resolve;
use azos_abi::cap::{ioport_bounds, ioport_range, CapKind};

use super::cap_seed_bridge_tests::fresh_tid;

/// `ioport.<first>.<count>`: the range, packed first | last << 16.
#[test]
fn a_target_resolves_to_its_range() {
    assert_eq!(ioport_resolve("66.2", CapPerms::RW, 1024), Some(0x42 | 0x43 << 16));
    assert_eq!(ioport_resolve("97.1", CapPerms::RW, 1024), Some(0x61 | 0x61 << 16));
    assert_eq!(ioport_resolve("1016.8", CapPerms::RW, 1024), Some(1016 | 1023 << 16), "up to the last port");
    assert_eq!(ioport_bounds(0x42 | 0x43 << 16), Some((0x42, 0x43)));
    assert_eq!(ioport_bounds(0x43 | 0x42 << 16), None, "last below first");
    assert_eq!(ioport_range(0xFFFF, 1), Some(0xFFFF_FFFF));
    assert_eq!(ioport_range(0xFFFF, 2), None);
    assert_eq!(ioport_range(5, 0), None);
}

/// Past the port space, empty, or not decimal: nothing. A port space of
/// 0 (riscv64, aarch64) refuses every range.
///
/// **Canary.** Drop the `count > ports - first` test: "1020.8" resolves.
#[test]
fn a_range_past_the_space_resolves_to_nothing() {
    for (spec, ports) in [("1020.8", 1024), ("1024.1", 1024), ("0.1025", 1024), ("5.0", 1024),
                          ("0.1", 0), ("97.1", 0), ("0x61.1", 1024), ("97", 1024), ("97.1.1", 1024),
                          ("-1.1", 1024), ("", 1024)] {
        assert_eq!(ioport_resolve(spec, CapPerms::RW, ports), None, "{spec} in {ports} ports");
    }
}

/// The bitmap opens a port for `in` and `out` together: READ alone,
/// WRITE alone, or any right beyond the two cannot be honoured.
#[test]
fn only_read_write_resolves() {
    for perms in [CapPerms::READ, CapPerms::WRITE, CapPerms::NONE, CapPerms::ALL, CapPerms::RW_DELEGATE] {
        assert_eq!(ioport_resolve("97.1", perms, 1024), None, "{:#x}", perms.bits());
    }
    assert!(ioport_resolve("97.1", CapPerms::RW, 1024).is_some(), "positive control");
}

/// The ports and the line of a device go from every table that holds one of them, however wide the range or whichever row named it,
/// and no other port or line goes. A grant that raced the arrival asks the bus again under its table's lock. **Canary.**
/// `grant-behind-arrival-canary`: it does not ask again, and the ports of the new device are granted.
#[test]
fn arrival_takes_ports_and_line() {
    use crate::cap::{targets, Cap};
    use crate::ioport_cap::ioport_grant_in;
    use azos_drv_bus::hwbus::{Device, PciId};
    use core::sync::atomic::{AtomicU32, Ordering::SeqCst};
    let _g = crate::harness::serial();
    crate::host_machine::machine();
    let (one, two) = (fresh_tid(), fresh_tid());
    let ports = |tid, spec| ioport_grant_in(tid, spec, CapPerms::RW, 1024, |_, _| None).expect(spec);
    let line = |tid, n| crate::irq_bind::irq_grant_cap_classes(tid, n, CapPerms::READ, 0, &|_| true).expect("a line");
    let (wide, beside, far) = (ports(one, "256.64"), ports(one, "320.8"), ports(two, "288.1"));
    let (its_line, other_line) = (line(two, 77), line(one, 78));
    let id = PciId { bus: 1, device: 0, function: 0, vendor: 0x1af4, device_id: 0x1041, class: 0x02_0000 };
    let mut dev = Device::pci(id).with_io_bar(0x120, 0x10);
    dev.irq = 77;
    let holds = |tid, c: Cap<targets::IoPorts>| crate::cap_store::get(tid, c, CapPerms::RW).is_ok();
    let holds_line = |tid, c: Cap<targets::Irq>| crate::cap_store::get(tid, c, CapPerms::READ).is_ok();
    assert_eq!(crate::mmio_cap::take_back(&dev, false), 2, "the range over it, and one port of it");
    assert_eq!([holds(one, wide), holds(two, far), holds(one, beside)], [false, false, true]);
    assert!(holds_line(two, its_line), "another device raises it too");
    assert_eq!(crate::mmio_cap::take_back(&dev, true), 1);
    assert_eq!([holds_line(two, its_line), holds_line(one, other_line)], [false, true]);

    static ASKED: AtomicU32 = AtomicU32::new(0);
    ASKED.store(0, SeqCst);
    crate::mmio_cap::set_writable_master_policy(|_| ASKED.fetch_add(1, SeqCst) == 0);
    let late = ioport_grant_in(one, "704.4", CapPerms::RW, 1024, |_, _| None);
    crate::mmio_cap::set_writable_master_policy(|_| false);
    assert!(late.is_none(), "a master the policy refuses came between the look and the grant");
    crate::cap_store::reset(one);
    crate::cap_store::reset(two);
}

/// The kernel's own ports are never granted, whatever a signed row asks,
/// and each refusal is recorded: a row asking for COM1 (0x3F8) gets
/// nothing and leaves an `ioport-reserved` record naming the range and
/// the first kernel port in it. The speaker's ranges, next to the PIT's
/// channel 0, still mint: 0x43 and 0x61 are granted by rule
/// (`ioport_cap.rs`'s module doc).
///
/// **Canary.** Drop the `reserved` test of `ioport_grant_in`: the COM1
/// row mints, and no record is written.
#[test]
fn a_row_asking_for_a_kernel_port_is_refused_and_recorded() {
    use crate::ioport_cap::ioport_grant_in;
    use azos_arch_api::ioport::PortSet;
    use azos_decision::{Rule, Verdict};
    // The machine the kernel bound: COM1, the PIT's channel 0, the CMOS pair.
    let kernel: PortSet<32> = PortSet::new();
    kernel.insert(0x3F8, 0x3FF);
    kernel.insert(0x40, 0x40);
    kernel.insert(0x70, 0x71);
    let reserved = |f, l| kernel.first_in(f, l);
    let records = |tid: u32| {
        let mut got = Vec::new();
        azos_decision::for_each(|r| {
            if r.rule == Rule::IoportReserved as u8 && r.subject == tid {
                got.push((r.verdict, r.n));
            }
        });
        got
    };
    // One task (the suite's pool is small): each step's records after the last's.
    let tid = fresh_tid();
    let refused = |n: [u64; 3]| (Verdict::Refuse as u8, n);
    assert!(ioport_grant_in(tid, "1016.1", CapPerms::RW, 1024, reserved).is_none(), "COM1's data port");
    crate::assert_recorded(records(tid), vec![refused([0x3F8, 0x3F8, 0x3F8])], "COM1's refusal");
    assert!(ioport_grant_in(tid, "1008.16", CapPerms::RW, 1024, reserved).is_none(), "a range over COM1");
    assert!(ioport_grant_in(tid, "64.4", CapPerms::RW, 1024, reserved).is_none(), "the PIT with channel 0");
    let all = vec![refused([0x3F8, 0x3F8, 0x3F8]), refused([0x3F0, 0x3FF, 0x3F8]), refused([0x40, 0x43, 0x40])];
    crate::assert_recorded(records(tid), all.clone(), "the three refusals");
    // The positive controls: no kernel port in the range, a grant and no record.
    for spec in ["66.2", "97.1", "160.1", "1000.8"] {
        assert!(ioport_grant_in(tid, spec, CapPerms::RW, 1024, reserved).is_some(), "{spec}");
    }
    // A target the minter refuses first is not a kernel-port refusal.
    assert!(ioport_grant_in(tid, "1016.1", CapPerms::READ, 1024, reserved).is_none());
    assert!(ioport_grant_in(tid, "1020.8", CapPerms::RW, 1024, reserved).is_none());
    crate::assert_recorded(records(tid), all.clone(), "no record but the kernel-port refusals");
    // The seed arm reaches the minter (the same task: the pool is small):
    // on this build's port space (the host suite's .config, 0 off x86_64)
    // a grant mints exactly when the space holds the range.
    let got = seed_one_cap(tid, CapKind::Device, CapPerms::RW, "ioport.97.1");
    assert_eq!(got.is_some(), azos_arch_api::ioport::PORTS > 0x61, "{got:?}");
    assert!(seed_one_cap(tid, CapKind::Device, CapPerms::RW, "ioport.65535.2").is_none());
    crate::assert_recorded(records(tid), all, "the seed arm wrote no kernel-port record");
}

/// Ports the bus lists as the firmware's are granted by name, read-write, inside the port space, and to nobody by number.
#[test]
fn firmware_ports_granted_by_name() {
    use crate::ioport_cap::ioport_grant_firmware;
    use azos_drv_bus::hwbus;
    let _g = crate::harness::serial();
    crate::host_machine::machine();
    let tid = fresh_tid();
    let none = |_: u16, _: u16| None;
    let block = hwbus::resolve("acpi:gpe0").and_then(hwbus::firmware_ports).expect("listed");
    assert_eq!(block, (0x380, 0x38F));
    assert!(ioport_grant_firmware(tid, block, CapPerms::RW, 0, 1024, none).is_some());
    for perms in [CapPerms::READ, CapPerms::RW_DELEGATE] {
        assert!(ioport_grant_firmware(tid, block, perms, 0, 1024, none).is_none());
    }
    assert!(ioport_grant_firmware(tid, block, CapPerms::RW, 0, 0x38F, none).is_none(), "the last port is past the space");
    assert_eq!((hwbus::firmware_port_in(0x37F, 0x3FF), hwbus::firmware_port_in(0x388, 0x388)), (Some(0x380), Some(0x388)));
    assert_eq!((hwbus::firmware_port_in(0, 0x37F), hwbus::firmware_port_in(0x390, 0xFFFF)), (None, None));
    assert!(seed_one_cap(tid, CapKind::Device, CapPerms::RW, "ioport.904.1").is_none(), "0x388, by number");
    for spec in ["ioport.acpi:absent", "ioport.pci:1af4:1000"] {
        assert!(seed_one_cap(tid, CapKind::Device, CapPerms::RW, spec).is_none(), "{spec}");
    }
}

/// The FADT is firmware too. One that puts its events over the SMI port, the PCI configuration ports, the ISA DMA controller or a device's BAR gets the refusal
/// a row that numbers those ports gets, and a policy that lets ring 3 have bus masters does not change it: the row did not name the device.
///
/// **Canary.** `ioport-firmware-unchecked-canary`: every one is granted.
#[test]
fn firmware_ports_get_every_check() {
    use crate::ioport_cap::ioport_grant_firmware;
    use azos_arch_api::ioport::PortSet;
    use azos_decision::Rule;
    let _g = crate::harness::serial();
    crate::host_machine::machine();
    let tid = fresh_tid();
    let kernel: PortSet<2048> = PortSet::new();
    kernel.insert(0xB2, 0xB2);
    kernel.insert(0xCF8, 0xCFF);
    let reserved = |f, l| kernel.first_in(f, l);
    crate::mmio_cap::set_writable_master_policy(|_| true);
    // SMI_CMD; the PCI pair; the 8237 pages; a function's BAR at 0x2C0, from both sides.
    for ports in [(0xB0, 0xB3), (0xCF8, 0xCFF), (0xCFC, 0xCFD), (0x80, 0x83), (0x2DC, 0x2E3), (0x2B8, 0x2C3)] {
        assert!(ioport_grant_firmware(tid, ports, CapPerms::RW, 0, 0x1_0000, reserved).is_none(), "{ports:x?}");
    }
    assert!(ioport_grant_firmware(tid, (0x620, 0x62F), CapPerms::RW, 0, 0x1_0000, reserved).is_some(), "the control");
    crate::mmio_cap::set_writable_master_policy(|_| false);
    let mut seen = [0u32; 2];
    azos_decision::for_each(|r| {
        seen[0] += u32::from(r.rule == Rule::IoportReserved as u8 && r.subject == tid);
        seen[1] += u32::from(r.rule == Rule::Ring3Dma as u8 && r.n[0] == u64::from(tid));
    });
    crate::assert_recorded(seen, [3, 3], "each refusal is recorded");
}

/// The line the kernel raises for the firmware's events has a number only the boot knows: a row that guesses it gets nothing.
#[test]
fn firmware_line_has_no_number() {
    let _g = crate::harness::serial();
    crate::host_machine::machine();
    let tid = fresh_tid();
    assert!(seed_one_cap(tid, CapKind::Device, CapPerms::READ, "irq.90").is_none());
    assert!(seed_one_cap(tid, CapKind::Device, CapPerms::READ, "irq.91").is_some(), "the control");
    assert!(seed_one_cap(tid, CapKind::Device, CapPerms::READ, "irq.acpi:gpe0").is_some());
}

/// `abitest`'s child asks for one port that no DMA page register and no kernel driver holds, so the check of ring-3 port I/O
/// can pass, and for one DMA page register, which is refused while no IOMMU confines what it aims.
///
/// **Canary.** `ioport-master-canary`: 0x80 is granted with no policy.
#[cfg(feature = "ipc-endpoint-canary")]
#[test]
fn child_ports_free_and_refused() {
    use crate::ioport_cap::ioport_grant_in;
    let _g = crate::harness::serial();
    crate::host_machine::machine();
    crate::mmio_cap::set_writable_master_policy(|_| false);
    let row = azos_topology::builder::test_rows::TEST_ROWS.iter().find(|r| r.image == b"ABICHILD.ELF").expect("the child's row");
    let asked: Vec<_> = row.gated.iter().filter_map(|g| g.cap.target.as_str().strip_prefix("ioport.")).collect();
    assert_eq!(asked, ["768.1", "128.1"], "the ports abichild opens");
    let tid = fresh_tid();
    let mints = |spec: &str| ioport_grant_in(tid, spec, CapPerms::RW, 1024, |_, _| None).is_some();
    assert!(mints(asked[0]), "the free port");
    assert!(!mints(asked[1]), "the DMA page register");
}
