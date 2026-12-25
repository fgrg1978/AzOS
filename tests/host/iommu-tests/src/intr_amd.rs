// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! AMD-Vi interrupt remapping: DTE qword 2 (IV 0, IntTabLen 4:1, IntCtl 61:60, IRP 51:6), the 32-bit entry (V 0, DM 6, DEST 15:8,
//! VECTOR 23:16) and INVALIDATE_INTERRUPT_TABLE (opcode 5), worked out from the layout, not from the code.

use crate::common::{read64, TestMem};
use crate::units::{amd_model, cmds};
use azos_iommu::amdvi::{self, AmdVi};
use azos_iommu::{ApicIds, DomainMode, IntrMsi, IommuError, IommuUnit};

#[test]
fn entry_and_command_values() {
    assert_eq!(amdvi::irte(0x41, 3, false), 0x0041_0301);
    assert_eq!(amdvi::irte(0x41, 3, true), 0x0041_0341);
    assert_eq!(amdvi::cmd_inv_int_table(0x18), [0x5000_0000_0000_0018, 0]);
    assert_eq!(amdvi::dte_intr_table(0x1234_5000, 9), 0x2000_0000_1234_5013);
}

/// **Mutation.** Writing qword 2 without the table, or without invalidating it, leaves the unit on the old state.
#[test]
fn table_entries_are_word_halves() {
    let mem = TestMem::leak();
    let mut unit = AmdVi::new(amd_model(), mem, 0xff).unwrap();
    let (devtab, cmd) = (mem.page(0), mem.page(1));
    let dte = devtab + 0x18 * 32;
    unit.attach(0x18, DomainMode::Bypass).unwrap();
    unit.enable_intr_table(0x18).unwrap();
    let table = mem.page(5);
    assert_eq!(read64(dte, 2), amdvi::dte_intr_table(table, amdvi::INTTABLEN_512));
    assert_eq!(table % 128, 0);
    let c = cmds(cmd, 7);
    assert_eq!((c[4], c[5]), (amdvi::cmd_inv_dev_entry(0x18), amdvi::cmd_inv_int_table(0x18)));
    assert_eq!(c[6][0] >> 60, 1, "completion wait");
    assert!((0..256).all(|i| read64(table, i) == 0), "every entry starts invalid");

    unit.set_irte(0x18, 3, amdvi::irte(0x41, 2, false)).unwrap();
    unit.set_irte(0x18, 2, amdvi::irte(0x42, 1, false)).unwrap();
    assert_eq!(read64(table, 1), 0x0041_0201_0042_0101);
    assert_eq!(cmds(cmd, 9)[7], amdvi::cmd_inv_int_table(0x18));
    unit.set_irte(0x18, 3, 0).unwrap();
    assert_eq!(read64(table, 1), 0x0042_0101);
    assert!(mem.cleaned_all(table + 8, 8));
}

/// **Mutation.** Rewriting the whole entry from the mode alone drops the table and lets interrupts through unmapped.
#[test]
fn table_survives_mode_changes() {
    let mem = TestMem::leak();
    let mut unit = AmdVi::new(amd_model(), mem, 0xff).unwrap();
    let dte = mem.page(0) + 0x18 * 32;
    unit.attach(0x18, DomainMode::Bypass).unwrap();
    unit.enable_intr_table(0x18).unwrap();
    let table = mem.page(5);
    let on = amdvi::dte_intr_table(table, amdvi::INTTABLEN_512);

    unit.attach(0x18, DomainMode::Translate { root_pa: 0x8020_0000 }).unwrap();
    assert_eq!(read64(dte, 2), on);
    unit.attach(0x18, DomainMode::Block).unwrap();
    assert_eq!(read64(dte, 2), on & 0x000f_ffff_ffff_ffdf, "blocked: valid and IntCtl 0, so aborted; the table is remembered");
    unit.attach(0x18, DomainMode::Bypass).unwrap();
    assert_eq!(read64(dte, 2), on);
}

/// An IOAPIC does no DMA, so its entry blocks, and the interrupts it is routed must pass. A function blocked after its route is cut
/// off until the next one.
#[test]
fn blocked_requester_is_routed() {
    let mem = TestMem::leak();
    let mut unit = AmdVi::new(amd_model(), mem, 0xff).unwrap();
    unit.intr_route(0xA0, 0x31, 1).unwrap();
    let q2 = || read64(mem.page(0) + 0xA0 * 32, 2);
    assert_eq!(q2(), amdvi::dte_intr_table(mem.page(5), 9));
    unit.attach(0xA0, DomainMode::Block).unwrap();
    assert_eq!(q2(), mem.page(5) | 9 << 1 | 1);
    unit.intr_route(0xA0, 0x32, 1).unwrap();
    assert_eq!(q2(), amdvi::dte_intr_table(mem.page(5), 9), "the table it had, open again");
}

/// Interrupts of a requester with no table are aborted once sealed, whatever its DMA does, before the seal and after it. An entry
/// with IV clear forwards the message as it came: any vector, on any CPU.
///
/// **Mutation.** `amdvi-seal-forwards`, `amdvi-attach-forwards`, `amdvi-seal-uncovered-tail`.
#[test]
fn seal_leaves_no_way_through() {
    let mem = TestMem::leak();
    let mut unit = AmdVi::new(amd_model(), mem, 0x11).unwrap();
    let q2 = |dev: u64| read64(mem.page(0) + dev * 32, 2);
    unit.attach(0x10, DomainMode::Bypass).unwrap();
    unit.intr_route(0x11, 0x41, 1).unwrap();
    assert_eq!(q2(0x10) & 1, 0, "not sealed: the old format still passes");
    unit.intr_remap_seal().unwrap();
    let table = amdvi::dte_intr_table(mem.page(5), 9);
    for dev in 0..4096 / 32 {
        assert_eq!(q2(dev), if dev == 0x11 { table } else { amdvi::DTE_INTR_ABORT }, "{dev:#x}");
    }
    assert_eq!(amdvi::DTE_INTR_ABORT, 1, "valid, IntCtl 0, no pass bit");
    for mode in [DomainMode::Bypass, DomainMode::Translate { root_pa: 0x8020_0000 }, DomainMode::Block] {
        unit.attach(0x10, mode).unwrap();
        assert_eq!(q2(0x10), amdvi::DTE_INTR_ABORT, "{mode:?}");
    }
}

#[test]
fn bad_requests_are_refused() {
    let mem = TestMem::leak();
    let mut unit = AmdVi::new(amd_model(), mem, 0xff).unwrap();
    assert!(matches!(unit.set_irte(0x18, 0, 1), Err(IommuError::Unsupported(_))), "no table yet");
    unit.enable_intr_table(0x18).unwrap();
    assert!(matches!(unit.enable_intr_table(0x18), Err(IommuError::Unsupported(_))));
    assert_eq!(unit.set_irte(0x18, 512, 1), Err(IommuError::DeviceOutOfRange));
    assert_eq!(unit.set_irte(0x100, 0, 1), Err(IommuError::DeviceOutOfRange));
    assert_eq!(unit.enable_intr_table(0x100), Err(IommuError::DeviceOutOfRange));
}

/// **Mutation.** A table that is not made for the first route, or an entry not at the vector, delivers nowhere or to the wrong vector.
#[test]
fn route_puts_entry_at_vector() {
    let mem = TestMem::leak();
    let mut unit = AmdVi::new(amd_model(), mem, 0xff).unwrap();
    unit.attach(0x18, DomainMode::Bypass).unwrap();
    let msi = unit.intr_route(0x18, 0x41, 3).unwrap();
    assert_eq!(msi, IntrMsi { address: 0xfee0_0000, data: 0x41 });
    let table = mem.page(5);
    assert_eq!(read64(table, 0x20), (amdvi::irte(0x41, 3, false) as u64) << 32, "entry 0x41 is the high half of word 0x20");
    unit.intr_route(0x18, 0x42, 4).unwrap();
    assert_eq!(read64(mem.page(0) + 0x18 * 32, 2), amdvi::dte_intr_table(table, 9), "one table per device");
    unit.intr_unroute(0x18, msi).unwrap();
    assert_eq!(read64(table, 0x20), 0);
    assert_eq!(read64(table, 0x21) as u32, amdvi::irte(0x42, 4, false));
    assert_eq!(unit.intr_route(0x18, 0x41, 300), Err(IommuError::DeviceOutOfRange), "a legacy entry holds an 8-bit id");
    assert!(unit.intr_remap_enable(ApicIds { x2apic: true, above_255: false }).is_ok(), "x2APIC mode with ids of 8 bits");
    assert!(matches!(unit.intr_remap_enable(ApicIds { x2apic: true, above_255: true }), Err(IommuError::Unsupported(_))));
}
