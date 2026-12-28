// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! VT-d interrupt remapping: field values worked out from the IRTE layout (Linux `struct irte`: P 0, DM 2, RH 3, TM 4, DLM 7:5,
//! V 23:16, DST 63:32, SID 79:64, SVT 83:82), the remappable MSI format and the queued-invalidation descriptors, not from the code.

use crate::common::{read64, FakeMmio, TestMem};
use azos_iommu::vtd::{self, Vtd};
use azos_iommu::vtd_ir::{self as ir, Delivery};
use azos_iommu::{IntrMsi, IommuError, IommuUnit};
use std::sync::{Arc, Mutex};

#[path = "../../../../kernel/src/boot/dma/hw/ir/routes.rs"]
mod routes;

const FIXED: Delivery = Delivery { vector: 0x41, dest: 3, mode: 0, logical: false, level: false };

#[test]
fn irte_fields_sit_in_place() {
    assert_eq!(ir::irte(FIXED, 0x18, false), [0x0000_0300_0041_0001, 0x0004_0018], "xAPIC: the id is DST 15:8");
    let d = Delivery { vector: 0x30, dest: 0x1_0002, mode: 1, logical: true, level: true };
    assert_eq!(ir::irte(d, 0x0100, true), [0x0001_0002_0030_0035, 0x0004_0100], "x2APIC: DST is the whole id");
    assert_eq!(ir::with_redirection_hint(ir::irte(FIXED, 0, false))[0] & 8, 8);
}

#[test]
fn msi_names_the_entry() {
    assert_eq!(ir::msi_address(0x8005), 0xfee0_00bc, "handle bit 15 is address bit 2, 14:0 are 19:5, format 4, SHV 3");
    assert_eq!(ir::msi_address(0x7fff), 0xfeef_fff8);
    assert_eq!(ir::msi_data(3), 3);
}

#[test]
fn register_and_descriptor_values() {
    assert_eq!(ir::irta(0x1234_5000, 8, true), 0x1234_5807, "S = log2(entries) - 1, EIME bit 11");
    assert_eq!(ir::irta(0x1234_5000, 1, false), 0x1234_5000);
    assert_eq!(ir::iqa(0x2000, 0), 0x2000);
    assert_eq!(ir::iec_selective(0x12, 3), [0x0000_0012_1800_0014, 0]);
    assert_eq!(ir::iec_global(), [4, 0]);
    assert_eq!(ir::context_global(), [0x11, 0], "type 1, G = 1 (global) in 5:4");
    assert_eq!(ir::iotlb_global(), [0xd2, 0], "type 2, G = 1 in 5:4, DW bit 6, DR bit 7");
    assert_eq!(ir::wait_descriptor(7, 0x9000), [0x0000_0007_0000_0025, 0x9000]);
}

#[derive(Debug, PartialEq)]
enum Event {
    Gcmd(u32),
    Iec { desc: u64, entry: [u64; 2] },
    Cc(u64),
    Iotlb(u64),
    CcmdWrite,
    IotlbWrite,
}

/// A VT-d with queued invalidation and interrupt remapping: it executes the queue at once (a wait descriptor writes its status) and
/// notes what it saw, with the table entry an invalidation names as it stood then.
fn model(ecap: u64, events: Arc<Mutex<Vec<Event>>>) -> FakeMmio {
    let (cap, iotlb) = ((0b100 << 8) | (0x20 << 24) | (1 << 40) | 6, vtd::iotlb_reg(ecap));
    FakeMmio::new(
        &[(vtd::REG_CAP, cap), (vtd::REG_ECAP, ecap)],
        Box::new(move |regs, off, val| {
            if off == vtd::REG_GCMD {
                regs.r.insert(vtd::REG_GSTS, val);
                events.lock().unwrap().push(Event::Gcmd(val as u32));
            } else if off == vtd::REG_CCMD {
                regs.r.insert(off, val & !vtd::CCMD_ICC);
                events.lock().unwrap().push(Event::CcmdWrite);
            } else if off == iotlb {
                regs.r.insert(off, val & !vtd::IOTLB_IVT);
                events.lock().unwrap().push(Event::IotlbWrite);
            } else if off == ir::REG_IQT {
                let base = regs.r[&ir::REG_IQA] & !0xfff;
                let (head, tail) = (regs.r.get(&ir::REG_IQH).copied().unwrap_or(0) / 16, val / 16);
                let mut i = head;
                while i != tail {
                    let (d0, d1) = (read64(base, i as usize * 2), read64(base, i as usize * 2 + 1));
                    match d0 & 0xf {
                        1 => events.lock().unwrap().push(Event::Cc(d0)),
                        2 => events.lock().unwrap().push(Event::Iotlb(d0)),
                        4 => {
                            let table = regs.r[&ir::REG_IRTA] & !0xfff;
                            let at = ((d0 >> 32) & 0xffff) as usize * 2;
                            let entry = if d0 & 0x10 != 0 { [read64(table, at), read64(table, at + 1)] } else { [0, 0] };
                            events.lock().unwrap().push(Event::Iec { desc: d0, entry });
                        }
                        // SAFETY: the status word is a test page the unit under test allocated.
                        5 => unsafe { *(d1 as *mut u32) = (d0 >> 32) as u32 },
                        t => panic!("descriptor type {t}"),
                    }
                    i = (i + 1) % 256;
                }
                regs.r.insert(ir::REG_IQH, val);
            }
        }),
    )
}

fn ecap() -> u64 {
    vtd::ECAP_PT | (0x100 << 8) | ir::ECAP_QI | ir::ECAP_IR | ir::ECAP_EIM
}

fn up(events: &Arc<Mutex<Vec<Event>>>) -> (Vtd<FakeMmio>, FakeMmio, &'static TestMem) {
    let (mem, mmio) = (TestMem::leak(), model(ecap(), events.clone()));
    let mut unit = Vtd::new(mmio.clone(), mem, 0x1_0000).unwrap();
    unit.enable_intr_remap(8, true).unwrap();
    (unit, mmio, mem)
}

/// **Mutation.** Enabling before the table pointer is latched (or before the cache is flushed) reorders these.
#[test]
fn remap_after_latch_and_flush() {
    let events = Arc::new(Mutex::new(vec![]));
    let (unit, mmio, mem) = up(&events);
    let table = mem.page(3);
    assert_eq!(mmio.get(ir::REG_IRTA), ir::irta(table, 8, true));
    assert_eq!(unit.intr_remap_entries(), 256);
    let seen = events.lock().unwrap();
    let after_new: Vec<_> = seen.iter().skip_while(|e| **e != Event::Gcmd(vtd::GCMD_TE | ir::GCMD_QIE)).collect();
    assert_eq!(
        after_new,
        [
            &Event::Gcmd(vtd::GCMD_TE | ir::GCMD_QIE),
            &Event::Gcmd(vtd::GCMD_TE | ir::GCMD_QIE | ir::GCMD_SIRTP),
            &Event::Iec { desc: 4, entry: [0, 0] },
            &Event::Gcmd(vtd::GCMD_TE | ir::GCMD_QIE | ir::GCMD_IRE | ir::GCMD_CFI),
        ]
    );
}

/// **Mutation.** Flushing the entry before it is written, or not at all, leaves the unit with the old one.
#[test]
fn entry_written_before_flush() {
    let events = Arc::new(Mutex::new(vec![]));
    let (mut unit, _, mem) = up(&events);
    let e = ir::irte(FIXED, 0x18, true);
    unit.set_irte(5, e).unwrap();
    let table = mem.page(3);
    assert_eq!([read64(table, 10), read64(table, 11)], e);
    assert_eq!(events.lock().unwrap().last(), Some(&Event::Iec { desc: ir::iec_selective(5, 0)[0], entry: e }));
    assert!(mem.cleaned_all(table + 80, 16));
    unit.set_irte(5, [0, 0]).unwrap();
    assert_eq!(events.lock().unwrap().last(), Some(&Event::Iec { desc: ir::iec_selective(5, 0)[0], entry: [0, 0] }));
}

/// **Mutation.** Dropping the queue branch of `invalidate_all` writes CCMD and the IOTLB register instead of queueing.
#[test]
fn flush_goes_through_the_queue() {
    let events = Arc::new(Mutex::new(vec![]));
    let (mut unit, _, _) = up(&events);
    let before = events.lock().unwrap().len();
    azos_iommu::IommuUnit::flush(&mut unit, 0).unwrap();
    let seen = events.lock().unwrap();
    assert_eq!(seen[before..], [Event::Cc(0x11), Event::Iotlb(0xd2)]);
}

#[test]
fn bad_requests_are_refused() {
    let events = Arc::new(Mutex::new(vec![]));
    for (lacks, x2apic) in [(ir::ECAP_IR, false), (ir::ECAP_QI, false), (ir::ECAP_EIM, true)] {
        let mmio = model(ecap() & !lacks, events.clone());
        let mut unit = Vtd::new(mmio, TestMem::leak(), 0x1_0000).unwrap();
        assert!(matches!(unit.enable_intr_remap(8, x2apic), Err(IommuError::Unsupported(_))), "{lacks:#x}");
    }
    let (mut unit, _, _) = up(&events);
    assert!(matches!(unit.set_irte(256, [0, 0]), Err(IommuError::DeviceOutOfRange)));
    assert!(matches!(unit.enable_intr_remap(8, true), Err(IommuError::Unsupported(_))), "once");
    let mut off = Vtd::new(model(ecap(), events.clone()), TestMem::leak(), 0x1_0000).unwrap();
    assert!(matches!(off.set_irte(0, [0, 0]), Err(IommuError::Unsupported(_))));
    assert!(matches!(off.enable_intr_remap(0, true), Err(IommuError::Unsupported(_))));
    assert!(matches!(off.enable_intr_remap(9, true), Err(IommuError::Unsupported(_))));
}

#[test]
fn msi_index_round_trips() {
    for i in [0u16, 1, 0x7fff, 0x8000, 0x8005, 0xffff] {
        assert_eq!(ir::msi_index(ir::msi_address(i)), i);
    }
}

/// **Mutation.** An entry without the requester id, or a second route handed the same index, lets one function raise another's interrupt.
#[test]
fn route_binds_requester_and_index() {
    let events = Arc::new(Mutex::new(vec![]));
    let (mut unit, _, mem) = up(&events);
    let table = mem.page(3);
    let a = unit.intr_route(0x18, 0x41, 3).unwrap();
    let b = unit.intr_route(0x20, 0x41, 3).unwrap();
    assert_eq!(a, IntrMsi { address: ir::msi_address(0), data: 0 });
    assert_eq!(b.address, ir::msi_address(1));
    assert_eq!([read64(table, 0), read64(table, 1)], ir::irte(Delivery { vector: 0x41, ..FIXED }, 0x18, true));
    assert_eq!(read64(table, 3), 0x0004_0020, "entry 1 only accepts requester 0x20");
    let mut routes = [
        Some(routes::Route { rid: 0x20, vector: 0x41, dest: 3, msi: b }),
        Some(routes::Route { rid: 0x18, vector: 0x41, dest: 3, msi: a }),
    ];
    let i = routes::find(&routes, Some(0x18), 0x41).unwrap();
    let held = routes[i].take().unwrap();
    assert_eq!((held.rid, held.dest), (0x18, 3));
    unit.intr_unroute(held.rid, held.msi).unwrap();
    assert_eq!([read64(table, 0), read64(table, 1)], [0, 0]);
    assert_eq!([read64(table, 2), read64(table, 3)], ir::irte(FIXED, 0x20, true));
    assert_eq!(unit.intr_route(0x30, 0x43, 1).unwrap().address, ir::msi_address(0), "the freed index is reused");
}

/// **Mutation.** Cut the requester id to 16 bits: `1:03.0` gets an entry that `0:03.0` can raise, red.
#[test]
fn other_segments_are_refused() {
    let events = Arc::new(Mutex::new(vec![]));
    let (mut unit, _, mem) = up(&events);
    let table = mem.page(3);
    for rid in [0x1_0018, 0xffff_0018, u32::MAX] {
        let Err(IommuError::Unsupported(why)) = unit.intr_route(rid, 0x41, 3) else { panic!("{rid:#x} got an entry") };
        assert!(why.contains("segment"), "{why}");
    }
    assert_eq!([read64(table, 0), read64(table, 1)], [0, 0], "no entry was written");
    assert_eq!(unit.intr_route(0xffff, 0x41, 3).unwrap().address, ir::msi_address(0), "nor one spent");
}

#[test]
fn routes_run_out() {
    let events = Arc::new(Mutex::new(vec![]));
    let (mut unit, _, _) = up(&events);
    for _ in 0..256 {
        unit.intr_route(0x18, 0x41, 0).unwrap();
    }
    assert!(matches!(unit.intr_route(0x18, 0x41, 0), Err(IommuError::Unsupported(_))));
}

/// **Mutation.** Not clearing the bit, or not waiting for the unit to say so, leaves old-format interrupts passing.
#[test]
fn seal_clears_compat_bit() {
    let events = Arc::new(Mutex::new(vec![]));
    let (mut unit, mmio, _) = up(&events);
    assert_ne!(mmio.get(vtd::REG_GSTS) as u32 & ir::GSTS_CFIS, 0);
    unit.intr_remap_seal().unwrap();
    assert_eq!(mmio.get(vtd::REG_GSTS) as u32 & ir::GSTS_CFIS, 0);
    assert_ne!(mmio.get(vtd::REG_GSTS) as u32 & ir::GSTS_IRES, 0, "remapping stays on");
    let mut off = Vtd::new(model(ecap(), events.clone()), TestMem::leak(), 0x1_0000).unwrap();
    assert!(matches!(off.intr_remap_seal(), Err(IommuError::Unsupported(_))));
}
