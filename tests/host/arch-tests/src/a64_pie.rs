// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Stage-1 indirect permissions (`A64_S1PIE`). Encodings are literals from Linux's headers, so a constant moved by one bit fails.

use crate::aarch64_mmu::pie::*;
use crate::aarch64_mmu::pte_fmt::{AF, AP_EL0, AP_RO, CONT, DBM, PXN, UXN, VALID, TYPE_TABLE_OR_PAGE};
use crate::aarch64_mmu::{attr_bits_with, break_cow_with, guarded, make_table, perms_of, ptwin, share_cow_with, tcr_with_ha};
use azos_arch_api::{MemType, PagePerms};

/// Read is always set on aarch64.
fn all_perms() -> Vec<PagePerms> {
    let mut v = Vec::new();
    for bits in 0..64u32 {
        for mem in [MemType::WB, MemType::WC, MemType::NC, MemType::Device] {
            let (write, exec, user) = (bits & 1 != 0, bits & 2 != 0, bits & 4 != 0);
            v.push(PagePerms { read: true, write, exec, user, mem, accessed: bits & 8 != 0, dirty: bits & 16 != 0, guarded: bits & 32 != 0 });
        }
    }
    v
}

/// Each leaf, its COW share and break, the BTI guard, the POE tag and the contiguous hint.
fn produced_words() -> Vec<u64> {
    let mut v = Vec::new();
    for p in all_perms() {
        let attrs = attr_bits_with(p, DBM).unwrap();
        for leaf in [0x4000_1000 | VALID | TYPE_TABLE_OR_PAGE | attrs, 0x4020_0000 | VALID | attrs] {
            let shared = share_cow_with(leaf, DBM);
            v.extend([leaf, shared, break_cow_with(shared, DBM), guarded(leaf), ptwin::tag(leaf), leaf | CONT]);
        }
    }
    v
}

/// Linux pgtable-hwdef.h `PTE_PI_IDX` bits 6, 51, 53, 54. `TCR2_EL1.PIE` is bit 1. nPIR_EL1 / nPIRE0_EL1 are bits 58 / 57 (arch/arm64/tools/sysreg).
#[test]
fn the_pie_encodings_are_linuxs() {
    assert_eq!(PI_BITS, [6, 51, 53, 54]);
    assert_eq!(
        [PIE_NONE_O, PIE_R_O, PIE_X_O, PIE_RX_O, PIE_RW_O, PIE_RWX_O, PIE_R, PIE_GCS, PIE_RX, PIE_RW, PIE_RWX],
        [0x0, 0x1, 0x2, 0x3, 0x5, 0x7, 0x8, 0x9, 0xa, 0xc, 0xe]
    );
    assert_eq!((TCR2_EL1_PIE, HFGXTR_NPIR_EL1, HFGXTR_NPIRE0_EL1), (1 << 1, 1 << 58, 1 << 57));
    assert_eq!(HFGXTR_NPIR_EL1 & !(0xFFFF << 48), 0, "the trampoline ORs it in as a 64-bit logical immediate");
    // Linux pgtable-prot.h: `PAGE_KERNEL` is UXN|PXN|WRITE, index 0xe.
    assert_eq!(pi_index(UXN | PXN | DBM), 0xe);
    assert_eq!(pi_index(UXN), 0x8);
    assert_eq!(pi_index(PXN | AP_EL0), 0x5);
    assert_eq!(pi_index(UXN | PXN | DBM | AP_EL0), 0xf);
    assert_eq!(pi_index(UXN | DBM | AP_EL0), 0xb, "Linux's user GCS page");
    assert_eq!(pi_index(AP_RO | AF | (1 << 50) | (7 << 60) | 0xFFFF_F000), 0, "no other bit is part of the index");
}

/// EL1 holds kernel indices 8, a, c, e and user 5, 7, d, f. GCS permission is index 4. EL0 holds the user indices only.
#[test]
fn the_registers_hold_the_scheme() {
    assert_eq!(GCS_INDEX, 4);
    assert_eq!(PIR_EL1_VALUE, 0x5511_0703_5019_0000);
    assert_eq!(PIRE0_EL1_VALUE, 0x5010_0000_7030_0000);
    let mut seen = Vec::new();
    for i in 0..16 {
        if produced(i) {
            seen.push(i);
        }
    }
    assert_eq!(seen, [0x5, 0x7, 0x8, 0xa, 0xc, 0xd, 0xe, 0xf]);
}

/// AP[2] is set exactly when DBM is clear. `PIR_EL1`/`PIRE0_EL1` grant what the direct bits grant, bit 7 or not.
#[test]
fn every_produced_leaf_has_the_same_permissions_with_and_without_pie() {
    let words = produced_words();
    assert!(words.len() > 1000);
    for w in words {
        let i = pi_index(w);
        assert!(produced(i), "{w:#x}: index {i:#x} is not one the registers give the direct meaning");
        assert_eq!(w & AP_RO != 0, w & DBM == 0, "{w:#x}: AP[2] and the write bit disagree");
        for ndirty in [false, true] {
            assert_eq!(indirect(w, PIR_EL1_VALUE, PIRE0_EL1_VALUE, ndirty), Some(direct(w)), "{w:#x} (index {i:#x}, nDirty {ndirty})");
        }
    }
}

/// A produced index matches its direct leaf. The GCS index is EL1 read plus GCS load/store, and EL0 cannot touch it. Every other index grants nothing.
#[test]
fn every_index_is_the_direct_meaning_nothing_or_the_gcs_page() {
    for i in 0..16 {
        let (el1, gcs, _) = decode(nibble(PIR_EL1_VALUE, i)).unwrap();
        let (el0, gcs0, _) = decode(nibble(PIRE0_EL1_VALUE, i)).unwrap();
        let none = Rwx { r: false, w: false, x: false };
        assert!(!gcs0, "index {i:#x}: EL0 has a GCS permission");
        if produced(i) {
            assert_eq!(pi_index(index_leaf(i)), i);
            assert_eq!(Access { el1, el0 }, direct(index_leaf(i)), "index {i:#x}");
            assert!(!gcs);
        } else if i == GCS_INDEX {
            assert_eq!((el1, gcs, el0), (Rwx { r: true, w: false, x: false }, true, none));
        } else {
            assert_eq!((el1, gcs, el0), (none, false, none), "index {i:#x} grants something");
        }
    }
}

/// Every produced index uses an `_O` encoding, so `POR_EL1` index 1 still denies writes with PIE on. Linux `PIE_RW` is 0xc and has no overlay.
#[test]
fn the_overlay_still_applies_to_every_produced_index() {
    for i in (0..16).filter(|&i| produced(i)) {
        let (_, _, overlay) = decode(nibble(PIR_EL1_VALUE, i)).unwrap();
        assert!(overlay, "index {i:#x}: POR_EL1 would not apply");
    }
}

/// PXN set. UXN, DBM, AP[1] and AP[2] clear. Frame, AF, shareability, memory type and the software bits unchanged.
#[test]
fn a_gcs_leaf_changes_only_the_index_bits() {
    let rw = 0x4000_3000 | VALID | TYPE_TABLE_OR_PAGE | attr_bits_with(PagePerms::KERNEL_RW, DBM).unwrap();
    let g = gcs_leaf(rw);
    assert_eq!(pi_index(g), GCS_INDEX);
    assert_eq!(g & AP_RO, 0, "a GCS write would meet nDirty");
    let index_bits = UXN | PXN | DBM | AP_EL0 | AP_RO;
    assert_eq!(g & !index_bits, rw & !index_bits);
    assert_eq!(gcs_leaf(rw | AP_EL0 | AP_RO), g, "a user or read-only source still makes the kernel GCS page");
}

/// No leaf carries DBM. A share sets AP[2] and the COW mark. A break clears both and sets the software dirty bit.
#[test]
fn without_s1pie_no_leaf_carries_dbm() {
    for p in all_perms() {
        let w = 0x4000_1000 | VALID | TYPE_TABLE_OR_PAGE | attr_bits_with(p, 0).unwrap();
        assert_eq!(w & DBM, 0, "{p:?}");
        assert_eq!(w & AP_RO == 0, p.write);
        let s = share_cow_with(w, 0);
        assert_eq!(s, w | AP_RO | 1 << 55);
        assert_eq!(break_cow_with(s, 0), (w & !AP_RO) | 1 << 56);
    }
}

/// `TCR_EL1.HD` is bit 40, and `tcr_with_ha` never sets it, so DBM stays inert under the direct permissions.
#[test]
fn tcr2_is_composed_and_hd_stays_off() {
    assert_eq!(tcr2_value(false, false), 0);
    assert_eq!(tcr2_value(true, false), ptwin::TCR2_EL1_POE);
    assert_eq!(tcr2_value(false, true), TCR2_EL1_PIE);
    assert_eq!(tcr2_value(true, true), 0b1010);
    assert!(ptwin::denies_writes(tcr2_value(true, true), ptwin::POR_LOCKED));
    assert_eq!(tcr_with_ha(0), 1 << 39);
}

/// APTable 62:61, UXNTable 60, PXNTable 59, NSTable 63 stay clear, so they cannot change what a leaf grants.
#[test]
fn table_descriptors_carry_no_hierarchical_permissions() {
    for pa in [0usize, 0x4000_0000, 0x0000_FFFF_FFFF_F000, 0x1234_5000] {
        assert_eq!(make_table(pa) & (0x1F << 59), 0, "{pa:#x}");
    }
}

/// A decoded GCS leaf is read-only, so rebuilding it never comes back writable. No leaf the page-table code builds carries the GCS index.
#[test]
fn a_gcs_leaf_decodes_read_only_and_never_rebuilds_writable() {
    let rw = 0x4000_3000 | VALID | TYPE_TABLE_OR_PAGE | attr_bits_with(PagePerms::KERNEL_RW, DBM).unwrap();
    let g = gcs_leaf(rw);
    assert!(is_gcs_leaf(g));
    let p = perms_of(g);
    assert!(!p.write && !p.exec && !p.user, "{p:?}");
    let rebuilt = attr_bits_with(p, DBM).unwrap();
    assert_eq!((rebuilt & AP_RO, rebuilt & DBM), (AP_RO, 0), "a rebuilt GCS leaf is writable");
    assert!(produced_words().iter().all(|&w| !is_gcs_leaf(w)), "a built leaf carries the GCS index");
}
