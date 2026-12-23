// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

#[path = "../../../../kernel/src/boot/dtb_placement.rs"]
mod dtb_placement;

use dtb_placement::retain_dtb;

const RAM: (usize, usize) = (0x8000_0000, 0x9000_0000);
const DTB: &[u8] = include_bytes!("../fixtures/qemu-riscv64-virt.dtb");

#[test]
fn dtb_above_ceiling_stays_readable() {
    let mut managed = vec![0; DTB.len()];
    let pa = RAM.1 - managed.len();
    let retained = retain_dtb(0x1_ffe0_0000, DTB, RAM, |size| {
        assert_eq!(size, DTB.len());
        Some((pa, managed.as_mut_slice()))
    });
    assert_eq!(retained, Some(pa));
    assert_eq!(managed, DTB);
    // SAFETY: managed holds the complete, copied fixture.
    assert!(unsafe { azos_dtb::dtb_parse(managed.as_ptr()) }.is_some());
}

#[test]
fn dtb_crossing_ceiling_is_copied() {
    let mut managed = vec![0; DTB.len()];
    let retained = retain_dtb(RAM.1 - 1, DTB, RAM, |_| {
        Some((RAM.0, managed.as_mut_slice()))
    });
    assert_eq!(retained, Some(RAM.0));
    assert_eq!(managed, DTB);
}

#[test]
fn dtb_within_ram_stays_in_place() {
    for pa in [RAM.0, RAM.1 - DTB.len()] {
        assert_eq!(retain_dtb(pa, DTB, RAM, |_| panic!("unnecessary copy")), Some(pa));
    }
}

#[test]
fn dtb_copy_failure_is_reported() {
    assert_eq!(retain_dtb(RAM.1, DTB, RAM, |_| None), None);
}
