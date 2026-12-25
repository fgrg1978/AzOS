// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// The first-use vector trap reads the ring-3 instruction when stval is 0, also from an execute-only page.
// Canary `insn-fetch-read-canary`: the fetch demands R as a data read does, and the execute-only tests fail.

use super::harness::serial;
use azos_arch::mmu::PAGE_SIZE;
use azos_arch_api::PagePerms;

const VA: usize = 0x70_0000;
const XO: PagePerms = PagePerms { read: false, accessed: true, ..PagePerms::USER_RX };

fn fresh_root() -> usize {
    let pt = azos_mm::pmm::alloc_page().expect("arena").as_usize();
    unsafe { core::ptr::write_bytes(pt as *mut u8, 0, PAGE_SIZE) };
    azos_sched::shim_forget_space(pt);
    pt
}

fn text_page(pt: usize, va: usize, perms: PagePerms) -> *mut u8 {
    let frame = azos_mm::pmm::alloc_page().expect("arena").as_usize() as *mut u8;
    unsafe { core::ptr::write_bytes(frame, 0, PAGE_SIZE) };
    azos_mm::vmm::map(pt, va, frame as usize, perms).expect("map");
    frame
}

fn put(frame: *mut u8, off: usize, bytes: &[u8]) {
    unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), frame.add(off), bytes.len()) };
}

/// `vsetvli t0, a0, e32, m1, ta, ma`, OP-V.
const VSETVLI: u32 = 0x0d05_72d7;

#[test]
fn an_execute_only_page_gives_its_instruction() {
    let _g = serial();
    let pt = fresh_root();
    let frame = text_page(pt, VA, XO);
    put(frame, 0x40, &VSETVLI.to_le_bytes());
    let mut b = [0u8; 4];
    assert_eq!(azos_mm::uaccess::copy_in_resident(pt, b.as_mut_ptr(), VA + 0x40, 4), 0,
        "a data read of an execute-only page must stay refused");
    assert_eq!(azos_mm::uaccess::fetch_insn_resident(pt, VA + 0x40), Some(VSETVLI));
}

#[test]
fn a_32_bit_instruction_across_two_execute_only_pages() {
    let _g = serial();
    let pt = fresh_root();
    let first = text_page(pt, VA, XO);
    let second = text_page(pt, VA + PAGE_SIZE, XO);
    let b = VSETVLI.to_le_bytes();
    put(first, PAGE_SIZE - 2, &b[..2]);
    put(second, 0, &b[2..]);
    assert_eq!(azos_mm::uaccess::fetch_insn_resident(pt, VA + PAGE_SIZE - 2), Some(VSETVLI));
}

#[test]
fn a_compressed_parcel_at_the_page_end_needs_no_next_page() {
    let _g = serial();
    let pt = fresh_root();
    let frame = text_page(pt, VA, XO);
    put(frame, PAGE_SIZE - 2, &0x4501u16.to_le_bytes());
    assert_eq!(azos_mm::uaccess::fetch_insn_resident(pt, VA + PAGE_SIZE - 2), Some(0x4501));
    put(frame, PAGE_SIZE - 2, &(VSETVLI as u16).to_le_bytes());
    assert_eq!(azos_mm::uaccess::fetch_insn_resident(pt, VA + PAGE_SIZE - 2), None,
        "the upper parcel of a 32-bit instruction lies on an unmapped page");
}

#[test]
fn data_pages_and_odd_addresses_give_nothing() {
    let _g = serial();
    let pt = fresh_root();
    let frame = text_page(pt, VA, PagePerms { accessed: true, dirty: true, ..PagePerms::USER_RW });
    put(frame, 0, &VSETVLI.to_le_bytes());
    assert_eq!(azos_mm::uaccess::fetch_insn_resident(pt, VA), None, "a page ring 3 cannot execute");
    let text = text_page(pt, VA + PAGE_SIZE, XO);
    put(text, 0, &VSETVLI.to_le_bytes());
    assert_eq!(azos_mm::uaccess::fetch_insn_resident(pt, VA + PAGE_SIZE + 1), None, "odd sepc");
    assert_eq!(azos_mm::uaccess::fetch_insn_resident(pt, VA + 4 * PAGE_SIZE), None, "unmapped");
}
