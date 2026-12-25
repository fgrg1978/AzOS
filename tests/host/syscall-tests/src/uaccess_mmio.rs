// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// A device window passed as a buffer must not be copied through the RAM map.
// Canary `uaccess-mmio-canary`: `vmm::kernel_reaches` answers `true` and both device window tests fail.

use super::harness::serial;
use azos_mm::uaccess::UserError;
use azos_arch::mmu::PAGE_SIZE;
use azos_arch_api::PagePerms;

/// A page-aligned host page the PMM does not manage: stands for a device
/// frame. Only these tests touch it, under `serial()`.
#[repr(C, align(4096))]
struct DevPage(core::cell::UnsafeCell<[u8; PAGE_SIZE]>);
unsafe impl Sync for DevPage {}
static DEV: DevPage = DevPage(core::cell::UnsafeCell::new([0; PAGE_SIZE]));

const VA: usize = 0x60_0000;

fn fresh_root() -> usize {
    let pt = azos_mm::pmm::alloc_page().expect("arena").as_usize();
    unsafe { core::ptr::write_bytes(pt as *mut u8, 0, PAGE_SIZE) };
    azos_sched::shim_forget_space(pt);
    pt
}

/// Svpbmt on for the guard's life (a riscv64 leaf then carries the device
/// type, as aarch64 and x86_64 leaves always do), off again after.
struct Pbmt;
impl Pbmt {
    fn on() -> Self {
        azos_arch::mmu::svpbmt_select(true, true);
        Pbmt
    }
}
impl Drop for Pbmt {
    fn drop(&mut self) {
        azos_arch::mmu::svpbmt_select(false, false);
    }
}

/// Every access path refuses `VA` of `pt`, and the frame behind it is left
/// as `fill` (nothing read through, nothing written).
fn refused_everywhere(pt: usize, frame: *mut u8, fill: u8) {
    let src = [0x5Au8; 64];
    assert_eq!(azos_mm::uaccess::copy_out(pt, VA, &src[..8]), Err(UserError::Fault), "small copy out");
    assert_eq!(azos_mm::uaccess::copy_out(pt, VA, &src), Err(UserError::Fault), "run copy out");
    let mut dst = [0u8; 64];
    assert_eq!(azos_mm::uaccess::copy_in(pt, &mut dst[..8], VA), Err(UserError::Fault), "small copy in");
    assert_eq!(azos_mm::uaccess::copy_in(pt, &mut dst, VA), Err(UserError::Fault), "run copy in");
    assert_eq!(azos_mm::uaccess::copy_in_resident(pt, &mut dst, VA), 0, "resident read");
    assert_eq!(azos_mm::uaccess::cstr_in(pt, &mut dst, VA), Err(UserError::Fault), "string");
    // The page walk refuses the loader's three, as it does the copies above; the frame check behind it is `loader_refuses_freed_frame`'s.
    assert_eq!(azos_mm::uaccess::copy_to_unpublished(pt, VA, &src), None, "loader store");
    assert_eq!(azos_mm::uaccess::fill_segment(pt, VA, &src), None, "segment fill");
    assert_eq!(azos_mm::uaccess::image_read(pt, VA, &mut dst), Err(UserError::Fault), "image read");
    assert_eq!(azos_mm::uaccess::cas_u32(pt, VA, 0, 1), Err(UserError::Fault), "cas");
    assert_eq!(azos_mm::uaccess::cas_u32_resident(pt, VA, 0, 1), None, "cas, no fault-in");
    assert!(azos_mm::vmm::translate_user(pt, VA, true).is_none(), "translate for a write");
    assert!(!azos_mm::vmm::user_write_would_be_permitted(pt, VA), "write query");
    for k in 0..64 {
        assert_eq!(unsafe { *frame.add(k) }, fill, "byte {k} of the device frame changed");
    }
}

/// riscv64 without Svpbmt: the leaf has no memory type, the frame is outside
/// RAM. This is the case of every device window on aarch64 and on riscv64.
#[test]
fn a_device_window_outside_ram_is_refused() {
    let _g = serial();
    let frame = DEV.0.get() as *mut u8;
    assert!(azos_mm::pmm::frame_index(frame as usize).is_none(), "the stand-in must lie outside the PMM arena");
    unsafe { core::ptr::write_bytes(frame, 0, PAGE_SIZE) };
    let pt = fresh_root();
    azos_mm::vmm::map(pt, VA, frame as usize, PagePerms::USER_MMIO_RW).expect("map");
    refused_everywhere(pt, frame, 0);
    // Control: the same VA over a RAM frame is accepted.
    let pt2 = fresh_root();
    let ram = azos_mm::pmm::alloc_page().expect("arena").as_usize();
    azos_mm::vmm::map(pt2, VA, ram, PagePerms::USER_RW).expect("map");
    assert!(azos_mm::uaccess::copy_out(pt2, VA, &[7; 8]).is_ok());
}

/// The page walk lets a RAM frame through whatever its state; the loader's copies refuse one that was freed under its leaf.
///
/// Mutants: `loader-fills-raw`, `loader-reads-raw`.
#[test]
fn loader_refuses_freed_frame() {
    use azos_mm::uaccess::{copy_to_unpublished, fill_segment, image_read};
    let _g = serial();
    let (pt, page) = (fresh_root(), azos_mm::pmm::alloc_page().expect("arena"));
    azos_mm::vmm::map(pt, VA, page.as_usize(), PagePerms::USER_RW).expect("map");
    let loader = || (copy_to_unpublished(pt, VA, &[7; 8]), fill_segment(pt, VA, &[7; 8]), image_read(pt, VA, &mut [0; 8]));
    assert_eq!(loader(), (Some(()), Some(()), Ok(())));
    azos_mm::pmm::free_page(page);
    assert_eq!(azos_mm::vmm::translate_user(pt, VA, true), Some(page.as_usize()), "the walk still answers");
    assert_eq!(loader(), (None, None, Err(UserError::Fault)));
}

/// A device-typed leaf over a frame inside the PMM's span (x86_64: a device
/// in the 32-bit hole when RAM continues above 4 GiB): the type refuses it.
#[test]
fn a_device_typed_leaf_inside_the_pmm_span_is_refused() {
    let _g = serial();
    let _p = Pbmt::on();
    let frame = azos_mm::pmm::alloc_page().expect("arena").as_usize() as *mut u8;
    unsafe { core::ptr::write_bytes(frame, 0xA5, PAGE_SIZE) };
    let pt = fresh_root();
    azos_mm::vmm::map(pt, VA, frame as usize, PagePerms::USER_MMIO_RW).expect("map");
    refused_everywhere(pt, frame, 0xA5);
}
