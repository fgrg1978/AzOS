// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Stack pages and their charge while the child's address space is unpublished.

use azos_mm::vmm;

/// `top` is where the child's stack ends.
pub fn make_stack_room(tid: u32, root: usize, top: usize, stack: usize, allocated: &mut usize, sp: u64) -> bool {
    let pages = extra_stack_pages(top, sp);
    if pages <= *allocated { return true; }
    let leaves = pages - *allocated;
    if !crate::mm_charge_request_tid(tid, leaves as u32, false) { return false; }
    let Some(tables) = extend_stack(root, top, stack, *allocated, pages) else {
        crate::mm_discharge_tid(tid, leaves as u32);
        return false;
    };
    if !crate::mm_charge_request_tid(tid, tables, false) { return false; }
    *allocated = pages;
    true
}

pub fn extra_stack_pages(top: usize, sp: u64) -> usize {
    // Small blocks share the already charged top page.
    (top - sp as usize) / azos_arch_api::PAGE_SIZE
}

/// Keep the image's requested stack available beneath its argument pages.
/// The caller discards the whole unpublished page table on any failure.
pub fn extend_stack(root: usize, top: usize, stack: usize, old: usize, pages: usize) -> Option<u32> {
    use azos_arch_api::PAGE_SIZE;
    use azos_arch_api::PagePerms;
    use azos_mm::pmm;
    if pages == old { return Some(0); }
    let bottom = top.checked_sub(stack)?;
    let lo = bottom.checked_sub(pages.checked_mul(PAGE_SIZE)?)?;
    let hi = bottom.checked_sub(old.checked_mul(PAGE_SIZE)?)?;
    if lo < azos_abi::foreign::RUNTIME_LIMIT + PAGE_SIZE || !vmm::user_range_vacant(root, lo - PAGE_SIZE, hi) {
        return None;
    }
    // Noted before it is asked, as the stack above.
    vmm::note_stack(root, lo, top);
    if vmm::device_window_in(lo, hi) {
        return None;
    }
    let _ = crate::take_current_pt_build();
    let mut mapped_end = lo;
    let mapped = (lo..hi).step_by(PAGE_SIZE).try_for_each(|va| {
        let page = pmm::alloc_page().ok()?;
        if vmm::map(root, va, page.as_usize(), PagePerms { accessed: true, dirty: true, ..PagePerms::USER_RW }).is_err() {
            let _ = pmm::free_page(page);
            return None;
        }
        mapped_end = va + PAGE_SIZE;
        Some(())
    });
    if mapped.is_none() && mapped_end > lo {
        vmm::unmap_user_range_and_free(root, lo, mapped_end);
    }
    let tables = crate::take_current_pt_build();
    mapped.map(|()| tables)
}
