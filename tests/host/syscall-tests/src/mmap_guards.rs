// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// `munmap(0x1000_0000, 4096)` zeroed the UART PTE, and `mmap(0, u64::MAX, ..)` drained memory with no unwind. `panic = "abort"` makes either a reset.
// Against the real Sv39 walker. A test only counts where the guard and its mutant differ.

use super::harness::serial;
use azos_arch::mmu::PAGE_SIZE;
use azos_arch_api::PagePerms;

/// Anonymous-mapping fd, as `sys_mmap` spells it.
const ANON: u64 = u64::MAX;

/// Below `USER_VA_TOP`, in VPN[2]=0, the L1 slot every user table shares with the kernel.
const CLINT: usize = 0x0200_0000;
const PLIC: usize = 0x0C00_0000;
const UART: usize = 0x1000_0000;

/// `alloc_page`, not `create_pagetable`: that burns a `PT_META` slot `shim_reset` never clears.
fn fresh_user_pt() -> usize {
    // Roots here are never torn down, so their regions would fill the table.
    let old = azos_sched::current_user_pt();
    if old != 0 {
        azos_sched::shim_forget_space(old);
    }
    azos_sched::shim_set_sched_class(3);
    let pt = azos_mm::pmm::alloc_page().expect("arena exhausted").as_usize();
    azos_sched::shim_forget_space(pt);
    azos_sched::set_current_user_pt(pt);
    azos_sched::set_current_task_tid(1);
    // Process-wide static. A failed assertion leaks the limit, and the next test maps into it the moment their own canary fired.
    azos_sched::shim_set_page_limit(0);
    // Same static. A leaked lock refuses the next test's maps.
    azos_sched::shim_set_mem_locked(false);
    pt
}

fn a_page() -> usize {
    azos_mm::pmm::alloc_page().expect("arena exhausted").as_usize()
}

/// `user_pt == 0` walks page table 0, an S-mode reset.
#[test]
fn mmap_refuses_a_kernel_caller() {
    let _g = serial();
    azos_sched::shim_set_brk(0x1_0000);
    assert_eq!(sys_mmap(0, PAGE_SIZE as u64, 3, 0, ANON, 0), -1);
}

#[test]
fn mmap_refuses_a_zero_length() {
    let _g = serial();
    fresh_user_pt();
    azos_sched::shim_set_brk(0x1_0000);
    assert_eq!(sys_mmap(0, 0, 3, 0, ANON, 0), azos_abi::error::Status::Invalid.to_syscall_ret());
    assert_eq!(azos_sched::update_user_brk(0), 0x1_0000, "a refused mmap must not move the break");
}

/// `<` and `<=` differ only at `base == USER_GUARD_LIMIT`, which must be accepted.
#[test]
fn mmap_null_brk_refusal_stops_exactly_at_the_guard_limit() {
    let _g = serial();
    fresh_user_pt();

    azos_sched::shim_set_brk(0);
    assert_eq!(sys_mmap(0, PAGE_SIZE as u64, 3, 0, ANON, 0), azos_abi::error::Status::NoMemory.to_syscall_ret(), "a null break is not an address");

    azos_sched::shim_set_brk((azos_mm::vmm::USER_GUARD_LIMIT - 1) as u64);
    assert_eq!(sys_mmap(0, PAGE_SIZE as u64, 3, 0, ANON, 0), azos_abi::error::Status::NoMemory.to_syscall_ret());

    azos_sched::shim_set_brk(azos_mm::vmm::USER_GUARD_LIMIT as u64);
    assert_eq!(
        sys_mmap(0, PAGE_SIZE as u64, 3, 0, ANON, 0),
        azos_mm::vmm::USER_GUARD_LIMIT as i64,
        "a break exactly at the guard limit is the lowest legitimate one, not the highest illegitimate one"
    );
}

#[test]
fn mmap_refuses_prot_exec_and_still_maps_read_write() {
    let _g = serial();
    fresh_user_pt();
    let base = azos_mm::vmm::USER_GUARD_LIMIT;
    azos_sched::shim_set_brk(base as u64);

    // `Prot` has no execute bit: Linux's `PROT_EXEC` (4) is a bit it does not name.
    assert_eq!(sys_mmap(0, PAGE_SIZE as u64, 4, 0, ANON, 0), -(azos_abi::error::Status::Invalid as i64), "PROT_EXEC alone");
    assert_eq!(sys_mmap(0, PAGE_SIZE as u64, 7, 0, ANON, 0), -(azos_abi::error::Status::Invalid as i64), "read | write | exec");
    // A map flag anonymous memory does not take (`SHARED`), or none `MapFlags` names.
    assert_eq!(sys_mmap(0, PAGE_SIZE as u64, 3, azos_abi::mem::MapFlags::SHARED.bits(), ANON, 0), -(azos_abi::error::Status::Invalid as i64), "a file's flag");
    assert_eq!(sys_mmap(0, PAGE_SIZE as u64, 3, 0x8000, ANON, 0), -(azos_abi::error::Status::Invalid as i64), "Linux's MAP_POPULATE word");
    assert_eq!(azos_sched::update_user_brk(0), base as u64, "a refused mmap must not move the break");

    assert_eq!(sys_mmap(0, PAGE_SIZE as u64, 3, 0, ANON, 0), base as i64, "read | write maps");
    assert_eq!(
        sys_mmap(0, PAGE_SIZE as u64, 3, 0, ANON, 0),
        (base + PAGE_SIZE) as i64,
        "read | write still maps"
    );
}

/// A program cannot ask for executable memory: any `prot` with Linux's `PROT_EXEC` (4) is `Invalid` on a range that
/// takes read-only.
#[test]
fn mprotect_refuses_an_execute_bit() {
    let _g = serial();
    let pt = fresh_user_pt();
    let base = azos_mm::vmm::USER_GUARD_LIMIT;
    azos_sched::shim_set_brk(base as u64);
    assert_eq!(sys_mmap(0, PAGE_SIZE as u64, 3, 0, ANON, 0), base as i64);
    for prot in [4, 5, 6, 7] {
        assert_eq!(
            sys_mprotect(base as u64, PAGE_SIZE as u64, prot),
            azos_abi::error::Status::Invalid.to_syscall_ret(),
            "prot {prot:#x}"
        );
    }
    assert_ne!(azos_mm::vmm::user_page(pt, base), azos_mm::vmm::UserPage::Leaf { exec: true });
    assert_eq!(sys_mprotect(base as u64, PAGE_SIZE as u64, 1), 0, "the control: the same range takes read-only");
}

/// `mmap-prot-canary`: the read-only page translates for a write.
#[test]
fn mmap_honours_prot_read_and_prot_none() {
    let _g = serial();
    let pt = fresh_user_pt();
    let base = azos_mm::vmm::USER_GUARD_LIMIT;
    azos_sched::shim_set_brk(base as u64);
    assert_eq!(sys_mmap(0, PAGE_SIZE as u64, 1, 0, ANON, 0), base as i64, "PROT_READ maps");
    assert!(azos_mm::vmm::translate_user(pt, base, false).is_some(), "readable");
    assert_eq!(azos_mm::vmm::translate_user(pt, base, true), None, "not writable");
    let none = base + PAGE_SIZE;
    assert_eq!(sys_mmap(0, PAGE_SIZE as u64, 0, 0, ANON, 0), none as i64, "PROT_NONE reserves");
    assert_eq!(azos_mm::vmm::user_page(pt, none), azos_mm::vmm::UserPage::Missing, "and maps nothing");
    assert_eq!(azos_sched::update_user_brk(0), (none + PAGE_SIZE) as u64, "the break moved past it");
}

#[test]
fn mmap_refuses_a_request_that_would_exceed_the_frame_budget() {
    let _g = serial();
    fresh_user_pt();
    let base = azos_mm::vmm::USER_GUARD_LIMIT;
    azos_sched::shim_set_brk(base as u64);
    azos_sched::shim_set_page_limit(4);

    assert_eq!(
        sys_mmap(0, (5 * PAGE_SIZE) as u64, 3, 0, ANON, 0), azos_abi::error::Status::Quota.to_syscall_ret(),
        "a request past the budget must be refused"
    );
    assert_eq!(
        azos_sched::shim_user_pages(), 0,
        "a refused request must charge NOTHING — a partial charge describes \
         memory the caller did not get, and ratchets the task toward a \
         standstill one refusal at a time"
    );
    assert_eq!(
        azos_sched::update_user_brk(0), base as u64,
        "a refused mmap must not move the break"
    );

    assert_eq!(
        sys_mmap(0, (4 * PAGE_SIZE) as u64, 3, 0, ANON, 0), base as i64,
        "a request that exactly fills the budget must succeed"
    );
    assert_eq!(azos_sched::shim_user_pages(), 4);

    assert_eq!(
        sys_mmap(0, PAGE_SIZE as u64, 3, 0, ANON, 0), azos_abi::error::Status::Quota.to_syscall_ret(),
        "the budget is spent — one more page must be refused"
    );

    azos_sched::shim_set_page_limit(0);
}

#[test]
fn munmap_gives_the_frames_back_to_the_budget() {
    let _g = serial();
    fresh_user_pt();
    let base = azos_mm::vmm::USER_GUARD_LIMIT;
    azos_sched::shim_set_brk(base as u64);
    azos_sched::shim_set_page_limit(4);

    assert_eq!(sys_mmap(0, (4 * PAGE_SIZE) as u64, 3, 0, ANON, 0), base as i64);
    assert_eq!(azos_sched::shim_user_pages(), 4);

    assert_eq!(sys_munmap(base as u64, (4 * PAGE_SIZE) as u64), 0);
    assert_eq!(
        azos_sched::shim_user_pages(), 0,
        "munmap freed four frames and must discharge four. Over-counting is \
         the dangerous direction: a long-lived task that maps and unmaps in a \
         loop would ratchet to a standstill, and on this board that task may \
         be the one driving the motors."
    );

    assert_eq!(
        sys_mmap(0, (4 * PAGE_SIZE) as u64, 3, 0, ANON, 0) > 0, true,
        "the frames came back to the allocator but not to the budget"
    );

    azos_sched::shim_set_page_limit(0);
}

/// Above `USER_VA_TOP` a USER_RW page is a user-writable window into the kernel table. Flush against the mmap ceiling must succeed.
#[test]
fn mmap_va_ceiling_is_exclusive_at_the_top_and_inclusive_below_it() {
    let _g = serial();
    let pt = fresh_user_pt();
    let (_, window_base) = azos_sched::user_mmap_area();

    azos_sched::shim_set_brk((window_base - PAGE_SIZE) as u64);
    assert_eq!(sys_mmap(0, PAGE_SIZE as u64 + 1, 3, 0, ANON, 0), azos_abi::error::Status::NoMemory.to_syscall_ret(), "one page is left above the break");
    assert_eq!(azos_mm::vmm::translate_user(pt, window_base, false), None);
    assert_eq!(
        sys_mmap(0, PAGE_SIZE as u64, 3, 0, ANON, 0),
        (window_base - PAGE_SIZE) as i64,
        "a mapping whose last byte is the last one below the window must be allowed"
    );
    assert_eq!(azos_mm::vmm::translate_user(pt, window_base, false), None);
}

/// `>=` differs only at `len == MAX`. The arena backs 16,384 pages so that request can succeed.
#[test]
fn mmap_length_ceiling_is_inclusive() {
    let _g = serial();
    fresh_user_pt();
    let max = azos_mm::pager::MAX_MAP_BYTES;

    azos_sched::shim_set_brk(0x1_0000);
    assert_eq!(
        sys_mmap(0, max as u64, 3, 0, ANON, 0),
        0x1_0000,
        "a request of exactly MAX_MAP_BYTES is at the ceiling, not over it"
    );

    // `serial()` is held and not reentrant, so reset without taking it again.
    super::harness::reset_state();
    fresh_user_pt();
    azos_sched::shim_set_brk(0x1_0000);
    assert_eq!(sys_mmap(0, max as u64 + 1, 3, 0, ANON, 0), azos_abi::error::Status::NoMemory.to_syscall_ret());
}

/// Replacing `saturating_add` with `+` panics under overflow-checks, and `panic = "abort"` is a reset.
#[test]
fn mmap_survives_a_break_at_the_top_of_the_address_space() {
    let _g = serial();
    fresh_user_pt();
    let (floor, ceiling) = azos_sched::user_mmap_area();
    for brk in [u64::MAX, u64::MAX - 1, (usize::MAX & !(PAGE_SIZE - 1)) as u64] {
        azos_sched::shim_set_brk(brk);
        let at = sys_mmap(0, PAGE_SIZE as u64, 3, 0, ANON, 0) as usize;
        assert!(at >= floor && at < ceiling, "brk = {brk:#x}: {at:#x}");
        assert_eq!(azos_sched::update_user_brk(0), brk, "the break stays");
    }
}

/// Dropping `mmap_unwind` on the `Err` arm leaves the ~1,000 pages mapped before the allocator ran dry.
#[test]
fn a_failed_mmap_leaves_no_physical_pages_stranded() {
    let _g = serial();
    fresh_user_pt();
    azos_sched::shim_set_brk(0x1_0000);

    let mut ballast = Vec::new();
    while azos_mm::pmm::free_pages() > 1000 {
        ballast.push(azos_mm::pmm::alloc_page().expect("drain"));
    }
    let before = azos_mm::shim_pages_in_use();

    // `MAP_POPULATE` (0x8000) commits frames. A plain mmap only reserves.
    let max = azos_mm::pager::MAX_MAP_BYTES;
    assert_eq!(sys_mmap(0, max as u64, 3, MMAP_MAP_POPULATE, ANON, 0), azos_abi::error::Status::NoMemory.to_syscall_ret(), "must fail: the arena cannot back it");

    let after = azos_mm::shim_pages_in_use();
    assert!(
        after <= before + 64,
        "a failed mmap stranded {} pages (before {before}, after {after})",
        after - before
    );
    assert_eq!(
        azos_sched::update_user_brk(0),
        0x1_0000,
        "a failed mmap must not have advanced the break"
    );
    drop(ballast);
}

#[test]
fn munmap_refuses_a_kernel_caller() {
    let _g = serial();
    assert_eq!(sys_munmap(0x1_0000, PAGE_SIZE as u64), -1);
}

#[test]
fn munmap_refuses_a_zero_length() {
    let _g = serial();
    fresh_user_pt();
    assert_eq!(sys_munmap(0x1_0000, 0), azos_abi::error::Status::Invalid.to_syscall_ret());
}

/// `<` differs only when `end == USER_VA_TOP`, and that range must succeed.
#[test]
fn munmap_end_ceiling_is_inclusive() {
    let _g = serial();
    let pt = fresh_user_pt();
    let phys = a_page();
    azos_mm::vmm::map(pt, USER_VA_TOP - PAGE_SIZE, phys, PagePerms::USER_RW).unwrap();

    assert_eq!(
        sys_munmap((USER_VA_TOP - PAGE_SIZE) as u64, 1),
        0,
        "a range ending flush against the ceiling is inside the user half, not outside it"
    );
    assert_eq!(
        azos_mm::vmm::translate_user(pt, USER_VA_TOP - PAGE_SIZE, false),
        None,
        "and it really was unmapped, not merely reported as such"
    );
}

/// The end rounds up: a page and one byte unmap both pages. An address inside a page is refused whole.
/// Canary `munmap-rounds-start-canary`: it takes the page around the address.
#[test]
fn unaligned_unmap_is_refused() {
    let _g = serial();
    let pt = fresh_user_pt();
    let base = 0x0100_0000;
    for i in 0..3 {
        azos_mm::vmm::map(pt, base + i * PAGE_SIZE, a_page(), PagePerms::USER_RW).unwrap();
    }
    let invalid = azos_abi::error::Status::Invalid.to_syscall_ret();
    assert_eq!(sys_munmap((base + PAGE_SIZE - 0x100) as u64, 0x200), invalid);
    assert!(azos_mm::vmm::translate_user(pt, base, false).is_some(), "nothing went");
    assert_eq!(sys_munmap(base as u64, (PAGE_SIZE + 1) as u64), 0);
    assert_eq!(azos_mm::vmm::translate_user(pt, base, false), None, "the first page");
    assert_eq!(azos_mm::vmm::translate_user(pt, base + PAGE_SIZE, false), None, "the page the range ends in");
    assert!(azos_mm::vmm::translate_user(pt, base + 2 * PAGE_SIZE, false).is_some(), "the page past the range");
}

/// Dropping `e <= USER_VA_TOP` zeroes the PTE at `USER_VA_TOP`, a table the kernel shares.
#[test]
fn munmap_refuses_a_range_whose_end_crosses_the_ceiling() {
    let _g = serial();
    let pt = fresh_user_pt();
    let below = a_page();
    let above = a_page();
    azos_mm::vmm::map(pt, USER_VA_TOP - PAGE_SIZE, below, PagePerms::USER_RW).unwrap();
    // USER so `translate_user` can see the stand-in for the kernel PTE.
    azos_mm::vmm::map(pt, USER_VA_TOP, above, PagePerms::USER_RW).unwrap();

    assert_eq!(sys_munmap((USER_VA_TOP - PAGE_SIZE) as u64, PAGE_SIZE as u64 + 1), azos_abi::error::Status::Invalid.to_syscall_ret());
    assert_eq!(
        azos_mm::vmm::translate_user(pt, USER_VA_TOP, false),
        Some(above),
        "the page above the ceiling must be untouched"
    );
    assert_eq!(
        azos_mm::vmm::translate_user(pt, USER_VA_TOP - PAGE_SIZE, false),
        Some(below),
        "a refused munmap must unmap nothing at all, not just stop at the boundary"
    );
}

/// `MAX` is 64 MiB, so the range starts low enough that its end still clears `USER_VA_TOP`.
#[test]
fn munmap_length_ceiling_is_inclusive() {
    let _g = serial();
    let pt = fresh_user_pt();
    let max = azos_mm::pager::MAX_MAP_BYTES;
    let phys = a_page();
    azos_mm::vmm::map(pt, 0x0100_0000, phys, PagePerms::USER_RW).unwrap();

    assert_eq!(sys_munmap(0x0100_0000, max as u64), 0);
    assert_eq!(azos_mm::vmm::translate_user(pt, 0x0100_0000, false), None);

    assert_eq!(sys_munmap(0x0100_0000, max as u64 + 1), azos_abi::error::Status::Invalid.to_syscall_ret());
}

/// `length = u64::MAX` with `saturating_add` clamped `end` to `usize::MAX` and the loop ran ~2^52 iterations.
#[test]
fn munmap_survives_every_extreme_argument() {
    let _g = serial();
    let pt = fresh_user_pt();
    let phys = a_page();
    azos_mm::vmm::map(pt, 0x0100_0000, phys, PagePerms::USER_RW).unwrap();

    for (addr, len) in [
        (u64::MAX, u64::MAX),
        (u64::MAX, 1u64),
        (0u64, u64::MAX),
        (0x0100_0000u64, u64::MAX),
        // One byte below the top, so the align-down and `checked_add` both sit on the edge.
        (u64::MAX - 1, PAGE_SIZE as u64),
        (USER_VA_TOP as u64, PAGE_SIZE as u64),
        // `USER_VA_TOP - 1` aligns down to the last user page and is accepted.
    ] {
        assert_eq!(sys_munmap(addr, len), azos_abi::error::Status::Invalid.to_syscall_ret(), "munmap({addr:#x}, {len:#x})");
    }
    assert_eq!(
        azos_mm::vmm::translate_user(pt, 0x0100_0000, false),
        Some(phys),
        "no refused call may unmap anything"
    );
}

// `start >= USER_VA_TOP` is subsumed by `end <= USER_VA_TOP`: `len == 0` is already rejected, so `end > start`. Deleting it left every munmap test green.
// `len.saturating_add(page_size - 1)` cannot overflow. `len > MAX_MAP_BYTES` runs first, so `len` is at most 64 MiB. `base.saturating_add` is what `mmap_survives_a_break_at_the_top_of_the_address_space` catches.

/// `USER_VA_TOP` is `0x8000_0000`. CLINT `0x0200_0000`, PLIC `0x0C00_0000`, UART `0x1000_0000` and virtio `0x1000_1000` sit in VPN[2] = 0.
#[test]
fn munmap_cannot_reach_the_kernels_own_page_table_through_the_shared_tables() {
    let _g = serial();

    // `vmm::init` identity-maps a RAM range. One page is enough to set `KERNEL_PT`.
    azos_mm::vmm::init(azos_mm::shim_arena_base(), PAGE_SIZE, 0..0).unwrap();
    let kpt = azos_mm::vmm::kernel_pagetable();

    for mmio in [CLINT, PLIC, UART] {
        azos_mm::vmm::map_mmio_region(mmio, PAGE_SIZE).unwrap();
        assert_eq!(azos_mm::vmm::translate(kpt, mmio), Some(mmio));
    }

    // Image at 0x10000 is VPN[2] = 0, the same L2 slot as MMIO, so the copy merges.
    let upt = azos_mm::pmm::alloc_page().unwrap().as_usize();
    let text = a_page();
    azos_mm::vmm::map(upt, 0x1_0000, text, PagePerms::USER_RX).unwrap();
    azos_mm::vmm::copy_kernel_entries_to_user(upt);

    azos_sched::set_current_user_pt(upt);
    azos_sched::set_current_task_tid(1);

    for mmio in [CLINT, PLIC, UART] {
        assert_eq!(
            sys_munmap(mmio as u64, PAGE_SIZE as u64),
            azos_abi::error::Status::Invalid.to_syscall_ret(),
            "munmap({mmio:#x}) was ACCEPTED from ring 3. This is not a wrong return value: \
             the call reaches the KERNEL's own page table, because the user table shares \
             the kernel's tables rather than copying them. Losing the UART kills kprintln, \
             the CLINT kills the timer tick, the PLIC kills every device IRQ."
        );
        assert_eq!(
            azos_mm::vmm::translate(kpt, mmio),
            Some(mmio),
            "and {mmio:#x} is still mapped in the kernel page table -- a refusal that \
             unmapped it anyway would be worse than no refusal, because the return value \
             would say the machine is fine"
        );
    }

    // Otherwise "return -1 always" would pass every assertion above.
    let own = a_page();
    azos_mm::vmm::map(upt, 0x20_0000, own, PagePerms::USER_RW).unwrap();
    assert_eq!(
        sys_munmap(0x20_0000, PAGE_SIZE as u64), 0,
        "a task must still be able to unmap its OWN page",
    );
    assert_eq!(
        azos_mm::vmm::translate_user(upt, 0x20_0000, false), None,
        "and it really went, rather than being reported as gone",
    );

    assert_eq!(azos_mm::vmm::translate(upt, 0x1_0000), Some(text));
}

#[test]
fn munmap_does_protect_addresses_at_and_above_the_user_ceiling() {
    let _g = serial();
    let pt = fresh_user_pt();
    let phys = a_page();
    azos_mm::vmm::map(pt, USER_VA_TOP, phys, PagePerms::USER_RW).unwrap();
    for addr in [USER_VA_TOP, USER_VA_TOP + PAGE_SIZE, 0x8020_0000usize] {
        assert_eq!(sys_munmap(addr as u64, PAGE_SIZE as u64), azos_abi::error::Status::Invalid.to_syscall_ret(), "{addr:#x}");
    }
    assert_eq!(azos_mm::vmm::translate_user(pt, USER_VA_TOP, false), Some(phys));
}

/// `sys_mmap`'s only ceiling is `end_va > USER_VA_TOP` (`0x8000_0000`), which misses MMIO.
/// `vmm::map` returns `AlreadyMapped` because CLINT `0x0200_0000`, PLIC `0x0C00_0000` and UART `0x1000_0000` sit on the 2 MiB VPN[1] boundary.
#[test]
fn mmap_cannot_walk_into_a_shared_kernel_table_on_this_layout() {
    let _g = serial();
    let (kpt, upt) = a_task_sharing_the_kernels_mmio_tables();
    let before = azos_mm::shim_pages_in_use();

    // Not 0x1_0000: that page is the image, so the first map hits `AlreadyMapped` and hides the unwind.
    azos_sched::shim_set_brk(0x2_0000);
    let max = azos_mm::pager::MAX_MAP_BYTES;
    // 64 MiB from 0x20000 would reach the CLINT at 0x0200_0000. It goes in the mmap area instead.
    let at = sys_mmap(0, max as u64, 3, 0, ANON, 0) as usize;
    assert!(at >= azos_sched::user_mmap_area().0, "placed at {at:#x}");
    for va in (at..at + max).step_by(1 << 21) {
        assert!(!azos_mm::vmm::write_would_enter_kernel_table(upt, va), "{va:#x} is in a shared table");
    }

    for mmio in [CLINT, PLIC, UART] {
        assert_eq!(
            azos_mm::vmm::translate(kpt, mmio),
            Some(mmio),
            "the kernel must still resolve {mmio:#x}"
        );
        assert_eq!(
            azos_mm::vmm::translate_user(upt, mmio, true),
            None,
            "and it must not have become user-writable"
        );
    }
    let after = azos_mm::shim_pages_in_use();
    assert!(after <= before + 64, "a reservation committed {} pages", after - before);
    assert_eq!(azos_sched::update_user_brk(0), 0x2_0000);
}

/// A break at a free slot in a shared kernel L0 installs a USER_RW page in the kernel table.
/// Not reachable from ring 3: `sys_brk` caps at `USER_LOW_MAX == 0x0200_0000`, and the CLINT base is 2 MiB-aligned.
#[test]
fn mmap_cannot_write_into_an_empty_slot_of_a_shared_kernel_table() {
    let _g = serial();
    let (kpt, upt) = a_task_sharing_the_kernels_mmio_tables();

    // Past the 16 pages `map_mmio_region(CLINT, 0x1_0000)` occupies. `CLINT + PAGE_SIZE` is inside the window.
    let target = CLINT + 0x1_0000;
    assert_eq!(azos_mm::vmm::translate(kpt, target), None, "precondition: slot is free");

    azos_sched::shim_set_brk(target as u64);
    assert_ne!(
        sys_mmap(0, PAGE_SIZE as u64, 3, 0, ANON, 0), target as i64,
        "a ring-3 mmap was allowed to write a PTE into a table the kernel owns. \
         The slot was EMPTY, which is why no address-based check catches this: \
         `va_is_kernel_mapped` is false for a hole, and a mapper marching \
         upward through an address space reaches the holes in a kernel-owned \
         L0 before it reaches anything mapped.",
    );

    assert_eq!(
        azos_mm::vmm::translate(kpt, target), None,
        "the KERNEL page table must be unchanged. A page installed here is \
         visible in every address space -- every later exec re-merges the same \
         L0 -- and teardown skips it as a borrowed kernel table, so it is never \
         freed either.",
    );
    assert_eq!(
        azos_mm::vmm::translate_user(upt, target, true), None,
        "and nothing user-writable was left behind in a table every task shares",
    );
}

/// `vmm::unmap` clears the PTE and frees nothing. Exit only frees what is still mapped.
/// `translate` looks the same either way. The count is `shim_pages_in_use`.
#[test]
fn a_mapped_then_unmapped_range_gives_every_frame_back() {
    let _g = serial();
    let pt = fresh_user_pt();
    azos_sched::set_current_user_pt(pt);
    azos_sched::set_current_task_tid(1);
    azos_sched::shim_set_brk(0x2_0000);

    const PAGES: usize = 8;
    let before = azos_mm::shim_pages_in_use();

    // `MAP_POPULATE` commits the frames this counts.
    let base = sys_mmap(0, (PAGES * PAGE_SIZE) as u64, 3, MMAP_MAP_POPULATE, ANON, 0);
    assert!(base > 0, "mmap failed ({base}); the test measures nothing");
    let mapped = azos_mm::shim_pages_in_use();
    assert!(
        mapped >= before + PAGES,
        "mmap took {} pages for {PAGES} requested — the arithmetic below would be \
         measuring something else",
        mapped - before,
    );

    assert_eq!(sys_munmap(base as u64, (PAGES * PAGE_SIZE) as u64), 0);

    let after = azos_mm::shim_pages_in_use();
    assert_eq!(
        after, mapped - PAGES,
        "munmap returned {} of the {PAGES} frames mmap took. The mapping is gone \
         from the page table either way, which is why the pre-existing test \
         passed while every one of them leaked.",
        (mapped - after),
    );
}

/// `phys-grant-ends-by-owner-canary`: `munmap` takes the range. The owner's end clears the leaf and frees nothing.
#[test]
fn munmap_does_not_free_a_frame_the_task_does_not_own() {
    let _g = serial();
    let pt = fresh_user_pt();
    azos_sched::set_current_user_pt(pt);
    azos_sched::set_current_task_tid(1);
    const VA: usize = 0x1000_0000;

    let borrowed = a_page();
    let space = azos_sched::shim_space(pt);
    azos_mm::pager::reserve_phys(space, VA, VA + PAGE_SIZE, true, borrowed, azos_arch_api::MemType::WB, false).unwrap();
    azos_mm::vmm::map_phys(pt, VA, borrowed, 1, true, azos_arch_api::MemType::WB).unwrap();

    let before = azos_mm::shim_pages_in_use();
    assert_eq!(sys_munmap(VA as u64, PAGE_SIZE as u64), azos_abi::error::Status::Invalid.to_syscall_ret());
    assert_eq!(
        azos_mm::shim_pages_in_use(), before,
        "munmap released a frame a physical range lent. The allocator will now hand it to someone else as well.",
    );
    assert_eq!(azos_mm::vmm::translate_user(pt, VA, false), Some(borrowed), "the range was unmapped");

    azos_mm::pager::release_range(space, VA, VA + PAGE_SIZE).unwrap();
    assert_eq!(azos_mm::shim_pages_in_use(), before, "the owner's end released the frame");
    assert_eq!(azos_mm::vmm::translate_user(pt, VA, false), None, "the owner's end left the leaf");
}

/// `fork-passes-nothing-canary`: the walk passes no mapping, and the child maps the range's frame with a refcount entry.
#[test]
fn fork_leaves_a_physical_range_out_of_the_child() {
    let _g = serial();
    let pt = fresh_user_pt();
    const RANGE_VA: usize = 0x1000_0000;
    let rw = PagePerms { accessed: true, dirty: true, ..PagePerms::USER_RW };
    const PRIVATE_VA: usize = 0x2_0000;

    let owner_frame = a_page();
    azos_mm::pager::reserve_phys(azos_sched::shim_space(pt), RANGE_VA, RANGE_VA + PAGE_SIZE, true, owner_frame, azos_arch_api::MemType::WB, false).unwrap();
    azos_mm::vmm::map_phys(pt, RANGE_VA, owner_frame, 1, true, azos_arch_api::MemType::WB).unwrap();
    let private = a_page();
    azos_mm::vmm::map(pt, PRIVATE_VA, private, rw).unwrap();

    let child = azos_mm::vmm::fork_cow(pt).expect("fork");

    assert_eq!(
        azos_mm::vmm::translate_user(child, RANGE_VA, false), None,
        "the child holds no record for the range and must not map it",
    );
    assert_eq!(azos_mm::vmm::page_getref(owner_frame), 0, "a range's frame takes no refcount entry");
    assert_eq!(
        azos_mm::vmm::translate_user(pt, RANGE_VA, true), Some(owner_frame),
        "the parent's store must reach the owner's frame, not a copy",
    );

    assert_eq!(azos_mm::vmm::translate_user(child, PRIVATE_VA, false), Some(private));
    assert_eq!(azos_mm::vmm::page_getref(private), 2, "a page outside the range is still shared");

    azos_mm::vmm::destroy_user_pagetable(child);
    let _ = azos_mm::vmm::unmap_user_and_free(pt, PRIVATE_VA);
    assert_eq!(azos_mm::vmm::page_getref(private), 0, "the entry went back with the last holder");
}

/// A `Cap<Shm>` is inherited shared. `fork_share_range` copies the parent's leaves, and no frame takes a refcount entry.
#[test]
fn a_fork_child_shares_the_shm_mapping_it_inherited_not_a_copy_of_it() {
    let _g = serial();
    let pt = fresh_user_pt();
    const SHM_VA: usize = 0x1000_0000;
    let rw = PagePerms { accessed: true, dirty: true, ..PagePerms::USER_RW };
    let (f0, f1) = (a_page(), a_page());
    let space = azos_sched::shim_space(pt);
    for (i, f) in [f0, f1].into_iter().enumerate() {
        let va = SHM_VA + i * PAGE_SIZE;
        azos_mm::pager::reserve_phys(space, va, va + PAGE_SIZE, true, f, azos_arch_api::MemType::WB, false).unwrap();
        azos_mm::vmm::map(pt, va, f, rw).unwrap();
    }

    let child = azos_mm::vmm::fork_cow(pt).expect("fork");
    assert_eq!(azos_mm::vmm::translate_user(child, SHM_VA, false), None, "the mapping is left out first");
    azos_mm::cow::fork_share_range(pt, child, SHM_VA, 2, false).expect("both pages are the parent's");
    assert_eq!(azos_mm::vmm::translate_user(child, SHM_VA, true), Some(f0), "the child writes the region's frame");
    assert_eq!(azos_mm::vmm::translate_user(child, SHM_VA + PAGE_SIZE, true), Some(f1));
    assert_eq!(azos_mm::vmm::translate_user(pt, SHM_VA, true), Some(f0), "and so does the parent: one frame, two views");
    assert_eq!(azos_mm::vmm::page_getref(f0), 0, "the region owns its frames: no count");

    let child2 = azos_mm::vmm::fork_cow(pt).expect("fork");
    assert!(azos_mm::cow::fork_share_range(pt, child2, SHM_VA, 3, false).is_err(), "the third page is not the parent's");
    assert_eq!(azos_mm::vmm::translate_user(child2, SHM_VA, false), None, "and the pages done were undone");
    assert_eq!(azos_mm::vmm::translate_user(child2, SHM_VA + PAGE_SIZE, false), None);

    azos_mm::vmm::destroy_user_pagetable(child);
    azos_mm::vmm::destroy_user_pagetable(child2);
}

/// A sparse share refused past a hole takes back every leaf it gave the child, not only the first ones.
#[test]
fn a_refused_sparse_share_leaves_no_leaf_of_the_range_in_the_child() {
    let _g = serial();
    let pt = fresh_user_pt();
    const SHM_VA: usize = 0x1200_0000;
    let rw = PagePerms { accessed: true, dirty: true, ..PagePerms::USER_RW };
    let space = azos_sched::shim_space(pt);
    for va in [SHM_VA, SHM_VA + 2 * PAGE_SIZE] {
        let f = a_page();
        azos_mm::pager::reserve_phys(space, va, va + PAGE_SIZE, true, f, azos_arch_api::MemType::WB, false).unwrap();
        azos_mm::vmm::map(pt, va, f, rw).unwrap();
    }
    azos_mm::vmm::map(pt, SHM_VA + 3 * PAGE_SIZE, a_page(), PagePerms::KERNEL_RW).unwrap();
    let mapped = |root: usize| {
        (0..4).filter(|i| azos_mm::vmm::translate_user(root, SHM_VA + i * PAGE_SIZE, false).is_some()).count()
    };

    let child = azos_mm::vmm::fork_cow(pt).expect("fork");
    assert_eq!(mapped(child), 0, "the range is left out of the fork");
    let r = azos_mm::cow::fork_share_range(pt, child, SHM_VA, 4, true);
    assert!(matches!(r, Err(azos_common::error::KernelError::NotMapped)), "the kernel leaf is refused: {r:?}");
    assert_eq!(mapped(child), 0, "a leaf given before the refusal stayed in the child");
    azos_mm::vmm::destroy_user_pagetable(child);
}

/// `cow-ro-canary`: the child's code leaf is COW and the write translates.
#[test]
fn fork_keeps_code_and_rodata_read_only() {
    let _g = serial();
    let pt = fresh_user_pt();
    let rx = PagePerms { read: true, write: false, exec: true, accessed: true, dirty: false, ..PagePerms::USER_RW };
    let ro = PagePerms { read: true, write: false, exec: false, accessed: true, dirty: false, ..PagePerms::USER_RW };
    const CODE_VA: usize = 0x2_0000;
    const RODATA_VA: usize = 0x2_1000;
    let code = a_page();
    let rodata = a_page();
    azos_mm::vmm::map(pt, CODE_VA, code, rx).unwrap();
    azos_mm::vmm::map(pt, RODATA_VA, rodata, ro).unwrap();

    let child = azos_mm::vmm::fork_cow(pt).expect("fork");

    for (va, frame) in [(CODE_VA, code), (RODATA_VA, rodata)] {
        assert_eq!(azos_mm::vmm::translate_user(child, va, false), Some(frame), "still shared, readable");
        assert_eq!(azos_mm::vmm::page_getref(frame), 2, "the shared frame is counted");
        assert!(!azos_mm::vmm::user_write_would_be_permitted(child, va),
                "a read-only/executable leaf must not report writable (it is not copy-on-write)");
        assert_eq!(azos_mm::vmm::translate_user(child, va, true), None,
                   "a write to it must be refused, never broken into a writable copy");
        assert!(azos_mm::vmm::handle_cow_fault(child, va).is_err(),
                "a store fault on it is a protection violation, not a COW break");
        assert_eq!(azos_mm::vmm::translate_user(pt, va, true), None, "the parent's stays read-only too");
    }

    azos_mm::vmm::destroy_user_pagetable(child);
    let _ = azos_mm::vmm::unmap_user_and_free(pt, CODE_VA);
    let _ = azos_mm::vmm::unmap_user_and_free(pt, RODATA_VA);
    assert_eq!(azos_mm::vmm::page_getref(code), 0);
    assert_eq!(azos_mm::vmm::page_getref(rodata), 0);
}

/// A clean page of the cache, for the wait of a fault that finds no frame. With none, the caller is one that never waits.
static CLEAN_FRAME: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

fn clean_caller() -> azos_mm::assist::Caller {
    let stop = CLEAN_FRAME.load(core::sync::atomic::Ordering::SeqCst) == 0;
    azos_mm::assist::Caller { rt: false, stop, now_ms: 0, budget: None, now_ticks: || 0, runnable: || 0 }
}

fn drop_clean_frame(_: usize) -> usize {
    match CLEAN_FRAME.swap(0, core::sync::atomic::Ordering::SeqCst) {
        0 => 0,
        frame => {
            azos_mm::pmm::free_page(azos_mm::addr::PhysAddr::new(frame));
            1
        }
    }
}

/// A store to a page shared after a fork takes a clean page of the cache back when no frame is free, as a first touch does.
/// Mutant `cow-break-does-not-wait`.
#[test]
fn cow_break_takes_clean_frame() {
    let _g = serial();
    azos_mm::assist::set_assist_hooks(clean_caller, drop_clean_frame);
    let pt = fresh_user_pt();
    let rw = PagePerms { accessed: true, dirty: true, ..PagePerms::USER_RW };
    const DATA: usize = 0x2_0000;
    let data = a_page();
    azos_mm::vmm::map(pt, DATA, data, rw).unwrap();
    let child = azos_mm::vmm::fork_cow(pt).expect("fork");
    let mut held: Vec<_> = core::iter::from_fn(|| azos_mm::pmm::alloc_page().ok()).collect();
    let dry = azos_mm::vmm::handle_cow_fault(child, DATA);
    CLEAN_FRAME.store(held.pop().expect("a frame").as_usize(), core::sync::atomic::Ordering::SeqCst);
    let served = azos_mm::vmm::handle_cow_fault(child, DATA);
    let own = azos_mm::vmm::translate_user(child, DATA, true);
    held.into_iter().for_each(azos_mm::pmm::free_page);
    assert!(matches!(dry, Err(azos_common::error::KernelError::OutOfMemory)), "nothing to give back: {dry:?}");
    assert!(served.is_ok(), "the clean page was not asked for: {served:?}");
    assert!(own.is_some_and(|f| f != data), "a copy of its own");
    azos_mm::vmm::destroy_user_pagetable(child);
    let _ = azos_mm::vmm::unmap_user_and_free(pt, DATA);
}

/// `cow-reuse-canary`: the parent's break after the child's exit hands it a new frame.
#[test]
fn cow_break_by_the_last_holder_keeps_the_frame() {
    let _g = serial();
    let pt = fresh_user_pt();
    let rw = PagePerms { accessed: true, dirty: true, ..PagePerms::USER_RW };
    const DATA: usize = 0x2_0000;
    const KEPT: usize = 0x2_1000;
    let data = a_page();
    let kept = a_page();
    azos_mm::vmm::map(pt, DATA, data, rw).unwrap();
    azos_mm::vmm::map(pt, KEPT, kept, rw).unwrap();

    let (child, hold) = azos_mm::vmm::fork_cow_shared_held(azos_sched::shim_space(pt), false).expect("fork");
    drop(hold);
    assert_eq!(azos_mm::vmm::page_getref(data), 2);

    azos_mm::vmm::handle_cow_fault(child, DATA).expect("child break");
    let childs = azos_mm::vmm::translate_user(child, DATA, false).unwrap();
    assert_ne!(childs, data, "a frame two tasks map is copied, never handed to one of them");
    assert_eq!(azos_mm::vmm::page_getref(data), 1);

    azos_mm::vmm::handle_cow_fault(pt, DATA).expect("parent break");
    assert_eq!(azos_mm::vmm::translate_user(pt, DATA, true), Some(data),
               "the last holder keeps its frame");
    assert_eq!(azos_mm::vmm::page_getref(data), 0, "a private page takes no refcount entry");
    assert_eq!(azos_mm::vmm::user_page(pt, DATA), azos_mm::vmm::UserPage::Leaf { exec: false });

    azos_mm::vmm::destroy_user_pagetable(child);
    assert_eq!(azos_mm::vmm::page_getref(kept), 1);
    azos_mm::vmm::handle_cow_fault(pt, KEPT).expect("break after the child's exit");
    assert_eq!(azos_mm::vmm::translate_user(pt, KEPT, true), Some(kept));
    assert_eq!(azos_mm::vmm::page_getref(kept), 0);

    assert!(azos_mm::vmm::unmap_user_and_free(pt, DATA), "a private page is freed on unmap");
    assert!(azos_mm::vmm::unmap_user_and_free(pt, KEPT));
}

/// `mmap-prot-canary`: map every `sys_mmap` page read-write and the read-only asserts fail.
#[test]
fn mprotect_sets_write_exactly_and_respects_cow_and_exec() {
    let _g = serial();
    let pt = fresh_user_pt();
    let rw = PagePerms { accessed: true, dirty: true, ..PagePerms::USER_RW };
    let rx = PagePerms { read: true, write: false, exec: true, accessed: true, dirty: false, ..PagePerms::USER_RW };
    const DATA: usize = 0x2_0000;
    const CODE: usize = 0x2_1000;
    let data = a_page();
    let code = a_page();
    azos_mm::vmm::map(pt, DATA, data, rw).unwrap();
    azos_mm::vmm::map(pt, CODE, code, rx).unwrap();

    assert_eq!(azos_mm::vmm::protect_user_range(pt, DATA, DATA + 4096, false), 1);
    assert_eq!(azos_mm::vmm::translate_user(pt, DATA, true), None, "read-only refuses a write");
    assert_eq!(azos_mm::vmm::translate_user(pt, DATA, false), Some(data), "and stays readable");
    assert_eq!(azos_mm::vmm::protect_user_range(pt, DATA, DATA + 4096, true), 1);
    assert_eq!(azos_mm::vmm::translate_user(pt, DATA, true), Some(data), "writable again");
    assert_eq!(azos_mm::vmm::protect_user_range(pt, CODE, CODE + 4096, true), 0, "W^X: never on code");
    assert_eq!(azos_mm::vmm::user_page(pt, CODE), azos_mm::vmm::UserPage::Leaf { exec: true });

    let child = azos_mm::vmm::fork_cow(pt).expect("fork");
    assert_eq!(azos_mm::vmm::protect_user_range(child, DATA, DATA + 4096, true), 0,
               "a COW leaf made writable stays COW");
    assert!(azos_mm::vmm::user_write_would_be_permitted(child, DATA));
    assert_eq!(azos_mm::vmm::protect_user_range(child, DATA, DATA + 4096, false), 1);
    assert!(!azos_mm::vmm::user_write_would_be_permitted(child, DATA),
            "read-only: the COW marker is gone, a store faults");
    assert!(azos_mm::vmm::handle_cow_fault(child, DATA).is_err(), "no COW break into a writable copy");
    assert_eq!(azos_mm::vmm::page_getref(data), 2, "still shared, still counted");

    azos_mm::vmm::destroy_user_pagetable(child);
    let _ = azos_mm::vmm::unmap_user_and_free(pt, DATA);
    let _ = azos_mm::vmm::unmap_user_and_free(pt, CODE);
    assert_eq!(azos_mm::vmm::page_getref(data), 0);
}

/// While `root_holders` is not empty, `destroy_user_pagetable` returns it and frees nothing. A hart can still have the root in `satp`.
#[test]
fn a_root_still_live_on_a_hart_is_refused_whole() {
    use core::sync::atomic::Ordering;
    let _g = serial();
    let pt = fresh_user_pt();
    let rw = PagePerms { accessed: true, dirty: true, ..PagePerms::USER_RW };
    azos_mm::vmm::map(pt, 0x2_0000, a_page(), rw).unwrap();
    let before = azos_mm::shim_pages_in_use();
    let refusals = azos_mm::vmm::LIVE_ROOT_REFUSALS.load(Ordering::SeqCst);

    azos_arch::LIVE_ROOT.store(pt, Ordering::SeqCst);
    let held = azos_mm::vmm::destroy_user_pagetable(pt);
    azos_arch::LIVE_ROOT.store(0, Ordering::SeqCst);
    assert_eq!(held.iter().collect::<Vec<_>>(), [2], "the holders come back to the caller, who prints them");
    assert_eq!(
        azos_mm::shim_pages_in_use(), before,
        "a teardown under a live root freed frames the holder still walks",
    );
    assert_eq!(azos_mm::vmm::LIVE_ROOT_REFUSALS.load(Ordering::SeqCst), refusals + 1);

    assert!(azos_mm::vmm::destroy_user_pagetable(pt).is_empty());
    assert_eq!(
        before - azos_mm::shim_pages_in_use(), 4,
        "released: root, L1, L0 and the leaf",
    );
}

/// Ring 3 with a root of its own (`Mmu::user_root_is_pair`): the pair is aligned whatever run the zone gives, the third frame goes back, and
/// the teardown frees both.
///
/// **Mutation.** Take the first two frames of an odd run: the kernel's root has the bit that marks ring 3's, red. Free one frame of the pair: red.
#[test]
fn paired_roots_free_whole() {
    use core::sync::atomic::Ordering::SeqCst;
    let _g = serial();
    assert_eq!(azos_mm::vmm::pair_of_three(4 * PAGE_SIZE), (4 * PAGE_SIZE, 6 * PAGE_SIZE));
    assert_eq!(azos_mm::vmm::pair_of_three(5 * PAGE_SIZE), (6 * PAGE_SIZE, 5 * PAGE_SIZE));
    let before = azos_mm::shim_pages_in_use();
    azos_arch::USER_ROOT_PAIR.store(true, SeqCst);
    azos_arch::PAIRS_MADE.lock().unwrap().clear();
    let roots: Vec<usize> = (0..4).map(|_| azos_mm::vmm::create_pagetable().expect("arena exhausted")).collect();
    let used = azos_mm::shim_pages_in_use() - before;
    let refused = roots.iter().filter(|&&r| !azos_mm::vmm::destroy_user_pagetable(r).is_empty()).count();
    azos_arch::USER_ROOT_PAIR.store(false, SeqCst);
    assert!(roots.iter().all(|r| r % (2 * PAGE_SIZE) == 0), "{roots:x?}");
    assert_eq!(*azos_arch::PAIRS_MADE.lock().unwrap(), roots, "each pair is told to the arch, once");
    assert_eq!((used, refused), (8, 0));
    assert_eq!(azos_mm::shim_pages_in_use(), before, "a frame of a pair is lost");
}

/// Canary `teardown-owns-any-canary`: the teardown offers the reserved and the device frame to pmm.
#[test]
fn teardown_skips_unowned_frames() {
    use azos_mm::addr::PhysAddr;
    use azos_mm::frame::{F_CACHED, F_FREE, F_RESERVED};
    use azos_mm::pmm;
    let _g = serial();
    let pt = fresh_user_pt();
    let rw = PagePerms { accessed: true, dirty: true, ..PagePerms::USER_RW };
    let reserved = pmm::first_free_run(PAGE_SIZE).expect("arena exhausted");
    pmm::reserve_range(reserved, PAGE_SIZE);
    assert_eq!(pmm::frame_state(reserved), Some(F_RESERVED));
    assert_eq!(pmm::frame_state(UART), None, "the device page must lie outside the managed range");
    let control = a_page();
    azos_mm::vmm::map(pt, 0x2_0000, reserved, rw).unwrap();
    azos_mm::vmm::map_phys(pt, 0x2_1000, UART, 1, true, azos_arch_api::MemType::Device).unwrap();
    azos_mm::vmm::map(pt, 0x2_2000, control, rw).unwrap();
    let bad = pmm::bad_frees();

    assert!(azos_mm::vmm::destroy_user_pagetable(pt).is_empty());
    assert_eq!(pmm::bad_frees(), bad, "the teardown offered pmm a frame no free takes");
    assert_eq!(pmm::frame_state(reserved), Some(F_RESERVED), "the reserved frame left its reservation");
    assert!(
        pmm::frame_state(control).is_some_and(|f| f & (F_FREE | F_CACHED) != 0),
        "the task's own page was not freed: {:?}", pmm::frame_state(control),
    );
    pmm::release_reserved(PhysAddr::new(reserved), 1);
    assert_eq!(pmm::bad_frees(), bad);
    assert_eq!(pmm::frame_state(reserved), Some(F_FREE));
}

static ENDED: std::sync::Mutex<Vec<u32>> = std::sync::Mutex::new(Vec::new());

/// One page of a space whose frame no free takes: what `end` does to the space ends these Domains, and whether the machine halts.
fn refused_free(end: impl FnOnce(usize)) -> (Vec<u32>, bool) {
    use azos_mm::pmm;
    let pt = fresh_user_pt();
    let rw = PagePerms { accessed: true, dirty: true, ..PagePerms::USER_RW };
    let page = a_page();
    azos_mm::vmm::map(pt, 0x2_0000, page, rw).unwrap();
    pmm::shim_spoil(page);
    pmm::set_end_program_hook(|key| ENDED.lock().unwrap().push(key));
    ENDED.lock().unwrap().clear();
    let bad = pmm::bad_frees().0;
    let halted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| end(pt))).is_err();
    assert_eq!(pmm::bad_frees(), (bad + 1, page), "the free was not refused");
    (core::mem::take(&mut *ENDED.lock().unwrap()), halted)
}

/// **A refused free in a space that is not the running one ends the Domain it was the space of, or halts.** The old space of an exec
/// and one that exits name their Domain; the undo of an image that never ran is the kernel's. Nothing goes unanswered.
/// Mutants `teardown-names-nobody`, `munmap-names-nobody`, `abort-names-nobody`, with `PMM_BAD_FREE_HALT` on.
#[test]
fn refused_teardown_names_its_owner() {
    use azos_mm::{pmm::Books, vmm};
    let _g = serial();
    let halts = azos_limits::PMM_BAD_FREE_HALT;
    let ends = halts || azos_limits::PMM_BAD_FREE_END_DOMAIN;
    let told = |key: u32| (if ends { vec![key] } else { vec![] }, false);
    let gone = |pt| { let _ = vmm::destroy_user_pagetable_of(pt, Books::Domain(7)); };
    assert_eq!(refused_free(gone), told(7), "an exec or an exit");
    let undone = |pt| { let _ = vmm::destroy_user_pagetable(pt); };
    assert_eq!(refused_free(undone), (vec![], halts), "an undo");
    let unmapped = |pt| { vmm::unmap_user_range_and_free_tracking(pt, 0x2_0000, 0x2_0000 + PAGE_SIZE, &mut [], Books::Domain(9)); };
    assert_eq!(refused_free(unmapped), told(9), "a munmap");
    let aborted = |pt| vmm::freeze_user_range(pt, 0x2_0000, 0x2_0000 + PAGE_SIZE).expect("frozen").abort(Books::Domain(5));
    assert_eq!(refused_free(aborted), told(5), "a module that is refused");
}

/// The pages of a refused module are the caller's, so no refusal frees them in the kernel's books.
/// Mutant `module-refusal-kernels`.
#[test]
fn module_refusals_name_the_caller() {
    const OPS: &str = include_str!("../../../../crates/core/syscall/src/module_ops.rs");
    assert_eq!(OPS.matches("own_books()").count(), 4);
    assert!(!OPS.contains("unmap_user_range_and_free("));
}

/// `translate` reports None both before and after, which is why removing the `unmap` gate fired no canary.
#[test]
fn munmap_cannot_write_over_an_empty_slot_of_a_shared_kernel_table() {
    let _g = serial();
    let (kpt, _upt) = a_task_sharing_the_kernels_mmio_tables();

    let target = CLINT + 0x1_0000;
    assert_eq!(azos_mm::vmm::translate(kpt, target), None, "precondition: slot is free");

    use azos_arch::mmu::{vpn0, vpn1, vpn2};
    let l2 = unsafe { core::ptr::read_volatile((kpt + vpn2(target) * 8) as *const u64) };
    let l1_base = ((l2 >> 10) & ((1u64 << 44) - 1)) as usize * PAGE_SIZE;
    let l1 = unsafe { core::ptr::read_volatile((l1_base + vpn1(target) * 8) as *const u64) };
    let l0_base = ((l1 >> 10) & ((1u64 << 44) - 1)) as usize * PAGE_SIZE;
    let slot = (l0_base + vpn0(target) * 8) as *mut u64;

    // Not a valid PTE, and not zero, so an overwrite is visible.
    const SENTINEL: u64 = 0xDEAD_0000_0000_0000;
    let saved = unsafe { core::ptr::read_volatile(slot) };
    assert_eq!(saved, 0, "precondition: the slot really is empty");
    unsafe { core::ptr::write_volatile(slot, SENTINEL) };

    azos_sched::shim_set_brk(target as u64);
    let _ = sys_munmap(target as u64, PAGE_SIZE as u64);

    let after = unsafe { core::ptr::read_volatile(slot) };
    unsafe { core::ptr::write_volatile(slot, saved) };   // leave the table as found

    assert_eq!(
        after, SENTINEL,
        "a ring-3 munmap wrote into the kernel's own L0 table. The slot was empty, so no \
         address-based guard sees it: the write is the finding, not the value.",
    );
}

/// VPN[2]=0 merged in, the arrangement `exec` and `fork` produce. MMIO sizes match the qemu arm.
fn a_task_sharing_the_kernels_mmio_tables() -> (usize, usize) {
    azos_mm::vmm::init(azos_mm::shim_arena_base(), PAGE_SIZE, 0..0).unwrap();
    let kpt = azos_mm::vmm::kernel_pagetable();
    azos_mm::vmm::map_mmio_region(CLINT, 0x1_0000).unwrap();
    azos_mm::vmm::map_mmio_region(PLIC, 0x40_0000).unwrap();
    azos_mm::vmm::map_mmio_region(UART, 0x1000).unwrap();

    let upt = azos_mm::pmm::alloc_page().unwrap().as_usize();
    let text = a_page();
    azos_mm::vmm::map(upt, 0x1_0000, text, PagePerms::USER_RX).unwrap();
    azos_mm::vmm::copy_kernel_entries_to_user(upt);
    azos_sched::set_current_user_pt(upt);
    azos_sched::set_current_task_tid(1);
    (kpt, upt)
}

/// 2 MiB, the Sv39 level-1 leaf.
const MEGA: usize = 2 * 1024 * 1024;
const ARENA: usize = 0x6000_0000;

fn huge_flags() -> PagePerms {
    PagePerms { accessed: true, dirty: true, ..PagePerms::USER_RW }
}

fn locked_region(bytes: usize) -> usize {
    let pa = azos_mm::pmm::alloc_contiguous_aligned(bytes / PAGE_SIZE, MEGA).expect("a 2 MiB-aligned run in the arena").as_usize();
    for off in (0..bytes).step_by(PAGE_SIZE) {
        assert!(azos_mm::pmm::set_frame_modifier(pa + off, azos_mm::frame::F_PINNED, true));
    }
    pa
}

fn release_locked_region(pa: usize, bytes: usize) {
    for off in (0..bytes).step_by(PAGE_SIZE) {
        assert!(azos_mm::pmm::set_frame_modifier(pa + off, azos_mm::frame::F_PINNED, false));
        azos_mm::pmm::free_page(azos_mm::addr::PhysAddr::new(pa + off));
    }
}

/// `phys-grant-ends-by-owner-canary`: `munmap` takes the record.
/// `mm-rmap-missing-canary`: the record's end leaves its leaves.
#[test]
fn huge_region_is_two_level1_leaves_that_munmap_cannot_take() {
    let _g = serial();
    let pt = fresh_user_pt();
    let space = azos_sched::shim_space(pt);
    let pa = locked_region(2 * MEGA);
    azos_mm::pager::reserve_phys(space, ARENA, ARENA + 2 * MEGA, true, pa, azos_arch_api::MemType::WB, false).expect("recorded");
    azos_mm::vmm::map_user_mega_range(pt, ARENA, pa, 2 * MEGA, huge_flags()).expect("mapped");
    assert_eq!(azos_mm::vmm::leaf_level(pt, ARENA), Some(1));
    assert_eq!(azos_mm::vmm::leaf_level(pt, ARENA + MEGA + 5 * PAGE_SIZE), Some(1));
    assert_eq!(azos_mm::vmm::translate_user(pt, ARENA + MEGA + 123, true), Some(pa + MEGA + 123));
    assert!(azos_mm::pager::has_phys(space, ARENA + PAGE_SIZE, ARENA + 2 * PAGE_SIZE));
    assert!(!azos_mm::pager::has_phys(space, ARENA + 2 * MEGA, ARENA + 3 * MEGA), "the slot past the region holds no record");
    assert_eq!(sys_munmap(ARENA as u64, (2 * MEGA) as u64), azos_abi::error::Status::Invalid.to_syscall_ret(), "munmap took the region");
    assert_eq!(azos_mm::vmm::leaf_level(pt, ARENA), Some(1), "still mapped");
    let free = azos_mm::pmm::free_pages();
    azos_mm::pager::release_range(space, ARENA, ARENA + 2 * MEGA).expect("the owner's end");
    assert_eq!(azos_mm::pmm::free_pages(), free, "no frame of the region is the task's to free");
    assert_eq!(azos_mm::vmm::leaf_level(pt, ARENA), None, "the record's end left its leaves");
    release_locked_region(pa, 2 * MEGA);
}

#[test]
fn map_user_mega_range_refuses_and_writes_nothing() {
    let _g = serial();
    let pt = fresh_user_pt();
    let pa = azos_mm::pmm::alloc_contiguous_aligned(2 * MEGA / PAGE_SIZE, MEGA)
        .expect("a 2 MiB-aligned 4 MiB run in the arena").as_usize();
    let rx = PagePerms { accessed: true, ..PagePerms::USER_RX };
    assert!(azos_mm::vmm::map_user_mega_range(pt, ARENA, pa, MEGA, rx).is_err(), "never executable");
    assert!(azos_mm::vmm::map_user_mega_range(pt, ARENA + PAGE_SIZE, pa, MEGA, huge_flags()).is_err());
    assert!(azos_mm::vmm::map_user_mega_range(pt, ARENA, pa + PAGE_SIZE, MEGA, huge_flags()).is_err());
    azos_mm::vmm::map(pt, ARENA + MEGA + PAGE_SIZE, a_page(), huge_flags()).expect("a page in the second slot");
    assert!(azos_mm::vmm::map_user_mega_range(pt, ARENA, pa, 2 * MEGA, huge_flags()).is_err());
    assert_eq!(azos_mm::vmm::leaf_level(pt, ARENA), None, "the first slot was not written");
}

/// No canary discriminates: pinned frames make `free_page` refuse a level-1 sweep, so the count would not move.
#[test]
fn teardown_frees_the_tables_not_the_region() {
    let _g = serial();
    let pt = fresh_user_pt();
    let space = azos_sched::shim_space(pt);
    let pa = locked_region(2 * MEGA);
    azos_mm::pager::reserve_phys(space, ARENA, ARENA + 2 * MEGA, true, pa, azos_arch_api::MemType::WB, false).expect("recorded");
    let before = azos_mm::pmm::free_pages();
    azos_mm::vmm::map_user_mega_range(pt, ARENA, pa, 2 * MEGA, huge_flags()).expect("mapped");
    let tables = before - azos_mm::pmm::free_pages();
    assert_eq!(tables, 1, "one level-1 table under the root");
    azos_sched::set_current_user_pt(0);
    azos_sched::shim_end_space(pt);
    assert_eq!(azos_mm::pmm::free_pages(), before + 1,
        "the level-1 table and the root come back, the 1024 region frames do not");
    release_locked_region(pa, 2 * MEGA);
}

/// `mprotect-shared-canary`: the child's writable translation is the parent's frame.
#[test]
fn mprotect_shared_lands_on_a_private_copy() {
    let _g = serial();
    let pt = fresh_user_pt();
    const RO_VA: usize = 0x2_4000;
    const RW_VA: usize = 0x2_5000;
    let ro = PagePerms { read: true, write: false, exec: false, accessed: true, dirty: false, ..PagePerms::USER_RW };
    let rw = PagePerms { accessed: true, dirty: true, ..PagePerms::USER_RW };
    let ro_frame = a_page();
    let rw_frame = a_page();
    unsafe { *(azos_mm::addr::phys_to_virt(ro_frame) as *mut u8) = 0x5a; }
    unsafe { *(azos_mm::addr::phys_to_virt(rw_frame) as *mut u8) = 0x3c; }
    azos_mm::vmm::map(pt, RO_VA, ro_frame, ro).unwrap();
    azos_mm::vmm::map(pt, RW_VA, rw_frame, rw).unwrap();
    let child = azos_mm::vmm::fork_cow(pt).expect("fork");
    assert_eq!(azos_mm::vmm::page_getref(ro_frame), 2);

    azos_mm::vmm::protect_user_range(child, RO_VA, RO_VA + PAGE_SIZE, true);
    azos_mm::vmm::set_user_range_write(child, RW_VA, RW_VA + PAGE_SIZE, false);
    azos_mm::vmm::set_user_range_write(child, RW_VA, RW_VA + PAGE_SIZE, true);
    for (va, frame, old) in [(RO_VA, ro_frame, 0x5au8), (RW_VA, rw_frame, 0x3c)] {
        let mine = azos_mm::vmm::translate_user(child, va, true).expect("writable in the child");
        assert_ne!(mine, frame, "{va:#x}: the child's writable page is the parent's frame");
        unsafe { *(azos_mm::addr::phys_to_virt(mine) as *mut u8) = 0xa5; }
        assert_eq!(unsafe { *(azos_mm::addr::phys_to_virt(frame) as *const u8) }, old, "{va:#x}: parent's byte");
        assert_eq!(unsafe { *(azos_mm::addr::phys_to_virt(mine) as *const u8) }, 0xa5, "{va:#x}: child's byte");
    }
    azos_mm::vmm::destroy_user_pagetable(child);
    azos_mm::vmm::protect_user_range(pt, RO_VA, RO_VA + PAGE_SIZE, true);
    assert_eq!(azos_mm::vmm::translate_user(pt, RO_VA, true), Some(ro_frame), "sole: written in place");
}

/// `vdso-write-canary`: the leaf is writable in place.
#[test]
fn mprotect_never_makes_the_vdso_writable() {
    let _g = serial();
    if azos_mm::vdso::vdso_phys() == 0 {
        azos_mm::vdso::vdso_init();
    }
    let vdso = azos_mm::vdso::vdso_phys();
    assert_ne!(vdso, 0, "precondition: a vDSO page");
    let pt = fresh_user_pt();
    const VA: usize = 0x2_6000;
    let ro = PagePerms { accessed: true, ..PagePerms::USER_RO };
    azos_mm::vmm::map(pt, VA, vdso, ro).unwrap();
    assert_eq!(azos_mm::vmm::protect_user_range(pt, VA, VA + PAGE_SIZE, true), 0,
        "mprotect(RW) changed the vDSO leaf");
    assert_eq!(azos_mm::vmm::set_user_range_write(pt, VA, VA + PAGE_SIZE, true), 0,
        "the protect give-back changed the vDSO leaf");
    assert_eq!(azos_mm::vmm::translate_user(pt, VA, true), None, "the vDSO is writable");
    assert_eq!(azos_mm::vmm::translate_user(pt, VA, false), Some(vdso), "and still readable");
    assert!(azos_mm::vmm::user_leaf_is_kernel_shared(pt, VA), "sys_mprotect must see the vDSO leaf");
    const OWN: usize = 0x2_7000;
    let own = a_page();
    azos_mm::vmm::map(pt, OWN, own, ro).unwrap();
    assert!(!azos_mm::vmm::user_leaf_is_kernel_shared(pt, OWN));
    assert_eq!(azos_mm::vmm::protect_user_range(pt, OWN, OWN + PAGE_SIZE, true), 1);
    assert_eq!(azos_mm::vmm::translate_user(pt, OWN, true), Some(own));
}

/// The counter goes by both signs a program may look at, the flag and the multiplier, in one generation.
/// Mutants `vdso-drop-keeps-scale` and `vdso-drop-keeps-flag`.
#[test]
fn dropped_counter_sends_readers_in() {
    use azos_abi::{time::{counter_ticks, COUNTER_MULT_ONE}, vdso::{VDSO_FLAG_RDTIME_NATIVE, VDSO_FLAG_SYSCALL_VDSO_ONLY}};
    use azos_mm::vdso::{vdso_drop_counter, vdso_init, vdso_phys, vdso_set_counter_scale, vdso_set_flags, VdsoData};
    let _g = serial();
    vdso_init();
    // SAFETY: the page `vdso_init` just made, kept by the arena until its reset.
    let page = unsafe { &*(azos_mm::addr::phys_to_virt(vdso_phys()) as *const VdsoData) };
    let flags = || page.flags.load(core::sync::atomic::Ordering::Relaxed);
    vdso_set_flags(VDSO_FLAG_RDTIME_NATIVE | VDSO_FLAG_SYSCALL_VDSO_ONLY);
    vdso_set_counter_scale(100, 7, COUNTER_MULT_ONE);
    assert_eq!(counter_ticks(&page.clock, &page.counter, || 150), Some(57), "the control: the page converts");

    vdso_drop_counter();
    assert_eq!(counter_ticks(&page.clock, &page.counter, || 150), None, "the multiplier");
    assert_eq!(flags(), VDSO_FLAG_SYSCALL_VDSO_ONLY, "the flag, and no other");
}

#[test]
fn mprotect_vdso_owner_first() {
    let _g = serial();
    let pt = fresh_user_pt();
    let va = azos_abi::vdso::VDSO_USER_BASE;
    let end = va + PAGE_SIZE;
    azos_mm::vdso::vdso_init();
    let pa = azos_mm::vdso::vdso_phys();
    let wb = azos_arch_api::MemType::WB;
    azos_mm::pager::reserve_phys(azos_sched::shim_space(pt), va, end, false, pa, wb, true).unwrap();
    azos_mm::vmm::map_phys(pt, va, pa, 1, false, wb).unwrap();
    azos_sched::shim_set_page_limit(1);
    assert!(azos_sched::mm_charge(1));
    let before = azos_mm::shim_pages_in_use();
    for start in [va, va - PAGE_SIZE] {
        assert_eq!(sys_mprotect(start as u64, (end - start) as u64, 3), azos_abi::error::Status::Denied.to_syscall_ret());
    }
    assert_eq!(azos_mm::shim_pages_in_use(), before);
    assert_eq!(azos_sched::shim_user_pages(), 1);
    assert_eq!(azos_mm::vmm::translate_user(pt, va, false), Some(pa));
    assert_eq!(azos_mm::vmm::translate_user(pt, va, true), None);
    assert_eq!(sys_mprotect(end as u64, PAGE_SIZE as u64, 3), azos_abi::error::Status::NoMemory.to_syscall_ret());
}

/// A moved vDSO's data page keeps its owner's permission at the space's own base.
///
/// **Mutation.** `sys_mprotect` reads the fixed base: the moved page answers `Invalid`, not `Denied`.
#[test]
fn mprotect_guards_moved_vdso() {
    let _g = serial();
    let pt = fresh_user_pt();
    let va = azos_abi::vdso::window_slot_base(7);
    let end = va + PAGE_SIZE;
    azos_mm::vdso::vdso_init();
    let pa = azos_mm::vdso::vdso_phys();
    let wb = azos_arch_api::MemType::WB;
    let space = azos_sched::shim_space(pt);
    space.set_vdso_base(va);
    azos_mm::pager::reserve_phys(space, va, end, false, pa, wb, true).unwrap();
    azos_mm::vmm::map_phys(pt, va, pa, 1, false, wb).unwrap();
    assert_eq!(azos_sched::current_vdso_base(), va);
    assert_eq!(sys_mprotect(va as u64, PAGE_SIZE as u64, 3), azos_abi::error::Status::Denied.to_syscall_ret());
    assert_eq!(azos_mm::vmm::translate_user(pt, va, true), None);
}

/// `SYSCALL_VDSO_ONLY` pins the code page of the vDSO the process has, where it is, and no other slot of the window.
///
/// **Mutant** `munmap-pins-the-fixed-vdso`: `sys_munmap` asks about the fixed base, so the moved page goes.
#[test]
fn moved_vdso_code_page_stays() {
    use azos_abi::vdso::{window_slot_base, VDSO_CODE_OFFSET, VDSO_USER_BASE};
    let _g = serial();
    let pt = fresh_user_pt();
    let space = azos_sched::shim_space(pt);
    space.set_vdso_base(window_slot_base(7));
    let unmap = |base: usize| sys_munmap((base + VDSO_CODE_OFFSET) as u64, PAGE_SIZE as u64);
    let pinned = if azos_limits::SYSCALL_VDSO_ONLY { azos_abi::error::Status::Denied.to_syscall_ret() } else { 0 };
    assert_eq!(unmap(window_slot_base(7)), pinned, "the code page of this process");
    assert_eq!(unmap(window_slot_base(8)), 0, "another slot");
    assert_eq!(unmap(VDSO_USER_BASE), 0, "the fixed slot, which this process does not use");
}

fn leaf_word(pt: usize, va: usize) -> Option<u64> {
    let mut table = pt;
    for level in (0..3).rev() {
        let idx = (va >> (12 + 9 * level)) & 511;
        // SAFETY: `table` is a page-table frame of the host arena, 512 words.
        let w = unsafe { core::ptr::read_volatile((azos_mm::addr::phys_to_virt(table) as *const u64).add(idx)) };
        if w & 1 == 0 {
            return None;
        }
        if w & 0b1110 != 0 {
            return Some(w);
        }
        table = ((w >> 10) << 12) as usize;
    }
    None
}

/// Svpbmt on, the leaf carries PBMT `IO`. It was `KERNEL_RW`, write-back. `PagePerms::MMIO` is aarch64 Device-nGnRE and x86 PAT UC.
#[test]
fn device_windows_replay_device_mapping() {
    use azos_arch_api::{MemType, Mmu};
    let _g = serial();
    azos_arch::mmu::svpbmt_select(true, true);
    azos_mm::vmm::init(azos_mm::shim_arena_base(), PAGE_SIZE, 0..0).unwrap();
    let kpt = azos_mm::vmm::kernel_pagetable();
    azos_mm::vmm::map_mmio_region(UART, PAGE_SIZE).unwrap();
    let mem = |w: Option<u64>| w.map(|w| azos_arch::ARCH.pte_perms(w).mem);
    let kernel = mem(leaf_word(kpt, UART));
    let upt = azos_mm::pmm::alloc_page().unwrap().as_usize();
    assert!(azos_mm::vmm::map_recorded_mmio_into(upt) > 0, "the window is replayed");
    let replayed = mem(leaf_word(upt, UART));
    azos_arch::mmu::svpbmt_select(false, false);
    assert_eq!(kernel, Some(MemType::Device), "the kernel's leaf of the UART window");
    assert_eq!(replayed, Some(MemType::Device), "the task table's replayed leaf");
}

/// Canary `mmio-any-leaf-canary`: `vmm::window_page_fits` answers `true`, and the middle page keeps the RAM frame.
#[test]
fn a_device_window_over_another_frame_is_refused_whole() {
    use azos_common::error::KernelError;
    let _g = serial();
    azos_mm::vmm::init(azos_mm::shim_arena_base(), PAGE_SIZE, 0..0).unwrap();
    let kpt = azos_mm::vmm::kernel_pagetable();
    let ram = a_page();
    azos_mm::vmm::map(kpt, UART + PAGE_SIZE, ram, PagePerms::KERNEL_RW).unwrap();
    assert_eq!(azos_mm::vmm::map_mmio_region(UART, 3 * PAGE_SIZE), Err(KernelError::AlreadyMapped));
    for va in [UART, UART + 2 * PAGE_SIZE] {
        assert_eq!(azos_mm::vmm::translate(kpt, va), None, "a refused window maps nothing");
    }
    assert_eq!(azos_mm::vmm::translate(kpt, UART + PAGE_SIZE), Some(ram));
    let upt = azos_mm::pmm::alloc_page().unwrap().as_usize();
    assert_eq!(azos_mm::vmm::map_recorded_mmio_into(upt), 0, "a refused window leaves no record");
    azos_mm::vmm::map_mmio_region(UART, PAGE_SIZE).unwrap();
    azos_mm::vmm::map_mmio_region(UART, 2 * PAGE_SIZE).unwrap_err();
    azos_mm::vmm::map_mmio_region(CLINT, PAGE_SIZE).unwrap();
    azos_mm::vmm::map_mmio_region(CLINT, 2 * PAGE_SIZE).expect("the first page is this window already");
}

/// Canary as above. The frame is right and the type is not: RAM's own identity leaf.
#[test]
fn a_device_window_over_a_cacheable_leaf_is_refused() {
    use azos_common::error::KernelError;
    let _g = serial();
    azos_arch::mmu::svpbmt_select(true, true);
    azos_mm::vmm::init(azos_mm::shim_arena_base(), PAGE_SIZE, 0..0).unwrap();
    azos_mm::vmm::map(azos_mm::vmm::kernel_pagetable(), UART, UART, PagePerms::KERNEL_RW).unwrap();
    let r = azos_mm::vmm::map_mmio_region(UART, PAGE_SIZE);
    azos_arch::mmu::svpbmt_select(false, false);
    assert_eq!(r, Err(KernelError::AlreadyMapped));
}

/// The page tables mask the root index: past the reach a window would wrap onto a low address.
#[test]
fn a_device_window_past_the_reach_is_refused() {
    use azos_common::error::KernelError;
    const REACH: usize = <azos_arch::ArchImpl as azos_arch::ArchPlatform>::DEVICE_REACH;
    let _g = serial();
    azos_mm::vmm::init(azos_mm::shim_arena_base(), PAGE_SIZE, 0..0).unwrap();
    let kpt = azos_mm::vmm::kernel_pagetable();
    azos_mm::vmm::map_mmio_region(REACH - PAGE_SIZE, PAGE_SIZE).unwrap();
    for (base, len) in [(REACH - PAGE_SIZE, 2 * PAGE_SIZE), (REACH, PAGE_SIZE), (2 * REACH + UART, PAGE_SIZE), (usize::MAX - 10, PAGE_SIZE)] {
        assert_eq!(azos_mm::vmm::map_mmio_region(base, len), Err(KernelError::InvalidArg), "{base:#x}");
    }
    assert_eq!(azos_mm::vmm::translate(kpt, UART), None, "no wrapped leaf");
}

/// The level-0 slot of `va`, as an address of the host arena.
fn l0_slot_addr(pt: usize, va: usize) -> usize {
    let mut table = pt;
    for level in (1..3).rev() {
        let idx = (va >> (12 + 9 * level)) & 511;
        // SAFETY: `table` is a page-table frame of the host arena, 512 words.
        let w = unsafe { core::ptr::read_volatile((azos_mm::addr::phys_to_virt(table) as *const u64).add(idx)) };
        table = ((w >> 10) << 12) as usize;
    }
    azos_mm::addr::phys_to_virt(table) + ((va >> 12) & 511) * 8
}

mod rewrite_race {
    use super::*;
    use azos_arch_api::Mmu;
    use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

    static SLOT: AtomicUsize = AtomicUsize::new(0);
    static FRAME: AtomicUsize = AtomicUsize::new(0);
    static LEFT: AtomicUsize = AtomicUsize::new(0);
    static NEXT_WORD: AtomicU64 = AtomicU64::new(0);

    fn slot() -> &'static AtomicU64 {
        // SAFETY: a word of a live table page of the host arena, which the shim identity-maps.
        unsafe { &*(SLOT.load(Ordering::SeqCst) as *const AtomicU64) }
    }

    /// Between the rewrite's load of the leaf and its store, `NEXT_WORD` replaces the leaf `LEFT` times.
    fn another_writer_changes_the_leaf(pa: usize, level: usize) {
        if level == 0 && pa == FRAME.load(Ordering::SeqCst) {
            let left = LEFT.load(Ordering::SeqCst);
            if left != 0 {
                LEFT.store(left - 1, Ordering::SeqCst);
                slot().store(NEXT_WORD.load(Ordering::SeqCst), Ordering::SeqCst);
            }
        }
    }

    fn arm(pt: usize, va: usize, frame: usize, replacement: u64) {
        SLOT.store(l0_slot_addr(pt, va), Ordering::SeqCst);
        FRAME.store(frame, Ordering::SeqCst);
        NEXT_WORD.store(replacement, Ordering::SeqCst);
        LEFT.store(1, Ordering::SeqCst);
        *azos_arch::MAKE_LEAF_HOOK.lock().unwrap() = Some(another_writer_changes_the_leaf);
    }

    fn disarm() {
        *azos_arch::MAKE_LEAF_HOOK.lock().unwrap() = None;
        assert_eq!(LEFT.load(Ordering::SeqCst), 0, "the hook ran: the race was staged");
    }

    /// **A downgrade keeps the dirty bit the MMU sets between the rewrite's load and its store.** The leaf is read clean; the MMU marks it dirty; the rewrite goes again on the word it finds.
    ///
    /// **Canary.** The leaf is stored with a plain write of the word computed from the first load: the bit is lost and a modified page looks clean to reclaim.
    #[test]
    fn downgrade_keeps_mmu_dirty_bit() {
        let _g = serial();
        let pt = fresh_user_pt();
        const VA: usize = 0x2_0000;
        let page = a_page();
        let clean = PagePerms { accessed: true, dirty: false, ..PagePerms::USER_RW };
        azos_mm::vmm::map(pt, VA, page, clean).unwrap();
        let before = leaf_word(pt, VA).unwrap();
        arm(pt, VA, page, before | azos_arch::mmu::PteFlags::DIRTY.bits());
        assert_eq!(azos_mm::vmm::protect_user_range(pt, VA, VA + PAGE_SIZE, false), 1);
        disarm();
        let after = azos_arch::ARCH.pte_perms(leaf_word(pt, VA).unwrap());
        assert!(!after.write, "the leaf lost write");
        assert!(after.dirty, "the MMU's dirty bit survived the rewrite");
        let _ = azos_mm::vmm::unmap_user_and_free(pt, VA);
    }

    #[test]
    fn write_respects_fork_mark() {
        let _g = serial();
        let pt = fresh_user_pt();
        const VA: usize = 0x2_0000;
        let frame = a_page();
        azos_mm::vmm::map(pt, VA, frame, PagePerms { write: false, ..PagePerms::USER_RW }).unwrap();
        let shared = azos_arch::ARCH.pte_share_cow(leaf_word(pt, VA).unwrap());
        arm(pt, VA, frame, shared);
        let changed = azos_mm::vmm::protect_user_range(pt, VA, VA + PAGE_SIZE, true);
        disarm();
        assert_eq!(changed, 0);
        assert_eq!(leaf_word(pt, VA), Some(shared));
        azos_mm::vmm::unmap_user_and_free(pt, VA);
    }

    #[test]
    fn write_stays_with_frame() {
        let _g = serial();
        let pt = fresh_user_pt();
        const VA: usize = 0x2_0000;
        let ro = PagePerms { write: false, ..PagePerms::USER_RW };
        let frame = a_page();
        azos_mm::vmm::map(pt, VA, frame, ro).unwrap();
        let other = azos_arch::ARCH.pte_make_leaf(a_page(), ro, 0).unwrap();
        arm(pt, VA, frame, other);
        let changed = azos_mm::vmm::protect_user_range(pt, VA, VA + PAGE_SIZE, true);
        disarm();
        assert_eq!(changed, 0);
        assert_eq!(leaf_word(pt, VA), Some(other));
        azos_mm::vmm::unmap_user_and_free(pt, VA);
        azos_mm::pmm::free_page(azos_mm::addr::PhysAddr::new(frame));
    }

    #[test]
    fn downgrade_counts_covered_pages() {
        let _g = serial();
        let pt = fresh_user_pt();
        const VA: usize = 0x2_0000;
        let ro = PagePerms { write: false, ..PagePerms::USER_RW };
        azos_mm::vmm::map(pt, VA, a_page(), ro).unwrap();
        azos_mm::vmm::map(pt, VA + PAGE_SIZE, a_page(), PagePerms::USER_RW).unwrap();
        let protect = azos_mm::vmm::protect_memobj_mapping;
        assert_eq!(protect(pt, VA, 3, false, false), 2);
        assert_eq!(protect(pt, VA, 3, false, true), 3);
        assert!(azos_mm::vmm::translate_user(pt, VA + PAGE_SIZE, true).is_none());
        azos_mm::vmm::unmap_user_and_free(pt, VA);
        azos_mm::vmm::unmap_user_and_free(pt, VA + PAGE_SIZE);
    }

    /// **A downgrade judges the leaf again when a COW break replaced its frame between the load and the store.** The break's private writable copy takes the new write state; the rewrite never puts the old, shared frame back.
    ///
    /// **Canary.** The leaf is stored with a plain write of the word computed from the first load: the child maps the frame the break released and the copy leaks.
    #[test]
    fn downgrade_follows_a_cow_break() {
        let _g = serial();
        let pt = fresh_user_pt();
        const VA: usize = 0x2_0000;
        let shared = a_page();
        let copy = a_page();
        let rw = PagePerms { accessed: true, dirty: true, ..PagePerms::USER_RW };
        azos_mm::vmm::map(pt, VA, shared, rw).unwrap();
        let child = azos_mm::vmm::fork_cow(pt).expect("fork");
        assert_eq!(azos_mm::vmm::page_getref(shared), 2);
        let copy_word = azos_arch::ARCH.pte_make_leaf(copy, rw, 0).unwrap();
        arm(child, VA, shared, copy_word);
        assert_eq!(azos_mm::vmm::protect_user_range(child, VA, VA + PAGE_SIZE, false), 1);
        disarm();
        assert_eq!(azos_mm::vmm::translate_user(child, VA, false), Some(copy), "the break's frame stays mapped");
        assert_eq!(azos_mm::vmm::translate_user(child, VA, true), None, "and lost write");
        assert!(!azos_mm::vmm::page_decref(shared), "the break's own release: the parent still holds the frame");
        azos_mm::vmm::destroy_user_pagetable(child);
        let _ = azos_mm::vmm::unmap_user_and_free(pt, VA);
    }
}

/// A device window over a live task's stack is refused and leaves no record, with no page of the stack in yet, and so while a fork's child
/// has that stack. Once both are gone the same window maps, and a stack is not drawn there.
///
/// **Mutations.** `map_mmio_region` does not ask for live stacks: the first window maps. The child inherits no stack: the window maps once
/// the parent is gone. `device_window_in` compares bytes, not 2 MiB blocks: the page beside the window passes.
#[test]
fn window_spares_live_stacks() {
    let _g = serial();
    azos_mm::vmm::init(azos_mm::shim_arena_base(), PAGE_SIZE, 0..0).unwrap();
    let (block, end) = (USER_VA_TOP - 8 * MEGA, USER_VA_TOP - 7 * MEGA);
    let root = azos_mm::vmm::create_pagetable().unwrap();
    azos_mm::vmm::note_stack(root, end - PAGE_SIZE, end);

    let map = || azos_mm::vmm::map_mmio_region(block, PAGE_SIZE);
    assert_eq!(map(), Err(azos_common::error::KernelError::PermissionDenied), "the window lies over a live stack");
    assert!(!azos_mm::vmm::device_window_in(block, end), "a refused window left its record");
    assert_eq!(azos_mm::vmm::map_mmio_region(block - MEGA, PAGE_SIZE), Ok(()), "the block below holds no stack");

    let child = azos_mm::vmm::fork_cow(root).expect("fork");
    let _ = azos_mm::vmm::destroy_user_pagetable(root);
    assert_eq!(map(), Err(azos_common::error::KernelError::PermissionDenied), "the child has its parent's stack");
    let _ = azos_mm::vmm::destroy_user_pagetable(child);
    assert_eq!(map(), Ok(()));
    assert!(azos_mm::vmm::device_window_in(end - PAGE_SIZE, end), "a stack would share the window's table");
    assert!(!azos_mm::vmm::device_window_in(end, end + PAGE_SIZE));
}
