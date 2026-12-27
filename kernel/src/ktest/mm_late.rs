// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Late ktests of the memory model: slab caches, address-space records, fork sharing and memory pinning.
use super::wait;

// The slab trusts this token to keep an interrupt-context allocation masked around the backing heap.
// Canary `kheap-token-canary` (x86_64): the token always says interrupts were on.
azos_ktest::ktest_late! {
    fn kheap_irq_token_follows_the_interrupt_state() {
        use azos_arch::Interrupts;
        use azos_mm::kheap::{irq_off, irq_restore, irq_was_on};
        let enabled = azos_arch::ARCH.interrupts_enabled();
        let outer = irq_off();
        let outer_says = irq_was_on(outer);
        let inner = irq_off();
        let inner_says = irq_was_on(inner);
        irq_restore(inner);
        irq_restore(outer);
        if outer_says != enabled {
            Err("the token does not say whether interrupts were enabled when it was taken")
        } else if inner_says {
            Err("a token taken with interrupts masked says they were enabled")
        } else {
            Ok(())
        }
    }
}

// Kconfig `KHEAP_MTE_*`: with the CPU checking tags every block carries one, and a block still reads back what was written through it. Without, the pointers are the allocator's own.
azos_ktest::ktest_late! {
    fn heap_blocks_carry_a_tag_when_checked() {
        use azos_arch::ArchPlatform;
        use azos_mm::kheap_tags::{is_tagged, tag_of};
        let on = azos_arch::ARCH.mem_tags_on();
        let mut blocks = alloc::vec::Vec::new();
        for i in 0..8u64 {
            blocks.push(alloc::boxed::Box::new([i; 4]));
        }
        for (i, b) in blocks.iter().enumerate() {
            let p = &**b as *const [u64; 4] as usize;
            if on != is_tagged(p) {
                return Err("a block's pointer disagrees with the CPU about carrying a tag");
            }
            if on && !(1..=14).contains(&tag_of(p)) {
                return Err("a heap block got tag 0 or 15");
            }
            if b.iter().any(|w| *w != i as u64) {
                return Err("a tagged block does not read back what it holds");
            }
        }
        Ok(())
    }
}

// The object table past its boot segment: one Domain's 200 objects grow it, and the reference of a released object
// never resolves again. Needs a ceiling of 432 or more (MAX_MEMOBJS of the desktop cells).
// Canary `memobj-table-fixed-canary`: the table stays at its boot segment and an object below 200 is refused.
azos_ktest::ktest_late! {
    fn two_hundred_objects_grow_the_table() {
        use azos_ipc::memobj::{memobj_create_spec, memobj_describe_ref, memobj_release_ref, MemPerms, MemSpec, MAX_MEMOBJS_PER_DOMAIN};
        const N: usize = 200;
        if MAX_MEMOBJS_PER_DOMAIN < N + 16 {
            return azos_ktest::skip!("needs MAX_MEMOBJS of 432 or more");
        }
        let tid = azos_sched::scheduler::current_task_tid();
        let mut refs = [0u32; N];
        let mut made = 0;
        let mut why = None;
        while made < N {
            match memobj_create_spec(tid, 1, &MemSpec::anon(MemPerms::ReadWrite)) {
                Ok(r) => {
                    refs[made] = r;
                    made += 1;
                }
                Err(_) => {
                    why = Some("an object below 200 was refused");
                    break;
                }
            }
        }
        if why.is_none() {
            let old = refs[0];
            refs[0] = 0;
            if memobj_release_ref(tid, old).is_err() {
                why = Some("the first object was not released");
            } else {
                match memobj_create_spec(tid, 1, &MemSpec::anon(MemPerms::ReadWrite)) {
                    Ok(r) => {
                        refs[0] = r;
                        if r == old || memobj_describe_ref(old).is_ok() {
                            why = Some("the released object's reference resolves again");
                        }
                    }
                    Err(_) => why = Some("no object after a release"),
                }
            }
        }
        for &r in refs[..made].iter().filter(|&&r| r != 0) {
            let _ = memobj_release_ref(tid, r);
        }
        why.map_or(Ok(()), Err)
    }
}

// The runtime entries of swap on extents: a row that does not exist is no swap, and an area is given back only through the row it was attached for.
azos_ktest::ktest_late! {
    fn swap_ctl_refuses_what_it_cannot_do() {
        use crate::boot::swap::{swap_off, swap_on, SwapCtl};
        if !matches!(swap_on(b"no-such-row"), Err(SwapCtl::Off | SwapCtl::NoTopology | SwapCtl::NoRow)) {
            return Err("swap_on took a row that does not exist");
        }
        if swap_off(b"no-such-row") != Err(SwapCtl::NotAttached) {
            return Err("swap_off touched an area of another row");
        }
        Ok(())
    }
}

// Canary `kmem-cache-cross-type-canary`: the tag is not compared, so another cache's object is accepted and reissued.

#[repr(C)]
struct CacheT([u64; 6]);
#[repr(C)]
struct CacheU([u64; 6]);
static CACHE_T: azos_mm::cache::Cache<CacheT> = azos_mm::cache::Cache::retained();
static CACHE_U: azos_mm::cache::Cache<CacheU> = azos_mm::cache::Cache::retained();
static CACHE_R: azos_mm::cache::Cache<CacheU> = azos_mm::cache::Cache::new();

azos_ktest::ktest_late! {
    fn kmem_cache_never_reissues_a_freed_object_as_another_type() {
        let a = CACHE_T.alloc();
        if a.is_null() { return Err("no T"); }
        // SAFETY: `a` is T's and unused.
        if !unsafe { CACHE_T.try_free(a) } { return Err("T refused its own object"); }
        let b = CACHE_U.alloc();
        if b.is_null() { return Err("no U"); }
        if b as usize == a as usize { return Err("a freed T was reissued as a U"); }
        let p = CACHE_T.alloc();
        if p.is_null() { return Err("no T"); }
        // SAFETY: `p` is T's; U must refuse it, leaving it unchanged.
        let refused = unsafe { !CACHE_U.try_free(p.cast::<CacheU>()) };
        let q = CACHE_U.alloc();
        if !refused { return Err("U accepted a T"); }
        if q as usize == p as usize { return Err("a T's address was reissued as a U"); }
        // SAFETY: each is its own cache's.
        unsafe {
            CACHE_U.free(q);
            CACHE_U.free(b);
            CACHE_T.free(p);
        }
        Ok(())
    }
}

// The retained cache can reuse the address-space object, and the page allocator can reuse its root frame.
// Canary `as-stale-root`: the end of this test's first space leaves its records in place (set only around that destroy).
azos_ktest::ktest_late! {
    fn aspace_made_again_starts_with_no_records() {
        use azos_mm::{aspace, pager, vmm};
        const BASE: usize = 0x40_0000;
        let pa = vmm::create_pagetable().map_err(|_| "no root for the first space")?;
        let Some(a) = aspace::create(pa) else {
            vmm::destroy_user_pagetable(pa);
            return Err("no object for the first space");
        };
        let held = pager::reserve(a, BASE, BASE + 8 * azos_arch::PAGE_SIZE, true).is_ok() && pager::space_pages(a) == (8, 0);
        if !crate::canary_rt::destroy_stale_root(a).is_empty() {
            return Err("a hart is on a root no task ran on");
        }
        if !held {
            return Err("the first space did not record its region");
        }
        let pb = vmm::create_pagetable().map_err(|_| "no root for the second space")?;
        let Some(b) = aspace::create(pb) else {
            vmm::destroy_user_pagetable(pb);
            return Err("no object for the second space");
        };
        let clean = pager::space_pages(b) == (0, 0);
        let mine = pager::reserve(b, BASE, BASE + 2 * azos_arch::PAGE_SIZE, true).is_ok() && pager::space_pages(b) == (2, 0);
        let stale = a != b && pager::space_pages(a) == (0, 0) && !pager::contains(a, BASE);
        let _ = aspace::destroy(b);
        if !clean {
            return Err("the next space started with the dead one's records");
        }
        if !mine {
            return Err("the next space did not record its region");
        }
        if !stale {
            return Err("a reference kept past its space reached the next one");
        }
        Ok(())
    }
}

// The page is already resident in a level-1 block leaf, so there is no 4 KiB leaf to install.
azos_ktest::ktest_late! {
    fn anon_fault_leaves_a_block_leaf_alone() {
        use azos_mm::{aspace, pager, pmm, vmm};
        let mega = vmm::MEGA_SIZE;
        let base = 2 * mega;
        let page = azos_arch::PAGE_SIZE;
        let pages = mega / page;
        let pt = vmm::create_pagetable().map_err(|_| "no root")?;
        let Some(a) = aspace::create(pt) else {
            vmm::destroy_user_pagetable(pt);
            return Err("no address space");
        };
        let Ok(run) = pmm::alloc_contiguous_aligned(pages, mega) else {
            let _ = aspace::destroy(a);
            return Err("no run");
        };
        let mapped = pager::reserve(a, base, base + mega, true).is_ok()
            && vmm::map_mega(pt, base, run.as_usize(), azos_arch_api::PagePerms::USER_RW).is_ok();
        let before = (vmm::leaf_level(pt, base + page), vmm::translate(pt, base + page));
        // The block maps the page: nothing for the pager to install.
        let resolved = mapped
            && matches!(pager::resolve_fault(a, base + page), Ok(()) | Err(azos_common::error::KernelError::AlreadyMapped));
        let after = (vmm::leaf_level(pt, base + page), vmm::translate(pt, base + page));
        // Back to 4 KiB leaves, then cleared: the run is the test's to free.
        for i in 0..pages {
            vmm::unmap(pt, base + i * page);
        }
        let _ = aspace::destroy(a);
        pmm::free_run(run, pages);
        if !mapped {
            return Err("the block was not mapped");
        }
        if !resolved {
            return Err("the fault on the block's page was not resolved");
        }
        if before.0 != Some(1) || after != before {
            return Err("the fault rewrote the block's level-1 leaf");
        }
        Ok(())
    }
}

// No page-table word carries a reservation on any ISA. A released page is a hole; held pages keep their bytes.
// Canary: `release_range` keeping the record installs a zero page.
// Canary: `reserve` committing the whole range makes `untouched` fail.
azos_ktest::ktest_late! {
    fn anon_released_page_is_a_hole_on_every_isa() {
        use azos_mm::{addr, aspace, pager, vmm};
        const BASE: usize = 0x40_0000;
        let page = azos_arch::PAGE_SIZE;
        let pt = vmm::create_pagetable().map_err(|_| "no root")?;
        let Some(a) = aspace::create(pt) else {
            vmm::destroy_user_pagetable(pt);
            return Err("no address space");
        };
        // `Missing` is no table or an empty word. An invalid word with anything in it is `Other`.
        let empty = |va: usize| vmm::user_page(pt, va) == vmm::UserPage::Missing;
        let made = pager::reserve(a, BASE, BASE + 4 * page, true).is_ok()
            && pager::resolve_fault(a, BASE + page).is_ok()
            && pager::resolve_fault(a, BASE).is_ok();
        // Two touches commit two pages. A range committed whole, or a word written at reserve, fails here.
        let untouched = empty(BASE + 2 * page) && pager::space_pages(a) == (4, 2);
        let kept = vmm::translate(pt, BASE + page);
        if let Some(f) = kept {
            // SAFETY: the page's frame, through the direct map, while it is mapped.
            unsafe { core::ptr::write_bytes(addr::phys_to_virt(f) as *mut u8, 0x6E, page) };
        }
        let released = pager::release_range(a, BASE, BASE + page).is_ok();
        let _ = vmm::unmap_user_range_and_free(pt, BASE, BASE + page);
        let hole = matches!(pager::resolve_fault(a, BASE), Err(azos_common::error::KernelError::NotMapped));
        let cleared = empty(BASE);
        // SAFETY: as above.
        let bytes = kept.is_some_and(|f| unsafe {
            core::slice::from_raw_parts(addr::phys_to_virt(f) as *const u8, page).iter().all(|&b| b == 0x6E)
        }) && vmm::translate(pt, BASE + page) == kept;
        let _ = aspace::destroy(a);
        if !made || kept.is_none() {
            return Err("the first touches were not resolved");
        }
        if !untouched {
            return Err("an untouched page of a mapping was committed or has a word in its leaf");
        }
        if !released || !hole || !cleared {
            return Err("a fault on a released page was resolved");
        }
        if !bytes {
            return Err("the page the mapping still holds lost its bytes");
        }
        Ok(())
    }
}

// `unmap_shared` clears shared leaves before the sweep frees the space's own frames.
// Canary `mm-rmap-missing-canary`: `unmap_shared` returns at once, and the frame is free after the space ends.
azos_ktest::ktest_late! {
    fn shared_mapping_ends_with_its_space_on_every_isa() {
        use azos_arch_api::PagePerms;
        use azos_mm::{aspace, pager, pmm, vmm};
        const BASE: usize = 0x40_0000;
        let page = azos_arch::PAGE_SIZE;
        let frame = pmm::alloc_page().map_err(|_| "no frame")?;
        let pt = match vmm::create_pagetable() {
            Ok(pt) => pt,
            Err(_) => {
                pmm::free_page(frame);
                return Err("no root");
            }
        };
        let Some(a) = aspace::create(pt) else {
            vmm::destroy_user_pagetable(pt);
            pmm::free_page(frame);
            return Err("no address space");
        };
        let made = pager::reserve_obj(a, BASE, BASE + page, 0).is_ok()
            && vmm::map(pt, BASE, frame.as_usize(), PagePerms::USER_RW).is_ok();
        let _ = aspace::destroy(a);
        let kept = !pmm::range_is_free(frame.as_usize(), page);
        // Freed already when it was not kept: the end of the space did it.
        if kept {
            pmm::free_page(frame);
        }
        if !made {
            return Err("the shared mapping was not made");
        }
        if !kept {
            return Err("the end of a space freed the frame of a shared mapping");
        }
        Ok(())
    }
}

// A lent range is a record of its space and ends with it. The sweep must leave the owner's frame alone.
// Canary `mm-rmap-missing-canary`: `unmap_shared` returns at once, and the frame is free after the space ends.
azos_ktest::ktest_late! {
    fn physical_range_ends_with_its_space_on_every_isa() {
        use azos_arch_api::MemType;
        use azos_mm::{aspace, pager, pmm, vmm};
        const BASE: usize = 0x40_0000;
        let page = azos_arch::PAGE_SIZE;
        let frame = pmm::alloc_page().map_err(|_| "no frame")?;
        let pt = match vmm::create_pagetable() {
            Ok(pt) => pt,
            Err(_) => {
                pmm::free_page(frame);
                return Err("no root");
            }
        };
        let Some(a) = aspace::create(pt) else {
            vmm::destroy_user_pagetable(pt);
            pmm::free_page(frame);
            return Err("no address space");
        };
        let pa = frame.as_usize();
        let made = pager::reserve_phys(a, BASE, BASE + page, true, pa, MemType::WB, false).is_ok()
            && vmm::map_phys(pt, BASE, pa, 1, true, MemType::WB).is_ok();
        let mapped = vmm::translate(pt, BASE) == Some(pa);
        let _ = aspace::destroy(a);
        let kept = !pmm::range_is_free(pa, page);
        if kept {
            pmm::free_page(frame);
        }
        if !made || !mapped {
            return Err("the physical range was not made");
        }
        if !kept {
            return Err("the end of a space freed the frame of a physical range");
        }
        Ok(())
    }
}

// The user walk rejects device mappings encoded via x86 PAT, Arm MAIR, or RISC-V Svpbmt when available.
// Canary `phys-memtype-canary`: every range is write-back.
azos_ktest::ktest_late! {
    fn physical_range_memory_type_is_in_its_leaf_on_every_isa() {
        use azos_arch_api::MemType;
        use azos_mm::{aspace, pager, pmm, vmm};
        const DEVICE: usize = 0x40_0000;
        const CACHED: usize = 0x40_1000;
        let page = azos_arch::PAGE_SIZE;
        let frame = pmm::alloc_page().map_err(|_| "no frame")?;
        let pa = frame.as_usize();
        let pt = match vmm::create_pagetable() {
            Ok(pt) => pt,
            Err(_) => {
                pmm::free_page(frame);
                return Err("no root");
            }
        };
        let Some(a) = aspace::create(pt) else {
            vmm::destroy_user_pagetable(pt);
            pmm::free_page(frame);
            return Err("no address space");
        };
        let made = pager::reserve_phys(a, DEVICE, DEVICE + page, true, pa, MemType::Device, false).is_ok()
            && pager::reserve_phys(a, CACHED, CACHED + page, true, pa, MemType::WB, false).is_ok()
            && vmm::map_phys(pt, DEVICE, pa, 1, true, MemType::Device).is_ok()
            && vmm::map_phys(pt, CACHED, pa, 1, true, MemType::WB).is_ok();
        // Svpbmt is optional on riscv64: without it the leaf cannot say.
        #[cfg(target_arch = "riscv64")]
        let encoded = azos_arch::mmu::svpbmt_on();
        #[cfg(not(target_arch = "riscv64"))]
        let encoded = true;
        let device_refused = vmm::translate_user_readable_nofault(pt, DEVICE).is_none();
        let cached_read = vmm::translate_user_readable_nofault(pt, CACHED) == Some(pa);
        let _ = aspace::destroy(a);
        pmm::free_page(frame);
        if !made {
            return Err("the ranges were not made");
        }
        if !cached_read {
            return Err("a write-back range was not read as memory");
        }
        if encoded && !device_refused {
            return Err("a device range was read as memory: its leaf is cached");
        }
        Ok(())
    }
}

// A range that says so (the vDSO) is inherited as the same uncounted frame. A device window or ring page is not.
// The `phys-inherit-ignored-canary` feature inverts the range's inheritance flag.
azos_ktest::ktest_late! {
    fn fork_gives_the_child_only_the_ranges_that_say_so_on_every_isa() {
        use azos_arch_api::MemType;
        use azos_mm::{aspace, cow, pager, pmm, vmm};
        const SHARED: usize = 0x40_0000;
        const OWN: usize = 0x40_1000;
        let page = azos_arch::PAGE_SIZE;
        let (shared, own) = (pmm::alloc_page().map_err(|_| "no frame")?, pmm::alloc_page().map_err(|_| "no frame")?);
        let (sp, op) = (shared.as_usize(), own.as_usize());
        let free_frames = || {
            pmm::free_page(shared);
            pmm::free_page(own);
        };
        let pt = match vmm::create_pagetable() {
            Ok(pt) => pt,
            Err(_) => {
                free_frames();
                return Err("no root");
            }
        };
        let Some(a) = aspace::create(pt) else {
            vmm::destroy_user_pagetable(pt);
            free_frames();
            return Err("no address space");
        };
        let made = pager::reserve_phys(a, SHARED, SHARED + page, false, sp, MemType::WB, true).is_ok()
            && vmm::map_phys(pt, SHARED, sp, 1, false, MemType::WB).is_ok()
            && pager::reserve_phys(a, OWN, OWN + page, true, op, MemType::WB, false).is_ok()
            && vmm::map_phys(pt, OWN, op, 1, true, MemType::WB).is_ok();
        let Ok((cpt, hold)) = cow::fork_cow_shared_held(a, false) else {
            let _ = aspace::destroy(a);
            free_frames();
            return Err("the fork's walk was refused");
        };
        let Some(c) = aspace::create(cpt) else {
            drop(hold);
            vmm::destroy_user_pagetable(cpt);
            let _ = aspace::destroy(a);
            free_frames();
            return Err("no address space for the child");
        };
        let cloned = pager::fork_clone(&azos_sched::group::mm_lock(), a, c).is_ok();
        drop(hold);
        let gave = vmm::translate(cpt, SHARED) == Some(sp);
        let withheld = vmm::translate(cpt, OWN).is_none();
        let uncounted = cow::page_getref(sp) == 0 && cow::page_getref(op) == 0;
        let _ = aspace::destroy(c);
        let parent_keeps = vmm::translate(pt, SHARED) == Some(sp);
        let _ = aspace::destroy(a);
        free_frames();
        if !made || !cloned {
            return Err("the ranges were not made or the clone was refused");
        }
        if !gave {
            return Err("the child lacks the range that says so");
        }
        if !withheld {
            return Err("the child holds a range that does not");
        }
        if !uncounted {
            return Err("a range's frame was counted as a shared page");
        }
        if !parent_keeps {
            return Err("the child's end took the parent's leaf");
        }
        Ok(())
    }
}

// Admission must not write the region, or a refused exec wipes a live instance. The commit zeroes it.
// Canary `arena-zero-early`: the admission zeroes the region.
azos_ktest::ktest_late! {
    fn locked_region_is_not_zeroed_by_admission() {
        use azos_mm::{addr, aspace, vmm};
        if !azos_limits::LOCKED_HUGE_LEAVES {
            return Ok(());
        }
        // The last row slot: no topology row uses it.
        const ROW: u16 = azos_limits::MAX_TASKS as u16;
        const MARK: u64 = 0x1122_3344_5566_7788;
        let bytes = vmm::MEGA_SIZE;
        let pa = azos_sched::scheduler::row_arena_reserve(ROW, bytes).map_err(|_| "no region for the test row")?;
        let word = addr::phys_to_virt(pa) as *mut u64;
        // SAFETY: the test row's pinned region, in the kernel's map of RAM.
        unsafe { core::ptr::write_volatile(word, MARK) };
        let spec = azos_sched::MemSpec {
            limit: 0, locked: true, row: ROW, instances: 1, huge_mib: (bytes >> 20) as u16,
            kmem_kib: 0, ceiling: 0, partition: 0, wide_va: false,
        };
        let Ok(pt) = vmm::create_pagetable() else {
            azos_sched::scheduler::row_arena_release(ROW);
            return Err("no root");
        };
        let Some(space) = aspace::create(pt) else {
            vmm::destroy_user_pagetable(pt);
            azos_sched::scheduler::row_arena_release(ROW);
            return Err("no address space");
        };
        let admitted = azos_sched::process::install_locked_arena(space, &spec).is_ok();
        // SAFETY: as above.
        let kept = unsafe { core::ptr::read_volatile(word) } == MARK;
        let _ = aspace::destroy(space);
        azos_sched::scheduler::row_arena_release(ROW);
        if !admitted {
            return Err("the region was not admitted");
        }
        if !kept {
            return Err("an admission wrote the region of a row: a refused exec would wipe a live instance");
        }
        Ok(())
    }
}

// The slot is the page's state; the leaf is a cache. A cleared leaf is refilled from the slot, with its bytes.
// Canary `mm-pte-truth-canary`: the fault believes the empty leaf and supplies a zero page.
azos_ktest::ktest_late! {
    fn anon_fault_decides_from_the_slot_not_the_leaf() {
        use azos_mm::{addr, aspace, pager, vmm};
        const BASE: usize = 0x40_0000;
        let page = azos_arch::PAGE_SIZE;
        let pt = vmm::create_pagetable().map_err(|_| "no root")?;
        let Some(a) = aspace::create(pt) else {
            vmm::destroy_user_pagetable(pt);
            return Err("no address space");
        };
        let first = pager::reserve(a, BASE, BASE + 4 * page, true).is_ok() && pager::resolve_fault(a, BASE).is_ok();
        let frame = vmm::translate(pt, BASE);
        if let Some(f) = frame {
            // SAFETY: the page's frame, through the direct map, while it is mapped.
            unsafe { core::ptr::write_bytes(addr::phys_to_virt(f) as *mut u8, 0x3D, page) };
            // The leaf goes; the slot keeps naming the frame.
            vmm::unmap(pt, BASE);
        }
        let again = frame.is_some() && pager::resolve_fault(a, BASE).is_ok();
        let now = vmm::translate(pt, BASE);
        // SAFETY: as above.
        let kept = now.is_some_and(|f| unsafe {
            core::slice::from_raw_parts(addr::phys_to_virt(f) as *const u8, page).iter().all(|&b| b == 0x3D)
        });
        let _ = aspace::destroy(a);
        if !first || frame.is_none() {
            return Err("the first touch was not resolved");
        }
        if !again {
            return Err("the second fault was not resolved");
        }
        if now != frame || !kept {
            return Err("the slot's frame was not installed again: the leaf was believed");
        }
        Ok(())
    }
}

// Canary `cow-shared-write-canary`: the clone stays writable, so the parent's store lands in the child's frame.
azos_ktest::ktest_late! {
    fn fork_clone_shares_each_frame_read_only() {
        use azos_mm::{addr, aspace, cow, pager, vmm};
        const BASE: usize = 0x40_0000;
        const PAGES: usize = 1024;
        let page = azos_arch::PAGE_SIZE;
        let fill = |f: usize, b: u8| {
            // SAFETY: a frame the test's spaces map, through the direct map.
            unsafe { core::ptr::write_bytes(addr::phys_to_virt(f) as *mut u8, b, page) }
        };
        // SAFETY: as above.
        let first = |f: usize| unsafe { *(addr::phys_to_virt(f) as *const u8) };
        let pt = vmm::create_pagetable().map_err(|_| "no root")?;
        let Some(a) = aspace::create(pt) else {
            vmm::destroy_user_pagetable(pt);
            return Err("no address space");
        };
        let made = pager::reserve(a, BASE, BASE + PAGES * page, true).is_ok()
            && (0..PAGES).all(|i| pager::resolve_fault(a, BASE + i * page).is_ok());
        let f0 = vmm::translate(pt, BASE);
        if let Some(f) = f0 {
            fill(f, 0x5A);
        }
        let Ok((cpt, hold)) = cow::fork_cow_shared_held(a, false) else {
            let _ = aspace::destroy(a);
            return Err("the fork's walk was refused");
        };
        let Some(c) = aspace::create(cpt) else {
            drop(hold);
            vmm::destroy_user_pagetable(cpt);
            let _ = aspace::destroy(a);
            return Err("no address space for the child");
        };
        let cloned = pager::fork_clone(&azos_sched::group::mm_lock(), a, c).is_ok_and(|uncommitted| uncommitted == 0);
        drop(hold);
        let shared = (0..PAGES).all(|i| {
            let va = BASE + i * page;
            let f = vmm::translate(pt, va);
            f.is_some()
                && vmm::translate(cpt, va) == f
                && f.is_some_and(|f| cow::page_getref(f) == 2)
                && vmm::translate_user_writable_nofault(pt, va).is_none()
                && vmm::translate_user_writable_nofault(cpt, va).is_none()
        });
        // The parent's store: a copy of its own, the child keeps the frame.
        let broke = cow::handle_cow_fault(pt, BASE).is_ok();
        let mine = vmm::translate(pt, BASE);
        if let Some(f) = mine {
            fill(f, 0x6B);
        }
        let kept = vmm::translate(cpt, BASE) == f0 && f0.is_some_and(|f| first(f) == 0x5A);
        let _ = aspace::destroy(c);
        let alone = f0.is_some_and(|f| cow::page_getref(f) <= 1)
            && vmm::translate(pt, BASE + page).is_some_and(|f| cow::page_getref(f) <= 1);
        let _ = aspace::destroy(a);
        if !made || f0.is_none() {
            return Err("the heap was not committed");
        }
        if !cloned {
            return Err("the clone was refused or left pages uncommitted");
        }
        if !shared {
            return Err("a page is not shared read-only once on both sides");
        }
        if !broke || mine == f0 || !kept {
            return Err("the parent's store reached the frame the child maps");
        }
        if !alone {
            return Err("the child's exit left a reference on the parent's frames");
        }
        Ok(())
    }
}

// Canary `cap-table-cross-type-canary`: tables come from a cache of another type.
azos_ktest::ktest_late! {
    fn cap_table_cache_is_type_stable() {
        use azos_caps::cap_store::{table_addr, TableCell, CELL_CACHE};
        let Some(t) = table_addr(azos_sched::current_task_tid()) else { return Err("the running task has no capability table") };
        // SAFETY: `t` is a table, which lies in a cache block.
        if !unsafe { CELL_CACHE.owns(t) } { return Err("a capability table is not from the cell cache"); }
        let a = CELL_CACHE.alloc();
        if a.is_null() { return Err("no spare cell"); }
        // After the alloc, which may add a block to a cache that is not preloaded.
        let held = CELL_CACHE.held_pages();
        // SAFETY: `a` is the cell cache's and unused.
        if !unsafe { CELL_CACHE.try_free(a) } { return Err("the cell cache refused its own cell"); }
        if CELL_CACHE.held_pages() != held { return Err("the cell cache gave a block back"); }
        let u = CACHE_U.alloc();
        if u.is_null() { return Err("no U"); }
        if u as usize == a as usize { return Err("a freed capability table was reissued as another type"); }
        // SAFETY: `u` is CACHE_U's; the cell cache must refuse it, leaving it unchanged.
        let refused = unsafe { !CELL_CACHE.try_free(u.cast::<TableCell>()) };
        // SAFETY: `u` is CACHE_U's and unused.
        unsafe { CACHE_U.free(u) };
        if refused { Ok(()) } else { Err("the cell cache accepted another type's object") }
    }
}

// A slot's task is kept for the boot, so a reaped index still reads a task.
// Canary `task-cross-type-canary`: tasks come from a cache of another type.
azos_ktest::ktest_late! {
    fn task_slots_hold_tasks_from_the_task_cache() {
        use azos_sched::scheduler::{task_addr, task_from_task_cache};
        let Some((idx, _)) = azos_sched::current_task_slot() else { return Err("the running task has no slot") };
        let Some(a) = task_addr(idx) else { return Err("the running task's slot has no task") };
        if !task_from_task_cache(a) { return Err("a task is not from the task cache"); }
        if task_addr(idx) != Some(a) { return Err("a slot's task moved"); }
        Ok(())
    }
}

azos_ktest::ktest_late! {
    fn kmem_cache_gives_back_only_blocks_that_are_not_retained() {
        let t = CACHE_T.alloc();
        if t.is_null() { return Err("no T"); }
        let kept = CACHE_T.held_pages();
        // SAFETY: `t` is T's and unused.
        unsafe { CACHE_T.free(t) };
        if kept == 0 || CACHE_T.held_pages() != kept { return Err("a retained cache gave a block back"); }
        let r = CACHE_R.alloc();
        if r.is_null() { return Err("no R"); }
        if CACHE_R.held_pages() == 0 { return Err("an object without a block"); }
        // SAFETY: `r` is R's and unused.
        unsafe { CACHE_R.free(r) };
        if CACHE_R.held_pages() != 0 { return Err("an emptied block was kept"); }
        Ok(())
    }
}

// Canary `kmem-preload-canary`: preload is off, so the boot caches are not filled and sealed.
azos_ktest::ktest_late! {
    fn kmem_preload_fills_and_seals_the_boot_caches() {
        if !azos_mm::cache::PRELOAD { return Err("the boot caches are not preloaded"); }
        if crate::boot::caches::all_sealed() { Ok(()) } else { Err("a boot cache is not filled and sealed") }
    }
}

// `reset_budget` asks `exec_retained_pages`, so the reset keeps object pages and the later release matches.
// Canary `budget-exec-zeroes-canary`: the reset keeps nothing.
azos_ktest::ktest_late! {
    fn budget_exec_keeps_the_object_pages() {
        use azos_ipc::memobj::{memobj_create_spec, memobj_release_ref, MemPerms, MemSpec};
        let Some(key) = azos_sched::scheduler::current_domain() else { return Err("no Domain") };
        let tid = azos_sched::scheduler::current_task_tid();
        let before = azos_sched::domain::used_limit(key).0;
        let held = azos_ipc::memobj::memobj_charged_pages(key);
        let id = memobj_create_spec(tid, 4, &MemSpec::anon(MemPerms::ReadWrite)).map_err(|_| "no object")?;
        if azos_sched::domain::used_limit(key).0 != before + 4 {
            let _ = memobj_release_ref(tid, id);
            return Err("the object was not charged to the Domain");
        }
        azos_sched::domain::reset_budget(key);
        let kept = azos_sched::domain::used_limit(key).0;
        // `id` is the packed reference `memobj_create_spec` answers, not a table index.
        let released = memobj_release_ref(tid, id).is_ok();
        let after = azos_sched::domain::used_limit(key).0;
        // Put the count back where this test found it.
        azos_sched::domain::charge_unrefused(key, before.saturating_sub(after));
        if !released { return Err("the object was not released"); }
        if kept != held + 4 { return Err("the exec's reset did not keep the objects' pages in the count"); }
        if after != held { return Err("the release did not leave the count at the other objects' pages"); }
        Ok(())
    }
}

// Reclaim skips what a process maps when any member is real-time, not only the leader. This leader is not.
// Canary `group-pin-leader-only-canary`: only the leader is asked.
static PIN_MEMBER_TID: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
static PIN_GO: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

fn pin_member(_: usize) {
    use core::sync::atomic::Ordering::{Acquire, Release};
    PIN_MEMBER_TID.store(azos_sched::scheduler::current_task_tid(), Release);
    for _ in 0..10_000 {
        if PIN_GO.load(Acquire) {
            break;
        }
        let per_ms = (azos_time::TIMER_FREQ / 1000).max(1);
        azos_sched::task_block(azos_sched::WaitReason::Timer(azos_time::now() + per_ms));
    }
}

azos_ktest::ktest_late! {
    fn a_real_time_thread_pins_the_memory_of_its_group() {
        use core::sync::atomic::Ordering::{Acquire, Release};
        PIN_MEMBER_TID.store(0, Release);
        PIN_GO.store(false, Release);
        let lead = azos_sched::scheduler::current_task_tid();
        azos_sched::task_create_affinity("c1-pin-member", pin_member, 0, 5, -1);
        wait("the member task never started", || PIN_MEMBER_TID.load(Acquire) != 0)?;
        let t = PIN_MEMBER_TID.load(Acquire);
        let r = (|| {
            if azos_sched::thread_pins_memory(lead) {
                return Err("the test's own task pins memory: the case proves nothing");
            }
            if !azos_sched::thread_pins_memory(t) {
                return Err("a real-time thread does not pin memory");
            }
            if !azos_sched::group::ktest_group(lead, t) {
                return Err("the two tasks could not be made one process");
            }
            let pinned = azos_sched::group::any_member(lead, azos_sched::thread_pins_memory);
            azos_sched::group::ktest_ungroup(lead, t);
            if !pinned {
                return Err("a real-time thread of the group does not pin the group's memory");
            }
            if azos_sched::group::any_member(lead, azos_sched::thread_pins_memory) {
                return Err("the member still counts after it left the group");
            }
            Ok(())
        })();
        PIN_GO.store(true, Release);
        r
    }
}

// Reclaim asks this under the object-table lock, so it must not walk every task slot.
// Canary `group-member-scan-canary`: every slot is looked at.
azos_ktest::ktest_late! {
    fn a_group_is_asked_about_its_members_only() {
        use core::sync::atomic::Ordering::{Acquire, Relaxed, Release};
        PIN_MEMBER_TID.store(0, Release);
        PIN_GO.store(false, Release);
        let lead = azos_sched::scheduler::current_task_tid();
        azos_sched::task_create_affinity("c1-pin-index", pin_member, 0, azos_sched::DEFAULT_PRIORITY, -1);
        wait("the member task never started", || PIN_MEMBER_TID.load(Acquire) != 0)?;
        let t = PIN_MEMBER_TID.load(Acquire);
        let r = (|| {
            if !azos_sched::group::ktest_group(lead, t) {
                return Err("the two tasks could not be made one process");
            }
            let before = azos_sched::group::KTEST_MEMBER_LOOKS.load(Relaxed);
            let found = azos_sched::group::any_member(lead, |tid| tid == t);
            let looks = azos_sched::group::KTEST_MEMBER_LOOKS.load(Relaxed).wrapping_sub(before);
            azos_sched::group::ktest_ungroup(lead, t);
            if !found {
                return Err("the member is not asked");
            }
            if looks > azos_sched::group::GROUP_THREADS_MAX + 1 {
                return Err("more entries are looked at than a group has members");
            }
            Ok(())
        })();
        PIN_GO.store(true, Release);
        r
    }
}

// Own task and Domain, so the ktest Domain stays untouched. Nothing out, so admission is not refused.
// Canary `exec-domain-lock-skipped-canary`: the admission does not lock.
static ADMIT_DONE: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// Bits of [`ADMIT_DONE`]: ran, own Domain, was unlocked, admitted, locked after.
const ADMIT_RAN: u32 = 1;
const ADMIT_OWN: u32 = 2;
const ADMIT_WAS_OPEN: u32 = 4;
const ADMIT_OK: u32 = 8;
const ADMIT_LOCKED: u32 = 16;

fn admit_in_own_domain(parent_domain: usize) {
    let mut bits = ADMIT_RAN;
    if let Some(d) = azos_sched::scheduler::current_domain() {
        if d as usize != parent_domain {
            bits |= ADMIT_OWN;
            if !azos_sched::domain::mem_locked(d) {
                bits |= ADMIT_WAS_OPEN;
                if azos_sched::process::admit_domain_lock() {
                    bits |= ADMIT_OK;
                }
                if azos_sched::domain::mem_locked(d) {
                    bits |= ADMIT_LOCKED;
                }
                azos_sched::domain::set_mem_locked(d, false);
            }
        }
    }
    ADMIT_DONE.store(bits, core::sync::atomic::Ordering::Release);
}

azos_ktest::ktest_late! {
    fn exec_admission_locks_the_callers_domain() {
        use core::sync::atomic::Ordering::Acquire;
        ADMIT_DONE.store(0, core::sync::atomic::Ordering::Release);
        let parent = azos_sched::scheduler::current_domain().map_or(usize::MAX, |d| d as usize);
        azos_sched::task_create_affinity("c1-admit-lock", admit_in_own_domain, parent, azos_sched::DEFAULT_PRIORITY, -1);
        wait("the admission task never ran", || ADMIT_DONE.load(Acquire) != 0)?;
        let bits = ADMIT_DONE.load(Acquire);
        if bits & ADMIT_OWN == 0 {
            return Err("the admission task shares the ktest task's Domain: the case would lock it");
        }
        if bits & ADMIT_WAS_OPEN == 0 {
            return Err("the task's Domain is already locked: the case proves nothing");
        }
        if bits & ADMIT_OK == 0 {
            return Err("the admission was refused with nothing out");
        }
        if bits & ADMIT_LOCKED == 0 {
            return Err("the admission did not lock the Domain");
        }
        Ok(())
    }
}

// Only the base priority pins. A boost must not, while the thread's pages are still out.
// Canary `pin-effective-priority-canary`: the boosted priority is what is read.
azos_ktest::ktest_late! {
    fn a_boosted_thread_does_not_pin_memory() {
        use core::sync::atomic::Ordering::{Acquire, Release};
        PIN_MEMBER_TID.store(0, Release);
        PIN_GO.store(false, Release);
        azos_sched::task_create_affinity("c1-pin-boosted", pin_member, 0, azos_sched::DEFAULT_PRIORITY, -1);
        wait("the boosted task never started", || PIN_MEMBER_TID.load(Acquire) != 0)?;
        let t = PIN_MEMBER_TID.load(Acquire);
        let r = (|| {
            if azos_sched::thread_pins_memory(t) {
                return Err("a thread of the default priority pins memory: the case proves nothing");
            }
            azos_sched::scheduler::ktest_graph_boost(t, 5);
            let boosted = azos_sched::scheduler::task_priority(t) == Some(5);
            let pinned = azos_sched::thread_pins_memory(t);
            azos_sched::scheduler::ktest_graph_boost(t, u32::MAX);
            if !boosted {
                return Err("the boost did not land");
            }
            if pinned {
                return Err("a boosted thread pins memory with its pages out");
            }
            Ok(())
        })();
        PIN_GO.store(true, Release);
        r
    }
}

// Kconfig PMM_PAGE_OWNER. Canary `page-owner-unrecorded-canary`: the allocation writes no owner.
// Canary `page-owner-live-canary`: the owner of a free frame is reported as its current one.
azos_ktest::ktest_late! {
    fn mm_frame_owner_names_site() {
        use azos_mm::{page_owner, pmm};
        let want = azos_sched::scheduler::current_domain().unwrap_or(azos_sched::domain::NONE);
        let page = pmm::alloc_page().map_err(|_| "no frame")?;
        let owner = pmm::frame_owner(page.as_usize());
        pmm::free_page(page);
        let after = pmm::frame_owner(page.as_usize());
        if !cfg!(feature = "page-owner") {
            return if owner.is_none() && after.is_none() { Ok(()) } else { Err("an owner without PMM_PAGE_OWNER") };
        }
        let Some(o) = owner else { return Err("the allocation left no owner") };
        if o.domain != want {
            Err("the owner is not the allocating Domain")
        } else if !page_owner::resolve(o.site).is_some_and(|l| l.file().ends_with("mm_late.rs")) {
            Err("the site is not the allocating call")
        } else if !o.live {
            Err("a live frame is reported free")
        } else if after != Some(page_owner::Owner { live: false, ..o }) {
            Err("a free frame does not keep its last owner marked as such")
        } else {
            Ok(())
        }
    }
}

// A store of the kernel's own into a user page, through the direct map, sets the dirty state of the leaf as a store through it would, so a
// write-back that reads the state sees it. Where this CPU keeps no state the test has nothing to read and says so.
// Canary `kernel-store-unmarked-canary`: the leaf stays clean.
azos_ktest::ktest_late! {
    fn kernel_store_marks_the_leaf_where_the_cpu_keeps_state() {
        use azos_arch_api::PagePerms;
        use azos_mm::{pmm, uaccess, vmm};
        const VA: usize = 0x40_0000;
        let frame = pmm::alloc_page().map_err(|_| "no frame")?;
        let pt = match vmm::create_pagetable() {
            Ok(pt) => pt,
            Err(_) => {
                pmm::free_page(frame);
                return Err("no root");
            }
        };
        let verdict = (|| {
            vmm::map(pt, VA, frame.as_usize(), PagePerms::USER_RW).map_err(|_| "map")?;
            if vmm::harvest_user_dirty(pt, VA, 1).is_none() {
                azos_records::kprintln!("[KTEST] no hardware dirty state on this CPU: nothing to read");
                return Ok(());
            }
            if vmm::harvest_user_dirty(pt, VA, 1) != Some(0) {
                return Err("the leaf did not read clean after a harvest");
            }
            if uaccess::copy_out(pt, VA, &[0x5A]).is_err() {
                return Err("copy_out refused");
            }
            if vmm::harvest_user_dirty(pt, VA, 1) != Some(1) {
                return Err("a kernel store left the leaf clean");
            }
            azos_records::kprintln!("[KTEST] hardware dirty state: a kernel store marked the leaf");
            Ok(())
        })();
        vmm::unmap(pt, VA);
        vmm::destroy_user_pagetable(pt);
        pmm::free_page(frame);
        verdict
    }
}

// A store to a leaf the write-back cleaned, where the CPU keeps no dirty state and the handler does (Kconfig RV_DIRTY_FAULT, A64_DIRTY_FAULT):
// the handler sets the state once, the next harvest reads it, and a leaf that reads dirty is not resolved again. Where the CPU or the
// option gives nothing to resolve the test says so.
// Canary `dirty-fault-ignored-canary`: the handler answers true and the leaf stays clean.
azos_ktest::ktest_late! {
    fn dirty_fault_sets_cleaned_leaf() {
        use azos_arch_api::{Mmu, PagePerms};
        use azos_mm::{pmm, vmm};
        const VA: usize = 0x40_0000;
        if !azos_arch::ARCH.dirty_by_fault() {
            azos_records::kprintln!("[KTEST] dirty state is not kept by fault on this CPU: nothing to resolve");
            return Ok(());
        }
        let frame = pmm::alloc_page().map_err(|_| "no frame")?;
        let pt = match vmm::create_pagetable() {
            Ok(pt) => pt,
            Err(_) => {
                pmm::free_page(frame);
                return Err("no root");
            }
        };
        let verdict = (|| {
            let perms = PagePerms { accessed: true, dirty: true, ..PagePerms::USER_RW };
            vmm::map(pt, VA, frame.as_usize(), perms).map_err(|_| "map")?;
            if vmm::harvest_user_dirty(pt, VA, 1) != Some(1) {
                return Err("a mapped writable page did not read dirty");
            }
            if vmm::harvest_user_dirty(pt, VA, 1) != Some(0) {
                return Err("the leaf did not read clean after a harvest");
            }
            if !vmm::handle_dirty_fault(pt, VA) {
                return Err("a cleaned writable leaf was not resolved");
            }
            if vmm::handle_dirty_fault(pt, VA) {
                return Err("a leaf that reads dirty was resolved again");
            }
            if vmm::harvest_user_dirty(pt, VA, 1) != Some(1) {
                return Err("the handler's state was not read by the harvest");
            }
            azos_records::kprintln!("[KTEST] dirty state by fault: a cleaned leaf was resolved once");
            Ok(())
        })();
        vmm::unmap(pt, VA);
        vmm::destroy_user_pagetable(pt);
        pmm::free_page(frame);
        verdict
    }
}
