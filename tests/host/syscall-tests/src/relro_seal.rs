// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// The pages the loader seals (an image's RELRO): read-only for good. Run against the real pager and the real
// handlers, with the pages mapped the way the loader maps them (`vmm::map`) and sealed the way it seals them
// (`pager::seal_range`).
//
// * `relro_pages_are_read_only`: sealing write-protects the leaves it covers and no others.
// * `relro_mprotect_refused`: any `mprotect` that touches the range is `Denied`, with a `sealed-range` record.
// * `relro_munmap_refused`: so is any `munmap`; the neighbours still unmap.
// * `relro_survives_none_then_rw`: `PROT_NONE` would free the pages and a later `PROT_READ|PROT_WRITE`
//   would bring back zeros the program can write: both are refused, the bytes stay.
// * `relro_mapping_on_top_refused`: no reservation lands on the range, even where no leaf is left.
// * `relro_layout_calls_refused_below`: the pager refuses on its own (`release_range`, `protect_range`).
// * `relro_child_holds_the_seal`: a fork's child is sealed as its parent is.
// * `relro_ends_with_the_space`: a space made over the same root afterwards holds no seal.
// * `client_calls_are_sealed`: both ranges of a program on a system image are held as one is, and one that does not seal is told.
// * `vdso_base_handed_before_seal`: the kernel writes the word a program calls through, then seals it.
// * `unmapped_page_fails_the_seal`: a launch is refused when a page of a range is not mapped.
// * `relro_seals_are_made_once`: an overlapping range is refused, as is a fifth.
//
// Canaries: `seal-ignored-canary` (the range is not held), `clone-seal-dropped-canary` (the child has none).

use super::harness::serial;
use azos_arch::mmu::PAGE_SIZE;
use azos_arch_api::PagePerms;
use azos_decision::{Record, Rule};
use azos_mm::mapping::MapError;
use azos_mm::pager;

const RW: u64 = 3;
const READ: u64 = 1;
const NONE: u64 = 0;
const BASE: usize = 0x40_0000;
const PAGES: usize = 4;

fn denied() -> i64 {
    azos_abi::error::Status::Denied.to_syscall_ret()
}

fn space() -> usize {
    let old = azos_sched::current_user_pt();
    if old != 0 {
        azos_sched::shim_forget_space(old);
    }
    let pt = azos_mm::pmm::alloc_page().expect("arena exhausted").as_usize();
    azos_sched::shim_forget_space(pt);
    azos_sched::set_current_user_pt(pt);
    azos_sched::set_current_task_tid(1);
    azos_sched::shim_set_page_limit(0);
    azos_sched::shim_set_mem_locked(false);
    azos_sched::shim_set_sched_class(3);
    azos_sched::shim_set_brk(BASE as u64 + 0x100000);
    pt
}

fn bytes<'a>(frame: usize) -> &'a mut [u8] {
    // SAFETY: a frame of the host arena, which the shim identity-maps.
    unsafe { core::slice::from_raw_parts_mut(azos_mm::addr::phys_to_virt(frame) as *mut u8, PAGE_SIZE) }
}

/// `n` pages at `va`, mapped writable and filled with `fill`, as the loader leaves a data segment.
fn data(pt: usize, va: usize, n: usize, fill: u8) {
    for i in 0..n {
        let f = azos_mm::pmm::alloc_page().expect("arena exhausted").as_usize();
        bytes(f).fill(fill);
        azos_mm::vmm::map(pt, va + i * PAGE_SIZE, f, PagePerms::USER_RW).expect("map");
    }
}

fn byte(pt: usize, va: usize) -> Option<u8> {
    azos_mm::vmm::translate_user(pt, va, false).map(|p| bytes(p & !(PAGE_SIZE - 1))[0])
}

fn sealed_image() -> (usize, azos_mm::aspace::SpaceRef) {
    let pt = space();
    data(pt, BASE, PAGES + 2, 0xA5);
    let r = azos_sched::shim_space(pt);
    pager::seal_range(r, BASE + PAGE_SIZE, BASE + (PAGES + 1) * PAGE_SIZE).expect("sealed");
    (pt, r)
}

const FIRST: usize = BASE + PAGE_SIZE;
const END: usize = BASE + (PAGES + 1) * PAGE_SIZE;

fn records() -> Vec<Record> {
    let mut v = Vec::new();
    azos_decision::for_each(|r| {
        if r.rule == Rule::SealedRange as u8 {
            v.push(*r);
        }
    });
    v
}

fn done(pt: usize) {
    azos_sched::shim_forget_space(pt);
    azos_sched::set_current_user_pt(0);
}

#[test]
fn relro_pages_are_read_only() {
    let _g = serial();
    let (pt, _) = sealed_image();
    for va in (FIRST..END).step_by(PAGE_SIZE) {
        assert!(azos_mm::vmm::translate_user_writable_nofault(pt, va).is_none(), "{va:#x} stayed writable");
        assert_eq!(byte(pt, va), Some(0xA5), "and readable");
    }
    for va in [BASE, END] {
        assert!(azos_mm::vmm::translate_user_writable_nofault(pt, va).is_some(), "{va:#x}, outside the range, was sealed");
    }
    done(pt);
}

#[test]
fn relro_mprotect_refused() {
    let _g = serial();
    let (pt, _) = sealed_image();
    let before = records().len();
    for (start, len, prot) in [
        (FIRST, PAGES * PAGE_SIZE, RW),
        (FIRST, PAGE_SIZE, RW),
        (FIRST, PAGE_SIZE, READ),
        (BASE, 2 * PAGE_SIZE, RW),
        (END - PAGE_SIZE, 2 * PAGE_SIZE, RW),
        (BASE, (PAGES + 2) * PAGE_SIZE, RW),
    ] {
        assert_eq!(sys_mprotect(start as u64, len as u64, prot), denied(), "{start:#x} + {len:#x} prot {prot}");
        for va in (FIRST..END).step_by(PAGE_SIZE) {
            assert!(azos_mm::vmm::translate_user_writable_nofault(pt, va).is_none(), "{va:#x} became writable");
        }
    }
    let seen = records();
    assert_eq!(seen.len() - before, 6, "one record a refusal");
    let last = seen.last().unwrap();
    assert_eq!((last.verdict, last.n[0]), (azos_decision::Verdict::Deny as u8, 1), "a Deny of `mprotect`");
    assert_eq!(last.subject, 1, "booked against the caller");
    assert_eq!(sys_mprotect(BASE as u64, PAGE_SIZE as u64, READ), 0, "a range clear of the seal is still the program's");
    done(pt);
}

#[test]
fn relro_munmap_refused() {
    let _g = serial();
    let (pt, _) = sealed_image();
    let before = records().len();
    assert_eq!(sys_munmap(FIRST as u64, PAGE_SIZE as u64), denied());
    assert_eq!(sys_munmap(BASE as u64, (PAGES + 2) as u64 * PAGE_SIZE as u64), denied(), "a range that covers it");
    assert_eq!(sys_munmap((END - PAGE_SIZE) as u64, 2 * PAGE_SIZE as u64), denied(), "a range that overlaps its end");
    for va in (FIRST..END).step_by(PAGE_SIZE) {
        assert_eq!(byte(pt, va), Some(0xA5), "{va:#x} left the page table");
    }
    let seen = records();
    assert_eq!(seen.len() - before, 3);
    assert_eq!(seen.last().unwrap().n[0], 2, "a Deny of `munmap`");
    assert_eq!(sys_munmap(BASE as u64, PAGE_SIZE as u64), 0, "the page below the range unmaps");
    assert_eq!(byte(pt, BASE), None);
    done(pt);
}

#[test]
fn relro_survives_none_then_rw() {
    let _g = serial();
    let (pt, _) = sealed_image();
    let len = (PAGES * PAGE_SIZE) as u64;
    assert_eq!(sys_mprotect(FIRST as u64, len, NONE), denied(), "PROT_NONE frees the pages");
    assert_eq!(sys_mprotect(FIRST as u64, len, RW), denied(), "and RW would bring them back writable");
    for va in (FIRST..END).step_by(PAGE_SIZE) {
        assert_eq!(byte(pt, va), Some(0xA5), "{va:#x} lost its bytes");
        assert!(azos_mm::vmm::translate_user_writable_nofault(pt, va).is_none());
    }
    done(pt);
}

#[test]
fn relro_mapping_on_top_refused() {
    let _g = serial();
    let (pt, r) = sealed_image();
    let gone = BASE + 0x20_0000;
    azos_mm::vmm::unmap(pt, END - PAGE_SIZE);
    assert_eq!(pager::reserve(r, FIRST, END, true), Err(MapError::Sealed), "an anonymous reservation");
    assert_eq!(pager::reserve(r, END - PAGE_SIZE, END + PAGE_SIZE, false), Err(MapError::Sealed), "one that overlaps its end, with no leaf there");
    assert_eq!(pager::reserve_obj(r, FIRST, END, 1), Err(MapError::Sealed), "a shared object");
    assert_eq!(pager::reserve_phys(r, FIRST, END, false, 0x8000_0000, azos_arch_api::MemType::WB, false), Err(MapError::Sealed), "a physical range");
    assert_eq!(pager::reserve_file(r, FIRST, END, false, true, 1, 0, azos_mm::mapping::NO_LEASE), Err(MapError::Sealed), "a file");
    assert!(pager::reserve(r, gone, gone + PAGE_SIZE, true).is_ok(), "a range clear of it");
    done(pt);
}

#[test]
fn relro_layout_calls_refused_below() {
    let _g = serial();
    let (pt, r) = sealed_image();
    assert_eq!(pager::release_range(r, FIRST, END), Err(MapError::Sealed));
    assert_eq!(pager::release_range(r, BASE, FIRST + PAGE_SIZE), Err(MapError::Sealed));
    assert_eq!(pager::protect_range(r, FIRST, END, true), Err(MapError::Sealed));
    assert_eq!(pager::release_range(r, BASE, FIRST), Ok(0), "the page below");
    assert!(pager::sealed_overlaps(r, END - 1, END + 1));
    assert!(!pager::sealed_overlaps(r, END, END + PAGE_SIZE) && !pager::sealed_overlaps(r, BASE, FIRST));
    done(pt);
}

#[test]
fn relro_child_holds_the_seal() {
    let _g = serial();
    let (pt, r) = sealed_image();
    let (child, hold) = azos_mm::vmm::fork_cow_shared_held(r, false).expect("fork");
    azos_sched::shim_forget_space(child);
    let cr = azos_sched::shim_space(child);
    pager::fork_clone(&azos_sched::group::mm_lock(), r, cr).expect("the clone");
    drop(hold);
    let mut got = [(0, 0); 4];
    assert_eq!(pager::sealed_ranges(cr, &mut got), 1, "the child holds the parent's seal");
    assert_eq!(got[0], (FIRST, END));
    assert_eq!(pager::release_range(cr, FIRST, END), Err(MapError::Sealed));
    assert_eq!(pager::protect_range(cr, FIRST, END, true), Err(MapError::Sealed));
    assert!(azos_mm::vmm::translate_user_writable_nofault(child, FIRST).is_none(), "its leaves are the parent's, read-only");
    azos_sched::shim_end_space(child);
    done(pt);
}

#[test]
fn relro_ends_with_the_space() {
    let _g = serial();
    let (pt, r) = sealed_image();
    assert!(pager::sealed_overlaps(r, FIRST, END));
    azos_sched::shim_forget_space(pt);
    let again = azos_sched::shim_space(pt);
    assert!(!pager::sealed_overlaps(again, FIRST, END), "a space made over the root holds no seal");
    assert_eq!(pager::sealed_ranges(again, &mut [(0, 0); 4]), 0);
    done(pt);
}

/// **The pages a system image calls its program through are held like its RELRO**, and what lies between and behind them is
/// still the program's to write. A launch hears of a range that did not seal.
///
/// Mutant `seal-first-range-only`.
#[test]
fn client_calls_are_sealed() {
    let _g = serial();
    let pt = space();
    data(pt, BASE, PAGES + 2, 0xA5);
    let r = azos_sched::shim_space(pt);
    let (relro, calls) = ((BASE, FIRST), (FIRST + PAGE_SIZE, FIRST + 2 * PAGE_SIZE));
    assert!(pager::seal_ranges(r, &[relro, calls]));
    for va in [relro.0, calls.0] {
        assert!(azos_mm::vmm::translate_user_writable_nofault(pt, va).is_none(), "{va:#x} stayed writable");
        assert_eq!(byte(pt, va), Some(0xA5));
        assert_eq!(sys_mprotect(va as u64, PAGE_SIZE as u64, RW), denied(), "{va:#x}");
        assert_eq!(sys_munmap(va as u64, PAGE_SIZE as u64), denied(), "{va:#x}");
    }
    for va in [relro.1, calls.1] {
        assert!(azos_mm::vmm::translate_user_writable_nofault(pt, va).is_some(), "{va:#x} is the program's");
    }
    assert!(!pager::seal_ranges(r, &[(0, 0), calls]), "a second seal over the same pages");
    assert!(pager::seal_ranges(r, &[(0, 0), (0, 0)]), "nothing to seal");
    done(pt);
}

/// **Each word a program reads its vDSO base from gets it before the pages are held**, in either range. Bytes that only look like
/// one, off its alignment or outside the ranges, are left, and once the pages are sealed nothing writes the word again.
///
/// Mutants `vdso-base-first-range-only`, `vdso-base-into-sealed`.
#[test]
fn vdso_base_handed_before_seal() {
    use azos_abi::vdso::{BASE_AT, BASE_MARK, BASE_STEP};
    use azos_mm::uaccess::hand_vdso_base;
    const MOVED: usize = 0x1100_0000;
    let _g = serial();
    let pt = space();
    data(pt, BASE, PAGES, 0xA5);
    let ranges = [(BASE, FIRST), (FIRST + PAGE_SIZE, FIRST + 2 * PAGE_SIZE)];
    assert_eq!(hand_vdso_base(pt, &ranges, MOVED), Some(0), "an image with no word");
    let at = |va: usize| {
        let frame = azos_mm::vmm::translate_user(pt, va & !(PAGE_SIZE - 1), false).expect("mapped");
        &mut bytes(frame)[va % PAGE_SIZE..][..BASE_AT + 8]
    };
    let words = [BASE + 3 * BASE_STEP, ranges[1].1 - BASE_STEP];
    let others = [BASE + 5 * BASE_STEP + 8, FIRST];
    for va in words.into_iter().chain(others) {
        at(va)[..BASE_AT].copy_from_slice(&BASE_MARK);
    }
    assert_eq!(hand_vdso_base(pt, &ranges, MOVED), Some(2));
    assert!(pager::seal_ranges(azos_sched::shim_space(pt), &ranges));
    assert_eq!(hand_vdso_base(pt, &ranges, 0), None, "sealed pages");
    for va in words {
        assert_eq!(at(va)[BASE_AT..], MOVED.to_le_bytes(), "{va:#x}");
    }
    for va in others {
        assert_eq!(at(va)[BASE_AT..], [0xA5; 8], "{va:#x}");
    }
    done(pt);
}

/// **A launch hears of a page that is not there read-only**: one the loader left out, which a later call could map writable.
///
/// Mutant `seal-missing-page-passes`.
#[test]
fn unmapped_page_fails_the_seal() {
    let _g = serial();
    let pt = space();
    data(pt, BASE, PAGES + 1, 0xA5);
    let r = azos_sched::shim_space(pt);
    azos_mm::vmm::unmap(pt, FIRST + PAGE_SIZE);
    assert!(!pager::seal_ranges(r, &[(FIRST, FIRST + 3 * PAGE_SIZE)]), "a hole inside the range");
    assert!(pager::seal_ranges(r, &[(BASE, FIRST)]));
    // Read-only already, as a kept image's page may be.
    let last = FIRST + 3 * PAGE_SIZE;
    assert_eq!(azos_mm::vmm::protect_user_range(pt, last, last + PAGE_SIZE, false), 1);
    assert!(pager::seal_ranges(r, &[(last, last + PAGE_SIZE)]));
    done(pt);
}

#[test]
fn relro_seals_are_made_once() {
    let _g = serial();
    let pt = space();
    let r = azos_sched::shim_space(pt);
    assert_eq!(pager::seal_range(r, FIRST, END), Ok(()));
    assert_eq!(pager::seal_range(r, FIRST + PAGE_SIZE, END + PAGE_SIZE), Err(MapError::Overlap));
    assert_eq!(pager::seal_range(r, FIRST + 1, END), Err(MapError::Invalid), "a range off the page");
    for i in 1..4 {
        let at = END + 0x10_0000 * i;
        assert_eq!(pager::seal_range(r, at, at + PAGE_SIZE), Ok(()));
    }
    let at = END + 0x10_0000 * 4;
    assert_eq!(pager::seal_range(r, at, at + PAGE_SIZE), Err(MapError::Full), "a fifth");
    done(pt);
}
