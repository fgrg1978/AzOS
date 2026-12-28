// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// Kept frames of a verified image, on the real page tables and refcounts.

use super::harness::serial;
use azos_arch::mmu::PAGE_SIZE;
use azos_arch_api::PagePerms;
use crate::file_ops::ContentStamp;
use crate::image_cache;
use azos_mm::image_frames::{self, KeptImage};

const CODE_VA: usize = 0x1_0000;
const CODE2_VA: usize = 0x1_1000;
const RODATA_VA: usize = 0x1_2000;
const DATA_VA: usize = 0x1_3000;
const END_VA: usize = 0x1_4000;

fn rx() -> PagePerms { PagePerms { accessed: true, ..PagePerms::USER_RX } }
fn ro() -> PagePerms { PagePerms { accessed: true, ..PagePerms::USER_RO } }
fn rw() -> PagePerms { PagePerms { accessed: true, dirty: true, ..PagePerms::USER_RW } }

fn root() -> usize {
    let pt = azos_mm::pmm::alloc_page().expect("arena").as_usize();
    azos_sched::shim_forget_space(pt);
    pt
}

fn filled(seed: u8) -> usize {
    let p = azos_mm::pmm::alloc_page().expect("arena").as_usize();
    let b = unsafe { core::slice::from_raw_parts_mut(azos_mm::addr::phys_to_virt(p) as *mut u8, PAGE_SIZE) };
    for (i, x) in b.iter_mut().enumerate() { *x = (i as u8).wrapping_mul(7).wrapping_add(seed); }
    p
}

fn bytes(p: usize) -> &'static [u8] {
    unsafe { core::slice::from_raw_parts(azos_mm::addr::phys_to_virt(p) as *const u8, PAGE_SIZE) }
}

/// What a loader leaves for a small image: two code pages, a read-only
/// page, a data page. Returns the root and the four frames.
fn loaded() -> (usize, [usize; 4]) {
    let pt = root();
    let f = [filled(1), filled(2), filled(3), filled(4)];
    azos_mm::vmm::map(pt, CODE_VA, f[0], rx()).unwrap();
    azos_mm::vmm::map(pt, CODE2_VA, f[1], rx()).unwrap();
    azos_mm::vmm::map(pt, RODATA_VA, f[2], ro()).unwrap();
    azos_mm::vmm::map(pt, DATA_VA, f[3], rw()).unwrap();
    (pt, f)
}

fn start() -> super::harness::SerialGuard {
    let g = serial();
    image_cache::shim_forget_frames();
    azos_mm::scrub::__reset_for_tests();
    azos_mm::retire::__reset_for_tests();
    g
}

/// **A second space built from a kept image shares the code frames and
/// owns copies of everything else.** Code: the same frames, read-execute,
/// one more reference each. Read-only and data pages: new frames with the
/// same bytes and the same permissions; a store to the copy leaves the
/// first space's page as it was.
///
/// **Canary.** `image-share-all-canary` (every page shared): the data page
/// of the second space is the first space's frame.
#[test]
fn a_kept_image_shares_code_and_copies_the_rest() {
    let _g = start();
    let (pt, f) = loaded();
    let pages = image_frames::capture(pt, CODE_VA, END_VA, (0, 0), 64).expect("kept");
    assert_eq!((pages.pages(), pages.shared()), (4, 2));
    let pt2 = root();
    assert_eq!(image_frames::map_into(&pages, pt2), Some(4));
    for (va, frame) in [(CODE_VA, f[0]), (CODE2_VA, f[1])] {
        assert_eq!(azos_mm::vmm::translate_user(pt2, va, false), Some(frame), "code is shared");
        assert_eq!(azos_mm::vmm::page_getref(frame), 3, "first space, the cache, the second space");
    }
    for (va, frame) in [(RODATA_VA, f[2]), (DATA_VA, f[3])] {
        let copy = azos_mm::vmm::translate_user(pt2, va, false).expect("mapped");
        assert_ne!(copy, frame, "not shared");
        assert_eq!(bytes(copy), bytes(frame), "the same bytes");
    }
    assert_eq!(azos_mm::vmm::translate_user(pt2, RODATA_VA, true), None, "read-only stays read-only");
    let d2 = azos_mm::vmm::translate_user(pt2, DATA_VA, true).expect("data is writable");
    unsafe { *(azos_mm::addr::phys_to_virt(d2) as *mut u8) ^= 0xFF; }
    assert_ne!(bytes(d2)[0], bytes(f[3])[0], "a store to the copy is the copy's own");
}

#[test]
fn text_follows_each_bias() {
    let _g = start();
    let (pt, frames) = loaded();
    let addresses = |delta| [CODE_VA + delta, CODE2_VA + delta].into_iter();
    assert!(image_frames::capture_text(pt, [DATA_VA].into_iter(), 64).is_none());
    let pages = image_frames::capture_text(pt, addresses(0), 64).expect("kept text");
    assert!(pages.text_only());
    for bias in [PAGE_SIZE * 8, PAGE_SIZE * 31] {
        let other = root();
        assert_eq!(image_frames::map_text_into(&pages, other, addresses(bias)), Some(2));
        for (va, frame) in addresses(bias).zip(frames) {
            assert_eq!(azos_mm::vmm::translate_user(other, va, false), Some(frame));
            assert_eq!(azos_mm::vmm::translate_user(other, va, true), None);
        }
        assert_eq!(azos_mm::vmm::translate(other, CODE_VA), None);
        assert_eq!(azos_mm::vmm::translate(other, DATA_VA + bias), None);
        azos_mm::vmm::destroy_user_pagetable(other);
    }
    image_frames::release(pages);
    azos_mm::vmm::destroy_user_pagetable(pt);
}

/// **No frame a kept image shares is writable in any space that maps
/// it, and none can be made so.** Every writable page of the second space
/// is its own frame (count 0); a code page refuses a kernel write for the
/// task, a store fault (no copy-on-write break of code), `mprotect`'s
/// permission change.
///
/// **Canary.** `image-share-all-canary`: the data page is a shared frame
/// mapped writable.
#[test]
fn shared_text_is_never_writable() {
    let _g = start();
    let (pt, _) = loaded();
    let pages = image_frames::capture(pt, CODE_VA, END_VA, (0, 0), 64).expect("kept");
    let pt2 = root();
    assert_eq!(image_frames::map_into(&pages, pt2), Some(4));
    for va in (CODE_VA..END_VA).step_by(PAGE_SIZE) {
        if let Some(frame) = azos_mm::vmm::translate_user(pt2, va, true) {
            assert_eq!(azos_mm::vmm::page_getref(frame), 0, "a writable page at {va:#x} is shared");
        }
    }
    for va in [CODE_VA, CODE2_VA] {
        assert!(!azos_mm::vmm::user_write_would_be_permitted(pt2, va));
        assert!(azos_mm::vmm::handle_cow_fault(pt2, va).is_err());
        azos_mm::vmm::protect_user_range(pt2, va, va + PAGE_SIZE, true);
        azos_mm::vmm::set_user_range_write(pt2, va, va + PAGE_SIZE, true);
        assert_eq!(azos_mm::vmm::translate_user(pt2, va, true), None, "{va:#x} became writable");
        assert_eq!(azos_mm::vmm::translate_user(pt, va, true), None);
    }
}

/// **Releasing the kept image leaves what tasks map, and nothing leaks.**
/// The code frames survive the release while both spaces map them, and go
/// back with the last space; templates and the record frame go with the
/// release. At the end the allocator holds exactly what it held before.
#[test]
fn release_keeps_what_is_mapped_and_leaks_nothing() {
    let _g = start();
    let before = azos_mm::shim_pages_in_use();
    let (pt, f) = loaded();
    let pages = image_frames::capture(pt, CODE_VA, END_VA, (0, 0), 64).expect("kept");
    let pt2 = root();
    assert_eq!(image_frames::map_into(&pages, pt2), Some(4));
    image_frames::release(pages);
    assert_eq!(azos_mm::vmm::page_getref(f[0]), 2, "both spaces still map it");
    assert_eq!(bytes(f[0])[1], 1u8.wrapping_add(7), "and it still holds the code");
    azos_mm::vmm::destroy_user_pagetable(pt2);
    azos_mm::vmm::destroy_user_pagetable(pt);
    assert_eq!(azos_mm::shim_pages_in_use(), before, "every frame went back");
}

/// **A capture refuses an image over its frame budget, and keeps nothing.**
#[test]
fn a_capture_over_budget_keeps_nothing() {
    let _g = start();
    let (pt, _) = loaded();
    let used = azos_mm::shim_pages_in_use();
    assert!(image_frames::capture(pt, CODE_VA, END_VA, (0, 0), 4).is_none(), "4 pages + records > 4 frames");
    assert_eq!(azos_mm::shim_pages_in_use(), used);
}

/// **An image's zeroed pages are not kept**, whichever way the program they come from took them: the next one backs its own.
#[test]
fn zeroed_pages_are_not_kept() {
    let _g = start();
    let (pt, _) = loaded();
    let zero = (DATA_VA + PAGE_SIZE, DATA_VA + 9 * PAGE_SIZE);
    for va in (zero.0..zero.1).step_by(PAGE_SIZE) {
        azos_mm::vmm::map(pt, va, filled(0), rw()).unwrap();
    }
    let pages = image_frames::capture(pt, CODE_VA, zero.1, zero, 64).expect("kept");
    assert_eq!(pages.pages(), 4);
    let pt2 = root();
    assert_eq!(image_frames::map_into(&pages, pt2), Some(4));
    assert!(azos_mm::vmm::translate_user(pt2, zero.0, false).is_none());
    image_frames::release(pages);
    let room = ((zero.1 - CODE_VA) / PAGE_SIZE - 8 + 1) as u32;
    let kept = image_frames::capture(pt, CODE_VA, zero.1, zero, room).expect("they take no room either");
    image_frames::release(kept);
}

fn stamp(epoch: u64, id: u64) -> ContentStamp { ContentStamp { fs: 1, epoch, id, size: 4096 } }

/// **A kept image serves only its own unchanged bytes.** A lookup under a
/// later epoch (any write of the volume, a mount, an unmount) misses and
/// releases it; one pinned at the time goes with its last unpin.
///
/// **Canary.** `digest-cache-stale-canary` (the epoch is ignored): the old
/// frames serve the later epoch.
#[test]
fn kept_frames_follow_the_write_epoch() {
    host_needs!(image_cache::FRAME_BUDGET > 0, "CONFIG_EXEC_IMAGE_CACHE_KB=512");
    let _g = start();
    let before = azos_mm::shim_pages_in_use();
    let (pt, _) = loaded();
    let pages = image_frames::capture(pt, CODE_VA, END_VA, (0, 0), image_cache::FRAME_BUDGET).expect("kept");
    image_cache::keep_frames(&stamp(5, 3), &[7u8; 32], pages, KeptImage::default());
    assert_eq!(image_cache::frames_held(), (5, 1));
    let pin = image_cache::frames_for(&stamp(5, 3)).expect("the same bytes");
    assert_eq!(pin.digest, [7u8; 32]);
    assert!(image_cache::frames_for(&stamp(6, 3)).is_none(), "the volume was written since");
    assert_eq!(image_cache::frames_held().0, 5, "pinned: still held");
    drop(pin);
    assert_eq!(image_cache::frames_held(), (0, 0), "released by the last unpin");
    azos_mm::vmm::destroy_user_pagetable(pt);
    assert_eq!(azos_mm::shim_pages_in_use(), before);
}

/// A cached start seals RELRO and system-image call addresses in its own space.
#[test]
fn kept_frames_keep_their_seal() {
    host_needs!(image_cache::FRAME_BUDGET >= 6, "CONFIG_EXEC_IMAGE_CACHE_KB=512");
    use azos_image::elf_bounds::{ElfHeader, Slide, PT_GNU_RELRO, PT_LOAD};
    use crate::image_start_harness::{image_seals, load_elf_cached, seal_relro, LoadError};

    let _g = start();
    azos_mm::vmm::init(azos_mm::shim_arena_base(), PAGE_SIZE, 0..0).expect("a kernel root");
    let (pt, _) = loaded();
    let calls = (END_VA, END_VA + PAGE_SIZE);
    azos_mm::vmm::map(pt, calls.0, filled(5), rw()).unwrap();

    let mut elf = [0u8; 112];
    for (ph, kind) in elf.chunks_exact_mut(56).zip([PT_LOAD, PT_GNU_RELRO]) {
        ph[..4].copy_from_slice(&kind.to_le_bytes());
        ph[4..8].copy_from_slice(&6u32.to_le_bytes());
        ph[16..24].copy_from_slice(&(DATA_VA as u64).to_le_bytes());
        ph[40..48].copy_from_slice(&(PAGE_SIZE as u64).to_le_bytes());
    }
    let hdr = ElfHeader { e_type: 2, e_flags: 0, entry: CODE_VA as u64, phoff: 0, phentsize: 56, phnum: 2 };
    let relro = image_seals(&elf, hdr, true, Slide::default(), calls).unwrap();
    assert_eq!(relro, [(DATA_VA, END_VA), calls]);

    let pages = image_frames::capture(pt, CODE_VA, calls.1, (0, 0), image_cache::FRAME_BUDGET).expect("kept");
    image_cache::keep_frames(&stamp(5, 3), &[7u8; 32], pages, KeptImage {
        entry: CODE_VA as u64, brk: calls.1 as u64, stack: PAGE_SIZE, relro, ..KeptImage::default()
    });
    let pin = image_cache::frames_for(&stamp(5, 3)).expect("the same bytes");
    assert_eq!(pin.kept.relro, relro);
    let vdso = azos_abi::vdso::VDSO_USER_BASE;
    for (range, result) in [
        (pin.kept.relro, Ok(())),
        ([(0, 0); 2], Ok(())),
        ([(calls.1, calls.1 + PAGE_SIZE), (0, 0)], Err(LoadError::Image)),
    ] {
        let ctx = load_elf_cached(&pin.pages, &KeptImage { relro: range, ..pin.kept }).expect("cached image");
        let pt2 = ctx.user_pt as usize;
        let space = azos_mm::aspace::create(pt2).expect("address space");
        for va in [DATA_VA, calls.0] {
            assert!(azos_mm::vmm::translate_user_writable_nofault(pt2, va).is_some());
        }
        assert_eq!(seal_relro(space, &ctx, vdso), result);
        if result.is_ok() {
            for va in [DATA_VA, calls.0] {
                assert_eq!(azos_mm::vmm::translate_user_writable_nofault(pt2, va).is_none(), range == relro);
                assert_eq!(azos_mm::pager::sealed_overlaps(space, va, va + PAGE_SIZE), range == relro);
            }
        }
        assert!(azos_mm::aspace::destroy(space).is_empty());
    }
    drop(pin);
    image_cache::drop_frames();
    azos_mm::vmm::destroy_user_pagetable(pt);
}

/// **The table is bounded: past its slots the least recently used image
/// goes, and its frames with it.**
#[test]
fn exec_limits_frame_eviction() {
    let slots = azos_limits::EXEC_FRAME_SLOTS;
    host_needs!(image_cache::FRAME_BUDGET >= 5 * (slots as u32 + 1), "CONFIG_EXEC_IMAGE_CACHE_KB=512+CONFIG_EXEC_FRAME_SLOTS=8");
    let _g = start();
    let (pt, _) = loaded();
    for id in 0..=slots as u64 {
        if id == 2 { assert!(image_cache::frames_for(&stamp(9, 0)).is_some()); }
        let pages = image_frames::capture(pt, CODE_VA, END_VA, (0, 0), 64).expect("kept");
        image_cache::keep_frames(&stamp(9, id), &[id as u8; 32], pages, KeptImage::default());
    }
    assert_eq!(image_cache::frames_held(), (5 * slots as u32, slots));
    assert!(image_cache::frames_for(&stamp(9, 1)).is_none(), "1 was the least recently used");
    assert!(image_cache::frames_for(&stamp(9, 0)).is_some(), "0 was touched");
    image_cache::drop_frames();
    assert_eq!(image_cache::frames_held(), (0, 0));
}

/// Can this configuration keep the image of `loaded` and watch its four pages?
fn watches() -> bool {
    image_cache::FRAME_BUDGET >= 5 && azos_limits::MM_IMMUTABLE_MAX >= 4 && azos_limits::MM_SCRUB_FRAMES > 0 && azos_limits::MM_RETIRE_MAX > 0
}

/// **A kept page that changed in memory starts no more programs.** The scrub finds the flipped bit, the image is
/// dropped at the next lookup and the frame never returns to the allocator.
///
/// Mutants `kept-image-changed-served`, `kept-image-unwatched`.
#[test]
fn changed_kept_frame_drops_image() {
    host_needs!(watches(), "CONFIG_EXEC_IMAGE_CACHE_KB=512+CONFIG_MM_IMMUTABLE_MAX=256+CONFIG_MM_SCRUB_FRAMES=16+CONFIG_MM_RETIRE_MAX=256");
    let _g = start();
    let before = azos_mm::shim_pages_in_use();
    let (pt, f) = loaded();
    let pages = image_frames::capture(pt, CODE_VA, END_VA, (0, 0), image_cache::FRAME_BUDGET).expect("kept");
    image_cache::keep_frames(&stamp(5, 3), &[7u8; 32], pages, KeptImage::default());
    assert_eq!(azos_mm::scrub::check_immutable(16, |_| panic!("nothing changed")), 4);
    assert!(image_cache::frames_for(&stamp(5, 3)).is_some());

    // SAFETY: the arena frame under the first code page; no reference to it is live.
    unsafe { *(azos_mm::addr::phys_to_virt(f[0]) as *mut u8) ^= 1 };
    let mut hit = Vec::new();
    azos_mm::scrub::check_immutable(16, |p| hit.push(p));
    assert_eq!(hit, [f[0]]);
    assert!(image_cache::frames_for(&stamp(5, 3)).is_none(), "the file is read again");
    assert_eq!(image_cache::frames_held(), (0, 0));
    azos_mm::vmm::destroy_user_pagetable(pt);
    assert!(azos_mm::pmm::is_retired(f[0]) && !azos_mm::pmm::is_retired(f[1]));
    assert_eq!(azos_mm::shim_pages_in_use(), before + 1, "only the retired frame stays out");
}

/// **A kept image says which sealed window it was mapped over**: a kernel maps more than one. The window's frames are not kept.
///
/// Mutant `kept-image-window-lost`.
#[cfg(feature = "sealed")]
#[test]
fn kept_image_names_its_window() {
    let _g = start();
    let (pt, _) = loaded();
    let plain = image_frames::capture(pt, CODE_VA, END_VA, (0, 0), 64).expect("kept");
    assert_eq!(plain.sealed_at(), None);
    let _other = azos_mm::sealed::seal(&[1; PAGE_SIZE], false).expect("sealed");
    let run = azos_mm::sealed::seal(&[2; 2 * PAGE_SIZE], false).expect("sealed");
    azos_mm::sealed::map(run, pt, END_VA).expect("mapped");
    let client = image_frames::capture(pt, CODE_VA, END_VA + 2 * PAGE_SIZE, (0, 0), 64).expect("kept");
    assert_eq!((client.sealed_at(), client.frames_held()), (Some(run.pa), plain.frames_held()));
    image_frames::release(client);
    image_frames::release(plain);
    azos_mm::vmm::destroy_user_pagetable(pt);
}

/// **A run that is not sealed in the end gives its frames back**: the other part of its image did not fit, or its own bytes did not.
///
/// Mutant `sealed-draft-leaked`.
#[cfg(feature = "sealed")]
#[test]
fn unsealed_run_returns_its_frames() {
    let _g = start();
    let before = azos_mm::shim_pages_in_use();
    let written = azos_mm::sealed::draft(2, false, |run| {
        run.fill(7);
        true
    });
    assert!(written.is_some() && azos_mm::shim_pages_in_use() == before + 2);
    drop(written);
    assert_eq!(azos_mm::shim_pages_in_use(), before);
    assert!(azos_mm::sealed::draft(2, true, |_| false).is_none());
    assert_eq!(azos_mm::shim_pages_in_use(), before);
}

/// **The parts of an image are kept together or not at all**: with a slot short, the first ones do not stay.
///
/// Mutant `sealed-slots-one-by-one`.
#[cfg(feature = "sealed")]
#[test]
fn short_slots_keep_no_part() {
    use azos_mm::sealed::{draft, seal_all, MAX_RUNS};
    let _g = start();
    let before = azos_mm::shim_pages_in_use();
    let parts: [_; MAX_RUNS + 1] = core::array::from_fn(|_| draft(1, false, |_| true).expect("a frame"));
    assert_eq!(azos_mm::shim_pages_in_use(), before + MAX_RUNS + 1);
    assert!(seal_all(parts).is_none());
    assert_eq!(azos_mm::shim_pages_in_use(), before);
}

/// **The text of a sealed run is guarded when its image asks for it, and its data never is.** Nothing else of the page changes.
#[test]
fn sealed_text_takes_the_guard() {
    use azos_mm::sealed::{perms, Run};
    let run = |exec| Run { pa: 0, pages: 1, exec };
    assert_eq!((perms(&run(true), false), perms(&run(true), true)), (rx(), PagePerms { guarded: true, ..rx() }));
    assert_eq!((perms(&run(false), false), perms(&run(false), true)), (ro(), ro()));
}

/// **The loader stores nothing in a sealed page, whatever address it computed.** A relocation needs a page the program can write;
/// the bytes of a segment also go into its text, never into a frame programs share.
///
/// Mutants `loader-store-unasked`, `segment-fill-shared`.
#[cfg(feature = "sealed")]
#[test]
fn sealed_page_refuses_the_loader() {
    use azos_mm::uaccess::{copy_to_unpublished, fill_segment};
    let _g = start();
    let (pt, f) = loaded();
    let run = azos_mm::sealed::seal(&[2; PAGE_SIZE], false).expect("sealed");
    azos_mm::sealed::map(run, pt, END_VA).expect("mapped");
    let word = [0x5a; 8];
    assert!(copy_to_unpublished(pt, DATA_VA, &word).is_some() && bytes(f[3])[..8] == word);
    for va in [CODE_VA, RODATA_VA, END_VA, END_VA - 4] {
        assert!(copy_to_unpublished(pt, va, &word).is_none(), "{va:#x}");
    }
    assert!(fill_segment(pt, CODE_VA + 8, &word).is_some() && bytes(f[0])[8..16] == word);
    assert!(fill_segment(pt, END_VA, &word).is_none() && fill_segment(pt, END_VA - 4, &word).is_none());
    assert_eq!(bytes(run.pa), [2; PAGE_SIZE]);
    azos_mm::vmm::destroy_user_pagetable(pt);
}

/// **The frames of a dropped image are nobody's to watch.** Their next holder writes them freely.
///
/// Mutant `kept-image-still-watched`.
#[test]
fn dropped_image_is_not_watched() {
    host_needs!(watches(), "CONFIG_EXEC_IMAGE_CACHE_KB=512+CONFIG_MM_IMMUTABLE_MAX=256+CONFIG_MM_SCRUB_FRAMES=16+CONFIG_MM_RETIRE_MAX=256");
    let _g = start();
    let (pt, _) = loaded();
    let pages = image_frames::capture(pt, CODE_VA, END_VA, (0, 0), image_cache::FRAME_BUDGET).expect("kept");
    image_cache::keep_frames(&stamp(5, 3), &[7u8; 32], pages, KeptImage::default());
    image_cache::drop_frames();
    assert_eq!(azos_mm::scrub::check_immutable(16, |_| panic!("not an image's any more")), 0);
    azos_mm::vmm::destroy_user_pagetable(pt);
}
