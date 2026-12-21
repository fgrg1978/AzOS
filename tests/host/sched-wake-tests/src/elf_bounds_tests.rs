// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! ELF segment bounds checks of the loader.

use super::elf_bounds::{
    check_exec_headers, check_page_sharing, check_pt_load, page_up, seg_perms, SegCheck, SegLimits,
    SegPerms, SegReject,
};

/// The real limits, spelled out because this crate cannot depend on
/// `azos_mm` (RISC-V CSRs) or `azos_sched` (ditto).
///
/// `guard_limit` is `vmm::USER_GUARD_LIMIT`, `low_max` is
/// `process::USER_LOW_MAX`, `page_size` is `mmu::PAGE_SIZE`. If any of
/// those three moves, `real_images_still_load` below is what should fail
/// first — it replays the segment tables measured off the actual binaries.
const LIM: SegLimits = SegLimits {
    guard_limit: 0x1_0000,
    low_max: 0x0200_0000,
    page_size: 4096,
};

/// A well-formed segment, to be perturbed one field at a time.
fn ok(p_vaddr: usize, p_memsz: usize) -> SegCheck {
    check_pt_load(0x1000, p_vaddr, p_memsz, p_memsz, 0x10_0000, 0, LIM)
}

fn reject_of(c: SegCheck) -> SegReject {
    match c {
        SegCheck::Reject(r) => r,
        other => panic!("expected a rejection, got {:?}", other),
    }
}

fn range_of(c: SegCheck) -> (usize, usize) {
    match c {
        SegCheck::Load(r) => (r.va_start, r.va_end),
        other => panic!("expected the segment to load, got {:?}", other),
    }
}

// ── The lower bound itself ──────────────────────────────────────────

#[test]
fn page_zero_is_refused() {
    // The whole point of the encargo: a legal ELF can name p_vaddr = 0,
    // and before this the loader mapped it, which made the null guard in
    // handle_demand_fault/handle_cow_fault meaningless for that process.
    assert_eq!(reject_of(ok(0, 0x1000)), SegReject::NullGuard);
}

#[test]
fn just_below_the_guard_limit_is_refused() {
    assert_eq!(reject_of(ok(0xFFFF, 1)), SegReject::NullGuard);
    assert_eq!(reject_of(ok(0xF000, 0x1000)), SegReject::NullGuard);
}

#[test]
fn exactly_the_guard_limit_still_loads() {
    // The single most dangerous off-by-one in this change. 0x10000 is
    // both USER_GUARD_LIMIT and the min PT_LOAD p_vaddr of every one of
    // the 12 binaries in $AZOS_OUT/build/. A `<=` here bricks all of userspace,
    // and with QEMU off the table this assertion is the only thing
    // standing between that and a commit.
    assert_eq!(range_of(ok(0x1_0000, 0x1000)), (0x1_0000, 0x1_1000));
}

#[test]
fn just_above_the_guard_limit_still_loads() {
    assert_eq!(range_of(ok(0x1_0001, 1)), (0x1_0000, 0x1_1000));
}

#[test]
fn a_segment_ending_inside_the_guard_cannot_exist() {
    // p_vaddr is the only lower bound needed: memsz only ever grows the
    // range upwards, so no accepted segment can reach below the guard.
    for va in [0x1_0000usize, 0x1_0001, 0x2_0000] {
        let (start, _) = range_of(ok(va, 1));
        assert!(start >= LIM.guard_limit, "va_start {:#x} below the guard", start);
    }
}

// ── Upper bound and overflow ────────────────────────────────────────

#[test]
fn the_low_max_ceiling_is_exclusive_for_the_start() {
    assert_eq!(reject_of(ok(LIM.low_max, 1)), SegReject::StartAboveLowMax);
    assert_eq!(reject_of(ok(LIM.low_max + 1, 1)), SegReject::StartAboveLowMax);
}

#[test]
fn the_low_max_ceiling_is_inclusive_for_the_end() {
    // A segment may end exactly at the ceiling.
    let (_, end) = range_of(ok(LIM.low_max - 0x1000, 0x1000));
    assert_eq!(end, LIM.low_max);
    assert_eq!(
        reject_of(ok(LIM.low_max - 0x1000, 0x1001)),
        SegReject::EndOutOfRange
    );
}

#[test]
fn memsz_overflow_rejects_instead_of_panicking() {
    // overflow-checks = true + panic = abort: an unchecked p_vaddr +
    // p_memsz here is a board reset driven by a file on a FAT volume.
    assert_eq!(reject_of(ok(0x1_0000, usize::MAX)), SegReject::EndOutOfRange);
    assert_eq!(
        reject_of(ok(0x1_0000, usize::MAX - 0x1_0000)),
        SegReject::EndOutOfRange
    );
}

#[test]
fn an_absurd_vaddr_is_caught_by_the_ceiling_not_by_arithmetic() {
    assert_eq!(reject_of(ok(usize::MAX, 1)), SegReject::StartAboveLowMax);
    assert_eq!(reject_of(ok(usize::MAX, usize::MAX)), SegReject::StartAboveLowMax);
}

// ── File-range bounds ───────────────────────────────────────────────

#[test]
fn filesz_over_memsz_is_refused() {
    let c = check_pt_load(0x1000, 0x1_0000, 0x2000, 0x1000, 0x10_0000, 0, LIM);
    assert_eq!(reject_of(c), SegReject::FileSizeOverMemSize);
}

#[test]
fn a_file_range_past_the_blob_is_refused() {
    let c = check_pt_load(0xF000, 0x1_0000, 0x2000, 0x2000, 0x10_000, 0, LIM);
    assert_eq!(reject_of(c), SegReject::FileRangeOutOfBlob);
}

#[test]
fn an_offset_overflow_rejects_instead_of_panicking() {
    let c = check_pt_load(usize::MAX, 0x1_0000, 0x1000, 0x1000, 0x10_0000, 0, LIM);
    assert_eq!(reject_of(c), SegReject::FileRangeOutOfBlob);
}

// ── Segment ordering (the invariant the reuse branch documented) ─────

#[test]
fn a_descending_segment_is_refused() {
    // Header order, not vaddr order, drives the loop. An image whose
    // second PT_LOAD sits below the first used to be loaded anyway, and
    // its file bytes rewrote the first segment's already-mapped page.
    let c = check_pt_load(0x1000, 0x1_0000, 0x100, 0x100, 0x10_0000, 0x1_1000, LIM);
    assert_eq!(reject_of(c), SegReject::Descending);
}

#[test]
fn a_segment_starting_exactly_at_the_previous_end_is_allowed() {
    // Not hypothetical: companion_client, gpio_drv, ipctest, reflex and
    // uhello all have .rodata starting at exactly .text's end byte.
    // A `>` here instead of `>=` would reject 5 of the 12 real images.
    let c = check_pt_load(0x1c72, 0x1_0c72, 0x1b3, 0x1b3, 0x10_0000, 0x1_0c72, LIM);
    assert!(matches!(c, SegCheck::Load(_)), "got {:?}", c);
}

#[test]
fn segments_sharing_a_page_but_not_a_byte_are_allowed() {
    let c = check_pt_load(0x1b48, 0x1_0b48, 0x849, 0x849, 0x10_0000, 0x1_0b44, LIM);
    let (start, end) = range_of(c);
    assert_eq!((start, end), (0x1_0000, 0x1_2000));
}

// ── Empty segments ──────────────────────────────────────────────────

#[test]
fn a_zero_memsz_segment_is_skipped_not_rejected() {
    // Deliberate, and it is why the null-guard check sits after it: a
    // PT_LOAD with p_memsz = 0 maps nothing at all, so even p_vaddr = 0
    // is inert. Rejecting it would refuse images that are merely odd.
    assert_eq!(check_pt_load(0, 0, 0, 0, 0, 0, LIM), SegCheck::Empty);
    assert_eq!(check_pt_load(0, usize::MAX, 0, 0, 0, 0, LIM), SegCheck::Empty);
}

// ── Page rounding ───────────────────────────────────────────────────

#[test]
fn page_up_saturates_instead_of_wrapping() {
    assert_eq!(page_up(0, 4096), 0);
    assert_eq!(page_up(1, 4096), 4096);
    assert_eq!(page_up(4096, 4096), 4096);
    assert_eq!(page_up(usize::MAX, 4096), usize::MAX & !4095);
}

#[test]
fn an_unaligned_segment_maps_from_its_page_base() {
    let (start, end) = range_of(ok(0x1_0b48, 0x849));
    assert_eq!((start, end), (0x1_0000, 0x1_2000));
}

// ── Nothing in this range may panic ─────────────────────────────────

#[test]
fn no_input_anywhere_near_the_threshold_panics() {
    // A panic under this profile is a board reset, and `exec` is
    // reachable from ring 3, so "returns something" is the assertion.
    let interesting = [
        0usize, 1, 0xFFF, 0x1000, 0xFFFF, 0x1_0000, 0x1_0001,
        LIM.low_max - 1, LIM.low_max, LIM.low_max + 1,
        usize::MAX / 2, usize::MAX - 1, usize::MAX,
    ];
    let mut loaded = 0;
    let mut rejected = 0;
    for &va in &interesting {
        for &memsz in &interesting {
            for &filesz in &interesting {
                for &off in &interesting {
                    match check_pt_load(off, va, filesz, memsz, 0x10_0000, 0, LIM) {
                        SegCheck::Load(_) => loaded += 1,
                        _ => rejected += 1,
                    }
                }
            }
        }
    }
    assert_eq!(loaded + rejected, interesting.len().pow(4));
    assert!(loaded > 0, "the sweep must exercise the accepting path too");
}

#[test]
fn every_prev_seg_end_is_survivable() {
    for &prev in &[0usize, 0x1_0000, LIM.low_max, usize::MAX] {
        let _ = check_pt_load(0x1000, 0x1_0000, 0x100, 0x100, 0x10_0000, prev, LIM);
    }
}

// ── Regression: the real images must still load ─────────────────────

/// Every PT_LOAD of every ELF in `$AZOS_OUT/build/`, read off the files with a
/// program-header parser (`p_offset, p_vaddr, p_filesz, p_memsz`).
/// Grouped per image so the ordering check sees the real sequence.
const REAL_IMAGES: &[(&str, &[(usize, usize, usize, usize)])] = &[
    ("abitest",      &[(0x1000, 0x10000, 0xb44, 0xb44), (0x1b48, 0x10b48, 0x849, 0x849), (0x3000, 0x12000, 0x0, 0x8)]),
    ("companion_client", &[(0x1000, 0x10000, 0xc72, 0xc72), (0x1c72, 0x10c72, 0x1b3, 0x1b3)]),
    ("captest",      &[(0x1000, 0x10000, 0x3dc, 0x3dc), (0x13e0, 0x103e0, 0x1a5, 0x1a5), (0x2000, 0x11000, 0x0, 0x4)]),
    ("gpio_drv",     &[(0x1000, 0x10000, 0x15a, 0x15a), (0x115a, 0x1015a, 0x46, 0x46)]),
    ("hello",        &[(0x1000, 0x10000, 0x35, 0x35)]),
    ("ipctest",      &[(0x1000, 0x10000, 0x1cfa, 0x1cfa), (0x2d00, 0x11d00, 0xa2c, 0xa2c), (0x4000, 0x13000, 0x8, 0xd0)]),
    ("ipctest2",     &[(0x1000, 0x10000, 0x1860, 0x1860), (0x2860, 0x11860, 0x827, 0x827), (0x4000, 0x13000, 0x8, 0xc8)]),
    ("latbench",     &[(0x1000, 0x10000, 0x48c, 0x48c), (0x1490, 0x10490, 0x284, 0x284)]),
    ("reflex",       &[(0x1000, 0x10000, 0x1f0, 0x1f0), (0x11f0, 0x101f0, 0xbb, 0xbb)]),
    ("syscall_test", &[(0x1000, 0x10000, 0xe7, 0xe7)]),
    ("uhello",       &[(0x1000, 0x10000, 0x34, 0x34), (0x1034, 0x10034, 0x24, 0x24)]),
];

#[test]
fn real_images_still_load() {
    // The bound is only as good as the fact that it costs nothing. If a
    // future edit tightens `guard_limit`, moves `low_max`, or turns the
    // ordering check into `>`, this is what says which binaries died.
    for (name, segs) in REAL_IMAGES {
        let mut prev_seg_end = 0usize;
        for &(off, va, filesz, memsz) in *segs {
            let blob_len = off + filesz + 0x1000; // every real p_offset is in range
            match check_pt_load(off, va, filesz, memsz, blob_len, prev_seg_end, LIM) {
                SegCheck::Load(r) => prev_seg_end = r.seg_end,
                other => panic!("{}: segment at {:#x} refused: {:?}", name, va, other),
            }
        }
    }
}

/// A page two segments share took the union of their
/// permissions, so `.rodata` on the last `.text` page was executable.
/// A segment that starts on the page the previous one ends on, mapped
/// differently, refuses the image: code then rodata, rodata then data,
/// code then data. Canary `elf-mixed-page-canary` (gate row): accepted.
#[test]
fn a_page_shared_by_segments_mapped_differently_is_refused() {
    use SegPerms::*;
    let p = LIM.page_size;
    // .text 0x10000..0x10100 (RX), .rodata from 0x10100 (R): one page.
    assert_eq!(check_page_sharing(0x10100, Some(ReadExec), 0x10100, ReadOnly, p),
               Err(SegReject::SharedPageMixedPerms));
    // A gap inside the page is still the same page.
    assert_eq!(check_page_sharing(0x10100, Some(ReadExec), 0x10ff8, ReadOnly, p),
               Err(SegReject::SharedPageMixedPerms));
    assert_eq!(check_page_sharing(0x11391, Some(ReadOnly), 0x11394, ReadWrite, p),
               Err(SegReject::SharedPageMixedPerms));
    assert_eq!(check_page_sharing(0x10850, Some(ReadExec), 0x10850, ReadWrite, p),
               Err(SegReject::SharedPageMixedPerms));
    assert_eq!(check_page_sharing(0x10850, Some(ReadWrite), 0x10900, ReadExec, p),
               Err(SegReject::SharedPageMixedPerms));
}

/// What the refusal leaves alone: the first segment; a segment on the
/// next page at the same offset (the layout `user*.ld`, lld and GNU ld
/// produce); a previous segment that ends exactly on a page boundary;
/// two segments mapped alike sharing a page.
#[test]
fn segments_on_pages_of_their_own_or_mapped_alike_load() {
    use SegPerms::*;
    let p = LIM.page_size;
    assert_eq!(check_page_sharing(0, None, 0x10000, ReadExec, p), Ok(()));
    assert_eq!(check_page_sharing(0x10850, Some(ReadExec), 0x11850, ReadOnly, p), Ok(()));
    assert_eq!(check_page_sharing(0x11000, Some(ReadExec), 0x11000, ReadOnly, p), Ok(()));
    assert_eq!(check_page_sharing(0x100e000, Some(ReadWrite), 0x100e090, ReadWrite, p), Ok(()));
    assert_eq!(check_page_sharing(0x10850, Some(ReadOnly), 0x10900, ReadOnly, p), Ok(()));
}

/// GR3: an executable segment over the ELF/program headers is the
/// program-header signature of `.rodata` folded into the text segment.
/// The 16 KiB `lxhello` linked `--no-rosegment` (one RX segment from
/// file offset 0, headers end 0x120) is refused; so is GNU ld's default
/// riscv64/aarch64 text segment (offset 0, R E). Canary: Kconfig
/// ELF_REFUSE_EXEC_HEADERS off (the loader skips the check).
#[test]
fn an_executable_segment_over_the_headers_is_refused() {
    assert_eq!(check_exec_headers(5, 0, 0x96c4, 0x120), Err(SegReject::ExecMapsHeaders));
    // One byte of the program header table is enough.
    assert_eq!(check_exec_headers(5, 0x11f, 0x100, 0x120), Err(SegReject::ExecMapsHeaders));
    // PF_R absent changes nothing: the loader maps it read-execute.
    assert_eq!(check_exec_headers(1, 0, 0x100, 0x40), Err(SegReject::ExecMapsHeaders));
}

/// What it leaves alone: lld's default layout (headers and `.rodata` in
/// the R segment at offset 0, text from 0xd88, every native image's); a
/// layout with text from exactly the end of the headers, which sit in no
/// segment (the 16/64 KiB images' old linker script); a read-only or
/// writable segment over the headers;
/// an executable segment with no file bytes.
#[test]
fn segments_clear_of_the_headers_or_not_executable_load() {
    assert_eq!(check_exec_headers(4, 0, 0xd88, 0x120), Ok(()));
    assert_eq!(check_exec_headers(5, 0xd88, 0x8974, 0x120), Ok(()));
    assert_eq!(check_exec_headers(5, 0x120, 0x8000, 0x120), Ok(()));
    assert_eq!(check_exec_headers(5, 0x1000, 0x35, 0x120), Ok(()));
    assert_eq!(check_exec_headers(6, 0, 0x100, 0x120), Ok(()));
    assert_eq!(check_exec_headers(7, 0, 0x100, 0x120), Ok(()));
    assert_eq!(check_exec_headers(5, 0, 0, 0x120), Ok(()));
}

/// The mapping class of a header: writable is never executable, and
/// read-only (with or without PF_R) is never executable.
#[test]
fn seg_perms_is_wx_both_ways() {
    assert_eq!(seg_perms(7), SegPerms::ReadWrite);
    assert_eq!(seg_perms(6), SegPerms::ReadWrite);
    assert_eq!(seg_perms(5), SegPerms::ReadExec);
    assert_eq!(seg_perms(1), SegPerms::ReadExec);
    assert_eq!(seg_perms(4), SegPerms::ReadOnly);
    assert_eq!(seg_perms(0), SegPerms::ReadOnly);
}

#[test]
fn every_real_image_starts_exactly_at_the_guard_limit() {
    // The measurement the threshold was chosen from, kept as an
    // assertion instead of a claim in a comment.
    for (name, segs) in REAL_IMAGES {
        let min_va = segs.iter().map(|s| s.1).min().unwrap();
        assert_eq!(min_va, LIM.guard_limit, "{} no longer starts at the guard limit", name);
    }
}
