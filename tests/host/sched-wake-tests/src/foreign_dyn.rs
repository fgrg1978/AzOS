// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A foreign static PIE (`ET_DYN`, no interpreter, linked from address 0) is
//! loaded at the fixed base of the Linux personality
//! (`elf_bounds::load_slide`, `DynPlacement`). Canaries: `lx-dyn-bias-canary`
//! (no bias), `elf-span-mmap-canary` (the mmap area leaves the ceiling).

use super::elf_walk::{image, params, Ph};
use azos_image::{at, image_aux, image_aux_at, layout_initial_stack};
use super::elf_bounds::{
    load_slide, parse_header, span_ceiling, DynPlacement, ImageParams, SegReject, SegWalk, Segment, Slide, WalkEnd, WalkReject,
    EM_AARCH64, EM_RISCV, EM_X86_64, ET_DYN, ET_EXEC, PT_LOAD, PT_NOTE,
};

const MACHINES: [u16; 3] = [EM_RISCV, EM_AARCH64, EM_X86_64];
const R: u32 = 4;
const RX: u32 = 5;
const RW: u32 = 6;
const BASE: usize = 0x40_0000;
const MMAP_FLOOR: usize = 0x0200_0000;
const STACK_FLOOR: usize = 0x7000_0000;
const VDSO: usize = 0x2000_0000;

fn placed(m: u16, ceiling: usize) -> ImageParams {
    ImageParams { foreign_dyn: Some(DynPlacement { base: BASE, ceiling }), ..params(m, true) }
}

fn walk(img: &[u8], m: u16, p: ImageParams) -> (Vec<Result<Segment, WalkReject>>, WalkEnd) {
    let hdr = parse_header(img, m).expect("the header parses");
    let mut w = SegWalk::new(img, img.len(), hdr, p);
    let segs: Vec<_> = (&mut w).collect();
    (segs, w.finish())
}

/// Headers and read-only data at 0, text at 0x1000 (entry 0x1010), data at 0x2000: the shape of a linked static PIE.
const PIE_PHS: [Ph; 3] = [
    (PT_LOAD, R, 0, 0, 0x400, 0x400),
    (PT_LOAD, RX, 0x1000, 0x1000, 0x100, 0x100),
    (PT_LOAD, RW, 0x2000, 0x2000, 0x100, 0x100),
];

fn pie(m: u16, et: u16, phs: &[Ph]) -> Vec<u8> {
    let mut img = image(m, 0x1010, phs, 0x3000);
    img[16..18].copy_from_slice(&et.to_le_bytes());
    img
}

fn ok(segs: &[Result<Segment, WalkReject>]) -> Vec<Segment> {
    segs.iter().map(|s| s.expect("accepted")).collect()
}

/// **A foreign `ET_DYN` linked from 0 loads at the base**, every segment and the entry shifted.
///
/// **Canary.** `lx-dyn-bias-canary`: no bias, the image is refused at the null guard.
#[test]
fn pie_loads_above_the_guard() {
    for m in MACHINES {
        let img = pie(m, ET_DYN, &PIE_PHS);
        let (segs, end) = walk(&img, m, placed(m, MMAP_FLOOR));
        let vaddrs: Vec<usize> = ok(&segs).iter().map(|s| s.vaddr).collect();
        assert_eq!(vaddrs, [BASE, BASE + 0x1000, BASE + 0x2000]);
        assert_eq!(ok(&segs)[1].range.va_start, BASE + 0x1000);
        assert_eq!((end.slide.own, end.entry, end.entry_ok), (BASE, BASE as u64 + 0x1010, true));
        assert_eq!(load_slide(&img, parse_header(&img, m).unwrap(), &placed(m, MMAP_FLOOR)), Ok(Slide::whole(BASE)));
    }
}

/// **Without the personality's placement the image stays refused at the guard**, as it is today.
#[test]
fn pie_without_base_refused() {
    for m in MACHINES {
        let img = pie(m, ET_DYN, &PIE_PHS);
        assert_eq!(walk(&img, m, params(m, true)).0, vec![Err(WalkReject::Segment(SegReject::NullGuard))]);
    }
}

/// **AT_PHDR and AT_ENTRY carry the bias; AT_BASE stays 0.**
///
/// A mutation that leaves the bias out of `image_aux_at` makes the entry or the headers name unmapped addresses.
#[test]
fn pie_entry_gets_the_bias() {
    let m = EM_RISCV;
    let img = pie(m, ET_DYN, &PIE_PHS);
    let end = walk(&img, m, placed(m, MMAP_FLOOR)).1;
    let aux = image_aux_at(&img, 4096, end.slide.own as u64).unwrap();
    assert_eq!((aux.phdr, aux.entry), (BASE as u64 + 64, BASE as u64 + 0x1010));
    assert_eq!(aux.entry, end.entry, "the loader starts the task where the vector says");
    let unbiased = image_aux(&img, 4096).unwrap();
    assert_eq!((unbiased.phdr, unbiased.entry), (64, 0x1010));

    let (base, mut out) = (0x7000_0000u64, vec![0u8; 4096]);
    let sp = layout_initial_stack(&mut out, base, b"", 0, b"", 0, &[0; 16], &aux).unwrap();
    let words: Vec<u64> = out[(sp - base) as usize..].chunks_exact(8).map(|w| u64::from_le_bytes(w.try_into().unwrap())).collect();
    let pairs = &words[3..];
    let find = |k: u64| pairs.chunks_exact(2).find(|p| p[0] == k).map(|p| p[1]);
    assert_eq!(find(at::ENTRY), Some(BASE as u64 + 0x1010));
    assert_eq!(find(at::PHDR), Some(BASE as u64 + 64));
    assert_eq!(find(at::BASE), Some(0), "the program relocates itself: no interpreter base");
}

/// **The whole span is checked before the first segment is mapped**: a later segment over the stack region refuses the image at its first step.
///
/// A mutation that checks segments one at a time accepts the first and refuses a later one by another reason.
#[test]
fn pie_span_over_stack_refused() {
    for m in MACHINES {
        let phs = [PIE_PHS[0], PIE_PHS[1], (PT_LOAD, RW, 0x2000, 0xC0_0000, 0x100, 0x2_0000)];
        let img = pie(m, ET_DYN, &phs);
        let low_stack = span_ceiling(MMAP_FLOOR, 0x0100_0000, VDSO);
        assert_eq!(walk(&img, m, placed(m, low_stack)).0, vec![Err(WalkReject::Segment(SegReject::Span))]);
        let fits = walk(&img, m, placed(m, span_ceiling(MMAP_FLOOR, STACK_FLOOR, VDSO))).0;
        assert!(fits.iter().all(|s| s.is_ok()), "the same image fits under a higher stack");
    }
}

/// **The span stops at the Linux mmap area**, whatever the stack and the vDSO allow.
///
/// **Canary.** `elf-span-mmap-canary`: the mmap area leaves the ceiling.
#[test]
fn pie_span_over_mmap_refused() {
    for m in MACHINES {
        let phs = [PIE_PHS[0], PIE_PHS[1], (PT_LOAD, RW, 0x2000, 0xC0_0000, 0x100, 0x2_0000)];
        let img = pie(m, ET_DYN, &phs);
        let ceiling = span_ceiling(0x0100_0000, STACK_FLOOR, VDSO);
        assert_eq!(ceiling, 0x0100_0000);
        assert_eq!(walk(&img, m, placed(m, ceiling)).0, vec![Err(WalkReject::Segment(SegReject::Span))]);
    }
}

/// **A span that wraps, or that sits under the guard once placed, is refused**, not summed into a small one.
#[test]
fn pie_span_overflow_refused() {
    for m in MACHINES {
        for phs in [
            vec![PIE_PHS[0], (PT_LOAD, RW, 0x2000, u64::MAX - 0x100, 0x100, 0x1000)],
            vec![(PT_LOAD, R, 0, 0, 0x400, usize::MAX as u64)],
        ] {
            let img = pie(m, ET_DYN, &phs);
            assert_eq!(walk(&img, m, placed(m, MMAP_FLOOR)).0, vec![Err(WalkReject::Segment(SegReject::Span))]);
        }
        let mut low = placed(m, MMAP_FLOOR);
        low.foreign_dyn = Some(DynPlacement { base: 0x8000, ceiling: MMAP_FLOOR });
        let img = pie(m, ET_DYN, &PIE_PHS);
        assert_eq!(walk(&img, m, low).0, vec![Err(WalkReject::Segment(SegReject::Span))], "a base under the guard");
    }
}

fn native_pie(m: u16) -> Vec<u8> {
    let mut phs = PIE_PHS.to_vec();
    phs.push((PT_NOTE, R, 0x2800, 0, 24, 24));
    let mut img = pie(m, ET_DYN, &phs);
    let at = 0x2800;
    img[at..at + 4].copy_from_slice(&5u32.to_le_bytes());
    img[at + 4..at + 8].copy_from_slice(&4u32.to_le_bytes());
    img[at + 8..at + 12].copy_from_slice(&0x4157u32.to_le_bytes());
    img[at + 12..at + 17].copy_from_slice(b"AZOS\0");
    img[at + 20..at + 24].copy_from_slice(&azos_abi::version::Version::new(1, 3).to_word().to_le_bytes());
    img
}

/// **A native `ET_DYN` is not placed by the walk**, even linked under the guard: it keeps its link base until its own loader places it.
#[test]
fn native_dyn_keeps_its_base() {
    for m in MACHINES {
        let img = native_pie(m);
        let (segs, end) = walk(&img, m, placed(m, MMAP_FLOOR));
        assert_eq!(segs.first(), Some(&Err(WalkReject::Segment(SegReject::NullGuard))));
        assert_eq!(load_slide(&img, parse_header(&img, m).unwrap(), &placed(m, MMAP_FLOOR)), Ok(Slide::default()));
        assert_eq!(end.slide.own, 0);
        let above = pie(m, ET_DYN, &[(PT_LOAD, RX, 0x1000, 0x20_1000, 0x100, 0x100)]);
        assert_eq!(walk(&above, m, placed(m, MMAP_FLOOR)).1.slide.own, 0, "a foreign image linked above the guard keeps its address");
    }
}

/// **Only `ET_DYN` is placed**: a fixed-address image linked under the guard is refused as it was.
#[test]
fn exec_image_is_not_placed() {
    for m in MACHINES {
        let img = pie(m, ET_EXEC, &PIE_PHS);
        assert_eq!(walk(&img, m, placed(m, MMAP_FLOOR)).0, vec![Err(WalkReject::Segment(SegReject::NullGuard))]);
    }
}
