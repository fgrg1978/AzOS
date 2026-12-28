// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A native static PIE moved from its linked address at spawn (`elf_bounds::{aslr_steps, pick_delta, load_slide,
//! apply_relocs}`, `aslr::place`), for the machine types of the three ISAs: the walk lands every segment and the
//! entry at the displacement, the kernel relocates writable words only (`Elf64_Rela` and `DT_RELR`), text is the same
//! bytes at every displacement, and a boot without a seed moves nothing and says so.

use super::aslr::{area_places, area_slide, place, place_stack, Placement, StackPlace, BLOCK, STACK_TRIES};
use super::elf_bounds::{
    apply_relocs, aslr_steps, check_relocs, load_slide, parse_header, pick_delta, read_loaded, relative_type, ElfHeader, ImageParams, Places, RelocReject,
    SegReject, SegWalk, Slide, EM_AARCH64, EM_RISCV, EM_X86_64, ET_DYN, ET_EXEC, PT_DYNAMIC, PT_LOAD, PT_NOTE,
};
use super::elf_walk::{image, params};
use azos_abi::version::Version;

const MACHINES: [u16; 3] = [EM_RISCV, EM_AARCH64, EM_X86_64];
const R: u32 = 4;
const RX: u32 = 5;
const RW: u32 = 6;
const ABI_TYPE: u32 = 0x4157;
const DT_RELA: u64 = 7;
const DT_RELASZ: u64 = 8;
const DT_RELAENT: u64 = 9;
const DT_RELRSZ: u64 = 35;
const DT_RELR: u64 = 36;
const DT_RELRENT: u64 = 37;
/// The tables (R), the text (RX), the data with the dynamic table at its start (RW).
const TABLE_VA: u64 = 0x20_0000;
const RELR_VA: u64 = 0x20_0200;
const TEXT_VA: u64 = 0x20_1000;
const DATA_VA: u64 = 0x20_2000;
const WORD_VA: u64 = 0x20_2100;
const LINK_END: usize = 0x20_3000;
const LOW_MAX: usize = 0x0200_0000;
const PAGE: usize = 4096;

/// What a native image holds: `relas` as `(r_offset, addend)`, the raw `relr` words, the dynamic `tags` after the
/// table pointers. The words at `WORD_VA + 8 * k`, k below 128, hold `0x20_1000 + k`.
fn native(m: u16, relas: &[(u64, u64)], relr: &[u64], tags: &[(u64, u64)]) -> Vec<u8> {
    let phs = [
        (PT_LOAD, R, 0x1000, TABLE_VA, 0x400, 0x400),
        (PT_LOAD, RX, 0x2000, TEXT_VA, 0x100, 0x100),
        (PT_LOAD, RW, 0x3000, DATA_VA, 0x800, 0x800),
        (PT_DYNAMIC, RW, 0x3000, DATA_VA, 0x100, 0x100),
        (PT_NOTE, R, 0x3a00, 0, 24, 24),
    ];
    let mut img = image(m, TEXT_VA, &phs, 0x4000);
    for i in 0..phs.len() {
        img[64 + i * 56 + 48..64 + i * 56 + 56].copy_from_slice(&(PAGE as u64).to_le_bytes());
    }
    img[16..18].copy_from_slice(&ET_DYN.to_le_bytes());
    for (i, &(offset, addend)) in relas.iter().enumerate() {
        let at = 0x1000 + i * 24;
        img[at..at + 8].copy_from_slice(&offset.to_le_bytes());
        img[at + 8..at + 16].copy_from_slice(&u64::from(relative_type(m)).to_le_bytes());
        img[at + 16..at + 24].copy_from_slice(&addend.to_le_bytes());
    }
    for (i, w) in relr.iter().enumerate() {
        img[0x1200 + i * 8..0x1208 + i * 8].copy_from_slice(&w.to_le_bytes());
    }
    let table = [
        (DT_RELA, TABLE_VA),
        (DT_RELASZ, 24 * relas.len() as u64),
        (DT_RELAENT, 24),
        (DT_RELR, RELR_VA),
        (DT_RELRSZ, 8 * relr.len() as u64),
        (DT_RELRENT, 8),
    ];
    for (i, &(tag, val)) in table.iter().chain(tags).enumerate() {
        img[0x3000 + i * 16..0x3008 + i * 16].copy_from_slice(&tag.to_le_bytes());
        img[0x3008 + i * 16..0x3010 + i * 16].copy_from_slice(&val.to_le_bytes());
    }
    for k in 0..128usize {
        img[0x3100 + k * 8..0x3108 + k * 8].copy_from_slice(&(0x20_1000 + k as u64).to_le_bytes());
    }
    for (i, b) in img[0x2000..0x2100].iter_mut().enumerate() {
        *b = i as u8 ^ 0x5a;
    }
    let at = 0x3a00;
    img[at..at + 4].copy_from_slice(&5u32.to_le_bytes());
    img[at + 4..at + 8].copy_from_slice(&4u32.to_le_bytes());
    img[at + 8..at + 12].copy_from_slice(&ABI_TYPE.to_le_bytes());
    img[at + 12..at + 17].copy_from_slice(b"AZOS\0");
    img[at + 20..at + 24].copy_from_slice(&Version::new(1, 3).to_word().to_le_bytes());
    img
}

fn at(m: u16, delta: usize) -> ImageParams {
    ImageParams { aslr_delta: delta, ..params(m, true) }
}

fn own_slide(img: &[u8], hdr: ElfHeader, p: &ImageParams) -> Result<usize, SegReject> {
    load_slide(img, hdr, p).map(|s| s.own)
}

/// The image as the loader maps it at its linked address: every `PT_LOAD`'s file bytes, from `TABLE_VA`.
fn loaded(img: &[u8]) -> Vec<u8> {
    let mut mem = vec![0u8; LINK_END - TABLE_VA as usize];
    for (off, va, len) in [(0x1000, TABLE_VA, 0x400), (0x2000, TEXT_VA, 0x100), (0x3000, DATA_VA, 0x800)] {
        let to = va as usize - TABLE_VA as usize;
        mem[to..to + len].copy_from_slice(&img[off..off + len]);
    }
    mem
}

/// Relocate `img` by `delta` into a copy of the linked image; `None` when the loader would refuse it.
fn moved(img: &[u8], m: u16, delta: usize) -> Result<(Vec<u8>, usize), RelocReject> {
    let hdr = parse_header(img, m).unwrap();
    let mut mem = loaded(img);
    let n = apply_relocs(
        img,
        hdr,
        m,
        Slide::whole(delta),
        &mut |va, out| read_loaded(img, hdr, va, out),
        &mut |to, word| {
            let Some(i) = to.checked_sub(delta + TABLE_VA as usize).filter(|i| i + 8 <= mem.len()) else { return false };
            mem[i..i + 8].copy_from_slice(&word.to_le_bytes());
            true
        },
    )?;
    Ok((mem, n))
}

fn word(mem: &[u8], va: u64) -> u64 {
    let i = (va - TABLE_VA) as usize;
    u64::from_le_bytes(mem[i..i + 8].try_into().unwrap())
}

/// **The walk lands every segment and the entry at the displacement**, as it does a foreign image at its base.
///
/// **Mutation.** `load_slide` ignores `aslr_delta` for a native image: the segments stay at the linked address and the
/// first assertion fails.
#[test]
fn native_image_walks_at_delta() {
    let delta = 0x7000;
    for m in MACHINES {
        let img = native(m, &[], &[], &[]);
        let hdr = parse_header(&img, m).unwrap();
        let mut w = SegWalk::new(&img, img.len(), hdr, at(m, delta));
        let segs: Vec<_> = (&mut w).map(|s| s.expect("accepted").vaddr).collect();
        assert_eq!(segs, [TABLE_VA as usize + delta, TEXT_VA as usize + delta, DATA_VA as usize + delta]);
        let end = w.finish();
        assert_eq!((end.slide.own, end.entry, end.entry_ok, end.native), (delta, TEXT_VA + delta as u64, true, true));
        assert_eq!(own_slide(&img, hdr, &at(m, 0)), Ok(0));
    }
}

/// **A displacement the image has no room for, or not on the page, is refused before the first segment is mapped.**
///
/// **Mutation.** `native_slide` skips the end-of-area check: the first case is accepted.
#[test]
fn bad_delta_refused() {
    for m in MACHINES {
        let img = native(m, &[], &[], &[]);
        let hdr = parse_header(&img, m).unwrap();
        let room = LOW_MAX - LINK_END;
        assert_eq!(own_slide(&img, hdr, &at(m, room)), Ok(room));
        assert_eq!(own_slide(&img, hdr, &at(m, room + PAGE)), Err(SegReject::Span));
        assert_eq!(own_slide(&img, hdr, &at(m, 0x800)), Err(SegReject::Span));
        let mut walk = SegWalk::new(&img, img.len(), hdr, at(m, room + PAGE));
        assert_eq!(walk.next(), Some(Err(super::elf_bounds::WalkReject::Segment(SegReject::Span))));
    }
}

/// **A fixed-address image is never moved**: the delta is not a way to place an `ET_EXEC` image.
#[test]
fn fixed_image_stays() {
    for m in MACHINES {
        let mut img = native(m, &[], &[], &[]);
        img[16..18].copy_from_slice(&ET_EXEC.to_le_bytes());
        let hdr = parse_header(&img, m).unwrap();
        assert_eq!(own_slide(&img, hdr, &at(m, 0x7000)), Ok(0));
        assert_eq!(aslr_steps(&img, hdr, &params(m, true), PAGE), None);
    }
}

/// **The places an image has are the steps that leave its end under the low area**, the step raised to the page.
///
/// **Mutation.** Count `room / step` without the `+ 1` (the linked address is a place) or round the end down: red.
#[test]
fn places_follow_the_room() {
    let m = EM_RISCV;
    let img = native(m, &[], &[], &[]);
    let hdr = parse_header(&img, m).unwrap();
    let room = LOW_MAX - LINK_END;
    assert_eq!(aslr_steps(&img, hdr, &params(m, true), PAGE), Some(Places::every(PAGE, room / PAGE + 1)));
    assert_eq!(aslr_steps(&img, hdr, &params(m, true), 1), Some(Places::every(PAGE, room / PAGE + 1)), "never finer than a page");
    assert_eq!(aslr_steps(&img, hdr, &params(m, true), 0x20_0000), Some(Places::every(0x20_0000, room / 0x20_0000 + 1)));
    let big = ImageParams { limits: super::elf_bounds::SegLimits { page_size: 0x1_0000, ..params(m, true).limits }, ..params(m, true) };
    assert_eq!(aslr_steps(&img, hdr, &big, PAGE), Some(Places::every(0x1_0000, (LOW_MAX - 0x21_0000) / 0x1_0000 + 1)));
    let tight = ImageParams { limits: super::elf_bounds::SegLimits { low_max: LINK_END, ..params(m, true).limits }, ..params(m, true) };
    assert_eq!(aslr_steps(&img, hdr, &tight, PAGE), None, "no room for a second place");
}

#[test]
fn upper_places_clear_devices() {
    let upper = (LOW_MAX + BLOCK, 2 * LOW_MAX);
    for m in MACHINES {
        let img = native(m, &[], &[], &[]);
        let hdr = parse_header(&img, m).unwrap();
        let p = params(m, true);
        let places = super::elf_bounds::aslr_steps_above(&img, hdr, &p, PAGE, upper).unwrap();
        assert!(places.count > 1 << 13);
        let mut previous = None;
        for k in 0..places.count {
            let word = ((k as u128) << 64).div_ceil(places.count as u128) as u64;
            let d = places.pick(word);
            assert!(previous.is_none_or(|v| d > v));
            assert!(LINK_END + d <= LOW_MAX || TABLE_VA as usize + d >= upper.0);
            assert!(LINK_END + d <= upper.1);
            previous = Some(d);
        }
        let delta = places.pick(u64::MAX);
        let mut placed = at(m, delta);
        placed.limits.low_max = upper.1;
        let mut walk = SegWalk::new(&img, img.len(), hdr, placed);
        assert!(walk.by_ref().all(|s| s.is_ok()));
        let end = walk.finish();
        assert!(end.entry_ok);
        assert_eq!(end.entry, TEXT_VA + delta as u64);
    }
}

#[test]
fn cached_text_reloads_data() {
    for m in MACHINES {
        let img = native(m, &[(WORD_VA, TEXT_VA)], &[], &[]);
        let hdr = parse_header(&img, m).unwrap();
        let delta = 8 * PAGE;
        let mut pages = std::collections::BTreeSet::new();
        assert!(super::elf_bounds::fill_runs(&img, img.len(), hdr, at(m, delta), 0..img.len(), true, |page, _, _, _| {
            pages.insert(page);
            true
        }));
        assert_eq!(pages.into_iter().collect::<Vec<_>>(), [TABLE_VA as usize + delta, DATA_VA as usize + delta]);
        let (mem, _) = moved(&img, m, delta).unwrap();
        assert_eq!(word(&mem, WORD_VA), TEXT_VA + delta as u64);
    }
}

/// **A draw maps to a multiple of the step inside the places**, every place reachable.
///
/// **Mutation.** Take `word % count` of the high bits only, or `count` places instead of `count - 1` steps: the
/// extremes fail.
#[test]
fn draw_stays_in_places() {
    let (step, count) = (PAGE, 7678);
    assert_eq!(pick_delta(0, step, count), 0);
    assert_eq!(pick_delta(u64::MAX, step, count), (count - 1) * step);
    for w in [1u64, 0x1234_5678_9abc_def0, u64::MAX / 2, u64::MAX - 1] {
        let d = pick_delta(w, step, count);
        assert!(d % step == 0 && d <= (count - 1) * step, "{w:#x} -> {d:#x}");
    }
    assert_eq!(pick_delta(u64::MAX, step, 1), 0);
    assert_eq!(pick_delta(u64::MAX, step, 0), 0);
}

/// **A boot without a seed moves nothing and says so; with one the draw decides.**
///
/// **Mutation.** `place` draws from the weak path when there is no word: `Unseeded` becomes `Moved`.
#[test]
fn unseeded_boot_stays_unmoved() {
    assert_eq!(place(None, 4, Some(9)), Placement::Stays);
    assert_eq!(place(Some(Places::every(PAGE, 100)), 5, None), Placement::Unseeded { spawn: 5 });
    assert_eq!(place(Some(Places::every(PAGE, 100)), 6, Some(u64::MAX)), Placement::Moved { delta: 99 * PAGE, count: 100, spawn: 6 });
    assert_eq!(place(Some(Places::every(PAGE, 100)), 7, Some(0)), Placement::Moved { delta: 0, count: 100, spawn: 7 });
}

/// **A moved stack or mmap area stays in its span and leaves `room` below its top in one table block**, for each page
/// size and both policies, and every place is another address.
///
/// **Mutation.** Drop the `+ 1` or the `- room` of `area_places`: the count or the block assertion fails. Take the block
/// from `k % inner`: two draws land on one address.
#[test]
fn areas_keep_their_block() {
    const SPAN: usize = 64 * BLOCK;
    for (page, room, step, places) in [
        (0x1000, 0x1_0000, 0x1000, 64 * 497),
        (0x4000, 0x1_0000, 0x4000, 64 * 125),
        (0x1_0000, 0x2_0000, 0x1_0000, 64 * 31),
        (0x1000, BLOCK / 2, 0x1000, 64 * 257),
        (0x1000, 0x1_0000, BLOCK, 64),
        (0x1000, 2 * BLOCK, 0x1000, 64),
    ] {
        assert_eq!(area_places(SPAN, room, step).0, places, "page {page:#x} room {room:#x} step {step:#x}");
        let slides: std::collections::BTreeSet<usize> = (0..places)
            .map(|k| area_slide((((k as u128) << 64).div_ceil(places as u128)) as u64, SPAN, room, step))
            .collect();
        assert_eq!(slides.len(), places, "each place is its own");
        assert_eq!((slides.first().copied(), slides.last().is_some_and(|s| *s < SPAN)), (Some(0), true));
        for s in slides {
            assert_eq!(s % page, 0);
            assert!(room > BLOCK || (s % BLOCK) + room <= BLOCK, "slide {s:#x} with room {room:#x} leaves its block");
        }
    }
}

/// **A stack is drawn again around a device window**, and stays at its fixed top when each draw meets one.
///
/// **Mutation.** Take the first draw whatever lies there: the first assertion fails.
#[test]
fn stack_draw_avoids_windows() {
    let slides = [3 * BLOCK, 5 * BLOCK, 7 * BLOCK, 9 * BLOCK];
    let draw = |t: u32| Some(slides[t as usize]);
    assert_eq!(place_stack(draw, |s| s < 6 * BLOCK), StackPlace::Below(7 * BLOCK));
    let mut asked = 0;
    assert_eq!(place_stack(draw, |_| { asked += 1; true }), StackPlace::Windows);
    assert_eq!(asked, STACK_TRIES);
    assert_eq!(place_stack(|_| None, |_| false), StackPlace::Unseeded);
}

/// **`Elf64_Rela` words become the addend plus the displacement; nothing else is written.**
///
/// **Mutation.** Add the delta to the stored word instead of the addend (or skip the add): the first word differs.
#[test]
fn rela_words_follow_the_delta() {
    let delta = 0x3000;
    for m in MACHINES {
        let img = native(m, &[(WORD_VA, 0x20_1010), (WORD_VA + 8, 0x20_1020)], &[], &[]);
        let (mem, n) = moved(&img, m, delta).unwrap();
        assert_eq!(n, 2);
        assert_eq!(word(&mem, WORD_VA), 0x20_1010 + delta as u64);
        assert_eq!(word(&mem, WORD_VA + 8), 0x20_1020 + delta as u64);
        assert_eq!(word(&mem, WORD_VA + 16), 0x20_1002, "a word no relocation names stays");
        assert_eq!(moved(&img, m, 0).map(|(_, n)| n), Ok(0));
    }
}

/// **`DT_RELR` entries: an address word, then bitmap words for the 63 words after it.** An entry adds the delta to the
/// word's own contents.
///
/// **Mutation.** Start the bitmap at the address word itself, or step 62 words: the words relocated differ.
#[test]
fn relr_words_follow_the_delta() {
    let delta = 0x5000;
    for m in MACHINES {
        // The word at WORD_VA + 0x40, then bits 1 and 3 of a bitmap: the words after it, +0 and +16.
        let relr = [WORD_VA + 0x40, 1 | 1 << 1 | 1 << 3];
        let img = native(m, &[], &relr, &[]);
        let hdr = parse_header(&img, m).unwrap();
        assert_eq!(check_relocs(&img, hdr, m, true, &mut |va, out| read_loaded(&img, hdr, va, out)), Ok(3));
        let (mem, n) = moved(&img, m, delta).unwrap();
        assert_eq!(n, 3);
        for (k, moved_word) in [(8usize, true), (9, true), (10, false), (11, true), (12, false)] {
            let want = 0x20_1000 + k as u64 + if moved_word { delta as u64 } else { 0 };
            assert_eq!(word(&mem, WORD_VA + 8 * k as u64), want, "word {k}");
        }
    }
}

/// **A bitmap continues from where the last one stopped**, 63 words on.
///
/// **Mutation.** Step 62 words (or 64) after a bitmap: the third word relocated moves.
#[test]
fn relr_bitmaps_chain() {
    let (m, delta) = (EM_AARCH64, 0x2000u64);
    // Word 0, then a bitmap holding bit 63 (62 words after the one that follows word 0: word 63), then bit 1 of the
    // next bitmap: 63 words after the first bitmap's start, word 64.
    let relr = [WORD_VA, 1 | 1 << 63, 1 | 1 << 1];
    let img = native(m, &[], &relr, &[]);
    let (mem, n) = moved(&img, m, delta as usize).unwrap();
    assert_eq!(n, 3);
    for k in [0u64, 63, 64] {
        assert_eq!(word(&mem, WORD_VA + 8 * k), 0x20_1000 + k + delta, "word {k}");
    }
    for k in [1u64, 62, 65] {
        assert_eq!(word(&mem, WORD_VA + 8 * k), 0x20_1000 + k, "word {k}");
    }
}

/// **A `DT_RELR` entry outside a writable segment, or a table that does not read, refuses the image.**
///
/// **Mutation.** Drop the writable check on RELR targets: the text case is accepted.
#[test]
fn bad_relr_refused() {
    for m in MACHINES {
        let read = |img: &[u8]| {
            let hdr = parse_header(img, m).unwrap();
            check_relocs(img, hdr, m, true, &mut |va, out| read_loaded(img, hdr, va, out))
        };
        assert_eq!(read(&native(m, &[], &[TEXT_VA + 8], &[])), Err(RelocReject::Target(TEXT_VA + 8)));
        assert_eq!(read(&native(m, &[], &[0x30_0000], &[])), Err(RelocReject::Target(0x30_0000)));
        assert_eq!(read(&native(m, &[], &[WORD_VA], &[(DT_RELRENT, 16)])), Err(RelocReject::Table));
        assert_eq!(read(&native(m, &[], &[WORD_VA], &[(DT_RELRSZ, 12)])), Err(RelocReject::Table));
        assert_eq!(read(&native(m, &[], &[WORD_VA], &[(DT_RELR, 0x40_0000)])), Err(RelocReject::Table));
        assert_eq!(read(&native(m, &[], &[WORD_VA], &[])), Ok(1));
    }
}

/// **A write that fails refuses the image**: the loader leaves nothing half-relocated running.
#[test]
fn failed_write_refuses() {
    let m = EM_X86_64;
    let img = native(m, &[(WORD_VA, 0x20_1010)], &[], &[]);
    let hdr = parse_header(&img, m).unwrap();
    let r = apply_relocs(&img, hdr, m, Slide::whole(0x1000), &mut |va, out| read_loaded(&img, hdr, va, out), &mut |_, _| false);
    assert_eq!(r, Err(RelocReject::Target(WORD_VA)));
}

/// **Text is the same bytes at every displacement**: the kernel writes words of writable segments only, so the
/// frames of an executable segment can be shared across spawns.
///
/// **Mutation.** `apply_relocs` skips the writable check and a relocation names text: the text bytes change with the
/// delta (the loader refuses it first, `check_relocs`).
#[test]
fn text_is_shared_across_biases() {
    for m in MACHINES {
        let img = native(m, &[(WORD_VA, 0x20_1010)], &[WORD_VA + 0x40, 1 | 1 << 1], &[]);
        let text = |mem: &[u8]| {
            let i = (TEXT_VA - TABLE_VA) as usize;
            mem[i..i + 0x100].to_vec()
        };
        let base = text(&loaded(&img));
        for delta in [0x1000, 0x7000, 0x20_0000, 0x100_0000] {
            let (mem, _) = moved(&img, m, delta).unwrap();
            assert_eq!(text(&mem), base, "delta {delta:#x}");
            assert_eq!(mem[..0x400], loaded(&img)[..0x400], "the tables are read only");
        }
        let into_text = native(m, &[(TEXT_VA + 8, 0)], &[], &[]);
        let hdr = parse_header(&into_text, m).unwrap();
        let r = apply_relocs(&into_text, hdr, m, Slide::whole(0x1000), &mut |va, out| read_loaded(&into_text, hdr, va, out), &mut |_, _| true);
        assert_eq!(r, Err(RelocReject::Target(TEXT_VA + 8)));
    }
}
