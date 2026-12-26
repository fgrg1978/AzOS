// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A client runs only against the image its note names, where this boot put it.
//! Canaries: `sysimage-note-ignored-canary`, `sysimage-digest-unchecked-canary`,
//! `sysimage-overlap-canary`, `note-unknown-ignored-canary`,
//! `sysimage-boot-unverified-canary`, `sysimage-place-taken-canary`, `sysimage-reloc-unchecked-canary`.

use super::elf_bounds::{
    apply_relocs, aslr_steps, head_len, lay_head, HEAD_BYTES, image_place, parse_header, read_loaded, relative_type, sysimage_file, sysimage_note, sysimage_rodata,
    ImageParams, PlacedImage, SegWalk, SysImage, SysImageFile, SysImageFileRefusal, SysImageRefusal, SysImages, WalkEnd, WalkReject,
    EM_AARCH64, EM_RISCV, EM_X86_64, ET_DYN, ET_EXEC, IMAGE_FLOOR, PT_DYNAMIC, PT_GNU_PROPERTY, PT_LOAD, PT_NOTE, PT_SYSIMAGE_CALLS, PT_SYSIMAGE_RELR,
};
use super::aslr::{place_image, ImagePlace};
use super::elf_walk::{image, params, Ph};
use azos_abi::version::Version;

const MACHINES: [u16; 3] = [EM_RISCV, EM_AARCH64, EM_X86_64];
const ABI_TYPE: u32 = 0x4157;
const SYSIMAGE_TYPE: u32 = 0x4158;
const NOTE_AT: usize = 0x1800;
const IMG: SysImage = SysImage { digest: [0x5a; 32], base: 0x30_0000, len: 0x4_0000, data: 0x1000 };

fn desc(s: SysImage) -> Vec<u8> {
    let mut d = s.digest.to_vec();
    d.extend_from_slice(&s.base.to_le_bytes());
    d.extend_from_slice(&s.len.to_le_bytes());
    d.extend_from_slice(&s.data.to_le_bytes());
    d
}

fn linked(s: SysImage) -> Option<PlacedImage> {
    PlacedImage::linked(s)
}

/// The notes of a native program on the image `s`.
fn naming(s: SysImage) -> [(u32, Vec<u8>); 2] {
    [(ABI_TYPE, Version::new(1, 3).to_word().to_le_bytes().to_vec()), (SYSIMAGE_TYPE, desc(s))]
}

/// `notes` as `AZOS` notes at `NOTE_AT`, behind the program headers `phs`
/// (the note header is the one whose `p_offset` is `NOTE_AT`).
fn client(m: u16, phs: &[Ph], notes: &[(u32, Vec<u8>)]) -> Vec<u8> {
    let mut b = image(m, TEXT.3, phs, 0x5000);
    b[16..18].copy_from_slice(&ET_DYN.to_le_bytes());
    let mut at = NOTE_AT;
    for (ty, d) in notes {
        b[at..at + 4].copy_from_slice(&5u32.to_le_bytes());
        b[at + 4..at + 8].copy_from_slice(&(d.len() as u32).to_le_bytes());
        b[at + 8..at + 12].copy_from_slice(&ty.to_le_bytes());
        b[at + 12..at + 17].copy_from_slice(b"AZOS\0");
        b[at + 20..at + 20 + d.len()].copy_from_slice(d);
        at += 20 + ((d.len() + 3) & !3);
    }
    b
}

fn note_ph(notes: &[(u32, Vec<u8>)]) -> Ph {
    let len: usize = notes.iter().map(|(_, d)| 20 + ((d.len() + 3) & !3)).sum();
    (PT_NOTE, 4, NOTE_AT as u64, 0, len as u64, len as u64)
}

const TEXT: Ph = (PT_LOAD, 5, 0x1000, 0x20_1000, 0x100, 0x100);
/// The client's copy of the data of [`IMG`], right after its window.
const DATA: Ph = (PT_LOAD, 6, 0x3000, 0x34_0000, 0x1000, 0x1000);
/// Where the image calls the client: all of [`DATA`].
const CALLS: Ph = calls_over(DATA);

const fn calls_over(data: Ph) -> Ph {
    (PT_SYSIMAGE_CALLS, 4, data.2, data.3, data.4, data.5)
}

fn run(m: u16, img: &[u8], loaded: Option<SysImage>) -> Result<WalkEnd, WalkReject> {
    run_on(m, img, [loaded.and_then(linked), None])
}

fn run_on(m: u16, img: &[u8], images: SysImages) -> Result<WalkEnd, WalkReject> {
    walk(img, on(m, images, 0)).map(|(_, end)| end)
}

fn on(m: u16, sysimages: SysImages, aslr_delta: usize) -> ImageParams {
    ImageParams { sysimages, aslr_delta, ..params(m, true) }
}

/// Where each segment is loaded, and the end of the walk.
fn walk(img: &[u8], p: ImageParams) -> Result<(Vec<usize>, WalkEnd), WalkReject> {
    let hdr = parse_header(img, p.machine).expect("the header parses");
    let mut w = SegWalk::new(img, img.len(), hdr, p);
    let mut at = Vec::new();
    for s in &mut w {
        at.push(s?.vaddr);
    }
    Ok((at, w.finish()))
}

fn bound(m: u16, s: SysImage) -> Vec<u8> {
    let notes = naming(s);
    client(m, &[note_ph(&notes), TEXT, DATA, CALLS], &notes)
}

#[test]
fn client_runs_on_its_image() {
    for m in MACHINES {
        let end = run(m, &bound(m, IMG), Some(IMG)).expect("a bound client loads");
        assert_eq!(end.sysimage, linked(IMG));
        assert!(end.entry_ok);
    }
}

// Canary `sysimage-note-ignored-canary`: the client runs.
#[test]
fn no_image_refuses_the_client() {
    for m in MACHINES {
        assert_eq!(run(m, &bound(m, IMG), None).err(), Some(WalkReject::SysImage(SysImageRefusal::NoImage)));
    }
}

// Canary `sysimage-digest-unchecked-canary`: a note of another digest loads.
#[test]
fn another_image_is_refused() {
    let mut other = IMG;
    other.digest[7] ^= 1;
    for m in MACHINES {
        for named in [other, SysImage { base: 0x31_0000, ..IMG }, SysImage { len: 0x3_0000, ..IMG }, SysImage { data: 0x2000, ..IMG }] {
            assert_eq!(
                run(m, &bound(m, named), Some(IMG)).err(),
                Some(WalkReject::SysImage(SysImageRefusal::Mismatch)),
                "{named:?}",
            );
        }
    }
}

/// The image of the programs on `std`.
const STD: SysImage = SysImage { digest: [0xa5; 32], base: 0x34_0000, len: 0x3_0000, data: 0x1000 };

fn std_client(m: u16) -> Vec<u8> {
    let notes = naming(STD);
    let data = (PT_LOAD, 6, 0x3000, 0x37_0000, 0x1000, 0x1000);
    client(m, &[note_ph(&notes), TEXT, data, calls_over(data)], &notes)
}

/// **The loader is told where the pages are that the image calls the program through**, wherever the image is: it seals them. A
/// program on no image has none.
///
/// Mutant `sysimage-calls-unmoved`: they are told where they were linked.
#[test]
fn calls_follow_the_image() {
    for m in MACHINES {
        for at in [PLACES[0], PLACES[1], IMG.base as usize] {
            for delta in [0, OWN_DELTA] {
                let (_, end) = walk(&bound(m, IMG), on(m, [Some(PlacedImage { image: IMG, at }), None], delta)).expect("it loads");
                let start = at + IMG.len as usize;
                assert_eq!(end.calls, (start, start + PAGE), "image at {at:#x}, program moved {delta:#x}");
            }
        }
        let alone = [(ABI_TYPE, Version::new(1, 3).to_word().to_le_bytes().to_vec())];
        assert_eq!(run(m, &client(m, &[note_ph(&alone), TEXT, CALLS], &alone), Some(IMG)).map(|e| e.calls), Ok((0, 0)));
    }
}

/// **A client whose calls the loader could not seal does not run**: no header or two, pages that are not the first behind the
/// window, a part of a page, bytes the file does not hold, whatever a header that is not loaded says, and a segment the kernel does
/// not relocate.
///
/// Mutants `sysimage-calls-optional`, `sysimage-calls-unfilled`, `sysimage-calls-two-segments`.
#[test]
fn unsealable_calls_are_refused() {
    let two = SysImage { data: 0x2000, ..IMG };
    let notes = naming(two);
    let data = (PT_LOAD, 6, 0x3000, DATA.3, 0x2000, 0x2000);
    let calls = |at: u64, len: u64| (PT_SYSIMAGE_CALLS, 4, 0x3000, at, len, len);
    let refused = Err(WalkReject::SysImage(SysImageRefusal::Calls));
    for m in MACHINES {
        let run = |phs: &[Ph]| run(m, &client(m, &[&[note_ph(&notes), TEXT][..], phs].concat(), &notes), Some(two)).map(|e| e.calls);
        let start = DATA.3 as usize;
        assert_eq!(run(&[data, calls(DATA.3, 0x1000)]), Ok((start, start + PAGE)));
        assert_eq!(run(&[data, calls(DATA.3, 0x2000)]), Ok((start, start + 2 * PAGE)));
        for phs in [
            &[data][..],
            &[data, calls(DATA.3, 0x1000), calls(DATA.3 + 0x1000, 0x1000)],
            &[data, calls(DATA.3 + 0x1000, 0x1000)],
            &[data, calls(TEXT.3, 0x1000)],
            &[data, calls(DATA.3, 0x800)],
            &[data, calls(DATA.3, 0)],
            &[data, calls(DATA.3, 0x3000)],
            &[data, calls(DATA.3, u64::MAX - 0xfff)],
            &[(PT_LOAD, 6, 0x3000, DATA.3, 0x800, 0x2000), calls(DATA.3, 0x1000)],
            &[(PT_LOAD, 4, 0x3000, DATA.3, 0x2000, 0x2000), calls(DATA.3, 0x1000)],
            &[calls(DATA.3, 0x1000)],
            // The writable segment has no file byte; a header that maps nothing names them, before it or after it.
            &[(PT_LOAD, 6, 0x3000, DATA.3, 0, 0x2000), (PT_LOAD, 6, 0x3000, DATA.3, 0x2000, 0), calls(DATA.3, 0x1000)],
            &[(PT_LOAD, 4, 0x3000, DATA.3, 0x2000, 0), (PT_LOAD, 6, 0x3000, DATA.3, 0, 0x2000), calls(DATA.3, 0x1000)],
        ] {
            assert_eq!(run(phs), refused, "{phs:x?}");
        }
    }
}

/// Each client gets the image it names, in either order.
///
/// Mutant `sysimage-first-served`.
#[test]
fn two_images_served_by_digest() {
    for m in MACHINES {
        for images in [[linked(IMG), linked(STD)], [linked(STD), linked(IMG)]] {
            assert_eq!(run_on(m, &bound(m, IMG), images).map(|e| e.sysimage), Ok(linked(IMG)));
            assert_eq!(run_on(m, &std_client(m), images).map(|e| (e.sysimage, e.entry_ok)), Ok((linked(STD), true)));
        }
    }
}

/// A kernel that maps the other image alone does not lend it.
///
/// Mutant `sysimage-other-lent`.
#[test]
fn missing_twin_refuses_its_client() {
    for m in MACHINES {
        for images in [[linked(IMG), None], [None, linked(IMG)]] {
            assert_eq!(run_on(m, &std_client(m), images).err(), Some(WalkReject::SysImage(SysImageRefusal::Mismatch)));
            assert!(run_on(m, &bound(m, IMG), images).is_ok());
        }
    }
}

// Canary `sysimage-overlap-canary`: the segment loads.
#[test]
fn segment_on_window_is_refused() {
    let notes = naming(IMG);
    let group = u64::from(IMG.len + IMG.data);
    for m in MACHINES {
        for (at, delta) in [(IMG.base as usize, 0), (PLACES[0], 0), (PLACES[0], OWN_DELTA), (PLACES[1], 0), (PLACES[1], OWN_DELTA)] {
            let p = on(m, [Some(PlacedImage { image: IMG, at }), None], delta);
            for over in [
                (PT_LOAD, 6, 0x2000, IMG.base + 0x1000, 0x100, 0x100),
                (PT_LOAD, 6, 0x2000, IMG.base - 0x1000, 0x100, 0x1100),
                (PT_LOAD, 6, 0x2000, IMG.base - 0x1000, 0x100, group + 0x2000),
                (PT_LOAD, 6, 0x2000, DATA.3, 0x100, 0x1100),
            ] {
                let img = client(m, &[note_ph(&notes), TEXT, over], &notes);
                assert_eq!(walk(&img, p).err(), Some(WalkReject::SysImage(SysImageRefusal::Overlap)), "{over:x?}, image at {at:#x}, moved {delta:#x}");
            }
            let endless = client(m, &[note_ph(&notes), TEXT, (PT_LOAD, 6, 0x2000, IMG.base - 0x1000, 0x100, u64::MAX - 0x1000)], &notes);
            assert!(walk(&endless, p).is_err());
        }
    }
}

/// **No program has the kernel write into the image.** A relocation of a word of the window needs a writable segment over it,
/// and one that starts below the window and reaches into it does not load, wherever the two blocks are.
///
/// Mutant `sysimage-linked-range-unasked`: it loads, and the word is written in the window.
#[test]
fn relocation_into_image_is_refused() {
    let notes = naming(IMG);
    let own = IMG.base - 0x1000;
    for m in MACHINES {
        let phs = [note_ph(&notes), TEXT, (PT_LOAD, 6, 0x2000, own, 0x500, 0x1100), (PT_DYNAMIC, 6, 0x2400, own + 0x400, 0x40, 0x40)];
        let mut img = client(m, &phs, &notes);
        img[0x2000..][..24].copy_from_slice(&[IMG.base + 0x40, u64::from(relative_type(m)), TEXT.3].map(u64::to_le_bytes).concat());
        img[0x2400..][..48].copy_from_slice(&[7, own, 8, 24, 9, 24].map(u64::to_le_bytes).concat());
        let hdr = parse_header(&img, m).unwrap();
        for at in PLACES {
            let wrote = walk(&img, on(m, [Some(PlacedImage { image: IMG, at }), None], OWN_DELTA)).map(|(_, end)| {
                let mut wrote = Vec::new();
                let _ = apply_relocs(&img, hdr, m, end.slide, &mut |va, out| read_loaded(&img, hdr, va, out), &mut |to, _| {
                    wrote.push(to);
                    true
                });
                wrote
            });
            assert_eq!(wrote, Err(WalkReject::SysImage(SysImageRefusal::Overlap)), "image at {at:#x}");
        }
    }
}

#[test]
fn malformed_notes_are_refused() {
    let refusal = |phs: &[Ph], notes: &[(u32, Vec<u8>)], m| run(m, &client(m, phs, notes), Some(IMG)).err();
    let malformed = Some(WalkReject::SysImage(SysImageRefusal::Malformed));
    for m in MACHINES {
        for len in [44, 52] {
            let mut d = desc(IMG);
            d.resize(len, 0);
            let wrong = [(SYSIMAGE_TYPE, d)];
            assert_eq!(refusal(&[note_ph(&wrong), TEXT], &wrong, m), malformed, "{len}");
        }
        let two = [(SYSIMAGE_TYPE, desc(IMG)), (SYSIMAGE_TYPE, desc(IMG))];
        assert_eq!(refusal(&[note_ph(&two), TEXT], &two, m), malformed);
        let one = [(SYSIMAGE_TYPE, desc(IMG))];
        assert_eq!(refusal(&[TEXT, note_ph(&one)], &one, m), Some(WalkReject::SysImage(SysImageRefusal::AfterLoad)));
    }
    assert_eq!(sysimage_note(&desc(IMG)), Some(IMG));
}

/// **A client that cannot follow the image is refused**: one linked at a fixed address, and one that is not a native
/// program, which the kernel does not relocate.
///
/// **Mutation.** Drop either check of `SegWalk`: it loads.
#[test]
fn unmovable_client_is_refused() {
    for m in MACHINES {
        let mut fixed = bound(m, IMG);
        fixed[16..18].copy_from_slice(&ET_EXEC.to_le_bytes());
        assert_eq!(run(m, &fixed, Some(IMG)).err(), Some(WalkReject::SysImage(SysImageRefusal::Fixed)));
        let foreign = [(SYSIMAGE_TYPE, desc(IMG))];
        let img = client(m, &[note_ph(&foreign), TEXT, DATA], &foreign);
        assert_eq!(run(m, &img, Some(IMG)).err(), Some(WalkReject::SysImage(SysImageRefusal::Foreign)));
    }
}

/// Another place for [`IMG`], above the program and below it.
const PLACES: [usize; 2] = [0x80_0000, 0x1_0000];
const OWN_DELTA: usize = 0x6_0000;

/// **The image's place and the program's are apart**: the program's segments, its entry and its break take the slide of
/// this spawn, its data for the image the place of the image.
///
/// **Mutation.** `Slide::at` gives the program's slide to everything: the data segment is refused as an overlap.
#[test]
fn image_and_program_move_apart() {
    for m in MACHINES {
        for at in PLACES {
            for delta in [0, OWN_DELTA] {
                let placed = Some(PlacedImage { image: IMG, at });
                let (segments, end) = walk(&bound(m, IMG), on(m, [None, placed], delta)).expect("it loads");
                assert_eq!(segments, [TEXT.3 as usize + delta, at + IMG.len as usize]);
                assert_eq!((end.entry, end.entry_ok, end.own_end), (TEXT.3 + delta as u64, true, 0x20_2000 + delta));
                assert_eq!((end.sysimage, end.slide.own), (placed, delta));
            }
        }
    }
}

/// **A stored address follows what it points at.** One past the image's data is still the image's.
///
/// **Mutation.** `Slide::word` leaves out the end, or `Slide::of` moves the word by its target: red.
#[test]
fn words_follow_their_target() {
    let (lo, hi) = (IMG.base, IMG.base + u64::from(IMG.len + IMG.data));
    for m in MACHINES {
        for at in PLACES {
            let (_, end) = walk(&bound(m, IMG), on(m, [Some(PlacedImage { image: IMG, at }), None], OWN_DELTA)).expect("it loads");
            for (word, to) in [
                (TEXT.3, TEXT.3 + OWN_DELTA as u64),
                (lo - 8, lo - 8 + OWN_DELTA as u64),
                (lo, at as u64),
                (hi - 1, at as u64 + hi - 1 - lo),
                (hi, at as u64 + hi - lo),
                (hi + 8, hi + 8 + OWN_DELTA as u64),
            ] {
                assert_eq!(end.slide.word(word), to, "{word:#x}");
            }
        }
    }
}

/// **The kernel writes both kinds of word in both groups**, each where its group was loaded.
///
/// **Mutation.** `apply_relocs` writes at the program's slide only: the word of the image's data is out of place.
#[test]
fn client_words_are_relocated() {
    const TABLE: u64 = 0x20_2000;
    let relocs = [(0x20_2800u64, IMG.base + 0x40), (0x20_2808, TEXT.3), (DATA.3 + 0x908, TEXT.3 + 4), (DATA.3 + 0x910, IMG.base)];
    for m in MACHINES {
        let notes = naming(IMG);
        let own = (PT_LOAD, 6, 0x2000, TABLE, 0x810, 0x810);
        let mut img = client(m, &[note_ph(&notes), TEXT, own, DATA, CALLS, (PT_DYNAMIC, 6, 0x2400, TABLE + 0x400, 0x40, 0x40)], &notes);
        for (i, (at, to)) in relocs.iter().enumerate() {
            let words = [*at, u64::from(relative_type(m)), *to];
            img[0x2000 + 24 * i..][..24].copy_from_slice(&words.map(u64::to_le_bytes).concat());
        }
        let dynamic = [7, TABLE, 8, 24 * relocs.len() as u64, 9, 24];
        img[0x2400..][..48].copy_from_slice(&dynamic.map(u64::to_le_bytes).concat());
        for at in PLACES {
            let p = on(m, [Some(PlacedImage { image: IMG, at }), None], OWN_DELTA);
            let hdr = parse_header(&img, m).unwrap();
            let slide = walk(&img, p).expect("it loads").1.slide;
            let mut wrote = Vec::new();
            let n = apply_relocs(&img, hdr, m, slide, &mut |va, out| read_loaded(&img, hdr, va, out), &mut |to, word| {
                wrote.push((to, word));
                true
            });
            let (own, image) = (OWN_DELTA as u64, at as u64);
            let data = at + IMG.len as usize;
            assert_eq!(n, Ok(4));
            assert_eq!(wrote, [
                (0x20_2800 + OWN_DELTA, image + 0x40),
                (0x20_2808 + OWN_DELTA, TEXT.3 + own),
                (data + 0x908, TEXT.3 + 4 + own),
                (data + 0x910, image),
            ]);
        }
    }
}

/// **A client keeps a slide of its own, and no draw puts it on the image**: every place loads, no place is left out, and with
/// the image over the whole low area there is none.
///
/// **Canary.** `sysimage-place-taken-canary`: a draw lands on the image and the walk refuses the client.
#[test]
fn client_slides_clear_of_image() {
    const STEP: usize = 0x1_0000; // the alignment of the made-up segments
    for m in MACHINES {
        let img = bound(m, IMG);
        let hdr = parse_header(&img, m).unwrap();
        let low_max = params(m, true).limits.low_max;
        for at in [PLACES[0], PLACES[1], 0x20_0000, 0x100_0000, low_max - 0x4_1000] {
            let p = on(m, [Some(PlacedImage { image: IMG, at }), None], 0);
            let places = aslr_steps(&img, hdr, &p, 0x1000).expect("the program can move");
            assert_eq!(places.step, STEP);
            let free = (0..=(low_max - 0x20_2000) / STEP)
                .map(|k| k * STEP)
                .filter(|d| 0x20_2000 + d <= at || 0x20_1000 + d >= at + 0x4_1000)
                .collect::<Vec<_>>();
            let drawn = (0..places.count)
                .map(|k| places.pick((((k as u128) << 64).div_ceil(places.count as u128)) as u64))
                .collect::<Vec<_>>();
            assert_eq!(drawn, free, "image at {at:#x}");
            for d in [drawn[0], drawn[drawn.len() / 2], drawn[drawn.len() - 1]] {
                assert!(walk(&img, ImageParams { aslr_delta: d, ..p }).is_ok(), "image at {at:#x}, program moved {d:#x}");
            }
        }
        let wide = SysImage { base: 0x100_0000, len: 0x1f0_0000, ..IMG };
        let named = client(m, &[note_ph(&naming(wide)), TEXT], &naming(wide));
        let p = on(m, [Some(PlacedImage { image: wide, at: 0x10_0000 }), None], 0);
        assert_eq!(aslr_steps(&named, parse_header(&named, m).unwrap(), &p, 0x1000).map(|s| s.count), Some(0));
        assert_eq!(walk(&named, p).err(), Some(WalkReject::SysImage(SysImageRefusal::Overlap)));
    }
}

/// The kernel judges a streamed image from the first bytes of its file.
#[test]
fn unread_note_is_refused() {
    for m in MACHINES {
        let img = bound(m, IMG);
        let hdr = parse_header(&img, m).expect("the header parses");
        let mut p = params(m, true);
        p.sysimage_note_type = SYSIMAGE_TYPE;
        p.sysimages = [linked(IMG), None];
        let refused = SegWalk::new(&img[..NOTE_AT], img.len(), hdr, p).any(|s| matches!(s, Err(WalkReject::Note { .. })));
        assert!(refused, "a client whose note was not read ran as a static program");
    }
}

/// A streamed image is judged by as much of its file as its notes take.
#[test]
fn far_note_runs_its_client() {
    for m in MACHINES {
        let img = bound(m, IMG);
        let hdr = parse_header(&img, m).expect("the header parses");
        let end = NOTE_AT + note_ph(&naming(IMG)).4 as usize;
        let judged = |head: usize| {
            let mut w = SegWalk::new(&img[..head], img.len(), hdr, on(m, [linked(IMG), None], 0));
            (&mut w).collect::<Result<Vec<_>, _>>().map(|_| w.finish())
        };
        assert_eq!(judged(HEAD_BYTES).err(), Some(WalkReject::Note { end: end as u64, read: HEAD_BYTES }));
        let head = head_len(&img[..HEAD_BYTES], m, img.len(), img.len());
        assert_eq!(head, end);
        assert_eq!(judged(head).expect("the client loads").sysimage, linked(IMG));
        assert_eq!(head_len(&img[..HEAD_BYTES], m, img.len(), end), end, "the bound itself");
        assert_eq!(head_len(&img[..HEAD_BYTES], m, img.len(), end - 1), HEAD_BYTES, "over the bound");
    }
}

/// No more is read for a note outside the file, and the refusal names it.
#[test]
fn note_past_the_file_is_refused() {
    for m in MACHINES {
        let good = bound(m, IMG);
        for at in [good.len() as u64, good.len() as u64 - 8, u64::MAX - 8, u64::MAX] {
            let mut img = good.clone();
            img[64 + 8..64 + 16].copy_from_slice(&at.to_le_bytes());
            assert_eq!(head_len(&img[..HEAD_BYTES], m, img.len(), usize::MAX), HEAD_BYTES, "a note at {at:#x}");
            let end = at.checked_add(note_ph(&naming(IMG)).4).unwrap_or(u64::MAX);
            let why = run(m, &img, Some(IMG)).err();
            assert_eq!(why, Some(WalkReject::Note { end, read: img.len() }), "a note at {at:#x}");
            let said = why.unwrap().to_string();
            assert!(said.contains(&format!("{end:#x}")) && said.contains(&format!("{:#x}", img.len())), "{said}");
        }
    }
}

/// What the digest is taken over, and what is loaded, starts with the bytes that were judged.
#[test]
fn judged_bytes_are_the_loaded_ones() {
    let (head, file) = ([1u8; 10], [2u8; 25]);
    for run in [1, 4, 10, 25] {
        let mut out = Vec::new();
        for (i, part) in file.chunks(run).enumerate() {
            let mut part = part.to_vec();
            lay_head(&head, i * run, &mut part);
            out.extend(part);
        }
        assert_eq!(out, [&[1u8; 10][..], &[2u8; 15][..]].concat(), "in runs of {run}");
    }
}

// Canary `note-unknown-ignored-canary`: the critical one loads.
#[test]
fn unknown_critical_note_is_refused() {
    for m in MACHINES {
        let crit = [(0x77, vec![0u8; 4])];
        let img = client(m, &[note_ph(&crit), TEXT], &crit);
        assert_eq!(run(m, &img, None).err(), Some(WalkReject::UnknownNote(0x77)));
        let opt = [(0x8000_0077, vec![0u8; 4])];
        let img = client(m, &[note_ph(&opt), TEXT], &opt);
        assert_eq!(run(m, &img, None).map(|e| e.sysimage), Ok(None));
    }
}

const PAGE: usize = 0x1000;

/// The words of [`sysimage`] that hold an address: `(offset in the window, address)`.
const WORDS: [(usize, u64); 3] = [(0x20, IMG.base + PAGE as u64 + 4), (0x28, IMG.base + 2 * PAGE as u64 + 8), (0x38, IMG.base + SPAN as u64)];
/// Two pages of window and one of data.
const SPAN: usize = 3 * PAGE;

fn sysimage(m: u16, ro_flags: u32, rx_flags: u32) -> Vec<u8> {
    sysimage_with(m, ro_flags, rx_flags, &WORDS, &WORDS.map(|(at, _)| IMG.base + at as u64))
}

/// An image with `words` in its window and the relocation table `table`.
fn sysimage_with(m: u16, ro_flags: u32, rx_flags: u32, words: &[(usize, u64)], table: &[u64]) -> Vec<u8> {
    let (base, len) = (IMG.base, 8 * table.len());
    let mut b = image(m, 0, &[
        (PT_LOAD, ro_flags, PAGE as u64, base, 0x40, 0x40),
        (PT_LOAD, rx_flags, 2 * PAGE as u64, base + PAGE as u64, 0x80, 0x80),
        (PT_SYSIMAGE_RELR, 4, 3 * PAGE as u64, base, len as u64, SPAN as u64),
    ], 3 * PAGE + len);
    b[2 * PAGE..2 * PAGE + 4].copy_from_slice(&[0x13, 0, 0, 0]);
    for (at, word) in words {
        b[PAGE + at..][..8].copy_from_slice(&word.to_le_bytes());
    }
    for (i, entry) in table.iter().enumerate() {
        b[3 * PAGE + 8 * i..][..8].copy_from_slice(&entry.to_le_bytes());
    }
    b
}

fn boot(file: &[u8], digest: [u8; 32], expected: Option<[u8; 32]>, m: u16) -> Result<SysImageFile, SysImageFileRefusal> {
    sysimage_file(file, &digest, expected, m, params(m, true).limits)
}

const FILE: SysImageFile =
    SysImageFile { base: IMG.base as usize, text: IMG.base as usize + PAGE, len: 2 * PAGE, span: SPAN, window: PAGE, pads: false };

#[test]
fn boot_takes_the_sealed_image() {
    for m in MACHINES {
        assert_eq!(boot(&sysimage(m, 4, 5), [7; 32], Some([7; 32]), m), Ok(FILE));
    }
}

/// **The image says by its own properties that its text has landing pads**, and properties that do not read refuse it.
#[test]
fn image_text_names_its_pads() {
    for m in MACHINES {
        let ty: u32 = if m == EM_X86_64 { 0xc000_0002 } else { 0xc000_0000 };
        let marked = |note: u32, bits: u32| {
            let mut file = sysimage(m, 4, 5);
            let words = [4, 16, note, u32::from_le_bytes(*b"GNU\0"), ty, 4, bits, 0];
            file[0x800..0x820].copy_from_slice(&words.map(u32::to_le_bytes).concat());
            let header = 64 + 3 * 56;
            file[header..header + 4].copy_from_slice(&PT_GNU_PROPERTY.to_le_bytes());
            file[header + 8..header + 16].copy_from_slice(&0x800u64.to_le_bytes());
            file[header + 32..header + 40].copy_from_slice(&32u64.to_le_bytes());
            file[56..58].copy_from_slice(&4u16.to_le_bytes());
            boot(&file, [7; 32], Some([7; 32]), m)
        };
        assert_eq!(marked(5, 1), Ok(SysImageFile { pads: true, ..FILE }), "machine {m:#x}");
        assert_eq!(marked(5, 2), Ok(FILE), "machine {m:#x}: another bit");
        assert_eq!(marked(1, 1), Err(SysImageFileRefusal::Layout), "machine {m:#x}: another note");
    }
}

/// **A relocation out of the image is refused**: a word outside the read-only part, off its alignment, named twice or out of
/// order, and an address below the image or past its data.
///
/// **Canary.** `sysimage-reloc-unchecked-canary`: an address outside the image is moved with it.
#[test]
fn image_relocation_outside_is_refused() {
    let base = IMG.base;
    for m in MACHINES {
        for table in [
            vec![base + PAGE as u64],
            vec![base - 8],
            vec![base + 4],
            vec![base + 0x28, base + 0x20],
            vec![base + 0x20, base + 0x20],
            vec![1 | 1 << 1],
        ] {
            let file = sysimage_with(m, 4, 5, &WORDS, &table);
            assert_eq!(boot(&file, [7; 32], Some([7; 32]), m), Err(SysImageFileRefusal::Reloc), "{table:x?}");
        }
        for word in [base - 1, base + SPAN as u64 + 1, 0, u64::MAX] {
            let file = sysimage_with(m, 4, 5, &[(0x20, word)], &[base + 0x20]);
            assert_eq!(boot(&file, [7; 32], Some([7; 32]), m), Err(SysImageFileRefusal::Reloc), "{word:#x}");
        }
        let mut short = sysimage(m, 4, 5);
        short.truncate(3 * PAGE + 8);
        assert_eq!(boot(&short, [7; 32], Some([7; 32]), m), Err(SysImageFileRefusal::Layout));
    }
}

/// **The kernel moves the words the table names, by the distance to the image's place, and nothing else.**
///
/// **Mutation.** Copy without the add, or add to each word of the page: red.
#[test]
fn image_words_follow_its_place() {
    for m in MACHINES {
        let file = sysimage(m, 4, 5);
        for at in [IMAGE_FLOOR, IMG.base as usize, 0x90_0000] {
            let mut page = vec![0xffu8; PAGE];
            let delta = at.wrapping_sub(FILE.base);
            assert_eq!(sysimage_rodata(&file, &FILE, delta, &mut page), Ok(WORDS.len()));
            let mut want = file[PAGE..2 * PAGE].to_vec();
            for (off, word) in WORDS {
                want[off..off + 8].copy_from_slice(&(word - IMG.base + at as u64).to_le_bytes());
            }
            assert_eq!(page, want, "at {at:#x}");
        }
    }
}

/// **The draw spreads an image over the low area**, on the step, with its data under the end.
///
/// **Canary.** `aslr-fixed-seed-canary`: every draw is the first place.
#[test]
fn image_places_fill_low_area() {
    for m in MACHINES {
        for (page, step, count) in [(0x1000, 0x1000, 7678), (0x4000, 0x4000, 1920), (0x1_0000, 0x1_0000, 480), (0x1000, 0x20_0000, 15)] {
            let limits = super::elf_bounds::SegLimits { page_size: page, ..params(m, true).limits };
            let last = IMAGE_FLOOR + (count - 1) * step;
            assert_eq!(image_place(&FILE, limits, step, 0), (IMAGE_FLOOR, count), "step {step:#x}");
            assert_eq!(image_place(&FILE, limits, step, u64::MAX), (last, count));
            assert!(last + SPAN <= limits.low_max && last + SPAN + step > limits.low_max);
            let half = image_place(&FILE, limits, step, 1 << 63).0;
            assert!(half > IMAGE_FLOOR && half < last && half % step == 0);
        }
        let limits = super::elf_bounds::SegLimits { low_max: IMAGE_FLOOR + 2 * PAGE, ..params(m, true).limits };
        assert_eq!(image_place(&FILE, limits, PAGE, u64::MAX), (FILE.base, 0), "no room: its linked address, and no places");
    }
}

/// **An image nothing was drawn for has no address where the build requires a random one**: without a seed, and without room.
/// Elsewhere it stays at its linked address. With ASLR off there is no draw to require.
///
/// Mutant `sysimage-require-ignored`: it is mapped at its linked address.
#[test]
fn image_without_place_is_refused() {
    let limits = params(EM_RISCV, true).limits;
    let full = super::elf_bounds::SegLimits { low_max: IMAGE_FLOOR + 2 * PAGE, ..limits };
    let unseeded = place_image(&FILE, limits, PAGE, || None);
    let crowded = place_image(&FILE, full, PAGE, || Some(7));
    assert_eq!((unseeded, crowded), (ImagePlace::Unseeded, ImagePlace::NoRoom));
    for none in [unseeded, crowded] {
        assert_eq!((none.address(FILE.base, true), none.address(FILE.base, false)), (None, Some(FILE.base)));
    }
    let drawn = place_image(&FILE, limits, PAGE, || Some(0));
    assert!(matches!(drawn, ImagePlace::Moved { at: IMAGE_FLOOR, .. }), "{drawn:?}");
    assert_eq!(drawn.address(FILE.base, true), Some(IMAGE_FLOOR));
    let off = place_image(&FILE, limits, 0, || panic!("no draw"));
    assert_eq!((off, off.address(FILE.base, true)), (ImagePlace::Linked, Some(FILE.base)));
}

// Canary `sysimage-boot-unverified-canary`: the boot keeps it.
#[test]
fn boot_refuses_a_tampered_image() {
    for m in MACHINES {
        assert_eq!(boot(&sysimage(m, 4, 5), [8; 32], Some([7; 32]), m), Err(SysImageFileRefusal::Digest));
    }
}

#[test]
fn missing_image_maps_nothing() {
    for m in MACHINES {
        assert_eq!(boot(&sysimage(m, 4, 5), [7; 32], None, m), Err(SysImageFileRefusal::NotBuilt));
        assert_eq!(run(m, &bound(m, IMG), None).err(), Some(WalkReject::SysImage(SysImageRefusal::NoImage)));
    }
}

#[test]
fn writable_image_is_refused() {
    for m in MACHINES {
        for (ro, rx) in [(6, 5), (5, 5), (4, 7), (4, 4)] {
            assert_eq!(boot(&sysimage(m, ro, rx), [7; 32], Some([7; 32]), m), Err(SysImageFileRefusal::Layout), "{ro} {rx}");
        }
    }
}

/// The note is read whatever else the image carries, and an image without it does not ask.
#[test]
fn wide_address_note_is_read() {
    for m in MACHINES {
        for (ty, want) in [(azos_abi::WIDE_VA_NOTE_TYPE, true), (azos_abi::WIDE_VA_NOTE_TYPE + 1, false)] {
            let notes = [(ty, Vec::new())];
            let img = client(m, &[note_ph(&notes), TEXT], &notes);
            assert_eq!(run(m, &img, None).map(|e| e.wide_va), Ok(want), "{ty:#x}");
        }
    }
}
