// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A client runs only against the image its note names.
//! Canaries: `sysimage-note-ignored-canary`, `sysimage-digest-unchecked-canary`,
//! `sysimage-overlap-canary`, `note-unknown-ignored-canary`,
//! `sysimage-boot-unverified-canary`.

use super::elf_bounds::{
    parse_header, sysimage_file, sysimage_note, SegWalk, SysImage, SysImageFile, SysImageFileRefusal, SysImageRefusal,
    SysImages, WalkEnd, WalkReject, EM_AARCH64, EM_RISCV, EM_X86_64, PT_LOAD, PT_NOTE,
};
use super::elf_walk::{image, params, Ph};

const MACHINES: [u16; 3] = [EM_RISCV, EM_AARCH64, EM_X86_64];
const SYSIMAGE_TYPE: u32 = 0x4158;
const NOTE_AT: usize = 0x1800;
const IMG: SysImage = SysImage { digest: [0x5a; 32], base: 0x30_0000, len: 0x4_0000 };

fn desc(s: SysImage, flags: u32) -> Vec<u8> {
    let mut d = s.digest.to_vec();
    d.extend_from_slice(&s.base.to_le_bytes());
    d.extend_from_slice(&s.len.to_le_bytes());
    d.extend_from_slice(&flags.to_le_bytes());
    d
}

/// `notes` as `AZOS` notes at `NOTE_AT`, behind the program headers `phs`
/// (the note header is the one whose `p_offset` is `NOTE_AT`).
fn client(m: u16, phs: &[Ph], notes: &[(u32, Vec<u8>)]) -> Vec<u8> {
    let mut b = image(m, 0x20_1000, phs, 0x3000);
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
const DATA: Ph = (PT_LOAD, 6, 0x2000, 0x34_0000, 0x100, 0x100);

fn run(m: u16, img: &[u8], loaded: Option<SysImage>) -> Result<WalkEnd, WalkReject> {
    run_on(m, img, [loaded, None])
}

fn run_on(m: u16, img: &[u8], images: SysImages) -> Result<WalkEnd, WalkReject> {
    let hdr = parse_header(img, m).expect("the header parses");
    let mut p = params(m, true);
    p.sysimage_note_type = SYSIMAGE_TYPE;
    p.sysimages = images;
    let mut w = SegWalk::new(img, img.len(), hdr, p);
    for s in &mut w {
        s?;
    }
    Ok(w.finish())
}

fn bound(m: u16, s: SysImage) -> Vec<u8> {
    let notes = [(SYSIMAGE_TYPE, desc(s, 0))];
    client(m, &[note_ph(&notes), TEXT, DATA], &notes)
}

#[test]
fn client_runs_on_its_image() {
    for m in MACHINES {
        let end = run(m, &bound(m, IMG), Some(IMG)).expect("a bound client loads");
        assert_eq!(end.sysimage, Some(IMG));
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
        for named in [other, SysImage { base: 0x31_0000, ..IMG }, SysImage { len: 0x3_0000, ..IMG }] {
            assert_eq!(
                run(m, &bound(m, named), Some(IMG)).err(),
                Some(WalkReject::SysImage(SysImageRefusal::Mismatch)),
                "{named:?}",
            );
        }
    }
}

/// The image of the programs on `std`: its window comes before the client's own code.
const STD: SysImage = SysImage { digest: [0xa5; 32], base: 0x10_0000, len: 0x4_0000 };

fn std_client(m: u16) -> Vec<u8> {
    let notes = [(SYSIMAGE_TYPE, desc(STD, 0))];
    let headers = (PT_LOAD, 4, 0, STD.base - 0x1000, 0x200, 0x200);
    client(m, &[note_ph(&notes), headers, TEXT, DATA], &notes)
}

/// Each client gets the image it names, in either order.
///
/// Mutant `sysimage-first-served`.
#[test]
fn two_images_served_by_digest() {
    for m in MACHINES {
        for images in [[Some(IMG), Some(STD)], [Some(STD), Some(IMG)]] {
            assert_eq!(run_on(m, &bound(m, IMG), images).map(|e| e.sysimage), Ok(Some(IMG)));
            assert_eq!(run_on(m, &std_client(m), images).map(|e| (e.sysimage, e.entry_ok)), Ok((Some(STD), true)));
        }
    }
}

/// A kernel that maps the other image alone does not lend it.
///
/// Mutant `sysimage-other-lent`.
#[test]
fn missing_twin_refuses_its_client() {
    for m in MACHINES {
        for images in [[Some(IMG), None], [None, Some(IMG)]] {
            assert_eq!(run_on(m, &std_client(m), images).err(), Some(WalkReject::SysImage(SysImageRefusal::Mismatch)));
            assert!(run_on(m, &bound(m, IMG), images).is_ok());
        }
    }
}

// Canary `sysimage-overlap-canary`: the segment loads.
#[test]
fn segment_on_window_is_refused() {
    let notes = [(SYSIMAGE_TYPE, desc(IMG, 0))];
    for m in MACHINES {
        let over = (PT_LOAD, 6, 0x2000, IMG.base + 0x1000, 0x100, 0x100);
        let img = client(m, &[note_ph(&notes), TEXT, over], &notes);
        assert_eq!(run(m, &img, Some(IMG)).err(), Some(WalkReject::SysImage(SysImageRefusal::Overlap)));
    }
}

#[test]
fn malformed_notes_are_refused() {
    let refusal = |phs: &[Ph], notes: &[(u32, Vec<u8>)], m| run(m, &client(m, phs, notes), Some(IMG)).err();
    for m in MACHINES {
        let flags = [(SYSIMAGE_TYPE, desc(IMG, 1))];
        assert_eq!(refusal(&[note_ph(&flags), TEXT], &flags, m), Some(WalkReject::SysImage(SysImageRefusal::Malformed)));
        let short = [(SYSIMAGE_TYPE, desc(IMG, 0)[..44].to_vec())];
        assert_eq!(refusal(&[note_ph(&short), TEXT], &short, m), Some(WalkReject::SysImage(SysImageRefusal::Malformed)));
        let two = [(SYSIMAGE_TYPE, desc(IMG, 0)), (SYSIMAGE_TYPE, desc(IMG, 0))];
        assert_eq!(refusal(&[note_ph(&two), TEXT], &two, m), Some(WalkReject::SysImage(SysImageRefusal::Malformed)));
        let one = [(SYSIMAGE_TYPE, desc(IMG, 0))];
        assert_eq!(refusal(&[TEXT, note_ph(&one)], &one, m), Some(WalkReject::SysImage(SysImageRefusal::AfterLoad)));
    }
    assert_eq!(sysimage_note(&desc(IMG, 0)), Some(IMG));
}

// Canary `note-unknown-ignored-canary`: the critical one loads.
/// The kernel judges a streamed image from the first bytes of its file.
#[test]
fn unread_note_is_refused() {
    for m in MACHINES {
        let img = bound(m, IMG);
        let hdr = parse_header(&img, m).expect("the header parses");
        let mut p = params(m, true);
        p.sysimage_note_type = SYSIMAGE_TYPE;
        p.sysimages = [Some(IMG), None];
        let refused = SegWalk::new(&img[..NOTE_AT], img.len(), hdr, p).any(|s| s == Err(WalkReject::ProgramTable));
        assert!(refused, "a client whose note was not read ran as a static program");
    }
}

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

fn sysimage(m: u16, ro_flags: u32, rx_flags: u32) -> Vec<u8> {
    let base = IMG.base;
    let mut b = image(m, 0, &[
        (PT_LOAD, ro_flags, PAGE as u64, base, 0x40, 0x40),
        (PT_LOAD, rx_flags, 2 * PAGE as u64, base + PAGE as u64, 0x80, 0x80),
    ], 3 * PAGE);
    b[2 * PAGE..2 * PAGE + 4].copy_from_slice(&[0x13, 0, 0, 0]);
    b
}

fn boot(file: &[u8], digest: [u8; 32], expected: Option<[u8; 32]>, m: u16) -> Result<SysImageFile, SysImageFileRefusal> {
    sysimage_file(file, &digest, expected, m, params(m, true).limits)
}

#[test]
fn boot_takes_the_sealed_image() {
    for m in MACHINES {
        let got = boot(&sysimage(m, 4, 5), [7; 32], Some([7; 32]), m);
        assert_eq!(got, Ok(SysImageFile { base: IMG.base as usize, text: IMG.base as usize + PAGE, len: 2 * PAGE }));
    }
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
