// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The system-image note of the header walk (`elf_bounds::SegWalk`,
//! `sysimage_served`) on the three machines: a client runs only against the
//! image its note names, never on a kernel without it, never on the window,
//! and an unknown critical note is refused. Canaries:
//! `sysimage-note-ignored-canary`, `sysimage-digest-unchecked-canary`,
//! `sysimage-overlap-canary`, `note-unknown-ignored-canary`.

use super::elf_bounds::{
    parse_header, sysimage_note, SegWalk, SysImage, SysImageRefusal, WalkEnd, WalkReject, EM_AARCH64, EM_RISCV,
    EM_X86_64, PT_LOAD, PT_NOTE,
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
    let hdr = parse_header(img, m).expect("the header parses");
    let mut p = params(m, true);
    p.sysimage_note_type = SYSIMAGE_TYPE;
    p.sysimage = loaded;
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

/// **A client runs against the image its note names**, and the walk hands
/// the loader that image's window.
#[test]
fn client_runs_on_its_image() {
    for m in MACHINES {
        let end = run(m, &bound(m, IMG), Some(IMG)).expect("a bound client loads");
        assert_eq!(end.sysimage, Some(IMG));
        assert!(end.entry_ok);
    }
}

/// **A kernel that maps no system image refuses every client**: one built
/// without the option, or one whose image file was missing or refused.
///
/// **Canary.** `sysimage-note-ignored-canary`: the client runs.
#[test]
fn no_image_refuses_the_client() {
    for m in MACHINES {
        assert_eq!(run(m, &bound(m, IMG), None).err(), Some(WalkReject::SysImage(SysImageRefusal::NoImage)));
    }
}

/// **A note that names another image is refused**: another digest, base or
/// length.
///
/// **Canary.** `sysimage-digest-unchecked-canary`: a note of another digest
/// loads.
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

/// **No segment of a client may sit on the window.**
///
/// **Canary.** `sysimage-overlap-canary`: the segment loads.
#[test]
fn segment_on_window_is_refused() {
    let notes = [(SYSIMAGE_TYPE, desc(IMG, 0))];
    for m in MACHINES {
        let over = (PT_LOAD, 6, 0x2000, IMG.base + 0x1000, 0x100, 0x100);
        let img = client(m, &[note_ph(&notes), TEXT, over], &notes);
        assert_eq!(run(m, &img, Some(IMG)).err(), Some(WalkReject::SysImage(SysImageRefusal::Overlap)));
    }
}

/// **The note's shape is exact**: 48 bytes, zero flags, one note, before
/// every loaded segment.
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

/// **An unknown critical note is refused, an unknown optional one is not.**
///
/// **Canary.** `note-unknown-ignored-canary`: the critical one loads.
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
