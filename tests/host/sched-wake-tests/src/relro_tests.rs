// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `PT_GNU_RELRO` as the loader reads it (`elf_bounds::{relro_range, check_native_layout}`), for the
//! machine types of the three ISAs: the sealed range is in whole granules, one header only, inside
//! one writable segment, native images only. Canary `relro-writable-canary` (gate row).

use super::elf_bounds::{
    check_native_layout, parse_header, relro_range, RelocReject, RelroRange, EM_AARCH64, EM_RISCV, EM_X86_64, ET_DYN, PT_GNU_RELRO,
    PT_LOAD,
};
use super::elf_walk::{image, Ph};

const MACHINES: [u16; 3] = [EM_RISCV, EM_AARCH64, EM_X86_64];
const GRANULES: [usize; 3] = [0x1000, 0x4000, 0x1_0000];
const R: u32 = 4;
const RX: u32 = 5;
const RW: u32 = 6;
const DATA: u64 = 0x30_0000;

fn text() -> Ph {
    (PT_LOAD, RX, 0x1000, 0x20_0000, 0x100, 0x100)
}

fn data() -> Ph {
    (PT_LOAD, RW, 0x2000, DATA, 0x1_0000, 0x2_0000)
}

fn relro(va: u64, memsz: u64) -> Ph {
    (PT_GNU_RELRO, R, 0x2000, va, memsz, memsz)
}

fn img(m: u16, phs: &[Ph]) -> Vec<u8> {
    let mut b = image(m, 0x20_0000, phs, 0x4000);
    b[16..18].copy_from_slice(&ET_DYN.to_le_bytes());
    b
}

fn range(m: u16, phs: &[Ph], granule: usize, native: bool) -> Result<Option<RelroRange>, RelocReject> {
    let b = img(m, phs);
    relro_range(&b, parse_header(&b, m).expect("the header parses"), granule, native)
}

/// **A native image's RELRO is sealed whole, when it was linked to the granule.**
///
/// **Mutation.** `relro_range` ignores the header (canary `relro-writable-canary`), or returns the
/// unrounded range: red.
#[test]
fn relro_range_seals_native() {
    for m in MACHINES {
        for g in GRANULES {
            let r = range(m, &[text(), data(), relro(DATA, 0x1_0000)], g, true).unwrap();
            assert_eq!(r, Some(RelroRange { start: 0x30_0000, end: 0x31_0000, left_writable: 0 }), "granule {g:#x}");
        }
        assert_eq!(range(m, &[text(), data()], 0x1000, true), Ok(None));
    }
}

/// **The end rounds down to the granule, the start up: no byte of data is sealed.**
///
/// **Mutation.** Round the end up, or the start down: the sealed range grows over writable data.
#[test]
fn relro_end_rounds_down() {
    for m in MACHINES {
        let r = range(m, &[text(), data(), relro(DATA, 0x1_1800)], 0x1000, true).unwrap().unwrap();
        assert_eq!((r.start, r.end, r.left_writable), (0x30_0000, 0x31_1000, 0x800));
        let r = range(m, &[text(), data(), relro(DATA + 0x800, 0x2800)], 0x1000, true).unwrap().unwrap();
        assert_eq!((r.start, r.end, r.left_writable), (0x30_1000, 0x30_3000, 0x800));
    }
}

/// **Nothing the granule leaves writable goes unreported.** A range linked to a smaller page than the
/// kernel's granule seals less than it names, and says by how much; one linked to the granule seals
/// all of it.
///
/// **Mutation.** `left_writable` forced to 0, or computed from the unrounded range: red.
#[test]
fn no_relro_byte_writable() {
    for m in MACHINES {
        for g in GRANULES {
            let whole = range(m, &[text(), data(), relro(DATA, g as u64)], g, true).unwrap().unwrap();
            assert_eq!((whole.end - whole.start, whole.left_writable), (g, 0), "linked to {g:#x}");
            let small = range(m, &[text(), data(), relro(DATA, 0x1000)], g, true).unwrap().unwrap();
            assert_eq!(small.end - small.start + small.left_writable, 0x1000);
            assert_eq!(small.left_writable == 0, g == 0x1000, "granule {g:#x}");
        }
    }
}

/// **A header outside a writable segment, a second header, a range that wraps and a granule that is
/// not a power of two are refused.**
///
/// **Mutation.** Drop the writable-segment test, the repeat test, the overflow check or the granule
/// check: the matching case is accepted.
#[test]
fn malformed_relro_refused() {
    for m in MACHINES {
        let bad = Err(RelocReject::Relro);
        assert_eq!(range(m, &[text(), data(), relro(0x20_0000, 0x100)], 0x1000, true), bad);
        assert_eq!(range(m, &[text(), data(), relro(0x50_0000, 0x1000)], 0x1000, true), bad);
        assert_eq!(range(m, &[text(), data(), relro(DATA + 0x1_f000, 0x2000)], 0x1000, true), bad);
        assert_eq!(range(m, &[text(), data(), relro(DATA, 0x1000), relro(DATA + 0x1000, 0x1000)], 0x1000, true), bad);
        assert_eq!(range(m, &[text(), data(), relro(u64::MAX - 0xff, 0x1000)], 0x1000, true), bad);
        assert_eq!(range(m, &[text(), data(), relro(DATA, 0x1000)], 0x1800, true), bad);
        assert_eq!(range(m, &[text(), data(), relro(DATA, 0x1000)], 0, true), bad);
    }
}

/// **The loader's own refusal point reads the header.** `check_native_layout` refuses what
/// `relro_range` refuses, for a native image only.
///
/// **Mutation.** `check_native_layout` does not call `relro_header`: the native case is accepted.
#[test]
fn layout_check_reads_relro() {
    for m in MACHINES {
        let bad = img(m, &[text(), data(), relro(0x20_0000, 0x100)]);
        let hdr = parse_header(&bad, m).unwrap();
        assert_eq!(check_native_layout(&bad, hdr, true), Err(RelocReject::Relro));
        assert_eq!(check_native_layout(&bad, hdr, false), Ok(()));
        let good = img(m, &[text(), data(), relro(DATA, 0x1000)]);
        assert_eq!(check_native_layout(&good, parse_header(&good, m).unwrap(), true), Ok(()));
    }
}

/// **A foreign image's RELRO is left to its program.** It relocates itself inside RELRO before its
/// own `mprotect`, so the loader neither seals nor refuses it.
///
/// **Mutation.** Seal whatever the image says: a foreign image gets a range, or a malformed one is
/// refused.
#[test]
fn foreign_relro_left_alone() {
    for m in MACHINES {
        assert_eq!(range(m, &[text(), data(), relro(DATA, 0x1000)], 0x1000, false), Ok(None));
        assert_eq!(range(m, &[text(), data(), relro(0x20_0000, 0x100), relro(DATA, 0x1000)], 0x1000, false), Ok(None));
    }
}

/// **An empty header seals nothing.**
///
/// **Mutation.** Treat a zero length as a range: `Some` of an empty range, or a refusal.
#[test]
fn empty_relro_is_none() {
    for m in MACHINES {
        assert_eq!(range(m, &[text(), data(), relro(DATA, 0)], 0x1000, true), Ok(None));
    }
}

#[test]
fn relro_seals_where_loaded() {
    // Program headers from the ARM abitest. Its RELRO word is at 0x227cc8.
    let va = 0x227758;
    let ph = (PT_LOAD, RW, 0x25758, va, 0x1700, 0x18a8);
    let range = |phs: &[Ph]| range(EM_AARCH64, phs, 4096, true).unwrap().unwrap();
    let r = range(&[text(), ph, relro(va, 0x18a8)]);
    assert_eq!(r.placed(0), Ok((0x227000, 0x229000)));
    assert_eq!(r.placed(0x41000), Ok((0x268000, 0x26a000)));
    assert_eq!(r.placed(usize::MAX), Err(RelocReject::Relro));
    let live_prefix = (PT_LOAD, RW, 0x25000, 0x227000, 8, 8);
    assert_eq!(range(&[text(), live_prefix, ph, relro(va, 0x18a8)]).placed(0), Err(RelocReject::Relro));
}
