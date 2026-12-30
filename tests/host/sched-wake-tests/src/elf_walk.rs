// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The header walk the loader and the fuzz target share
//! (`elf_bounds::{parse_header, SegWalk, page_copy}`), run for the machine types
//! of all three ISAs. Canaries: `elf-machine-canary`, `elf-entry-align-canary`,
//! `elf-page-copy-canary`, and for the relocation contract
//! `elf-etype-canary`, `elf-reloc-type-canary` (gate rows).

use azos_abi::version::Version;
use super::elf_bounds::{
    AbiRefusal, check_native_layout, check_relocs, entry_align, landing_pads, pads_verdict, PadsVerdict, fill_runs, page_copy, parse_header, shadow_stack, read_loaded, relative_type,
    ImageParams, IsaRefusal, PageCopy, RelocReject, SegLimits, SegReject, SegWalk, WalkReject, EM_AARCH64, EM_RISCV, EM_X86_64, ET_DYN,
    ET_EXEC,    PT_DYNAMIC, PT_GNU_PROPERTY, PT_GNU_STACK, PT_INTERP, PT_LOAD, PT_NOTE,
};

const MACHINES: [u16; 3] = [EM_RISCV, EM_AARCH64, EM_X86_64];
const R: u32 = 4;
const RX: u32 = 5;
const RW: u32 = 6;
/// `EF_RISCV_RVC`.
const RV_IMAC: u32 = 1;
const ABI_TYPE: u32 = 0x4157;
const ABI_TYPE_PRE_V1: u32 = 0x4156;
const ABI: Version = Version::new(1, 3);
const SYSIMAGE_TYPE: u32 = 0x4158;

pub(super) fn params(machine: u16, refuse_exec_headers: bool) -> ImageParams {
    ImageParams {
        machine,
        isa_flags: if machine == EM_RISCV { RV_IMAC } else { 0 },
        limits: SegLimits { guard_limit: 0x1_0000, low_max: 0x0200_0000, page_size: 4096 },
        refuse_exec_headers,
        abi_note_type: ABI_TYPE,
        abi_note_type_pre_v1: ABI_TYPE_PRE_V1,
        abi: ABI,
        sysimage_note_type: SYSIMAGE_TYPE,
        sysimages: [None; 2],
        guest_dyn: None,
        aslr_delta: 0,
    }
}

/// `(p_type, p_flags, p_offset, p_vaddr, p_filesz, p_memsz)`.
pub(super) type Ph = (u32, u32, u64, u64, u64, u64);

/// A 64-bit little-endian image of `len` bytes: the ELF header, then the
/// program headers at offset 64.
pub(super) fn image(machine: u16, entry: u64, phs: &[Ph], len: usize) -> Vec<u8> {
    let mut b = vec![0u8; len];
    b[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
    b[4] = 2;
    b[5] = 1;
    b[18..20].copy_from_slice(&machine.to_le_bytes());
    b[24..32].copy_from_slice(&entry.to_le_bytes());
    b[32..40].copy_from_slice(&64u64.to_le_bytes());
    b[54..56].copy_from_slice(&56u16.to_le_bytes());
    b[56..58].copy_from_slice(&(phs.len() as u16).to_le_bytes());
    for (i, &(t, f, off, va, fsz, msz)) in phs.iter().enumerate() {
        let o = 64 + i * 56;
        b[o..o + 4].copy_from_slice(&t.to_le_bytes());
        b[o + 4..o + 8].copy_from_slice(&f.to_le_bytes());
        b[o + 8..o + 16].copy_from_slice(&off.to_le_bytes());
        b[o + 16..o + 24].copy_from_slice(&va.to_le_bytes());
        b[o + 32..o + 40].copy_from_slice(&fsz.to_le_bytes());
        b[o + 40..o + 48].copy_from_slice(&msz.to_le_bytes());
        b[o + 48..o + 56].copy_from_slice(&0x1_0000u64.to_le_bytes());
    }
    b
}

fn walk(img: &[u8], machine: u16, refuse_exec_headers: bool) -> (Vec<Result<super::elf_bounds::Segment, WalkReject>>, super::elf_bounds::WalkEnd) {
    let hdr = parse_header(img, machine).expect("the header parses");
    let mut w = SegWalk::new(img, img.len(), hdr, params(machine, refuse_exec_headers));
    let segs: Vec<_> = (&mut w).collect();
    (segs, w.finish())
}

/// One text segment at 0x20_0000 holding its file bytes from offset 0x1000.
fn text(machine: u16, entry: u64) -> Vec<u8> {
    image(machine, entry, &[(PT_LOAD, RX, 0x1000, 0x20_0000, 0x100, 0x100)], 0x2000)
}

#[test]
fn a_foreign_machine_is_refused() {
    for m in MACHINES {
        let img = text(m, 0x20_0000);
        for expect in MACHINES {
            assert_eq!(parse_header(&img, expect).is_some(), m == expect, "image {m:#x} read as {expect:#x}");
        }
    }
}

/// Soft-float code runs anywhere; double needs F and D; the rest has no machine.
#[test]
fn isa_flags_admission() {
    const RV_GC: u32 = 5;
    for (e_flags, imac, gc) in [
        (0u32, None, None), (1, None, None), (5, Some(4), None), (4, Some(4), None), (2, Some(2), Some(2)), (3, Some(2), Some(2)),
        (6, Some(6), Some(2)), (8, Some(8), Some(8)), (0x11, Some(0x10), Some(0x10)), (0x8000_0001, Some(0x8000_0000), Some(0x8000_0000)),
    ] {
        let mut img = text(EM_RISCV, 0x20_0000);
        img[48..52].copy_from_slice(&e_flags.to_le_bytes());
        let hdr = parse_header(&img, EM_RISCV).expect("the header parses");
        for (allowed, more) in [(RV_IMAC, imac), (RV_GC, gc)] {
            let mut w = SegWalk::new(&img, img.len(), hdr, ImageParams { isa_flags: allowed, ..params(EM_RISCV, true) });
            let first = w.next().expect("a segment or a refusal");
            let want = more.map(|bits| WalkReject::Isa(IsaRefusal(bits)));
            assert_eq!(first.err(), want, "e_flags {e_flags:#x} where {allowed:#x} runs");
        }
    }
    for m in [EM_AARCH64, EM_X86_64] {
        let mut img = text(m, 0x20_0000);
        img[48] = 1;
        assert_eq!(walk(&img, m, true).0, [Err(WalkReject::Isa(IsaRefusal(1)))]);
    }
}

#[test]
fn an_entry_off_the_instruction_alignment_is_accepted_on_x86_only() {
    for m in MACHINES {
        assert_eq!(entry_align(m), if m == EM_X86_64 { 1 } else { 2 });
        let (_, odd) = walk(&text(m, 0x20_0011), m, true);
        assert_eq!(odd.entry_ok, m == EM_X86_64, "odd entry on machine {m:#x}");
        let (_, even) = walk(&text(m, 0x20_0010), m, true);
        assert!(even.entry_ok, "even entry on machine {m:#x}");
    }
}

#[test]
fn the_entry_must_lie_in_the_file_backed_part_of_an_executable_segment() {
    for m in MACHINES {
        // In the zero-filled tail, a writable segment, a read-only one, below the segment.
        let bss = image(m, 0x20_0200, &[(PT_LOAD, RX, 0x1000, 0x20_0000, 0x100, 0x400)], 0x2000);
        assert!(!walk(&bss, m, true).1.entry_ok);
        for flags in [RW, R, 7] {
            let img = image(m, 0x20_0010, &[(PT_LOAD, flags, 0x1000, 0x20_0000, 0x100, 0x100)], 0x2000);
            assert!(!walk(&img, m, true).1.entry_ok, "flags {flags}");
        }
        assert!(!walk(&text(m, 0x1f_fff0), m, true).1.entry_ok);
        assert!(walk(&text(m, 0x20_00fe), m, true).1.entry_ok);
    }
}

#[test]
fn program_table_one_byte_past() {
    let m = EM_X86_64;
    let good = image(m, 0x20_0000, &[(PT_LOAD, RX, 0x1000, 0x20_0000, 0x100, 0x100)], 0x2000);
    // The one program header moved so that its last byte is the file's last, then one further.
    let moved = |past: usize| {
        let mut img = good.clone();
        let at = img.len() - 56 + past;
        img.copy_within(64..120 - past, at);
        img[32..40].copy_from_slice(&(at as u64).to_le_bytes());
        img
    };
    assert!(matches!(walk(&moved(0), m, false).0.as_slice(), [Ok(_)]));
    let img = moved(1);
    assert_eq!(walk(&img, m, false).0, vec![Err(WalkReject::ProgramTable)]);
    let hdr = parse_header(&img, m).unwrap();
    let taken = fill_runs(&img, img.len(), hdr, params(m, false), 0..img.len(), false, |_, _, _, _| panic!("a run"));
    // The canary's own loop skips the entry instead of refusing the table.
    assert_eq!(taken, cfg!(feature = "elf-fill-canary"));
}

#[test]
fn a_truncated_program_table_refuses_the_image() {
    for m in MACHINES {
        let mut img = image(m, 0x20_0000, &[(PT_LOAD, RX, 0x1000, 0x20_0000, 0x100, 0x100)], 0x2000);
        img[56..58].copy_from_slice(&200u16.to_le_bytes()); // 200 headers claimed, the blob ends first
        let (segs, end) = walk(&img, m, false);
        assert_eq!(segs.last(), Some(&Err(WalkReject::ProgramTable)));
        assert_eq!(segs.iter().filter(|s| s.is_ok()).count(), 1, "the segment that fit is yielded, then the refusal");
        assert!(!end.native);
        // An offset that overflows is the same refusal.
        let mut img = text(m, 0x20_0000);
        img[32..40].copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(walk(&img, m, true).0, vec![Err(WalkReject::ProgramTable)]);
    }
}

#[test]
fn the_walk_stops_at_its_first_refusal() {
    let m = EM_X86_64;
    let img = image(m, 0x20_0000, &[
        (PT_LOAD, RX, 0x1000, 0x20_0000, 0x100, 0x100),
        (PT_LOAD, R, 0x1100, 0x1_0000 - 0x1000, 0x10, 0x10), // below the guard
        (PT_LOAD, R, 0x1200, 0x30_0000, 0x10, 0x10),
    ], 0x2000);
    let (segs, _) = walk(&img, m, true);
    assert_eq!(segs.len(), 2);
    assert!(segs[0].is_ok());
    assert_eq!(segs[1], Err(WalkReject::Segment(SegReject::NullGuard)));
}

#[test]
fn the_abi_note_and_the_stack_request_are_read_from_the_headers() {
    let m = EM_AARCH64;
    let note = |ty: u32, ver: u32| {
        // One note segment at 0x1800: name "AZOS\0", a 4-byte descriptor.
        let mut img = image(m, 0x20_0000, &[
            (PT_LOAD, RX, 0x1000, 0x20_0000, 0x100, 0x100),
            (PT_NOTE, R, 0x1800, 0, 28, 28),
            (PT_GNU_STACK, RW, 0, 0, 0, 0x8000),
        ], 0x2000);
        let at = 0x1800;
        img[at..at + 4].copy_from_slice(&5u32.to_le_bytes());
        img[at + 4..at + 8].copy_from_slice(&4u32.to_le_bytes());
        img[at + 8..at + 12].copy_from_slice(&ty.to_le_bytes());
        img[at + 12..at + 17].copy_from_slice(b"AZOS\0");
        img[at + 20..at + 24].copy_from_slice(&ver.to_le_bytes());
        img
    };
    let (segs, end) = walk(&note(ABI_TYPE, ABI.to_word()), m, true);
    assert!(segs.iter().all(|s| s.is_ok()));
    assert!(end.native && end.stack_req == 0x8000 && end.entry_ok);
    let older = walk(&note(ABI_TYPE, Version::new(1, 0).to_word()), m, true);
    assert!(older.0.iter().all(|s| s.is_ok()) && older.1.native, "an older minor is served");
    let refused = |ty: u32, w: u32| walk(&note(ty, w), m, true).0.last().copied();
    let v = |a, b| Version::new(a, b);
    assert_eq!(refused(ABI_TYPE, v(1, ABI.minor + 1).to_word()), Some(Err(WalkReject::Abi(AbiRefusal::Newer(v(1, ABI.minor + 1))))));
    assert_eq!(refused(ABI_TYPE, v(2, 0).to_word()), Some(Err(WalkReject::Abi(AbiRefusal::Major(v(2, 0))))));
    assert_eq!(refused(ABI_TYPE, v(0, 2).to_word()), Some(Err(WalkReject::Abi(AbiRefusal::Major(v(0, 2))))));
    // No note is no refusal, and not native.
    let (_, none) = walk(&text(m, 0x20_0000), m, true);
    assert!(!none.native && none.stack_req == 0);
}

/// **An image built before the freeze is refused by name**, whatever number
/// its note names (one equal to this ABI's word included).
///
/// **Canary.** `abi-pre-v1-loaded-canary`: its note is read as this ABI's.
#[test]
fn pre_freeze_images_are_refused() {
    let m = EM_AARCH64;
    for n in [ABI.to_word(), 1, 10] {
        let mut img = image(m, 0x20_0000, &[(PT_LOAD, RX, 0x1000, 0x20_0000, 0x100, 0x100), (PT_NOTE, R, 0x1800, 0, 24, 24)], 0x2000);
        let at = 0x1800;
        img[at..at + 4].copy_from_slice(&5u32.to_le_bytes());
        img[at + 4..at + 8].copy_from_slice(&4u32.to_le_bytes());
        img[at + 8..at + 12].copy_from_slice(&ABI_TYPE_PRE_V1.to_le_bytes());
        img[at + 12..at + 17].copy_from_slice(b"AZOS\0");
        img[at + 20..at + 24].copy_from_slice(&n.to_le_bytes());
        assert_eq!(walk(&img, m, true).0.last(), Some(&Err(WalkReject::Abi(AbiRefusal::PreFreeze(n)))), "{n}");
    }
}

#[test]
fn an_executable_segment_over_the_headers_is_refused_only_when_asked() {
    for m in MACHINES {
        // The text segment's file range starts at 0: the ELF header is in it.
        let img = image(m, 0x20_0000, &[(PT_LOAD, RX, 0, 0x20_0000, 0x1000, 0x1000)], 0x2000);
        assert_eq!(walk(&img, m, true).0, vec![Err(WalkReject::Segment(SegReject::ExecMapsHeaders))]);
        assert!(walk(&img, m, false).0.iter().all(|s| s.is_ok()));
    }
}

/// Canary: `elf-under-aligned-canary` accepts an image linked for a smaller page than the kernel's.
#[test]
fn smaller_page_link_refused() {
    for m in MACHINES {
        for page in [0x1000usize, 0x4000, 0x1_0000] {
            for align in [0u64, 1, 0x800, 0x1000, 0x4000, 0x1_0000, 0x20_0000] {
                let mut img = text(m, 0x20_0000);
                img[64 + 48..64 + 56].copy_from_slice(&align.to_le_bytes());
                let mut p = params(m, true);
                p.limits.page_size = page;
                let hdr = parse_header(&img, m).expect("the header parses");
                let got = SegWalk::new(&img, img.len(), hdr, p).next().expect("one segment").map(|_| ());
                let want = if align >= page as u64 { Ok(()) } else { Err(WalkReject::Segment(SegReject::UnderAligned)) };
                assert_eq!(got, want, "p_align {align:#x} on a page of {page:#x}");
            }
        }
    }
}

#[test]
fn a_page_shared_by_segments_mapped_differently_is_refused_by_the_walk() {
    let m = EM_RISCV;
    let img = image(m, 0x20_0000, &[
        (PT_LOAD, RX, 0x1000, 0x20_0000, 0x100, 0x100),
        (PT_LOAD, R, 0x1100, 0x20_0100, 0x10, 0x10),
    ], 0x2000);
    assert_eq!(walk(&img, m, true).0[1], Err(WalkReject::Segment(SegReject::SharedPageMixedPerms)));
}

#[test]
fn a_segment_that_starts_mid_page_is_copied_to_its_offset_in_the_page() {
    // The segment holds file bytes 0x3000.. at 0x2800..0x2c00: the page at 0x2000 gets them at 0x800.
    assert_eq!(page_copy(0x2000, 0x2800, 0x3000, 0x400, 4096, 0x10000), PageCopy::Copy { dest: 0x800, src: 0x3000, n: 0x400 });
    // A segment that runs on into the next page: the second page gets the rest from its start.
    assert_eq!(page_copy(0x2000, 0x2800, 0x3000, 0x1000, 4096, 0x10000), PageCopy::Copy { dest: 0x800, src: 0x3000, n: 0x800 });
    assert_eq!(page_copy(0x3000, 0x2800, 0x3000, 0x1000, 4096, 0x10000), PageCopy::Copy { dest: 0, src: 0x3800, n: 0x800 });
    // No file byte on the page (the segment's zero-filled tail, or a page before it).
    assert_eq!(page_copy(0x4000, 0x2800, 0x3000, 0x1000, 4096, 0x10000), PageCopy::Nothing);
    assert_eq!(page_copy(0x1000, 0x2800, 0x3000, 0x1000, 4096, 0x10000), PageCopy::Nothing);
    // Bytes past the blob, or an overflowing source, are skipped.
    assert_eq!(page_copy(0x2000, 0x2800, 0x3000, 0x400, 4096, 0x3100), PageCopy::Skipped);
    assert_eq!(page_copy(0x2000, 0x2000, usize::MAX - 8, 0x400, 4096, usize::MAX), PageCopy::Skipped);
}

/// The streamed fill writes file bytes only where the walk mapped pages. A
/// `PT_LOAD` with `p_memsz == 0` maps nothing and is skipped, whatever
/// `p_filesz` says; its bytes must reach no page, in any chunking of the file.
/// Canary `elf-fill-canary` (gate row): the fill walks every `PT_LOAD` itself.
#[test]
fn a_segment_without_memory_receives_no_file_bytes() {
    for m in MACHINES {
        let img = image(m, 0x20_0000, &[
            (PT_LOAD, RX, 0x1000, 0x20_0000, 0x100, 0x100),
            // No memory, a page of file bytes, aimed at the vDSO page.
            (PT_LOAD, RW, 0x1800, 0x01ff_f000, 0x800, 0),
        ], 0x3000);
        let hdr = parse_header(&img, m).unwrap();
        for chunk in [0x40usize, 0x1000, img.len()] {
            let (mut bytes, mut off) = (0usize, 0usize);
            while off < img.len() {
                let n = chunk.min(img.len() - off);
                assert!(fill_runs(&img, img.len(), hdr, params(m, true), off..off + n, false, |page, in_page, src, len| {
                    assert_eq!(page, 0x20_0000, "a run on page {page:#x}: bytes for a segment that maps none");
                    assert!(in_page + len <= 0x100 && src + len <= n);
                    bytes += len;
                    true
                }));
                off += n;
            }
            assert_eq!(bytes, 0x100, "chunk {chunk:#x}: exactly the mapped segment's file bytes");
        }
    }
}

/// A run crosses no page, and a segment that starts mid-page fills from there.
#[test]
fn fill_runs_split_at_pages_and_start_where_the_segment_does() {
    let m = EM_X86_64;
    let img = image(m, 0x20_0800, &[(PT_LOAD, RX, 0x1000, 0x20_0800, 0x1000, 0x1000)], 0x3000);
    let hdr = parse_header(&img, m).unwrap();
    let mut runs = Vec::new();
    assert!(fill_runs(&img, img.len(), hdr, params(m, true), 0..img.len(), false, |page, in_page, src, len| {
        runs.push((page, in_page, src, len));
        true
    }));
    assert_eq!(runs, vec![(0x20_0000, 0x800, 0x1000, 0x800), (0x20_1000, 0, 0x1800, 0x800)]);
}

// ── The relocation contract ──────────────────────────────────────────────────

const DT_RELA: u64 = 7;
const DT_RELASZ: u64 = 8;
const DT_RELAENT: u64 = 9;
/// The rela table (R, 0x20_0000), the text (RX, 0x20_1000), the data with the
/// dynamic table at its start and the relocated words after it (RW, 0x20_2000).
const RELA_VA: u64 = 0x20_0000;
const TEXT_VA: u64 = 0x20_1000;
const DATA_VA: u64 = 0x20_2000;
const WORD_VA: u64 = 0x20_2100;

/// A native static PIE of `machine` with `relocs` (`(r_offset, type)`) and the
/// extra dynamic `tags`, `e_type` `et`, a `PT_INTERP` when `interp`.
fn pie(m: u16, et: u16, relocs: &[(u64, u32)], tags: &[(u64, u64)], interp: bool) -> Vec<u8> {
    let mut phs = vec![
        (PT_LOAD, R, 0x1000, RELA_VA, 0x400, 0x400),
        (PT_LOAD, RX, 0x2000, TEXT_VA, 0x100, 0x100),
        (PT_LOAD, RW, 0x3000, DATA_VA, 0x200, 0x200),
        (PT_DYNAMIC, RW, 0x3000, DATA_VA, 0x100, 0x100),
        (PT_NOTE, R, 0x3800, 0, 24, 24),
    ];
    if interp {
        phs.push((PT_INTERP, R, 0x3900, 0, 8, 8));
    }
    let mut img = image(m, TEXT_VA, &phs, 0x4000);
    img[16..18].copy_from_slice(&et.to_le_bytes());
    for (i, &(off, ty)) in relocs.iter().enumerate() {
        let at = 0x1000 + i * 24;
        img[at..at + 8].copy_from_slice(&off.to_le_bytes());
        img[at + 8..at + 16].copy_from_slice(&u64::from(ty).to_le_bytes());
        img[at + 16..at + 24].copy_from_slice(&0x20_1010u64.to_le_bytes());
    }
    let rela = [(DT_RELA, RELA_VA), (DT_RELASZ, 24 * relocs.len() as u64), (DT_RELAENT, 24)];
    for (i, &(tag, val)) in rela.iter().chain(tags).enumerate() {
        let at = 0x3000 + i * 16;
        img[at..at + 8].copy_from_slice(&tag.to_le_bytes());
        img[at + 8..at + 16].copy_from_slice(&val.to_le_bytes());
    }
    let at = 0x3800;
    img[at..at + 4].copy_from_slice(&5u32.to_le_bytes());
    img[at + 4..at + 8].copy_from_slice(&4u32.to_le_bytes());
    img[at + 8..at + 12].copy_from_slice(&ABI_TYPE.to_le_bytes());
    img[at + 12..at + 17].copy_from_slice(b"AZOS\0");
    img[at + 20..at + 24].copy_from_slice(&ABI.to_word().to_le_bytes());
    img
}

/// Both halves of the contract over the whole image, as the loader runs them.
fn relocatable(img: &[u8], m: u16) -> Result<usize, RelocReject> {
    let (segs, end) = walk(img, m, true);
    assert!(segs.iter().all(|s| s.is_ok()), "the walk accepts the fixture");
    let hdr = parse_header(img, m).unwrap();
    check_native_layout(img, hdr, end.native)?;
    check_relocs(img, hdr, m, end.native, &mut |va, out| read_loaded(img, hdr, va, out))
}

/// The absolute 64-bit relocation of each machine (`R_RISCV_64`,
/// `R_AARCH64_ABS64`, `R_X86_64_64`).
fn absolute(m: u16) -> u32 {
    match m {
        EM_RISCV => 2,
        EM_AARCH64 => 257,
        _ => 1,
    }
}

#[test]
fn relative_only_images_load() {
    for m in MACHINES {
        let rel = relative_type(m);
        let img = pie(m, ET_DYN, &[(WORD_VA, rel), (WORD_VA + 8, rel)], &[], false);
        assert!(walk(&img, m, true).1.native);
        assert_eq!(relocatable(&img, m), Ok(2), "machine {m:#x}");
        assert_eq!(relocatable(&pie(m, ET_DYN, &[], &[], false), m), Ok(0));
    }
}

/// **Canary.** `elf-reloc-type-canary`: any type passes.
#[test]
fn absolute_relocation_is_refused() {
    for m in MACHINES {
        let rel = relative_type(m);
        let img = pie(m, ET_DYN, &[(WORD_VA, rel), (WORD_VA + 8, absolute(m))], &[], false);
        assert_eq!(relocatable(&img, m), Err(RelocReject::Type(absolute(m))), "machine {m:#x}");
        // Another machine's relative type is not this one's.
        for other in MACHINES.into_iter().filter(|&o| o != m) {
            let img = pie(m, ET_DYN, &[(WORD_VA, relative_type(other))], &[], false);
            assert_eq!(relocatable(&img, m), Err(RelocReject::Type(relative_type(other))));
        }
    }
}

#[test]
fn relocation_into_text_is_refused() {
    for m in MACHINES {
        let rel = relative_type(m);
        for at in [TEXT_VA + 0x10, RELA_VA, DATA_VA + 0x1fc, 0x30_0000] {
            let img = pie(m, ET_DYN, &[(at, rel)], &[], false);
            assert_eq!(relocatable(&img, m), Err(RelocReject::Target(at)), "{at:#x}");
        }
    }
}

#[test]
fn other_relocation_forms_are_refused() {
    let m = EM_RISCV;
    // DT_NEEDED, DT_PLTRELSZ, DT_REL, DT_RELSZ, DT_TEXTREL, DT_JMPREL.
    for tag in [1u64, 2, 17, 18, 22, 23] {
        let img = pie(m, ET_DYN, &[], &[(tag, 0x20_0000)], false);
        assert_eq!(relocatable(&img, m), Err(RelocReject::Form(tag)), "tag {tag}");
    }
    // DT_FLAGS with DF_TEXTREL, and without it.
    assert_eq!(relocatable(&pie(m, ET_DYN, &[], &[(30, 4)], false), m), Err(RelocReject::Form(30)));
    assert_eq!(relocatable(&pie(m, ET_DYN, &[], &[(30, 8)], false), m), Ok(0));
    // An entry size that is not Elf64_Rela's.
    let img = pie(m, ET_DYN, &[(WORD_VA, relative_type(m))], &[(DT_RELAENT, 16)], false);
    assert_eq!(relocatable(&img, m), Err(RelocReject::Table));
}

#[test]
fn unreadable_reloc_table_is_refused() {
    for m in MACHINES {
        // The table runs past the file-backed part of its segment.
        let img = pie(m, ET_DYN, &[(WORD_VA, relative_type(m))], &[(DT_RELA, RELA_VA + 0x3f0)], false);
        assert_eq!(relocatable(&img, m), Err(RelocReject::Table));
        let img = pie(m, ET_DYN, &[(WORD_VA, relative_type(m))], &[(DT_RELA, 0x40_0000)], false);
        assert_eq!(relocatable(&img, m), Err(RelocReject::Table));
        // An address the headers do not place in the image never reaches the reader.
        let hdr = parse_header(&img, m).unwrap();
        let mut reads = Vec::new();
        let mut read = |va: usize, out: &mut [u8]| {
            reads.push(va);
            read_loaded(&img, hdr, va, out)
        };
        assert_eq!(check_relocs(&img, hdr, m, true, &mut read), Err(RelocReject::Table));
        assert!(reads.iter().all(|&va| (DATA_VA as usize..DATA_VA as usize + 0x100).contains(&va)), "{reads:x?}");
        let mut outside = img.clone();
        outside[64 + 3 * 56 + 16..64 + 3 * 56 + 24].copy_from_slice(&0x30_0000u64.to_le_bytes());
        let hdr = parse_header(&outside, m).unwrap();
        assert_eq!(check_relocs(&outside, hdr, m, true, &mut |_, _| panic!("read outside the image")), Err(RelocReject::Table));
    }
}

/// **Canary.** `elf-etype-canary`: any `e_type` passes.
#[test]
fn other_elf_types_are_refused() {
    for m in MACHINES {
        for et in [0u16, 1, 4] {
            let img = pie(m, et, &[], &[], false);
            assert_eq!(relocatable(&img, m), Err(RelocReject::ElfType(et)), "e_type {et}");
            let hdr = parse_header(&img, m).unwrap();
            assert_eq!(check_native_layout(&img, hdr, false), Ok(()), "a foreign image is not held to it");
        }
        for et in [ET_DYN, ET_EXEC] {
            assert_eq!(relocatable(&pie(m, et, &[], &[], true), m), Err(RelocReject::Interp), "e_type {et}");
        }
    }
}

fn foreign_image(m: u16, et: u16, interp: bool) -> Vec<u8> {
    let mut phs = vec![(PT_LOAD, RX, 0x1000, TEXT_VA, 16, 16)];
    if interp {
        phs.push((PT_INTERP, R, 0x800, 0, 7, 7));
    }
    let mut img = image(m, TEXT_VA, &phs, 0x2000);
    img[16..18].copy_from_slice(&et.to_le_bytes());
    if interp {
        img[0x800..0x807].copy_from_slice(b"/ld.so\0");
    }
    img
}

/// Canary `foreign-interp-canary` admits the image that lacks the native ABI note.
#[test]
fn foreign_interpreter_is_refused() {
    for m in MACHINES {
        for et in [ET_DYN, ET_EXEC] {
            assert_eq!(relocatable(&foreign_image(m, et, true), m), Err(RelocReject::ForeignInterp), "e_type {et}");
            assert_eq!(relocatable(&pie(m, et, &[], &[], true), m), Err(RelocReject::Interp), "e_type {et}");
        }
    }
    assert_eq!(RelocReject::ForeignInterp.to_string(), "a foreign image asks for a dynamic linker; only static foreign images run");
}

#[test]
fn static_foreign_image_still_loads() {
    for m in MACHINES {
        for et in [ET_DYN, ET_EXEC] {
            assert_eq!(relocatable(&foreign_image(m, et, false), m), Ok(0), "e_type {et}");
        }
    }
}

/// A fixed-address image is loaded where it is linked and never relocated:
/// its relocations are not read, and its segments are held to the user range.
#[test]
fn fixed_image_loads_where_linked() {
    for m in MACHINES {
        let img = pie(m, ET_EXEC, &[(TEXT_VA, absolute(m))], &[(23, 0)], false);
        assert_eq!(relocatable(&img, m), Ok(0));
        let hdr = parse_header(&img, m).unwrap();
        assert_eq!(check_relocs(&img, hdr, m, true, &mut |_, _| panic!("a fixed image is read")), Ok(0));
        for (va, why) in [(0x1000u64, SegReject::NullGuard), (0x0200_0000, SegReject::StartAboveLowMax)] {
            let low = image(m, va, &[(PT_LOAD, RX, 0x1000, va, 0x100, 0x100)], 0x2000);
            assert_eq!(walk(&low, m, true).0, vec![Err(WalkReject::Segment(why))], "{va:#x}");
        }
    }
}

#[test]
fn foreign_relocs_are_unread() {
    for m in MACHINES {
        let img = pie(m, ET_DYN, &[(TEXT_VA, absolute(m))], &[(23, 0)], false);
        let hdr = parse_header(&img, m).unwrap();
        let mut reads = 0;
        assert_eq!(check_relocs(&img, hdr, m, false, &mut |_, _| { reads += 1; false }), Ok(0));
        assert_eq!(reads, 0);
        assert!(relocatable(&img, m).is_err());
    }
}

/// An image whose GNU property note holds `props`, `(type, data)` each padded to 8 bytes.
fn with_properties(machine: u16, props: &[(u32, &[u8])]) -> Vec<u8> {
    let mut desc = Vec::new();
    for (ty, data) in props {
        desc.extend(ty.to_le_bytes());
        desc.extend((data.len() as u32).to_le_bytes());
        desc.extend(*data);
        desc.resize(desc.len().next_multiple_of(8), 0);
    }
    let mut note = [4, desc.len() as u32, 5].map(u32::to_le_bytes).concat();
    note.extend(b"GNU\0");
    note.extend(desc);
    let len = note.len() as u64;
    let mut img = image(machine, 0x20_0010, &[(PT_LOAD, RX, 0x1000, 0x20_0000, 0x100, 0x100), (PT_GNU_PROPERTY, R, 0x800, 0, len, len)], 0x2000);
    img[0x800..0x800 + note.len()].copy_from_slice(&note);
    img
}

fn pads(img: &[u8], machine: u16) -> Option<bool> {
    landing_pads(img, parse_header(img, machine).expect("the header parses"))
}

/// The property type is the machine's, the bit is the first one, and other properties are passed over.
#[test]
fn landing_pads_from_property() {
    for (m, ty) in [(EM_AARCH64, 0xc000_0000u32), (EM_RISCV, 0xc000_0000), (EM_X86_64, 0xc000_0002)] {
        assert_eq!(pads(&text(m, 0x20_0000), m), Some(false), "no note");
        for (bits, want) in [(0u32, false), (1, true), (2, false), (7, true)] {
            assert_eq!(pads(&with_properties(m, &[(ty, &bits.to_le_bytes())]), m), Some(want), "machine {m:#x} bits {bits}");
        }
        let other: (u32, &[u8]) = (0xc000_8002, &[1, 0, 0, 0]);
        assert_eq!(pads(&with_properties(m, &[other]), m), Some(false));
        assert_eq!(pads(&with_properties(m, &[(1, &[9; 5]), other, (ty, &[1, 0, 0, 0])]), m), Some(true));
    }
}

/// Bit 1 is the shadow stack's on x86_64 and something else elsewhere.
#[test]
fn shadow_stack_mark_is_x86s() {
    let has = |m: u16, ty: u32, bits: u32| {
        let img = with_properties(m, &[(ty, &bits.to_le_bytes())]);
        shadow_stack(&img, parse_header(&img, m).unwrap())
    };
    assert!(has(EM_X86_64, 0xc000_0002, 2) && has(EM_X86_64, 0xc000_0002, 3));
    assert!(!has(EM_X86_64, 0xc000_0002, 1) && !has(EM_X86_64, 0xc000_0002, 0));
    assert!(!has(EM_AARCH64, 0xc000_0000, 2) && !has(EM_RISCV, 0xc000_0000, 3));
}

/// A note that is there and does not read says nothing the loader may act on.
// covers: CONFIG_ELF_REFUSE_BAD_PROPERTIES test
#[test]
fn damaged_properties_refused() {
    let m = EM_AARCH64;
    let good = with_properties(m, &[(0xc000_0000, &[1, 0, 0, 0])]);
    assert_eq!(pads(&good, m), Some(true));
    let broken = |at: usize, v: u32| {
        let mut b = good.clone();
        b[at..at + 4].copy_from_slice(&v.to_le_bytes());
        pads(&b, m)
    };
    for (at, v, what) in [
        (0x800, 5, "name length"), (0x804, 64, "descriptor past the segment"), (0x804, 10, "property cut short"), (0x808, 1, "note type"),
        (0x80c, 0, "name"), (0x814, 8, "property size"), (0x814, u32::MAX, "size past the end"),
        (64 + 56 + 8, 0x1ff0, "note past the file"), (64 + 56 + 32, 8, "segment shorter than a note"),
    ] {
        assert_eq!(broken(at, v), None, "{what}");
    }
    let mut twice = good.clone();
    twice[64..64 + 56].copy_from_slice(&good[64 + 56..64 + 112]);
    assert_eq!(pads(&twice, m), None, "two notes");
    let verdict = |img: &[u8], refuse| pads_verdict(img, parse_header(img, m).unwrap(), refuse);
    assert_eq!((verdict(&twice, false), verdict(&twice, true)), (PadsVerdict::PlainUnread, PadsVerdict::Refuse));
    for refuse in [false, true] {
        assert_eq!(verdict(&good, refuse), PadsVerdict::Guard);
        assert_eq!(verdict(&text(m, 0x20_0000), refuse), PadsVerdict::Plain, "no note claims nothing and is never refused");
    }
}
