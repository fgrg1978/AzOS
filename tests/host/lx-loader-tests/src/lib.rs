// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Host tests for `crates/drivers/lx/loader` (the Linux driver server's module loader) and the `crates/core/relobj` it is built on.
//!
//! Two independent oracles:
//!
//! * **Encoders vs llvm-mc.** Every instruction-field encoder is checked
//!   against encodings produced by `llvm-mc --show-encoding` (LLVM 22) and
//!   pasted here as constants: the zero-immediate instruction is the input,
//!   the assembled instruction with the immediate is the expected output.
//! * **Whole modules vs a decoder.** `$AZOS_OUT/build/lx/lxtest-{riscv64,aarch64,x86_64}.ko`
//!   (`make lx-modules`) are loaded at chosen bases, and every relocation in
//!   them is checked by DECODING the patched field and comparing it with the
//!   psABI formula, computed here from this file's own ELF reader. The
//!   loader's relocation code is not reused by the oracle.

#![cfg(test)]

use azos_lx_loader::{admit, encode, license_is_gpl_compatible, Error, Isa, Module, Refusal, Region};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};

/// The module window planner and the set relocated where it puts it.
mod window;
/// The text a module has just before MAP_X, and its digest.
#[path = "../../../../crates/core/syscall/src/module_postreloc.rs"]
mod module_postreloc;
mod postreloc;
mod postreloc_tests;
mod lxsrv_stack_tests;

// ── fixtures ────────────────────────────────────────────────────────────────

fn ko(isa: Isa) -> Vec<u8> {
    let name = match isa {
        Isa::Riscv64 => "lxtest-riscv64.ko",
        Isa::Aarch64 => "lxtest-aarch64.ko",
        Isa::X86_64 => "lxtest-x86_64.ko",
    };
    let path = format!("{}/build/lx/{}", env!("AZOS_OUT"), name);
    std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e} -- run `make lx-modules` in the repo root"))
}

/// The ISAs the `lxtest` fixture is built for (`make lx-modules`).
const ISAS: [Isa; 3] = [Isa::Riscv64, Isa::Aarch64, Isa::X86_64];

const MIX: u64 = 0x1000_2000;
const LOG: u64 = 0x1000_3000;

fn resolver(name: &[u8]) -> Option<u64> {
    match name {
        b"lx_test_mix" => Some(MIX),
        b"lx_test_log" => Some(LOG),
        _ => None,
    }
}

// ── an independent ELF reader (the oracle's, not the loader's) ─────────────

fn u16le(b: &[u8], o: usize) -> u16 { u16::from_le_bytes(b[o..o + 2].try_into().unwrap()) }
fn u32le(b: &[u8], o: usize) -> u32 { u32::from_le_bytes(b[o..o + 4].try_into().unwrap()) }
fn u64le(b: &[u8], o: usize) -> u64 { u64::from_le_bytes(b[o..o + 8].try_into().unwrap()) }

struct Sh { name: String, kind: u32, flags: u64, off: usize, size: usize, link: usize, info: usize }
struct Rel { off: u64, sym: usize, kind: u32, addend: i64, section: usize }
struct Sy { name: String, shndx: u16, value: u64 }

fn read_elf(b: &[u8]) -> (Vec<Sh>, Vec<Sy>, Vec<Rel>) {
    let shoff = u64le(b, 40) as usize;
    let shnum = u16le(b, 60) as usize;
    let shstr = u16le(b, 62) as usize;
    let raw: Vec<(u32, u32, u64, usize, usize, usize, usize)> = (0..shnum)
        .map(|i| {
            let o = shoff + i * 64;
            (u32le(b, o), u32le(b, o + 4), u64le(b, o + 8), u64le(b, o + 24) as usize,
             u64le(b, o + 32) as usize, u32le(b, o + 40) as usize, u32le(b, o + 44) as usize)
        })
        .collect();
    let cstr = |base: usize, off: usize| -> String {
        let s = &b[base + off..];
        String::from_utf8_lossy(&s[..s.iter().position(|&c| c == 0).unwrap()]).into_owned()
    };
    let shs: Vec<Sh> = raw
        .iter()
        .map(|r| Sh { name: cstr(raw[shstr].3, r.0 as usize), kind: r.1, flags: r.2, off: r.3, size: r.4, link: r.5, info: r.6 })
        .collect();
    let st = shs.iter().find(|s| s.kind == 2).unwrap();
    let strtab = shs[st.link].off;
    let syms: Vec<Sy> = (0..st.size / 24)
        .map(|i| {
            let o = st.off + i * 24;
            Sy { name: cstr(strtab, u32le(b, o) as usize), shndx: u16le(b, o + 6), value: u64le(b, o + 8) }
        })
        .collect();
    let mut rels = Vec::new();
    for s in shs.iter().filter(|s| s.kind == 4) {
        for k in 0..s.size / 24 {
            let o = s.off + k * 24;
            let info = u64le(b, o + 8);
            rels.push(Rel { off: u64le(b, o), sym: (info >> 32) as usize, kind: info as u32, addend: u64le(b, o + 16) as i64, section: s.info });
        }
    }
    (shs, syms, rels)
}

fn sext(v: u64, bits: u32) -> i64 {
    ((v << (64 - bits)) as i64) >> (64 - bits)
}

// ── riscv64 decoders ────────────────────────────────────────────────────────

fn rv_u_imm(i: u32) -> i64 { sext((i >> 12) as u64, 20) << 12 }
fn rv_i_imm(i: u32) -> i64 { sext((i >> 20) as u64, 12) }
fn rv_s_imm(i: u32) -> i64 { sext((((i >> 25) << 5) | ((i >> 7) & 0x1f)) as u64, 12) }

// ── aarch64 decoders ────────────────────────────────────────────────────────

fn a64_imm26(i: u32) -> i64 { sext((i & 0x03ff_ffff) as u64, 26) << 2 }
fn a64_adr(i: u32) -> i64 { sext(((((i >> 5) & 0x7ffff) << 2) | ((i >> 29) & 3)) as u64, 21) }
fn a64_imm12(i: u32) -> u64 { ((i >> 10) & 0xfff) as u64 }

struct Loaded {
    text: Vec<u8>,
    data: Vec<u8>,
    text_base: u64,
    data_base: u64,
}

fn load(obj: &[u8], isa: Isa, text_base: u64, data_base: u64) -> Loaded {
    load_r(obj, isa, text_base, data_base, &resolver)
}

fn load_r(obj: &[u8], isa: Isa, text_base: u64, data_base: u64, resolver: &dyn Fn(&[u8]) -> Option<u64>) -> Loaded {
    let m = Module::parse(obj, Some(isa)).expect("parse");
    let l = m.layout().expect("layout");
    let mut text = vec![0xa5u8; l.text_size as usize];
    let mut data = vec![0xa5u8; l.data_size as usize];
    m.load(&mut text, text_base, &mut data, data_base, &mut |n: &[u8]| resolver(n)).expect("load");
    Loaded { text, data, text_base, data_base }
}

/// Check every relocation of `obj` against the decoded result; returns the
/// per-type counts so a test can assert which kinds were covered.
fn check_all(obj: &[u8], isa: Isa, ld: &Loaded) -> BTreeMap<u32, usize> {
    check_all_r(obj, isa, ld, &resolver)
}

/// [`check_all`] with the caller's import resolver.
fn check_all_r(obj: &[u8], isa: Isa, ld: &Loaded, resolver: &dyn Fn(&[u8]) -> Option<u64>) -> BTreeMap<u32, usize> {
    let m = Module::parse(obj, Some(isa)).unwrap();
    let (shs, syms, rels) = read_elf(obj);
    let base = |r: Region| if r == Region::Text { ld.text_base } else { ld.data_base };
    let sym_addr = |i: usize| -> u64 {
        let s = &syms[i];
        match s.shndx {
            0 => resolver(s.name.as_bytes()).unwrap(),
            n => {
                let (r, at) = m.placement(n as usize).unwrap().expect("symbol in an unplaced section");
                base(r) + at + s.value
            }
        }
    };
    let mut counts = BTreeMap::new();
    for r in &rels {
        if shs[r.section].flags & 2 == 0 {
            continue; // not loaded
        }
        let (region, at) = m.placement(r.section).unwrap().unwrap();
        let buf = if region == Region::Text { &ld.text } else { &ld.data };
        let site = (at + r.off) as usize;
        let p = base(region) + at + r.off;
        let s = sym_addr(r.sym);
        let v = s.wrapping_add(r.addend as u64);
        let pc = v.wrapping_sub(p) as i64;
        let w = |o: usize| u32le(buf, site + o);
        match (isa, r.kind) {
            (Isa::Riscv64, 2) => assert_eq!(u64le(buf, site), v, "R_RISCV_64 at {:#x}", r.off),
            (Isa::Riscv64, 18 | 19) => {
                assert_eq!(w(0) & 0x7f, 0x17, "CALL: auipc expected at {:#x}", r.off);
                assert_eq!(rv_u_imm(w(0)) + rv_i_imm(w(4)), pc, "CALL at {:#x}", r.off);
            }
            (Isa::Riscv64, 23) => {
                // Checked through its LO12 partners below; here only the
                // opcode: the field must be on an auipc.
                assert_eq!(w(0) & 0x7f, 0x17, "PCREL_HI20 not on auipc at {:#x}", r.off);
            }
            (Isa::Riscv64, 24 | 25) => {
                // The label names the auipc: hi + lo must reach the HI20's
                // target from the auipc's own address.
                let label = syms[r.sym].value;
                let hi = rels.iter().find(|h| h.kind == 23 && h.section == r.section && h.off == label).expect("paired HI20");
                let p_hi = base(region) + at + label;
                let target = sym_addr(hi.sym).wrapping_add(hi.addend as u64);
                let hi_imm = rv_u_imm(u32le(buf, (at + label) as usize));
                let lo = if r.kind == 24 { rv_i_imm(w(0)) } else { rv_s_imm(w(0)) };
                assert_eq!((p_hi as i64 + hi_imm + lo) as u64, target, "PCREL_LO12 at {:#x}", r.off);
            }
            (Isa::Riscv64, 35) => {
                // ADD32/SUB32 pairs (label differences: switch tables, the
                // riscv64 `__ksymtab` has none but `.rodata` does): the field
                // ends as its object-file content + (S+A of ADD) - (S+A of SUB).
                let sub = rels.iter().find(|q| q.kind == 39 && q.section == r.section && q.off == r.off).expect("paired SUB32");
                let vsub = sym_addr(sub.sym).wrapping_add(sub.addend as u64);
                let orig = u32le(obj, shs[r.section].off + r.off as usize);
                assert_eq!(w(0), orig.wrapping_add(v as u32).wrapping_sub(vsub as u32), "ADD32/SUB32 at {:#x}", r.off);
            }
            (Isa::Riscv64, 39) => {
                assert!(rels.iter().any(|q| q.kind == 35 && q.section == r.section && q.off == r.off), "SUB32 without ADD32 at {:#x}", r.off);
            }
            (Isa::Aarch64, 261) => assert_eq!(w(0) as i32 as i64, pc, "PREL32 at {:#x}", r.off),
            (Isa::Aarch64, 257) => assert_eq!(u64le(buf, site), v, "ABS64 at {:#x}", r.off),
            (Isa::Aarch64, 282 | 283) => assert_eq!(a64_imm26(w(0)), pc, "CALL26 at {:#x}", r.off),
            (Isa::Aarch64, 275) => {
                // An ADRP, or in the last two words of a page the ADR of the same page address.
                let page = v & !0xfff;
                let at = if w(0) >> 31 == 1 { (p & !0xfff) as i64 + (a64_adr(w(0)) << 12) } else { p as i64 + a64_adr(w(0)) };
                assert_eq!(at as u64, page, "ADRP at {:#x}", r.off);
                assert_eq!(w(0) >> 31 == 0, p & 0xfff >= 0xff8, "ADRP or ADR at {:#x}", r.off);
            }
            (Isa::Aarch64, 277) => assert_eq!(a64_imm12(w(0)), v & 0xfff, "ADD_LO12 at {:#x}", r.off),
            (Isa::Aarch64, 278 | 284 | 285 | 286 | 299) => {
                let shift = match r.kind { 278 => 0, 284 => 1, 285 => 2, 286 => 3, _ => 4 };
                assert_eq!(a64_imm12(w(0)) << shift, v & 0xfff, "LDST{} at {:#x}", 8 << shift, r.off);
            }
            (Isa::X86_64, 1) => assert_eq!(u64le(buf, site), v, "R_X86_64_64 at {:#x}", r.off),
            (Isa::X86_64, 24) => assert_eq!(u64le(buf, site), pc as u64, "R_X86_64_PC64 at {:#x}", r.off),
            (Isa::X86_64, 2 | 4) => assert_eq!(w(0) as i32 as i64, pc, "PC32/PLT32 at {:#x}", r.off),
            // The instruction zero-extends (32) or sign-extends (32S) the field.
            (Isa::X86_64, 10) => assert_eq!(w(0) as u64, v, "R_X86_64_32 at {:#x}", r.off),
            (Isa::X86_64, 11) => assert_eq!(w(0) as i32 as i64 as u64, v, "R_X86_64_32S at {:#x}", r.off),
            (isa, k) => panic!("{isa:?} relocation type {k} in the fixture has no oracle: add one"),
        }
        *counts.entry(r.kind).or_insert(0) += 1;
    }
    counts
}

// ── encoders vs llvm-mc ─────────────────────────────────────────────────────

fn le32(b: [u8; 4]) -> u32 { u32::from_le_bytes(b) }
fn le16(b: [u8; 2]) -> u16 { u16::from_le_bytes(b) }

#[test]
fn riscv64_encoders_match_llvm_mc() {
    use encode::riscv64::*;
    // jal ra, 0 -> jal ra, 2048 ; j 0 -> j -1048576
    assert_eq!(j_type(le32([0xef, 0, 0, 0]), 2048), le32([0xef, 0x00, 0x10, 0x00]));
    assert_eq!(j_type(le32([0x6f, 0, 0, 0]), -1048576), le32([0x6f, 0x00, 0x00, 0x80]));
    // beq a0,a1,0 -> -4096 ; bne a0,a1,0 -> 4094
    assert_eq!(b_type(le32([0x63, 0x00, 0xb5, 0x00]), -4096), le32([0x63, 0x00, 0xb5, 0x80]));
    assert_eq!(b_type(le32([0x63, 0x10, 0xb5, 0x00]), 4094), le32([0xe3, 0x1f, 0xb5, 0x7e]));
    // c.beqz a0,0 -> 254 ; c.bnez a1,0 -> -256
    assert_eq!(cb_type(le16([0x01, 0xc1]), 254), le16([0x7d, 0xcd]));
    assert_eq!(cb_type(le16([0x81, 0xe1]), -256), le16([0x81, 0xf1]));
    // c.j 0 -> -2048 / 2046
    assert_eq!(cj_type(le16([0x01, 0xa0]), -2048), le16([0x01, 0xb0]));
    assert_eq!(cj_type(le16([0x01, 0xa0]), 2046), le16([0xfd, 0xaf]));
    // auipc ra,0 -> 0xfffff ; lui a0,0 -> 0x80000
    assert_eq!(u_type(le32([0x97, 0, 0, 0]), 0xfffff), le32([0x97, 0xf0, 0xff, 0xff]));
    assert_eq!(u_type(le32([0x37, 0x05, 0, 0]), 0x80000), le32([0x37, 0x05, 0x00, 0x80]));
    // jalr ra,0(ra) -> 2047 ; sd a0,0(sp) -> -8 ; sw a1,0(a2) -> 2047
    assert_eq!(i_type(le32([0xe7, 0x80, 0, 0]), 2047), le32([0xe7, 0x80, 0xf0, 0x7f]));
    assert_eq!(s_type(le32([0x23, 0x30, 0xa1, 0x00]), -8), le32([0x23, 0x3c, 0xa1, 0xfe]));
    assert_eq!(s_type(le32([0x23, 0x20, 0xb6, 0x00]), 2047), le32([0xa3, 0x2f, 0xb6, 0x7e]));
    // The %hi/%lo split rounds so the sign-extended low part adds back.
    for v in [0i64, 1, 0x7ff, 0x800, 0xfff, -1, -0x800, -0x801, 0x7fff_f7ff, -0x8000_0000] {
        let (hi, lo) = hi_lo(v);
        assert!((-0x800..0x800).contains(&lo), "{v:#x}");
        assert_eq!((hi << 12) + lo, v);
    }
}

#[test]
fn aarch64_encoders_match_llvm_mc() {
    use encode::aarch64::*;
    let adrp0 = le32([0x00, 0x00, 0x00, 0x90]);
    assert_eq!(adr(adrp0, 0x12345000 >> 12), le32([0x20, 0x1a, 0x09, 0xb0]));
    assert_eq!(adr(le32([0x03, 0x00, 0x00, 0x90]), -1), le32([0xe3, 0xff, 0xff, 0xf0]));
    assert_eq!(adr(le32([0x00, 0x00, 0x00, 0x10]), 0xfffff), le32([0xe0, 0xff, 0x7f, 0x70]));
    assert_eq!(imm12(le32([0x00, 0x00, 0x00, 0x91]), 0xabc), le32([0x00, 0xf0, 0x2a, 0x91]));
    assert_eq!(imm12(le32([0x20, 0x00, 0x40, 0xf9]), 4088 >> 3), le32([0x20, 0xfc, 0x47, 0xf9]));
    assert_eq!(imm12(le32([0x62, 0x00, 0x40, 0xb9]), 4092 >> 2), le32([0x62, 0xfc, 0x4f, 0xb9]));
    assert_eq!(imm12(le32([0x20, 0x00, 0xc0, 0x3d]), 32 >> 4), le32([0x20, 0x08, 0xc0, 0x3d]));
    assert_eq!(imm26(le32([0, 0, 0, 0x94]), 134217724), le32([0xff, 0xff, 0xff, 0x95]));
    assert_eq!(imm26(le32([0, 0, 0, 0x14]), -134217728), le32([0x00, 0x00, 0x00, 0x16]));
    assert_eq!(imm19(le32([0, 0, 0, 0x54]), -1048576), le32([0x00, 0x00, 0x80, 0x54]));
    assert_eq!(imm19(le32([0x00, 0x00, 0x00, 0xb4]), 262140), le32([0xe0, 0xff, 0x1f, 0xb4]));
    assert_eq!(imm14(le32([0x00, 0x00, 0x28, 0x36]), -32768), le32([0x00, 0x00, 0x2c, 0x36]));
    assert_eq!(imm16(le32([0x00, 0x00, 0xa0, 0xd2]), 0x1234), le32([0x80, 0x46, 0xa2, 0xd2]));
    assert_eq!(imm16(le32([0x00, 0x00, 0xe0, 0xf2]), 0xbeef), le32([0xe0, 0xdd, 0xf7, 0xf2]));
}

/// Cortex-A53 erratum 843419: no ADRP in the last two words of a page, the same page address, and a target out of an ADR's
/// reach refused.
///
/// Canary `adrp-843419-canary`: the ADRP stays.
#[test]
fn no_adrp_at_page_end() {
    use encode::aarch64::*;
    let insn = 0x9000_0007;
    let decode = |w: u32, p: u64| if w >> 31 == 1 { (p & !0xfff).wrapping_add_signed(a64_adr(w) << 12) } else { p.wrapping_add_signed(a64_adr(w)) };
    for p in (0x40_0000u64..0x40_1010).step_by(4) {
        for v in [0x40_0123, 0x48_0000, 0x38_1fff] {
            let w = adrp(insn, p, v).unwrap();
            assert_eq!(decode(w, p), v & !0xfff, "{p:#x} to {v:#x}");
            assert_eq!(w & 0x1f00_001f, 0x1000_0007, "the register and the class stay");
            assert_eq!(w >> 31 == 0, matches!(p & 0xfff, 0xff8 | 0xffc), "{p:#x}");
        }
    }
    let far = 0x40_0000 + (3 << 20);
    assert!(adrp(insn, 0x40_0ff4, far).is_some() && adrp(insn, 0x40_0ff8, far).is_none());
    assert!(adrp(insn, 0x40_0ff4, 1 << 40).is_none());
}

// ── whole modules ───────────────────────────────────────────────────────────

#[test]
fn riscv64_module_every_relocation_checks() {
    let obj = ko(Isa::Riscv64);
    let ld = load(&obj, Isa::Riscv64, 0x1100_0000, 0x1110_0000);
    let c = check_all(&obj, Isa::Riscv64, &ld);
    // The kinds a medany module carries, all present in the fixture.
    for k in [2u32, 19, 23, 24, 25] {
        assert!(c.get(&k).copied().unwrap_or(0) > 0, "fixture lost relocation type {k}: {c:?}");
    }
}

#[test]
fn aarch64_module_every_relocation_checks() {
    let obj = ko(Isa::Aarch64);
    let ld = load(&obj, Isa::Aarch64, 0x1100_0000, 0x1110_0000);
    let c = check_all(&obj, Isa::Aarch64, &ld);
    for k in [257u32, 275, 277, 283, 285, 286] {
        assert!(c.get(&k).copied().unwrap_or(0) > 0, "fixture lost relocation type {k}: {c:?}");
    }
}

#[test]
fn x86_64_module_every_relocation_checks() {
    let obj = ko(Isa::X86_64);
    let ld = load(&obj, Isa::X86_64, 0x1100_0000, 0x1110_0000);
    let c = check_all(&obj, Isa::X86_64, &ld);
    // 64, PC32, PLT32, 32, 32S: what a `-mcmodel=small -fno-pic` module carries.
    for k in [1u32, 2, 4, 10, 11] {
        assert!(c.get(&k).copied().unwrap_or(0) > 0, "fixture lost relocation type {k}: {c:?}");
    }
}

/// x86_64's absolute 32-bit fields: `32` takes an address below 4 GiB, `32S`
/// one below 2 GiB (or in the top 2 GiB). A data region at 3 GiB is refused
/// at the `32S`, never written truncated, while the rest still fits.
#[test]
fn x86_64_absolute_32_bit_fields_are_range_checked() {
    let obj = ko(Isa::X86_64);
    let m = Module::parse(&obj, Some(Isa::X86_64)).unwrap();
    let l = m.layout().unwrap();
    let mut t = vec![0; l.text_size as usize];
    let mut d = vec![0; l.data_size as usize];
    let (tb, db) = (0xbff0_0000u64, 0xc000_0000u64);
    let mut near = |n: &[u8]| resolver(n).map(|a| a + 0xb000_0000);
    assert!(matches!(m.load(&mut t, tb, &mut d, db, &mut near), Err(Error::Overflow(11, _))));
    // The top 2 GiB (`-mcmodel=kernel`'s range) fits a 32S and not a 32.
    let (tb, db) = (0xffff_ffff_c000_0000u64, 0xffff_ffff_c010_0000u64);
    let mut top = |n: &[u8]| resolver(n).map(|a| a.wrapping_add(0xffff_ffff_b000_0000));
    assert!(matches!(m.load(&mut t, tb, &mut d, db, &mut top), Err(Error::Overflow(10, _))));
}

/// Same module at other bases (page offsets that make ADRP/AUIPC carry, and
/// a data region BELOW the text), all within BL reach (+-128 MiB) of the
/// imports at 0x1000_2000/0x1000_3000: the oracle must still agree everywhere.
#[test]
fn modules_relocate_at_awkward_bases() {
    for isa in ISAS {
        let obj = ko(isa);
        for (t, d) in [(0x1000_0ff0u64 & !0xf, 0x0fff_f000u64), (0x17ff_f000, 0x1000_4000), (0x1000_5000, 0x1000_5ff0 & !0xf)] {
            let ld = load(&obj, isa, t, d);
            check_all(&obj, isa, &ld);
        }
    }
}

#[test]
fn text_region_holds_only_code_and_data_never_code() {
    for isa in ISAS {
        let obj = ko(isa);
        let m = Module::parse(&obj, Some(isa)).unwrap();
        let (shs, _, _) = read_elf(&obj);
        let mut text = 0;
        for (i, s) in shs.iter().enumerate() {
            match m.placement(i).unwrap() {
                Some((Region::Text, _)) => {
                    assert!(s.flags & 4 != 0, "{} placed in text without SHF_EXECINSTR", s.name);
                    text += 1;
                }
                Some((Region::Data, _)) => assert!(s.flags & 4 == 0, "{} is code placed in data", s.name),
                None => assert!(s.flags & 2 == 0 || s.name == ".modinfo", "{} allocated but not placed", s.name),
            }
        }
        assert!(text >= 1);
        let names: Vec<_> = shs.iter().enumerate().filter(|(i, _)| m.placement(*i).unwrap() == None).map(|(_, s)| s.name.clone()).collect();
        assert!(names.contains(&".modinfo".to_string()));
        let l = m.layout().unwrap();
        assert!(l.text_size > 0 && l.data_size > 0);
    }
}

#[test]
fn imports_are_counted_and_exports_found() {
    for isa in ISAS {
        let obj = ko(isa);
        let m = Module::parse(&obj, Some(isa)).unwrap();
        let mut names = Vec::new();
        let n = m.for_each_import(|s| names.push(s.to_vec())).unwrap();
        names.sort();
        assert_eq!(n, 2);
        assert_eq!(names, vec![b"lx_test_log".to_vec(), b"lx_test_mix".to_vec()]);
        let mut t = vec![0; m.layout().unwrap().text_size as usize];
        let mut d = vec![0; m.layout().unwrap().data_size as usize];
        let l = m.load(&mut t, 0x1400_0000, &mut d, 0x1410_0000, &mut resolver).unwrap();
        let init = l.symbol(b"lxtest_init").expect("init exported");
        assert!((0x1400_0000..0x1400_0000 + t.len() as u64).contains(&init));
        assert!(l.symbol(b"step").is_none(), "a static function is not an export");
        assert!(l.symbol(b"lxtest_scratch").is_some());
    }
}

// ── refusals ────────────────────────────────────────────────────────────────

#[test]
fn modinfo_admission() {
    for isa in ISAS {
        let obj = ko(isa);
        let m = Module::parse(&obj, Some(isa)).unwrap();
        assert_eq!(m.modinfo(b"license"), Some(&b"Dual Apache/GPL"[..]));
        assert_eq!(m.modinfo(b"name"), Some(&b"lxtest"[..]));
        assert_eq!(admit(&m, b"azos-lx0"), Ok(()));
        assert_eq!(admit(&m, b"azos-lx1"), Err(Refusal::Vermagic(b"azos-lx0")));
        // Canary: the same bytes with the licence tag rewritten in place.
        let mut bad = obj.clone();
        let at = bad.windows(15).position(|w| w == b"Dual Apache/GPL").unwrap();
        bad[at..at + 15].copy_from_slice(b"Proprietary\0\0\0\0");
        let mb = Module::parse(&bad, Some(isa)).unwrap();
        assert_eq!(admit(&mb, b"azos-lx0"), Err(Refusal::License(b"Proprietary")));
    }
    assert!(license_is_gpl_compatible(b"GPL v2"));
    assert!(!license_is_gpl_compatible(b"GPL v3"), "exact match only, like Linux");
    assert!(!license_is_gpl_compatible(b"Proprietary"));
}

#[test]
fn unresolved_import_is_refused_before_any_relocation() {
    let obj = ko(Isa::Riscv64);
    let m = Module::parse(&obj, None).unwrap();
    let l = m.layout().unwrap();
    let mut t = vec![0; l.text_size as usize];
    let mut d = vec![0; l.data_size as usize];
    let mut only_log = |n: &[u8]| if n == b"lx_test_log" { Some(LOG) } else { None };
    assert_eq!(m.load(&mut t, 0x1000, &mut d, 0x10_0000, &mut only_log).unwrap_err(), Error::Unresolved(b"lx_test_mix"));
}

#[test]
fn wrong_isa_and_garbage_are_refused() {
    let rv = ko(Isa::Riscv64);
    assert!(matches!(Module::parse(&rv, Some(Isa::Aarch64)), Err(Error::WrongMachine(243))));
    let x86 = ko(Isa::X86_64);
    assert!(matches!(Module::parse(&x86, Some(Isa::Riscv64)), Err(Error::WrongMachine(62))));
    assert_eq!(Module::parse(b"not an elf", None).unwrap_err(), Error::NotElf64Le);
    let mut exec = rv.clone();
    exec[16] = 2; // ET_EXEC
    assert_eq!(Module::parse(&exec, None).unwrap_err(), Error::NotRelocatable);
    // Every truncation of a real module is refused or loads, and never
    // panics: the loader runs on bytes a compromised volume could supply
    // (before the kernel's digest check would refuse them anyway).
    for isa in ISAS {
        let obj = ko(isa);
        for n in 0..obj.len() {
            let _ = Module::parse(&obj[..n], None).and_then(|m| m.layout().map(|_| ()));
        }
        // Single-byte corruptions of the header and section table.
        let shoff = u64le(&obj, 40) as usize;
        for at in (0..64).chain(shoff..obj.len()) {
            let mut b = obj.clone();
            b[at] ^= 0xff;
            if let Ok(m) = Module::parse(&b, None) {
                if let Ok(l) = m.layout() {
                    if l.text_size < 1 << 20 && l.data_size < 1 << 20 {
                        let mut t = vec![0; l.text_size as usize];
                        let mut d = vec![0; l.data_size as usize];
                        let _ = m.load(&mut t, 0x1000_0000, &mut d, 0x1100_0000, &mut resolver);
                    }
                }
            }
        }
    }
}

#[test]
fn out_of_reach_branch_is_refused_not_truncated() {
    // riscv64: an import 3 GiB away is beyond auipc+jalr (+-2 GiB).
    let obj = ko(Isa::Riscv64);
    let m = Module::parse(&obj, None).unwrap();
    let l = m.layout().unwrap();
    let mut t = vec![0; l.text_size as usize];
    let mut d = vec![0; l.data_size as usize];
    let mut far = |n: &[u8]| resolver(n).map(|a| a + (3u64 << 30));
    assert!(matches!(m.load(&mut t, 0x1000_0000, &mut d, 0x1010_0000, &mut far), Err(Error::Overflow(19, _))));
    // aarch64: 200 MiB is beyond BL's +-128 MiB.
    let obj = ko(Isa::Aarch64);
    let m = Module::parse(&obj, None).unwrap();
    let l = m.layout().unwrap();
    let mut t = vec![0; l.text_size as usize];
    let mut d = vec![0; l.data_size as usize];
    let mut far = |n: &[u8]| resolver(n).map(|a| a + (200u64 << 20));
    assert!(matches!(m.load(&mut t, 0x1000_0000, &mut d, 0x1010_0000, &mut far), Err(Error::Overflow(283, _))));
    // x86_64: 3 GiB is beyond a call's PLT32 (+-2 GiB).
    let obj = ko(Isa::X86_64);
    let m = Module::parse(&obj, None).unwrap();
    let l = m.layout().unwrap();
    let mut t = vec![0; l.text_size as usize];
    let mut d = vec![0; l.data_size as usize];
    let mut far = |n: &[u8]| resolver(n).map(|a| a + (3u64 << 30));
    assert!(matches!(m.load(&mut t, 0x1000_0000, &mut d, 0x1010_0000, &mut far), Err(Error::Overflow(4, _))));
}

#[test]
fn small_or_misaligned_regions_are_refused() {
    let obj = ko(Isa::Aarch64);
    let m = Module::parse(&obj, None).unwrap();
    let l = m.layout().unwrap();
    let mut t = vec![0; l.text_size as usize - 1];
    let mut d = vec![0; l.data_size as usize];
    assert_eq!(m.load(&mut t, 0x1000, &mut d, 0x2000, &mut resolver).unwrap_err(), Error::RegionTooSmall);
    let mut t = vec![0; l.text_size as usize];
    assert_eq!(m.load(&mut t, 0x1001, &mut d, 0x2000, &mut resolver).unwrap_err(), Error::RegionTooSmall);
}

/// Canary for the oracle itself: flip one immediate bit in a relocated
/// call and `check_all` must notice. If this ever passes, the whole-module
/// tests above prove nothing.
#[test]
fn oracle_canary_detects_a_wrong_relocation() {
    for isa in ISAS {
        let obj = ko(isa);
        let mut ld = load(&obj, isa, 0x1100_0000, 0x1110_0000);
        let (shs, _, rels) = read_elf(&obj);
        let call = rels.iter().find(|r| matches!((isa, r.kind), (Isa::Riscv64, 19) | (Isa::Aarch64, 283) | (Isa::X86_64, 4)) && shs[r.section].flags & 4 != 0).unwrap();
        let m = Module::parse(&obj, None).unwrap();
        let (_, at) = m.placement(call.section).unwrap().unwrap();
        let site = (at + call.off) as usize;
        // Bit 21 of the auipc (riscv64), bit 3 of BL's imm26 (aarch64) or
        // of the call's rel32 (x86_64).
        let bit = if isa == Isa::Riscv64 { 1u32 << 21 } else { 1 << 3 };
        let w = u32le(&ld.text, site) ^ bit;
        ld.text[site..site + 4].copy_from_slice(&w.to_le_bytes());
        let r = std::panic::catch_unwind(|| check_all(&obj, isa, &ld));
        assert!(r.is_err(), "{isa:?}: the oracle accepted a corrupted call");
    }
}

// ── Linux modules built by Kbuild ─────────────────────────────
//
// `make lx-kbuild` builds `$AZOS_OUT/build/lx/kbuild/<isa>/{lxbase,xz_dec}.ko` with
// Linux's own Kbuild in the pinned container. Without podman those files do
// not exist and these tests print SKIP and pass: the gate's Kbuild row is
// where a missing build is reported.

fn kbuild(isa: Isa, name: &str) -> Option<Vec<u8>> {
    let path = format!("{}/build/lx/kbuild/{}/{name}", env!("AZOS_OUT"), isa_key(isa));
    match std::fs::read(&path) {
        Ok(b) => Some(b),
        Err(_) => {
            eprintln!("SKIP: {path} not built (make lx-kbuild)");
            None
        }
    }
}

/// The host ABI (the lx row's list, `crates/drivers/lx/HOST_ABI`) at fixed addresses near the text.
fn host_abi(name: &[u8]) -> Option<u64> {
    let abi = std::fs::read_to_string(format!("{}/../../../{}", env!("CARGO_MANIFEST_DIR"), azos_personality::driver_env::LX.host_abi)).unwrap();
    abi.lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .position(|l| l.trim().as_bytes() == name)
        .map(|i| 0x1000_2000 + 0x100 * i as u64)
}

const BASE_T: u64 = 0x1100_0000;
const BASE_D: u64 = 0x1180_0000;
const XZ_T: u64 = 0x1200_0000;
const XZ_D: u64 = 0x1280_0000;

/// Loads lxbase.ko against the host ABI and xz_dec.ko against lxbase's
/// `__ksymtab` + the host ABI (the order lxsrv uses), checking every
/// relocation of both with the oracle.
fn kbuild_chain(isa: Isa) -> Option<(Vec<u8>, Loaded, Vec<u8>, Loaded)> {
    let base = kbuild(isa, "lxbase.ko")?;
    let xz = kbuild(isa, "xz_dec.ko")?;
    let lb = load_r(&base, isa, BASE_T, BASE_D, &host_abi);
    let cb = check_all_r(&base, isa, &lb, &host_abi);
    let bm = Module::parse(&base, Some(isa)).unwrap();
    let mut t = lb.text.clone();
    let mut d = lb.data.clone();
    let bl = bm.load(&mut t, BASE_T, &mut d, BASE_D, &mut |n: &[u8]| host_abi(n)).unwrap();
    let chain = |n: &[u8]| bl.export(&d, n).or_else(|| host_abi(n));
    let lx = load_r(&xz, isa, XZ_T, XZ_D, &chain);
    let cx = check_all_r(&xz, isa, &lx, &chain);
    let want: &[u32] = match isa {
        Isa::Riscv64 => &[2, 19, 23, 24, 35, 39],
        Isa::Aarch64 => &[261, 275, 277, 283],
        // -mcmodel=kernel: absolute references are 32S, data pointers 64.
        Isa::X86_64 => &[1, 2, 4, 11],
    };
    for k in want {
        let n = cb.get(k).copied().unwrap_or(0) + cx.get(k).copied().unwrap_or(0);
        assert!(n > 0, "{isa:?}: Kbuild modules lost relocation type {k}: {cb:?} {cx:?}");
    }
    Some((base, lb, xz, lx))
}

#[test]
fn kbuild_modules_every_relocation_checks() {
    for isa in ISAS {
        let _ = kbuild_chain(isa);
    }
}

#[test]
fn kbuild_exports_come_from_the_ksymtab_only() {
    for isa in ISAS {
        let Some((base, lb, xz, lx)) = kbuild_chain(isa) else { continue };
        let bm = Module::parse(&base, Some(isa)).unwrap();
        let mut t = lb.text.clone();
        let mut d = lb.data.clone();
        let bl = bm.load(&mut t, BASE_T, &mut d, BASE_D, &mut |n: &[u8]| host_abi(n)).unwrap();
        let mut names = Vec::new();
        let n = bl.for_each_export(&d, |s, _| names.push(String::from_utf8_lossy(s).into_owned())).unwrap();
        names.sort();
        assert_eq!(n, 9, "{isa:?}: {names:?}");
        for s in ["__kmalloc_cache_noprof", "crc32_le", "kfree", "kmalloc_caches", "vfree"] {
            assert_eq!(bl.export(&d, s.as_bytes()), bl.symbol(s.as_bytes()), "{isa:?} {s}");
            assert!(bl.export(&d, s.as_bytes()).is_some());
        }
        assert_eq!(bl.export(&d, b"lx_kmalloc"), None, "a static helper is not exported");

        let xm = Module::parse(&xz, Some(isa)).unwrap();
        let chain = |n: &[u8]| bl.export(&d, n).or_else(|| host_abi(n));
        let mut t2 = lx.text.clone();
        let mut d2 = lx.data.clone();
        let xl = xm.load(&mut t2, XZ_T, &mut d2, XZ_D, &mut |n: &[u8]| chain(n)).unwrap();
        assert_eq!(xl.for_each_export(&d2, |_, _| {}), Some(4));
        let run = xl.export(&d2, b"xz_dec_run").expect("xz_dec_run exported");
        assert_eq!(Some(run), xl.symbol(b"xz_dec_run"));
        assert!((XZ_T..XZ_T + t2.len() as u64).contains(&run));
        // A global the module does not export: the symtab has it, the
        // ksymtab does not, and only the ksymtab links modules.
        assert!(xl.symbol(b"xz_dec_lzma2_run").is_some());
        assert_eq!(xl.export(&d2, b"xz_dec_lzma2_run"), None);
    }
}

/// The pinned Linux release: the `tag` of the Linux tree's entry in the
/// repository's .gitmodules, without its `v` (the Makefile's LX_LINUX_RELEASE).
fn linux_release() -> String {
    let gm = std::fs::read_to_string(format!("{}/../../../.gitmodules", env!("CARGO_MANIFEST_DIR"))).unwrap();
    let mut in_linux = false;
    for l in gm.lines().map(str::trim) {
        if l.starts_with("[submodule ") {
            in_linux = l.ends_with("/linux\"]");
        } else if let Some(tag) = l.strip_prefix("tag = v").filter(|_| in_linux) {
            return tag.to_string();
        }
    }
    panic!(".gitmodules has no tag for the Linux tree");
}

#[test]
fn kbuild_modinfo_and_notes() {
    let tag = linux_release();
    for isa in ISAS {
        let vermagic = format!("{tag} SMP preempt {}", vermagic_arch(isa));
        for (name, license) in [("lxbase.ko", &b"GPL"[..]), ("xz_dec.ko", &b"Dual BSD/GPL"[..])] {
            let Some(obj) = kbuild(isa, name) else { continue };
            let m = Module::parse(&obj, Some(isa)).unwrap();
            assert_eq!(m.modinfo(b"license"), Some(license), "{isa:?} {name}");
            assert_eq!(admit(&m, vermagic.as_bytes()), Ok(()), "{isa:?} {name}: vermagic {:?}",
                       m.modinfo(b"vermagic").map(|v| String::from_utf8_lossy(v).into_owned()));
            assert!(admit(&m, b"7.2.8 SMP preempt riscv").is_err());
            let (shs, _, _) = read_elf(&obj);
            for (i, s) in shs.iter().enumerate() {
                if s.name.starts_with(".note") {
                    assert_eq!(m.placement(i).unwrap(), None, "{name}: {} placed", s.name);
                }
            }
        }
    }
}

/// The loader classifies sections once at parse time (`placement` used to
/// re-walk every section per relocation). Its answer must equal an
/// independent walk over this file's own ELF reader for every section of
/// every module we have: the L0b fixtures and the Kbuild set.
#[test]
fn placement_equals_an_independent_walk() {
    let mut objs: Vec<_> = ISAS.iter().map(|&isa| (isa, ko(isa))).collect();
    for isa in ISAS {
        for n in ["lxbase.ko", "xz_dec.ko"] {
            if let Some(o) = kbuild(isa, n) {
                objs.push((isa, o));
            }
        }
    }
    for (isa, obj) in objs {
        let m = Module::parse(&obj, Some(isa)).unwrap();
        let (shs, _, _) = read_elf(&obj);
        let b = &obj;
        let shoff = u64le(b, 40) as usize;
        let (mut text, mut data) = (0u64, 0u64);
        for (i, s) in shs.iter().enumerate() {
            let align = u64le(b, shoff + i * 64 + 48).max(1);
            let placed = i != 0 && s.flags & 2 != 0 && s.kind != 7 && s.name != ".modinfo" && s.name != "__versions";
            let want = if placed {
                let cur = if s.flags & 4 != 0 { &mut text } else { &mut data };
                let at = (*cur + align - 1) & !(align - 1);
                *cur = at + s.size as u64;
                Some((if s.flags & 4 != 0 { Region::Text } else { Region::Data }, at))
            } else {
                None
            };
            assert_eq!(m.placement(i).unwrap(), want, "{isa:?} section {} ({})", i, s.name);
        }
    }
}

// ── The filesystem set: ext4 + jbd2 + mbcache + crc16 ─────────
//
// `make lx-kbuild` also builds `<isa>/fs/{crc16,mbcache,jbd2,ext4}.ko` from the
// unmodified fs/ext4, fs/jbd2, fs/mbcache.c and lib/crc/crc16.c of the pinned
// tree, in the same configuration as `lxbase.ko`. The set needs 400-odd Linux
// symbols that nothing provides yet (the VFS, page cache, buffer heads, bio,
// wait queues, per-CPU data: the slice of the Linux driver compatibility layer). What this proves is
// the part that does not need them:
//
// * every module parses, is admitted (GPL-compatible licence, the pin's
//   vermagic), is laid out and relocated by the loader, in load order, with
//   every relocation checked by the oracle;
// * the imports nothing provides are exactly the list in
//   `crates/drivers/lx/FS_EXT4_UNRESOLVED` (the "nm -u" gate): a new one, or one that
//   the slice started providing and the list still carries, fails the test.
//   `LX_BLESS_FS=1 cargo test` rewrites the list.

const FS_ORDER: [&str; 5] = ["lxbase.ko", "fs/crc16.ko", "fs/mbcache.ko", "fs/jbd2.ko", "fs/ext4.ko"];

fn fs_list_path() -> String {
    format!("{}/../../../crates/drivers/lx/FS_EXT4_UNRESOLVED", env!("CARGO_MANIFEST_DIR"))
}

/// The arch word of the vermagic (`MODULE_ARCH_VERMAGIC`): x86_64 has none,
/// so its vermagic ends in "preempt " with the trailing space.
fn vermagic_arch(isa: Isa) -> &'static str {
    match isa {
        Isa::Riscv64 => "riscv",
        Isa::Aarch64 => "aarch64",
        Isa::X86_64 => "",
    }
}

fn isa_key(isa: Isa) -> &'static str {
    match isa {
        Isa::Riscv64 => "riscv64",
        Isa::Aarch64 => "aarch64",
        Isa::X86_64 => "x86_64",
    }
}

/// The recorded list: `[<isa>]` section headers, one symbol per line.
fn fs_recorded() -> BTreeMap<String, BTreeSet<String>> {
    let text = std::fs::read_to_string(fs_list_path()).expect("crates/drivers/lx/FS_EXT4_UNRESOLVED");
    let mut out: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut cur = None;
    for l in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
        if let Some(h) = l.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
            cur = Some(h.to_string());
            out.entry(h.to_string()).or_default();
        } else {
            assert!(out.get_mut(cur.as_ref().expect("a symbol before any [isa] header")).unwrap().insert(l.to_string()), "{l} twice");
        }
    }
    out
}

fn fs_write_recorded(sets: &BTreeMap<String, BTreeSet<String>>) {
    let mut s = String::from(
        "# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only\n\
         # SPDX-FileCopyrightText: 2026 Fernando Rodriguez\n\
         #\n\
         # The imports of the filesystem set (lxbase, crc16, mbcache, jbd2, ext4;\n\
         # ext4 slice) that neither the host ABI (crates/drivers/lx/HOST_ABI) nor an\n\
         # earlier module of the set exports: the Linux symbols the slice (VFS, page\n\
         # cache, buffer heads, bio, wait queues, per-CPU data) has still to provide.\n\
         # Read by tests/host/lx-loader-tests; it must equal the set the built modules\n\
         # compute. A symbol leaves the list in the change that provides it. Rewrite\n\
         # with `LX_BLESS_FS=1 cargo test --release` there.\n",
    );
    for (isa, syms) in sets {
        s.push_str(&format!("\n[{isa}]\n"));
        for y in syms {
            s.push_str(y);
            s.push('\n');
        }
    }
    std::fs::write(fs_list_path(), s).unwrap();
}

struct FsLoaded {
    isa: Isa,
    /// Per module (load order): its relocation-type counts.
    relocs: Vec<(&'static str, BTreeMap<u32, usize>)>,
    /// Imports no earlier module and not the host ABI provided.
    unresolved: BTreeSet<String>,
    /// What each module exports, in load order.
    exports: Vec<(&'static str, BTreeSet<String>)>,
    /// Per module: the imports it got from the exports of an earlier module of
    /// the set (not from the host ABI).
    linked: Vec<(&'static str, BTreeSet<String>)>,
}

fn fnv(name: &[u8]) -> u64 {
    name.iter().fold(0xcbf2_9ce4_8422_2325u64, |h, &b| (h ^ b as u64).wrapping_mul(0x100_0000_01b3))
}

/// Loads the set in order. An import is resolved from the host ABI, then from
/// the exports of the modules loaded before; one that neither gives is handed
/// to `fallback` (a stand-in address near the importing module's text, so
/// that a branch can reach it) when it returns true, and recorded.
fn fs_chain(isa: Isa, fallback: &dyn Fn(&str) -> bool) -> Option<FsLoaded> {
    let vermagic = format!("{} SMP preempt {}", linux_release(), vermagic_arch(isa));
    let mut objs = Vec::new();
    for n in FS_ORDER {
        let (dir, file) = n.rsplit_once('/').map_or(("", n), |(d, f)| (d, f));
        let path = format!("{}/build/lx/kbuild/{}/{}{}{file}", env!("AZOS_OUT"), isa_key(isa), dir, if dir.is_empty() { "" } else { "/" });
        match std::fs::read(&path) {
            Ok(b) => objs.push((n, b)),
            Err(_) => {
                // The gate row (tools/gate/ci_check.sh) sets LX_REQUIRE_FS: a set it
                // has just built must be there, and a missing module is a failure.
                assert!(std::env::var_os("LX_REQUIRE_FS").is_none(), "{path} not built, but LX_REQUIRE_FS is set");
                eprintln!("SKIP: {path} not built (make lx-kbuild)");
                return None;
            }
        }
    }
    let unresolved = RefCell::new(BTreeSet::new());
    let linked = RefCell::new(vec![BTreeSet::new(); FS_ORDER.len()]);
    let mut exports: BTreeMap<Vec<u8>, u64> = BTreeMap::new();
    let mut per_module = Vec::new();
    let mut relocs = Vec::new();
    for (i, (name, obj)) in objs.iter().enumerate() {
        let m = Module::parse(obj, Some(isa)).unwrap_or_else(|e| panic!("{isa:?} {name}: parse {e:?}"));
        assert_eq!(admit(&m, vermagic.as_bytes()), Ok(()), "{isa:?} {name}: admission (vermagic {:?})",
                   m.modinfo(b"vermagic").map(|v| String::from_utf8_lossy(v).into_owned()));
        // Within a direct aarch64 branch (128 MiB) of the host ABI and of each other.
        let (tb, db) = (0x1100_0000 + 0x100_0000 * i as u64, 0x1180_0000 + 0x100_0000 * i as u64);
        let resolve = |n: &[u8]| -> Option<u64> {
            if let Some(a) = host_abi(n) {
                return Some(a);
            }
            if let Some(&a) = exports.get(n) {
                linked.borrow_mut()[i].insert(String::from_utf8_lossy(n).into_owned());
                return Some(a);
            }
            let s = String::from_utf8_lossy(n).into_owned();
            if !fallback(&s) {
                return None;
            }
            unresolved.borrow_mut().insert(s);
            Some(tb + (fnv(n) % 0x1_0000) * 16)
        };
        let l = m.layout().unwrap_or_else(|e| panic!("{isa:?} {name}: layout {e:?}"));
        let mut text = vec![0xa5u8; l.text_size as usize];
        let mut data = vec![0xa5u8; l.data_size as usize];
        let loaded = m
            .load(&mut text, tb, &mut data, db, &mut |n: &[u8]| resolve(n))
            .unwrap_or_else(|e| match e {
                Error::Unresolved(n) => panic!("{isa:?} {name}: unresolved import {}", String::from_utf8_lossy(n)),
                e => panic!("{isa:?} {name}: load {e:?}"),
            });
        let ld = Loaded { text, data, text_base: tb, data_base: db };
        relocs.push((FS_ORDER[i], check_all_r(obj, isa, &ld, &resolve)));
        let mut mine = Vec::new();
        loaded.for_each_export(&ld.data, |s, a| mine.push((s.to_vec(), a))).expect("exports");
        per_module.push((FS_ORDER[i], mine.iter().map(|(s, _)| String::from_utf8_lossy(s).into_owned()).collect()));
        for (s, a) in mine {
            exports.insert(s, a);
        }
    }
    let unresolved = unresolved.into_inner();
    let linked = FS_ORDER.iter().copied().zip(linked.into_inner()).collect();
    Some(FsLoaded { isa, relocs, unresolved, exports: per_module, linked })
}

#[test]
fn fs_modules_load_and_every_relocation_checks() {
    for isa in ISAS {
        let Some(set) = fs_chain(isa, &|_| true) else { continue };
        let mut total: BTreeMap<u32, usize> = BTreeMap::new();
        for (name, c) in &set.relocs {
            assert!(!c.is_empty(), "{isa:?} {name}: no relocation at all");
            for (k, n) in c {
                *total.entry(*k).or_insert(0) += n;
            }
        }
        eprintln!("{:?} fs set relocation types {total:?}; {} unresolved", set.isa, set.unresolved.len());
        // Each module of the set must come through the loader with its own
        // exports (an `||` over the set would let one of them vanish unnoticed),
        // and in the order the set loads in.
        let order: Vec<_> = set.exports.iter().map(|(n, _)| *n).collect();
        assert_eq!(order, FS_ORDER, "{isa:?}: load order");
        for (name, want) in [("fs/crc16.ko", "crc16"), ("fs/mbcache.ko", "mb_cache_entry_create"), ("fs/jbd2.ko", "jbd2_journal_start")] {
            let (_, got) = set.exports.iter().find(|(n, _)| *n == name).unwrap();
            assert!(got.contains(want), "{isa:?} {name}: does not export {want} (exports {} symbols)", got.len());
        }
        // ext4 exports nothing; what shows it is the last link of the chain is
        // that it binds to each of the three modules before it.
        let (_, ext4) = set.linked.iter().find(|(n, _)| *n == "fs/ext4.ko").unwrap();
        for want in ["crc16", "mb_cache_entry_create", "jbd2_journal_start"] {
            assert!(ext4.contains(want), "{isa:?} fs/ext4.ko: not bound to {want} of an earlier module of the set");
        }
    }
}

#[test]
fn fs_unresolved_imports_equal_the_recorded_list() {
    let mut now: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for isa in ISAS {
        let Some(set) = fs_chain(isa, &|_| true) else { return };
        now.insert(isa_key(isa).to_string(), set.unresolved);
    }
    if std::env::var_os("LX_BLESS_FS").is_some() {
        fs_write_recorded(&now);
        return;
    }
    let rec = fs_recorded();
    for (isa, syms) in &now {
        let want = rec.get(isa).unwrap_or_else(|| panic!("no [{isa}] section in crates/drivers/lx/FS_EXT4_UNRESOLVED"));
        let new: Vec<_> = syms.difference(want).collect();
        let gone: Vec<_> = want.difference(syms).collect();
        assert!(new.is_empty() && gone.is_empty(),
                "{isa}: imports nothing provides changed (LX_BLESS_FS=1 rewrites the list): new {new:?}, no longer imported {gone:?}");
    }
}

/// The canary of the gate above: with one recorded symbol withheld, the
/// loader must refuse the module that imports it (not hand it a stub).
#[test]
fn fs_withholding_one_recorded_import_fails_the_load() {
    let rec = fs_recorded();
    for isa in ISAS {
        let Some(want) = rec.get(isa_key(isa)) else { continue };
        let victim = want.iter().next().expect("a non-empty list").clone();
        let r = std::panic::catch_unwind(|| fs_chain(isa, &|s| s != victim));
        match r {
            // The refusal must be the loader's, naming the withheld import: a
            // parse, layout or relocation bug panics too, with another message.
            Err(e) => {
                let msg = e.downcast_ref::<String>().cloned().or_else(|| e.downcast_ref::<&str>().map(|s| s.to_string())).unwrap_or_default();
                assert!(msg.contains(&format!("unresolved import {victim}")),
                        "{isa:?}: the load failed, but not on the withheld import {victim}: {msg}");
            }
            Ok(None) => {} // not built here
            Ok(Some(_)) => panic!("{isa:?}: loaded with {victim} withheld"),
        }
    }
}

// ── The ring-3 rewrite ────────────────────────────────────────────────────
//
// Module text is built for ring 0; `Module::load` rewrites the privileged
// instructions the server can stand in for (`rewrite_text`) and refuses the
// rest. The rules are checked one by one against llvm-mc encodings (LLVM 22,
// `--show-encoding`; riscv64 without `+c` where the 32-bit form is meant),
// and the whole filesystem set against counts taken from its disassembly
// (`llvm-objdump -d` of the pinned Kbuild): each rule's canary is the rule
// removed from its table, which turns its test red.

use azos_lx_loader::{rewrite, rewrite_text, Insn, Rewrite, Rewrites};

const RV_NOP: u32 = 0x0000_0013;

#[test]
fn rv_irq_save_becomes_li_sie() {
    // csrrci a5, sstatus, 2 -> li a5, 2 (addi a5, zero, 2)
    assert_eq!(rewrite::riscv64::classify(0x1001_77f3), Insn::Rewrite(0x0020_0793, Rewrite::IrqSave));
    // csrrci a0, sstatus, 2 -> li a0, 2: the register is kept
    assert_eq!(rewrite::riscv64::classify(0x1001_7573), Insn::Rewrite(0x0020_0513, Rewrite::IrqSave));
}

#[test]
fn rv_sstatus_writes_become_nop() {
    for insn in [
        0x1007_a073u32, // csrs sstatus, a5   (irqrestore; SUM set)
        0x1007_3073,    // csrc sstatus, a4   (SUM clear)
        0x1001_7073,    // csrci sstatus, 2   (local_irq_disable)
        0x1001_6073,    // csrsi sstatus, 2   (local_irq_enable)
    ] {
        assert_eq!(rewrite::riscv64::classify(insn), Insn::Rewrite(RV_NOP, Rewrite::SstatusWrite), "{insn:#010x}");
    }
}

#[test]
fn a64_current_becomes_tpidr_el0() {
    // mrs x1, SP_EL0 -> mrs x1, TPIDR_EL0
    assert_eq!(rewrite::aarch64::classify(0xd538_4101), Insn::Rewrite(0xd53b_d041, Rewrite::Current));
    // every register: xN -> xN
    for rt in 0..31u32 {
        assert_eq!(rewrite::aarch64::classify(0xd538_4100 | rt), Insn::Rewrite(0xd53b_d040 | rt, Rewrite::Current));
    }
}

#[test]
fn a64_percpu_base_becomes_zero() {
    // mrs x0, TPIDR_EL1 / TPIDR_EL2 -> mov x0, #0 (movz)
    assert_eq!(rewrite::aarch64::classify(0xd538_d080), Insn::Rewrite(0xd280_0000, Rewrite::PercpuBase));
    assert_eq!(rewrite::aarch64::classify(0xd53c_d040), Insn::Rewrite(0xd280_0000, Rewrite::PercpuBase));
    assert_eq!(rewrite::aarch64::classify(0xd538_d087), Insn::Rewrite(0xd280_0007, Rewrite::PercpuBase));
}

#[test]
fn user_mode_instructions_are_kept() {
    for insn in [
        0x0010_0073u32, // ebreak (BUG/WARN)
        0xc010_27f3,    // rdtime a5 (scounteren.TM is set at boot)
        0x0020_0793,    // li a5, 2
        0x0000_0013,    // nop
    ] {
        assert_eq!(rewrite::riscv64::classify(insn), Insn::Keep, "riscv64 {insn:#010x}");
    }
    for insn in [
        0xd421_0000u32, // brk #0x800
        0xd503_201f,    // nop
        0xd503_3bbf,    // dmb ish
        0xd503_3fdf,    // isb
        0xd503_203f,    // yield
        0xd503_229f,    // csdb
        0xd503_233f,    // paciasp
        0xd503_245f,    // bti c
        0xf840_0820,    // ldtr x0, [x1]
        0xf800_0820,    // sttr x0, [x1]
        0xd280_0000,    // mov x0, #0
    ] {
        assert_eq!(rewrite::aarch64::classify(insn), Insn::Keep, "aarch64 {insn:#010x}");
    }
}

#[test]
fn rv_other_privileged_instructions_are_refused() {
    for insn in [
        0x1800_2573u32, // csrr a0, satp
        0x1000_27f3,    // csrr a5, sstatus (its value would be used)
        0x1007_27f3,    // csrrs a5, sstatus, a4
        0x1001_67f3,    // csrrsi a5, sstatus, 2
        0x1000_f7f3,    // csrrci a5, sstatus, 1 (not SIE)
        0x1007_9073,    // csrw sstatus, a5
        0xc000_2573,    // rdcycle a0
        0x0000_0073,    // ecall
        0x1020_0073,    // sret
        0x1050_0073,    // wfi
        0x1200_0073,    // sfence.vma
    ] {
        assert_eq!(rewrite::riscv64::classify(insn), Insn::Refuse, "{insn:#010x}");
    }
}

#[test]
fn a64_other_privileged_instructions_are_refused() {
    for insn in [
        0xd538_1000u32, // mrs x0, SCTLR_EL1
        0xd503_42df,    // msr DAIFSet, #2
        0xd500_419f,    // msr PAN, #1
        0xd518_4100,    // msr SP_EL0, x0
        0xd51b_d040,    // msr TPIDR_EL0, x0 (TPIDR_EL0 now holds `current`)
        0xd53b_d041,    // mrs x1, TPIDR_EL0
        0xd53b_d063,    // mrs x3, TPIDRRO_EL0
        0xd53b_e040,    // mrs x0, CNTVCT_EL0
        0xd50b_7e20,    // dc civac, x0
        0xd508_871f,    // tlbi vmalle1
        0xd400_0001,    // svc #0
        0xd400_0002,    // hvc #0
        0xd400_0003,    // smc #0
        0xd69f_03e0,    // eret
    ] {
        assert_eq!(rewrite::aarch64::classify(insn), Insn::Refuse, "{insn:#010x}");
    }
}

#[test]
fn rewrite_text_follows_lengths_and_ignores_a_short_tail() {
    // riscv64: c.ebreak (2 bytes) puts the csrrci at offset 2; a 32-bit
    // instruction cut by the end of the section is not code.
    let mut code = Vec::new();
    code.extend_from_slice(&0x9002u16.to_le_bytes());
    code.extend_from_slice(&0x1001_77f3u32.to_le_bytes());
    code.extend_from_slice(&0x1007_a073u32.to_le_bytes());
    code.extend_from_slice(&0x77f3u16.to_le_bytes());
    let mut n = Rewrites::default();
    rewrite_text(Isa::Riscv64, &mut code, &mut n).expect("rewrite");
    assert_eq!(u32le(&code, 2), 0x0020_0793);
    assert_eq!(u32le(&code, 6), RV_NOP);
    assert_eq!(u16le(&code, 10), 0x77f3);
    assert_eq!(n, Rewrites { irq_save: 1, sstatus_write: 1, ..Rewrites::default() });
    // The refusal names the offset and the encoding.
    let mut bad = [0x02, 0x90, 0x73, 0x25, 0x00, 0x18];
    assert_eq!(rewrite_text(Isa::Riscv64, &mut bad, &mut Rewrites::default()), Err((2, 0x1800_2573)));
    // aarch64: a one-byte placeholder section (`.plt`).
    assert_eq!(rewrite_text(Isa::Aarch64, &mut [0u8], &mut Rewrites::default()), Ok(()));
    let mut a = [0x01, 0x41, 0x38, 0xd5, 0x00];
    let mut n = Rewrites::default();
    rewrite_text(Isa::Aarch64, &mut a, &mut n).expect("rewrite");
    assert_eq!((u32le(&a, 0), n.current), (0xd53b_d041, 1));
    // x86_64: left as it is, privileged or not (cli; pushf; mov %gs:0, %rax).
    let x = [0xfa, 0x9c, 0x65, 0x48, 0x8b, 0x04, 0x25, 0, 0, 0, 0];
    let (mut y, mut n) = (x, Rewrites::default());
    assert_eq!(rewrite_text(Isa::X86_64, &mut y, &mut n), Ok(()));
    assert_eq!((y, n), (x, Rewrites::default()));
}

/// A Kbuild module of the set (`make lx-kbuild`), or `None` with a SKIP; with
/// `LX_REQUIRE_FS` (the gate row) a missing one is a failure.
fn fs_ko(isa: Isa, name: &str) -> Option<Vec<u8>> {
    let got = kbuild(isa, name);
    assert!(got.is_some() || std::env::var_os("LX_REQUIRE_FS").is_none(), "{name} not built, but LX_REQUIRE_FS is set");
    got
}

/// Every module of the set, and the two Kbuild modules every server loads.
const RING3_SET: [&str; 6] = ["lxbase.ko", "xz_dec.ko", "fs/crc16.ko", "fs/mbcache.ko", "fs/jbd2.ko", "fs/ext4.ko"];

/// Load `obj` alone, every import bound near its text; the placed text and
/// what the rewrite changed.
fn ring3_load(obj: &[u8], isa: Isa) -> Result<(Vec<u8>, Rewrites), String> {
    let m = Module::parse(obj, Some(isa)).map_err(|e| format!("parse {e:?}"))?;
    let l = m.layout().map_err(|e| format!("layout {e:?}"))?;
    let (tb, db) = (0x1100_0000u64, 0x1180_0000u64);
    let mut text = vec![0xa5u8; l.text_size as usize];
    let mut data = vec![0xa5u8; l.data_size as usize];
    let ld = m
        .load(&mut text, tb, &mut data, db, &mut |n: &[u8]| Some(tb + (fnv(n) % 0x1_0000) * 16))
        .map_err(|e| format!("load {e:?}"))?;
    Ok((text, ld.rewrites()))
}

/// The placed text sections of `obj`: `(name, offset in the text region, size)`.
fn text_sections(obj: &[u8], isa: Isa) -> Vec<(String, usize, usize)> {
    let m = Module::parse(obj, Some(isa)).unwrap();
    let (shs, _, _) = read_elf(obj);
    shs.iter()
        .enumerate()
        .filter_map(|(i, s)| match m.placement(i).unwrap() {
            Some((Region::Text, at)) if s.kind != 8 => Some((s.name.clone(), at as usize, s.size)),
            _ => None,
        })
        .collect()
}

/// The test's own reading of "still privileged in ring 3", written from the
/// ISA manuals apart from the loader's tables: riscv64, a `SYSTEM` opcode
/// other than `ebreak` and `rdtime`; aarch64, a system-class instruction
/// other than a hint, a barrier or a read of `TPIDR_EL0` (EL0's own), an
/// exception generation other than `brk`, and `eret`/`drps`.
fn still_privileged(isa: Isa, code: &[u8]) -> Vec<(usize, u32)> {
    let mut out = Vec::new();
    let mut at = 0;
    while at + 2 <= code.len() {
        if isa == Isa::Riscv64 && code[at] & 3 != 3 {
            at += 2;
            continue;
        }
        if at + 4 > code.len() {
            break;
        }
        let w = u32le(code, at);
        let bad = match isa {
            Isa::Riscv64 => w & 0x7f == 0x73 && w != 0x0010_0073 && w & 0xffff_f07f != 0xc010_2073,
            Isa::Aarch64 => {
                let hint_or_barrier = w & 0xffff_e01f == 0xd503_201f;
                let el0_read = w & !0x1f == 0xd53b_d040;
                (w >> 22 == 0x354 && !hint_or_barrier && !el0_read)
                    || (w >> 24 == 0xd4 && w & 0xffe0_001f != 0xd420_0000)
                    || w & 0xffdf_f000 == 0xd69f_0000
            }
            Isa::X86_64 => unreachable!("x86_64 text is not rewritten (rewrite_text)"),
        };
        if bad {
            out.push((at, w));
        }
        at += 4;
    }
    out
}

#[test]
fn fs_set_rewrite_counts_match_its_disassembly() {
    // From `llvm-objdump -d` of the pinned Kbuild: riscv64 ext4.ko has 11
    // `csrrci rd, sstatus, 0x2`, 16 `csrs sstatus` (11 restores, 5 SUM sets)
    // and 4 `csrc sstatus` (SUM clears); aarch64 has 73, 25 and 2
    // `mrs xN, SP_EL0` in ext4, jbd2 and mbcache, and 5 `TPIDR_EL1` plus 5
    // `TPIDR_EL2` reads in ext4.
    let want = |isa: Isa, name: &str| -> Rewrites {
        match (isa, name) {
            (Isa::Riscv64, "fs/ext4.ko") => Rewrites { irq_save: 11, sstatus_write: 20, ..Rewrites::default() },
            (Isa::Aarch64, "fs/ext4.ko") => Rewrites { current: 73, percpu_base: 10, ..Rewrites::default() },
            (Isa::Aarch64, "fs/jbd2.ko") => Rewrites { current: 25, ..Rewrites::default() },
            (Isa::Aarch64, "fs/mbcache.ko") => Rewrites { current: 2, ..Rewrites::default() },
            _ => Rewrites::default(),
        }
    };
    for isa in [Isa::Riscv64, Isa::Aarch64] {
        for name in RING3_SET {
            let Some(obj) = fs_ko(isa, name) else { continue };
            let (_, got) = ring3_load(&obj, isa).unwrap_or_else(|e| panic!("{isa:?} {name}: {e}"));
            assert_eq!(got, want(isa, name), "{isa:?} {name}: rewrites");
        }
    }
}

#[test]
fn fs_set_keeps_no_privileged_instruction_in_ring3() {
    for isa in [Isa::Riscv64, Isa::Aarch64] {
        let mut before = 0;
        for name in RING3_SET {
            let Some(obj) = fs_ko(isa, name) else { continue };
            let (text, _) = ring3_load(&obj, isa).unwrap_or_else(|e| panic!("{isa:?} {name}: {e}"));
            for (sec, at, size) in text_sections(&obj, isa) {
                let (shs, _, _) = read_elf(&obj);
                let file = shs.iter().find(|s| s.name == sec).unwrap();
                // The oracle sees the privileged instructions in the file ...
                before += still_privileged(isa, &obj[file.off..file.off + size]).len();
                // ... and none in what the loader placed.
                let left = still_privileged(isa, &text[at..at + size]);
                assert!(left.is_empty(), "{isa:?} {name} {sec}: still privileged {:x?}", &left[..left.len().min(4)]);
            }
        }
        // Not vacuous: the files do hold privileged instructions (ext4's).
        if fs_ko(isa, "fs/ext4.ko").is_some() {
            assert!(before > 0, "{isa:?}: the oracle found no privileged instruction in the files");
        }
    }
}

#[test]
fn fs_set_text_decodes_in_step_with_its_symbols() {
    // A linear decode is right only if it lands on every function and label
    // the symbol table puts in the text; riscv64 mixes 2- and 4-byte lengths.
    for isa in [Isa::Riscv64, Isa::Aarch64] {
        for name in RING3_SET {
            let Some(obj) = fs_ko(isa, name) else { continue };
            let (shs, syms, _) = read_elf(&obj);
            for (i, s) in shs.iter().enumerate().filter(|(_, s)| s.flags & 0x6 == 0x6 && s.kind == 1 && s.size >= 4) {
                let code = &obj[s.off..s.off + s.size];
                let mut starts = BTreeSet::new();
                let mut at = 0;
                while at < code.len() {
                    starts.insert(at as u64);
                    at += if isa == Isa::Riscv64 && code[at] & 3 != 3 { 2 } else { 4 };
                }
                starts.insert(code.len() as u64);
                for y in syms.iter().filter(|y| y.shndx as usize == i && !y.name.is_empty()) {
                    assert!(starts.contains(&y.value), "{isa:?} {name} {}: {} at {:#x} is not an instruction boundary",
                            s.name, y.name, y.value);
                }
            }
        }
    }
}

#[test]
fn fs_module_with_an_unknown_privileged_instruction_is_refused() {
    // One rewritten site of ext4.ko's .text replaced by an instruction the
    // rewrite has no stand-in for: the load names it.
    for (isa, site, other) in [
        (Isa::Riscv64, 0x1001_7073u32, 0x1800_2573u32), // csrrci xN, sstatus, 2 -> csrr a0, satp
        (Isa::Aarch64, 0xd538_4100, 0xd538_1000),       // mrs xN, SP_EL0 -> mrs x0, SCTLR_EL1
    ] {
        let Some(mut obj) = fs_ko(isa, "fs/ext4.ko") else { continue };
        let (shs, _, _) = read_elf(&obj);
        let text = shs.iter().find(|s| s.name == ".text").unwrap();
        let (off, size) = (text.off, text.size);
        let mask = if isa == Isa::Riscv64 { 0xffff_f07f } else { 0xffff_ffe0 };
        let mut at = 0;
        let hit = loop {
            assert!(at + 4 <= size, "{isa:?}: no {site:#x} in ext4.ko .text");
            let w = u32le(&obj, off + at);
            if w & mask == site {
                break at;
            }
            at += if isa == Isa::Riscv64 && obj[off + at] & 3 != 3 { 2 } else { 4 };
        };
        obj[off + hit..off + hit + 4].copy_from_slice(&other.to_le_bytes());
        let m = Module::parse(&obj, Some(isa)).unwrap();
        let l = m.layout().unwrap();
        let mut t = vec![0u8; l.text_size as usize];
        let mut d = vec![0u8; l.data_size as usize];
        let r = m.load(&mut t, 0x1100_0000, &mut d, 0x1180_0000, &mut |n: &[u8]| Some(0x1100_0000 + (fnv(n) % 0x1_0000) * 16));
        assert_eq!(r.err(), Some(Error::Privileged(&b".text"[..], hit as u64, other)), "{isa:?}");
    }
}

#[test]
fn fs_module_with_data_in_its_text_is_refused() {
    // A `$d` mapping symbol in a text section: data among the code, which a
    // linear decode could misread. One `$x` of ext4.ko renamed `$d`.
    for isa in [Isa::Riscv64, Isa::Aarch64] {
        let Some(mut obj) = fs_ko(isa, "fs/ext4.ko") else { continue };
        let (shs, syms, _) = read_elf(&obj);
        let in_text = |y: &Sy| shs.get(y.shndx as usize).is_some_and(|s| s.flags & 0x6 == 0x6);
        let x = syms.iter().find(|y| y.name.starts_with("$x") && in_text(y)).expect("a $x mapping symbol in the text");
        let sec = shs[x.shndx as usize].name.clone();
        let st = shs.iter().find(|s| s.kind == 2).unwrap();
        let strtab = &shs[st.link];
        let pat = format!("\0{}\0", x.name);
        let at = obj[strtab.off..strtab.off + strtab.size]
            .windows(pat.len())
            .position(|w| w == pat.as_bytes())
            .expect("the name in the string table");
        obj[strtab.off + at + 2] = b'd';
        let m = Module::parse(&obj, Some(isa)).unwrap();
        let l = m.layout().unwrap();
        let mut t = vec![0u8; l.text_size as usize];
        let mut d = vec![0u8; l.data_size as usize];
        let r = m.load(&mut t, 0x1100_0000, &mut d, 0x1180_0000, &mut |n: &[u8]| Some(0x1100_0000 + (fnv(n) % 0x1_0000) * 16));
        match r.err() {
            Some(Error::RefusedSection(s)) => assert!(s.ends_with(b"text"), "{isa:?}: refused {}", String::from_utf8_lossy(s)),
            e => panic!("{isa:?}: {sec} with a $d symbol was not refused ({e:?})"),
        }
    }
}
