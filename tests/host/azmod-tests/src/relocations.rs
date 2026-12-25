// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The object loader (`crates/core/relobj`) against two independent oracles.
//! The field encoders are compared with `llvm-mc --show-encoding` (LLVM 22), pasted here as constants.
//! Every relocation of the built INA219.AZ is checked by decoding the patched field and comparing it with the psABI formula, from this file's own ELF reader.

use super::{module, payload, sext, ISAS};
use azos_relobj::{encode, Error, Isa, Module, Region};
use std::collections::BTreeMap;

const KIT: u64 = 0x1000_2000;

/// Every import near [`KIT`], one address per name length.
fn near(name: &[u8]) -> Option<u64> {
    Some(KIT + 16 * name.len() as u64)
}

fn object(isa: Isa) -> Vec<u8> {
    let (name, _) = ISAS.into_iter().find(|(_, i)| *i == isa).unwrap();
    azos_azmod::bound(&payload(&module(name))).unwrap().1.to_vec()
}

fn u16le(b: &[u8], o: usize) -> u16 { u16::from_le_bytes(b[o..o + 2].try_into().unwrap()) }
fn u32le(b: &[u8], o: usize) -> u32 { u32::from_le_bytes(b[o..o + 4].try_into().unwrap()) }
fn u64le(b: &[u8], o: usize) -> u64 { u64::from_le_bytes(b[o..o + 8].try_into().unwrap()) }

struct Sh { name: String, kind: u32, flags: u64, off: usize, size: usize, link: usize, info: usize }
struct Sy { name: String, shndx: u16, value: u64 }
/// `at` is the entry's place in the file.
struct Rel { at: usize, off: u64, sym: usize, kind: u32, addend: i64, section: usize }

fn read_elf(b: &[u8]) -> (Vec<Sh>, Vec<Sy>, Vec<Rel>) {
    let (shoff, shnum, shstr) = (u64le(b, 40) as usize, u16le(b, 60) as usize, u16le(b, 62) as usize);
    let cstr = |at: usize| -> String {
        let s = &b[at..];
        String::from_utf8_lossy(&s[..s.iter().position(|&c| c == 0).unwrap()]).into_owned()
    };
    let names = u64le(b, shoff + shstr * 64 + 24) as usize;
    let shs: Vec<Sh> = (0..shnum)
        .map(|i| {
            let o = shoff + i * 64;
            Sh {
                name: cstr(names + u32le(b, o) as usize),
                kind: u32le(b, o + 4),
                flags: u64le(b, o + 8),
                off: u64le(b, o + 24) as usize,
                size: u64le(b, o + 32) as usize,
                link: u32le(b, o + 40) as usize,
                info: u32le(b, o + 44) as usize,
            }
        })
        .collect();
    let st = shs.iter().find(|s| s.kind == 2).unwrap();
    let syms = (0..st.size / 24)
        .map(|i| {
            let o = st.off + i * 24;
            Sy { name: cstr(shs[st.link].off + u32le(b, o) as usize), shndx: u16le(b, o + 6), value: u64le(b, o + 8) }
        })
        .collect();
    let mut rels = Vec::new();
    for s in shs.iter().filter(|s| s.kind == 4) {
        for at in (s.off..s.off + s.size).step_by(24) {
            let info = u64le(b, at + 8);
            rels.push(Rel { at, off: u64le(b, at), sym: (info >> 32) as usize, kind: info as u32, addend: u64le(b, at + 16) as i64, section: s.info });
        }
    }
    (shs, syms, rels)
}

fn rv_u_imm(i: u32) -> i64 { sext((i >> 12) as u64, 20) << 12 }
fn rv_i_imm(i: u32) -> i64 { sext((i >> 20) as u64, 12) }
fn rv_s_imm(i: u32) -> i64 { sext((((i >> 25) << 5) | ((i >> 7) & 0x1f)) as u64, 12) }
fn a64_imm26(i: u32) -> i64 { sext((i & 0x03ff_ffff) as u64, 26) << 2 }
fn a64_adr(i: u32) -> i64 { sext(((((i >> 5) & 0x7ffff) << 2) | ((i >> 29) & 3)) as u64, 21) }
fn a64_imm12(i: u32) -> u64 { ((i >> 10) & 0xfff) as u64 }

struct Placed {
    text: Vec<u8>,
    data: Vec<u8>,
    text_base: u64,
    data_base: u64,
}

fn load_at(obj: &[u8], isa: Isa, text_base: u64, data_base: u64, kit: &mut dyn FnMut(&[u8]) -> Option<u64>) -> Result<Placed, String> {
    let m = Module::parse(obj, Some(isa)).expect("parse");
    let l = m.layout().expect("layout");
    let mut text = vec![0xa5u8; l.text_size as usize];
    let mut data = vec![0xa5u8; l.data_size as usize];
    m.load(&mut text, text_base, &mut data, data_base, kit).map_err(|e| match e {
        Error::Overflow(kind, _) => format!("overflow {kind}"),
        e => format!("{e:?}"),
    })?;
    Ok(Placed { text, data, text_base, data_base })
}

/// Check every relocation of `obj` against the decoded result, and count them by type.
fn check_all(obj: &[u8], isa: Isa, ld: &Placed) -> BTreeMap<u32, usize> {
    let m = Module::parse(obj, Some(isa)).unwrap();
    let (shs, syms, rels) = read_elf(obj);
    let base = |r: Region| if r == Region::Text { ld.text_base } else { ld.data_base };
    let sym_addr = |i: usize| -> u64 {
        let s = &syms[i];
        if s.shndx == 0 {
            return near(s.name.as_bytes()).unwrap();
        }
        let (r, at) = m.placement(s.shndx as usize).unwrap().expect("symbol in an unplaced section");
        base(r) + at + s.value
    };
    let mut counts = BTreeMap::new();
    for r in rels.iter().filter(|r| shs[r.section].flags & 2 != 0) {
        let (region, at) = m.placement(r.section).unwrap().unwrap();
        let buf = if region == Region::Text { &ld.text } else { &ld.data };
        let site = (at + r.off) as usize;
        let p = base(region) + at + r.off;
        let v = sym_addr(r.sym).wrapping_add(r.addend as u64);
        let pc = v.wrapping_sub(p) as i64;
        let w = |o: usize| u32le(buf, site + o);
        match (isa, r.kind) {
            (Isa::Riscv64, 2) => assert_eq!(u64le(buf, site), v, "R_RISCV_64 at {:#x}", r.off),
            (Isa::Riscv64, 18 | 19) => {
                assert_eq!(w(0) & 0x7f, 0x17, "CALL: auipc expected at {:#x}", r.off);
                assert_eq!(rv_u_imm(w(0)) + rv_i_imm(w(4)), pc, "CALL at {:#x}", r.off);
            }
            // The value is checked through the LO12 partners.
            (Isa::Riscv64, 23) => assert_eq!(w(0) & 0x7f, 0x17, "PCREL_HI20 not on auipc at {:#x}", r.off),
            (Isa::Riscv64, 24 | 25) => {
                // The symbol names the auipc: hi + lo reach the HI20's target from there.
                let label = syms[r.sym].value;
                let hi = rels.iter().find(|h| h.kind == 23 && h.section == r.section && h.off == label).expect("paired HI20");
                let target = sym_addr(hi.sym).wrapping_add(hi.addend as u64);
                let lo = if r.kind == 24 { rv_i_imm(w(0)) } else { rv_s_imm(w(0)) };
                let from = (base(region) + at + label) as i64;
                assert_eq!((from + rv_u_imm(u32le(buf, (at + label) as usize)) + lo) as u64, target, "PCREL_LO12 at {:#x}", r.off);
            }
            (Isa::Riscv64, 35) => {
                let sub = rels.iter().find(|q| q.kind == 39 && q.section == r.section && q.off == r.off).expect("paired SUB32");
                let minus = sym_addr(sub.sym).wrapping_add(sub.addend as u64);
                let orig = u32le(obj, shs[r.section].off + r.off as usize);
                assert_eq!(w(0), orig.wrapping_add(v as u32).wrapping_sub(minus as u32), "ADD32/SUB32 at {:#x}", r.off);
            }
            (Isa::Riscv64, 39) => {
                assert!(rels.iter().any(|q| q.kind == 35 && q.section == r.section && q.off == r.off), "SUB32 without ADD32 at {:#x}", r.off);
            }
            (Isa::Aarch64, 257) => assert_eq!(u64le(buf, site), v, "ABS64 at {:#x}", r.off),
            (Isa::Aarch64, 261) => assert_eq!(w(0) as i32 as i64, pc, "PREL32 at {:#x}", r.off),
            (Isa::Aarch64, 275) => {
                // An ADRP, or in the last two words of a page the ADR of the same page address.
                let adrp = w(0) >> 31 == 1;
                let at = if adrp { (p & !0xfff) as i64 + (a64_adr(w(0)) << 12) } else { p as i64 + a64_adr(w(0)) };
                assert_eq!(at as u64, v & !0xfff, "ADRP at {:#x}", r.off);
                assert_eq!(!adrp, p & 0xfff >= 0xff8, "ADRP or ADR at {:#x}", r.off);
            }
            (Isa::Aarch64, 277) => assert_eq!(a64_imm12(w(0)), v & 0xfff, "ADD_LO12 at {:#x}", r.off),
            (Isa::Aarch64, 278 | 284 | 285 | 286 | 299) => {
                let shift = match r.kind { 278 => 0, 284 => 1, 285 => 2, 286 => 3, _ => 4 };
                assert_eq!(a64_imm12(w(0)) << shift, v & 0xfff, "LDST{} at {:#x}", 8 << shift, r.off);
            }
            (Isa::Aarch64, 282 | 283) => assert_eq!(a64_imm26(w(0)), pc, "CALL26 at {:#x}", r.off),
            (Isa::X86_64, 1) => assert_eq!(u64le(buf, site), v, "R_X86_64_64 at {:#x}", r.off),
            (Isa::X86_64, 2 | 4) => assert_eq!(w(0) as i32 as i64, pc, "PC32/PLT32 at {:#x}", r.off),
            // The instruction zero-extends (32) or sign-extends (32S) the field.
            (Isa::X86_64, 10) => assert_eq!(w(0) as u64, v, "R_X86_64_32 at {:#x}", r.off),
            (Isa::X86_64, 11) => assert_eq!(w(0) as i32 as i64 as u64, v, "R_X86_64_32S at {:#x}", r.off),
            (Isa::X86_64, 24) => assert_eq!(u64le(buf, site), pc as u64, "R_X86_64_PC64 at {:#x}", r.off),
            (isa, k) => panic!("{isa:?} relocation type {k} has no oracle: add one"),
        }
        *counts.entry(r.kind).or_insert(0) += 1;
    }
    counts
}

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

/// Cortex-A53 erratum 843419: no ADRP in the last two words of a page, and a target out of an ADR's reach refused there.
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

#[test]
fn every_relocation_reaches_its_target() {
    let kinds: [(Isa, &[u32]); 3] = [(Isa::Riscv64, &[19, 23, 24]), (Isa::Aarch64, &[275, 277, 283, 285]), (Isa::X86_64, &[2, 4])];
    for (isa, kinds) in kinds {
        let obj = object(isa);
        let c = check_all(&obj, isa, &load_at(&obj, isa, 0x1100_0000, 0x1110_0000, &mut near).unwrap());
        for k in kinds {
            assert!(c.contains_key(k), "{isa:?}: the object has no relocation of type {k}: {c:?}");
        }
    }
}

/// Page offsets that make ADRP and AUIPC carry, and data below the text.
#[test]
fn awkward_bases_relocate() {
    for (_, isa) in ISAS {
        let obj = object(isa);
        for (t, d) in [(0x1000_0ff0, 0x0fff_f000), (0x17ff_f000, 0x1000_4000), (0x1000_5000, 0x1000_6ff0)] {
            check_all(&obj, isa, &load_at(&obj, isa, t, d, &mut near).unwrap());
        }
    }
}

/// One wrong bit in a relocated call and the oracle sees it.
#[test]
fn the_oracle_sees_one_bit() {
    for (_, isa) in ISAS {
        let obj = object(isa);
        let mut ld = load_at(&obj, isa, 0x1100_0000, 0x1110_0000, &mut near).unwrap();
        let (shs, _, rels) = read_elf(&obj);
        let call = rels.iter().find(|r| matches!((isa, r.kind), (Isa::Riscv64, 19) | (Isa::Aarch64, 283) | (Isa::X86_64, 4)) && shs[r.section].flags & 4 != 0).unwrap();
        let (_, at) = Module::parse(&obj, None).unwrap().placement(call.section).unwrap().unwrap();
        let site = (at + call.off) as usize;
        // Inside the auipc's immediate on riscv64, the branch offset on the others.
        let bit = if isa == Isa::Riscv64 { 1u32 << 21 } else { 1 << 3 };
        let w = u32le(&ld.text, site) ^ bit;
        ld.text[site..site + 4].copy_from_slice(&w.to_le_bytes());
        assert!(std::panic::catch_unwind(|| check_all(&obj, isa, &ld)).is_err(), "{isa:?}: a corrupted call passed");
    }
}

/// x86_64's `32` takes an address below 4 GiB, `32S` one below 2 GiB or in the top 2 GiB. The rest is refused, never truncated.
#[test]
fn absolute_fields_are_range_checked() {
    let isa = Isa::X86_64;
    let mut obj = object(isa);
    let (shs, syms, rels) = read_elf(&obj);
    let to_data = |r: &&Rel| r.kind == 2 && matches!(syms[r.sym].shndx, n if n != 0 && shs[n as usize].flags & 7 == 3);
    let entry = rels.iter().find(to_data).expect("a PC32 to writable data").at;
    let mut at = |kind: u32, text: u64, kit: u64| {
        obj[entry + 8..entry + 12].copy_from_slice(&kind.to_le_bytes());
        load_at(&obj, isa, text, text.wrapping_add(0x10_0000), &mut |n: &[u8]| near(n).map(|a| a.wrapping_add(kit))).map(|ld| (obj.clone(), ld))
    };
    for kind in [10, 11] {
        let (obj, ld) = at(kind, 0x1100_0000, 0).unwrap();
        assert_eq!(check_all(&obj, isa, &ld)[&kind], 1);
    }
    let (high, top) = ((0xbff0_0000, 0xb000_0000), (0xffff_ffff_c000_0000, 0xffff_ffff_b000_0000));
    assert!(at(10, high.0, high.1).is_ok());
    assert_eq!(at(11, high.0, high.1).err().as_deref(), Some("overflow 11"));
    assert!(at(11, top.0, top.1).is_ok());
    assert_eq!(at(10, top.0, top.1).err().as_deref(), Some("overflow 10"));
}

#[test]
fn a_far_branch_is_refused() {
    for (isa, away, kinds) in [
        (Isa::Riscv64, 3u64 << 30, &["overflow 19"][..]),
        (Isa::Aarch64, 200 << 20, &["overflow 282", "overflow 283"][..]),
        (Isa::X86_64, 3 << 30, &["overflow 4"][..]),
    ] {
        let e = load_at(&object(isa), isa, 0x1000_0000, 0x1010_0000, &mut |n: &[u8]| near(n).map(|a| a + away)).err();
        assert!(e.as_deref().is_some_and(|e| kinds.contains(&e)), "{isa:?}: {e:?}");
    }
}

#[test]
fn only_code_lands_in_text() {
    for (_, isa) in ISAS {
        let obj = object(isa);
        let m = Module::parse(&obj, Some(isa)).unwrap();
        for (i, s) in read_elf(&obj).0.iter().enumerate() {
            match m.placement(i).unwrap() {
                Some((r, _)) => assert_eq!(r == Region::Text, s.flags & 4 != 0, "{isa:?}: {}", s.name),
                None => assert!(s.flags & 2 == 0 || s.kind == 7, "{isa:?}: {} is allocated and not placed", s.name),
            }
        }
        let l = m.layout().unwrap();
        assert!(l.text_size > 0 && l.data_size > 0);
    }
}

#[test]
fn bad_regions_are_refused() {
    let obj = object(Isa::Aarch64);
    let m = Module::parse(&obj, None).unwrap();
    let l = m.layout().unwrap();
    let (mut t, mut d) = (vec![0; l.text_size as usize], vec![0; l.data_size as usize]);
    let short = l.text_size as usize - 1;
    assert_eq!(m.load(&mut t[..short], 0x1000, &mut d, 0x2000, &mut near).unwrap_err(), Error::RegionTooSmall);
    assert_eq!(m.load(&mut t, 0x1001, &mut d, 0x2000, &mut near).unwrap_err(), Error::RegionTooSmall);
    assert!(matches!(m.load(&mut t, 0x1000, &mut d, 0x2000, &mut |_| None), Err(Error::Unresolved(_))));
}

/// The loader parses bytes a hostile volume may supply: a truncated or corrupted object is refused or loads, and never panics.
#[test]
fn garbage_never_panics() {
    assert_eq!(Module::parse(b"not an elf", None).unwrap_err(), Error::NotElf64Le);
    for (_, isa) in ISAS {
        let obj = object(isa);
        let other = if isa == Isa::Riscv64 { Isa::Aarch64 } else { Isa::Riscv64 };
        assert!(matches!(Module::parse(&obj, Some(other)), Err(Error::WrongMachine(_))));
        let mut exec = obj.clone();
        exec[16] = 2;
        assert_eq!(Module::parse(&exec, None).unwrap_err(), Error::NotRelocatable);
        for n in 0..obj.len() {
            let _ = Module::parse(&obj[..n], None).and_then(|m| m.layout().map(|_| ()));
        }
        let shoff = u64le(&obj, 40) as usize;
        for at in (0..64).chain(shoff..obj.len()) {
            let mut b = obj.clone();
            b[at] ^= 0xff;
            let Ok(m) = Module::parse(&b, None) else { continue };
            let Ok(l) = m.layout() else { continue };
            if l.text_size < 1 << 20 && l.data_size < 1 << 20 {
                let (mut t, mut d) = (vec![0; l.text_size as usize], vec![0; l.data_size as usize]);
                let _ = m.load(&mut t, 0x1000_0000, &mut d, 0x1100_0000, &mut near);
            }
        }
    }
}
