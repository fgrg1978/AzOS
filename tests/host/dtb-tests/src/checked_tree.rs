// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `azos_dtb::check`: every tree checked in passes, and a cut, damaged or hostile tree is refused for its reason.
//! Canary `dtb-check-skip-canary`: the structure block is not read, so the token cases pass.

use azos_dtb::{check, dtb_parse, Damage};

const DIR: &str = env!("CARGO_MANIFEST_DIR");

const BEGIN: u32 = 1;
const END_NODE: u32 = 2;
const PROP: u32 = 3;
const NOP: u32 = 4;
const END: u32 = 9;

fn word(v: &mut Vec<u8>, w: u32) {
    v.extend_from_slice(&w.to_be_bytes());
}

fn pad(v: &mut Vec<u8>) {
    while v.len() % 4 != 0 {
        v.push(0);
    }
}

fn begin(v: &mut Vec<u8>, name: &[u8]) {
    word(v, BEGIN);
    v.extend_from_slice(name);
    v.push(0);
    pad(v);
}

fn prop(v: &mut Vec<u8>, nameoff: u32, data: &[u8]) {
    word(v, PROP);
    word(v, data.len() as u32);
    word(v, nameoff);
    v.extend_from_slice(data);
    pad(v);
}

/// Header, one reservation and its zero entry, the structure block, the strings: the layout dtc writes.
fn tree(structs: &[u8], strings: &[u8]) -> Vec<u8> {
    let rsv = 40;
    let off_struct = rsv + 32;
    let off_strings = off_struct + structs.len();
    let total = off_strings + strings.len();
    let mut v = Vec::new();
    for w in [0xd00d_feed, total, off_struct, off_strings, rsv, 17, 16, 0, strings.len(), structs.len()] {
        word(&mut v, w as u32);
    }
    v.extend_from_slice(&0x8000_0000u64.to_be_bytes());
    v.extend_from_slice(&0x1000u64.to_be_bytes());
    v.extend_from_slice(&[0; 16]);
    v.extend_from_slice(structs);
    v.extend_from_slice(strings);
    v
}

const STRINGS: &[u8] = b"compatible\0model\0";

/// A root with one property and one child.
fn good_structs() -> Vec<u8> {
    let mut s = Vec::new();
    begin(&mut s, b"");
    prop(&mut s, 0, b"azos,test\0");
    begin(&mut s, b"cpus");
    prop(&mut s, 11, b"x\0");
    word(&mut s, END_NODE);
    word(&mut s, END_NODE);
    word(&mut s, NOP);
    word(&mut s, END);
    s
}

fn set(v: &mut [u8], field: usize, value: u32) {
    v[4 * field..4 * field + 4].copy_from_slice(&value.to_be_bytes());
}

fn checked_in() -> Vec<Vec<u8>> {
    let mut all: Vec<Vec<u8>> = ["dtb_parse", "dtb_walks"]
        .iter()
        .flat_map(|t| azos_fuzz_replay::inputs(DIR, "dtb", t))
        .map(|(_, b)| b)
        .collect();
    all.push(include_bytes!("../fixtures/qemu-raspi3b.dtb").to_vec());
    all.push(include_bytes!("../fixtures/qemu-riscv64-virt-dma-2g.dtb").to_vec());
    all
}

#[test]
fn corpus_trees_open() {
    let all = checked_in();
    assert!(all.len() >= 10, "{} trees", all.len());
    for (i, b) in all.iter().enumerate() {
        let dtb = check(b).unwrap_or_else(|d| panic!("tree {i}: {d:?}"));
        assert_eq!(dtb.blob().len(), u32::from_be_bytes([b[4], b[5], b[6], b[7]]) as usize);
        assert_eq!(dtb.fdt().name(azos_dtb::fdt::NodeId(0)), Some(""));
        assert!(dtb_parse(dtb).is_some(), "tree {i}: checked and not read");
    }
}

#[test]
fn the_built_tree_passes() {
    let t = tree(&good_structs(), STRINGS);
    let fdt = check(&t).expect("a tree as dtc writes it").fdt();
    assert!(fdt.find_compatible("azos,test").is_some());
    let mut longer = t.clone();
    longer.extend_from_slice(&[0xff; 64]);
    assert_eq!(check(&longer).map(|d| d.blob().len()), Ok(t.len()), "bytes past totalsize are not the tree's");
}

#[test]
fn a_cut_tree_is_refused() {
    for b in checked_in().iter().take(4) {
        for cut in (0..b.len()).step_by(7) {
            assert!(check(&b[..cut]).is_err(), "a tree cut at {cut} without its header told");
            if cut < 40 {
                continue;
            }
            let mut told = b[..cut].to_vec();
            set(&mut told, 1, cut as u32);
            assert!(check(&told).is_err(), "a tree cut at {cut} with its header told");
        }
    }
}

#[test]
fn hostile_headers_are_refused() {
    let good = tree(&good_structs(), STRINGS);
    let with = |field: usize, value: u32| {
        let mut v = good.clone();
        set(&mut v, field, value);
        check(&v).map(|_| ())
    };
    assert_eq!(check(&good[..39]).map(|_| ()), Err(Damage::Short));
    assert_eq!(with(0, 0xedfe_0dd0), Err(Damage::Magic));
    assert_eq!(with(1, 39), Err(Damage::Size));
    assert_eq!(with(1, 8 << 20), Err(Damage::Size));
    assert_eq!(with(1, good.len() as u32 + 4), Err(Damage::Short));
    assert_eq!(with(5, 15), Err(Damage::Version));
    assert_eq!(with(6, 18), Err(Damage::Version));
    assert_eq!(with(2, 74), Err(Damage::Layout), "a structure block off its 4-byte alignment");
    assert_eq!(with(4, 44), Err(Damage::Layout), "a reservation list off its 8-byte alignment");
    assert_eq!(with(4, 0), Err(Damage::Layout), "a reservation list over the header");
    assert_eq!(with(9, good.len() as u32), Err(Damage::Layout), "a structure block past the blob");
    assert_eq!(with(8, good.len() as u32), Err(Damage::Layout), "a strings block past the blob");
    assert_eq!(with(3, 72), Err(Damage::Layout), "the strings over the structure block");
    assert_eq!(with(2, 48), Err(Damage::Layout), "the structure block over the reservations");
    assert_eq!(with(4, (good.len() as u32 - 8) & !7), Err(Damage::Reservations), "a reservation list that runs out");
}

#[test]
fn u32_max_header_fields_refused() {
    let good = tree(&good_structs(), STRINGS);
    let with = |field: usize, value: u32| {
        let mut v = good.clone();
        set(&mut v, field, value);
        check(&v).map(|_| ())
    };
    assert_eq!(with(1, u32::MAX), Err(Damage::Size));
    for field in [2, 3, 4, 8, 9] {
        assert_eq!(with(field, u32::MAX), Err(Damage::Layout), "header field {field}");
    }
    assert_eq!(with(2, u32::MAX - 3), Err(Damage::Layout), "an aligned structure offset");
    assert_eq!(with(4, u32::MAX - 7), Err(Damage::Reservations), "an aligned reservation offset");
}

/// Version 16 states no size of the structure block: it runs to the block after it, not over it.
/// Version 16 padding at header offset 36 has no meaning.
#[test]
fn version_sixteen_bounds_structure() {
    let mut compact = Vec::new();
    for w in [0xd00d_feed, 72, 36, 72, 56, 16, 16, 0, 0, BEGIN, 0, END_NODE, END] {
        word(&mut compact, w);
    }
    compact.resize(72, 0);
    assert!(check(&compact).is_ok(), "the v16 structure can start at byte 36");
    let mut v = tree(&good_structs(), STRINGS);
    set(&mut v, 5, 16);
    set(&mut v, 9, u32::MAX);
    let dtb = check(&v).expect("the structure block ends where the strings start");
    assert!(dtb.fdt().find_compatible("azos,test").is_some());
    let end = v.len() as u32;
    set(&mut v, 3, end);
    set(&mut v, 8, 0);
    assert_eq!(check(&v).map(|_| ()), Err(Damage::Name), "with the strings moved out, the names are not strings");
}

#[test]
fn hostile_tokens_are_refused() {
    let cases: [(&str, fn(&mut Vec<u8>), Damage); 13] = [
        ("named root", |s| { begin(s, b"x"); word(s, END_NODE); word(s, END); }, Damage::Nesting),
        ("property after child", |s| { begin(s, b""); begin(s, b"x"); word(s, END_NODE); prop(s, 0, b"x"); word(s, END_NODE); word(s, END); }, Damage::Token),
        ("no FDT_END", |s| { begin(s, b""); word(s, END_NODE); }, Damage::Token),
        ("FDT_END inside a node", |s| { begin(s, b""); word(s, END); }, Damage::Nesting),
        ("an end with no node open", |s| { begin(s, b""); word(s, END_NODE); word(s, END_NODE); word(s, END); }, Damage::Nesting),
        ("two roots", |s| { begin(s, b""); word(s, END_NODE); begin(s, b"x"); word(s, END_NODE); word(s, END); }, Damage::Nesting),
        ("no root", |s| word(s, END), Damage::Nesting),
        ("a property outside a node", |s| { prop(s, 0, b""); begin(s, b""); word(s, END_NODE); word(s, END); }, Damage::Token),
        ("a property past the block", |s| { begin(s, b""); word(s, PROP); word(s, 0x7fff_fff0); word(s, 0); word(s, END_NODE); word(s, END); }, Damage::Token),
        ("a name past the strings", |s| { begin(s, b""); prop(s, STRINGS.len() as u32, b""); word(s, END_NODE); word(s, END); }, Damage::Name),
        ("a node name with no NUL", |s| { word(s, BEGIN); s.extend_from_slice(b"abcd"); }, Damage::Token),
        ("a token no version has", |s| { begin(s, b""); word(s, 7); word(s, END_NODE); word(s, END); }, Damage::Token),
        ("a token cut by the block's end", |s| { begin(s, b""); word(s, END_NODE); s.extend_from_slice(&[0, 0]); }, Damage::Token),
    ];
    for (what, build, want) in cases {
        let mut s = Vec::new();
        build(&mut s);
        let t = tree(&s, STRINGS);
        assert_eq!(check(&t).map(|_| ()), Err(want), "{what}");
    }
    let mut unterminated = Vec::new();
    begin(&mut unterminated, b"");
    prop(&mut unterminated, 0, b"");
    word(&mut unterminated, END_NODE);
    word(&mut unterminated, END);
    assert_eq!(check(&tree(&unterminated, b"compat")).map(|_| ()), Err(Damage::Name), "a name with no NUL in the strings");
}

#[test]
fn nesting_respects_lookup_depth() {
    let nested = |depth: usize| {
        let mut s = Vec::new();
        for i in 0..depth {
            begin(&mut s, if i == 0 { b"" } else { b"n" });
        }
        for _ in 0..depth {
            word(&mut s, END_NODE);
        }
        word(&mut s, END);
        tree(&s, STRINGS)
    };
    assert!(check(&nested(azos_dtb::fdt::MAX_DEPTH)).is_ok());
    assert_eq!(check(&nested(azos_dtb::fdt::MAX_DEPTH + 1)).map(|_| ()), Err(Damage::Depth));
}

/// Mutations of the checked-in trees: what passes opens and walks inside its blob, and some are refused.
#[test]
fn accepted_mutations_walk_safely() {
    let (mut refused, mut taken) = (0usize, 0usize);
    azos_fuzz_replay::bounded(DIR, "dtb", "dtb_walks", 3000, |b| {
        let Ok(dtb) = check(b) else {
            refused += 1;
            return;
        };
        taken += 1;
        let blob = dtb.blob();
        let fdt = dtb.fdt();
        let mut nodes = 0usize;
        fdt.walk(|n| {
            let _ = (fdt.name(n), fdt.props(n).count(), fdt.reg(n));
            nodes += 1;
        });
        assert!(nodes * 8 <= blob.len());
        let _ = dtb_parse(dtb);
    });
    assert!(refused > 0 && taken > 0, "{refused} refused, {taken} taken: the mutations did not reach both sides");
}

#[test]
fn structure_ends_at_terminator() {
    let mut s = good_structs();
    word(&mut s, BEGIN);
    let mut b = tree(&s, STRINGS);
    assert_eq!(check(&b).err(), Some(Damage::Token));
    set(&mut b, 9, 0);
    assert_eq!(check(&b).err(), Some(Damage::Layout));
}

#[test]
fn empty_strings_cannot_hide_overlap() {
    let mut b = vec![0u8; 96];
    for (i, w) in [0xd00d_feed, 96, 48, 44, 40, 17, 16, 0, 0, 16].into_iter().enumerate() {
        set(&mut b, i, w);
    }
    for (i, w) in [BEGIN, 0, END_NODE, END].into_iter().enumerate() {
        set(&mut b, 12 + i, w);
    }
    assert_eq!(check(&b).err(), Some(Damage::Layout));
}

#[test]
fn damaged_seed_is_untouched() {
    let mut s = Vec::new();
    begin(&mut s, b"");
    begin(&mut s, b"chosen");
    prop(&mut s, 0, &[1, 2, 3]);
    word(&mut s, END_NODE);
    word(&mut s, END); // root still open
    let mut b = tree(&s, b"rng-seed\0");
    let before = b.clone();
    assert_eq!(azos_dtb::DtbMut::check(&mut b).err(), Some(Damage::Nesting));
    assert_eq!(b, before);
}

#[test]
fn relocated_tree_borrows_destination() {
    let src = tree(&good_structs(), STRINGS);
    let dst = src.clone();
    let layout = check(&src).unwrap().layout();
    drop(src);
    // SAFETY: dst is the complete, immutable copy of the validated tree.
    let moved = unsafe { layout.relocated(dst.as_ptr()) };
    assert_eq!(moved.blob().as_ptr(), dst.as_ptr());
    assert_eq!(moved.blob().len(), dst.len());
    assert!(moved.fdt().find_compatible("azos,test").is_some());
}
