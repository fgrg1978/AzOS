// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `arch/uefi` on seeded memory maps, and the tree it writes read back by the kernel's own parser.
#![cfg(test)]

use azos_uefi::map::{self, Error};
use azos_uefi::fdt;

mod acpi;
mod arm;
mod disk;
mod handoff;
mod iort;
mod pci;
mod riscv;

const STRIDE: usize = 48;
const MIB: u64 = 1 << 20;
const GIB: u64 = 1 << 30;
const RUNTIME: u64 = 1 << 63;

/// `(type, base, bytes, attributes)`.
fn memory(descs: &[(u32, u64, u64, u64)]) -> Vec<u8> {
    descs.iter().flat_map(|&(ty, base, bytes, attr)| {
        let mut d = [0u8; STRIDE];
        d[..4].copy_from_slice(&ty.to_le_bytes());
        d[8..16].copy_from_slice(&base.to_le_bytes());
        d[24..32].copy_from_slice(&(bytes / 4096).to_le_bytes());
        d[32..40].copy_from_slice(&attr.to_le_bytes());
        d
    }).collect()
}

fn kept(descs: &[(u32, u64, u64, u64)]) -> Vec<(u64, u64)> {
    let mut out = [(0, 0); 8];
    let n = map::kept_ranges(&memory(descs), STRIDE, &mut out).unwrap();
    out[..n].to_vec()
}

fn place(descs: &[(u32, u64, u64, u64)], offset: u64, bytes: u64) -> Result<Option<u64>, Error> {
    map::place(&memory(descs), STRIDE, GIB, 2 * MIB, offset, bytes, None)
}

/// Canary `runtime-is-free-canary`: types 5 and 6 go to the allocator.
#[test]
fn firmware_memory_kept() {
    let m = [
        (7, GIB, MIB, 0), (3, GIB + MIB, MIB, 0), (4, GIB + 2 * MIB, MIB, 0), (1, GIB + 3 * MIB, MIB, 0), (2, GIB + 4 * MIB, MIB, 0),
        (6, GIB + 6 * MIB, MIB, RUNTIME), (5, GIB + 5 * MIB, MIB, RUNTIME), (0, GIB + 7 * MIB, MIB, 0),
        (9, GIB + 9 * MIB, MIB, 0), (10, GIB + 11 * MIB, MIB, 0), (11, 64 * MIB, MIB, 0),
    ];
    assert_eq!(kept(&m), [(GIB + 5 * MIB, 3 * MIB), (GIB + 9 * MIB, MIB), (GIB + 11 * MIB, MIB)]);
    assert_eq!(kept(&[(7, GIB, MIB, RUNTIME)]), [(GIB, MIB)], "the attribute wins over the type");
    assert_eq!(kept(&[(99, GIB, MIB, 0)]), [(GIB, MIB)], "an unknown type is kept");
}

#[test]
fn kept_range_never_dropped() {
    let m = memory(&[(6, 0, 4096, 0), (6, 8192, 4096, 0), (6, 16384, 4096, 0)]);
    assert_eq!(map::kept_ranges(&m, STRIDE, &mut [(0, 0); 2]), Err(Error::OutputFull { count: 3 }));
}

#[test]
fn image_takes_lowest_place() {
    let half = MIB / 2;
    assert_eq!(place(&[(7, GIB, 512 * MIB, 0)], half, 64 * MIB), Ok(Some(GIB + half)));
    // A low range too small, then one that starts off the grid.
    let m = [(7, GIB, 16 * MIB, 0), (4, GIB + 16 * MIB, MIB, 0), (7, GIB + 17 * MIB, 512 * MIB, 0)];
    assert_eq!(place(&m, half, 64 * MIB), Ok(Some(GIB + 18 * MIB + half)));
    assert_eq!(place(&m, half, 8 * MIB), Ok(Some(GIB + half)));
}

#[test]
fn image_stays_in_first_window() {
    // The kernel's first tables map one window around the image.
    let across = [(4, GIB, 960 * MIB, 0), (7, GIB + 960 * MIB, GIB, 0)];
    assert_eq!(place(&across, 0, 128 * MIB), Ok(None));
    assert_eq!(place(&across, 0, 64 * MIB), Ok(Some(GIB + 960 * MIB)));
    assert_eq!(place(&[(4, GIB, MIB, 0), (7, 4 * GIB, GIB, 0)], 0, MIB), Ok(None), "another window");
    assert_eq!(place(&[(11, 0, MIB, 0)], 0, MIB), Err(Error::NoRam));
    assert_eq!(place(&[(7, u64::MAX - 8 * MIB + 1, 4 * MIB, 0)], 0, 8 * MIB), Ok(None), "no wrap");
}

/// The random word reaches every place in every free range, each by an equal share of the words, and nothing else.
///
/// Canary `place-lowest-canary`: the word is not used.
// covers: CONFIG_KASLR_PHYSICAL test
#[test]
fn every_place_drawn() {
    let (half, bytes) = (MIB / 2, 8 * MIB);
    // Places from 1 GiB on; none in the firmware's range nor in one too small; then as far as the window goes, not the range.
    let m = [
        (7, GIB, 16 * MIB + half, 0), (6, GIB + 17 * MIB, MIB, RUNTIME), (7, GIB + 20 * MIB, 8 * MIB, 0),
        (7, 2 * GIB - 12 * MIB, 64 * MIB, 0),
    ];
    let low = (0..5).map(|i| GIB + 2 * i * MIB + half);
    let all: Vec<u64> = low.chain([2 * GIB - 12 * MIB + half, 2 * GIB - 10 * MIB + half]).collect();
    let n = all.len() as u128;
    let draw = |word: u64| map::place(&memory(&m), STRIDE, GIB, 2 * MIB, half, bytes, Some(word)).unwrap().unwrap();
    for (i, &at) in all.iter().enumerate() {
        let share = |k: u128| (k << 64).div_ceil(n) as u64;
        assert_eq!(draw(share(i as u128)), at, "the first word of place {i}");
        let end = if i + 1 == all.len() { u64::MAX } else { share(i as u128 + 1) - 1 };
        assert_eq!(draw(end), at, "the last word of place {i}");
    }
    assert_eq!(map::place(&memory(&[(7, GIB, MIB, 0)]), STRIDE, GIB, 2 * MIB, 0, 2 * MIB, Some(7)), Ok(None));
}

/// riscv64's kernel runs at one address: all of it must be memory the firmware gives up.
#[test]
fn freed_range_covered_whole() {
    let m = memory(&[(7, GIB, MIB, 0), (4, GIB + MIB, MIB, 0), (3, GIB + 3 * MIB, MIB, 0), (6, GIB + 4 * MIB, MIB, RUNTIME)]);
    let freed = |a, b| map::freed(&m, STRIDE, a, b);
    assert_eq!(freed(GIB, GIB + 2 * MIB), Ok(true), "free and boot-services memory, side by side");
    assert_eq!(freed(GIB + 4096, GIB + MIB + 100), Ok(true));
    assert_eq!(freed(GIB, GIB + 2 * MIB + 1), Ok(false), "into a gap of the map");
    assert_eq!(freed(GIB + 2 * MIB, GIB + 4 * MIB), Ok(false), "from a gap");
    assert_eq!(freed(GIB + 3 * MIB, GIB + 4 * MIB + 1), Ok(false), "into runtime services");
    assert_eq!(freed(GIB, GIB), Ok(false));
    assert_eq!(map::freed(&m[..40], STRIDE, GIB, GIB + 1), Err(Error::BadStride));
}

/// **Mutant** `efi-image-any-isa`: red.
// covers: CONFIG_A64_EFI_ENTRY test
// covers: CONFIG_RV_EFI_ENTRY test
#[test]
fn image_header_checked() {
    use azos_uefi::app::image_header;
    let image = |offset: u64, span: u64| {
        let mut b = vec![0u8; 4096];
        b[0x08..0x10].copy_from_slice(&offset.to_le_bytes());
        b[0x10..0x18].copy_from_slice(&span.to_le_bytes());
        b[0x38..0x3c].copy_from_slice(b"RSC\x05");
        b
    };
    let read = |b: &[u8]| image_header(b, b"RSC\x05", GIB);
    assert_eq!(read(&image(2 * MIB, 64 * MIB)), Ok((2 * MIB, 64 * MIB)));
    assert_eq!(read(&image(2 * MIB, 4095)), Err("Image header"), "smaller than its own file");
    assert!(read(&image(2 * MIB + 1, 64 * MIB)).is_err() && read(&image(GIB, 64 * MIB)).is_err() && read(&image(0, GIB + 1)).is_err());
    assert!(image_header(&image(0, 4096), b"ARM\x64", GIB).is_err() && read(&[0; 63]).is_err());
    let mut arm = image(0, 4096);
    arm[0x38..0x3c].copy_from_slice(b"ARM\x64");
    assert_eq!(image_header(&arm, b"ARM\x64", GIB), Ok((0, 4096)));
    assert!(read(&arm).is_err(), "each application starts its own ISA's kernel alone");
}

#[test]
fn build_addresses_parsed() {
    assert_eq!((map::hex("0x80000000"), map::hex("0x0"), map::hex("0xFFFFffffFFFFffff")), (0x8000_0000, 0, u64::MAX));
}

const TREE: &[u8] = include_bytes!("../../dtb-tests/fixtures/qemu-raspi3b.dtb");

fn reserved(tree: &[u8]) -> azos_dtb::BootMemMap {
    let mut m = azos_dtb::BootMemMap::EMPTY;
    azos_dtb::dtb_mem_map(azos_dtb::check(&tree).expect("a whole tree"), 4096, &mut m).unwrap();
    m
}

#[test]
fn kernel_reads_ranges_back() {
    let mut out = vec![0xAA; TREE.len() + fdt::room(2)];
    let first = fdt::with_reservations(TREE, &[(0x100_0000, 0x1000)], &mut out).unwrap();
    let once = out[..first].to_vec();
    let mut out = vec![0xAA; once.len() + fdt::room(1)];
    let n = fdt::with_reservations(&once, &[(0x200_0000, 0x3000)], &mut out).unwrap();
    assert_eq!(fdt::total_size(&out[..fdt::HEADER]), Some(n));

    let (before, after) = (reserved(TREE), reserved(&out[..n]));
    assert_eq!(before.ram(), after.ram());
    let new: Vec<_> = after.reserved().iter().filter(|r| !before.reserved().contains(r)).copied().collect();
    assert_eq!(new, [(0x100_0000, 0x100_1000), (0x200_0000, 0x200_3000)], "the first call's entry is kept by the second");
    assert!(before.reserved().iter().all(|r| after.reserved().contains(r)));
    let info = |t: &[u8]| azos_dtb::dtb_parse(azos_dtb::check(&t).expect("a whole tree")).map(|i| (i.mem_base, i.mem_size, i.num_cpus));
    assert_eq!(info(TREE), info(&out[..n]));
}

#[test]
fn a_damaged_tree_is_refused() {
    let mut out = vec![0; TREE.len() + 4096];
    // The fixture is padded: the copy holds only what its blocks need.
    let n = fdt::with_reservations(TREE, &[], &mut out).unwrap();
    assert_eq!(fdt::with_reservations(TREE, &[], &mut out[..n - 1]), None, "no room");
    assert_eq!(fdt::with_reservations(&TREE[..TREE.len() - 1], &[], &mut out), None, "cut short");
    // Every offset and size word, and the version.
    for word in [0, 1, 2, 3, 4, 5, 8, 9] {
        let mut t = TREE.to_vec();
        t[word * 4..word * 4 + 4].copy_from_slice(&if word == 5 { 16u32 } else { u32::MAX }.to_be_bytes());
        assert_eq!(fdt::with_reservations(&t, &[], &mut out), None, "header word {word}");
    }
}

/// A seed whose `kaslr-seed` is `kaslr`.
fn seed_of(kaslr: u64) -> fdt::Seed {
    let mut seed = [0x77; fdt::KASLR_SEED + fdt::RNG_SEED];
    seed[..fdt::KASLR_SEED].copy_from_slice(&kaslr.to_be_bytes());
    seed
}

/// `tree` with a `kaslr-seed`, as the application writes it: room first, and the seed after the reservations.
fn seeded(tree: &[u8], seed: u64) -> Vec<u8> {
    let mut roomy = vec![0xAA; tree.len() + fdt::HANDOFF_ROOM];
    let n = fdt::with_handoff(tree, &[0x5a; 32], None, true, None, &mut roomy).unwrap();
    let mut out = vec![0xAA; n + fdt::room(1)];
    let n = fdt::with_reservations(&roomy[..n], &[(0x100_0000, 0x1000)], &mut out).unwrap();
    fdt::fill_seeds(&mut out, &seed_of(seed)).unwrap();
    assert_eq!(fdt::total_size(&out[..fdt::HEADER]), Some(n));
    out.truncate(n);
    out
}

/// What the kernel's own boot code takes, and erases.
fn taken(tree: &mut [u8]) -> Option<u64> {
    azos_dtb::DtbMut::check(tree).ok()?.take_kaslr_seed()
}

/// A tree of `nodes` (structure words between the root's name and its end) with no reservation and the names `names`.
fn small_tree(nodes: &[u32], names: &[u8]) -> Vec<u8> {
    let structs: Vec<u8> = [1, 0].iter().chain(nodes).chain(&[2, 9]).flat_map(|w: &u32| w.to_be_bytes()).collect();
    let (at, strings) = (56, 56 + structs.len());
    let head = [0xd00d_feed, strings + names.len(), at, strings, 40, 17, 16, 0, names.len(), structs.len()];
    let mut t: Vec<u8> = head.iter().flat_map(|&w| (w as u32).to_be_bytes()).collect();
    t.extend([0; 16]);
    t.extend(structs);
    t.extend(names);
    t
}

const CHOSEN: [u32; 3] = [1, u32::from_be_bytes(*b"chos"), u32::from_be_bytes(*b"en\0\0")];

#[test]
fn kernel_takes_boot_seed() {
    const NEW: u64 = 0x0123_4567_89AB_CDEF;
    let [a, b, c] = CHOSEN;
    let old = [a, b, c, 3, 8, 0, 0xAAAA_AAAA, 0xBBBB_BBBB, 2];
    let trees = [
        (TREE.to_vec(), None),
        // No `chosen`, an empty one, one whose seed is replaced, and one that is not the root's.
        (small_tree(&[], b""), None),
        (small_tree(&[a, b, c, 2], b"\0"), None),
        (small_tree(&old, b"kaslr-seed\0"), Some(0xAAAA_AAAA_BBBB_BBBB)),
        (small_tree(&[1, u32::from_be_bytes(*b"soc\0"), a, b, c, 2, 2], b""), None),
    ];
    for (i, (tree, given)) in trees.iter().enumerate() {
        assert_eq!(fdt::kaslr_seed(tree), *given, "tree {i}");
        let mut out = seeded(tree, NEW);
        assert_eq!(fdt::kaslr_seed(&out), Some(NEW), "tree {i}");
        assert_eq!(taken(&mut out), Some(NEW), "tree {i}");
        assert_eq!(taken(&mut out), None, "tree {i}: erased");
    }
    let out = seeded(TREE, NEW);
    let info = |t: &[u8]| azos_dtb::dtb_parse(azos_dtb::check(&t).expect("a whole tree")).map(|i| (i.mem_base, i.mem_size, i.num_cpus));
    assert_eq!(info(TREE), info(&out));
    assert_eq!(reserved(TREE).ram(), reserved(&out).ram());
}

#[test]
fn damaged_tree_takes_no_seed() {
    let whole = seeded(&small_tree(&[], b""), 1);
    let handed = |tree: &[u8], out: &mut [u8]| fdt::with_handoff(tree, &[0x5a; 32], None, true, None, out);
    let n = handed(TREE, &mut vec![0; TREE.len() + 4096]).unwrap();
    assert_eq!(handed(TREE, &mut vec![0; n - 1]), None, "no room for the property");
    for word in [1, 2, 3, 8, 9] {
        let mut t = whole.clone();
        t[word * 4..word * 4 + 4].copy_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(fdt::fill_seeds(&mut t, &seed_of(2)), None, "header word {word}");
    }
    for (nodes, what) in [(&[7][..], "an unknown token"), (&[3, u32::MAX, 0][..], "a property past the end")] {
        let mut t = small_tree(nodes, b"");
        assert_eq!(handed(&t, &mut vec![0; t.len() + fdt::HANDOFF_ROOM]), None, "{what}");
        assert_eq!(fdt::fill_seeds(&mut t, &seed_of(2)), None, "{what}");
    }
}

#[test]
fn firmware_entry_is_shared() {
    let entry = include_str!("../../../../arch/uefi/boot/halt.rs");
    assert!(entry.contains("Err(Stay::Lost) => halt(),"));
    assert!(entry.contains("SystemTable::get(system).map(|s| (s, boot(image, s)))"));
    for src in [
        include_str!("../../../../arch/uefi/boot/aarch64.rs"),
        include_str!("../../../../arch/uefi/boot/riscv64.rs"),
    ] {
        assert!(src.contains("include!(\"halt.rs\");"));
        assert!(!src.contains("fn efi_main("));
    }
}

/// The firmware's page tables may be under the kernel's address.
#[test]
fn riscv64_translation_off_before_copy() {
    let src = include_str!("../../../../arch/uefi/boot/riscv64.rs");
    let at = |op: &str| src.find(op).unwrap_or_else(|| panic!("no `{op}`"));
    let steps = [at("csrw sie, zero"), at("csrw satp, zero"), at("sfence.vma\""), at("sd   t0, 0(t1)"), at("fence.i\""), at("jr   a4")];
    assert!(steps.is_sorted(), "{steps:?}");
    assert!(!src.to_lowercase().contains("loadoptions"), "load options are untrusted: not read");
}

/// QEMU has no caches to go stale: what a boot row cannot see is read here.
#[test]
fn aarch64_clean_before_mmu_off() {
    let src = include_str!("../../../../arch/uefi/boot/aarch64.rs");
    let asm: Vec<&str> = src.lines().map(str::trim).filter_map(|l| l.strip_prefix('"')?.split('"').next()).map(str::trim).collect();
    let at = |op: &str| asm.iter().position(|l| l.split_whitespace().eq(op.split_whitespace())).unwrap_or_else(|| panic!("no `{op}`"));
    let clean = [at("1: dc civac, x2"), at("2: dc civac, x4"), at("dsb sy")];
    assert!(at("msr daifset, #0xf") < clean[0] && clean.is_sorted());
    for off in ["msr sctlr_el1, x7", "msr sctlr_el2, x7"] {
        assert!(clean[2] < at(off), "{off} before the clean");
    }
    assert!(at("4: ic iallu") < at("br x16"));
    assert!(!src.to_lowercase().contains("loadoptions"), "load options are untrusted: not read");
}
