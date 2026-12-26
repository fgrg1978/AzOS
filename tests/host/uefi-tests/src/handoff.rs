// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `azos_uefi::fdt`'s additions to `/chosen`, on real firmware trees, read back by the kernel's own parser.

use crate::TREE;
use azos_dtb::{dtb_pci_host, dtb_root_child_prop, dtb_simple_framebuffer, dtb_stdout_node};
use azos_fdt_write::Fdt;
use azos_uefi::fdt::{fill_seeds, with_handoff, HANDOFF_ROOM};
use azos_uefi::screen::{gop, GopInfo};

/// QEMU's riscv64 `virt`: its `/chosen` has a 32-byte `rng-seed` and no `kaslr-seed`.
const SEEDED: &[u8] = include_bytes!("../../dtb-tests/fixtures/qemu-riscv64-virt-aia.dtb");
const DIGEST: [u8; 32] = [0x5a; 32];

fn seed() -> [u8; 40] {
    core::array::from_fn(|i| i as u8 + 1)
}

pub(super) fn chosen<'a>(t: &'a [u8], name: &[u8]) -> Option<&'a [u8]> {
    // SAFETY: the tree is whole.
    unsafe { dtb_root_child_prop(t.as_ptr(), b"chosen", name) }
}

fn handed(dt: &[u8], seeds: bool, screen: Option<&GopInfo>) -> Vec<u8> {
    let mut out = vec![0xAA; dt.len() + HANDOFF_ROOM];
    let n = with_handoff(dt, &DIGEST, None, seeds, screen, &mut out).expect("a sound tree");
    out.truncate(n);
    out
}

/// Canary `efi-seeds-shared`: the slide, which an address leak gives away, must say nothing of the pool's seed.
#[test]
fn handoff_reaches_kernel() {
    let mut t = handed(TREE, true, None);
    assert_eq!(chosen(&t, b"azos,image-sha256"), Some(&DIGEST[..]));
    assert_eq!(chosen(&t, b"kaslr-seed"), Some(&[0; 8][..]), "room only, until the last copy");
    fill_seeds(&mut t, &seed()).unwrap();
    assert_eq!(chosen(&t, b"kaslr-seed"), Some(&seed()[..8]));
    assert_eq!(chosen(&t, b"rng-seed"), Some(&seed()[8..]));
    // What the firmware said is still there.
    assert_eq!(chosen(&t, b"stdout-path"), chosen(TREE, b"stdout-path"));
    // SAFETY: both trees are whole.
    unsafe { assert_eq!(dtb_stdout_node(t.as_ptr()).is_some(), dtb_stdout_node(TREE.as_ptr()).is_some()) };
}

#[test]
fn no_generator_no_seed() {
    let mut t = handed(TREE, false, None);
    fill_seeds(&mut t, &[0; 40]).unwrap();
    assert_eq!((chosen(&t, b"kaslr-seed"), chosen(&t, b"rng-seed")), (None, None));
}

/// Canary `efi-seed-overwritten`.
#[test]
fn firmware_seeds_stay() {
    let own = chosen(SEEDED, b"rng-seed").expect("QEMU's seed");
    let mut t = handed(SEEDED, true, None);
    fill_seeds(&mut t, &seed()).unwrap();
    assert_eq!(chosen(&t, b"rng-seed"), Some(own));
    assert_eq!(chosen(&t, b"kaslr-seed"), Some(&seed()[..8]), "and the one it lacks is added");
    // SAFETY: both trees are whole.
    unsafe { assert_eq!(dtb_pci_host(t.as_ptr()), dtb_pci_host(SEEDED.as_ptr())) };
}

#[test]
fn screen_becomes_framebuffer() {
    for (format, name) in [(0, &b"x8b8g8r8"[..]), (1, b"x8r8g8b8")] {
        let s = gop(0x1_8000_0000, 1 << 24, 800, 600, 1024, format, [0; 3]).unwrap();
        let t = handed(TREE, false, Some(&s));
        // SAFETY: the tree is whole.
        let f = unsafe { dtb_simple_framebuffer(t.as_ptr()) }.expect("drawn");
        assert_eq!((f.base, f.size, f.width, f.height, f.stride), (0x1_8000_0000, 4096 * 600, 800, 600, 4096));
        assert!(f.format.starts_with(name) && f.format[name.len()] == 0);
    }
    // Ten bits a colour: no format of the binding says it.
    let deep = gop(0x1_8000_0000, 1 << 24, 800, 600, 1024, 2, [0xff << 20, 0xff << 10, 0xff]).unwrap();
    // SAFETY: as above.
    assert_eq!(unsafe { dtb_simple_framebuffer(handed(TREE, false, Some(&deep)).as_ptr()) }, None);
}

#[test]
fn tree_without_chosen_gets_one() {
    let mut out = vec![0; 512];
    let mut f = Fdt::new(&mut out);
    f.begin(b"");
    f.u32("#address-cells", 1);
    f.begin(b"soc");
    f.begin(b"chosen");
    f.str("kaslr-seed", b"notmine");
    f.end();
    f.end();
    f.end();
    let n = f.finish().unwrap();
    let mut t = handed(&out[..n], true, None);
    fill_seeds(&mut t, &seed()).unwrap();
    assert_eq!((chosen(&t, b"azos,image-sha256"), chosen(&t, b"kaslr-seed")), (Some(&DIGEST[..]), Some(&seed()[..8])));
}

#[test]
fn damaged_tree_gets_nothing() {
    let mut out = vec![0; TREE.len() + HANDOFF_ROOM];
    let mut with = |dt: &[u8], room: usize| with_handoff(dt, &DIGEST, None, true, None, &mut out[..room]).is_some();
    assert!(with(TREE, TREE.len() + HANDOFF_ROOM));
    assert!(!with(TREE, 4096), "no room");
    assert!(!with(&TREE[..TREE.len() - 4], TREE.len() + HANDOFF_ROOM), "cut");
    let word = |at: usize| u32::from_be_bytes(TREE[at..at + 4].try_into().unwrap()) as usize;
    // The structure block's last token, its end, and the root's end before it.
    let end = word(8) + word(36) - 4;
    for at in [end, end - 4] {
        let mut bad = TREE.to_vec();
        bad[at + 3] ^= 8;
        assert!(!with(&bad, TREE.len() + HANDOFF_ROOM), "token at {at}");
    }
}
