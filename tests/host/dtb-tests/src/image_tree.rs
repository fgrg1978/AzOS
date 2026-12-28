// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The tree of a signed image with the firmware's facts in it (`dt_image`): what is taken, and that nothing else is.

use crate::device_nodes::{be32, be64, cstr, B};
use azos_dtb::dt_image::{identity, MergeFault, Merged, MERGE_ROOM};
use azos_dtb::{dtb_leaves_out, dtb_bootargs, dtb_cpu_regs, dtb_devices, dtb_mem_map, dtb_node_prop, dtb_root_child_prop, BootMemMap};

const PAGE: u64 = 4096;
const GIB: u64 = 1 << 30;

/// One machine, told by the image or by the firmware.
#[derive(Clone)]
struct Tree {
    ram: Vec<(u64, u64)>,
    no_map: Vec<(u64, u64)>,
    cpus: Vec<u32>,
    mac: Option<[u8; 6]>,
    uart: u64,
    bootargs: &'static str,
    seed: Vec<u8>,
    extra: bool,
    /// `/chosen/azos,missing`.
    missing: &'static [u8],
}

fn image() -> Tree {
    Tree {
        ram: vec![(0x8000_0000, 8 * GIB)], no_map: vec![], cpus: vec![0, 1, 2, 3], mac: Some([0; 6]), uart: 0x1000_0000,
        bootargs: "quiet", seed: vec![], extra: false, missing: b"",
    }
}

fn firmware() -> Tree {
    Tree {
        ram: vec![(0x8000_0000, 2 * GIB)], no_map: vec![(0x8000_0000, 0x20_0000)], cpus: vec![0, 1, 2], mac: Some([0x52, 0, 0, 1, 2, 3]),
        uart: 0x6666_0000, bootargs: "init=/evil", seed: vec![7; 48], extra: true, missing: b"",
    }
}

impl Tree {
    fn blob(&self) -> Vec<u8> {
        let mut b = B::new();
        b.begin("").prop("#address-cells", &be32(2)).prop("#size-cells", &be32(2)).prop("compatible", &cstr("v,board"));
        b.begin("chosen").prop("bootargs", &cstr(self.bootargs));
        if !self.seed.is_empty() {
            b.prop("rng-seed", &self.seed);
        }
        if !self.missing.is_empty() {
            b.prop("azos,missing", self.missing);
        }
        b.end();
        b.begin("cpus").prop("#address-cells", &be32(1)).prop("#size-cells", &be32(0));
        for &c in &self.cpus {
            b.begin(&format!("cpu@{c}")).prop("device_type", &cstr("cpu")).prop("status", &cstr("okay")).prop("reg", &be32(c))
                .begin("interrupt-controller").prop("status", &cstr("okay")).end().end();
        }
        b.end();
        for &(base, size) in &self.ram {
            b.begin(&format!("memory@{base:x}")).prop("device_type", &cstr("memory")).prop("reg", &[be64(base), be64(size)].concat()).end();
        }
        if !self.no_map.is_empty() {
            b.begin("reserved-memory").prop("#address-cells", &be32(2)).prop("#size-cells", &be32(2)).prop("ranges", &[]);
            for &(base, size) in &self.no_map {
                b.begin(&format!("fw@{base:x}")).prop("reg", &[be64(base), be64(size)].concat()).prop("no-map", &[]).end();
            }
            b.end();
        }
        b.begin("soc").prop("#address-cells", &be32(2)).prop("#size-cells", &be32(2)).prop("ranges", &[]);
        b.begin("serial").prop("compatible", &cstr("ns16550a")).prop("reg", &[be64(self.uart), be64(0x100)].concat()).end();
        b.begin("ethernet").prop("compatible", &cstr("v,mac")).prop("reg", &[be64(0x2000_0000), be64(0x1000)].concat());
        if let Some(mac) = self.mac {
            b.prop("local-mac-address", &mac);
        }
        b.end();
        if self.extra {
            b.begin("dma").prop("compatible", &cstr("v,evil")).prop("reg", &[be64(0x3000_0000), be64(0x1000)].concat()).end();
        }
        b.end().end();
        b.blob()
    }
}

fn merge(image: &[u8], firmware: &mut [u8], page: u64, out: &mut [u8]) -> Result<Merged, MergeFault> {
    let image = azos_dtb::check(image).map_err(|_| MergeFault::Image)?;
    let mut firmware = azos_dtb::DtbMut::check(firmware).map_err(|_| MergeFault::Firmware)?;
    azos_dtb::dt_image::merge(image, &mut firmware, page, out)
}

fn joined(image: &Tree, firmware: &Tree) -> Result<(Merged, Vec<u8>, Vec<u8>), MergeFault> {
    let (image, mut fw) = (image.blob(), firmware.blob());
    let mut out = vec![0xAA; image.len() + MERGE_ROOM];
    let m = merge(&image, &mut fw, PAGE, &mut out)?;
    out.truncate(m.len);
    Ok((m, out, fw))
}

fn devices(blob: &[u8]) -> Vec<(String, u64)> {
    let mut v = vec![];
    dtb_devices(azos_dtb::check(&blob).expect("a whole tree"), &mut |d| v.push((String::from_utf8_lossy(d.name).into_owned(), d.base))).expect("whole");
    v
}

/// The firmware's RAM, kept memory and seed are in the tree; its devices, addresses and command line are not.
/// Canary `dt-image-window-ignored` is in `ram_outside_image_is_refused`.
// covers: CONFIG_DTB_FROM_IMAGE test
#[test]
fn only_firmware_facts_are_taken() {
    let (m, tree, fw) = joined(&image(), &firmware()).unwrap();
    assert_eq!(m, Merged { len: tree.len(), absent_cpus: 1, unknown_cpus: 0, macs: 1 });
    assert_eq!(devices(&tree), devices(&image().blob()), "the devices are the image's");
    let mut map = BootMemMap::EMPTY;
    dtb_mem_map(azos_dtb::check(&tree).expect("a whole tree"), PAGE, &mut map).unwrap();
    assert_eq!(map.ram(), [(0x8000_0000, 0x8000_0000 + 2 * GIB)]);
    assert_eq!((map.reserved(), map.no_map()), (&[(0x8000_0000, 0x8020_0000)][..], &[(0x8000_0000, 0x8020_0000)][..]));
    let mut line = [0; 32];
    let n = dtb_bootargs(azos_dtb::check(&tree).expect("a whole tree"), &mut line).unwrap();
    assert_eq!(&line[..n], b"quiet");
    assert_eq!(dtb_root_child_prop(azos_dtb::check(&tree).expect("a whole tree"), b"chosen", b"rng-seed"), Some(&[7u8; 48][..]));
    assert_eq!(dtb_root_child_prop(azos_dtb::check(&fw).expect("a whole tree"), b"chosen", b"rng-seed"), Some(&[0u8; 48][..]), "taken once");
}

/// A TPM the firmware's ACPI tables name keeps its name, whatever the image says there, and no other name comes with it.
/// **Mutant** `dt-image-tpm-name-lost`: red.
#[test]
fn named_tpm_outlives_firmware_tree() {
    let says = |t: &[u8], what: &[u8]| dtb_leaves_out(azos_dtb::check(&t).expect("a whole tree"), what);
    for own in [&b""[..], &b"power-button\0"[..]] {
        for (missing, named) in [(&b""[..], false), (&b"power-button\0tpm\0"[..], true), (&b"tpm-spi\0"[..], false)] {
            let (_, tree, _) = joined(&Tree { missing: own, ..image() }, &Tree { missing, ..firmware() }).unwrap();
            assert_eq!(says(&tree, b"tpm"), named, "{missing:?} over {own:?}");
            assert_eq!(says(&tree, b"power-button"), !own.is_empty() && !named, "{missing:?} over {own:?}");
            assert_eq!(devices(&tree), devices(&image().blob()));
        }
    }
    let (_, tree, _) = joined(&Tree { missing: b"tpm\0", ..image() }, &firmware()).unwrap();
    assert!(says(&tree, b"tpm"), "the image's own word stays");
}

/// A CPU the machine does not have is off, whatever its node says; one the image does not name is not used.
/// Canary `dt-image-cpu-kept`.
#[test]
fn cpus_are_in_both_trees() {
    let cpus = |t: &[u8]| {
        let mut regs = [0; 8];
        let n = dtb_cpu_regs(azos_dtb::check(&t).expect("a whole tree"), &mut regs).unwrap();
        regs[..n].to_vec()
    };
    let (m, tree, _) = joined(&image(), &Tree { cpus: vec![2, 0, 9], ..firmware() }).unwrap();
    assert_eq!((cpus(&tree), m.absent_cpus, m.unknown_cpus), (vec![0, 2], 2, 1));
    for bad in [vec![9], vec![], vec![0, 1, 1]] {
        assert_eq!(joined(&image(), &Tree { cpus: bad.clone(), ..firmware() }).err(), Some(MergeFault::Cpus), "{bad:?}");
    }
}

/// RAM the signed tree does not have room for is refused, never cut. Canary `dt-image-window-ignored`.
#[test]
fn ram_outside_image_is_refused() {
    let with = |ram: Vec<(u64, u64)>| joined(&image(), &Tree { ram, ..firmware() }).map(|r| r.0.absent_cpus);
    assert_eq!(with(vec![(0x8000_0000, GIB), (0x1_0000_0000, GIB)]), Ok(1), "two banks inside the one window");
    for bad in [vec![(0x4000_0000, GIB)], vec![(0x8000_0000, 9 * GIB)], vec![(0x8000_0000, GIB), (0x40_0000_0000, GIB)], vec![]] {
        assert_eq!(with(bad.clone()), Err(MergeFault::Ram), "{bad:x?}");
    }
}

/// Canary `dt-image-mac-any`: a group address is taken.
#[test]
fn mac_needs_a_signed_place() {
    let mac = |image: &Tree, fw: &Tree| {
        let (m, tree, _) = joined(image, fw).unwrap();
        let mut node = 0;
        dtb_devices(azos_dtb::check(&tree).expect("a whole tree"), &mut |d| if d.name == b"ethernet" { node = d.dt_node });
        (m.macs, dtb_node_prop(azos_dtb::check(&tree).expect("a whole tree"), node, b"local-mac-address").map(<[u8]>::to_vec))
    };
    assert_eq!(mac(&image(), &firmware()), (1, Some(vec![0x52, 0, 0, 1, 2, 3])));
    assert_eq!(mac(&Tree { mac: None, ..image() }, &firmware()), (0, None), "the image's device asks for none");
    for bad in [None, Some([0; 6]), Some([0x53, 0, 0, 1, 2, 3])] {
        assert_eq!(mac(&image(), &Tree { mac: bad, ..firmware() }), (0, Some(vec![0; 6])), "{bad:?}");
    }
}

/// A damaged tree or a short buffer is refused at every length.
#[test]
fn cut_trees_are_refused() {
    let (whole, fw) = (image().blob(), firmware().blob());
    let mut out = vec![0; whole.len() + MERGE_ROOM];
    for cut in (40..fw.len()).step_by(4) {
        let mut fw = fw[..cut].to_vec();
        fw[4..8].copy_from_slice(&(cut as u32).to_be_bytes());
        assert_eq!(merge(&whole, &mut fw, PAGE, &mut out), Err(MergeFault::Firmware));
    }
    let need = merge(&whole, &mut fw.clone(), PAGE, &mut out).unwrap().len;
    for len in 0..need {
        assert_eq!(merge(&whole, &mut fw.clone(), PAGE, &mut out[..len]), Err(MergeFault::Room), "{len} of {need}");
    }
    assert!(merge(&whole[..whole.len() - 1], &mut fw.clone(), PAGE, &mut out).is_err());
}

/// What the firmware writes at each boot does not change the hardware's name; a register does.
/// Canary `dt-identity-boot-facts`: the MAC counts.
#[test]
fn identity_is_the_hardware() {
    let name = |t: &Tree| {
        let mut v = vec![];
        identity(azos_dtb::check(&t.blob()).unwrap(), &mut |piece| v.extend_from_slice(piece)).expect("whole");
        v
    };
    let a = Tree { cpus: vec![0, 1], ..firmware() };
    let boot = Tree { ram: vec![(0x9000_0000, GIB)], no_map: vec![], mac: Some([2; 6]), bootargs: "x", seed: vec![1; 8], ..a.clone() };
    assert_eq!(name(&a), name(&boot));
    assert_ne!(name(&a), name(&Tree { uart: 0x6666_1000, ..a.clone() }));
    assert_ne!(name(&a), name(&Tree { extra: false, ..a.clone() }));
}
