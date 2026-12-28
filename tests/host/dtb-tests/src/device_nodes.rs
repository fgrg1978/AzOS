// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Device-node lookups (`dtb_devices`) over hand-built blobs.

use azos_dtb::{dtb_devices, DtDevice};

// The blob builder of the framebuffer tests lives in `tests`; the nodes
// here are built by hand with the same layout.
pub(crate) fn be32(v: u32) -> Vec<u8> { v.to_be_bytes().to_vec() }
pub(crate) fn be64(v: u64) -> Vec<u8> { v.to_be_bytes().to_vec() }
pub(crate) fn cstr(s: &str) -> Vec<u8> { let mut v = s.as_bytes().to_vec(); v.push(0); v }

pub(crate) struct B {
    structs: Vec<u8>,
    strings: Vec<u8>,
    /// The memory reservation block's entries.
    pub(crate) reserve: Vec<(u64, u64)>,
}
/// The entries and the zero one that ends the block.
fn reservation_block(entries: &[(u64, u64)]) -> Vec<u8> {
    entries.iter().chain([&(0, 0)]).flat_map(|&(a, s)| [be64(a), be64(s)].concat()).collect()
}

impl B {
    /// Bytes of the structure block so far.
    pub(crate) fn len(&self) -> usize { self.structs.len() }
    pub(crate) fn new() -> Self { B { structs: vec![], strings: vec![], reserve: vec![] } }
    fn pad(v: &mut Vec<u8>) { while v.len() % 4 != 0 { v.push(0); } }
    pub(crate) fn begin(&mut self, n: &str) -> &mut Self {
        self.structs.extend_from_slice(&1u32.to_be_bytes());
        self.structs.extend_from_slice(n.as_bytes());
        self.structs.push(0);
        Self::pad(&mut self.structs);
        self
    }
    pub(crate) fn end(&mut self) -> &mut Self { self.structs.extend_from_slice(&2u32.to_be_bytes()); self }
    pub(crate) fn prop(&mut self, n: &str, v: &[u8]) -> &mut Self {
        let off = self.strings.len() as u32;
        self.strings.extend_from_slice(n.as_bytes());
        self.strings.push(0);
        self.structs.extend_from_slice(&3u32.to_be_bytes());
        self.structs.extend_from_slice(&(v.len() as u32).to_be_bytes());
        self.structs.extend_from_slice(&off.to_be_bytes());
        self.structs.extend_from_slice(v);
        Self::pad(&mut self.structs);
        self
    }
    pub(crate) fn blob(&self) -> Vec<u8> {
        let struct_len = self.structs.len() + 4;
        let rsvmap = reservation_block(&self.reserve);
        let off_struct = 40 + rsvmap.len() as u32;
        let off_strings = off_struct + struct_len as u32;
        let total = off_strings + self.strings.len() as u32;
        let mut h = vec![0u8; 40];
        h[0..4].copy_from_slice(&0xd00d_feedu32.to_be_bytes());
        h[4..8].copy_from_slice(&total.to_be_bytes());
        h[8..12].copy_from_slice(&off_struct.to_be_bytes());
        h[12..16].copy_from_slice(&off_strings.to_be_bytes());
        h[16..20].copy_from_slice(&40u32.to_be_bytes());
        h[20..24].copy_from_slice(&17u32.to_be_bytes());
        h[24..28].copy_from_slice(&16u32.to_be_bytes());
        h[32..36].copy_from_slice(&(self.strings.len() as u32).to_be_bytes());
        h[36..40].copy_from_slice(&(struct_len as u32).to_be_bytes());
        h.extend_from_slice(&rsvmap);
        h.extend_from_slice(&self.structs);
        h.extend_from_slice(&9u32.to_be_bytes());
        h.extend_from_slice(&self.strings);
        h
    }
}

#[derive(Debug, PartialEq)]
struct Seen { name: String, compat: Vec<String>, base: u64, size: u64, irq: u32, depth: usize }

fn walk(blob: &[u8]) -> (Option<usize>, Vec<Seen>) {
    let mut v = Vec::new();
    let r = dtb_devices(azos_dtb::check(&blob).expect("a whole tree"), &mut |d: &DtDevice<'_>| {
        v.push(Seen {
            name: String::from_utf8_lossy(d.name).into_owned(),
            compat: d.compatible.split(|&b| b == 0).filter(|s| !s.is_empty())
                .map(|s| String::from_utf8_lossy(s).into_owned()).collect(),
            base: d.base, size: d.size, irq: d.irq, depth: d.depth,
        });
    });
    (r, v)
}

/// A GIC-400 as the Raspberry Pi 5 describes it: four `reg` entries (the
/// distributor, the CPU interface, the hypervisor and virtual-CPU
/// interfaces) under a bus whose `ranges` moves them. `reg2` is the CPU
/// interface, translated like `base`; a node with one entry has none.
///
/// Canary: read `reg2` from `second` without adding `ac` cells (the
/// size's offset) and the size comes out as the base's low word.
#[test]
fn the_second_reg_entry_is_the_cpu_interface_and_goes_through_ranges() {
    let mut b = B::new();
    b.begin("").prop("#address-cells", &be32(2)).prop("#size-cells", &be32(2));
    b.begin("soc").prop("#address-cells", &be32(1)).prop("#size-cells", &be32(1))
        .prop("ranges", &[be32(0x7c00_0000), be64(0x10_7c00_0000), be32(0x0400_0000)].concat());
    b.begin("interrupt-controller@7fff9000").prop("compatible", &cstr("arm,gic-400"))
        .prop("reg", &[be32(0x7fff_9000), be32(0x1000), be32(0x7fff_a000), be32(0x2000),
                       be32(0x7fff_c000), be32(0x2000), be32(0x7fff_e000), be32(0x2000)].concat())
        .end();
    b.begin("one@7c001000").prop("compatible", &cstr("x,one"))
        .prop("reg", &[be32(0x7c00_1000), be32(0x100)].concat()).end();
    b.end().end();
    let blob = b.blob();
    let mut seen: Vec<(String, u64, u64, Option<(u64, u64)>)> = Vec::new();
    dtb_devices(azos_dtb::check(&blob).expect("a whole tree"), &mut |d: &DtDevice<'_>| {
        seen.push((String::from_utf8_lossy(d.name).into_owned(), d.base, d.size, d.reg2));
    }).expect("walks");
    let gic = seen.iter().find(|s| s.0.starts_with("interrupt-controller")).expect("the GIC");
    assert_eq!((gic.1, gic.2), (0x10_7fff_9000, 0x1000), "the distributor");
    assert_eq!(gic.3, Some((0x10_7fff_a000, 0x2000)), "the CPU interface");
    let one = seen.iter().find(|s| s.0.starts_with("one")).expect("the plain node");
    assert_eq!(one.3, None, "one entry, no second");
}

/// Every `reg` entry is reported by its number, through `ranges`; one no `ranges` covers keeps its number and has no size; a node with
/// more than [`azos_dtb::DT_REGS`] says so.
///
/// Canary: stop `reg_entries` after two, or answer `whole: true` always.
#[test]
fn every_reg_entry_is_reported() {
    use azos_dtb::DT_REGS;
    let mut b = B::new();
    b.begin("").prop("#address-cells", &be32(2)).prop("#size-cells", &be32(2));
    b.begin("soc").prop("#address-cells", &be32(1)).prop("#size-cells", &be32(1))
        .prop("ranges", &[be32(0x7c00_0000), be64(0x10_7c00_0000), be32(0x0400_0000)].concat());
    let entry = |base: u32| [be32(base), be32(0x1000)].concat();
    b.begin("gic@7fff9000").prop("compatible", &cstr("arm,gic-400"))
        .prop("reg", &[0x7fff_9000, 0x7fff_a000, 0x1000, 0x7fff_e000].map(entry).concat()).end();
    let row = |n: usize| (0..n as u32).map(|i| entry(0x7c00_0000 + i * 0x1000)).collect::<Vec<_>>().concat();
    b.begin("full@7c000000").prop("compatible", &cstr("arm,gic-v3")).prop("reg", &row(DT_REGS)).end();
    b.begin("more@7c000000").prop("compatible", &cstr("arm,gic-v3")).prop("reg", &row(DT_REGS + 1)).end();
    b.end().end();
    let blob = b.blob();
    let mut seen = Vec::new();
    dtb_devices(azos_dtb::check(&blob).expect("a whole tree"), &mut |d: &DtDevice<'_>| seen.push(d.regs)).expect("walks");
    let [gic, full, more] = seen[..] else { panic!("{} nodes", seen.len()) };
    let want = [(0x10_7fff_9000, 0x1000), (0x10_7fff_a000, 0x1000), (0, 0), (0x10_7fff_e000, 0x1000), (0, 0)];
    assert_eq!(gic.entries[..5], want);
    assert_eq!(full.entries[DT_REGS - 1], (0x10_7c00_0000 + (DT_REGS as u64 - 1) * 0x1000, 0x1000));
    assert_eq!([gic.whole, full.whole, more.whole], [true, true, false]);
}

fn frames(blob: &[u8]) -> (Option<bool>, Vec<(String, u64, Option<azos_dtb::CoreBlock>)>) {
    let mut seen = Vec::new();
    let all = azos_dtb::dtb_frames(azos_dtb::check(&blob).expect("a whole tree"), &mut |compatible, regs, marks| {
        let first = compatible.split(|&b| b == 0).next().unwrap_or(&[]);
        seen.push((String::from_utf8_lossy(first).into_owned(), regs.entries[0].0, marks.core()));
    });
    (all, seen)
}

/// A core block is one by its own properties, disabled, under a disabled bus or with no `compatible`; a GPIO controller, whose
/// interrupts are its pins', is none.
///
/// Canary: skip a node that is not enabled in `dtb_frames`, or drop the `gpio` test of `Marks::core`.
#[test]
fn disabled_core_blocks_are_reported() {
    use azos_dtb::CoreBlock::{Interrupts, Iommu};
    let mut b = B::new();
    b.begin("").prop("#address-cells", &be32(1)).prop("#size-cells", &be32(1));
    let reg = |base: u32| [be32(base), be32(0x1000)].concat();
    b.begin("a@1000").prop("compatible", &cstr("x,irq")).prop("status", &cstr("disabled")).prop("interrupt-controller", &[])
        .prop("reg", &reg(0x1000)).end();
    b.begin("bus").prop("status", &cstr("disabled")).prop("ranges", &[]).prop("#address-cells", &be32(1)).prop("#size-cells", &be32(1));
    b.begin("b@2000").prop("reg", &reg(0x2000)).prop("msi-controller", &[]).end();
    b.end();
    b.begin("c@3000").prop("compatible", &cstr("x,mmu")).prop("#iommu-cells", &be32(1)).prop("reg", &reg(0x3000)).end();
    b.begin("d@4000").prop("compatible", &cstr("arm,pl061")).prop("gpio-controller", &[]).prop("interrupt-controller", &[])
        .prop("reg", &reg(0x4000)).end();
    b.begin("e").prop("compatible", &cstr("x,cpu-intc")).prop("interrupt-controller", &[]).end();
    b.end();
    let blob = b.blob();
    let (all, seen) = frames(&blob);
    assert_eq!(all, Some(true));
    let seen: Vec<_> = seen.iter().map(|(c, base, core)| (c.as_str(), *base, *core)).collect();
    assert_eq!(seen, [("x,irq", 0x1000, Some(Interrupts)), ("", 0x2000, Some(Interrupts)), ("x,mmu", 0x3000, Some(Iommu)), ("arm,pl061", 0x4000, None)]);
    let mut listed = 0;
    dtb_devices(azos_dtb::check(&blob).expect("a whole tree"), &mut |_| listed += 1).expect("walks");
    assert_eq!(listed, 2, "the device walk still skips the disabled ones");
}

/// A GPIO controller another node takes an interrupt from is a core block: named by phandle in any of the three properties, or
/// the inherited parent of a node below it. Its own `interrupts`, and a child that names another parent, do not count.
///
/// Canary: leave `feeds` false, or drop the `names_parent` test.
#[test]
fn gpio_feeding_others_is_core() {
    use azos_dtb::CoreBlock::Interrupts;
    let core = |inside: &dyn Fn(&mut B), beside: &dyn Fn(&mut B)| {
        let mut b = B::new();
        b.begin("").prop("#address-cells", &be32(1)).prop("#size-cells", &be32(1)).prop("interrupt-parent", &be32(1));
        b.begin("gpio@1000").prop("gpio-controller", &[]).prop("interrupt-controller", &[]).prop("phandle", &be32(7))
            .prop("interrupts", &be32(3)).prop("reg", &[be32(0x1000), be32(0x1000)].concat());
        inside(&mut b);
        b.end();
        b.begin("dev");
        beside(&mut b);
        b.end();
        b.end();
        frames(&b.blob()).1[0].2
    };
    let none = |_: &mut B| {};
    assert_eq!(core(&none, &|b| { b.prop("interrupts", &be32(7)); }), None, "a line number is no parent");
    for name in ["interrupt-parent", "interrupts-extended", "interrupt-map"] {
        assert_eq!(core(&none, &|b| { b.prop(name, &[be32(7), be32(2)].concat()); }), Some(Interrupts), "{name}");
    }
    let hog = |b: &mut B| { b.begin("hog").prop("gpio-hog", &[]).end(); };
    let child = |b: &mut B| { b.begin("bus").begin("c").prop("interrupts", &be32(2)).end().end(); };
    let elsewhere = |b: &mut B| { b.begin("c").prop("interrupt-parent", &be32(1)).prop("interrupts", &be32(2)).end(); };
    assert_eq!(core(&hog, &none), None);
    assert_eq!(core(&child, &none), Some(Interrupts), "inherited through a bus");
    assert_eq!(core(&elsewhere, &none), None);
}

/// Every bank and every region the firmware keeps is reported: each entry of each memory node, a disabled one too, the regions
/// with cells of their own, and the reservation block. A size-only region (the kernel picks its place) has no range.
///
/// Canary: stop at the first entry of `reg`, skip `/reserved-memory`, or skip the reservation block.
#[test]
fn every_memory_range_is_reported() {
    let memory = |blob: &[u8]| {
        let mut seen = Vec::new();
        let read = azos_dtb::dtb_memory(azos_dtb::check(&blob).expect("a whole tree"), &mut |b, z| seen.push((b, z)));
        (read, seen)
    };
    let mut b = B::new();
    b.begin("").prop("#address-cells", &be32(2)).prop("#size-cells", &be32(2));
    let bank = |base: u64, size: u64| [be64(base), be64(size)].concat();
    b.begin("memory@80000000").prop("reg", &[bank(0x8000_0000, 0x1000_0000), bank(0x1_0000_0000, 0x4000_0000)].concat()).end();
    b.begin("memory@200000000").prop("status", &cstr("disabled")).prop("reg", &bank(0x2_0000_0000, 0x1000)).end();
    b.begin("reserved-memory").prop("#address-cells", &be32(1)).prop("#size-cells", &be32(1)).prop("ranges", &[]);
    b.begin("mmode@7ff00000").prop("reg", &[be32(0x7ff0_0000), be32(0x8_0000)].concat()).end();
    b.begin("cma").prop("size", &be32(0x10_0000)).end();
    b.end();
    b.begin("soc").begin("memory@1000").prop("reg", &bank(0x1000, 0x1000)).end().end();
    b.end();
    let mut blob = b.blob();
    let named = [(0x8000_0000, 0x1000_0000), (0x1_0000_0000, 0x4000_0000), (0x2_0000_0000, 0x1000), (0x7ff0_0000, 0x8_0000)];
    assert_eq!(memory(&blob), (Some(()), named.to_vec()));

    blob.resize(blob.len().next_multiple_of(8), 0);
    let at = blob.len() as u32;
    blob.extend([be64(0x4_0000_0000), be64(0x2000), be64(0), be64(0)].concat());
    let total = blob.len() as u32;
    blob[4..8].copy_from_slice(&total.to_be_bytes());
    blob[16..20].copy_from_slice(&at.to_be_bytes());
    let (read, seen) = memory(&blob);
    assert_eq!((read, seen.len(), seen[0]), (Some(()), 5, (0x4_0000_0000, 0x2000)));
    blob[4..8].copy_from_slice(&(total - 16).to_be_bytes());
    assert_eq!(azos_dtb::check(&blob).err(), Some(azos_dtb::Damage::Reservations), "the reservation block does not end");

    let mut b = B::new();
    b.begin("").prop("#address-cells", &be32(3)).begin("memory").prop("reg", &[0; 16]).end().end();
    assert_eq!(memory(&b.blob()).0, None, "cells it cannot read");
    let mut b = B::new();
    b.begin("").begin("memory").end();
    assert_eq!(azos_dtb::check(&b.blob()).err(), Some(azos_dtb::Damage::Nesting), "cut short");
}

/// A tree that nests past the walk says so, and one cut short is refused.
///
/// Canary: answer `Some(true)` whatever the depth.
#[test]
fn deep_tree_is_not_whole() {
    let tree = |levels: usize| {
        let mut b = B::new();
        b.begin("");
        for _ in 1..levels {
            b.begin("bus").prop("ranges", &[]);
        }
        for _ in 0..levels {
            b.end();
        }
        b.blob()
    };
    assert_eq!(frames(&tree(15)).0, Some(true));
    assert_eq!(frames(&tree(16)).0, Some(false));
    assert_eq!(dtb_devices(azos_dtb::check(&tree(16)).expect("a whole tree"), &mut |_| {}), Some(0), "the device walk is as it was");
}

/// Canary: read every entry at the offset of the second and the third window repeats it.
#[test]
fn every_reg_entry_is_read_and_goes_through_ranges() {
    let mut b = B::new();
    b.begin("").prop("#address-cells", &be32(2)).prop("#size-cells", &be32(2));
    b.begin("soc").prop("#address-cells", &be32(1)).prop("#size-cells", &be32(1))
        .prop("ranges", &[be32(0), be64(0x10_0000_0000), be32(0x1000_0000)].concat());
    b.begin("intc@1000").prop("compatible", &cstr("arm,gic-v3"))
        .prop("reg", &[be32(0x1000), be32(0x100), be32(0x2000), be32(0x200), be32(0x3000), be32(0x300),
                       be32(0x2000_0000), be32(0x400)].concat())
        .end();
    b.end().end();
    let blob = b.blob();
    let mut seen = Vec::new();
    azos_dtb::dtb_devices_with_regs(azos_dtb::check(&blob).expect("a whole tree"), &mut |d, reg| {
        assert_eq!((reg(0), reg(1)), (Some((d.base, d.size)), d.reg2));
        seen = (0..6).map(reg).collect();
    }).expect("walks");
    assert_eq!(seen, [Some((0x10_0000_1000, 0x100)), Some((0x10_0000_2000, 0x200)), Some((0x10_0000_3000, 0x300)),
                      None, None, None], "outside every range, then past the property");
}

/// **A master with no IOMMU is a hole, and one that names an IOMMU is not.**
/// Two virtio windows (one behind `iommus`), a PCI host with `iommu-map` and
/// one without, a gigabit controller, a UART (no master) and a controller
/// whose `compatible` the list does not know.
///
/// **Canary.** Count a node that has `iommus`: virtio-mmio is 2, not 1.
#[test]
fn a_dma_master_without_an_iommu_is_counted_in_its_kind() {
    use azos_dtb::{dtb_dma_hole, DmaMaster};
    let mut b = B::new();
    b.begin("").prop("#address-cells", &be32(2)).prop("#size-cells", &be32(2));
    b.begin("virtio_mmio@a000000").prop("compatible", &cstr("virtio,mmio"))
        .prop("reg", &[be64(0xa00_0000), be64(0x200)].concat()).end();
    b.begin("virtio_mmio@a000200").prop("compatible", &cstr("virtio,mmio"))
        .prop("reg", &[be64(0xa00_0200), be64(0x200)].concat()).prop("iommus", &[be32(1), be32(2)].concat()).end();
    b.begin("pcie@10000000").prop("compatible", &cstr("pci-host-ecam-generic")).prop("device_type", &cstr("pci"))
        .prop("reg", &[be64(0x1000_0000), be64(0x1000_0000)].concat()).end();
    b.begin("pcie@20000000").prop("compatible", &cstr("pci-host-ecam-generic")).prop("device_type", &cstr("pci"))
        .prop("reg", &[be64(0x2000_0000), be64(0x1000_0000)].concat()).prop("iommu-map", &[be32(0), be32(7), be32(0), be32(0x10000)].concat()).end();
    b.begin("ethernet@fe000000").prop("compatible", &[cstr("snps,dwmac-5.10a"), cstr("snps,dwmac")].concat())
        .prop("reg", &[be64(0xfe00_0000), be64(0x1_0000)].concat()).end();
    b.begin("serial@9000000").prop("compatible", &cstr("arm,pl011"))
        .prop("reg", &[be64(0x900_0000), be64(0x1000)].concat()).end();
    b.begin("mystery@fd000000").prop("compatible", &cstr("vendor,mystery-dma"))
        .prop("reg", &[be64(0xfd00_0000), be64(0x1000)].concat()).end();
    b.end();
    let blob = b.blob();
    let hole = dtb_dma_hole(azos_dtb::check(&blob).expect("a whole tree")).expect("walks");
    let n = |k: DmaMaster| hole.counts[DmaMaster::ALL.iter().position(|&x| x == k).unwrap()];
    assert_eq!(n(DmaMaster::VirtioMmio), 1, "the one behind iommus is not a hole");
    assert_eq!(n(DmaMaster::PciHost), 1, "the host with iommu-map is not");
    assert_eq!(n(DmaMaster::Ethernet), 1);
    assert_eq!(hole.total(), 3, "the UART and the controller the list does not know are not counted");
}

#[test]
fn the_master_list_matches_exact_strings_and_trailing_star_prefixes_in_any_position() {
    use azos_dtb::{dma_master_class, DmaMaster};
    let c = |s: &str| { let mut v = s.as_bytes().to_vec(); v.push(0); v };
    assert_eq!(dma_master_class(&c("virtio,mmio"), false), Some(DmaMaster::VirtioMmio));
    assert_eq!(dma_master_class(&c("virtio,mmio-v2"), false), None, "exact means exact");
    assert_eq!(dma_master_class(&c("snps,dwmac-5.20"), false), Some(DmaMaster::Ethernet), "a prefix entry");
    assert_eq!(dma_master_class(&[c("vendor,x"), c("generic-xhci")].concat(), false), Some(DmaMaster::Usb), "a later string");
    assert_eq!(dma_master_class(&c("arm,pl011"), false), None);
    assert_eq!(dma_master_class(b"", false), None);
    assert_eq!(dma_master_class(&c("anything"), true), Some(DmaMaster::PciHost), "a host bridge is a master whatever it is called");
}

/// A RISC-V `virt`-shaped tree: 2/2 cells at the root, a UART with one
/// interrupt cell, a PLIC, a populated virtio window, and the nodes the
/// walk must not report.
fn virt() -> Vec<u8> {
    let mut b = B::new();
    b.begin("").prop("#address-cells", &be32(2)).prop("#size-cells", &be32(2));
    b.begin("uart@10000000").prop("compatible", &cstr("ns16550a"))
        .prop("reg", &[be64(0x1000_0000), be64(0x100)].concat()).prop("interrupts", &be32(10)).end();
    b.begin("plic@c000000")
        .prop("compatible", &[cstr("sifive,plic-1.0.0"), cstr("riscv,plic0")].concat())
        .prop("reg", &[be64(0xc00_0000), be64(0x60_0000)].concat()).end();
    b.begin("virtio_mmio@10001000").prop("compatible", &cstr("virtio,mmio"))
        .prop("reg", &[be64(0x1000_1000), be64(0x1000)].concat()).prop("interrupts", &be32(1)).end();
    // Not reported: disabled, no `reg`, no `compatible`.
    b.begin("off@1").prop("compatible", &cstr("vendor,off")).prop("status", &cstr("disabled"))
        .prop("reg", &[be64(0x1), be64(0x1)].concat()).end();
    b.begin("clk").prop("compatible", &cstr("fixed-clock")).end();
    b.begin("memory@80000000").prop("device_type", &cstr("memory"))
        .prop("reg", &[be64(0x8000_0000), be64(0x1000_0000)].concat()).end();
    // A bus with its own cells: 1/1 below it.
    b.begin("soc").prop("#address-cells", &be32(1)).prop("#size-cells", &be32(1)).prop("ranges", &[]);
    b.begin("rtc@101000").prop("compatible", &cstr("google,goldfish-rtc"))
        .prop("reg", &[be32(0x10_1000), be32(0x1000)].concat())
        .prop("interrupts", &be32(11)).prop("status", &cstr("okay")).end();
    b.end().end();
    b.blob()
}

#[test]
fn the_enabled_nodes_with_a_compatible_and_a_reg_are_reported() {
    let (n, seen) = walk(&virt());
    assert_eq!(n, Some(4));
    let names: Vec<_> = seen.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(names, ["uart@10000000", "plic@c000000", "virtio_mmio@10001000", "rtc@101000"]);
    assert_eq!(seen[0], Seen { name: "uart@10000000".into(), compat: vec!["ns16550a".into()],
        base: 0x1000_0000, size: 0x100, irq: 10, depth: 2 });
    assert_eq!(seen[1].compat, ["sifive,plic-1.0.0", "riscv,plic0"], "most specific first");
    assert_eq!((seen[1].base, seen[1].size, seen[1].irq), (0xc00_0000, 0x60_0000, 0));
}

#[test]
fn a_node_is_read_with_its_parents_cells() {
    let (_, seen) = walk(&virt());
    let rtc = seen.iter().find(|s| s.name == "rtc@101000").unwrap();
    assert_eq!((rtc.base, rtc.size, rtc.irq, rtc.depth), (0x10_1000, 0x1000, 11, 3));
}

/// The `dma-coherent` flag of every reported node, by name.
fn coherence(blob: &[u8]) -> Vec<(String, bool)> {
    let mut v = Vec::new();
    dtb_devices(azos_dtb::check(&blob).expect("a whole tree"), &mut |d: &DtDevice<'_>| {
        v.push((String::from_utf8_lossy(d.name).into_owned(), d.dma_coherent));
    });
    v
}

#[test]
fn dma_coherent_is_read_from_the_node_and_inherited_from_its_buses() {
    let mut b = B::new();
    b.begin("").prop("#address-cells", &be32(2)).prop("#size-cells", &be32(2));
    // On the node itself (a zero-length flag property).
    b.begin("dma@1000").prop("compatible", &cstr("vendor,dma"))
        .prop("reg", &[be64(0x1000), be64(0x100)].concat()).prop("dma-coherent", &[]).end();
    // Nothing declared.
    b.begin("plain@2000").prop("compatible", &cstr("vendor,plain"))
        .prop("reg", &[be64(0x2000), be64(0x100)].concat()).end();
    // A coherent bus: its children are, and a sibling bus's are not.
    b.begin("soc").prop("#address-cells", &be32(1)).prop("#size-cells", &be32(1))
        .prop("ranges", &[]).prop("dma-coherent", &[]);
    b.begin("behind@3000").prop("compatible", &cstr("vendor,behind"))
        .prop("reg", &[be32(0x3000), be32(0x100)].concat()).end();
    b.end();
    b.begin("other").prop("#address-cells", &be32(1)).prop("#size-cells", &be32(1)).prop("ranges", &[]);
    b.begin("alone@4000").prop("compatible", &cstr("vendor,alone"))
        .prop("reg", &[be32(0x4000), be32(0x100)].concat()).end();
    b.end().end();
    let got = coherence(&b.blob());
    let flag = |n: &str| got.iter().find(|(name, _)| name == n).unwrap().1;
    assert!(flag("dma@1000"));
    assert!(!flag("plain@2000"));
    assert!(flag("behind@3000"), "a bus that declares it speaks for the devices behind it");
    assert!(!flag("alone@4000"), "a sibling bus does not");
}

/// QEMU virt's root carries `dma-coherent`: its pl031 inherits the
/// coherence and does not carry it itself.
#[test]
fn the_virt_pl031_inherits_coherence_from_the_root_and_has_none_of_its_own() {
    let b = include_bytes!("../fixtures/qemu-aarch64-virt.dtb").to_vec();
    let mut got = None;
    dtb_devices(azos_dtb::check(&b).expect("a whole tree"), &mut |d: &DtDevice<'_>| {
        if d.name == b"pl031@9010000" {
            got = Some((d.dma_coherent, d.dma_coherent_own));
        }
    });
    assert_eq!(got, Some((true, false)));
}

#[test]
fn dma_noncoherent_is_read_from_the_node_and_inherited_from_its_buses() {
    let mut b = B::new();
    b.begin("").prop("#address-cells", &be32(2)).prop("#size-cells", &be32(2));
    b.begin("usb@1000").prop("compatible", &cstr("vendor,usb"))
        .prop("reg", &[be64(0x1000), be64(0x100)].concat()).prop("dma-noncoherent", &[]).end();
    b.begin("plain@2000").prop("compatible", &cstr("vendor,plain"))
        .prop("reg", &[be64(0x2000), be64(0x100)].concat()).end();
    b.begin("soc").prop("#address-cells", &be32(1)).prop("#size-cells", &be32(1))
        .prop("ranges", &[]).prop("dma-noncoherent", &[]);
    b.begin("behind@3000").prop("compatible", &cstr("vendor,behind"))
        .prop("reg", &[be32(0x3000), be32(0x100)].concat()).end();
    b.end();
    b.begin("other").prop("#address-cells", &be32(1)).prop("#size-cells", &be32(1)).prop("ranges", &[]);
    b.begin("alone@4000").prop("compatible", &cstr("vendor,alone"))
        .prop("reg", &[be32(0x4000), be32(0x100)].concat()).end();
    b.end().end();
    let blob = b.blob();
    let mut got = Vec::new();
    dtb_devices(azos_dtb::check(&blob).expect("a whole tree"), &mut |d: &DtDevice<'_>| {
        got.push((String::from_utf8_lossy(d.name).into_owned(), d.dma_noncoherent, d.dma_coherent));
    });
    let flag = |n: &str| got.iter().find(|(name, ..)| name == n).unwrap().1;
    assert!(flag("usb@1000"));
    assert!(!flag("plain@2000"));
    assert!(flag("behind@3000"), "a bus that declares it speaks for the devices behind it");
    assert!(!flag("alone@4000"), "a sibling bus does not");
    assert!(got.iter().all(|(.., coherent)| !coherent), "the two properties are read apart");
}

#[test]
fn iommus_is_inherited_from_the_bus_node() {
    let mut b = B::new();
    b.begin("").prop("#address-cells", &be32(2)).prop("#size-cells", &be32(2));
    b.begin("geni@1000").prop("#address-cells", &be32(1)).prop("#size-cells", &be32(1)).prop("ranges", &[]).prop("iommus", &be32(7));
    b.begin("serial@1100").prop("compatible", &cstr("qcom,geni-uart")).prop("reg", &[be32(0x1100), be32(0x100)].concat()).end();
    b.end();
    b.begin("plain").prop("#address-cells", &be32(1)).prop("#size-cells", &be32(1)).prop("ranges", &[]);
    b.begin("serial@2100").prop("compatible", &cstr("vendor,uart")).prop("reg", &[be32(0x2100), be32(0x100)].concat()).end();
    b.end().end();
    let blob = b.blob();
    let mut got = Vec::new();
    dtb_devices(azos_dtb::check(&blob).expect("a whole tree"), &mut |d: &DtDevice<'_>| got.push((String::from_utf8_lossy(d.name).into_owned(), d.has_iommu)));
    let flag = |n: &str| got.iter().find(|(name, _)| name == n).unwrap().1;
    assert!(flag("serial@1100"), "the wrapper's iommus names the engine's IOMMU");
    assert!(!flag("serial@2100"), "a sibling bus's does not");
}

/// A bus below the root with 1/1 cells and the `ranges` given, one
/// device at bus-local 0x1000 (size 0x100) below it.
fn behind(ranges: Option<Vec<u8>>, parent_status: Option<&str>) -> (Option<usize>, Vec<Seen>) {
    let mut b = B::new();
    b.begin("").prop("#address-cells", &be32(2)).prop("#size-cells", &be32(2));
    b.begin("bus@0").prop("#address-cells", &be32(1)).prop("#size-cells", &be32(1));
    if let Some(r) = ranges {
        b.prop("ranges", &r);
    }
    if let Some(st) = parent_status {
        b.prop("status", &cstr(st));
    }
    b.begin("dev@1000").prop("compatible", &cstr("vendor,dev"))
        .prop("reg", &[be32(0x1000), be32(0x100)].concat()).end();
    b.end().end();
    walk(&b.blob())
}

#[test]
fn a_reg_below_a_bus_is_translated_through_its_ranges() {
    // Bus-local 0x0..0x2000 is CPU 0x4000_0000.. (one 1/2/1-cell entry).
    let r = [be32(0), be64(0x4000_0000), be32(0x2000)].concat();
    let (_, seen) = behind(Some(r), None);
    assert_eq!(seen.len(), 1);
    assert_eq!((seen[0].base, seen[0].size), (0x4000_1000, 0x100), "bus-local 0x1000 is not CPU 0x1000");
}

#[test]
fn an_empty_ranges_is_the_identity() {
    let (_, seen) = behind(Some(vec![]), None);
    assert_eq!(seen[0].base, 0x1000);
}

#[test]
fn a_window_no_range_covers_is_not_reported() {
    // The entry stops at 0x1080: the device's 0x1000..0x1100 sticks out.
    let r = [be32(0), be64(0x4000_0000), be32(0x1080)].concat();
    assert_eq!(behind(Some(r), None).1.len(), 0);
    // An entry elsewhere does not cover it either.
    let r = [be32(0x8000), be64(0x4000_0000), be32(0x1000)].concat();
    assert_eq!(behind(Some(r), None).1.len(), 0);
}

#[test]
fn the_first_range_that_covers_the_window_wins() {
    let r = [
        be32(0x8000), be64(0x9000_0000), be32(0x1000),
        be32(0x1000), be64(0x5000_0000), be32(0x1000),
    ].concat();
    assert_eq!(behind(Some(r), None).1[0].base, 0x5000_0000);
}

#[test]
fn a_bus_without_ranges_has_no_cpu_addresses_below_it() {
    let (n, seen) = behind(None, None);
    assert_eq!((n, seen.len()), (Some(0), 0), "an I2C slave's address is not a window");
}

#[test]
fn ranges_compose_down_two_levels() {
    let mut b = B::new();
    b.begin("").prop("#address-cells", &be32(2)).prop("#size-cells", &be32(2));
    b.begin("soc").prop("#address-cells", &be32(1)).prop("#size-cells", &be32(1))
        .prop("ranges", &[be32(0), be64(0x1_0000_0000), be32(0x1000_0000)].concat());
    b.begin("periph@100000").prop("#address-cells", &be32(1)).prop("#size-cells", &be32(1))
        // periph-local 0.. is soc-local 0x100000..
        .prop("ranges", &[be32(0), be32(0x10_0000), be32(0x1_0000)].concat());
    b.begin("dev@40").prop("compatible", &cstr("vendor,dev"))
        .prop("reg", &[be32(0x40), be32(0x10)].concat()).end();
    b.end().end().end();
    let (_, seen) = walk(&b.blob());
    assert_eq!(seen[0].base, 0x1_0010_0040);
}

/// The Raspberry Pi 5's RP1 as the tree describes it
/// (arch/arm64/boot/dts/broadcom/bcm2712-rpi-5-b.dts, rp1-common.dtsi):
/// the PCIe bridge `pcie@1000120000` (`device_type = "pci"`, 3 cells, PCI
/// memory 0 at CPU 0x1f_0000_0000), its root port `pci@0,0` (`ranges;`),
/// the RP1 function `dev@0,0` (3 cells: `<1 0 0>`, "BAR 1", is PCI
/// memory 0), and the RP1's own bus `pci-ep-bus@1` (2 cells: 0x40000000
/// is `<1 0 0>`). `space` and `bar` are the bridge's range's `phys.hi`
/// and the function's range's first child cell.
fn rp1(space: u32, bar: u32) -> Vec<Seen> {
    let mut b = B::new();
    b.begin("").prop("#address-cells", &be32(2)).prop("#size-cells", &be32(2));
    b.begin("axi").prop("#address-cells", &be32(2)).prop("#size-cells", &be32(2))
        // bcm2712.dtsi's first and last windows (the last holds 0x1f_...).
        .prop("ranges", &[be64(0), be64(0), be64(0x10_0000_0000),
                          be64(0x1c_0000_0000), be64(0x1c_0000_0000), be64(0x4_0000_0000)].concat());
    b.begin("pcie@1000120000").prop("compatible", &cstr("brcm,bcm2712-pcie"))
        .prop("device_type", &cstr("pci"))
        .prop("#address-cells", &be32(3)).prop("#size-cells", &be32(2))
        .prop("ranges", &[be32(space), be64(0), be64(0x1f_0000_0000), be64(0xffff_fffc)].concat());
    b.begin("pci@0,0").prop("device_type", &cstr("pci"))
        .prop("#address-cells", &be32(3)).prop("#size-cells", &be32(2)).prop("ranges", &[]);
    b.begin("dev@0,0").prop("compatible", &cstr("pci1de4,1"))
        .prop("#address-cells", &be32(3)).prop("#size-cells", &be32(2))
        .prop("ranges", &[be32(bar), be64(0), be32(0x8201_0000), be64(0), be64(0x40_0000)].concat());
    b.begin("pci-ep-bus@1").prop("compatible", &cstr("simple-bus"))
        .prop("#address-cells", &be32(2)).prop("#size-cells", &be32(2))
        .prop("ranges", &[be64(0x4000_0000), be32(1), be64(0), be64(0x40_0000)].concat());
    b.begin("i2c@40074000").prop("compatible", &cstr("snps,designware-i2c"))
        .prop("reg", &[be64(0x4007_4000), be64(0x1000)].concat()).end();
    b.end().end().end().end().end().end();
    walk(&b.blob()).1
}

/// The RP1's DesignWare I2C reaches its CPU address through the three
/// `ranges` above it, two of them in 3-cell spaces: rp1 0x40074000 is
/// "BAR 1" + 0x74000, PCI memory 0x74000, CPU 0x1f_0007_4000 (where the
/// RP1's peripherals sit with the firmware's PCIe setup). Canary: the
/// walk before this front refused any 3-cell `ranges`, and the node was
/// not reported at all.
#[test]
fn the_rp1_i2c_is_translated_through_the_pcie_function_and_bridge() {
    let seen = rp1(0x0200_0000, 1);
    let i2c = seen.iter().find(|s| s.name == "i2c@40074000").expect("the RP1 I2C is a device");
    assert_eq!((i2c.base, i2c.size), (0x1f_0007_4000, 0x1000));
    assert_eq!(i2c.compat, ["snps,designware-i2c"]);
    assert!(seen.iter().all(|s| s.name != "dev@0,0" && s.name != "pci@0,0"), "a 3-cell reg is no window");
}

/// Below the PCI bridge only the same space matches: a range for I/O
/// space does not carry a memory address (and 64-bit or prefetchable
/// memory is still memory). Below the function's own 3-cell bus only the
/// same first cell does: "BAR 2" is not BAR 1.
#[test]
fn a_three_cell_range_matches_only_its_own_space() {
    assert!(rp1(0x0100_0000, 1).is_empty(), "an I/O range translated a memory address");
    assert_eq!(rp1(0x4300_0000, 1)[0].base, 0x1f_0007_4000, "64-bit prefetchable memory is memory");
    assert!(rp1(0x0200_0000, 2).is_empty(), "BAR 2's range translated a BAR 1 address");
}

#[test]
fn a_node_below_a_disabled_parent_is_not_reported() {
    let (n, seen) = behind(Some(vec![]), Some("disabled"));
    assert_eq!((n, seen.len()), (Some(0), 0));
    assert_eq!(behind(Some(vec![]), Some("okay")).1.len(), 1);
}

#[test]
fn a_gic_specifier_is_numbered_from_its_type() {
    let mut b = B::new();
    b.begin("").prop("#address-cells", &be32(2)).prop("#size-cells", &be32(2));
    b.begin("pl011@9000000").prop("compatible", &cstr("arm,pl011"))
        .prop("reg", &[be64(0x900_0000), be64(0x1000)].concat())
        .prop("interrupts", &[be32(0), be32(1), be32(4)].concat()).end();
    b.begin("timer@1").prop("compatible", &cstr("arm,armv8-timer"))
        .prop("reg", &[be64(0x1), be64(0x1)].concat())
        .prop("interrupts", &[be32(1), be32(13), be32(4)].concat()).end();
    b.end();
    let (n, seen) = walk(&b.blob());
    assert_eq!(n, Some(2));
    assert_eq!(seen[0].irq, 33, "SPI 1 is interrupt 33");
    assert_eq!(seen[1].irq, 29, "PPI 13 is interrupt 29");
}

/// The `dma_mask` each reported device carries, by node name.
fn masks(blob: &[u8]) -> Vec<(String, u64)> {
    let mut v = Vec::new();
    let _ = dtb_devices(azos_dtb::check(&blob).expect("a whole tree"), &mut |d: &DtDevice<'_>| {
        v.push((String::from_utf8_lossy(d.name).into_owned(), d.dma_mask));
    });
    v
}

/// A 2/2-cell root with `bus` (1/1 cells below it, `dma-ranges` as given,
/// or none) holding one device.
fn behind_dma(dma: Option<Vec<u8>>) -> Vec<u8> {
    let mut b = B::new();
    b.begin("").prop("#address-cells", &be32(2)).prop("#size-cells", &be32(2));
    b.begin("plain@1000").prop("compatible", &cstr("vendor,plain"))
        .prop("reg", &[be64(0x1000), be64(0x100)].concat()).end();
    b.begin("bus").prop("#address-cells", &be32(1)).prop("#size-cells", &be32(1)).prop("ranges", &[]);
    if let Some(d) = dma {
        b.prop("dma-ranges", &d);
    }
    b.begin("dev@2000").prop("compatible", &cstr("vendor,dev"))
        .prop("reg", &[be32(0x2000), be32(0x100)].concat()).end();
    b.end().end();
    b.blob()
}

#[test]
fn dma_ranges_of_the_bus_limit_the_device_behind_it() {
    // child 0, parent 0 (bus child cells 1, root parent cells 2), 1 GiB.
    let dma = [be32(0), be64(0), be32(0x4000_0000)].concat();
    let m = masks(&behind_dma(Some(dma)));
    assert_eq!(m, [("plain@1000".to_string(), u64::MAX), ("dev@2000".to_string(), 0x3fff_ffff)],
        "only the node under the bus is limited");
}

#[test]
fn no_dma_ranges_and_an_empty_one_restrict_nothing() {
    for dma in [None, Some(vec![])] {
        let m = masks(&behind_dma(dma));
        assert_eq!(m[1], ("dev@2000".to_string(), u64::MAX));
    }
}

#[test]
fn the_highest_entry_end_wins_and_a_nested_bus_takes_the_tightest() {
    // Two entries from 0, [0, 1 GiB) and [0, 256 MiB): the limit is the larger.
    let two = [
        be32(0), be64(0), be32(0x1000_0000),
        be32(0), be64(0), be32(0x4000_0000),
    ].concat();
    assert_eq!(masks(&behind_dma(Some(two)))[1].1, 0x3fff_ffff);

    // A bus below a bus: the outer allows 4 GiB, the inner 1 GiB: 1 GiB.
    let mut b = B::new();
    b.begin("").prop("#address-cells", &be32(2)).prop("#size-cells", &be32(2));
    b.begin("outer").prop("#address-cells", &be32(1)).prop("#size-cells", &be32(1)).prop("ranges", &[])
        .prop("dma-ranges", &[be32(0), be64(0), be32(0xffff_ffff)].concat());
    b.begin("inner").prop("#address-cells", &be32(1)).prop("#size-cells", &be32(1)).prop("ranges", &[])
        .prop("dma-ranges", &[be32(0), be32(0), be32(0x4000_0000)].concat());
    b.begin("dev@10").prop("compatible", &cstr("vendor,dev"))
        .prop("reg", &[be32(0x10), be32(0x10)].concat()).end();
    b.end().end().end();
    assert_eq!(masks(&b.blob())[0].1, 0x3fff_ffff);
}

#[test]
fn dma_ranges_decoder_edges() {
    use azos_dtb::dma_ranges_limit;
    let e = [be32(0), be64(0), be32(0x1000)].concat();
    assert_eq!(dma_ranges_limit(&e, 1, 2, 1), 0xfff);
    assert_eq!(dma_ranges_limit(&e[..e.len() - 1], 1, 2, 1), u64::MAX, "a partial entry is no entry");
    assert_eq!(dma_ranges_limit(&e, 0, 2, 1), u64::MAX, "cells outside the binding");
    assert_eq!(dma_ranges_limit(&e, 1, 3, 1), u64::MAX);
    let zero = [be32(0), be64(0), be32(0)].concat();
    assert_eq!(dma_ranges_limit(&zero, 1, 2, 1), u64::MAX, "a zero-size entry covers nothing");
    let top = [be32(0), be64(0), be32(0xffff_ffff)].concat();
    assert_eq!(dma_ranges_limit(&top, 1, 2, 1), 0xffff_fffe);
}

/// An entry the CPU address the driver allocated would not name correctly
/// is refused, not turned into a mask (reviewer must-fix).
#[test]
fn dma_ranges_that_translate_or_start_above_zero_are_refused() {
    use azos_dtb::{dma_ranges_limit, DMA_UNREACHABLE};
    // The Raspberry Pi shape: bus 0xc0000000 is CPU 0.
    let alias = [be32(0xc000_0000), be64(0), be32(0x4000_0000)].concat();
    assert_eq!(dma_ranges_limit(&alias, 1, 2, 1), DMA_UNREACHABLE, "child != parent");
    // Same address on both sides but not from 0: memory under it is out of reach.
    let window = [be32(0x8000_0000), be64(0x8000_0000), be32(0x1000)].concat();
    assert_eq!(dma_ranges_limit(&window, 1, 2, 1), DMA_UNREACHABLE, "starts above 0");
    // One good entry does not save a bad one beside it.
    let mixed = [be32(0), be64(0), be32(0x4000_0000), be32(0x8000_0000), be64(0x1_0000_0000), be32(0x1000)].concat();
    assert_eq!(dma_ranges_limit(&mixed, 1, 2, 1), DMA_UNREACHABLE);
    // PCI: the high child cell is the space flags, not part of the address.
    let pci = [be32(0x4300_0000), be64(0), be64(0), be64(0x1_0000_0000)].concat();
    assert_eq!(dma_ranges_limit(&pci, 3, 2, 2), 0xffff_ffff, "flags ignored, identity from 0");
    let pci_shift = [be32(0x4300_0000), be64(0x4000_0000), be64(0), be64(0x1_0000_0000)].concat();
    assert_eq!(dma_ranges_limit(&pci_shift, 3, 2, 2), DMA_UNREACHABLE, "PCI address differs from CPU's");
}

/// A bus that moves its devices' DMA by one offset from CPU address 0
/// (the Raspberry Pi's `/soc`) gives them its window and the offset, for
/// the platform domain to apply; one that also starts above 0, or two
/// entries that move differently, leave them unreachable. Canary: keep
/// the old refusal of any translation and the Pi's USB host gets no DMA
/// memory at all.
#[test]
fn a_translated_bus_gives_its_window_and_offset() {
    use azos_dtb::{dma_ranges_window, DMA_UNREACHABLE};
    let offsets = |blob: &[u8]| {
        let mut v = Vec::new();
        let _ = dtb_devices(azos_dtb::check(&blob).expect("a whole tree"), &mut |d: &DtDevice<'_>| v.push((d.dma_mask, d.dma_offset)));
        v
    };
    let alias = [be32(0xc000_0000), be64(0), be32(0x4000_0000)].concat();
    assert_eq!(offsets(&behind_dma(Some(alias.clone())))[1], (0x3fff_ffff, 0xc000_0000));
    assert_eq!(offsets(&behind_dma(Some(alias)))[0], (u64::MAX, 0), "a device outside the bus");
    assert_eq!(dma_ranges_window(&[be32(0xc000_0000), be64(0), be32(0x3f00_0000)].concat(), 1, 2, 1),
        (0x3eff_ffff, 0xc000_0000), "bcm283x.dtsi's /soc");
    let above = [be32(0xc000_0000), be64(0x1000_0000), be32(0x1000)].concat();
    assert_eq!(dma_ranges_window(&above, 1, 2, 1), (DMA_UNREACHABLE, 0), "a window that starts above 0");
    let two = [be32(0xc000_0000), be64(0), be32(0x1000), be32(0x8000_0000), be64(0), be32(0x1000)].concat();
    assert_eq!(dma_ranges_window(&two, 1, 2, 1), (DMA_UNREACHABLE, 0), "two offsets");
    let same = [be32(0xc000_0000), be64(0), be32(0x1000), be32(0xc000_0000), be64(0), be32(0x4000)].concat();
    assert_eq!(dma_ranges_window(&same, 1, 2, 1), (0x3fff, 0xc000_0000), "one offset, the widest entry");
}

/// The Raspberry Pi 3 B tree: the USB host under `/soc` gets the VideoCore
/// bus's window and offset.
#[test]
fn qemu_raspi3b_usb_is_behind_the_videocore_offset() {
    let b = include_bytes!("../fixtures/qemu-raspi3b.dtb").to_vec();
    let mut usb = None;
    let _ = dtb_devices(azos_dtb::check(&b).expect("a whole tree"), &mut |d: &DtDevice<'_>| {
        if d.name == b"usb@7e980000" {
            usb = Some((d.base, d.dma_mask, d.dma_offset));
        }
    });
    assert_eq!(usb, Some((0x3f98_0000, 0x3eff_ffff, 0xc000_0000)));
}

/// A node's `dma-ranges` describes its children's DMA, not its own: a bus
/// that is itself a device (compatible + reg) is not limited by it
/// (reviewer must-fix), its child is.
#[test]
fn a_nodes_own_dma_ranges_do_not_limit_the_node() {
    let mut b = B::new();
    b.begin("").prop("#address-cells", &be32(2)).prop("#size-cells", &be32(2));
    b.begin("bridge@5000").prop("#address-cells", &be32(1)).prop("#size-cells", &be32(1)).prop("ranges", &[])
        .prop("compatible", &cstr("vendor,bridge"))
        .prop("reg", &[be64(0x5000), be64(0x100)].concat())
        .prop("dma-ranges", &[be32(0), be64(0), be32(0x4000_0000)].concat());
    b.begin("dev@10").prop("compatible", &cstr("vendor,dev"))
        .prop("reg", &[be32(0x10), be32(0x10)].concat()).end();
    b.end().end();
    assert_eq!(masks(&b.blob()), [
        ("dev@10".to_string(), 0x3fff_ffff),
        ("bridge@5000".to_string(), u64::MAX),
    ]);
}

#[test]
fn a_malformed_or_cut_blob_is_refused() {
    use azos_dtb::{check, Damage};
    let blob = virt();
    assert_eq!(walk(&blob).0.map(|n| n > 0), Some(true));
    for cut in 40..blob.len() {
        let mut b = blob[..cut].to_vec();
        b[4..8].copy_from_slice(&(cut as u32).to_be_bytes());
        assert!(check(&b).is_err(), "cut at {cut}");
    }
    assert_eq!(check(&[0u8; 8]).err(), Some(Damage::Short));
    let mut bad = blob.clone();
    bad[0] = 0;
    assert_eq!(check(&bad).err(), Some(Damage::Magic), "no magic");
}

/// **The kernel's walk of the hardware bus counts the same holes as the tree walk.** A virtio window, a second
/// compatible string that names a controller, a master behind an IOMMU, a UART and an unknown controller.
#[test]
fn bus_devices_count_by_kind() {
    use azos_dtb::{DmaHole, DmaMaster};
    let mut hole = DmaHole::default();
    hole.note(false, true, [].into_iter());
    hole.note(true, true, [].into_iter());
    hole.note(false, false, ["vendor,board", "snps,dwmac"].into_iter());
    hole.note(true, false, ["snps,dwmac"].into_iter());
    hole.note(false, false, ["arm,pl011"].into_iter());
    hole.note(false, false, ["vendor,mystery-dma"].into_iter());
    assert_eq!(hole.total(), 2);
    assert_eq!(hole.present().collect::<Vec<_>>(), [(DmaMaster::VirtioMmio, 1), (DmaMaster::Ethernet, 1)]);
}

/// The structure block ends where the header says: what follows it is not a node, even when it reads as one.
/// Canary `dtb-struct-size-ignored`: the reader goes on to the end of the blob.
#[test]
fn structure_block_ends_where_stated() {
    let mut b = B::new();
    b.begin("").prop("#address-cells", &be32(2)).prop("#size-cells", &be32(2));
    let dev = |b: &mut B, at: u64| {
        b.begin("dev").prop("compatible", &cstr("v,dev")).prop("reg", &[be64(at), be64(0x100)].concat()).end();
    };
    dev(&mut b, 0x1000);
    let inside = b.len();
    dev(&mut b, 0x2000);
    b.end();
    let mut blob = b.blob();
    let bases = |blob: &[u8]| {
        let mut v = vec![];
        let read = dtb_devices(azos_dtb::check(&blob).expect("a whole tree"), &mut |d| v.push(d.base));
        (read, v)
    };
    assert_eq!(bases(&blob), (Some(2), vec![0x1000, 0x2000]));
    blob[36..40].copy_from_slice(&(inside as u32).to_be_bytes());
    assert_eq!(azos_dtb::check(&blob).err(), Some(azos_dtb::Damage::Token), "the tree is cut: no tree");
    // Version 16 states no size.
    blob[20..24].copy_from_slice(&16u32.to_be_bytes());
    blob[36..40].fill(0);
    assert_eq!(bases(&blob).0, Some(2));
}

/// A property is matched by its whole name. Canary `dtb-name-prefix-matches`: `reg-names` is taken for `reg`.
#[test]
fn reg_names_is_not_reg() {
    let mut b = B::new();
    b.begin("").prop("#address-cells", &be32(1)).prop("#size-cells", &be32(1));
    b.begin("dev").prop("compatible", &cstr("v,dev")).prop("reg", &[be32(0x1000), be32(0x100)].concat())
        .prop("reg-names", b"registers\0\0\0").end();
    b.end();
    assert_eq!(walk(&b.blob()).1.iter().map(|d| (d.base, d.size)).collect::<Vec<_>>(), [(0x1000, 0x100)]);
}
