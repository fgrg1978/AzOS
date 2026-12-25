// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! An interrupt number belongs to the controller it goes to: a line of a bridge's own controller is no line of the GIC.

use crate::device_nodes::{be32, be64, cstr, B};
use azos_dtb::{dtb_cpu_line, dtb_devices, dtb_irq_triggers, dtb_pl011_irq, CpuLine, IrqController, LineId, Pl011Irq};

const GIC: u32 = 1;
const RP1: u32 = 2;

fn cells(v: &[u32]) -> Vec<u8> {
    v.iter().flat_map(|c| c.to_be_bytes()).collect()
}

/// `(name, line, trigger cell)` of every device.
fn lines(blob: &[u8]) -> Vec<(String, u32, u32)> {
    let mut v = vec![];
    // SAFETY: a whole tree.
    unsafe { dtb_devices(blob.as_ptr(), &mut |d| v.push((String::from_utf8_lossy(d.name).into_owned(), d.irq, d.irq_flags))) }
        .expect("well formed");
    v
}

fn line(blob: &[u8], name: &str) -> (u32, u32) {
    lines(blob).into_iter().find(|l| l.0 == name).map(|l| (l.1, l.2)).expect(name)
}

/// How a bus says that what is behind it interrupts at the bus.
#[derive(Clone, Copy, Debug)]
enum Says {
    /// `interrupt-parent` names the bus itself (the Raspberry Pi's tree).
    Itself,
    /// Only by being the controller (Linux's tree).
    Nothing,
}

/// The shape of a Raspberry Pi 5: the root's interrupts go to a GIC-400, and the RP1 is a bus with a controller of two cells.
fn pi5(says: Says, behind: &dyn Fn(&mut B)) -> Vec<u8> {
    let mut b = B::new();
    b.begin("").prop("#address-cells", &be32(2)).prop("#size-cells", &be32(2)).prop("interrupt-parent", &be32(GIC));
    b.begin("gic@7fff9000").prop("compatible", &cstr("arm,gic-400")).prop("interrupt-controller", &[])
        .prop("#interrupt-cells", &be32(3)).prop("phandle", &be32(GIC))
        .prop("reg", &cells(&[0, 0x7fff_9000, 0, 0x1000])).end();
    b.begin("rp1").prop("compatible", &cstr("simple-bus")).prop("#address-cells", &be32(2)).prop("#size-cells", &be32(2))
        .prop("ranges", &[]).prop("interrupt-controller", &[]).prop("#interrupt-cells", &be32(2)).prop("phandle", &be32(RP1));
    if let Says::Itself = says {
        b.prop("interrupt-parent", &be32(RP1));
    }
    behind(&mut b);
    b.end();
    b.begin("serial@107d001000").prop("compatible", &cstr("arm,pl011")).prop("interrupts", &cells(&[0, 121, 4]))
        .prop("reg", &[be64(0x10_7d00_1000), be64(0x200)].concat()).end();
    b.end();
    b.blob()
}

fn device(b: &mut B, name: &str, compatible: &str, props: &[(&str, &[u32])]) {
    let at = u64::from_str_radix(name.split('@').nth(1).unwrap(), 16).unwrap();
    b.begin(name).prop("compatible", &cstr(compatible));
    for (n, v) in props {
        b.prop(n, &cells(v));
    }
    b.prop("reg", &[be64(at), be64(0x100)].concat()).end();
}

/// The RP1's line 25 is not the GIC's, and three lines of two cells are not two of three.
#[test]
fn bridge_line_not_the_gics() {
    for says in [Says::Itself, Says::Nothing] {
        let blob = pi5(says, &|b| {
            device(b, "serial@30000", "arm,pl011", &[("interrupts", &[25, 4])]);
            device(b, "dma@40000", "snps,axi-dma-1.01a", &[("interrupts", &[0, 4, 1, 4, 2, 4])]);
        });
        assert_eq!(line(&blob, "serial@30000"), (0, 0), "{says:?}");
        assert_eq!(line(&blob, "dma@40000"), (0, 0), "{says:?}");
        assert_eq!(line(&blob, "serial@107d001000"), (32 + 121, 4), "{says:?}: its neighbour's is");
    }
}

/// A node behind the bridge may still go to the GIC, in either of the ways to say so.
#[test]
fn named_parent_wins() {
    let blob = pi5(Says::Itself, &|b| {
        device(b, "a@1000", "v,a", &[("interrupt-parent", &[GIC]), ("interrupts", &[0, 5, 1])]);
        device(b, "b@2000", "v,b", &[("interrupts", &[9, 4]), ("interrupts-extended", &[GIC, 0, 6, 4, RP1, 7, 4])]);
        device(b, "c@3000", "v,c", &[("interrupts-extended", &[RP1, 7, 4, GIC, 0, 6, 4])]);
        device(b, "d@4000", "v,d", &[("interrupt-parent", &[77]), ("interrupts", &[0, 5, 1])]);
    });
    assert_eq!(line(&blob, "a@1000"), (37, 1));
    assert_eq!(line(&blob, "b@2000"), (38, 4), "interrupts-extended is read first");
    assert_eq!(line(&blob, "c@3000"), (0, 0), "its first line is the bridge's");
    assert_eq!(line(&blob, "d@4000"), (0, 0), "a parent the tree does not have");
}

/// The console's reader takes the PL011 the GIC serves, at its CPU address.
#[test]
fn console_line_skips_the_bridge() {
    for says in [Says::Itself, Says::Nothing] {
        let blob = pi5(says, &|b| device(b, "serial@30000", "arm,pl011", &[("interrupts", &[0, 25, 4])]));
        // SAFETY: a whole tree.
        let got = unsafe { dtb_pl011_irq(blob.as_ptr()) };
        assert_eq!(got, Some(Pl011Irq { base: 0x10_7d00_1000, intid: 153, edge: false }), "{says:?}");
    }
}

#[test]
fn trigger_types_skip_the_bridge() {
    for says in [Says::Itself, Says::Nothing] {
        let blob = pi5(says, &|b| device(b, "dma@40000", "v,dma", &[("interrupts", &[0, 40, 1])]));
        // SAFETY: a whole tree.
        let t = unsafe { dtb_irq_triggers(blob.as_ptr(), IrqController::GicV2) }.expect("the GIC");
        assert_eq!((t.edge(153), t.edge(72)), (Some(false), None), "{says:?}");
    }
}

/// A CPU's own line that goes to another controller is not a PPI.
#[test]
fn cpu_line_only_from_gic() {
    let pmu = |parent: &[u32]| {
        let blob = pi5(Says::Itself, &|b| {
            b.begin("pmu").prop("compatible", &cstr("arm,armv8-pmuv3")).prop("interrupts", &cells(&[1, 7, 4]));
            if !parent.is_empty() {
                b.prop("interrupt-parent", &cells(parent));
            }
            b.end();
        });
        // SAFETY: a whole tree.
        unsafe { dtb_cpu_line(blob.as_ptr(), CpuLine::Pmu, 3) }
    };
    assert_eq!(pmu(&[]), None, "the bridge's");
    assert_eq!(pmu(&[GIC]), Some(LineId::Ppi(23)));
}

/// Below a PCI host the number is an INTx pin, which its `interrupt-map` routes.
#[test]
fn nexus_pin_is_no_line() {
    let mut b = B::new();
    b.begin("").prop("#address-cells", &be32(2)).prop("#size-cells", &be32(2)).prop("interrupt-parent", &be32(1));
    b.begin("plic@c000000").prop("compatible", &cstr("sifive,plic-1.0.0")).prop("#interrupt-cells", &be32(1))
        .prop("phandle", &be32(1)).prop("reg", &cells(&[0, 0xc00_0000, 0, 0x60_0000])).end();
    b.begin("bus").prop("#address-cells", &be32(2)).prop("#size-cells", &be32(2)).prop("ranges", &[])
        .prop("#interrupt-cells", &be32(1)).prop("interrupt-map", &cells(&[0, 0, 1, 1, 32]));
    device(&mut b, "nic@1000", "v,nic", &[("interrupts", &[1])]);
    b.end();
    device(&mut b, "uart@2000", "ns16550a", &[("interrupts", &[10])]);
    b.end();
    let blob = b.blob();
    assert_eq!(line(&blob, "nic@1000"), (0, 0));
    assert_eq!(line(&blob, "uart@2000"), (10, 0));
}

/// The lines of real trees: the Raspberry Pi 3's `<bank n>` are numbered as its interrupt driver does.
#[test]
fn board_trees_have_their_lines() {
    let pi3 = &include_bytes!("../fixtures/qemu-raspi3b.dtb")[..];
    for (name, irq) in [("usb@7e980000", 73), ("serial@7e215040", 93), ("mmc@7e202000", 120), ("mailbox@7e00b880", 33)] {
        assert_eq!(line(pi3, name), (irq, 0), "{name}");
    }
    assert_eq!(line(pi3, "interrupt-controller@7e00b200"), (0, 0), "the cascade is a line of each CPU");
    let pi5 = &include_bytes!("../fixtures/rpi5-bcm2712.dtb")[..];
    assert_eq!(line(pi5, "serial@7d001000"), (153, 4));
    let aia = &include_bytes!("../fixtures/qemu-riscv64-virt-aia.dtb")[..];
    assert_eq!(line(aia, "serial@10000000"), (10, 4));
    let plic = &include_bytes!("../fixtures/qemu-riscv64-virt.dtb")[..];
    assert_eq!(line(plic, "serial@10000000"), (10, 0));
}
