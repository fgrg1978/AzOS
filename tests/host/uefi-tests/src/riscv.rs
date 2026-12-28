// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `azos_uefi::riscv`: a riscv64 machine's ACPI tables, and what the kernel's own readers find in the tree made of them.

use crate::acpi::{sdt, seal, RSDP};
use crate::arm::{entry, fields, firmware, madt, prop, table, tpm_told, words};
use crate::{memory, pci, GIB, MIB, STRIDE};
use azos_dtb::{dtb_cpu_regs, dtb_imsic_files, dtb_parse, dtb_pci_host, dtb_plic_contexts, dtb_stdout_node};
use azos_uefi::describe::Machine;

const RAM: u64 = 2 * GIB;
const FILES: u64 = 0x2800_0000;

/// The processor's uid is the hart's number plus 7.
fn rintc(flags: u64, hart: u64, external: u64, imsic: u64) -> Vec<u8> {
    entry(0x18, 36, &[(4, 4, flags), (8, 8, hart), (16, 4, (hart + 7) & 0xffff_ffff), (20, 4, external), (24, 8, imsic)])
}

fn plic(id: u64, base: u64, gsi: u64) -> Vec<u8> {
    entry(0x1b, 36, &[(3, 1, id), (12, 2, 95), (20, 4, 0x60_0000), (24, 8, base), (32, 4, gsi)])
}

fn imsic(guests: u64) -> Vec<u8> {
    entry(0x19, 16, &[(8, 2, 255), (12, 1, guests)])
}

fn aplic() -> Vec<u8> {
    entry(0x1a, 36, &[(18, 2, 96), (24, 8, 0xd00_0000), (32, 4, 0x8000)])
}

fn spcr(irq: u64) -> Vec<u8> {
    table(b"SPCR", 90, &[(8, 1, 4), (36, 1, 0x12), (41, 1, 8), (43, 1, 1), (44, 8, 0x1000_0000), (52, 1, 0x10), (54, 4, irq)])
}

/// One ISA, cache-block and MMU node, shared by the processors 7 and 8.
fn rhct(isa: &[u8]) -> Vec<u8> {
    rhct_for(isa, 7..9)
}

fn rhct_for(isa: &[u8], uids: core::ops::Range<u64>) -> Vec<u8> {
    let count = 3 + uids.end - uids.start;
    let text = 8 + isa.len() + 1;
    let mut nodes = fields(text, &[(2, 2, text as u64), (4, 2, 1), (6, 2, isa.len() as u64 + 1)]);
    nodes[8..8 + isa.len()].copy_from_slice(isa);
    let (cmo, mmu) = (56 + text as u64, 66 + text as u64);
    nodes.extend(fields(10, &[(0, 2, 1), (2, 2, 10), (7, 1, 6), (9, 1, 7)]));
    nodes.extend(fields(8, &[(0, 2, 2), (2, 2, 8), (7, 1, 2)]));
    for uid in uids {
        nodes.extend(fields(24, &[(0, 2, 0xffff), (2, 2, 24), (6, 2, 3), (8, 4, uid), (12, 4, 56), (16, 4, cmo), (20, 4, mmu)]));
    }
    let mut body = fields(20, &[(4, 8, 10_000_000), (12, 4, count), (16, 4, 56)]);
    body.extend(nodes);
    sdt(b"RHCT", &body)
}

/// QEMU's `virt` with two harts, and one more that is off, on a PLIC.
fn wired() -> Vec<Vec<u8>> {
    vec![
        madt(&[rintc(1, 0, 1, 0), rintc(1, 1, 3, 0), rintc(0, 2, 5, 0), plic(0, 0xc00_0000, 0)]),
        rhct(b"rv64imafdc_zicboz_zba_sstc"), spcr(10), table(b"MCFG", 60, &[(44, 8, 0x3000_0000), (55, 1, 255)]),
    ]
}

fn tree(tables: Vec<Vec<u8>>) -> Result<(Vec<u8>, Vec<&'static [u8]>), &'static str> {
    let bridge = pci::bridge(0, &[(0, 0, 0x4000_0000, 0, 32 * MIB)]).unwrap();
    let map = memory(&[(7, RAM, GIB, 0)]);
    let mut out = vec![0xAA; azos_uefi::app::TREE_BYTES];
    let m = Machine { mem: &firmware(tables), rsdp: RSDP, map: &map, stride: STRIDE, bridges: &[bridge] };
    let (n, gaps) = azos_uefi::riscv::tree(&m, &mut out)?;
    out.truncate(n);
    Ok((out, gaps.found().to_vec()))
}

/// Canary `riscv-context-shifted`: a wrong PLIC context leaves a hart without interrupts.
#[test]
fn kernel_reads_plic_machine() {
    let (t, gaps) = tree(wired()).unwrap();
    assert_eq!(gaps, [b"dma-coherence"]);
    let mut harts = [9; 4];
    // SAFETY (this and the readers below): the tree is whole.
    assert_eq!(dtb_cpu_regs(azos_dtb::check(&t).expect("a whole tree"), &mut harts), Some(2));
    assert_eq!(harts[..2], [0, 1]);
    let i = dtb_parse(azos_dtb::check(&t).expect("a whole tree")).unwrap();
    assert_eq!((i.timer_freq, i.plic_base, i.uart_base, i.aplic_base, i.imsic_base), (10_000_000, 0xc00_0000, 0x1000_0000, 0, 0));
    assert_eq!((i.isa_zicboz, i.isa_sstc, i.isa_zba, i.isa_v), (true, true, true, false));
    assert_eq!((i.cbom_block_size, i.cboz_block_size), (64, 128));
    let c = dtb_plic_contexts(azos_dtb::check(&t).expect("a whole tree")).unwrap();
    assert_eq!((c.ndev, c.of(0), c.of(1), c.of(2)), (95, Some(1), Some(3), None));
    assert!(dtb_stdout_node(azos_dtb::check(&t).expect("a whole tree")).is_some());
    assert_eq!(words(&prop(&t, b"ns16550a", b"interrupts").unwrap()), [10]);
    assert_eq!(dtb_pci_host(azos_dtb::check(&t).expect("a whole tree")).unwrap().mem32.unwrap().cpu_base, 0x4000_0000);
    assert_eq!(prop(&t, b"pci-host-ecam-generic", b"msi-parent"), None);
}

/// Mutant `acpi-tpm-untold-riscv`.
#[test]
fn riscv_tpm2_table_is_told() {
    tpm_told(wired(), tree);
}

/// Canary `imsic-order-ignored`: the kernel computes a hart's file from its number.
#[test]
fn kernel_reads_aia_machine() {
    let mut v = wired();
    // Listed from the last hart to the first; two pages a hart.
    v[0] = madt(&[rintc(1, 1, 1, FILES + 0x2000), rintc(1, 0, 0, FILES), imsic(1), aplic()]);
    let (t, _) = tree(v).unwrap();
    let i = dtb_parse(azos_dtb::check(&t).expect("a whole tree")).unwrap();
    assert_eq!((i.plic_base, i.aplic_base, i.aplic_num_sources), (0, 0xd00_0000, 96));
    assert_eq!((i.imsic_base, i.imsic_num_ids, i.imsic_guest_index_bits), (FILES as usize, 255, 1));
    assert_eq!(words(&prop(&t, b"ns16550a", b"interrupts").unwrap()), [10, 4]);
    let handle = words(&prop(&t, b"riscv,imsics", b"phandle").unwrap());
    assert_eq!(words(&prop(&t, b"pci-host-ecam-generic", b"msi-parent").unwrap()), handle);
    // File 0 is hart 0's, which the table lists second.
    assert_eq!(words(&prop(&t, b"riscv,imsics", b"interrupts-extended").unwrap()), [0x101, 9, 0x100, 9]);
    let f = dtb_imsic_files(azos_dtb::check(&t).expect("a whole tree")).unwrap();
    assert_eq!((f.n, f.harts[0], f.harts[1]), (2, 0, 1), "entry order, not table order");
    assert_eq!((f.n_regions, f.regions[0]), (1, (FILES, 0x4000)));
    assert_eq!((f.num_ids, f.guest_index_bits, f.hart_index_bits, f.group_index_bits, f.group_index_shift), (255, 1, None, 0, None));
    for (a, b) in [((0, 0), (1, 0x3000)), ((1, 0), (2, 0x1000)), ((0, 0), (2, 0x2000)), ((0, 0), (0, 0))] {
        let file = |(hart, at)| rintc(1, hart, 0, FILES + at);
        let mut v = wired();
        v[0] = madt(&[file(a), file(b), imsic(0), aplic()]);
        v[1] = rhct_for(b"rv64imac", 7..10);
        assert_eq!(tree(v).err(), Some("ACPI MADT: IMSIC files that do not follow the hart numbers from 0"));
    }
}

/// Canary `riscv-hart-ceiling`: a machine larger than any table of the application is described whole.
#[test]
fn large_machine_described_whole() {
    const HARTS: u64 = 1024;
    let mut v = wired();
    let mut entries: Vec<_> = (0..HARTS).map(|h| rintc(1, h, 0, FILES + h * 0x1000)).collect();
    entries.extend([imsic(0), aplic()]);
    v[0] = madt(&entries);
    v[1] = rhct_for(b"rv64imac", 7..7 + HARTS);
    let (t, _) = tree(v).unwrap();
    let lines = words(&prop(&t, b"riscv,imsics", b"interrupts-extended").unwrap());
    let want: Vec<u32> = (0..HARTS as u32).flat_map(|h| [0x100 + h, 9]).collect();
    assert_eq!(lines, want);
}

#[test]
fn second_plic_takes_its_lines() {
    let mut v = wired();
    v[0] = madt(&[rintc(1, 0, 1, 0), rintc(1, 1, 1 << 24 | 1, 0), plic(0, 0xc00_0000, 0), plic(1, 0xd00_0000, 96)]);
    v[2] = spcr(96 + 10);
    let (t, _) = tree(v).unwrap();
    assert_eq!(words(&prop(&t, b"ns16550a", b"interrupts").unwrap()), [10]);
    assert_eq!(words(&prop(&t, b"ns16550a", b"interrupt-parent").unwrap()), [3], "the second controller");
}

/// Canary `rhct-uid-ignored`: each of these stops the boot by name.
#[test]
fn unclear_harts_refused() {
    let hart = || rintc(1, 0, 1, 0);
    let near = || plic(0, 0xc00_0000, 0);
    let isa = b"rv64imac";
    let mut lost = rhct(isa);
    // The length of the first Hart Info node.
    let at = lost.len() - 48 + 2;
    lost[at] = 0;
    seal(&mut lost, 9);
    for (which, t, why) in [
        (0, madt(&[rintc(0, 0, 1, 0), near()]), "ACPI MADT: no enabled hart"),
        (0, madt(&[rintc(1, 1 << 32, 1, 0), near()]), "ACPI MADT: a hart id past 32 bits"),
        (0, madt(&[hart(), rintc(1, 1, 1, 0), near()]), "ACPI MADT: two harts on one PLIC context"),
        (0, madt(&[rintc(1, 0, 0xffff, 0), near()]), "ACPI MADT: a PLIC context past what a PLIC has"),
        (0, madt(&[hart(), aplic()]), "ACPI MADT: an APLIC without IMSICs, which the kernel does not drive"),
        (0, madt(&[hart()]), "ACPI MADT: no controller for wired interrupts"),
        (0, madt(&[hart(), plic(0, RAM, 0)]), "ACPI: a device window over RAM"),
        (0, madt(&[rintc(1, 5, 1, 0), near()]), "ACPI RHCT: a hart it does not describe"),
        (1, rhct(b"rv32imac"), "ACPI RHCT: an ISA string that is not rv64"),
        (1, lost, "ACPI RHCT: a node whose length is wrong"),
        (1, sdt(b"RHCT", &[0; 20]), "ACPI RHCT: no timebase"),
        (2, spcr(96), "ACPI SPCR: an interrupt no controller has"),
    ] {
        let mut v = wired();
        v[which] = t;
        assert_eq!(tree(v).err(), Some(why));
    }
}
