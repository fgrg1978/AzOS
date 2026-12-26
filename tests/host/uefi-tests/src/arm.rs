// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `azos_uefi::arm`: an arm machine's ACPI tables, and what the kernel's own readers find in the tree made of them.

use crate::acpi::{machine, sdt, seal, Mem, RSDP};
use crate::{iort, memory, pci, GIB, MIB, STRIDE};
use azos_dtb::{dtb_cpu_line, dtb_cpu_regs, dtb_devices, dtb_node_prop, dtb_pci_host, dtb_pl011_irq, dtb_stdout_node, CpuLine, LineId, Pl011Irq};
use azos_uefi::describe::Machine;

const TABLES: u64 = 0x10_0000;
const RAM: u64 = GIB;

/// Little-endian fields at their offsets, in a structure or table body `len` bytes long.
pub fn fields(len: usize, set: &[(usize, usize, u64)]) -> Vec<u8> {
    let mut b = vec![0; len];
    for &(at, bytes, v) in set {
        b[at..at + bytes].copy_from_slice(&v.to_le_bytes()[..bytes]);
    }
    b
}

/// A MADT structure: `fields` plus its type and length.
pub fn entry(kind: u64, len: usize, set: &[(usize, usize, u64)]) -> Vec<u8> {
    let mut e = fields(len, set);
    e[..2].copy_from_slice(&[kind as u8, len as u8]);
    e
}

/// A table whose fields are given by their offset in the whole table.
pub fn table(sig: &[u8; 4], len: usize, set: &[(usize, usize, u64)]) -> Vec<u8> {
    let mut t = sdt(sig, &vec![0; len - 36]);
    t[36..].copy_from_slice(&fields(len, set)[36..]);
    t[8] = set.iter().find(|s| s.0 == 8).map_or(1, |s| s.2 as u8);
    seal(&mut t, 9);
    t
}

pub fn madt(entries: &[Vec<u8>]) -> Vec<u8> {
    sdt(b"APIC", &[vec![0; 8], entries.concat()].concat())
}

fn gicc(flags: u64, mpidr: u64, gicr: u64) -> Vec<u8> {
    entry(0x0b, 80, &[(12, 4, flags), (20, 4, 23), (32, 8, 0x801_0000), (60, 8, gicr), (68, 8, mpidr)])
}

fn gicd(version: u64) -> Vec<u8> {
    entry(0x0c, 24, &[(8, 8, 0x800_0000), (20, 1, version)])
}

fn gicr(base: u64, len: u64) -> Vec<u8> {
    entry(0x0e, 16, &[(4, 8, base), (12, 4, len)])
}

fn its(id: u64, base: u64) -> Vec<u8> {
    entry(0x0f, 20, &[(4, 4, id), (8, 8, base)])
}

fn gtdt(virt: u64, flags: u64) -> Vec<u8> {
    table(b"GTDT", 104, &[(48, 4, 29), (56, 4, 30), (64, 4, virt), (68, 4, flags), (72, 4, 26)])
}

fn fadt(boot: u64) -> Vec<u8> {
    table(b"FACP", 276, &[(129, 2, boot)])
}

fn spcr(kind: u64) -> Vec<u8> {
    table(b"SPCR", 80, &[(8, 1, 2), (36, 1, kind), (41, 1, 32), (43, 1, 3), (44, 8, 0x900_0000), (52, 1, 8), (54, 4, 33)])
}

fn mcfg() -> Vec<u8> {
    table(b"MCFG", 60, &[(44, 8, 0x40_1000_0000), (55, 1, 255)])
}

/// QEMU's `virt` with two CPUs, one more that is off, and an ITS.
pub fn virt() -> Vec<Vec<u8>> {
    vec![
        madt(&[gicd(3), gicc(1, 0, 0), gicc(1, 0x1_0000_0100, 0), gicc(8, 2, 0), gicr(0x80a_0000, 0xf6_0000), its(0, 0x808_0000)]),
        gtdt(27, 4), fadt(3), spcr(3), mcfg(), iort::plain(),
    ]
}

pub fn firmware(tables: Vec<Vec<u8>>) -> Mem {
    let at = |i: usize| TABLES + 0x1_0000 * i as u64;
    let mut m = machine(true, &(0..tables.len()).map(at).collect::<Vec<_>>());
    m.0.extend(tables.into_iter().enumerate().map(|(i, t)| (at(i), t)));
    m
}

pub type Made = Result<(Vec<u8>, Vec<&'static [u8]>), &'static str>;

pub fn tree(tables: Vec<Vec<u8>>) -> Made {
    let bridge = pci::bridge(0, &[(0, 0, 0x1000_0000, 0, 32 * MIB)]).unwrap();
    let map = memory(&[(7, RAM, GIB, 0)]);
    let mut out = vec![0xAA; 8192];
    let m = Machine { mem: &firmware(tables), rsdp: RSDP, map: &map, stride: STRIDE, bridges: &[bridge] };
    let (n, gaps) = azos_uefi::arm::tree(&m, &mut out)?;
    out.truncate(n);
    Ok((out, gaps.found().to_vec()))
}

/// The `prop` of the node that lists `compatible`.
pub fn prop(t: &[u8], compatible: &[u8], prop: &[u8]) -> Option<Vec<u8>> {
    (0..t.len() as u32).step_by(4).find_map(|n| {
        // SAFETY: the tree is whole; the reader bounds the node offset.
        let get = |name: &[u8]| unsafe { dtb_node_prop(t.as_ptr(), n, name) };
        get(b"compatible")?.split(|&b| b == 0).any(|c| c == compatible).then(|| get(prop).map(<[u8]>::to_vec))?
    })
}

pub fn words(v: &[u8]) -> Vec<u32> {
    v.chunks_exact(4).map(|c| u32::from_be_bytes(c.try_into().unwrap())).collect()
}

/// `(compatible, base, size, second reg, irq, is stdout)` of every device node.
pub fn devices(t: &[u8]) -> Vec<(String, u64, u64, Option<(u64, u64)>, u32, bool)> {
    let mut out = vec![];
    // SAFETY: the tree is whole.
    unsafe {
        let stdout = dtb_stdout_node(t.as_ptr());
        dtb_devices(t.as_ptr(), &mut |d| {
            let first = d.compatible.split(|&b| b == 0).next().unwrap();
            out.push((String::from_utf8(first.to_vec()).unwrap(), d.base, d.size, d.reg2, d.irq, stdout == Some(d.dt_node)));
        })
    }.expect("well formed");
    out
}

/// What the kernel reads of a TPM on a machine described by `tables`, whose `TPM2` is absent, sound and damaged.
pub fn tpm_told(tables: Vec<Vec<u8>>, tree: impl Fn(Vec<Vec<u8>>) -> Made) {
    // SAFETY: the tree is whole.
    let told = |t: &[u8]| unsafe { azos_dtb::dtb_leaves_out(t.as_ptr(), b"tpm") };
    let sound = table(b"TPM2", 52, &[(48, 4, 6)]);
    let mut damaged = sound.clone();
    damaged[40] ^= 1;
    let (t, gaps) = tree(tables.clone()).unwrap();
    assert!(!told(&t) && !gaps.contains(&&b"tpm"[..]));
    // SAFETY: as above.
    assert!(unsafe { azos_dtb::dtb_leaves_out(t.as_ptr(), b"power-button") }, "the reader reads the list");
    for tpm2 in [sound, damaged] {
        let mut v = tables.clone();
        v.push(tpm2);
        let (t, gaps) = tree(v).expect("a TPM2 table never refuses the boot");
        assert!(told(&t) && gaps.contains(&&b"tpm"[..]));
    }
}

/// Mutants `acpi-tpm-untold-arm`, `acpi-tpm-needs-a-sound-table`, `dtb-leaves-out-nothing`.
#[test]
fn arm_tpm2_table_is_told() {
    tpm_told(virt(), tree);
}

/// Every gap a machine can have at once fits. Mutant `acpi-gaps-too-few`.
#[test]
fn every_gap_fits() {
    let mut gaps = azos_uefi::describe::Gaps::default();
    let all: [&'static [u8]; 8] = [
        b"console-kind", b"psci", b"tpm", b"iommu-reserved-memory", b"iommu-kind", b"pci-id-maps", b"dma-coherence", b"pci-memory-windows",
    ];
    all.into_iter().chain(all).for_each(|name| gaps.add(name));
    assert_eq!(gaps.found(), all);
}

#[test]
fn kernel_reads_arm_machine() {
    let (t, gaps) = tree(virt()).unwrap();
    assert!(gaps.is_empty());
    let mut cpus = [0; 4];
    // SAFETY (this and the readers below): the tree is whole.
    assert_eq!(unsafe { dtb_cpu_regs(t.as_ptr(), &mut cpus) }, Some(2));
    assert_eq!(cpus[..2], [0, 0x1_0000_0100]);
    assert_eq!(devices(&t).into_iter().filter(|d| d.0.starts_with("arm")).collect::<Vec<_>>(), [
        ("arm,gic-v3-its".into(), 0x808_0000, 0x2_0000, None, 0, false),
        ("arm,gic-v3".into(), 0x800_0000, 0x1_0000, Some((0x80a_0000, 0xf6_0000)), 0, false),
        ("arm,pl011".into(), 0x900_0000, 0x1000, None, 33, true),
    ]);
    assert_eq!(unsafe { dtb_pl011_irq(t.as_ptr()) }, Some(Pl011Irq { base: 0x900_0000, intid: 33, edge: false }));
    assert_eq!(unsafe { dtb_cpu_line(t.as_ptr(), CpuLine::Pmu, 3) }, Some(LineId::Ppi(23)));
    let host = unsafe { dtb_pci_host(t.as_ptr()) }.unwrap();
    assert_eq!((host.ecam_base, host.mem32.unwrap().cpu_base), (0x40_1000_0000, 0x1000_0000));
    assert_eq!(prop(&t, b"arm,psci-0.2", b"method").unwrap(), b"hvc\0");
    let timer = |p| prop(&t, b"arm,armv8-timer", p).unwrap();
    assert_eq!(words(&timer(b"interrupts")), [1, 13, 4, 1, 14, 4, 1, 11, 4, 1, 10, 4]);
    assert_eq!(timer(b"interrupt-names"), b"sec-phys\0phys\0virt\0hyp-phys\0");
}

/// Canary `arm-conduit-swapped`: a call by the wrong one hangs the core.
#[test]
fn conduit_from_fadt() {
    let with = |boot| {
        let mut v = virt();
        v[2] = fadt(boot);
        let (t, gaps) = tree(v).unwrap();
        (prop(&t, b"arm,psci-0.2", b"method"), prop(&t, b"arm,armv8", b"enable-method").is_some(), gaps)
    };
    assert_eq!(with(1), (Some(b"smc\0".to_vec()), true, vec![]));
    assert_eq!(with(3), (Some(b"hvc\0".to_vec()), true, vec![]));
    // The conduit bit alone promises nothing.
    assert_eq!(with(2), (None, false, vec![&b"psci"[..]]));
}

/// Canary `arm-gicr-form-dropped`: firmware gives the redistributors as regions or CPU by CPU.
#[test]
fn both_redistributor_forms_read() {
    let gic = |entries: &[Vec<u8>]| {
        let mut v = virt();
        // No ITS here, so no table that maps messages to one.
        v.truncate(5);
        v[0] = madt(entries);
        let (t, _) = tree(v)?;
        let reg = words(&prop(&t, b"arm,gic-v3", b"reg").unwrap());
        assert_eq!(words(&prop(&t, b"arm,gic-v3", b"#redistributor-regions").unwrap()), [reg.len() as u32 / 4 - 1]);
        Ok::<_, &'static str>(reg.chunks_exact(4).skip(1).map(|c| (c[1], c[3])).collect::<Vec<_>>())
    };
    let own = [gicc(1, 1, 0x82_0000), gicc(1, 0, 0x80_0000), gicc(1, 2, 0xa0_0000), gicc(0, 3, 0xc0_0000)];
    let cpus = |version| [vec![gicd(version)], own.to_vec()].concat();
    assert_eq!(gic(&cpus(3)).unwrap(), [(0x80_0000, 0x4_0000), (0xa0_0000, 0x2_0000)]);
    // A GICv4 frame is twice as long, so these two touch.
    assert_eq!(gic(&[gicd(4), gicc(1, 0, 0x80_0000), gicc(1, 1, 0x84_0000)]).unwrap(), [(0x80_0000, 0x8_0000)]);
    let regions = [cpus(0), vec![gicr(0x200_0000, 0x10_0000), gicr(0x300_0000, 0x10_0000)]].concat();
    assert_eq!(gic(&regions).unwrap(), [(0x200_0000, 0x10_0000), (0x300_0000, 0x10_0000)]);
    assert!(gic(&[gicd(3), gicc(1, 0, 0)]).is_err(), "neither form");
}

#[test]
fn gicv2_described() {
    let mut v = virt();
    v.truncate(5);
    v[0] = madt(&[gicd(2), gicc(1, 0, 0)]);
    let (t, _) = tree(v).unwrap();
    assert!(devices(&t).contains(&("arm,cortex-a15-gic".into(), 0x800_0000, 0x1000, Some((0x801_0000, 0x2000)), 0, false)));
}

/// Canary `arm-table-guessed`: each of these stops the boot by name.
#[test]
fn unclear_tables_refused() {
    let gic = [gicd(3), gicr(0x80a_0000, 0xf6_0000)];
    let with = |cpu: Vec<u8>| madt(&[gic.to_vec(), vec![cpu]].concat());
    let mut damaged = gtdt(27, 0);
    damaged[64] ^= 1;
    for (which, t, why) in [
        (0, with(gicc(0, 0, 0)), "ACPI MADT: no enabled CPU"),
        (0, with(gicc(1, 1 << 31, 0)), "ACPI MADT: an MPIDR with more than its affinity"),
        (0, with(entry(0x0b, 40, &[(12, 4, 1)])), "ACPI MADT: a structure whose length is wrong"),
        (0, with(vec![0x0b, 200]), "ACPI MADT: a structure whose length is wrong"),
        (0, madt(&[gicc(1, 0, 0)]), "ACPI MADT: no GIC distributor"),
        (0, madt(&[gicd(5), gicc(1, 0, 0)]), "ACPI MADT: a GIC version the kernel does not drive"),
        (0, madt(&[gicd(3), gicc(1, 0, 0), gicr(RAM - 0x1_0000, 0x2_0000)]), "ACPI: a device window over RAM"),
        (1, gtdt(0, 0), "ACPI GTDT: no line for the virtual timer"),
        (1, gtdt(33, 0), "ACPI GTDT: no line for the virtual timer"),
        (1, damaged, "ACPI GTDT: damaged"),
        (1, sdt(b"SSDT", &[]), "ACPI GTDT: absent"),
        (2, table(b"FACP", 116, &[]), "ACPI FADT: too old to name the PSCI conduit"),
    ] {
        let mut v = virt();
        v[which] = t;
        assert_eq!(tree(v).err(), Some(why));
    }
}

#[test]
fn missing_console_and_windows_named() {
    let mut v = virt();
    v[3] = spcr(0x0e);
    let (t, gaps) = tree(v).unwrap();
    assert_eq!(gaps, [b"console-kind"]);
    // SAFETY: the tree is whole.
    assert_eq!(unsafe { dtb_stdout_node(t.as_ptr()) }, None);
    let mut v = virt();
    v[4] = table(b"MCFG", 60, &[(44, 8, 0x40_1000_0000), (52, 2, 3), (55, 1, 255)]);
    let (t, gaps) = tree(v).unwrap();
    assert_eq!(gaps, [b"pci-memory-windows"], "no root bridge for segment 3");
    // SAFETY: as above.
    assert_eq!(unsafe { dtb_pci_host(t.as_ptr()) }, None);
}
