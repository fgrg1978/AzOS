// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The ACPI tables of an arm machine (MADT, GTDT, FADT, IORT) as the nodes of a device tree: CPUs, GIC, ITS, PSCI,
//! timer, PMU, SMMU.
//! What the tables do not say plainly refuses the boot by name.

use azos_fdt_write::{unit, Fdt};

use crate::acpi::{le16, le32, le64, madt_each, PhysMem};
use crate::describe::{self, Banks, Console, Gaps, Machine};
use crate::iort::Iort;

/// As many as the kernel's GICv3 driver takes.
const MAX_REGIONS: usize = 16;
const GIC: u32 = 1;
const FRAME: u64 = 0x1_0000;

/// MADT structure types, and the bytes of each up to the last field read.
const GICC: (u8, usize) = (0x0b, 76);
const GICD: (u8, usize) = (0x0c, 24);
const GICR: (u8, usize) = (0x0e, 16);
const ITS: (u8, usize) = (0x0f, 20);

/// The enabled CPUs. One that is only online-capable needs firmware calls the kernel does not make.
fn cpus(madt: &[u8]) -> impl Iterator<Item = Result<&[u8], &'static str>> {
    madt_each(madt, GICC).filter(|e| !e.is_ok_and(|e| le32(e, 12) & 1 == 0))
}

/// The redistributors: what the MADT gives as regions, or else each CPU's own frames, joined where they touch.
struct Regions {
    r: [(u64, u64); MAX_REGIONS],
    n: usize,
}

impl Regions {
    fn add(&mut self, base: u64, len: u64) -> Result<(), &'static str> {
        let end = base.checked_add(len).ok_or("ACPI MADT: a redistributor that wraps")?;
        for r in &mut self.r[..self.n] {
            if r.0 + r.1 == base {
                r.1 += len;
                return Ok(());
            }
            if end == r.0 {
                *r = (base, r.1 + len);
                return Ok(());
            }
        }
        *self.r.get_mut(self.n).ok_or("ACPI MADT: more redistributor regions than the kernel holds")? = (base, len);
        self.n += 1;
        Ok(())
    }

    /// `version` is the GICD's: a GICv4 frame is twice a GICv3 one.
    fn read(madt: &[u8], version: u8) -> Result<Regions, &'static str> {
        let mut out = Regions { r: [(0, 0); MAX_REGIONS], n: 0 };
        for e in madt_each(madt, GICR) {
            let e = e?;
            out.add(le64(e, 4), le32(e, 12) as u64)?;
        }
        if out.n == 0 {
            for e in cpus(madt) {
                let base = le64(e?, 60);
                if base == 0 {
                    return Err("ACPI MADT: a CPU with no redistributor");
                }
                out.add(base, if version == 4 { 4 * FRAME } else { 2 * FRAME })?;
            }
        }
        Ok(out)
    }
}

/// `<type number flags>` of a GSI. SGIs, special and extended ones are `None`.
fn specifier(gsi: u32, flags: u32) -> Option<[u32; 3]> {
    match gsi {
        16..=31 => Some([1, gsi - 16, flags]),
        32..=1019 => Some([0, gsi - 32, flags]),
        _ => None,
    }
}

/// The trigger of a specifier from ACPI's flags: bit 0 is edge, bit 1 active low.
const fn trigger(acpi: u32) -> u32 {
    match acpi & 3 {
        0 => 4,
        1 => 1,
        2 => 8,
        _ => 2,
    }
}

fn cpu_nodes(f: &mut Fdt<'_>, madt: &[u8], psci: bool) -> Result<(), &'static str> {
    /// Aff3 and Aff2 to Aff0 of an MPIDR.
    const AFFINITY: u64 = 0xff_00ff_ffff;
    f.begin(b"cpus");
    f.u32("#address-cells", 2);
    f.u32("#size-cells", 0);
    let mut any = false;
    for e in cpus(madt) {
        let mpidr = le64(e?, 68);
        if mpidr & !AFFINITY != 0 {
            return Err("ACPI MADT: an MPIDR with more than its affinity");
        }
        any = true;
        f.begin(unit("cpu", mpidr).bytes());
        f.str("device_type", b"cpu");
        f.str("compatible", b"arm,armv8");
        f.cells("reg", &[(mpidr >> 32) as u32, mpidr as u32]);
        if psci {
            f.str("enable-method", b"psci");
        }
        f.end();
    }
    f.end();
    if any { Ok(()) } else { Err("ACPI MADT: no enabled CPU") }
}

fn gic_nodes(f: &mut Fdt<'_>, madt: &[u8], banks: &Banks) -> Result<(), &'static str> {
    let d = madt_each(madt, GICD).next().ok_or("ACPI MADT: no GIC distributor")??;
    let (gicd, version) = (le64(d, 8), d[20]);
    let hi_lo = |v: u64| [(v >> 32) as u32, v as u32];
    if version == 2 {
        let gicc = le64(cpus(madt).next().ok_or("ACPI MADT: no enabled CPU")??, 32);
        banks.device(gicd, 0x1000)?;
        banks.device(gicc, 0x2000)?;
        f.begin(unit("intc", gicd).bytes());
        f.str("compatible", b"arm,cortex-a15-gic");
        let ([a, b], [c, d]) = (hi_lo(gicd), hi_lo(gicc));
        f.cells("reg", &[a, b, 0, 0x1000, c, d, 0, 0x2000]);
        controller(f);
        f.end();
        return Ok(());
    }
    // 0 is a GIC whose version is only in its registers: a redistributor says it is no older than 3.
    let regions = match version {
        0 | 3 | 4 => Regions::read(madt, version)?,
        _ => return Err("ACPI MADT: a GIC version the kernel does not drive"),
    };
    let mut reg = [0u32; 4 * (1 + MAX_REGIONS)];
    for (cells, &(base, len)) in reg.chunks_exact_mut(4).zip([(gicd, FRAME)].iter().chain(&regions.r[..regions.n])) {
        banks.device(base, len)?;
        cells[..2].copy_from_slice(&hi_lo(base));
        cells[2..].copy_from_slice(&hi_lo(len));
    }
    f.begin(unit("intc", gicd).bytes());
    f.str("compatible", b"arm,gic-v3");
    f.cells("reg", &reg[..4 * (1 + regions.n)]);
    f.u32("#redistributor-regions", regions.n as u32);
    controller(f);
    f.u32("#address-cells", 2);
    f.u32("#size-cells", 2);
    f.flag("ranges");
    for (i, e) in madt_each(madt, ITS).enumerate() {
        let base = le64(e?, 8);
        banks.device(base, 2 * FRAME)?;
        f.begin(unit("its", base).bytes());
        f.str("compatible", b"arm,gic-v3-its");
        f.reg(base, 2 * FRAME);
        f.flag("msi-controller");
        f.u32("#msi-cells", 1);
        f.u32("phandle", GIC + 1 + i as u32);
        f.end();
    }
    f.end();
    Ok(())
}

/// The phandle of the ITS the tables number `id`.
fn its_handle(madt: &[u8], id: u32) -> Result<u32, &'static str> {
    for (i, e) in madt_each(madt, ITS).enumerate() {
        if le32(e?, 4) == id {
            return Ok(GIC + 1 + i as u32);
        }
    }
    Err("ACPI IORT: an ITS the MADT does not have")
}

fn controller(f: &mut Fdt<'_>) {
    f.flag("interrupt-controller");
    f.u32("#interrupt-cells", 3);
    f.u32("phandle", GIC);
}

fn interrupts(f: &mut Fdt<'_>, cells: &[u32]) {
    f.u32("interrupt-parent", GIC);
    f.cells("interrupts", cells);
}

/// The EL1 and EL2 timers' lines. The kernel runs on the virtual one.
fn timer_node(f: &mut Fdt<'_>, t: &[u8]) -> Result<(), &'static str> {
    if t.len() < 80 {
        return Err("ACPI GTDT: too short");
    }
    let (mut cells, mut names, mut n) = ([0u32; 12], [&b""[..]; 4], 0);
    let mut virt = false;
    for (at, name) in [(48, &b"sec-phys"[..]), (56, &b"phys"[..]), (64, &b"virt"[..]), (72, &b"hyp-phys"[..])] {
        let line = specifier(le32(t, at), trigger(le32(t, at + 4))).filter(|s| s[0] == 1);
        let Some(line) = line else { continue };
        virt |= name == b"virt";
        cells[3 * n..3 * n + 3].copy_from_slice(&line);
        names[n] = name;
        n += 1;
    }
    if !virt {
        return Err("ACPI GTDT: no line for the virtual timer");
    }
    f.begin(b"timer");
    f.str("compatible", b"arm,armv8-timer");
    interrupts(f, &cells[..3 * n]);
    f.strings("interrupt-names", &names[..n]);
    if le32(t, 68) & 4 != 0 {
        f.flag("always-on");
    }
    f.end();
    Ok(())
}

/// Only an overflow line that is one PPI on every CPU: the kernel reads no other.
fn pmu_node(f: &mut Fdt<'_>, madt: &[u8]) -> Result<(), &'static str> {
    let mut line = None;
    for e in cpus(madt) {
        let e = e?;
        let own = (le32(e, 20), le32(e, 12) >> 1 & 1);
        if *line.get_or_insert(own) != own {
            return Ok(());
        }
    }
    let ppi = line.and_then(|(gsi, edge)| specifier(gsi, trigger(edge))).filter(|s| s[0] == 1);
    if let Some(cells) = ppi {
        f.begin(b"pmu");
        f.str("compatible", b"arm,armv8-pmuv3");
        interrupts(f, &cells);
        f.end();
    }
    Ok(())
}

/// `method` of the PSCI node, `None` when the firmware has no PSCI: the machine then runs on one CPU and does not power off.
fn psci(fadt: &[u8]) -> Result<Option<&'static [u8]>, &'static str> {
    // ARM_BOOT_ARCH, since ACPI 5.1. A shorter table cannot say, and a call by the wrong conduit hangs the core.
    if fadt.len() < 131 {
        return Err("ACPI FADT: too old to name the PSCI conduit");
    }
    Ok(match le16(fadt, 129) & 3 {
        1 => Some(&b"smc"[..]),
        3 => Some(&b"hvc"[..]),
        _ => None,
    })
}

/// The whole tree in `out`: its size, and what the kernel will not learn from it.
pub fn tree<M: PhysMem>(m: &Machine<'_, M>, out: &mut [u8]) -> Result<(usize, Gaps), &'static str> {
    let tables = m.tables()?;
    let banks = Banks::read(m.map, m.stride).map_err(|_| "a memory map with no RAM, or with more banks than the kernel holds")?;
    let madt = tables.find(b"APIC", "ACPI MADT: damaged")?.ok_or("ACPI MADT: absent")?;
    let gtdt = tables.find(b"GTDT", "ACPI GTDT: damaged")?.ok_or("ACPI GTDT: absent")?;
    let fadt = tables.find(b"FACP", "ACPI FADT: damaged")?.ok_or("ACPI FADT: absent")?;
    let iort = tables.find(b"IORT", "ACPI IORT: damaged")?.map(Iort::new).transpose()?;
    let mut gaps = Gaps::default();
    let console = Console::read(tables.find(b"SPCR", "ACPI SPCR: damaged")?, &mut gaps)?;
    let conduit = psci(fadt)?;
    if conduit.is_none() {
        gaps.add(b"psci");
    }
    tables.tpm(&mut gaps);

    let mut fdt = Fdt::new(out);
    let f = &mut fdt;
    describe::root(f, &[b"azos,acpi-machine"]);
    banks.nodes(f);
    if let Some(method) = conduit {
        f.begin(b"psci");
        f.strings("compatible", &[b"arm,psci-1.0", b"arm,psci-0.2"]);
        f.str("method", method);
        f.end();
    }
    cpu_nodes(f, madt, conduit.is_some())?;
    gic_nodes(f, madt, &banks)?;
    timer_node(f, gtdt)?;
    pmu_node(f, madt)?;
    if let Some(c) = &console {
        c.node(f, &banks, |f, gsi| {
            interrupts(f, &specifier(gsi, 4).filter(|s| s[0] == 0).ok_or("ACPI SPCR: an interrupt that is no SPI")?);
            Ok(())
        })?;
    }
    if let Some(iort) = &iort {
        // An SMMU's lines are pulses.
        iort.units(f, &banks, &mut gaps, |gsi| specifier(gsi, 1).filter(|s| s[0] == 0), GIC)?;
    }
    describe::pci(f, m, &tables, &banks, &mut gaps, |f, segment, gaps| match &iort {
        Some(iort) => iort.bridge(f, segment, gaps, |id| its_handle(madt, id)),
        None => {
            gaps.add(b"pci-id-maps");
            Ok(())
        }
    })?;
    describe::chosen(f, m.rsdp, console.as_ref(), &gaps);
    Ok((describe::finish(fdt)?, gaps))
}
