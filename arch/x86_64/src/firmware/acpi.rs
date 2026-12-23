// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! RSDP, then the XSDT or the RSDT, then MADT, HPET, MCFG, FADT, DMAR, IVRS, PPTT, SRAT, and SLIT. AML is not interpreted.
//! A bad checksum or a bad length is counted and the table is skipped.

/// `len` bytes at `pa`, or `None` where that range is not mapped. On the kernel side this is the boot identity map.
pub trait PhysMem {
    fn read(&self, pa: u64, len: usize) -> Option<&[u8]>;
}

/// Entries past these caps are counted in the matching `*_skipped` field.
pub const MAX_LAPICS: usize = 256;
pub const MAX_IOAPICS: usize = 8;
pub const MAX_ISOS: usize = 16;
pub const MAX_LAPIC_NMIS: usize = 8;
pub const MAX_MCFG: usize = 4;
pub const MAX_TABLES: usize = 32;
/// How many IOMMU units, and how many reserved or unity-mapped regions, are kept from one table.
pub const MAX_IOMMUS: usize = 8;
/// Page rounding overflows if `(base & 0xFFF) + len + 0xFFF` or `base + len + 0xFFF` does.
const fn rounds_to_pages(base: u64, len: u64) -> bool {
    if cfg!(feature = "x86-region-round-canary") {
        return base.checked_add(len).is_some();
    }
    match (base.checked_add(len), (base & 0xFFF).checked_add(len)) {
        (Some(end), Some(head)) => end.checked_add(0xFFF).is_some() && head.checked_add(0xFFF).is_some(),
        _ => false,
    }
}

pub const MAX_IOMMU_REGIONS: usize = 8;
/// No real table is this large. A bigger length means the header is corrupt.
pub const MAX_TABLE_LEN: usize = 1 << 20;

const SDT_HEADER_LEN: usize = 36;

fn le16(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}
fn le32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}
fn le64(b: &[u8], o: usize) -> u64 {
    le32(b, o) as u64 | (le32(b, o + 4) as u64) << 32
}

/// ACPI's checksum is an 8-bit sum. It comes out zero.
pub fn checksum_ok(b: &[u8]) -> bool {
    b.iter().fold(0u8, |a, &x| a.wrapping_add(x)) == 0
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AcpiError {
    /// No `RSD PTR ` at the given address, and the EBDA / BIOS scan found none either.
    NoRsdp,
    /// The RSDP checksum did not come out zero.
    BadRsdp,
    /// The root table could not be read, or its checksum failed.
    BadRoot,
}

/// One enabled LAPIC or x2APIC. Disabled entries are not stored.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Cpu {
    pub apic_id: u32,
    pub uid: u32,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct IoApic {
    pub id: u8,
    pub addr: u64,
    pub gsi_base: u32,
}

/// ISA IRQ `source` is delivered on `gsi` instead.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Iso {
    pub bus: u8,
    pub source: u8,
    pub gsi: u32,
    /// MPS INTI flags. Bits 1:0 are polarity (01 high, 11 low). Bits 3:2 are trigger (01 edge, 11 level). 00 keeps the bus default.
    pub flags: u16,
}

impl Iso {
    pub const fn active_low(&self) -> Option<bool> {
        match self.flags & 0b11 {
            0b01 => Some(false),
            0b11 => Some(true),
            _ => None,
        }
    }
    pub const fn level(&self) -> Option<bool> {
        match (self.flags >> 2) & 0b11 {
            0b01 => Some(false),
            0b11 => Some(true),
            _ => None,
        }
    }
}

/// `uid` of `0xFF` or `0xFFFF_FFFF` applies to every CPU.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct LapicNmi {
    pub uid: u32,
    pub lint: u8,
    pub flags: u16,
}

#[derive(Clone, Copy, Debug)]
pub struct Madt {
    /// Address from the MADT header, replaced when a 64-bit override entry is present.
    pub lapic_addr: u64,
    /// Bit 0 is PCAT_COMPAT: the machine has dual 8259s, and they have to be masked.
    pub flags: u32,
    pub cpus: [Cpu; MAX_LAPICS],
    pub n_cpus: usize,
    pub cpus_skipped: usize,
    pub ioapics: [IoApic; MAX_IOAPICS],
    pub n_ioapics: usize,
    pub isos: [Iso; MAX_ISOS],
    pub n_isos: usize,
    pub nmis: [LapicNmi; MAX_LAPIC_NMIS],
    pub n_nmis: usize,
    /// An entry's length was too short, or the entry ran past the end of the table.
    pub malformed: usize,
}

impl Madt {
    pub const EMPTY: Madt = Madt {
        lapic_addr: 0,
        flags: 0,
        cpus: [Cpu { apic_id: 0, uid: 0 }; MAX_LAPICS],
        n_cpus: 0,
        cpus_skipped: 0,
        ioapics: [IoApic { id: 0, addr: 0, gsi_base: 0 }; MAX_IOAPICS],
        n_ioapics: 0,
        isos: [Iso { bus: 0, source: 0, gsi: 0, flags: 0 }; MAX_ISOS],
        n_isos: 0,
        nmis: [LapicNmi { uid: 0, lint: 0, flags: 0 }; MAX_LAPIC_NMIS],
        n_nmis: 0,
        malformed: 0,
    };

    pub fn cpus(&self) -> &[Cpu] {
        &self.cpus[..self.n_cpus]
    }
    pub fn ioapics(&self) -> &[IoApic] {
        &self.ioapics[..self.n_ioapics]
    }
    pub fn isos(&self) -> &[Iso] {
        &self.isos[..self.n_isos]
    }
    pub fn nmis(&self) -> &[LapicNmi] {
        &self.nmis[..self.n_nmis]
    }

    pub fn iso_for(&self, irq: u8) -> Option<Iso> {
        self.isos().iter().copied().find(|o| o.bus == 0 && o.source == irq)
    }

    fn add_cpu(&mut self, apic_id: u32, uid: u32) {
        if self.cpus().iter().any(|c| c.apic_id == apic_id) {
            return; // one CPU listed both as a LAPIC and as an x2APIC
        }
        if self.n_cpus < MAX_LAPICS {
            self.cpus[self.n_cpus] = Cpu { apic_id, uid };
            self.n_cpus += 1;
        } else {
            self.cpus_skipped += 1;
        }
    }

    /// Moves the boot CPU to index 0. Later slots stay in table order. Returns `false` when that id is not listed.
    pub fn boot_cpu_first(&mut self, apic_id: u32) -> bool {
        let Some(i) = self.cpus().iter().position(|c| c.apic_id == apic_id) else {
            return false;
        };
        let bsp = self.cpus[i];
        let mut j = i;
        while j > 0 {
            self.cpus[j] = self.cpus[j - 1];
            j -= 1;
        }
        self.cpus[0] = bsp;
        true
    }
}

pub fn parse_madt(t: &[u8], out: &mut Madt) {
    out.n_cpus = 0;
    out.cpus_skipped = 0;
    out.n_ioapics = 0;
    out.n_isos = 0;
    out.n_nmis = 0;
    out.malformed = 0;
    if t.len() < SDT_HEADER_LEN + 8 {
        out.malformed += 1;
        return;
    }
    out.lapic_addr = le32(t, 36) as u64;
    out.flags = le32(t, 40);
    let mut o = SDT_HEADER_LEN + 8;
    while o + 2 <= t.len() {
        let kind = t[o];
        let len = t[o + 1] as usize;
        if len < 2 || o + len > t.len() {
            out.malformed += 1;
            break;
        }
        let e = &t[o..o + len];
        match (kind, len) {
            // Local APIC: ACPI uid, APIC id, flags. Bit 0 set means the CPU is enabled.
            (0, 8..) => {
                if le32(e, 4) & 1 != 0 {
                    out.add_cpu(e[3] as u32, e[2] as u32);
                }
            }
            // I/O APIC.
            (1, 12..) => {
                if out.n_ioapics < MAX_IOAPICS {
                    out.ioapics[out.n_ioapics] = IoApic { id: e[2], addr: le32(e, 4) as u64, gsi_base: le32(e, 8) };
                    out.n_ioapics += 1;
                }
            }
            // Interrupt Source Override: an ISA IRQ is delivered on a GSI.
            (2, 10..) => {
                if out.n_isos < MAX_ISOS {
                    out.isos[out.n_isos] = Iso { bus: e[2], source: e[3], gsi: le32(e, 4), flags: le16(e, 8) };
                    out.n_isos += 1;
                }
            }
            // Local APIC NMI: uid (`0xFF` means every CPU), flags, LINT#.
            (4, 6..) => {
                if out.n_nmis < MAX_LAPIC_NMIS {
                    let uid = if e[2] == 0xFF { u32::MAX } else { e[2] as u32 };
                    out.nmis[out.n_nmis] = LapicNmi { uid, flags: le16(e, 3), lint: e[5] };
                    out.n_nmis += 1;
                }
            }
            // Local APIC address override. Replaces the 32-bit address in the header.
            (5, 12..) => out.lapic_addr = le64(e, 4),
            // Local x2APIC: id, flags, ACPI uid. Bit 0 of the flags is the enable.
            (9, 16..) => {
                if le32(e, 8) & 1 != 0 {
                    out.add_cpu(le32(e, 4), le32(e, 12));
                }
            }
            // Local x2APIC NMI: flags, ACPI uid, LINT#.
            (0xA, 12..) => {
                if out.n_nmis < MAX_LAPIC_NMIS {
                    out.nmis[out.n_nmis] = LapicNmi { uid: le32(e, 4), flags: le16(e, 2), lint: e[8] };
                    out.n_nmis += 1;
                }
            }
            (0 | 1 | 2 | 4 | 5 | 9 | 0xA, _) => out.malformed += 1,
            _ => {}
        }
        o += len;
    }
}

/// HPET event timer. `addr` is the MMIO base of the register block.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Hpet {
    pub addr: u64,
    pub number: u8,
    pub min_tick: u16,
}

pub fn parse_hpet(t: &[u8]) -> Option<Hpet> {
    if t.len() < 56 {
        return None;
    }
    // The base-address GAS starts at offset 40. Space id 0 is system memory.
    if t[40] != 0 {
        return None;
    }
    let addr = le64(t, 44);
    if addr == 0 {
        return None;
    }
    Some(Hpet { addr, number: t[52], min_tick: le16(t, 53) })
}

/// ECAM window covering one PCI segment.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct McfgEntry {
    pub base: u64,
    pub segment: u16,
    pub bus_start: u8,
    pub bus_end: u8,
}

impl McfgEntry {
    /// Each bus occupies 1 MiB of ECAM.
    pub const fn size(&self) -> u64 {
        (self.bus_end as u64 - self.bus_start as u64 + 1) << 20
    }
}

pub fn parse_mcfg(t: &[u8], out: &mut [McfgEntry]) -> usize {
    let mut n = 0;
    let mut o = SDT_HEADER_LEN + 8;
    while o + 16 <= t.len() && n < out.len() {
        let e = McfgEntry { base: le64(t, o), segment: le16(t, o + 8), bus_start: t[o + 10], bus_end: t[o + 11] };
        if e.base != 0 && e.bus_end >= e.bus_start {
            out[n] = e;
            n += 1;
        }
        o += 16;
    }
    n
}

/// Memory ranges kept from the SRAT, and localities kept from the SLIT. Past them the ranges are counted in `mem_skipped`, and a locality numbered past the cap has the default distance.
pub const MAX_SRAT_MEM: usize = 64;
pub const MAX_SLIT: usize = 64;
/// Enabled CPUs kept from the SRAT; past it they are counted in `cpu_skipped`.
pub const MAX_SRAT_CPU: usize = 256;

/// The CPU with `apic_id` (LAPIC or x2APIC id) belongs to proximity domain `domain`.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct CpuAffinity {
    pub apic_id: u32,
    pub domain: u32,
}

/// A range of memory that belongs to proximity domain `domain`.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct MemAffinity {
    pub base: u64,
    pub len: u64,
    pub domain: u32,
}

/// The enabled memory ranges and CPUs of the SRAT.
#[derive(Clone, Copy, Debug)]
pub struct Srat {
    mem: [MemAffinity; MAX_SRAT_MEM],
    n_mem: usize,
    pub mem_skipped: usize,
    cpu: [CpuAffinity; MAX_SRAT_CPU],
    n_cpu: usize,
    pub cpu_skipped: usize,
}

impl Srat {
    pub const EMPTY: Srat = Srat {
        mem: [MemAffinity { base: 0, len: 0, domain: 0 }; MAX_SRAT_MEM],
        n_mem: 0,
        mem_skipped: 0,
        cpu: [CpuAffinity { apic_id: 0, domain: 0 }; MAX_SRAT_CPU],
        n_cpu: 0,
        cpu_skipped: 0,
    };

    pub fn memory(&self) -> &[MemAffinity] {
        &self.mem[..self.n_mem]
    }

    pub fn cpus(&self) -> &[CpuAffinity] {
        &self.cpu[..self.n_cpu]
    }

    /// The domain the SRAT gives the CPU with `apic_id`.
    pub fn domain_of_cpu(&self, apic_id: u32) -> Option<u32> {
        self.cpus().iter().find(|c| c.apic_id == apic_id).map(|c| c.domain)
    }
}

/// SRAT: 36-byte header, 12 reserved bytes, then structures of `type, length, ...`. Type 1 is a memory range (40 bytes), type 0 a LAPIC (16 bytes) and type 2 an x2APIC (24 bytes) affinity; flag bit 0 says it is enabled.
/// Any other type is skipped by its length. A length under 2, a structure that runs past the table, or a short memory, LAPIC or x2APIC structure means the table is not read whole: `false`, nothing is kept.
pub fn parse_srat(t: &[u8], out: &mut Srat) -> bool {
    out.n_mem = 0;
    out.mem_skipped = 0;
    out.n_cpu = 0;
    out.cpu_skipped = 0;
    let whole = srat_walk(t, out);
    if !whole {
        out.n_mem = 0;
        out.n_cpu = 0;
    }
    whole && out.n_mem != 0
}

fn srat_walk(t: &[u8], out: &mut Srat) -> bool {
    const FIRST: usize = SDT_HEADER_LEN + 12;
    const MEMORY: u8 = 1;
    const MEMORY_LEN: usize = 40;
    const ENABLED: u32 = 1;
    const LAPIC: u8 = 0;
    const LAPIC_LEN: usize = 16;
    const X2APIC: u8 = 2;
    const X2APIC_LEN: usize = 24;
    if t.len() < FIRST {
        return false;
    }
    let mut o = FIRST;
    while o < t.len() {
        if o + 2 > t.len() {
            return false;
        }
        let (kind, len) = (t[o], t[o + 1] as usize);
        if len < 2 || (o + len > t.len() && !cfg!(feature = "x86-srat-length-canary")) {
            return false;
        }
        if kind == LAPIC || (kind == X2APIC && !cfg!(feature = "x86-srat-x2apic-canary")) {
            let need = if kind == LAPIC { LAPIC_LEN } else { X2APIC_LEN };
            if len < need {
                return false;
            }
            let (flags, cpu) = if kind == LAPIC {
                // Domain bits 7:0 at byte 2, 31:8 at bytes 9 to 11.
                let domain = t[o + 2] as u32 | (t[o + 9] as u32) << 8 | (t[o + 10] as u32) << 16 | (t[o + 11] as u32) << 24;
                (le32(t, o + 4), CpuAffinity { apic_id: t[o + 3] as u32, domain })
            } else {
                (le32(t, o + 12), CpuAffinity { apic_id: le32(t, o + 8), domain: le32(t, o + 4) })
            };
            if flags & ENABLED != 0 {
                if out.n_cpu < MAX_SRAT_CPU {
                    out.cpu[out.n_cpu] = cpu;
                    out.n_cpu += 1;
                } else {
                    out.cpu_skipped += 1;
                }
            }
        }
        if kind == MEMORY {
            if len < MEMORY_LEN {
                return false;
            }
            let (domain, base, size, flags) = (le32(t, o + 2), le64(t, o + 8), le64(t, o + 16), le32(t, o + 28));
            if flags & ENABLED != 0 && size != 0 {
                if out.n_mem < MAX_SRAT_MEM {
                    out.mem[out.n_mem] = MemAffinity { base, len: size, domain };
                    out.n_mem += 1;
                } else {
                    out.mem_skipped += 1;
                }
            }
        }
        o += len;
    }
    true
}

/// The SLIT matrix: `dist[i][j]` is the distance from locality `i` to locality `j`, which are proximity domain numbers.
#[derive(Clone, Copy, Debug)]
pub struct Slit {
    dist: [[u8; MAX_SLIT]; MAX_SLIT],
    /// Localities kept (the table's count, up to [`MAX_SLIT`]).
    pub n: usize,
    /// Localities the table has.
    pub localities: u64,
}

impl Slit {
    pub const EMPTY: Slit = Slit { dist: [[0; MAX_SLIT]; MAX_SLIT], n: 0, localities: 0 };

    pub fn distance(&self, from: usize, to: usize) -> Option<u8> {
        (from < self.n && to < self.n).then(|| self.dist[from][to])
    }
}

/// SLIT: 36-byte header, the locality count `N` (8 bytes), then `N * N` distance bytes. A table shorter than that is not read whole: `false`.
pub fn parse_slit(t: &[u8], out: &mut Slit) -> bool {
    out.n = 0;
    out.localities = 0;
    const HEAD: usize = SDT_HEADER_LEN + 8;
    if t.len() < HEAD {
        return false;
    }
    let n = le64(t, SDT_HEADER_LEN);
    let Some(cells) = n.checked_mul(n).and_then(|c| usize::try_from(c).ok()) else {
        return false;
    };
    if n == 0 || cells > t.len() - HEAD {
        return false;
    }
    let n = n as usize;
    let keep = n.min(MAX_SLIT);
    for i in 0..keep {
        for j in 0..keep {
            out.dist[i][j] = t[HEAD + i * n + j];
        }
    }
    out.n = keep;
    out.localities = n as u64;
    true
}

/// Generic Address Structure, the form used for the 8-bit RESET_REG and SLEEP_CONTROL_REG.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Gas {
    /// 0 is system memory, 1 is system I/O, 2 is PCI configuration space.
    pub space: u8,
    /// 0 means the register is not implemented.
    pub addr: u64,
}

impl Gas {
    pub const MEMORY: u8 = 0;
    pub const IO: u8 = 1;
    pub const PCI_CONFIG: u8 = 2;

    fn at(t: &[u8], o: usize) -> Gas {
        Gas { space: t[o], addr: le64(t, o + 4) }
    }
}

/// What power-off and reset need from the FADT: reset, PM1, sleep control, the SMI command, the DSDT, and `\_S5`.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Fadt {
    /// Header byte 8. `IAPC_BOOT_ARCH` is only present from revision 2 on.
    pub revision: u8,
    /// I/O port. `X_PM1x_CNT_BLK` when that GAS is system I/O, otherwise `PM1x_CNT_BLK`. 0 means none.
    pub pm1a_cnt: u32,
    pub pm1b_cnt: u32,
    /// Port written to raise SCI_EN while the chipset is still in legacy mode. 0 means there is no such port.
    pub smi_cmd: u32,
    pub acpi_enable: u8,
    /// Bit 0 legacy devices, bit 1 the 8042, bit 5 no CMOS RTC. Stays 0 when the revision is below 2 or the table is short.
    pub iapc_boot_arch: u16,
    /// CMOS index of the RTC century byte. 0 means the firmware did not name one.
    pub century: u8,
    /// Bit 10 is RESET_REG_SUP. Bit 20 is HW_REDUCED_ACPI.
    pub flags: u32,
    /// RESET_REG. `reset_value` is the byte written to it.
    pub reset: Gas,
    pub reset_value: u8,
    /// ACPI 5.0 and later. How a machine with no PM1 blocks enters a sleep state.
    pub sleep_ctl: Gas,
    /// `X_DSDT` when that field is non-zero, otherwise the legacy `DSDT`. 0 means no DSDT.
    pub dsdt: u64,
    /// SLP_TYPa and SLP_TYPb from [`find_s5`]. `None` when the DSDT has no plain `\_S5` package.
    pub s5: Option<(u8, u8)>,
    /// `X_PM_TMR_BLK` when that GAS is system I/O, otherwise `PM_TMR_BLK`. 0 means no timer. The counter runs at 3.579545 MHz in every C-state.
    pub pm_tmr_port: u16,
    /// TMR_VAL_EXT (flag bit 8): the counter is 32 bits. Otherwise it is 24.
    pub pm_tmr_wide: bool,
}

impl Fadt {
    /// `IAPC_BOOT_ARCH` bit 1, which exists from revision 2. HW_REDUCED (`flags` bit 20) has no 8042. A revision below 2 is a PC AT.
    pub const fn has_8042(&self) -> bool {
        if self.flags & FADT_HW_REDUCED != 0 {
            return false;
        }
        self.revision < 2 || self.iapc_boot_arch & 0b10 != 0
    }

    /// `IAPC_BOOT_ARCH` bit 5 (ACPI 5.0A). That bit covers ports `0x70` and `0x71`.
    pub const fn no_cmos_rtc(&self) -> bool {
        self.iapc_boot_arch & FADT_BOOT_NO_CMOS_RTC != 0
    }

    /// Accepts `0x0E..=0x7F`. Indexes `0x00..=0x0D` are the clock. Bit 7 of the index is the NMI mask.
    pub const fn century_register(&self) -> Option<u8> {
        match self.century {
            c @ 0x0E..=0x7F => Some(c),
            _ => None,
        }
    }
}

/// `IAPC_BOOT_ARCH` bit 5, CMOS RTC Not Present.
pub const FADT_BOOT_NO_CMOS_RTC: u16 = 1 << 5;

/// FADT flag RESET_REG_SUP. The firmware implemented RESET_REG.
pub const FADT_RESET_REG_SUP: u32 = 1 << 10;
/// FADT flag HW_REDUCED_ACPI. No PM1 blocks and no legacy devices.
pub const FADT_HW_REDUCED: u32 = 1 << 20;

pub fn parse_fadt(t: &[u8]) -> Option<Fadt> {
    if t.len() < 116 {
        return None;
    }
    let mut f = Fadt {
        revision: t[8],
        dsdt: le32(t, 40) as u64,
        smi_cmd: le32(t, 48),
        acpi_enable: t[52],
        pm1a_cnt: le32(t, 64),
        pm1b_cnt: le32(t, 68),
        flags: le32(t, 112),
        ..Fadt::default()
    };
    // CENTURY sits at byte 108 and has been there since ACPI 1.0. Zero means the firmware named no register.
    f.century = t[108];
    if f.revision >= 2 && t.len() >= 111 {
        f.iapc_boot_arch = le16(t, 109);
    }
    if t.len() >= 129 {
        f.reset = Gas::at(t, 116);
        f.reset_value = t[128];
    }
    // X_DSDT at byte 140 (ACPI 2.0 and later) replaces the legacy pointer when it is non-zero.
    if t.len() >= 148 && le64(t, 140) != 0 {
        f.dsdt = le64(t, 140);
    }
    // X_PM1a_CNT_BLK at 172, X_PM1b_CNT_BLK at 184. A system-I/O GAS wins.
    // A memory GAS is not driven from here, so the legacy port is left alone.
    for (o, port) in [(172, &mut f.pm1a_cnt), (184, &mut f.pm1b_cnt)] {
        if t.len() >= o + 12 {
            let g = Gas::at(t, o);
            if g.space == Gas::IO && g.addr != 0 && g.addr <= 0xFFFF {
                *port = g.addr as u32;
            }
        }
    }
    // SLEEP_CONTROL_REG at byte 244 (ACPI 5.0 and later).
    if t.len() >= 256 {
        f.sleep_ctl = Gas::at(t, 244);
    }
    f.pm_tmr_wide = f.flags & (1 << 8) != 0;
    // PM_TMR_BLK at 76 is an I/O port. PM_TMR_LEN at 91 is 4 when the timer exists.
    if t.len() > 91 && t[91] == 4 {
        let blk = le32(t, 76);
        if blk != 0 && blk <= 0xFFFF {
            f.pm_tmr_port = blk as u16;
        }
    }
    // X_PM_TMR_BLK (GAS at 208, ACPI 3.0 and later) wins when it is system I/O.
    // A memory GAS is not read, and in that case the legacy port is dropped too.
    if t.len() >= 220 && le64(t, 212) != 0 {
        f.pm_tmr_port = if t[208] == 1 && le64(t, 212) <= 0xFFFF { le64(t, 212) as u16 } else { 0 };
    }
    Some(f)
}

/// AML opcodes the `\_S5` scan knows how to read (ACPI §20.2).
const AML_ZERO: u8 = 0x00;
const AML_ONE: u8 = 0x01;
const AML_NAME: u8 = 0x08;
const AML_BYTE: u8 = 0x0A;
const AML_WORD: u8 = 0x0B;
const AML_DWORD: u8 = 0x0C;
const AML_QWORD: u8 = 0x0E;
const AML_PACKAGE: u8 = 0x12;
const AML_ROOT: u8 = b'\\';

/// First `Name (_S5, Package)` made of integer constants. A `Method`, a `DefVarPackage`, or a name element returns `None`.
/// A value that does not fit in SLP_TYP's 3 bits is refused. When both arms of an `If` match, the first arm wins.
pub fn find_s5(dsdt: &[u8]) -> Option<(u8, u8)> {
    let body = dsdt.get(SDT_HEADER_LEN..)?;
    let mut i = 0;
    while i + 4 <= body.len() {
        if &body[i..i + 4] == b"_S5_" {
            let named = match i {
                0 => false,
                1 => body[0] == AML_NAME,
                _ => body[i - 1] == AML_NAME || (body[i - 1] == AML_ROOT && body[i - 2] == AML_NAME),
            };
            if named {
                if let Some(v) = s5_package(&body[i + 4..]) {
                    return Some(v);
                }
            }
        }
        i += 1;
    }
    None
}

/// `PackageOp`, then `PkgLength`, then `NumElements`, sitting right after the name.
fn s5_package(b: &[u8]) -> Option<(u8, u8)> {
    if *b.first()? != AML_PACKAGE {
        return None;
    }
    // PkgLength: bits 7:6 of the lead byte are how many length bytes follow it.
    let extra = (*b.get(1)? >> 6) as usize;
    let mut o = 2 + extra;
    let n = *b.get(o)?;
    o += 1;
    if n == 0 {
        return None;
    }
    let mut ints = [0u64; 2];
    for slot in ints.iter_mut().take((n as usize).min(2)) {
        let (v, len) = aml_integer(b.get(o..)?)?;
        *slot = v;
        o += len;
    }
    if ints.iter().any(|&v| v > 7) {
        return None;
    }
    Some((ints[0] as u8, ints[1] as u8))
}

fn aml_integer(b: &[u8]) -> Option<(u64, usize)> {
    let width = match *b.first()? {
        AML_ZERO => return Some((0, 1)),
        AML_ONE => return Some((1, 1)),
        AML_BYTE => 1,
        AML_WORD => 2,
        AML_DWORD => 4,
        AML_QWORD => 8,
        _ => return None,
    };
    let v = b.get(1..1 + width)?.iter().rev().fold(0u64, |a, &x| a << 8 | x as u64);
    Some((v, 1 + width))
}

/// One Intel VT-d register window (a DRHD).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Drhd {
    pub segment: u16,
    pub base: u64,
    /// `4 KiB << n`, where `n` is the DRHD size field.
    pub size: u64,
    /// Flags bit 0: every device on the segment that no other unit names.
    pub include_all: bool,
}

/// A DMAR RMRR or an IVRS IVMD range. RAM the PMM must not hand out, `[base, base + len)`.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct DmaRegion {
    pub segment: u16,
    pub base: u64,
    pub len: u64,
}

/// An IOAPIC named by a DRHD device scope: its MADT id and PCI requester id.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct IoapicScope {
    pub id: u8,
    /// `bus << 8 | device << 3 | function`.
    pub rid: u16,
}

/// Device scopes, and IVHD device entries, kept from the table. One that does not fit leaves the coverage of every unit unknown.
pub const MAX_SCOPES: usize = 64;
pub const MAX_IVHD_RANGES: usize = 128;
const MAX_HOPS: usize = 4;

/// Requester ids `first..=last`, `bus << 8 | device << 3 | function`.
pub type RidRange = (u16, u16);

/// The buses behind a bridge, secondary to subordinate, by its requester id. `None`: no bridge there, or one that leads nowhere.
pub type Bridges<'a> = &'a dyn Fn(u16) -> Option<(u8, u8)>;

/// What a DRHD on segment 0 names as its own: one requester, or a bridge and all behind it.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct DevScope {
    /// Index into [`Dmar::units`].
    unit: u8,
    subtree: bool,
    bus: u8,
    hops: u8,
    /// (device, function) from `bus` down.
    path: [(u8, u8); MAX_HOPS],
}

impl DevScope {
    /// Hands `sink` the requester ids it covers: none when a bridge on the path is not there, since nothing is behind it.
    fn ids(&self, bridges: Bridges<'_>, sink: &mut dyn FnMut(RidRange)) {
        let mut bus = self.bus;
        let mut rid = 0;
        for (i, &(device, function)) in self.path[..self.hops as usize].iter().enumerate() {
            if i != 0 {
                let Some((secondary, _)) = bridges(rid) else { return };
                bus = secondary;
            }
            rid = (bus as u16) << 8 | (device as u16 & 0x1F) << 3 | function as u16 & 7;
        }
        sink((rid, rid));
        if let Some((secondary, subordinate)) = bridges(rid).filter(|_| self.subtree) {
            sink(((secondary as u16) << 8, (subordinate as u16) << 8 | 0xFF));
        }
    }
}

/// Intel VT-d DMA remapping table.
#[derive(Clone, Copy, Debug)]
pub struct Dmar {
    /// Host address width, stored as width minus one.
    pub host_addr_width: u8,
    /// Bit 0 INTR_REMAP, bit 1 X2APIC_OPT_OUT, bit 2 DMA_CTRL_PLATFORM_OPT_IN.
    pub flags: u8,
    pub units: [Drhd; MAX_IOMMUS],
    pub n_units: usize,
    /// RMRR ranges kept from the table.
    pub rmrr: [DmaRegion; MAX_IOMMU_REGIONS],
    pub n_rmrr: usize,
    /// Segment 0 IOAPIC scopes with a one-hop path (a requester id read straight from the table).
    pub ioapics: [IoapicScope; MAX_IOAPICS],
    pub n_ioapics: usize,
    scopes: [DevScope; MAX_SCOPES],
    n_scopes: usize,
    /// DRHDs or scopes on segment 0 that did not fit or do not read: which unit a requester is behind is then not known.
    pub unread: usize,
    /// IOAPIC scopes behind a bridge: the bus needs the bridge's secondary bus register, which is not read here.
    pub ioapic_deep: usize,
    /// Entries that did not fit in `units`, `rmrr` or `ioapics`.
    pub skipped: usize,
    pub malformed: usize,
}

impl Dmar {
    pub const EMPTY: Dmar = Dmar {
        host_addr_width: 0,
        flags: 0,
        units: [Drhd { segment: 0, base: 0, size: 0, include_all: false }; MAX_IOMMUS],
        n_units: 0,
        rmrr: [DmaRegion { segment: 0, base: 0, len: 0 }; MAX_IOMMU_REGIONS],
        n_rmrr: 0,
        ioapics: [IoapicScope { id: 0, rid: 0 }; MAX_IOAPICS],
        n_ioapics: 0,
        scopes: [DevScope { unit: 0, subtree: false, bus: 0, hops: 0, path: [(0, 0); MAX_HOPS] }; MAX_SCOPES],
        n_scopes: 0,
        unread: 0,
        ioapic_deep: 0,
        skipped: 0,
        malformed: 0,
    };
    pub fn units(&self) -> &[Drhd] {
        &self.units[..self.n_units]
    }
    pub fn rmrr(&self) -> &[DmaRegion] {
        &self.rmrr[..self.n_rmrr]
    }
    pub const fn intr_remap(&self) -> bool {
        self.flags & 1 != 0
    }
    /// Requester id of the IOAPIC with MADT id `id`.
    pub fn ioapic_rid(&self, id: u8) -> Option<u32> {
        self.ioapics[..self.n_ioapics].iter().find(|s| s.id == id).map(|s| s.rid as u32)
    }
    /// The INCLUDE_PCI_ALL unit on segment 0, or the first DRHD on segment 0 if none has that flag.
    pub fn segment0_unit(&self) -> Option<u64> {
        let on0 = || self.units().iter().filter(|u| u.segment == 0 && u.base != 0);
        on0().find(|u| u.include_all).or_else(|| on0().next()).map(|u| u.base)
    }
    /// What is behind the unit at `base`: `sink` gets the ranges it has with `true` and those of other units with `false`. The
    /// answer is whether a requester no range names is behind it too, `None` when the table was not read whole.
    pub fn coverage(&self, base: u64, bridges: Bridges<'_>, sink: &mut dyn FnMut(bool, RidRange)) -> Option<bool> {
        if self.unread != 0 {
            return None;
        }
        for s in &self.scopes[..self.n_scopes] {
            let own = self.units[s.unit as usize].base == base;
            s.ids(bridges, &mut |r| sink(own, r));
        }
        Some(self.units().iter().any(|u| u.segment == 0 && u.base == base && u.include_all))
    }
}

pub fn parse_dmar(t: &[u8], out: &mut Dmar) {
    *out = Dmar::EMPTY;
    if t.len() < SDT_HEADER_LEN + 12 {
        out.malformed += 1;
        return;
    }
    out.host_addr_width = t[36];
    out.flags = t[37];
    let mut o = SDT_HEADER_LEN + 12;
    while o + 4 <= t.len() {
        let kind = le16(t, o);
        let len = le16(t, o + 2) as usize;
        if len < 4 || o + len > t.len() {
            out.malformed += 1;
            out.unread += 1;
            break;
        }
        let e = &t[o..o + len];
        match (kind, len) {
            // DRHD: flags at 4, size at 5 (log2 of the 4 KiB page count, used as-is), segment at 6, base at 8.
            (0, 16..) => {
                parse_ioapic_scopes(e, out);
                if out.n_units < MAX_IOMMUS {
                    parse_scopes(e, out);
                    out.units[out.n_units] = Drhd {
                        segment: le16(e, 6),
                        base: le64(e, 8),
                        size: 4096u64 << (e[5] & 0x1F),
                        include_all: e[4] & 1 != 0,
                    };
                    out.n_units += 1;
                } else {
                    out.skipped += 1;
                    out.unread += 1;
                }
            }
            // RMRR: segment at 6, base at 8, inclusive limit at 16.
            (1, 24..) => {
                let (base, limit) = (le64(e, 8), le64(e, 16));
                // A span of `0..=u64::MAX` does not fit in a `u64` length, so it is refused.
                let len = limit.checked_sub(base).and_then(|d| d.checked_add(1)).filter(|&l| rounds_to_pages(base, l));
                if let Some(len) = len.filter(|_| out.n_rmrr < MAX_IOMMU_REGIONS) {
                    out.rmrr[out.n_rmrr] = DmaRegion { segment: le16(e, 6), base, len };
                    out.n_rmrr += 1;
                } else if len.is_none() {
                    out.malformed += 1;
                } else {
                    out.skipped += 1;
                }
            }
            (0, _) => {
                out.malformed += 1;
                out.unread += 1;
            }
            (1, _) => out.malformed += 1,
            // ATSR, RHSA, ANDD, SATC, and SIDP are left unread.
            _ => {}
        }
        o += len;
    }
}

/// Every device scope of one DRHD entry `e` on segment 0, the next in `units`.
fn parse_scopes(e: &[u8], out: &mut Dmar) {
    if le16(e, 6) != 0 {
        return;
    }
    let mut o = 16;
    while o < e.len() {
        let len = e.get(o + 1).map_or(0, |&l| l as usize);
        if len < 8 || o + len > e.len() {
            out.unread += 1;
            return;
        }
        let path = &e[o + 6..o + len];
        // 1 a requester, 2 a bridge and what is behind it, 3 an IOAPIC, 4 an HPET, 5 a device the namespace names.
        let room = out.n_scopes < MAX_SCOPES && path.len() % 2 == 0 && path.len() <= 2 * MAX_HOPS && matches!(e[o], 1..=5);
        if room {
            let s = &mut out.scopes[out.n_scopes];
            *s = DevScope { unit: out.n_units as u8, subtree: e[o] == 2, bus: e[o + 5], hops: (path.len() / 2) as u8, ..DevScope::default() };
            for (hop, p) in s.path.iter_mut().zip(path.chunks_exact(2)) {
                *hop = (p[0], p[1]);
            }
            out.n_scopes += 1;
        } else {
            out.unread += 1;
        }
        o += len;
    }
}

/// Device scopes of one DRHD entry `e`: type 3 (IOAPIC) with a single (device, function) hop, on segment 0.
fn parse_ioapic_scopes(e: &[u8], out: &mut Dmar) {
    if le16(e, 6) != 0 {
        return;
    }
    let mut o = 16;
    while o < e.len() {
        let len = e.get(o + 1).map_or(0, |&l| l as usize);
        if len < 6 || o + len > e.len() {
            out.malformed += 1;
            return;
        }
        let path = &e[o + 6..o + len];
        if e[o] == 3 {
            match path.len() {
                2 if out.n_ioapics < MAX_IOAPICS => {
                    let rid = (e[o + 5] as u16) << 8 | (path[0] as u16 & 0x1F) << 3 | path[1] as u16 & 7;
                    out.ioapics[out.n_ioapics] = IoapicScope { id: e[o + 4], rid };
                    out.n_ioapics += 1;
                }
                2 => out.skipped += 1,
                4.. if path.len() % 2 == 0 => out.ioapic_deep += 1,
                _ => out.malformed += 1,
            }
        }
        o += len;
    }
}

/// One AMD-Vi I/O MMU unit (an IVHD).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Ivhd {
    /// Type 0x10, or 0x11 / 0x40. The latter two carry the extended feature image.
    pub kind: u8,
    pub flags: u8,
    /// PCI address packed as bus:device.function.
    pub device_id: u16,
    pub segment: u16,
    /// MMIO base of this unit's control registers.
    pub base: u64,
    /// Extended feature image from types 0x11 and 0x40. Zero for type 0x10.
    pub efr: u64,
}

/// Requesters an IVHD names. `aliased`: their requests carry another id, so the unit's entry of their own does not hold them.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
struct IvhdRange {
    unit: u8,
    aliased: bool,
    ids: RidRange,
}

/// AMD-Vi I/O virtualization reporting structure.
#[derive(Clone, Copy, Debug)]
pub struct Ivrs {
    /// Bits 21:15 are VASize, 14:8 are PASize, bit 0 is EFRSup.
    pub info: u32,
    pub units: [Ivhd; MAX_IOMMUS],
    pub n_units: usize,
    /// RAM that devices use with a unity mapping.
    pub ivmd: [DmaRegion; MAX_IOMMU_REGIONS],
    pub n_ivmd: usize,
    ranges: [IvhdRange; MAX_IVHD_RANGES],
    n_ranges: usize,
    /// As [`Dmar::unread`].
    pub unread: usize,
    pub skipped: usize,
    pub malformed: usize,
}

impl Ivrs {
    pub const EMPTY: Ivrs = Ivrs {
        info: 0,
        units: [Ivhd { kind: 0, flags: 0, device_id: 0, segment: 0, base: 0, efr: 0 }; MAX_IOMMUS],
        n_units: 0,
        ivmd: [DmaRegion { segment: 0, base: 0, len: 0 }; MAX_IOMMU_REGIONS],
        n_ivmd: 0,
        ranges: [IvhdRange { unit: 0, aliased: false, ids: (0, 0) }; MAX_IVHD_RANGES],
        n_ranges: 0,
        unread: 0,
        skipped: 0,
        malformed: 0,
    };
    pub fn units(&self) -> &[Ivhd] {
        &self.units[..self.n_units]
    }
    pub fn ivmd(&self) -> &[DmaRegion] {
        &self.ivmd[..self.n_ivmd]
    }
    /// MMIO base and requester id of the first unit on PCI segment 0.
    pub fn segment0_unit(&self) -> Option<(u64, u16)> {
        self.units().iter().find(|u| u.segment == 0 && u.base != 0).map(|u| (u.base, u.device_id))
    }
    /// As [`Dmar::coverage`]. A requester no range names is behind no unit.
    pub fn coverage(&self, base: u64, sink: &mut dyn FnMut(bool, RidRange)) -> Option<bool> {
        if self.unread != 0 {
            return None;
        }
        for r in &self.ranges[..self.n_ranges] {
            let u = &self.units[r.unit as usize];
            if u.segment == 0 {
                sink(u.base == base && !r.aliased, r.ids);
            }
        }
        Some(false)
    }
}

/// The blocks of an IVRS, up to the first whose length does not read.
fn ivrs_blocks(t: &[u8]) -> impl Iterator<Item = &[u8]> {
    let mut rest = t.get(SDT_HEADER_LEN + 12..).unwrap_or(&[]);
    core::iter::from_fn(move || {
        let len = le16(rest.get(..4)?, 2) as usize;
        let e = rest.get(..len).filter(|_| len >= 4)?;
        rest = &rest[len..];
        Some(e)
    })
}

/// The device entries of an IVHD, the next in `units`.
fn parse_ivhd_devices(mut d: &[u8], out: &mut Ivrs) {
    // (first id, aliased) of a range whose end is still to come.
    let mut open: Option<(u16, bool)> = None;
    while let Some(&kind) = d.first() {
        let len = match kind {
            0..0x80 => 4usize << (kind >> 6),
            // A device the namespace names: its UID is as long as the byte before it says.
            0xF0 => d.get(21).map_or(0, |&uid| 22 + uid as usize),
            _ => 0,
        };
        let Some(e) = d.get(..len).filter(|_| len != 0) else {
            out.unread += 1;
            return;
        };
        d = &d[len..];
        let id = le16(e, 1);
        let alias = || le16(e, 5) != id;
        let found = match (kind, open) {
            (0, _) => None,
            (1, None) => Some((false, (0, u16::MAX))),
            (2 | 0x46 | 0xF0, None) => Some((false, (id, id))),
            (0x42, None) => Some((alias(), (id, id))),
            // An IOAPIC or an HPET, under the id its requests carry.
            (0x48, None) => Some((false, (le16(e, 5), le16(e, 5)))),
            (3 | 0x43 | 0x47, None) => {
                open = Some((id, kind == 0x43));
                None
            }
            (4, Some((first, aliased))) if first <= id => {
                open = None;
                Some((aliased, (first, id)))
            }
            _ => {
                out.unread += 1;
                return;
            }
        };
        if let Some((aliased, ids)) = found {
            match out.ranges.get_mut(out.n_ranges) {
                Some(slot) => {
                    *slot = IvhdRange { unit: out.n_units as u8, aliased, ids };
                    out.n_ranges += 1;
                }
                None => out.unread += 1,
            }
        }
    }
    if open.is_some() {
        out.unread += 1;
    }
}

pub fn parse_ivrs(t: &[u8], out: &mut Ivrs) {
    *out = Ivrs::EMPTY;
    if t.len() < SDT_HEADER_LEN + 12 {
        out.malformed += 1;
        return;
    }
    out.info = le32(t, 36);
    // One unit may be listed once per IVHD type; the highest type says the most.
    let best = ivrs_blocks(t).map(|e| e[0]).filter(|k| matches!(k, 0x10 | 0x11 | 0x40)).max();
    let mut o = SDT_HEADER_LEN + 12;
    while o + 4 <= t.len() {
        let kind = t[o];
        let len = le16(t, o + 2) as usize;
        if len < 4 || o + len > t.len() {
            out.malformed += 1;
            out.unread += 1;
            break;
        }
        let e = &t[o..o + len];
        match (kind, len) {
            // IVHD 0x10: device id at 4, base at 8, segment at 16. Types 0x11 and 0x40 also carry EFR at 24.
            (0x10, 24..) | (0x11 | 0x40, 40..) => {
                if out.n_units < MAX_IOMMUS {
                    if best == Some(kind) {
                        parse_ivhd_devices(&e[if kind == 0x10 { 24 } else { 40 }..], out);
                    }
                    out.units[out.n_units] = Ivhd {
                        kind,
                        flags: e[1],
                        device_id: le16(e, 4),
                        segment: le16(e, 16),
                        base: le64(e, 8),
                        efr: if kind == 0x10 { 0 } else { le64(e, 24) },
                    };
                    out.n_units += 1;
                } else {
                    out.skipped += 1;
                    out.unread += 1;
                }
            }
            // IVMD 0x20 (all devices), 0x21 (selected), 0x22 (a range): start at 16, length at 24.
            (0x20..=0x22, 32..) => {
                let (base, len) = (le64(e, 16), le64(e, 24));
                // Refused when the range runs off the end of the address space, or when rounding it to pages would overflow.
                if !rounds_to_pages(base, len) {
                    out.malformed += 1;
                } else if out.n_ivmd < MAX_IOMMU_REGIONS {
                    out.ivmd[out.n_ivmd] = DmaRegion { segment: 0, base, len };
                    out.n_ivmd += 1;
                } else {
                    out.skipped += 1;
                }
            }
            (0x10 | 0x11 | 0x40, _) => {
                out.malformed += 1;
                out.unread += 1;
            }
            (0x20..=0x22, _) => out.malformed += 1,
            _ => {}
        }
        o += len;
    }
}

/// Same cap as the MADT's CPU list.
pub const MAX_PPTT_CPUS: usize = MAX_LAPICS;

/// The table has no node for this.
pub const PPTT_NONE: u32 = u32::MAX;

/// How far a parent chain, or a next-level cache chain, is followed before giving up.
const PPTT_DEPTH: usize = 16;

/// Processor-hierarchy flags from ACPI 6.4, table 5.158.
const PPTT_PACKAGE: u32 = 1 << 0;
const PPTT_UID_VALID: u32 = 1 << 1;
const PPTT_THREAD: u32 = 1 << 2;

/// The ids below are byte offsets into the table, so two nodes never share one. [`PPTT_NONE`] when the table has no such node.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PpttCpu {
    /// ACPI processor id. The matching MADT entry stores the same value in `Cpu::uid`.
    pub uid: u32,
    /// The leaf node, or its parent when the leaf is a thread.
    pub core: u32,
    /// The node that contains the core, when that node is not itself the package.
    pub cluster: u32,
    /// Last cache in the next-level chain of the outermost node that has a cache.
    pub llc: u32,
    /// Closest ancestor flagged as a physical package.
    pub package: u32,
}

#[derive(Clone, Copy, Debug)]
pub struct Pptt {
    pub cpus: [PpttCpu; MAX_PPTT_CPUS],
    pub n_cpus: usize,
    /// Processor leaves that did not fit in [`MAX_PPTT_CPUS`].
    pub cpus_skipped: usize,
    /// A structure's length was too short, or it ran past the end of the table.
    pub malformed: usize,
}

impl Pptt {
    pub const EMPTY: Pptt = Pptt {
        cpus: [PpttCpu { uid: 0, core: PPTT_NONE, cluster: PPTT_NONE, llc: PPTT_NONE, package: PPTT_NONE };
            MAX_PPTT_CPUS],
        n_cpus: 0,
        cpus_skipped: 0,
        malformed: 0,
    };

    pub fn cpus(&self) -> &[PpttCpu] {
        &self.cpus[..self.n_cpus]
    }

    pub fn for_uid(&self, uid: u32) -> Option<PpttCpu> {
        self.cpus().iter().copied().find(|c| c.uid == uid)
    }
}

/// A type-0 processor node at `off`: flags, parent, ACPI id, then private-resource offsets.
struct PpttNode<'a> {
    flags: u32,
    parent: u32,
    uid: u32,
    resources: &'a [u8],
}

fn pptt_node(t: &[u8], off: u32) -> Option<PpttNode<'_>> {
    let o = off as usize;
    if o < SDT_HEADER_LEN || o + 20 > t.len() || t[o] != 0 {
        return None;
    }
    let len = t[o + 1] as usize;
    let n = le32(t, o + 16) as usize;
    if len < 20 || o + len > t.len() || n.checked_mul(4)? > len - 20 {
        return None;
    }
    Some(PpttNode {
        flags: le32(t, o + 4),
        parent: le32(t, o + 8),
        uid: le32(t, o + 12),
        resources: &t[o + 20..o + 20 + 4 * n],
    })
}

/// Type-1 cache node at `off`. Returns the next cache in the chain, or 0 at the end.
fn pptt_cache_next(t: &[u8], off: u32) -> Option<u32> {
    let o = off as usize;
    if o < SDT_HEADER_LEN || o + 12 > t.len() || t[o] != 1 || (t[o + 1] as usize) < 12 || o + t[o + 1] as usize > t.len() {
        return None;
    }
    Some(le32(t, o + 8))
}

/// Longest next-level cache chain among the node's private resources, as `(length, offset)`.
fn pptt_last_cache(t: &[u8], node: &PpttNode<'_>) -> Option<(usize, u32)> {
    let mut best: Option<(usize, u32)> = None;
    for r in node.resources.chunks_exact(4) {
        let mut cur = le32(r, 0);
        let mut len = 0;
        while let Some(next) = pptt_cache_next(t, cur) {
            len += 1;
            if next == 0 || len >= PPTT_DEPTH {
                break;
            }
            cur = next;
        }
        if len != 0 && best.map_or(true, |(l, _)| len > l) {
            best = Some((len, cur));
        }
    }
    best
}

/// A processor is a leaf: nothing else names it as a parent, and its ACPI id is valid.
/// Where clusters nest, the parent of the core is the cluster.
pub fn parse_pptt(t: &[u8], out: &mut Pptt) {
    out.n_cpus = 0;
    out.cpus_skipped = 0;
    out.malformed = 0;
    let mut o = SDT_HEADER_LEN;
    // Offsets of every processor node, so a leaf can be told from a parent.
    let is_parent = |off: u32| -> bool {
        let mut p = SDT_HEADER_LEN;
        while p + 2 <= t.len() {
            let len = t[p + 1] as usize;
            if len < 4 || p + len > t.len() {
                return false;
            }
            if t[p] == 0 && len >= 12 && le32(t, p + 8) == off {
                return true;
            }
            p += len;
        }
        false
    };
    while o + 2 <= t.len() {
        let len = t[o + 1] as usize;
        if len < 4 || o + len > t.len() {
            out.malformed += 1;
            break;
        }
        if t[o] == 0 {
            let Some(leaf) = pptt_node(t, o as u32) else {
                out.malformed += 1;
                o += len;
                continue;
            };
            if leaf.flags & PPTT_UID_VALID != 0 && !is_parent(o as u32) {
                if out.n_cpus == MAX_PPTT_CPUS {
                    out.cpus_skipped += 1;
                } else {
                    out.cpus[out.n_cpus] = pptt_cpu(t, o as u32, &leaf);
                    out.n_cpus += 1;
                }
            }
        }
        o += len;
    }
}

fn pptt_cpu(t: &[u8], off: u32, leaf: &PpttNode<'_>) -> PpttCpu {
    let core_off = if leaf.flags & PPTT_THREAD != 0 && leaf.parent != 0 { leaf.parent } else { off };
    let mut cpu = PpttCpu { uid: leaf.uid, core: core_off, cluster: PPTT_NONE, llc: PPTT_NONE, package: PPTT_NONE };
    // The cluster is the node above the core, unless that node is the package.
    if let Some(core) = pptt_node(t, core_off) {
        if core.parent != 0 {
            if let Some(up) = pptt_node(t, core.parent) {
                if up.flags & PPTT_PACKAGE == 0 {
                    cpu.cluster = core.parent;
                }
            }
        }
    }
    // The package and the last-level cache come from walking the leaf up to the root.
    let (mut cur, mut depth) = (off, 0);
    while let Some(n) = pptt_node(t, cur) {
        if cpu.package == PPTT_NONE && n.flags & PPTT_PACKAGE != 0 {
            cpu.package = cur;
        }
        // A later hit replaces `llc`, so the outermost node that has a cache wins.
        if let Some((_, end)) = pptt_last_cache(t, &n) {
            cpu.llc = end;
        }
        depth += 1;
        if n.parent == 0 || depth >= PPTT_DEPTH {
            break;
        }
        cur = n.parent;
    }
    cpu
}

/// What a register block of the platform is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoreBlock {
    Interrupts,
    Iommu,
    Timer,
    PciConfig,
}

/// Where the local APIC answers when no table says (Intel SDM vol. 3, "Local APIC"), and the range it and the interrupt
/// messages take.
const LAPIC_DEFAULT: u64 = 0xfee0_0000;
const LAPIC_WINDOW: u64 = 1 << 20;
/// A unit with performance counters takes 512 KiB, one without them the first 16.
const IVHD_WINDOW: u64 = 512 << 10;

#[derive(Clone, Copy, Debug)]
pub struct AcpiInfo {
    pub rsdp: u64,
    pub revision: u8,
    /// True when the root pointers are 64-bit XSDT entries.
    pub xsdt: bool,
    pub madt: Option<Madt>,
    pub hpet: Option<Hpet>,
    pub fadt: Option<Fadt>,
    /// A real machine publishes at most one of DMAR and IVRS.
    pub dmar: Option<Dmar>,
    pub ivrs: Option<Ivrs>,
    /// Processor topology, when the firmware published a PPTT.
    pub pptt: Option<Pptt>,
    /// Memory placement, when the firmware published a SRAT it could be read whole from; the distances come with a SLIT.
    pub srat: Option<Srat>,
    pub slit: Option<Slit>,
    pub mcfg: [McfgEntry; MAX_MCFG],
    pub n_mcfg: usize,
    /// Signature, physical address, and length of each table, root included, so those pages can be reserved.
    pub tables: [([u8; 4], u64, u32); MAX_TABLES],
    pub n_tables: usize,
    /// Tables dropped for a bad checksum, a bad length, or an unreadable address.
    pub bad_tables: usize,
}

impl AcpiInfo {
    pub const EMPTY: AcpiInfo = AcpiInfo {
        rsdp: 0,
        revision: 0,
        xsdt: false,
        madt: None,
        hpet: None,
        fadt: None,
        dmar: None,
        ivrs: None,
        pptt: None,
        srat: None,
        slit: None,
        mcfg: [McfgEntry { base: 0, segment: 0, bus_start: 0, bus_end: 0 }; MAX_MCFG],
        n_mcfg: 0,
        tables: [([0; 4], 0, 0); MAX_TABLES],
        n_tables: 0,
        bad_tables: 0,
    };

    pub fn mcfg(&self) -> &[McfgEntry] {
        &self.mcfg[..self.n_mcfg]
    }
    pub fn tables(&self) -> &[([u8; 4], u64, u32)] {
        &self.tables[..self.n_tables]
    }

    /// `(base, len)` of each RMRR and IVMD range. The page allocator must not hand these out.
    pub fn for_each_dma_region(&self, mut f: impl FnMut(u64, u64)) {
        if let Some(d) = &self.dmar {
            d.rmrr().iter().for_each(|r| f(r.base, r.len));
        }
        if let Some(i) = &self.ivrs {
            i.ivmd().iter().for_each(|r| f(r.base, r.len));
        }
    }

    /// Every register block of the platform itself the tables name, `(what, base, len)`. `false`: they name more than was kept, or
    /// a table could not be read, so some block is missing. A PC has no device tree to say it.
    pub fn for_each_core_block(&self, mut f: impl FnMut(CoreBlock, u64, u64)) -> bool {
        let mut whole = self.bad_tables == 0;
        let lapic = self.madt.as_ref().map_or(0, |m| m.lapic_addr);
        f(CoreBlock::Interrupts, if lapic == 0 { LAPIC_DEFAULT } else { lapic }, LAPIC_WINDOW);
        if let Some(m) = &self.madt {
            m.ioapics().iter().for_each(|i| f(CoreBlock::Interrupts, i.addr, 0x1000));
            whole &= m.malformed == 0 && m.n_ioapics < MAX_IOAPICS;
        }
        if let Some(d) = &self.dmar {
            d.units().iter().for_each(|u| f(CoreBlock::Iommu, u.base, u.size));
            whole &= d.malformed == 0 && d.n_units < MAX_IOMMUS;
        }
        if let Some(i) = &self.ivrs {
            i.units().iter().for_each(|u| f(CoreBlock::Iommu, u.base, IVHD_WINDOW));
            whole &= i.malformed == 0 && i.n_units < MAX_IOMMUS;
        }
        if let Some(h) = &self.hpet {
            f(CoreBlock::Timer, h.addr, 0x1000);
        }
        self.mcfg().iter().for_each(|m| f(CoreBlock::PciConfig, m.base + ((m.bus_start as u64) << 20), m.size()));
        whole && self.n_mcfg < MAX_MCFG
    }

    pub fn iommu(&self) -> Option<(&'static str, usize)> {
        match (&self.dmar, &self.ivrs) {
            (Some(d), _) if d.n_units != 0 => Some(("Intel VT-d", d.n_units)),
            (_, Some(i)) if i.n_units != 0 => Some(("AMD-Vi", i.n_units)),
            _ => None,
        }
    }

    /// The table that offers interrupt remapping: a DMAR with INTR_REMAP set, or an IVRS
    /// with a unit (AMD-Vi remaps through the device table, with no feature bit).
    pub fn intr_remap_offer(&self) -> Option<&'static str> {
        match (&self.dmar, &self.ivrs) {
            (Some(d), _) if d.intr_remap() => Some("DMAR"),
            (_, Some(i)) if i.n_units != 0 => Some("IVRS"),
            _ => None,
        }
    }

    fn note(&mut self, sig: [u8; 4], pa: u64, len: u32) {
        if self.n_tables < MAX_TABLES {
            self.tables[self.n_tables] = (sig, pa, len);
            self.n_tables += 1;
        }
    }
}

/// `(revision, rsdt, xsdt)` when the checksum is zero.
pub fn check_rsdp<M: PhysMem>(mem: &M, pa: u64) -> Result<(u8, u32, u64), AcpiError> {
    let b = mem.read(pa, 20).ok_or(AcpiError::NoRsdp)?;
    if &b[0..8] != b"RSD PTR " {
        return Err(AcpiError::NoRsdp);
    }
    if !checksum_ok(b) {
        return Err(AcpiError::BadRsdp);
    }
    let rev = b[15];
    let rsdt = le32(b, 16);
    if rev >= 2 {
        let b = mem.read(pa, 36).ok_or(AcpiError::BadRsdp)?;
        let len = le32(b, 20) as usize;
        if len < 36 || len > 4096 {
            return Err(AcpiError::BadRsdp);
        }
        let full = mem.read(pa, len).ok_or(AcpiError::BadRsdp)?;
        if !checksum_ok(full) {
            return Err(AcpiError::BadRsdp);
        }
        return Ok((rev, rsdt, le64(b, 24)));
    }
    Ok((rev, rsdt, 0))
}

/// First KiB of the EBDA (the segment word lives at `0x40E`), then `0xE0000..0x100000`, stepping 16 bytes.
pub fn find_rsdp<M: PhysMem>(mem: &M) -> Option<u64> {
    let scan = |start: u64, end: u64| -> Option<u64> {
        let mut pa = start & !15;
        while pa + 20 <= end {
            if check_rsdp(mem, pa).is_ok() {
                return Some(pa);
            }
            pa += 16;
        }
        None
    };
    if let Some(seg) = mem.read(0x40E, 2) {
        let ebda = (le16(seg, 0) as u64) << 4;
        if ebda >= 0x8_0000 && ebda < 0xA_0000 {
            if let Some(pa) = scan(ebda, ebda + 1024) {
                return Some(pa);
            }
        }
    }
    scan(0xE_0000, 0x10_0000)
}

pub fn table<M: PhysMem>(mem: &M, pa: u64) -> Option<&[u8]> {
    if pa == 0 {
        return None;
    }
    let h = mem.read(pa, SDT_HEADER_LEN)?;
    let len = le32(h, 4) as usize;
    if len < SDT_HEADER_LEN || len > MAX_TABLE_LEN {
        return None;
    }
    let t = mem.read(pa, len)?;
    if checksum_ok(t) { Some(t) } else { None }
}

pub fn parse<M: PhysMem>(mem: &M, rsdp_pa: u64, out: &mut AcpiInfo) -> Result<(), AcpiError> {
    *out = AcpiInfo::EMPTY;
    let (rev, rsdt, xsdt) = check_rsdp(mem, rsdp_pa)?;
    out.rsdp = rsdp_pa;
    out.revision = rev;
    out.note(*b"RSDP", rsdp_pa, if rev >= 2 { 36 } else { 20 });
    let (root_pa, width) = if xsdt != 0 { (xsdt, 8) } else { (rsdt as u64, 4) };
    out.xsdt = xsdt != 0;
    let root = table(mem, root_pa).ok_or(AcpiError::BadRoot)?;
    let want: &[u8; 4] = if width == 8 { b"XSDT" } else { b"RSDT" };
    if &root[0..4] != want {
        return Err(AcpiError::BadRoot);
    }
    out.note(*want, root_pa, root.len() as u32);
    let n = (root.len() - SDT_HEADER_LEN) / width;
    for i in 0..n {
        let o = SDT_HEADER_LEN + i * width;
        let pa = if width == 8 { le64(root, o) } else { le32(root, o) as u64 };
        let Some(t) = table(mem, pa) else {
            out.bad_tables += 1;
            continue;
        };
        let sig = [t[0], t[1], t[2], t[3]];
        out.note(sig, pa, t.len() as u32);
        match &sig {
            b"APIC" => {
                // `Madt` is about 3 KiB. Fill it in place so it stays off the boot stack.
                let m = out.madt.insert(Madt::EMPTY);
                parse_madt(t, m);
            }
            b"HPET" => out.hpet = parse_hpet(t),
            b"FACP" => {
                // Read the DSDT now, while the boot identity map can still reach it. Only `\_S5` is taken from it.
                out.fadt = parse_fadt(t).map(|mut f| {
                    f.s5 = table(mem, f.dsdt).filter(|d| &d[0..4] == b"DSDT").and_then(find_s5);
                    f
                });
            }
            b"MCFG" => out.n_mcfg = parse_mcfg(t, &mut out.mcfg),
            b"DMAR" => parse_dmar(t, out.dmar.insert(Dmar::EMPTY)),
            b"IVRS" => parse_ivrs(t, out.ivrs.insert(Ivrs::EMPTY)),
            // Same reason as the MADT: fill `Pptt` in place. It is about 5 KiB.
            b"PPTT" => parse_pptt(t, out.pptt.insert(Pptt::EMPTY)),
            b"SRAT" => {
                if !parse_srat(t, out.srat.insert(Srat::EMPTY)) {
                    out.srat = None;
                    out.bad_tables += 1;
                }
            }
            b"SLIT" => {
                if !parse_slit(t, out.slit.insert(Slit::EMPTY)) {
                    out.slit = None;
                    out.bad_tables += 1;
                }
            }
            _ => {}
        }
    }
    Ok(())
}
