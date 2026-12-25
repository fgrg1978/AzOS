// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Written once, on the boot CPU, while boot.S's 0..4 GiB identity map is still up. Read only after that.

use core::cell::UnsafeCell;

use crate::firmware::acpi::{self, AcpiError, AcpiInfo, PhysMem};
use crate::mmu;
use crate::firmware::bootinfo::{self, HvmStartInfo, MemEntry, ModEntry, VirtioMmio, MAX_MEM_ENTRIES, MAX_MODULES, PVH_MAGIC};

pub const NR_CPUS: usize = azos_limits::NR_CPUS;
pub const CMDLINE_MAX: usize = azos_limits::X86_CMDLINE_MAX;
pub const VIRTIO_MAX: usize = azos_limits::X86_VIRTIO_MMIO_MAX;

struct BootCell<T>(UnsafeCell<T>);
// SAFETY: see the type doc: one writer, before any concurrent reader exists. The readers share one `&T`.
unsafe impl<T: Send + Sync> Sync for BootCell<T> {}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Source {
    None,
    Pvh,
    Limine,
    Efi,
    Scan,
    Madt,
    Fallback,
    Cmdline,
    MicrovmLayout,
}

pub struct Platform {
    pub start_info_pa: u64,
    pub start_info: Option<HvmStartInfo>,
    pub efi: Option<super::efi::Extras>,
    pub memmap: [MemEntry; MAX_MEM_ENTRIES],
    pub n_memmap: usize,
    pub memmap_dropped: usize,
    pub cmdline_pa: u64,
    pub cmdline: [u8; CMDLINE_MAX],
    pub cmdline_len: usize,
    /// Length of the whole command line. The copy in `cmdline` may have been cut at `CMDLINE_MAX`.
    pub cmdline_full_len: usize,
    pub modules: [(u64, u64); MAX_MODULES],
    pub n_modules: usize,
    /// Modules past `MAX_MODULES`, plus module entries that could not be read.
    pub modules_dropped: usize,
    pub acpi: AcpiInfo,
    pub acpi_err: Option<AcpiError>,
    pub rsdp_source: Source,
    /// CPU number to APIC id, with no holes. Index 0 is the boot CPU.
    pub apic_ids: [u32; NR_CPUS],
    pub n_cpus: usize,
    /// CPUs the MADT listed past `NR_CPUS`. They are not started.
    pub cpus_over_limit: usize,
    pub cpu_source: Source,
    pub bsp_apic_id: u32,
    pub lapic_pa: u64,
    pub virtio: [VirtioMmio; VIRTIO_MAX],
    pub n_virtio: usize,
    pub virtio_bad: usize,
    pub virtio_source: Source,
    pub trampoline_pa: Option<u64>,
}

static PLATFORM: BootCell<Platform> = BootCell(UnsafeCell::new(Platform {
    start_info_pa: 0,
    start_info: None,
    efi: None,
    memmap: [MemEntry { addr: 0, size: 0, kind: 0, reserved: 0 }; MAX_MEM_ENTRIES],
    n_memmap: 0,
    memmap_dropped: 0,
    cmdline_pa: 0,
    cmdline: [0; CMDLINE_MAX],
    cmdline_len: 0,
    cmdline_full_len: 0,
    modules: [(0, 0); MAX_MODULES],
    n_modules: 0,
    modules_dropped: 0,
    acpi: AcpiInfo::EMPTY,
    acpi_err: None,
    rsdp_source: Source::None,
    apic_ids: [0; NR_CPUS],
    n_cpus: 1,
    cpus_over_limit: 0,
    cpu_source: Source::None,
    bsp_apic_id: 0,
    lapic_pa: 0xFEE0_0000,
    virtio: [VirtioMmio { base: 0, size: 0, gsi: 0 }; VIRTIO_MAX],
    n_virtio: 0,
    virtio_bad: 0,
    virtio_source: Source::None,
    trampoline_pa: None,
}));

#[inline]
pub fn platform() -> &'static Platform {
    // SAFETY: written only inside `discover`, before any concurrent reader.
    unsafe { &*PLATFORM.0.get() }
}

impl Platform {
    pub fn memmap(&self) -> &[MemEntry] {
        &self.memmap[..self.n_memmap]
    }
    pub fn cmdline(&self) -> &[u8] {
        &self.cmdline[..self.cmdline_len]
    }
    pub fn virtio(&self) -> &[VirtioMmio] {
        &self.virtio[..self.n_virtio]
    }
    pub fn modules(&self) -> &[(u64, u64)] {
        &self.modules[..self.n_modules]
    }
    pub fn madt(&self) -> Option<&acpi::Madt> {
        self.acpi.madt.as_ref()
    }
    pub fn apic_id(&self, cpu: usize) -> Option<u32> {
        if cpu < self.n_cpus { Some(self.apic_ids[cpu]) } else { None }
    }
    /// Some CPU's APIC id does not fit 8 bits.
    pub fn far_apic_ids(&self) -> bool {
        self.apic_ids[..self.n_cpus].iter().any(|&id| id > 0xFF)
    }
    pub fn cpu_of_apic(&self, apic_id: u32) -> Option<usize> {
        self.apic_ids[..self.n_cpus].iter().position(|&a| a == apic_id)
    }
    /// With no MADT override the GSI equals the ISA irq, edge-triggered and active-high.
    pub fn isa_irq(&self, irq: u8) -> (u32, bool, bool) {
        match self.madt().and_then(|m| m.iso_for(irq)) {
            Some(o) => (o.gsi, o.level().unwrap_or(false), o.active_low().unwrap_or(false)),
            None => (irq as u32, false, false),
        }
    }
    /// Ranges the PMM must not hand out, and that the trampoline must not overwrite.
    pub fn for_each_boot_span(&self, mut f: impl FnMut(u64, u64)) {
        if self.start_info_pa != 0 {
            let size = if self.efi.is_some() { core::mem::size_of::<super::efi::EfiBootInfo>() } else { core::mem::size_of::<HvmStartInfo>() };
            f(self.start_info_pa, size as u64);
        }
        if let Some(si) = self.start_info {
            if si.memmap_paddr != 0 {
                f(si.memmap_paddr, si.memmap_entries as u64 * core::mem::size_of::<MemEntry>() as u64);
            }
        }
        if self.cmdline_pa != 0 {
            f(self.cmdline_pa, self.cmdline_full_len as u64 + 1);
        }
        for &(_, pa, len) in self.acpi.tables() {
            f(pa, len as u64);
        }
        // RAM that devices behind an IOMMU still use (DMAR RMRR, IVRS IVMD).
        self.acpi.for_each_dma_region(|base, len| f(base, len));
    }
}

/// The map boot.S installs: 0..4 GiB, with 2 MiB pages. A server's firmware may leave its ACPI tables above it: those GiB are added as they are read.
struct BootIdentity;

const IDENTITY_LIMIT: u64 = 1 << 32;
const _: () = assert!(IDENTITY_LIMIT == (mmu::BOOT_MAP_GIB as u64) << 30);

#[repr(C, align(4096))]
struct FarTables([[u64; mmu::PT_ENTRIES]; mmu::BOOT_FAR_GIB]);
static FAR: BootCell<FarTables> = BootCell(UnsafeCell::new(FarTables([[0; mmu::PT_ENTRIES]; mmu::BOOT_FAR_GIB])));

/// CPUID.80000008H:EAX[7:0]. An address past it is a reserved bit in a page-table entry.
fn phys_end() -> u64 {
    let bits = if cpuid(0x8000_0000, 0).0 >= 0x8000_0008 { cpuid(0x8000_0008, 0).0 & 0xFF } else { 36 };
    1 << bits.clamp(32, 52)
}

impl PhysMem for BootIdentity {
    fn read(&self, pa: u64, len: usize) -> Option<&[u8]> {
        let end = pa.checked_add(len as u64)?;
        if pa == 0 || len == 0 || (end > IDENTITY_LIMIT && end > phys_end()) {
            return None;
        }
        // SAFETY: only called from `discover`: the boot CPU alone, on the boot tables, before the kernel's. They map 0..4 GiB 1:1, and
        // so reach themselves and `FAR`, both in the image. Nothing writes the firmware tables.
        unsafe {
            if end > IDENTITY_LIMIT {
                use mmu::cpu::{invlpg, read_cr3, read_cr4, CR4_LA57};
                let next = |entry: u64| (entry & 0x000F_FFFF_FFFF_F000) as *mut [u64; mmu::PT_ENTRIES];
                let mut root = next(read_cr3());
                if read_cr4() & CR4_LA57 != 0 {
                    root = next((*root)[0]);
                }
                let pdpt = &mut *next((*root)[0]);
                let far = &mut (*FAR.0.get()).0;
                let pd_pa = mmu::image_phys(far.as_ptr() as u64);
                for gib in pa >> 30..=(end - 1) >> 30 {
                    if !mmu::map_boot_gib(pdpt, far, pd_pa, gib << 30) {
                        return None;
                    }
                    // Not present until now. Serializing, so the walk that follows sees the entry.
                    invlpg((gib << 30) as usize);
                }
            }
            Some(core::slice::from_raw_parts(pa as *const u8, len))
        }
    }
}

/// Not inlined: a generic caller from another crate (the topology reader) would otherwise carry the instruction into whatever symbol it is
/// inlined into, and `x86_64_simd_free_check` attributes `cpuid` by symbol.
#[inline(never)]
pub fn cpuid(leaf: u32, sub: u32) -> (u32, u32, u32, u32) {
    let r = core::arch::x86_64::__cpuid_count(leaf, sub);
    (r.eax, r.ebx, r.ecx, r.edx)
}

pub struct HwPower;

impl crate::firmware::power::PowerIo for HwPower {
    fn inb(&mut self, port: u16) -> u8 {
        crate::cpu::inb(port)
    }
    fn outb(&mut self, port: u16, v: u8) {
        crate::cpu::outb(port, v)
    }
    fn inw(&mut self, port: u16) -> u16 {
        crate::cpu::inw(port)
    }
    fn outw(&mut self, port: u16, v: u16) {
        crate::cpu::outw(port, v)
    }
    fn outl(&mut self, port: u16, v: u32) {
        crate::cpu::outl(port, v)
    }
    fn write8(&mut self, pa: u64, v: u8) {
        // SAFETY: a FADT register the kernel maps 1:1 with its device windows (`firmware::power::for_each_mmio_register`).
        unsafe { azos_arch_api::mmio::write8(pa as usize, v) }
    }
    fn delay_us(&mut self, us: u64) {
        crate::timer::udelay(us)
    }
}

pub fn cpuid_max() -> u32 {
    cpuid(0, 0).0
}

/// 32-bit x2APIC id from leaf 0xB when the CPU has that leaf. Otherwise the 8-bit id from leaf 1.
pub fn cpuid_apic_id() -> u32 {
    if cpuid_max() >= 0xB {
        let (_, ebx, _, edx) = cpuid(0xB, 0);
        if ebx & 0xFFFF != 0 {
            return edx;
        }
    }
    cpuid(1, 0).1 >> 24
}

/// Read the start info at `start_info_pa` and the ACPI tables it names.
///
/// # Safety
/// Boot CPU only, once, before any other CPU runs and before interrupts are on.
/// boot.S's identity map must still be installed.
pub unsafe fn discover(start_info_pa: usize) {
    // SAFETY: the caller's contract: sole access.
    let p = unsafe { &mut *PLATFORM.0.get() };
    let mem = BootIdentity;
    p.start_info_pa = start_info_pa as u64;

    let si = mem.read(start_info_pa as u64, core::mem::size_of::<HvmStartInfo>())
        // SAFETY: size_of::<HvmStartInfo>() readable bytes; read_unaligned.
        .map(|b| unsafe { core::ptr::read_unaligned(b.as_ptr() as *const HvmStartInfo) })
        .filter(|si| si.magic == PVH_MAGIC);
    p.start_info = si;
    if let Some(si) = si {
        if si.version >= 1 && si.memmap_paddr != 0 {
            let n = si.memmap_entries as usize;
            p.n_memmap = n.min(MAX_MEM_ENTRIES);
            p.memmap_dropped = n - p.n_memmap;
            for i in 0..p.n_memmap {
                let pa = si.memmap_paddr + (i * core::mem::size_of::<MemEntry>()) as u64;
                if let Some(b) = mem.read(pa, core::mem::size_of::<MemEntry>()) {
                    // SAFETY: one MemEntry's bytes; read_unaligned.
                    p.memmap[i] = unsafe { core::ptr::read_unaligned(b.as_ptr() as *const MemEntry) };
                }
            }
        }
        if si.cmdline_paddr != 0 {
            p.cmdline_pa = si.cmdline_paddr;
            // NUL-terminated. Walk one byte at a time, past the buffer, so the full length is known.
            let mut len = 0;
            while len < 64 * 1024 {
                match mem.read(si.cmdline_paddr + len as u64, 1) {
                    Some(&[0]) | None => break,
                    Some(&[c]) => {
                        if len < CMDLINE_MAX {
                            p.cmdline[len] = c;
                        }
                    }
                    Some(_) => break,
                }
                len += 1;
            }
            p.cmdline_full_len = len;
            p.cmdline_len = len.min(CMDLINE_MAX);
        }
        if si.modlist_paddr != 0 {
            for i in 0..si.nr_modules as usize {
                let pa = si.modlist_paddr + (i * core::mem::size_of::<ModEntry>()) as u64;
                let e = mem.read(pa, core::mem::size_of::<ModEntry>())
                    // SAFETY: one ModEntry's bytes; read_unaligned.
                    .map(|b| unsafe { core::ptr::read_unaligned(b.as_ptr() as *const ModEntry) })
                    .filter(|e| e.size != 0 && e.paddr.checked_add(e.size).is_some());
                match e {
                    Some(e) if p.n_modules < MAX_MODULES => {
                        p.modules[p.n_modules] = (e.paddr, e.size);
                        p.n_modules += 1;
                    }
                    _ => p.modules_dropped += 1,
                }
            }
        }
    }

    let from_limine = si.is_some_and(|s| s.flags & bootinfo::START_INFO_LIMINE != 0);
    let from_efi = si.is_some_and(|s| s.flags & bootinfo::START_INFO_EFI != 0);
    if from_efi && start_info_pa % 4096 == 0 && start_info_pa as u64 + 4096 <= IDENTITY_LIMIT {
        // SAFETY: EFI hands over its own reserved, identity-mapped page, with the
        // PVH header first. No other reader accesses this page during discovery.
        let info = unsafe { &mut *(start_info_pa as *mut super::efi::EfiBootInfo) };
        p.efi = Some(info.extras);
        if let Some(seed) = info.seed.get(..info.seed_len as usize) {
            crate::ext::bootseed::store(seed);
        }
        for byte in &mut info.seed {
            // SAFETY: owned loader page; volatile stores wipe the consumed firmware seed.
            unsafe { core::ptr::write_volatile(byte, 0) };
        }
        info.seed_len = 0;
    }
    let rsdp = match si.map(|s| s.rsdp_paddr).filter(|&r| r != 0) {
        Some(r) => {
            p.rsdp_source = if from_efi { Source::Efi } else if from_limine { Source::Limine } else { Source::Pvh };
            Some(r)
        }
        None if from_efi => None,
        None => acpi::find_rsdp(&mem).inspect(|_| p.rsdp_source = Source::Scan),
    };
    p.acpi_err = match rsdp {
        Some(r) => acpi::parse(&mem, r, &mut p.acpi).err(),
        None => Some(AcpiError::NoRsdp),
    };

    p.bsp_apic_id = cpuid_apic_id();
    let base_msr = crate::cpu::rdmsr(crate::irq::encode::APIC_BASE_MSR);
    p.lapic_pa = base_msr & crate::irq::encode::APIC_BASE_ADDR_MASK;
    let bsp = p.bsp_apic_id;
    let madt_ok = p.acpi.madt.as_mut().is_some_and(|m| m.n_cpus != 0 && m.boot_cpu_first(bsp));
    match p.acpi.madt.as_ref() {
        Some(m) if madt_ok => {
            if m.lapic_addr != 0 {
                p.lapic_pa = m.lapic_addr;
            }
            p.n_cpus = m.n_cpus.min(NR_CPUS);
            p.cpus_over_limit = m.n_cpus - p.n_cpus + m.cpus_skipped;
            for (i, c) in m.cpus().iter().take(p.n_cpus).enumerate() {
                p.apic_ids[i] = c.apic_id;
            }
            p.cpu_source = Source::Madt;
        }
        _ => {
            p.apic_ids[0] = bsp;
            p.n_cpus = 1;
            p.cpu_source = Source::Fallback;
        }
    }

    let (n, bad) = bootinfo::parse_virtio_mmio(&p.cmdline[..p.cmdline_len], &mut p.virtio);
    p.virtio_bad = bad;
    if n != 0 {
        p.n_virtio = n;
        p.virtio_source = Source::Cmdline;
    } else if VIRTIO_MAX != 0 && super::acpi::may_be_microvm(from_limine || from_efi, p.acpi.fadt.as_ref().map(|f| f.flags)) {
        let second = p.madt().is_some_and(|m| m.ioapics().iter().any(|io| io.gsi_base == 24));
        let (gsi0, count) = bootinfo::microvm_virtio_layout(p.acpi_err.is_none(), second);
        p.n_virtio = count.min(VIRTIO_MAX);
        for i in 0..p.n_virtio {
            p.virtio[i] = VirtioMmio {
                base: (azos_limits::X86_VIRTIO_MMIO_BASE + i * azos_limits::X86_VIRTIO_MMIO_STRIDE) as u64,
                size: azos_limits::X86_VIRTIO_MMIO_STRIDE as u64,
                gsi: gsi0 + i as u32,
            };
        }
        p.virtio_source = Source::MicrovmLayout;
    }

    let mut avoid = [(0u64, 0u64); 4 + acpi::MAX_TABLES + 2 * acpi::MAX_IOMMU_REGIONS + MAX_MODULES];
    let mut na = 0;
    let mut add = |s: u64, l: u64| {
        if na < avoid.len() {
            avoid[na] = (s & !0xFFF, ((s & 0xFFF) + l + 0xFFF) & !0xFFF);
            na += 1;
        }
    };
    p.for_each_boot_span(&mut add);
    for &(s, l) in p.modules() {
        add(s, l);
    }
    p.trampoline_pa = bootinfo::pick_trampoline(p.memmap(), &avoid[..na], azos_limits::X86_AP_TRAMPOLINE_PA as u64);
}

/// A spurious IRQ 7 or 15 must not arrive as `#DF`.
pub fn mask_8259() {
    for (first, last) in crate::irq::encode::PIC_PORTS {
        azos_arch_api::ioport::reserve(first, last);
    }
    for (port, v) in crate::irq::encode::pic_remap(crate::irq::encode::PIC_VECTOR_BASE) {
        crate::cpu::outb(port, v);
    }
    crate::cpu::outb(0x21, 0xFF);
    crate::cpu::outb(0xA1, 0xFF);
}
