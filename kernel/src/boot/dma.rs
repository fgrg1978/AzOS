// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! DMA domains at boot (Kconfig "DMA and IOMMU").
//!
//! Every driver that does DMA reaches memory through a domain (`crates/drivers/dma`, `azos_drv_virtio::virtio::Dma`).
//! [`dma_init`] runs first, before any virtio device is touched, and installs the DEFAULT domain: software-checked or identity
//! (Kconfig `DMA_DOMAIN_*`), coherent unless `DMA_NONCOHERENT` (a device the firmware declares `dma-coherent` is then recorded as
//! coherent, [`declare_coherent_devices`]), in which case it also installs the arch's cache maintenance and refuses to boot where
//! there is none (a non-coherent machine without it corrupts data silently). virtio-mmio devices and every PCI function without a
//! domain of their own use the default.
//!
//! The boot also says, per kind, which platform bus masters the firmware lists with no IOMMU before them (`[DMA] hole:`).
//!
//! With an `iommu-*` feature (Kconfig IOMMU_*, on by default), [`iommu_init`] runs in the PCI bring-up, after enumeration and
//! before any PCI driver: it finds the IOMMU (the hardware bus's `riscv-iommu` PCI function on riscv64, its `smmuv3` device-tree
//! node on aarch64, the ACPI DMAR / IVRS on x86_64; none: no IOMMU, said once), brings it up and places every enumerated function
//! by what its driver declares in its `hwbus.ids` (`dma`, `azos_iommu::place`):
//!
//! - a driver that maps every DMA through its domain gets a translating domain of its own: the driver maps its buffers, then
//!   `Dma::enable` points the unit at the domain's page table, and from then on a DMA to a page nobody mapped is refused and
//!   logged by the fault task. NVMe and AHCI declare it with Kconfig IOMMU_STORAGE_TRANSLATE (`dma=IOMMU_STORAGE_TRANSLATE`);
//! - a function no domain confines (its driver hands the device physical addresses, or no domain could be made for it) is
//!   unconfined: blocked, in every posture; said per function. A driver that maps all its DMA
//!   is then not probed ([`iommu_blocks`]); one that hands physical addresses still is;
//! - a function no kernel driver binds is blocked. A ring-3 driver of it that maps memory for it (`DEVICE_DMA_MAP`) gets a
//!   translating domain of its own then ([`ring3_domain`]), pointed at an empty table before its first mapping: the device
//!   reaches what ring 3 mapped and nothing else.
//!   A function in an isolation group gets one domain for the whole group (`ring3_group`), bound to one process.
//!
//! A function with a translating domain is blocked until its driver enables it, and [`master_standing`] tells the PCI bring-up
//! whose bus mastering to clear. With no unit, Kconfig DEVICE_FAIL_CLOSED decides: it clears the functions no driver bound; without
//! it (the General posture) they pass, and each one left mastering is a `Rule::DmaGate` record. Once every PCI
//! driver had its turn, [`iommu_settle`] blocks each function none of them took, treats a bound one whose driver never enabled
//! its domain as unconfined, and only then says which ones translate. Each function held in Block is recorded as `Rule::DmaGate`.
//!
//! The signed topology comes from a volume, so it is read later: `pci_allow` then lets through the unconfined ones it names.
//!
//! IOMMU_BYPASS, an explicit choice, puts every function in pass-through.
//!
//! On x86_64 where the ACPI table of the units offers interrupt remapping (and X86_INTR_REMAP_NEVER unset), [`iommu_init`] also
//! enables it: the IOAPIC pins and every MSI route take a table entry for their requester id, and once all are converted the units
//! refuse the compatibility format. [`interrupt_remapping`] says `On` from then on.

use azos_crypto::measure::DmaCounts;
use azos_dma::{AddrRange, DmaAddr, DmaDomain, DmaError, Direction, DomainKind, DomainOps, IdentityDomain, SoftState, FULL_RANGE};
use azos_sync::SpinLock;

use crate::kprintln;

/// Live mappings one domain records (Kconfig `DMA_MAP_ENTRIES`).
const ENTRIES: usize = azos_limits::DMA_MAP_ENTRIES as usize;

/// Are the devices cache-coherent with the CPU?
const COHERENT: bool = !azos_limits::DMA_NONCOHERENT;

/// A [`DomainOps`] behind a lock: the `&self` domain a driver holds. Empty until [`Locked::set`]; an empty one refuses every
/// mapping.
pub(crate) struct Locked<S>(SpinLock<Option<S>>);

impl<S> Locked<S> {
    pub(crate) const fn empty() -> Self {
        Locked(SpinLock::new(None))
    }

    pub(crate) fn set(&self, domain: S) {
        *self.0.lock() = Some(domain);
    }

    /// `f` of the domain in this slot, if it holds one.
    #[cfg(any(feature = "iommu-riscv", feature = "iommu-smmuv3", feature = "iommu-vtd", feature = "iommu-amdvi"))]
    fn with<T>(&self, f: impl FnOnce(&mut S) -> T) -> Option<T> {
        self.0.lock().as_mut().map(f)
    }
}

impl<S: DomainOps + Send> DmaDomain for Locked<S> {
    fn map(&self, pa: u64, len: usize, dir: Direction) -> Result<DmaAddr, DmaError> {
        self.0.lock().as_mut().ok_or(DmaError::Iommu)?.map(pa, len, dir)
    }
    fn unmap(&self, bus: DmaAddr, len: usize) -> Result<(), DmaError> {
        self.0.lock().as_mut().ok_or(DmaError::Iommu)?.unmap(bus, len)
    }
    fn settle(&self) -> Result<(), DmaError> {
        self.0.lock().as_mut().ok_or(DmaError::Iommu)?.settle()
    }
    fn coherent(&self) -> bool {
        COHERENT
    }
    fn kind(&self) -> DomainKind {
        match self.0.lock().as_ref() {
            Some(d) => d.kind(),
            None => DomainKind::Identity,
        }
    }
    fn enable(&self) -> Result<(), DmaError> {
        self.0.lock().as_mut().ok_or(DmaError::Iommu)?.enable()
    }
    fn allow_msi(&self, doorbell: u64) -> Result<(), DmaError> {
        self.0.lock().as_mut().ok_or(DmaError::Iommu)?.allow_msi(doorbell)
    }
    fn message(&self, message: (u64, u32)) -> Result<(u64, u32), DmaError> {
        self.0.lock().as_mut().ok_or(DmaError::Iommu)?.message(message)
    }
    fn cpu_limit(&self, bus_limit: u64) -> u64 {
        self.0.lock().as_ref().map_or(bus_limit, |d| d.cpu_limit(bus_limit))
    }
}

static SOFT: Locked<SoftState<ENTRIES>> = Locked::empty();
static IDENTITY: IdentityDomain = IdentityDomain::new(COHERENT);

/// Install the arch's cache maintenance, if it has any (riscv64: Zicbom, probed, else the SiFive composable cache the device tree
/// names; aarch64: always; x86_64: not needed). `false`: none.
#[cfg(any(target_arch = "riscv64", target_arch = "aarch64"))]
fn install_cache_ops() -> bool {
    if azos_arch::cache::cmo_available() {
        azos_dma::cache::install(azos_arch::cache::cmo_clean, azos_arch::cache::cmo_flush);
        return true;
    }
    #[cfg(target_arch = "riscv64")]
    {
        ccache::install()
    }
    #[cfg(not(target_arch = "riscv64"))]
    {
        false
    }
}

/// x86_64: the masters are coherent, there is nothing to install.
#[cfg(not(any(target_arch = "riscv64", target_arch = "aarch64")))]
fn install_cache_ops() -> bool {
    false
}

/// The SiFive composable cache controller as the maintenance backend of a core without Zicbom (the JH7110's U74): `Flush64` by
/// physical line (`azos_dma::ccache`) for both halves of the pair.
#[cfg(target_arch = "riscv64")]
mod ccache {
    use crate::kprintln;

    /// The device tree `compatible` strings of the controller.
    const COMPATIBLE: [&str; 2] = ["starfive,jh7110-ccache", "sifive,ccache0"];

    struct Regs;

    impl azos_dma::ccache::Flush64 for Regs {
        fn flush_line(&self, pa: u64) {
            // SAFETY: `install` selected the controller before the pair below was installed; `flush_range` hands over
            // line-aligned addresses of the range the caller gave.
            unsafe { azos_arch::cache::ccache_flush_line(pa) }
        }
    }

    /// Both halves of the pair: `Flush64` writes back and drops, and a flush where a clean would do costs a refill, never data.
    unsafe fn maintain(va: usize, len: usize) {
        let pa = azos_mm::addr::virt_to_phys(va) as u64;
        azos_dma::ccache::flush_range(&Regs, pa, len as u64);
    }

    /// Find the controller on the hardware bus, map its window and install the pair. `false`: the tree names none, or its window
    /// did not map.
    pub(super) fn install() -> bool {
        let found = azos_drv_bus::hwbus::with(|bus| {
            bus.iter()
                .find(|(_, s)| s.dev.compatible().any(|c| COMPATIBLE.contains(&c)))
                .map(|(_, s)| (s.dev.base as usize, s.dev.size as usize))
        });
        let Some((base, size)) = found else { return false };
        if size <= azos_dma::ccache::FLUSH64 + 8 || !crate::boot::map_mmio_region(base, size) {
            azos_records::kwarn!("[DMA] cache controller at {:#x}: window not usable", base);
            return false;
        }
        azos_arch::cache::ccache_select(base + azos_dma::ccache::FLUSH64);
        azos_dma::cache::install(maintain, maintain);
        kprintln!("[DMA] cache maintenance: SiFive cache controller at {:#x}, Flush64 per {}-byte line", base, azos_dma::ccache::LINE);
        true
    }
}

/// Record, from what the hardware bus found, the platform devices that differ from the default domain
/// ([`azos_dma::registry::declare_mmio`]): those whose DMA the firmware declared cache-coherent (device tree `dma-coherent`) on a
/// platform whose default is not, so their drivers skip the cache maintenance; and those behind a bus whose `dma-ranges` moves
/// their DMA addresses (a Raspberry Pi's VideoCore bus sees RAM at 0xc000_0000), so every address their drivers hand them carries
/// the offset. A device cannot be less coherent than a coherent default. Counted so the boot log shows what the firmware said.
fn declare_mmio_devices() {
    use azos_dma::registry::MmioView;
    let view_of = |d: &azos_drv_bus::hwbus::Device| -> Option<MmioView> {
        let declare_coherent = !COHERENT && d.dma_coherent;
        if d.base == 0 || (!declare_coherent && d.dma_offset == 0) {
            return None;
        }
        Some(MmioView {
            coherent: declare_coherent.then_some(true),
            offset: d.dma_offset,
            cpu_limit: if d.dma_offset == 0 { u64::MAX } else { d.dma_mask },
        })
    };
    let (mut coherent, mut translated, mut refused) = (0u32, 0u32, 0u32);
    azos_drv_bus::hwbus::with(|bus| {
        // One record per run of devices that share a view: the smallest range of register bases holding them, if no device with
        // another view (or none) starts inside it; else one record per device.
        let mut done = [0u64; 64];
        let mut ndone = 0usize;
        for (_, slot) in bus.iter() {
            let Some(view) = view_of(&slot.dev) else { continue };
            if done[..ndone].contains(&slot.dev.base) {
                continue;
            }
            let same = |d: &azos_drv_bus::hwbus::Device| view_of(d) == Some(view);
            let (lo, hi) = bus.iter().filter(|(_, s)| same(&s.dev))
                .fold((u64::MAX, 0), |(lo, hi), (_, s)| (lo.min(s.dev.base), hi.max(s.dev.base)));
            let clean = !bus.iter().any(|(_, s)| !same(&s.dev) && s.dev.base != 0 && lo <= s.dev.base && s.dev.base <= hi);
            let (lo, hi) = if clean { (lo, hi) } else { (slot.dev.base, slot.dev.base) };
            let members = bus.iter().filter(|(_, s)| same(&s.dev) && lo <= s.dev.base && s.dev.base <= hi).count() as u32;
            match azos_dma::registry::declare_mmio(lo, hi, view) {
                Ok(()) => {
                    if view.coherent.is_some() {
                        coherent += members;
                    }
                    if view.offset != 0 {
                        translated += members;
                        kprintln!("[DMA] devices at {:#x}..={:#x}: bus address = CPU address + {:#x}, CPU 0..={:#x} (dma-ranges)",
                            lo, hi, view.offset, view.cpu_limit);
                    }
                }
                Err(_) => refused += members,
            }
            for (_, s) in bus.iter().filter(|(_, s)| same(&s.dev) && lo <= s.dev.base && s.dev.base <= hi) {
                if ndone < done.len() {
                    done[ndone] = s.dev.base;
                    ndone += 1;
                }
            }
        }
    });
    if !COHERENT || translated != 0 {
        kprintln!("[DMA] {} device(s) declared dma-coherent by the firmware, {} behind a translating bus, {} not recorded",
            coherent, translated, refused);
    }
}

/// Say which bus masters the firmware lists with no IOMMU before them, by kind: no unit can confine them. PCI functions are not
/// counted (the ACPI firmware's memory and ports are no master): the IOMMU lines of the PCI bring-up say whether their host's unit came up.
fn report_dma_hole() -> u32 {
    use azos_drv_bus::hwbus::BusKind;
    let mut hole = azos_dtb::DmaHole::default();
    azos_drv_bus::hwbus::with(|bus| {
        for (_, slot) in bus.iter().filter(|(_, s)| !matches!(s.dev.kind, BusKind::Pci | BusKind::Acpi)) {
            let d = &slot.dev;
            hole.note(d.has_iommu, d.kind == BusKind::VirtioMmio, d.compatible());
        }
    });
    if hole.total() == 0 {
        kprintln!("[DMA] hole: none outside an IOMMU");
        return 0;
    }
    kprintln!("[DMA] hole: {} bus master(s) outside any IOMMU", hole.total());
    for (kind, n) in hole.present() {
        kprintln!("[DMA] hole: {} x {}", kind.name(), n);
    }
    hole.total()
}

/// Install the default domain over RAM `[ram.0, ram.1)`. Before the first virtio device is probed (the entropy seed reads one).
pub(crate) fn dma_init(ram: (u64, u64), counts: &mut DmaCounts) {
    if !COHERENT && !install_cache_ops() {
        crate::boot::isa::refuse_text(
            "[DMA] DMA_NONCOHERENT is set but this machine has no cache maintenance (riscv64: Zicbom, \
             see RV_ZICBOM, or a SiFive cache controller in the device tree): refusing to boot rather \
             than corrupt DMA data",
        );
    }
    declare_mmio_devices();
    counts.without_iommu = report_dma_hole();
    let coherence = if COHERENT { "coherent" } else { "non-coherent, cache maintenance on" };
    let installed = if azos_limits::DMA_DOMAIN_SOFT {
        SOFT.set(SoftState::new(AddrRange::new(ram.0, ram.1), FULL_RANGE, COHERENT));
        azos_dma::registry::install_default(&SOFT)
    } else {
        azos_dma::registry::install_default(&IDENTITY)
    };
    if installed.is_err() {
        azos_records::kerr!("[DMA] a default domain was already installed");
        return;
    }
    if azos_limits::DMA_DOMAIN_SOFT {
        kprintln!("[DMA] default domain: software-checked over RAM {:#x}..{:#x}, {} mappings, {}",
            ram.0, ram.1, ENTRIES, coherence);
    } else {
        kprintln!("[DMA] default domain: identity (unchecked), {}", coherence);
    }
    let unconfined = ring3_unconfined();
    RING3_UNCONFINED.store(unconfined, core::sync::atomic::Ordering::Release);
    azos_ipc::mmio_cap::set_writable_master_policy(ring3_window_policy);
    azos_ipc::dma_bind::set_hooks(azos_ipc::dma_bind::Hooks {
        domain: ring3_domain,
        master: ring3_master,
        quiesce: ring3_quiesce,
        unconfined,
        report: ring3_report,
    });
    if unconfined {
        azos_records::kwarn!("[DMA] ring 3 may master the bus without an IOMMU (DMA_RING3_WITHOUT_IOMMU): \
                              a ring-3 driver of such a device is kernel-trust; each binding is recorded");
    } else {
        kprintln!("[DMA] ring 3 masters the bus only behind an IOMMU: memory for any other device is refused");
    }
}

/// Kconfig `DMA_RING3_WITHOUT_IOMMU`, unless the gate's refusal rows withhold it for the boot.
pub(crate) fn ring3_unconfined() -> bool {
    azos_limits::DMA_RING3_WITHOUT_IOMMU && !canary!("dma-ring3-refusal")
}

/// Kconfig `DEVICE_FAIL_CLOSED` (or `DMA_MASTER_NEEDS_IOMMU`): a device that cannot be confined is refused where there is no
/// IOMMU too. Behind one, every posture refuses it ([`refuse_unconfined`]).
#[cfg(feature = "pci")]
pub(crate) fn fail_closed() -> bool {
    (azos_limits::DEVICE_FAIL_CLOSED || azos_limits::DMA_MASTER_NEEDS_IOMMU) && refuse_unconfined()
}

/// Kconfig `DMA_MASTER_NEEDS_IOMMU` with no unit driven: no PCI function's kernel driver is probed.
#[cfg(feature = "pci")]
pub(crate) fn unit_required_absent() -> bool {
    #[cfg(any(feature = "iommu-riscv", feature = "iommu-smmuv3", feature = "iommu-vtd", feature = "iommu-amdvi"))]
    let up = hw::iommu_up();
    #[cfg(not(any(feature = "iommu-riscv", feature = "iommu-smmuv3", feature = "iommu-vtd", feature = "iommu-amdvi")))]
    let up = false;
    azos_pci::needs_absent_unit(azos_limits::DMA_MASTER_NEEDS_IOMMU, up) && refuse_unconfined()
}

/// Whether the boot keeps memory or its driver from `rid` for want of a unit or of a domain of its own, and for nothing else.
#[cfg(feature = "pci")]
pub(crate) fn unconfinable(rid: u32) -> bool {
    #[cfg(any(feature = "iommu-riscv", feature = "iommu-smmuv3", feature = "iommu-vtd", feature = "iommu-amdvi"))]
    if hw::iommu_up() {
        return hw::unconfinable(rid);
    }
    let _ = rid;
    unit_required_absent()
}

/// Let `rid`, which a signed allowance covers, reach memory with nothing to confine it; or hold it again. `false`: its unit did not
/// take the order. Its bus master bit is the caller's.
#[cfg(feature = "pci")]
pub(crate) fn let_through(rid: u32, open: bool) -> bool {
    #[cfg(any(feature = "iommu-riscv", feature = "iommu-smmuv3", feature = "iommu-vtd", feature = "iommu-amdvi"))]
    return hw::let_through(rid, open);
    #[cfg(not(any(feature = "iommu-riscv", feature = "iommu-smmuv3", feature = "iommu-vtd", feature = "iommu-amdvi")))]
    {
        let _ = (rid, open);
        true
    }
}

/// A function the unit cannot confine is blocked, whatever the posture. Its ways out are IOMMU_BYPASS, for all of them, and a signed
/// allowance (`pci_allow`), for the one it names.
#[cfg(feature = "pci")]
pub(crate) fn refuse_unconfined() -> bool {
    !canary!("iommu-fail-open")
}

/// `None` (the unit itself, or a function the firmware left running): the Bus Master Enable gates leave the function alone. A bypass build is judged as with no unit.
#[cfg(feature = "pci")]
pub(crate) fn master_standing(info: &azos_pci::FunctionInfo) -> Option<azos_pci::Standing> {
    #[cfg(any(feature = "iommu-riscv", feature = "iommu-smmuv3", feature = "iommu-vtd", feature = "iommu-amdvi"))]
    let held = hw::master_hold(info.bdf.requester_id())?;
    #[cfg(not(any(feature = "iommu-riscv", feature = "iommu-smmuv3", feature = "iommu-vtd", feature = "iommu-amdvi")))]
    let held = (false, false);
    Some(azos_pci::Standing::new(held, crate::boot::hwbus::pci_bound(info), azos_limits::IOMMU_BYPASS))
}

/// What `rid`, a bridge no driver took, is told to write so that `message` arrives; it reaches nothing else. `None`: its unit does
/// not let it.
#[cfg(feature = "pci")]
pub(crate) fn port_message(rid: u32, message: (u64, u32)) -> Option<(u64, u32)> {
    #[cfg(any(feature = "iommu-riscv", feature = "iommu-smmuv3", feature = "iommu-vtd", feature = "iommu-amdvi"))]
    {
        hw::port_message(rid, message)
    }
    #[cfg(not(any(feature = "iommu-riscv", feature = "iommu-smmuv3", feature = "iommu-vtd", feature = "iommu-amdvi")))]
    {
        let _ = rid;
        Some(message)
    }
}

/// Ring 3 may give memory to, and hold writable, a device no IOMMU confines.
static RING3_UNCONFINED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// May ring 3 hold the registers of device `dev`, which masters the bus, writable (a topology grant of its window or of the ports
/// of its I/O BARs): only where an IOMMU will confine it, or the build accepts that its driver is kernel-trust. A refusal is said
/// here and recorded by the caller (`Rule::Ring3Dma`, why 4 and 5).
fn ring3_window_policy(dev: u32) -> bool {
    if RING3_UNCONFINED.load(core::sync::atomic::Ordering::Acquire) || ring3_confinable(dev) || canary!("dma-ring3-window-anyway") {
        return true;
    }
    azos_records::kwarn!("[DMA] device {}: its registers refused to ring 3: it masters the bus and no IOMMU confines it", dev);
    false
}

/// How the platform confines the interrupts a PCI function sends. x86_64: `On` once the units refuse compatibility-format
/// interrupts (`hw::ir`); until then the firmware's offer only says the hardware has remapping, so an IOMMU domain confines
/// memory and not interrupts. The other ISAs' functions behind a unit reach of the interrupt controller what their domain maps: a
/// doorbell that holds them to their own interrupts, or, for a kernel driver's alone, the interrupt file ([`hw::msi_window`]).
#[cfg(any(target_arch = "x86_64", target_arch = "riscv64", feature = "pci"))]
fn interrupt_remapping() -> azos_dma::InterruptRemapping {
    #[cfg(target_arch = "x86_64")]
    {
        #[cfg(any(feature = "iommu-vtd", feature = "iommu-amdvi"))]
        if intr_sealed() {
            return azos_dma::InterruptRemapping::On;
        }
        crate::boot_hooks::interrupt_remapping()
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        azos_dma::InterruptRemapping::NotNeeded
    }
}

/// The unit refuses compatibility-format interrupts: every MSI and IOAPIC message that reaches a CPU went through a table entry.
#[cfg(any(feature = "iommu-vtd", feature = "iommu-amdvi"))]
static SEALED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

#[cfg(any(feature = "iommu-vtd", feature = "iommu-amdvi"))]
pub(crate) fn intr_sealed() -> bool {
    SEALED.load(core::sync::atomic::Ordering::Acquire)
}

/// May ring 3 be interrupted by message: where the build accepts a kernel-trust driver (`DMA_RING3_WITHOUT_IOMMU`), or where a
/// function cannot send an interrupt the kernel did not route for it (x86_64: remapping sealed; aarch64: the ITS, by the function's
/// DeviceID; riscv64: an MSI window of the IOMMU). `function`: the driver names the PCI function (`PORT_SRC_MSI`), whose domain maps
/// its doorbell ([`crate::boot_hooks::msi_doorbell`]); one with none gets no message. A slot a row names (`msi.<k>`) has no requester
/// id to be routed for, so not while remapping is on, and on riscv64 and aarch64 not while an IOMMU is up.
// arch-only: aarch64 without PCI does not call it.
#[cfg(any(target_arch = "x86_64", target_arch = "riscv64", feature = "pci"))]
pub(crate) fn ring3_msi_allowed(function: bool) -> bool {
    #[cfg(any(feature = "iommu-vtd", feature = "iommu-amdvi"))]
    if !function && azos_arch_api::IntrRemap::intr_remap_on(&azos_arch::ARCH) {
        return false;
    }
    if RING3_UNCONFINED.load(core::sync::atomic::Ordering::Acquire) {
        return true;
    }
    let doorbell_unmapped = !function && !cfg!(target_arch = "x86_64") && iommu_running();
    interrupt_remapping().confines_interrupts() && !doorbell_unmapped
}

/// Has the machine an IOMMU.
// arch-only: its one caller is `ring3_msi_allowed`.
#[cfg(any(target_arch = "x86_64", target_arch = "riscv64", feature = "pci"))]
fn iommu_running() -> bool {
    #[cfg(any(feature = "iommu-riscv", feature = "iommu-smmuv3", feature = "iommu-vtd", feature = "iommu-amdvi"))]
    {
        hw::iommu_up()
    }
    #[cfg(not(any(feature = "iommu-riscv", feature = "iommu-smmuv3", feature = "iommu-vtd", feature = "iommu-amdvi")))]
    {
        false
    }
}

/// Will an IOMMU confine device `dev` for ring 3: a PCI function while one is up (`hw::ring3_domain` gives it a translating
/// domain of its own) and the platform confines its interrupts too.
fn ring3_confinable(dev: u32) -> bool {
    use azos_drv_bus::hwbus::{self, Handle};
    hwbus::with(|b| b.get(Handle(dev)).map(|s| s.dev)).is_some_and(|d| device_confinable(&d))
}

/// The function's own unit remaps its interrupts, where that is what confines them: elsewhere a translated function reaches of the
/// interrupt controller only the doorbell its domain maps.
#[cfg(any(feature = "iommu-vtd", feature = "iommu-amdvi"))]
use hw::remapped as interrupts_held;
#[cfg(any(feature = "iommu-riscv", feature = "iommu-smmuv3"))]
fn interrupts_held(_rid: u32) -> bool {
    true
}

/// [`ring3_confinable`] of a device record, without the bus lock (the bus asks it under its own).
pub(crate) fn device_confinable(d: &azos_drv_bus::hwbus::Device) -> bool {
    use azos_drv_bus::hwbus::BusKind;
    #[cfg(any(feature = "iommu-riscv", feature = "iommu-smmuv3", feature = "iommu-vtd", feature = "iommu-amdvi"))]
    if d.kind == BusKind::Pci {
        let rid = azos_pci::Bdf::new(d.pci.bus, d.pci.device, d.pci.function).requester_id();
        return hw::iommu_up() && hw::confinable(rid) && hw::group_confinable(rid)
            && interrupt_remapping().confines_interrupts() && interrupts_held(rid);
    }
    let _ = (d, BusKind::Pci);
    false
}

/// The console line of a ring-3 binding's end.
fn ring3_report(e: azos_ipc::dma_bind::Ended) {
    use azos_ipc::dma_bind::Outcome;
    let at = match (e.exit, e.outcome) {
        (true, _) => "the exit",
        (false, Outcome::MapUnconfirmed) => "the map",
        (false, _) => "the unmap",
    };
    match e.outcome {
        Outcome::Released => kprintln!("[DMA] device {}: {} of tid {} ended its binding, {} bytes back", e.dev, at, e.tid, e.bytes),
        Outcome::NotStopped | Outcome::UnmapFailed | Outcome::MapUnconfirmed => azos_records::kerr!(
            "[DMA] device {}: {} of tid {}: {} bytes kept from the allocator ({}); no ring-3 memory for it until the next boot",
            e.dev, at, e.tid, e.bytes,
            match e.outcome {
                Outcome::NotStopped => "it could not be shown stopped",
                Outcome::UnmapFailed => "the domain's unmap failed",
                _ => "the domain's flush after the map failed",
            }),
    }
}

/// Are `a` and `b` PCI functions of one isolation group? Called under the bus lock, so it takes none.
pub(crate) fn same_group(a: &azos_drv_bus::hwbus::Device, b: &azos_drv_bus::hwbus::Device) -> bool {
    use azos_drv_bus::hwbus::BusKind;
    #[cfg(any(feature = "iommu-riscv", feature = "iommu-smmuv3", feature = "iommu-vtd", feature = "iommu-amdvi"))]
    if a.kind == BusKind::Pci && b.kind == BusKind::Pci {
        let rid = |d: &azos_drv_bus::hwbus::Device| azos_pci::Bdf::new(d.pci.bus, d.pci.device, d.pci.function).requester_id();
        let lead = crate::boot::pci::group_lead(rid(a));
        return lead.is_some() && lead == crate::boot::pci::group_lead(rid(b));
    }
    let _ = (a, b, BusKind::Pci);
    false
}

/// The domain a ring-3 driver maps memory for the device `dev` (a hardware bus handle) through: a PCI function's own translating
/// domain while an IOMMU is up (made on first use), else the domain the registry gives the device, as it would a kernel driver.
/// `None`: an IOMMU is up and the function cannot have a domain of its own, so nothing it is given would reach it.
fn ring3_domain(dev: u32, live: bool, owner: u32) -> Option<&'static dyn DmaDomain> {
    use azos_drv_bus::hwbus::{self, BusKind, Handle};
    let d = hwbus::with(|b| b.get(Handle(dev)).map(|s| s.dev))?;
    // Read only by an IOMMU's domains.
    let _ = (live, owner);
    match d.kind {
        // Without PCI support the bus holds no function.
        #[cfg(not(feature = "pci"))]
        BusKind::Pci => None,
        #[cfg(feature = "pci")]
        BusKind::Pci => {
            let rid = azos_pci::Bdf::new(d.pci.bus, d.pci.device, d.pci.function).requester_id();
            #[cfg(any(feature = "iommu-riscv", feature = "iommu-smmuv3", feature = "iommu-vtd", feature = "iommu-amdvi"))]
            if hw::iommu_up() {
                return match crate::boot::pci::group_lead(rid) {
                    Some(lead) => hw::ring3_group(dev, lead, live, owner),
                    None => hw::ring3_domain(rid, live),
                };
            }
            Some(azos_dma::registry::domain_for(Some(rid)))
        }
        // Memory and ports of the firmware's: nothing there does DMA.
        BusKind::Acpi => None,
        BusKind::Dt | BusKind::VirtioMmio => Some(azos_dma::registry::domain_for_mmio(d.base)),
    }
}

/// Run `f` on the PCI function that is the device `dev`. Other devices have no command register.
#[cfg(feature = "pci")]
pub(super) fn with_function<R>(dev: u32, f: impl FnOnce(azos_pci::Bdf) -> R) -> Option<R> {
    use azos_drv_bus::hwbus::{self, BusKind, Handle};
    let d = hwbus::with(|b| b.get(Handle(dev)).map(|s| s.dev)).filter(|d| d.kind == BusKind::Pci)?;
    Some(f(azos_pci::Bdf::new(d.pci.bus, d.pci.device, d.pci.function)))
}

/// A PCI function masters the bus for its ring-3 driver from the first memory it is given: the boot left it off, and ring 3 has
/// no configuration space.
fn ring3_master(dev: u32) {
    #[cfg(feature = "pci")]
    let _ = with_function(dev, crate::boot::pci::master_on);
    #[cfg(not(feature = "pci"))]
    let _ = dev;
}

/// Stop the device `dev` a ring-3 driver left behind from issuing DMA, where no IOMMU confines it: a virtio-mmio transport is
/// reset and the reset confirmed, a PCI function is stopped (`azos_pci::stop_function`). Any other device cannot be shown stopped
/// here (`false`), and the memory it was given stays out of the allocator.
fn ring3_quiesce(dev: u32) -> bool {
    use azos_drv_bus::hwbus::{self, BusKind, Handle};
    let Some(d) = hwbus::with(|b| b.get(Handle(dev)).map(|s| s.dev)) else { return false };
    #[cfg(feature = "pci")]
    if d.kind == BusKind::Pci {
        let bdf = azos_pci::Bdf::new(d.pci.bus, d.pci.device, d.pci.function);
        let stopped = crate::boot::pci::stop(bdf);
        if !stopped && !crate::boot::pci::present(bdf) {
            crate::boot::hwbus::device_gone(Handle(dev));
        }
        return stopped;
    }
    if d.kind != BusKind::VirtioMmio || d.base == 0 {
        return false;
    }
    #[cfg(not(any(feature = "starfive", feature = "spacemit")))]
    {
        // SAFETY: the transport window the enumerator read, which the kernel keeps mapped; a reset touches only its status
        // register.
        unsafe { azos_drv_virtio::virtio::reset_confirmed(d.base as *mut u32) }
    }
    #[cfg(any(feature = "starfive", feature = "spacemit"))]
    {
        false
    }
}

#[cfg(any(
    feature = "iommu-riscv",
    feature = "iommu-smmuv3",
    feature = "iommu-vtd",
    feature = "iommu-amdvi"
))]
pub(crate) use hw::{fault_task, iommu_blocks, iommu_init, iommu_settle, iommu_up};
#[cfg(feature = "iommu-riscv")]
pub(crate) use hw::{msi_message, msi_unroute, msi_window};
#[cfg(any(feature = "iommu-vtd", feature = "iommu-amdvi"))]
pub(crate) use hw::ir::unroute_requester;

#[cfg(any(
    feature = "iommu-riscv",
    feature = "iommu-smmuv3",
    feature = "iommu-vtd",
    feature = "iommu-amdvi"
))]
mod hw {
    use core::sync::atomic::{AtomicBool, Ordering};

    use azos_iommu::domain::{IoDomain, KeptList, Region};
    use azos_iommu::fleet::{Down, Driven, Fleet};
    use azos_iommu::idmap::Behind;
    // How a unit knows the PCI functions: by the device tree's `iommu-map`, or by the scopes of the ACPI tables.
    #[cfg(any(feature = "iommu-riscv", feature = "iommu-smmuv3"))]
    use azos_iommu::idmap::IdMap as Ids;
    #[cfg(not(any(feature = "iommu-riscv", feature = "iommu-smmuv3")))]
    use azos_iommu::cover::Covers as Ids;
    use azos_iommu::{
        AttachLog, Attached, DmaFault, DomainMode, IntrMsi, Invalidation, IommuError, IommuUnit, Placement, Settled, TableMem,
        UnitHandle, Why,
    };
    #[cfg(feature = "iommu-vtd")]
    use azos_drvkit::Mmio;
    #[cfg(not(all(feature = "iommu-smmuv3", feature = "hyp-monitor")))]
    use azos_drvkit::Window;
    use azos_sync::SpinLock;
    use alloc::vec::Vec;

    use super::{DmaCounts, Locked, COHERENT, ENTRIES};
    #[cfg(not(all(feature = "iommu-smmuv3", feature = "hyp-monitor")))]
    use crate::boot::registers;
    use crate::kprintln;

    /// Table, queue and page-table memory from the page allocator.
    struct KMem;

    impl KMem {
        /// The CPU's pointer to physical address `pa`: the direct map.
        fn ptr(pa: u64) -> *mut u8 {
            azos_mm::addr::phys_to_virt(pa as usize) as *mut u8
        }
    }

    impl TableMem for KMem {
        fn alloc_page(&self) -> Option<u64> {
            azos_mm::pmm::alloc_page().ok().map(|p| p.as_usize() as u64)
        }
        fn alloc_aligned(&self, bytes: usize, align: usize) -> Option<u64> {
            let page = azos_arch::PAGE_SIZE;
            azos_mm::pmm::alloc_contiguous_aligned(bytes.div_ceil(page), align.max(page))
                .ok()
                .map(|p| p.as_usize() as u64)
        }
        fn free_page(&self, pa: u64) {
            azos_mm::pmm::free_page(azos_mm::addr::PhysAddr::new(pa as usize));
        }
        fn read64(&self, pa: u64, idx: usize) -> u64 {
            // SAFETY: `pa` is table memory this module allocated (the trait's contract), which the direct map covers; `idx` is
            // inside it.
            unsafe { core::ptr::read_volatile((Self::ptr(pa) as *const u64).add(idx)) }
        }
        fn write64(&self, pa: u64, idx: usize, val: u64) {
            // SAFETY: as `read64`.
            unsafe { core::ptr::write_volatile((Self::ptr(pa) as *mut u64).add(idx), val) }
        }
        fn clean(&self, pa: u64, len: usize) {
            // A unit that does not snoop the CPU's caches reads what the CPU wrote back; the machines whose DMA masters don't are
            // the ones whose IOMMU doesn't either.
            if !COHERENT {
                // SAFETY: the range is table memory this module allocated.
                unsafe { azos_dma::cache::clean_installed(Self::ptr(pa) as usize, len) };
            }
        }
        fn invalidate(&self, pa: u64, len: usize) {
            // Drop the lines a unit that does not snoop wrote around: the queues it writes are clean in the cache
            // (`TableMem::invalidate`), so the write-back half of the flush writes nothing.
            if !COHERENT {
                // SAFETY: as `clean` above.
                unsafe { azos_dma::cache::flush_installed(Self::ptr(pa) as usize, len) };
            }
        }
    }

    static MEM: KMem = KMem;

    /// Kconfig `IOMMU_LAZY_INVALIDATION` (only the General posture can set it), `IOMMU_LAZY_BATCH`, `IOMMU_LAZY_FLUSH_MS`.
    const INVALIDATION: Invalidation = Invalidation::of(
        !azos_limits::IOMMU_LAZY_INVALIDATION,
        azos_limits::IOMMU_LAZY_BATCH as u8,
        azos_limits::IOMMU_LAZY_FLUSH_MS,
    );

    /// One unit, shared by the domains and the fault task behind a lock.
    struct Shared<U>(SpinLock<Option<U>>);

    impl<U> Shared<U> {
        const fn empty() -> Self {
            Shared(SpinLock::new(None))
        }
    }

    impl<U: IommuUnit + Send> UnitHandle for Shared<U> {
        fn attach(&self, dev: u32, mode: DomainMode) -> Result<(), IommuError> {
            match self.0.lock().as_mut() {
                Some(u) => u.attach(dev, mode),
                None => Err(IommuError::Unsupported("no unit")),
            }
        }
        fn flush(&self, dev: u32) -> Result<(), IommuError> {
            match self.0.lock().as_mut() {
                Some(u) => u.flush(dev),
                None => Err(IommuError::Unsupported("no unit")),
            }
        }
        fn poll_faults(&self, sink: &mut dyn FnMut(DmaFault)) -> usize {
            match self.0.lock().as_mut() {
                Some(u) => u.poll_faults(sink),
                None => 0,
            }
        }
        fn holds_mappings(&self) -> bool {
            self.0.lock().as_ref().is_some_and(|u| u.holds_mappings())
        }
        fn page(&self, dev: u32, iova: u64, was: bool, to: Option<(u64, azos_iommu::Perm)>) -> Result<(), IommuError> {
            match self.0.lock().as_mut() {
                Some(u) => u.page(dev, iova, was, to),
                None => Err(IommuError::Unsupported("no unit")),
            }
        }
        fn intr_remap_enable(&self, ids: azos_iommu::ApicIds) -> Result<(), IommuError> {
            match self.0.lock().as_mut() {
                Some(u) => u.intr_remap_enable(ids),
                None => Err(IommuError::Unsupported("no unit")),
            }
        }
        fn intr_remap_seal(&self) -> Result<(), IommuError> {
            match self.0.lock().as_mut() {
                Some(u) => u.intr_remap_seal(),
                None => Err(IommuError::Unsupported("no unit")),
            }
        }
        fn intr_route(&self, rid: u32, vector: u8, dest: u32) -> Result<IntrMsi, IommuError> {
            match self.0.lock().as_mut() {
                Some(u) => u.intr_route(rid, vector, dest),
                None => Err(IommuError::Unsupported("no unit")),
            }
        }
        fn intr_unroute(&self, rid: u32, msi: IntrMsi) -> Result<(), IommuError> {
            match self.0.lock().as_mut() {
                Some(u) => u.intr_unroute(rid, msi),
                None => Err(IommuError::Unsupported("no unit")),
            }
        }
        fn msi_window(&self, rid: u32, at: u64) -> Result<Option<u64>, IommuError> {
            match self.0.lock().as_mut() {
                Some(u) => u.msi_window(rid, at),
                None => Err(IommuError::Unsupported("no unit")),
            }
        }
        fn msi_route(&self, rid: u32, id: u32, file: u64) -> Result<IntrMsi, IommuError> {
            match self.0.lock().as_mut() {
                Some(u) => u.msi_route(rid, id, file),
                None => Err(IommuError::Unsupported("no unit")),
            }
        }
        fn msi_unroute(&self, rid: u32, id: u32) -> Result<(), IommuError> {
            self.0.lock().as_mut().map_or(Ok(()), |u| u.msi_unroute(rid, id))
        }
    }

    #[cfg(feature = "iommu-riscv")]
    static RISCV: Shared<Behind<azos_iommu::riscv::RiscvIommu<Window>>> = Shared::empty();
    #[cfg(all(feature = "iommu-smmuv3", not(feature = "hyp-monitor")))]
    static SMMUV3: Shared<Behind<azos_iommu::smmuv3::Smmuv3<Window>>> = Shared::empty();
    // VIRT_SPLIT: the monitor owns the unit.
    #[cfg(all(feature = "iommu-smmuv3", feature = "hyp-monitor"))]
    static SMMUV3: Shared<Behind<azos_iommu::smmuv3::Smmuv3Remote<crate::entry::aarch64::ext::hyp_monitor::SmmuCalls>>> = Shared::empty();
    /// A hypervisor's unit, on a machine that has none of the ISA's own.
    #[cfg(feature = "iommu-virtio")]
    static VIRTIO: Shared<Behind<azos_iommu::virtio::VirtioIommu<azos_drv_virtio::virtio::iommu::UnitQueues>>> = Shared::empty();

    #[cfg(feature = "iommu-virtio")]
    fn bring_up_virtio<C: azos_pci::ConfigSpace>(
        cfg: &mut C, funcs: &[Option<azos_pci::FunctionInfo>], window: &mut azos_pci::BarWindow,
    ) -> Listed {
        let Some(info) = crate::boot::hwbus::function_for("virtio-iommu", funcs) else { return Listed::NONE };
        match azos_drv_virtio::virtio::iommu::UnitQueues::start(cfg, info, window) {
            Ok((queues, limits)) => {
                let unit = azos_iommu::virtio::VirtioIommu::new(queues, limits);
                let ids = crate::boot::pci::iommu_ids(None, funcs);
                Listed::only(Ok(found(&VIRTIO, unit, ids, 0, Some(info.bdf.requester_id()))))
            }
            Err(why) => {
                azos_records::kerr!("[IOMMU] virtio-iommu {} not used: {}", info.bdf, why);
                Listed::only(Err(Down::Start))
            }
        }
    }

    #[cfg(feature = "iommu-vtd")]
    static VTD: [Shared<Behind<azos_iommu::vtd::Vtd<Window>, Ids>>; UNITS] = [const { Shared::empty() }; UNITS];
    #[cfg(feature = "iommu-amdvi")]
    static AMDVI: [Shared<Behind<azos_iommu::amdvi::AmdVi<Window>, Ids>>; UNITS] = [const { Shared::empty() }; UNITS];
    /// As many as the boot keeps of an ACPI table.
    #[cfg(any(feature = "iommu-vtd", feature = "iommu-amdvi"))]
    const UNITS: usize = azos_arch::firmware::acpi::MAX_IOMMUS;

    /// The translating domains, one per function whose driver maps its DMA (Kconfig `IOMMU_DOMAINS`).
    const DOMAINS: usize = azos_limits::IOMMU_DOMAINS as usize;
    const _: () = assert!(DOMAINS <= azos_iommu::TAGS);
    static POOL: [Locked<IoDomain<ENTRIES>>; DOMAINS] = [const { Locked::empty() }; DOMAINS];
    /// Where the domains' bus addresses come from (Kconfig `IOMMU_IOVA_ALLOC`), set before the first is built. `None`: the physical ones.
    static WINDOW: SpinLock<Option<azos_iommu::iova::Window>> = SpinLock::new(None);

    fn choose_window() {
        if !azos_limits::IOMMU_IOVA_ALLOC {
            return;
        }
        let window = azos_iommu::iova::Window::of(azos_mm::vmm::noted_memory());
        match window {
            Some(w) => kprintln!("[IOMMU] a device is told bus addresses of its domain's own, up to {:#x}", w.top()),
            None => azos_records::kwarn!("[IOMMU] no memory below 4 GiB to take bus addresses from: a device is told physical ones"),
        }
        *WINDOW.lock() = window;
    }
    /// `POOL[i]` was handed to ring 3 (`ring3_domain`).
    static RING3: [AtomicBool; DOMAINS] = [const { AtomicBool::new(false) }; DOMAINS];

    /// How the unit has each PCI function attached, as it accepted it.
    static ATTACHED: SpinLock<AttachLog<{ azos_limits::PCI_MAX_FUNCTIONS as usize }>> = SpinLock::new(AttachLog::new());

    fn attached(rid: u32, how: Attached) {
        if !ATTACHED.lock().note(rid, how) {
            azos_records::kwarn!("[IOMMU] {:#06x}: attach not recorded (PCI_MAX_FUNCTIONS): no writable window for ring 3", rid);
        }
    }

    /// Where function `f` goes: by its driver's DMA declaration in `hwbus.ids`.
    fn placement(f: &azos_pci::FunctionInfo, fleet: Fleet<Ids>) -> Placement {
        azos_iommu::place(azos_limits::IOMMU_BYPASS, fleet.is_own(f.bdf.requester_id()), crate::boot::hwbus::dma_of(f))
    }

    /// The units the kernel drives, set once by `iommu_init`.
    static FLEET: SpinLock<Option<Fleet<Ids>>> = SpinLock::new(None);

    fn fleet() -> Option<Fleet<Ids>> {
        *FLEET.lock()
    }

    /// The buses behind a PCI bridge the walk found: only its bus is mapped.
    #[cfg(any(feature = "iommu-vtd", feature = "iommu-amdvi"))]
    fn bridge_at<C: azos_pci::ConfigSpace>(cfg: &C, funcs: &[Option<azos_pci::FunctionInfo>], rid: u16) -> Option<(u8, u8)> {
        let f = funcs.iter().flatten().find(|f| f.bdf.requester_id() == u32::from(rid))?;
        azos_pci::bridge_buses(cfg, f)
    }

    /// What is behind ACPI unit `u`, now that the bridges have their bus numbers.
    #[cfg(any(feature = "iommu-vtd", feature = "iommu-amdvi"))]
    fn acpi_ids<C: azos_pci::ConfigSpace>(cfg: &C, funcs: &[Option<azos_pci::FunctionInfo>], u: crate::boot_hooks::IommuBase) -> Ids {
        // With the functions, the id a bridge to conventional PCI gives those behind it.
        let aliases = funcs.iter().flatten().filter_map(|f| azos_pci::bridge_buses(cfg, f)).map(|(secondary, _)| u32::from(secondary) << 8);
        let known = funcs.iter().flatten().map(|f| f.bdf.requester_id()).chain(aliases);
        crate::boot_hooks::iommu_coverage(u, &|rid| bridge_at(cfg, funcs, rid), known)
    }

    /// Set once by `iommu_init`.
    static KEPT: SpinLock<KeptList> = SpinLock::new(KeptList::new(&[]));

    fn kept() -> KeptList {
        *KEPT.lock()
    }

    fn kept_error(e: azos_dma::DmaError) -> Why {
        if e == azos_dma::DmaError::NoMemory { Why::NoPageTableMemory } else { Why::KeptMemory }
    }

    #[cfg(any(feature = "iommu-vtd", feature = "iommu-amdvi"))]
    fn find_kept<C: azos_pci::ConfigSpace>(cfg: &C, funcs: &[Option<azos_pci::FunctionInfo>]) -> Vec<(u32, Option<Region>)> {
        let mut all = Vec::new();
        for rid in funcs.iter().flatten().map(|f| f.bdf.requester_id()) {
            let before = all.len();
            let Ok(id) = u16::try_from(rid) else { continue };
            if !crate::boot_hooks::iommu_kept_for(id, &|b| bridge_at(cfg, funcs, b), &mut |r| all.push((rid, Some(r)))) {
                all.truncate(before);
                all.push((rid, None));
                azos_records::kwarn!("[IOMMU] {:#06x}: the memory the firmware says it keeps for it is RAM: not opened", rid);
            }
            if all.len() != before {
                kprintln!("[IOMMU] {:#06x}: the firmware keeps memory for it: no ring-3 driver", rid);
            }
        }
        all
    }

    #[cfg(not(any(feature = "iommu-vtd", feature = "iommu-amdvi")))]
    fn find_kept<C: azos_pci::ConfigSpace>(_: &C, _: &[Option<azos_pci::FunctionInfo>]) -> Vec<(u32, Option<Region>)> {
        Vec::new()
    }

    /// Point the display `info`, which no driver took, at a table of what the firmware keeps for it and nothing else: it reads the
    /// picture there. `Ok(false)`: no display, or nothing is kept for it. The table outlives the domain that built it.
    fn open_kept(fleet: Fleet<Ids>, info: &azos_pci::FunctionInfo) -> Result<bool, Why> {
        let rid = info.bdf.requester_id();
        if !azos_iommu::is_display(info.class) || kept().of(rid).next().is_none() {
            return Ok(false);
        }
        let u = fleet.of(rid).ok_or(Why::Uncovered)?;
        let mut d = IoDomain::<0>::new(rid, u.flavour, u.fmt, u.unit(), &MEM, u.coherent)
            .and_then(|d| d.with_kept(kept().of(rid)))
            .map_err(kept_error)?;
        azos_iommu::enable_noting(&mut d, &mut |_| attached(rid, Attached::Kept)).map_err(|_| Why::AttachRefused)?;
        Ok(true)
    }

    /// [`super::port_message`]. The table outlives the domain that built it. Not for a member of an isolation group: a ring-3 driver of
    /// the group takes every member into its own domain, where no doorbell is.
    pub(super) fn port_message(rid: u32, message: (u64, u32)) -> Option<(u64, u32)> {
        // These units take an interrupt message for what it is, whatever the function's DMA does.
        if cfg!(any(feature = "iommu-vtd", feature = "iommu-amdvi")) || azos_limits::IOMMU_BYPASS {
            return Some(message);
        }
        let Some(fleet) = fleet() else { return Some(message) };
        let Some(u) = fleet.of(rid) else { return Some(message) };
        if !fleet.covers(rid) || crate::boot::pci::group_lead(rid).is_some() {
            return None;
        }
        let mut d = with_windows(IoDomain::<1>::new(rid, u.flavour, u.fmt, u.unit(), &MEM, u.coherent).ok()?);
        let told = azos_dma::DomainOps::message(&mut d, message).ok()?;
        azos_iommu::enable_noting(&mut d, &mut |how| attached(rid, how)).ok()?;
        Some(told)
    }

    /// Whether `f` is blocked although its driver maps all its DMA (no domain was made): a probe would only time out.
    /// Where the build fails closed, so is a function the unit cannot hold: its bus master bit is all that does.
    pub(crate) fn iommu_blocks(f: &azos_pci::FunctionInfo) -> bool {
        let rid = f.bdf.requester_id();
        let Some(fleet) = fleet() else { return false };
        if iommu_up() && super::refuse_unconfined() && !azos_limits::IOMMU_BYPASS && !fleet.is_own(rid) && !fleet.covers(rid) {
            return true;
        }
        placement(f, fleet) == Placement::Translate
            && !POOL.iter().any(|s| s.with(|d| d.dev() == rid) == Some(true))
            && ATTACHED.lock().get(rid) == Some(Attached::Block)
    }

    /// One ring-3 domain is made at a time: the pool slot it takes is checked and filled under this lock.
    static MAKING: SpinLock<()> = SpinLock::new(());

    /// The unit of function `rid` holds it: it is behind one, is not one itself, no IOMMU_BYPASS, and is attached blocked or
    /// translating now.
    fn held(rid: u32) -> bool {
        fleet().is_some_and(|f| f.covers(rid) && !f.is_own(rid)) && !azos_limits::IOMMU_BYPASS && ATTACHED.lock().confines(rid)
    }

    /// Will its unit confine function `rid` for ring 3: held, and with no memory of the firmware's.
    pub(crate) fn confinable(rid: u32) -> bool {
        held(rid) && kept().open_to_ring3(rid)
    }

    /// The interrupts of function `rid` go through its unit's table.
    #[cfg(any(feature = "iommu-vtd", feature = "iommu-amdvi"))]
    pub(crate) fn remapped(rid: u32) -> bool {
        fleet().is_some_and(|f| f.remaps(rid))
    }

    /// `rid` is in no isolation group, or in one every member of which the unit confines and one domain can serve.
    pub(crate) fn group_confinable(rid: u32) -> bool {
        let Some(lead) = crate::boot::pci::group_lead(rid) else { return true };
        let mut members = [0u32; azos_iommu::domain::MAX_RIDS];
        let n = crate::boot::pci::group_members(lead, &mut members);
        azos_iommu::group::group_usable(n, &members, confinable) && fleet().is_some_and(|f| f.share_a_unit(&members[..n]))
    }

    /// The members of `d` may write their interrupt messages where the platform takes them ([`crate::boot_hooks::msi_doorbell`]).
    /// `false`: ring 3 does not get the domain. Not for one ring 3 uses now, which has them from when it was handed out.
    fn open_doorbells(d: &mut IoDomain<ENTRIES>) -> bool {
        let opened = d.open_doorbells(crate::boot_hooks::msi_doorbell);
        if let Err(e) = opened {
            azos_records::kerr!("[IOMMU] {:#06x}: no ring-3 domain, its interrupt doorbell does not open: {:?}", d.dev(), e);
        }
        opened.is_ok()
    }

    /// The unit of function `rid` cannot hold it to its own interrupts: told and recorded once a boot.
    #[cfg(feature = "iommu-riscv")]
    fn messages_unheld(rid: u32) {
        static TOLD: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
        if TOLD.swap(true, Ordering::Relaxed) {
            return;
        }
        let kernel = if azos_limits::IOMMU_MSI_HELD_ONLY { "its driver, and every other behind the unit, polls" }
            else { "a kernel driver's device may raise any interrupt of a hart (Kconfig IOMMU_MSI_HELD_ONLY is off)" };
        azos_records::kwarn!("[IOMMU] {:#06x}: its unit holds no device to its own interrupts: {}", rid, kernel);
        crate::boot::isa::record_hardening(azos_decision::Guard::InterruptRemapping, NO_MSI_WINDOW, azos_limits::IOMMU_MSI_HELD_ONLY);
    }

    /// Why of [`azos_decision::Guard::InterruptRemapping`], after x86_64's 1 and 2.
    #[cfg(feature = "iommu-riscv")]
    const NO_MSI_WINDOW: u64 = 3;

    /// The window at `at` where function `rid` raises only what [`msi_message`] gives it; `None` from a unit that makes none.
    #[cfg(feature = "iommu-riscv")]
    pub(crate) fn msi_window(rid: u32, at: u64) -> Result<Option<Region>, IommuError> {
        let len = fleet().ok_or(IommuError::Unsupported("no unit"))?.msi_window(rid, at)?;
        if len.is_none() {
            messages_unheld(rid);
        }
        Ok(len.map(|len| Region::doorbell(at, len as usize)))
    }

    /// The message with which function `rid` raises identity `id` in the interrupt file at `file`: through its window at `at`, or
    /// `file` itself on a machine with no unit, or for a function no unit holds that the build takes for kernel-trust.
    #[cfg(feature = "iommu-riscv")]
    pub(crate) fn msi_message(rid: u32, id: u32, file: u64, at: u64) -> Option<(u64, u32)> {
        if !held(rid) {
            return (!iommu_up() || super::RING3_UNCONFINED.load(Ordering::Acquire)).then_some((file, id));
        }
        let f = fleet()?;
        let route = |window: Option<u64>| {
            window.ok_or(IommuError::Unsupported("the unit makes no MSI window")).and_then(|_| f.msi_route(rid, id, file))
        };
        match f.msi_window(rid, at).and_then(route) {
            Ok(m) => Some((m.address, m.data)),
            Err(e) => {
                azos_records::kwarn!("[IOMMU] {:#06x}: no interrupt message behind its unit: {:?}", rid, e);
                None
            }
        }
    }

    /// Function `rid` no longer raises `id` through its unit. `false`: one still may, and `id` is not to be given again.
    #[cfg(feature = "iommu-riscv")]
    pub(crate) fn msi_unroute(rid: u32, id: u32) -> bool {
        fleet().is_none_or(|f| f.of(rid).is_none() || f.msi_unroute(rid, id).is_ok())
    }

    /// The translating domain of PCI function `rid` for its ring-3 driver: its own, if it has one, else a free one of the pool,
    /// pointed at its still empty table before it is handed out (the function reaches nothing until ring 3 maps memory in it).
    /// `None`: the IOMMU's own function, one the firmware keeps memory for, one a kernel driver's domain is for, or no domain left (Kconfig `IOMMU_DOMAINS`).
    pub(crate) fn ring3_domain(rid: u32, live: bool) -> Option<&'static dyn azos_dma::DmaDomain> {
        let fleet = fleet()?;
        let u = fleet.of(rid)?;
        if fleet.is_own(rid) || azos_limits::IOMMU_BYPASS || !kept().open_to_ring3(rid) {
            return None;
        }
        // One maker at a time: two first maps of one function make one domain.
        let _one = MAKING.lock();
        if let Some(i) = POOL.iter().position(|s| s.with(|d| d.dev() == rid) == Some(true)) {
            // The function's domain from before: ring 3's own (its bindings live in it), or a kernel driver's, unbound, handed
            // out only translating and empty, so nothing that driver left is reachable.
            // Ring 3 gets a strict domain: a kernel driver's lazy one pays what it owes first, or it never reads as empty.
            let ring3_live = live && RING3[i].load(Ordering::Acquire);
            let ok = POOL[i].with(|d| {
                let settled = d.require_strict().is_ok();
                azos_dma::bind::reuse_for_ring3(d.enabled(), settled && d.is_empty(), ring3_live) && (ring3_live || open_doorbells(d))
            }) == Some(true);
            if ok {
                RING3[i].store(true, Ordering::Release);
                attached(rid, Attached::Translate);
            }
            return ok.then_some(&POOL[i] as &'static dyn azos_dma::DmaDomain);
        }
        let i = POOL.iter().position(|s| s.with(|_| ()).is_none())?;
        let slot = &POOL[i];
        let mut d = IoDomain::<ENTRIES>::new(rid, u.flavour, u.fmt, u.unit(), &MEM, u.coherent)
            .map_err(|e| azos_records::kerr!("[IOMMU] {:#06x}: no ring-3 domain: {:?}", rid, e))
            .ok()?
            .with_window(*WINDOW.lock())
            .with_invalidation(Invalidation::Strict);
        if !open_doorbells(&mut d) {
            return None;
        }
        if azos_iommu::enable_noting(&mut d, &mut |how| attached(rid, how)).is_err() {
            azos_records::kerr!("[IOMMU] {:#06x}: ring-3 domain refused by the unit", rid);
            return None;
        }
        slot.set(d);
        RING3[i].store(true, Ordering::Release);
        if azos_dma::registry::install_for(rid, slot).is_err() {
            azos_records::kerr!("[IOMMU] {:#06x}: ring-3 domain not recorded (registry full)", rid);
        }
        kprintln!("[IOMMU] {:#06x}: translating for its ring-3 driver", rid);
        Some(slot)
    }

    /// [`ring3_domain`] for a function in an isolation group led by `lead`: one translating domain serves every member, and
    /// only `owner` gets it. `None` when a member is not confinable, the group is larger than a domain serves, a member has a
    /// kernel driver or another process's registers or DMA, or the lead has a domain that is not this group's.
    pub(crate) fn ring3_group(dev: u32, lead: u32, live: bool, owner: u32) -> Option<&'static dyn azos_dma::DmaDomain> {
        use azos_drv_bus::hwbus::{self, BusKind, Handle};
        let fleet = fleet()?;
        let u = fleet.of(lead)?;
        let mut members = [0u32; azos_iommu::domain::MAX_RIDS];
        let n = crate::boot::pci::group_members(lead, &mut members);
        if !azos_iommu::group::group_usable(n, &members, confinable) || !fleet.share_a_unit(&members[..n]) {
            azos_records::kwarn!("[IOMMU] {:#06x}: its isolation group of {} is not confinable for ring 3", lead, n);
            return None;
        }
        let members = &members[..n];
        let in_group = |d: &hwbus::Device| {
            d.kind == BusKind::Pci && members.contains(&azos_pci::Bdf::new(d.pci.bus, d.pci.device, d.pci.function).requester_id())
        };
        let held = match hwbus::with(|b| b.peers_open_to(Handle(dev), owner, in_group)) {
            Ok(held) => held,
            Err(why) => {
                azos_records::kwarn!("[IOMMU] {:#06x}: its isolation group is not open to process {}: {:?}", lead, owner, why);
                return None;
            }
        };
        let _one = MAKING.lock();
        if let Some(i) = POOL.iter().position(|s| s.with(|d| d.dev() == lead) == Some(true)) {
            let ring3 = RING3[i].load(Ordering::Acquire);
            let ok = POOL[i].with(|d| {
                let ours = azos_iommu::group::same_members(d.members(), members);
                let settled = ours && d.require_strict().is_ok();
                azos_iommu::group::reuse_group(ours, d.enabled(), settled && d.is_empty(), live, held, ring3)
                    && ((ring3 && (live || held)) || open_doorbells(d))
            }) == Some(true);
            if ok {
                RING3[i].store(true, Ordering::Release);
                members.iter().for_each(|&m| attached(m, Attached::Translate));
            }
            return ok.then_some(&POOL[i] as &'static dyn azos_dma::DmaDomain);
        }
        let i = POOL.iter().position(|s| s.with(|_| ()).is_none())?;
        let slot = &POOL[i];
        let mut d = IoDomain::<ENTRIES>::new(lead, u.flavour, u.fmt, u.unit(), &MEM, u.coherent)
            .and_then(|d| d.with_members(members))
            .map_err(|e| azos_records::kerr!("[IOMMU] {:#06x}: no group domain: {:?}", lead, e))
            .ok()?
            .with_window(*WINDOW.lock())
            .with_invalidation(Invalidation::Strict);
        if !open_doorbells(&mut d) {
            return None;
        }
        if let Err(e) = azos_iommu::enable_noting(&mut d, &mut |how| members.iter().for_each(|&m| attached(m, how))) {
            azos_records::kerr!("[IOMMU] {:#06x}: group domain refused by the unit: {:?}", lead, e);
            return None;
        }
        slot.set(d);
        RING3[i].store(true, Ordering::Release);
        if azos_dma::registry::install_for(lead, slot).is_err() {
            azos_records::kerr!("[IOMMU] {:#06x}: group domain not recorded (registry full)", lead);
        }
        kprintln!("[IOMMU] {:#06x}: translating for the ring-3 driver of its group of {}", lead, n);
        Some(slot)
    }

    static UP: AtomicBool = AtomicBool::new(false);

    /// Has the machine an IOMMU (so there is a fault task to create)? One that did not start counts: it holds nothing.
    pub(crate) fn iommu_up() -> bool {
        UP.load(Ordering::Acquire)
    }

    /// (unit up, unit holds `rid`) for [`super::master_standing`]; `None` for the unit's own function and for one the firmware left
    /// running over the memory it keeps.
    pub(super) fn master_hold(rid: u32) -> Option<(bool, bool)> {
        let apart = fleet().is_some_and(|f| f.is_own(rid)) || ATTACHED.lock().left_running(rid);
        (!apart).then(|| (iommu_up(), held(rid)))
    }

    /// Put a freshly built unit in its static and describe it.
    fn found<U: IommuUnit + Send + 'static>(
        slot: &'static Shared<Behind<U, Ids>>,
        unit: U,
        ids: Ids,
        base: usize,
        own: Option<u32>,
    ) -> Driven<Ids> {
        let (flavour, fmt) = (unit.flavour(), unit.pt_format());
        *slot.0.lock() = Some(Behind::new(unit, ids));
        let flush = if INVALIDATION.is_strict() { "strict" } else { "lazy" };
        kprintln!("[IOMMU] {} at {:#x}: {:?} page tables, {} levels, {} invalidation",
            flavour.name(), base, fmt.kind, fmt.levels, flush);
        // The page-table walker snoops the CPU's caches when the devices do.
        Driven::new(slot, flavour, fmt, COHERENT, own, ids)
    }

    /// The units the firmware lists, as each comes up or not.
    struct Listed {
        units: Vec<Driven<Ids>>,
        down: usize,
    }

    impl Listed {
        const NONE: Listed = Listed { units: Vec::new(), down: 0 };

        fn add(&mut self, unit: Result<Driven<Ids>, Down>) {
            match unit {
                Ok(u) => self.units.push(u),
                Err(why) => {
                    let place = self.units.len() + self.down;
                    azos_decision::record_dma_gate(place as u32, azos_decision::DmaGate::UnitDown, why as u8, 0);
                    self.down += 1;
                }
            }
        }

        #[cfg(any(feature = "iommu-riscv", feature = "iommu-smmuv3"))]
        fn only(unit: Result<Driven<Ids>, Down>) -> Self {
            let mut l = Listed::NONE;
            l.add(unit);
            l
        }
    }

    // A flavour's feature is for its own ISA (Kconfig `depends on`).
    #[cfg(any(
        all(feature = "iommu-riscv", not(target_arch = "riscv64")),
        all(feature = "iommu-smmuv3", not(target_arch = "aarch64")),
        all(any(feature = "iommu-vtd", feature = "iommu-amdvi"), not(target_arch = "x86_64")),
    ))]
    compile_error!("an iommu-* feature of another ISA is enabled");

    /// RISC-V IOMMU: the PCI function the hardware bus gives `riscv-iommu` (class 0x0806, crates/drivers/iommu/hwbus.ids), BAR 0
    /// the registers.
    #[cfg(feature = "iommu-riscv")]
    fn bring_up<C: azos_pci::ConfigSpace>(
        cfg: &mut C,
        funcs: &[Option<azos_pci::FunctionInfo>],
        window: &mut azos_pci::BarWindow,
    ) -> Listed {
        let Some(info) = crate::boot::hwbus::function_for("riscv-iommu", funcs) else {
            kprintln!("[IOMMU] no riscv-iommu PCI function: PCI DMA is not confined");
            return Listed::NONE;
        };
        let bars = match azos_drv_virtio::virtio::pci::msix_selftest::map_bars(cfg, info, window) {
            Ok(b) => b,
            Err(e) => {
                kprintln!("[IOMMU] riscv-iommu {}: BAR not usable: {:?}", info.bdf, e);
                return Listed::only(Err(Down::Registers));
            }
        };
        let base = bars[0];
        if base == 0 {
            kprintln!("[IOMMU] riscv-iommu {}: no register BAR", info.bdf);
            return Listed::only(Err(Down::Registers));
        }
        match azos_iommu::riscv::RiscvIommu::new(registers(base), &MEM) {
            Ok(u) => {
                Listed::only(Ok(found(&RISCV, u, crate::boot::pci::iommu_ids(None, funcs), base, Some(info.bdf.requester_id()))))
            }
            Err(e) => {
                kprintln!("[IOMMU] riscv-iommu at {:#x} not used: {:?}", base, e);
                Listed::only(Err(Down::Start))
            }
        }
    }

    /// SMMUv3: the device-tree node the hardware bus gives `smmuv3` (`arm,smmu-v3`, crates/drivers/iommu/hwbus.ids), its `reg`
    /// window the registers (two 64 KiB register pages and more).
    #[cfg(feature = "iommu-smmuv3")]
    fn bring_up<C: azos_pci::ConfigSpace>(
        _cfg: &mut C,
        funcs: &[Option<azos_pci::FunctionInfo>],
        _window: &mut azos_pci::BarWindow,
    ) -> Listed {
        let Some((base, size)) = crate::boot::hwbus::window_for("smmuv3") else {
            kprintln!("[IOMMU] no arm,smmu-v3 node in the device tree: PCI DMA is not confined");
            return Listed::NONE;
        };
        let base = base as usize;
        // Page 1 holds the event queue's index registers. A split image never maps them: the monitor owns the unit.
        if (size as usize) < 0x2_0000 || (!cfg!(feature = "hyp-monitor") && !crate::boot::map_mmio_region(base, size as usize)) {
            kprintln!("[IOMMU] smmuv3 at {:#x}: window {:#x} not usable", base, size);
            return Listed::only(Err(Down::Registers));
        }
        let ids = crate::boot::pci::iommu_ids(Some(base as u64), funcs);
        // The highest stream id the table must hold.
        let max_dev = ids.max_id(funcs.iter().flatten().map(|f| f.bdf.requester_id()));
        #[cfg(not(feature = "hyp-monitor"))]
        let unit = azos_iommu::smmuv3::Smmuv3::new(registers(base), &MEM, max_dev);
        #[cfg(feature = "hyp-monitor")]
        let unit = azos_iommu::smmuv3::Smmuv3Remote::new(
            crate::entry::aarch64::ext::hyp_monitor::SmmuCalls, &MEM, base as u64, size as u64, max_dev);
        match unit {
            Ok(u) => Listed::only(Ok(found(&SMMUV3, u, ids, base, None))),
            Err(e) => {
                kprintln!("[IOMMU] smmuv3 at {:#x} not used: {:?}", base, e);
                Listed::only(Err(Down::Start))
            }
        }
    }

    /// Every VT-d unit, else every AMD-Vi one, from the ACPI table. One that does not come up is a line and
    /// a record: what is behind it is behind no unit.
    #[cfg(any(feature = "iommu-vtd", feature = "iommu-amdvi"))]
    fn bring_up<C: azos_pci::ConfigSpace>(
        cfg: &mut C,
        funcs: &[Option<azos_pci::FunctionInfo>],
        _window: &mut azos_pci::BarWindow,
    ) -> Listed {
        let mut units = Listed::NONE;
        let mut listed = 0;
        crate::boot_hooks::iommu_bases(&mut |u| {
            let slot = listed;
            listed += 1;
            #[cfg(feature = "iommu-vtd")]
            if u.own.is_none() {
                units.add(vtd_unit(&VTD[slot], u.base as usize, acpi_ids(cfg, funcs, u)));
            }
            #[cfg(feature = "iommu-amdvi")]
            if let Some(own) = u.own {
                units.add(amdvi_unit(&AMDVI[slot], u.base as usize, own, acpi_ids(cfg, funcs, u), funcs));
            }
        });
        if listed == 0 {
            kprintln!("[IOMMU] no DMAR/IVRS unit in the ACPI tables");
        } else if units.units.is_empty() && units.down == 0 {
            kprintln!("[IOMMU] {} unit(s) in the ACPI tables, of a kind this build has no driver for", listed);
        }
        units
    }

    #[cfg(feature = "iommu-vtd")]
    fn vtd_unit(slot: &'static Shared<Behind<azos_iommu::vtd::Vtd<Window>, Ids>>, base: usize, ids: Ids) -> Result<Driven<Ids>, Down> {
        // The capability registers lie in the first page and say how many the rest take.
        if !crate::boot::map_mmio_region(base, 0x1000) {
            azos_records::kerr!("[IOMMU] vt-d at {:#x} not used: registers not mapped", base);
            return Err(Down::Registers);
        }
        let mmio = registers(base);
        let span = azos_iommu::vtd::register_span(mmio.read64(azos_iommu::vtd::REG_CAP), mmio.read64(azos_iommu::vtd::REG_ECAP));
        if !crate::boot::map_mmio_region(base, span) {
            azos_records::kerr!("[IOMMU] vt-d at {:#x} not used: {:#x} bytes of registers not mapped", base, span);
            return Err(Down::Registers);
        }
        match azos_iommu::vtd::Vtd::new(mmio, &MEM, span) {
            Ok(u) => {
                // The low 4 GiB hold device windows a passed-through function may reach. A unit that confines opens nothing.
                let closed = super::refuse_unconfined() && !azos_limits::IOMMU_BYPASS;
                let top = if closed { 0 } else { (azos_mm::vmm::ram_end() as u64).max(1 << 32) };
                if !u.passes_through() {
                    kprintln!("[IOMMU] vt-d: no pass-through type: {}",
                        if closed { "no function is opened" } else { "a function left open uses an identity table" });
                }
                Ok(found(slot, u.with_identity_below(top), ids, base, None))
            }
            Err(e) => {
                azos_records::kerr!("[IOMMU] vt-d at {:#x} not used: {:?}", base, e);
                Err(Down::Start)
            }
        }
    }

    #[cfg(feature = "iommu-amdvi")]
    fn amdvi_unit(
        slot: &'static Shared<Behind<azos_iommu::amdvi::AmdVi<Window>, Ids>>, base: usize, own: u16, ids: Ids,
        funcs: &[Option<azos_pci::FunctionInfo>],
    ) -> Result<Driven<Ids>, Down> {
        if !crate::boot::map_mmio_region(base, 0x4000) {
            azos_records::kerr!("[IOMMU] amd-vi at {:#x} not used: registers not mapped", base);
            return Err(Down::Registers);
        }
        let known = funcs.iter().flatten().map(|f| f.bdf.requester_id());
        let max_dev = known.chain(crate::boot_hooks::interrupt_requesters()).max().unwrap_or(0);
        match azos_iommu::amdvi::AmdVi::new(registers(base), &MEM, max_dev) {
            Ok(u) => Ok(found(slot, u, ids, base, Some(u32::from(own)))),
            Err(e) => {
                azos_records::kerr!("[IOMMU] amd-vi at {:#x} not used: {:?}", base, e);
                Err(Down::Start)
            }
        }
    }

    /// Bring up every IOMMU unit and place every function ([`Placement`]). A refusal is a line: a function whose entry the unit refused
    /// stays as a fresh unit has every function, blocked; one whose domain could not be built is unconfined. Nothing translates
    /// yet: [`iommu_settle`] says what came of it.
    pub(crate) fn iommu_init<C: azos_pci::ConfigSpace>(
        cfg: &mut C,
        funcs: &[Option<azos_pci::FunctionInfo>],
        window: &mut azos_pci::BarWindow,
        _: &crate::boot::pci::FirmwareQuiet,
    ) {
        let listed = bring_up(cfg, funcs, window);
        #[cfg(feature = "iommu-virtio")]
        let listed = if listed.units.is_empty() && listed.down == 0 { bring_up_virtio(cfg, funcs, window) } else { listed };
        let fleet = Fleet::new(listed.units.leak(), listed.down);
        if !fleet.present() {
            return;
        }
        if listed.down != 0 {
            azos_records::kerr!("[IOMMU] {} unit(s) did not start: the functions behind them are not confined and do not run", listed.down);
        }
        *FLEET.lock() = Some(fleet);
        *KEPT.lock() = KeptList::new(find_kept(cfg, funcs).leak());
        let past = funcs.iter().flatten().map(|f| f.bdf.requester_id()).filter(|&rid| !fleet.is_own(rid) && !fleet.covers(rid)).count();
        if past != 0 {
            azos_records::kwarn!("[IOMMU] {} PCI function(s) are not behind a unit the kernel drives: not confined, no ring-3 driver", past);
        }

        choose_window();
        let fail_closed = super::refuse_unconfined();
        let mut pool = POOL.iter();
        let mut wanting = Vec::new();
        for info in funcs.iter().flatten() {
            let rid = info.bdf.requester_id();
            let s = azos_iommu::start_function(&fleet, rid, placement(info, fleet),
                || if fleet.covers(rid) { install(fleet, rid, pool.next()) } else { Err(Why::Uncovered) },
                fail_closed, &mut |how| attached(rid, how));
            if s.unconfinable(fleet.covers(rid)) {
                wanting.push(rid);
            }
            if let Err(e) = s.attached {
                azos_records::kerr!("[IOMMU] {}: {:?} refused: {:?}", info.bdf, s.mode, e);
                record_block(rid, if fleet.covers(rid) { Why::AttachRefused } else { Why::Uncovered });
                continue;
            }
            if let Some(why) = s.block_why() {
                record_block(rid, why);
            }
            let driver = crate::boot::hwbus::driver_of(info).unwrap_or("?");
            let why = s.why.map_or("?", Why::text);
            match (s.placed, s.mode) {
                (Placement::Translate, DomainMode::Block) => {
                    kprintln!("[IOMMU] {} {}: domain ready, DMA blocked until its driver enables it", info.bdf, driver)
                }
                (Placement::Translate, _) => {
                    kprintln!("[IOMMU] {} {}: domain ready, pass-through until its driver enables it", info.bdf, driver)
                }
                (Placement::Unconfined, DomainMode::Block) => kprintln!("[IOMMU] {} {}: DMA blocked: {}", info.bdf, driver, why),
                // Said per function, so the summary is not read as protection.
                (Placement::Unconfined, _) => {
                    azos_records::kwarn!("[IOMMU] {} {}: DMA NOT translated (pass-through): {}", info.bdf, driver, why);
                }
                (Placement::Bypass, _) => azos_records::kwarn!("[IOMMU] {}: DMA NOT translated (pass-through): {}", info.bdf,
                    if azos_limits::IOMMU_BYPASS { "IOMMU_BYPASS" } else { "the IOMMU itself" }),
                (Placement::Block, _) => match open_kept(fleet, info) {
                    Ok(true) => kprintln!("[IOMMU] {}: no kernel driver: reaches only what the firmware keeps for it", info.bdf),
                    Ok(false) => kprintln!("[IOMMU] {}: DMA blocked (no kernel driver)", info.bdf),
                    Err(why) => azos_records::kwarn!("[IOMMU] {}: DMA blocked: {}", info.bdf, why.text()),
                },
            }
        }

        *UNCONFINABLE.lock() = wanting;

        let mut aliases = [0u32; 8];
        let found = azos_pci::dma_aliases(cfg, funcs, &mut aliases);
        azos_iommu::block_aliases(&fleet, &aliases[..found], &mut |id, e| {
            azos_records::kerr!("[IOMMU] alias {:#06x}: Block refused: {:?}", id, e)
        });
        for id in &aliases[..found] {
            kprintln!("[IOMMU] alias {:#06x}: DMA blocked (a bridge to conventional PCI may tag requests with it)", id);
        }

        // Before `UP`, so whoever sees the units up sees remapping settled.
        #[cfg(any(feature = "iommu-vtd", feature = "iommu-amdvi"))]
        ir::init(fleet, funcs);
        UP.store(true, Ordering::Release);
    }

    /// Every PCI driver had its turn: a function none of them took goes to Block, whatever it was placed as (its hardware may be
    /// why the driver gave up, and it must not keep every page), a bound one that does not translate is unconfined, and the log
    /// says where each function really is. The unit's own function and IOMMU_BYPASS stay out.
    pub(crate) fn iommu_settle(funcs: &[Option<azos_pci::FunctionInfo>], counts: &mut DmaCounts) {
        let Some(fleet) = fleet() else {
            counts.without_iommu += funcs.iter().flatten().count() as u32;
            return;
        };
        for info in funcs.iter().flatten() {
            let rid = info.bdf.requester_id();
            let driver = crate::boot::hwbus::driver_of(info);
            let place = placement(info, fleet);
            if matches!(place, Placement::Block | Placement::Bypass) {
                continue;
            }
            let enabled = POOL.iter().any(|s| s.with(|d| d.dev() == rid && d.enabled()) == Some(true));
            // Canary: a function whose driver gave up keeps what the boot gave it.
            let bound = crate::boot::hwbus::pci_bound(info) || canary!("iommu-fail-open");
            let settled = azos_iommu::settle(bound, enabled, super::refuse_unconfined());
            let result = azos_iommu::settle_function(&fleet, rid, settled, &mut |how| attached(rid, how));
            if let Some(why) = settled.why(bound) {
                record_block(rid, if result.is_ok() { why } else { Why::AttachRefused });
            }
            match (settled, result) {
                (Settled::Translating, _) => {
                    let windowed = POOL.iter().any(|s| s.with(|d| d.dev() == rid && d.windowed()) == Some(true));
                    let messages = if windowed { ", its messages raise its own interrupts only" } else { "" };
                    kprintln!("[IOMMU] {} {}: translating{}", info.bdf, driver.unwrap_or("?"), messages);
                }
                (Settled::PassThrough, _) => {
                    if place == Placement::Translate {
                        azos_records::kwarn!("[IOMMU] {} {}: its driver did not enable its domain: DMA NOT translated (pass-through)",
                                             info.bdf, driver.unwrap_or("?"));
                    }
                }
                (Settled::Blocked, Ok(())) if bound => {
                    kprintln!("[IOMMU] {} {}: DMA blocked (its driver does not translate)", info.bdf, driver.unwrap_or("?"));
                }
                (Settled::Blocked, Ok(())) => {
                    kprintln!("[IOMMU] {}: DMA blocked (its driver did not bind)", info.bdf);
                }
                (Settled::Blocked, Err(e)) => {
                    counts.incomplete = true;
                    azos_records::kerr!("[IOMMU] {}: Block refused, DMA NOT confined: {:?}", info.bdf, e);
                }
            }
        }
        let mut translated = 0;
        {
            let attached = ATTACHED.lock();
            for info in funcs.iter().flatten() {
                let rid = info.bdf.requester_id();
                match attached.get(rid) {
                    // Behind a unit the kernel does not drive, or none.
                    _ if !fleet.is_own(rid) && !fleet.covers(rid) => counts.without_iommu += 1,
                    Some(Attached::Translate | Attached::Kept) => translated += 1,
                    Some(Attached::Block) => counts.blocked += 1,
                    Some(Attached::Bypass) => counts.passed += 1,
                    None => counts.incomplete = true,
                }
            }
        }
        kprintln!("[IOMMU] {} function(s) translating, {} in pass-through, {} blocked", translated, counts.passed, counts.blocked);
    }

    /// Interrupt remapping (x86_64 only, like the features): the units' tables behind the arch's router seam.
    #[cfg(any(feature = "iommu-vtd", feature = "iommu-amdvi"))]
    pub(crate) mod ir;

    #[cfg(feature = "ktest")]
    mod cost;

    /// The functions [`Started::unconfinable`](azos_iommu::Started::unconfinable) said it of, set once by [`iommu_init`].
    static UNCONFINABLE: SpinLock<Vec<u32>> = SpinLock::new(Vec::new());

    /// `rid` is in Block for want of a unit or of a domain of its own.
    pub(super) fn unconfinable(rid: u32) -> bool {
        let held = fleet().is_some_and(|f| !f.covers(rid)) || ATTACHED.lock().get(rid) == Some(Attached::Block);
        held && UNCONFINABLE.lock().contains(&rid)
    }

    /// [`super::let_through`].
    pub(super) fn let_through(rid: u32, open: bool) -> bool {
        let Some(fleet) = fleet() else { return true };
        let mode = if open { DomainMode::Bypass } else { DomainMode::Block };
        let done = azos_iommu::attach_noting(&fleet, rid, mode, &mut |how| attached(rid, how)).is_ok();
        if !open {
            record_block(rid, if !fleet.covers(rid) { Why::Uncovered } else if done { Why::NotBound } else { Why::AttachRefused });
        }
        done
    }

    /// Record that function `rid` is held in Block, and why.
    fn record_block(rid: u32, why: Why) {
        azos_decision::record_dma_gate(rid, azos_decision::DmaGate::Block, why.code(), 0);
    }

    /// A kernel driver's device raises only the interrupts it was given, where the unit can hold it to them. On the other ISAs the
    /// interrupt controller or the unit tells who sends a message.
    fn with_windows<const N: usize>(d: IoDomain<N>) -> IoDomain<N> {
        #[cfg(feature = "iommu-riscv")]
        let d = d.with_doorbells(crate::boot_hooks::msi_doorbell, azos_limits::IOMMU_MSI_HELD_ONLY);
        d
    }

    /// Give function `rid` the translating domain in `slot` and install it for its driver to find. The slot holds a domain only
    /// once the registry took it.
    fn install(
        fleet: Fleet<Ids>,
        rid: u32,
        slot: Option<&'static Locked<IoDomain<ENTRIES>>>,
    ) -> Result<(), Why> {
        let slot = slot.ok_or(Why::PoolExhausted)?;
        let u = fleet.of(rid).ok_or(Why::Uncovered)?;
        let d = IoDomain::<ENTRIES>::new(rid, u.flavour, u.fmt, u.unit(), &MEM, u.coherent)
            .map_err(|_| Why::NoPageTableMemory)?
            .with_window(*WINDOW.lock())
            .with_kept(kept().of(rid))
            .map_err(kept_error)?
            .with_invalidation(INVALIDATION);
        let d = with_windows(d);
        azos_dma::registry::install_for(rid, slot).map_err(|_| Why::RegistryFull)?;
        slot.set(d);
        Ok(())
    }

    /// Drain every unit's fault log each `IOMMU_FAULT_POLL_MS` and print what it refused. The units' own interrupts stay off.
    /// A lazy build also pays every pool domain's owed flush each `IOMMU_LAZY_FLUSH_MS`.
    pub(crate) fn fault_task(_arg: usize) {
        let ticks = |ms: u64| (azos_time::TIMER_FREQ * ms / 1000).max(1);
        let poll = ticks(azos_limits::IOMMU_FAULT_POLL_MS);
        let period = ticks(INVALIDATION.sweep_period_ms(azos_limits::IOMMU_FAULT_POLL_MS));
        let now = azos_time::now;
        let mut next_poll = now() + poll;
        let mut warned = false;
        let mut total = 0u32;
        loop {
            let end = now() + period;
            while now() < end {
                azos_sched::task_block(azos_sched::WaitReason::Timer(end));
            }
            if !INVALIDATION.is_strict() {
                let failed = POOL.iter().filter(|s| matches!(s.with(|d| d.flush_deferred()), Some(Err(_)))).count();
                if failed > 0 && !warned {
                    warned = true;
                    azos_records::kwarn!("[IOMMU] {} lazy domain(s) could not pay their owed flush", failed);
                }
            }
            if now() < next_poll {
                continue;
            }
            next_poll = now() + poll;
            let Some(fleet) = fleet() else { continue };
            let mut shown = 0;
            fleet.poll_faults(&mut |f: DmaFault| {
                total = total.wrapping_add(1);
                if shown < 16 {
                    shown += 1;
                    kprintln!("[IOMMU] fault: device {:#06x} addr {:#x} {:?} (#{})",
                        f.device_id, f.fault_addr, f.kind, total);
                }
            });
        }
    }
}

#[cfg(feature = "ktest")]
mod unmap_ktests {
    use azos_dma::{Direction, DmaAddr, DmaDomain, DmaError, DomainKind, PageSource};
    use azos_mm::dma_pages::DmaPages as Frames;

    /// A domain whose IOTLB flush never completes.
    struct StuckFlush;
    impl DmaDomain for StuckFlush {
        fn map(&self, pa: u64, _len: usize, _dir: Direction) -> Result<DmaAddr, DmaError> {
            Ok(DmaAddr(pa))
        }
        fn unmap(&self, _bus: DmaAddr, _len: usize) -> Result<(), DmaError> {
            Err(DmaError::Iommu)
        }
        fn settle(&self) -> Result<(), DmaError> {
            Ok(())
        }
        fn coherent(&self) -> bool {
            true
        }
        fn kind(&self) -> DomainKind {
            DomainKind::Identity
        }
        fn enable(&self) -> Result<(), DmaError> {
            Ok(())
        }
        fn allow_msi(&self, _doorbell: u64) -> Result<(), DmaError> {
            Ok(())
        }
    }

    azos_ktest::ktest_late! {
        fn dma_failed_unmap_keeps_the_frame() {
            azos_dma::canary_free_anyway(canary!("dma-unmap-frees"));
            let page = azos_arch::PAGE_SIZE;
            let Some(pa) = Frames.alloc(page) else { return Err("no frame") };
            let leaked = azos_dma::leaked_bytes();
            let r = azos_dma::unmap_and_free(&StuckFlush, &Frames, pa, DmaAddr(pa), page);
            azos_dma::canary_free_anyway(false);
            if azos_mm::pmm::range_is_free(pa as usize, page) {
                return Err("a frame the device can still reach went back to the allocator");
            }
            if r.is_ok() || azos_dma::leaked_bytes() != leaked + page as u64 {
                return Err("the kept frame was not counted");
            }
            Frames.free(pa, page);
            Ok(())
        }
    }
}
