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
//! IOMMU_BYPASS, an explicit choice, puts every function in pass-through.
//!
//! On x86_64 with a VT-d unit whose ACPI table offers interrupt remapping (and X86_INTR_REMAP_NEVER unset), [`iommu_init`] also
//! enables it: the IOAPIC pins and every MSI route take a table entry for their requester id, and once all are converted the unit
//! refuses the compatibility format. [`interrupt_remapping`] says `On` from then on.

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
/// counted: the IOMMU lines of the PCI bring-up say whether their host's unit came up.
fn report_dma_hole() -> u32 {
    use azos_drv_bus::hwbus::BusKind;
    let mut hole = azos_dtb::DmaHole::default();
    azos_drv_bus::hwbus::with(|bus| {
        for (_, slot) in bus.iter().filter(|(_, s)| s.dev.kind != BusKind::Pci) {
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

/// Kconfig `DEVICE_FAIL_CLOSED`: a device that cannot be confined is refused where there is no IOMMU too. Behind one, every
/// posture refuses it ([`refuse_unconfined`]).
#[cfg(feature = "pci")]
pub(crate) fn fail_closed() -> bool {
    azos_limits::DEVICE_FAIL_CLOSED && refuse_unconfined()
}

/// A function the unit cannot confine is blocked, whatever the posture. Its one way out is IOMMU_BYPASS, for all of them.
#[cfg(feature = "pci")]
pub(crate) fn refuse_unconfined() -> bool {
    !canary!("iommu-fail-open")
}

/// `None` (the unit itself): the Bus Master Enable gates leave the function alone. A bypass build is judged as with no unit.
#[cfg(feature = "pci")]
pub(crate) fn master_standing(info: &azos_pci::FunctionInfo) -> Option<azos_pci::Standing> {
    #[cfg(any(feature = "iommu-riscv", feature = "iommu-smmuv3", feature = "iommu-vtd", feature = "iommu-amdvi"))]
    let held = hw::master_hold(info.bdf.requester_id())?;
    #[cfg(not(any(feature = "iommu-riscv", feature = "iommu-smmuv3", feature = "iommu-vtd", feature = "iommu-amdvi")))]
    let held = (false, false);
    Some(azos_pci::Standing::new(held, crate::boot::hwbus::pci_bound(info), azos_limits::IOMMU_BYPASS))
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

/// How the platform confines the interrupts a PCI function sends. x86_64: `On` once the VT-d unit refuses compatibility-format
/// interrupts (`hw::ir`); until then the firmware's offer only says the hardware has remapping, so an IOMMU domain confines
/// memory and not interrupts. The other ISAs' translated functions do not reach the interrupt controller.
#[cfg(any(
    target_arch = "x86_64",
    target_arch = "riscv64",
    feature = "iommu-riscv",
    feature = "iommu-smmuv3",
    feature = "iommu-vtd",
    feature = "iommu-amdvi"
))]
fn interrupt_remapping() -> azos_dma::InterruptRemapping {
    #[cfg(target_arch = "x86_64")]
    {
        #[cfg(feature = "iommu-vtd")]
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
#[cfg(feature = "iommu-vtd")]
static SEALED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

#[cfg(feature = "iommu-vtd")]
pub(crate) fn intr_sealed() -> bool {
    SEALED.load(core::sync::atomic::Ordering::Acquire)
}

/// May ring 3 be given a message-signalled interrupt (`msi.<k>`): where the build accepts a kernel-trust driver
/// (`DMA_RING3_WITHOUT_IOMMU`), or where a function it drives under an IOMMU cannot send an interrupt the kernel did not route
/// (x86_64: remapping sealed; refused while remapping is on, as a ring-3 bind cannot yet name its function's requester id and so
/// has no message to give). riscv64 delivers an MSI through the hart's IMSIC page, which no ring-3 domain maps, so a translated
/// function cannot deliver one: allowed only with no IOMMU up.
// arch-only: aarch64's `msi_supported` hook is a constant false and does not call it.
#[cfg(any(target_arch = "x86_64", target_arch = "riscv64"))]
pub(crate) fn ring3_msi_allowed() -> bool {
    #[cfg(feature = "iommu-vtd")]
    if azos_arch_api::IntrRemap::intr_remap_on(&azos_arch::ARCH) {
        return false;
    }
    if RING3_UNCONFINED.load(core::sync::atomic::Ordering::Acquire) {
        return true;
    }
    let doorbell_unmapped = cfg!(target_arch = "riscv64") && iommu_running();
    interrupt_remapping().confines_interrupts() && !doorbell_unmapped
}

/// Is an IOMMU being driven.
// arch-only: its one caller is `ring3_msi_allowed`.
#[cfg(any(target_arch = "x86_64", target_arch = "riscv64"))]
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

/// [`ring3_confinable`] of a device record, without the bus lock (the bus asks it under its own).
pub(crate) fn device_confinable(d: &azos_drv_bus::hwbus::Device) -> bool {
    use azos_drv_bus::hwbus::BusKind;
    #[cfg(any(feature = "iommu-riscv", feature = "iommu-smmuv3", feature = "iommu-vtd", feature = "iommu-amdvi"))]
    if d.kind == BusKind::Pci {
        let rid = azos_pci::Bdf::new(d.pci.bus, d.pci.device, d.pci.function).requester_id();
        return hw::iommu_up() && hw::confinable(rid) && hw::group_confinable(rid)
            && interrupt_remapping().confines_interrupts();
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
        BusKind::Dt | BusKind::VirtioMmio => Some(azos_dma::registry::domain_for_mmio(d.base)),
    }
}

/// Stop the device `dev` a ring-3 driver left behind from issuing DMA, where no IOMMU confines it: a virtio-mmio transport is
/// reset and the reset confirmed. Any other device cannot be shown stopped here (`false`), and the memory it was given stays out
/// of the allocator.
fn ring3_quiesce(dev: u32) -> bool {
    use azos_drv_bus::hwbus::{self, BusKind, Handle};
    let Some(d) = hwbus::with(|b| b.get(Handle(dev)).map(|s| s.dev)) else { return false };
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

#[cfg(any(
    feature = "iommu-riscv",
    feature = "iommu-smmuv3",
    feature = "iommu-vtd",
    feature = "iommu-amdvi"
))]
mod hw {
    use core::sync::atomic::{AtomicBool, Ordering};

    #[cfg(any(feature = "iommu-vtd", feature = "iommu-amdvi"))]
    use azos_iommu::cover::{Behind, Covers};
    use azos_iommu::domain::IoDomain;
    use azos_iommu::{
        AttachLog, Attached, DmaFault, DomainMode, Flavour, IntrMsi, Invalidation, IommuError, IommuUnit, Placement, PtFormat,
        Settled, TableMem, UnitHandle, Why,
    };
    #[cfg(feature = "iommu-vtd")]
    use azos_drvkit::Mmio;
    #[cfg(not(all(feature = "iommu-smmuv3", feature = "hyp-monitor")))]
    use azos_drvkit::Window;
    use azos_sync::SpinLock;

    use super::{DmaCounts, Locked, COHERENT, ENTRIES};
    use crate::kprintln;

    /// The unit's registers at a mapped base.
    #[cfg(not(all(feature = "iommu-smmuv3", feature = "hyp-monitor")))]
    fn registers(base: usize) -> Window {
        // SAFETY: `base` is a mapped device window and the units name only registers inside it (the span is mapped before the
        // first use).
        unsafe { Window::new(base) }
    }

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
        fn intr_remap_enable(&self, x2apic: bool) -> Result<(), IommuError> {
            match self.0.lock().as_mut() {
                Some(u) => u.intr_remap_enable(x2apic),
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
    }

    #[cfg(feature = "iommu-riscv")]
    static RISCV: Shared<azos_iommu::riscv::RiscvIommu<Window>> = Shared::empty();
    #[cfg(all(feature = "iommu-smmuv3", not(feature = "hyp-monitor")))]
    static SMMUV3: Shared<azos_iommu::smmuv3::Smmuv3<Window>> = Shared::empty();
    // VIRT_SPLIT: the monitor owns the unit.
    #[cfg(all(feature = "iommu-smmuv3", feature = "hyp-monitor"))]
    static SMMUV3: Shared<azos_iommu::smmuv3::Smmuv3Remote<crate::entry::aarch64::ext::hyp_monitor::SmmuCalls>> = Shared::empty();
    #[cfg(feature = "iommu-vtd")]
    static VTD: Shared<Behind<azos_iommu::vtd::Vtd<Window>>> = Shared::empty();
    #[cfg(feature = "iommu-amdvi")]
    static AMDVI: Shared<Behind<azos_iommu::amdvi::AmdVi<Window>>> = Shared::empty();

    /// The translating domains, one per function whose driver maps its DMA (Kconfig `IOMMU_DOMAINS`).
    const DOMAINS: usize = azos_limits::IOMMU_DOMAINS as usize;
    const _: () = assert!(DOMAINS <= azos_iommu::TAGS);
    static POOL: [Locked<IoDomain<ENTRIES>>; DOMAINS] = [const { Locked::empty() }; DOMAINS];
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
    fn placement(f: &azos_pci::FunctionInfo, own: Option<u32>) -> Placement {
        azos_iommu::place(azos_limits::IOMMU_BYPASS, own == Some(f.bdf.requester_id()), crate::boot::hwbus::dma_of(f))
    }

    /// What is behind the driven unit, where the ACPI tables say it.
    #[cfg(any(feature = "iommu-vtd", feature = "iommu-amdvi"))]
    static COVERS: SpinLock<Covers> = SpinLock::new(Covers::NONE);

    /// Function `rid` is behind the unit.
    #[cfg(any(feature = "iommu-vtd", feature = "iommu-amdvi"))]
    fn covered(rid: u32) -> bool {
        COVERS.lock().holds(rid)
    }
    #[cfg(not(any(feature = "iommu-vtd", feature = "iommu-amdvi")))]
    fn covered(_: u32) -> bool {
        true
    }

    /// What is behind the ACPI unit at `base`, now that the bridges have their bus numbers. The functions that are not (`own`, the
    /// unit's own one, aside) are said here: nothing confines them.
    #[cfg(any(feature = "iommu-vtd", feature = "iommu-amdvi"))]
    fn acpi_covers<C: azos_pci::ConfigSpace>(cfg: &C, funcs: &[Option<azos_pci::FunctionInfo>], base: usize, own: Option<u32>) -> Covers {
        let bridges = |rid: u16| {
            // Only a function the walk found: its bus is mapped.
            let f = funcs.iter().flatten().find(|f| f.bdf.requester_id() == u32::from(rid))?;
            azos_pci::bridge_buses(cfg, f)
        };
        // Only the IVRS gives the unit a function.
        let covers = crate::boot_hooks::iommu_coverage(own.is_none(), base as u64, &bridges);
        *COVERS.lock() = covers;
        let past = funcs.iter().flatten().map(|f| f.bdf.requester_id()).filter(|&rid| own != Some(rid) && !covers.holds(rid)).count();
        if past != 0 {
            azos_records::kwarn!("[IOMMU] {} PCI function(s) are not behind the unit the kernel drives: not confined, no ring-3 driver", past);
        }
        covers
    }

    /// Whether `f` is not to be probed: its driver maps all its DMA and it is blocked (no domain was made), so a probe would only
    /// time out, or nothing confines it in a build that fails closed, which takes its bus mastering away.
    pub(crate) fn iommu_blocks(f: &azos_pci::FunctionInfo) -> bool {
        let rid = f.bdf.requester_id();
        let own = *OWN.lock();
        if iommu_up() && super::fail_closed() && !azos_limits::IOMMU_BYPASS && own != Some(rid) && !covered(rid) {
            return true;
        }
        placement(f, own) == Placement::Translate
            && !POOL.iter().any(|s| s.with(|d| d.dev() == rid) == Some(true))
            && ATTACHED.lock().get(rid) == Some(Attached::Block)
    }

    /// One ring-3 domain is made at a time: the pool slot it takes is checked and filled under this lock.
    static MAKING: SpinLock<()> = SpinLock::new(());

    /// What [`ring3_domain`] builds a domain from: the unit and its page-table format, kept by `iommu_init`.
    #[derive(Clone, Copy)]
    struct Unit {
        unit: &'static dyn UnitHandle,
        flavour: Flavour,
        fmt: PtFormat,
        coherent: bool,
        own: Option<u32>,
    }
    static UNIT: SpinLock<Option<Unit>> = SpinLock::new(None);

    /// Will the unit confine function `rid` for ring 3: it can have a ring-3 domain at all (not the unit's own, not under
    /// IOMMU_BYPASS) and is attached blocked or translating now.
    pub(crate) fn confinable(rid: u32) -> bool {
        UNIT.lock().is_some_and(|u| u.own != Some(rid)) && !azos_limits::IOMMU_BYPASS && ATTACHED.lock().confines(rid)
    }

    /// `rid` is in no isolation group, or in one every member of which the unit confines and one domain can serve.
    pub(crate) fn group_confinable(rid: u32) -> bool {
        let Some(lead) = crate::boot::pci::group_lead(rid) else { return true };
        let mut members = [0u32; azos_iommu::domain::MAX_RIDS];
        let n = crate::boot::pci::group_members(lead, &mut members);
        azos_iommu::group::group_usable(n, &members, confinable)
    }

    /// The translating domain of PCI function `rid` for its ring-3 driver: its own, if it has one, else a free one of the pool,
    /// pointed at its still empty table before it is handed out (the function reaches nothing until ring 3 maps memory in it).
    /// `None`: the IOMMU's own function, a function a kernel driver's domain is for, or no domain left (Kconfig `IOMMU_DOMAINS`).
    pub(crate) fn ring3_domain(rid: u32, live: bool) -> Option<&'static dyn azos_dma::DmaDomain> {
        let u = (*UNIT.lock())?;
        if u.own == Some(rid) || azos_limits::IOMMU_BYPASS {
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
                azos_dma::bind::reuse_for_ring3(d.enabled(), settled && d.is_empty(), ring3_live)
            }) == Some(true);
            if ok {
                RING3[i].store(true, Ordering::Release);
                attached(rid, Attached::Translate);
            }
            return ok.then_some(&POOL[i] as &'static dyn azos_dma::DmaDomain);
        }
        let i = POOL.iter().position(|s| s.with(|_| ()).is_none())?;
        let slot = &POOL[i];
        let mut d = IoDomain::<ENTRIES>::new(rid, u.flavour, u.fmt, u.unit, &MEM, u.coherent)
            .ok()?
            .with_invalidation(Invalidation::Strict);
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
        let u = (*UNIT.lock())?;
        let mut members = [0u32; azos_iommu::domain::MAX_RIDS];
        let n = crate::boot::pci::group_members(lead, &mut members);
        if !azos_iommu::group::group_usable(n, &members, confinable) {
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
            }) == Some(true);
            if ok {
                RING3[i].store(true, Ordering::Release);
                members.iter().for_each(|&m| attached(m, Attached::Translate));
            }
            return ok.then_some(&POOL[i] as &'static dyn azos_dma::DmaDomain);
        }
        let i = POOL.iter().position(|s| s.with(|_| ()).is_none())?;
        let slot = &POOL[i];
        let mut d = IoDomain::<ENTRIES>::new(lead, u.flavour, u.fmt, u.unit, &MEM, u.coherent)
            .and_then(|d| d.with_members(members))
            .ok()?
            .with_invalidation(Invalidation::Strict);
        if let Err(e) = azos_iommu::enable_noting(&mut d, &mut |how| members.iter().for_each(|&m| attached(m, how))) {
            azos_records::kerr!("[IOMMU] {:#06x}: group domain refused by the unit: {:?}", lead, e);
            if e == azos_dma::DmaError::MaybeMapped {
                core::mem::forget(d);
            }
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

    /// The unit the fault task drains.
    static FAULTS: SpinLock<Option<&'static dyn UnitHandle>> = SpinLock::new(None);
    /// The unit's own requester id, when it is a PCI function.
    static OWN: SpinLock<Option<u32>> = SpinLock::new(None);
    static UP: AtomicBool = AtomicBool::new(false);

    /// Is an IOMMU being driven (so there is a fault task to create)?
    pub(crate) fn iommu_up() -> bool {
        UP.load(Ordering::Acquire)
    }

    /// (unit up, unit holds `rid`) for [`super::master_standing`]; `None` for the unit's own function.
    pub(super) fn master_hold(rid: u32) -> Option<(bool, bool)> {
        (*OWN.lock() != Some(rid)).then(|| (iommu_up(), confinable(rid)))
    }

    /// What `init` found: the unit, ready, with the page-table format its domains must build.
    struct Found {
        unit: &'static dyn UnitHandle,
        flavour: Flavour,
        fmt: PtFormat,
        coherent: bool,
        /// The unit's own requester id, when it is a PCI function.
        own: Option<u32>,
    }

    /// Put a freshly built unit in its static and describe it.
    fn found<U: IommuUnit + Send + 'static>(
        slot: &'static Shared<U>,
        unit: U,
        base: usize,
        own: Option<u32>,
    ) -> Found {
        let (flavour, fmt) = (unit.flavour(), unit.pt_format());
        *slot.0.lock() = Some(unit);
        let flush = if INVALIDATION.is_strict() { "strict" } else { "lazy" };
        kprintln!("[IOMMU] {} at {:#x}: {:?} page tables, {} levels, {} invalidation",
            flavour.name(), base, fmt.kind, fmt.levels, flush);
        // The page-table walker snoops the CPU's caches when the devices do.
        Found { unit: slot, flavour, fmt, coherent: COHERENT, own }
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
    ) -> Option<Found> {
        let Some(info) = crate::boot::hwbus::function_for("riscv-iommu", funcs) else {
            kprintln!("[IOMMU] no riscv-iommu PCI function: PCI DMA is not confined");
            return None;
        };
        let bars = match azos_drv_virtio::virtio::pci::msix_selftest::map_bars(cfg, info, window) {
            Ok(b) => b,
            Err(e) => {
                kprintln!("[IOMMU] riscv-iommu {}: BAR not usable: {:?}", info.bdf, e);
                return None;
            }
        };
        let base = bars[0];
        if base == 0 {
            kprintln!("[IOMMU] riscv-iommu {}: no register BAR", info.bdf);
            return None;
        }
        match azos_iommu::riscv::RiscvIommu::new(registers(base), &MEM) {
            Ok(u) => Some(found(&RISCV, u, base, Some(info.bdf.requester_id()))),
            Err(e) => {
                kprintln!("[IOMMU] riscv-iommu at {:#x} not used: {:?}", base, e);
                None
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
    ) -> Option<Found> {
        let Some((base, size)) = crate::boot::hwbus::window_for("smmuv3") else {
            kprintln!("[IOMMU] no arm,smmu-v3 node in the device tree: PCI DMA is not confined");
            return None;
        };
        let base = base as usize;
        // Page 1 holds the event queue's index registers. A split image never maps them: the monitor owns the unit.
        if (size as usize) < 0x2_0000 || (!cfg!(feature = "hyp-monitor") && !crate::boot::map_mmio_region(base, size as usize)) {
            kprintln!("[IOMMU] smmuv3 at {:#x}: window {:#x} not usable", base, size);
            return None;
        }
        // The highest requester id the stream table must hold (bus 0 only today).
        let max_dev = funcs.iter().flatten().map(|f| f.bdf.requester_id()).max().unwrap_or(0);
        #[cfg(not(feature = "hyp-monitor"))]
        let unit = azos_iommu::smmuv3::Smmuv3::new(registers(base), &MEM, max_dev);
        #[cfg(feature = "hyp-monitor")]
        let unit = azos_iommu::smmuv3::Smmuv3Remote::new(
            crate::entry::aarch64::ext::hyp_monitor::SmmuCalls, &MEM, base as u64, size as u64, max_dev);
        match unit {
            Ok(u) => Some(found(&SMMUV3, u, base, None)),
            Err(e) => {
                kprintln!("[IOMMU] smmuv3 at {:#x} not used: {:?}", base, e);
                None
            }
        }
    }

    /// VT-d, else AMD-Vi: the register base from the ACPI table.
    #[cfg(any(feature = "iommu-vtd", feature = "iommu-amdvi"))]
    fn bring_up<C: azos_pci::ConfigSpace>(
        cfg: &mut C,
        funcs: &[Option<azos_pci::FunctionInfo>],
        _window: &mut azos_pci::BarWindow,
    ) -> Option<Found> {
        let (dmar, ivhd) = crate::boot_hooks::iommu_unit_bases();
        let _ = (dmar, ivhd);
        #[cfg(feature = "iommu-vtd")]
        if let Some(base) = dmar.map(|b| b as usize) {
            // The capability registers lie in the first page and say how many the rest take.
            if !crate::boot::map_mmio_region(base, 0x1000) {
                azos_records::kerr!("[IOMMU] vt-d at {:#x} not used: registers not mapped", base);
                return None;
            }
            let mmio = registers(base);
            let span = azos_iommu::vtd::register_span(mmio.read64(azos_iommu::vtd::REG_CAP), mmio.read64(azos_iommu::vtd::REG_ECAP));
            if !crate::boot::map_mmio_region(base, span) {
                azos_records::kerr!("[IOMMU] vt-d at {:#x} not used: {:#x} bytes of registers not mapped", base, span);
                return None;
            }
            return match azos_iommu::vtd::Vtd::new(mmio, &MEM, span) {
                Ok(u) => Some(found(&VTD, Behind::new(u, acpi_covers(cfg, funcs, base, None)), base, None)),
                Err(e) => {
                    kprintln!("[IOMMU] vt-d at {:#x} not used: {:?}", base, e);
                    None
                }
            };
        }
        #[cfg(feature = "iommu-amdvi")]
        if let Some((base, own)) = ivhd.map(|(b, own)| (b as usize, u32::from(own))) {
            if !crate::boot::map_mmio_region(base, 0x4000) {
                return None;
            }
            let max_dev = funcs.iter().flatten().map(|f| f.bdf.requester_id()).max().unwrap_or(0);
            return match azos_iommu::amdvi::AmdVi::new(registers(base), &MEM, max_dev) {
                Ok(u) => Some(found(&AMDVI, Behind::new(u, acpi_covers(cfg, funcs, base, Some(own))), base, Some(own))),
                Err(e) => {
                    kprintln!("[IOMMU] amd-vi at {:#x} not used: {:?}", base, e);
                    None
                }
            };
        }
        kprintln!("[IOMMU] no DMAR/IVRS unit in the ACPI tables");
        None
    }

    /// Bring up the IOMMU and place every function ([`Placement`]). A refusal is a line: a function whose entry the unit refused
    /// stays as a fresh unit has every function, blocked; one whose domain could not be built is unconfined. Nothing translates
    /// yet: [`iommu_settle`] says what came of it.
    pub(crate) fn iommu_init<C: azos_pci::ConfigSpace>(
        cfg: &mut C,
        funcs: &[Option<azos_pci::FunctionInfo>],
        window: &mut azos_pci::BarWindow,
    ) {
        let Some(f) = bring_up(cfg, funcs, window) else { return };

        let fail_closed = super::refuse_unconfined();
        if fail_closed {
            allow_rows(cfg, funcs);
        }
        let mut pool = POOL.iter();
        for info in funcs.iter().flatten() {
            let rid = info.bdf.requester_id();
            let s = azos_iommu::start_function(f.unit, rid, placement(info, f.own),
                || if covered(rid) { install(&f, rid, pool.next()) } else { Err(Why::Uncovered) },
                fail_closed && !allowed(rid), &mut |how| attached(rid, how));
            if let Err(e) = s.attached {
                azos_records::kerr!("[IOMMU] {}: {:?} refused: {:?}", info.bdf, s.mode, e);
                record_block(rid, if covered(rid) { Why::AttachRefused } else { Why::Uncovered });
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
                (Placement::Block, _) => kprintln!("[IOMMU] {}: DMA blocked (no kernel driver)", info.bdf),
            }
        }

        let mut aliases = [0u32; 8];
        let found = azos_pci::dma_aliases(cfg, funcs, &mut aliases);
        azos_iommu::block_aliases(f.unit, &aliases[..found], &mut |id, e| {
            azos_records::kerr!("[IOMMU] alias {:#06x}: Block refused: {:?}", id, e)
        });
        for id in &aliases[..found] {
            kprintln!("[IOMMU] alias {:#06x}: DMA blocked (a bridge to conventional PCI may tag requests with it)", id);
        }

        *OWN.lock() = f.own;
        *FAULTS.lock() = Some(f.unit);
        *UNIT.lock() = Some(Unit { unit: f.unit, flavour: f.flavour, fmt: f.fmt, coherent: f.coherent, own: f.own });
        // The router reads `UNIT`, so this follows it; before `UP`, so whoever sees the unit up sees remapping settled.
        #[cfg(feature = "iommu-vtd")]
        ir::init(&f);
        UP.store(true, Ordering::Release);
    }

    /// Every PCI driver had its turn: a function none of them took goes to Block, whatever it was placed as (its hardware may be
    /// why the driver gave up, and it must not keep every page), a bound one that does not translate is unconfined, and the log
    /// says where each function really is. The unit's own function and IOMMU_BYPASS stay out.
    pub(crate) fn iommu_settle(funcs: &[Option<azos_pci::FunctionInfo>], counts: &mut DmaCounts) {
        let Some(unit) = *FAULTS.lock() else {
            counts.without_iommu += funcs.iter().flatten().count() as u32;
            return;
        };
        let own = *OWN.lock();
        for info in funcs.iter().flatten() {
            let rid = info.bdf.requester_id();
            let driver = crate::boot::hwbus::driver_of(info);
            let place = placement(info, own);
            if matches!(place, Placement::Block | Placement::Bypass) {
                continue;
            }
            let enabled = POOL.iter().any(|s| s.with(|d| d.dev() == rid && d.enabled()) == Some(true));
            // Canary: a function whose driver gave up keeps what the boot gave it.
            let bound = crate::boot::hwbus::pci_bound(info) || canary!("iommu-fail-open");
            let settled = azos_iommu::settle(bound, enabled, super::refuse_unconfined() && !allowed(rid));
            let result = azos_iommu::settle_function(unit, rid, settled, &mut |how| attached(rid, how));
            if let Some(why) = settled.why(bound) {
                record_block(rid, if result.is_ok() { why } else { Why::AttachRefused });
            }
            match (settled, result) {
                (Settled::Translating, _) => {
                    kprintln!("[IOMMU] {} {}: translating", info.bdf, driver.unwrap_or("?"));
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
                match attached.get(info.bdf.requester_id()) {
                    Some(Attached::Translate) => translated += 1,
                    Some(Attached::Block) => counts.blocked += 1,
                    Some(Attached::Bypass) => counts.passed += 1,
                    None => counts.incomplete = true,
                }
            }
        }
        kprintln!("[IOMMU] {} function(s) translating, {} in pass-through, {} blocked", translated, counts.passed, counts.blocked);
    }

    /// VT-d interrupt remapping (x86_64 only, like the feature): the unit's table behind the arch's router seam.
    #[cfg(feature = "iommu-vtd")]
    mod ir;

    /// The requester ids a signed `[device_allow.NAME]` row lets through unconfined, set by [`allow_rows`] before any function is placed.
    static ALLOWED: SpinLock<([u32; azos_topology::MAX_DEVICE_ALLOW], usize)> =
        SpinLock::new(([0; azos_topology::MAX_DEVICE_ALLOW], 0));

    fn allowed(rid: u32) -> bool {
        let a = ALLOWED.lock();
        a.0[..a.1].contains(&rid)
    }

    /// Match the topology's allowances against the functions found: a row covers a function only by its ids and its route,
    /// and only if it is no bridge, has no hot-plug port on the way and shares its IOMMU group with no unnamed function. One
    /// that is covered is said and recorded; one a row names and cannot cover is said and stays refused.
    fn allow_rows<C: azos_pci::ConfigSpace>(cfg: &mut C, funcs: &[Option<azos_pci::FunctionInfo>]) {
        use azos_pci::allow::{judge, Verdict};
        let Some(topo) = azos_topology::get() else { return };
        if topo.device_allows().is_empty() {
            return;
        }
        let mut verdicts = [Verdict::Unlisted; azos_pci::MAX_GROUPED];
        judge(cfg, funcs, false, &|f, route| topo.device_allowed(f.vendor, f.device, route).is_some(), &mut verdicts);
        let mut set = ([0u32; azos_topology::MAX_DEVICE_ALLOW], 0usize);
        for (info, verdict) in funcs.iter().zip(verdicts) {
            let Some(info) = info else { continue };
            let rid = info.bdf.requester_id();
            match verdict {
                Verdict::Unlisted => {}
                Verdict::Allowed if set.1 < set.0.len() => {
                    set.0[set.1] = rid;
                    set.1 += 1;
                    azos_decision::record_dma_gate(rid, azos_decision::DmaGate::Allowed, 0, 0);
                    azos_records::kwarn!("[IOMMU] {}: signed allowance: left unconfined where it would be refused", info.bdf);
                }
                Verdict::Allowed => {}
                Verdict::Refused(why) => azos_records::kerr!("[IOMMU] {}: signed allowance does not cover it: {:?}", info.bdf, why),
            }
        }
        *ALLOWED.lock() = set;
    }

    /// Record that function `rid` is held in Block, and why.
    fn record_block(rid: u32, why: Why) {
        azos_decision::record_dma_gate(rid, azos_decision::DmaGate::Block, why.code(), 0);
    }

    /// Give function `rid` the translating domain in `slot` and install it for its driver to find. The slot holds a domain only
    /// once the registry took it.
    fn install(
        f: &Found,
        rid: u32,
        slot: Option<&'static Locked<IoDomain<ENTRIES>>>,
    ) -> Result<(), Why> {
        let slot = slot.ok_or(Why::PoolExhausted)?;
        let d = IoDomain::<ENTRIES>::new(rid, f.flavour, f.fmt, f.unit, &MEM, f.coherent)
            .map_err(|_| Why::NoPageTableMemory)?
            .with_invalidation(INVALIDATION);
        azos_dma::registry::install_for(rid, slot).map_err(|_| Why::RegistryFull)?;
        slot.set(d);
        Ok(())
    }

    /// Drain the unit's fault log every `IOMMU_FAULT_POLL_MS` and print what it refused. The units' own interrupts stay off.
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
            let Some(unit) = *FAULTS.lock() else { continue };
            let mut shown = 0;
            unit.poll_faults(&mut |f: DmaFault| {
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

    struct Frames;
    impl PageSource for Frames {
        fn alloc(&self, _len: usize) -> Option<u64> {
            azos_mm::pmm::alloc_page().ok().map(|p| p.as_usize() as u64)
        }
        fn free(&self, pa: u64, _len: usize) {
            let _ = azos_mm::pmm::free_page(azos_mm::addr::PhysAddr::new(pa as usize));
        }
    }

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
