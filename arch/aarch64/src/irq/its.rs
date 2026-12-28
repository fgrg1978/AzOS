// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A wrong opcode does not fault. It maps nothing.
//! `GITS_TYPER.HCC == 0` (QEMU virt) needs a Collection table or `MAPC` has nowhere to land.

#[path = "gic_fmt.rs"]
mod fmt;
pub use fmt::*;

#[path = "its_layout.rs"]
mod layout;
pub use layout::*;

#[cfg(any(target_arch = "aarch64", test))]
use super::gic;

/// PCI Requester ID. Device is five bits and function is three, so neither spills into the bus byte.
pub const fn device_id(bus: u8, device: u8, function: u8) -> u32 {
    ((bus as u32) << 8) | (((device & 0x1f) as u32) << 3) | ((function & 0x07) as u32)
}

/// A `'static` is a TTBR1 VA. KASLR means it is not `pa | KERNEL_VA_OFFSET`.
pub fn kva_to_pa(va: u64) -> u64 {
    crate::mmu::kaslr::kva_to_pa(va)
}

/// A model that never sets the bit would hang boot if this waited forever.
#[cfg(target_arch = "aarch64")]
pub const ITS_MAX_SPINS: u32 = 1_000_000;

#[cfg(any(target_arch = "aarch64", test))]
pub const MAX_EVENTS_PER_DEVICE: usize = 8;

#[cfg(target_arch = "aarch64")]
const QUEUE_BYTES: usize = 4096;

#[cfg(any(target_arch = "aarch64", test))]
extern crate alloc;

/// The kernel supplies zeroed, physically contiguous, aligned RAM and its linear VA.
#[cfg(any(target_arch = "aarch64", test))]
#[derive(Clone, Copy)]
pub struct ItsMemory {
    pub allocate: fn(bytes: usize, align: usize) -> Option<(u64, usize)>,
    pub release: fn(pa: u64, bytes: usize),
}

#[cfg(target_arch = "aarch64")]
struct DeviceTable {
    geometry: DeviceGeometry,
    page: usize,
    root_va: usize,
}

#[cfg(any(target_arch = "aarch64", test))]
struct Device {
    id: u32,
    itt_pa: u64,
    itt_bytes: usize,
    event_limit: usize,
    events: [Option<u32>; MAX_EVENTS_PER_DEVICE],
    /// Collection of each event: the logical CPU it lands on.
    collections: [u16; MAX_EVENTS_PER_DEVICE],
    unmapped: bool,
}

#[cfg(target_arch = "aarch64")]
#[repr(align(4096))]
#[cfg_attr(feature = "its-skip-mapti", allow(dead_code, reason = "the canary skips MAPTI, the only Rust write; the ITS reads it by physical address"))]
struct PropTable([u8; gic::lpi_prop_table_size(gic::LPI_ID_BITS)]);

/// `GICR_PENDBASER` bits `[51:16]` force 64 KiB alignment, so the table is that big.
#[allow(dead_code, reason = "the ITS reads and writes it by physical address; no Rust code does")]
#[cfg(target_arch = "aarch64")]
#[repr(align(65536))]
struct PendTable([u8; 65536]);

#[cfg(target_arch = "aarch64")]
static mut PROP_TABLE: PropTable = PropTable([0; gic::lpi_prop_table_size(gic::LPI_ID_BITS)]);
#[cfg(target_arch = "aarch64")]
static mut PEND_TABLE: PendTable = PendTable([0; 65536]);
/// Linear and physical address of each other CPU's pending table, 0 before [`ItsDriver::attach_cpu`]. Its redistributor has one, whatever
/// ITS its LPIs come from.
#[cfg(target_arch = "aarch64")]
static PEND_VA: [core::sync::atomic::AtomicUsize; azos_limits::NR_CPUS] =
    [const { core::sync::atomic::AtomicUsize::new(0) }; azos_limits::NR_CPUS];
#[cfg(target_arch = "aarch64")]
static PEND_PA: [core::sync::atomic::AtomicU64; azos_limits::NR_CPUS] =
    [const { core::sync::atomic::AtomicU64::new(0) }; azos_limits::NR_CPUS];
/// Collections of a Collection table in memory: one per CPU of the build.
#[cfg(target_arch = "aarch64")]
const COLLECTION_BITS: u8 = {
    let bits = usize::BITS - (azos_limits::NR_CPUS - 1).leading_zeros();
    if bits == 0 { 1 } else { bits as u8 }
};

#[cfg(any(target_arch = "aarch64", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ItsError {
    /// `GITS_TYPER.PLPIS == 0`: virtual LPIs only (GICv4).
    NoPhysicalLpis,
    NoDeviceBaser,
    NoCollectionCapacity,
    NoMemory,
    DuplicateDevice,
    InvalidVector,
    CommandStalled,
    LpiPending,
    /// The canary (device unmapped, or `MAPTI` skipped) leaves the LPI count at 0.
    /// A timeout is a wedged ITS, not that canary.
    CommandTimedOut,
    Refused,
    /// `GITS_CTLR.Quiescent` stayed 0 after Enable was cleared: table registers cannot be written safely.
    NotQuiescent,
    /// A `GITS_CBASER`/`GITS_BASERn` field read back changed. The register is left invalid and the ITS off.
    BaserNotAccepted,
    /// The DeviceID is outside the advertised Device table.
    DeviceIdOutOfRange,
}

/// Why [`ItsDriver::map_events`] failed, and whether a mapping it could not remove is still in the ITS.
#[cfg(any(target_arch = "aarch64", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MapFailed {
    pub error: ItsError,
    pub left: Option<usize>,
}

#[cfg(any(target_arch = "aarch64", test))]
fn allocate_itt(slots: &mut alloc::vec::Vec<Option<Device>>, memory: ItsMemory,
    id: u32, events: usize, bytes: usize) -> Result<(usize, u64), ItsError> {
    let slot = reserve_slot(slots).ok_or(ItsError::NoMemory)?;
    let (pa, _) = (memory.allocate)(bytes, 256).ok_or(ItsError::NoMemory)?;
    if pa >> 52 != 0 || pa & 255 != 0 {
        (memory.release)(pa, bytes);
        return Err(ItsError::BaserNotAccepted);
    }
    slots[slot] = Some(Device { id, itt_pa: pa, itt_bytes: bytes, event_limit: events, events: [None; MAX_EVENTS_PER_DEVICE], collections: [0; MAX_EVENTS_PER_DEVICE], unmapped: false });
    Ok((slot, pa))
}

#[cfg(any(target_arch = "aarch64", test))]
fn mapped_event(devices: &[Option<Device>], dev: u32, lpi: u32) -> Option<(usize, usize)> {
    devices.iter().enumerate().find_map(|(slot, d)| {
        let device = d.as_ref().filter(|d| d.id == dev)?;
        Some((slot, device.events.iter().position(|e| *e == Some(lpi))?))
    })
}

#[cfg(target_arch = "aarch64")]
#[inline]
unsafe fn mmio_read32(addr: usize) -> u32 {
    azos_arch_api::mmio::read32(addr)
}
#[cfg(target_arch = "aarch64")]
#[inline]
unsafe fn mmio_write32(addr: usize, val: u32) {
    azos_arch_api::mmio::write32(addr, val);
}
#[cfg(target_arch = "aarch64")]
#[inline]
unsafe fn mmio_read64(addr: usize) -> u64 {
    azos_arch_api::mmio::read64(addr)
}
#[cfg(target_arch = "aarch64")]
#[inline]
unsafe fn mmio_write64(addr: usize, val: u64) {
    azos_arch_api::mmio::write64(addr, val);
}

pub trait ItsRemote: Sync {
    fn init(&self, its_base: usize, rd_base: usize, rd_stride: usize, ncpu: usize) -> bool;
    fn map_device(&self, dev: u32) -> Option<usize>;
    fn map_vector(&self, slot: usize, event_id: u32, lpi: u32) -> bool;
}

/// Sole owner of one ITS, its command queue and its DMA tables. Dropping the driver keeps
/// their backing pinned: the controller may still be reading those pages.
#[cfg(any(target_arch = "aarch64", test))]
pub struct DirectIts(());

#[cfg(any(target_arch = "aarch64", test))]
impl DirectIts {
    /// ITS `i`, once.
    pub fn take(i: usize) -> Option<Self> {
        use core::sync::atomic::{AtomicBool, Ordering};
        static TAKEN: [AtomicBool; gic::MAX_ITS] = [const { AtomicBool::new(false) }; gic::MAX_ITS];
        TAKEN.get(i)?.compare_exchange(false, true, Ordering::Relaxed, Ordering::Relaxed).ok().map(|_| Self(()))
    }

    #[cfg(target_arch = "aarch64")]
    /// # Safety
    /// Allocations must be exclusive, zeroed, coherent physical RAM of at least the requested size
    /// and alignment, with a writable linear VA. Release must return exactly that allocation.
    pub unsafe fn bind(self, its_base: usize, rd_base: usize, memory: ItsMemory) -> ItsDriver {
        ItsDriver::new(its_base, Controller::Direct { rd_base, memory })
    }
}

#[cfg(target_arch = "aarch64")]
enum Controller {
    Direct { rd_base: usize, memory: ItsMemory },
    Remote(&'static dyn ItsRemote),
}

#[cfg(target_arch = "aarch64")]
pub struct ItsDriver {
    controller: Controller,
    its_base: usize,
    /// The command queue, by its linear VA. 0 before `init`.
    queue: usize,
    cmd_write_off: usize,
    /// The boot CPU's redistributor, collection 0.
    target: u64,
    /// The redistributor of every other CPU [`attach_cpu`](ItsDriver::attach_cpu) has taken.
    others: alloc::vec::Vec<Option<u64>>,
    /// Collections the ITS can hold.
    collection_limit: usize,
    devices: alloc::vec::Vec<Option<Device>>,
    device_table: Option<DeviceTable>,
    itt_entry_bytes: usize,
    event_bits: u8,
    faulted: bool,
    ready: bool,
}

#[cfg(target_arch = "aarch64")]
impl ItsDriver {
    const fn new(its_base: usize, controller: Controller) -> Self {
        Self {
            controller,
            its_base,
            queue: 0,
            cmd_write_off: 0,
            target: 0,
            others: alloc::vec::Vec::new(),
            collection_limit: 1,
            devices: alloc::vec::Vec::new(),
            device_table: None,
            itt_entry_bytes: 0,
            event_bits: 0,
            faulted: false,
            ready: false,
        }
    }

    /// A monitor owns this ITS. Nothing on this path touches its registers.
    pub const fn with_remote(its_base: usize, remote: &'static dyn ItsRemote) -> Self {
        Self::new(its_base, Controller::Remote(remote))
    }

    /// Table registers written while Enable is set or before Quiescent are UNPREDICTABLE.
    fn disable_and_wait_quiescent(&self) -> Result<(), ItsError> {
        let ctlr_addr = self.its_base + regs::GITS_CTLR;
        let mut spins = 0u32;
        unsafe {
            let ctlr = mmio_read32(ctlr_addr);
            if ctlr & regs::GITS_CTLR_ENABLE != 0 {
                mmio_write32(ctlr_addr, ctlr & !regs::GITS_CTLR_ENABLE);
            }
            while mmio_read32(ctlr_addr) & regs::GITS_CTLR_QUIESCENT == 0 {
                if spins >= ITS_MAX_SPINS {
                    return Err(ItsError::NotQuiescent);
                }
                core::hint::spin_loop();
                spins += 1;
            }
        }
        Ok(())
    }

    fn write_table_reg(&self, off: usize, value: u64, took: impl Fn(u64, u64) -> bool) -> Result<(), ItsError> {
        // SAFETY: the ITS is disabled and quiescent; the register belongs to it.
        let accepted = unsafe {
            table_write_accepted(value, |v| mmio_write64(self.its_base + off, v),
                || mmio_read64(self.its_base + off), took)
        };
        if accepted { Ok(()) } else { Err(ItsError::BaserNotAccepted) }
    }

    fn setup_table(&self, memory: ItsMemory, kind: u8, bits: u8) -> Result<DeviceTable, ItsError> {
        for n in 0..8 {
            let off = regs::GITS_BASER0 + n * 8;
            // SAFETY: the controller is disabled and quiescent.
            let reset = unsafe { mmio_read64(self.its_base + off) };
            if baser_type(reset) != kind { continue; }
            for page in [4096, 16384, 65536] {
                let Some(geometry) = DeviceGeometry::new(bits, baser_entry_size(reset) as usize, page) else { continue };
                let probe = baser_layout(reset, 0, geometry.pages, page, geometry.indirect).unwrap() & !(1 << 63);
                if self.write_table_reg(off, probe, baser_took).is_err() { continue; }
                let bytes = page * geometry.pages;
                let (pa, va) = (memory.allocate)(bytes, page).ok_or(ItsError::NoMemory)?;
                let Some(value) = baser_layout(reset, pa, geometry.pages, page, geometry.indirect) else {
                    (memory.release)(pa, bytes);
                    return Err(ItsError::BaserNotAccepted);
                };
                // The controller remains disabled if the final write fails. Keep backing pinned.
                self.write_table_reg(off, value, baser_took)?;
                return Ok(DeviceTable { geometry, page, root_va: va });
            }
            return Err(ItsError::BaserNotAccepted);
        }
        Err(if kind == BASER_TYPE_DEVICE { ItsError::NoDeviceBaser } else { ItsError::NoCollectionCapacity })
    }

    pub fn init(&mut self, rd_base: usize) -> Result<(), ItsError> {
        let memory = match self.controller {
            Controller::Remote(r) => {
                return if r.init(self.its_base, rd_base, gic::GICR_STRIDE, gic::GICR_WALK_MAX_FRAMES) {
                    Ok(())
                } else {
                    Err(ItsError::Refused)
                };
            }
            Controller::Direct { rd_base: mapped, .. } if mapped != rd_base => return Err(ItsError::Refused),
            Controller::Direct { memory, .. } => memory,
        };
        if self.device_table.is_some() || self.faulted { return Err(ItsError::Refused); }
        self.disable_and_wait_quiescent()?;

        let typer = unsafe { mmio_read64(self.its_base + regs::GITS_TYPER) };
        if !typer_plpis(typer) {
            return Err(ItsError::NoPhysicalLpis);
        }
        let hcc = typer_hcc(typer);

        // CBASER before CWRITER: a CBASER write resets CREADR.
        let (cq_pa, cq_va) = (memory.allocate)(QUEUE_BYTES, QUEUE_BYTES).ok_or(ItsError::NoMemory)?;
        if cq_pa >> 52 != 0 || cq_pa & 4095 != 0 {
            (memory.release)(cq_pa, QUEUE_BYTES);
            return Err(ItsError::BaserNotAccepted);
        }
        self.queue = cq_va;
        self.write_table_reg(regs::GITS_CBASER, cbaser_value(cq_pa, 0, true), cbaser_took)?;
        unsafe {
            mmio_write64(self.its_base + regs::GITS_CWRITER, 0);
        }
        self.cmd_write_off = 0;


        self.device_table = Some(self.setup_table(memory, BASER_TYPE_DEVICE, typer_devbits(typer))?);
        self.itt_entry_bytes = typer_itt_entry_size(typer);
        self.event_bits = (((typer >> 8) & 0x1f) + 1) as u8;
        self.collection_limit = if hcc == 0 {
            self.setup_table(memory, BASER_TYPE_COLLECTION, COLLECTION_BITS)?;
            1 << COLLECTION_BITS
        } else {
            hcc as usize
        };

        unsafe {
            core::arch::asm!("dsb ishst", options(nostack, preserves_flags));
            let ctlr = mmio_read32(self.its_base + regs::GITS_CTLR);
            mmio_write32(self.its_base + regs::GITS_CTLR, ctlr | regs::GITS_CTLR_ENABLE);
        }


        // Every ITS targets the boot CPU's redistributor: after the first one its tables are ours, and stay.
        let prop_pa = kva_to_pa(core::ptr::addr_of!(PROP_TABLE) as u64);
        let pend_pa = kva_to_pa(core::ptr::addr_of!(PEND_TABLE) as u64);
        if !gic::enable_lpis_at(rd_base, prop_pa, pend_pa) { return Err(ItsError::Refused); }

        let target = self.redistributor(rd_base);
        self.target = target;
        self.submit(cmd_mapc(0, target, true))?;
        self.submit(cmd_invall(0))?;
        self.drain()?;
        self.ready = true;

        Ok(())
    }

    /// How a command names the redistributor at `rd_base`.
    fn redistributor(&self, rd_base: usize) -> u64 {
        // SAFETY: the ITS's own register, and `GICR_TYPER` of a redistributor the caller found.
        let (typer, rd_typer) = unsafe { (mmio_read64(self.its_base + regs::GITS_TYPER), mmio_read64(rd_base + 0x0008)) };
        if typer_pta(typer) {
            collection_target_rdbase(rd_base as u64)
        } else {
            collection_target_cpu_number(gic::typer_cpu_number(rd_typer))
        }
    }

    /// The redistributor of collection `cpu`.
    fn target_of(&self, cpu: u16) -> Option<u64> {
        if cpu == 0 { Some(self.target) } else { self.others.get(cpu as usize - 1).copied().flatten() }
    }

    /// Give `cpu` (not the boot one) a collection of its own, so [`move_event`](Self::move_event) may send events there. Runs on that CPU,
    /// each time it starts: LPIs on at its redistributor, with a pending table it keeps, then `MAPC`.
    pub fn attach_cpu(&mut self, cpu: usize, rd_base: usize) -> Result<(), ItsError> {
        let Controller::Direct { memory, .. } = self.controller else { return Err(ItsError::Refused) };
        if self.faulted || !self.ready || cpu == 0 { return Err(ItsError::Refused); }
        if cpu >= self.collection_limit.min(azos_limits::NR_CPUS) { return Err(ItsError::NoCollectionCapacity); }
        while self.others.len() < cpu {
            self.others.try_reserve(1).map_err(|_| ItsError::NoMemory)?;
            self.others.push(None);
        }
        // Only this CPU reads or writes its place, one ITS after another.
        let (pend_pa, fresh) = match PEND_PA[cpu].load(core::sync::atomic::Ordering::Acquire) {
            pa if pa != 0 => (pa, None),
            _ => {
                let (pa, va) = (memory.allocate)(65536, 65536).ok_or(ItsError::NoMemory)?;
                if pa >> 52 != 0 || pa & 0xffff != 0 {
                    (memory.release)(pa, 65536);
                    return Err(ItsError::BaserNotAccepted);
                }
                (pa, Some(va))
            }
        };
        let target = self.redistributor(rd_base);
        if !gic::enable_lpis_at(rd_base, kva_to_pa(core::ptr::addr_of!(PROP_TABLE) as u64), pend_pa) {
            // The hardware never got a table that is new here.
            if fresh.is_some() { (memory.release)(pend_pa, 65536); }
            return Err(ItsError::Refused);
        }
        if let Some(va) = fresh {
            PEND_VA[cpu].store(va, core::sync::atomic::Ordering::Release);
            PEND_PA[cpu].store(pend_pa, core::sync::atomic::Ordering::Release);
        }
        self.others[cpu - 1] = Some(target);
        self.submit(cmd_mapc(cpu as u16, target, true))?;
        self.submit(cmd_invall(cpu as u16))?;
        self.drain_to(target)
    }

    /// Land event `event` of the device in `slot` on `cpu` from now on, with what is pending of it.
    pub fn move_event(&mut self, slot: usize, event: u32, cpu: u32) -> Result<(), ItsError> {
        if self.faulted || !self.ready { return Err(ItsError::Refused); }
        let to = u16::try_from(cpu).map_err(|_| ItsError::NoCollectionCapacity)?;
        if self.target_of(to).is_none() { return Err(ItsError::NoCollectionCapacity); }
        let device = self.devices.get(slot).and_then(Option::as_ref).ok_or(ItsError::Refused)?;
        if device.unmapped || !device.events.get(event as usize).is_some_and(Option::is_some) { return Err(ItsError::InvalidVector); }
        let (id, from) = (device.id, device.collections[event as usize]);
        if from == to { return Ok(()); }
        let left = self.target_of(from).ok_or(ItsError::Refused)?;
        self.submit(cmd_movi(id, event, to))?;
        self.drain_to(left)?;
        if let Some(d) = self.devices[slot].as_mut() { d.collections[event as usize] = to; }
        Ok(())
    }

    pub fn map_device(&mut self, dev: u32) -> Result<usize, ItsError> {
        self.map_device_for(dev, MAX_EVENTS_PER_DEVICE)
    }

    pub fn map_device_for(&mut self, dev: u32, events: usize) -> Result<usize, ItsError> {
        if let Controller::Remote(r) = self.controller {
            return r.map_device(dev).ok_or(ItsError::Refused);
        }
        if self.faulted { return Err(ItsError::Refused); }
        if self.device_table.is_none() { return Err(ItsError::DeviceIdOutOfRange); }
        if !self.ready { return Err(ItsError::Refused); }
        let Controller::Direct { memory, .. } = self.controller else { unreachable!() };
        for slot in 0..self.devices.len() {
            if self.devices[slot].as_ref().is_some_and(|d| d.unmapped) {
                let _ = self.release_unmapped(slot, memory);
            }
        }
        let table = self.device_table.as_ref().ok_or(ItsError::DeviceIdOutOfRange)?;
        if !table.geometry.admits(dev) { return Err(ItsError::DeviceIdOutOfRange); }
        if self.devices.iter().flatten().any(|d| d.id == dev) { return Err(ItsError::DuplicateDevice); }
        if events > MAX_EVENTS_PER_DEVICE { return Err(ItsError::InvalidVector); }
        let (itt_bytes, size) = itt_layout(events, self.event_bits, self.itt_entry_bytes).ok_or(ItsError::InvalidVector)?;
        if table.geometry.indirect {
            let index = dev as usize / table.geometry.entries_per_page;
            if index >= table.geometry.pages * table.page / 8 { return Err(ItsError::DeviceIdOutOfRange); }
            let entry = (table.root_va as *mut u64).wrapping_add(index);
            // SAFETY: the checked DeviceID indexes the allocated root table. ITS reads these pointers.
            unsafe {
                if core::ptr::read_volatile(entry) == 0 {
                    let (pa, _) = (memory.allocate)(table.page, table.page).ok_or(ItsError::NoMemory)?;
                    if pa >> 52 != 0 || pa % table.page as u64 != 0 {
                        (memory.release)(pa, table.page);
                        return Err(ItsError::BaserNotAccepted);
                    }
                    core::arch::asm!("dsb ishst", options(nostack, preserves_flags));
                    core::ptr::write_volatile(entry, (1 << 63) | pa);
                    core::arch::asm!("dsb ishst", options(nostack, preserves_flags));
                }
            }
        }
        // A failed command may still have installed the ITT. Its backing stays pinned.
        let (slot, itt_pa) = allocate_itt(&mut self.devices, memory, dev, events, itt_bytes)?;
        self.submit(cmd_mapd(dev, size, itt_pa, true))?;
        self.drain()?;
        Ok(slot)
    }

    pub fn map_vector(&mut self, slot: usize, event_id: u32, lpi_intid: u32) -> Result<(), ItsError> {
        if let Controller::Remote(r) = self.controller {
            return if r.map_vector(slot, event_id, lpi_intid) { Ok(()) } else { Err(ItsError::Refused) };
        }
        if self.faulted || !self.ready { return Err(ItsError::Refused); }
        let device = self.devices.get(slot).and_then(Option::as_ref).ok_or(ItsError::Refused)?;
        let idx = lpi_intid.checked_sub(gic::LPI_INTID_BASE).ok_or(ItsError::InvalidVector)? as usize;
        if device.unmapped || event_id as usize >= device.event_limit || lpi_intid >= (1 << (gic::LPI_ID_BITS + 1))
            || device.events[event_id as usize].is_some()
            || self.devices.iter().flatten().any(|d| d.events.contains(&Some(lpi_intid))) {
            return Err(ItsError::InvalidVector);
        }
        if Self::pending(lpi_intid) { return Err(ItsError::LpiPending); }
        // Canary (`its-skip-mapti`): only MAPTI is omitted, so the LPI count stays 0.
        #[cfg(feature = "its-skip-mapti")]
        {
            let _ = (event_id, lpi_intid, idx);
            return Ok(());
        }
        #[cfg(not(feature = "its-skip-mapti"))]
        {
            let dev = device.id;
            self.devices[slot].as_mut().unwrap().events[event_id as usize] = Some(lpi_intid);
            // Config byte before MAPTI, then INV: the redistributor may cache the entry.
            Self::set_lpi_enabled(idx, true);
            self.submit(cmd_mapti(dev, event_id, lpi_intid, 0))?;
            self.submit(cmd_inv(dev, event_id))?;
            self.drain()
        }
    }

    fn set_lpi_enabled(idx: usize, enabled: bool) {
        // SAFETY: `idx` is inside the table. Another ITS's driver may write beside it, never this byte: an LPI has one owner.
        unsafe {
            if idx < gic::lpi_prop_table_size(gic::LPI_ID_BITS) {
                let b = core::ptr::addr_of_mut!(PROP_TABLE.0).cast::<u8>().add(idx);
                core::ptr::write_volatile(b, lpi_config_byte(LPI_DEFAULT_PRIORITY, enabled));
            }
            core::arch::asm!("dsb ishst", options(nostack, preserves_flags));
        }
    }

    pub fn msi_target(&self, event_id: u32) -> (u64, u32) {
        msi_target(self.its_base, event_id)
    }

    /// Map device `dev` with `events` events, event `n` to LPI `first_intid + n`. A failure takes the partial mapping out again; when
    /// the ITS refuses that, `left` names the device slot and its events still name those LPIs, so they must not be reissued.
    pub fn map_events(&mut self, dev: u32, events: usize, first_intid: u32) -> Result<usize, MapFailed> {
        let slot = self.map_device_for(dev, events).map_err(|error| MapFailed { error, left: None })?;
        for event in 0..events as u32 {
            if let Err(error) = self.map_vector(slot, event, first_intid + event) {
                let left = self.unmap_device(slot).is_err().then_some(slot);
                return Err(MapFailed { error, left });
            }
        }
        Ok(slot)
    }

    /// Have function `dev` raise `lpi`, beside what it raises already: the EventID its message carries. Asked again, the same one. Not
    /// through a monitor, which takes no mapping back.
    pub fn route(&mut self, dev: u32, lpi: u32) -> Result<u32, ItsError> {
        if let Controller::Remote(_) = self.controller {
            return Err(ItsError::Refused);
        }
        let known = self.devices.iter().position(|d| d.as_ref().is_some_and(|d| d.id == dev && !d.unmapped));
        let slot = match known {
            Some(slot) => slot,
            None => self.map_device(dev)?,
        };
        let device = self.devices[slot].as_ref().ok_or(ItsError::Refused)?;
        let (event, mapped) = event_for(&device.events, device.event_limit, lpi).ok_or(ItsError::InvalidVector)?;
        if !mapped {
            self.map_vector(slot, event, lpi)?;
        }
        Ok(event)
    }

    /// Retire the event of this device that raises `lpi`. A failure keeps its identity reserved.
    pub fn unroute(&mut self, dev: u32, lpi: u32) -> Result<bool, ItsError> {
        let Some((slot, event)) = mapped_event(&self.devices, dev, lpi) else { return Ok(false) };
        let device = self.devices[slot].as_ref().ok_or(ItsError::Refused)?;
        if device.unmapped || device.events.iter().flatten().count() == 1 {
            return self.unmap_device(slot).map(|()| true);
        }
        let dev = device.id;
        Self::set_lpi_enabled((lpi - gic::LPI_INTID_BASE) as usize, false);
        self.submit(cmd_inv(dev, event as u32))?;
        self.submit(cmd_discard(dev, event as u32))?;
        self.drain()?;
        if let Some(d) = self.devices[slot].as_mut() {
            d.events[event] = None;
        }
        Ok(true)
    }

    fn submit(&mut self, cmd: ItsCommand) -> Result<(), ItsError> {
        if self.faulted { return Err(ItsError::Refused); }
        // SAFETY: this driver owns the ITS command queue and registers.
        if unsafe { mmio_read64(self.its_base + regs::GITS_CREADR) } & 1 != 0 {
            self.faulted = true;
            return Err(ItsError::CommandStalled);
        }
        let ptr = (self.queue + self.cmd_write_off) as *mut u64;
        unsafe {
            for (i, word) in cmd.iter().enumerate() {
                core::ptr::write_volatile(ptr.add(i), *word);
            }
            // Inner-Shareable tables: `dsb ishst` is the ordering, not a cache clean.
            core::arch::asm!("dsb ishst", options(nostack, preserves_flags));
        }
        self.cmd_write_off = (self.cmd_write_off + 32) % QUEUE_BYTES;
        unsafe {
            mmio_write64(self.its_base + regs::GITS_CWRITER, self.cmd_write_off as u64);
        }
        Ok(())
    }

    /// The canary (device unmapped, or `MAPTI` skipped) is a zero LPI count, not a timeout.
    fn drain(&mut self) -> Result<(), ItsError> {
        self.drain_to(self.target)
    }

    /// `SYNC` every redistributor an event of `slot` may have been on.
    fn drain_device(&mut self, slot: usize) -> Result<(), ItsError> {
        self.drain()?;
        let used = self.devices[slot].as_ref().map_or([0; MAX_EVENTS_PER_DEVICE], |d| d.collections);
        for (i, &col) in used.iter().enumerate() {
            if col != 0 && !used[..i].contains(&col) {
                if let Some(target) = self.target_of(col) {
                    self.drain_to(target)?;
                }
            }
        }
        Ok(())
    }

    fn drain_to(&mut self, target: u64) -> Result<(), ItsError> {
        self.submit(cmd_sync(target))?;
        for _ in 0..ITS_MAX_SPINS {
            // SAFETY: this driver owns the ITS command queue and registers.
            let read = unsafe { mmio_read64(self.its_base + regs::GITS_CREADR) };
            match queue_progress(read, self.cmd_write_off) {
                Ok(true) => return Ok(()),
                Ok(false) => core::hint::spin_loop(),
                Err(()) => {
                    self.faulted = true;
                    return Err(ItsError::CommandStalled);
                }
            }
        }
        self.faulted = true;
        Err(ItsError::CommandTimedOut)
    }

    /// Whether the redistributor holds `lpi_intid` pending.
    pub fn lpi_pending(lpi_intid: u32) -> bool {
        Self::pending(lpi_intid)
    }

    fn pending(lpi: u32) -> bool {
        // SAFETY: validated LPI indexes the redistributor's permanently reserved pending table.
        unsafe {
            core::arch::asm!("dsb sy", options(nostack, preserves_flags));
            let p = core::ptr::addr_of!(PEND_TABLE).cast::<u8>().add(lpi as usize / 8);
            if core::ptr::read_volatile(p) & (1 << (lpi % 8)) != 0 {
                return true;
            }
            // A table is as large as the boot CPU's and is never given back.
            PEND_VA.iter().map(|va| va.load(core::sync::atomic::Ordering::Acquire)).filter(|&va| va != 0)
                .any(|va| core::ptr::read_volatile((va + lpi as usize / 8) as *const u8) & (1 << (lpi % 8)) != 0)
        }
    }

    /// Only call after the source has been disabled and quiesced.
    pub fn unmap_device(&mut self, slot: usize) -> Result<(), ItsError> {
        let Controller::Direct { memory, .. } = self.controller else { return Err(ItsError::Refused) };
        if self.faulted || !self.ready { return Err(ItsError::Refused); }
        let device = self.devices.get(slot).and_then(Option::as_ref).ok_or(ItsError::Refused)?;
        let (id, events) = (device.id, device.events);
        if device.unmapped {
            return self.release_unmapped(slot, memory);
        }
        teardown_device(id, &events, |step| {
            match step {
                TeardownStep::Disable(lpi) => {
                    Self::set_lpi_enabled((lpi - gic::LPI_INTID_BASE) as usize, false);
                    Ok(())
                }
                TeardownStep::Command(cmd) => self.submit(cmd),
                TeardownStep::Sync => self.drain_device(slot),
                TeardownStep::Release => {
                    self.devices[slot].as_mut().unwrap().unmapped = true;
                    self.release_unmapped(slot, memory)
                }
            }
        })
    }

    fn release_unmapped(&mut self, slot: usize, memory: ItsMemory) -> Result<(), ItsError> {
        let device = self.devices[slot].as_ref().unwrap();
        if !pending_lpis_clear(&device.events, Self::pending) {
            return Err(ItsError::LpiPending);
        }
        (memory.release)(device.itt_pa, device.itt_bytes);
        self.devices[slot] = None;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn six_devices_get_distinct_itts() {
        use core::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(0x40000000);
        let memory = ItsMemory {
            allocate: |bytes, align| {
                assert_eq!((bytes, align), (96, 256));
                Some((NEXT.fetch_add(4096, Ordering::Relaxed), 0))
            },
            release: |_, _| panic!("a live ITT was freed"),
        };
        let mut slots = alloc::vec::Vec::new();
        for id in 0..6 {
            let (slot, pa) = allocate_itt(&mut slots, memory, id, 8, 8 * typer_itt_entry_size(11 << 4)).unwrap();
            assert_eq!(slot, id as usize);
            assert_eq!(pa, 0x40000000 + u64::from(id) * 4096);
            let d = slots[slot].as_ref().unwrap();
            assert_eq!((d.id, d.itt_pa), (id, pa));
            assert_eq!(d.events, [None; MAX_EVENTS_PER_DEVICE]);
            assert_eq!((d.itt_bytes, d.event_limit), (96, 8));
            assert!(!d.unmapped);
        }
    }

    #[test]
    fn translation_names_its_device() {
        let table = |id, event: usize| {
            let mut events = [None; MAX_EVENTS_PER_DEVICE];
            events[event] = Some(8193);
            Some(Device { id, itt_pa: 0, itt_bytes: 0, event_limit: 4, events, collections: [0; MAX_EVENTS_PER_DEVICE], unmapped: false })
        };
        let devices = [table(3, 1), table(4, 2)];
        assert_eq!(mapped_event(&devices, 4, 8193), Some((1, 2)));
        assert_eq!(mapped_event(&devices, 3, 8193), Some((0, 1)));
        assert_eq!(mapped_event(&devices, 5, 8193), None);
    }

    #[cfg(target_arch = "aarch64")]
    #[test]
    fn an_its_a_monitor_owns_is_driven_by_calls_only() {
        use core::sync::atomic::{AtomicU32, Ordering};
        struct Model {
            refuse: AtomicU32,
            calls: AtomicU32,
        }
        impl ItsRemote for Model {
            fn init(&self, its_base: usize, rd_base: usize, rd_stride: usize, ncpu: usize) -> bool {
                self.calls.fetch_add(1, Ordering::SeqCst);
                assert_eq!((its_base, rd_base, rd_stride), (0x0808_0000, 0x080a_0000, gic::GICR_STRIDE));
                assert_eq!(ncpu, gic::GICR_WALK_MAX_FRAMES);
                self.refuse.load(Ordering::SeqCst) == 0
            }
            fn map_device(&self, dev: u32) -> Option<usize> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                (self.refuse.load(Ordering::SeqCst) == 0).then_some(dev as usize - 0x10)
            }
            fn map_vector(&self, slot: usize, event_id: u32, lpi: u32) -> bool {
                self.calls.fetch_add(1, Ordering::SeqCst);
                assert_eq!((slot, event_id, lpi), (1, 3, gic::LPI_INTID_BASE + 3));
                self.refuse.load(Ordering::SeqCst) == 0
            }
        }
        static MODEL: Model = Model { refuse: AtomicU32::new(0), calls: AtomicU32::new(0) };
        let mut d = ItsDriver::with_remote(0x0808_0000, &MODEL);
        d.init(0x080a_0000).unwrap();
        assert_eq!(d.map_device(0x11), Ok(1));
        d.map_vector(1, 3, gic::LPI_INTID_BASE + 3).unwrap();
        assert_eq!(MODEL.calls.load(Ordering::SeqCst), 3);
        MODEL.refuse.store(1, Ordering::SeqCst);
        assert_eq!(d.map_device(0x11), Err(ItsError::Refused));
        assert_eq!(d.map_vector(1, 3, gic::LPI_INTID_BASE + 3), Err(ItsError::Refused));
        assert_eq!(d.init(0x080a_0000), Err(ItsError::Refused));
    }

    /// A monitor that refuses the second event cannot be asked to take the first back, so the block stays unavailable.
    ///
    /// Mutation: report `left` as `None` whatever `unmap_device` answers: the LPIs of the event already mapped are reissued.
    #[cfg(target_arch = "aarch64")]
    #[test]
    fn failed_mapping_keeps_lpis() {
        struct Model;
        impl ItsRemote for Model {
            fn init(&self, _its_base: usize, _rd_base: usize, _rd_stride: usize, _ncpu: usize) -> bool {
                true
            }
            fn map_device(&self, dev: u32) -> Option<usize> {
                Some(dev as usize - 0x10)
            }
            fn map_vector(&self, _slot: usize, event_id: u32, _lpi: u32) -> bool {
                event_id == 0
            }
        }
        static MODEL: Model = Model;
        let mut d = ItsDriver::with_remote(0x0808_0000, &MODEL);
        d.init(0x080a_0000).unwrap();
        assert_eq!(
            d.map_events(0x11, 2, gic::LPI_INTID_BASE + 8),
            Err(MapFailed { error: ItsError::Refused, left: Some(1) })
        );
        assert_eq!(d.map_events(0x12, 1, gic::LPI_INTID_BASE + 16), Ok(2));
    }

    #[test]
    fn genmask_matches_hand_computed_ranges() {
        assert_eq!(genmask(7, 0), 0xff);
        assert_eq!(genmask(63, 32), 0xffff_ffff_0000_0000);
        assert_eq!(genmask(51, 12), 0x000f_ffff_ffff_f000);
        assert_eq!(genmask(51, 16), 0x000f_ffff_ffff_0000);
        assert_eq!(genmask(63, 63), 1u64 << 63);
    }

    #[test]
    fn device_id_packs_bus_device_function() {
        assert_eq!(device_id(0, 1, 0), 0x0008);
        assert_eq!(device_id(0, 0x1f, 0x7), 0x00ff);
        // Device and function are masked so they cannot spill into the bus field.
        assert_eq!(device_id(0, 0x3f, 0xf), device_id(0, 0x1f, 0x7));
    }

    #[test]
    fn cmd_mapd_opcode_devid_size_itt_valid_land_at_verified_offsets() {
        let cmd = cmd_mapd(0x0008, 2, 0x4000_1000, true);
        assert_eq!(cmd[0] & 0xff, GITS_CMD_MAPD as u64);
        assert_eq!((cmd[0] >> 32) & 0xffff_ffff, 0x0008);
        assert_eq!(cmd[1] & 0x1f, 2);
        assert_eq!(cmd[2] & genmask(51, 8), 0x4000_1000);
        assert_ne!(cmd[2] & (1u64 << 63), 0);
    }

    #[test]
    fn cmd_mapd_invalid_clears_the_valid_bit_only() {
        let valid = cmd_mapd(1, 0, 0x1000, true);
        let invalid = cmd_mapd(1, 0, 0x1000, false);
        assert_eq!(valid[2] & !(1u64 << 63), invalid[2] & !(1u64 << 63));
        assert_ne!(valid[2] & (1u64 << 63), 0);
        assert_eq!(invalid[2] & (1u64 << 63), 0);
    }

    #[test]
    fn cmd_mapc_collection_and_target_share_dw2_without_overlap() {
        let target = collection_target_cpu_number(3);
        assert_eq!(target, 3u64 << 16);
        let cmd = cmd_mapc(7, target, true);
        assert_eq!(cmd[2] & 0xffff, 7);
        assert_eq!(cmd[2] & genmask(51, 16), target);
        assert_ne!(cmd[2] & (1u64 << 63), 0);
    }

    #[test]
    fn cmd_mapti_places_devid_eventid_physid_collection_in_the_right_words() {
        let cmd = cmd_mapti(0x0008, 5, gic::LPI_INTID_BASE + 2, 0);
        assert_eq!((cmd[0] >> 32) & 0xffff_ffff, 0x0008);
        assert_eq!(cmd[0] & 0xff, GITS_CMD_MAPTI as u64);
        assert_eq!(cmd[1] & 0xffff_ffff, 5);
        assert_eq!((cmd[1] >> 32) & 0xffff_ffff, (gic::LPI_INTID_BASE + 2) as u64);
        assert_eq!(cmd[2] & 0xffff, 0);
    }

    /// MOVI: opcode 1, DeviceID in [63:32] of the first word, EventID in the second, the collection in the third.
    #[test]
    fn movi_names_event_and_collection() {
        let cmd = cmd_movi(0x0008, 5, 3);
        assert_eq!(cmd, [(0x0008 << 32) | 1, 5, 3, 0]);
    }

    #[test]
    fn each_its_has_one_owner() {
        let owner = DirectIts::take(0).unwrap();
        assert!(DirectIts::take(0).is_none());
        drop(owner);
        assert!(DirectIts::take(0).is_none());
        assert!(DirectIts::take(gic::MAX_ITS - 1).is_some(), "another ITS");
        assert!(DirectIts::take(gic::MAX_ITS).is_none());
    }

    #[test]
    fn cmd_inv_clear_discard_share_shape_but_not_opcode() {
        let inv = cmd_inv(9, 1);
        let clear = cmd_clear(9, 1);
        let discard = cmd_discard(9, 1);
        assert_eq!(inv, [0x0000_0009_0000_000c, 1, 0, 0]);
        assert_eq!(clear, [0x0000_0009_0000_0004, 1, 0, 0]);
        assert_eq!(discard, [0x0000_0009_0000_000f, 1, 0, 0]);
    }

    #[test]
    fn cmd_sync_reuses_the_mapc_target_encoding() {
        let target = collection_target_rdbase(0x0808_0000_0000);
        let mapc = cmd_mapc(0, target, true);
        let sync = cmd_sync(target);
        assert_eq!(mapc[2] & genmask(51, 16), sync[2] & genmask(51, 16));
        assert_eq!(sync[0] & 0xff, GITS_CMD_SYNC as u64);
    }

    /// **Canary.** Make `lpi_config_byte` ignore `enabled` and the first assertion fails.
    /// The LPI count is what the property table covers, from `LPI_INTID_BASE` to its end.
    ///
    /// Mutation: count from INTID 0 in `LPI_COUNT`: the pool hands out LPIs below `LPI_INTID_BASE`, which are not LPIs.
    #[test]
    fn lpi_count_fills_the_table() {
        assert_eq!(gic::LPI_COUNT, 8192);
        assert_eq!(gic::LPI_INTID_BASE + gic::LPI_COUNT, 1 << (gic::LPI_ID_BITS + 1));
        assert!(gic::lpi_prop_table_size(gic::LPI_ID_BITS) >= (gic::LPI_INTID_BASE + gic::LPI_COUNT) as usize);
    }

    #[test]
    fn lpi_config_byte_sets_enable_and_keeps_priority_bits() {
        assert_eq!(lpi_config_byte(0xA0, true), 0xA1, "enabled LPI at priority 0xA0");
        assert_eq!(lpi_config_byte(0xA0, false), 0xA0, "disabled LPI keeps its priority");
        assert_eq!(lpi_config_byte(0xFF, true) & 0x2, 0, "bit 1 is never set");
    }

    /// **Canary.** Return `va` unchanged from `kva_to_pa`: the high-half
    /// assertion fails (the ITS would be pointed at a VA it cannot walk).
    #[test]
    fn kva_to_pa_strips_the_ttbr1_offset_and_keeps_low_addresses() {
        let off = crate::mmu::KERNEL_VA_OFFSET;
        assert_eq!(kva_to_pa(off | 0x4020_1000), 0x4020_1000, "a TTBR1 kernel VA maps back to its PA");
        assert_eq!(kva_to_pa(0x4020_1000), 0x4020_1000, "an already-physical address is unchanged");
    }

    #[test]
    fn typer_decode_reads_plpis_pta_hcc_independently() {
        let typer = 1u64 | (4u64 << 24);
        assert!(typer_plpis(typer));
        assert!(!typer_pta(typer));
        assert_eq!(typer_hcc(typer), 4);

        let typer_pta_set = typer | (1 << 19);
        assert!(typer_pta(typer_pta_set));
    }

    #[test]
    fn baser_value_preserves_type_and_entry_size_never_clobbers_them() {
        // EntrySize is stored as size-1.
        let reset = (BASER_TYPE_DEVICE as u64) << 56 | (7u64 << 48);
        assert_eq!(baser_type(reset), BASER_TYPE_DEVICE);
        assert_eq!(baser_entry_size(reset), 8);

        let v = baser_value(reset, 0x4010_0000, 0, true);
        assert_eq!(baser_type(v), BASER_TYPE_DEVICE);
        assert_eq!(baser_entry_size(v), 8);
        assert_eq!(v & genmask(47, 12), 0x4010_0000);
        assert_ne!(v & (1u64 << 63), 0);
    }

    #[test]
    fn baser_value_clears_reset_layout() {
        let indirect = 1u64 << 62;
        let page_64k = 0b10u64 << 8;
        let outer_cache = 0b111u64 << 53;
        let reset = (BASER_TYPE_DEVICE as u64) << 56 | (7u64 << 48) | indirect | page_64k | outer_cache;
        let v = baser_value(reset, 0x4010_0000, 0, true);
        assert_eq!(v & indirect, 0, "a flat table, never a level-1 pointer table");
        assert_eq!(v & genmask(9, 8), BASER_PAGE_SIZE_4K << 8);
        assert_eq!(v & genmask(55, 53), 0);
        assert_eq!(baser_type(v), BASER_TYPE_DEVICE);
        assert_eq!(baser_entry_size(v), 8);
    }

    fn device_baser_written() -> u64 {
        baser_value((BASER_TYPE_DEVICE as u64) << 56 | (7u64 << 48), 0x4010_0000, 0, true)
    }

    #[test]
    fn baser_took_refuses_other_layout() {
        let w = device_baser_written();
        let page_64k = (w & !genmask(9, 8)) | (0b10u64 << 8);
        assert!(!baser_took(w, page_64k), "read-only 64 KiB Page_Size");
        assert!(!baser_took(w, w | (1u64 << 62)), "Indirect read back as 1");
        assert!(!baser_took(w, (w & !genmask(7, 0)) | 1), "Size differs");
        assert!(!baser_took(w, w & !genmask(11, 10)), "non-shareable");
        assert!(!baser_took(w, w & !(1u64 << 63)), "Valid dropped");
        assert!(!baser_took(w, w ^ (1u64 << 20)), "address differs");
    }

    #[test]
    fn baser_took_checks_cacheability() {
        let w = device_baser_written();
        assert!(baser_took(w, w));
        assert!(!baser_took(w, w & !genmask(61, 59)));
        assert!(!baser_took(w, w | (0b111u64 << 53)));
        assert!(!baser_took(w, w ^ (1 << 48)));
    }

    #[test]
    fn cbaser_took_checks_fields() {
        let w = cbaser_value(0x4020_0000, 0, true);
        assert!(cbaser_took(w, w));
        assert!(!cbaser_took(w, w & !genmask(61, 59)));
        assert!(!cbaser_took(w, w | (0b111u64 << 53)));
        assert!(!cbaser_took(w, w & !(1u64 << 63)));
        assert!(!cbaser_took(w, w | (1u64 << 48)), "address bit 48 differs");
        assert!(!cbaser_took(w, w & !genmask(11, 10)));
        assert!(!cbaser_took(w, w | 3));
    }

    #[test]
    fn device_id_in_table_bounds() {
        assert!(device_id_in_table(device_id(0, 1, 0), 8, 4096));
        assert!(!device_id_in_table(device_id(2, 0, 0), 8, 4096), "bus 2 is DeviceID 0x200");
        assert!(device_id_in_table(511, 8, 4096));
        assert!(!device_id_in_table(512, 8, 4096));
        assert!(!device_id_in_table(0, 0, 4096));
        assert!(!device_id_in_table(u32::MAX, 8, 4096));
    }

    #[cfg(target_arch = "aarch64")]
    #[test]
    fn map_device_refuses_unbacked_id() {
        let memory = ItsMemory {
            allocate: |_, _| panic!("out-of-range DeviceID reached the ITT allocator"),
            release: |_, _| panic!("out-of-range DeviceID released an allocation"),
        };
        let mut d = ItsDriver::new(0, Controller::Direct { rd_base: 0, memory });
        assert_eq!(d.map_device(8), Err(ItsError::DeviceIdOutOfRange));
        d.device_table = Some(DeviceTable {
            geometry: DeviceGeometry::new(9, 8, 4096).unwrap(), page: 4096, root_va: 0,
        });
        d.ready = true;
        d.event_bits = 16;
        d.itt_entry_bytes = 12;
        assert_eq!(d.map_device(512), Err(ItsError::DeviceIdOutOfRange));
        assert!(d.devices.is_empty());
    }

    #[test]
    fn cbaser_value_masks_phys_base_to_the_4k_aligned_field() {
        let v = cbaser_value(0x4020_0FFF, 0, true);
        assert_eq!(v & genmask(51, 12), 0x4020_0000);
    }

    #[test]
    fn msi_target_points_at_the_translation_frame_not_the_control_frame() {
        let (addr, data) = msi_target(0x0808_0000, 42);
        assert_eq!(addr, 0x0808_0000 + 0x1_0000 + 0x40);
        assert_eq!(data, 42);
    }

    /// Canary's third bucket: a swapped opcode must be a different byte.
    #[test]
    fn opcodes_are_pairwise_distinct() {
        let ops = [
            GITS_CMD_MOVI, GITS_CMD_INT, GITS_CMD_CLEAR, GITS_CMD_SYNC, GITS_CMD_MAPD,
            GITS_CMD_MAPC, GITS_CMD_MAPTI, GITS_CMD_MAPI, GITS_CMD_INV, GITS_CMD_INVALL,
            GITS_CMD_MOVALL, GITS_CMD_DISCARD,
        ];
        for i in 0..ops.len() {
            for j in (i + 1)..ops.len() {
                assert_ne!(ops[i], ops[j], "opcodes at {i} and {j} collide");
            }
        }
    }
}
