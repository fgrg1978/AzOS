// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A wrong opcode does not fault. It maps nothing.
//! `GITS_TYPER.HCC == 0` (QEMU virt) needs a Collection table or `MAPC` has nowhere to land.

#[path = "gic_fmt.rs"]
mod fmt;
pub use fmt::*;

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

/// QEMU virt `VIRT_GIC_ITS`. Not read from the DTB.
pub const ITS_BASE: usize = 0x0808_0000;

/// A model that never sets the bit would hang boot if this waited forever.
#[cfg(target_arch = "aarch64")]
pub const ITS_MAX_SPINS: u32 = 1_000_000;

#[cfg(target_arch = "aarch64")]
pub const MAX_DEVICES: usize = 4;
#[cfg(target_arch = "aarch64")]
pub const MAX_EVENTS_PER_DEVICE: usize = 8;
#[cfg(target_arch = "aarch64")]
const EVENT_ID_BITS_MINUS1: u8 = 2; // log2(8) - 1

#[cfg(target_arch = "aarch64")]
const ITT_ENTRY_BYTES_CAP: usize = 32;

#[allow(dead_code, reason = "the ITS reads and writes it by physical address; no Rust code does")]
#[cfg(target_arch = "aarch64")]
#[repr(align(4096))]
#[derive(Clone, Copy)]
struct CmdQueue([u8; 4096]);

#[allow(dead_code, reason = "the ITS reads and writes it by physical address; no Rust code does")]
#[cfg(target_arch = "aarch64")]
#[repr(align(4096))]
#[derive(Clone, Copy)]
struct DeviceTable([u8; 4096]);

#[allow(dead_code, reason = "the ITS reads and writes it by physical address; no Rust code does")]
#[cfg(target_arch = "aarch64")]
#[repr(align(256))]
#[derive(Clone, Copy)]
struct Itt([u8; MAX_EVENTS_PER_DEVICE * ITT_ENTRY_BYTES_CAP]);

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
static mut CMD_QUEUE: CmdQueue = CmdQueue([0; 4096]);
#[cfg(target_arch = "aarch64")]
static mut DEVICE_TABLE: DeviceTable = DeviceTable([0; 4096]);
#[cfg(target_arch = "aarch64")]
static mut COLLECTION_TABLE: DeviceTable = DeviceTable([0; 4096]);
#[cfg(target_arch = "aarch64")]
static mut ITTS: [Itt; MAX_DEVICES] = [Itt([0; MAX_EVENTS_PER_DEVICE * ITT_ENTRY_BYTES_CAP]); MAX_DEVICES];
#[cfg(target_arch = "aarch64")]
static mut PROP_TABLE: PropTable = PropTable([0; gic::lpi_prop_table_size(gic::LPI_ID_BITS)]);
#[cfg(target_arch = "aarch64")]
static mut PEND_TABLE: PendTable = PendTable([0; 65536]);

#[cfg(target_arch = "aarch64")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ItsError {
    /// `GITS_TYPER.PLPIS == 0`: virtual LPIs only (GICv4).
    NoPhysicalLpis,
    NoDeviceBaser,
    DeviceTableTooSmall,
    NoCollectionCapacity,
    TooManyDevices,
    /// The canary (device unmapped, or `MAPTI` skipped) leaves the LPI count at 0.
    /// A timeout is a wedged ITS, not that canary.
    CommandTimedOut,
    Refused,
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

/// Sole owner of the static command queue and DMA tables. Dropping the driver
/// leaves them in place: the controller may still be reading those pages.
#[cfg(any(target_arch = "aarch64", test))]
pub struct DirectIts(());

#[cfg(any(target_arch = "aarch64", test))]
impl DirectIts {
    pub fn take() -> Option<Self> {
        use core::sync::atomic::{AtomicBool, Ordering};
        static TAKEN: AtomicBool = AtomicBool::new(false);
        TAKEN.compare_exchange(false, true, Ordering::Relaxed, Ordering::Relaxed).ok().map(|_| Self(()))
    }

    #[cfg(target_arch = "aarch64")]
    pub fn bind(self, its_base: usize, rd_base: usize) -> ItsDriver {
        ItsDriver::new(its_base, Controller::Direct { rd_base })
    }
}

#[cfg(target_arch = "aarch64")]
enum Controller {
    Direct { rd_base: usize },
    Remote(&'static dyn ItsRemote),
}

#[cfg(target_arch = "aarch64")]
pub struct ItsDriver {
    controller: Controller,
    its_base: usize,
    cmd_write_off: usize,
    target: u64,
    n_devices: usize,
    device_ids: [u32; MAX_DEVICES],
}

#[cfg(target_arch = "aarch64")]
impl ItsDriver {
    const fn new(its_base: usize, controller: Controller) -> Self {
        Self { controller, its_base, cmd_write_off: 0, target: 0, n_devices: 0, device_ids: [0; MAX_DEVICES] }
    }

    /// A monitor owns this ITS. Nothing on this path touches its registers.
    pub const fn with_remote(its_base: usize, remote: &'static dyn ItsRemote) -> Self {
        Self::new(its_base, Controller::Remote(remote))
    }

    fn ctlr_wait_quiescent(&self) {
        let mut spins = 0u32;
        unsafe {
            while mmio_read32(self.its_base + regs::GITS_CTLR) & regs::GITS_CTLR_QUIESCENT == 0
                && spins < ITS_MAX_SPINS
            {
                core::hint::spin_loop();
                spins += 1;
            }
        }
    }

    pub fn init(&mut self, rd_base: usize) -> Result<(), ItsError> {
        match self.controller {
            Controller::Remote(r) => {
                return if r.init(self.its_base, rd_base, gic::GICR_STRIDE, gic::GICR_WALK_MAX_FRAMES) {
                    Ok(())
                } else {
                    Err(ItsError::Refused)
                };
            }
            Controller::Direct { rd_base: mapped } if mapped != rd_base => return Err(ItsError::Refused),
            Controller::Direct { .. } => {}
        }
        self.ctlr_wait_quiescent();

        let typer = unsafe { mmio_read64(self.its_base + regs::GITS_TYPER) };
        if !typer_plpis(typer) {
            return Err(ItsError::NoPhysicalLpis);
        }
        let hcc = typer_hcc(typer);

        // CBASER before CWRITER: a CBASER write resets CREADR.
        let cq_pa = kva_to_pa(core::ptr::addr_of!(CMD_QUEUE) as u64);
        unsafe {
            mmio_write64(self.its_base + regs::GITS_CBASER, cbaser_value(cq_pa, 0, true));
            mmio_write64(self.its_base + regs::GITS_CWRITER, 0);
        }
        self.cmd_write_off = 0;


        let dt_pa = kva_to_pa(core::ptr::addr_of!(DEVICE_TABLE) as u64);
        let mut found_device_baser = false;
        for n in 0..8usize {
            let off = regs::GITS_BASER0 + n * 8;
            let reset = unsafe { mmio_read64(self.its_base + off) };
            if baser_type(reset) != BASER_TYPE_DEVICE {
                continue;
            }
            let entry_size = baser_entry_size(reset) as usize;
            if MAX_DEVICES * entry_size > 4096 {
                return Err(ItsError::DeviceTableTooSmall);
            }
            unsafe {
                mmio_write64(self.its_base + off, baser_value(reset, dt_pa, 0, true));
            }
            found_device_baser = true;
            break;
        }
        if !found_device_baser {
            return Err(ItsError::NoDeviceBaser);
        }

        // HCC is 0: MAPC has nowhere to store the mapping, and every LPI stays untranslated.
        if hcc == 0 {
            let ct_pa = kva_to_pa(core::ptr::addr_of!(COLLECTION_TABLE) as u64);
            let mut found = false;
            for n in 0..8usize {
                let off = regs::GITS_BASER0 + n * 8;
                let reset = unsafe { mmio_read64(self.its_base + off) };
                if baser_type(reset) != BASER_TYPE_COLLECTION {
                    continue;
                }
                unsafe { mmio_write64(self.its_base + off, baser_value(reset, ct_pa, 0, true)); }
                found = true;
                break;
            }
            if !found {
                return Err(ItsError::NoCollectionCapacity);
            }
        }


        unsafe {
            let ctlr = mmio_read32(self.its_base + regs::GITS_CTLR);
            mmio_write32(self.its_base + regs::GITS_CTLR, ctlr | regs::GITS_CTLR_ENABLE);
        }


        let prop_pa = kva_to_pa(core::ptr::addr_of!(PROP_TABLE) as u64);
        let pend_pa = kva_to_pa(core::ptr::addr_of!(PEND_TABLE) as u64);
        gic::enable_lpis_at(rd_base, prop_pa, pend_pa);


        let rd_typer = unsafe { mmio_read64(rd_base + 0x0008) }; // GICR_TYPER
        let target = if typer_pta(typer) {
            collection_target_rdbase(rd_base as u64)
        } else {
            collection_target_cpu_number(gic::typer_cpu_number(rd_typer))
        };
        self.target = target;
        self.submit(cmd_mapc(0, target, true));
        self.submit(cmd_invall(0));
        self.drain()?;

        Ok(())
    }

    pub fn map_device(&mut self, dev: u32) -> Result<usize, ItsError> {
        if let Controller::Remote(r) = self.controller {
            return r.map_device(dev).ok_or(ItsError::Refused);
        }
        if self.n_devices >= MAX_DEVICES {
            return Err(ItsError::TooManyDevices);
        }
        let slot = self.n_devices;
        self.device_ids[slot] = dev;
        self.n_devices += 1;

        let itt_pa = kva_to_pa(unsafe { core::ptr::addr_of!(ITTS[slot]) as u64 });
        self.submit(cmd_mapd(dev, EVENT_ID_BITS_MINUS1, itt_pa, true));
        self.drain()?;
        Ok(slot)
    }

    pub fn map_vector(&mut self, slot: usize, event_id: u32, lpi_intid: u32) -> Result<(), ItsError> {
        if let Controller::Remote(r) = self.controller {
            return if r.map_vector(slot, event_id, lpi_intid) { Ok(()) } else { Err(ItsError::Refused) };
        }
        debug_assert!(slot < self.n_devices);
        debug_assert!(lpi_intid >= gic::LPI_INTID_BASE);
        // Canary (`its-skip-mapti`): only MAPTI is omitted, so the LPI count stays 0.
        #[cfg(feature = "its-skip-mapti")]
        {
            let _ = (event_id, lpi_intid);
            return Ok(());
        }
        #[cfg(not(feature = "its-skip-mapti"))]
        {
            let dev = self.device_ids[slot];
            // Config byte before MAPTI, then INV: the redistributor may cache the entry.
            let idx = (lpi_intid - gic::LPI_INTID_BASE) as usize;
            unsafe {
                let table = &mut *core::ptr::addr_of_mut!(PROP_TABLE);
                if let Some(b) = table.0.get_mut(idx) {
                    core::ptr::write_volatile(b, lpi_config_byte(LPI_DEFAULT_PRIORITY, true));
                }
                core::arch::asm!("dsb ishst", options(nostack, preserves_flags));
            }
            self.submit(cmd_mapti(dev, event_id, lpi_intid, 0));
            self.submit(cmd_inv(dev, event_id));
            self.drain()
        }
    }

    pub fn msi_target(&self, event_id: u32) -> (u64, u32) {
        msi_target(self.its_base, event_id)
    }

    fn submit(&mut self, cmd: ItsCommand) {
        let base = core::ptr::addr_of!(CMD_QUEUE) as usize;
        let ptr = (base + self.cmd_write_off) as *mut u64;
        unsafe {
            for (i, word) in cmd.iter().enumerate() {
                core::ptr::write_volatile(ptr.add(i), *word);
            }
            // Inner-Shareable tables: `dsb ishst` is the ordering, not a cache clean.
            core::arch::asm!("dsb ishst", options(nostack, preserves_flags));
        }
        self.cmd_write_off = (self.cmd_write_off + 32) % 4096;
        unsafe {
            mmio_write64(self.its_base + regs::GITS_CWRITER, self.cmd_write_off as u64);
        }
    }

    /// The canary (device unmapped, or `MAPTI` skipped) is a zero LPI count, not a timeout.
    fn drain(&mut self) -> Result<(), ItsError> {
        self.submit(cmd_sync(self.target));
        let mut spins = 0u32;
        unsafe {
            while mmio_read64(self.its_base + regs::GITS_CREADR) != self.cmd_write_off as u64
                && spins < ITS_MAX_SPINS
            {
                core::hint::spin_loop();
                spins += 1;
            }
        }
        if spins >= ITS_MAX_SPINS {
            Err(ItsError::CommandTimedOut)
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn direct_tables_have_one_owner() {
        let owner = DirectIts::take().unwrap();
        assert!(DirectIts::take().is_none());
        drop(owner);
        assert!(DirectIts::take().is_none());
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
