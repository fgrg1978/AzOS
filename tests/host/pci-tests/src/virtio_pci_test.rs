// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

#[path = "../../../../crates/drivers/virtio-pci/src/transport.rs"]
mod virtio_pci;

use azos_drvkit::Width;
use azos_pci::{Bdf, ConfigSpace, CAP_ID_VENDOR};
use std::cell::Cell;
use virtio_pci::*;

/// A plain 4 KiB config space; BAR sizing is not exercised here.
struct FakeCfg {
    bytes: [u8; 256],
}

impl FakeCfg {
    fn new() -> Self {
        FakeCfg { bytes: [0; 256] }
    }

    fn write_u8(&mut self, off: u16, val: u8) {
        self.bytes[off as usize] = val;
    }
    fn write_u16(&mut self, off: u16, val: u16) {
        self.bytes[off as usize..off as usize + 2].copy_from_slice(&val.to_le_bytes());
    }
    fn write_u32(&mut self, off: u16, val: u32) {
        self.bytes[off as usize..off as usize + 4].copy_from_slice(&val.to_le_bytes());
    }

    /// Write a chained virtio capability, optionally including the notify trailer.
    fn add_virtio_cap(&mut self, at: u16, next: u8, cfg_type: u8, bar: u8, offset: u32, length: u32, notify_mult: Option<u32>) {
        self.write_u8(at, CAP_ID_VENDOR);
        self.write_u8(at + 1, next);
        self.write_u8(at + 2, if notify_mult.is_some() { 20 } else { 16 }); // cap_len
        self.write_u8(at + 3, cfg_type);
        self.write_u8(at + 4, bar);
        self.write_u32(at + 8, offset);
        self.write_u32(at + 12, length);
        if let Some(mult) = notify_mult {
            self.write_u32(at + 16, mult);
        }
    }

    fn set_cap_list(&mut self, first: u8) {
        self.write_u16(0x06, 1 << 4); // status.CAP_LIST
        self.write_u8(0x34, first);
    }
}

impl ConfigSpace for FakeCfg {
    fn read32(&self, _bdf: Bdf, offset: u16) -> u32 {
        let o = offset as usize;
        u32::from_le_bytes(self.bytes[o..o + 4].try_into().unwrap())
    }
    fn write32(&mut self, _bdf: Bdf, offset: u16, val: u32) {
        let o = offset as usize;
        self.bytes[o..o + 4].copy_from_slice(&val.to_le_bytes());
    }
}

/// Must cover the highest fake region offset (`DEVICE_OFF + its length`).
const BAR_SIZE: usize = 0x4000;

/// Feature registers need windowed storage because their select registers change the addressed word.
struct FakeMmio {
    flat: azos_drvkit::fake::FakeMmio<BAR_SIZE>,
    device_feature: Cell<[u32; 2]>,
    driver_feature: Cell<[u32; 2]>,
    device_feature_select: Cell<usize>,
    driver_feature_select: Cell<usize>,
    /// Status reads that still show the old value after a reset; `u32::MAX`: the device never confirms one.
    reset_lag: Cell<u32>,
    pending_reset: Cell<bool>,
}

impl FakeMmio {
    fn new() -> Self {
        FakeMmio {
            flat: azos_drvkit::fake::FakeMmio::new(),
            device_feature: Cell::new([0, 0]),
            driver_feature: Cell::new([0, 0]),
            device_feature_select: Cell::new(0),
            driver_feature_select: Cell::new(0),
            reset_lag: Cell::new(0),
            pending_reset: Cell::new(false),
        }
    }
}

const OFF_DEVICE_FEATURE_SELECT: usize = 0x00;
const OFF_DEVICE_FEATURE: usize = 0x04;
const OFF_DRIVER_FEATURE_SELECT: usize = 0x08;
const OFF_DRIVER_FEATURE: usize = 0x0c;
const OFF_STATUS: usize = 0x14;

impl Mmio for FakeMmio {
    fn load(&self, off: usize, w: Width) -> u64 {
        if off == OFF_STATUS && w == Width::W8 && self.pending_reset.get() {
            match self.reset_lag.get() {
                0 => {
                    self.pending_reset.set(false);
                    self.flat.store(off, w, 0);
                }
                u32::MAX => {}
                n => self.reset_lag.set(n - 1),
            }
        }
        if w != Width::W32 {
            return self.flat.load(off, w);
        }
        (match off {
            OFF_DEVICE_FEATURE_SELECT => self.device_feature_select.get() as u32,
            OFF_DEVICE_FEATURE => self.device_feature.get()[self.device_feature_select.get()],
            OFF_DRIVER_FEATURE_SELECT => self.driver_feature_select.get() as u32,
            OFF_DRIVER_FEATURE => self.driver_feature.get()[self.driver_feature_select.get()],
            _ => return self.flat.load(off, w),
        }) as u64
    }

    fn store(&self, off: usize, w: Width, v: u64) {
        if off == OFF_STATUS && w == Width::W8 && v == 0 && self.reset_lag.get() != 0 {
            self.pending_reset.set(true);
            return;
        }
        if w != Width::W32 {
            return self.flat.store(off, w, v);
        }
        let set = |c: &Cell<[u32; 2]>, i: usize| {
            let mut a = c.get();
            a[i] = v as u32;
            c.set(a)
        };
        match off {
            OFF_DEVICE_FEATURE_SELECT => self.device_feature_select.set((v & 1) as usize),
            OFF_DEVICE_FEATURE => set(&self.device_feature, self.device_feature_select.get()),
            OFF_DRIVER_FEATURE_SELECT => self.driver_feature_select.set((v & 1) as usize),
            OFF_DRIVER_FEATURE => set(&self.driver_feature, self.driver_feature_select.get()),
            _ => self.flat.store(off, w, v),
        }
    }

    fn base(&self) -> usize {
        0
    }
}

const BAR: u8 = 4;
const COMMON_OFF: u32 = 0x0000;
const NOTIFY_OFF: u32 = 0x1000;
const ISR_OFF: u32 = 0x2000;
const DEVICE_OFF: u32 = 0x3000;
const NOTIFY_MULT: u32 = 4;

// Leave aligned space for the whole NOTIFY_CFG trailer (20 bytes) or it can overwrite the next capability header.
// Other capabilities here take 16 bytes.
const CAP_COMMON: u16 = 0x40;
const CAP_NOTIFY: u16 = 0x50;
const CAP_ISR: u16 = 0x64; // 0x50 + 20 bytes, not 0x60
const CAP_DEVICE: u16 = 0x74;

fn build_caps() -> FakeCfg {
    let mut cfg = FakeCfg::new();
    cfg.add_virtio_cap(CAP_COMMON, CAP_NOTIFY as u8, VIRTIO_PCI_CAP_COMMON_CFG, BAR, COMMON_OFF, 0x38, None);
    cfg.add_virtio_cap(CAP_NOTIFY, CAP_ISR as u8, VIRTIO_PCI_CAP_NOTIFY_CFG, BAR, NOTIFY_OFF, 0x1000, Some(NOTIFY_MULT));
    cfg.add_virtio_cap(CAP_ISR, CAP_DEVICE as u8, VIRTIO_PCI_CAP_ISR_CFG, BAR, ISR_OFF, 0x1, None);
    cfg.add_virtio_cap(CAP_DEVICE, 0x00, VIRTIO_PCI_CAP_DEVICE_CFG, BAR, DEVICE_OFF, 0x100, None);
    cfg.set_cap_list(CAP_COMMON as u8);
    cfg
}


#[test]
fn find_virtio_caps_locates_all_four_cfg_types() {
    let cfg = build_caps();
    let (caps, n) = find_virtio_caps(&cfg, Bdf::new(0, 0, 0));
    assert_eq!(n, 4);
    let common = caps[..n].iter().flatten().find(|c| c.cfg_type == VIRTIO_PCI_CAP_COMMON_CFG).unwrap();
    assert_eq!(common.bar, BAR);
    assert_eq!(common.offset, COMMON_OFF);

    let notify = caps[..n].iter().flatten().find(|c| c.cfg_type == VIRTIO_PCI_CAP_NOTIFY_CFG).unwrap();
    assert_eq!(notify.notify_off_multiplier, Some(NOTIFY_MULT));
}

// Virtio PCI negotiation requires VIRTIO_F_VERSION_1.

fn make_device() -> VirtioPciDevice<FakeMmio> {
    let cfg = build_caps();
    let (caps, n) = find_virtio_caps(&cfg, Bdf::new(0, 0, 0));
    VirtioPciDevice::new(FakeMmio::new(), &caps, n, BAR, BAR_SIZE as u64).expect("all required caps present")
}

#[test]
fn negotiate_fails_closed_when_device_does_not_offer_version_1() {
    let mut dev = make_device();
    // Device offers nothing in the high word -> VERSION_1 absent.
    let err = dev.negotiate_features(0, 0).unwrap_err();
    assert_eq!(err, NegotiateError::NotModern);
}

#[test]
fn negotiate_succeeds_and_always_requests_version_1() {
    let mut dev = make_device();
    // Seed the selected word as the device’s offered features.
    dev.mmio_poke_device_features(0, 0xffff_ffff);
    dev.mmio_poke_device_features(1, 0x1); // VERSION_1 offered

    dev.negotiate_features(0xffff_ffff, 0).expect("device offers VERSION_1, must succeed");
}

#[test]
fn negotiate_masks_driver_features_to_what_device_actually_offers() {
    let mut dev = make_device();
    dev.mmio_poke_device_features(0, 0x0000_00ff); // only low 8 bits offered
    dev.mmio_poke_device_features(1, 0x1);

    dev.negotiate_features(0xffff_ffff, 0).unwrap();
    let driver_low = dev.mmio_read_driver_features(0);
    assert_eq!(driver_low, 0xff, "driver must not claim bits the device never offered");
    // What virtio-net reads back to learn whether EVENT_IDX (bit 29) stuck.
    assert_eq!(dev.driver_features_low(), 0xff);
}

#[test]
fn access_platform_is_accepted_when_offered_and_left_out_when_not() {
    // On an IOMMU (QEMU `iommu_platform=on`) the device offers bit 33 and
    // refuses FEATURES_OK to a driver that does not take it.
    let mut dev = make_device();
    dev.mmio_poke_device_features(0, 0);
    dev.mmio_poke_device_features(1, 0x1 | 0x2);
    dev.negotiate_features(0, VIRTIO_F_ACCESS_PLATFORM_HI_BIT).unwrap();
    assert_eq!(dev.mmio_read_driver_features(1), 0x3, "VERSION_1 and ACCESS_PLATFORM");
    // Without an IOMMU it is not offered, so the driver does not claim it.
    let mut dev = make_device();
    dev.mmio_poke_device_features(0, 0);
    dev.mmio_poke_device_features(1, 0x1);
    dev.negotiate_features(0, VIRTIO_F_ACCESS_PLATFORM_HI_BIT).unwrap();
    assert_eq!(dev.mmio_read_driver_features(1), 0x1);
}


#[test]
fn setup_queue_programs_addresses_and_no_vector_by_default() {
    let mut dev = make_device();
    dev.mmio_poke_device_features(0, 0xffff_ffff);
    dev.mmio_poke_device_features(1, 0x1);
    dev.negotiate_features(0, 0).unwrap();
    // Write the agreed size back after reading the device's limit or the device can index beyond the 16-slot ring.
    dev.mmio_poke_queue_size(256);

    let agreed = dev.setup_queue(0, 16, 0x1000_0000, 0x1000_1000, 0x1000_2000, VIRTIO_PCI_NO_VECTOR);

    assert_eq!(agreed, 16, "must clamp to what the driver actually requested");
    assert_eq!(dev.mmio_read_queue_size(), 16, "QUEUE_SIZE register must be written back, not left at the device max");
    assert_eq!(dev.mmio_read_queue_desc(), 0x1000_0000);
    assert_eq!(dev.mmio_read_queue_driver(), 0x1000_1000);
    assert_eq!(dev.mmio_read_queue_device(), 0x1000_2000);
    assert_eq!(dev.mmio_read_queue_msix_vector(), VIRTIO_PCI_NO_VECTOR);
    assert_eq!(dev.mmio_read_queue_enable(), 1);
}

/// Queue addresses use two 32-bit accesses, low first (virtio 1.x 4.1.3.1).
/// **Canary:** `virtio-64-whole-canary` writes each as one access.
#[test]
fn queue_addresses_are_two_32_bit_writes_low_first() {
    use azos_drvkit::fake::Access;
    let mut dev = make_device();
    dev.mmio_window().flat.take_log();
    dev.setup_queue(0, 16, 0x0000_0001_1000_0000, 0x0000_0002_1000_1000, 0x0000_0003_1000_2000, VIRTIO_PCI_NO_VECTOR);
    let writes: Vec<_> = dev.mmio_window().flat.take_log().into_iter()
        .filter_map(|a| match a {
            Access::Write { off, width, val } if (0x20..0x38).contains(&off) => Some((off, width, val)),
            _ => None,
        })
        .collect();
    assert_eq!(writes, [
        (0x20, 4, 0x1000_0000), (0x24, 4, 1),
        (0x28, 4, 0x1000_1000), (0x2c, 4, 2),
        (0x30, 4, 0x1000_2000), (0x34, 4, 3),
    ]);
}

#[test]
fn setup_queue_clamps_to_device_max_when_requested_is_larger() {
    let mut dev = make_device();
    dev.mmio_poke_queue_size(8); // device only has 8 slots for this queue
    let agreed = dev.setup_queue(0, 16, 0, 0, 0, VIRTIO_PCI_NO_VECTOR);
    assert_eq!(agreed, 8, "must not ask for more than the device offers");
    assert_eq!(dev.mmio_read_queue_size(), 8);
}

#[test]
fn queue_notify_offset_applies_the_multiplier() {
    let dev = make_device();
    assert_eq!(dev.queue_notify_offset(3), Some(NOTIFY_OFF as usize + 3 * NOTIFY_MULT as usize));
}

#[test]
fn isr_read_reaches_the_isr_bar_offset() {
    let mut dev = make_device();
    dev.mmio_poke_isr(0x3); // queue + config-change bits both pending
    assert_eq!(dev.read_and_clear_isr(), 0x3);
}

#[test]
fn notify_queue_writes_the_queue_index_at_the_computed_offset() {
    let mut dev = make_device();
    dev.notify_queue(5, 2); // queue 5, its notify_off is 2
    assert_eq!(dev.mmio_read_at(dev.queue_notify_offset(2).unwrap()), 5);
}

#[test]
fn init_runs_the_full_handshake_and_ends_driver_ok() {
    let mut dev = make_device();
    dev.mmio_poke_device_features(0, 0xffff_ffff);
    dev.mmio_poke_device_features(1, 0x1);

    dev.init(&clock(), 0).expect("full handshake must succeed when VERSION_1 is offered");
    assert_eq!(dev.mmio_read_status(), STATUS_ACKNOWLEDGE | STATUS_DRIVER | STATUS_FEATURES_OK | STATUS_DRIVER_OK);
}

#[test]
fn queue_notify_off_of_selects_the_queue_before_reading() {
    let mut dev = make_device();
    dev.mmio_poke_queue_notify_off(2, 9); // queue 2's notify_off register value = 9
    assert_eq!(dev.queue_notify_off_of(2), 9);
}

#[test]
fn device_cfg_offset_is_captured_from_the_device_cfg_capability() {
    let dev = make_device();
    assert_eq!(dev.device_cfg, DEVICE_OFF as usize);
}

#[test]
fn num_queues_and_config_generation_and_msix_config_vector_roundtrip() {
    let mut dev = make_device();
    dev.mmio_poke_num_queues(3);
    dev.mmio_poke_config_generation(7);
    assert_eq!(dev.num_queues(), 3);
    assert_eq!(dev.config_generation(), 7);

    dev.set_msix_config_vector(42);
    assert_eq!(dev.mmio_read_msix_config_vector(), 42);
}

// Configure the queues before setting DRIVER_OK. This also exercises MSI-X vector readback.

#[test]
fn begin_stops_at_features_ok_and_set_driver_ok_finishes() {
    let mut dev = make_device();
    dev.mmio_poke_device_features(0, 0xffff_ffff);
    dev.mmio_poke_device_features(1, 0x1);

    dev.begin(&clock(), 0, false).expect("VERSION_1 offered");
    assert_eq!(dev.mmio_read_status() & STATUS_DRIVER_OK, 0,
        "queues are set up between FEATURES_OK and DRIVER_OK; begin must not set DRIVER_OK");
    assert_ne!(dev.mmio_read_status() & STATUS_FEATURES_OK, 0);
    dev.set_driver_ok();
    assert_ne!(dev.mmio_read_status() & STATUS_DRIVER_OK, 0);
    assert!(dev.reset(&clock()));
    assert_eq!(dev.mmio_read_status(), 0);
}

/// The common transport over PCI: a queue is taken with its vector, and a kept doorbell rings without selecting the queue again.
#[test]
fn transport_rings_kept_doorbells() {
    use azos_drvkit::fake::Access;
    let mut dev = make_device();
    dev.mmio_poke_num_queues(2);
    dev.mmio_poke_queue_size(64);
    dev.mmio_poke_queue_notify_off(0, 3);
    assert_eq!((dev.queue_max(1), dev.queue_max(2)), (64, 0));
    assert_eq!(dev.window(), 0, "the BAR's own address");
    assert!(dev.keep_doorbells(2));
    dev.queue_vector = 1;
    assert!(dev.start_queue(1, 16, [0x1000_0000, 0x1000_1000, 0x1000_2000]));
    assert_eq!((dev.mmio_read_queue_size(), dev.mmio_read_queue_msix_vector()), (16, 1));
    dev.mmio_window().flat.take_log();
    dev.notify(1);
    dev.notify(2);
    let log = dev.mmio_window().flat.take_log();
    let at = NOTIFY_OFF as usize + 3 * NOTIFY_MULT as usize;
    assert_eq!(log.len(), 1, "no doorbell was kept for queue 2");
    assert!(matches!(log[0], Access::Write { off, width: 2, val: 1 } if off == at));
    assert!(!dev.keep_doorbells(MAX_DOORBELLS as u16 + 1));
    dev.mmio_poke_queue_notify_off(0, 0x1000);
    assert!(!dev.keep_doorbells(1), "outside the notify window");
}

/// A device an IOMMU stands in front of must take the unit's addresses (virtio 1.2 section 6, bit 33).
#[test]
fn translated_device_needs_platform_access() {
    let mut dev = make_device();
    dev.mmio_poke_device_features(1, 0x1);
    assert_eq!(dev.begin(&clock(), 0, true), Err(NegotiateError::NoPlatformAccess));
    dev.mmio_poke_device_features(1, 0x3);
    assert_eq!(dev.begin(&clock(), 0, true).map(|f| f.accepted), Ok(0x3 << 32));
}

/// A 1 MHz clock that moves 1 us per read, so a wait for `RESET_WAIT_US` gives up after that many polls.
fn clock() -> azos_drvkit::fake::FakeTicks {
    azos_drvkit::fake::FakeTicks::new(1_000_000, 1)
}

/// The reset is over only when status reads back 0 (virtio 1.2 section 4.1.4.3.2): a slow device is waited for, one
/// that never confirms is reported, and `begin` refuses to set the device up again.
/// Canary: `virtio-reset-nowait-canary`.
#[test]
fn reset_reports_a_silent_device() {
    let mut dev = make_device();
    dev.mmio_poke_device_features(1, 0x1);
    dev.init(&clock(), 0).unwrap();
    dev.mmio_window().reset_lag.set(50);
    assert!(dev.reset(&clock()), "a device that takes 50 reads is waited for");
    assert_eq!(dev.status(), 0);

    dev.init(&clock(), 0).unwrap();
    dev.mmio_window().reset_lag.set(u32::MAX);
    assert!(!dev.reset(&clock()), "status never read 0");
    assert_ne!(dev.status(), 0);
    assert_eq!(dev.begin(&clock(), 0, false), Err(NegotiateError::ResetTimeout));
}

/// A driver that gives its device up leaves it unable to master the bus even when it never confirms the reset.
/// Canary: `master-left-on-canary`.
#[test]
fn give_up_turns_the_master_off_and_waits_for_the_reset() {
    let mut bus = crate::FakeBus::new();
    let mut f = crate::FakeFunction::new();
    f.set_header(0x1af4, 0x1041);
    f.write_u16(azos_pci::OFF_COMMAND, azos_pci::CMD_BUS_MASTER | azos_pci::CMD_MEM_SPACE);
    bus.put(3, f);
    let info = azos_pci::probe_function(&mut bus, Bdf::new(0, 3, 0)).unwrap();
    let mut dev = make_device();
    dev.mmio_poke_device_features(1, 0x1);
    dev.init(&clock(), 0).unwrap();
    assert!(dev.give_up(&mut bus, &info, &clock()));
    assert_eq!(bus.funcs[3].as_ref().unwrap().command(), azos_pci::CMD_MEM_SPACE);
    assert_eq!(dev.status(), 0);

    bus.funcs[3].as_mut().unwrap().write_u16(azos_pci::OFF_COMMAND, azos_pci::CMD_BUS_MASTER);
    dev.init(&clock(), 0).unwrap();
    dev.mmio_window().reset_lag.set(u32::MAX);
    assert!(!dev.give_up(&mut bus, &info, &clock()), "a silent device is reported");
    assert_eq!(bus.funcs[3].as_ref().unwrap().command() & azos_pci::CMD_BUS_MASTER, 0);
}

#[test]
fn queue_msix_vector_reads_back_the_selected_queue() {
    let mut dev = make_device();
    dev.setup_queue(1, 16, 0, 0, 0, 1);
    assert_eq!(dev.queue_msix_vector(1), 1);
}

#[test]
fn common_cfg_bar_names_the_bar_of_the_common_cap() {
    let cfg = build_caps();
    let (caps, n) = find_virtio_caps(&cfg, Bdf::new(0, 0, 0));
    assert_eq!(common_cfg_bar(&caps, n), Some(BAR));
    assert_eq!(common_cfg_bar(&caps, 0), None, "no caps -> no common BAR");
}

// A device-provided region offset must keep the entire region inside its BAR.


fn caps_with(common_off: u32, common_len: u32) -> FakeCfg {
    let mut cfg = FakeCfg::new();
    cfg.add_virtio_cap(CAP_COMMON, CAP_NOTIFY as u8, VIRTIO_PCI_CAP_COMMON_CFG, BAR, common_off, common_len, None);
    cfg.add_virtio_cap(CAP_NOTIFY, CAP_ISR as u8, VIRTIO_PCI_CAP_NOTIFY_CFG, BAR, NOTIFY_OFF, 0x10, Some(NOTIFY_MULT));
    cfg.add_virtio_cap(CAP_ISR, CAP_DEVICE as u8, VIRTIO_PCI_CAP_ISR_CFG, BAR, ISR_OFF, 0x1, None);
    cfg.add_virtio_cap(CAP_DEVICE, 0x00, VIRTIO_PCI_CAP_DEVICE_CFG, BAR, DEVICE_OFF, 0x100, None);
    cfg.set_cap_list(CAP_COMMON as u8);
    cfg
}

fn built(cfg: &FakeCfg) -> Option<VirtioPciDevice<FakeMmio>> {
    let (caps, n) = find_virtio_caps(cfg, Bdf::new(0, 0, 0));
    VirtioPciDevice::new(FakeMmio::new(), &caps, n, BAR, BAR_SIZE as u64)
}

#[test]
fn a_capability_outside_its_bar_refuses_the_device() {
    assert!(built(&caps_with(COMMON_OFF, 0x100)).is_some());
    assert!(built(&caps_with(0x8000_0000, 0x100)).is_none(), "common config far outside the BAR");
    assert!(built(&caps_with(BAR_SIZE as u32 - 0x10, 0x100)).is_none(), "common config across the end of the BAR");
    assert!(built(&caps_with(u32::MAX, u32::MAX)).is_none(), "a window that wraps");
    assert!(built(&caps_with(COMMON_OFF, 4)).is_none(), "a window that does not hold the registers");
}

#[test]
fn a_queue_notify_offset_outside_the_window_is_refused() {
    let mut dev = built(&caps_with(COMMON_OFF, 0x100)).unwrap();
    // The window is 0x10 bytes; a 16-bit write at the last whole multiple.
    let last = (0x10 - 2) / NOTIFY_MULT as u16;
    assert!(dev.queue_notify_offset(last).is_some());
    assert_eq!(dev.queue_notify_offset(u16::MAX), None);
    assert!(!dev.notify_queue(0, u16::MAX));
}

#[test]
fn config_window_size_is_exact() {
    let dev = built(&caps_with(COMMON_OFF, 0x100)).unwrap();
    assert!(dev.device_cfg_holds(0x100));
    assert!(!dev.device_cfg_holds(0x101));
    assert_eq!(dev.status_offset(), COMMON_OFF as usize + 0x14);
    let _: fn(&azos_pci::FunctionInfo, u8) -> u64 = bar_size;
}

/// The capabilities read through a mapped page are the function's; past the page there is nothing.
#[test]
fn config_page_names_the_bar() {
    let cfg = build_caps();
    let page = azos_drvkit::fake::FakeMmio::<256>::new();
    for (i, &b) in cfg.bytes.iter().enumerate() {
        page.poke8(i, b);
    }
    let page = ConfigPage::new(page, 256);
    let at = Bdf::new(0, 0, 0);
    assert_eq!(find_virtio_caps(&page, at), find_virtio_caps(&cfg, at));
    assert_eq!(page.read32(at, 256), u32::MAX);
}
