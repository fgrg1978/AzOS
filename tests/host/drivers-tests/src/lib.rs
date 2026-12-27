// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Driver sources included with `#[path]` resolve `crate::` here. Root modules and
//! crate aliases supply the same stand-ins for local and cross-crate driver references.


extern crate alloc;
extern crate self as azos_drv_base;
extern crate self as azos_drv_irqchip;
extern crate self as azos_records;
extern crate self as azos_console;
extern crate self as azos_time;
extern crate self as azos_drv_virtio;
extern crate self as azos_drv_input;
extern crate self as azos_drv_block;
extern crate self as azos_drv_net;

/// The test clock uses the QEMU RISC-V timebase.
pub mod clint {
    pub const TIMER_FREQ: u64 = 10_000_000;

    pub fn get_time() -> u64 {
        if let Some(t) = VIRTUAL.with(|v| v.get()) {
            // One tick per read, so a loop that waits on the clock alone still ends.
            VIRTUAL.with(|v| v.set(Some(t + 1)));
            return t;
        }
        use std::time::{SystemTime, UNIX_EPOCH};
        let d = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        d.as_nanos() as u64 / 100          // 10 MHz ticks
    }

    thread_local! {
        static VIRTUAL: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
    }

    /// While alive, this thread's clock moves only by [`advance_us`] (and a
    /// tick per read): a bound by time then holds however loaded the host is.
    #[cfg(test)]
    pub struct VirtualTime;

    #[cfg(test)]
    impl VirtualTime {
        pub fn start() -> Self {
            let wall = get_time();
            VIRTUAL.with(|v| v.set(Some(wall)));
            VirtualTime
        }
    }

    #[cfg(test)]
    impl Drop for VirtualTime {
        fn drop(&mut self) {
            VIRTUAL.with(|v| v.set(None));
        }
    }

    /// No effect unless a [`VirtualTime`] is alive on this thread.
    #[cfg(test)]
    pub fn advance_us(us: u64) {
        VIRTUAL.with(|v| v.set(v.get().map(|t| t + us * TIMER_FREQ / 1_000_000)));
    }
}

/// Drivers and tests must measure deadlines against the same clock.
pub mod timebase {
    pub use super::clint::TIMER_FREQ;

    #[inline(always)]
    pub fn now() -> u64 {
        super::clint::get_time()
    }

    pub fn freq() -> u64 {
        TIMER_FREQ
    }
}

pub use timebase::{freq, now, TIMER_FREQ};

#[derive(Clone, Copy)]
pub struct Timebase;

impl azos_drvkit::Ticks for Timebase {
    #[inline(always)]
    fn now(&self) -> u64 {
        now()
    }
    #[inline(always)]
    fn freq_hz(&self) -> u64 {
        TIMER_FREQ
    }
}

#[path = "../../../../crates/core/time/src/source.rs"]
pub mod time_source;

pub struct HostClock;

impl time_source::TimeSource for HostClock {
    fn hz(&self) -> u64 {
        TIMER_FREQ
    }
    fn now_ticks(&self) -> u64 {
        now()
    }
    fn arm(&self, _deadline_ticks: u64) {}
}

/// `azos_time::vdso_ns`.
pub const fn vdso_ns(ticks: u64) -> u64 {
    if ticks == 0 { 0 } else { azos_abi::time::ticks_to_ns(ticks, TIMER_FREQ) }
}

/// `azos_time::deadline_after_ns`: the instant `ns` from now, rounded up.
pub fn deadline_after_ns(ns: u64) -> u64 {
    time_source::deadline_after_ns(&HostClock, ns)
}

#[path = "../../../../crates/drivers/base/src/kit_irq.rs"]
pub mod kit_irq;

/// The host has no UART to receive input bytes.
pub mod uart {
    thread_local! {
        /// What the drivers of this thread gave the console. The ring itself takes nothing.
        pub static RX: std::cell::RefCell<Vec<u8>> = const { std::cell::RefCell::new(Vec::new()) };
    }
    pub fn rx_push(c: u8) -> bool {
        RX.with(|r| r.borrow_mut().push(c));
        false
    }
    pub fn rx_nudge() {}
}

#[macro_export]
macro_rules! kprintln {
    () => { println!() };
    ($($arg:tt)*) => { println!($($arg)*) };
}

/// All log levels print on the host.
#[macro_export]
macro_rules! kerr {
    () => { println!() };
    ($($arg:tt)*) => { println!($($arg)*) };
}
#[macro_export]
macro_rules! kwarn {
    ($($arg:tt)*) => { $crate::warned::say(format!($($arg)*)) };
}

/// The warnings the drivers of this thread printed.
pub mod warned {
    thread_local! {
        static LINES: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
    }
    pub fn say(line: String) {
        println!("{line}");
        // A thread that is ending has no list left and no test to read it.
        let _ = LINES.try_with(|l| l.borrow_mut().push(line));
    }
    /// How many held `text`.
    #[cfg(test)]
    pub fn count(text: &str) -> usize {
        LINES.with(|l| l.borrow().iter().filter(|l| l.contains(text)).count())
    }
}
#[macro_export]
macro_rules! kinfo {
    () => { println!() };
    ($($arg:tt)*) => { println!($($arg)*) };
}
#[macro_export]
macro_rules! kdebug {
    () => { println!() };
    ($($arg:tt)*) => { println!($($arg)*) };
}
#[macro_export]
macro_rules! kconsoleln {
    () => { println!() };
    ($($arg:tt)*) => { println!($($arg)*) };
}
#[macro_export]
macro_rules! kconsole {
    ($($arg:tt)*) => { print!($($arg)*) };
}

#[macro_export]
macro_rules! kprint {
    ($($arg:tt)*) => { print!($($arg)*) };
}

#[allow(dead_code, reason = "The host harness exercises a subset of the imported driver or platform module")]
#[path = "../../../../crates/drivers/actuator/src/motor_pid.rs"]
mod motor_pid;

#[cfg(test)]
mod discipline;

#[cfg(test)]
#[macro_use]
mod mmio32;

#[cfg(test)]
mod rtc;

#[cfg(test)]
mod drvkit_tests;

#[cfg(test)]
mod pcspk_tests;

#[allow(dead_code, reason = "The host harness exercises a subset of the imported driver or platform module")]
#[path = "../../../../crates/drivers/bus/src/smbus_i801.rs"]
mod smbus_i801;
#[cfg(test)]
mod smbus_i801_tests;

#[cfg(test)]
mod i2c_fake;
#[cfg(test)]
mod imu_tests;
#[cfg(test)]
mod baro_tests;

#[cfg(test)]
mod pid {
    use super::motor_pid::*;

    #[test]
    fn proportional_term_follows_the_error_sign() {
        let mut p = PidController::new(1, 0, 0);
        assert!(p.update(50, 0, 10) > 0, "under target must drive positive");
        let mut p = PidController::new(1, 0, 0);
        assert!(p.update(0, 50, 10) < 0, "over target must drive negative");
        let mut p = PidController::new(1, 0, 0);
        assert_eq!(p.update(0, 0, 10), 0, "no error, no output");
    }

    /// The PWM register silently truncates an out-of-range duty cycle.
    #[test]
    fn output_is_clamped_to_the_pwm_range() {
        let mut p = PidController::new(1000, 0, 0);
        let hi = p.update(30_000, 0, 10);
        assert!(hi <= PID_OUTPUT_MAX, "output {hi} exceeds {PID_OUTPUT_MAX}");
        let mut p = PidController::new(1000, 0, 0);
        let lo = p.update(-30_000, 0, 10);
        assert!(lo >= PID_OUTPUT_MIN, "output {lo} below {PID_OUTPUT_MIN}");
    }

    /// Two samples in the same millisecond can have a zero time delta.
    #[test]
    fn zero_dt_returns_zero_rather_than_dividing() {
        let mut p = PidController::new(10, 10, 10);
        assert_eq!(p.update(100, 0, 0), 0);
    }

    /// Ring-3 encoder inputs can span the full i32 range. Subtracting before widening can trap.
    #[test]
    fn extreme_operands_do_not_overflow() {
        for (sp, meas) in [(i32::MAX, i32::MIN), (i32::MIN, i32::MAX),
                           (i32::MAX, i32::MAX), (i32::MIN, i32::MIN)] {
            let mut p = PidController::new(1, 1, 1);
            let out = p.update(sp, meas, 10);
            assert!(out >= PID_OUTPUT_MIN && out <= PID_OUTPUT_MAX,
                    "sp={sp} meas={meas} gave {out}");
        }
    }

    #[test]
    fn integral_accumulates_over_repeated_error() {
        let mut p = PidController::new(0, 1, 0);
        let first = p.update(10, 0, 100);
        let mut total = first;
        for _ in 0..5 { total = p.update(10, 0, 100); }
        assert!(total.abs() >= first.abs(),
                "integral did not accumulate: {first} then {total}");
    }
}

#[allow(dead_code, reason = "The host harness exercises a subset of the imported driver or platform module")]
#[path = "../../../../crates/drivers/net/src/net_queue.rs"]
mod net_queue;

#[path = "../../../../crates/drivers/net/src/place.rs"]
mod place;

#[cfg(test)]
mod net_queue_tests;

// Only the wire format is exercised here, so device-only register constants can be unused.
#[allow(dead_code, reason = "The host harness exercises a subset of the imported driver or platform module")]
#[path = "../../../../crates/drivers/net/src/e1000e.rs"]
mod e1000e;

#[allow(dead_code, reason = "The host harness exercises a subset of the imported driver or platform module")]
#[path = "../../../../crates/drivers/net/src/igc.rs"]
mod igc;

#[allow(dead_code, reason = "The host harness exercises a subset of the imported driver or platform module")]
#[path = "../../../../crates/drivers/net/src/pci_nic.rs"]
mod pci_nic;

#[allow(dead_code, reason = "The host harness exercises a subset of the imported driver or platform module")]
#[path = "../../../../crates/drivers/net/src/stamp.rs"]
mod stamp;

#[path = "../../../../crates/drivers/net/src/per_cpu.rs"]
mod per_cpu;

#[cfg(test)]
mod pci_nic_tests;

#[cfg(test)]
mod kit_tests;

// Virtio input reaches these modules through the `azos_drv_input` alias.
#[allow(dead_code, reason = "The host harness exercises a subset of the imported driver or platform module")]
#[path = "../../../../crates/drivers/input/src/keymap.rs"]
pub mod keymap;
#[allow(dead_code, reason = "The host harness exercises a subset of the imported driver or platform module")]
#[path = "../../../../crates/drivers/input/src/events.rs"]
pub mod events;
#[allow(dead_code, reason = "The host harness exercises a subset of the imported driver or platform module")]
#[path = "../../../../crates/drivers/input/src/vouch.rs"]
pub mod vouch;
#[allow(dead_code, reason = "The host harness exercises a subset of the imported driver or platform module")]
#[path = "../../../../crates/drivers/input/src/scancode.rs"]
pub mod scancode;
#[allow(dead_code, reason = "The host harness exercises a subset of the imported driver or platform module")]
#[path = "../../../../crates/drivers/input/src/mouse.rs"]
pub mod mouse;
#[allow(dead_code, reason = "The host harness exercises a subset of the imported driver or platform module")]
#[path = "../../../../crates/drivers/input/src/stream.rs"]
pub mod stream;
#[allow(dead_code, reason = "The host harness exercises a subset of the imported driver or platform module")]
#[path = "../../../../crates/drivers/input/src/i8042.rs"]
pub mod i8042;
#[allow(dead_code, reason = "The host harness exercises a subset of the imported driver or platform module")]
#[path = "../../../../crates/drivers/input/src/ps2.rs"]
pub mod ps2;

// `unused_imports` too: `blk.rs` imports `kprintln` for paths this suite does
// not reach, which is the module's shape rather than a defect in it.
#[allow(dead_code, unused_imports, reason = "The host harness exercises a subset of the imported driver or platform module")]
#[path = "../../../../crates/drivers/virtio/src/virtio/mod.rs"]
mod virtio;

#[allow(dead_code, reason = "The host harness exercises a subset of the imported driver or platform module")]
#[path = "../../../../crates/drivers/block/src/blkdev.rs"]
mod blkdev;

#[allow(dead_code, reason = "The host harness exercises a subset of the imported driver or platform module")]
#[path = "../../../../crates/drivers/block/src/queue.rs"]
mod queue;

#[path = "../../../../crates/drivers/block/src/sub_block.rs"]
mod sub_block;

#[allow(dead_code, reason = "The host harness exercises a subset of the imported driver or platform module")]
#[path = "../../../../crates/drivers/block/src/boot_part.rs"]
mod boot_part;

#[allow(dead_code, reason = "The host harness exercises a subset of the imported driver or platform module")]
#[path = "../../../../crates/drivers/block/src/partition.rs"]
mod partition;

#[allow(dead_code, reason = "The host harness exercises a subset of the imported driver or platform module")]
#[path = "../../../../crates/drivers/block/src/registry.rs"]
mod registry;

#[allow(dead_code, reason = "The host harness exercises a subset of the imported driver or platform module")]
#[path = "../../../../crates/drivers/block/src/data_disks.rs"]
mod data_disks;

#[allow(dead_code, reason = "The host harness exercises a subset of the imported driver or platform module")]
#[path = "../../../../crates/drivers/block/src/own_erase.rs"]
mod own_erase;

#[allow(dead_code, reason = "The host harness exercises a subset of the imported driver or platform module")]
#[path = "../../../../crates/drivers/block/src/install.rs"]
mod install;

#[allow(dead_code, reason = "The host harness exercises a subset of the imported driver or platform module")]
#[path = "../../../../crates/drivers/usb-msc/src/usb_msc.rs"]
mod usb_msc;

#[cfg(test)]
mod usb_msc_tests;

#[cfg(test)]
mod block_queue_tests;

#[cfg(test)]
mod block_req_tests;

#[cfg(test)]
mod blk_proto_tests;

#[cfg(test)]
mod virtio_proto_tests;
#[cfg(test)]
mod virtio_rng_tests;
#[cfg(test)]
mod virtio_slots;
#[cfg(test)]
mod virtio_transport_tests;

#[allow(dead_code, reason = "The host harness exercises a subset of the imported driver or platform module")]
#[path = "../../../../userspace/services/toolbox/src/beep.rs"]
mod beep;

#[cfg(test)]
mod beep_tests;

#[allow(dead_code, reason = "The host harness exercises a subset of the imported driver or platform module")]
#[path = "../../../../crates/drivers/block/src/nvme_route.rs"]
mod nvme_route;

#[cfg(test)]
mod nvme_route_tests;

#[allow(dead_code, reason = "The host harness exercises a subset of the imported driver or platform module")]
#[path = "../../../../crates/drivers/wdt/src/wdt_sbsa.rs"]
mod wdt_sbsa;
#[allow(dead_code, reason = "The host harness exercises a subset of the imported driver or platform module")]
#[path = "../../../../crates/drivers/wdt/src/wdt_sp5100.rs"]
mod wdt_sp5100;
#[allow(dead_code, reason = "The host harness exercises a subset of the imported driver or platform module")]
#[path = "../../../../crates/drivers/wdt/src/wdt_i6300esb.rs"]
mod wdt_i6300esb;
#[cfg(test)]
mod wdt_esb_tests;
#[allow(dead_code, reason = "The host harness exercises a subset of the imported driver or platform module")]
#[path = "../../../../crates/drivers/wdt/src/wdt_itco.rs"]
mod wdt_itco;
#[cfg(test)]
mod wdt_itco_tests;
#[cfg(test)]
mod wdt_tests;

#[allow(dead_code, reason = "The host harness exercises a subset of the imported driver or platform module")]
#[path = "../../../../crates/drivers/block/src/ahci.rs"]
mod ahci;

// The page runs `ahci.rs` maps and its DMA confinement line.
#[path = "../../../../crates/drivers/block/src/dma_pages.rs"]
mod dma_pages;

#[cfg(test)]
mod ahci_tests;

#[cfg(test)]
mod ahci_slot_tests;

#[cfg(test)]
mod dma_free_tests;
#[cfg(test)]
mod wait_fake;

/// The recovery hook is process-wide. Each test collects only its thread's records.
#[cfg(test)]
mod recovery_records {
    use azos_drv_api::recovery::{Action, Class};
    use std::cell::RefCell;

    thread_local! {
        static RECORDS: RefCell<Vec<(Class, &'static str, Action, u64)>> = const { RefCell::new(Vec::new()) };
    }

    fn sink(class: Class, device: &'static str, action: Action, detail: u64, _waited_ms: u64) {
        RECORDS.with(|r| r.borrow_mut().push((class, device, action, detail)));
    }

    /// Route the policy's records here, and forget this thread's earlier ones.
    pub fn listen() {
        azos_drv_api::recovery::set_sink(sink);
        RECORDS.with(|r| r.borrow_mut().clear());
    }

    /// This thread's records, oldest first.
    pub fn taken() -> Vec<(Class, &'static str, Action, u64)> {
        RECORDS.with(|r| r.borrow().clone())
    }
}

#[allow(dead_code, reason = "The host harness exercises a subset of the imported driver or platform module")]
#[path = "../../../../crates/drivers/block/src/write_observer.rs"]
mod write_observer;

/// Unbind must try every mapping even after a refusal because the next probe remaps them all.
/// device over bus addresses some of which are gone. **Canary**: stop at the
#[cfg(test)]
mod unbind_release {
    use super::virtio::{unmap_all, Release};

    #[test]
    fn a_refused_unmap_is_reported_and_the_ones_after_it_are_still_undone() {
        let spans = [(0x1000u64, 64usize), (0x2000, 64), (0x3000, 4096), (0x4000, 0), (0x5000, 4096)];
        let mut asked = Vec::new();
        let r = unmap_all(spans, |bus, _| {
            asked.push(bus);
            if bus == 0x2000 { Err(()) } else { Ok(()) }
        });
        assert_eq!(r, Release::Partial);
        assert_eq!(asked, [0x1000, 0x2000, 0x3000, 0x5000], "an empty span is not unmapped, none after a refusal is skipped");
        assert_eq!(unmap_all(spans, |_, _| Ok(())), Release::Clean);
        assert_eq!(Release::Clean.and(Release::Partial), Release::Partial);
        assert_eq!(Release::Partial.and(Release::Clean), Release::Partial);
    }
}

#[cfg(test)]
mod virtq_tests;

/// The acknowledge is ordered before the ring is looked at again. **Canary**: `ack_mb` dropped from `mmio_ack_irq`.
#[cfg(test)]
mod virtio_ack {
    use super::virtio::mmio_ack_irq;
    use azos_dma::order::trace::{count, Barrier};
    use azos_virtio_proto::{VIRTIO_MMIO_INTERRUPT_ACK, VIRTIO_MMIO_INTERRUPT_STATUS};

    #[test]
    fn interrupt_ack_ordered_after_read() {
        let mut regs = [0u32; 64];
        let (status, ack) = (VIRTIO_MMIO_INTERRUPT_STATUS as usize / 4, VIRTIO_MMIO_INTERRUPT_ACK as usize / 4);
        let base = regs.as_mut_ptr();
        let before = count(Barrier::AckMb);
        // SAFETY: `regs` stands in for the window; both offsets are inside it.
        assert_eq!(unsafe { mmio_ack_irq(base) }, 0);
        assert_eq!(count(Barrier::AckMb), before, "no cause, nothing written");
        // SAFETY: as above.
        unsafe { base.add(status).write_volatile(3) };
        // SAFETY: as above.
        assert_eq!(unsafe { mmio_ack_irq(base) }, 3);
        // SAFETY: as above.
        assert_eq!(unsafe { base.add(ack).read_volatile() }, 3);
        assert_eq!(count(Barrier::AckMb), before + 1);
    }
}

#[cfg(test)]
mod virtio_net_queue {
    use azos_drv_api::net::{NetError, NetQueue};
    use super::virtio::net::VirtioNetQueue;

    #[test]
    fn uninitialised_device_is_not_ready() {
        assert!(!VirtioNetQueue.is_ready());
    }

    #[test]
    fn an_empty_frame_is_a_bad_length_not_not_ready() {
        assert_eq!(VirtioNetQueue.post(&[]), Err(NetError::BadLength));
    }

    #[test]
    fn an_oversized_frame_is_a_bad_length() {
        let huge = [0u8; azos_drv_api::net::ETH_FRAME_MAX + 1];
        assert_eq!(VirtioNetQueue.post(&huge), Err(NetError::BadLength));
    }

    #[test]
    fn a_well_sized_frame_against_an_unready_device_is_not_ready() {
        assert_eq!(VirtioNetQueue.post(&[0xAA; 64]), Err(NetError::NotReady));
    }

    #[test]
    fn mac_is_zero_before_init() {
        assert_eq!(VirtioNetQueue.mac(), [0u8; 6]);
    }

    #[test]
    fn reap_rx_on_an_unready_device_is_empty() {
        let mut calls = 0;
        assert_eq!(VirtioNetQueue.reap_rx(16, &mut |_| calls += 1), 0);
        assert_eq!(calls, 0);
        VirtioNetQueue.ring();
    }

    /// Buffers in a batch stay off the ring while the stack handles them.
    #[test]
    fn the_rx_batch_leaves_half_the_ring_posted() {
        assert!(azos_limits::NET_RX_BATCH_MAX >= 1);
        assert!(azos_limits::NET_RX_BATCH_MAX <= azos_limits::NET_VIRTIO_RXQ_SIZE / 2);
    }
}

// Host tests supply the register window and DMA domain. Board setup requires `starfive`.
#[allow(dead_code, reason = "The host harness exercises a subset of the imported driver or platform module")]
#[path = "../../../../crates/drivers/net/src/dwmac.rs"]
mod dwmac;

#[cfg(test)]
mod dwmac_tests;

#[allow(dead_code, reason = "The host harness exercises a subset of the imported driver or platform module")]
#[path = "../../../../crates/drivers/bus/src/can.rs"]
mod can;

#[allow(dead_code, reason = "The host harness exercises a subset of the imported driver or platform module")]
#[path = "../../../../crates/drivers/bus/src/mcp2515.rs"]
mod mcp2515;

#[cfg(test)]
mod mcp2515_tests;

#[cfg(feature = "spi-masters")]
#[allow(dead_code, reason = "The host harness exercises a subset of the imported driver or platform module")]
#[path = "../../../../crates/drivers/bus/src/spi_ctl.rs"]
mod spi_ctl;
#[cfg(feature = "spi-masters")]
#[allow(dead_code, reason = "The host harness exercises a subset of the imported driver or platform module")]
#[path = "../../../../crates/drivers/bus/src/spi_pl022.rs"]
mod spi_pl022;
#[cfg(feature = "spi-masters")]
#[allow(dead_code, reason = "The host harness exercises a subset of the imported driver or platform module")]
#[path = "../../../../crates/drivers/bus/src/spi_dw.rs"]
mod spi_dw;
#[cfg(all(test, feature = "spi-masters"))]
mod spi_ctl_tests;
#[cfg(all(test, feature = "spi-masters"))]
mod spi_pl022_tests;
#[cfg(all(test, feature = "spi-masters"))]
mod spi_dw_tests;

#[cfg(test)]
mod can_frames {
    use super::can::CanFrame;

    // The driver's masks are private.
    const STD_MASK: u32 = 0x7FF;
    const EXT_MASK: u32 = 0x1FFF_FFFF;

    #[test]
    fn a_standard_id_is_masked_to_eleven_bits() {
        let f = CanFrame::standard(0x1ABC_DEF, &[]);
        assert_eq!(f.id, 0x1ABC_DEF & STD_MASK);
        assert!(!f.extended);
    }

    #[test]
    fn an_extended_id_keeps_bits_above_the_standard_range() {
        let id = 0x1AB_CDEF; // 25 significant bits, well past the 11-bit std range
        let f = CanFrame::extended_frame(id, &[]);
        assert_eq!(f.id, id & EXT_MASK);
        assert_ne!(
            f.id,
            id & STD_MASK,
            "would coincide with the bug's output for this id"
        );
        assert!(f.extended);
    }

    #[test]
    fn an_extended_id_beyond_29_bits_is_masked() {
        let f = CanFrame::extended_frame(0xFFFF_FFFF, &[]);
        assert_eq!(f.id, EXT_MASK);
        assert!(f.extended);
    }

    #[test]
    fn payload_longer_than_the_max_len_is_clamped_not_overrun() {
        let data = [1u8, 2, 3, 4, 5, 6, 7, 8, 9, 10];
        let f = CanFrame::standard(0x10, &data);
        assert_eq!(f.len, 8);
        assert_eq!(&f.data[..], &data[..8]);
    }

    #[test]
    fn an_empty_payload_is_legal() {
        let f = CanFrame::standard(0x10, &[]);
        assert_eq!(f.len, 0);
    }
}

#[allow(dead_code, reason = "The host harness exercises a subset of the imported driver or platform module")]
#[path = "../../../../crates/drivers/rc-esc/src/rc.rs"]
mod rc;

#[cfg(test)]
mod rc_failsafe {
    use super::rc::{self, RcMode};

    /// Tests that initialize or modify the process-wide RC state must hold this lock.
    pub(super) static RC_SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

    pub(super) fn serial() -> std::sync::MutexGuard<'static, ()> {
        RC_SERIAL.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Hardware modes must withhold channel data until a receiver supplies a frame.
    #[test]
    fn sbus_and_ppm_modes_fail_closed_with_no_decoder() {
        let _g = serial();
        for mode in [RcMode::Sbus, RcMode::Ppm] {
            rc::rc_init(mode);
            assert!(!rc::rc_is_ready(),
                "no decoder exists yet — the driver must not claim readiness");
            assert_eq!(rc::rc_read(), None,
                "a mode with no decoder must not hand out synthetic 'live' channel data");
        }
    }

    #[test]
    fn the_sbus_byte_source_makes_the_driver_ready() {
        use rc::{rc_feed_byte, sbus_encode, sbus_us_to_raw, SbusFrame};
        let _g = serial();
        rc::rc_init(RcMode::Sbus);
        assert!(!rc::rc_frames_seen() && rc::rc_read().is_none());
        let mut channels = [sbus_us_to_raw(1500); 16];
        channels[1] = sbus_us_to_raw(2000);
        let good = sbus_encode(&SbusFrame { channels, failsafe: false, frame_lost: false,
                                            ch17: false, ch18: false });
        for b in [0x00u8, 0x55, 0xAA] { assert!(!rc_feed_byte(b)); }
        let applied: Vec<bool> = good.iter().map(|&b| rc_feed_byte(b)).collect();
        assert_eq!(applied.iter().filter(|&&a| a).count(), 1);
        assert!(applied[24], "the 25th byte completes the frame");
        assert!(rc::rc_frames_seen() && rc::rc_frame_count() == 1);
        let (ch, fs) = rc::rc_read().expect("a decoded frame makes the driver ready");
        assert_eq!((ch[0], ch[1], fs), (1500, 2000, false));
        let lost = sbus_encode(&SbusFrame { channels, failsafe: true, frame_lost: false,
                                            ch17: false, ch18: false });
        assert!(lost.iter().map(|&b| rc_feed_byte(b)).any(|a| a));
        assert_eq!(rc::rc_read().map(|r| r.1), Some(true), "the receiver's failsafe bit");
        rc::rc_init(RcMode::Sbus);
    }

    #[test]
    fn a_misframed_run_is_dropped() {
        use rc::{rc_feed_byte, sbus_encode, SbusFrame};
        let _g = serial();
        rc::rc_init(RcMode::Sbus);
        let mut bad = sbus_encode(&SbusFrame { channels: [992; 16], failsafe: false,
                                               frame_lost: false, ch17: false, ch18: false });
        bad[24] = 0x77;
        assert!(!bad.iter().map(|&b| rc_feed_byte(b)).any(|a| a));
        assert!(!rc::rc_frames_seen() && rc::rc_read().is_none());
    }

    #[test]
    fn simulated_mode_counts_no_frames() {
        let _g = serial();
        rc::rc_init(RcMode::Simulated);
        assert!(rc::rc_is_ready() && !rc::rc_frames_seen());
    }

    #[test]
    fn simulated_mode_still_reports_ready_with_failsafe_cleared() {
        let _g = serial();
        rc::rc_init(RcMode::Simulated);
        assert!(rc::rc_is_ready(), "Simulated mode is the documented QEMU/host test path");
        let (_channels, failsafe) = rc::rc_read().expect("Simulated mode must be live");
        assert!(!failsafe, "Simulated mode's synthetic data is not a failsafe condition");
    }
}

#[cfg(test)]
mod sbus_encode_roundtrip {
    use super::rc::*;

    #[test]
    fn encode_then_decode_is_the_identity() {
        let mut channels = [0u16; 16];
        for (i, c) in channels.iter_mut().enumerate() { *c = (i as u16 * 131 + 7) & 0x07FF; }
        for (fs, lost, a, b) in [(false, false, false, false), (true, true, true, true),
                                 (true, false, false, true)] {
            let f = SbusFrame { channels, failsafe: fs, frame_lost: lost, ch17: a, ch18: b };
            assert_eq!(sbus_decode(&sbus_encode(&f)), Some(f));
        }
        let all = SbusFrame { channels: [0x07FF; 16], failsafe: false, frame_lost: false,
                              ch17: false, ch18: false };
        assert_eq!(sbus_decode(&sbus_encode(&all)), Some(all));
    }

    #[test]
    fn us_to_raw_inverts_the_pulse_mapping() {
        for us in (1000..=2000).step_by(5) {
            assert_eq!(sbus_channel_to_us(sbus_us_to_raw(us)), us, "{} us", us);
        }
    }
}

/// Pure decoder tests can run concurrently. Tests that apply decoded frames must share rc_failsafe's RC_SERIAL lock.
#[cfg(test)]
mod sbus_decoder {
    use super::rc::{
        sbus_channel_to_us, sbus_decode, sbus_frame_to_pulses, RC_PULSE_MAX_US, RC_PULSE_MIN_US,
        SBUS_END_BYTE, SBUS_FLAG_CH17, SBUS_FLAG_CH18, SBUS_FLAG_FAILSAFE, SBUS_FLAG_FRAME_LOST,
        SBUS_FRAME_LEN, SBUS_RAW_CENTER, SBUS_RAW_MAX, SBUS_RAW_MIN, SBUS_START_BYTE,
    };

    // ---------------------------------------------------------------------
    // The anchor frame, computed by hand — NOT by the code under test.
    //
    // Channels chosen so that the three boundary cases the packing can get
    // wrong all carry a value that is not zero and not symmetric:
    //
    //   ch0  = 172  = 0b000_1010_1100   (stream bits   0..10)
    //   ch1  = 992  = 0b011_1110_0000   (stream bits  11..21, crosses a byte)
    //   ch2  = 1811 = 0b111_0001_0011   (stream bits  22..32, spans 3 bytes)
    //   ch3..ch14 = 0                   (stream bits  33..164)
    //   ch15 = 1811 = 0b111_0001_0011   (stream bits 165..175, ends at byte 22)
    //
    // Bits are packed LSB-first starting at bit 0 of frame[1], so frame byte
    // `1+j` holds stream bits `8j..8j+7`:
    //
    //   frame[1]  bits  0..7  = ch0[0..7]              = 172 & 0xFF     = 0xAC
    //   frame[2]  bits  8..10 = ch0[8..10]  = 172>>8   = 0
    //             bits 11..15 = ch1[0..4]   = 992 & 0x1F = 0            = 0x00
    //   frame[3]  bits 16..21 = ch1[5..10]  = (992>>5) & 0x3F  = 31
    //             bits 22..23 = ch2[0..1]   = 1811 & 0x3 = 3, at bit 6
    //                                          31 | (3<<6) = 31+192    = 0xDF
    //   frame[4]  bits 24..31 = ch2[2..9]   = (1811>>2) & 0xFF = 452 & 0xFF
    //                                          = 196                   = 0xC4
    //   frame[5]  bit  32     = ch2[10]     = 1811>>10 = 1
    //             bits 33..39 = ch3[0..6]   = 0                         = 0x01
    //   frame[6..=20]                        = ch3..ch14 = 0            = 0x00
    //   frame[21] bits 160..164 = ch14[6..10] = 0
    //             bits 165..167 = ch15[0..2] = 1811 & 0x7 = 3, at bit 5
    //                                          3<<5 = 96               = 0x60
    //   frame[22] bits 168..175 = ch15[3..10] = (1811>>3) & 0xFF = 226  = 0xE2
    //
    // frame[23] is the flags byte, frame[24] the 0x00 footer.
    // ---------------------------------------------------------------------

    /// Build the anchor frame with a chosen flags byte. Only `frame[23]`
    /// varies; every channel byte is a literal from the arithmetic above.
    fn anchor_frame(flags: u8) -> [u8; SBUS_FRAME_LEN] {
        let mut f = [0u8; SBUS_FRAME_LEN];
        f[0] = SBUS_START_BYTE; // 0x0F
        f[1] = 0xAC;
        f[2] = 0x00;
        f[3] = 0xDF;
        f[4] = 0xC4;
        f[5] = 0x01;
        // f[6..=20] stay 0x00
        f[21] = 0x60;
        f[22] = 0xE2;
        f[23] = flags;
        f[24] = SBUS_END_BYTE; // 0x00
        f
    }

    /// The channel values `anchor_frame` encodes.
    const ANCHOR_CHANNELS: [u16; 16] = [
        172, 992, 1811, 0, 0, 0, 0, 0, //
        0, 0, 0, 0, 0, 0, 0, 1811,
    ];

    /// A hand-built frame must decode to the hand-computed channel values.
    ///
    /// This is the anchor for everything below: the bytes come from the
    /// arithmetic in the comment above, not from an encoder, so a decoder
    /// that is self-consistently wrong still fails here.
    #[test]
    fn the_hand_built_frame_decodes_to_the_hand_computed_channels() {
        let d = sbus_decode(&anchor_frame(0x00)).expect("a well-formed frame must decode");
        assert_eq!(d.channels, ANCHOR_CHANNELS, "channel unpacking disagrees with the hand arithmetic");
    }

    /// The three bit-packing boundary cases, each named.
    ///
    /// - **ch0** starts at stream bit 0 and is the only channel whose low
    ///   byte is byte-aligned. A decoder that got only this one right would
    ///   pass a single-channel test and be wrong about the other fifteen.
    /// - **ch1** starts at bit 11: its low 5 bits are the *high* 5 bits of
    ///   frame[2] and its top 6 bits are the low 6 of frame[3]. This is the
    ///   first channel a byte-aligned reader gets wrong.
    /// - **ch15** ends at bit 175, the last bit of frame[22]. It must not
    ///   reach into frame[23] — see `flag_bits_do_not_leak_into_channel_15`.
    #[test]
    fn the_bit_packing_boundary_channels_are_each_correct() {
        let d = sbus_decode(&anchor_frame(0x00)).unwrap();
        assert_eq!(d.channels[0], 172, "ch0 occupies stream bits 0..10");
        assert_eq!(d.channels[1], 992, "ch1 crosses the frame[2]/frame[3] boundary");
        assert_eq!(d.channels[2], 1811, "ch2 spans three bytes: frame[3], frame[4], frame[5]");
        assert_eq!(d.channels[15], 1811, "ch15 is the last channel, ending at frame[22]");
    }

    /// A wrong start byte and a wrong end byte each give `None`.
    ///
    /// Framing failure means the channel bits are at unknown offsets. There
    /// is no partial result worth returning: a decoder that returned the
    /// channels anyway would hand the flight code stick positions read from
    /// the middle of some other frame.
    #[test]
    fn a_bad_start_or_end_byte_rejects_the_frame() {
        let mut bad_start = anchor_frame(0x00);
        bad_start[0] = 0x0E;
        assert_eq!(sbus_decode(&bad_start), None, "start byte must be 0x0F");

        let mut bad_end = anchor_frame(0x00);
        bad_end[24] = 0x04; // an SBUS2 telemetry footer, deliberately rejected
        assert_eq!(sbus_decode(&bad_end), None, "end byte must be 0x00");

        // And the same bytes with both framing bytes correct still decode,
        // so the two assertions above are not passing for some other reason.
        assert!(sbus_decode(&anchor_frame(0x00)).is_some());
    }

    /// **The failsafe bit, both ways.** This is the bit the whole RC-link-loss
    /// chain turns on: `crates/domains/robot/safety-core/src/flight_ctrl.rs`'s flight loop passes the failsafe
    /// bool to `rc_frame_is_fresh_input`, which decides whether the frame
    /// refreshes `CH_RC_INPUT` and therefore whether `rc_age` ever grows.
    /// A decoder that reads bit 3 as always-clear makes the link look healthy
    /// forever; always-set makes it look dead forever.
    ///
    /// The two frames differ in exactly one byte, and the channels are
    /// asserted equal, so this also pins that the flags byte does not perturb
    /// the channel unpacking.
    #[test]
    fn the_failsafe_flag_is_read_both_ways() {
        let without = sbus_decode(&anchor_frame(0x00)).unwrap();
        let with = sbus_decode(&anchor_frame(SBUS_FLAG_FAILSAFE)).unwrap();

        assert!(!without.failsafe, "flags 0x00 is not a failsafe condition");
        assert!(with.failsafe, "flags bit 3 is the receiver reporting failsafe");
        assert_eq!(with.channels, without.channels,
            "the flags byte must not change any channel value");
    }

    /// Frame-lost is bit 2 and is a different fact from failsafe: one dropped
    /// frame, not loss of the transmitter. Reading bit 2 where bit 3 is meant
    /// would turn a normal transient into apparent link loss.
    #[test]
    fn frame_lost_and_failsafe_are_separate_bits() {
        let lost = sbus_decode(&anchor_frame(SBUS_FLAG_FRAME_LOST)).unwrap();
        assert!(lost.frame_lost, "flags bit 2 is frame-lost");
        assert!(!lost.failsafe, "frame-lost alone is not failsafe");

        let fs = sbus_decode(&anchor_frame(SBUS_FLAG_FAILSAFE)).unwrap();
        assert!(fs.failsafe);
        assert!(!fs.frame_lost, "failsafe alone is not frame-lost");

        let both = sbus_decode(&anchor_frame(SBUS_FLAG_FAILSAFE | SBUS_FLAG_FRAME_LOST)).unwrap();
        assert!(both.failsafe && both.frame_lost);
    }

    /// Bits 0 and 1 are digital channels 17 and 18, and must not be mistaken
    /// for the two status bits. An off-by-one in the flag masks shows up here
    /// as a frame that claims failsafe because a digital switch is on.
    #[test]
    fn the_digital_channel_bits_are_not_status_bits() {
        let d = sbus_decode(&anchor_frame(SBUS_FLAG_CH17 | SBUS_FLAG_CH18)).unwrap();
        assert!(d.ch17 && d.ch18, "flags bits 0 and 1 are digital channels 17 and 18");
        assert!(!d.failsafe, "a digital channel must never read as failsafe");
        assert!(!d.frame_lost, "a digital channel must never read as frame-lost");
    }

    /// ch15 ends at the last bit of frame[22]; the next byte is the flags.
    /// Setting every flag bit must leave every channel unchanged.
    ///
    /// **What actually keeps them apart is the `& 0x07FF` mask, not the
    /// decoder's read window** — established by mutation, not by reading the
    /// code: relaxing the window guard so ch15 *does* read frame[23] leaves
    /// this test green, because those bits land above bit 10 and the mask
    /// discards them. What does turn this red is a wrong shift for the third
    /// byte (`hi << 16` -> `hi << 13`), which walks the flags down into
    /// ch15's high bits. That is the bug class this pins.
    #[test]
    fn flag_bits_do_not_leak_into_channel_15() {
        let clean = sbus_decode(&anchor_frame(0x00)).unwrap();
        let noisy = sbus_decode(&anchor_frame(0xFF)).unwrap();
        assert_eq!(noisy.channels[15], clean.channels[15],
            "ch15 must not read any bit of the flags byte");
        assert_eq!(noisy.channels, clean.channels);
        assert!(noisy.failsafe && noisy.frame_lost && noisy.ch17 && noisy.ch18);
    }

    /// An independent check of the packing over all sixteen channels at once.
    ///
    /// The encoder here sets one bit at a time — a different algorithm from
    /// the decoder's three-byte shift window, so agreeing is evidence rather
    /// than tautology. It is a *supplement* to the hand-built anchor, not a
    /// replacement: a mismatch here cannot say which side is wrong, which is
    /// exactly why the literal frame above exists.
    #[test]
    fn every_channel_round_trips_through_a_bit_at_a_time_encoder() {
        // Distinct values, each < 2048, spread so no two channels share one.
        let mut want = [0u16; 16];
        for (i, w) in want.iter_mut().enumerate() {
            *w = (i as u16) * 127 + 91;
        }

        let mut f = [0u8; SBUS_FRAME_LEN];
        f[0] = SBUS_START_BYTE;
        f[24] = SBUS_END_BYTE;
        for (i, w) in want.iter().enumerate() {
            for b in 0..11 {
                if (w >> b) & 1 == 1 {
                    let stream_bit = i * 11 + b;
                    f[1 + stream_bit / 8] |= 1 << (stream_bit % 8);
                }
            }
        }

        let d = sbus_decode(&f).expect("a well-formed frame must decode");
        assert_eq!(d.channels, want);
        // Nothing was written to frame[23], so no flag may be set.
        assert!(!d.failsafe && !d.frame_lost && !d.ch17 && !d.ch18);
    }

    /// The raw-count to microsecond mapping, `us = raw * 5 / 8 + 880`.
    ///
    /// The two mid-range points are the ones that test the *formula*: the
    /// canonical stops 172 and 1811 land outside 1000..2000 and are produced
    /// by the clamp, so an offset error of a few tens of microseconds is
    /// invisible at those points and visible here.
    #[test]
    fn the_raw_to_microsecond_mapping_is_the_standard_affine_one() {
        // 500 * 5 = 2500; 2500 / 8 = 312 (truncated); 312 + 880 = 1192.
        assert_eq!(sbus_channel_to_us(500), 1192);
        // 1500 * 5 = 7500; 7500 / 8 = 937 (truncated); 937 + 880 = 1817.
        assert_eq!(sbus_channel_to_us(1500), 1817);
        // The three exact points of the affine map, all inside the clamp:
        // 192 -> 1000, 992 -> 1500, 1792 -> 2000.
        assert_eq!(sbus_channel_to_us(192), 1000);
        assert_eq!(sbus_channel_to_us(SBUS_RAW_CENTER), 1500, "centre must be mid-throw");
        assert_eq!(sbus_channel_to_us(1792), 2000);
    }

    /// The clamp, pinned separately from the slope.
    ///
    /// `rc_read` documents a 1000..2000 µs range and its callers scale
    /// against it. A transmitter set for extended travel must not turn into
    /// an out-of-range command; the unclamped count stays in
    /// `SbusFrame::channels` for anything that needs it.
    #[test]
    fn out_of_range_counts_are_clamped_to_the_documented_pulse_range() {
        assert_eq!(sbus_channel_to_us(0), RC_PULSE_MIN_US, "880 us raw, clamped");
        assert_eq!(sbus_channel_to_us(2047), RC_PULSE_MAX_US, "2159 us raw, clamped");
        // The canonical mechanical stops sit just outside, so they clamp too.
        assert_eq!(sbus_channel_to_us(SBUS_RAW_MIN), RC_PULSE_MIN_US, "172 -> 987, clamped");
        assert_eq!(sbus_channel_to_us(SBUS_RAW_MAX), RC_PULSE_MAX_US, "1811 -> 2011, clamped");
        for raw in [0u16, 172, 500, 992, 1500, 1811, 2047] {
            let us = sbus_channel_to_us(raw);
            assert!((RC_PULSE_MIN_US..=RC_PULSE_MAX_US).contains(&us),
                "raw {raw} produced {us} us, outside the documented range");
        }
    }

    /// The adaptation to the shape `rc_read` already returns: a `[u16; 16]`
    /// of microseconds. This is the only glue a future byte source needs
    /// between `sbus_decode` and `rc_set_channels`.
    #[test]
    fn a_decoded_frame_maps_onto_the_drivers_pulse_width_array() {
        let d = sbus_decode(&anchor_frame(0x00)).unwrap();
        let us = sbus_frame_to_pulses(&d);
        assert_eq!(us[0], 1000, "ch0 at the low stop");
        assert_eq!(us[1], 1500, "ch1 at centre");
        assert_eq!(us[2], 2000, "ch2 at the high stop");
        assert_eq!(us[3], 1000, "an unused channel reads 0 raw, clamped to the floor");
        assert_eq!(us[15], 2000);
        // Same length and element type as `rc_set_channels` takes.
        let _: &[u16; 16] = &us;
    }
}

/// Everything below shares one process-global static (`can.rs`'s `CAN`
/// driver), so it lives in a single `#[test]` function rather than several —
/// `cargo test` runs tests concurrently by default, and splitting a shared
/// mutable global across independently-scheduled tests would make the
/// outcome depend on run order and thread interleaving instead of the code.
/// `can_frames` above is safe to split because those tests never touch the
/// static; this one owns the whole driver lifecycle sequentially and tracks
/// running totals rather than assuming a clean slate at any point, because
/// nothing in `can_init`/`can_init_with_bitrate` resets buffers, filters or
/// counters (only `state` and `bitrate`).
#[cfg(test)]
mod can_driver_lifecycle {
    use super::can;
    use super::can::CanFrame;

    // Mirrors can.rs's private `CAN_RX_CAP` (16 slots, one always left empty
    // to disambiguate a full ring from an empty one).
    #[cfg(feature = "can-loopback")]
    const RX_USABLE: usize = 15;

    #[test]
    #[cfg(feature = "can-loopback")]
    fn lifecycle_send_filter_and_overflow_are_consistent() {
        assert!(matches!(can::can_get_state(), can::CanState::Uninit));

        assert_eq!(can::can_init(), can::CanBackend::Loopback);
        assert!(matches!(can::can_get_state(), can::CanState::Active));
        assert_eq!(can::can_stats(), (0, 0, 0));

        // No filters yet: accept-all, loopback delivers what was sent.
        assert_eq!(can::can_send(&CanFrame::standard(0x123, &[1, 2, 3])), Ok(()));
        assert_eq!(can::can_stats(), (1, 1, 0));
        let got = can::can_recv().expect("frame should have looped back");
        assert_eq!(got.id, 0x123);
        assert_eq!(&got.data[..got.len as usize], &[1, 2, 3]);
        assert!(can::can_recv().is_none());

        // A filter that only accepts 0x456 rejects 0x123. TX still counts
        // (the node did transmit); RX does not (it never crossed the
        // filter) — and this is filtering working as designed, not an
        // error, so `err_count` must not move either.
        assert_eq!(can::can_add_filter(0x456, 0x7FF), Ok(()));
        let (rx0, tx0, err0) = can::can_stats();
        assert_eq!(can::can_send(&CanFrame::standard(0x123, &[])), Ok(()));
        assert_eq!(can::can_stats(), (rx0, tx0 + 1, err0));
        assert!(can::can_recv().is_none());

        // A frame that matches the filter is still delivered.
        assert_eq!(can::can_send(&CanFrame::standard(0x456, &[9])), Ok(()));
        assert_eq!(can::can_stats(), (rx0 + 1, tx0 + 2, err0));
        assert_eq!(can::can_recv().unwrap().id, 0x456);

        can::can_clear_filters().unwrap();

        // **Overflow via `can_send`'s own loopback branch.** This pins the
        // discard-and-count fix directly: the old code called `rx_push` and
        // then unconditionally counted the frame as received, so a frame
        // dropped because the ring was full was still added to `rx_count` —
        // the same discipline the UDP receive path enforces, and the same
        // class of bug (a marker/counter that outlives what actually
        // survived).
        let (rx0, tx0, err0) = can::can_stats();
        for i in 0..RX_USABLE {
            assert_eq!(can::can_send(&CanFrame::standard(0x700 + i as u32, &[])), Ok(()));
        }
        assert_eq!(can::can_available(), RX_USABLE);
        assert_eq!(can::can_stats(), (rx0 + RX_USABLE as u32, tx0 + RX_USABLE as u32, err0));

        // One more: the node still "transmits" (return value 0 — the bus
        // send itself did not fail) but the ring is full.
        assert_eq!(can::can_send(&CanFrame::standard(0x7AA, &[])), Ok(()));
        let (rx1, tx1, err1) = can::can_stats();
        assert_eq!(rx1, rx0 + RX_USABLE as u32, "a full ring must not bump rx_count");
        assert_eq!(tx1, tx0 + RX_USABLE as u32 + 1);
        assert_eq!(err1, err0 + 1, "the drop must be discarded AND counted");
        assert_eq!(can::can_available(), RX_USABLE, "the dropped frame must not appear in the ring");

        for i in 0..RX_USABLE {
            let got = can::can_recv().expect("ring should still hold what fit, in order");
            assert_eq!(got.id, 0x700 + i as u32);
        }
        assert!(can::can_recv().is_none());

        // **Overflow via `can_inject`** — a separate call site into the same
        // ring, used by the shell/test-injection path rather than the
        // loopback TX path. Confirms the discard-and-count discipline holds
        // there too.
        let (rx0, tx0, err0) = can::can_stats();
        for i in 0..RX_USABLE {
            can::can_inject(&CanFrame::standard(0x500 + i as u32, &[]));
        }
        assert_eq!(can::can_available(), RX_USABLE);
        assert_eq!(can::can_stats(), (rx0 + RX_USABLE as u32, tx0, err0));

        can::can_inject(&CanFrame::standard(0x5AA, &[]));
        let (rx1, tx1, err1) = can::can_stats();
        assert_eq!(rx1, rx0 + RX_USABLE as u32, "a full ring must not bump rx_count");
        assert_eq!(tx1, tx0, "can_inject never touches tx_count");
        assert_eq!(err1, err0 + 1, "the drop must be discarded AND counted");
        assert_eq!(can::can_available(), RX_USABLE);

        for i in 0..RX_USABLE {
            let got = can::can_recv().expect("ring should still hold what fit, in order");
            assert_eq!(got.id, 0x500 + i as u32);
        }
        assert!(can::can_recv().is_none());

        // **The `Can` interface over the same driver** (S4 HAL H3): frames
        // cross the conversion both ways, an invalid one is refused before
        // the controller, filters and the bus-off cycle map to the driver's.
        // Here, not a test of its own: the driver is one static and this test
        // owns its lifecycle.
        use azos_devif::can as iface;
        use azos_devif::{outcome, Can};
        let mut port = can::CanPort;
        assert_eq!(port.state().value, iface::STATE_ACTIVE);
        let tx0 = can::can_stats().1;
        assert_eq!(port.send(iface::Frame { id: 0x900, flags: 0, len: 0, data: 0, ts_ns: 0 }).code, outcome::BAD_ARGUMENT);
        assert_eq!(can::can_stats().1, tx0, "an invalid frame never reached the controller");
        for f in [
            iface::Frame::new(0x123, 0, &[1, 2, 3]),
            iface::Frame::new(0x1ABC_DEF0, iface::FLAG_EXTENDED, &[0xFF; 8]),
            iface::Frame { id: 0x5, flags: iface::FLAG_RTR, len: 4, data: 0, ts_ns: 0 },
        ] {
            assert!(port.send(f).is_ok());
            let got = port.recv().value;
            assert_ne!(got.ts_ns, 0, "a received frame carries its receive time");
            assert_eq!(iface::Frame { ts_ns: 0, ..got }, f, "the frame comes back as it went");
        }
        let fd = iface::Frame { flags: iface::KIND_FD << iface::KIND_SHIFT, ..iface::Frame::new(0x7, 0, &[1]) };
        assert_eq!(port.send(fd).code, outcome::UNSUPPORTED, "an FD kind has no driver yet");
        let long = iface::Frame { len: 9, ..iface::Frame::new(0x7, 0, &[1]) };
        assert_eq!(port.send(long).code, outcome::BAD_ARGUMENT, "a classic frame carries at most eight bytes");
        assert_eq!(can::can_stats().1, tx0 + 3, "refused frames never reached the controller");
        assert_eq!(port.recv().code, outcome::NOT_READY);
        assert!(port.add_filter(0x10, 0x7FF).is_ok());
        assert!(port.send(iface::Frame::new(0x11, 0, &[])).is_ok());
        assert_eq!(port.recv().code, outcome::NOT_READY, "0x11 does not pass the 0x10 filter");
        assert!(port.send(iface::Frame::new(0x10, 0, &[])).is_ok());
        assert_eq!(port.recv().value.id, 0x10);
        assert!(port.clear_filters().is_ok());
        for _ in 0..8 {
            assert!(port.add_filter(0, 0).is_ok());
        }
        assert_eq!(port.add_filter(0, 0).code, outcome::BUSY, "the driver has eight filters");
        assert!(port.clear_filters().is_ok());
        assert_eq!(port.set_bitrate(9_999).code, outcome::BAD_ARGUMENT);
        assert!(port.set_bitrate(250_000).is_ok());
        assert!(port.recover().is_ok(), "recovering on the bus is served");
    }

    /// Without the loopback (Kconfig CAN_LOOPBACK off) and no MCP2515
    /// attached, the controller is never started: the interface answers
    /// NOT_READY to a frame and reports `STATE_UNINIT`.
    #[test]
    #[cfg(not(feature = "can-loopback"))]
    fn without_a_controller_the_interface_is_not_ready() {
        use azos_devif::can as iface;
        use azos_devif::{outcome, Can};
        assert_eq!(can::can_init(), can::CanBackend::None);
        assert_eq!(can::can_backend(), can::CanBackend::None);
        assert_eq!(can::can_send(&CanFrame::standard(0x123, &[1])), Err(outcome::NOT_READY));
        let mut port = can::CanPort;
        assert_eq!(port.send(iface::Frame::new(0x123, 0, &[1])).code, outcome::NOT_READY);
        assert_eq!(port.state().value, iface::STATE_UNINIT);
        assert_eq!(port.recover().code, outcome::NOT_READY);
        assert!(!can::can_service(), "no chip to service");
    }
}

// ── PWM control-register ownership domain ────────────────────────────────────
//
// **What this suite is for.** `HandleKind::Pwm(ch)` names a channel, and
// `pwm_control_allowed`/`pwm_control_reach` decide which channels a
// CONTROL-register write (enable/disable/set-period) actually lands on for a
// given `PwmDomain`. On the JH7110 (`vf2` — the real hardware target) that
// domain is `(8, shared_control = false)`: the OpenCores PTC core gives each
// channel its own `CNTR`/`HRC`/`LRC`/`CTRL` block, so a write named for
// channel N reaches only channel N. The `shared_control = true` branch of
// the same functions is still real code — some future board's control
// register may genuinely be shared — so it is exercised below against a
// synthetic domain rather than any current constant.
//
// **Why it is here and not in a QEMU scenario.** The `vf2` branch of `pwm.rs`
// is compiled out under QEMU — the sim path runs there instead — so no
// scenario in the gate can observe either domain's behaviour at all. The
// decision was extracted into `pwm_domain.rs` as a pure function precisely
// so the hardware shape could be tested on the host as a plain value, the
// same habit as `rc_frame_is_fresh_input` / `fd_access_allowed` /
// `irq_wait_ret`.
//
// `pwm_domain.rs` is pulled on its own rather than via `pwm.rs`: `pwm.rs`
// calls `SpinLock::get_mut_unchecked` on its panic path and the host sync
// shim deliberately does not provide it.
#[allow(dead_code, reason = "The host harness exercises a subset of the imported driver or platform module")]
#[path = "../../../../crates/drivers/actuator/src/pwm_domain.rs"]
mod pwm_domain;

#[cfg(test)]
mod pwm_ownership_domain {
    use super::pwm_domain::*;

    /// Helper: a caller holding exactly the listed channels.
    fn holder(held: &[u32]) -> impl Fn(u32) -> bool + '_ {
        move |c| held.contains(&c)
    }

    /// The shared-control shape, taken from the LIVE constant a `vf2` build
    /// gates on: `PWM_DOMAIN_VF2_DRIVER`, the SiFive layout `pwm.rs` still
    /// programs (the real part, `PWM_DOMAIN_INDEPENDENT_8`, is 8 independent
    /// channels). Using the real constant, not a synthetic one, means these
    /// tests fail if that constant ever drifts from `(4, true)` while the
    /// driver still shares `PWMCFG`.
    const SHARED_TEST_DOMAIN: PwmDomain = PWM_DOMAIN_VF2_DRIVER;

    /// **The mechanism a shared control register requires.** A task holding
    /// only channel 2 of a *shared* instance must not be able to reach
    /// channels 0, 1 and 3 through it.
    #[test]
    fn holding_one_channel_does_not_authorise_a_shared_control_write() {
        let only_two = holder(&[2]);
        assert!(!pwm_control_allowed(SHARED_TEST_DOMAIN, 2, &only_two),
            "Pwm(2) alone must not authorise a write that reaches 0, 1 and 3");
        // The reach is the evidence, not just the verdict: assert the mask so
        // a future change that makes the predicate refuse for some unrelated
        // reason cannot pass this test.
        assert_eq!(pwm_control_reach(SHARED_TEST_DOMAIN, 2), 0b1111,
            "a control write on a shared instance reaches every channel of it");
    }

    /// **The negative half.** Without this, the suite passes against a
    /// predicate that refuses everything — which would be a denial-of-service
    /// on the drivetrain dressed up as a security fix. A caller that holds
    /// every channel the write reaches must still be allowed through.
    #[test]
    fn holding_every_reached_channel_is_still_allowed() {
        let all_four = holder(&[0, 1, 2, 3]);
        for ch in 0..4 {
            assert!(pwm_control_allowed(SHARED_TEST_DOMAIN, ch, &all_four),
                "a caller holding the whole instance must be allowed on ch{ch}");
        }
    }

    /// Partial ownership is not ownership. `Pwm(0)` + `Pwm(1)` is the
    /// drivetrain's own pair, and it still must not be able to flip the
    /// shared enable line on behalf of channel 2 — because doing so also
    /// changes channel 3, which it does not hold. It must also be refused on
    /// its OWN channel 0: holding 0+1 does not cover the whole shared
    /// instance (0..3), so even a write named for a channel it holds reaches
    /// channel 3, which it does not.
    #[test]
    fn holding_some_of_the_reached_channels_is_refused() {
        let drivetrain = holder(&[0, 1]);
        assert!(!pwm_control_allowed(SHARED_TEST_DOMAIN, 0, &drivetrain),
            "0+1 does not cover the instance, so even ch0 is refused");
        assert!(!pwm_control_allowed(SHARED_TEST_DOMAIN, 2, &drivetrain),
            "0+1 certainly does not authorise a write named for ch2");
    }

    /// **Proves the split is modelled, not that everything is refused.** On
    /// an independent-channel instance (the simulation, and the real JH7110
    /// OpenCores PTC part) each channel has its own register block, so a
    /// write named for channel 2 reaches only channel 2 and `Pwm(2)` alone is
    /// sufficient. If this ever goes red alongside the shared-domain test
    /// passing, the predicate has stopped distinguishing the two shapes and
    /// has become a blanket deny.
    #[test]
    fn independent_channels_need_only_the_channel_named() {
        let only_two = holder(&[2]);
        assert!(pwm_control_allowed(PWM_DOMAIN_INDEPENDENT_8, 2, &only_two),
            "sim channels are independent; Pwm(2) is enough for ch2");
        assert_eq!(pwm_control_reach(PWM_DOMAIN_INDEPENDENT_8, 2), 1 << 2,
            "an independent instance reaches only the channel named");
        assert!(!pwm_control_allowed(PWM_DOMAIN_INDEPENDENT_8, 3, &only_two),
            "but it is still not authority over a channel it does not hold");
    }

    /// Out-of-range `ch` (at or past `channels`) must reach nothing and fall
    /// through to the driver's own bound check, which returns -1 — rather
    /// than being turned into an `E_PERM` that would let a caller map which
    /// channels exist by the difference between the two return codes. Uses
    /// channel 8, the first index past `PWM_DOMAIN_INDEPENDENT_8.channels` (8) and
    /// also past `PWM_MAX_CHANNELS` (8) — the capability space and the real
    /// hardware now agree on size, so there is no in-capability-space,
    /// off-hardware channel left to name; this only exercises the genuinely
    /// out-of-range case.
    #[test]
    fn a_channel_the_instance_does_not_have_reaches_nothing() {
        let nobody = holder(&[]);
        assert_eq!(pwm_control_reach(PWM_DOMAIN_INDEPENDENT_8, 8), 0);
        assert!(pwm_control_allowed(PWM_DOMAIN_INDEPENDENT_8, 8, &nobody),
            "out of range reaches no channel, so it needs no authority");
    }

    /// The build this suite runs on is a host build, so `PWM_DOMAIN` must
    /// resolve to the simulated shape. Pins the `cfg` selection itself: a
    /// mistake there would silently apply the wrong hardware model. Also
    /// pins both live constants' shapes directly.
    #[test]
    fn the_selected_domain_matches_the_compiled_target() {
        assert_eq!(PWM_DOMAIN, PWM_DOMAIN_INDEPENDENT_8,
            "a non-vf2 build drives the simulation, so that is its domain");
        assert!(!PWM_DOMAIN_INDEPENDENT_8.shared_control,
            "the OpenCores PTC core and the simulation have no shared control register");
        assert_eq!(PWM_DOMAIN_INDEPENDENT_8.channels, 8,
            "the OpenCores core has 8 independent channels, not 4");
        let drv = PWM_DOMAIN_VF2_DRIVER;
        assert!(drv.shared_control && drv.channels == 4,
            "the vf2 gate must describe the SiFive-layout driver pwm.rs compiles (4, shared PWMCFG)");
    }
}

// ── I2C bus serialisation ─────────────────────────────────────────────────
//
// `IC_TAR` (DesignWare offset 0x04) selects which slave the controller talks
// to. It is bus state, so {write IC_TAR, transfer} from two tasks on one bus
// can interleave and hand one caller the other's device — a wrong-sensor read
// that raises no error anywhere. The fix is a per-bus lock, and
// `i2c_bus_lock_slot` is the mapping that makes it per-bus.
//
// The whole module is pulled rather than a bare predicate file, because the
// constraint on this change was that no second file could be added to
// the driver crates (`crates/drivers/*`) (a new module needs a `mod` line in `lib.rs`). Pulling
// `i2c.rs` works here only because the DesignWare half is `#[cfg(feature =
// "vf2")]` and therefore absent on the host; what compiles below is the top
// level plus the simulation.
// `unused_imports` for the same reason as `virtio` above: `i2c.rs` ends with
// `pub use sim::*`, which re-exports the simulated entry points for the kernel.
// Nothing in this suite calls them, so the re-export is unused *here* — the
// module's shape, not a defect in it.
#[allow(dead_code, unused_imports, reason = "The host harness exercises a subset of the imported driver or platform module")]
#[path = "../../../../crates/drivers/bus/src/i2c.rs"]
mod i2c;

// The INA219 chip logic, from the ring-3 driver: no kernel crate
// names it any more. Pure (a `Bus` trait, no syscalls), so it goes in
// unmodified.
//
// Declared AFTER `i2c`, not before: the `#[allow(dead_code, unused_imports)]`
// above belongs to `i2c`, and inserting between an attribute and its item
// silently reattaches it — which is how a first attempt at this turned five
// of `i2c`'s items into warnings, and warnings fail this gate.
// The INA219 chip logic is a crate of its own (crates/drivers/ina219), the
// one source both placements compile; a dependency, not a `#[path]` module.
#[cfg(test)]
use azos_ina219 as ina219;

#[cfg(test)]
mod i2c_bus_locks {
    use super::i2c::{i2c_bus_lock_slot, I2C_BUS_COUNT, I2C_BUS_LOCKS};

    /// Serialises the tests in this module that take a lock in
    /// `I2C_BUS_LOCKS`.
    ///
    /// The array is one static shared by every test thread, and all three
    /// lock bus 0. Run in parallel, one test holding bus 0 makes another's
    /// "the bus was not released" check fail although the lock is correct:
    /// measured as 21 failures in 300 runs of the whole binary,
    /// every one in `two_callers_on_one_bus_cannot_hold_it_at_once`, and none
    /// when that test ran alone.
    static BUS_LOCK_SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn serial() -> std::sync::MutexGuard<'static, ()> {
        BUS_LOCK_SERIAL.lock().unwrap_or_else(|e| e.into_inner())
    }

    // ── The exclusion itself ───────
    //
    // Everything below this block checks the ARITHMETIC that picks a lock
    // slot. That is worth checking and it is not the property the locks exist
    // for: a mapping test passes just as happily on an array of one lock
    // aliased across every bus, or on a lock that does not exclude at all.
    //
    // The array used to live inside `mod dw_i2c`, which is
    // `#[cfg(feature = "starfive")]` and names MMIO, so no host test could reach
    // it. It was moved out — same reasoning already written for
    // `i2c_bus_lock_slot` — precisely so these three can exist.
    //
    // WHAT THESE DO NOT PROVE. On the host `SpinLock` is a `std::sync::Mutex`
    // (`tests/host/cap-tests/shims/sync`), so this is the DISCIPLINE — one holder
    // per bus, buses independent — and not the RISC-V spin, the preemption
    // guard, or the deadlock argument in `i2c.rs`'s doc comment. It is also
    // not a test that `i2c_read` takes the lock: that code is behind the same
    // `starfive` feature and stays out of reach here.

    /// Two callers on the SAME bus cannot both be inside a transfer.
    ///
    /// This is what `IC_TAR` needs: the slave address is bus state, not
    /// transaction state, so an interleaving reads the wrong device.
    #[test]
    fn two_callers_on_one_bus_cannot_hold_it_at_once() {
        let _serial = serial();
        let slot = i2c_bus_lock_slot(0).expect("bus 0 has a slot");
        let held = I2C_BUS_LOCKS[slot].lock();
        assert!(
            I2C_BUS_LOCKS[slot].try_lock().is_none(),
            "a second caller acquired bus 0 while a transfer was in progress",
        );
        drop(held);
        assert!(
            I2C_BUS_LOCKS[slot].try_lock().is_some(),
            "the bus was not released",
        );
    }

    /// And two callers on DIFFERENT buses do not wait for each other.
    ///
    /// The negative half, and the one that justifies per-bus granularity
    /// instead of one lock for the controller. `i2c.rs` argues it in prose —
    /// "two controllers share no `IC_TAR` and serialising them would cost
    /// throughput for nothing". Without this, collapsing the array to a
    /// single lock would keep every other test in this file green.
    #[test]
    fn two_buses_are_independent_locks() {
        let _serial = serial();
        assert!(I2C_BUS_COUNT >= 2, "otherwise this proves nothing");
        let a = i2c_bus_lock_slot(0).expect("bus 0");
        let b = i2c_bus_lock_slot(1).expect("bus 1");
        let _held_a = I2C_BUS_LOCKS[a].lock();
        assert!(
            I2C_BUS_LOCKS[b].try_lock().is_some(),
            "holding bus 0 blocked bus 1 — the buses share a lock",
        );
    }

    /// Under real contention, no two holders overlap.
    ///
    /// `try_lock` proves exclusion against a lock held on the SAME thread,
    /// which a lock that simply always succeeds would also pass. This drives
    /// it from several threads and keeps a flag that is only ever set inside
    /// the critical section: two overlapping holders see it already set.
    #[test]
    fn concurrent_callers_never_overlap_on_one_bus() {
        let _serial = serial();
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        static INSIDE: AtomicBool = AtomicBool::new(false);
        static OVERLAPS: AtomicUsize = AtomicUsize::new(0);
        static ENTERED: AtomicUsize = AtomicUsize::new(0);
        INSIDE.store(false, Ordering::SeqCst);
        OVERLAPS.store(0, Ordering::SeqCst);
        ENTERED.store(0, Ordering::SeqCst);

        let slot = i2c_bus_lock_slot(0).expect("bus 0");
        std::thread::scope(|sc| {
            for _ in 0..4 {
                sc.spawn(move || {
                    for _ in 0..500 {
                        let _g = I2C_BUS_LOCKS[slot].lock();
                        if INSIDE.swap(true, Ordering::SeqCst) {
                            OVERLAPS.fetch_add(1, Ordering::SeqCst);
                        }
                        ENTERED.fetch_add(1, Ordering::SeqCst);
                        std::hint::spin_loop();
                        INSIDE.store(false, Ordering::SeqCst);
                    }
                });
            }
        });
        assert_eq!(ENTERED.load(Ordering::SeqCst), 2000, "not every pass ran");
        assert_eq!(
            OVERLAPS.load(Ordering::SeqCst), 0,
            "two callers were inside a bus-0 transfer at the same time",
        );
    }


    /// The property the per-bus scoping rests on. If two buses shared a slot
    /// they would share a lock, and two independent controllers would
    /// serialise against each other — the "one global lock" shape this change
    /// exists to avoid. Worse in the other direction: a mapping that collided
    /// only for *some* pair would look correct in a smoke test and quietly
    /// halve throughput on the pair that collides.
    #[test]
    fn distinct_buses_never_share_a_lock_slot() {
        let mut seen: Vec<usize> = Vec::new();
        for bus in 0..=u8::MAX {
            let Some(slot) = i2c_bus_lock_slot(bus) else { continue };
            assert!(
                !seen.contains(&slot),
                "bus {bus} maps to slot {slot}, already claimed by another bus — \
                 two controllers would share one lock"
            );
            seen.push(slot);
        }
        assert!(!seen.is_empty(), "no bus maps to a slot: nothing would be locked at all");
    }

    /// The bound that keeps the lock array indexable. The call sites use
    /// `.get()`, so violating this degrades to "the transfer is refused"
    /// rather than a panic — but a refused sensor read on a flying robot is
    /// not a good failure either, and this is the check that keeps it
    /// unreachable.
    #[test]
    fn every_slot_indexes_the_lock_array_in_bounds() {
        for bus in 0..=u8::MAX {
            if let Some(slot) = i2c_bus_lock_slot(bus) {
                assert!(
                    slot < I2C_BUS_COUNT,
                    "bus {bus} maps to slot {slot}, outside the {I2C_BUS_COUNT}-entry \
                     lock array"
                );
            }
        }
    }

    /// A bus with no slot must be refused, not silently run unlocked.
    ///
    /// This is the direction that fails dangerously: if `i2c_bus_lock_slot`
    /// returned `Some` for a bus outside the array, `.get()` would return
    /// `None` and the entry point would bail — but if it returned `None` for a
    /// bus that *does* have hardware, that bus would be refused entirely.
    /// Both are caught by pairing this with the test above.
    #[test]
    fn a_bus_past_the_array_has_no_slot() {
        for bus in I2C_BUS_COUNT..=u8::MAX as usize {
            assert_eq!(
                i2c_bus_lock_slot(bus as u8),
                None,
                "bus {bus} is past the {I2C_BUS_COUNT}-entry lock array and must have no slot"
            );
        }
    }

    /// The two buses the bring-up plan actually populates — an MPU-6050 at
    /// 0x68 and a BMP280 at 0x76 both sit on bus 0, and `bus_base` maps buses
    /// 0 and 1 — must both be lockable. A mapping that returned `None` for
    /// either would leave the real hardware unserialised while the two tests
    /// above still passed.
    #[test]
    fn the_buses_the_hardware_uses_are_lockable() {
        assert!(i2c_bus_lock_slot(0).is_some(), "bus 0 carries the IMU and the barometer");
        assert!(i2c_bus_lock_slot(1).is_some(), "bus 1 is mapped by bus_base");
    }
}

// ── Which SBUS bit becomes RC_FAILSAFE ────────────────────────────────────

/// `rc_apply_sbus_frame` is the one place the failsafe decision is made, and
/// this is where it is pinned.
///
/// **Takes `rc_failsafe`'s `RC_SERIAL`**, exactly as `sbus_decoder`'s doc
/// says any test touching the driver globals must — a second mutex would
/// serialize nothing against the tests that already drive `rc_init`.
#[cfg(test)]
mod sbus_failsafe_policy {
    use super::rc::{self, SbusFrame};
    use super::rc_failsafe::serial;

    fn frame(failsafe: bool, frame_lost: bool) -> SbusFrame {
        SbusFrame {
            channels: [rc::SBUS_RAW_CENTER; 16],
            failsafe,
            frame_lost,
            ch17: false,
            ch18: false,
        }
    }

    /// The receiver's own verdict (`failsafe`, flags bit 3) sets
    /// `RC_FAILSAFE`. A single lost frame (`frame_lost`, bit 2) does NOT.
    ///
    /// The second half is the decision, not a detail. `RC_FAILSAFE` gates
    /// whether a frame refreshes `CH_RC_INPUT`, so whether `rc_age` grows and
    /// `FailsafeAction::RTL` fires. `frame_lost` is set for one missing frame,
    /// which at 100 Hz happens with ordinary interference — feeding it would
    /// turn a glitch into a return-to-launch with propellers turning.
    ///
    /// **Canary.** Change `rc_apply_sbus_frame` to
    /// `frame.failsafe || frame.frame_lost`: the `frame_lost`-only assertion
    /// must go red while the other three stay green.
    #[test]
    fn only_the_receivers_verdict_becomes_rc_failsafe() {
        let _g = serial();
        rc::rc_init(rc::RcMode::Simulated);

        rc::rc_apply_sbus_frame(&frame(false, false));
        let (_, fs) = rc::rc_read().expect("Simulated mode is live");
        assert!(!fs, "a clean frame is not a failsafe");

        rc::rc_apply_sbus_frame(&frame(false, true));
        let (_, fs) = rc::rc_read().expect("still live");
        assert!(!fs, "frame_lost is ONE dropped frame, not a lost link");

        rc::rc_apply_sbus_frame(&frame(true, false));
        let (_, fs) = rc::rc_read().expect("still live");
        assert!(fs, "the receiver's own failsafe bit must set RC_FAILSAFE");

        rc::rc_apply_sbus_frame(&frame(true, true));
        let (_, fs) = rc::rc_read().expect("still live");
        assert!(fs, "both bits set is still a failsafe");
    }

    /// A reader never takes the channels of a failsafe frame with the flag of the frame before.
    ///
    /// **Canary.** Publish the channels and the flag in two steps again: the reader sees the failsafe frame's channels with the flag clear.
    #[test]
    fn torn_failsafe_frame_never_read() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let _g = serial();
        rc::rc_init(rc::RcMode::Simulated);
        let mut lost = frame(true, false);
        lost.channels[0] = rc::SBUS_RAW_CENTER + 200;
        let good = frame(false, false);
        rc::rc_apply_sbus_frame(&good);
        let (center_channels, fs) = rc::rc_read().expect("live");
        assert!(!fs);
        let center = center_channels[0];
        let stop = AtomicBool::new(false);
        let torn = AtomicBool::new(false);
        std::thread::scope(|s| {
            s.spawn(|| {
                while !stop.load(Ordering::Relaxed) {
                    let (ch, fs) = rc::rc_read().expect("live");
                    if ch[0] != center && !fs {
                        torn.store(true, Ordering::Relaxed);
                    }
                }
            });
            for _ in 0..200_000 {
                rc::rc_apply_sbus_frame(&lost);
                rc::rc_apply_sbus_frame(&good);
            }
            stop.store(true, Ordering::Relaxed);
        });
        assert!(!torn.load(Ordering::Relaxed), "channels of a failsafe frame came out with the flag clear");
    }

    #[test]
    fn link_age_none_in_failsafe() {
        let _g = serial();
        rc::rc_init(rc::RcMode::Sbus);
        assert_eq!(rc::rc_link_age_us(), None, "no frame yet");
        rc::rc_apply_sbus_frame(&frame(true, false));
        assert_eq!(rc::rc_link_age_us(), None, "a failsafe frame is no link");
        rc::rc_apply_sbus_frame(&frame(false, false));
        assert!(rc::rc_link_age_us().is_some_and(|age| age < 1_000_000), "a good frame is a fresh link");
        rc::rc_init(rc::RcMode::Simulated);
        assert_eq!(rc::rc_link_age_us(), Some(0), "the simulated receiver has no frames to lose");
    }

    /// A good frame CLEARS a previously latched failsafe.
    ///
    /// Without this the test above passes against an implementation that only
    /// ever sets the flag — and a failsafe that never clears is a robot that
    /// never flies again after one interference burst.
    #[test]
    fn a_good_frame_clears_a_latched_failsafe() {
        let _g = serial();
        rc::rc_init(rc::RcMode::Simulated);

        rc::rc_apply_sbus_frame(&frame(true, false));
        assert!(rc::rc_read().expect("live").1, "precondition: latched");

        rc::rc_apply_sbus_frame(&frame(false, false));
        assert!(!rc::rc_read().expect("live").1, "a good frame must clear it");
    }
}

#[cfg(test)]
mod ina219_no_fabricated_battery;

// ── The PID's configuration lines are bounded ───────────────────────────
//
// `motor_pid_enable` and `motor_pid_set_gains` are ring 3's ops (the `Motor`
// interface, also from an io_ring pass inline in a real-time submitter): their
// console line is printed a bounded number of times a boot, then never.
#[cfg(test)]
mod motor_pid_notes {
    use super::motor_pid::pid_note;

    /// **Canary.** Answer `true` always from `pid_note`: the forty calls print
    /// forty lines.
    #[test]
    fn the_pid_prints_a_bounded_number_of_configuration_lines() {
        let printed = (0..40).filter(|_| pid_note()).count();
        assert!(printed <= 8, "{printed} configuration lines printed");
        assert!(!pid_note(), "a line printed past the bound");
    }
}

// ── motor_pid_tick: the bounds that stop ring 3 resetting the board ──────
//
// `motor_pid_tick` had NO test of any kind — not here, not in the drivers
// crate, not on a booted machine. Its own source calls the saturating
// arithmetic "a security bound, not a robustness nicety", and it is right:
// `now`, `ticks_l` and `ticks_r` arrive from ring 3 through
// `motor.pid_tick` with no range validation on the way, this kernel is
// `panic = "abort"` with `overflow-checks = true`, and a spontaneous reset on
// a robot is a physical-safety event. A bound stated only in a comment is a
// bound nobody has checked.
//
// It cannot be exercised from ring 3. Doing so means writing hostile values
// into the live controller state `rt_motor_task` shares, which leaves the
// drivetrain driven from poisoned velocity — see the note in
// `userspace/tests/captest`. So it is pinned here, where the state is this test's
// own.
#[cfg(test)]
mod motor_pid_tick_bounds {
    use super::motor_pid::*;
    use std::sync::Mutex;

    /// One lock for the module. `motor_pid`'s state is process-wide statics
    /// (`PID_ENABLED`, `TICK_STATE`, `PID_CONTROLLERS`) and the runner uses
    /// several threads — the hazard the RC tests above fixed the same way.
    static PID_TICK_SERIAL: Mutex<()> = Mutex::new(());

    /// Take the lock AND state the precondition rather than inheriting it.
    /// `motor_pid_init` resets the controllers, zeroes the targets, clears
    /// `TICK_STATE` and enables closed-loop control — which is also exactly
    /// the state a real boot leaves behind.
    fn begin() -> std::sync::MutexGuard<'static, ()> {
        let g = PID_TICK_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        motor_pid_init();
        g
    }

    /// **The exact two-call sequence the source names.** `now = 1` records the
    /// baseline, then `now = 0x8000_0000_0000_0001` makes `elapsed` ~2^63 and
    /// `elapsed * 1000` overflow u64. With `overflow-checks = true` an
    /// unsaturated multiply aborts, and abort here is a board reset triggered
    /// by a ring-3 argument.
    ///
    /// The assertion is that the call RETURNS. A panic fails the test by
    /// aborting the process, which is the strongest form the check can take.
    #[test]
    fn hostile_timestamp_does_not_overflow_the_elapsed_multiply() {
        let _g = begin();
        assert_eq!(motor_pid_tick(0, 0, 1), (0, 0), "first call records a baseline");
        let out = motor_pid_tick(0, 0, 0x8000_0000_0000_0001);
        // Saturating `dt_ms` becomes enormous, so the measured velocity rounds
        // to ~0 — "no motion measured", the safe reading. What must NOT happen
        // is a trap on the way here.
        assert!(out.0.abs() <= 100 && out.1.abs() <= 100,
                "PWM must stay in range after a saturated dt, got {out:?}");
    }

    /// **`u64::MAX` as the very first timestamp, then a small one.** The other
    /// direction of the same window: `wrapping_sub` is what keeps this from
    /// trapping, and a plain subtraction would abort on the second call.
    #[test]
    fn timestamp_going_backwards_does_not_trap() {
        let _g = begin();
        assert_eq!(motor_pid_tick(0, 0, u64::MAX), (0, 0));
        let out = motor_pid_tick(0, 0, 1);
        assert!(out.0.abs() <= 100 && out.1.abs() <= 100,
                "PWM must stay in range after a backwards clock, got {out:?}");
    }

    /// **Encoder deltas at the i64 extremes.** `i64::MAX` then `i64::MIN`
    /// overflows the subtraction, and the `* 1000` overflows well before that.
    /// Both are ring-3 arguments.
    ///
    /// And the result must be CLAMPED, not truncated: the source says a
    /// wrapped cast turns a huge positive velocity into a large negative one,
    /// which the PID answers by driving the motor the wrong way. So the check
    /// is not merely "it did not panic" — a wrapping build could survive and
    /// still command the opposite direction.
    #[test]
    fn extreme_encoder_deltas_saturate_rather_than_wrap() {
        let _g = begin();
        // A real dt: 10 ms at the QEMU timebase, so the divide is exercised
        // rather than short-circuited by `dt_ms == 0`.
        let t0 = 1_000_000u64;
        let dt = super::clint::TIMER_FREQ / 100;
        assert_eq!(motor_pid_tick(0, 0, t0), (0, 0));
        // THE ASSERTION IS THE SIGN, not the magnitude. Both a saturating and
        // a wrapping build clamp the final PWM to +-100, so `|pwm| <= 100`
        // cannot tell them apart — it would be a test that passes on the very
        // defect its own comment describes. Target is 0 and the wheel is
        // measured racing FORWARD, so the only correct answer is a NEGATIVE
        // command. A truncating `as i32` flips the velocity's sign and the
        // controller answers +100: full speed in the direction it was already
        // running away in. Measured: saturating gives (-100,-100) here and
        // (100,100) below.
        let out = motor_pid_tick(i64::MAX, i64::MAX, t0 + dt);
        assert!(out.0 <= 0 && out.1 <= 0,
                "a wheel measured racing forward must be commanded back, got {out:?}");
        assert!(out.0 >= -100 && out.1 >= -100, "PWM out of range: {out:?}");
        let out2 = motor_pid_tick(i64::MIN, i64::MIN, t0 + 2 * dt);
        assert!(out2.0 >= 0 && out2.1 >= 0,
                "a wheel measured racing backward must be commanded forward, got {out2:?}");
        assert!(out2.0 <= 100 && out2.1 <= 100, "PWM out of range: {out2:?}");
    }

    /// **Two ticks inside the same timer resolution must not divide.** `dt_ms`
    /// is computed from a timer delta, so two calls close together reach the
    /// derivative term with `dt == 0` — a division by zero, i.e. a reset. The
    /// documented answer is `(0, 0)`, not a smaller output.
    #[test]
    fn zero_elapsed_returns_zero_rather_than_dividing() {
        let _g = begin();
        assert_eq!(motor_pid_tick(0, 0, 5_000), (0, 0), "baseline");
        assert_eq!(motor_pid_tick(1_000, 1_000, 5_000), (0, 0),
                   "same timestamp must short-circuit before the divide");
    }

    /// Timer ticks in `ms` milliseconds.
    fn ms(ms: u64) -> u64 {
        super::clint::TIMER_FREQ / 1000 * ms
    }

    /// **A loop that did not run for longer than `MAX_DT_MS` re-baselines.**
    /// The integral term sees `Ki * error * dt`: over a gap of seconds that is
    /// a saturated integral from one step, and the motor jumps to full output
    /// that the next regular ticks keep. Here the gain is picked so that a
    /// regular 10 ms tick adds nothing visible and a 5 s gap adds 381 percent.
    ///
    /// The gap's own tick commands nothing, and the regular tick after it
    /// starts from a cleared integral, as the first tick after init does.
    ///
    /// **Canary.** `pid-no-rebaseline-canary`: the gap is integrated like any
    /// other interval and the output goes to +100.
    #[test]
    fn a_gap_past_the_maximum_does_not_jump_the_motor() {
        let _g = begin();
        motor_pid_set_gains(0, 100_000, 0);
        motor_pid_set_target(50, 50);
        let t0 = 1_000_000u64;
        assert_eq!(motor_pid_tick(0, 0, t0), (0, 0));
        assert_eq!(motor_pid_tick(0, 0, t0 + ms(10)), (0, 0), "a regular tick adds almost nothing");
        let gap = t0 + ms(10) + ms(MAX_DT_MS + 4_000);
        assert_eq!(motor_pid_tick(0, 0, gap), (0, 0), "the gap commands nothing");
        assert_eq!(motor_pid_tick(0, 0, gap + ms(10)), (0, 0), "and leaves no integral behind");
    }

    /// **The gap's reading is the new baseline**, and the controller regulates
    /// again at the next regular tick. The wheel turned 1 000 000 ticks during
    /// the gap: if that were taken as one interval's travel, the next tick's
    /// velocity would be absurd and the output reversed.
    ///
    /// **Canary.** `pid-no-rebaseline-canary`: the gap tick commands -100.
    #[test]
    fn a_gap_past_the_maximum_takes_its_reading_as_the_new_baseline() {
        let _g = begin();
        motor_pid_set_gains(1, 0, 0);
        motor_pid_set_target(50, 50);
        let t0 = 1_000_000u64;
        assert_eq!(motor_pid_tick(0, 0, t0), (0, 0));
        let gap = t0 + ms(MAX_DT_MS + 4_000);
        assert_eq!(motor_pid_tick(1_000_000, 1_000_000, gap), (0, 0));
        assert_eq!(motor_pid_tick(1_000_000, 1_000_000, gap + ms(10)), (50, 50), "standing still, 50 short of the target");
        assert_eq!(motor_pid_tick(1_000_005, 1_000_005, gap + ms(20)), (-100, -100),
                   "500 ticks/s measured over 10 ms is real motion again, 450 over the target");
    }

    /// **A normal interval behaves as it did**, up to and including
    /// `MAX_DT_MS`; the first millisecond past it is a gap. Both sides of the
    /// boundary, so neither a constant that is too small nor one that is too
    /// large passes.
    #[test]
    fn an_interval_up_to_the_maximum_is_regulated_as_before() {
        let _g = begin();
        motor_pid_set_gains(1, 0, 0);
        motor_pid_set_target(50, 50);
        let t0 = 1_000_000u64;
        assert_eq!(motor_pid_tick(0, 0, t0), (0, 0));
        assert_eq!(motor_pid_tick(0, 0, t0 + ms(10)), (50, 50), "the nominal period");
        let t1 = t0 + ms(10) + ms(MAX_DT_MS);
        assert_eq!(motor_pid_tick(0, 0, t1), (50, 50), "exactly the maximum is still an interval");
        assert_eq!(motor_pid_tick(0, 0, t1 + ms(MAX_DT_MS + 1)), (0, 0), "one millisecond more is a gap");
        assert_eq!(motor_pid_tick(0, 0, t1 + ms(MAX_DT_MS + 1) + ms(10)), (50, 50), "and regulating resumes");
    }

    /// **The limit is the Kconfig one** (`PID_MAX_DT_MS`), not the literal the
    /// file used to carry. The gate runs this with a value other than the
    /// default.
    ///
    /// **Canary.** `pid-max-dt-fixed-canary`: the constant is 1 000.
    #[test]
    fn max_dt_is_the_configured_one() {
        assert_eq!(MAX_DT_MS, azos_limits::PID_MAX_DT_MS as u64);
        let _g = begin();
        motor_pid_set_gains(1, 0, 0);
        motor_pid_set_target(50, 50);
        let t0 = 1_000_000u64;
        assert_eq!(motor_pid_tick(0, 0, t0), (0, 0));
        let at = ms(azos_limits::PID_MAX_DT_MS as u64);
        assert_eq!(motor_pid_tick(0, 0, t0 + at), (50, 50));
        assert_eq!(motor_pid_tick(0, 0, t0 + at + at + ms(1)), (0, 0));
    }

    /// **Disabled means disabled**, and it is the first line of the function
    /// for a reason: `motor_pid_enable(false)` is how the RT task is put into
    /// open-loop, and a tick that still computed would fight the direct PWM
    /// path for the same wheels.
    #[test]
    fn a_disabled_controller_computes_nothing() {
        let _g = begin();
        motor_pid_set_target(80, 80);
        motor_pid_enable(false);
        assert_eq!(motor_pid_tick(0, 0, 1_000), (0, 0));
        assert_eq!(motor_pid_tick(0, 0, 1_000 + super::clint::TIMER_FREQ / 100), (0, 0),
                   "a disabled controller must not answer a standing target");
        motor_pid_enable(true);
    }
}

// ── aarch64 GIC selection (GICv3 or GICv2, from the device tree) ────────────
#[allow(dead_code, reason = "The host harness exercises a subset of the imported driver or platform module")]
#[path = "../../../../crates/core/irq/src/gic.rs"]
mod gic_select;

#[cfg(test)]
mod gic_select_tests {
    use super::gic_select::{self, Gic, GicV3, ItsNodes, Node, MAX_ITS, MAX_RDIST_REGIONS};

    type Win = (u64, u64);

    fn with<R>(compatible: &[u8], regs: &[Win], regions: u32, stride: u64, f: impl FnOnce(&Node<'_>) -> R) -> R {
        f(&Node { compatible, reg: &|i| regs.get(i).copied(), rdist_regions: regions, rdist_stride: stride })
    }

    fn from_node(compatible: &[u8], reg: Win, reg2: Option<Win>) -> Option<Gic> {
        let regs: Vec<Win> = [Some(reg), reg2].into_iter().flatten().collect();
        with(compatible, &regs, 1, 0, gic_select::from_node)
    }

    #[derive(Default)]
    struct Finder(gic_select::Finder);
    impl Finder {
        fn new() -> Self {
            Self::default()
        }
        fn node(&mut self, compatible: &[u8], reg: Win, reg2: Option<Win>) {
            let regs: Vec<Win> = [Some(reg), reg2].into_iter().flatten().collect();
            with(compatible, &regs, 1, 0, |n| self.0.node(n));
        }
        fn done(&self) -> Option<Gic> {
            self.0.done()
        }
    }

    fn v3(regs: &[Win], regions: u32, stride: u64) -> Result<GicV3, &'static str> {
        match with(&compat(&["arm,gic-v3"]), regs, regions, stride, gic_select::from_node) {
            Some(Gic::V3(g)) => Ok(g),
            Some(Gic::Refused(why)) => Err(why),
            other => panic!("{other:?}"),
        }
    }

    /// Canary: ignore `#redistributor-regions` and the second region is lost.
    #[test]
    fn gicv3_every_region_and_its() {
        let regs = [(0x2f00_0000, 0x1_0000), (0x2f10_0000, 0x4_0000), (0x40_0000_0000, 0x6_0000), (0x2c00_0000, 0x2000)];
        let g = v3(&regs, 2, 0x4_0000).unwrap();
        assert_eq!((g.gicd, g.stride, g.its.windows()), ((0x2f00_0000, 0x1_0000), 0x4_0000, &[][..]));
        assert_eq!(g.rdist(), [(0x2f10_0000, 0x4_0000), (0x40_0000_0000, 0x6_0000)], "the third window is the GICC");

        let mut f = Finder::new();
        f.node(&compat(&["arm,gic-v3-its"]), (0x2f02_0000, 0x2_0000), None);
        assert_eq!(f.done(), None, "an ITS alone is no controller");
        f.node(&compat(&["arm,gic-v3"]), regs[0], Some(regs[1]));
        f.node(&compat(&["arm,gic-v3-its"]), (0x3f02_0000, 0x2_0000), None);
        let Some(Gic::V3(g)) = f.done() else { panic!("{:?}", f.done()) };
        assert_eq!((g.its.windows(), g.its.left_out), (&[(0x2f02_0000, 0x2_0000), (0x3f02_0000, 0x2_0000)][..], 0));

        for i in 0..MAX_ITS as u64 {
            f.node(&compat(&["arm,gic-v3-its"]), (0x50_0000_0000 + (i << 20), 0x2_0000), None);
        }
        let Some(Gic::V3(g)) = f.done() else { panic!("{:?}", f.done()) };
        assert_eq!((g.its.windows().len(), g.its.left_out), (MAX_ITS, 2), "what does not fit is counted");
    }

    #[test]
    fn a_gicv3_it_cannot_drive_whole_is_refused_not_cut() {
        let one = [(0x1000_0000, 0x1_0000), (0x2000_0000, 0x2_0000)];
        assert!(v3(&one, 1, 0).is_ok());
        for (regs, regions, stride) in [
            (&one[..], 2, 0), (&one[..1], 1, 0), (&[][..], 1, 0), (&one[..], 0, 0),
            (&one[..], MAX_RDIST_REGIONS as u32 + 1, 0), (&one[..], 1, 0x2_0001),
        ] {
            assert!(v3(regs, regions, stride).is_err(), "{regs:x?} {regions} {stride:#x}");
        }
    }

    #[test]
    fn a_window_over_ram_is_seen_in_every_part() {
        let mut g = v3(&[(0x1000_0000, 0x1_0000), (0x2000_0000, 0x2_0000), (0x3000_0000, 0x2_0000)], 2, 0).unwrap();
        for hit in [0x1000_0000, 0x2001_f000, 0x3000_0000] {
            assert!(g.overlaps(hit, 0x1000), "{hit:#x}");
        }
        assert!(!g.overlaps(0x4000_0000, 0x4000_0000) && !g.overlaps(0x2002_0000, 0x1000) && !g.overlaps(0, 0));
        let mut its = ItsNodes::default();
        its.push((0x1100_0000, 0x1000));
        its.push((0x4000_0000, 0x1000));
        g.its = its;
        assert!(g.overlaps(0x4000_0000, 0x4000_0000));
    }

    fn compat(names: &[&str]) -> Vec<u8> {
        names.iter().flat_map(|n| n.bytes().chain([0])).collect()
    }

    /// The Raspberry Pi 5's GIC-400: four `reg` entries, the first two the
    /// ones read. The distributor is one page, the CPU interface two.
    ///
    /// Canary: read `reg2` as the distributor too (`gicc: pages(reg)?`) and
    /// the CPU interface comes out at the distributor's address.
    #[test]
    fn a_gic_400_gives_its_two_windows() {
        let g = from_node(&compat(&["arm,gic-400"]), (0x10_7fff_9000, 0x1000), Some((0x10_7fff_a000, 0x2000)));
        assert_eq!(g, Some(Gic::V2 { gicd: (0x10_7fff_9000, 0x1000), gicc: (0x10_7fff_a000, 0x2000) }));
    }

    /// QEMU `virt,gic-version=2` writes `arm,cortex-a15-gic` with 64 KiB
    /// windows; a window off a page edge is rounded out to the pages it touches.
    #[test]
    fn the_cortex_a15_gic_is_a_gicv2_and_windows_round_to_pages() {
        let g = from_node(&compat(&["arm,cortex-a15-gic"]), (0x0800_0000, 0x1_0000), Some((0x0801_0000, 0x1_0000)));
        assert_eq!(g, Some(Gic::V2 { gicd: (0x0800_0000, 0x1_0000), gicc: (0x0801_0000, 0x1_0000) }));
        let g = from_node(&compat(&["arm,gic-400"]), (0x1800, 0x100), Some((0x3ff0, 0x20)));
        assert_eq!(g, Some(Gic::V2 { gicd: (0x1000, 0x1000), gicc: (0x3000, 0x2000) }),
            "a window crossing a page edge keeps both pages");
    }

    /// The compatible is matched by whole entry, anywhere in the list: the
    /// ITS and the v2m frame (`arm,gic-v3-its`, `arm,gic-v2m-frame`) are not
    /// GICs, a GICv3 is not a GICv2, and a v2 node without its CPU interface
    /// or with an empty window cannot be driven.
    #[test]
    fn only_a_whole_compatible_entry_names_a_gic() {
        let w = (0x1000, 0x1000);
        assert!(matches!(from_node(&compat(&["arm,gic-v3"]), w, Some(w)), Some(Gic::V3(_))));
        assert_eq!(from_node(&compat(&["x,y", "arm,gic-400"]), w, Some(w)),
            Some(Gic::V2 { gicd: (0x1000, 0x1000), gicc: (0x1000, 0x1000) }));
        assert_eq!(from_node(&compat(&["arm,gic-v3-its"]), w, Some(w)), None);
        assert_eq!(from_node(&compat(&["arm,gic-v2m-frame"]), w, Some(w)), None);
        assert_eq!(from_node(&compat(&["arm,gic-4000"]), w, Some(w)), None);
        assert_eq!(from_node(&compat(&["arm,gic-400"]), w, None), None, "no CPU interface");
        assert_eq!(from_node(&compat(&["arm,gic-400"]), w, Some((0x2000, 0))), None, "empty window");
        assert_eq!(from_node(&compat(&["arm,gic-400"]), (u64::MAX - 8, 0x1000), Some(w)), None, "wraps");
    }

    /// A Raspberry Pi 3 tree names no GIC but both halves of the BCM2836 pair
    /// (armctrl after the local block in document order, or before it): that
    /// pair, with armctrl's registers at its own address, 0x200 into its
    /// page. One half alone is nothing; a GIC anywhere in the tree wins.
    /// Canary: round armctrl to its page and every register is read 0x200 low.
    #[test]
    fn a_tree_with_the_bcm2836_pair_and_no_gic_is_that_pair() {
        let local = compat(&["brcm,bcm2836-l1-intc"]);
        let armctrl = compat(&["brcm,bcm2836-armctrl-ic"]);
        let mut f = Finder::new();
        f.node(&armctrl, (0x3f00_b200, 0x200), None);
        f.node(&compat(&["arm,pl011", "arm,primecell"]), (0x3f20_1000, 0x200), None);
        f.node(&local, (0x4000_0000, 0x100), None);
        assert_eq!(f.done(), Some(Gic::Bcm2836 { local: (0x4000_0000, 0x100), armctrl: (0x3f00_b200, 0x200) }));
        let mut f = Finder::new();
        f.node(&local, (0x4000_0000, 0x100), None);
        assert_eq!(f.done(), None, "the local block alone");
        let mut f = Finder::new();
        f.node(&local, (0x4000_0000, 0x100), None);
        f.node(&armctrl, (0x3f00_b200, 0x200), None);
        f.node(&compat(&["arm,gic-400"]), (0x1000, 0x1000), Some((0x2000, 0x1000)));
        assert_eq!(f.done(), Some(Gic::V2 { gicd: (0x1000, 0x1000), gicc: (0x2000, 0x1000) }));
        let mut f = Finder::new();
        f.node(&compat(&["arm,gic-v3"]), (0x0800_0000, 0x1_0000), Some((0x080a_0000, 0xf6_0000)));
        f.node(&compat(&["arm,gic-400"]), (0x1000, 0x1000), Some((0x2000, 0x1000)));
        assert!(matches!(f.done(), Some(Gic::V3(_))), "the first GIC node wins");
    }
}

// ── MSI identities requested for a hart that is not up (NVMe queue per CPU) ──
//
// `msi_pending.rs` is pure bookkeeping over atomics; `irqchip::enable_irq`
// (riscv64 AIA) and `irqchip::init` are its two callers.
#[allow(dead_code, reason = "The host harness exercises a subset of the imported driver or platform module")]
#[path = "../../../../crates/core/irq/src/msi_pending.rs"]
mod msi_pending;

#[cfg(test)]
mod msi_pending_tests {
    use super::msi_pending::{MsiPending, Reach};

    type Pending = MsiPending<4, 4>;

    fn swept(p: &Pending, hart: u32) -> Vec<u32> {
        let mut got = Vec::new();
        p.hart_init(hart, |id| got.push(id));
        got
    }

    /// What was asked of a hart that is not up is what its bring-up enables,
    /// in identity order, and nothing asked of another hart.
    ///
    /// Canary: index `ids` by the wrong hart in `request` — hart 1 sweeps
    /// hart 2's identities.
    #[test]
    fn a_hart_enables_what_was_asked_of_it_when_it_comes_up() {
        let p = Pending::new();
        assert_eq!(p.request(1, 9), Reach::AtInit);
        assert_eq!(p.request(1, 70), Reach::AtInit);
        assert_eq!(p.request(2, 11), Reach::AtInit);
        assert_eq!(p.request(1, 255), Reach::AtInit);
        assert_eq!(swept(&p, 1), vec![9, 70, 255]);
        assert_eq!(swept(&p, 2), vec![11]);
        assert_eq!(swept(&p, 3), Vec::<u32>::new());
    }

    /// A hart that has come up does not sweep again by itself: the request says to send it an IPI, and a request made before is not
    /// lost by saying so.
    ///
    /// Canary: do not set `up` in `hart_init` — the late request answers `AtInit`.
    #[test]
    fn running_hart_request_asks_ipi() {
        let p = Pending::new();
        assert_eq!(p.request(1, 9), Reach::AtInit);
        assert_eq!(swept(&p, 1), vec![9]);
        assert_eq!(p.request(1, 10), Reach::Ipi, "hart 1 will not sweep again by itself");
        assert_eq!(p.request(2, 10), Reach::AtInit, "hart 2 is not up yet");
    }

    /// The requests stay for a hart that goes offline and comes back
    /// (hotplug runs `init` again): it enables the same identities.
    ///
    /// Canary: clear the word in `hart_init` after the sweep — the second
    /// sweep is empty.
    #[test]
    fn a_hart_that_comes_back_enables_the_same_identities() {
        let p = Pending::new();
        assert_eq!(p.request(3, 40), Reach::AtInit);
        assert_eq!(swept(&p, 3), vec![40]);
        assert_eq!(swept(&p, 3), vec![40]);
    }

    #[test]
    fn a_withdrawn_request_is_not_swept() {
        let p = Pending::new();
        assert_eq!(p.request(1, 9), Reach::AtInit);
        assert_eq!(p.request(1, 10), Reach::AtInit);
        assert_eq!(p.cancel(1, 9), Reach::AtInit);
        assert_eq!(swept(&p, 1), vec![10]);
    }

    /// Identity 0 does not exist, nor do the ones past the counted range or
    /// the harts past the table: refused, never a panic or a wrapped bit.
    #[test]
    fn identities_and_harts_out_of_range_are_refused() {
        let p = Pending::new();
        assert_eq!(p.request(1, 0), Reach::Refused);
        assert_eq!(p.request(1, Pending::CAPACITY), Reach::Refused);
        assert_eq!(p.request(4, 9), Reach::Refused);
        assert_eq!(p.cancel(4, 9), Reach::Refused);
        assert_eq!(p.cancel(1, Pending::CAPACITY), Reach::Refused);
        assert_eq!(swept(&p, 1), Vec::<u32>::new());
        p.hart_init(4, |_| panic!("no such hart"));
    }
}

// ── Console ownership and deferred kernel lines ────────────────────
//
// `console_defer.rs` is the protocol `uart::console_write_ring3` runs: ring 3
// owns the UART with interrupts on, and kernel output from any hart or
// interrupt handler goes into a bounded buffer the owner drains before it
// gives the console back. The kernel's lock is the UART spinlock; here it is
// a `Mutex`, and threads stand in for harts. The wire is a `Vec` that every
// writer pushes to ONE BYTE AT A TIME with a yield between, so two writers
// that are not excluded by the protocol interleave — the only thing keeping
// lines whole below is the protocol itself.
#[allow(dead_code, reason = "The host harness exercises a subset of the imported driver or platform module")]
#[path = "../../../../crates/drivers/console/src/console_defer.rs"]
mod console_defer;

#[cfg(test)]
#[path = "../../../../crates/drivers/console/src/rx_queue.rs"]
mod rx_queue;
#[cfg(test)]
mod rx_queue_tests;

#[cfg(test)]
#[path = "../../../../crates/drivers/console/src/tx_ring.rs"]
mod tx_ring;
#[cfg(test)]
mod tx_ring_tests;

#[cfg(test)]
#[path = "../../../../crates/drivers/console/src/hold.rs"]
mod console_hold;
#[cfg(test)]
mod console_hold_tests;

#[cfg(test)]
mod console_ownership {
    use super::console_defer::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    /// No waiting for the line lock: the append-and-count path (an
    /// interrupt handler, a spinlock holder, an RT caller, the idle drain).
    fn no_wait<G>() -> Option<fn() -> Option<G>> { None }

    /// `.0` is the UART spinlock; `.1` the line lock every console owner
    /// holds (`CONSOLE_LINE_LOCK` in the kernel).
    struct HostLock<const N: usize>(Mutex<ConsoleDefer<N>>, Mutex<()>);

    impl<const N: usize> DeferLock<N> for HostLock<N> {
        type Queue = ();
        fn with<R>(&self, f: impl FnOnce(&mut ConsoleDefer<N>, &mut ()) -> R) -> R {
            f(&mut self.0.lock().unwrap(), &mut ())
        }
    }

    impl<const N: usize> HostLock<N> {
        fn new() -> Self { HostLock(Mutex::new(ConsoleDefer::new()), Mutex::new(())) }
        /// What a `kprintln!` in task context (interrupts on) does.
        fn kernel_line(&self, wire: &Wire, line: &[u8]) {
            kernel_print(self, true, || self.1.try_lock().ok(), no_wait(), &mut |b: &[u8]| wire.put_slow(b), &mut |sink: &mut dyn FnMut(&[u8])| sink(line));
        }
        /// What a `kprintln!` from an interrupt handler does: it may not own.
        fn isr_line(&self, wire: &Wire, line: &[u8]) {
            kernel_print(self, false, || self.1.try_lock().ok(), no_wait(), &mut |b: &[u8]| wire.put_slow(b), &mut |sink: &mut dyn FnMut(&[u8])| sink(line));
        }
        /// A ring-3 `write`: the line lock, then the owner protocol.
        fn ring3_write(&self, wire: &Wire, bytes: &[u8]) -> bool {
            let _line = self.1.lock().unwrap();
            owner_write(self, bytes, &mut |b: &[u8]| wire.put_slow(b), &mut |b: &[u8]| wire.put_slow(b))
        }
    }

    #[derive(Default)]
    struct Wire(Mutex<Vec<u8>>);

    impl Wire {
        /// Byte by byte, yielding between bytes: unexcluded writers splice.
        fn put_slow(&self, b: &[u8]) {
            for &c in b {
                self.0.lock().unwrap().push(c);
                std::thread::yield_now();
            }
        }
        fn text(&self) -> String { String::from_utf8(self.0.lock().unwrap().clone()).unwrap() }
    }

    fn ring_line(n: usize) -> Vec<u8> { format!("[R] n={n:05} ring-three-line-payload-0123456789 END\n").into_bytes() }
    fn kern_line(who: usize, n: usize) -> Vec<u8> { format!("[K{who}] k={n:06} kernel-line-payload-abcdefghij KEND\n").into_bytes() }

    fn dropped_lines(text: &str) -> usize {
        text.lines()
            .filter(|l| l.starts_with("[CONSOLE] dropped "))
            .map(|l| {
                let a = l.find('(').unwrap() + 1;
                let b = l[a..].find(' ').unwrap() + a;
                l[a..b].parse::<usize>().unwrap()
            })
            .sum()
    }

    /// The case gate 192b tripped on: a kernel line from an "interrupt
    /// handler" on the owner's own hart, while the owner is mid-line. It must
    /// return without waiting (the lock is free: the owner does not hold it
    /// across wire time), must not touch the wire, and must come out whole
    /// right after the ring-3 line.
    #[test]
    fn isr_line_while_owner_is_mid_line_is_deferred_not_spliced() {
        let lock = HostLock::<256>::new();
        let wire = Wire::default();
        let ring = b"[IPCTEST] ALL PASSED\n";
        let isr = b"[SCHED-DBG]   ASKS-SCHED 3\n";
        let mut fired = false;
        owner_write(
            &lock,
            ring,
            &mut |line: &[u8]| {
                let (a, b) = line.split_at(16);
                wire.put_slow(a);
                if !fired {
                    fired = true;
                    // The interrupt: `try_lock`, because a handler that had
                    // to wait for the owner here would be the deadlock.
                    let mut st = lock.0.try_lock().expect("owner holds the lock across wire time");
                    assert!(st.is_owned());
                    let before = wire.text();
                    st.kernel_write(isr, &mut |b: &[u8]| wire.put_slow(b));
                    assert_eq!(wire.text(), before, "an owned console took a kernel byte on the wire");
                }
                wire.put_slow(b);
            },
            &mut |b: &[u8]| wire.put_slow(b),
        );
        assert!(fired);
        assert_eq!(wire.text(), "[IPCTEST] ALL PASSED\n[SCHED-DBG]   ASKS-SCHED 3\n");
        let st = lock.0.lock().unwrap();
        assert!(!st.is_owned() && !st.has_residual());
    }

    /// What `uart::trusted_write` runs. A code goes out in one piece between the lines of a kernel that prints all the
    /// while, and once it is out this module holds no byte of it.
    #[test]
    fn code_line_goes_out_alone() {
        let lock = HostLock::<256>::new();
        let wire = Wire::default();
        {
            let mut st = lock.0.lock().unwrap();
            st.take();
            st.kernel_write(b"old line\n", &mut |_: &[u8]| panic!("owned: must defer"));
            st.release();
        }
        let code = b"\n[TRUSTED] type 407177 on it\n";
        let mut calls = 0;
        owner_alone(
            &lock,
            &mut |b: &[u8]| {
                calls += 1;
                for &c in b {
                    wire.put_slow(&[c]);
                    if c == b'7' {
                        lock.isr_line(&wire, b"k\n");
                    }
                }
            },
            |w| w(code),
        );
        let text = wire.text();
        assert_eq!(text, "old line\n\n[TRUSTED] type 407177 on it\nk\nk\nk\n");
        assert_eq!(calls, 3, "the residual, the code in one piece, the kernel's lines");
        let st = lock.0.lock().unwrap();
        assert!(!st.is_owned() && !st.has_residual());
        assert_eq!(st.total_deferred(), "old line\nk\nk\nk\n".len() as u64, "the code was never in the buffer");
    }

    /// Unowned, a kernel line goes straight to the wire — after anything a
    /// budget-limited release left behind, so order is kept.
    #[test]
    fn residual_goes_out_before_the_next_kernel_line() {
        let lock = HostLock::<256>::new();
        let wire = Wire::default();
        {
            let mut st = lock.0.lock().unwrap();
            st.take();
            st.kernel_write(b"old line\n", &mut |_: &[u8]| panic!("owned: must defer"));
            st.release(); // as after a spent DRAIN_BUDGET
        }
        lock.kernel_line(&wire, b"new line\n");
        assert_eq!(wire.text(), "old line\nnew line\n");
        assert!(!lock.0.lock().unwrap().has_residual());
    }

    /// Overflow: whole lines only, and the count reaches the wire.
    #[test]
    fn overflow_drops_whole_lines_and_reports_them() {
        let lock = HostLock::<64>::new();
        let wire = Wire::default();
        let lines: Vec<Vec<u8>> = (0..6).map(|i| format!("line-{i}-0123456789abcdef\n").into_bytes()).collect();
        let len = lines[0].len(); // 24
        {
            let mut st = lock.0.lock().unwrap();
            st.take();
            for l in &lines {
                st.kernel_write(l, &mut |_: &[u8]| panic!("owned: must defer"));
            }
            // Two lines fit (48 of 64); the third is cut back and dropped,
            // and so is every later one — the buffer has room for none.
            assert_eq!(st.len(), 2 * len);
            assert_eq!(st.high_water(), 64);
        }
        owner_drain(&lock, &mut |b: &[u8]| wire.put_slow(b), true);
        let text = wire.text();
        let expected = format!(
            "{}{}[CONSOLE] dropped {} kernel bytes (4 lines) while ring 3 held the console\n",
            String::from_utf8_lossy(&lines[0]), String::from_utf8_lossy(&lines[1]), 4 * len,
        );
        assert_eq!(text, expected);
        assert!(!lock.0.lock().unwrap().is_owned());
    }

    /// A line that arrives while the buffer is full and ENDS after the drain
    /// empties it is still dropped whole — its tail is not printed alone.
    #[test]
    fn a_dropped_line_stays_dropped_across_the_release() {
        let lock = HostLock::<16>::new();
        let wire = Wire::default();
        {
            let mut st = lock.0.lock().unwrap();
            st.take();
            st.kernel_write(b"0123456789ABCDE\n", &mut |_: &[u8]| unreachable!()); // exactly full
            st.kernel_write(b"partial-", &mut |_: &[u8]| unreachable!());          // kprint!, no newline
        }
        owner_drain(&lock, &mut |b: &[u8]| wire.put_slow(b), true);
        lock.kernel_line(&wire, b"rest-of-line\nnext\n");
        let text = wire.text();
        assert!(!text.contains("rest-of-line"), "{text}");
        assert!(text.starts_with("0123456789ABCDE\n"), "{text}");
        assert!(text.ends_with("next\n"), "{text}");
        // "partial-" (8 bytes) is reported at the drain, its tail and the
        // line it completes (13 bytes, 1 line) at the next kernel write.
        assert_eq!(dropped_lines(&text), 1, "{text}");
        assert!(text.contains("[CONSOLE] dropped 8 kernel bytes (0 lines)"), "{text}");
        assert!(text.contains("[CONSOLE] dropped 13 kernel bytes (1 lines)"), "{text}");
    }

    /// A kernel printer faster than the wire: the owner must still return
    /// (the drain budget), and still never let its line splice into a kernel
    /// line or a kernel line into it.
    ///
    /// Deterministic storm: every byte the owner drains fires an "interrupt"
    /// on its hart that appends a whole kernel line (the owner does not hold
    /// the lock while it writes, so the handler's `try_lock` succeeds). The
    /// buffer can therefore never be seen empty — without `DRAIN_BUDGET` the
    /// owner would never return.
    ///
    /// "Promptly" is counted in wire bytes, not wall-clock time: one ring-3
    /// line, then two budget-limited drains (after the take, after the line),
    /// each run on to the end of a kernel line — 19 251 bytes on this storm,
    /// the same every run. A write past four budgets is the missing budget,
    /// and fails here instead of hanging. The test is single-threaded, so the
    /// wire is a plain push: a yield per byte only made it slow (10-25 s) and,
    /// under host load, past the old 60 s wall-clock limit.
    #[test]
    fn owner_returns_under_a_kernel_flood() {
        let lock = HostLock::<1024>::new();
        let wire = Wire::default();
        let produced = std::cell::Cell::new(0usize);
        let this_write = std::cell::Cell::new(0usize);
        let bound = 4 * DRAIN_BUDGET;
        // One wire byte from the owner, one interrupt, one whole kernel line.
        let put_and_interrupt = |b: &[u8]| {
            for &c in b {
                wire.0.lock().unwrap().push(c);
                this_write.set(this_write.get() + 1);
                assert!(this_write.get() <= bound, "owner did not return: {} wire bytes in one write", this_write.get());
                let mut st = lock.0.try_lock().expect("owner holds the lock across wire time");
                st.kernel_write(&kern_line(0, produced.get()), &mut |_: &[u8]| panic!("owned: must defer"));
                produced.set(produced.get() + 1);
            }
        };
        let mut budget_releases = 0;
        for i in 0..20 {
            this_write.set(0);
            let spent = owner_write(
                &lock,
                &ring_line(i),
                &mut |b: &[u8]| put_and_interrupt(b),
                &mut |b: &[u8]| put_and_interrupt(b),
            );
            if spent {
                budget_releases += 1;
            }
        }
        assert!(budget_releases > 0, "the storm never outran the drain budget");
        // What each budget-limited release left is flushed by the next kernel
        // write (the next owner drains it first); be the last one.
        lock.kernel_line(&wire, b"");
        check_wire(&wire.text(), 20, &[produced.get()]);
        assert!(dropped_lines(&wire.text()) > 0, "a storm this size must overflow 1 KiB");
    }

    /// Every line on the wire is exactly one known line; ring lines all
    /// there in order; each kernel producer's lines in order; missing kernel
    /// lines covered by drop reports.
    fn check_wire(text: &str, ring_lines: usize, produced: &[usize]) {
        let mut next_ring = 0;
        let mut next_k = vec![0usize; produced.len()];
        let mut seen_k = 0usize;
        for l in text.lines() {
            let with_nl = format!("{l}\n");
            if l.starts_with("[R] ") {
                assert_eq!(with_nl.as_bytes(), &ring_line(next_ring)[..], "ring line spliced or out of order");
                next_ring += 1;
            } else if l.starts_with("[K") {
                let who: usize = l[2..3].parse().expect("kernel line torn");
                let n: usize = l[7..13].parse().expect("kernel line torn");
                assert_eq!(with_nl.as_bytes(), &kern_line(who, n)[..], "kernel line spliced: {l:?}");
                assert!(n >= next_k[who], "kernel line out of order: {l:?}");
                next_k[who] = n + 1;
                seen_k += 1;
            } else if l.starts_with("[CONSOLE] dropped ") {
            } else {
                panic!("a line that is none of the writers': {l:?}");
            }
        }
        assert_eq!(next_ring, ring_lines);
        let total: usize = produced.iter().sum();
        let missing = total - seen_k;
        assert!(missing <= dropped_lines(text), "{missing} kernel lines lost, {} reported dropped", dropped_lines(text));
    }

    /// Harts: three task-context kernel printers (which may take the console
    /// over to drain a residual), one "interrupt handler" printer (which may
    /// not), one ring-3 owner. Nothing excludes them but the protocol.
    #[test]
    fn concurrent_kernel_isr_and_ring3_writers_never_splice() {
        let lock = Arc::new(HostLock::<4096>::new());
        let wire = Arc::new(Wire::default());
        let stop = Arc::new(AtomicBool::new(false));
        let mut printers = Vec::new();
        for who in 0..4 {
            let (lock, wire, stop) = (lock.clone(), wire.clone(), stop.clone());
            printers.push(std::thread::spawn(move || {
                let mut n = 0;
                while !stop.load(Ordering::Relaxed) {
                    if who == 3 {
                        lock.isr_line(&wire, &kern_line(who, n));
                    } else {
                        lock.kernel_line(&wire, &kern_line(who, n));
                    }
                    n += 1;
                    std::thread::sleep(std::time::Duration::from_micros(200));
                }
                n
            }));
        }
        for i in 0..200 {
            lock.ring3_write(&wire, &ring_line(i));
        }
        stop.store(true, Ordering::SeqCst);
        let produced: Vec<usize> = printers.into_iter().map(|t| t.join().unwrap()).collect();
        assert!(produced.iter().all(|&n| n > 0), "a printer never ran: {produced:?}");
        // Whatever a spent budget left behind is flushed by the next kernel
        // write; there is none after the join, so flush as that write would.
        lock.kernel_line(&wire, b"");
        check_wire(&wire.text(), 200, &produced);
        let st = lock.0.lock().unwrap();
        assert!(!st.is_owned() && !st.has_residual());
    }

    // ── The writer that finds a residual

    /// What a budget-limited release leaves: `lines` kernel lines deferred,
    /// console unowned.
    fn leave_residual<const N: usize>(lock: &HostLock<N>, lines: usize) -> Vec<u8> {
        let mut all = Vec::new();
        let mut st = lock.0.lock().unwrap();
        st.take();
        for n in 0..lines {
            let l = kern_line(0, n);
            st.kernel_write(&l, &mut |_: &[u8]| panic!("owned: must defer"));
            all.extend_from_slice(&l);
        }
        st.release();
        assert!(st.has_residual());
        all
    }

    /// A wire that records how many bytes were written while the defer lock
    /// was HELD — the kernel's interrupts-masked window — per lock-held run.
    struct MaskedWire<'a, const N: usize> {
        lock: &'a HostLock<N>,
        wire: Wire,
        max_masked_run: std::cell::Cell<usize>,
        run: std::cell::Cell<usize>,
    }

    impl<'a, const N: usize> MaskedWire<'a, N> {
        fn new(lock: &'a HostLock<N>) -> Self {
            MaskedWire { lock, wire: Wire::default(), max_masked_run: 0.into(), run: 0.into() }
        }
        fn put(&self, b: &[u8]) {
            // Single-threaded tests only: the lock is busy iff this thread holds it.
            if self.lock.0.try_lock().is_err() {
                self.run.set(self.run.get() + b.len());
                self.max_masked_run.set(self.max_masked_run.get().max(self.run.get()));
            } else {
                self.run.set(0);
            }
            self.wire.put_slow(b);
        }
        fn task_line(&self, line: &[u8]) {
            kernel_print(self.lock, true, || self.lock.1.try_lock().ok(), no_wait(), &mut |b: &[u8]| self.put(b), &mut |sink: &mut dyn FnMut(&[u8])| sink(line));
            self.run.set(0);
        }
        fn isr_line(&self, line: &[u8]) {
            kernel_print(self.lock, false, || self.lock.1.try_lock().ok(), no_wait(), &mut |b: &[u8]| self.put(b), &mut |sink: &mut dyn FnMut(&[u8])| sink(line));
            self.run.set(0);
        }
    }

    /// Task context, residual waiting: the writer drains it as the OWNER —
    /// no byte of it goes out with the lock held — then its own line, in
    /// order, and gives the console and the line lock back.
    #[test]
    fn a_task_writer_drains_a_residual_with_the_lock_released() {
        let lock = HostLock::<8192>::new();
        let residual = leave_residual(&lock, 60); // 60 x 51 B = 3 KiB
        let w = MaskedWire::new(&lock);
        let own = kern_line(1, 0);
        w.task_line(&own);
        let mut expected = residual.clone();
        expected.extend_from_slice(&own);
        assert_eq!(w.wire.text().as_bytes(), &expected[..]);
        assert_eq!(w.max_masked_run.get(), 0, "residual bytes went out with the lock held");
        let st = lock.0.lock().unwrap();
        assert!(!st.is_owned() && !st.has_residual());
        assert!(lock.1.try_lock().is_ok(), "the line lock leaked");
    }

    /// Interrupt context (or a task that cannot take the line lock): it may
    /// not own the console. At most one `DRAIN_CHUNK` of the residual goes
    /// out in its hold, its own line is deferred BEHIND the rest, and the
    /// next task-context writer drains everything in order.
    #[test]
    fn an_isr_writer_helps_with_one_chunk_and_defers() {
        let lock = HostLock::<8192>::new();
        let residual = leave_residual(&lock, 60);
        let w = MaskedWire::new(&lock);
        let isr = kern_line(2, 0);
        w.isr_line(&isr);
        assert_eq!(w.wire.text().as_bytes(), &residual[..DRAIN_CHUNK], "not exactly one chunk of help");
        assert!(w.max_masked_run.get() <= DRAIN_CHUNK);
        assert!(!lock.0.lock().unwrap().is_owned(), "an interrupt handler took the console");
        let own = kern_line(1, 0);
        w.task_line(&own);
        let mut expected = residual.clone();
        expected.extend_from_slice(&isr);
        expected.extend_from_slice(&own);
        assert_eq!(w.wire.text().as_bytes(), &expected[..]);
        assert!(w.max_masked_run.get() <= DRAIN_CHUNK);
    }

    /// The line lock is busy (a ring-3 writer between its budget-limited
    /// release and its unlock): a task writer does not wait for it — it
    /// helps and defers, like an interrupt handler.
    #[test]
    fn a_task_writer_that_cannot_take_the_line_lock_does_not_wait() {
        let lock = HostLock::<8192>::new();
        let residual = leave_residual(&lock, 60);
        let w = MaskedWire::new(&lock);
        let own = kern_line(1, 0);
        {
            let _ring3 = lock.1.lock().unwrap();
            w.task_line(&own);
            assert_eq!(w.wire.text().as_bytes(), &residual[..DRAIN_CHUNK]);
            assert!(!lock.0.lock().unwrap().is_owned());
        }
        w.task_line(b"");
        let mut expected = residual.clone();
        expected.extend_from_slice(&own);
        assert_eq!(w.wire.text().as_bytes(), &expected[..]);
    }

    /// While a kernel writer drains as the owner it IS the owner: an
    /// interrupt-context line is deferred and comes out after the writer's
    /// own line, and a ring-3 writer cannot take the console (it would have
    /// to take the line lock the kernel writer holds).
    #[test]
    fn a_draining_kernel_writer_owns_the_console_like_ring3() {
        let lock = HostLock::<8192>::new();
        let residual = leave_residual(&lock, 4);
        let wire = Wire::default();
        let isr = kern_line(2, 0);
        let own = kern_line(1, 0);
        let mut fired = false;
        kernel_print(&lock, true, || lock.1.try_lock().ok(), no_wait(), &mut |b: &[u8]| {
            if !fired {
                fired = true;
                let mut st = lock.0.try_lock().expect("lock held across wire time");
                assert!(st.is_owned(), "draining without ownership");
                assert!(lock.1.try_lock().is_err(), "a ring-3 writer could take the console now");
                st.kernel_write(&isr, &mut |_: &[u8]| panic!("owned: must defer"));
            }
            wire.put_slow(b);
        }, &mut |sink: &mut dyn FnMut(&[u8])| sink(&own));
        // The interrupt fired during the drain of the residual, so its line
        // is drained right after it: before the writer's own line, which
        // goes out only once the buffer was seen empty.
        let mut expected = residual.clone();
        expected.extend_from_slice(&isr);
        expected.extend_from_slice(&own);
        assert_eq!(wire.text().as_bytes(), &expected[..]);
        assert!(!lock.0.lock().unwrap().is_owned());
    }

    /// Kernel printers faster than the wire while a task writer drains (one
    /// 51-byte line per 32 wire bytes; the 16 KiB buffer never overflows):
    /// its ONE budget runs out, and it must return with its own line
    /// deferred behind the residual (never ahead of older kernel lines), the
    /// console and the line lock released.
    #[test]
    fn a_draining_kernel_writer_returns_under_a_flood_and_keeps_order() {
        let lock = HostLock::<16384>::new();
        leave_residual(&lock, 1);
        let wire = Wire::default();
        let produced = std::cell::Cell::new(1usize);
        let sent = std::cell::Cell::new(0usize);
        let own = b"[K1] k=000000 kernel-line-payload-abcdefghij KEND\n".to_vec();
        kernel_print(&lock, true, || lock.1.try_lock().ok(), no_wait(), &mut |b: &[u8]| {
            for &c in b {
                wire.put_slow(&[c]);
                sent.set(sent.get() + 1);
                if sent.get() % 32 == 0 {
                    let mut st = lock.0.try_lock().expect("lock held across wire time");
                    st.kernel_write(&kern_line(0, produced.get()), &mut |_: &[u8]| panic!("owned: must defer"));
                    produced.set(produced.get() + 1);
                }
            }
        }, &mut |sink: &mut dyn FnMut(&[u8])| sink(&own));
        assert!(!wire.text().contains("[K1]"), "own line went out ahead of older deferred lines");
        {
            let st = lock.0.lock().unwrap();
            assert!(!st.is_owned() && st.has_residual());
        }
        assert!(lock.1.try_lock().is_ok(), "the line lock leaked");
        lock.kernel_line(&wire, b"");
        let text = wire.text();
        let k1 = text.find("[K1]").expect("own line lost");
        // Every [K0] line produced before the call returned precedes it.
        assert!(!text[k1..].contains("[K0]"), "a K0 line produced earlier came out after [K1]");
        check_wire(&text, 0, &[produced.get(), 1]);
        assert_eq!(dropped_lines(&text), 0, "the buffer was sized not to overflow");
    }

    /// The kernel shell's key echo (`uart::putc_locked`, one byte, task
    /// context): on the wire at once while nobody owns the console; while
    /// ring 3 owns it, deferred and out right after the ring-3 line instead
    /// of spliced into it.
    #[test]
    fn a_shell_echo_is_immediate_unless_the_console_is_owned() {
        let lock = HostLock::<256>::new();
        let wire = Wire::default();
        lock.kernel_line(&wire, b"a");
        assert_eq!(wire.text(), "a", "an unowned echo was not immediate");
        let mut fired = false;
        owner_write(&lock, b"[R] line\n", &mut |b: &[u8]| {
            let (x, y) = b.split_at(3);
            wire.put_slow(x);
            if !fired {
                fired = true;
                lock.isr_line(&wire, b"b"); // the shell task on another hart
                lock.kernel_line(&wire, b"c");
            }
            wire.put_slow(y);
        }, &mut |b: &[u8]| wire.put_slow(b));
        assert_eq!(wire.text(), "a[R] line\nbc");
    }

    // ── Idle drain, and no takeover under a spinlock ────

    /// A residual with no later writer (a quiet system): the idle loop's
    /// drain, gated on the lock-free `stranded` read, puts it on the wire as
    /// the owner (lock released between chunks) and leaves nothing behind.
    #[test]
    fn the_idle_loop_drains_a_stranded_residual() {
        let lock = HostLock::<8192>::new();
        let residual = leave_residual(&lock, 60);
        let stranded = lock.0.lock().unwrap().stranded();
        assert!(stranded, "a released residual must read as stranded");
        let w = MaskedWire::new(&lock);
        idle_drain(&lock, stranded, || lock.1.try_lock().ok(), &mut |b: &[u8]| w.put(b));
        assert_eq!(w.wire.text().as_bytes(), &residual[..], "the stranded line stayed stranded");
        assert_eq!(w.max_masked_run.get(), 0, "the idle drain wrote with the lock held");
        let st = lock.0.lock().unwrap();
        assert!(!st.stranded() && !st.is_owned());
        assert!(lock.1.try_lock().is_ok(), "the line lock leaked");
    }

    /// Nothing stranded: the idle pass touches no lock at all (the kernel's
    /// hot idle path is one relaxed load).
    #[test]
    fn the_idle_drain_takes_no_lock_when_nothing_is_stranded() {
        let lock = HostLock::<256>::new();
        let _held = lock.0.lock().unwrap(); // any lock attempt would deadlock
        let _line = lock.1.lock().unwrap();
        idle_drain(&lock, false, || -> Option<()> { panic!("tried the line lock") }, &mut |_: &[u8]| panic!("wrote"));
    }

    /// Owned is not stranded: while a writer owns the console it is the one
    /// draining, so the idle loop must not read that residual as stranded.
    #[test]
    fn an_owned_residual_is_not_stranded() {
        let lock = HostLock::<256>::new();
        let mut st = lock.0.lock().unwrap();
        st.take();
        st.kernel_write(b"deferred\n", &mut |_: &[u8]| panic!("owned: must defer"));
        assert!(st.has_residual() && !st.stranded());
    }

    /// A task-context writer that holds a spinlock (preemption depth > 0)
    /// must not take the console over: that would hold the spinlock across a
    /// preemptible drain. It helps with one chunk and defers, like an
    /// interrupt handler.
    #[test]
    fn a_writer_under_a_spinlock_does_not_take_over() {
        assert!(may_own(true, 0, false));
        assert!(!may_own(false, 0, false), "interrupt context may not own");
        assert!(!may_own(true, 1, false), "a spinlock holder may not own");
        let lock = HostLock::<8192>::new();
        let residual = leave_residual(&lock, 60);
        let w = MaskedWire::new(&lock);
        let own = kern_line(1, 0);
        let depth = 1; // inside a SpinLock critical section
        kernel_print(&lock, may_own(true, depth, false), || lock.1.try_lock().ok(), no_wait(), &mut |b: &[u8]| w.put(b), &mut |sink: &mut dyn FnMut(&[u8])| sink(&own));
        assert_eq!(w.wire.text().as_bytes(), &residual[..DRAIN_CHUNK], "a spinlock holder drained past one chunk");
        assert!(!lock.0.lock().unwrap().is_owned(), "a spinlock holder took the console");
    }

    // ── The wire is a TX ring that can be full ────────────────────
    //
    // Under the UART lock a kernel writer may not wait for the UART, so the
    // kernel's wire takes only what its TX ring has room for (`Wire::put`)
    // and the rest is deferred here, as if the console were owned.

    /// A TX ring with `free` bytes of room: `put` takes a prefix.
    struct RingWire {
        out: Vec<u8>,
        free: usize,
    }

    impl super::console_defer::Wire for RingWire {
        fn put(&mut self, b: &[u8]) -> usize {
            let n = b.len().min(self.free);
            self.out.extend_from_slice(&b[..n]);
            self.free -= n;
            n
        }
        fn fits(&self, b: &[u8]) -> bool {
            b.len() <= self.free
        }
        fn room(&self) -> usize {
            self.free
        }
    }

    impl Outlet<()> for RingWire {
        fn held(&mut self, _: &mut (), f: &mut dyn FnMut(&mut dyn super::console_defer::Wire)) {
            f(self)
        }
        fn put_all(&mut self, b: &[u8]) {
            self.out.extend_from_slice(b);
        }
    }

    fn drain_all<const N: usize>(st: &mut ConsoleDefer<N>, w: &mut RingWire) {
        for _ in 0..10_000 {
            if !st.has_residual() {
                return;
            }
            // Room for the longest drop report (`DROP_MARKER_MAX`).
            w.free = 128;
            st.help(w);
        }
        panic!("residual never drained");
    }

    /// Less room than `LINE_RESERVE`: the whole line waits (nothing of it
    /// reaches the ring), and a later line goes behind it.
    #[test]
    fn a_line_with_no_room_to_start_is_deferred_whole() {
        let mut st = ConsoleDefer::<4096>::new();
        let mut w = RingWire { out: Vec::new(), free: LINE_RESERVE - 1 };
        let a = kern_line(1, 1);
        let b = kern_line(2, 2);
        st.kernel_line(&mut w, &mut |sink: &mut dyn FnMut(&[u8])| { sink(&a[..10]); sink(&a[10..]) });
        assert!(w.out.is_empty(), "a line started on a ring without LINE_RESERVE room");
        assert_eq!(st.len(), a.len());
        assert!(st.stranded(), "a deferred line nobody owns must read as stranded");
        w.free = 4096;
        st.kernel_line(&mut w, &mut |sink: &mut dyn FnMut(&[u8])| sink(&b));
        // `help` put one chunk of the residual out first; `b` went behind it.
        drain_all(&mut st, &mut w);
        assert_eq!(w.out, [a.clone(), b.clone()].concat());
    }

    /// A line longer than the room left: its head goes to the ring, its tail
    /// is deferred, and the next writer's line lands after the tail — never
    /// inside the first line.
    #[test]
    fn a_line_that_overruns_the_ring_continues_from_the_buffer_in_order() {
        let mut st = ConsoleDefer::<4096>::new();
        let long: Vec<u8> = [b"[LONG] ".as_slice(), &[b'x'; 400], b" END\n".as_slice()].concat();
        let next = kern_line(3, 3);
        let mut w = RingWire { out: Vec::new(), free: LINE_RESERVE + 10 };
        st.kernel_line(&mut w, &mut |sink: &mut dyn FnMut(&[u8])| { sink(&long[..7]); sink(&long[7..]) });
        assert_eq!(w.out.len(), LINE_RESERVE + 10, "the head did not fill the ring");
        assert_eq!(st.len(), long.len() - (LINE_RESERVE + 10));
        st.kernel_line(&mut w, &mut |sink: &mut dyn FnMut(&[u8])| sink(&next));
        drain_all(&mut st, &mut w);
        assert_eq!(w.out, [long.clone(), next.clone()].concat());
    }

    /// A drop report goes out whole or waits: with no room for it, it stays
    /// owed and the next line is deferred; once there is room both come out,
    /// the report whole.
    #[test]
    fn a_drop_report_without_room_waits_whole() {
        let mut st = ConsoleDefer::<16>::new();
        st.take();
        st.kernel_write(b"0123456789ABCDE\n", &mut |_: &[u8]| {}); // exactly full
        st.kernel_write(b"dropped-line\n", &mut |_: &[u8]| {});    // dropped
        let mut w = RingWire { out: Vec::new(), free: 4096 };
        let mut out = [0u8; 16];
        assert_eq!(st.owner_step(&mut out), Step::Bytes(16));
        st.release();
        assert!(st.has_residual(), "the drop report must still be owed");
        // No room for the report: it may not go out in part.
        w.free = 10;
        st.kernel_write(b"after\n", &mut w);
        assert!(w.out.is_empty(), "part of a drop report reached the wire");
        st.help(&mut w); // "after\n" (6 of the 10)
        st.help(&mut w); // the report: 4 bytes of room, so nothing
        assert_eq!(w.out, b"after\n", "part of a drop report reached the wire");
        drain_all(&mut st, &mut w);
        let text = String::from_utf8(w.out.clone()).unwrap();
        // Deferred bytes first, the report once the buffer is empty (the
        // protocol's order) — and the report in one piece.
        assert_eq!(text, "after\n[CONSOLE] dropped 13 kernel bytes (1 lines) while ring 3 held the console\n");
    }

    /// A lock with a queue under it, as the UART lock has its TX ring.
    struct QueueLock(Mutex<(ConsoleDefer<4096>, Vec<u8>)>);

    impl DeferLock<4096> for QueueLock {
        type Queue = Vec<u8>;
        fn with<R>(&self, f: impl FnOnce(&mut ConsoleDefer<4096>, &mut Vec<u8>) -> R) -> R {
            let mut held = self.0.lock().unwrap();
            let (st, queue) = &mut *held;
            f(st, queue)
        }
    }

    /// What went out with the lock released.
    struct Unlocked(Vec<u8>);

    impl Outlet<Vec<u8>> for Unlocked {
        fn held(&mut self, q: &mut Vec<u8>, f: &mut dyn FnMut(&mut dyn super::console_defer::Wire)) {
            f(&mut |b: &[u8]| q.extend_from_slice(b))
        }
        fn put_all(&mut self, b: &[u8]) {
            self.0.extend_from_slice(b);
        }
    }

    /// A line in one hold goes into the queue of that hold. An owner, with the lock released, never touches it.
    #[test]
    fn a_hold_lends_its_queue() {
        let lock = QueueLock(Mutex::new((ConsoleDefer::new(), Vec::new())));
        let mut out = Unlocked(Vec::new());
        let print = |out: &mut Unlocked, line: &[u8]| {
            kernel_print(&lock, true, || Some(()), no_wait(), out, &mut |sink: &mut dyn FnMut(&[u8])| sink(line))
        };
        print(&mut out, b"held\n");
        assert_eq!((lock.0.lock().unwrap().1.as_slice(), out.0.as_slice()), (&b"held\n"[..], &b""[..]));
        {
            let mut held = lock.0.lock().unwrap();
            let st = &mut held.0;
            st.take();
            st.kernel_write(b"left\n", &mut |_: &[u8]| {});
            st.release();
        }
        print(&mut out, b"owner\n");
        assert_eq!((lock.0.lock().unwrap().1.as_slice(), out.0.as_slice()), (&b"held\n"[..], &b"left\nowner\n"[..]));
    }

    // ── A real-time caller only appends ──────────────────────
    //
    // `BandWire` is the kernel's wire for an RT caller (`uart::kernel_emit`);
    // its `on_wait` is the dev check `RT_CONSOLE_WIRE_CHECK`, counted here.

    thread_local! {
        static RT_WAITS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }
    fn count_rt_wait() {
        RT_WAITS.with(|c| c.set(c.get() + 1));
    }
    fn rt_waits() -> usize {
        RT_WAITS.with(|c| c.get())
    }

    /// One kernel line from task context with a residual waiting: `rt` is the
    /// classification the kernel feeds `may_own`. Returns (did it try the
    /// line lock, waits for the wire, the ring after the call).
    fn residual_then_line(rt: bool) -> (bool, usize, RingWire, HostLock<8192>, Vec<u8>, Vec<u8>) {
        RT_WAITS.with(|c| c.set(0));
        let lock = HostLock::<8192>::new();
        let residual = leave_residual(&lock, 60);
        let mut ring = RingWire { out: Vec::new(), free: 1 << 20 };
        let own = kern_line(9, 0);
        let tried = std::cell::Cell::new(false);
        {
            let mut w = BandWire { inner: &mut ring, queued: true, on_wait: count_rt_wait };
            kernel_print(
                &lock,
                may_own(true, 0, rt),
                || { tried.set(true); lock.1.try_lock().ok() },
                no_wait(),
                &mut w,
                &mut |sink: &mut dyn FnMut(&[u8])| sink(&own),
            );
        }
        (tried.get(), rt_waits(), ring, lock, residual, own)
    }

    /// The RT caller neither takes the console over nor waits for the wire:
    /// it helps with one chunk into the ring (a copy) and appends its line
    /// behind the residual, and a later non-RT drain puts it all out in order.
    #[test]
    fn an_rt_writer_never_owns_nor_waits_for_the_wire() {
        let (tried, waits, mut ring, lock, residual, own) = residual_then_line(true);
        assert!(!tried, "an RT writer tried the line lock (took the console over)");
        assert_eq!(waits, 0, "an RT writer waited for the wire");
        assert_eq!(ring.out.len(), DRAIN_CHUNK, "an RT writer moved more than one chunk");
        let mut st = lock.0.lock().unwrap();
        assert!(!st.is_owned() && st.stranded(), "the RT line must wait for a non-RT drain");
        drain_all(&mut st, &mut ring);
        assert_eq!(ring.out, [residual, own].concat(), "order lost behind the RT append");
    }

    /// The discriminating side of the check: the same call classified non-RT
    /// (as the kernel treats a non-RT caller) owns the console
    /// and waits for the wire — exactly where the dev check fires.
    #[test]
    fn a_non_rt_writer_in_the_same_state_does_wait_for_the_wire() {
        let (tried, waits, ring, _lock, residual, own) = residual_then_line(false);
        assert!(tried, "the non-RT writer did not take the console over");
        assert!(waits > 0, "the wire-wait check would not have fired");
        assert_eq!(ring.out, [residual, own].concat());
    }

    /// No TX interrupt yet (a synchronous wire: early boot): the RT
    /// line is not written at all in the caller's time — it is deferred
    /// whole — and the idle drain (a non-RT context) puts it out.
    #[test]
    fn an_rt_line_on_a_synchronous_wire_is_deferred_for_a_non_rt_drain() {
        RT_WAITS.with(|c| c.set(0));
        let lock = HostLock::<4096>::new();
        let line = kern_line(7, 1);
        let mut sync_wire = |_: &[u8]| panic!("an RT caller wrote to a synchronous wire");
        {
            let mut w = BandWire { inner: &mut sync_wire, queued: false, on_wait: count_rt_wait };
            kernel_print(&lock, may_own(true, 0, true), || -> Option<()> { panic!("tried the line lock") }, no_wait(),
                         &mut w, &mut |sink: &mut dyn FnMut(&[u8])| sink(&line));
        }
        assert_eq!(rt_waits(), 0);
        let stranded = lock.0.lock().unwrap().stranded();
        assert!(stranded);
        let w = MaskedWire::new(&lock);
        idle_drain(&lock, stranded, || lock.1.try_lock().ok(), &mut |b: &[u8]| w.put(b));
        assert_eq!(w.wire.text().as_bytes(), &line[..]);
    }

    /// Overflow: an RT writer facing a full buffer and a full ring drops
    /// whole lines and counts them; it never waits.
    #[test]
    fn an_rt_writer_drops_whole_lines_when_full_never_waits() {
        RT_WAITS.with(|c| c.set(0));
        let lock = HostLock::<512>::new();
        let mut ring = RingWire { out: Vec::new(), free: 0 };
        for n in 0..40 {
            let l = kern_line(5, n);
            let mut w = BandWire { inner: &mut ring, queued: true, on_wait: count_rt_wait };
            kernel_print(&lock, may_own(true, 0, true), || -> Option<()> { panic!("tried the line lock") }, no_wait(),
                         &mut w, &mut |sink: &mut dyn FnMut(&[u8])| sink(&l));
        }
        assert_eq!(rt_waits(), 0, "an RT writer waited on a full console");
        let mut st = lock.0.lock().unwrap();
        assert!(st.total_dropped_lines() > 0, "lines past the buffer were not counted");
        drain_all(&mut st, &mut ring);
        let text = String::from_utf8(ring.out.clone()).unwrap();
        assert!(dropped_lines(&text) > 0, "no drop report reached the wire");
        for l in text.lines() {
            assert!(l.ends_with("KEND") || l.starts_with("[CONSOLE] dropped "), "a cut line: {l:?}");
        }
    }

    /// XC: the console is owned (a ring-3 writer between its lines) and the
    /// buffer has less than `LINE_RESERVE` free. A task-context kernel line
    /// that may wait (`wait`) blocks on the line lock and goes out after the
    /// owner's release; one that may not appends and is dropped, counted.
    /// Returns (lines dropped, wire text, whether the writer waited).
    fn full_buffer_then_task_line(wait: bool) -> (u32, String, bool) {
        let lock = Arc::new(HostLock::<512>::new());
        let wire = Arc::new(Wire::default());
        let waiting = Arc::new(AtomicBool::new(false));
        let line_guard = lock.1.lock().unwrap();
        assert!(!lock.0.lock().unwrap().take());
        let mut fillers = Vec::new();
        let mut n = 0;
        while lock.0.lock().unwrap().free() >= LINE_RESERVE {
            let l = kern_line(3, n);
            lock.0.lock().unwrap().kernel_write(&l, &mut |_: &[u8]| panic!("owned: must defer"));
            fillers.push(l);
            n += 1;
        }
        assert_eq!(lock.0.lock().unwrap().total_dropped_lines(), 0, "the fill itself dropped");
        let own: Vec<u8> = format!("[T] task-context line {} KEND\n", "x".repeat(200)).into_bytes();
        let t = {
            let (lock, wire, waiting, own) = (lock.clone(), wire.clone(), waiting.clone(), own.clone());
            std::thread::spawn(move || {
                let mut put = |b: &[u8]| wire.put_slow(b);
                let mut emit = |sink: &mut dyn FnMut(&[u8])| sink(&own);
                if wait {
                    kernel_print(&*lock, may_own(true, 0, false), || lock.1.try_lock().ok(),
                                 Some(|| { waiting.store(true, Ordering::SeqCst); Some(lock.1.lock().unwrap()) }),
                                 &mut put, &mut emit);
                } else {
                    kernel_print(&*lock, may_own(true, 0, false), || lock.1.try_lock().ok(), no_wait(),
                                 &mut put, &mut emit);
                }
            })
        };
        if wait {
            while !waiting.load(Ordering::SeqCst) {
                std::thread::yield_now();
            }
        } else {
            while !t.is_finished() {
                std::thread::yield_now();
            }
        }
        // The owner's release: drain what was deferred, give the console back.
        owner_drain(&*lock, &mut |b: &[u8]| wire.put_slow(b), true);
        drop(line_guard);
        t.join().unwrap();
        let dropped = lock.0.lock().unwrap().total_dropped_lines();
        let text = wire.text();
        let fill = String::from_utf8(fillers.concat()).unwrap();
        assert!(text.starts_with(&fill), "the deferred lines lost their order");
        (dropped, text, waiting.load(Ordering::SeqCst))
    }

    #[test]
    fn a_task_line_that_may_wait_is_never_dropped_behind_an_owner() {
        let (dropped, text, waited) = full_buffer_then_task_line(true);
        assert!(waited, "the writer did not wait for the owner");
        assert_eq!(dropped, 0, "a task-context line was dropped");
        assert_eq!(dropped_lines(&text), 0);
        assert!(text.lines().any(|l| l.starts_with("[T] ") && l.ends_with("KEND")), "the line is missing: {text:?}");
    }

    /// The discriminating side: the same writer without the wait (gate
    /// canary `console-drop`, and every caller that may not sleep) drops it.
    #[test]
    fn the_same_line_without_the_wait_is_dropped_and_counted() {
        let (dropped, text, waited) = full_buffer_then_task_line(false);
        assert!(!waited);
        assert_eq!(dropped, 1, "the overflow was not counted");
        assert!(!text.contains("[T] "), "a dropped line reached the wire");
        assert_eq!(dropped_lines(&text), 1, "no drop report");
    }

    #[test]
    fn only_a_writer_that_may_own_and_holds_no_mutex_may_wait() {
        assert!(may_wait(true, false));
        assert!(!may_wait(true, true));
        assert!(!may_wait(false, false));
        assert!(!may_wait(may_own(true, 0, true), false), "an RT caller never waits");
        assert!(!may_wait(may_own(false, 0, false), false), "an interrupt handler never waits");
    }
}

// ── ratelimit.rs: console report rate limit (LOGLEVEL) ─────────────
#[allow(dead_code, reason = "The host harness exercises a subset of the imported driver or platform module")] // only the test module calls it
#[path = "../../../../crates/drivers/console/src/ratelimit.rs"]
mod ratelimit;

#[cfg(test)]
mod ratelimit_tests {
    use super::ratelimit::RateLimit;

    const HZ: u64 = 10_000_000; // QEMU riscv64's 10 MHz

    #[test]
    fn a_burst_then_silence_then_the_count() {
        let rl = RateLimit::new(3, 5);
        let t0 = 7 * HZ;
        for _ in 0..3 {
            assert_eq!(rl.check_at(t0, HZ), Some(0));
        }
        // Past the burst, inside the window: suppressed, counted.
        for i in 1..=4u64 {
            assert_eq!(rl.check_at(t0 + i, HZ), None);
        }
        // Still inside the 5 s window one tick before its end.
        assert_eq!(rl.check_at(t0 + 5 * HZ - 1, HZ), None);
        // A new window: prints, and reports the five it dropped.
        assert_eq!(rl.check_at(t0 + 5 * HZ, HZ), Some(5));
        // The count was handed over once.
        assert_eq!(rl.check_at(t0 + 5 * HZ + 1, HZ), Some(0));
    }

    #[test]
    fn the_first_report_at_tick_zero_opens_a_window() {
        let rl = RateLimit::new(1, 5);
        assert_eq!(rl.check_at(0, HZ), Some(0));
        assert_eq!(rl.check_at(1, HZ), None);
        // Stamped 1, not 0 ("no window yet"): the window ends a tick later.
        assert_eq!(rl.check_at(5 * HZ, HZ), None);
        assert_eq!(rl.check_at(5 * HZ + 1, HZ), Some(2));
    }

    #[test]
    fn a_zero_burst_prints_nothing_and_counts_everything() {
        let rl = RateLimit::new(0, 5);
        assert_eq!(rl.check_at(HZ, HZ), None);
        assert_eq!(rl.check_at(10 * HZ, HZ), None);
    }
}

// ── timer_arm.rs: the next timer event (one-shot timer mode) ──────
//
// `timebase` programs the comparator; `timer_arm.rs` decides the instant. The
// two cases: a busy hart whose comparator holds the next tick
// must move it when a task blocks on an earlier deadline, and the tick handler
// must program the nearest sleeper when it is earlier than the next tick (the
// aarch64 handler programmed `now + period` unconditionally).
#[allow(dead_code, reason = "The host harness exercises a subset of the imported driver or platform module")] // only the test module calls it
#[path = "../../../../crates/core/time/src/timer_arm.rs"]
mod timer_arm;

#[cfg(test)]
mod timer_arm_tests {
    use super::timer_arm::*;

    const PERIOD: u64 = 100_000; // 10 ms at QEMU's 10 MHz
    const KEEPALIVE: u64 = 1_000_000; // 100 ms
    const CEILING: u64 = 600_000_000; // 60 s

    fn ev(now: u64, nearest: Option<u64>, cap: Cap) -> u64 {
        next_event(now, nearest, cap, PERIOD, KEEPALIVE, CEILING)
    }

    #[test]
    fn busy_hart_programs_the_earlier_of_sleeper_and_tick() {
        assert_eq!(ev(1_000, None, Cap::Busy), 1_000 + PERIOD);
        // A sleeper 1 ms out on a 10 ms tick: the sleeper, not the tick.
        assert_eq!(ev(1_000, Some(11_000), Cap::Busy), 11_000);
        // A sleeper past the tick: the tick (preemption still fires).
        assert_eq!(ev(1_000, Some(1_000 + PERIOD + 1), Cap::Busy), 1_000 + PERIOD);
        // Equal: either is the same instant.
        assert_eq!(ev(1_000, Some(1_000 + PERIOD), Cap::Busy), 1_000 + PERIOD);
    }

    #[test]
    fn idle_hart0_keeps_the_keepalive_cap() {
        assert_eq!(ev(5, None, Cap::IdleKeepalive), 5 + KEEPALIVE);
        assert_eq!(ev(5, Some(5 + KEEPALIVE + 1), Cap::IdleKeepalive), 5 + KEEPALIVE);
        assert_eq!(ev(5, Some(50), Cap::IdleKeepalive), 50);
    }

    #[test]
    fn idle_other_hart_has_no_periodic_cap() {
        // Nearest sleeper wins even far past the busy period and the keepalive.
        assert_eq!(ev(5, Some(5 + 10 * KEEPALIVE), Cap::IdleCeiling), 5 + 10 * KEEPALIVE);
        // ... even past the ceiling: the ceiling is only for "nothing sleeps".
        assert_eq!(ev(5, Some(5 + 2 * CEILING), Cap::IdleCeiling), 5 + 2 * CEILING);
        assert_eq!(ev(5, None, Cap::IdleCeiling), 5 + CEILING);
    }

    #[test]
    fn caps_saturate_instead_of_overflowing() {
        // The suite builds with overflow-checks on, like the kernel: a plain
        // `now + period` here would panic the test.
        assert_eq!(ev(u64::MAX - 1, None, Cap::Busy), u64::MAX);
        assert_eq!(ev(u64::MAX - 1, None, Cap::IdleKeepalive), u64::MAX);
        assert_eq!(ev(u64::MAX - 1, None, Cap::IdleCeiling), u64::MAX);
        assert_eq!(ev(u64::MAX - 1, Some(7), Cap::Busy), 7);
    }

    #[test]
    fn a_block_moves_the_comparator_only_when_strictly_earlier() {
        let programmed = 1_000 + PERIOD;
        assert!(earlier_than_programmed(programmed, 11_000));
        assert!(!earlier_than_programmed(programmed, programmed));
        assert!(!earlier_than_programmed(programmed, programmed + 1));
        // A deadline already past is earlier: programming it fires at once.
        assert!(earlier_than_programmed(programmed, 1));
    }

    #[test]
    fn a_hart_that_never_armed_is_left_alone() {
        assert!(!earlier_than_programmed(NOT_ARMED, 1));
        assert!(!earlier_than_programmed(NOT_ARMED, u64::MAX));
    }

    /// The sequence the LAT row measures, on a hart that never goes idle:
    /// tick armed, a 1 ms sleeper blocks, its deadline fires, the handler
    /// re-arms. Each comparator value is the one the code computes.
    #[test]
    fn busy_hart_sequence_wakes_on_the_deadline_not_the_tick() {
        let mut programmed = ev(0, None, Cap::Busy); // boot: first tick
        assert_eq!(programmed, PERIOD);
        let d = 10_000; // block at t=0 on a 1 ms deadline
        if earlier_than_programmed(programmed, d) {
            programmed = d;
        }
        assert_eq!(programmed, d, "the block left the comparator on the tick");
        // The interrupt at d wakes the sleeper; nothing else sleeps.
        programmed = ev(d, None, Cap::Busy);
        assert_eq!(programmed, d + PERIOD);
        // The woken task blocks again 1 ms later.
        let d2 = 2 * d;
        assert!(earlier_than_programmed(programmed, d2));
    }

    /// Hart 0's idle keepalive exists only with a watchdog armed, at
    /// timeout / KEEPALIVES_PER_TIMEOUT, and always leaves that many feeds
    /// inside one timeout.
    #[test]
    fn keepalive_follows_the_armed_watchdog() {
        assert_eq!(keepalive_us(0), None);
        assert_eq!(KEEPALIVES_PER_TIMEOUT, 4);
        assert_eq!(keepalive_us(500), Some(125_000));
        assert_eq!(keepalive_us(1), Some(250));
        assert_eq!(keepalive_us(u32::MAX), Some(u32::MAX as u64 * 1000 / 4));
        for t in [1u32, 3, 100, 500, 999, 10_000, 600_000] {
            let k = keepalive_us(t).unwrap();
            assert!(k * KEEPALIVES_PER_TIMEOUT <= t as u64 * 1000);
            assert!(k > 0);
        }
    }
}

// The one owner of console input. Real code, pulled in.
#[allow(dead_code, reason = "The host harness exercises a subset of the imported driver or platform module")]
#[path = "../../../../crates/drivers/console/src/console_rx.rs"]
mod console_rx;

#[cfg(test)]
mod console_rx_owner {
    use super::console_rx::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    /// **Canary** `console-unread-image-canary`: a failed medium hands over the machine.
    #[test]
    fn unread_shell_opens_no_recovery() {
        assert!(!recovery_may_take(ConsoleImage::Unreadable, false));
        assert!(!recovery_may_take(ConsoleImage::Unreadable, true), "the wait changes nothing");
        assert!(recovery_may_take(ConsoleImage::Absent, false));
        assert!(!recovery_may_take(ConsoleImage::Present, false));
        assert!(recovery_may_take(ConsoleImage::Present, true));
    }

    #[test]
    fn the_first_claim_wins_and_the_second_is_refused() {
        let o = RxOwner::new();
        assert_eq!(o.claim(42), Claim::Got);
        assert_eq!(o.claim(42), Claim::Already);
        assert_eq!(o.claim(RX_OWNER_KERNEL), Claim::Busy(42), "the recovery console must not read");
        assert_eq!(o.claim(43), Claim::Busy(42));
        assert_eq!(o.owner(), 42);
    }

    #[test]
    fn only_the_owner_releases_and_then_anyone_may_claim() {
        let o = RxOwner::new();
        o.claim(42);
        assert!(!o.release(43), "a task that does not own input cannot release it");
        assert_eq!(o.owner(), 42);
        assert!(o.release(42), "the owner's exit releases it");
        assert_eq!(o.owner(), RX_OWNER_NONE);
        assert_eq!(o.claim(RX_OWNER_KERNEL), Claim::Got);
        assert!(!o.release(RX_OWNER_NONE));
    }

    /// **Two readers never both own input**, raced on threads.
    ///
    /// **Canary.** Make `claim` a plain store: more than one thread reports
    /// `Got`.
    #[test]
    fn concurrent_claims_have_exactly_one_winner() {
        for _ in 0..200 {
            let o = Arc::new(RxOwner::new());
            let won = Arc::new(AtomicUsize::new(0));
            let hs: Vec<_> = (1..=8u32)
                .map(|t| {
                    let (o, won) = (o.clone(), won.clone());
                    std::thread::spawn(move || {
                        if o.claim(t) == Claim::Got {
                            won.fetch_add(1, Ordering::SeqCst);
                        }
                    })
                })
                .collect();
            for h in hs {
                h.join().unwrap();
            }
            assert_eq!(won.load(Ordering::SeqCst), 1);
        }
    }

    /// Only the owner lends, one lend at a time, the lendee's exit
    /// ends it, and an owner that goes takes its lend with it.
    #[test]
    fn only_the_owner_lends_and_the_lend_ends_with_either() {
        let o = RxOwner::new();
        assert!(!o.lend(7, 9), "nobody owns input yet");
        assert_eq!(o.claim(7), Claim::Got);
        assert!(!o.lend(8, 9), "not the owner");
        assert!(!o.lend(7, 0), "TID 0 is no task");
        assert!(o.lend(7, 9));
        assert_eq!(o.lendee(), 9);
        assert!(!o.lend(7, 10), "one lend at a time");
        assert!(!o.end_lend(10));
        assert!(o.end_lend(9));
        assert_eq!(o.lendee(), 0);
        assert!(o.lend(7, 11));
        assert!(o.release(7));
        assert_eq!(o.lendee(), 0, "the owner's exit ends its lend");
    }
}

/// The buzzer chip logic both hosts run
/// (`crates/drivers/buzzer`), against a recording PWM channel, through the
/// `Buzzer` interface both hosts serve.
#[cfg(test)]
mod buzzer_chip {
    use azos_buzzer::{Driver, Pwm, DUTY_PCT, MAX_FREQ_HZ, TONE_ALERT};
    use azos_devif::{outcome, Buzzer, Out};

    #[derive(Default)]
    struct Rec {
        period_ns: u32,
        duty_pct: u32,
        enabled: bool,
        refuse: bool,
    }

    impl Pwm for Rec {
        fn set_period_ns(&mut self, p: u32) -> bool { self.period_ns = p; !self.refuse }
        fn set_duty_pct(&mut self, d: u32) -> bool { self.duty_pct = d; !self.refuse }
        fn enable(&mut self) -> bool { self.enabled = true; !self.refuse }
        fn disable(&mut self) -> bool { self.enabled = false; !self.refuse }
    }

    fn driver() -> Driver<Rec> {
        Driver::new(Rec::default())
    }

    const OK: Out<()> = Out { code: outcome::OK, value: () };

    /// What the gate's DRV1 smoke reads on the channel, in either placement:
    /// `on(440)` sets a 2272727 ns period at 50 % and enables; `off`
    /// disables; a 50 ms `tone` ends on its own once 50 ms have elapsed.
    ///
    /// **Canary.** Make `start_step` skip `set_duty_pct`: the duty assertion
    /// is red.
    #[test]
    fn on_off_and_a_timed_tone_drive_the_channel() {
        let mut d = driver();
        assert_eq!(d.on(440), OK);
        assert_eq!((d.pwm.period_ns, d.pwm.duty_pct, d.pwm.enabled), (2_272_727, DUTY_PCT, true));
        assert_eq!(d.player.park_ms(), 0, "a continuous tone is not timed");
        assert_eq!(d.off(), OK);
        assert!(!d.pwm.enabled && d.player.silent());

        assert_eq!(d.tone(1000, 50), OK);
        assert_eq!((d.pwm.period_ns, d.pwm.enabled), (1_000_000, true));
        assert_eq!(d.player.park_ms(), 50);
        d.elapse(49);
        assert!(d.pwm.enabled, "ended early");
        d.elapse(1);
        assert!(!d.pwm.enabled && d.player.silent(), "a 50 ms tone still sounding after 50 ms");
    }

    /// A pattern advances step by step, a late wake skips the steps it
    /// covers, and the clamps hold: frequency at `MAX_FREQ_HZ`, a zero
    /// frequency or duration stops.
    #[test]
    fn patterns_late_wakes_and_clamps() {
        let mut d = driver();
        assert_eq!(d.alert(), OK);
        assert!(d.pwm.enabled);
        d.elapse(80);
        assert!(!d.pwm.enabled, "the gap after the first beep");
        d.elapse(60 + 80 + 60);
        assert!(d.pwm.enabled, "a late wake lands in the third beep");
        assert_eq!(d.pwm.period_ns, 1_000_000_000 / TONE_ALERT as u32);
        d.elapse(1_000);
        assert!(d.player.silent() && !d.pwm.enabled);

        assert_eq!(d.tone(u32::MAX, 10), OK);
        assert_eq!(d.pwm.period_ns, 1_000_000_000 / MAX_FREQ_HZ as u32);
        assert_eq!(d.tone(1000, 0), OK);
        assert!(!d.pwm.enabled && d.player.silent());
        assert_eq!(d.tone(0, 50), OK);
        assert!(d.player.silent());
        assert_eq!(d.startup(), OK);
        assert_eq!(d.player.park_ms(), 120);
    }

    /// A new request replaces what is playing, and a refused register write
    /// is reported (`FAULT`), never swallowed.
    #[test]
    fn a_request_replaces_the_sound_and_a_refused_write_is_a_fault() {
        let mut d = driver();
        assert_eq!(d.on(880), OK);
        assert_eq!(d.beep(), OK);
        assert_eq!(d.pwm.period_ns, 1_000_000_000 / azos_buzzer::TONE_OK as u32, "the beep replaced the 880");
        d.pwm.refuse = true;
        assert_eq!(d.beep(), Out::err(outcome::FAULT));
    }

    /// Both hosts carry the source marker the build script generated, and
    /// it names this crate and the hash it states.
    #[test]
    fn the_source_marker_names_the_crate_and_its_hash() {
        let m = core::str::from_utf8(&azos_buzzer::SOURCE_MARKER).unwrap();
        assert_eq!(m, format!("AZOS-CHIP-SRC buzzer {:016x}", azos_buzzer::SOURCE_HASH));
    }
}

// ── ADS1115 pipelined read ────────────────────────────────────
//
// `rangefinder.rs` on a real board (this crate stands in for `azos_drv_base`, with
// `ON_QEMU` false): there is no driver, so it refuses, serves nothing and leaves a
// record of the refusal.
pub const ON_QEMU: bool = false;

#[allow(dead_code, reason = "The host harness exercises a subset of the imported driver or platform module")]
#[path = "../../../../crates/drivers/sensor/src/rangefinder.rs"]
mod rangefinder;

#[cfg(test)]
mod rangefinder_refusal {
    use super::rangefinder::*;
    use azos_decision::{Rule, Verdict};

    fn refusals(kind: u32) -> Vec<[u64; 3]> {
        let mut seen = Vec::new();
        azos_decision::for_each(|r| {
            if r.rule == Rule::Rangefinder as u8 && r.verdict == Verdict::Refuse as u8 && r.subject == kind {
                seen.push(r.n);
            }
        });
        seen
    }

    #[test]
    fn a_board_with_no_driver_records_the_refusal() {
        assert!(!us_init(4));
        assert!(!tof_init(2));
        assert_eq!(refusals(0), [[4, US_MAX as u64, 0]], "ultrasonic");
        assert_eq!(refusals(1), [[2, TOF_MAX as u64, 0]], "time of flight");
        assert_eq!((us_count(), tof_count()), (0, 0));
        assert_eq!(us_read_mm(0), None, "a distance nothing measured");
        assert_eq!(tof_read_mm(0), None, "a distance nothing measured");
    }
}

// `ads1115.rs` over `shims/bus`'s scripted chip: a conversion reads busy for
// `busy_polls` config reads. The blocking read polls through all of them; the
// pipelined one takes the conversion the previous call started and starts the
// next, never polling. One test: the driver state is one static.
#[allow(dead_code, reason = "The host harness exercises a subset of the imported driver or platform module")]
#[path = "../../../../crates/drivers/sensor/src/ads1115.rs"]
mod ads1115;

#[cfg(test)]
mod ads1115_pipeline {
    use super::ads1115::*;
    use azos_drv_bus::i2c::{ADS, HOOK};
    use std::cell::Cell;
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
    use std::sync::Mutex;
    use std::time::{Duration, Instant};

    /// The chip, the hook and the driver state are global: one test at a time.
    static SERIAL: Mutex<()> = Mutex::new(());

    fn reset(busy: u32) {
        *HOOK.lock().unwrap() = None;
        {
            let mut a = ADS.lock().unwrap();
            *a = Default::default();
            a.busy_polls = busy;
            a.result = [1000, 2000, 3000, 4000];
        }
        ads1115_init(0, ADS1115_ADDR_GND);
    }
    fn txns() -> u32 {
        core::mem::take(&mut ADS.lock().unwrap().txns)
    }
    fn set_left(n: u32) {
        ADS.lock().unwrap().left = n;
    }

    #[test]
    fn the_pipelined_read_never_polls_and_lags_one_call() {
        let _s = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        // The blocking read: start, then poll through the busy reads.
        reset(500);
        assert_eq!(ads1115_read_raw(0), Some(1000));
        let blocking = txns();
        assert!(blocking > 500, "the blocking read polls: {blocking} transactions");

        // Pipelined: the first call has nothing yet and only starts.
        reset(500);
        assert_eq!(ads1115_read_raw_pipelined(0), None, "no conversion was in flight");
        assert_eq!(txns(), 1, "the first call is the start alone");
        // A period later the conversion is done: ready bit, result, next
        // start: three transactions, no polling.
        set_left(0);
        assert_eq!(ads1115_read_raw_pipelined(0), Some(1000));
        assert_eq!(txns(), 3);
        // Not done yet when called: no value, no wait, the next one started.
        set_left(5);
        assert_eq!(ads1115_read_raw_pipelined(0), None);
        assert!(txns() <= 3);
        // A blocking read of another channel in between replaces the
        // pipelined conversion: the next pipelined call does not take it.
        ADS.lock().unwrap().busy_polls = 0;
        assert_eq!(ads1115_read_raw(2), Some(3000));
        assert_eq!(ads1115_read_raw_pipelined(0), None, "channel 2's result is not channel 0's");
        assert_eq!(ads1115_read_raw_pipelined(0), Some(1000));
        // A channel switch starts over.
        assert_eq!(ads1115_read_raw_pipelined(1), None);
        assert_eq!(ads1115_read_raw_pipelined(1), Some(2000));
        // The battery path takes the pipeline (Kconfig ADS1115_PIPELINE=y):
        // 2000 counts at 4.096 V full scale = 250 mV, divider 2.
        if azos_limits::ADS1115_PIPELINE {
            let _ = txns();
            assert_eq!(ads1115_read_battery_mv(1, 2), Some(500));
            assert!(txns() <= 3);
        }
    }

    /// A result is scaled by the gain it was converted at, not by one set meanwhile. Canary `ads1115-gain-not-read-back`.
    #[test]
    fn gain_change_keeps_the_scale() {
        let _s = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        reset(0);
        *HOOK.lock().unwrap() = Some(|| ads1115_set_gain(GAIN_0_256V));
        assert_eq!(ads1115_read_mv(0), Some(125), "1000 counts at 4.096 V full scale");
        *HOOK.lock().unwrap() = None;
        assert_eq!(ads1115_read_mv(0), Some(7), "the next conversion runs at the new gain");
    }

    /// **A NAK is no reading, never a value.** A bus that does not
    /// acknowledge the start gives `None` from both reads; one that stops
    /// acknowledging between the start and the result does not give the
    /// result the chip holds; and the unit queue is left usable.
    /// **Canary:** the NAK check in `azos_devif::i2c::{read_regs, write_bytes}`
    /// returns `Ok` whatever the code: this goes red.
    #[test]
    fn a_nak_is_no_reading() {
        let _s = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        reset(0);
        ADS.lock().unwrap().nak = true;
        assert_eq!(ads1115_read_raw(0), None);
        assert_eq!(ads1115_read_raw_pipelined(0), None);

        reset(0);
        *HOOK.lock().unwrap() = Some(|| {
            let mut a = ADS.lock().unwrap();
            if a.txns == 1 {
                a.nak = true;
            }
        });
        assert_eq!(ads1115_read_raw(0), None, "the start was acknowledged, the result never is");
        *HOOK.lock().unwrap() = None;

        reset(0);
        assert_eq!(ads1115_read_raw(0), Some(1000), "the next unit runs");
    }

    /// A ring that takes `cap` records.
    struct Ring {
        cap: usize,
        items: Vec<azos_devif::adc::Record>,
    }
    impl azos_devif::adc::RecordSink for Ring {
        fn push(&mut self, r: &azos_devif::adc::Record) -> bool {
            if self.items.len() >= self.cap {
                return false;
            }
            self.items.push(*r);
            true
        }
    }

    /// The `Adc` interface over the chip (S4 HAL H3): the one-shot, the rate
    /// the chip's table rounds to, and a batch pumped from the host's clock
    /// into a ring through the pipelined read (which answers nothing the
    /// first time).
    #[test]
    fn the_adc_port_reads_sets_the_rate_and_batches_through_the_pipeline() {
        use azos_devif::adc as iface;
        use azos_devif::{outcome, Adc, Cap};
        let _s = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        reset(0);
        let mut p = AdcPort::new(1);
        // 2000 counts at the default 4.096 V full scale = 250 mV.
        assert_eq!(p.read().value, iface::Reading { raw: 2000, mv: 250 });
        assert_eq!(AdcPort::new(4).read().code, outcome::NO_RESOURCE, "the part has four channels");
        assert_eq!(p.rate().value, 128);
        assert_eq!(p.set_rate(100).value, 128);
        assert_eq!(p.set_rate(129).value, 250);
        assert_eq!(ads1115_rate(), RATE_250);
        assert_eq!(p.set_rate(861).code, outcome::UNSUPPORTED);
        assert_eq!(p.set_rate(0).code, outcome::BAD_ARGUMENT);
        assert_eq!(p.set_rate(100).value, 128);

        let q: Cap<iface::SampleQueue> = Cap::from_raw(9);
        let mut ring = Ring { cap: 8, items: vec![] };
        assert!(p.queue().is_none() && p.next_due_ns().is_none());
        assert!(p.start_batch(q, 2).is_ok());
        assert_eq!((p.queue(), p.next_due_ns()), (Some(q), Some(0)));
        assert_eq!(p.start_batch(q, 1).code, outcome::BUSY);
        // The pipeline has nothing the first time; the host looks again.
        let period = 1_000_000_000 / 128u64;
        assert!(!p.pump(0, &mut ring), "the first pipelined read only starts a conversion");
        assert!(p.pump(0, &mut ring));
        assert!(!p.pump(period / 2, &mut ring), "not due yet");
        assert!(p.pump(period, &mut ring));
        assert_eq!(p.queue(), None, "the batch of two ended and let go of the queue");
        assert!(!p.pump(2 * period, &mut ring));
        assert_eq!(ring.items.len(), 2);
        assert!(ring.items.iter().all(|r| r.channel == 1 && r.raw == 2000 && r.mv == 250 && r.flags == 0));
        assert_eq!((ring.items[0].acq_ns, ring.items[1].acq_ns), (0, period));
        assert_eq!(p.stop_batch().value, 2);
    }

    // The interleaving: a second context (the SYS_SENSOR blocking read of
    // channel 2) is let in after EVERY bus transaction of the battery
    // pipeline's units on armed steps. The device queue holds it until the
    // unit ends; a sample must never carry channel 2's value. Canary
    // `ads1115-queue-canary` (units outside the queue): the blocking read
    // lands between the pipeline's ready check and its result read, and
    // channel 2's 3000 is published as channel 0's.
    thread_local! { static IS_A: Cell<bool> = const { Cell::new(false) }; }
    static ARMED: AtomicBool = AtomicBool::new(false);
    static GO: AtomicBool = AtomicBool::new(false);
    static DONE: AtomicU32 = AtomicU32::new(0);
    static STOP: AtomicBool = AtomicBool::new(false);

    fn let_b_in() {
        if !IS_A.with(|a| a.get()) || !ARMED.load(Ordering::SeqCst) {
            return;
        }
        let before = DONE.load(Ordering::SeqCst);
        GO.store(true, Ordering::SeqCst);
        // B runs now if the queue lets it; otherwise it waits for the unit.
        let t = Instant::now();
        while DONE.load(Ordering::SeqCst) == before && t.elapsed() < Duration::from_millis(30) {
            std::thread::sleep(Duration::from_micros(200));
        }
    }

    #[test]
    fn no_unit_lands_inside_another_and_no_sample_names_another_channel() {
        let _s = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        reset(0);
        STOP.store(false, Ordering::SeqCst);
        GO.store(false, Ordering::SeqCst);
        *HOOK.lock().unwrap() = Some(let_b_in);
        let b = std::thread::spawn(|| {
            let mut got = Vec::new();
            while !STOP.load(Ordering::SeqCst) {
                if GO.swap(false, Ordering::SeqCst) {
                    got.push(ads1115_read_raw(2));
                    DONE.fetch_add(1, Ordering::SeqCst);
                } else {
                    std::thread::sleep(Duration::from_micros(100));
                }
            }
            got
        });
        IS_A.with(|a| a.set(true));
        let mut a_vals = Vec::new();
        for step in 0..32 {
            ARMED.store(step % 2 == 0, Ordering::SeqCst);
            a_vals.push(ads1115_read_raw_pipelined(0));
        }
        ARMED.store(false, Ordering::SeqCst);
        IS_A.with(|a| a.set(false));
        STOP.store(true, Ordering::SeqCst);
        let b_vals = b.join().unwrap();
        *HOOK.lock().unwrap() = None;
        assert!(a_vals.iter().all(|v| v.is_none() || *v == Some(1000)),
                "a channel-0 sample carried another channel's value: {a_vals:?}");
        assert!(b_vals.iter().all(|v| v.is_none() || *v == Some(3000)), "{b_vals:?}");
        assert!(a_vals.iter().filter(|v| v.is_some()).count() >= 3,
                "the pipeline still delivers between the blocking reads: {a_vals:?}");
        assert!(b_vals.len() >= 6, "the other context ran: {}", b_vals.len());
    }
}

// ── i2c_txn.rs: queued DesignWare I2C transactions ─────────────
//
// The controller state machine runs here against a model of the DesignWare
// APB I2C: TX and RX FIFOs of a given depth, IC_STATUS, the raw interrupt
// status with thresholds and mask, IC_ENABLE / IC_ENABLE_STATUS, and one
// slave (an MPU-6050-like register file). The model counts the three silent
// failures of the real controller: a DATA_CMD write to a full TX FIFO
// (dropped), a read executed with the RX FIFO full (overflow), and an IC_TAR
// write while the controller is enabled (ignored: the next transaction goes
// to the previous device). Board validation of the MMIO glue is pending.
#[allow(dead_code, reason = "The host harness exercises a subset of the imported driver or platform module")]
#[path = "../../../../crates/drivers/bus/src/i2c_txn.rs"]
mod i2c_txn;

// ── i2c_k1.rs: the SpacemiT K1 I2C master ──────────────────────
//
// The step machine runs here against a model of the controller written from
// the mainline driver (`i2c_k1_tests.rs`). Board validation is pending.
#[allow(dead_code, reason = "The host harness exercises a subset of the imported driver or platform module")]
#[path = "../../../../crates/drivers/bus/src/i2c_k1.rs"]
mod i2c_k1;

#[cfg(test)]
mod i2c_k1_tests;

#[cfg(test)]
mod i2c_txn_model {
    use super::i2c_txn::*;
    use std::cell::{Cell, RefCell};
    use std::collections::VecDeque;

    struct Model {
        tx_depth: usize,
        rx_depth: usize,
        tx: RefCell<VecDeque<u32>>,
        rx: RefCell<VecDeque<u8>>,
        regs: RefCell<[u8; 128]>,
        ptr: Cell<usize>,
        /// The next write after a start is the register pointer.
        addr_phase: Cell<bool>,
        present: u8,
        tar: Cell<u32>,
        mask: Cell<u32>,
        rx_tl: Cell<u32>,
        tx_tl: Cell<u32>,
        stop_det: Cell<bool>,
        abrt: Cell<bool>,
        /// Bit 0: the 7-bit address was not acknowledged.
        abrt_source: Cell<u32>,
        /// IC_ENABLE; the model's disable takes effect at once (an idle bus).
        enabled: Cell<bool>,
        dropped_writes: Cell<u32>,
        rx_overflows: Cell<u32>,
        /// IC_TAR writes made while enabled: the controller ignores them.
        tar_ignored: Cell<u32>,
        /// Register reads and writes: what one service step costs.
        accesses: Cell<u32>,
        /// IC_DATA_CMD writes that carry a data byte (no CMD_READ).
        data_writes: Cell<u32>,
    }

    impl Model {
        fn new(tx_depth: usize, rx_depth: usize) -> Self {
            let mut regs = [0u8; 128];
            for (i, r) in regs.iter_mut().enumerate() {
                *r = (i as u8).wrapping_mul(7).wrapping_add(3);
            }
            Model {
                tx_depth,
                rx_depth,
                tx: RefCell::new(VecDeque::new()),
                rx: RefCell::new(VecDeque::new()),
                regs: RefCell::new(regs),
                ptr: Cell::new(0),
                addr_phase: Cell::new(true),
                present: 0x68,
                tar: Cell::new(0),
                mask: Cell::new(0),
                rx_tl: Cell::new(0),
                tx_tl: Cell::new(0),
                stop_det: Cell::new(false),
                abrt: Cell::new(false),
                abrt_source: Cell::new(1),
                enabled: Cell::new(false),
                dropped_writes: Cell::new(0),
                rx_overflows: Cell::new(0),
                tar_ignored: Cell::new(0),
                accesses: Cell::new(0),
                data_writes: Cell::new(0),
            }
        }

        fn raw(&self) -> u32 {
            let mut v = 0;
            if self.tx.borrow().len() as u32 <= self.tx_tl.get() { v |= INTR_TX_EMPTY; }
            if self.rx.borrow().len() as u32 > self.rx_tl.get() { v |= INTR_RX_FULL; }
            if self.stop_det.get() { v |= INTR_STOP_DET; }
            if self.abrt.get() { v |= INTR_TX_ABRT; }
            v
        }

        /// The interrupt line: raw status under the mask.
        fn irq(&self) -> bool {
            self.raw() & self.mask.get() != 0
        }

        /// One byte time on the wire: execute the oldest command.
        fn step(&self) {
            let Some(cmd) = self.tx.borrow_mut().pop_front() else { return };
            if self.tar.get() as u8 != self.present {
                // Address NACK: the controller flushes the TX FIFO and aborts.
                self.tx.borrow_mut().clear();
                self.abrt.set(true);
                return;
            }
            if cmd & CMD_READ != 0 {
                if self.rx.borrow().len() >= self.rx_depth {
                    self.rx_overflows.set(self.rx_overflows.get() + 1);
                } else {
                    let p = self.ptr.get();
                    self.rx.borrow_mut().push_back(self.regs.borrow()[p % 128]);
                    self.ptr.set(p + 1);
                }
            } else if self.addr_phase.get() {
                self.ptr.set((cmd & 0xFF) as usize);
                self.addr_phase.set(false);
            } else {
                let p = self.ptr.get();
                self.regs.borrow_mut()[p % 128] = (cmd & 0xFF) as u8;
                self.ptr.set(p + 1);
            }
            if cmd & CMD_STOP != 0 {
                self.stop_det.set(true);
                self.addr_phase.set(true);
            }
        }
    }

    azos_drvkit::model32!(Model);

    impl Model {
        fn rd(&self, off: usize) -> u32 {
            self.accesses.set(self.accesses.get() + 1);
            match off {
                IC_RAW_INTR_STAT => self.raw(),
                IC_STATUS => {
                    let mut s = 0;
                    if self.tx.borrow().len() < self.tx_depth { s |= STATUS_TFNF; }
                    if !self.rx.borrow().is_empty() { s |= STATUS_RFNE; }
                    s
                }
                IC_DATA_CMD => self.rx.borrow_mut().pop_front().unwrap_or(0) as u32,
                IC_RXFLR => self.rx.borrow().len() as u32,
                // The clear empties it.
                IC_TX_ABRT_SOURCE => u32::from(self.abrt.get()) * self.abrt_source.get(),
                IC_CLR_INTR => { self.stop_det.set(false); self.abrt.set(false); 0 }
                IC_CLR_TX_ABRT => { self.abrt.set(false); 0 }
                IC_CLR_STOP_DET => { self.stop_det.set(false); 0 }
                IC_INTR_MASK => self.mask.get(),
                IC_ENABLE_STATUS => self.enabled.get() as u32,
                _ => 0,
            }
        }
        fn wr(&self, off: usize, val: u32) {
            self.accesses.set(self.accesses.get() + 1);
            match off {
                IC_TAR if self.enabled.get() => self.tar_ignored.set(self.tar_ignored.get() + 1),
                IC_TAR => self.tar.set(val),
                IC_ENABLE => {
                    // Disabling flushes both FIFOs (DW_apb_i2c databook).
                    if val & 1 == 0 {
                        self.tx.borrow_mut().clear();
                        self.rx.borrow_mut().clear();
                    }
                    self.enabled.set(val & 1 != 0);
                }
                IC_INTR_MASK => self.mask.set(val),
                IC_RX_TL => self.rx_tl.set(val),
                IC_TX_TL => self.tx_tl.set(val),
                IC_DATA_CMD => {
                    if val & CMD_READ == 0 { self.data_writes.set(self.data_writes.get() + 1); }
                    if self.tx.borrow().len() >= self.tx_depth {
                        self.dropped_writes.set(self.dropped_writes.get() + 1);
                    } else {
                        self.tx.borrow_mut().push_back(val);
                    }
                }
                _ => {}
            }
        }
    }

    const TIMEOUT: u64 = 10_000;

    /// Interrupt-driven: the bus advances one byte per tick; `service` runs
    /// only when the modelled interrupt line is up (plus the submit's kick).
    /// Returns (completion, interrupts taken, ticks).
    fn run_irq<const D: usize>(bus: &mut I2cBus<D>, m: &Model, ticket: u32) -> (Completion, u32, u64) {
        let mut irqs = 0;
        bus.service(m, 0, TIMEOUT); // the submitter's kick starts it
        for t in 1..TIMEOUT * 2 {
            m.step();
            if m.irq() {
                irqs += 1;
                bus.service(m, t, TIMEOUT);
            }
            if let Some(c) = bus.claim(ticket) {
                return (c, irqs, t);
            }
        }
        panic!("transaction {ticket} never finished");
    }

    /// The IMU's burst: register 0x3B, 14 bytes, on a controller with an
    /// 8-entry FIFO (less than the 15 commands). Correct bytes, no dropped
    /// command, no RX overflow, and a few interrupts instead of a poll per
    /// byte.
    #[test]
    fn an_imu_burst_read_runs_from_the_interrupt() {
        let m = Model::new(8, 8);
        let mut bus = I2cBus::<4>::new(8);
        let t = bus.submit(0x68, &[0x3B], 14).unwrap();
        let (c, irqs, ticks) = run_irq(&mut bus, &m, t);
        assert!(c.ok);
        assert_eq!(c.rd_len, 14);
        let want: Vec<u8> = (0x3B..0x3B + 14).map(|i: usize| (i as u8).wrapping_mul(7).wrapping_add(3)).collect();
        assert_eq!(&c.rd[..14], &want[..]);
        assert_eq!(m.dropped_writes.get(), 0, "a DATA_CMD write hit a full TX FIFO");
        assert_eq!(m.rx_overflows.get(), 0, "a read ran with the RX FIFO full");
        assert!(irqs <= 6, "{irqs} interrupts for one 15-command transfer");
        assert!(ticks <= 20, "{ticks} byte times for 15 bytes");
        assert!(bus.is_idle());
    }

    /// A controller whose RX FIFO (2) is smaller than its TX FIFO (8) and
    /// than the read (20): the refill keeps reads in flight within the RX
    /// room, so nothing overflows, and TFNF keeps every command.
    #[test]
    fn a_small_rx_fifo_never_overflows_or_drops() {
        let m = Model::new(8, 2);
        let mut bus = I2cBus::<4>::new(2);
        let t = bus.submit(0x68, &[0x10], 20).unwrap();
        let (c, _, _) = run_irq(&mut bus, &m, t);
        assert!(c.ok);
        assert_eq!(m.dropped_writes.get(), 0);
        assert_eq!(m.rx_overflows.get(), 0);
    }

    /// The presence probe sends no data byte: the device's register pointer is
    /// where it was, and an absent address answers false.
    /// **Canary** `i2c-detect-write-canary`: the probe writes 0x00 again.
    #[test]
    fn the_presence_probe_writes_no_byte() {
        let m = Model::new(8, 8);
        m.ptr.set(0x3B);
        m.addr_phase.set(false);
        let mut bus = I2cBus::<4>::new(8);
        let t = bus.submit(0x68, PROBE_WR, PROBE_RD_LEN).unwrap();
        let (c, _, _) = run_irq(&mut bus, &m, t);
        assert!(c.ok, "a present device must answer the probe");
        assert_eq!(m.data_writes.get(), 0, "the probe wrote a data byte to the device");
        assert_eq!(m.ptr.get(), 0x3C, "the probe moved the register pointer");
        let t = bus.submit(0x50, PROBE_WR, PROBE_RD_LEN).unwrap();
        let (c, _, _) = run_irq(&mut bus, &m, t);
        assert!(!c.ok, "an absent address answered the probe");
        assert_eq!(m.data_writes.get(), 0);
    }

    /// The canary bucket for the RX-room rule: the same engine told the RX
    /// FIFO is 8 deep on a controller whose RX FIFO holds 2 pushes reads it
    /// cannot hold, and the model sees the overflow. (The property above is
    /// the rule's, not the model's leniency.)
    #[test]
    fn a_wrong_rx_depth_overflows_the_model() {
        let m = Model::new(8, 2);
        let mut bus = I2cBus::<4>::new(8);
        let t = bus.submit(0x68, &[0x10], 20).unwrap();
        bus.service(&m, 0, TIMEOUT);
        for k in 1..400u64 {
            m.step();
            m.step();
            m.step();
            bus.service(&m, k, TIMEOUT);
            if bus.take(t).is_some() { break; }
        }
        assert!(m.rx_overflows.get() > 0, "the model did not see the overrun");
    }

    /// A write-only transaction finishes on STOP_DET; the register is written.
    #[test]
    fn a_write_finishes_on_stop() {
        let m = Model::new(8, 8);
        let mut bus = I2cBus::<4>::new(8);
        let t = bus.submit(0x68, &[0x6B, 0x00, 0x42], 0).unwrap();
        let (c, _, _) = run_irq(&mut bus, &m, t);
        assert!(c.ok);
        assert_eq!(m.regs.borrow()[0x6B], 0x00);
        assert_eq!(m.regs.borrow()[0x6C], 0x42);
    }

    /// No device at the address: TX_ABRT ends the transaction as failed and
    /// counted, and the next one runs.
    #[test]
    fn a_nack_fails_the_transaction_and_the_queue_moves_on() {
        let m = Model::new(8, 8);
        let mut bus = I2cBus::<4>::new(8);
        let bad = bus.submit(0x50, &[0x00], 2).unwrap();
        let good = bus.submit(0x68, &[0x75], 1).unwrap();
        let (c, _, _) = run_irq(&mut bus, &m, bad);
        assert!(!c.ok);
        assert_eq!(bus.aborts, 1);
        let (c2, _, _) = run_irq(&mut bus, &m, good);
        assert!(c2.ok);
    }

    /// An aborted transaction says why: nobody at the address, or the bus lost to another master.
    #[test]
    fn abort_source_says_why() {
        const ARB_LOST: u32 = 1 << 12;
        for (source, end) in [(1, End::NoAck), (1 << 3, End::NoAck), (ARB_LOST, End::Lost)] {
            let m = Model::new(8, 8);
            m.abrt_source.set(source);
            let mut bus = I2cBus::<4>::new(8);
            let t = bus.submit(0x50, &[0x00], 2).unwrap();
            let (c, _, _) = run_irq(&mut bus, &m, t);
            assert_eq!((c.ok, c.end), (false, end), "source {source:#x}");
        }
    }

    /// A long transfer has time for its length; one that hangs still ends, and says so.
    #[test]
    fn long_transfer_has_its_time() {
        // The time of an inline read; 101 bytes, one a tick, take longer.
        const SHORT: u64 = 40;
        let m = Model::new(8, 8);
        let (wr, mut rd) = ([0x10u8], [0u8; 100]);
        let mut bus = I2cBus::<4>::new(8);
        // SAFETY: both outlive the bus's use of them.
        let t = unsafe { bus.submit_ext(0x68, wr.as_ptr(), 1, rd.as_mut_ptr(), rd.len()) }.unwrap();
        let done = (0..200).find_map(|now| {
            m.step();
            bus.service(&m, now, SHORT);
            bus.claim(t)
        });
        assert_eq!(done.map(|c| c.end), Some(End::Done), "ended before its bytes were through");
        // SAFETY: as above.
        let t = unsafe { bus.submit_ext(0x68, wr.as_ptr(), 1, rd.as_mut_ptr(), rd.len()) }.unwrap();
        let hung = (200..1000).find_map(|now| {
            bus.service(&m, now, SHORT);
            bus.claim(t).map(|c| (c.end, now))
        });
        assert_eq!(hung, Some((End::TimedOut, 200 + 4 * SHORT)));
    }

    /// Each transaction addresses its own device: `IC_TAR` is written while
    /// the controller is disabled, so a device after another one is not sent
    /// the first one's transaction. Canary: the start that wrote
    /// `IC_TAR` to the enabled controller (before this front) fails here and
    /// in `a_nack_fails_the_transaction_and_the_queue_moves_on`: the
    /// model ignores the write, as the controller does, and the device after
    /// the absent one is NACKed in its place.
    #[test]
    fn each_transaction_addresses_its_own_device() {
        let m = Model::new(8, 8);
        let mut bus = I2cBus::<4>::new(8);
        let mut got = Vec::new();
        for addr in [0x68u8, 0x50, 0x68, 0x50, 0x68] {
            let t = bus.submit(addr, &[0x75], 1).unwrap();
            let (c, _, _) = run_irq(&mut bus, &m, t);
            got.push(c.ok);
        }
        assert_eq!(got, [true, false, true, false, true]);
        assert_eq!(m.tar_ignored.get(), 0, "IC_TAR written to an enabled controller");
    }

    /// The IP's RX depth replaces the configured one (`set_fifo_depth`, from
    /// `i2c_dw::init_master`): a 2-deep RX FIFO the bus was built for 8 with
    /// does not overflow once told.
    #[test]
    fn the_reported_rx_depth_bounds_the_reads_in_flight() {
        let m = Model::new(8, 2);
        let mut bus = I2cBus::<4>::new(8);
        bus.set_fifo_depth(2);
        let t = bus.submit(0x68, &[0x10], 20).unwrap();
        let (c, _, _) = run_irq(&mut bus, &m, t);
        assert!(c.ok);
        assert_eq!(m.rx_overflows.get(), 0);
    }

    /// A bus that never moves (the wire stuck): the timeout finishes the
    /// transaction as failed; service never waits.
    #[test]
    fn a_stuck_bus_times_out() {
        let m = Model::new(8, 8);
        let mut bus = I2cBus::<4>::new(8);
        let t = bus.submit(0x68, &[0x3B], 14).unwrap();
        bus.service(&m, 0, 100);
        assert!(bus.take(t).is_none());
        bus.service(&m, 99, 100);
        assert!(bus.take(t).is_none());
        bus.service(&m, 100, 100);
        let c = bus.take(t).expect("no timeout");
        assert!(!c.ok);
        assert_eq!(bus.timeouts, 1);
        assert_eq!(c.at, 100, "the completion is stamped by the step that ended it");
    }

    /// A full queue refuses (counted); the caller never waits.
    #[test]
    fn a_full_queue_refuses() {
        let mut bus = I2cBus::<2>::new(8);
        assert!(bus.submit(0x68, &[0], 1).is_ok());
        assert!(bus.submit(0x68, &[0], 1).is_ok());
        assert_eq!(bus.submit(0x68, &[0], 1), Err(SubmitError::Full));
        assert_eq!(bus.refused, 1);
        assert_eq!(bus.submit(0x68, &[0; 5], 1), Err(SubmitError::BadLength));
    }

    /// The synchronous path: a 100-byte read on the caller's own
    /// buffer (`submit_ext`), waited for with `wait_completion`. The bus
    /// lock (a step) is held for a bounded number of register accesses and
    /// for NO byte time: the wire moves only while the caller sleeps. Before
    /// The lock was held for every byte time of the transfer
    /// (101 here; 15 for the IMU, ~1.35 ms at 100 kHz).
    #[test]
    fn a_synchronous_transfer_holds_the_lock_per_step_never_across_the_wire() {
        let m = Model::new(8, 8);
        let mut bus = I2cBus::<4>::new(8);
        let wr = [0x00u8];
        let mut rd = [0u8; 100];
        let t = unsafe { bus.submit_ext(0x68, wr.as_ptr(), 1, rd.as_mut_ptr(), rd.len()) }.unwrap();
        let bus = std::cell::RefCell::new(bus);
        let (mut steps, mut worst, mut sleeps) = (0u32, 0u32, 0u32);
        let clock = std::cell::Cell::new(0u64);
        let c = wait_completion(
            || {
                steps += 1;
                let before = m.accesses.get();
                let mut b = bus.borrow_mut();
                b.service(&m, clock.get(), 1_000_000);
                worst = worst.max(m.accesses.get() - before);
                b.take(t)
            },
            || {
                // The wire moves while the caller sleeps: 4 byte times.
                for _ in 0..4 { m.step(); }
                clock.set(clock.get() + 4);
                sleeps += 1;
                true
            },
        );
        assert!(c.ok);
        let want: Vec<u8> = (0..100usize).map(|i| (i as u8).wrapping_mul(7).wrapping_add(3)).collect();
        assert_eq!(&rd[..], &want[..], "the bytes landed in the caller's buffer");
        assert_eq!(m.dropped_writes.get() + m.rx_overflows.get(), 0);
        eprintln!("[I2C-WINDOW] sync 100-byte read: {steps} steps, worst {worst} register accesses \
                   per lock hold, 0 byte times under the lock, {sleeps} sleeps (before: 101 byte times under it)");
        assert!(worst <= 40, "a lock hold made {worst} register accesses");
    }

    /// One service step is bounded by the FIFO depth, not by the transfer:
    /// the polled (no interrupt line) mode costs a few register accesses per
    /// step, never a spin on the wire.
    #[test]
    fn one_service_step_is_bounded() {
        let m = Model::new(8, 8);
        let mut bus = I2cBus::<4>::new(8);
        let t = bus.submit(0x68, &[0x3B], 14).unwrap();
        let mut worst = 0;
        for k in 0..100u64 {
            let before = m.accesses.get();
            bus.service(&m, k, TIMEOUT);
            worst = worst.max(m.accesses.get() - before);
            if bus.take(t).is_some() { break; }
            m.step();
        }
        assert!(bus.take(t).unwrap().ok);
        assert!(worst <= 40, "a service step made {worst} register accesses");
    }
}

// ── i2c_dw.rs: the DesignWare controller's identity and bring-up ──────────────
//
// `init_master` runs here against a register file: IC_COMP_TYPE /
// IC_COMP_PARAM_1 / IC_COMP_VERSION as the IP reports them, IC_ENABLE_STATUS
// following IC_ENABLE (or stuck), every write recorded. The expected counts
// are worked by hand from the formulas `i2c_dw.rs` cites (Linux
// i2c-designware-common.c, the "DW default" condition).
#[allow(dead_code, reason = "The host harness exercises a subset of the imported driver or platform module")]
#[path = "../../../../crates/drivers/bus/src/i2c_dw.rs"]
mod i2c_dw;

#[cfg(test)]
mod i2c_dw_tests {
    use super::i2c_dw::*;
    use super::i2c_txn::{IC_ENABLE, IC_ENABLE_STATUS, IC_INTR_MASK};
    use std::cell::RefCell;
    use std::collections::BTreeMap;

    /// A DesignWare 2.01a with 32-entry FIFOs, fast mode, encoded parameters.
    const PARAM_32_FAST: u32 = (31 << 16) | (31 << 8) | (1 << 7) | (2 << 2) | 2;
    const VERSION_201A: u32 = 0x3230_312A;

    struct Regs {
        r: RefCell<BTreeMap<usize, u32>>,
        writes: RefCell<Vec<(usize, u32)>>,
        /// IC_ENABLE_STATUS stays set whatever IC_ENABLE says.
        stuck: bool,
    }

    impl Regs {
        fn new(param1: u32) -> Self {
            let mut r = BTreeMap::new();
            r.insert(IC_COMP_TYPE, COMP_TYPE_DW);
            r.insert(IC_COMP_PARAM_1, param1);
            r.insert(IC_COMP_VERSION, VERSION_201A);
            r.insert(IC_ENABLE, 1);
            Regs { r: RefCell::new(r), writes: RefCell::new(vec![]), stuck: false }
        }
        fn get(&self, off: usize) -> u32 {
            *self.r.borrow().get(&off).unwrap_or(&0)
        }
        fn set(&self, off: usize, v: u32) {
            self.r.borrow_mut().insert(off, v);
        }
        fn wrote(&self, off: usize) -> bool {
            self.writes.borrow().iter().any(|&(o, _)| o == off)
        }
    }

    azos_drvkit::model32!(Regs);

    impl Regs {
        fn rd(&self, off: usize) -> u32 {
            match off {
                IC_ENABLE_STATUS => (self.stuck || self.get(IC_ENABLE) & 1 != 0) as u32,
                _ => self.get(off),
            }
        }
        fn wr(&self, off: usize, val: u32) {
            self.writes.borrow_mut().push((off, val));
            self.set(off, val);
        }
    }

    fn timing(clk: u64, bus_hz: u32) -> Timing {
        Timing { bus_hz, ..Timing::with_clock(Some(clk)) }
    }

    /// Standard mode at 100 MHz with the 300 ns default fall:
    /// HCNT = round(100000 kHz * 4.3 us) - 3 = 427, LCNT = round(100000 * 5.0) - 1
    /// = 499. Canary: the counts written before this front (487/512, "100 kHz
    /// at 100 MHz" as a constant whatever the clock) fail it, and the 200 MHz
    /// case below fails them by a factor of two.
    #[test]
    fn standard_mode_counts_follow_the_clock() {
        let r = Regs::new(PARAM_32_FAST);
        let s = init_master(&r, &timing(100_000_000, 100_000), 8).unwrap();
        assert_eq!((s.mode, s.counts), (Mode::Standard, Counts::Computed));
        assert_eq!((r.get(IC_SS_SCL_HCNT), r.get(IC_SS_SCL_LCNT)), (427, 499));
        assert_eq!(r.get(IC_CON), CON_MASTER | CON_SPEED_STD | CON_RESTART_EN | CON_SLAVE_DISABLE);
        assert_eq!(r.get(IC_CON), 0x63);
        assert_eq!(r.get(IC_ENABLE) & 1, 0, "left disabled: i2c_txn enables per transaction");
        assert_eq!(r.get(IC_INTR_MASK), 0);
    }

    /// The RP1's node: `clk_sys` 200 MHz, `i2c-scl-falling-time-ns = <100>`
    /// (the SDA fall defaults to the SCL one), at 100 kHz and 400 kHz.
    /// SS: HCNT = round(200000 * 4.1 us) - 3 = 817, LCNT = round(200000 * 4.8) - 1 = 959.
    /// FS: HCNT = round(200000 * 0.7) - 3 = 137, LCNT = round(200000 * 1.4) - 1 = 279.
    #[test]
    fn the_rp1_node_gives_its_fall_time_and_rate() {
        let t = Timing { scl_fall_ns: Some(100), ..timing(200_000_000, 100_000) };
        let r = Regs::new(PARAM_32_FAST);
        init_master(&r, &t, 8).unwrap();
        assert_eq!((r.get(IC_SS_SCL_HCNT), r.get(IC_SS_SCL_LCNT)), (817, 959));
        let r = Regs::new(PARAM_32_FAST);
        let s = init_master(&r, &Timing { bus_hz: 400_000, ..t }, 8).unwrap();
        assert_eq!(s.mode, Mode::Fast);
        assert_eq!((r.get(IC_FS_SCL_HCNT), r.get(IC_FS_SCL_LCNT)), (137, 279));
        assert_eq!(r.get(IC_CON) & 0x6, CON_SPEED_FAST);
        assert!(!r.wrote(IC_SS_SCL_HCNT), "fast mode programs the FS counts only");
    }

    /// The VisionFive 2's i2c5 node: 510 ns falls, a 300 ns SDA hold, on a
    /// 1.11a-or-later IP: the hold is cycles of ic_clk with a non-zero RX
    /// hold (bits 23:16) forced. At 50 MHz: 300 ns = 15 cycles, 0x1_000F.
    #[test]
    fn the_sda_hold_is_written_in_cycles_on_an_ip_that_has_it() {
        let t = Timing { scl_fall_ns: Some(510), sda_fall_ns: Some(510), sda_hold_ns: Some(300), ..timing(50_000_000, 100_000) };
        let r = Regs::new(PARAM_32_FAST);
        let s = init_master(&r, &t, 8).unwrap();
        assert_eq!(s.sda_hold, Some(0x1_000F));
        assert_eq!(r.get(IC_SDA_HOLD), 0x1_000F);
        // An IP before 1.11a has no programmable hold: left alone.
        let r = Regs::new(PARAM_32_FAST);
        r.set(IC_COMP_VERSION, 0x3131_3029);
        assert_eq!(init_master(&r, &t, 8).unwrap().sda_hold, None);
        assert!(!r.wrote(IC_SDA_HOLD));
    }

    /// Fast mode plus shares the FS registers with its own timing
    /// (0.26 / 0.5 us): at 100 MHz, HCNT = round(100000 * 0.56) - 3 = 53,
    /// LCNT = round(100000 * 0.8) - 1 = 79.
    #[test]
    fn fast_mode_plus_uses_its_own_timing() {
        let r = Regs::new(PARAM_32_FAST);
        let s = init_master(&r, &timing(100_000_000, 1_000_000), 8).unwrap();
        assert_eq!(s.mode, Mode::FastPlus);
        assert_eq!((r.get(IC_FS_SCL_HCNT), r.get(IC_FS_SCL_LCNT)), (53, 79));
    }

    /// The databook's minimums hold at a slow clock; a clock the 16-bit
    /// registers cannot count is refused, not truncated.
    #[test]
    fn counts_stay_inside_the_registers() {
        let t = Timing::with_clock(Some(1_000_000));
        assert_eq!(counts_for(Mode::FastPlus, 1_000_000, &t), Some((6, 8)));
        let r = Regs::new(PARAM_32_FAST);
        assert_eq!(init_master(&r, &timing(20_000_000_000, 100_000), 8), Err(InitError::CountsOutOfRange));
    }

    /// A window that is not a DesignWare I2C (a wrong `reg`, a BAR of
    /// something else) is refused before any write. Canary: without the
    /// IC_COMP_TYPE check the bring-up writes IC_ENABLE and IC_CON into it.
    #[test]
    fn a_window_that_is_not_a_designware_i2c_is_not_written() {
        let r = Regs::new(PARAM_32_FAST);
        r.set(IC_COMP_TYPE, 0x1234_5678);
        assert_eq!(init_master(&r, &timing(100_000_000, 100_000), 8), Err(InitError::NotDesignWare(0x1234_5678)));
        assert!(r.writes.borrow().is_empty(), "wrote {:?}", r.writes.borrow());
    }

    /// The RX depth is the IP's when it encodes one, the fallback otherwise.
    #[test]
    fn the_fifo_depth_comes_from_the_ip() {
        let r = Regs::new(PARAM_32_FAST);
        let s = init_master(&r, &timing(100_000_000, 100_000), 8).unwrap();
        assert_eq!((s.rx_depth, s.depth_from_ip), (32, true));
        assert_eq!(fifo_depths((15 << 16) | (7 << 8)), Some((8, 16)));
        let r = Regs::new(0);
        let s = init_master(&r, &timing(100_000_000, 100_000), 8).unwrap();
        assert_eq!((s.rx_depth, s.depth_from_ip), (8, false));
    }

    /// No clock from the firmware: the counts the controller holds (the
    /// firmware's, or the integrator's reset values) are kept and reported;
    /// a controller that holds none is refused.
    #[test]
    fn an_unknown_clock_keeps_the_controllers_counts() {
        let r = Regs::new(PARAM_32_FAST);
        r.set(IC_SS_SCL_HCNT, 0x190);
        r.set(IC_SS_SCL_LCNT, 0x1D6);
        let s = init_master(&r, &Timing::with_clock(None), 8).unwrap();
        assert_eq!((s.counts, s.hcnt, s.lcnt), (Counts::Kept, 0x190, 0x1D6));
        assert!(!r.wrote(IC_SS_SCL_HCNT) && !r.wrote(IC_SS_SCL_LCNT));
        let r = Regs::new(PARAM_32_FAST);
        assert_eq!(init_master(&r, &Timing::with_clock(None), 8), Err(InitError::CountsUnknown));
    }

    /// Only the specification's rates have a timing; the IP's own ceiling
    /// is respected.
    #[test]
    fn rates_without_a_timing_or_above_the_ip_are_refused() {
        for hz in [50_000, 3_400_000] {
            let r = Regs::new(PARAM_32_FAST);
            assert_eq!(init_master(&r, &timing(100_000_000, hz), 8), Err(InitError::UnsupportedRate(hz)));
        }
        let r = Regs::new((31 << 16) | (31 << 8) | (1 << 2));
        assert_eq!(init_master(&r, &timing(100_000_000, 400_000), 8), Err(InitError::RateAboveIp(400_000)));
        assert!(init_master(&r, &timing(100_000_000, 100_000), 8).is_ok());
    }

    /// A controller that stays enabled (mid-transfer on a stuck bus) is not
    /// reprogrammed: the counts are writable only while it is disabled.
    #[test]
    fn a_controller_that_stays_enabled_is_refused() {
        let mut r = Regs::new(PARAM_32_FAST);
        r.stuck = true;
        assert_eq!(init_master(&r, &timing(100_000_000, 100_000), 8), Err(InitError::StillEnabled));
        assert!(!r.wrote(IC_CON));
    }

    /// Intel LPSS: an I2C function (CAPS type 0) is put in reset and
    /// released (function and iDMA); a UART or SPI function is refused
    /// untouched.
    #[test]
    fn an_lpss_function_is_released_only_when_it_is_an_i2c() {
        let r = Regs::new(PARAM_32_FAST);
        r.set(LPSS_PRIV + 0xFC, 0);
        assert_eq!(lpss_release(&r), Ok(()));
        assert_eq!(*r.writes.borrow(), vec![(LPSS_PRIV + 0x04, 0), (LPSS_PRIV + 0x04, 0x7)]);
        let r = Regs::new(PARAM_32_FAST);
        r.set(LPSS_PRIV + 0xFC, 1 << 4);
        assert_eq!(lpss_release(&r), Err(1));
        assert!(r.writes.borrow().is_empty());
    }
}

// The QEMU simulation's queued read (i2c.rs `sim::i2c_submit_read`): it
// completes at submit, stamped with the caller's clock, through the same
// per-bus completion slots the DesignWare path fills.
#[cfg(all(test, feature = "i2c-sim"))]
mod i2c_sim_queued {
    use super::i2c;

    #[test]
    fn a_queued_sim_read_completes_at_submit() {
        i2c::i2c_init();
        let t = i2c::i2c_submit_read(0, 0x68, 0x75, 1, 1234).expect("refused");
        let c = i2c::i2c_take(0, t).expect("not complete at submit");
        assert!(c.ok);
        assert_eq!(c.rd[0], 0x68, "WHO_AM_I");
        assert_eq!(c.at, 1234);
        // No device: completes as failed, never waits.
        let t2 = i2c::i2c_submit_read(0, 0x51, 0x00, 2, 1300).expect("refused");
        assert!(!i2c::i2c_take(0, t2).unwrap().ok);
        assert!(i2c::i2c_submit_read(0, 0x68, 0x00, 0, 1).is_none());
    }
}

// Kconfig I2C_SIM off: a build with no controller driver has no I2C device.
#[cfg(all(test, not(feature = "i2c-sim")))]
mod i2c_without_sim {
    use super::i2c;

    /// **Canary** `i2c-sim-always-canary`: the simulated devices are registered anyway.
    #[test]
    fn no_simulated_device_without_i2c_sim() {
        i2c::i2c_init();
        assert!(!i2c::i2c_detect(0, 0x68), "the simulated IMU answers without I2C_SIM");
        assert!(!i2c::i2c_detect(0, 0x76), "the simulated barometer answers without I2C_SIM");
        assert!(!i2c::i2c_detect(1, 0x40), "the simulated INA219 answers without I2C_SIM");
        let mut b = [0u8; 1];
        assert_eq!(i2c::i2c_read(0, 0x68, 0x75, &mut b), -1);
        let t = i2c::i2c_submit_read(0, 0x76, 0xD0, 1, 7).expect("refused");
        assert!(!i2c::i2c_take(0, t).expect("not complete at submit").ok);
    }
}

// The submit/wait request queue `mmc.rs` puts
// in front of each SD/eMMC controller, driven here by a fake one-command-
// at-a-time controller.
#[allow(dead_code, reason = "The host harness exercises a subset of the imported driver or platform module")]
#[path = "../../../../crates/drivers/block/src/dev_queue.rs"]
mod dev_queue;

// The SD card's CSD register, read by both SD host drivers.
#[path = "../../../../crates/drivers/block/src/sd_csd.rs"]
pub mod sd_csd;

// The SDHCI host driver itself (ADMA2 data path, interrupt completion), run
// over a register-level model of the controller and the card
// (`mmc_tests.rs`). It reaches the registers through the `Regs` trait, so the
// functions under test are the ones the kernel runs.
#[path = "../../../../crates/drivers/block/src/mmc.rs"]
pub mod mmc;

#[cfg(test)]
mod mmc_tests;

// The DesignWare MSHC driver (IDMAC chain, command state machine, interrupt
// completion, SD init), run over a register-level model of the controller and
// a card (`dwmshc_tests.rs`), through the same `Regs` seam.
#[path = "../../../../crates/drivers/block/src/dwmshc.rs"]
pub mod dwmshc;

#[cfg(test)]
mod dwmshc_tests;

#[cfg(test)]
mod dev_queue_tests {
    use super::dev_queue::DevQueue;
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    /// `true` once the programming lock is seen free, retried for up to
    /// 200 ms: another thread may hold it for a ticket or a register
    /// write, never for a device wait.
    fn lock_seen_free(q: &DevQueue) -> bool {
        let end = Instant::now() + Duration::from_millis(200);
        loop {
            if q.lock_free() { return true; }
            if Instant::now() >= end { return false; }
            std::thread::yield_now();
        }
    }

    fn until(what: &str, cond: impl Fn() -> bool) -> bool {
        let end = Instant::now() + Duration::from_secs(5);
        while !cond() {
            if Instant::now() >= end { eprintln!("timed out waiting for {what}"); return false; }
            std::thread::sleep(Duration::from_millis(1));
        }
        true
    }

    /// A controller that runs one command at a time: programming it while
    /// a command is in flight is an overlap; a wait completes the command.
    #[derive(Default)]
    struct FakeCtrl {
        busy: AtomicBool,
        programs: AtomicU32,
        overlaps: AtomicU32,
        completed: AtomicU32,
        /// Waits that found the programming lock held.
        waits_locked: AtomicU32,
    }

    impl FakeCtrl {
        fn program(&self) {
            self.programs.fetch_add(1, Ordering::SeqCst);
            if self.busy.swap(true, Ordering::SeqCst) {
                self.overlaps.fetch_add(1, Ordering::SeqCst);
            }
        }
        fn complete(&self) {
            self.busy.store(false, Ordering::SeqCst);
            self.completed.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[test]
    fn dev_queue_wait_runs_without_the_lock() {
        let q = DevQueue::new();
        let ctrl = FakeCtrl::default();
        let turn = q.submit();
        // The other direction too: programming does hold it.
        turn.program(|| {
            assert!(!q.lock_free(), "program() must run under the lock");
            ctrl.program();
        });
        turn.wait(|| {
            if !lock_seen_free(&q) { ctrl.waits_locked.fetch_add(1, Ordering::SeqCst); }
            ctrl.complete();
        });
        drop(turn);
        assert_eq!(ctrl.waits_locked.load(Ordering::SeqCst), 0, "a device wait ran with the lock held (F1)");
        assert_eq!(ctrl.completed.load(Ordering::SeqCst), 1);
        assert_eq!(q.pending(), 0);
    }

    #[test]
    fn dev_queue_serialises_two_requests_and_both_complete() {
        let q = Arc::new(DevQueue::new());
        let ctrl = Arc::new(FakeCtrl::default());
        let a_in_wait = Arc::new(AtomicBool::new(false));
        let release_a = Arc::new(AtomicBool::new(false));
        let order = Arc::new(std::sync::Mutex::new(Vec::new()));

        let a = {
            let (q, ctrl, a_in_wait, release_a, order) =
                (q.clone(), ctrl.clone(), a_in_wait.clone(), release_a.clone(), order.clone());
            std::thread::spawn(move || {
                let turn = q.submit();
                order.lock().unwrap().push(('a', turn.ticket()));
                turn.program(|| ctrl.program());
                turn.wait(|| {
                    a_in_wait.store(true, Ordering::SeqCst);
                    if !lock_seen_free(&q) { ctrl.waits_locked.fetch_add(1, Ordering::SeqCst); }
                    // The device is slow: the test decides when it finishes.
                    let end = Instant::now() + Duration::from_secs(5);
                    while !release_a.load(Ordering::SeqCst) && Instant::now() < end {
                        std::thread::yield_now();
                    }
                    ctrl.complete();
                });
            })
        };
        assert!(until("A in its device wait", || a_in_wait.load(Ordering::SeqCst)));

        let b = {
            let (q, ctrl, order) = (q.clone(), ctrl.clone(), order.clone());
            std::thread::spawn(move || {
                let turn = q.submit();
                order.lock().unwrap().push(('b', turn.ticket()));
                turn.program(|| ctrl.program());
                turn.wait(|| {
                    if !lock_seen_free(&q) { ctrl.waits_locked.fetch_add(1, Ordering::SeqCst); }
                    ctrl.complete();
                });
            })
        };
        // B is queued behind A: it holds a ticket, has not touched the
        // controller, and does not hold the lock while it waits its turn.
        assert!(until("B queued", || q.pending() == 2), "B never queued (pending {})", q.pending());
        std::thread::sleep(Duration::from_millis(20));
        assert_eq!(ctrl.programs.load(Ordering::SeqCst), 1, "B programmed a busy controller");
        let free_while_queued = lock_seen_free(&q);

        release_a.store(true, Ordering::SeqCst);
        a.join().unwrap();
        b.join().unwrap();

        assert!(free_while_queued, "the lock was held while A waited and B queued");
        assert_eq!(ctrl.waits_locked.load(Ordering::SeqCst), 0, "a device wait ran with the lock held (F1)");
        assert_eq!(ctrl.overlaps.load(Ordering::SeqCst), 0, "two commands in flight at once");
        assert_eq!(ctrl.programs.load(Ordering::SeqCst), 2);
        assert_eq!(ctrl.completed.load(Ordering::SeqCst), 2, "both requests complete");
        assert_eq!(*order.lock().unwrap(), vec![('a', 0), ('b', 1)], "served in submit order");
        assert_eq!(q.pending(), 0);
    }
}

// ---- virtio-input: the event -> byte keymap and the config parsing ----------
//
// `keymap.rs` (the input crate's, shared with PS/2) and `virtio/input_cfg.rs`
// are pure; the latter comes in with the rest of `virtio/mod.rs`. The
// interrupt handler runs over a device of memory in `input_wiring`.

#[cfg(test)]
mod virtio_input_keymap;

#[cfg(test)]
mod virtio_input_config;

// ---- PS/2: set-2 scancodes, mouse packets, the byte stream, the i8042 -------
//
// `azos_drv_input`'s `scancode`, `mouse`, `stream` and `i8042` are pure and
// come in at the root above. What the interrupt arm (`ps2.rs`) reads comes from
// fake ports in `input_wiring`; the real ones need a PC (the gate's x86 boot rows).

#[cfg(test)]
mod ps2_scancode;

#[cfg(test)]
mod ps2_mouse;

#[cfg(test)]
mod ps2_stream;

#[cfg(test)]
mod ps2_i8042;

#[cfg(test)]
mod input_events;
#[cfg(test)]
mod input_vouch;
#[cfg(test)]
mod input_wiring;

// ── The `Spi` interface over the simulated bus (S4 HAL H3) ───────────────────
//
// `spi.rs` here, over its in-memory simulation (the controllers' half names MMIO and
// is out of reach of the host). The I2C interface is served by the kernel's
// `I2cServer` (syscall-tests `device_guards`), which calls `i2c.rs` directly.
#[allow(dead_code, unused_imports, reason = "The host harness exercises a subset of the imported driver or platform module")]
#[path = "../../../../crates/drivers/bus/src/spi.rs"]
mod spi;

#[cfg(test)]
mod bus_ports {
    use super::{i2c, spi};
    use azos_devif::i2c::Bytes;
    use azos_devif::{outcome, Spi};

    /// The simulated devices, once: `i2c_init` and `spi_init` add them again
    /// on every call.
    fn init() {
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| {
            i2c::i2c_init();
            spi::spi_init();
        });
    }

    /// The SPI port: register reads, full-duplex transfers, the setup knobs
    /// and a chip select nothing answers.
    #[test]
    fn the_spi_port_transfers_reads_and_configures_the_simulated_bus() {
        init();
        let mut flash = spi::SpiPort::from_badge(azos_devif::spi::badge(0, 0));
        let id = flash.read(0, 3);
        assert!(id.is_ok());
        let mut b = [0u8; 3];
        assert_eq!(id.value.copy_to(&mut b), 3);
        assert_eq!(b, [0xEF, 0x40, 0x16], "the simulated flash's JEDEC id");
        let echoed = flash.transfer(Bytes::from_slice(&[9, 8, 7, 6]));
        assert_eq!(echoed.value, Bytes::from_slice(&[9, 8, 7, 6]));
        assert!(flash.write(Bytes::from_slice(&[1, 2])).is_ok());
        assert_eq!(flash.read(0, 3).value, Bytes::from_slice(&[1, 2, 7]));
        for bad in [0usize, 33] {
            let data = Bytes { n: bad as u32, w: [0; 4] };
            assert_eq!(flash.transfer(data).code, outcome::BAD_ARGUMENT);
            assert_eq!(flash.write(data).code, outcome::BAD_ARGUMENT);
        }
        assert_eq!(flash.read(256, 1).code, outcome::BAD_ARGUMENT);
        assert_eq!(flash.read(0, 33).code, outcome::BAD_ARGUMENT);

        assert!(flash.set_mode(3).is_ok());
        assert_eq!(flash.set_mode(4).code, outcome::BAD_ARGUMENT);
        assert!(flash.set_speed(10_000_000).is_ok());
        assert_eq!(flash.set_speed(999).code, outcome::BAD_ARGUMENT);
        assert_eq!(flash.set_speed(50_000_001).code, outcome::BAD_ARGUMENT);
        assert!(flash.hold_cs(true).is_ok());
        assert!(flash.hold_cs(false).is_ok());

        // The LIDAR on chip select 1 is another device; chip select 5 is none.
        let mut lidar = spi::SpiPort::from_badge(azos_devif::spi::badge(0, 1));
        assert_eq!(lidar.read(0, 1).value, Bytes::from_slice(&[0xA0]));

        // The controller is shared: each chip select is clocked with its own
        // setup, whichever configured the bus last, and a setup the controller
        // refuses is not kept. The flash holds mode 3 at 10 MHz from above.
        // **Canary.** Skip `spi_apply` in `on_bus`: the second line goes red.
        let prog = |cs, mode, hz, held| spi::Programmed { bus: 0, cs, mode, hz, held };
        assert!(lidar.set_mode(1).is_ok() && lidar.set_speed(2_000_000).is_ok());
        assert_eq!(spi::spi_programmed(), Some(prog(1, 1, 2_000_000, false)));
        assert!(flash.read(0, 1).is_ok());
        assert_eq!(spi::spi_programmed(), Some(prog(0, 3, 10_000_000, false)), "the flash transfer retimed the bus");
        assert!(lidar.write(Bytes::from_slice(&[0xA0])).is_ok());
        assert_eq!(spi::spi_programmed(), Some(prog(1, 1, 2_000_000, false)), "and the LIDAR's retimed it back");
        // A clock the controller cannot run: refused, and the setup stays.
        assert_eq!(lidar.set_speed(40_000_000).code, outcome::UNSUPPORTED);
        assert!(lidar.transfer(Bytes::from_slice(&[1])).is_ok());
        assert_eq!(spi::spi_programmed(), Some(prog(1, 1, 2_000_000, false)), "a refused clock was not kept");
        let mut nobody = spi::SpiPort::from_badge(azos_devif::spi::badge(0, 5));
        assert_eq!(nobody.transfer(Bytes::from_slice(&[1])).code, outcome::NO_RESOURCE);
        assert_eq!(nobody.read(0, 1).code, outcome::NO_RESOURCE);
        assert_eq!(nobody.set_mode(1).code, outcome::NO_RESOURCE);
    }
}

// The register window a bound board driver (GPIO, PWM, I2C, watchdog, DMA
// controller) is handed by the hardware bus (crates/drivers/base/src/window.rs).
// The MMIO halves that read it are `#[cfg(feature = "starfive")]` and absent on the
// host; this is the part of the mechanism that is ours: unbound means absent,
// one controller attaches once, and the buses are numbered in bind order.
#[path = "../../../../crates/drivers/base/src/window.rs"]
pub mod window;

#[cfg(test)]
mod window_tests {
    use super::window::{Taken, Window, Windows};

    #[test]
    fn an_unbound_window_has_no_base_and_the_first_attach_gives_it_one() {
        let w = Window::new();
        assert_eq!(w.base(), None, "no node bound: the driver is absent");
        assert_eq!(w.attach(0x1307_0000), Ok(()));
        assert_eq!(w.base(), Some(0x1307_0000));
    }

    #[test]
    fn a_one_controller_driver_refuses_a_second_node_and_keeps_the_first() {
        // **Canary.** Make `attach` overwrite: the second line goes red.
        let w = Window::new();
        w.attach(0x1304_0000).unwrap();
        assert_eq!(w.attach(0x1305_0000), Err(Taken));
        assert_eq!(w.base(), Some(0x1304_0000));
    }

    #[test]
    fn address_zero_is_not_a_window() {
        // 0 is how "unbound" reads; binding it would make the driver write
        // to the bottom of memory instead of reporting itself absent.
        let w = Window::new();
        assert_eq!(w.attach(0), Err(Taken));
        assert_eq!(w.base(), None);
        let ws = Windows::<2>::new();
        assert_eq!(ws.attach_next(0), Err(Taken));
    }

    #[test]
    fn i2c_buses_are_numbered_in_the_order_the_tree_binds_them() {
        let ws = Windows::<4>::new();
        assert_eq!(ws.base(0), None);
        assert_eq!(ws.attach_next(0x1005_0000), Ok(0));
        assert_eq!(ws.attach_next(0x1205_0000), Ok(1));
        assert_eq!(ws.attach_next(0x1206_0000), Ok(2));
        assert_eq!((ws.base(0), ws.base(1), ws.base(2), ws.base(3)),
                   (Some(0x1005_0000), Some(0x1205_0000), Some(0x1206_0000), None));
    }

    #[test]
    fn a_controller_is_not_a_bus_twice_and_the_buses_run_out() {
        let ws = Windows::<2>::new();
        assert_eq!(ws.attach_next(0x1003_0000), Ok(0));
        assert_eq!(ws.attach_next(0x1003_0000), Err(Taken), "the same controller twice");
        assert_eq!(ws.attach_next(0x1004_0000), Ok(1));
        assert_eq!(ws.attach_next(0x1005_0000), Err(Taken), "no bus left");
        assert_eq!(ws.base(2), None, "out of range is absent, not a panic");
    }
}

// ── The structured kernel log's wire (Kconfig KLOG) ─────────────────────────
//
// `klog/wire.rs` is what the kernel pushes with and `logd` and the toolbox's
// `log` read with: the real file, pulled in, so a reader cannot drift from the
// writer. It names nothing but `core`.
#[allow(dead_code, reason = "The host harness exercises a subset of the imported driver or platform module")]
#[path = "../../../../crates/drivers/console/src/klog/wire.rs"]
mod klog_wire;

#[cfg(test)]
mod klog;

// ── The SpacemiT K1 GPIO and PWM ───────────────────────────
//
// The register-level cores of `crates/drivers/gpio/src/gpio_k1.rs` and
// `crates/drivers/actuator/src/pwm_k1.rs`, the real files, run against models
// of the parts written from the Linux drivers they follow
// (`gpio_k1_tests.rs`, `pwm_k1_tests.rs`). Board validation is pending: each
// test file lists what its model does not know.
#[allow(dead_code, reason = "The host harness exercises a subset of the imported driver or platform module")]
#[path = "../../../../crates/drivers/gpio/src/gpio_k1.rs"]
mod gpio_k1;

#[cfg(test)]
mod gpio_k1_tests;

// The PL061 (QEMU aarch64 `virt`'s GPIO), the real file, against a register model.
#[allow(dead_code, reason = "The host harness exercises a subset of the imported driver or platform module")]
#[path = "../../../../crates/drivers/gpio/src/pl061.rs"]
mod pl061;

#[cfg(test)]
mod gpio_pl061_tests;
#[cfg(test)]
mod pl061_tests;

// The JH7110 sys pin controller's GPIO interrupt registers and the kill
// switch's debounce (front gpio-edge-irq), the real files, the first against
// a model of the block.
#[allow(dead_code, reason = "The host harness exercises a subset of the imported driver or platform module")]
#[path = "../../../../crates/drivers/gpio/src/gpio_jh7110_irq.rs"]
mod gpio_jh7110_irq;

#[cfg(test)]
mod gpio_jh7110_irq_tests;

#[allow(dead_code, reason = "The host harness exercises a subset of the imported driver or platform module")]
#[path = "../../../../crates/drivers/gpio/src/gpio_jh7110_out.rs"]
mod gpio_jh7110_out;

#[cfg(test)]
mod gpio_jh7110_out_tests;

#[allow(dead_code, reason = "The host harness exercises a subset of the imported driver or platform module")]
#[path = "../../../../crates/drivers/gpio/src/debounce.rs"]
mod debounce;

#[cfg(test)]
mod gpio_debounce_tests;

#[cfg(test)]
mod gpio_edge_path_tests;

#[path = "../../../../crates/drivers/actuator/src/pwm_range.rs"]
mod pwm_range;

#[allow(dead_code, reason = "The host harness exercises a subset of the imported driver or platform module")]
#[path = "../../../../crates/drivers/actuator/src/pwm_k1.rs"]
mod pwm_k1;

#[cfg(test)]
mod pwm_k1_tests;

#[allow(dead_code, reason = "The host harness exercises a subset of the imported driver or platform module")]
#[path = "../../../../crates/drivers/actuator/src/pwm_cfg.rs"]
mod pwm_cfg;

#[cfg(test)]
mod pwm_cfg_tests;

// ── The kernel's stop holds what it stopped (N345) ──────────────────────────
//
// The simulated GPIO and PWM backends QEMU runs, the real files, with the
// hold bookkeeping they share with the board backends (`stop_hold_tests.rs`).
#[allow(dead_code, unused_imports, reason = "The host harness exercises a subset of the imported driver or platform module")]
#[path = "../../../../crates/drivers/gpio/src/gpio.rs"]
mod gpio;

#[allow(dead_code, reason = "The host harness exercises a subset of the imported driver or platform module")]
#[path = "../../../../crates/drivers/gpio/src/hold.rs"]
mod hold;

#[allow(dead_code, reason = "The host harness exercises a subset of the imported driver or platform module")]
#[path = "../../../../crates/drivers/gpio/src/edges.rs"]
mod edges;

#[allow(dead_code, unused_imports, reason = "The host harness exercises a subset of the imported driver or platform module")]
#[path = "../../../../crates/drivers/actuator/src/pwm.rs"]
mod pwm;

#[allow(dead_code, reason = "The host harness exercises a subset of the imported driver or platform module")]
#[path = "../../../../crates/drivers/actuator/src/pwm_hold.rs"]
mod pwm_hold;

#[cfg(test)]
mod stop_hold_tests;

#[cfg(test)]
mod gpio_count_tests;

// ── GPIO controllers by number (front controller-instances) ────────────────
//
// The class registry (`instances.rs`), the GPIO class over it (`chips.rs`,
// controller 0 the `gpio` backend above) and the soft expander, the real
// files (`gpio_chips_tests.rs`).
#[allow(dead_code, reason = "The host harness exercises a subset of the imported driver or platform module")]
#[path = "../../../../crates/drivers/base/src/instances.rs"]
mod instances;

#[allow(dead_code, reason = "The host harness exercises a subset of the imported driver or platform module")]
#[path = "../../../../crates/drivers/gpio/src/chips.rs"]
mod chips;

#[allow(dead_code, reason = "The host harness exercises a subset of the imported driver or platform module")]
#[path = "../../../../crates/drivers/gpio/src/expander.rs"]
mod expander;

#[cfg(test)]
mod gpio_chips_tests;

// ── The sensor class (front sensor-class) ───────────────────────────────────
//
// The class (`sensors.rs`: channels, instances, streams), the real file
// (`sensor_class_tests.rs`).
#[allow(dead_code, unused_imports, reason = "The host harness exercises a subset of the imported driver or platform module")]
#[path = "../../../../crates/drivers/base/src/sensors.rs"]
mod sensors;

#[cfg(test)]
mod sensor_class_tests;

#[allow(dead_code, reason = "The host harness exercises a subset of the imported driver or platform module")]
#[path = "../../../../crates/drivers/gps/src/nmea.rs"]
mod nmea;

#[cfg(test)]
#[path = "../../../../crates/drivers/gps/src/pulse.rs"]
mod pulse;

#[cfg(test)]
#[path = "../../../../crates/drivers/cam-ring/src/pixels.rs"]
mod pixels;

#[cfg(test)]
mod fuzz;

// The contract level this suite was reviewed against (tools/lint/api_surface.py).
const _: () = assert!(azos_drvkit::API_LEVEL == 4);
