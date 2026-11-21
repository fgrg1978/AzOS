// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Host-side tests for the computation inside the driver class crates
//! (`crates/drivers/<class>`, `crates/drivers/rc-esc`).
//!
//! **WHY.** 11274 lines, zero tests, and it is the crate that touches the
//! hardware: GPIO, PWM, I2C, SPI, VirtIO, MACB, camera, ESC, rangefinder.
//! Going to a board with the driver layer never once unit-tested is the
//! opposite of the order this project wants.
//!
//! **What this can and cannot reach.** Most of the crate is MMIO — reads and
//! writes to device registers that do not exist on a laptop, and whose
//! behaviour is the device's, not ours. What *is* ours is the arithmetic
//! wrapped around them, and that is where a mistake is silent: a control loop
//! that computes the wrong output still writes a perfectly valid PWM register.
//!
//! The modules are pulled in with `#[path]`, so their `crate::` paths resolve
//! to **this** crate. That is why the stand-ins below are plain modules at the
//! root rather than a separate shim crate: `crate::clint::TIMER_FREQ` inside
//! the driver becomes `crate::clint::TIMER_FREQ` here, and the real module
//! never has to change. A driver that names a module of ANOTHER driver class
//! crate (`azos_drv_irqchip::clint::TIMER_FREQ`, `azos_records::kprintln!`)
//! reaches the same root stand-ins through the `extern crate self` aliases
//! below, one per class crate the pulled files name.


extern crate self as azos_drv_base;
extern crate self as azos_drv_irqchip;
extern crate self as azos_records;
extern crate self as azos_console;
extern crate self as azos_time;
extern crate self as azos_drv_virtio;
extern crate self as azos_drv_input;
extern crate self as azos_drv_block;
extern crate self as azos_drv_net;

/// Stand-in for `crate::clint`, reduced to the one constant the drivers read.
/// QEMU's value, because that is what the rest of the tree calibrates against.
pub mod clint {
    pub const TIMER_FREQ: u64 = 10_000_000;

    /// Monotonic tick source. The block driver uses this for its wall-clock
    /// timeout, so it has to advance -- a constant would make any deadline
    /// either never expire or expire instantly.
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

/// Stand-in for `crate::timebase`, the ISA-neutral name the tree's clock
/// reads migrated to (the real one delegates to `azos_arch::cpu::
/// now_ticks`, which is an instruction no host test can execute).
///
/// Delegates to [`clint::get_time`] above so there is ONE clock here: two
/// independent host clocks could disagree, and `blk.rs`'s wall-clock timeout
/// would then expire against a different timebase than the one a test reads.
pub mod timebase {
    /// Mirrors `azos_time::TIMER_FREQ`, which re-exports the
    /// same constant this shim already defines next door — one value, two
    /// names, so a test cannot read a different timebase than the code under
    /// test computes against.
    pub use super::clint::TIMER_FREQ;

    #[inline(always)]
    pub fn now() -> u64 {
        super::clint::get_time()
    }

    pub fn freq() -> u64 {
        TIMER_FREQ
    }
}

/// The `azos_time` stand-in: the clock the shim already pins, and the real
/// contract's deadline rounding over it.
pub use timebase::{freq, now, TIMER_FREQ};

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

/// `azos_time::deadline_after_ns`: the instant `ns` from now, rounded up.
pub fn deadline_after_ns(ns: u64) -> u64 {
    time_source::deadline_after_ns(&HostClock, ns)
}

/// The kernel's `azos_drvkit::Irq` over a message-signalled vector
/// (`azos_drv_base::kit_irq`), the real file.
#[path = "../../../../crates/drivers/base/src/kit_irq.rs"]
pub mod kit_irq;

/// Stand-in for the console RX ring's second producer, which
/// `virtio/input.rs` and `azos_drv_input::ps2` feed key bytes (`azos_console::uart::rx_push`). The host
/// has no UART; the keymap and config tests below do not reach the handler.
pub mod uart {
    pub fn rx_push(_c: u8) -> bool { false }
    pub fn rx_nudge() {}
}

/// `kprintln!` on the host. The drivers print diagnostics; swallowing them
/// would hide a message a failing test wants to show.
#[macro_export]
macro_rules! kprintln {
    () => { println!() };
    ($($arg:tt)*) => { println!($($arg)*) };
}

/// The leveled forms (`crates/drivers/console/src/uart.rs`): every level prints
/// on the host.
#[macro_export]
macro_rules! kerr {
    () => { println!() };
    ($($arg:tt)*) => { println!($($arg)*) };
}
#[macro_export]
macro_rules! kwarn {
    () => { println!() };
    ($($arg:tt)*) => { println!($($arg)*) };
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

/// `kprint!` (no newline) on the host. `i2c.rs`'s `i2c_scan` builds its address
/// grid a cell at a time with this, so pulling that module in needs both.
#[macro_export]
macro_rules! kprint {
    ($($arg:tt)*) => { print!($($arg)*) };
}

#[allow(dead_code)]
#[path = "../../../../crates/drivers/actuator/src/motor_pid.rs"]
mod motor_pid;

#[cfg(test)]
mod discipline;

// Device models with 32-bit register files, as the kit's `Mmio`.
#[cfg(test)]
#[macro_use]
mod mmio32;

// The real-time clock drivers (Kconfig DRV_RTC) against a model of each chip.
#[cfg(test)]
mod rtc;

// The driver environment's fakes (`crates/drivers/kit`).
#[cfg(test)]
mod drvkit_tests;

// The PC speaker (`crates/drivers/pcspk`) against a model of PIT channel 2.
#[cfg(test)]
mod pcspk_tests;

// The chips written over `I2cCall` (the IMU, the barometer) against a
// register file served as the `I2c` interface.
#[cfg(test)]
mod i2c_fake;
#[cfg(test)]
mod imu_tests;
#[cfg(test)]
mod baro_tests;

#[cfg(test)]
mod pid {
    use super::motor_pid::*;

    /// Proportional-only: output must be Kp x error, and the sign must follow
    /// the error. A sign inversion here drives the motor **away** from the
    /// setpoint — the classic runaway, and it looks like a mechanical fault.
    #[test]
    fn proportional_term_follows_the_error_sign() {
        let mut p = PidController::new(1, 0, 0);
        assert!(p.update(50, 0, 10) > 0, "under target must drive positive");
        let mut p = PidController::new(1, 0, 0);
        assert!(p.update(0, 50, 10) < 0, "over target must drive negative");
        let mut p = PidController::new(1, 0, 0);
        assert_eq!(p.update(0, 0, 10), 0, "no error, no output");
    }

    /// Output must be clamped to the PWM range. An unclamped controller does
    /// not fail here — it hands an out-of-range duty cycle to a register that
    /// silently truncates it, so the motor gets an arbitrary speed.
    #[test]
    fn output_is_clamped_to_the_pwm_range() {
        let mut p = PidController::new(1000, 0, 0);
        let hi = p.update(30_000, 0, 10);
        assert!(hi <= PID_OUTPUT_MAX, "output {hi} exceeds {PID_OUTPUT_MAX}");
        let mut p = PidController::new(1000, 0, 0);
        let lo = p.update(-30_000, 0, 10);
        assert!(lo >= PID_OUTPUT_MIN, "output {lo} below {PID_OUTPUT_MIN}");
    }

    /// **`dt_ms == 0` must not divide.** The derivative term divides by dt,
    /// and this kernel is `panic = "abort"`: a division by zero is a board
    /// reset, not an error. dt comes from a timer delta, so two ticks in the
    /// same millisecond reach it.
    #[test]
    fn zero_dt_returns_zero_rather_than_dividing() {
        let mut p = PidController::new(10, 10, 10);
        assert_eq!(p.update(100, 0, 0), 0);
    }

    /// **The i32 subtraction that used to trap.** `setpoint - measurement` is
    /// widened to i64 before subtracting; doing it the other way round
    /// overflows with `overflow-checks = true` whenever the operands are far
    /// apart, and `measurement` reaches `i32::MIN` because it is a velocity
    /// computed from encoder ticks a ring-3 task supplies. A trap there is not
    /// a caught error, it is a reset triggered from userspace.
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

    /// The integral term must accumulate while the error persists — that is
    /// what it is for. A controller whose integral silently stays zero reaches
    /// steady state with a permanent offset, which on a robot reads as "the
    /// left wheel is weaker".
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

// The `NetQueue` adapter over `virtio/net.rs` references
// `crate::net_queue` — pulled in here so those two `impl NetQueue for ...`
// blocks (and `net_queue`'s own `pick()` canaries) compile and run on the
// host, same as everything else in this file.
#[allow(dead_code)]
#[path = "../../../../crates/drivers/net/src/net_queue.rs"]
mod net_queue;

#[cfg(test)]
mod net_queue_tests;

// e1000e.rs: the wire format (descriptors, ring cursors, MAC and link decode)
// and its tests; the device half is behind the `e1000e` feature, off here,
// so the register map it alone uses reads as unused in this build.
#[allow(dead_code)]
#[path = "../../../../crates/drivers/net/src/e1000e.rs"]
mod e1000e;

// igc.rs: the I225/I226 wire format (advanced descriptors, queue registers,
// link and model decoding) over e1000e.rs's cursors, and its tests; its device
// half is behind the `igc` feature, off here.
#[allow(dead_code)]
#[path = "../../../../crates/drivers/net/src/igc.rs"]
mod igc;

// pci_nic.rs: the device half e1000e and igc share (rings, receive and
// transmit paths, the interrupt hook, `go_live`), without its PCI bring-up
// (behind the drivers' features, off here). `pci_nic_tests.rs` runs both
// drivers' wire maps through it over a register file in host memory.
#[allow(dead_code)]
#[path = "../../../../crates/drivers/net/src/pci_nic.rs"]
mod pci_nic;

#[cfg(test)]
mod pci_nic_tests;

// The kit's interrupt and DMA contracts, held by each host's implementation.
#[cfg(test)]
mod kit_tests;

// The input crate's pure modules (`azos_drv_input`), at the root as the
// `extern crate self` alias above names them: `virtio/input.rs` reaches the
// keymap and the event ring through that path, and the PS/2 modules reach
// each other with `super::`. `ps2.rs` (the port I/O and the interrupt arm)
// needs a machine and stays out.
#[allow(dead_code)]
#[path = "../../../../crates/drivers/input/src/keymap.rs"]
pub mod keymap;
#[allow(dead_code)]
#[path = "../../../../crates/drivers/input/src/events.rs"]
pub mod events;
#[allow(dead_code)]
#[path = "../../../../crates/drivers/input/src/scancode.rs"]
pub mod scancode;
#[allow(dead_code)]
#[path = "../../../../crates/drivers/input/src/mouse.rs"]
pub mod mouse;
#[allow(dead_code)]
#[path = "../../../../crates/drivers/input/src/stream.rs"]
pub mod stream;
#[allow(dead_code)]
#[path = "../../../../crates/drivers/input/src/i8042.rs"]
pub mod i8042;

// `unused_imports` too: `blk.rs` imports `kprintln` for paths this suite does
// not reach, which is the module's shape rather than a defect in it.
#[allow(dead_code, unused_imports)]
#[path = "../../../../crates/drivers/virtio/src/virtio/mod.rs"]
mod virtio;

// `blk.rs` names `crate::blkdev::FlushError` as its flush result, so the real
// `blkdev.rs` comes along. With neither `vf2` nor `k1` set it is the VirtIO
// backend, forwarding to the `virtio::blk` pulled in just above.
#[allow(dead_code)]
#[path = "../../../../crates/drivers/block/src/blkdev.rs"]
mod blkdev;

// `blkdev.rs` routes to the request layer once a device is bound to it.
#[allow(dead_code)]
#[path = "../../../../crates/drivers/block/src/queue.rs"]
mod queue;

// Host tests of the request layer over a fake hardware queue.
#[cfg(test)]
mod block_queue_tests;

// Host tests of the one block request and the partition stacked on a device.
#[cfg(test)]
mod block_req_tests;

// Host tests of virtio-blk's wire facts and queue arithmetic.
#[cfg(test)]
mod blk_proto_tests;

// The virtio wire crate against the specification's values, and the guest driver against the crate.
#[cfg(test)]
mod virtio_proto_tests;
#[cfg(test)]
mod virtio_rng_tests;

// `beep`, the toolbox's sound tool: the length of the tone in periods, the tone
// itself in integer arithmetic, the queue sizing the kernel's end agrees with.
#[allow(dead_code)]
#[path = "../../../../userspace/services/toolbox/src/beep.rs"]
mod beep;

#[cfg(test)]
mod beep_tests;

// The NVMe driver's queue plumbing without the device: the vector-to-route
// mapping, the queue-pair caps, the slot order, the completion ownership check.
#[allow(dead_code)]
#[path = "../../../../crates/drivers/block/src/nvme_route.rs"]
mod nvme_route;

#[cfg(test)]
mod nvme_route_tests;

// The SBSA Generic Watchdog and the AMD FCH watchdog: the register logic
// `azos_wdt` drives as found backends, over scripted registers.
#[allow(dead_code)]
#[path = "../../../../crates/drivers/wdt/src/wdt_sbsa.rs"]
mod wdt_sbsa;
#[allow(dead_code)]
#[path = "../../../../crates/drivers/wdt/src/wdt_sp5100.rs"]
mod wdt_sp5100;
#[cfg(test)]
mod wdt_tests;

// The AHCI SATA host driver itself (command list and table, PRDT over the
// staging pages, port restart, interrupt completion), run over a register-level
// model of the HBA and an ATA disk (`ahci_tests.rs`). It reaches the registers
// through the `Regs` trait, so the functions under test are the ones the
// kernel runs.
#[allow(dead_code)]
#[path = "../../../../crates/drivers/block/src/ahci.rs"]
mod ahci;

#[cfg(test)]
mod ahci_tests;
#[cfg(test)]
mod wait_fake;

/// What the device timeout policy (`azos_drv_api::recovery`) reported, per
/// test thread: one sink for every driver under test here (the hook is one
/// per process), each test reading the records its own thread made.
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

// `blkdev::write` reports to the block layer's write observer, a
// sibling module of `blkdev.rs` in its crate, so it comes along too.
#[allow(dead_code)]
#[path = "../../../../crates/drivers/block/src/write_observer.rs"]
mod write_observer;

/// An unbind's release of a device's mappings (`virtio::unmap_all`, which
/// virtio-blk's and virtio-rng's unbind run): a refused unmap is reported and
/// every mapping after it is still undone, so the driver goes to "released"
/// (everything mapped again by the next bring-up) instead of programming the
/// device over bus addresses some of which are gone. **Canary**: stop at the
/// first refusal (`?` across the unmaps, as before): the later mappings stay
/// and this row fails.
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
mod virtq {
    use super::virtio::*;

    /// A queue backed by real host memory, so the pointer arithmetic under
    /// test is exercised rather than avoided.
    ///
    /// Leaked on purpose: `Virtq` holds raw pointers and the tests outlive any
    /// scope a `Box` would give them.
    fn queue(num: u16) -> Virtq {
        // Built element-wise: the on-wire structs are `#[repr(C, packed)]`
        // and deliberately not `Copy`, so `[x; N]` does not apply. That is the
        // real layout the device sees, and the tests use it unchanged.
        let desc = Box::leak(Box::new(
            core::array::from_fn::<VirtqDesc, VIRTQ_CAPACITY, _>(
                |_| VirtqDesc { addr: 0, len: 0, flags: 0, next: 0 })));
        let avail = Box::leak(Box::new(VirtqAvail {
            flags: 0, idx: 0, ring: [0; VIRTQ_CAPACITY] }));
        let used = Box::leak(Box::new(VirtqUsed {
            flags: 0, idx: 0,
            ring: core::array::from_fn::<VirtqUsedElem, VIRTQ_CAPACITY, _>(
                |_| VirtqUsedElem { id: 0, len: 0 }) }));
        // Free list: 0 -> 1 -> ... -> num-1
        for i in 0..num as usize { desc[i].next = (i as u16) + 1; }
        let mut vq = Virtq::zeroed();
        vq.desc = desc.as_mut_ptr();
        vq.avail = avail;
        vq.used = used;
        vq.num = num;
        vq.free_head = 0;
        vq.free_count = num;
        vq
    }

    /// **The device writes the used ring, so `id` is untrusted input.** An
    /// out-of-range id would be an OOB read in `desc.add(id)` one frame up the
    /// stack. Three things must all hold: the poll reports nothing, the fault
    /// is counted, and — the part that is easy to get wrong — the bad entry is
    /// **consumed anyway**, because leaving it would re-read the same corrupt
    /// entry forever and wedge the queue.
    #[test]
    fn an_out_of_range_used_id_is_refused_counted_and_consumed() {
        unsafe {
            let mut vq = queue(16);
            (*vq.used).ring[0] = VirtqUsedElem { id: 99, len: 4 };  // 99 >= 16
            (*vq.used).idx = 1;
            assert_eq!(virtq_poll_with_len(&mut vq), None, "must not hand back an OOB id");
            assert_eq!(vq.bad_completions, 1, "the fault must leave a trace");
            assert_eq!(vq.last_used_idx, 1, "the bad entry must be consumed");
            // And the queue must still work afterwards: a good entry follows.
            (*vq.used).ring[1] = VirtqUsedElem { id: 3, len: 8 };
            (*vq.used).idx = 2;
            assert_eq!(virtq_poll_with_len(&mut vq), Some((3, 8)),
                       "queue wedged after a bad completion");
        }
    }

    /// An uninitialised queue must report "empty", not divide by zero.
    /// `virtq_poll_with_len` takes `% vq.num`, and with `panic = "abort"` a
    /// division by zero is a board reset — reachable if a driver polls before
    /// its queue is set up.
    #[test]
    fn an_uninitialised_queue_reports_empty_rather_than_dividing() {
        unsafe {
            let mut vq = Virtq::zeroed();          // num = 0, used = null
            assert_eq!(virtq_poll_with_len(&mut vq), None);
            let mut vq = queue(16);
            vq.num = 0;                            // used non-null, num zero
            assert_eq!(virtq_poll_with_len(&mut vq), None);
        }
    }

    /// **A corrupted free list must fail the allocation, not index out of
    /// bounds.** `free_head` can hold the 0xFFFF terminator while
    /// `free_count` still claims descriptors are available; indexing then
    /// writes outside the table and panics in `desc_used[idx]`.
    #[test]
    fn a_corrupt_free_head_fails_the_allocation() {
        unsafe {
            let mut vq = queue(16);
            vq.free_head = 0xFFFF;                 // terminator, not an index
            assert_eq!(virtq_alloc_desc(&mut vq), None);
            let mut vq = queue(16);
            vq.free_head = 16;                     // one past the end
            assert_eq!(virtq_alloc_desc(&mut vq), None);
        }
    }

    /// Allocation must not hand the same descriptor out twice, and the count
    /// must reach zero exactly at the queue size — the same uniqueness
    /// property the page allocator has, and the same silent corruption if it
    /// fails.
    #[test]
    fn every_descriptor_is_allocated_once() {
        unsafe {
            let mut vq = queue(16);
            let mut seen = std::collections::HashSet::new();
            for _ in 0..16 {
                let i = virtq_alloc_desc(&mut vq).expect("16 descriptors are free");
                assert!(seen.insert(i), "descriptor {i} handed out twice");
                assert!(i < 16, "descriptor {i} out of range");
            }
            assert_eq!(vq.free_count, 0);
            assert_eq!(virtq_alloc_desc(&mut vq), None, "exhaustion must fail");
        }
    }

    /// **Freeing must scrub the descriptor, not just relink it.** A freed
    /// descriptor that keeps its old `flags` still looks like "has next" while
    /// `.next` now points into the free list, so a chain walk reaching it —
    /// a duplicate completion from a hostile device — follows the free list to
    /// the 0xFFFF terminator and indexes far outside the table.
    #[test]
    fn freeing_scrubs_the_descriptor_so_a_chain_walk_terminates() {
        unsafe {
            let mut vq = queue(16);
            let i = virtq_alloc_desc(&mut vq).unwrap();
            let d = vq.desc.add(i);
            (*d).addr = 0xDEAD_BEEF;
            (*d).len = 512;
            (*d).flags = 1;                        // VIRTQ_DESC_F_NEXT
            virtq_free_desc(&mut vq, i);
            assert_eq!({ (*d).addr }, 0, "a stale address must not survive");
            assert_eq!({ (*d).len }, 0, "a stale length must not survive");
            assert_eq!({ (*d).flags }, 0, "flags must not still say 'has next'");
            assert!(!vq.desc_used[i]);
        }
    }

    /// Freeing out of range, or freeing twice, must be refused. A double free
    /// would put one descriptor in the list twice and hand it to two owners.
    #[test]
    fn a_double_or_out_of_range_free_is_refused() {
        unsafe {
            let mut vq = queue(16);
            let before = vq.free_count;
            virtq_free_desc(&mut vq, 99);          // out of range
            assert_eq!(vq.free_count, before, "an out-of-range free changed state");
            let i = virtq_alloc_desc(&mut vq).unwrap();
            virtq_free_desc(&mut vq, i);
            let after_first = vq.free_count;
            virtq_free_desc(&mut vq, i);           // again
            assert_eq!(vq.free_count, after_first, "double free must be a no-op");
        }
    }

    /// **The entropy read hands the device a buffer it may write.** Without
    /// `VIRTQ_DESC_F_WRITE` a spec-conforming device refuses to fill a
    /// read-only buffer, so the seed read never completes and every boot with
    /// the device prints `[ENTROPY] FAILED:`. A stray NEXT flag would make the
    /// device walk into whatever `.next` names. Address and length must be the
    /// ones asked for: the device DMAs exactly there.
    #[test]
    fn the_rng_read_descriptor_is_a_single_device_writable_buffer() {
        unsafe {
            let mut vq = queue(16);
            let buf = [0u8; 48];
            let addr = buf.as_ptr() as u64;
            let i = rng::arm_read(&mut vq, addr, 48).expect("a free descriptor");
            let d = vq.desc.add(i);
            assert_eq!({ (*d).flags } & VIRTQ_DESC_F_WRITE, VIRTQ_DESC_F_WRITE,
                       "the device must be allowed to write the buffer");
            assert_eq!({ (*d).flags } & VIRTQ_DESC_F_NEXT, 0, "a read is one descriptor");
            assert_eq!({ (*d).addr }, addr);
            assert_eq!({ (*d).len }, 48);
            assert!(vq.desc_used[i], "the descriptor must be marked in use");
            assert_eq!(vq.free_count, 15);
        }
    }

    /// A full queue must refuse the read, not arm a descriptor it does not own.
    #[test]
    fn the_rng_read_is_refused_on_a_full_queue() {
        unsafe {
            let mut vq = queue(16);
            for _ in 0..16 { virtq_alloc_desc(&mut vq).unwrap(); }
            assert_eq!(rng::arm_read(&mut vq, 0x1000, 8), None);
        }
    }

    /// **Pins the RISC-V QEMU `virt` transport window.** `blk.rs`, `net.rs`,
    /// `input.rs` and `rng.rs` check a device's base against one definition
    /// in `virtio::mod` (ISA-selected there; the aarch64 port,
    /// collapsed three copies into it), and the hardware bus enumerates the
    /// same window (`kernel/src/boot/hwbus.rs`), so a second ISA needs one new
    /// `#[cfg]` arm. This is a regression pin on the value that definition
    /// resolves to for a non-`aarch64`-bare-metal build (this crate's host
    /// target included), confirmed against `hw/riscv/virt.c`'s `VIRT_VIRTIO`
    /// MemMapEntry.
    ///
    /// **Canary.** Change any literal here (e.g. `0x1000_1000` ->
    /// `0x2000_1000`, or `8` -> `4`) and this fails; the bus would silently
    /// look for virtio devices at the wrong address range on real RISC-V
    /// hardware with no compiler error, since `usize` arithmetic accepts any
    /// value.
    #[test]
    fn the_riscv_virt_transport_window_matches_qemus_virt_c() {
        assert_eq!(super::virtio::VIRTIO_MMIO_BASE, 0x1000_1000);
        assert_eq!(super::virtio::VIRTIO_MMIO_STRIDE, 0x1000);
        assert_eq!(super::virtio::VIRTIO_MMIO_COUNT, 8);
    }

    /// **Discriminates (IO-QUEUES N1).** The doorbell is skipped only while
    /// the device sets `used.flags` NO_NOTIFY. Canary: make
    /// `virtq_device_wants_kick` return `true` unconditionally (the
    /// earlier behaviour) and the second assertion fails; invert the bit
    /// test and the first one does.
    #[test]
    fn the_doorbell_is_skipped_only_while_the_device_says_no_notify() {
        unsafe {
            let vq = queue(16);
            assert!(virtq_device_wants_kick(&vq), "flags 0: the device needs a doorbell");
            (*vq.used).flags = VIRTQ_USED_F_NO_NOTIFY;
            assert!(!virtq_device_wants_kick(&vq), "NO_NOTIFY: the device is draining");
            (*vq.used).flags = 0;
            assert!(virtq_device_wants_kick(&vq));
        }
    }

    /// **Discriminates (VIRTIO_F_EVENT_IDX).** The spec's test: notify when
    /// the index moved past `event`, wrap-around included. Canary: `<=` for
    /// `<` and the "nothing published" row flips.
    #[test]
    fn vring_need_event_matches_the_spec_across_the_wrap() {
        use super::virtio::vring_need_event as need;
        assert!(need(5, 6, 5), "6 passes event 5");
        assert!(!need(6, 6, 5), "6 reaches event 6 but does not pass it");
        assert!(need(7, 10, 5), "a batch 5..10 passes 7");
        assert!(!need(12, 10, 5), "event ahead of the batch");
        assert!(need(0xFFFF, 1, 0xFFFE), "across the u16 wrap");
        assert!(!need(2, 1, 0xFFFE), "ahead, across the wrap");
        assert!(!need(5, 5, 5), "nothing published");
        assert!(!need(4, 5, 5), "nothing published, event behind: still no doorbell");
    }

    /// **Discriminates.** With EVENT_IDX the doorbell follows the device's
    /// `avail_event` (`used.ring[num]`), not `used.flags`: NO_NOTIFY set but
    /// avail_event passed -> ring; flags clear but avail_event ahead -> no.
    /// Each decision consumes the published range (`kick_idx`).
    #[test]
    fn with_event_idx_the_kick_follows_avail_event_not_the_flags() {
        unsafe {
            let mut vq = queue(16);
            vq.event_idx = true;
            let avail_event = (vq.used as *mut u8).add(4 + 8 * 16) as *mut u16;
            (*vq.used).flags = VIRTQ_USED_F_NO_NOTIFY;
            *avail_event = 0;
            virtq_publish(&mut vq, 0);
            assert!(virtq_kick_decision(&mut vq), "idx 0 -> 1 passes avail_event 0");
            virtq_publish(&mut vq, 1);
            assert!(!virtq_kick_decision(&mut vq), "1 -> 2: device still at 0, told already");
            (*vq.used).flags = 0;
            *avail_event = 9;
            virtq_publish(&mut vq, 2);
            assert!(!virtq_kick_decision(&mut vq), "flags clear, but event 9 is ahead");
            vq.event_idx = false;
            virtq_publish(&mut vq, 3);
            assert!(virtq_kick_decision(&mut vq), "without EVENT_IDX the flags rule");
        }
    }

    /// **Discriminates.** With EVENT_IDX interrupts are switched through
    /// `used_event` (`avail.ring[num]`): on = the next entry to consume, off =
    /// half the index space away; `avail.flags` is left alone (the device
    /// ignores it). Without, the flag. Canary (`net-event-idx-flags` at
    /// runtime): the flags path with EVENT_IDX negotiated stalls RX in QEMU.
    #[test]
    fn with_event_idx_interrupts_are_switched_by_used_event() {
        unsafe {
            let mut vq = queue(16);
            vq.event_idx = true;
            vq.last_used_idx = 7;
            let used_event = (vq.avail as *mut u8).add(4 + 2 * 16) as *mut u16;
            virtq_set_interrupts(&mut vq, true);
            assert_eq!(*used_event, 7);
            assert!(super::virtio::vring_need_event(*used_event, 8, 7), "next entry interrupts");
            virtq_set_interrupts(&mut vq, false);
            assert!(!super::virtio::vring_need_event(*used_event, 7 + 16, 7), "a full ring does not");
            assert_eq!({ (*vq.avail).flags }, 0);
            vq.event_idx = false;
            virtq_set_interrupts(&mut vq, false);
            assert_eq!({ (*vq.avail).flags }, VIRTQ_AVAIL_F_NO_INTERRUPT);
        }
    }

    /// **Discriminates.** A queue of the virtio-net size (Kconfig, larger
    /// than blk's 16) publishes at `idx % num` and wraps there, inside the
    /// arrays `VIRTQ_CAPACITY` sizes. Canary: size the ring arrays by
    /// `VIRTIO_QUEUE_SIZE` again and this indexes out of bounds (panics).
    #[test]
    fn a_net_sized_queue_publishes_within_its_own_size_and_wraps() {
        let num = super::virtio::VIRTQ_CAPACITY as u16;
        assert!(num as usize >= azos_limits::NET_VIRTIO_RXQ_SIZE as usize);
        assert!(num as usize >= azos_limits::NET_VIRTIO_TXQ_SIZE as usize);
        unsafe {
            let mut vq = queue(num);
            for i in 0..(num as usize + 3) {
                assert!(virtq_publish(&mut vq, i % num as usize));
            }
            assert_eq!({ (*vq.avail).idx }, num + 3);
            assert_eq!({ (*vq.avail).ring[2] }, 2, "entry num+2 wrapped onto slot 2");
        }
    }
}

#[cfg(test)]
mod virtio_net_queue {
    use azos_drv_api::net::{NetError, NetQueue};
    use super::virtio::net::VirtioNetQueue;

    /// **Discriminates.** No MMIO on the host, so `init()` was never called
    /// and the device's own `ready` flag is false — `is_ready()` must say so
    /// rather than defaulting to `true`.
    #[test]
    fn uninitialised_device_is_not_ready() {
        assert!(!VirtioNetQueue.is_ready());
    }

    /// **Discriminates.** An empty frame must be refused before the device
    /// state is even touched — `post`'s bare `Err(())` gave no way to
    /// tell this apart from "ring full"; the trait now can.
    #[test]
    fn an_empty_frame_is_a_bad_length_not_not_ready() {
        assert_eq!(VirtioNetQueue.post(&[]), Err(NetError::BadLength));
    }

    /// **Discriminates.** Oversized frame, same bucket as empty: rejected on
    /// length before the device is asked anything.
    #[test]
    fn an_oversized_frame_is_a_bad_length() {
        let huge = [0u8; 1515]; // TX_BUF_SIZE (1514) + 1
        assert_eq!(VirtioNetQueue.post(&huge), Err(NetError::BadLength));
    }

    /// **Discriminates.** A correctly-sized frame against a device that was
    /// never initialised must fail `NotReady`, not `QueueFull` — the two
    /// used to be indistinguishable behind `post`'s `Result<(), ()>`.
    #[test]
    fn a_well_sized_frame_against_an_unready_device_is_not_ready() {
        assert_eq!(VirtioNetQueue.post(&[0xAA; 64]), Err(NetError::NotReady));
    }

    /// **Discriminates.** All-zero MAC before `init()`.
    #[test]
    fn mac_is_zero_before_init() {
        assert_eq!(VirtioNetQueue.mac(), [0u8; 6]);
    }

    /// `reap_rx` on an unready device hands nothing up, and `ring` on it
    /// touches nothing.
    #[test]
    fn reap_rx_on_an_unready_device_is_empty() {
        let mut calls = 0;
        assert_eq!(VirtioNetQueue.reap_rx(16, &mut |_| calls += 1), 0);
        assert_eq!(calls, 0);
        VirtioNetQueue.ring();
    }

    /// **Pins the Kconfig relation build.rs enforces:** a batch's buffers
    /// are off the ring while the stack handles them; half stays posted.
    #[test]
    fn the_rx_batch_leaves_half_the_ring_posted() {
        assert!(azos_limits::NET_RX_BATCH_MAX >= 1);
        assert!(azos_limits::NET_RX_BATCH_MAX <= azos_limits::NET_VIRTIO_RXQ_SIZE / 2);
    }
}

// The Synopsys DesignWare QoS MAC (`dwmac.rs`): generic over the register
// window and the DMA domain, so the whole bring-up, both rings and the
// MDIO/PHY machine run here against a model of the device. `dwmac::board`
// (feature `starfive`) is not compiled on the host.
#[allow(dead_code)]
#[path = "../../../../crates/drivers/net/src/dwmac.rs"]
mod dwmac;

#[cfg(test)]
mod dwmac_tests;

// can.rs: the CAN controller (the loopback with `can-loopback`, the MCP2515
// attach and service with `can-mcp2515`); mcp2515.rs: the chip's logic,
// tested against a register-level model of the part (mcp2515_tests.rs).
#[allow(dead_code)]
#[path = "../../../../crates/drivers/bus/src/can.rs"]
mod can;

#[allow(dead_code)]
#[path = "../../../../crates/drivers/bus/src/mcp2515.rs"]
mod mcp2515;

#[cfg(test)]
mod mcp2515_tests;

// The SPI masters (Kconfig SPI_PL022, SPI_DESIGNWARE): the bus rules they
// share (spi_ctl.rs) and each driver against a register-level model of its
// block. `--no-default-features` is the row without them.
#[cfg(feature = "spi-masters")]
#[allow(dead_code)]
#[path = "../../../../crates/drivers/bus/src/spi_ctl.rs"]
mod spi_ctl;
#[cfg(feature = "spi-masters")]
#[allow(dead_code)]
#[path = "../../../../crates/drivers/bus/src/spi_pl022.rs"]
mod spi_pl022;
#[cfg(feature = "spi-masters")]
#[allow(dead_code)]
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

    // Mirrors can.rs's private `CAN_STD_ID_MASK` / `CAN_EXT_ID_MASK` — those
    // constants aren't `pub`, so the mask value is duplicated here rather
    // than imported.
    const STD_MASK: u32 = 0x7FF;
    const EXT_MASK: u32 = 0x1FFF_FFFF;

    #[test]
    fn a_standard_id_is_masked_to_eleven_bits() {
        let f = CanFrame::standard(0x1ABC_DEF, &[]);
        assert_eq!(f.id, 0x1ABC_DEF & STD_MASK);
        assert!(!f.extended);
    }

    /// **The bug this pins.** `extended_frame` used to build its 29-bit mask
    /// and then hand the result to `standard`, which re-masked it down to 11
    /// bits — a 29-bit ID silently lost its top 18 bits while `extended`
    /// stayed `true`. A small ID (anything that fits in 11 bits) passes
    /// against both the buggy and the fixed code, so the id here is chosen
    /// to have bits set above bit 10 — that's the instant the two versions
    /// diverge.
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

// rc.rs is all process-global statics (RC_READY / RC_MODE / RC_FAILSAFE /
// RC_CHANNELS), so — like can_driver_lifecycle below — its tests live in one
// `#[test]` function rather than several independent ones: `cargo test` runs
// tests concurrently by default, and two tests calling `rc_init` on the same
// statics would race and make the outcome depend on scheduling rather than
// the code.
#[allow(dead_code)]
#[path = "../../../../crates/drivers/rc-esc/src/rc.rs"]
mod rc;

#[cfg(test)]
mod rc_failsafe {
    use super::rc::{self, RcMode};

    /// Both tests below drive `rc.rs`'s **global** driver state through
    /// `rc_init`, with different modes, and `cargo test` runs them on
    /// separate threads. Without this lock they race: one sets `Simulated`
    /// while the other is asserting `Sbus` is not ready, or the reverse.
    ///
    /// **Observed, not theorised.** `simulated_mode_still_reports_ready_with_failsafe_cleared` failed once
    /// and then passed 36/36 on three consecutive re-runs — the signature of
    /// a scheduling-dependent race, and the worst kind of red in a gate,
    /// because it looks like a regression in whatever was committed last.
    /// Adding three unrelated tests to this file was enough to change the
    /// interleaving and surface it.
    ///
    /// A module-level lock is enough HERE because `rc.rs` is the only global
    /// these two touch. That is a narrower claim than the crate-wide lock
    /// `tests/host/syscall-tests/src/harness.rs` takes, and it holds only while
    /// no other test in this file calls `rc_init` — a test that does must
    /// take this lock too.
    pub(super) static RC_SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// Take the lock, surviving a poisoning from a previously failed test:
    /// one panic must not convert every sibling into a second failure and
    /// bury the original.
    pub(super) fn serial() -> std::sync::MutexGuard<'static, ()> {
        RC_SERIAL.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// **The bug this pins.** `rc_init(Sbus)` / `rc_init(Ppm)` used to behave
    /// exactly like `rc_init(Simulated)`: mark the driver ready, clear
    /// failsafe, and hand `rc_read()`'s caller the same fixed neutral-stick
    /// array forever — with no SBUS/PPM decoder in this file ever updating
    /// it. A flight controller trusting that as "I have a live transmitter
    /// link" would never see the RC-link-loss failsafe fire, no matter how
    /// long the (nonexistent) receiver had been unplugged. `rc_read()` must
    /// fail closed for these modes: not ready, so `None`, exactly like
    /// before any `rc_init` call at all.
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

    /// The negative half: this must not be a test that always passes.
    /// `Simulated` mode is the one path that legitimately *is* ready — it is
    /// documented, QEMU/host-only synthetic data, not a stand-in for a live
    /// transmitter — so it must clear failsafe and hand back `Some`. If this
    /// failed too, the assertions above would be testing a `rc_read()` that
    /// always returns `None` regardless of mode, which proves nothing about
    /// the Sbus/Ppm path specifically.
    /// The SBUS byte source. Sbus mode starts not ready; one frame
    /// fed byte by byte (after line noise) makes it ready with the frame's
    /// sticks, counts it, and a frame carrying the failsafe bit raises the
    /// flag `rc_read` reports.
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
        // Noise before the start byte is dropped.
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

    /// A 25-byte run with a wrong end byte is dropped whole: no frame, no
    /// readiness.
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

    /// The `Simulated` stand-in is not a transmitter link: ready, no frames.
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

/// `sbus_encode` is the inverse of `sbus_decode` (the QEMU feeder
/// builds its frames with it), and `sbus_us_to_raw` of `sbus_channel_to_us`.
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

/// The SBUS frame decoder in `rc.rs`.
///
/// **No lock here, deliberately.** Every function under test is pure —
/// `sbus_decode`, `sbus_channel_to_us` and `sbus_frame_to_pulses` touch no
/// static, so these tests do not race `rc_failsafe`'s and do not need its
/// `RC_SERIAL` mutex. If a test is ever added here that applies a decoded
/// frame to the driver globals (via `rc_set_channels`), it must take *that*
/// mutex — the one at the top of `rc_failsafe` — and not a second one, since
/// two mutexes serialize nothing against each other.
///
/// **What this can and cannot reach.** The transport is a UART at 100 kbaud,
/// 8E2, signal-inverted, and none of that is exercisable off the board. The
/// bit unpacking is, and it is the half that fails silently: a mis-shifted
/// channel is still a plausible stick position, and the flight code has no
/// way to tell it from a real one.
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
#[allow(dead_code)]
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
#[allow(dead_code, unused_imports)]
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

// ── An unconfigured INA219 must not report a healthy battery ──────────────
//
// The chip logic lives in its own crate (`crates/drivers/ina219`, used above). It is a struct over a `Bus` trait now, not
// process-wide statics over the kernel's I2C, so each test owns its chip and
// its bus, and a reachable chip can finally be tested too.

#[cfg(test)]
mod ina219_no_fabricated_battery {
    use super::ina219::{Bus, Ina219, POWER_DATA_SIZE};

    /// A bus with an INA219 behind it, or with nothing (`present = false`).
    /// `writes` records every accepted write.
    struct FakeBus {
        present: bool,
        bus_voltage: u16,
        current: u16,
        writes: Vec<Vec<u8>>,
    }

    impl FakeBus {
        fn absent() -> Self {
            FakeBus { present: false, bus_voltage: 0, current: 0, writes: Vec::new() }
        }
        /// `mv` on the bus, `ma` drawn (0.1 mA LSB, as calibration 4096 sets).
        fn chip(mv: u16, ma: u16) -> Self {
            FakeBus { present: true, bus_voltage: (mv / 4) << 3, current: ma * 10, writes: Vec::new() }
        }
    }

    impl Bus for FakeBus {
        fn write(&mut self, data: &[u8]) -> bool {
            if self.present { self.writes.push(data.to_vec()); }
            self.present
        }
        fn read(&mut self, reg: u8, buf: &mut [u8]) -> bool {
            if !self.present || buf.len() != 2 { return false; }
            let v = match reg { 0x02 => self.bus_voltage, 0x04 => self.current, _ => 0 };
            buf.copy_from_slice(&v.to_be_bytes());
            true
        }
    }

    /// **The composition that made "never initialised" read as "battery
    /// full".** Pinned as arithmetic: `mah_used` = 0 (nothing polled) ->
    /// `capacity_pct` = 100 -> `failsafe_level` = 0, "no battery failsafe".
    /// Correct arithmetic for a real full pack; it is asserted so that the
    /// guard in `read_power` is understood as load-bearing.
    #[test]
    fn the_unpolled_state_composes_into_a_full_battery() {
        let chip = Ina219::new();
        assert_eq!(chip.mah_used(), 0, "nothing has polled");
        assert_eq!(chip.capacity_pct(), 100);
        assert_eq!(chip.failsafe_level(), 0, "reads as 'no failsafe'");
    }

    /// So `read_power` must refuse while unconfigured: 0 bytes, the sensor
    /// dispatch's "no data", and the buffer untouched.
    ///
    /// **Canary.** Delete the `!self.initialized` half of the guard: this goes
    /// red while the arithmetic test above stays green.
    #[test]
    fn read_power_refuses_while_the_chip_is_unconfigured() {
        let chip = Ina219::new();
        let mut buf = [0xAAu8; POWER_DATA_SIZE];
        assert_eq!(chip.read_power(&mut buf), 0,
            "an unconfigured INA219 must report NO data, not a full battery");
        assert!(buf.iter().all(|&b| b == 0xAA), "the buffer must be untouched");
    }

    /// `Monitor` is the `PowerMon` interface both hosts serve (ring 3 behind
    /// an endpoint, the kernel per direct call), so the two placements answer
    /// from the same code: `read` is the record and the acquisition stamp,
    /// `stats` the counters.
    ///
    /// **Canary.** Swap the `samples`/`failures` fields in `Monitor::stats`, or
    /// drop the `acq_ns` stamp from `read`: this goes red.
    #[test]
    fn monitor_answers_the_power_mon_interface_from_the_chip_state() {
        use azos_devif::powermon::PowerMon;
        use azos_devif::outcome;
        use azos_ina219::Monitor;
        let mut bus = FakeBus::chip(7400, 1500);
        let mut chip = Ina219::new();
        assert_eq!(Monitor { chip: &chip, acq_ns: 7 }.read().code, outcome::NOT_READY, "unconfigured: no data");
        assert!(chip.init(&mut bus));
        chip.poll(&mut bus, 1_000);
        chip.poll(&mut bus, 101_000);
        let mut direct = [0u8; POWER_DATA_SIZE];
        assert_eq!(chip.read_power(&mut direct), POWER_DATA_SIZE);
        let r = Monitor { chip: &chip, acq_ns: 0x1122_3344_5566_7788 }.read();
        assert!(r.is_ok());
        let mut got = [0u8; POWER_DATA_SIZE];
        assert_eq!(r.value.copy_to(&mut got), POWER_DATA_SIZE);
        assert_eq!(got, direct);
        assert_eq!(r.value.acq_ns, 0x1122_3344_5566_7788);
        let st = Monitor { chip: &chip, acq_ns: 0 }.stats().value;
        assert_eq!(st.samples, 2, "two samples");
        assert_eq!(st.failures, 0, "no failures");
        assert!(st.configured);
        assert_eq!(st.charge_ma_us, 1500 * 100_000, "1500 mA over the 100 ms between the two samples");
    }

    /// A buffer too small is refused independently of initialisation.
    #[test]
    fn a_short_buffer_is_refused_independently_of_initialisation() {
        let mut bus = FakeBus::chip(7400, 1500);
        let mut chip = Ina219::new();
        assert!(chip.init(&mut bus));
        chip.poll(&mut bus, 0);
        let mut small = [0u8; POWER_DATA_SIZE - 1];
        assert_eq!(chip.read_power(&mut small), 0);
    }

    /// **A chip that is not there stays unconfigured.** The in-kernel
    /// `ina219_init` marked the chip ready without checking that its writes
    /// landed, so an absent monitor then answered `read_power` from its boot
    /// defaults. Now the two configuration writes decide it.
    ///
    /// **Canary.** Make `init` set `initialized = true` unconditionally: the
    /// first assertion goes red.
    #[test]
    fn an_absent_chip_is_not_configured_and_reports_nothing() {
        let mut bus = FakeBus::absent();
        let mut chip = Ina219::new();
        assert!(!chip.init(&mut bus), "no device answered the configuration writes");
        assert!(!chip.is_initialized());
        chip.poll(&mut bus, 0);
        assert_eq!(chip.sample_count(), 0);
        assert_eq!(chip.read_failures(), 0, "an unconfigured chip is not polled at all");
        assert_eq!(chip.read_power(&mut [0u8; POWER_DATA_SIZE]), 0);
    }

    /// **A poll that cannot reach the chip must publish nothing.** Configured
    /// while present, then gone: every register read fails. Zero volts and
    /// zero amps would be a specific, alarming claim about the pack; the last
    /// good sample stays, `sample_count` does not move, `read_failures` does,
    /// one per poll (the first failed register aborts the poll).
    ///
    /// **Canary.** Decode `buf` in `read_register` whatever `Bus::read`
    /// returned: `sample_count` advances and the voltage drops to 0.
    #[test]
    fn a_poll_that_cannot_reach_the_chip_publishes_nothing() {
        let mut bus = FakeBus::chip(7400, 1500);
        let mut chip = Ina219::new();
        assert!(chip.init(&mut bus));
        chip.poll(&mut bus, 0);
        assert_eq!((chip.sample_count(), chip.voltage_mv()), (1, 7400));
        bus.present = false;
        for _ in 0..5 { chip.poll(&mut bus, 0); }
        assert_eq!(chip.sample_count(), 1, "a failed poll is not a sample");
        assert_eq!(chip.read_failures(), 5, "one failure per poll, visible");
        assert_eq!(chip.voltage_mv(), 7400, "the last good sample stays");
        assert!(!chip.sag_detected(), "a chip that stopped answering is not a sag");
    }

    /// The good path, which the in-kernel tests could not reach from the
    /// host: calibration then config written, the record decoded.
    #[test]
    fn a_configured_chip_publishes_the_record() {
        let mut bus = FakeBus::chip(7400, 1500);
        let mut chip = Ina219::new();
        assert!(chip.init(&mut bus));
        assert_eq!(bus.writes, vec![vec![0x05, 0x10, 0x00], vec![0x00, 0x39, 0x9F]],
            "calibration 4096, then config 0x399F");
        chip.poll(&mut bus, 0);
        let mut b = [0u8; POWER_DATA_SIZE];
        assert_eq!(chip.read_power(&mut b), POWER_DATA_SIZE);
        assert_eq!(u16::from_le_bytes([b[0], b[1]]), 7400);
        assert_eq!(u16::from_le_bytes([b[2], b[3]]), 1500);
        assert_eq!(u32::from_le_bytes([b[4], b[5], b[6], b[7]]), 0);
        assert_eq!((b[8], b[9], b[10], b[11]), (100, 0, 0, 0));
    }

    /// Sag: a drop of more than 500 mV between two samples, and only then.
    #[test]
    fn a_voltage_drop_past_the_threshold_is_a_sag() {
        let mut bus = FakeBus::chip(7400, 0);
        let mut chip = Ina219::new();
        assert!(chip.init(&mut bus));
        chip.poll(&mut bus, 0);
        bus.bus_voltage = (7000 / 4) << 3;
        chip.poll(&mut bus, 0);
        assert!(!chip.sag_detected(), "400 mV is under the threshold");
        bus.bus_voltage = (6400 / 4) << 3;
        chip.poll(&mut bus, 0);
        assert!(chip.sag_detected(), "600 mV is past it");
    }

    /// mAh: summed raw (mA x us) and divided at read time. 36 000 intervals
    /// of 100 ms at 1 mA is 1 mAh; per-sample division would give 0.
    #[test]
    fn mah_integrates_without_per_poll_truncation() {
        let mut bus = FakeBus::chip(7400, 1);
        let mut chip = Ina219::new();
        assert!(chip.init(&mut bus));
        for i in 0..=36_000u64 { chip.poll(&mut bus, i * 100_000); }
        assert_eq!(chip.mah_used(), 1);
    }

    // ── The charge follows the clock, not a cadence ──────
    //
    // Each sample's current is weighted by the time the driver's clock
    // measured since the previous published sample. Before, every poll stood
    // for a nominal 1/`INA219_POLL_HZ` s, so a driver woken late (host load,
    // a lower-priority hart) under-counted the pack by exactly the lateness.
    //
    // **Canary** (by hand): make `poll` add `current_ma x
    // 100_000` per sample, ignoring `now_us` — the fixed cadence it replaced.
    // The irregular-interval, slow-cadence, gap and backwards-clock tests go
    // red (4); the first-sample test stays green (no interval to weigh).

    /// The first sample has no interval behind it: no charge.
    #[test]
    fn the_first_sample_adds_no_charge() {
        let mut bus = FakeBus::chip(7400, 1500);
        let mut chip = Ina219::new();
        assert!(chip.init(&mut bus));
        chip.poll(&mut bus, 5_000_000);
        assert_eq!(chip.charge_ma_us(), 0);
    }

    /// Irregular intervals: 100 ms, 250 ms, 1 s at 1500 mA is 1500 mA x
    /// 1.35 s, not three nominal 100 ms periods.
    #[test]
    fn charge_is_current_times_the_measured_interval() {
        let mut bus = FakeBus::chip(7400, 1500);
        let mut chip = Ina219::new();
        assert!(chip.init(&mut bus));
        for t in [0u64, 100_000, 350_000, 1_350_000] { chip.poll(&mut bus, t); }
        assert_eq!(chip.charge_ma_us(), 1500 * 1_350_000);
    }

    /// An hour at 1500 mA is 1500 mAh whatever the cadence: sampled every
    /// 250 ms here (a cadence-counting sum reads 600).
    #[test]
    fn an_hour_at_a_slow_cadence_is_still_the_hours_charge() {
        let mut bus = FakeBus::chip(7400, 1500);
        let mut chip = Ina219::new();
        assert!(chip.init(&mut bus));
        for i in 0..=14_400u64 { chip.poll(&mut bus, i * 250_000); }
        assert_eq!(chip.mah_used(), 1500);
        assert_eq!(chip.capacity_pct(), 58, "(3600 - 1500) / 3600");
    }

    /// Failed reads publish no sample and leave the sample time where it
    /// was, so the next good sample covers the whole gap.
    #[test]
    fn a_failed_read_leaves_the_gap_to_the_next_good_sample() {
        let mut bus = FakeBus::chip(7400, 1500);
        let mut chip = Ina219::new();
        assert!(chip.init(&mut bus));
        chip.poll(&mut bus, 0);
        bus.present = false;
        for t in [100_000u64, 200_000, 300_000, 400_000, 500_000] { chip.poll(&mut bus, t); }
        assert_eq!(chip.charge_ma_us(), 0, "a failed read is not a sample");
        bus.present = true;
        chip.poll(&mut bus, 1_000_000);
        assert_eq!(chip.charge_ma_us(), 1500 * 1_000_000);
        assert_eq!(chip.sample_count(), 2);
    }

    /// A clock reading earlier than the last sample adds nothing (and does
    /// not wrap into an enormous interval).
    #[test]
    fn a_clock_that_went_backwards_adds_nothing() {
        let mut bus = FakeBus::chip(7400, 1500);
        let mut chip = Ina219::new();
        assert!(chip.init(&mut bus));
        chip.poll(&mut bus, 1_000_000);
        chip.poll(&mut bus, 500_000);
        assert_eq!(chip.charge_ma_us(), 0);
    }
}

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
#[allow(dead_code)]
#[path = "../../../../crates/core/irq/src/gic.rs"]
mod gic_select;

#[cfg(test)]
mod gic_select_tests {
    use super::gic_select::{from_node, Finder, Gic};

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
        assert_eq!(from_node(&compat(&["arm,gic-v3"]), w, Some(w)), Some(Gic::V3));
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
        f.node(&compat(&["arm,gic-v3"]), (0x0800_0000, 0x1_0000), None);
        f.node(&compat(&["arm,gic-400"]), (0x1000, 0x1000), Some((0x2000, 0x1000)));
        assert_eq!(f.done(), Some(Gic::V3), "the first GIC node wins, as before");
    }
}

// ── MSI identities requested for a hart that is not up (NVMe queue per CPU) ──
//
// `msi_pending.rs` is pure bookkeeping over atomics; `irqchip::enable_irq`
// (riscv64 AIA) and `irqchip::init` are its two callers.
#[allow(dead_code)]
#[path = "../../../../crates/core/irq/src/msi_pending.rs"]
mod msi_pending;

#[cfg(test)]
mod msi_pending_tests {
    use super::msi_pending::{MsiPending, IDS};

    fn swept(p: &MsiPending<4>, hart: u32) -> Vec<u32> {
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
        let p = MsiPending::<4>::new();
        assert!(p.request(1, 9));
        assert!(p.request(1, 70));
        assert!(p.request(2, 11));
        assert!(p.request(1, 255));
        assert_eq!(swept(&p, 1), vec![9, 70, 255]);
        assert_eq!(swept(&p, 2), vec![11]);
        assert_eq!(swept(&p, 3), Vec::<u32>::new());
    }

    /// A hart that has come up cannot be reached any more: the request says
    /// so, and a request made before is not lost by saying so.
    ///
    /// Canary: do not set `up` in `hart_init` — the late request answers true.
    #[test]
    fn a_request_for_a_hart_already_up_is_refused() {
        let p = MsiPending::<4>::new();
        assert!(p.request(1, 9));
        assert_eq!(swept(&p, 1), vec![9]);
        assert!(!p.request(1, 10), "hart 1 will not sweep again by itself");
        assert!(p.request(2, 10), "hart 2 is not up yet");
    }

    /// The requests stay for a hart that goes offline and comes back
    /// (hotplug runs `init` again): it enables the same identities.
    ///
    /// Canary: clear the word in `hart_init` after the sweep — the second
    /// sweep is empty.
    #[test]
    fn a_hart_that_comes_back_enables_the_same_identities() {
        let p = MsiPending::<4>::new();
        assert!(p.request(3, 40));
        assert_eq!(swept(&p, 3), vec![40]);
        assert_eq!(swept(&p, 3), vec![40]);
    }

    #[test]
    fn a_withdrawn_request_is_not_swept() {
        let p = MsiPending::<4>::new();
        assert!(p.request(1, 9));
        assert!(p.request(1, 10));
        p.cancel(1, 9);
        assert_eq!(swept(&p, 1), vec![10]);
    }

    /// Identity 0 does not exist, nor do the ones past the counted range or
    /// the harts past the table: refused, never a panic or a wrapped bit.
    #[test]
    fn identities_and_harts_out_of_range_are_refused() {
        let p = MsiPending::<4>::new();
        assert!(!p.request(1, 0));
        assert!(!p.request(1, IDS));
        assert!(!p.request(4, 9));
        p.cancel(4, 9);
        p.cancel(1, IDS);
        assert_eq!(swept(&p, 1), Vec::<u32>::new());
        p.hart_init(4, |_| panic!("no such hart"));
    }
}

// ── riscv64 ring-3 interrupt ownership ─────────────────
//
// `user_irq.rs`'s bitmaps build on the host; its controller half
// (`bind`/`mask`/`unmask`/`release`) is riscv64-only and not compiled here.
#[allow(dead_code)]
#[path = "../../../../crates/core/irq/src/user_irq.rs"]
mod user_irq;

#[cfg(test)]
mod user_irq_tests {
    use super::user_irq::{bindable, dtb_trigger, mark, mark_kernel, note_dtb_trigger, owned, unmark};

    /// A line the kernel enabled for itself (the console, a virtio vector)
    /// is refused to ring 3; source 0 and sources past the table are too.
    ///
    /// Canary: drop `!test(&KERNEL, irq)` from `bindable` — line 10 binds.
    #[test]
    fn kernel_lines_and_out_of_range_sources_are_not_bindable() {
        mark_kernel(10);
        assert!(!bindable(10), "the console line is bindable");
        assert!(!mark(10));
        assert!(!owned(10));
        assert!(!bindable(0));
        assert!(!bindable(256));
        assert!(bindable(11));
    }

    /// Marking owns exactly that line; unmarking forgets exactly it.
    ///
    /// Canary: `fetch_and(!bit)` -> `fetch_and(bit)` in `clear` — the
    /// neighbour 13 loses its ownership.
    #[test]
    fn ownership_is_per_line() {
        assert!(mark(12));
        assert!(mark(13));
        assert!(owned(12) && owned(13) && !owned(14) && !owned(44));
        assert!(unmark(12));
        assert!(!owned(12));
        assert!(owned(13), "the neighbour lost its ownership");
        assert!(!unmark(12), "a line nobody owns was released");
    }

    /// The device tree's trigger reads back per source; an undescribed one
    /// is `None`, not level.
    #[test]
    fn dtb_triggers_read_back() {
        note_dtb_trigger(20, true);
        note_dtb_trigger(21, false);
        assert_eq!(dtb_trigger(20), Some(true));
        assert_eq!(dtb_trigger(21), Some(false));
        assert_eq!(dtb_trigger(22), None);
        note_dtb_trigger(20, false);
        assert_eq!(dtb_trigger(20), Some(false), "a later note overrides");
    }

    // ── Routing by affinity ──────────────────────────────────

    /// A pinned owner gets its pin, an unpinned one the hart it binds from;
    /// either only when that hart takes external interrupts, else the boot
    /// hart. Hart ids past the 32-bit ready set fall back too.
    ///
    /// Canaries: return `boot` unconditionally (the old rule) — the first
    /// assertion reads 0; drop the ready test — a pin to a hart that never
    /// came up (5) is honoured.
    #[test]
    fn a_line_follows_the_pin_then_the_binding_hart_then_the_boot_hart() {
        use super::user_irq::route_for;
        let ready = 0b1111; // harts 0..=3 took `hart_ready`
        assert_eq!(route_for(3, 1, ready, 0), 3, "a pinned owner's line goes to its pin");
        assert_eq!(route_for(2, 2, ready, 1), 2);
        assert_eq!(route_for(-1, 1, ready, 0), 1, "an unpinned owner's line goes where it binds");
        assert_eq!(route_for(5, 1, ready, 0), 0, "a pin to a hart that takes no interrupts");
        assert_eq!(route_for(-1, 6, ready, 2), 2, "a binding hart that takes no interrupts");
        assert_eq!(route_for(3, 1, 0b0001, 0), 0, "a secondary that never came up");
        assert_eq!(route_for(40, 1, u32::MAX, 0), 0, "a hart id past the ready set");
    }

    /// The route is per line and remembered until the next bind; a delivery
    /// is reported once per bind, only after it happened, and a new bind
    /// starts the report over.
    ///
    /// Canaries: skip the `TAKEN` reset in `set_route` — the report right
    /// after the rebind names the old delivery; test-and-set `REPORTED` with
    /// a plain load — the second `first_delivery` is `Some`.
    #[test]
    fn a_route_is_per_line_and_its_first_delivery_is_reported_once() {
        use super::user_irq::{first_delivery, note_hart_ready, note_taken, ready_mask, routed_hart, set_route};
        assert_eq!(routed_hart(40), None, "a line never bound has no route");
        set_route(40, 3);
        set_route(41, 1);
        assert_eq!(routed_hart(40), Some(3));
        assert_eq!(routed_hart(41), Some(1), "the neighbour's route");
        assert_eq!(first_delivery(40), None, "reported before any delivery");
        note_taken(40, 3);
        assert_eq!(first_delivery(40), Some(3));
        assert_eq!(first_delivery(40), None, "reported twice");
        note_taken(40, 3);
        assert_eq!(first_delivery(40), None, "a later delivery of the same bind");
        set_route(40, 2);
        assert_eq!(routed_hart(40), Some(2), "a later bind moves the line");
        assert_eq!(first_delivery(40), None, "the previous bind's delivery was reported again");
        note_taken(40, 2);
        assert_eq!(first_delivery(40), Some(2));
        assert_eq!(routed_hart(400), None, "a line past the table");
        note_hart_ready(2);
        assert_eq!(ready_mask() & 0b100, 0b100);
        let before = ready_mask();
        note_hart_ready(33);
        assert_eq!(ready_mask(), before, "hart 33 changed the ready set");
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
#[allow(dead_code)]
#[path = "../../../../crates/drivers/console/src/console_defer.rs"]
mod console_defer;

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
        fn with<R>(&self, f: impl FnOnce(&mut ConsoleDefer<N>) -> R) -> R {
            f(&mut self.0.lock().unwrap())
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
        fn put_all(&mut self, b: &[u8]) {
            self.out.extend_from_slice(b);
        }
        fn fits(&self, b: &[u8]) -> bool {
            b.len() <= self.free
        }
        fn room(&self) -> usize {
            self.free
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
#[allow(dead_code)] // only the test module calls it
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
#[allow(dead_code)] // only the test module calls it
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
#[allow(dead_code)]
#[path = "../../../../crates/drivers/console/src/console_rx.rs"]
mod console_rx;

#[cfg(test)]
mod console_rx_owner {
    use super::console_rx::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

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

#[allow(dead_code)]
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
#[allow(dead_code)]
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
#[allow(dead_code)]
#[path = "../../../../crates/drivers/bus/src/i2c_txn.rs"]
mod i2c_txn;

// ── i2c_k1.rs: the SpacemiT K1 I2C master ──────────────────────
//
// The step machine runs here against a model of the controller written from
// the mainline driver (`i2c_k1_tests.rs`). Board validation is pending.
#[allow(dead_code)]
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
        /// IC_ENABLE; the model's disable takes effect at once (an idle bus).
        enabled: Cell<bool>,
        dropped_writes: Cell<u32>,
        rx_overflows: Cell<u32>,
        /// IC_TAR writes made while enabled: the controller ignores them.
        tar_ignored: Cell<u32>,
        /// Register reads and writes: what one service step costs.
        accesses: Cell<u32>,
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
                enabled: Cell::new(false),
                dropped_writes: Cell::new(0),
                rx_overflows: Cell::new(0),
                tar_ignored: Cell::new(0),
                accesses: Cell::new(0),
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
            if let Some(c) = bus.take(ticket) {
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
#[allow(dead_code)]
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
#[cfg(test)]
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

// The submit/wait request queue `mmc.rs` puts
// in front of each SD/eMMC controller, driven here by a fake one-command-
// at-a-time controller.
#[allow(dead_code)]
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
// interrupt handler needs a device and is covered by the gate's `virtio-input`
// rows instead.

#[cfg(test)]
mod virtio_input_keymap {
    use super::keymap::*;

    /// Linux evdev codes of the letter rows, in key order.
    const ROWS: [(&str, u16); 3] = [("qwertyuiop", 16), ("asdfghjkl", 30), ("zxcvbnm", 44)];

    fn press(km: &mut Keymap, code: u16) -> Option<u8> {
        km.key(code, 1)
    }
    fn tap(km: &mut Keymap, code: u16) -> Option<u8> {
        let b = km.key(code, 1);
        assert_eq!(km.key(code, 0), None, "a release gives no byte");
        b
    }

    #[test]
    fn every_letter_maps_to_itself_and_shifted_to_its_capital() {
        let mut km = Keymap::new();
        for (row, first) in ROWS {
            for (i, ch) in row.bytes().enumerate() {
                assert_eq!(tap(&mut km, first + i as u16), Some(ch), "{}", ch as char);
            }
        }
        km.key(KEY_LEFTSHIFT, 1);
        for (row, first) in ROWS {
            for (i, ch) in row.bytes().enumerate() {
                assert_eq!(tap(&mut km, first + i as u16), Some(ch.to_ascii_uppercase()));
            }
        }
    }

    #[test]
    fn digits_and_their_shifted_symbols() {
        let mut km = Keymap::new();
        let plain = b"1234567890";
        let shifted = b"!@#$%^&*()";
        for i in 0..10u16 {
            assert_eq!(tap(&mut km, 2 + i), Some(plain[i as usize]));
        }
        km.key(KEY_RIGHTSHIFT, 1);
        for i in 0..10u16 {
            assert_eq!(tap(&mut km, 2 + i), Some(shifted[i as usize]));
        }
    }

    #[test]
    fn enter_backspace_space_tab_and_escape() {
        let mut km = Keymap::new();
        assert_eq!(tap(&mut km, KEY_ENTER), Some(b'\r'), "the console reads CR for Enter");
        assert_eq!(tap(&mut km, KEY_KPENTER), Some(b'\r'));
        assert_eq!(tap(&mut km, KEY_BACKSPACE), Some(0x7f), "the shell's editor deletes on 0x7f");
        assert_eq!(tap(&mut km, KEY_SPACE), Some(b' '));
        assert_eq!(tap(&mut km, KEY_TAB), Some(b'\t'));
        assert_eq!(tap(&mut km, KEY_ESC), Some(0x1b));
    }

    #[test]
    fn punctuation_keys() {
        let mut km = Keymap::new();
        // - = [ ] ; ' ` \ , . /
        let plain = [(12, b'-'), (13, b'='), (26, b'['), (27, b']'), (39, b';'), (40, b'\''),
                     (41, b'`'), (43, b'\\'), (51, b','), (52, b'.'), (53, b'/')];
        let shifted = [(12, b'_'), (13, b'+'), (26, b'{'), (27, b'}'), (39, b':'), (40, b'"'),
                       (41, b'~'), (43, b'|'), (51, b'<'), (52, b'>'), (53, b'?')];
        for (c, b) in plain { assert_eq!(tap(&mut km, c), Some(b), "code {}", c); }
        km.key(KEY_LEFTSHIFT, 1);
        for (c, b) in shifted { assert_eq!(tap(&mut km, c), Some(b), "shift code {}", c); }
    }

    #[test]
    fn shift_is_held_not_latched_and_each_shift_key_counts() {
        let mut km = Keymap::new();
        assert_eq!(press(&mut km, KEY_LEFTSHIFT), None, "a modifier gives no byte");
        assert_eq!(tap(&mut km, KEY_A), Some(b'A'));
        assert_eq!(km.key(KEY_LEFTSHIFT, 0), None);
        assert_eq!(tap(&mut km, KEY_A), Some(b'a'), "released shift is gone");
        // Both shifts down, one up: still shifted.
        km.key(KEY_LEFTSHIFT, 1);
        km.key(KEY_RIGHTSHIFT, 1);
        km.key(KEY_LEFTSHIFT, 0);
        assert!(km.shift());
        assert_eq!(tap(&mut km, KEY_A), Some(b'A'));
        km.key(KEY_RIGHTSHIFT, 0);
        assert!(!km.shift());
    }

    #[test]
    fn a_release_is_silent_and_a_repeat_repeats() {
        let mut km = Keymap::new();
        assert_eq!(km.key(KEY_A, 1), Some(b'a'));
        assert_eq!(km.key(KEY_A, 2), Some(b'a'), "autorepeat is another byte");
        assert_eq!(km.key(KEY_A, 0), None);
    }

    #[test]
    fn control_letters_are_control_bytes() {
        let mut km = Keymap::new();
        km.key(KEY_LEFTCTRL, 1);
        assert_eq!(tap(&mut km, 46), Some(0x03), "^C");
        assert_eq!(tap(&mut km, 32), Some(0x04), "^D");
        assert_eq!(tap(&mut km, KEY_ENTER), Some(b'\r'), "ctrl does not touch non-letters");
        km.key(KEY_LEFTCTRL, 0);
        assert_eq!(tap(&mut km, 46), Some(b'c'));
    }

    #[test]
    fn caps_lock_flips_letters_only_and_toggles_once_per_press() {
        let mut km = Keymap::new();
        km.key(KEY_CAPSLOCK, 1);
        km.key(KEY_CAPSLOCK, 2);
        km.key(KEY_CAPSLOCK, 0);
        assert_eq!(tap(&mut km, KEY_A), Some(b'A'));
        assert_eq!(tap(&mut km, 2), Some(b'1'), "digits are not letters");
        km.key(KEY_LEFTSHIFT, 1);
        assert_eq!(tap(&mut km, KEY_A), Some(b'a'), "caps xor shift");
        assert_eq!(tap(&mut km, 2), Some(b'!'));
        km.key(KEY_LEFTSHIFT, 0);
        km.key(KEY_CAPSLOCK, 1);
        km.key(KEY_CAPSLOCK, 0);
        assert_eq!(tap(&mut km, KEY_A), Some(b'a'));
    }

    #[test]
    fn routing_decides_where_every_kind_of_event_goes() {
        let mut km = Keymap::new();
        assert_eq!(route(&mut km, EV_SYN, 0, 0, true), Route::Consumed);
        assert_eq!(route(&mut km, EV_KEY, KEY_A, 1, true), Route::Byte(b'a'));
        assert_eq!(route(&mut km, EV_KEY, KEY_A, 0, true), Route::Consumed, "the release of a byte key");
        assert_eq!(route(&mut km, EV_KEY, KEY_LEFTSHIFT, 1, true), Route::Publish, "the terminal server tracks modifiers too");
        assert_eq!(route(&mut km, EV_KEY, KEY_A, 1, true), Route::Byte(b'A'), "route updated the modifiers");
        // Not the console's: the terminal server's ring.
        assert_eq!(route(&mut km, EV_REL, 0, 5, true), Route::Publish, "mouse motion");
        assert_eq!(route(&mut km, EV_ABS, 0, 100, true), Route::Publish, "tablet position");
        assert_eq!(route(&mut km, EV_KEY, BTN_MOUSE, 1, true), Route::Publish, "mouse button");
        assert_eq!(route(&mut km, EV_KEY, 59, 1, true), Route::Publish, "F1 has no byte");
        assert_eq!(route(&mut km, EV_KEY, 59, 0, true), Route::Publish);
    }

    /// **Discriminates** the one arbiter: while a task holds the focus no key
    /// becomes a console byte and nothing but the modifiers reaches the
    /// terminal server's ring; the input server's stream alone gets them. The
    /// router before it typed every key into the console whoever held the
    /// focus, so a passphrase typed into a window reached the shell.
    #[test]
    fn a_key_with_the_focus_elsewhere_never_reaches_the_console() {
        let mut km = Keymap::new();
        for code in 0..BTN_MOUSE {
            if is_modifier(code) {
                continue;
            }
            for v in [1, 2, 0] {
                assert_eq!(route(&mut km, EV_KEY, code, v, false), Route::Withheld, "key {code} value {v}");
            }
        }
        // The pointer is the holder's too.
        assert_eq!(route(&mut km, EV_REL, 0, 5, false), Route::Withheld, "mouse motion");
        assert_eq!(route(&mut km, EV_ABS, 0, 100, false), Route::Withheld, "tablet position");
        assert_eq!(route(&mut km, EV_KEY, BTN_MOUSE, 1, false), Route::Withheld, "mouse button");
        assert_eq!(route_pointer(EV_REL, false), Route::Withheld);
        assert_eq!(route_pointer(EV_REL, true), Route::Publish);
        assert_eq!(route_pointer(EV_SYN, false), Route::Consumed);
        // A modifier carries no text: the terminal server keeps following it,
        // and the keymap too, so the console's next letter is right.
        assert_eq!(route(&mut km, EV_KEY, KEY_LEFTSHIFT, 1, false), Route::Publish);
        assert_eq!(route(&mut km, EV_KEY, KEY_A, 1, true), Route::Byte(b'A'), "the focus came back with Shift down");
        assert_eq!(route(&mut km, EV_KEY, KEY_LEFTSHIFT, 0, false), Route::Publish);
        assert_eq!(route(&mut km, EV_KEY, KEY_A, 1, true), Route::Byte(b'a'));
    }

    /// The chord is the console's whoever holds the focus: its press is
    /// [`Route::Attention`] (the producer hands the keyboard back to the
    /// console), Delete alone or with one modifier is a plain key.
    #[test]
    fn the_attention_chord_reaches_the_console_whoever_holds_the_focus() {
        for console in [false, true] {
            let plain = if console { Route::Publish } else { Route::Withheld };
            let mut km = Keymap::new();
            assert_eq!(route(&mut km, EV_KEY, KEY_DELETE, 1, console), plain, "Delete alone");
            assert_eq!(route(&mut km, EV_KEY, KEY_DELETE, 0, console), plain);
            assert_eq!(route(&mut km, EV_KEY, KEY_RIGHTCTRL, 1, console), Route::Publish);
            assert_eq!(route(&mut km, EV_KEY, KEY_DELETE, 1, console), plain, "Ctrl+Delete is no chord");
            assert_eq!(route(&mut km, EV_KEY, KEY_LEFTALT, 1, console), Route::Publish);
            assert_eq!(route(&mut km, EV_KEY, KEY_DELETE, 1, console), Route::Attention, "Ctrl+Alt+Delete");
            assert!(km.ctrl() && km.alt());
            // A repeat is not a second chord.
            assert_eq!(route(&mut km, EV_KEY, KEY_DELETE, 2, console), plain);
        }
    }

    #[test]
    fn a_packed_event_unpacks_to_the_same_triple() {
        for (t, c, v) in [(1u16, 30u16, 1u32), (2, 0, 0xffff_fffb), (3, 0x35, 0x7fff), (0xffff, 0xffff, u32::MAX)] {
            assert_eq!(unpack(pack(t, c, v)), (t, c, v));
        }
        assert_ne!(pack(1, 2, 3), pack(1, 3, 2), "code and value are not interchangeable");
    }
}

#[cfg(test)]
mod virtio_input_config {
    use super::virtio::input_cfg::*;

    /// A fake device: the answer for each `(select, subsel)`, and a log of the queries.
    struct Fake {
        answers: Vec<((u8, u8), Vec<u8>)>,
        asked: Vec<(u8, u8)>,
        /// What `size` claims, when it lies.
        size_override: Option<usize>,
    }
    impl Fake {
        fn new(answers: Vec<((u8, u8), Vec<u8>)>) -> Self {
            Fake { answers, asked: Vec::new(), size_override: None }
        }
        fn read(&mut self, select: u8, subsel: u8, out: &mut [u8; CFG_MAX]) -> usize {
            self.asked.push((select, subsel));
            let Some((_, a)) = self.answers.iter().find(|(k, _)| *k == (select, subsel)) else { return 0 };
            for (i, b) in a.iter().enumerate().take(CFG_MAX) { out[i] = *b; }
            self.size_override.unwrap_or(a.len())
        }
    }

    fn bitmap(bits: &[usize]) -> Vec<u8> {
        let n = bits.iter().max().map_or(0, |m| m / 8 + 1);
        let mut v = vec![0u8; n];
        for b in bits { v[b / 8] |= 1 << (b % 8); }
        v
    }

    fn info(answers: Vec<((u8, u8), Vec<u8>)>) -> (Info, Vec<(u8, u8)>) {
        let mut f = Fake::new(answers);
        let i = read_info(&mut |s, u, o| f.read(s, u, o));
        (i, f.asked)
    }

    fn keyboard() -> Vec<((u8, u8), Vec<u8>)> {
        vec![
            ((CFG_ID_NAME, 0), b"QEMU Virtio Keyboard".to_vec()),
            ((CFG_EV_BITS, 1), bitmap(&[1, 14, 28, 30, 57, 100])),
        ]
    }

    #[test]
    fn bits_are_little_endian_within_the_bitmap_and_clear_past_its_end() {
        let m = [0b0000_0010u8, 0b1000_0000];
        assert!(bit_set(&m, 1));
        assert!(bit_set(&m, 15));
        assert!(!bit_set(&m, 0));
        assert!(!bit_set(&m, 8));
        assert!(!bit_set(&m, 16), "past the end is clear, not a panic");
        assert!(!bit_set(&[], 0));
    }

    #[test]
    fn a_keyboard_is_recognised_with_its_name() {
        let (i, _) = info(keyboard());
        assert_eq!(i.kind, Kind::Keyboard);
        assert_eq!(i.name(), "QEMU Virtio Keyboard");
    }

    #[test]
    fn the_queries_use_the_selectors_the_spec_names() {
        let (_, asked) = info(keyboard());
        assert!(asked.contains(&(0x01, 0)), "ID_NAME");
        assert!(asked.contains(&(0x11, 1)), "EV_BITS for EV_KEY");
        assert!(asked.contains(&(0x11, 2)), "EV_BITS for EV_REL: a type exists when its bitmap does");
        assert!(asked.contains(&(0x11, 3)), "EV_BITS for EV_ABS");
    }

    #[test]
    fn a_mouse_a_tablet_and_a_button_box_are_told_apart() {
        let mouse = vec![
            ((CFG_ID_NAME, 0), b"QEMU Virtio Mouse".to_vec()),
            ((CFG_EV_BITS, 1), bitmap(&[0x110, 0x111])),
            ((CFG_EV_BITS, 2), bitmap(&[0, 1, 8])),
        ];
        assert_eq!(info(mouse).0.kind, Kind::Pointer);
        let tablet = vec![
            ((CFG_EV_BITS, 1), bitmap(&[0x110])),
            ((CFG_EV_BITS, 3), bitmap(&[0, 1])),
        ];
        assert_eq!(info(tablet).0.kind, Kind::Tablet);
        // Keys, but no letters: not a keyboard.
        let buttons = vec![
            ((CFG_EV_BITS, 1), bitmap(&[116, 114, 115])),
        ];
        assert_eq!(info(buttons).0.kind, Kind::Other);
        // Letters but no Enter: not a keyboard either.
        let letters = vec![
            ((CFG_EV_BITS, 1), bitmap(&[30])),
        ];
        assert_eq!(info(letters).0.kind, Kind::Other);
    }

    #[test]
    fn a_device_that_answers_nothing_is_other_and_nameless() {
        let (i, _) = info(vec![]);
        assert_eq!(i.kind, Kind::Other);
        assert_eq!(i.name(), "");
    }

    #[test]
    fn a_size_larger_than_the_buffer_is_clamped() {
        let mut f = Fake::new(keyboard());
        f.size_override = Some(255);
        let mut out = [0u8; CFG_MAX];
        assert_eq!(query(&mut |s, u, o| f.read(s, u, o), CFG_ID_NAME, 0, &mut out), CFG_MAX);
    }

    #[test]
    fn a_name_is_cut_at_nul_and_unprintable_bytes_are_marked() {
        let (i, _) = info(vec![((CFG_ID_NAME, 0), b"Pad\x00ignored".to_vec())]);
        assert_eq!(i.name(), "Pad");
        let (i, _) = info(vec![((CFG_ID_NAME, 0), vec![b'A', 0x1b, 0xff, b'B'])]);
        assert_eq!(i.name(), "A??B", "device text never reaches the log raw");
        let long = vec![b'x'; 100];
        let (i, _) = info(vec![((CFG_ID_NAME, 0), long)]);
        assert_eq!(i.name().len(), 32, "the name is bounded");
    }
}

// ---- PS/2: set-2 scancodes, mouse packets, the byte stream, the i8042 -------
//
// `azos_drv_input`'s `scancode`, `mouse`, `stream` and `i8042` are pure and
// come in at the root above. The port I/O and the interrupt arm (`ps2.rs`) need
// a PC: the gate's x86 boot rows cover them.

#[cfg(test)]
mod ps2_scancode {
    use super::keymap::{Keymap, Route, route, EV_KEY};
    use super::scancode::{Decoder, KEY_PRINT};

    /// Feed `bytes`, collecting the key events.
    fn run(d: &mut Decoder, bytes: &[u8]) -> Vec<(u16, u32)> {
        bytes.iter().filter_map(|&b| d.feed(b)).collect()
    }

    #[test]
    fn a_make_is_a_press_and_f0_then_the_code_is_the_release() {
        let mut d = Decoder::new();
        assert_eq!(run(&mut d, &[0x1C, 0xF0, 0x1C]), [(30, 1), (30, 0)], "A");
        // The prefix is consumed by the one code that follows it.
        assert_eq!(run(&mut d, &[0x1C]), [(30, 1)]);
    }

    #[test]
    fn extended_keys_use_e0_and_do_not_alias_the_plain_ones() {
        let mut d = Decoder::new();
        // Right Ctrl (E0 14) is 97; the left one (14) is 29.
        assert_eq!(run(&mut d, &[0xE0, 0x14, 0xE0, 0xF0, 0x14]), [(97, 1), (97, 0)]);
        assert_eq!(run(&mut d, &[0x14, 0xF0, 0x14]), [(29, 1), (29, 0)]);
        // Keypad Enter (E0 5A) is 96, Enter (5A) is 28.
        assert_eq!(run(&mut d, &[0xE0, 0x5A, 0x5A]), [(96, 1), (28, 1)]);
        // The four arrows.
        assert_eq!(run(&mut d, &[0xE0, 0x75, 0xE0, 0x72, 0xE0, 0x6B, 0xE0, 0x74]),
                   [(103, 1), (108, 1), (105, 1), (106, 1)]);
    }

    #[test]
    fn a_held_key_repeats_as_value_2_until_released() {
        let mut d = Decoder::new();
        assert_eq!(run(&mut d, &[0x1C, 0x1C, 0x1C]), [(30, 1), (30, 2), (30, 2)]);
        assert_eq!(run(&mut d, &[0xF0, 0x1C, 0x1C]), [(30, 0), (30, 1)], "released, then a new press");
        // The extended and plain tables keep separate state.
        assert_eq!(run(&mut d, &[0xE0, 0x75, 0x75, 0xE0, 0x75]), [(103, 1), (72, 1), (103, 2)]);
    }

    #[test]
    fn f7_has_the_only_make_code_above_7f_and_does_not_alias_f5() {
        let mut d = Decoder::new();
        assert_eq!(run(&mut d, &[0x83, 0x03]), [(65, 1), (63, 1)], "F7 then F5");
        assert_eq!(run(&mut d, &[0x83]), [(65, 2)], "F7 held");
        assert_eq!(run(&mut d, &[0xF0, 0x83, 0x03]), [(65, 0), (63, 2)], "F5 is still down");
    }

    #[test]
    fn print_screen_drops_its_fake_shifts() {
        let mut d = Decoder::new();
        let make = [0xE0, 0x12, 0xE0, 0x7C];
        let brk = [0xE0, 0xF0, 0x7C, 0xE0, 0xF0, 0x12];
        assert_eq!(run(&mut d, &make), [(KEY_PRINT, 1)]);
        assert_eq!(run(&mut d, &brk), [(KEY_PRINT, 0)]);
        // A real left shift is untouched.
        assert_eq!(run(&mut d, &[0x12]), [(42, 1)]);
    }

    #[test]
    fn pause_is_swallowed_whole_and_the_next_key_is_clean() {
        let mut d = Decoder::new();
        let pause = [0xE1, 0x14, 0x77, 0xE1, 0xF0, 0x14, 0xF0, 0x77];
        assert_eq!(run(&mut d, &pause), []);
        assert_eq!(run(&mut d, &[0x1C]), [(30, 1)]);
    }

    #[test]
    fn keyboard_replies_and_noise_are_no_key_and_clear_a_prefix() {
        let mut d = Decoder::new();
        for b in [0xFA, 0xFE, 0xAA, 0x00, 0xFF, 0x7F, 0x80] {
            assert_eq!(d.feed(b), None, "{b:#x}");
        }
        // A prefix followed by garbage does not leak into the next key.
        assert_eq!(run(&mut d, &[0xF0, 0xFA, 0x1C]), [(30, 1)]);
        assert_eq!(run(&mut d, &[0xE0, 0xFA, 0x32]), [(48, 1)], "B, not an extended key");
    }

    #[test]
    fn the_whole_us_main_block_reaches_the_keymap_with_the_right_byte() {
        // (set-2 make, expected unshifted byte, expected shifted byte).
        let rows: &[(u8, u8, u8)] = &[
            (0x0E, b'`', b'~'), (0x16, b'1', b'!'), (0x1E, b'2', b'@'), (0x26, b'3', b'#'),
            (0x25, b'4', b'$'), (0x2E, b'5', b'%'), (0x36, b'6', b'^'), (0x3D, b'7', b'&'),
            (0x3E, b'8', b'*'), (0x46, b'9', b'('), (0x45, b'0', b')'), (0x4E, b'-', b'_'),
            (0x55, b'=', b'+'), (0x15, b'q', b'Q'), (0x1D, b'w', b'W'), (0x24, b'e', b'E'),
            (0x2D, b'r', b'R'), (0x2C, b't', b'T'), (0x35, b'y', b'Y'), (0x3C, b'u', b'U'),
            (0x43, b'i', b'I'), (0x44, b'o', b'O'), (0x4D, b'p', b'P'), (0x54, b'[', b'{'),
            (0x5B, b']', b'}'), (0x5D, b'\\', b'|'), (0x1C, b'a', b'A'), (0x1B, b's', b'S'),
            (0x23, b'd', b'D'), (0x2B, b'f', b'F'), (0x34, b'g', b'G'), (0x33, b'h', b'H'),
            (0x3B, b'j', b'J'), (0x42, b'k', b'K'), (0x4B, b'l', b'L'), (0x4C, b';', b':'),
            (0x52, b'\'', b'"'), (0x1A, b'z', b'Z'), (0x22, b'x', b'X'), (0x21, b'c', b'C'),
            (0x2A, b'v', b'V'), (0x32, b'b', b'B'), (0x31, b'n', b'N'), (0x3A, b'm', b'M'),
            (0x41, b',', b'<'), (0x49, b'.', b'>'), (0x4A, b'/', b'?'), (0x29, b' ', b' '),
            (0x7C, b'*', b'*'),
        ];
        let mut d = Decoder::new();
        let mut km = Keymap::new();
        let byte_of = |km: &mut Keymap, d: &mut Decoder, make: u8| -> Route {
            let (c, v) = d.feed(make).expect("a press");
            let r = route(km, EV_KEY, c, v, true);
            assert_eq!(d.feed(0xF0), None);
            let (c2, v2) = d.feed(make).expect("a release");
            assert_eq!(v2, 0);
            assert_eq!(route(km, EV_KEY, c2, v2, true), Route::Consumed, "a release gives no byte");
            r
        };
        for &(make, plain, _) in rows {
            assert_eq!(byte_of(&mut km, &mut d, make), Route::Byte(plain), "{make:#x}");
        }
        // Left shift (12) held: the shifted column.
        let (c, v) = d.feed(0x12).unwrap();
        assert_eq!(route(&mut km, EV_KEY, c, v, true), Route::Publish);
        for &(make, _, shifted) in rows {
            assert_eq!(byte_of(&mut km, &mut d, make), Route::Byte(shifted), "shifted {make:#x}");
        }
    }

    #[test]
    fn enter_backspace_tab_escape_and_keypad_enter_are_console_bytes() {
        let mut d = Decoder::new();
        let mut km = Keymap::new();
        let mut one = |bytes: &[u8]| {
            let mut last = Route::Consumed;
            for &b in bytes {
                if let Some((c, v)) = d.feed(b) {
                    last = route(&mut km, EV_KEY, c, v, true);
                }
            }
            last
        };
        assert_eq!(one(&[0x5A]), Route::Byte(b'\r'));
        assert_eq!(one(&[0xE0, 0x5A]), Route::Byte(b'\r'), "keypad Enter");
        assert_eq!(one(&[0x66]), Route::Byte(0x7f));
        assert_eq!(one(&[0x0D]), Route::Byte(b'\t'));
        assert_eq!(one(&[0x76]), Route::Byte(0x1b));
        // Arrows and function keys make no byte: they go to the event ring.
        assert_eq!(one(&[0xE0, 0x75]), Route::Publish);
        assert_eq!(one(&[0x05]), Route::Publish);
    }

    #[test]
    fn ctrl_c_and_caps_lock_work_through_the_decoder() {
        let mut d = Decoder::new();
        let mut km = Keymap::new();
        let mut feed = |bytes: &[u8]| -> Vec<Route> {
            bytes.iter().filter_map(|&b| d.feed(b)).map(|(c, v)| route(&mut km, EV_KEY, c, v, true)).collect()
        };
        // Left Ctrl down, C: 0x03 (the console's ^C); Ctrl up.
        let r = feed(&[0x14, 0x21, 0xF0, 0x21, 0xF0, 0x14]);
        assert_eq!(r[1], Route::Byte(0x03));
        // Caps Lock: letters capital, digits not; a held (repeating) Caps
        // Lock toggles once, not once per repeat.
        feed(&[0x58, 0x58, 0x58, 0xF0, 0x58]);
        assert_eq!(feed(&[0x1C, 0xF0, 0x1C, 0x16, 0xF0, 0x16]),
                   [Route::Byte(b'A'), Route::Consumed, Route::Byte(b'1'), Route::Consumed]);
    }
}

#[cfg(test)]
mod ps2_mouse {
    use super::keymap::{EV_KEY, EV_REL};
    use super::mouse::{Decoder, BTN_LEFT, BTN_MIDDLE, BTN_RIGHT, REL_X, REL_Y};

    fn run(d: &mut Decoder, bytes: &[u8]) -> Vec<(u16, u16, i32)> {
        let mut v = Vec::new();
        for &b in bytes {
            d.feed(b, |t, c, x| v.push((t, c, x as i32)));
        }
        v
    }

    #[test]
    fn a_packet_is_two_axes_with_y_flipped_to_evdev_down() {
        let mut d = Decoder::new();
        // +5 right, +3 up: REL_Y is positive DOWN, so -3.
        assert_eq!(run(&mut d, &[0x08, 5, 3]), [(EV_REL, REL_X, 5), (EV_REL, REL_Y, -3)]);
    }

    #[test]
    fn the_sign_bits_extend_the_nine_bit_movement() {
        let mut d = Decoder::new();
        // X sign + 0xFB = -5; Y sign + 0xFD = -3 (down 3 -> REL_Y +3).
        assert_eq!(run(&mut d, &[0x08 | 0x10 | 0x20, 0xFB, 0xFD]),
                   [(EV_REL, REL_X, -5), (EV_REL, REL_Y, 3)]);
        // The extremes: -256 and +255.
        assert_eq!(run(&mut d, &[0x08 | 0x10, 0x00, 0x00]), [(EV_REL, REL_X, -256)]);
        assert_eq!(run(&mut d, &[0x08, 0xFF, 0x00]), [(EV_REL, REL_X, 255)]);
    }

    #[test]
    fn a_zero_axis_is_no_event_and_buttons_report_changes_only() {
        let mut d = Decoder::new();
        assert_eq!(run(&mut d, &[0x08 | 1, 0, 0]), [(EV_KEY, BTN_LEFT, 1)]);
        assert_eq!(run(&mut d, &[0x08 | 1, 0, 0]), [], "still held: nothing new");
        assert_eq!(run(&mut d, &[0x08 | 2 | 4, 0, 0]),
                   [(EV_KEY, BTN_LEFT, 0), (EV_KEY, BTN_RIGHT, 1), (EV_KEY, BTN_MIDDLE, 1)]);
        assert_eq!(run(&mut d, &[0x08, 0, 0]), [(EV_KEY, BTN_RIGHT, 0), (EV_KEY, BTN_MIDDLE, 0)]);
    }

    #[test]
    fn a_first_byte_without_the_sync_bit_is_dropped_and_the_stream_recovers() {
        let mut d = Decoder::new();
        // Two stray bytes (bit 3 clear), then a real packet.
        assert_eq!(run(&mut d, &[0x00, 0x07, 0x08, 4, 0]), [(EV_REL, REL_X, 4)]);
        assert_eq!(d.resyncs, 2);
    }

    #[test]
    fn a_wheel_mouse_sends_a_fourth_byte_and_scrolls_away_from_the_user() {
        use super::keymap::REL_WHEEL;
        let mut d = Decoder::new();
        d.set_wheel(true);
        // The wheel moved 1 towards the user: evdev says -1. 0xFF is -1 in
        // four bits (away from the user: +1).
        assert_eq!(run(&mut d, &[0x08, 0, 0, 0x01]), [(EV_REL, REL_WHEEL, -1)]);
        assert_eq!(run(&mut d, &[0x08, 0, 0, 0x0F]), [(EV_REL, REL_WHEEL, 1)]);
        assert_eq!(run(&mut d, &[0x08, 4, 0, 0x00]), [(EV_REL, REL_X, 4)], "no wheel motion, no event");
        // A three-byte mouse never reads a fourth byte as part of the packet.
        let mut plain = Decoder::new();
        assert_eq!(run(&mut plain, &[0x08, 4, 0, 0x08, 5, 0]), [(EV_REL, REL_X, 4), (EV_REL, REL_X, 5)]);
    }

    #[test]
    fn an_overflowed_axis_is_dropped_but_the_other_axis_and_buttons_stay() {
        let mut d = Decoder::new();
        assert_eq!(run(&mut d, &[0x08 | 0x40 | 1, 0xFF, 2]),
                   [(EV_REL, REL_Y, -2), (EV_KEY, BTN_LEFT, 1)], "X overflow");
        assert_eq!(run(&mut d, &[0x08 | 0x80 | 1, 3, 0xFF]), [(EV_REL, REL_X, 3)], "Y overflow, no button change");
    }
}

#[cfg(test)]
mod ps2_stream {
    use super::keymap::{EV_KEY, EV_REL, KEY_A};
    use super::mouse::{BTN_LEFT, REL_X};
    use super::stream::{Out, Stream};

    fn run(s: &mut Stream, port: &[(bool, u8)]) -> Vec<Out> {
        let mut v = Vec::new();
        for &(aux, b) in port {
            s.feed(aux, b, true, |o| v.push(o));
        }
        v
    }

    /// **Discriminates** the two ports: the same byte is a key on the keyboard
    /// port and a mouse byte on the mouse port.
    #[test]
    fn the_status_bit_picks_the_decoder_for_each_byte() {
        let mut s = Stream::new();
        assert_eq!(run(&mut s, &[(false, 0x1C)]), [Out::Taken(KEY_A, 1), Out::Byte(b'a')]);
        // 0x08 starts a mouse packet; as a keyboard byte it is no make code.
        assert_eq!(run(&mut s, &[(false, 0x08)]), []);
        assert_eq!(run(&mut s, &[(true, 0x08), (true, 7), (true, 0)]), [Out::Event(EV_REL, REL_X, 7)]);
    }

    /// **Discriminates** the arbiter on the PS/2 path: with a task holding the
    /// focus the keyboard's bytes and the mouse's packets are the holder's
    /// alone, and the chord still goes to the console and hands it the keyboard.
    #[test]
    fn with_the_focus_elsewhere_ps2_gives_the_console_nothing_but_the_chord() {
        let mut s = Stream::new();
        let mut v = Vec::new();
        for &(aux, b) in &[(false, 0x1C), (false, 0xF0), (false, 0x1C), (true, 0x08), (true, 7), (true, 0)] {
            s.feed(aux, b, false, |o| v.push(o));
        }
        assert_eq!(v, [Out::Withheld(EV_KEY, KEY_A, 1), Out::Withheld(EV_KEY, KEY_A, 0), Out::Withheld(EV_REL, REL_X, 7)]);
        // Ctrl (14), Alt (11), Delete (E0 71).
        v.clear();
        for b in [0x14, 0x11, 0xE0, 0x71] {
            s.feed(false, b, false, |o| v.push(o));
        }
        assert_eq!(v[..2], [Out::Event(EV_KEY, 29, 1), Out::Event(EV_KEY, 56, 1)], "modifiers: the console's ring too");
        assert_eq!(v[2..], [Out::Attention, Out::Event(EV_KEY, 111, 1)], "the chord: back to the console");
    }

    #[test]
    fn keyboard_and_mouse_interleave_without_corrupting_each_other() {
        let mut s = Stream::new();
        // A mouse packet split by two keyboard bytes: neither decoder notices.
        let got = run(&mut s, &[(true, 0x09), (false, 0x1C), (true, 0), (false, 0xF0), (true, 0)]);
        assert_eq!(got, [Out::Taken(KEY_A, 1), Out::Byte(b'a'), Out::Event(EV_KEY, BTN_LEFT, 1)]);
    }

    #[test]
    fn typing_a_command_line_gives_the_bytes_the_shell_reads() {
        let mut s = Stream::new();
        // "ls -l", Enter, with the breaks the keyboard sends.
        let keys = [0x4B, 0x1B, 0x29, 0x4E, 0x4B, 0x5A];
        let mut port = Vec::new();
        for k in keys {
            port.push((false, k));
            port.push((false, 0xF0));
            port.push((false, k));
        }
        let out = run(&mut s, &port);
        let bytes: Vec<u8> = out.iter().filter_map(|o| match o { Out::Byte(b) => Some(*b), _ => None }).collect();
        assert_eq!(bytes, b"ls -l\r");
        // Every press and every release of those six keys is also the input
        // server's: a key that made a byte is not lost to its stream, and its
        // release (which makes no byte) is not either.
        let taken: Vec<(u16, u32)> = out.iter().filter_map(|o| match o { Out::Taken(c, v) => Some((*c, *v)), _ => None }).collect();
        assert_eq!(taken.len(), 12, "six presses, six releases");
        assert_eq!(taken.iter().filter(|t| t.1 == 1).count(), 6);
        assert_eq!(taken.iter().filter(|t| t.1 == 0).count(), 6);
        assert!(out.iter().all(|o| matches!(o, Out::Byte(_) | Out::Taken(..))), "no key here goes to the terminal server's ring");
    }

    #[test]
    fn a_key_with_no_byte_is_an_event_for_the_input_server() {
        let mut s = Stream::new();
        assert_eq!(run(&mut s, &[(false, 0xE0), (false, 0x75)]), [Out::Event(EV_KEY, 103, 1)]);
        assert_eq!(run(&mut s, &[(false, 0xE0), (false, 0xF0), (false, 0x75)]), [Out::Event(EV_KEY, 103, 0)]);
    }
}

#[cfg(test)]
mod ps2_i8042 {
    use super::i8042::*;
    use azos_drvkit::fake::{FakePorts, PortAccess};
    use azos_drvkit::PortIo;
    use std::cell::RefCell;
    use std::collections::VecDeque;

    /// A controller model with state: it takes `&mut self`, and `io` lends it
    /// to the driver as the `&self` `PortIo` the driver is written over.
    trait Model {
        fn inb(&mut self, port: u16) -> u8;
        fn outb(&mut self, port: u16, v: u8);
    }

    struct Io<'a, M>(RefCell<&'a mut M>);

    impl<M: Model> PortIo for Io<'_, M> {
        fn inb(&self, port: u16) -> u8 { self.0.borrow_mut().inb(port) }
        fn outb(&self, port: u16, v: u8) { self.0.borrow_mut().outb(port, v) }
    }

    fn io<M: Model>(m: &mut M) -> Io<'_, M> { Io(RefCell::new(m)) }

    const SPINS: u32 = 16;

    #[derive(PartialEq, Debug)]
    enum Pending { None, WriteCfg, ToAux }

    /// A scripted i8042 with a keyboard and a mouse, enough of the command
    /// set for the bring-up, and a log of every command and device byte.
    struct Fake {
        dual: bool,
        selftest: u8,
        /// A self-test resets the configuration byte to this.
        cfg_after_selftest: Option<u8>,
        port_test: [u8; 2],
        kbd_dev: bool,
        aux_dev: bool,
        cfg: u8,
        out: VecDeque<(u8, bool)>,
        pending: Pending,
        kbd_param: bool,
        scancode_set: u8,
        kbd_stream: bool,
        aux_stream: bool,
        /// The mouse is an IntelliMouse: the knock makes its id 3.
        aux_wheel: bool,
        aux_knock: Vec<u8>,
        aux_param: bool,
        aux_id: u8,
        kbd_on: bool,
        aux_on: bool,
        cmds: Vec<u8>,
        /// A device command arrived while a controller IRQ bit was on.
        irq_on_during_device_talk: bool,
    }

    impl Fake {
        fn pc() -> Self {
            Fake { dual: true, selftest: 0x55, cfg_after_selftest: None,
                   port_test: [0, 0], kbd_dev: true, aux_dev: true,
                   // BIOS leaves translation and the keyboard IRQ on.
                   cfg: 0x45, out: VecDeque::new(), pending: Pending::None, kbd_param: false,
                   scancode_set: 1, kbd_stream: false, aux_stream: false,
                   aux_wheel: false, aux_knock: vec![], aux_param: false, aux_id: 0,
                   kbd_on: true, aux_on: true, cmds: vec![], irq_on_during_device_talk: false }
        }
        fn dev_byte(&mut self, aux: bool, v: u8) {
            self.irq_on_during_device_talk |= self.cfg & 0x03 != 0;
            if aux {
                if !self.aux_dev { return; }
                if self.aux_wheel && self.aux_param {
                    self.aux_param = false;
                    self.aux_knock.push(v);
                    if self.aux_knock.ends_with(&[200, 100, 80]) { self.aux_id = 3; }
                    self.out.push_back((0xFA, true));
                    return;
                }
                match v {
                    0xF3 if self.aux_wheel => { self.aux_param = true; self.out.push_back((0xFA, true)); }
                    0xF2 if self.aux_wheel => { self.out.extend([(0xFA, true), (self.aux_id, true)]); }
                    0xFF => { self.out.extend([(0xFA, true), (0xAA, true), (0x00, true)]); self.aux_knock.clear(); self.aux_id = 0; }
                    0xF4 => { self.aux_stream = true; self.out.push_back((0xFA, true)); }
                    _ => self.out.push_back((0xFE, true)),
                }
                return;
            }
            if !self.kbd_dev { return; }
            if self.kbd_param {
                self.kbd_param = false;
                self.scancode_set = v;
                self.out.push_back((0xFA, false));
                return;
            }
            match v {
                0xFF => { self.out.extend([(0xFA, false), (0xAA, false)]); }
                0xF0 => { self.kbd_param = true; self.out.push_back((0xFA, false)); }
                0xF4 => { self.kbd_stream = true; self.out.push_back((0xFA, false)); }
                _ => self.out.push_back((0xFE, false)),
            }
        }
    }

    impl Model for Fake {
        fn inb(&mut self, port: u16) -> u8 {
            if port == PORT_CMD {
                let mut st = 0;
                if let Some(&(_, aux)) = self.out.front() {
                    st |= ST_OBF | if aux { ST_AUX } else { 0 };
                }
                st
            } else {
                self.out.pop_front().map_or(0, |(b, _)| b)
            }
        }
        fn outb(&mut self, port: u16, v: u8) {
            if port == PORT_DATA {
                match std::mem::replace(&mut self.pending, Pending::None) {
                    Pending::WriteCfg => self.cfg = v,
                    Pending::ToAux => self.dev_byte(true, v),
                    Pending::None => self.dev_byte(false, v),
                }
                return;
            }
            self.cmds.push(v);
            match v {
                0x20 => self.out.push_back((self.cfg, false)),
                0x60 => self.pending = Pending::WriteCfg,
                0xAA => {
                    self.out.push_back((self.selftest, false));
                    if let Some(c) = self.cfg_after_selftest { self.cfg = c; }
                }
                0xAB => self.out.push_back((self.port_test[0], false)),
                0xA9 => self.out.push_back((self.port_test[1], false)),
                0xAD => { self.cfg |= 0x10; self.kbd_on = false; }
                0xAE => { self.cfg &= !0x10; self.kbd_on = true; }
                0xA7 => { if self.dual { self.cfg |= 0x20; } self.aux_on = false; }
                0xA8 => { if self.dual { self.cfg &= !0x20; } self.aux_on = true; }
                0xD4 => self.pending = Pending::ToAux,
                _ => {}
            }
        }
    }

    #[test]
    fn a_pc_comes_up_with_both_ports_on_set_2_and_streaming() {
        let mut f = Fake::pc();
        let found = init(&io(&mut f), SPINS).unwrap();
        assert!(found.kbd && found.aux);
        assert_eq!(f.scancode_set, 2, "the keyboard was told set 2");
        assert!(f.kbd_stream && f.aux_stream);
        assert!(f.kbd_on && f.aux_on);
        assert_eq!(f.cfg & 0x40, 0, "translation is off: the keyboard's own set arrives");
        assert_eq!(f.cfg & 0x03, 0, "no interrupt until the lines are routed");
        assert_eq!(f.cfg & 0x30, 0, "both clocks run");
        assert!(f.out.is_empty(), "nothing left in the output buffer");
    }

    #[test]
    fn a_wheel_mouse_is_found_by_the_knock_and_a_plain_one_is_not() {
        let mut f = Fake::pc();
        f.aux_wheel = true;
        let found = init(&io(&mut f), SPINS).unwrap();
        assert!(found.wheel && found.aux, "200, 100, 80, then id 3");
        assert!(f.aux_stream, "and it still streams");
        // The plain mouse answers a resend to the rate command: no wheel, but
        // it still comes up.
        let mut f = Fake::pc();
        let found = init(&io(&mut f), SPINS).unwrap();
        assert!(!found.wheel && found.aux && f.aux_stream);
        assert!(f.out.is_empty(), "the refused knock left nothing in the buffer");
    }

    #[test]
    fn interrupts_are_enabled_in_a_second_step_from_the_configuration_init_left() {
        let mut f = Fake::pc();
        let found = init(&io(&mut f), SPINS).unwrap();
        enable_irqs(&io(&mut f), SPINS, &found).unwrap();
        assert_eq!(f.cfg & 0x03, 0x03);
        assert_eq!(f.cfg & 0x40, 0, "still no translation");
        // Only writes: no command read the configuration back.
        let n = f.cmds.len();
        assert_eq!(f.cmds[n - 1], 0x60);
    }

    /// **Discriminates**: a self-test that resets the configuration byte
    /// (translation and the keyboard interrupt back on) must not leave either
    /// on while the devices are being talked to by polling.
    #[test]
    fn the_configuration_is_written_again_after_the_self_test() {
        let mut f = Fake::pc();
        f.cfg_after_selftest = Some(0x65);
        init(&io(&mut f), SPINS).unwrap();
        assert_eq!(f.cfg & 0x40, 0);
        assert!(!f.irq_on_during_device_talk, "no interrupt bit while the devices are polled");
    }

    #[test]
    fn a_floating_bus_is_no_controller_and_costs_one_read() {
        let bus = FakePorts::new();
        assert_eq!(init(&bus, SPINS), Err(Fail::Floating));
        assert_eq!(
            bus.take_log(),
            [PortAccess::In { port: PORT_CMD, val: 0xFF }],
            "one status read, nothing written to a bus that floats"
        );
    }

    #[test]
    fn a_wrong_self_test_answer_is_a_failure_carrying_the_answer() {
        let mut f = Fake::pc();
        f.selftest = 0xFC;
        assert_eq!(init(&io(&mut f), SPINS), Err(Fail::SelfTest(0xFC)));
    }

    #[test]
    fn a_controller_that_never_answers_times_out_within_the_bound() {
        struct Dead(u32);
        impl Model for Dead {
            fn inb(&mut self, _p: u16) -> u8 { self.0 += 1; ST_IBF } // never takes a byte
            fn outb(&mut self, _p: u16, _v: u8) {}
        }
        let mut d = Dead(0);
        assert!(matches!(init(&io(&mut d), SPINS), Err(Fail::Timeout(_))));
        assert!(d.0 <= SPINS + 2, "the wait is bounded by `spins` ({} reads)", d.0);
    }

    #[test]
    fn a_single_channel_controller_has_a_keyboard_and_no_mouse() {
        let mut f = Fake::pc();
        f.dual = false;
        let found = init(&io(&mut f), SPINS).unwrap();
        assert!(found.kbd && !found.aux);
        assert!(!f.aux_stream);
        enable_irqs(&io(&mut f), SPINS, &found).unwrap();
        assert_eq!(f.cfg & 0x03, 0x01, "only the keyboard's interrupt");
    }

    #[test]
    fn a_missing_mouse_leaves_its_port_off_and_the_keyboard_works() {
        let mut f = Fake::pc();
        f.aux_dev = false;
        let found = init(&io(&mut f), SPINS).unwrap();
        assert!(found.kbd && !found.aux);
        assert!(!f.aux_on, "an unanswering port is disabled");
        assert_ne!(f.cfg & 0x20, 0);
        enable_irqs(&io(&mut f), SPINS, &found).unwrap();
        assert_eq!(f.cfg & 0x03, 0x01);
    }

    #[test]
    fn a_missing_keyboard_leaves_the_mouse_alone() {
        let mut f = Fake::pc();
        f.kbd_dev = false;
        let found = init(&io(&mut f), SPINS).unwrap();
        assert!(!found.kbd && found.aux);
        assert!(!f.kbd_on);
    }

    #[test]
    fn no_device_on_either_port_is_a_failure() {
        let mut f = Fake::pc();
        f.kbd_dev = false;
        f.aux_dev = false;
        assert_eq!(init(&io(&mut f), SPINS), Err(Fail::NoDevice));
        let mut f = Fake::pc();
        f.port_test = [1, 1];
        assert_eq!(init(&io(&mut f), SPINS), Err(Fail::NoDevice), "both interface tests failed");
    }

    #[test]
    fn a_device_that_asks_for_a_resend_is_sent_the_byte_again() {
        // The keyboard answers its first command with 0xFE once.
        struct Resend(Fake, bool);
        impl Model for Resend {
            fn inb(&mut self, p: u16) -> u8 { self.0.inb(p) }
            fn outb(&mut self, p: u16, v: u8) {
                if p == PORT_DATA && v == 0xF4 && !self.1 && self.0.pending == Pending::None {
                    self.1 = true;
                    self.0.out.push_back((0xFE, false));
                    return;
                }
                self.0.outb(p, v);
            }
        }
        let mut r = Resend(Fake::pc(), false);
        let found = init(&io(&mut r), SPINS).unwrap();
        assert!(found.kbd && r.0.kbd_stream, "the second try got through");
    }
}

#[cfg(test)]
mod input_events {
    use super::events::{attention, console_holds, install, observe, publish, stream_push, Pushed, FOCUS_BYTES, RING_BYTES};
    use super::keymap::{pack, unpack, EV_KEY, EV_REL, RING_CAP};
    use azos_input_wire::event::{
        DROPS_OFFSET, FOCUS_OFFSET, STREAM_CAP, STREAM_CONSOLE, STREAM_DROPS_OFFSET, STREAM_OFFSET,
    };
    use azos_rings::region::{RingSleep, SpscRing, RING_HEAD};
    use core::sync::atomic::{AtomicU32, Ordering};

    /// The region's reference the test installs, and the wakes the producers
    /// asked for: `(obj, offset)` of the last, and how many.
    const OBJ: u32 = 0x5157;
    static WOKE_AT: AtomicU32 = AtomicU32::new(0);
    static WAKES: AtomicU32 = AtomicU32::new(0);
    fn waker(obj: u32, off: u32, n: u32) -> u32 {
        assert_eq!((obj, n), (OBJ, 1), "one waiter of the installed region");
        WOKE_AT.store(off, Ordering::SeqCst);
        WAKES.fetch_add(1, Ordering::SeqCst);
        1
    }

    /// The ring is one static, so the whole life of it is one test.
    #[test]
    fn published_events_come_out_in_order_and_a_full_ring_refuses_and_counts() {
        assert_eq!(publish(pack(EV_REL, 0, 1), true), Pushed::Lost, "no ring yet: the event is lost");
        assert!(console_holds(), "no region yet: the keyboard is the console's");
        // 64-byte aligned memory, as the kernel's frame is.
        #[repr(align(64))]
        struct Mem([u8; RING_BYTES]);
        let mem = Box::leak(Box::new(Mem([0xFF; RING_BYTES])));
        // The focus word's page: a region of its own.
        #[repr(align(64))]
        struct Page([u8; FOCUS_BYTES]);
        let fpage = Box::leak(Box::new(Page([0xFF; FOCUS_BYTES])));
        let fbase = fpage.0.as_mut_ptr() as usize;
        let base = mem.0.as_mut_ptr() as usize;
        let drops = || unsafe { &*((base + DROPS_OFFSET) as *const AtomicU32) }.load(Ordering::Acquire);
        // SAFETY: the leaked box lives for the rest of the process.
        unsafe {
            assert!(!install(base + 8, fbase, OBJ, waker), "an unaligned base is refused");
            assert!(!install(base, fbase + 8, OBJ, waker), "an unaligned focus page is refused");
            assert!(install(base, fbase, OBJ, waker));
            assert!(!install(base, fbase, OBJ, waker), "the ring is installed once");
        }
        assert_eq!(drops(), 0, "install zeroes the counter");
        let ring = SpscRing { base, cap: RING_CAP };
        for i in 0..RING_CAP {
            assert_eq!(publish(pack(EV_REL, 0, i), true), Pushed::Kept, "slot {i}");
        }
        assert_eq!(drops(), 0);
        assert_eq!(publish(pack(EV_REL, 0, 99), true), Pushed::Lost, "the ring is full: the event is lost");
        assert_eq!(drops(), 1, "and counted where the consumer can see it");
        assert_eq!(publish(pack(EV_REL, 0, 99), true), Pushed::Lost);
        assert_eq!(drops(), 2);
        for i in 0..RING_CAP {
            let (_, w) = ring.try_pop();
            assert_eq!(unpack(w), (EV_REL, 0, i), "slot {i}");
        }
        assert_eq!(ring.len(), 0, "drained");
        assert_eq!(publish(pack(EV_REL, 0, 7), true), Pushed::Kept, "a drained ring takes events again");
        assert_eq!(drops(), 2, "a kept event is not a drop");
        // The consumer sleeps (empty ring announced): the next push owes the
        // wake, once.
        let _ = ring.try_pop();
        assert!(matches!(ring.consumer_sleep(), RingSleep::Wait { .. }));
        assert_eq!(publish(pack(EV_REL, 0, 8), true), Pushed::Wake);
        assert!(publish(pack(EV_REL, 0, 9), true).kept() && !publish(pack(EV_REL, 0, 10), true).wake());

        // The stream, the second ring of the region: it holds exactly what was
        // put in it, in order, counts a full ring in its own counter, and the
        // first ring neither sees it nor is disturbed by it.
        let stream = SpscRing { base: base + STREAM_OFFSET, cap: STREAM_CAP };
        let sdrops = || unsafe { &*((base + STREAM_DROPS_OFFSET) as *const AtomicU32) }.load(Ordering::Acquire);
        let first_len = ring.len();
        // Whatever Kconfig `INPUTD` let `publish` tee above is in it: drain.
        while stream.len() > 0 {
            let _ = stream.try_pop();
        }
        let before = sdrops();
        for i in 0..STREAM_CAP {
            stream_push(base, pack(EV_KEY, 30, i));
        }
        assert_eq!(sdrops(), before, "a stream that has room drops nothing");
        stream_push(base, pack(EV_KEY, 30, 999));
        assert_eq!(sdrops(), before + 1, "a full stream counts the drop where its consumer can see it");
        assert_eq!(drops(), 2, "and not in the first ring's counter");
        assert_eq!(ring.len(), first_len, "the first ring is not touched by the stream");
        for i in 0..STREAM_CAP {
            let (_, w) = stream.try_pop();
            assert_eq!(unpack(w), (EV_KEY, 30, i), "stream slot {i}");
        }
        // `observe` is the stream alone, and only with the switch on.
        let first_len = ring.len();
        observe(pack(EV_KEY, 30, 1), true);
        assert_eq!(ring.len(), first_len, "a key the console took never reaches the first ring");
        assert_eq!(stream.len(), azos_limits::INPUTD as u32);
        // The region fits the page the kernel makes it in.
        assert!(RING_BYTES <= 4096);
        if !azos_limits::INPUTD {
            assert!(console_holds(), "without the input server the keyboard is always the console's");
            return;
        }

        // The stream's words say whether the console was given the event; the
        // first ring's never carry the mark.
        while stream.len() > 0 {
            let _ = stream.try_pop();
        }
        observe(pack(EV_KEY, 30, 1), true);
        observe(pack(EV_KEY, 30, 1), false);
        assert_eq!(stream.try_pop().1, pack(EV_KEY, 30, 1) | STREAM_CONSOLE, "the console's: marked");
        assert_eq!(stream.try_pop().1, pack(EV_KEY, 30, 1), "withheld for a holder: plain");
        while ring.len() > 0 {
            let _ = ring.try_pop();
        }
        assert!(publish(pack(EV_KEY, 42, 1), true).kept());
        assert_eq!(ring.try_pop().1, pack(EV_KEY, 42, 1), "the first ring's copy is plain");
        assert_eq!(stream.try_pop().1, pack(EV_KEY, 42, 1) | STREAM_CONSOLE);

        // The focus word: the input server's decision, read per event; the chord
        // gives the keyboard back to the console without the server.
        let focus = unsafe { &*((fbase + FOCUS_OFFSET) as *const AtomicU32) };
        assert_eq!(focus.load(Ordering::Acquire), 0, "install zeroes the focus word: the console's");
        assert!(console_holds());
        focus.store(7, Ordering::Release);
        assert!(!console_holds(), "generation 7 holds the focus");
        attention();
        assert_eq!(focus.load(Ordering::Acquire), 0);
        assert!(console_holds(), "the chord hands the keyboard back to the console");

        // **Discriminates** the split: the terminal server maps the event region
        // read-write, and whatever it writes there (here: every byte after the
        // stream's counter, and the whole region at the end of the test) does
        // not move the decision, which only the focus page holds.
        focus.store(7, Ordering::Release);
        for i in STREAM_DROPS_OFFSET + 4..RING_BYTES {
            mem.0[i] = 0;
        }
        assert!(!console_holds(), "the console cannot take the keyboard back through its region");

        // **Discriminates** the stream's wake (the input server used to poll it
        // on a timer): a push into a stream whose consumer announced a sleep
        // calls the installed waker once, on the stream's head word; a push
        // with nobody asleep calls nothing.
        assert_eq!(stream.len(), 0);
        let wakes = WAKES.load(Ordering::SeqCst);
        observe(pack(EV_KEY, 30, 1), false);
        assert_eq!(WAKES.load(Ordering::SeqCst), wakes, "nobody announced a sleep: no wake");
        let _ = stream.try_pop();
        let RingSleep::Wait { addr, .. } = stream.consumer_sleep() else { panic!("an empty stream lets its consumer sleep") };
        assert_eq!(addr, base + STREAM_OFFSET + RING_HEAD);
        observe(pack(EV_KEY, 30, 0), false);
        assert_eq!(WAKES.load(Ordering::SeqCst), wakes + 1, "the push owes the sleeper a wake");
        assert_eq!(WOKE_AT.load(Ordering::SeqCst) as usize, STREAM_OFFSET + RING_HEAD, "on the word it sleeps on");
        assert!(publish(pack(EV_REL, 0, 1), true).kept());
        assert_eq!(WAKES.load(Ordering::SeqCst), wakes + 1, "the flag was taken: the next push owes nothing");
        // `publish` wakes it too.
        while stream.len() > 0 {
            let _ = stream.try_pop();
        }
        assert!(matches!(stream.consumer_sleep(), RingSleep::Wait { .. }));
        assert!(publish(pack(EV_REL, 0, 2), true).kept());
        assert_eq!(WAKES.load(Ordering::SeqCst), wakes + 2);
        // The whole region rewritten by its other holder: still the holder's.
        mem.0.fill(0);
        assert!(!console_holds(), "no word of the event region is the focus");
        focus.store(0, Ordering::Release);
        assert!(console_holds());
    }
}

// ── The `Spi` interface over the simulated bus (S4 HAL H3) ───────────────────
//
// `spi.rs` here, over its in-memory simulation (the controllers' half names MMIO and
// is out of reach of the host). The I2C interface is served by the kernel's
// `I2cServer` (syscall-tests `device_guards`), which calls `i2c.rs` directly.
#[allow(dead_code, unused_imports)]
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
#[allow(dead_code)]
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
#[allow(dead_code)]
#[path = "../../../../crates/drivers/gpio/src/gpio_k1.rs"]
mod gpio_k1;

#[cfg(test)]
mod gpio_k1_tests;

// The JH7110 sys pin controller's GPIO interrupt registers and the kill
// switch's debounce (front gpio-edge-irq), the real files, the first against
// a model of the block.
#[allow(dead_code)]
#[path = "../../../../crates/drivers/gpio/src/gpio_jh7110_irq.rs"]
mod gpio_jh7110_irq;

#[cfg(test)]
mod gpio_jh7110_irq_tests;

#[allow(dead_code)]
#[path = "../../../../crates/drivers/gpio/src/debounce.rs"]
mod debounce;

#[cfg(test)]
mod gpio_debounce_tests;

#[cfg(test)]
mod gpio_edge_path_tests;

#[path = "../../../../crates/drivers/actuator/src/pwm_range.rs"]
mod pwm_range;

#[allow(dead_code)]
#[path = "../../../../crates/drivers/actuator/src/pwm_k1.rs"]
mod pwm_k1;

#[cfg(test)]
mod pwm_k1_tests;

// ── The kernel's stop holds what it stopped (N345) ──────────────────────────
//
// The simulated GPIO and PWM backends QEMU runs, the real files, with the
// hold bookkeeping they share with the board backends (`stop_hold_tests.rs`).
#[allow(dead_code, unused_imports)]
#[path = "../../../../crates/drivers/gpio/src/gpio.rs"]
mod gpio;

#[allow(dead_code)]
#[path = "../../../../crates/drivers/gpio/src/hold.rs"]
mod hold;

#[allow(dead_code, unused_imports)]
#[path = "../../../../crates/drivers/actuator/src/pwm.rs"]
mod pwm;

#[allow(dead_code)]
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
#[allow(dead_code)]
#[path = "../../../../crates/drivers/base/src/instances.rs"]
mod instances;

#[allow(dead_code)]
#[path = "../../../../crates/drivers/gpio/src/chips.rs"]
mod chips;

#[allow(dead_code)]
#[path = "../../../../crates/drivers/gpio/src/expander.rs"]
mod expander;

#[cfg(test)]
mod gpio_chips_tests;

// ── The sensor class (front sensor-class) ───────────────────────────────────
//
// The class (`sensors.rs`: channels, instances, streams), the real file
// (`sensor_class_tests.rs`).
#[allow(dead_code, unused_imports)]
#[path = "../../../../crates/drivers/base/src/sensors.rs"]
mod sensors;

#[cfg(test)]
mod sensor_class_tests;

// The contract level this suite was reviewed against (tools/lint/api_surface.py).
const _: () = assert!(azos_drvkit::API_LEVEL == 1);
