// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! INA219 power monitor, kernel placement: the in-kernel host of
//! `crates/drivers/ina219` (Kconfig `DRV_INA219_PLACEMENT = kernel`, which is
//! the `place` of the topology row).
//!
//! The ring-3 host's loop, moved into a kernel task (`kernel/src/tasks/`,
//! which owns the one [`KernelHost`]): sample the chip every
//! 1 / `INA219_POLL_HZ` over [`azos_drv_bus::i2c`] (the same `i2c_read` /
//! `i2c_write` the ring-3 host reaches through the `i2c` endpoint), retry its
//! configuration until it is accepted, and publish the chip state in a
//! [`Log`] of one slot. [`KernelPowerMon`] copies that state and answers through
//! `azos_ina219::Monitor`: a direct call in the caller's context, no
//! device access and no lock held by the caller (the
//! device is touched only by the host task, which holds no lock across it).
//!
//! The host task is single: it is the log's only writer. A supervised restart
//! builds a fresh [`KernelHost`] without dropping the old task's locals, so
//! the log's one writer handle lives in a static, taken on the first sample.

use core::sync::atomic::{AtomicU32, Ordering};

use azos_devif::powermon::{PowerMon, PowerStats};
use azos_devif::{outcome, Out, Sample};
use azos_ina219::INA219_POLL_HZ;
#[cfg(not(feature = "kmodule"))]
use azos_ina219::{Bus, Ina219, Monitor, INA219_ADDR, INA219_BUS};
use azos_rings::{Log, Writer};
use azos_sync::SpinLock;

#[cfg(not(feature = "kmodule"))]
use azos_drv_sys::timebase::now;
use azos_drv_sys::timebase::TIMER_FREQ;

/// Time between chip samples, in timebase ticks: 1 / `INA219_POLL_HZ`.
pub const SAMPLE_PERIOD_TICKS: u64 = TIMER_FREQ / INA219_POLL_HZ as u64;

#[cfg(not(feature = "kmodule"))]
/// What the host publishes: the chip state after its last sample, and when
/// that sample was acquired (clock ns, the vDSO's clock; 0 before any).
#[derive(Clone, Copy)]
struct Published {
    chip: Ina219,
    acq_ns: u64,
}

#[cfg(not(feature = "kmodule"))]
static STATE: Log<Published, 1> = Log::new(Published { chip: Ina219::new(), acq_ns: 0 });

#[cfg(not(feature = "kmodule"))]
/// `STATE`'s one writer. The lock masks preemption for a store, so a reader
/// that outranks the host on its hart cannot spin on a store the preempted
/// host would never finish.
static STATE_TX: SpinLock<Option<Writer<'static, Published, 1>>> = SpinLock::new(None);

/// The host task's TID, 0 until it has taken its first sample.
static HOST_TID: AtomicU32 = AtomicU32::new(0);

#[cfg(not(feature = "kmodule"))]
fn clock_ns() -> u64 {
    azos_abi::time::ticks_to_ns(now(), TIMER_FREQ)
}

#[cfg(not(feature = "kmodule"))]
/// The chip on bus 1 / 0x40, through the kernel's I2C driver.
///
/// `first_read_ns`: the acquisition stamp of the sample being taken, the
/// clock read right after the first register read of it that succeeded,
/// as the ring-3 host stamps it. Cleared before each poll.
struct KernelBus {
    first_read_ns: u64,
}

#[cfg(not(feature = "kmodule"))]
impl Bus for KernelBus {
    fn write(&mut self, data: &[u8]) -> bool {
        azos_drv_bus::i2c::i2c_write(INA219_BUS, INA219_ADDR, data) == 0
    }
    fn read(&mut self, reg: u8, buf: &mut [u8]) -> bool {
        let ok = azos_drv_bus::i2c::i2c_read(INA219_BUS, INA219_ADDR, reg, buf) == buf.len() as i32;
        if ok && self.first_read_ns == 0 {
            self.first_read_ns = clock_ns();
        }
        ok
    }
}

#[cfg(not(feature = "kmodule"))]
/// The host's own state: owned by the host task, never shared.
pub struct KernelHost {
    chip: Ina219,
    acq_ns: u64,
    bus: KernelBus,
}

#[cfg(not(feature = "kmodule"))]
impl KernelHost {
    /// Unconfigured; nothing published yet.
    pub const fn new() -> Self {
        KernelHost { chip: Ina219::new(), acq_ns: 0, bus: KernelBus { first_read_ns: 0 } }
    }

    /// One sample at `now_ticks`: configure a chip that has not accepted its
    /// configuration yet, poll it, publish the result. `tid` is the calling
    /// task's, published with the first sample (from then on
    /// [`ina219_driver_tid`] answers). `true` while the chip is configured.
    pub fn sample(&mut self, now_ticks: u64, tid: u32) -> bool {
        if !self.chip.is_initialized() {
            self.chip.init(&mut self.bus);
        }
        let before = self.chip.sample_count();
        self.bus.first_read_ns = 0;
        let now_us = azos_abi::time::ticks_to_ns(now_ticks, TIMER_FREQ) / 1000;
        self.chip.poll(&mut self.bus, now_us);
        if self.chip.sample_count() != before {
            self.acq_ns = self.bus.first_read_ns;
        }
        STATE_TX
            .lock()
            .get_or_insert_with(|| STATE.writer().expect("INA219: second state writer"))
            .publish(Published { chip: self.chip, acq_ns: self.acq_ns });
        HOST_TID.store(tid, Ordering::Release);
        self.chip.is_initialized()
    }
}

/// What the kernel's host of the module `INA219.AZ` (Kconfig
/// `DRV_INA219_PLACEMENT_KMODULE`, the chip logic loaded into ring 0)
/// publishes after each sample: the module's record (`len` 0 while the chip
/// is unconfigured), its counters and the acquisition stamp.
#[cfg(feature = "kmodule")]
#[derive(Clone, Copy)]
pub struct ModuleSample {
    pub rec: [u8; azos_devif::powermon::RECORD_BYTES],
    pub len: usize,
    pub stats: PowerStats,
    pub acq_ns: u64,
}

#[cfg(feature = "kmodule")]
const NO_SAMPLE: ModuleSample = ModuleSample {
    rec: [0; azos_devif::powermon::RECORD_BYTES],
    len: 0,
    stats: PowerStats { samples: 0, failures: 0, configured: false, charge_ma_us: 0 },
    acq_ns: 0,
};
#[cfg(feature = "kmodule")]
static MODULE: Log<ModuleSample, 1> = Log::new(NO_SAMPLE);
#[cfg(feature = "kmodule")]
static MODULE_TX: SpinLock<Option<Writer<'static, ModuleSample, 1>>> = SpinLock::new(None);

/// Publish the module host's sample; `tid` is the host task's.
#[cfg(feature = "kmodule")]
pub fn publish_module(s: ModuleSample, tid: u32) {
    MODULE_TX.lock().get_or_insert_with(|| MODULE.writer().expect("INA219: second module writer")).publish(s);
    HOST_TID.store(tid, Ordering::Release);
}

/// The host task, once it has sampled.
pub fn host_tid() -> Option<u32> {
    match HOST_TID.load(Ordering::Acquire) {
        0 => None,
        t => Some(t),
    }
}

/// The kernel host as an implementation of the interface: a read copies the
/// published state and answers from it, in the caller's context. `NOT_READY`
/// before the host's first sample.
pub struct KernelPowerMon;

#[cfg(not(feature = "kmodule"))]
impl PowerMon for KernelPowerMon {
    fn read(&mut self) -> Out<Sample> {
        match published() {
            Some(p) => Monitor { chip: &p.chip, acq_ns: p.acq_ns }.read(),
            None => Out::err(outcome::NOT_READY),
        }
    }

    fn stats(&mut self) -> Out<PowerStats> {
        match published() {
            Some(p) => Monitor { chip: &p.chip, acq_ns: p.acq_ns }.stats(),
            None => Out::err(outcome::NOT_READY),
        }
    }
}

/// The ring-0 module's last sample, read in the caller's context.
#[cfg(feature = "kmodule")]
impl PowerMon for KernelPowerMon {
    fn read(&mut self) -> Out<Sample> {
        match published_module() {
            Some(m) if m.len == m.rec.len() => Out::ok(Sample::new(&m.rec, 0, m.acq_ns)),
            _ => Out::err(outcome::NOT_READY),
        }
    }

    fn stats(&mut self) -> Out<PowerStats> {
        match published_module() {
            Some(m) => Out::ok(m.stats),
            None => Out::err(outcome::NOT_READY),
        }
    }
}

#[cfg(feature = "kmodule")]
fn published_module() -> Option<ModuleSample> {
    (HOST_TID.load(Ordering::Acquire) != 0).then(|| MODULE.latest().1)
}

#[cfg(not(feature = "kmodule"))]
fn published() -> Option<Published> {
    if HOST_TID.load(Ordering::Acquire) == 0 {
        return None;
    }
    Some(STATE.latest().1)
}
