// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! INA219 power monitor in the kernel or in ring 3. Callers see one [`PowerMonPlaced`]; the record is the same either way.
//! Nothing safety-critical reads it, which is what allows ring 3. A kernel call reads published state; ring 3 is an endpoint call and may block.

use core::sync::atomic::{AtomicU8, Ordering};

use azos_devif::powermon::{PowerMonCall, PowerMonClient, PowerMonDirect, PowerMonPlaced, PowerStats, RECORD_BYTES};
use azos_devif::{IdlError, IdlResult, MsgDesc, Transport};
use azos_drv_base::sensors::{ReadError, POWER_CHANNELS, Sample, Sensor, SensorChip, Source};
use azos_sync::SpinLock;

pub mod kernel_host;
use kernel_host::KernelPowerMon;
/// The chip's bus and address, which the ring-0 host of `INA219.AZ` grants it.
#[cfg(feature = "kmodule")]
pub use azos_ina219::{INA219_ADDR, INA219_BUS};

/// Bytes of one power record: voltage_mv u16, current_ma u16, mah_used u32, capacity_pct u8, sag u8, failsafe u8, pad u8 (all LE).
pub const POWER_DATA_SIZE: usize = RECORD_BYTES;

/// How often either host samples the chip.
pub use azos_ina219::INA219_POLL_HZ;

/// Chip-logic source marker (`AZOS-CHIP-SRC ina219 <hex>`), printed by the kernel host at start.
pub const SOURCE_MARKER: &[u8] = &azos_ina219::SOURCE_MARKER;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Placement {
    Kernel,
    Ring3,
}

impl Placement {
    /// For the log and the gate rows.
    pub const fn as_str(self) -> &'static str {
        match self {
            Placement::Kernel => "kernel",
            Placement::Ring3 => "ring-3",
        }
    }
}

const NOWHERE: u8 = 0;
const IN_KERNEL: u8 = 1;
const IN_RING3: u8 = 2;

static PLACEMENT: AtomicU8 = AtomicU8::new(NOWHERE);

/// One endpoint call on `endpoint.powermon`. This crate sits below the syscall layer and cannot name `kcall`.
pub type EndpointCall = fn(&mut MsgDesc) -> IdlResult;

static ENDPOINT_CALL: SpinLock<Option<EndpointCall>> = SpinLock::new(None);

/// The kernel read the row: place the driver at `placement`, and send ring-3 calls through `call`.
pub fn init(placement: Placement, call: EndpointCall) {
    *ENDPOINT_CALL.lock() = Some(call);
    PLACEMENT.store(match placement { Placement::Kernel => IN_KERNEL, Placement::Ring3 => IN_RING3 }, Ordering::Release);
}

/// Where the driver is, `None` before [`init`].
pub fn placement() -> Option<Placement> {
    match PLACEMENT.load(Ordering::Acquire) {
        IN_KERNEL => Some(Placement::Kernel),
        IN_RING3 => Some(Placement::Ring3),
        _ => None,
    }
}

pub struct Ring3;

impl Transport for Ring3 {
    fn call(&self, msg: &mut MsgDesc) -> IdlResult {
        let call = (*ENDPOINT_CALL.lock()).ok_or(IdlError::Transport(-1))?;
        call(msg)
    }
}

type Stub = PowerMonPlaced<KernelPowerMon, Ring3>;

fn stub() -> Option<Stub> {
    match placement()? {
        Placement::Kernel => Some(PowerMonPlaced::Direct(PowerMonDirect(KernelPowerMon))),
        Placement::Ring3 => Some(PowerMonPlaced::Endpoint(PowerMonClient::new(Ring3))),
    }
}

/// Last sample and the vDSO-clock nanoseconds taken right after the register transfers: `(POWER_DATA_SIZE, acq_ns)`, or `(0, 0)` if none.
/// Blocks on a ring-3 reply, at most the kernel reply budget. Never call from an interrupt handler or with a lock held.
pub fn ina219_read_power_stamped(buf: &mut [u8]) -> (usize, u64) {
    if buf.len() < POWER_DATA_SIZE {
        return (0, 0);
    }
    let Some(mut s) = stub() else { return (0, 0) };
    match s.read() {
        Ok(o) if o.is_ok() && o.value.len as usize == POWER_DATA_SIZE => (o.value.copy_to(buf), o.value.acq_ns),
        _ => (0, 0),
    }
}

pub fn ina219_read_power(buf: &mut [u8]) -> usize {
    ina219_read_power_stamped(buf).0
}

struct PowerChip;

impl SensorChip for PowerChip {
    fn read(&self) -> Result<Sample, ReadError> {
        let mut rec = [0u8; POWER_DATA_SIZE];
        match ina219_read_power_stamped(&mut rec) {
            (0, _) => Err(ReadError::NotReady),
            (n, acq_ns) => Ok(Sample::new(&rec[..n], 0, acq_ns)),
        }
    }

    /// A ring-3 reply is waited for, and the chip behind either host is on a bus whose transfers may wait.
    fn may_sleep(&self) -> bool {
        placement() == Some(Placement::Ring3) || azos_drv_bus::i2c::transfer_may_sleep()
    }
}

/// Instance 9 of the sensor class (`azos_abi::sensor_sample::instance::POWER`).
pub static POWER_SENSOR: Sensor = Sensor::new(&POWER_CHANNELS, Source::Chip(&PowerChip));

/// The monitor's counters, `None` without an answering host.
pub fn ina219_stats() -> Option<PowerStats> {
    match stub()?.stats() {
        Ok(o) if o.is_ok() => Some(o.value),
        _ => None,
    }
}
