// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
/// Devices the simulation can hold (Kconfig I2C_SIM).
pub const I2C_MAX_DEVICES: usize = 16;
pub const I2C_BUS_COUNT:   usize = 4;

/// Per-bus lock slot (`IC_TAR` is per controller), or `None` past [`I2C_BUS_COUNT`].
/// `None` is not a hardware claim. Arithmetic only, so a host test can check it.
#[inline]
pub fn i2c_bus_lock_slot(bus: u8) -> Option<usize> {
    let slot = bus as usize;
    if slot < I2C_BUS_COUNT { Some(slot) } else { None }
}

/// One [`SpinLock`] per bus. Taken with preemption off, so it must not yield (the next task on this hart would stay unpreemptible).
/// Held for one FIFO-bounded step, not across the wire. No interrupt handler takes it, nor `i2c_scan` (`i2c_detect` does).
pub static I2C_BUS_LOCKS: [azos_sync::SpinLock<()>; I2C_BUS_COUNT] =
    [const { azos_sync::SpinLock::new(()) }; I2C_BUS_COUNT];

// Callers that must not wait queue with `i2c_submit_read` and collect with `i2c_take`. The simulation completes at submit.

/// Transactions queued per bus, and the completions kept.
pub const I2C_TXN_QUEUE_DEPTH: usize = azos_limits::I2C_TXN_QUEUE_DEPTH as usize;

/// RX FIFO depth when `IC_COMP_PARAM_1` encodes none. Reads in flight never exceed it.
pub const I2C_DW_RX_FIFO_DEPTH: usize = azos_limits::I2C_DW_RX_FIFO_DEPTH as usize;

pub static I2C_QUEUES: [azos_sync::SpinLock<crate::i2c_txn::I2cBus<I2C_TXN_QUEUE_DEPTH>>; I2C_BUS_COUNT] =
    [const { azos_sync::SpinLock::new(crate::i2c_txn::I2cBus::new(I2C_DW_RX_FIFO_DEPTH)) }; I2C_BUS_COUNT];

/// Bytes, success, and the finishing step's clock; `None` while unfinished. Never waits. Frees the
/// ticket's slot, so a second call is `None`; an uncollected ticket keeps its slot and the queue refuses sooner.
pub fn i2c_take(bus: u8, ticket: u32) -> Option<crate::i2c_txn::Completion> {
    let slot = i2c_bus_lock_slot(bus)?;
    I2C_QUEUES.get(slot)?.lock().claim(ticket)
}

#[derive(Clone, Copy)]
pub struct I2cDevice {
    pub bus:     u8,
    pub addr:    u8,
    pub present: bool,
    pub regs:    [u8; 256],
}

impl I2cDevice {
    pub const fn new() -> Self {
        I2cDevice { bus: 0, addr: 0, present: false, regs: [0u8; 256] }
    }
}

#[cfg(all(feature = "i2c-dw", feature = "spacemit"))]
compile_error!("I2C: the DesignWare and the SpacemiT K1 controller drivers are one board's choice, not both");

#[cfg(all(feature = "i2c-sim", any(feature = "i2c-dw", feature = "spacemit")))]
compile_error!("I2C: the simulated devices are for a build with no controller driver");

#[cfg(not(any(feature = "i2c-dw", feature = "spacemit")))]
mod sim {
    use super::*;
    use azos_sync::SpinLock;

    struct I2cState {
        devices: [I2cDevice; I2C_MAX_DEVICES],
        count:   usize,
    }

    impl I2cState {
        const fn new() -> Self {
            I2cState { devices: [I2cDevice::new(); I2C_MAX_DEVICES], count: 0 }
        }

        fn find(&self, bus: u8, addr: u8) -> Option<usize> {
            for i in 0..self.count {
                if self.devices[i].bus == bus && self.devices[i].addr == addr {
                    return Some(i);
                }
            }
            None
        }
    }

    /// One lock for every simulated bus: `devices` is one array, and there is no `IC_TAR`.
    static I2C: SpinLock<I2cState> = SpinLock::new(I2cState::new());

    /// Without Kconfig I2C_SIM the table stays empty: no address answers.
    pub fn i2c_init() {
        #[cfg(any(feature = "i2c-sim", feature = "i2c-sim-always-canary"))]
        register_simulated(&mut I2C.lock());
    }

    #[cfg(any(feature = "i2c-sim", feature = "i2c-sim-always-canary"))]
    fn register_simulated(state: &mut I2cState) {
        // MPU-6050 at 0x68: WHO_AM_I 0x75 = 0x68; 0x3B burst is accel (0, 0, +1g = 16384), temp raw 0 (≈36.5 °C), gyro 0.
        if state.count < I2C_MAX_DEVICES {
            let i = state.count;
            state.devices[i].bus     = 0;
            state.devices[i].addr    = 0x68;
            state.devices[i].present = true;
            state.devices[i].regs[0x75] = 0x68;
            state.devices[i].regs[0x3B] = 0x00;
            state.devices[i].regs[0x3C] = 0x00;
            state.devices[i].regs[0x3D] = 0x00;
            state.devices[i].regs[0x3E] = 0x00;
            state.devices[i].regs[0x3F] = 0x40;
            state.devices[i].regs[0x40] = 0x00;
            state.devices[i].regs[0x41] = 0x00;
            state.devices[i].regs[0x42] = 0x00;
            state.devices[i].regs[0x43] = 0x00;
            state.devices[i].regs[0x44] = 0x00;
            state.devices[i].regs[0x45] = 0x00;
            state.devices[i].regs[0x46] = 0x00;
            state.devices[i].regs[0x47] = 0x00;
            state.devices[i].regs[0x48] = 0x00;
            state.count += 1;
        }
        // BMP280 at 0x76, id 0x58. Cal 0x88: T 27504, 26435, -1000; P 36477, -10685, 3024, 2855, 140, -7, 15500, -14600, 6000.
        // Meas: adc_t=519888 (~25 °C), adc_p=415148 (~101325 Pa).
        if state.count < I2C_MAX_DEVICES {
            let i = state.count;
            state.devices[i].bus     = 0;
            state.devices[i].addr    = 0x76;
            state.devices[i].present = true;
            state.devices[i].regs[0xD0] = 0x58;
            state.devices[i].regs[0x88] = 0x70; state.devices[i].regs[0x89] = 0x6B;
            state.devices[i].regs[0x8A] = 0x43; state.devices[i].regs[0x8B] = 0x67;
            state.devices[i].regs[0x8C] = 0x18; state.devices[i].regs[0x8D] = 0xFC;
            state.devices[i].regs[0x8E] = 0x7D; state.devices[i].regs[0x8F] = 0x8E;
            state.devices[i].regs[0x90] = 0x43; state.devices[i].regs[0x91] = 0xD6;
            state.devices[i].regs[0x92] = 0xD0; state.devices[i].regs[0x93] = 0x0B;
            state.devices[i].regs[0x94] = 0x27; state.devices[i].regs[0x95] = 0x0B;
            state.devices[i].regs[0x96] = 0x8C; state.devices[i].regs[0x97] = 0x00;
            state.devices[i].regs[0x98] = 0xF9; state.devices[i].regs[0x99] = 0xFF;
            state.devices[i].regs[0x9A] = 0x8C; state.devices[i].regs[0x9B] = 0x3C;
            state.devices[i].regs[0x9C] = 0xF8; state.devices[i].regs[0x9D] = 0xC6;
            state.devices[i].regs[0x9E] = 0x70; state.devices[i].regs[0x9F] = 0x17;
            state.devices[i].regs[0xFA] = 0x7E;
            state.devices[i].regs[0xFB] = 0xED;
            state.devices[i].regs[0xFC] = 0x00;
            state.devices[i].regs[0xF7] = 0x65;
            state.devices[i].regs[0xF8] = 0x72;
            state.devices[i].regs[0xF9] = 0xC0;
            state.count += 1;
        }
        // INA219 at bus 1 / 0x40, so detect sees it. Its 16-bit registers are `ina219_sim`.
        if state.count < I2C_MAX_DEVICES {
            let i = state.count;
            state.devices[i].bus     = ina219_sim::BUS;
            state.devices[i].addr    = ina219_sim::ADDR;
            state.devices[i].present = true;
            state.count += 1;
        }
    }

    /// INA219 at bus 1 / 0x40. Registers are 16-bit, so current (0x04) must not return calibration (0x05).
    /// 7400 mV, 1500 mA. Current reads 0 until a non-zero calibration is written.
    #[cfg(any(feature = "i2c-sim", feature = "i2c-sim-always-canary"))]
    pub mod ina219_sim {
        use azos_sync::SpinLock;

        pub const BUS: u8 = 1;
        pub const ADDR: u8 = 0x40;
        /// Bus voltage for 7400 mV, `(7400 / 4) << 3`, with the bit that says a conversion has finished.
        pub const BUS_VOLTAGE_RAW: u16 = ((7400 / 4) << 3) | (1 << 1);
        /// Current for 1500 mA at the 0.1 mA LSB that calibration 4096 sets.
        pub const CURRENT_RAW: u16 = 15_000;

        const REG_BUS_VOLTAGE: u8 = 0x02;
        const REG_CURRENT: u8 = 0x04;
        const REG_CALIBRATION: u8 = 0x05;

        /// config, shunt, bus, power, current, calibration.
        static REGS: SpinLock<[u16; 6]> = SpinLock::new([0x399F, 0, 0, 0, 0, 0]);

        pub fn is(bus: u8, addr: u8) -> bool {
            bus == BUS && addr == ADDR
        }

        /// `[reg, hi, lo]`. Only config and calibration are writable.
        pub fn write(data: &[u8]) -> i32 {
            if data.len() != 3 { return -1; }
            let v = u16::from_be_bytes([data[1], data[2]]);
            match data[0] {
                0x00 | REG_CALIBRATION => { REGS.lock()[data[0] as usize] = v; 0 }
                _ => -1,
            }
        }

        /// One register, big-endian.
        pub fn read(reg: u8, buf: &mut [u8]) -> i32 {
            if buf.len() != 2 || reg as usize >= 6 { return -1; }
            let regs = REGS.lock();
            let v = match reg {
                REG_BUS_VOLTAGE => BUS_VOLTAGE_RAW,
                REG_CURRENT if regs[REG_CALIBRATION as usize] != 0 => CURRENT_RAW,
                REG_CURRENT => 0,
                r => regs[r as usize],
            };
            buf.copy_from_slice(&v.to_be_bytes());
            2
        }
    }

    pub fn i2c_write(bus: u8, addr: u8, data: &[u8]) -> i32 {
        if data.is_empty() { return -1; }
        #[cfg(any(feature = "i2c-sim", feature = "i2c-sim-always-canary"))]
        {
            if ina219_sim::is(bus, addr) && i2c_detect(bus, addr) {
                return ina219_sim::write(data);
            }
        }
        let mut state = I2C.lock();
        match state.find(bus, addr) {
            Some(i) => {
                let reg = data[0] as usize;
                for (j, &b) in data[1..].iter().enumerate() {
                    if reg + j < 256 { state.devices[i].regs[reg + j] = b; }
                }
                0
            }
            None => -1,
        }
    }

    pub fn i2c_read(bus: u8, addr: u8, reg: u8, buf: &mut [u8]) -> i32 {
        #[cfg(any(feature = "i2c-sim", feature = "i2c-sim-always-canary"))]
        {
            if ina219_sim::is(bus, addr) && i2c_detect(bus, addr) {
                return ina219_sim::read(reg, buf);
            }
        }
        let state = I2C.lock();
        match state.find(bus, addr) {
            Some(i) => {
                for (j, b) in buf.iter_mut().enumerate() {
                    *b = state.devices[i].regs[(reg as usize + j) & 0xFF];
                }
                buf.len() as i32
            }
            None => -1,
        }
    }

    pub fn i2c_detect(bus: u8, addr: u8) -> bool {
        I2C.lock().find(bus, addr).is_some()
    }

    /// Send `wr`, then read `rd`: a register, bytes for the ones from it on, and a read from where they end.
    pub fn i2c_transfer(bus: u8, addr: u8, wr: &[u8], rd: &mut [u8]) -> azos_devif::Out<u32> {
        let reg = wr.first().map_or(0, |r| r.wrapping_add((wr.len() - 1) as u8));
        let only_sets_the_register = wr.is_empty() || wr.len() == 1 && !rd.is_empty();
        let wrote = only_sets_the_register || i2c_write(bus, addr, wr) == 0;
        if wrote && (rd.is_empty() || i2c_read(bus, addr, reg, rd) >= 0) {
            azos_devif::Out::ok(rd.len() as u32)
        } else {
            azos_devif::Out::new(azos_devif::outcome::FAULT, azos_devif::i2c::fault::NO_ACK)
        }
    }

    /// Runs the read now and stamps `now`. `None` when the queue is full or `len` is out of range.
    pub fn i2c_submit_read(bus: u8, addr: u8, reg: u8, len: usize, now: u64) -> Option<u32> {
        if len == 0 || len > crate::i2c_txn::TXN_RD_MAX {
            return None;
        }
        let slot = i2c_bus_lock_slot(bus)?;
        let q = I2C_QUEUES.get(slot)?;
        let ticket = q.lock().alloc_ticket()?;
        let mut buf = [0u8; crate::i2c_txn::TXN_RD_MAX];
        let ok = i2c_read(bus, addr, reg, &mut buf[..len]) == len as i32;
        let end = if ok { crate::i2c_txn::End::Done } else { crate::i2c_txn::End::NoAck };
        q.lock().complete_now(ticket, end, &buf[..len], now);
        Some(ticket)
    }

    /// Nothing to do: the simulation completes at submit.
    pub fn i2c_service(_bus: u8, _now: u64) -> bool {
        false
    }

}

#[cfg(not(any(feature = "i2c-dw", feature = "spacemit")))]
pub use sim::*;

/// A bus that sleeps between steps is not served from an io_ring pass. The simulation does not sleep.
pub const fn transfer_may_sleep() -> bool {
    cfg!(any(feature = "i2c-dw", feature = "spacemit", feature = "smbus-i801"))
}

#[cfg(all(feature = "smbus-i801", any(feature = "i2c-dw", feature = "spacemit")))]
use board as controllers;
#[cfg(all(feature = "smbus-i801", not(any(feature = "i2c-dw", feature = "spacemit"))))]
use sim as controllers;

/// The chipset's SMBus beside the I2C controllers. These names win over the glob re-exports.
#[cfg(feature = "smbus-i801")]
mod with_smbus {
    use super::controllers;
    use crate::smbus;

    pub fn i2c_read(bus: u8, addr: u8, reg: u8, buf: &mut [u8]) -> i32 {
        if bus == smbus::BUS { smbus::read(addr, reg, buf) } else { controllers::i2c_read(bus, addr, reg, buf) }
    }

    pub fn i2c_write(bus: u8, addr: u8, data: &[u8]) -> i32 {
        if bus == smbus::BUS { smbus::write(addr, data) } else { controllers::i2c_write(bus, addr, data) }
    }

    pub fn i2c_detect(bus: u8, addr: u8) -> bool {
        if bus == smbus::BUS { smbus::detect(addr) } else { controllers::i2c_detect(bus, addr) }
    }

    pub fn i2c_transfer(bus: u8, addr: u8, wr: &[u8], rd: &mut [u8]) -> azos_devif::Out<u32> {
        if bus == smbus::BUS { smbus::transfer(addr, wr, rd) } else { controllers::i2c_transfer(bus, addr, wr, rd) }
    }
}
#[cfg(feature = "smbus-i801")]
pub use with_smbus::{i2c_detect, i2c_read, i2c_transfer, i2c_write};

#[cfg(any(feature = "i2c-dw", feature = "spacemit"))]
mod board {
    use azos_drv_base::window::Windows;
    use super::{ctl, i2c_bus_lock_slot, I2C_BUS_COUNT, I2C_BUS_LOCKS, I2C_QUEUES, I2C_TXN_QUEUE_DEPTH};

    /// Windows in attach order. The first is bus 0. An unbound bus fails every call.
    static BUSES: Windows<I2C_BUS_COUNT> = Windows::new();

    fn bus_base(bus: u8) -> Option<usize> {
        BUSES.base(bus as usize)
    }

    /// How many buses are attached (`0..n` exist).
    pub fn i2c_buses_attached() -> usize {
        (0..I2C_BUS_COUNT).filter(|&i| BUSES.base(i).is_some()).count()
    }

    pub(super) type Mmio = azos_drvkit::Window;

    /// Window the hardware bus mapped at `base` (a node's `reg`, or an LPSS BAR 0).
    pub(super) fn regs(base: usize) -> Mmio {
        // SAFETY: `base` is that mapped window; the engines touch only its registers.
        unsafe { azos_drvkit::Window::new(base) }
    }

    /// Why [`i2c_attach`] refused a controller.
    #[derive(Clone, Copy, Debug)]
    pub enum AttachError {
        /// Every bus is taken, or `base` already is one.
        Taken,
        /// `ctl::probe` refused it: not the IP, or the firmware's facts do not fit.
        Refused(ctl::Refused),
    }

    /// Bus number and what probe found. Probe runs first, so a refusal takes no number.
    /// `init_bus` resets the block under the bus lock, or it would abort a transfer.
    pub fn i2c_attach(base: usize, cfg: &ctl::BusConfig) -> Result<(u8, ctl::Probe), AttachError> {
        if base == 0 || (0..I2C_BUS_COUNT).any(|i| BUSES.base(i) == Some(base)) {
            return Err(AttachError::Taken);
        }
        let found = ctl::probe(&regs(base), cfg).map_err(AttachError::Refused)?;
        let bus = BUSES.attach_next(base).map_err(|_| AttachError::Taken)? as u8;
        if let Some(slot) = i2c_bus_lock_slot(bus) {
            if let Some(m) = I2C_BUS_LOCKS.get(slot) {
                let _bus_guard = m.lock();
                ctl::init_bus(&regs(base), slot, &found);
            }
        }
        Ok((bus, found))
    }

    /// Queue on the caller's buffers and wait. Preemption is off only inside a step, never across wire time.
    /// A context that cannot sleep spins between steps. Each phase (a free slot, the completion) is bounded
    /// by `I2cBus::wait_bound`; past it a queued transfer is withdrawn, one on the wire ends by its own timeout.
    fn transfer(bus: u8, addr: u8, wr: &[u8], rd: &mut [u8]) -> Option<crate::i2c_txn::Completion> {
        use crate::i2c_txn::SubmitError;
        let base = bus_base(bus)?;
        let slot = i2c_bus_lock_slot(bus)?;
        let q = I2C_QUEUES.get(slot)?;
        // From what is queued now: a later one goes behind.
        let bound = || {
            let us = q.lock().wait_bound(azos_limits::I2C_XFER_TIMEOUT_US as u64, azos_limits::I2C_SERVICE_POLL_US as u64);
            azos_time::deadline_after_ns(us.saturating_mul(1_000))
        };
        let deadline = bound();
        let ticket = loop {
            // SAFETY: `wr` and `rd` outlive the wait, which returns only once this ticket is claimed or withdrawn.
            let r = unsafe { q.lock().submit_ext(addr, wr.as_ptr(), wr.len(), rd.as_mut_ptr(), rd.len()) };
            match r {
                Ok(t) => break t,
                Err(SubmitError::Full | SubmitError::Unclaimed) => {
                    if azos_time::now() >= deadline { return None; }
                    // This caller steps the queue while it waits for a slot.
                    let _ = step(base, slot);
                    if !sleep_between_steps() { core::hint::spin_loop(); }
                }
                Err(SubmitError::BadLength) => return None,
            }
        };
        let deadline = bound();
        Some(crate::i2c_txn::wait_completion(
            || {
                let _ = step(base, slot);
                q.lock().wait_round(ticket, azos_time::now(), deadline)
            },
            sleep_between_steps,
        ))
    }

    pub fn i2c_write(bus: u8, addr: u8, data: &[u8]) -> i32 {
        if data.is_empty() { return -1; }
        match transfer(bus, addr, data, &mut []) {
            Some(c) if c.ok => 0,
            _ => -1,
        }
    }

    pub fn i2c_read(bus: u8, addr: u8, reg: u8, buf: &mut [u8]) -> i32 {
        if buf.is_empty() { return -1; }
        // A NACK or a timeout is -1, never a short count: callers treat `n < 0` as "the buffer was not written".
        let n = buf.len();
        match transfer(bus, addr, &[reg], buf) {
            Some(c) if c.ok => n as i32,
            _ => -1,
        }
    }

    pub fn i2c_detect(bus: u8, addr: u8) -> bool {
        use crate::i2c_txn::{PROBE_RD_LEN, PROBE_WR};
        let mut rd = [0u8; PROBE_RD_LEN];
        matches!(transfer(bus, addr, PROBE_WR, &mut rd), Some(c) if c.ok)
    }

    /// Send `wr`, then, after a repeated start, read `rd`: one transaction. `FAULT` says how it ended.
    pub fn i2c_transfer(bus: u8, addr: u8, wr: &[u8], rd: &mut [u8]) -> azos_devif::Out<u32> {
        use azos_devif::{i2c::fault, outcome, Out};
        use crate::i2c_txn::End;
        if bus_base(bus).is_none() {
            return Out::err(outcome::NO_RESOURCE);
        }
        let n = rd.len() as u32;
        let why = match transfer(bus, addr, wr, rd).map(|c| c.end) {
            Some(End::Done) => return Out::ok(n),
            Some(End::NoAck) => fault::NO_ACK,
            Some(End::Lost) => fault::LOST,
            Some(End::TimedOut) | None => fault::TIMEOUT,
        };
        Out::new(outcome::FAULT, why)
    }

    /// `I2C_XFER_TIMEOUT_US` in timebase ticks.
    fn xfer_timeout() -> u64 {
        azos_limits::I2C_XFER_TIMEOUT_US as u64 * azos_time::TIMER_FREQ / 1_000_000
    }

    azos_common::ro_hook! {
        /// Wakes `i2c-svc`. Unset: nothing to wake.
        static SERVICE_KICK: fn();
    }

    pub fn set_service_kick(f: fn()) {
        SERVICE_KICK.set(f);
    }

    fn kick() {
        if let Some(f) = SERVICE_KICK.get() {
            f();
        }
    }

    /// Never waits. `None` when the queue refuses. `_now` matches the simulation, which completes at submit.
    pub fn i2c_submit_read(bus: u8, addr: u8, reg: u8, len: usize, _now: u64) -> Option<u32> {
        bus_base(bus)?;
        let slot = i2c_bus_lock_slot(bus)?;
        let ticket = I2C_QUEUES.get(slot)?.lock().submit(addr, &[reg], len).ok()?;
        kick();
        Some(ticket)
    }

    /// One step. True while work is queued or on the wire.
    pub fn i2c_service(bus: u8, _now: u64) -> bool {
        let Some(base) = bus_base(bus) else { return false };
        let Some(slot) = i2c_bus_lock_slot(bus) else { return false };
        step(base, slot)
    }

    /// One step under the bus lock and the queue lock: the only preemption-off window. True while work remains.
    fn step(base: usize, slot: usize) -> bool {
        let (Some(m), Some(q)) = (I2C_BUS_LOCKS.get(slot), I2C_QUEUES.get(slot)) else { return false };
        let _bus_guard = m.lock();
        let mut qg = q.lock();
        ctl::step(&regs(base), slot, &mut qg, azos_time::now(), xfer_timeout())
    }

    /// Sleep one poll if this context may. False when nothing is installed.
    fn sleep_between_steps() -> bool {
        azos_sync::wait_seam::block_until(azos_time::deadline_after_ns(azos_limits::I2C_SERVICE_POLL_US as u64 * 1_000))
    }
}

#[cfg(any(feature = "i2c-dw", feature = "spacemit"))]
pub use board::*;
#[cfg(any(feature = "i2c-dw", feature = "spacemit"))]
pub use ctl::{BusConfig, Probe, Refused};
#[cfg(feature = "i2c-dw")]
pub use ctl::i2c_lpss_release;

#[cfg(feature = "i2c-dw")]
mod ctl {
    use super::board::{regs, Mmio};
    use super::{I2C_DW_RX_FIFO_DEPTH, I2C_QUEUES, I2C_TXN_QUEUE_DEPTH};
    use crate::i2c_dw::{self, InitError, Setup, Timing};

    /// Clock, rate and times from the binding.
    pub type BusConfig = Timing;
    /// Mode, counts and FIFO depth from bring-up.
    pub type Probe = Setup;
    /// Why bring-up refused the controller.
    pub type Refused = InitError;

    /// Identify and bring up a master. Left disabled until the first transaction.
    pub(super) fn probe(m: &Mmio, cfg: &Timing) -> Result<Setup, InitError> {
        i2c_dw::init_master(m, cfg, I2C_DW_RX_FIFO_DEPTH)
    }

    /// Release an LPSS function at `base` after `CAPS` names an I2C. `Err(type)`: another type, left untouched.
    pub fn i2c_lpss_release(base: usize) -> Result<(), u32> {
        i2c_dw::lpss_release(&regs(base))
    }

    /// Give bus `slot` the RX FIFO depth the IP reported.
    pub(super) fn init_bus(_m: &Mmio, slot: usize, found: &Setup) {
        if let Some(q) = I2C_QUEUES.get(slot) {
            q.lock().set_fifo_depth(found.rx_depth);
        }
    }

    /// One DesignWare step. True while the bus still has work.
    pub(super) fn step(
        m: &Mmio,
        _slot: usize,
        q: &mut crate::i2c_txn::I2cBus<I2C_TXN_QUEUE_DEPTH>,
        now: u64,
        timeout: u64,
    ) -> bool {
        let _ = q.service(m, now, timeout);
        !q.is_idle()
    }

    }

// A controller the firmware left gated never goes idle and fails by timeout.

#[cfg(feature = "spacemit")]
mod ctl {
    use azos_sync::SpinLock;
    use super::board::Mmio;
    use super::{I2C_BUS_COUNT, I2C_TXN_QUEUE_DEPTH};
    use crate::i2c_k1::K1Master;

    /// `I2C_K1_FAST_MODE`: 400 kHz, else 100 kHz.
    const FAST: bool = azos_limits::I2C_K1_FAST_MODE;

    /// The rate is `I2C_K1_FAST_MODE`, not a binding property.
    pub struct BusConfig;
    /// Bring-up reports nothing.
    pub type Probe = ();
    /// Bring-up refuses nothing. A gated controller fails by transfer timeout.
    pub type Refused = core::convert::Infallible;

    /// Unit-reset hold: mainline's 5 us (`i2c-k1.c`), in ticks, rounded up.
    const UR_HOLD: u64 = azos_time::TIMER_FREQ * 5 / 1_000_000 + 1;

    /// One engine per bus. Locked after the bus lock and the queue, as `init_bus` does.
    static MASTERS: [SpinLock<K1Master>; I2C_BUS_COUNT] =
        [const { SpinLock::new(K1Master::new(FAST, UR_HOLD)) }; I2C_BUS_COUNT];

    /// Nothing to check before the controller is a bus.
    pub(super) fn probe(_m: &Mmio, _cfg: &BusConfig) -> Result<(), Refused> {
        Ok(())
    }

    /// Reset the unit. The first step after `UR_HOLD` releases it.
    pub(super) fn init_bus(m: &Mmio, slot: usize, _found: &()) {
        if let Some(master) = MASTERS.get(slot) {
            master.lock().reset_unit(m, azos_time::now());
        }
    }

    /// `I2cBus::is_idle` is the DesignWare engine's flag, so the master's own idle counts too.
    pub(super) fn step(
        m: &Mmio,
        slot: usize,
        q: &mut crate::i2c_txn::I2cBus<I2C_TXN_QUEUE_DEPTH>,
        now: u64,
        timeout: u64,
    ) -> bool {
        let Some(master) = MASTERS.get(slot) else { return false };
        let mut master = master.lock();
        let _ = master.service(q, m, now, timeout);
        !(q.is_idle() && master.is_idle())
    }
}
