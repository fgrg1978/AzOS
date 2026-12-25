// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The PC's SMBus as one more I2C bus, [`BUS`], after the ones of I2C controllers (`crate::i2c`).

use crate::smbus_i801::{self as i801, Fault, Host, Wait};
use azos_devif::{i2c::fault, outcome, Out};
use azos_drv_base::ports::PcPorts;
use azos_sync::kmutex::Mutex;

pub const BUS: u8 = crate::i2c::I2C_BUS_COUNT as u8;

/// The longest a device may hold the clock low (SMBus 3.2, `T_TIMEOUT` maximum), so the longest a transaction takes.
const TIMEOUT_NS: u64 = 35_000_000;
const POLL_NS: u64 = 100_000;

static HOST: Mutex<Option<Host<PcPorts>>> = Mutex::new(None);

fn with<R>(transactions: usize, op: impl FnOnce(&Host<PcPorts>, &mut Wait<'_>) -> Result<R, Fault>) -> Result<R, Fault> {
    let host = HOST.lock();
    let mut end = None;
    let mut wait = || {
        let end = *end.get_or_insert_with(|| azos_time::deadline_after_ns(TIMEOUT_NS * transactions as u64));
        if azos_time::now() >= end {
            return false;
        }
        if !azos_sync::wait_seam::block_until(azos_time::deadline_after_ns(POLL_NS)) {
            core::hint::spin_loop();
        }
        true
    };
    op(host.as_ref().ok_or(Fault::NoAnswer)?, &mut wait)
}

/// The controller at I/O port `base`. `false` when it is taken already or nothing answers there.
pub fn attach(base: u16) -> bool {
    {
        let mut slot = HOST.lock();
        if slot.is_some() {
            return false;
        }
        *slot = Some(Host::new(PcPorts, base));
    }
    let alive = with(1, |h, wait| if h.reset(wait) { Ok(()) } else { Err(Fault::NoAnswer) }).is_ok();
    if !alive {
        *HOST.lock() = None;
    }
    alive
}

/// The memory modules that answer: slot address and type byte.
pub fn modules(mut found: impl FnMut(u8, u8)) {
    for addr in i801::SPD_SLOTS {
        if !detect(addr) {
            continue;
        }
        let byte = |reg| {
            let mut b = [0];
            (read(addr, reg, &mut b) == 1).then_some(b[0])
        };
        if let Some(kind) = i801::module_kind(byte) {
            found(addr, kind);
        }
    }
}

pub fn read(addr: u8, reg: u8, buf: &mut [u8]) -> i32 {
    match with(buf.len().div_ceil(2), |h, wait| h.read(addr, reg, buf, wait)) {
        Ok(()) => buf.len() as i32,
        Err(_) => -1,
    }
}

pub fn write(addr: u8, data: &[u8]) -> i32 {
    match with(1, |h, wait| h.write(addr, data, wait)) {
        Ok(()) => 0,
        Err(_) => -1,
    }
}

/// The transactions one SMBus command makes: a register and one or two bytes read from it or written to it.
pub fn transfer(addr: u8, wr: &[u8], rd: &mut [u8]) -> Out<u32> {
    let done = match (wr, rd.len()) {
        (_, 0) => with(1, |h, wait| h.write(addr, wr, wait)),
        (&[reg], 1..=2) => with(1, |h, wait| h.read(addr, reg, rd, wait)),
        _ => Err(Fault::BadLength),
    };
    match done {
        Ok(()) => Out::ok(rd.len() as u32),
        Err(Fault::NoAnswer) => Out::new(outcome::FAULT, fault::NO_ACK),
        Err(Fault::Busy | Fault::Timeout) => Out::new(outcome::FAULT, fault::TIMEOUT),
        Err(Fault::BadLength) => Out::err(outcome::UNSUPPORTED),
        Err(Fault::Protected) => Out::err(outcome::REFUSED),
    }
}

pub fn detect(addr: u8) -> bool {
    with(1, |h, wait| Ok(h.present(addr, wait))) == Ok(true)
}
