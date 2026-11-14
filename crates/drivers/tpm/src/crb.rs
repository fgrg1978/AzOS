// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The Command Response Buffer interface (TCG PC Client PTP, CRB) of PC firmware TPMs (Intel
//! PTT, AMD fTPM) and QEMU's `tpm-crb`: locality registers 0x40 below the control area, and the
//! control area the ACPI TPM2 table names, with the command and response buffers.
//!
//! A command follows Linux `tpm_crb`: locality, `cmdReady` (method 7), the command, `START`, a
//! wait for `START` to fall bounded by the duration class (`CANCEL` when it does not), the
//! response bounded by both buffers, `goIdle` (method 7), release.
//!
//! Start methods 2 and 8 want the device's ACPI `_DSM` after `START`, which needs an AML
//! interpreter; the driver writes `START` as Linux does for `MSFT0101`, and a TPM still waiting
//! for the `_DSM` times out and is not used. The table does not name the locality registers:
//! [`head_for`] assumes them for method 7 when the control area is at offset 0x40 of its page
//! (QEMU: 0xFED40040), and goes without them otherwise.

use azos_drvkit::Mmio;
use crate::tis::{self, check_command, Clock, DeviceInfo, Duration, Timeouts, CMD_MAX, HEADER_BYTES, RESP_MAX};
use crate::{Error, Transport, Wait};

/// Bytes from the locality registers to the control area (PTP layout).
pub const HEAD_BYTES: u64 = 0x40;
pub const CTRL_BYTES: u64 = 0x30;

// Locality registers, from the head.
const LOC_STATE: usize = 0x00;
const LOC_CTRL: usize = 0x08;
const INTF_ID: usize = 0x30;
const INTF_ID_HI: usize = 0x34;
// Control area, from `ControlAreaAddress`.
const REQ: usize = 0x00;
const STS: usize = 0x04;
const CANCEL: usize = 0x08;
const START: usize = 0x0C;
const CMD_SIZE: usize = 0x18;
const CMD_LADDR: usize = 0x1C;
const CMD_HADDR: usize = 0x20;
const RSP_SIZE: usize = 0x24;
const RSP_ADDR: usize = 0x28;

const LOC_STATE_ASSIGNED: u32 = 1 << 1;
const LOC_STATE_VALID: u32 = 1 << 7;
const fn active_locality(v: u32) -> u32 {
    (v >> 2) & 7
}
const LOC_CTRL_REQUEST: u32 = 1 << 0;
const LOC_CTRL_RELINQUISH: u32 = 1 << 1;
const REQ_CMD_READY: u32 = 1 << 0;
const REQ_GO_IDLE: u32 = 1 << 1;
const STS_ERROR: u32 = 1 << 0;
const START_INVOKE: u32 = 1 << 0;
const CANCEL_INVOKE: u32 = 1 << 0;
/// `INTF_ID.InterfaceType` (bits 3:0) of an active CRB.
const INTF_TYPE_CRB: u32 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartMethod {
    /// 7: `CTRL_START`, with `cmdReady` and `goIdle` around the command.
    Crb,
    /// 2, 8: `CTRL_START`, the `_DSM` not evaluated, no `cmdReady` or `goIdle`.
    Acpi,
}

/// 0x40 below `ctrl` for start method 7 at page offset 0x40, none otherwise.
pub const fn head_for(ctrl: u64, start: StartMethod) -> Option<u64> {
    match start {
        StartMethod::Crb if ctrl & 0xFFF == HEAD_BYTES => Some(ctrl - HEAD_BYTES),
        _ => None,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Buffers {
    pub cmd: u64,
    pub cmd_size: u32,
    pub rsp: u64,
    pub rsp_size: u32,
}

impl Buffers {
    /// The window the caller maps.
    pub fn cmd_span(&self) -> u64 {
        (self.cmd_size as u64).min(CMD_MAX as u64)
    }

    pub fn rsp_span(&self) -> u64 {
        (self.rsp_size as u64).min(RESP_MAX as u64)
    }
}

/// An all-ones area is no device; a buffer at 0, smaller than a header or wrapping is
/// `Malformed`, as are buffers that overlap without being one, and one buffer with two sizes
/// (the PTP requires them equal; Linux refuses that too).
pub fn read_buffers<A: Mmio>(ctrl: &A) -> Result<Buffers, Error> {
    let cmd_size = ctrl.read32(CMD_SIZE);
    let rsp_size = ctrl.read32(RSP_SIZE);
    if cmd_size == u32::MAX && rsp_size == u32::MAX {
        return Err(Error::NoDevice);
    }
    let b = Buffers {
        cmd: (ctrl.read32(CMD_HADDR) as u64) << 32 | ctrl.read32(CMD_LADDR) as u64,
        cmd_size,
        rsp: (ctrl.read32(RSP_ADDR + 4) as u64) << 32 | ctrl.read32(RSP_ADDR) as u64,
        rsp_size,
    };
    let span = |a: u64, n: u32| if a == 0 || (n as usize) < HEADER_BYTES { None } else { a.checked_add(n as u64) };
    let (Some(cmd_end), Some(rsp_end)) = (span(b.cmd, b.cmd_size), span(b.rsp, b.rsp_size)) else {
        return Err(Error::Malformed);
    };
    let ok = if b.cmd == b.rsp { b.cmd_size == b.rsp_size } else { cmd_end <= b.rsp || rsp_end <= b.cmd };
    if ok { Ok(b) } else { Err(Error::Malformed) }
}

/// The windows a CRB is driven through, each mapped by the caller: the
/// control area (from `ControlAreaAddress`), the locality registers when the
/// layout has them ([`head_for`]), and the command and response buffers
/// [`read_buffers`] read (the same buffer twice when they are one).
pub struct Windows<A> {
    pub ctrl: A,
    pub head: Option<A>,
    pub cmd: A,
    pub rsp: A,
}

pub struct Crb<A: Mmio, C: Clock> {
    win: Windows<A>,
    clock: C,
    start: StartMethod,
    buf: Buffers,
    timeouts: Timeouts,
}

impl<A: Mmio, C: Clock> Crb<A, C> {
    /// The CRB behind `win`, started as `start`, with the buffers [`read_buffers`] read.
    pub fn new(win: Windows<A>, clock: C, start: StartMethod, buf: Buffers) -> Self {
        Crb { win, clock, start, buf, timeouts: Timeouts::TPM2 }
    }

    fn rd(&self, reg: usize) -> u32 {
        self.win.ctrl.read32(reg)
    }

    fn wr(&self, reg: usize, v: u32) {
        self.win.ctrl.write32(reg, v)
    }

    fn head_rd(&self, reg: usize) -> u32 {
        self.win.head.as_ref().map_or(u32::MAX, |h| h.read32(reg))
    }

    fn head_wr(&self, reg: usize, v: u32) {
        if let Some(h) = &self.win.head {
            h.write32(reg, v)
        }
    }

    fn poll<F>(&mut self, what: Wait, timeout_us: u32, f: F) -> Result<u32, Error>
    where
        F: FnMut(&mut Self) -> Result<Option<u32>, Error>,
    {
        tis::poll(self, |c| &mut c.clock, what, timeout_us, f)
    }

    fn wait_clear(&mut self, reg: usize, mask: u32, what: Wait, timeout_us: u32) -> Result<(), Error> {
        self.poll(what, timeout_us, |c| Ok(if c.rd(reg) & mask == 0 { Some(0) } else { None })).map(|_| ())
    }

    const BOTH: u32 = LOC_STATE_ASSIGNED | LOC_STATE_VALID;

    fn request_locality(&mut self) -> Result<(), Error> {
        let mine = |v: u32| v != u32::MAX && v & Self::BOTH == Self::BOTH && active_locality(v) == 0;
        if mine(self.head_rd(LOC_STATE)) {
            return Ok(());
        }
        self.head_wr(LOC_CTRL, LOC_CTRL_REQUEST);
        let c = self.timeouts.c_us;
        self.poll(Wait::Locality, c, |x| Ok(if mine(x.head_rd(LOC_STATE)) { Some(0) } else { None })).map(|_| ())
    }

    fn release_locality(&mut self) -> Result<(), Error> {
        self.head_wr(LOC_CTRL, LOC_CTRL_RELINQUISH);
        let c = self.timeouts.c_us;
        self.poll(Wait::Locality, c, |x| {
            Ok(if x.head_rd(LOC_STATE) & Self::BOTH == LOC_STATE_VALID { Some(0) } else { None })
        })
        .map(|_| ())
    }

    /// An all-ones window is no device; `tpmSts` set is [`Error::Fatal`].
    pub fn probe(&mut self) -> Result<DeviceInfo, Error> {
        let info = match self.win.head {
            Some(_) => {
                let a = self.timeouts.a_us;
                self.poll(Wait::StsValid, a, |x| {
                    let v = x.head_rd(LOC_STATE);
                    Ok(if v != u32::MAX && v & LOC_STATE_VALID != 0 { Some(v) } else { None })
                })
                .map_err(|e| if matches!(e, Error::Timeout(_)) { Error::NoDevice } else { e })?;
                self.request_locality()?;
                let id = self.head_rd(INTF_ID);
                let id_hi = self.head_rd(INTF_ID_HI);
                self.release_locality()?;
                if id & 0xF != INTF_TYPE_CRB {
                    return Err(Error::NoDevice);
                }
                DeviceInfo { vid: id_hi as u16, did: (id_hi >> 16) as u16, rid: (id >> 24) as u8 }
            }
            None => DeviceInfo { vid: 0, did: 0, rid: 0 },
        };
        match self.rd(STS) {
            u32::MAX => Err(Error::NoDevice),
            s if s & STS_ERROR != 0 => Err(Error::Fatal),
            _ => Ok(info),
        }
    }

    pub fn transmit(&mut self, cmd: &[u8], rsp: &mut [u8], dur: Duration) -> Result<usize, Error> {
        check_command(cmd)?;
        if cmd.len() > self.buf.cmd_size as usize {
            return Err(Error::BadCommand);
        }
        if self.win.head.is_some() {
            self.request_locality()?;
        }
        let r = self.exchange(cmd, rsp, dur);
        if self.start == StartMethod::Crb {
            // As Linux's tpm_chip_stop: a goIdle that does not complete costs
            // this command nothing (its response is read); the next cmdReady
            // says so.
            let c = self.timeouts.c_us;
            self.wr(REQ, REQ_GO_IDLE);
            let _ = self.wait_clear(REQ, REQ_GO_IDLE, Wait::Idle, c);
        }
        let rel = if self.win.head.is_some() { self.release_locality() } else { Ok(()) };
        let n = r?;
        rel?;
        Ok(n)
    }

    fn exchange(&mut self, cmd: &[u8], rsp: &mut [u8], dur: Duration) -> Result<usize, Error> {
        let t = self.timeouts;
        if self.rd(STS) & STS_ERROR != 0 {
            return Err(Error::Fatal);
        }
        if self.start == StartMethod::Crb {
            self.wr(REQ, REQ_CMD_READY);
            self.wait_clear(REQ, REQ_CMD_READY, Wait::CommandReady, t.c_us)?;
        }
        self.wr(CANCEL, 0);
        for (i, b) in cmd.iter().enumerate() {
            self.win.cmd.write8(i, *b);
        }
        if !cfg!(feature = "canary-crb-start") {
            self.wr(START, START_INVOKE);
        }
        if let Err(e) = self.wait_clear(START, START_INVOKE, Wait::Start, dur.us()) {
            // Ask the TPM to drop the command; the next one clears CANCEL.
            self.wr(CANCEL, CANCEL_INVOKE);
            let _ = self.wait_clear(START, START_INVOKE, Wait::Start, t.c_us);
            return Err(e);
        }
        if self.rd(STS) & STS_ERROR != 0 {
            return Err(Error::Fatal);
        }
        // The header, then the size it declares, bounded by the response
        // buffer and the caller's before any byte past the header is read.
        let mut hdr = [0u8; HEADER_BYTES];
        for (i, b) in hdr.iter_mut().enumerate() {
            *b = self.win.rsp.read8(i);
        }
        let total = u32::from_be_bytes([hdr[2], hdr[3], hdr[4], hdr[5]]) as usize;
        if total < HEADER_BYTES || total > rsp.len() || total > self.buf.rsp_span() as usize {
            return Err(Error::BadResponseSize);
        }
        rsp[..HEADER_BYTES].copy_from_slice(&hdr);
        for (i, b) in rsp[HEADER_BYTES..total].iter_mut().enumerate() {
            *b = self.win.rsp.read8(HEADER_BYTES + i);
        }
        Ok(total)
    }
}

impl<A: Mmio, C: Clock> Transport for Crb<A, C> {
    fn probe(&mut self) -> Result<DeviceInfo, Error> {
        Crb::probe(self)
    }

    fn transmit(&mut self, cmd: &[u8], rsp: &mut [u8], dur: Duration) -> Result<usize, Error> {
        Crb::transmit(self, cmd, rsp, dur)
    }

    fn pause_us(&mut self, us: u32) {
        self.clock.pause_us(us)
    }
}
