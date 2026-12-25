// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! SpacemiT K1 I2C (`spacemit,k1-i2c`) moves one byte per step over [`I2cBus`].
//! The register offsets, the bits and the transfer steps come from Linux v7.3.10 `i2c-k1.c`.
//!
//! `ICR.TB` starts a byte, and `ISR.ITE` or `IRF` says it finished. SCL stays
//! low until the next `TB`, so a late step only slows the wire. There is no
//! FIFO. The driver leaves the divider registers (`ILCR`, `IWCR`) at their reset
//! values, so the rate is the functional clock and `ICR.MODE_FAST`.
//!
//! [`K1Master::service`] reads `ISR` once, clears write-one-to-clear events,
//! and moves one byte. It does not wait inside the step.
//!
//! ```text
//! WaitIdle -> Addr(write) -> Write ... -> Addr(read) -> Read ... -> Stop
//!             START+TB       IDBR+TB       START+TB      TB+STOP+ACKNAK
//! ```
//!
//! `BED` (a NACK while `ACKNAK` is set), `RXOV`, and `ALD` fail the transaction.
//! `ICR.UR` is then held for `ur_hold` ticks of the step clock (mainline holds
//! it for 5 us, and does not spin). A timeout or a busy bus also clocks
//! recovery (`RST_CYC`, `RSTREQ`) until SDA rises, nine times at most.

use crate::i2c_txn::{BusTxn, End, I2cBus, TXN_RD_MAX};
use azos_drvkit::Mmio;

// Registers (i2c-k1.c).
pub const ICR: usize = 0x00;
pub const ISR: usize = 0x04;
pub const IDBR: usize = 0x0c;
pub const IRCR: usize = 0x18;
pub const IBMR: usize = 0x1c;

// ICR bits (i2c-k1.c).
pub const CR_START: u32 = 1 << 0;
pub const CR_STOP: u32 = 1 << 1;
pub const CR_ACKNAK: u32 = 1 << 2;
pub const CR_TB: u32 = 1 << 3;
pub const CR_MODE_FAST: u32 = 1 << 8;
pub const CR_UR: u32 = 1 << 10;
pub const CR_RSTREQ: u32 = 1 << 11;
pub const CR_SCLE: u32 = 1 << 13;
pub const CR_IUE: u32 = 1 << 14;
pub const CR_GCD: u32 = 1 << 21;
pub const CR_MSDE: u32 = 1 << 26;

// ISR bits (i2c-k1.c). `ACKNAK`, `UB`, `IBB` are levels; the rest are
// write-one-to-clear (`:254-257`).
pub const SR_ACKNAK: u32 = 1 << 14;
pub const SR_UB: u32 = 1 << 15;
pub const SR_IBB: u32 = 1 << 16;
pub const SR_ALD: u32 = 1 << 18;
pub const SR_ITE: u32 = 1 << 19;
pub const SR_IRF: u32 = 1 << 20;
pub const SR_GCAD: u32 = 1 << 21;
pub const SR_BED: u32 = 1 << 22;
pub const SR_SAD: u32 = 1 << 23;
pub const SR_SSD: u32 = 1 << 24;
pub const SR_MSD: u32 = 1 << 26;
pub const SR_TXDONE: u32 = 1 << 27;
pub const SR_TXE: u32 = 1 << 28;
pub const SR_RXHF: u32 = 1 << 29;
pub const SR_RXF: u32 = 1 << 30;
pub const SR_RXOV: u32 = 1 << 31;

/// ISR bits a write of ones clears (`i2c-k1.c`).
pub const SR_EVENTS: u32 = SR_RXOV | SR_RXF | SR_RXHF | SR_TXE | SR_TXDONE | SR_MSD | SR_SSD
    | SR_SAD | SR_BED | SR_GCAD | SR_IRF | SR_ITE | SR_ALD;

/// Any of these fails the transaction (`i2c-k1.c`).
pub const SR_ERR: u32 = SR_BED | SR_RXOV | SR_ALD;

// IRCR (i2c-k1.c).
/// Bypass the SDA glitch filter: it delays the repeated start.
pub const RCR_SDA_GLITCH_NOFIX: u32 = 1 << 7;
/// Bits 3:0 count the SCL cycles one bus-reset request clocks.
pub const RCR_RST_CYC_MASK: u32 = 0xF;

// IBMR (i2c-k1.c).
pub const BMR_SDA: u32 = 1 << 0;
pub const BMR_SCL: u32 = 1 << 1;

/// Recovery clocks before the bus is given up (`i2c-k1.c`).
pub const RESET_CLOCKS_MAX: u8 = 9;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Phase {
    /// Enabled, waiting for `UB` and `IBB` to clear.
    WaitIdle,
    /// START and the address byte are out (`read` is the direction). Waiting for `ITE`.
    Addr { read: bool },
    /// Each `ITE` frees `IDBR` for the next write byte.
    Write,
    /// Each `IRF` has one read byte in `IDBR`.
    Read,
    /// Last byte and STOP are out. Waiting for `MSD`.
    Stop,
}

struct Active {
    txn: BusTxn,
    phase: Phase,
    /// Write bytes placed in `IDBR`.
    sent: usize,
    /// Read bytes taken from `IDBR`.
    got: usize,
    /// `MSD` seen. It can share an `ISR` read with the last byte's `ITE`/`IRF`,
    /// which clears it before `Stop` looks.
    msd: bool,
    rx: [u8; TXN_RD_MAX],
    started: u64,
}

/// After a failure, each recovery step does one register write.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Recover {
    /// `UR` was set at `at` and clears `ur_hold` ticks later. `clock` then frees SDA.
    Release { clock: bool, at: u64 },
    /// Drive `RSTREQ` until SDA rises. `cycles` is how many attempts already ran.
    Clock { cycles: u8 },
}

/// One bus's engine. The queue is the [`I2cBus`] passed to every step.
pub struct K1Master {
    /// `ICR` with the unit enabled: the base of every byte's write.
    icr_on: u32,
    /// Ticks `ICR.UR` is held (mainline: 5 us).
    ur_hold: u64,
    active: Option<Active>,
    recover: Option<Recover>,
    /// Slave NACKs (`BED` with `ACKNAK`).
    pub nacks: u32,
    /// Arbitration lost (`ALD`).
    pub arb_lost: u32,
    /// Bus error that was not a NACK, or an overrun.
    pub bus_errors: u32,
    /// Recoveries that ended with SDA still low.
    pub stuck: u32,
}

impl K1Master {
    /// `fast` selects 400 kHz (`I2C_K1_FAST_MODE`), otherwise 100 kHz. `ur_hold` is how long a unit reset is held.
    pub const fn new(fast: bool, ur_hold: u64) -> Self {
        K1Master {
            icr_on: CR_GCD | CR_SCLE | CR_MSDE | CR_IUE | if fast { CR_MODE_FAST } else { 0 },
            ur_hold,
            active: None,
            recover: None,
            nacks: 0,
            arb_lost: 0,
            bus_errors: 0,
            stuck: 0,
        }
    }

    /// Set `UR` now. The first step `ur_hold` ticks after `now` releases it.
    pub fn reset_unit<R: Mmio + ?Sized>(&mut self, r: &R, now: u64) {
        r.write32(ICR, CR_UR);
        self.recover = Some(Recover::Release { clock: false, at: now });
    }

    /// True when no transaction and no recovery are in progress.
    pub fn is_idle(&self) -> bool {
        self.active.is_none() && self.recover.is_none()
    }

    /// One step. `now` and `timeout` share a clock. Ticket finished this step, if any.
    pub fn service<R: Mmio + ?Sized, const D: usize>(
        &mut self,
        q: &mut I2cBus<D>,
        r: &R,
        now: u64,
        timeout: u64,
    ) -> Option<u32> {
        if let Some(rec) = self.recover {
            self.recover_step(r, rec, now);
            return None;
        }
        if self.active.is_none() {
            let txn = q.pop_next()?;
            self.begin(r, txn, now);
        }
        let mut a = self.active.take()?;
        let isr = r.read32(ISR);
        if isr & SR_EVENTS != 0 {
            r.write32(ISR, isr & SR_EVENTS);
        }
        if isr & SR_MSD != 0 {
            a.msd = true;
        }
        if isr & SR_ERR != 0 {
            return Some(self.fail(q, r, a, isr, false, now));
        }
        match a.phase {
            Phase::WaitIdle => {
                if isr & (SR_UB | SR_IBB) == 0 {
                    let read = a.txn.wr_len == 0;
                    self.start_part(r, &mut a, read);
                }
            }
            Phase::Addr { read } => {
                if isr & SR_ITE != 0 {
                    if read {
                        a.phase = Phase::Read;
                        self.trigger_read(r, &a);
                    } else {
                        a.phase = Phase::Write;
                        self.put_byte(r, &mut a);
                    }
                }
            }
            Phase::Write => {
                if isr & SR_ITE != 0 {
                    if a.sent < a.txn.wr_len as usize {
                        self.put_byte(r, &mut a);
                    } else {
                        // Last write byte is out, no STOP: the read starts with a repeated
                        // START (`i2c-k1.c`).
                        self.start_part(r, &mut a, true);
                    }
                }
            }
            Phase::Read => {
                if isr & SR_IRF != 0 {
                    let b = (r.read32(IDBR) & 0xFF) as u8;
                    a.txn.put_rd(&mut a.rx, a.got, b);
                    a.got += 1;
                    if a.got == a.txn.rd_len as usize {
                        a.phase = Phase::Stop;
                    } else {
                        self.trigger_read(r, &a);
                    }
                }
            }
            Phase::Stop => {}
        }
        if a.phase == Phase::Stop && a.msd {
            return Some(self.complete(q, r, a, End::Done, now));
        }
        if now.saturating_sub(a.started) >= a.txn.patience(timeout) {
            q.timeouts = q.timeouts.wrapping_add(1);
            return Some(self.fail(q, r, a, 0, true, now));
        }
        self.active = Some(a);
        None
    }

    /// Program the unit while it is disabled (SDA glitch filter bypassed, stale events cleared), then enable it (`i2c-k1.c`).
    fn begin<R: Mmio + ?Sized>(&mut self, r: &R, txn: BusTxn, now: u64) {
        r.write32(ICR, self.icr_on & !CR_IUE);
        r.write32(IRCR, r.read32(IRCR) | RCR_SDA_GLITCH_NOFIX);
        r.write32(ISR, SR_EVENTS);
        r.write32(ICR, self.icr_on);
        self.active = Some(Active {
            txn,
            phase: Phase::WaitIdle,
            sent: 0,
            got: 0,
            msd: false,
            rx: [0; TXN_RD_MAX],
            started: now,
        });
    }

    /// START and the address byte. `read` selects the direction.
    fn start_part<R: Mmio + ?Sized>(&self, r: &R, a: &mut Active, read: bool) {
        r.write32(IDBR, (a.txn.addr as u32) << 1 | read as u32);
        r.write32(ICR, self.icr_on | CR_START | CR_TB);
        a.phase = Phase::Addr { read };
    }

    /// Next write byte. The last byte of a write-only transaction carries STOP.
    fn put_byte<R: Mmio + ?Sized>(&self, r: &R, a: &mut Active) {
        r.write32(IDBR, a.txn.wr_byte(a.sent) as u32);
        a.sent += 1;
        let last = a.sent == a.txn.wr_len as usize && a.txn.rd_len == 0;
        r.write32(ICR, self.icr_on | CR_TB | if last { CR_STOP } else { 0 });
        if last {
            a.phase = Phase::Stop;
        }
    }

    /// Start the next read. The last one is NACK plus STOP (`i2c-k1.c`).
    fn trigger_read<R: Mmio + ?Sized>(&self, r: &R, a: &Active) {
        let last = a.got + 1 == a.txn.rd_len as usize;
        r.write32(ICR, self.icr_on | CR_TB | if last { CR_STOP | CR_ACKNAK } else { 0 });
    }

    /// Disable the unit and store the transaction result.
    fn complete<R: Mmio + ?Sized, const D: usize>(
        &mut self,
        q: &mut I2cBus<D>,
        r: &R,
        a: Active,
        end: End,
        now: u64,
    ) -> u32 {
        r.write32(ICR, self.icr_on & !CR_IUE);
        let ticket = a.txn.ticket;
        // An `ext` transaction already wrote the caller's buffer.
        let got = if a.txn.ext.is_some() { 0 } else { a.got };
        q.complete_now(ticket, end, &a.rx[..got], now);
        ticket
    }

    /// Fail `a` and reset the unit. A timeout also clocks the bus. `isr` classifies it.
    fn fail<R: Mmio + ?Sized, const D: usize>(
        &mut self,
        q: &mut I2cBus<D>,
        r: &R,
        a: Active,
        isr: u32,
        timed_out: bool,
        now: u64,
    ) -> u32 {
        let end = if timed_out {
            End::TimedOut
        } else {
            q.aborts = q.aborts.wrapping_add(1);
            if isr & SR_ALD != 0 {
                self.arb_lost = self.arb_lost.wrapping_add(1);
                End::Lost
            } else if isr & SR_ACKNAK != 0 {
                self.nacks = self.nacks.wrapping_add(1);
                End::NoAck
            } else {
                self.bus_errors = self.bus_errors.wrapping_add(1);
                End::Lost
            }
        };
        let ticket = self.complete(q, r, a, end, now);
        r.write32(ICR, CR_UR);
        self.recover = Some(Recover::Release { clock: timed_out, at: now });
        ticket
    }

    fn recover_step<R: Mmio + ?Sized>(&mut self, r: &R, rec: Recover, now: u64) {
        match rec {
            Recover::Release { clock, at } => {
                if now.saturating_sub(at) < self.ur_hold {
                    return;
                }
                r.write32(ICR, 0);
                self.recover = clock.then_some(Recover::Clock { cycles: 0 });
            }
            Recover::Clock { cycles } => {
                if r.read32(IBMR) & BMR_SDA != 0 {
                    self.recover = None;
                } else if cycles >= RESET_CLOCKS_MAX {
                    self.stuck = self.stuck.wrapping_add(1);
                    self.recover = None;
                } else {
                    r.write32(IRCR, 1);
                    r.write32(ICR, CR_RSTREQ);
                    self.recover = Some(Recover::Clock { cycles: cycles + 1 });
                }
            }
        }
    }
}
