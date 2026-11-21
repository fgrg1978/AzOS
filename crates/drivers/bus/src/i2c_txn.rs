// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Queued I2C transactions and the DesignWare state machine.
//!
//! A caller only enqueues. [`I2cBus::service`] is one step under the bus lock:
//! disable, write `IC_TAR` (taken only while disabled), refill while `TFNF`,
//! finish on the last byte, `TX_ABRT` or the timeout. Reads are pushed only
//! while the RX FIFO has room. A write to a full TX FIFO is silently dropped.
//! The same step serves the interrupt or a poll. Bring-up is `crate::i2c_dw`.

use azos_drvkit::Mmio;

/// Largest inline write (a register address and a few bytes).
pub const TXN_WR_MAX: usize = 4;
/// Largest inline read (the IMU burst is 14).
pub const TXN_RD_MAX: usize = 32;

// DesignWare APB I2C registers (DW_apb_i2c databook).
pub const IC_TAR: usize = 0x04;
pub const IC_DATA_CMD: usize = 0x10;
pub const IC_INTR_MASK: usize = 0x30;
pub const IC_RAW_INTR_STAT: usize = 0x34;
pub const IC_RX_TL: usize = 0x38;
pub const IC_TX_TL: usize = 0x3C;
pub const IC_CLR_INTR: usize = 0x40;
pub const IC_CLR_TX_ABRT: usize = 0x54;
pub const IC_CLR_STOP_DET: usize = 0x60;
pub const IC_ENABLE: usize = 0x6C;
pub const IC_STATUS: usize = 0x70;
pub const IC_RXFLR: usize = 0x78;
pub const IC_ENABLE_STATUS: usize = 0x9C;

// IC_ENABLE_STATUS bits.
pub const ENABLE_STATUS_IC_EN: u32 = 1 << 0;

// Interrupt bits (IC_RAW_INTR_STAT / IC_INTR_MASK).
pub const INTR_RX_FULL: u32 = 1 << 2;
pub const INTR_TX_EMPTY: u32 = 1 << 4;
pub const INTR_TX_ABRT: u32 = 1 << 6;
pub const INTR_STOP_DET: u32 = 1 << 9;

// IC_STATUS bits.
pub const STATUS_TFNF: u32 = 1 << 1;
pub const STATUS_RFNE: u32 = 1 << 3;

// IC_DATA_CMD bits.
pub const CMD_READ: u32 = 1 << 8;
pub const CMD_STOP: u32 = 1 << 9;

/// Caller buffers for [`I2cBus::submit_ext`]. Valid until that ticket completes.
#[derive(Clone, Copy, Debug)]
pub struct ExtBuf {
    pub wr: *const u8,
    pub rd: *mut u8,
}

// SAFETY: touched only by the service step, under the bus lock, while the
// submitter waits for the completion. Nothing else holds the buffers.
unsafe impl Send for ExtBuf {}

/// One queued transaction.
#[derive(Clone, Copy, Debug)]
pub struct BusTxn {
    pub addr: u8,
    /// Inline write bytes (`ext` is `None`).
    pub wr: [u8; TXN_WR_MAX],
    pub wr_len: u16,
    pub rd_len: u16,
    pub ticket: u32,
    /// Caller buffers instead of `wr` and the completion's `rd`.
    pub ext: Option<ExtBuf>,
}

impl BusTxn {
    const EMPTY: BusTxn = BusTxn { addr: 0, wr: [0; TXN_WR_MAX], wr_len: 0, rd_len: 0, ticket: 0, ext: None };

    fn cmds(&self) -> usize {
        self.wr_len as usize + self.rd_len as usize
    }

    /// Write byte `i` (`i < wr_len`).
    pub fn wr_byte(&self, i: usize) -> u8 {
        match self.ext {
            // SAFETY: `i < wr_len`, inside the caller's buffer.
            Some(e) => unsafe { *e.wr.add(i) },
            None => self.wr[i],
        }
    }

    /// Store read byte `i` (`i < rd_len`) into the caller's buffer, or into `rx`.
    pub fn put_rd(&self, rx: &mut [u8; TXN_RD_MAX], i: usize, b: u8) {
        match self.ext {
            // SAFETY: `i < rd_len`, inside the caller's buffer.
            Some(e) => unsafe { *e.rd.add(i) = b },
            None => rx[i] = b,
        }
    }
}

/// A finished transaction.
#[derive(Clone, Copy, Debug)]
pub struct Completion {
    pub ticket: u32,
    /// Every byte moved: no abort, no timeout.
    pub ok: bool,
    /// Bytes read, for an inline transaction. An `ext` one wrote the caller's buffer.
    pub rd: [u8; TXN_RD_MAX],
    pub rd_len: u16,
    /// Clock of the step that finished it.
    pub at: u64,
}

impl Completion {
    const NONE: Completion = Completion { ticket: 0, ok: false, rd: [0; TXN_RD_MAX], rd_len: 0, at: 0 };
}

/// Why [`I2cBus::submit`] refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SubmitError {
    /// The queue is at depth.
    Full,
    /// Inline part above [`TXN_WR_MAX`] / [`TXN_RD_MAX`], an `ext` part above
    /// `u16::MAX`, or nothing to transfer.
    BadLength,
}

struct Active {
    txn: BusTxn,
    /// Commands pushed (writes, then reads).
    sent: usize,
    /// Read bytes taken from the RX FIFO.
    got: usize,
    rx: [u8; TXN_RD_MAX],
    started: u64,
    /// `IC_TAR` written and the controller enabled. Until then the step waits
    /// for the disable `start` asked for.
    armed: bool,
}

/// Queue, the transaction on the wire, and `D` completion slots (Kconfig
/// `I2C_TXN_QUEUE_DEPTH`). A result stays until `D` later transactions finish.
pub struct I2cBus<const D: usize> {
    queue: [BusTxn; D],
    head: usize,
    len: usize,
    active: Option<Active>,
    done: [Completion; D],
    next_ticket: u32,
    /// RX FIFO depth. Reads in flight never exceed it. TX checks `TFNF` instead.
    fifo_depth: usize,
    /// Submissions refused because the queue was full.
    pub refused: u32,
    /// Transactions ended by `TX_ABRT` (NACK or arbitration lost).
    pub aborts: u32,
    /// Transactions ended by the timeout.
    pub timeouts: u32,
    /// Transactions finished.
    pub completed: u32,
}

impl<const D: usize> I2cBus<D> {
    /// `fifo_depth`: RX FIFO entries, at least 2.
    pub const fn new(fifo_depth: usize) -> Self {
        I2cBus {
            queue: [BusTxn::EMPTY; D],
            head: 0,
            len: 0,
            active: None,
            done: [Completion::NONE; D],
            next_ticket: 1,
            fifo_depth: if fifo_depth < 2 { 2 } else { fifo_depth },
            refused: 0,
            aborts: 0,
            timeouts: 0,
            completed: 0,
        }
    }

    /// RX FIFO depth from bring-up, at least 2. Set while nothing is on the wire.
    pub fn set_fifo_depth(&mut self, depth: usize) {
        self.fifo_depth = depth.max(2);
    }

    /// A transaction is on the wire (`IC_TAR` is taken).
    pub fn is_active(&self) -> bool {
        self.active.is_some()
    }

    /// Nothing queued and nothing on the wire.
    pub fn is_idle(&self) -> bool {
        self.active.is_none() && self.len == 0
    }

    /// Queue a write of `wr` then a read of `rd_len` (repeated start between).
    /// Never waits. Returns the ticket.
    pub fn submit(&mut self, addr: u8, wr: &[u8], rd_len: usize) -> Result<u32, SubmitError> {
        if wr.len() > TXN_WR_MAX || rd_len > TXN_RD_MAX || wr.len() + rd_len == 0 {
            return Err(SubmitError::BadLength);
        }
        if self.len == D {
            self.refused = self.refused.wrapping_add(1);
            return Err(SubmitError::Full);
        }
        let ticket = self.alloc_ticket();
        let mut t = BusTxn { addr, wr: [0; TXN_WR_MAX], wr_len: wr.len() as u16, rd_len: rd_len as u16, ticket, ext: None };
        t.wr[..wr.len()].copy_from_slice(wr);
        self.queue[(self.head + self.len) % D] = t;
        self.len += 1;
        Ok(ticket)
    }

    /// Queue a write of `wr_len` from `wr`, then a read of `rd_len` into `rd`.
    /// For a caller that waits for the completion.
    ///
    /// # Safety
    ///
    /// `wr` is readable for `wr_len` and `rd` writable for `rd_len`, and neither
    /// is used otherwise, until [`take`](Self::take) returns this ticket. A
    /// timeout finishes it too.
    pub unsafe fn submit_ext(&mut self, addr: u8, wr: *const u8, wr_len: usize, rd: *mut u8, rd_len: usize) -> Result<u32, SubmitError> {
        if wr_len > u16::MAX as usize || rd_len > u16::MAX as usize || wr_len + rd_len == 0 {
            return Err(SubmitError::BadLength);
        }
        if self.len == D {
            self.refused = self.refused.wrapping_add(1);
            return Err(SubmitError::Full);
        }
        let ticket = self.alloc_ticket();
        let t = BusTxn { addr, wr: [0; TXN_WR_MAX], wr_len: wr_len as u16, rd_len: rd_len as u16, ticket, ext: Some(ExtBuf { wr, rd }) };
        self.queue[(self.head + self.len) % D] = t;
        self.len += 1;
        Ok(ticket)
    }

    /// Result of `ticket` if it has finished and not been overwritten. Left in place.
    pub fn take(&self, ticket: u32) -> Option<Completion> {
        let c = &self.done[ticket as usize % D];
        if c.ticket == ticket && ticket != 0 { Some(*c) } else { None }
    }

    /// One controller step. `now` and `timeout` share a clock. The ticket this
    /// step finished, if any.
    pub fn service<R: Mmio + ?Sized>(&mut self, r: &R, now: u64, timeout: u64) -> Option<u32> {
        if self.active.is_none() {
            let txn = self.pop_next()?;
            self.start(r, txn, now);
        }
        if !self.arm(r) {
            let a = self.active.as_ref()?;
            if now.saturating_sub(a.started) >= timeout {
                self.timeouts = self.timeouts.wrapping_add(1);
                return Some(self.finish(r, false, now));
            }
            return None;
        }
        let raw = r.read32(IC_RAW_INTR_STAT);
        if raw & INTR_TX_ABRT != 0 {
            let _ = r.read32(IC_CLR_TX_ABRT);
            self.aborts = self.aborts.wrapping_add(1);
            return Some(self.finish(r, false, now));
        }
        self.collect(r);
        self.refill(r);
        let a = self.active.as_ref()?;
        let total = a.txn.cmds();
        let complete = if a.txn.rd_len > 0 {
            a.got == a.txn.rd_len as usize
        } else {
            a.sent == total && raw & INTR_STOP_DET != 0
        };
        if complete {
            if raw & INTR_STOP_DET != 0 {
                let _ = r.read32(IC_CLR_STOP_DET);
            }
            return Some(self.finish(r, true, now));
        }
        if now.saturating_sub(a.started) >= timeout {
            self.timeouts = self.timeouts.wrapping_add(1);
            return Some(self.finish(r, false, now));
        }
        None
    }

    /// Disable so [`arm`](Self::arm) can write `IC_TAR`. An enabled controller
    /// ignores that write unless built with `IC_DYNAMIC_TAR_UPDATE`, which is
    /// not assumed: the next device would get the previous transaction.
    fn start<R: Mmio + ?Sized>(&mut self, r: &R, txn: BusTxn, now: u64) {
        r.write32(IC_INTR_MASK, 0);
        r.write32(IC_ENABLE, 0);
        self.active = Some(Active { txn, sent: 0, got: 0, rx: [0; TXN_RD_MAX], started: now, armed: false });
    }

    /// Once the disable has taken effect, write `IC_TAR` and enable.
    /// `false`: still enabled; the timeout bounds the wait.
    fn arm<R: Mmio + ?Sized>(&mut self, r: &R) -> bool {
        let depth = self.fifo_depth;
        let Some(a) = self.active.as_mut() else { return false };
        if a.armed {
            return true;
        }
        if r.read32(IC_ENABLE_STATUS) & ENABLE_STATUS_IC_EN != 0 {
            return false;
        }
        r.write32(IC_TAR, a.txn.addr as u32);
        r.write32(IC_ENABLE, 1);
        let _ = r.read32(IC_CLR_INTR);
        // RX_FULL once the read (or a FIFO) is in. TX_EMPTY at half, so refill overlaps the wire.
        let rd = (a.txn.rd_len as usize).clamp(1, depth);
        r.write32(IC_RX_TL, (rd - 1) as u32);
        r.write32(IC_TX_TL, (depth / 2) as u32);
        a.armed = true;
        r.write32(IC_INTR_MASK, INTR_TX_EMPTY | INTR_RX_FULL | INTR_TX_ABRT | INTR_STOP_DET);
        true
    }

    fn collect<R: Mmio + ?Sized>(&mut self, r: &R) {
        let Some(a) = self.active.as_mut() else { return };
        while a.got < a.txn.rd_len as usize && r.read32(IC_STATUS) & STATUS_RFNE != 0 {
            let b = (r.read32(IC_DATA_CMD) & 0xFF) as u8;
            a.txn.put_rd(&mut a.rx, a.got, b);
            a.got += 1;
        }
    }

    /// Push while TX has room and reads in flight fit the RX FIFO.
    /// `TX_EMPTY` is masked once the last command is in.
    fn refill<R: Mmio + ?Sized>(&mut self, r: &R) {
        let depth = self.fifo_depth;
        let Some(a) = self.active.as_mut() else { return };
        let wr_len = a.txn.wr_len as usize;
        let total = a.txn.cmds();
        while a.sent < total {
            if a.sent >= wr_len {
                // Reads pushed and not yet collected (FIFO plus the wire).
                let in_flight = a.sent - wr_len - a.got;
                if in_flight >= depth {
                    break;
                }
            }
            if r.read32(IC_STATUS) & STATUS_TFNF == 0 {
                break;
            }
            let last = a.sent + 1 == total;
            let stop = if last { CMD_STOP } else { 0 };
            let cmd = if a.sent < wr_len { a.txn.wr_byte(a.sent) as u32 } else { CMD_READ };
            r.write32(IC_DATA_CMD, cmd | stop);
            a.sent += 1;
        }
        if a.sent == total {
            r.write32(IC_INTR_MASK, INTR_RX_FULL | INTR_TX_ABRT | INTR_STOP_DET);
        }
    }

    fn finish<R: Mmio + ?Sized>(&mut self, r: &R, ok: bool, now: u64) -> u32 {
        r.write32(IC_INTR_MASK, 0);
        let _ = r.read32(IC_CLR_INTR);
        let a = self.active.take().expect("finish with no active transaction");
        let ticket = a.txn.ticket;
        self.done[ticket as usize % D] = Completion { ticket, ok, rd: a.rx, rd_len: a.txn.rd_len, at: now };
        self.completed = self.completed.wrapping_add(1);
        ticket
    }

    /// Oldest queued transaction. For an engine other than DesignWare
    /// (`i2c_k1`), which finishes it with [`complete_now`](Self::complete_now).
    pub fn pop_next(&mut self) -> Option<BusTxn> {
        if self.len == 0 {
            return None;
        }
        let txn = self.queue[self.head];
        self.head = (self.head + 1) % D;
        self.len -= 1;
        Some(txn)
    }

    /// Store a completion for a transaction [`service`](Self::service) did not run.
    pub fn complete_now(&mut self, ticket: u32, ok: bool, rd: &[u8], now: u64) {
        let mut c = Completion { ticket, ok, rd: [0; TXN_RD_MAX], rd_len: rd.len().min(TXN_RD_MAX) as u16, at: now };
        c.rd[..c.rd_len as usize].copy_from_slice(&rd[..c.rd_len as usize]);
        self.done[ticket as usize % D] = c;
        self.completed = self.completed.wrapping_add(1);
    }

    /// A ticket for a transaction finished later with [`complete_now`](Self::complete_now).
    pub fn alloc_ticket(&mut self) -> u32 {
        let ticket = self.next_ticket;
        self.next_ticket = self.next_ticket.wrapping_add(1).max(1);
        ticket
    }
}

/// Wait for `step` to return a completion. `sleep` returns false when this
/// context cannot sleep; the caller then spins. Every transaction finishes.
pub fn wait_completion(mut step: impl FnMut() -> Option<Completion>, mut sleep: impl FnMut() -> bool) -> Completion {
    loop {
        if let Some(c) = step() {
            return c;
        }
        if !sleep() {
            core::hint::spin_loop();
        }
    }
}
