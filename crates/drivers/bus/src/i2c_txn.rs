// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A caller only enqueues. [`I2cBus::service`] is one step under the bus lock:
//! disable, write `IC_TAR` (only while disabled), refill while `TFNF`, finish on the last byte, `TX_ABRT`, or timeout.
//! Reads go out only while the RX FIFO has room. A write into a full TX FIFO is silently dropped. The same step serves an interrupt or a poll.

use azos_drvkit::Mmio;

#[path = "i2c_slots.rs"]
mod slots;

/// Largest inline write (a register address and a few bytes).
pub const TXN_WR_MAX: usize = 4;
/// Largest inline read (the IMU burst is 14).
pub const TXN_RD_MAX: usize = 32;

/// Presence probe: address + R and one byte read, NACK and STOP. A write would move a register
/// pointer or run a command byte on the device; a read-only right must not do that.
#[cfg(not(feature = "i2c-detect-write-canary"))]
pub const PROBE_WR: &[u8] = &[];
#[cfg(feature = "i2c-detect-write-canary")]
pub const PROBE_WR: &[u8] = &[0];
pub const PROBE_RD_LEN: usize = 1;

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
pub const IC_TX_ABRT_SOURCE: usize = 0x80;
pub const IC_ENABLE_STATUS: usize = 0x9C;

pub const ENABLE_STATUS_IC_EN: u32 = 1 << 0;

pub const INTR_RX_FULL: u32 = 1 << 2;
pub const INTR_TX_EMPTY: u32 = 1 << 4;
pub const INTR_TX_ABRT: u32 = 1 << 6;
pub const INTR_STOP_DET: u32 = 1 << 9;

/// `IC_TX_ABRT_SOURCE`: an address byte or a data byte nobody acknowledged.
pub const ABRT_NOACK: u32 = 0x1F;

pub const STATUS_TFNF: u32 = 1 << 1;
pub const STATUS_RFNE: u32 = 1 << 3;

pub const CMD_READ: u32 = 1 << 8;
pub const CMD_STOP: u32 = 1 << 9;

/// Caller buffers for [`I2cBus::submit_ext`]. Valid until that ticket is claimed or withdrawn.
#[derive(Clone, Copy, Debug)]
pub struct ExtBuf {
    pub wr: *const u8,
    pub rd: *mut u8,
}

// SAFETY: touched only by the service step, under the bus lock, while the submitter waits for the completion. Nothing else holds the buffers.
unsafe impl Send for ExtBuf {}

/// How long a transaction of `bytes` may take, for a `timeout` that is an inline read's: a longer one has that again for
/// every [`TXN_RD_MAX`] bytes more.
fn patience(bytes: usize, timeout: u64) -> u64 {
    timeout.saturating_mul(1 + (bytes / TXN_RD_MAX) as u64)
}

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

    /// How long it may take ([`patience`]).
    pub fn patience(&self, timeout: u64) -> u64 {
        patience(self.cmds(), timeout)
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

/// How a transaction ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End {
    /// Every byte moved.
    Done,
    NoAck,
    /// Another master took the bus, or the controller gave the transaction up.
    Lost,
    TimedOut,
}

#[derive(Clone, Copy, Debug)]
pub struct Completion {
    pub ticket: u32,
    /// `end` is [`End::Done`].
    pub ok: bool,
    pub end: End,
    /// Bytes read, for an inline transaction. An `ext` one wrote the caller's buffer.
    pub rd: [u8; TXN_RD_MAX],
    pub rd_len: u16,
    /// Clock of the step that finished it.
    pub at: u64,
}

impl Completion {
    const NONE: Completion = Completion { ticket: 0, ok: false, end: End::TimedOut, rd: [0; TXN_RD_MAX], rd_len: 0, at: 0 };
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SubmitError {
    Full,
    /// Every completion slot holds a result nobody has claimed yet.
    Unclaimed,
    /// Inline part above [`TXN_WR_MAX`] / [`TXN_RD_MAX`], an `ext` part above `u16::MAX`, or nothing to transfer.
    BadLength,
}

struct Active {
    txn: BusTxn,
    /// Commands pushed (writes, then reads).
    sent: usize,
    got: usize,
    rx: [u8; TXN_RD_MAX],
    started: u64,
    /// `IC_TAR` is written and the controller enabled. Until then the step waits out the disable `start` asked for.
    armed: bool,
}

/// Queue, the wire transaction, and `D` completion slots. A ticket owns its slot from submit until
/// [`claim`](I2cBus::claim) or [`withdraw`](I2cBus::withdraw); with every slot owned, submit refuses.
pub struct I2cBus<const D: usize> {
    queue: [BusTxn; D],
    head: usize,
    len: usize,
    active: Option<Active>,
    /// Bytes of the transaction taken from the queue and not completed. An engine of its own (`i2c_k1`) holds the rest of it.
    on_wire: Option<usize>,
    slots: slots::Slots<D>,
    /// RX FIFO depth. Reads in flight never exceed it. TX checks `TFNF` instead.
    fifo_depth: usize,
    pub refused: u32,
    /// Ended by `TX_ABRT` (NACK or arbitration lost).
    pub aborts: u32,
    pub timeouts: u32,
    pub completed: u32,
    /// Queued transactions their waiter gave up on before they reached the wire.
    pub withdrawn: u32,
}

impl<const D: usize> I2cBus<D> {
    /// `fifo_depth`: RX FIFO entries, at least 2.
    pub const fn new(fifo_depth: usize) -> Self {
        I2cBus {
            queue: [BusTxn::EMPTY; D],
            head: 0,
            len: 0,
            active: None,
            on_wire: None,
            slots: slots::Slots::new(),
            fifo_depth: if fifo_depth < 2 { 2 } else { fifo_depth },
            refused: 0,
            aborts: 0,
            timeouts: 0,
            completed: 0,
            withdrawn: 0,
        }
    }

    /// The longest everything here takes to finish: the transactions queued and the one on the wire, each ended by its
    /// [`patience`](BusTxn::patience) and seen by a step within `poll`, and one more wait of `timeout` for a step to start.
    pub fn wait_bound(&self, timeout: u64, poll: u64) -> u64 {
        let queued = (0..self.len).map(|k| self.queue[(self.head + k) % D].cmds());
        self.on_wire.into_iter().chain(queued).fold(timeout.saturating_add(poll), |sum, bytes| {
            sum.saturating_add(patience(bytes, timeout)).saturating_add(poll)
        })
    }

    /// RX FIFO depth from bring-up, at least 2. Set while nothing is on the wire.
    pub fn set_fifo_depth(&mut self, depth: usize) {
        self.fifo_depth = depth.max(2);
    }

    pub fn is_active(&self) -> bool {
        self.active.is_some()
    }

    pub fn is_idle(&self) -> bool {
        self.active.is_none() && self.len == 0
    }

    /// Write `wr`, then read `rd_len` (repeated start between). Never waits.
    pub fn submit(&mut self, addr: u8, wr: &[u8], rd_len: usize) -> Result<u32, SubmitError> {
        if wr.len() > TXN_WR_MAX || rd_len > TXN_RD_MAX || wr.len() + rd_len == 0 {
            return Err(SubmitError::BadLength);
        }
        let ticket = self.reserve()?;
        let mut t = BusTxn { addr, wr: [0; TXN_WR_MAX], wr_len: wr.len() as u16, rd_len: rd_len as u16, ticket, ext: None };
        t.wr[..wr.len()].copy_from_slice(wr);
        self.queue[(self.head + self.len) % D] = t;
        self.len += 1;
        Ok(ticket)
    }

    /// Write `wr_len` from `wr`, then read `rd_len` into `rd`. The caller waits for completion.
    ///
    /// # Safety
    ///
    /// `wr` is readable for `wr_len` and `rd` writable for `rd_len`, and neither is used otherwise, until
    /// [`claim`](Self::claim) or [`withdraw`](Self::withdraw) returns this ticket's completion. A timeout finishes it too.
    pub unsafe fn submit_ext(&mut self, addr: u8, wr: *const u8, wr_len: usize, rd: *mut u8, rd_len: usize) -> Result<u32, SubmitError> {
        if wr_len > u16::MAX as usize || rd_len > u16::MAX as usize || wr_len + rd_len == 0 {
            return Err(SubmitError::BadLength);
        }
        let ticket = self.reserve()?;
        let t = BusTxn { addr, wr: [0; TXN_WR_MAX], wr_len: wr_len as u16, rd_len: rd_len as u16, ticket, ext: Some(ExtBuf { wr, rd }) };
        self.queue[(self.head + self.len) % D] = t;
        self.len += 1;
        Ok(ticket)
    }

    fn reserve(&mut self) -> Result<u32, SubmitError> {
        if self.len == D {
            self.refused = self.refused.wrapping_add(1);
            return Err(SubmitError::Full);
        }
        self.alloc_ticket().ok_or_else(|| {
            self.refused = self.refused.wrapping_add(1);
            SubmitError::Unclaimed
        })
    }

    /// Result of `ticket` if it has finished. Left in place.
    pub fn take(&self, ticket: u32) -> Option<Completion> {
        self.slots.take(ticket)
    }

    /// Result of `ticket` if it has finished, freeing its slot.
    pub fn claim(&mut self, ticket: u32) -> Option<Completion> {
        self.slots.claim(ticket)
    }

    /// A waiter's round: [`claim`](Self::claim) before `deadline`, [`withdraw`](Self::withdraw) from it on.
    pub fn wait_round(&mut self, ticket: u32, now: u64, deadline: u64) -> Option<Completion> {
        if now >= deadline { self.withdraw(ticket, now) } else { self.claim(ticket) }
    }

    /// For a waiter past its deadline: the completion if finished, a failed one if still queued (dequeued,
    /// so its buffers are free) or unknown. `None` while on the wire: the engine's own timeout ends it.
    pub fn withdraw(&mut self, ticket: u32, now: u64) -> Option<Completion> {
        if let Some(c) = self.claim(ticket) {
            return Some(c);
        }
        let failed = Completion { ticket, ok: false, end: End::TimedOut, rd: [0; TXN_RD_MAX], rd_len: 0, at: now };
        if !self.slots.owns(ticket) {
            return Some(failed);
        }
        let k = (0..self.len).find(|&k| self.queue[(self.head + k) % D].ticket == ticket)?;
        for j in k..self.len - 1 {
            self.queue[(self.head + j) % D] = self.queue[(self.head + j + 1) % D];
        }
        self.len -= 1;
        self.slots.release(ticket);
        self.withdrawn = self.withdrawn.wrapping_add(1);
        Some(failed)
    }

    /// One controller step. `now` and `timeout` share a clock. The ticket finished here, if any.
    pub fn service<R: Mmio + ?Sized>(&mut self, r: &R, now: u64, timeout: u64) -> Option<u32> {
        if self.active.is_none() {
            let txn = self.pop_next()?;
            self.start(r, txn, now);
        }
        if !self.arm(r) {
            let a = self.active.as_ref()?;
            if now.saturating_sub(a.started) >= a.txn.patience(timeout) {
                self.timeouts = self.timeouts.wrapping_add(1);
                return Some(self.finish(r, End::TimedOut, now));
            }
            return None;
        }
        let raw = r.read32(IC_RAW_INTR_STAT);
        if raw & INTR_TX_ABRT != 0 {
            // The clear also clears the source.
            let end = if r.read32(IC_TX_ABRT_SOURCE) & ABRT_NOACK != 0 { End::NoAck } else { End::Lost };
            let _ = r.read32(IC_CLR_TX_ABRT);
            self.aborts = self.aborts.wrapping_add(1);
            return Some(self.finish(r, end, now));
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
            return Some(self.finish(r, End::Done, now));
        }
        if now.saturating_sub(a.started) >= a.txn.patience(timeout) {
            self.timeouts = self.timeouts.wrapping_add(1);
            return Some(self.finish(r, End::TimedOut, now));
        }
        None
    }

    /// Disable so [`arm`](Self::arm) can write `IC_TAR`. An enabled controller ignores that write
    /// unless built with `IC_DYNAMIC_TAR_UPDATE`, which is not assumed: the next device would get the previous transaction.
    fn start<R: Mmio + ?Sized>(&mut self, r: &R, txn: BusTxn, now: u64) {
        r.write32(IC_INTR_MASK, 0);
        r.write32(IC_ENABLE, 0);
        self.active = Some(Active { txn, sent: 0, got: 0, rx: [0; TXN_RD_MAX], started: now, armed: false });
    }

    /// Once disabled, write `IC_TAR` and enable. `false`: still enabled. The timeout bounds the wait.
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

    /// Push while TX has room and reads in flight fit the RX FIFO. Mask `TX_EMPTY` once the last command is in.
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

    fn finish<R: Mmio + ?Sized>(&mut self, r: &R, end: End, now: u64) -> u32 {
        r.write32(IC_INTR_MASK, 0);
        let _ = r.read32(IC_CLR_INTR);
        let a = self.active.take().expect("finish with no active transaction");
        let ticket = a.txn.ticket;
        self.store(Completion { ticket, ok: end == End::Done, end, rd: a.rx, rd_len: a.txn.rd_len, at: now });
        ticket
    }

    /// Oldest queued transaction. An engine other than DesignWare finishes it with [`complete_now`](Self::complete_now).
    pub fn pop_next(&mut self) -> Option<BusTxn> {
        if self.len == 0 {
            return None;
        }
        let txn = self.queue[self.head];
        self.head = (self.head + 1) % D;
        self.len -= 1;
        self.on_wire = Some(txn.cmds());
        Some(txn)
    }

    /// Store a completion for a transaction [`service`](Self::service) did not run.
    pub fn complete_now(&mut self, ticket: u32, end: End, rd: &[u8], now: u64) {
        let mut c = Completion { ticket, ok: end == End::Done, end, rd: [0; TXN_RD_MAX], rd_len: rd.len().min(TXN_RD_MAX) as u16, at: now };
        c.rd[..c.rd_len as usize].copy_from_slice(&rd[..c.rd_len as usize]);
        self.store(c);
    }

    fn store(&mut self, c: Completion) {
        self.on_wire = None;
        if self.slots.store(c) {
            self.completed = self.completed.wrapping_add(1);
        }
    }

    /// A ticket that owns a free completion slot, for a transaction finished later with
    /// [`complete_now`](Self::complete_now). `None` while every slot holds an unclaimed result.
    pub fn alloc_ticket(&mut self) -> Option<u32> {
        self.slots.alloc()
    }
}

/// `sleep` returns false when this context cannot sleep; the caller then spins. A `step` that
/// calls [`wait_round`](I2cBus::wait_round) with a deadline ends the wait.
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stuck_wait_ends_at_deadline() {
        const TIMEOUT: u64 = 50;
        const POLL: u64 = 5;
        let mut bus = I2cBus::<2>::new(8);
        let ahead = bus.submit(0x68, &[0x75], 1).unwrap();
        let t = bus.submit(0x68, &[0x3B], 14).unwrap();
        let deadline = bus.wait_bound(TIMEOUT, POLL);
        let bus = core::cell::RefCell::new(bus);
        let clock = core::cell::Cell::new(0u64);
        let mut rounds = 0;
        let c = wait_completion(
            || {
                rounds += 1;
                assert!(rounds <= deadline / POLL + 2, "the wait outlived its bound");
                bus.borrow_mut().wait_round(t, clock.get(), deadline)
            },
            || {
                clock.set(clock.get() + POLL);
                true
            },
        );
        assert!(!c.ok && c.ticket == t);
        assert!(clock.get() <= deadline);
        let mut bus = bus.into_inner();
        assert_eq!(bus.withdrawn, 1);
        assert_eq!(bus.pop_next().map(|x| x.ticket), Some(ahead));
        assert!(bus.pop_next().is_none());
    }

    /// The bound counts what is really queued: a long transfer ahead is waited for, and an empty bus costs one timeout.
    #[test]
    fn wait_bound_follows_the_queue() {
        let mut bus = I2cBus::<4>::new(8);
        assert_eq!(bus.wait_bound(100, 5), 105);
        bus.submit(0x68, &[0x3B], 14).unwrap();
        assert_eq!(bus.wait_bound(100, 5), 105 + 105);
        let mut long = [0u8; 256];
        // SAFETY: `long` outlives the bus, which nobody steps.
        unsafe { bus.submit_ext(0x68, core::ptr::null(), 0, long.as_mut_ptr(), 256) }.unwrap();
        assert_eq!(bus.wait_bound(100, 5), 210 + 9 * 100 + 5);
        let first = bus.pop_next().unwrap().ticket;
        assert_eq!(bus.wait_bound(100, 5), 210 + 9 * 100 + 5, "the one on the wire is still ahead");
        bus.complete_now(first, End::Done, &[], 1);
        assert_eq!(bus.wait_bound(100, 5), 105 + 9 * 100 + 5);
    }

    #[test]
    fn unclaimed_result_never_overwritten() {
        let mut bus = I2cBus::<1>::new(8);
        let t = bus.submit(0x68, &[0x75], 1).unwrap();
        assert_eq!(bus.pop_next().map(|x| x.ticket), Some(t));
        bus.complete_now(t, End::Done, &[0xAA], 7);
        assert_eq!(bus.submit(0x68, &[0x75], 1), Err(SubmitError::Unclaimed));
        assert_eq!(bus.alloc_ticket(), None);
        bus.complete_now(t.wrapping_add(1), End::NoAck, &[0x55], 8);
        let c = bus.claim(t).expect("result lost");
        assert!(c.ok && c.rd[0] == 0xAA && c.at == 7);
        assert!(bus.claim(t).is_none());
        assert!(bus.submit(0x68, &[0x75], 1).is_ok());
    }
}
