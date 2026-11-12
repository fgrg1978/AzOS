// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What one pass of the device models may cost, and what a guest cannot make
//! them do: the loop that serves every device reaches its mailbox and the other
//! devices between two passes only if no pass is unbounded.

use crate::blk::{Blk, BlockStore, IoError};
use crate::console::{Console, TX_PASS_BYTES};
use crate::guest::{GuestMem, OutOfRam};
use crate::harness::*;
use crate::mmio::Transport;
use crate::model::{kinds_of, window_base, Machine};
use crate::net::Net;
use crate::store::{SeqFile, SeqStore};
use std::cell::Cell;

const GET_ID: u32 = 8;
const FLUSH: u32 = 4;
const IN: u32 = 0;

fn hdr(ram: &mut Ram, ty: u32) -> u64 {
    let mut h = [0u8; 16];
    h[0..4].copy_from_slice(&ty.to_le_bytes());
    ram.put(&h)
}

/// Guest RAM whose avail index keeps moving while the device reads it: a second
/// vCPU that publishes the same valid head again and again. The slots of the
/// ring all hold head 0 (RAM starts zeroed), so every look finds one more chain.
struct Endless<'a> {
    ram: &'a mut Ram,
    idx_at: u64,
    next: Cell<u16>,
    looks: Cell<u32>,
}

impl<'a> Endless<'a> {
    fn new(ram: &'a mut Ram, q: &Queue) -> Self {
        Endless { ram, idx_at: q.avail + 2, next: Cell::new(1), looks: Cell::new(0) }
    }
}

impl GuestMem for Endless<'_> {
    fn range(&self) -> (u64, u64) {
        self.ram.range()
    }
    fn read(&self, gpa: u64, out: &mut [u8]) -> Result<(), OutOfRam> {
        if gpa == self.idx_at && out.len() == 2 {
            self.looks.set(self.looks.get() + 1);
            assert!(self.looks.get() < 2000, "the pass never ended: the queue never looked empty");
            let v = self.next.get();
            self.next.set(v.wrapping_add(1));
            out.copy_from_slice(&v.to_le_bytes());
            return Ok(());
        }
        self.ram.read(gpa, out)
    }
    fn write(&mut self, gpa: u64, data: &[u8]) -> Result<(), OutOfRam> {
        self.ram.write(gpa, data)
    }
}

fn notify(t: &mut impl NotifyOn, mem: &mut dyn GuestMem, q: u32) {
    t.notify_on(mem, q);
}

trait NotifyOn {
    fn notify_on(&mut self, mem: &mut dyn GuestMem, q: u32);
}

impl<D: crate::mmio::Device> NotifyOn for Transport<D> {
    fn notify_on(&mut self, mem: &mut dyn GuestMem, q: u32) {
        self.access(r::QUEUE_NOTIFY, true, 4, q as u64, mem);
    }
}

/// **A console chain of descriptors that alias all of RAM is served a bounded
/// piece per pass.** Sixteen descriptors of 15 MiB each over a 1 MiB RAM are
/// 240 MiB of bytes behind one kick; each pass hands the term at most
/// `TX_PASS_BYTES`, the device says it is busy, and the chain is finished over
/// the following polls, answered once.
///
/// **Canary.** Unbound the pass (`canary-vmmd-pass-unbounded`): the first kick
/// hands the term the whole chain and the first assertion goes red.
#[test]
fn a_console_chain_aliasing_ram_is_sent_a_bounded_piece_per_pass() {
    let mut ram = Ram::new();
    let (rx, tx) = (Queue::new(0, 8), Queue::new(1, 16));
    let mut t = Transport::new(Console::new(TestTerm::default()));
    bring_up(&mut t, &mut ram, 0, &[&rx, &tx]);
    let whole = (RAM_BASE + 0x1_0000, 0xF_0000u32, false);
    let mut tx = tx;
    tx.post(&mut ram, &[whole; 16]);
    kick(&mut t, &mut ram, 1);
    assert!(t.dev.term.out.len() as u64 <= TX_PASS_BYTES, "one kick handed over {} bytes", t.dev.term.out.len());
    assert!(t.busy(), "the chain is parked");
    assert_eq!(tx.used_idx(&ram), 0);
    let mut passes = 1;
    while t.busy() {
        let before = t.dev.term.out.len();
        t.poll(&mut ram);
        assert!((t.dev.term.out.len() - before) as u64 <= TX_PASS_BYTES);
        passes += 1;
        assert!(passes < 2000);
    }
    assert_eq!(t.dev.term.out.len(), 16 * 0xF_0000);
    assert_eq!(tx.used_idx(&ram), 1, "answered once, when it was all sent");
    assert_eq!(ram.violations.get(), 0);
}

/// **A queue that never looks empty does not hold a console pass.** A second
/// vCPU keeps publishing the same buffer, so the avail index is always ahead:
/// the pass takes what the ring can hold (`num` chains) and returns, busy.
///
/// **Canary.** Unbound the pass: the loop never ends (the model stops it at
/// 2000 looks) and the test goes red.
#[test]
fn a_console_pass_ends_when_the_ring_has_been_served_once() {
    let mut ram = Ram::new();
    let (rx, tx) = (Queue::new(0, 8), Queue::new(1, 8));
    let mut t = Transport::new(Console::new(TestTerm::default()));
    bring_up(&mut t, &mut ram, 0, &[&rx, &tx]);
    let msg = ram.put(b"abcd");
    let mut tx = tx;
    tx.post(&mut ram, &[(msg, 4, false)]);
    let mut racing = Endless::new(&mut ram, &tx);
    notify(&mut t, &mut racing, 1);
    assert_eq!(t.dev.term.out.len(), 8 * 4, "one ring's worth of chains");
    assert!(t.busy(), "more may be waiting: the loop comes back");
}

/// **A queue that never looks empty does not hold a block pass.** Same race on
/// the disk's queue: `num` requests per pass, then the device reports busy.
///
/// **Canary.** Unbound the pass: the model stops it at 2000 looks and the test
/// goes red.
#[test]
fn a_block_pass_ends_when_the_ring_has_been_served_once() {
    let mut ram = Ram::new();
    let mut q = Queue::new(0, 16);
    let mut t = Transport::new(Blk::new(MemStore::new(16)));
    bring_up(&mut t, &mut ram, 0, &[&q]);
    let (h, id, st) = (hdr(&mut ram, GET_ID), ram.put(&[0u8; 20]), ram.put(&[0xEE]));
    q.post(&mut ram, &[(h, 16, false), (id, 20, true), (st, 1, true)]);
    let mut racing = Endless::new(&mut ram, &q);
    notify(&mut t, &mut racing, 0);
    assert_eq!(q.used_idx(&ram), 16, "one ring's worth of requests");
    assert!(t.busy());
}

/// A file with nothing in it that counts how often it is made durable.
struct Counting {
    syncs: u32,
}

impl SeqFile for Counting {
    fn read(&mut self, _: &mut [u8]) -> Result<usize, IoError> {
        Err(IoError::Device)
    }
    fn write(&mut self, _: &[u8]) -> Result<usize, IoError> {
        Err(IoError::Device)
    }
    fn rewind(&mut self) -> Result<(), IoError> {
        Ok(())
    }
    fn sync(&mut self) -> Result<(), IoError> {
        self.syncs += 1;
        Ok(())
    }
}

/// **A guest that posts flushes in a loop is paced at one per pass.** Eight
/// `T_FLUSH` requests in one kick reach the file's `fsync` once; the rest are
/// parked and one more is done at each poll, every request answered `OK` in the
/// end: a flush costs the store a whole work budget.
///
/// **Canary.** Do not charge the flush to the budget (`canary-flush-unmetered`):
/// the first kick does all eight and the first assertion goes red.
#[test]
fn a_flush_storm_is_paced_at_one_fsync_per_pass() {
    let mut ram = Ram::new();
    let mut q = Queue::new(0, 16);
    let store = SeqStore::new(Counting { syncs: 0 }, 16 * SECTOR as u64, false);
    let mut t = Transport::new(Blk::new(store));
    bring_up(&mut t, &mut ram, 0, &[&q]);
    let mut sts = vec![];
    for _ in 0..8 {
        let (h, st) = (hdr(&mut ram, FLUSH), ram.put(&[0xEE]));
        q.post(&mut ram, &[(h, 16, false), (st, 1, true)]);
        sts.push(st);
    }
    kick(&mut t, &mut ram, 0);
    assert_eq!(t.dev.store.file_mut().syncs, 1, "one fsync for the kick");
    assert!(t.busy());
    let mut passes = 0;
    while t.busy() {
        let before = t.dev.store.file_mut().syncs;
        t.poll(&mut ram);
        assert!(t.dev.store.file_mut().syncs - before <= 1);
        passes += 1;
        assert!(passes < 20);
    }
    assert_eq!(t.dev.store.file_mut().syncs, 8);
    assert_eq!(q.used_idx(&ram), 8);
    assert!(sts.iter().all(|&s| ram.get(s, 1) == [0]));
}

/// Guest RAM of 512 MiB of which only the first 1 MiB is real: what a request
/// names beyond it reads as zeros and writes nowhere, as far as the models can
/// tell.
struct Sparse(Ram);

impl GuestMem for Sparse {
    fn range(&self) -> (u64, u64) {
        (RAM_BASE, 512 << 20)
    }
    fn read(&self, gpa: u64, out: &mut [u8]) -> Result<(), OutOfRam> {
        if !self.contains(gpa, out.len() as u64) {
            return Err(OutOfRam);
        }
        if self.0.read(gpa, out).is_err() {
            out.fill(0);
        }
        Ok(())
    }
    fn write(&mut self, gpa: u64, data: &[u8]) -> Result<(), OutOfRam> {
        if !self.contains(gpa, data.len() as u64) {
            return Err(OutOfRam);
        }
        let _ = self.0.write(gpa, data);
        Ok(())
    }
}

/// A disk too big to allocate: every access succeeds and moves nothing.
struct Vast;

impl BlockStore for Vast {
    fn capacity(&self) -> u64 {
        u64::MAX / 1024
    }
    fn read_only(&self) -> bool {
        false
    }
    fn read(&mut self, _: u64, _: &mut [u8]) -> Result<(), IoError> {
        Ok(())
    }
    fn write(&mut self, _: u64, _: &[u8]) -> Result<(), IoError> {
        Ok(())
    }
    fn flush(&mut self) -> Result<(), IoError> {
        Ok(())
    }
}

/// **A request whose length does not fit the used entry is refused.** Fourteen
/// data descriptors of 511 MiB over one 512 MiB RAM name 7 GiB: the used
/// entry's length is 32 bits, so the request is answered `IOERR` and never
/// reaches the store, instead of reporting a truncated length.
///
/// **Canary.** Drop the bound in `start` (`canary-blk-len-truncates`): the
/// request is served and the status assertion goes red.
#[test]
fn a_request_longer_than_the_used_length_can_say_is_refused() {
    let mut ram = Ram::new();
    let mut q = Queue::new(0, 16);
    let mut t = Transport::new(Blk::new(Vast));
    bring_up(&mut t, &mut ram, 0, &[&q]);
    let (h, st) = (hdr(&mut ram, IN), ram.put(&[0xEE]));
    let mut bufs = vec![(h, 16u32, false)];
    bufs.extend((0..14).map(|_| (RAM_BASE + 0x1_0000, 0x1FFF_0000u32, true)));
    bufs.push((st, 1, true));
    q.post(&mut ram, &bufs);
    let mut sparse = Sparse(ram);
    notify(&mut t, &mut sparse, 0);
    assert_eq!(sparse.0.get(st, 1), [1], "IOERR");
    assert_eq!(q.used_idx(&sparse.0), 1);
}

/// A driver brings a disk up and offers a queue whose rings sit at 576 KiB;
/// what `QUEUE_READY` reads back through `mem`.
fn ready_with_rings_at_576k(mem: &mut dyn GuestMem) -> u32 {
    let mut t = Transport::new(Blk::new(MemStore::new(4)));
    let mut reg = |t: &mut Transport<Blk<MemStore>>, off: u64, v: u32| {
        t.access(off, true, 4, v as u64, &mut *mem);
    };
    reg(&mut t, r::STATUS, ACK);
    reg(&mut t, r::STATUS, ACK | DRIVER);
    reg(&mut t, r::DRIVER_FEATURES_SEL, 1);
    reg(&mut t, r::DRIVER_FEATURES, 1);
    reg(&mut t, r::STATUS, ACK | DRIVER | status::FEATURES_OK);
    reg(&mut t, r::QUEUE_SEL, 0);
    reg(&mut t, r::QUEUE_NUM, 8);
    let base = RAM_BASE + 0x9_0000;
    for (lo, at) in [(r::QUEUE_DESC_LOW, base), (r::QUEUE_DRIVER_LOW, base + 0x800), (r::QUEUE_DEVICE_LOW, base + 0x1000)] {
        reg(&mut t, lo, at as u32);
        reg(&mut t, lo + 4, (at >> 32) as u32);
    }
    reg(&mut t, r::QUEUE_READY, 1);
    t.access(r::QUEUE_READY, false, 4, 0, mem) as u32
}

/// **The models see the guest's memory, not the row's.** A guest built with
/// 512 KiB of the 1 MiB the row attaches cannot place a queue in the rest:
/// `QUEUE_READY` for rings at 576 KiB reads back 0 through the view the loop
/// serves through (`Limited`), and 1 through the whole RAM.
///
/// **Canary.** Let the view report the whole RAM (`canary-vmmd-limited-unbounded`):
/// the second assertion goes red. That the loop serves through the view is wired
/// in `main.rs`, which this suite does not build: the QEMU rows and the compile
/// check cover that.
#[test]
fn a_queue_past_the_guests_memory_is_not_ready_through_the_limited_view() {
    use crate::ctl::Limited;
    let mut ram = Ram::new();
    assert_eq!(ready_with_rings_at_576k(&mut ram), 1);
    let mut view = Limited::new(&mut ram, 512 * 1024);
    assert_eq!(ready_with_rings_at_576k(&mut view), 0);
}

/// **A backend with no model instance gets no window.** A disk row whose
/// `DISK.IMG` is missing has no blk model: the machine registers windows for
/// the console and the NIC only, and the empty slot reads as an empty bus.
///
/// **Canary.** Register a window for every kind in the row
/// (`canary-vmmd-window-without-model`): the blk index is listed and the test
/// goes red.
#[test]
fn a_row_backend_with_no_model_gets_no_window() {
    let row = 3 | 1 << 4 | 2 << 8;
    let m: Machine<MemStore, TestLink, TestTerm> =
        Machine::new(kinds_of(row, 3), Some(Console::new(TestTerm::default())), None, Some(Net::new(TestLink::default(), [2, 0, 0, 0, 0, 1])));
    let w: Vec<usize> = m.windows().map(|(_, _, i)| i).collect();
    assert_eq!(w, [0, 2]);
    assert_eq!(m.windows().next().map(|(b, _, _)| b), Some(window_base(0)));
}
