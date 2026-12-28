// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Host tests of the block request layer over a fake queue.
//! Completions show up on `reap`. Writes sit in a cache until a flush.

use crate::queue::*;
use azos_devif::block::{BlockRequest, FLAG_FUA, FLAG_PREFLUSH, OWNER_NONE, REQ_DISCARD};
use azos_devif::outcome;
use azos_drv_api::block::{BlockError, DiskName, EraseStep, OwnErase};
use std::cell::Cell;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU8, AtomicUsize, Ordering};
use std::sync::Mutex;

thread_local! {
    /// The CPU the current test thread "runs on".
    static CPU: Cell<usize> = const { Cell::new(0) };
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Started {
    op: HwOp,
    lba: u64,
    sectors: u32,
    fua: bool,
    segs: usize,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Ev {
    Start(HwOp),
    Done(HwOp),
}

struct Slot {
    cmd: Started,
    status: HwStatus,
    data: Vec<u8>,
}

struct Inner {
    /// What a power cut leaves.
    durable: Vec<u8>,
    /// A read sees durable storage plus writes the cache still holds.
    cache: Vec<u8>,
    slots: Vec<Option<Slot>>,
    /// Slots whose command the device has finished (reaped on the next call).
    finished: Vec<u8>,
    log: Vec<Started>,
    events: Vec<Ev>,
    in_flight_max: usize,
}

struct Fake {
    inner: Mutex<Inner>,
    sectors: u64,
    max_sectors: u32,
    /// Sectors a discard command covers at most (0: the device has none).
    max_discard: u32,
    /// Logical block, as [`HwCaps::block_shift`].
    block_shift: AtomicU8,
    fua: bool,
    name: Option<DiskName>,
    /// The name and the size of the disk put in after this one, in the same device.
    now: Mutex<Option<(Option<DiskName>, u64)>>,
    arrivals: AtomicUsize,
    /// A disk came, and no command has met it yet. A second one before that is not told from it.
    unmet: AtomicBool,
    /// Completions are held until `thaw`.
    hold: AtomicBool,
    dead: AtomicBool,
    /// Told that the machine goes down before the flush.
    last_call: AtomicBool,
    /// The next start never completes. After `STALL_BUDGET_MS`, `reap` reports `HwStatus::Timeout` and the device is dead.
    stall: AtomicBool,
    stuck: Mutex<Vec<(u8, crate::clint::Instant)>>,
    fail_write: AtomicBool,
    /// The next read ends `HwStatus::Medium`, with no data.
    fail_read_medium: AtomicBool,
    /// Every write that covers this sector fails.
    bad_lba: Mutex<Option<u64>>,
    /// Flushes that still end as `flush_status` says. Later ones fail.
    flushes_left: AtomicUsize,
    /// The next command ends `HwStatus::Reset`. The device stays alive.
    abandon: AtomicBool,
    /// Reads of this sector end `HwStatus::Medium` this many more times.
    bad: Mutex<(u64, u32)>,
    /// The device says a failed command may succeed later.
    passing: AtomicBool,
    /// The next reap that reports a command also reports a tag no command holds.
    ghost: AtomicBool,
    flush_status: Mutex<HwStatus>,
    discard_status: Mutex<HwStatus>,
    starts: AtomicUsize,
    /// Slots claimed for an urgent command.
    urgent: AtomicUsize,
    /// Microseconds a `reap` sleeps, so tasks can interleave inside it.
    reap_us: AtomicUsize,
    /// Milliseconds a `wait` sleeps in the "device" (0: it does not sleep).
    wait_ms: AtomicUsize,
    queues: AtomicUsize,
    /// A start waits until this many tasks are in one, 2 s at most.
    meet: AtomicUsize,
    inside: AtomicUsize,
    met: AtomicBool,
    /// Runs inside the next claim that finds no slot, before it answers.
    on_busy: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    server: AtomicU32,
    /// It has an erase of its own. While `step` is `Running` it reads and writes nothing.
    own: bool,
    step: Mutex<Option<EraseStep>>,
    refuses_erase: AtomicBool,
    begun: AtomicUsize,
    given_up: AtomicUsize,
    /// Runs before the next command starts.
    on_start: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl Fake {
    fn new(sectors: u64, max_sectors: u32, tags: usize) -> Fake {
        let bytes = sectors as usize * SECTOR;
        Fake {
            inner: Mutex::new(Inner {
                durable: vec![0; bytes],
                cache: vec![0; bytes],
                slots: (0..tags).map(|_| None).collect(),
                finished: Vec::new(),
                log: Vec::new(),
                events: Vec::new(),
                in_flight_max: 0,
            }),
            sectors,
            max_sectors,
            max_discard: 8,
            block_shift: AtomicU8::new(9),
            fua: true,
            name: None,
            hold: AtomicBool::new(false),
            dead: AtomicBool::new(false),
            last_call: AtomicBool::new(false),
            stall: AtomicBool::new(false),
            stuck: Mutex::new(Vec::new()),
            fail_write: AtomicBool::new(false),
            fail_read_medium: AtomicBool::new(false),
            bad_lba: Mutex::new(None),
            flushes_left: AtomicUsize::new(usize::MAX),
            abandon: AtomicBool::new(false),
            bad: Mutex::new((0, 0)),
            passing: AtomicBool::new(false),
            ghost: AtomicBool::new(false),
            flush_status: Mutex::new(HwStatus::Ok),
            discard_status: Mutex::new(HwStatus::Ok),
            starts: AtomicUsize::new(0),
            urgent: AtomicUsize::new(0),
            reap_us: AtomicUsize::new(0),
            wait_ms: AtomicUsize::new(0),
            queues: AtomicUsize::new(1),
            meet: AtomicUsize::new(0),
            inside: AtomicUsize::new(0),
            met: AtomicBool::new(false),
            on_busy: Mutex::new(None),
            server: AtomicU32::new(0),
            own: false,
            step: Mutex::new(Some(EraseStep::Idle)),
            refuses_erase: AtomicBool::new(false),
            begun: AtomicUsize::new(0),
            given_up: AtomicUsize::new(0),
            on_start: Mutex::new(None),
            now: Mutex::new(None),
            arrivals: AtomicUsize::new(0),
            unmet: AtomicBool::new(false),
        }
    }

    fn thaw(&self) {
        self.hold.store(false, Ordering::SeqCst);
    }

    fn log(&self) -> Vec<Started> {
        self.inner.lock().unwrap().log.clone()
    }

    fn events(&self) -> Vec<Ev> {
        self.inner.lock().unwrap().events.clone()
    }

    fn count(&self, op: HwOp) -> usize {
        self.log().iter().filter(|c| c.op == op).count()
    }

    fn medium(&self, sector: u64, count: u32) -> Vec<u8> {
        let g = self.inner.lock().unwrap();
        g.cache[sector as usize * SECTOR..(sector as usize + count as usize) * SECTOR].to_vec()
    }

    fn durable(&self, sector: u64, count: u32) -> Vec<u8> {
        let g = self.inner.lock().unwrap();
        g.durable[sector as usize * SECTOR..(sector as usize + count as usize) * SECTOR].to_vec()
    }
}

/// How long `Fake` lets a stalled command sit before it reports the timeout.
const STALL_BUDGET_MS: u64 = 5;

/// `(action, sector, waited_ms)` from the timeout sink. Process-wide, so a test keeps only its sectors.
static REPORTED: Mutex<Vec<(TimeoutAction, u64, u64)>> = Mutex::new(Vec::new());

fn capture(action: TimeoutAction, sector: u64, waited_ms: u64) {
    REPORTED.lock().unwrap().push((action, sector, waited_ms));
    reenter_on_offline(action, sector);
}

/// What the sink does for the offline report of `sector`: queue a read on a live device and pump it.
struct Reenter {
    sector: u64,
    q: &'static ReqQueue,
    live: &'static Fake,
}

static REENTER: Mutex<Option<Reenter>> = Mutex::new(None);
/// `(starts the live device had after the nested pump, the nested ticket)`.
static REENTERED: Mutex<Option<(usize, Ticket)>> = Mutex::new(None);

fn reenter_on_offline(action: TimeoutAction, sector: u64) {
    if action != TimeoutAction::Offline {
        return;
    }
    let mut slot = REENTER.lock().unwrap();
    if !slot.as_ref().is_some_and(|r| r.sector == sector) {
        return;
    }
    let Reenter { q, live, .. } = slot.take().unwrap();
    drop(slot);
    let buf = Box::leak(vec![0u8; SECTOR].into_boxed_slice());
    let req = BlockRequest::rw(false, 100, 1, 7);
    // SAFETY: the test collects the ticket before it ends and the buffer is leaked.
    let t = unsafe { q.enqueue_only(live, &req, buf.as_mut_ptr(), u64::MAX).unwrap() };
    q.pump(live);
    *REENTERED.lock().unwrap() = Some((live.starts.load(Ordering::SeqCst), t));
}

fn reported_for(sectors: &[u64]) -> Vec<(TimeoutAction, u64, u64)> {
    set_timeout_sink(capture);
    REPORTED.lock().unwrap().iter().copied().filter(|r| sectors.contains(&r.1)).collect()
}

impl Fake {
    fn erasing(&self) -> bool {
        matches!(*self.step.lock().unwrap(), Some(EraseStep::Running(_)))
    }
}

impl OwnErase for Fake {
    fn begin(&self) -> Result<(), BlockError> {
        if self.refuses_erase.load(Ordering::SeqCst) {
            return Err(BlockError::Io);
        }
        self.begun.fetch_add(1, Ordering::SeqCst);
        *self.step.lock().unwrap() = Some(EraseStep::Running(0));
        Ok(())
    }
    fn look(&self) -> Option<EraseStep> {
        *self.step.lock().unwrap()
    }
    fn give_up(&self) {
        self.given_up.fetch_add(1, Ordering::SeqCst);
    }
}

impl HwQueue for Fake {
    fn last_call(&self) {
        self.last_call.store(true, Ordering::SeqCst);
    }

    fn own_erase(&self) -> Option<&dyn OwnErase> {
        self.own.then_some(self as &dyn OwnErase)
    }

    fn caps(&self) -> HwCaps {
        HwCaps {
            sectors: self.now.lock().unwrap().map_or(self.sectors, |(_, sectors)| sectors),
            block_shift: self.block_shift.load(Ordering::SeqCst),
            max_sectors: self.max_sectors,
            max_discard_sectors: self.max_discard,
            fua: self.fua,
        }
    }

    fn name(&self) -> Option<DiskName> {
        self.now.lock().unwrap().map_or(self.name, |(name, _)| name)
    }

    fn arrivals(&self) -> u32 {
        self.arrivals.load(Ordering::SeqCst) as u32 + self.unmet.load(Ordering::SeqCst) as u32
    }

    fn cpu(&self) -> usize {
        CPU.with(|c| c.get())
    }

    fn queues(&self) -> usize {
        self.queues.load(Ordering::SeqCst)
    }

    fn server(&self) -> u32 {
        self.server.load(Ordering::SeqCst)
    }

    fn claim(&self) -> Claim {
        if self.dead.load(Ordering::SeqCst) {
            return Claim::Dead;
        }
        let mut g = self.inner.lock().unwrap();
        // A claimed-but-not-started slot is marked by a placeholder.
        for (i, s) in g.slots.iter_mut().enumerate() {
            if s.is_none() {
                *s = Some(Slot {
                    cmd: Started { op: HwOp::Flush, lba: 0, sectors: 0, fua: false, segs: 0 },
                    status: HwStatus::Ok,
                    data: Vec::new(),
                });
                return Claim::Tag(i as u8);
            }
        }
        drop(g);
        let hook = self.on_busy.lock().unwrap().take();
        if let Some(f) = hook {
            f();
        }
        Claim::Busy
    }

    fn claim_urgent(&self) -> Claim {
        let c = self.claim();
        self.urgent.fetch_add(matches!(c, Claim::Tag(_)) as usize, Ordering::SeqCst);
        c
    }

    fn start(&self, tag: u8, cmd: &HwCmd<'_>) -> Result<(), ()> {
        if self.dead.load(Ordering::SeqCst) {
            return Err(());
        }
        let hook = self.on_start.lock().unwrap().take();
        if let Some(f) = hook {
            f();
        }
        self.starts.fetch_add(1, Ordering::SeqCst);
        if self.unmet.swap(false, Ordering::SeqCst) {
            self.arrivals.fetch_add(1, Ordering::SeqCst);
        }
        let meet = self.meet.load(Ordering::SeqCst);
        if meet > 0 {
            self.inside.fetch_add(1, Ordering::SeqCst);
            let since = crate::clint::Instant::now();
            while self.inside.load(Ordering::SeqCst) < meet && since.elapsed() < std::time::Duration::from_secs(2) {
                crate::clint::yield_now();
            }
            if self.inside.load(Ordering::SeqCst) >= meet {
                self.met.store(true, Ordering::SeqCst);
            }
        }
        let mut g = self.inner.lock().unwrap();
        let started =
            Started { op: cmd.op, lba: cmd.lba, sectors: cmd.sectors, fua: cmd.fua, segs: cmd.segs.len() };
        g.log.push(started.clone());
        g.events.push(Ev::Start(cmd.op));
        let mut status = HwStatus::Ok;
        let (lo, hi) = (cmd.lba as usize * SECTOR, (cmd.lba as usize + cmd.sectors as usize) * SECTOR);
        let mut data = Vec::new();
        match cmd.op {
            HwOp::Write => {
                let bad = self.bad_lba.lock().unwrap().is_some_and(|b| (cmd.lba..cmd.lba + cmd.sectors as u64).contains(&b));
                if self.fail_write.swap(false, Ordering::SeqCst) || bad || self.erasing() {
                    status = HwStatus::Io;
                } else {
                    let mut at = lo;
                    for s in cmd.segs {
                        g.cache[at..at + s.len()].copy_from_slice(s);
                        if cmd.fua {
                            g.durable[at..at + s.len()].copy_from_slice(s);
                        }
                        at += s.len();
                    }
                    assert_eq!(at, hi, "the segments cover the command");
                }
            }
            HwOp::Read if self.erasing() => status = HwStatus::Io,
            HwOp::Read if self.fail_read_medium.swap(false, Ordering::SeqCst) => status = HwStatus::Medium,
            HwOp::Read => {
                let mut bad = self.bad.lock().unwrap();
                if bad.1 != 0 && (cmd.lba..cmd.lba + cmd.sectors as u64).contains(&bad.0) {
                    bad.1 -= 1;
                    status = HwStatus::Medium;
                } else {
                    data = g.cache[lo..hi].to_vec();
                }
            }
            HwOp::Flush => {
                let left = self.flushes_left.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1));
                status = if left.is_ok() { *self.flush_status.lock().unwrap() } else { HwStatus::Io };
                if status == HwStatus::Ok {
                    let c = g.cache.clone();
                    g.durable = c;
                }
            }
            HwOp::Discard => {
                status = *self.discard_status.lock().unwrap();
                if status == HwStatus::Ok {
                    for b in &mut g.cache[lo..hi] {
                        *b = 0;
                    }
                }
            }
        }
        if self.abandon.swap(false, Ordering::SeqCst) {
            status = HwStatus::Reset;
        }
        let busy = g.slots.iter().filter(|s| s.is_some()).count();
        g.in_flight_max = g.in_flight_max.max(busy);
        g.slots[tag as usize] = Some(Slot { cmd: started, status, data });
        if self.stall.swap(false, Ordering::SeqCst) {
            self.stuck.lock().unwrap().push((tag, crate::clint::Instant::now()));
        } else {
            g.finished.push(tag);
        }
        Ok(())
    }

    fn reap(&self, out: &mut [HwDone; HW_TAGS_MAX]) -> usize {
        if self.hold.load(Ordering::SeqCst) {
            return 0;
        }
        let us = self.reap_us.load(Ordering::SeqCst);
        if us > 0 {
            crate::clint::sleep(std::time::Duration::from_micros(us as u64));
        }
        let mut g = self.inner.lock().unwrap();
        let tags: Vec<u8> = g.finished.drain(..).collect();
        for (n, &t) in tags.iter().enumerate() {
            let (op, status) = {
                let s = g.slots[t as usize].as_ref().unwrap();
                (s.cmd.op, s.status)
            };
            g.events.push(Ev::Done(op));
            out[n] = HwDone { tag: t, status, again: self.passing.load(Ordering::SeqCst) };
        }
        let mut n = tags.len();
        let mut stuck = self.stuck.lock().unwrap();
        stuck.retain(|&(t, since)| {
            if since.elapsed() < std::time::Duration::from_millis(STALL_BUDGET_MS) {
                return true;
            }
            self.dead.store(true, Ordering::SeqCst);
            out[n] = HwDone { tag: t, status: HwStatus::Timeout, again: false };
            n += 1;
            false
        });
        if n > 0 && self.ghost.swap(false, Ordering::SeqCst) {
            out[n] = HwDone { tag: (HW_TAGS_MAX - 1) as u8, status: HwStatus::Ok, again: false };
            n += 1;
        }
        n
    }

    fn copy_out(&self, tag: u8, off: usize, dst: &mut [u8]) {
        let g = self.inner.lock().unwrap();
        let s = g.slots[tag as usize].as_ref().unwrap();
        dst.copy_from_slice(&s.data[off..off + dst.len()]);
    }

    fn release(&self, tag: u8) {
        self.inner.lock().unwrap().slots[tag as usize] = None;
    }

    fn wait(&self, _until_ns: u64) -> bool {
        match self.wait_ms.load(Ordering::SeqCst) {
            0 => false,
            ms => {
                crate::clint::sleep(std::time::Duration::from_millis(ms as u64));
                true
            }
        }
    }
}

/// Plain deadline scheduler: every slot is an ordinary request's.
fn queue() -> &'static ReqQueue {
    queue_with(Sched::MqDeadline)
}

fn queue_with(sched: Sched) -> &'static ReqQueue {
    Box::leak(Box::new(ReqQueue::with_sched(sched)))
}

const ALL_SCHEDS: [Sched; 3] = [Sched::None, Sched::MqDeadline, Sched::RtDeadline];

/// [`ReqQueue::init`] over memory that held something else.
fn queue_in_place() -> &'static ReqQueue {
    let mut slot = Box::<ReqQueue>::new_uninit();
    // SAFETY: the box holds `size_of::<ReqQueue>()` bytes; `init` writes every field over them.
    unsafe { slot.as_mut_ptr().cast::<u8>().write_bytes(0xa5, std::mem::size_of::<ReqQueue>()) };
    ReqQueue::init(&mut slot);
    // SAFETY: `init` wrote every field.
    Box::leak(unsafe { slot.assume_init() })
}

/// Canaries `blk-init-broken`, `blk-init-busy`: a queue built in place that starts closed or counts a slot in use.
#[test]
fn queue_built_in_place_serves() {
    // One device tag: the late request below waits behind the first, so the clock moves before it could start.
    let _clock = crate::clint::VirtualTime::start();
    let (q, hw) = (queue_in_place(), Fake::new(256, 8, 1));
    assert!(q.idle(), "a new queue holds nothing");
    write(q, &hw, 20, 43, 0, 3).unwrap();
    assert_eq!(read(q, &hw, 20, 43).unwrap(), pattern(20, 43, 3));
    let depth = azos_limits::BLK_QUEUE_DEPTH as usize;
    let mut bufs: Vec<Vec<u8>> = (0..depth + 1).map(|_| vec![0u8; SECTOR]).collect();
    let mut tickets = Vec::new();
    for (k, b) in bufs.iter_mut().enumerate() {
        // SAFETY: every buffer outlives the waits below.
        match unsafe { q.enqueue_only(&hw, &BlockRequest::rw(true, 100 + 2 * k as u64, 1, 7), b.as_mut_ptr(), u64::MAX) } {
            Ok(t) => tickets.push(t),
            Err(Failure::Full) => break,
            Err(e) => panic!("{e:?}"),
        }
    }
    let kept_for_rt = usize::from(Sched::CONFIGURED == Sched::RtDeadline);
    assert_eq!(tickets.len(), depth - kept_for_rt, "every slot of the hart is free, under the configured scheduler");
    for t in tickets {
        assert_eq!(q.wait(&hw, t), Outcome::Ok);
    }
    assert!(q.idle());
    hw.hold.store(true, Ordering::SeqCst);
    let (mut b1, mut b2) = (vec![0u8; SECTOR], vec![0u8; SECTOR]);
    let mut late = BlockRequest::rw(false, 30, 1, 7);
    late.deadline_ns = 1;
    // SAFETY: waited for below.
    let t1 = unsafe { q.submit(&hw, &BlockRequest::rw(false, 10, 1, 7), b1.as_mut_ptr()).unwrap() };
    let t2 = unsafe { q.submit(&hw, &late, b2.as_mut_ptr()).unwrap() };
    crate::clint::advance_us(2_000);
    hw.thaw();
    assert_eq!(q.wait(&hw, t1), Outcome::Ok, "a slot freed and used again has no deadline of its own");
    assert_eq!(q.wait(&hw, t2), Outcome::Deadline);
}

thread_local! {
    /// Whether this thread's requests serve a durable record that waits for the medium.
    static SERVES_RECORD: Cell<bool> = const { Cell::new(false) };
}

fn serves_record_now() -> bool {
    SERVES_RECORD.with(|d| d.get())
}

fn set_serving_record(on: bool) {
    set_rt_class_source(serves_record_now);
    SERVES_RECORD.with(|d| d.set(on));
}

fn pattern(sector: u64, count: u32, salt: u8) -> Vec<u8> {
    (0..count as usize * SECTOR).map(|i| (i as u64 + sector * 31 + salt as u64) as u8 ^ (i >> 9) as u8).collect()
}

fn write(q: &ReqQueue, hw: &Fake, sector: u64, count: u32, flags: u32, salt: u8) -> Result<(), Failure> {
    let b = pattern(sector, count, salt);
    q.write(hw, 7, sector, count, flags, &b)
}

fn read(q: &ReqQueue, hw: &Fake, sector: u64, count: u32) -> Result<Vec<u8>, Failure> {
    let mut b = vec![0u8; count as usize * SECTOR];
    q.read(hw, 7, sector, count, &mut b)?;
    Ok(b)
}

/// A plugged write. The caller keeps `buf` alive until the ticket is waited for.
fn plugged_write(p: &Plug<'_, Fake>, owner: u32, sector: u64, count: u32, flags: u32, buf: &mut Vec<u8>) -> Ticket {
    *buf = pattern(sector, count, 1);
    let mut r = BlockRequest::rw(true, sector, count, owner);
    r.flags = flags;
    // SAFETY: the test waits for the ticket before `buf` is dropped.
    unsafe { p.submit(&r, buf.as_mut_ptr()).unwrap() }
}

/// Canary: if `enqueue_only` pumps, the log is not empty before the wait.
#[test]
fn an_enqueued_request_starts_nothing_until_somebody_waits() {
    let (q, hw) = (queue(), Fake::new(64, 8, 4));
    let mut a = pattern(4, 2, 5);
    let mut b = pattern(6, 2, 6);
    // SAFETY: both buffers outlive the waits below.
    let ta = unsafe { q.enqueue_only(&hw, &BlockRequest::rw(true, 4, 2, 7), a.as_mut_ptr(), u64::MAX) }.unwrap();
    let tb = unsafe { q.enqueue_only(&hw, &BlockRequest::rw(true, 6, 2, 7), b.as_mut_ptr(), u64::MAX) }.unwrap();
    assert!(hw.log().is_empty(), "an enqueue started a command");
    assert_eq!(hw.starts.load(Ordering::SeqCst), 0);
    // Waiting for the older ticket runs both. The neighbours merge.
    assert_eq!(q.wait(&hw, ta), Outcome::Ok);
    assert_eq!(hw.log().len(), 1, "two adjacent requests were not one command");
    assert_eq!(q.wait(&hw, tb), Outcome::Ok);
    assert_eq!(hw.medium(4, 2), pattern(4, 2, 5));
    assert_eq!(hw.medium(6, 2), pattern(6, 2, 6));
    // A full hart queue is `Full`, never a sleep.
    let mut bufs = Vec::new();
    let mut tickets = Vec::new();
    loop {
        let mut buf = pattern(0, 1, 0);
        match unsafe { q.enqueue_only(&hw, &BlockRequest::rw(true, 20 + tickets.len() as u64 * 2, 1, 7), buf.as_mut_ptr(), u64::MAX) } {
            Ok(t) => tickets.push(t),
            Err(Failure::Full) => break,
            Err(e) => panic!("{e:?}"),
        }
        bufs.push(buf);
    }
    assert!(!tickets.is_empty());
    for t in tickets {
        assert_eq!(q.wait(&hw, t), Outcome::Ok);
    }
}

#[test]
fn a_transfer_cut_into_commands_reads_back_what_was_written() {
    let (q, hw) = (queue(), Fake::new(256, 8, 4));
    write(q, &hw, 20, 43, 0, 3).unwrap();
    assert_eq!(hw.medium(20, 43), pattern(20, 43, 3));
    assert!(hw.log().iter().all(|c| c.sectors <= 8));
    assert_eq!(hw.log().iter().map(|c| c.sectors).sum::<u32>(), 43);
    assert_eq!(read(q, &hw, 20, 43).unwrap(), pattern(20, 43, 3));
    assert!(hw.inner.lock().unwrap().slots.iter().all(|s| s.is_none()));
}

#[test]
fn a_transfer_longer_than_the_queue_is_depth_limited_not_stuck() {
    // More chunks than one hart queue has slots.
    let (q, hw) = (queue(), Fake::new(2048, 1, 2));
    write(q, &hw, 5, 100, 0, 9).unwrap();
    assert_eq!(read(q, &hw, 5, 100).unwrap(), pattern(5, 100, 9));
    assert!(hw.inner.lock().unwrap().in_flight_max <= 2, "never more commands than the device has slots");
}

#[test]
fn out_of_range_and_oversized_requests_are_refused_not_queued() {
    let (q, hw) = (queue(), Fake::new(64, 8, 2));
    let mut b = vec![0u8; 512];
    let r = BlockRequest::rw(false, 64, 1, 7);
    // SAFETY: refused before it is queued; `b` is alive anyway.
    let e = unsafe { q.submit(&hw, &r, b.as_mut_ptr()) };
    assert_eq!(e.unwrap_err(), Failure::Refused(outcome::BAD_ARGUMENT), "one past the medium");
    let too_long = BlockRequest::rw(false, 0, 9, 7);
    let e = unsafe { q.submit(&hw, &too_long, b.as_mut_ptr()) };
    assert_eq!(e.unwrap_err(), Failure::Refused(outcome::BAD_ARGUMENT), "more than one command");
    assert_eq!(q.read(&hw, 7, 60, 8, &mut b), Err(Failure::Refused(outcome::BAD_ARGUMENT)), "a slice shorter than the count");
    assert_eq!(q.write(&hw, 7, 60, 8, 0, &b), Err(Failure::Refused(outcome::BAD_ARGUMENT)), "the same for a write");
    assert_eq!(hw.starts.load(Ordering::SeqCst), 0);
}

/// CANARY: a request with no owner is refused before anything is queued, and the layer is unharmed.
#[test]
fn a_request_without_an_owner_is_refused() {
    let (q, hw) = (queue(), Fake::new(64, 8, 2));
    let mut b = vec![0u8; 512];
    let r = BlockRequest::rw(false, 4, 1, OWNER_NONE);
    // SAFETY: refused before it is queued.
    let e = unsafe { q.submit(&hw, &r, b.as_mut_ptr()) };
    assert_eq!(e.unwrap_err(), Failure::Refused(outcome::REFUSED));
    assert_eq!(hw.starts.load(Ordering::SeqCst), 0, "nothing reached the device");
    {
        let p = q.plug(&hw);
        let e = unsafe { p.submit(&r, b.as_mut_ptr()) };
        assert_eq!(e.unwrap_err(), Failure::Refused(outcome::REFUSED));
    }
    assert_eq!(q.read(&hw, OWNER_NONE, 4, 1, &mut b), Err(Failure::Refused(outcome::REFUSED)));
    assert_eq!(q.flush(&hw, OWNER_NONE), Err(Failure::Refused(outcome::REFUSED)));
    assert_eq!(hw.starts.load(Ordering::SeqCst), 0);
    assert!(q.read(&hw, 7, 4, 1, &mut b).is_ok());
    assert_eq!(hw.starts.load(Ordering::SeqCst), 1);
}

#[test]
fn a_request_naming_a_memobj_is_unsupported_here() {
    let (q, hw) = (queue(), Fake::new(64, 8, 2));
    let mut b = vec![0u8; 512];
    let r = BlockRequest { mem: 3, mem_off: 0, ..BlockRequest::rw(false, 4, 1, 7) };
    let e = unsafe { q.submit(&hw, &r, b.as_mut_ptr()) };
    assert_eq!(e.unwrap_err(), Failure::Refused(outcome::UNSUPPORTED));
}

#[test]
fn a_plug_holds_requests_back_until_it_drops() {
    let (q, hw) = (queue(), Fake::new(64, 16, 4));
    let mut b = Vec::new();
    let t;
    {
        let p = q.plug(&hw);
        t = plugged_write(&p, 7, 8, 4, 0, &mut b);
        q.pump(&hw);
        assert_eq!(hw.starts.load(Ordering::SeqCst), 0, "a pump of another task does not take a plugged request");
    }
    assert_eq!(hw.starts.load(Ordering::SeqCst), 1, "unplugging started it");
    assert_eq!(q.wait(&hw, t), Outcome::Ok);
}

#[test]
fn adjacent_requests_of_one_owner_from_two_harts_are_one_command() {
    // One slot, held by a blocker, so the two harts queue and merge when it frees.
    let (q, hw) = (queue(), Fake::new(128, 16, 1));
    hw.hold.store(true, Ordering::SeqCst);
    let (mut blocker, mut b1, mut b2) = (vec![0u8; 512], pattern(8, 4, 1), pattern(12, 4, 1));
    // SAFETY: every ticket is waited for below, before the buffers drop.
    let (tb, t1, t2) = unsafe {
        CPU.with(|c| c.set(0));
        let tb = q.submit(&hw, &BlockRequest::rw(false, 100, 1, 7), blocker.as_mut_ptr()).unwrap();
        let t1 = q.submit(&hw, &BlockRequest::rw(true, 8, 4, 7), b1.as_mut_ptr()).unwrap();
        CPU.with(|c| c.set(1));
        let t2 = q.submit(&hw, &BlockRequest::rw(true, 12, 4, 7), b2.as_mut_ptr()).unwrap();
        (tb, t1, t2)
    };
    CPU.with(|c| c.set(0));
    hw.thaw();
    for t in [tb, t1, t2] {
        assert_eq!(q.wait(&hw, t), Outcome::Ok);
    }
    assert_eq!(
        hw.log(),
        vec![
            Started { op: HwOp::Read, lba: 100, sectors: 1, fua: false, segs: 0 },
            Started { op: HwOp::Write, lba: 8, sectors: 8, fua: false, segs: 2 },
        ]
    );
    assert_eq!(hw.medium(8, 4), pattern(8, 4, 1));
    assert_eq!(hw.medium(12, 4), pattern(12, 4, 1));
}

#[test]
fn a_neighbour_in_front_merges_too_and_keeps_its_bytes_in_place() {
    let (q, hw) = (queue(), Fake::new(128, 16, 4));
    let (mut b1, mut b2, mut b3) = (Vec::new(), Vec::new(), Vec::new());
    let (t1, t2, t3);
    {
        let p = q.plug(&hw);
        t1 = plugged_write(&p, 7, 16, 4, 0, &mut b1);
        t2 = plugged_write(&p, 7, 8, 4, 0, &mut b2);
        t3 = plugged_write(&p, 7, 12, 4, 0, &mut b3);
    }
    for t in [t1, t2, t3] {
        assert_eq!(q.wait(&hw, t), Outcome::Ok);
    }
    assert_eq!(hw.log(), vec![Started { op: HwOp::Write, lba: 8, sectors: 12, fua: false, segs: 3 }]);
    for s in [8u64, 12, 16] {
        assert_eq!(hw.medium(s, 4), pattern(s, 4, 1), "sector {s}");
    }
}

#[test]
fn reads_merged_into_one_command_each_get_their_own_bytes() {
    let (q, hw) = (queue(), Fake::new(128, 16, 4));
    write(q, &hw, 0, 32, 0, 5).unwrap();
    let before = hw.log().len();
    let (mut b1, mut b2) = (vec![0u8; 4 * SECTOR], vec![0u8; 4 * SECTOR]);
    let (t1, t2);
    {
        let p = q.plug(&hw);
        let r1 = BlockRequest::rw(false, 4, 4, 7);
        let r2 = BlockRequest::rw(false, 8, 4, 7);
        // SAFETY: both are waited for below, before the buffers drop.
        t1 = unsafe { p.submit(&r1, b1.as_mut_ptr()).unwrap() };
        t2 = unsafe { p.submit(&r2, b2.as_mut_ptr()).unwrap() };
    }
    assert_eq!(q.wait(&hw, t1), Outcome::Ok);
    assert_eq!(q.wait(&hw, t2), Outcome::Ok);
    assert_eq!(hw.log().len() - before, 1, "one read command");
    assert_eq!(b1, pattern(0, 32, 5)[4 * SECTOR..8 * SECTOR]);
    assert_eq!(b2, pattern(0, 32, 5)[8 * SECTOR..12 * SECTOR]);
}

#[test]
fn requests_of_different_owners_do_not_merge() {
    let (q, hw) = (queue(), Fake::new(128, 16, 4));
    let (mut b1, mut b2) = (Vec::new(), Vec::new());
    let (t1, t2);
    {
        let p = q.plug(&hw);
        t1 = plugged_write(&p, 7, 8, 4, 0, &mut b1);
        t2 = plugged_write(&p, 9, 12, 4, 0, &mut b2);
    }
    assert_eq!((q.wait(&hw, t1), q.wait(&hw, t2)), (Outcome::Ok, Outcome::Ok));
    assert_eq!(hw.count(HwOp::Write), 2);
}

#[test]
fn gaps_flags_and_the_command_size_stop_a_merge() {
    let (q, hw) = (queue(), Fake::new(256, 8, 8));
    let mut bufs: Vec<Vec<u8>> = (0..6).map(|_| Vec::new()).collect();
    let mut t = Vec::new();
    {
        let p = q.plug(&hw);
        // 0..4 and 4..8 fill a command (8 sectors); 8..12 would exceed it.
        t.push(plugged_write(&p, 7, 0, 4, 0, &mut bufs[0]));
        t.push(plugged_write(&p, 7, 4, 4, 0, &mut bufs[1]));
        t.push(plugged_write(&p, 7, 8, 4, 0, &mut bufs[2]));
        t.push(plugged_write(&p, 7, 40, 4, 0, &mut bufs[3]));
        t.push(plugged_write(&p, 7, 44, 4, FLAG_FUA, &mut bufs[4]));
    }
    for x in t {
        assert_eq!(q.wait(&hw, x), Outcome::Ok);
    }
    let mut log = hw.log();
    log.sort_by_key(|c| c.lba);
    let shape: Vec<(u64, u32, bool)> = log.iter().map(|c| (c.lba, c.sectors, c.fua)).collect();
    assert_eq!(shape, vec![(0, 8, false), (8, 4, false), (40, 4, false), (44, 4, true)]);
}

#[test]
fn a_merge_stops_at_the_configured_request_count() {
    // MERGE_MAX adjacent one-sector requests plus one more.
    let (q, hw) = (queue(), Fake::new(256, 64, 8));
    let n = 8 + 1;
    let n = n.max(azos_limits::BLK_MERGE_MAX as usize + 1);
    let mut bufs: Vec<Vec<u8>> = (0..n).map(|_| Vec::new()).collect();
    let mut t = Vec::new();
    {
        let p = q.plug(&hw);
        for i in 0..n {
            t.push(plugged_write(&p, 7, 10 + i as u64, 1, 0, &mut bufs[i]));
        }
    }
    for x in t {
        assert_eq!(q.wait(&hw, x), Outcome::Ok);
    }
    let log = hw.log();
    assert!(log.iter().all(|c| c.segs <= azos_limits::BLK_MERGE_MAX as usize));
    assert_eq!(log.iter().map(|c| c.sectors).sum::<u32>() as usize, n);
    assert!(log.len() >= 2);
}

#[test]
fn the_earliest_deadline_is_started_first() {
    let (q, hw) = (queue(), Fake::new(256, 8, 1));
    let (mut b1, mut b2, mut b3) = (vec![0u8; 512], vec![0u8; 512], vec![0u8; 512]);
    let mut r1 = BlockRequest::rw(false, 10, 1, 7);
    r1.deadline_ns = 50_000_000_000;
    let mut r2 = BlockRequest::rw(false, 100, 1, 7);
    r2.deadline_ns = 10_000_000_000;
    let r3 = BlockRequest::rw(false, 200, 1, 7); // no deadline: last
    let (t1, t2, t3);
    {
        let p = q.plug(&hw);
        // SAFETY: waited for below.
        unsafe {
            t1 = p.submit(&r1, b1.as_mut_ptr()).unwrap();
            t3 = p.submit(&r3, b3.as_mut_ptr()).unwrap();
            t2 = p.submit(&r2, b2.as_mut_ptr()).unwrap();
        }
    }
    for t in [t1, t2, t3] {
        assert_eq!(q.wait(&hw, t), Outcome::Ok);
    }
    let order: Vec<u64> = hw.log().iter().map(|c| c.lba).collect();
    assert_eq!(order, vec![100, 10, 200]);
}

#[test]
fn a_request_past_its_deadline_is_not_started() {
    let _clock = crate::clint::VirtualTime::start();
    let (q, hw) = (queue(), Fake::new(256, 8, 1));
    // Keep the device busy so the second request has to wait.
    hw.hold.store(true, Ordering::SeqCst);
    let (mut b1, mut b2) = (vec![0u8; 512], vec![0u8; 512]);
    let r1 = BlockRequest::rw(false, 10, 1, 7);
    let mut r2 = BlockRequest::rw(false, 100, 1, 7);
    r2.deadline_ns = 1; // gone as soon as the clock moves
    // SAFETY: waited for below.
    let t1 = unsafe { q.submit(&hw, &r1, b1.as_mut_ptr()).unwrap() };
    let t2 = unsafe { q.submit(&hw, &r2, b2.as_mut_ptr()).unwrap() };
    crate::clint::advance_us(2_000);
    hw.thaw();
    assert_eq!(q.wait(&hw, t1), Outcome::Ok);
    assert_eq!(q.wait(&hw, t2), Outcome::Deadline);
    assert_eq!(hw.log().iter().map(|c| c.lba).collect::<Vec<_>>(), vec![10], "the late one never reached the device");
}

/// Sectors 10 (late deadline), 200 (none), 100 (early): the order the device started them.
fn deadline_order(sched: Sched) -> Vec<u64> {
    let (q, hw) = (queue_with(sched), Fake::new(256, 8, 1));
    let (mut b1, mut b2, mut b3) = (vec![0u8; 512], vec![0u8; 512], vec![0u8; 512]);
    let mut r1 = BlockRequest::rw(false, 10, 1, 7);
    r1.deadline_ns = 50_000_000_000;
    let mut r2 = BlockRequest::rw(false, 100, 1, 7);
    r2.deadline_ns = 10_000_000_000;
    let r3 = BlockRequest::rw(false, 200, 1, 7);
    let (t1, t2, t3);
    {
        let p = q.plug(&hw);
        // SAFETY: waited for below.
        unsafe {
            t1 = p.submit(&r1, b1.as_mut_ptr()).unwrap();
            t3 = p.submit(&r3, b3.as_mut_ptr()).unwrap();
            t2 = p.submit(&r2, b2.as_mut_ptr()).unwrap();
        }
    }
    for t in [t1, t2, t3] {
        assert_eq!(q.wait(&hw, t), Outcome::Ok);
    }
    hw.log().iter().map(|c| c.lba).collect()
}

/// Canary: a pick that ignored the scheduler would give the same order for both.
#[test]
fn none_starts_the_oldest_and_the_deadline_schedulers_the_earliest_deadline() {
    assert_eq!(deadline_order(Sched::None), vec![10, 200, 100], "arrival order: the deadline moves nothing");
    assert_eq!(deadline_order(Sched::MqDeadline), vec![100, 10, 200]);
    assert_eq!(deadline_order(Sched::RtDeadline), vec![100, 10, 200], "no real-time request: the same order");
}

#[test]
fn none_still_ends_a_request_past_its_deadline() {
    let _clock = crate::clint::VirtualTime::start();
    let (q, hw) = (queue_with(Sched::None), Fake::new(256, 8, 1));
    hw.hold.store(true, Ordering::SeqCst);
    let (mut b1, mut b2) = (vec![0u8; 512], vec![0u8; 512]);
    let r1 = BlockRequest::rw(false, 10, 1, 7);
    let mut r2 = BlockRequest::rw(false, 100, 1, 7);
    r2.deadline_ns = 1;
    // SAFETY: waited for below.
    let t1 = unsafe { q.submit(&hw, &r1, b1.as_mut_ptr()).unwrap() };
    let t2 = unsafe { q.submit(&hw, &r2, b2.as_mut_ptr()).unwrap() };
    crate::clint::advance_us(2_000);
    hw.thaw();
    assert_eq!(q.wait(&hw, t1), Outcome::Ok);
    assert_eq!(q.wait(&hw, t2), Outcome::Deadline);
}

/// Fill the hart queue with non-adjacent one-sector requests until `try_submit` returns `Full`.
fn fill(q: &ReqQueue, hw: &Fake, owner: u32) -> (Vec<Ticket>, Vec<Vec<u8>>) {
    let mut tickets = Vec::new();
    let mut bufs: Vec<Vec<u8>> = (0..azos_limits::BLK_QUEUE_DEPTH as usize).map(|_| vec![0u8; SECTOR]).collect();
    for (i, b) in bufs.iter_mut().enumerate() {
        let r = BlockRequest::rw(false, i as u64 * 4, 1, owner);
        // SAFETY: the caller waits for every ticket before the buffers drop.
        match unsafe { q.try_submit(hw, &r, b.as_mut_ptr()) } {
            Ok(t) => tickets.push(t),
            Err(e) => {
                assert_eq!(e, Failure::Full);
                break;
            }
        }
    }
    (tickets, bufs)
}

/// Ordinary requests leave one slot free. Only a request serving a waiting durable record takes it.
#[test]
fn an_ordinary_request_leaves_the_last_slot_to_the_real_time_class() {
    let depth = azos_limits::BLK_QUEUE_DEPTH as usize;
    let hw = Fake::new(8192, 1, 1);
    let q = queue_with(Sched::RtDeadline);
    set_serving_record(false);
    let (tickets, _bufs) = fill(q, &hw, 30);
    assert_eq!(tickets.len(), depth - 1, "an ordinary request takes every slot but one");

    let mut b = vec![0u8; SECTOR];
    let rt_req = BlockRequest::rw(false, 6000, 1, 30);
    // A request that serves no record is ordinary, whoever owns it.
    assert_eq!(unsafe { q.try_submit(&hw, &rt_req, b.as_mut_ptr()) }.unwrap_err(), Failure::Full);
    // The class follows the submitting task, not the request's owner.
    set_serving_record(true);
    let t = unsafe { q.try_submit(&hw, &rt_req, b.as_mut_ptr()).unwrap() };
    let mut b2 = vec![0u8; SECTOR];
    let rt_req2 = BlockRequest::rw(false, 6200, 1, 30);
    assert_eq!(unsafe { q.try_submit(&hw, &rt_req2, b2.as_mut_ptr()) }.unwrap_err(), Failure::Full, "the reserve is ONE slot");
    set_serving_record(false);
    assert_eq!(q.wait(&hw, t), Outcome::Ok);
    for t in tickets {
        assert_eq!(q.wait(&hw, t), Outcome::Ok);
    }
}

#[test]
fn the_other_schedulers_keep_no_slot_and_know_no_class() {
    let depth = azos_limits::BLK_QUEUE_DEPTH as usize;
    for sched in [Sched::None, Sched::MqDeadline] {
        let hw = Fake::new(8192, 1, 1);
        let q = queue_with(sched);
        set_serving_record(true);
        let (tickets, _bufs) = fill(q, &hw, 30);
        assert_eq!(tickets.len(), depth, "{sched:?}: every slot is an ordinary request's");
        set_serving_record(false);
        for t in tickets {
            assert_eq!(q.wait(&hw, t), Outcome::Ok);
        }
    }
}

/// The driver hears which commands are urgent, the flush in front of one too, and no other.
#[test]
fn driver_hears_what_is_urgent() {
    let claims = |sched: Sched, record: bool| {
        let (q, hw) = (queue_with(sched), Fake::new(64, 8, 4));
        set_serving_record(record);
        let wrote = write(&q, &hw, 4, 1, FLAG_PREFLUSH, 2);
        set_serving_record(false);
        assert_eq!(wrote, Ok(()));
        (hw.starts.load(Ordering::SeqCst), hw.urgent.load(Ordering::SeqCst))
    };
    assert_eq!(claims(Sched::RtDeadline, true), (2, 2));
    assert_eq!(claims(Sched::RtDeadline, false), (2, 0));
    assert_eq!(claims(Sched::MqDeadline, true), (2, 0));
}

/// The boot test `blk_a_durable_record_is_written_in_the_real_time_class` reads this counter to prove the class source is wired.
#[test]
fn a_request_in_the_real_time_class_is_counted() {
    let (q, hw) = (queue_with(Sched::RtDeadline), Fake::new(256, 8, 1));
    set_serving_record(true);
    let before = rt_admitted();
    let wrote = write(&q, &hw, 0, 1, 0, 1);
    set_serving_record(false);
    assert_eq!(wrote, Ok(()));
    assert!(rt_admitted().wrapping_sub(before) >= 1, "a request that serves a record takes the class");
}

#[test]
fn the_configured_scheduler_is_the_one_kconfig_chose() {
    let chosen = if azos_limits::BLK_IOSCHED_RT_DEADLINE {
        Sched::RtDeadline
    } else if azos_limits::BLK_IOSCHED_MQ_DEADLINE {
        Sched::MqDeadline
    } else {
        Sched::None
    };
    assert_eq!(Sched::CONFIGURED, chosen);
    assert_eq!(Sched::RT_CONFIGURED, azos_limits::BLK_IOSCHED_RT_DEADLINE);
}

/// Canary: with the class ignored, the same inputs under `mq-deadline` start the deadline's request first.
#[test]
fn a_real_time_request_is_started_before_an_older_one_with_an_earlier_deadline() {
    let order = |sched: Sched| -> Vec<u64> {
        let (q, hw) = (queue_with(sched), Fake::new(256, 8, 1));
        let (mut b1, mut b2) = (vec![0u8; 512], vec![0u8; 512]);
        let mut ordinary = BlockRequest::rw(false, 10, 1, 7);
        ordinary.deadline_ns = 10_000_000_000;
        let record = BlockRequest::rw(false, 100, 1, 7);
        let (t1, t2);
        {
            let p = q.plug(&hw);
            // SAFETY: waited for below.
            unsafe {
                set_serving_record(false);
                t1 = p.submit(&ordinary, b1.as_mut_ptr()).unwrap();
                set_serving_record(true);
                t2 = p.submit(&record, b2.as_mut_ptr()).unwrap();
            }
        }
        set_serving_record(false);
        for t in [t1, t2] {
            assert_eq!(q.wait(&hw, t), Outcome::Ok);
        }
        hw.log().iter().map(|c| c.lba).collect()
    };
    assert_eq!(order(Sched::RtDeadline), vec![100, 10]);
    assert_eq!(order(Sched::MqDeadline), vec![10, 100]);
}

#[test]
fn requests_of_different_classes_do_not_merge() {
    let (q, hw) = (queue_with(Sched::RtDeadline), Fake::new(64, 8, 4));
    let (mut b1, mut b2) = (vec![0u8; 512], vec![0u8; 512]);
    let ordinary = BlockRequest::rw(false, 10, 1, 7);
    let record = BlockRequest::rw(false, 11, 1, 7);
    let (t1, t2);
    {
        let p = q.plug(&hw);
        // SAFETY: waited for below.
        unsafe {
            set_serving_record(false);
            t1 = p.submit(&ordinary, b1.as_mut_ptr()).unwrap();
            set_serving_record(true);
            t2 = p.submit(&record, b2.as_mut_ptr()).unwrap();
        }
    }
    set_serving_record(false);
    for t in [t1, t2] {
        assert_eq!(q.wait(&hw, t), Outcome::Ok);
    }
    assert_eq!(hw.log().len(), 2, "adjacent, one owner, one operation: two classes, two commands");
    // The same pair of one class is one command.
    let hw = Fake::new(64, 8, 4);
    let (t1, t2);
    {
        let p = q.plug(&hw);
        // SAFETY: waited for below.
        unsafe {
            t1 = p.submit(&ordinary, b1.as_mut_ptr()).unwrap();
            t2 = p.submit(&record, b2.as_mut_ptr()).unwrap();
        }
    }
    for t in [t1, t2] {
        assert_eq!(q.wait(&hw, t), Outcome::Ok);
    }
    assert_eq!(hw.log().len(), 1);
}

#[test]
fn fua_goes_to_the_device_and_the_data_is_durable() {
    let (q, hw) = (queue(), Fake::new(64, 8, 2));
    write(q, &hw, 4, 4, FLAG_FUA, 2).unwrap();
    assert_eq!(hw.log(), vec![Started { op: HwOp::Write, lba: 4, sectors: 4, fua: true, segs: 1 }]);
    assert_eq!(hw.durable(4, 4), pattern(4, 4, 2));
    write(q, &hw, 20, 4, 0, 2).unwrap();
    assert_eq!(hw.durable(20, 4), vec![0u8; 4 * SECTOR], "a plain write is only in the cache");
}

#[test]
fn a_flush_request_makes_completed_writes_durable() {
    let (q, hw) = (queue(), Fake::new(64, 8, 2));
    write(q, &hw, 20, 4, 0, 2).unwrap();
    q.flush(&hw, 7).unwrap();
    assert_eq!(hw.durable(20, 4), pattern(20, 4, 2));
    *hw.flush_status.lock().unwrap() = HwStatus::Unsupported;
    assert_eq!(q.flush(&hw, 7), Err(Failure::Ended(Outcome::Unsupported)), "never Ok without a flush");
    *hw.flush_status.lock().unwrap() = HwStatus::Io;
    assert_eq!(q.flush(&hw, 7), Err(Failure::Ended(Outcome::Io)));
}

#[test]
fn preflush_puts_one_flush_ahead_of_a_whole_plugged_transfer() {
    let (q, hw) = (queue(), Fake::new(256, 8, 4));
    write(q, &hw, 100, 4, 0, 4).unwrap(); // an earlier write: cached, not durable
    assert_eq!(hw.durable(100, 4), vec![0u8; 4 * SECTOR]);
    // A 40-sector write needs five requests of 8; each carries PREFLUSH.
    write(q, &hw, 0, 40, FLAG_PREFLUSH, 6).unwrap();
    let ev = hw.events();
    let first_flush = ev.iter().position(|e| *e == Ev::Start(HwOp::Flush)).expect("a flush was started");
    let first_data_after = ev.iter().skip(1).position(|e| *e == Ev::Start(HwOp::Write)).unwrap() + 1;
    assert_eq!(hw.count(HwOp::Flush), 1, "ONE flush serves the whole transfer: {ev:?}");
    // The earlier write is durable by the time the transfer's first write starts.
    let writes_before_flush = ev[..first_flush].iter().filter(|e| **e == Ev::Start(HwOp::Write)).count();
    assert_eq!(writes_before_flush, 1, "only the earlier write precedes the flush");
    assert!(first_data_after > first_flush);
    let done_flush = ev.iter().position(|e| *e == Ev::Done(HwOp::Flush)).unwrap();
    let second_write_start = ev.iter().enumerate().filter(|(_, e)| **e == Ev::Start(HwOp::Write)).nth(1).unwrap().0;
    assert!(second_write_start > done_flush, "no write of the transfer starts before the flush is done: {ev:?}");
    assert_eq!(hw.durable(100, 4), pattern(100, 4, 4), "the flush made the earlier write durable");
    assert_eq!(hw.medium(0, 40), pattern(0, 40, 6));
}

#[test]
fn a_preflush_request_submitted_during_a_flush_gets_its_own() {
    let (q, hw) = (queue(), Fake::new(256, 8, 4));
    hw.hold.store(true, Ordering::SeqCst); // the first flush stays in the device
    let (mut b1, mut b2) = (vec![1u8; 512], vec![2u8; 512]);
    let mut r1 = BlockRequest::rw(true, 10, 1, 7);
    r1.flags = FLAG_PREFLUSH;
    let r2 = BlockRequest { sector: 50, ..r1 };
    // SAFETY: waited for below.
    let t1 = unsafe { q.submit(&hw, &r1, b1.as_mut_ptr()).unwrap() };
    assert_eq!(hw.count(HwOp::Flush), 1);
    let t2 = unsafe { q.submit(&hw, &r2, b2.as_mut_ptr()).unwrap() };
    assert_eq!(hw.count(HwOp::Flush), 1, "one flush at a time; the second request waits for it");
    hw.thaw();
    assert_eq!((q.wait(&hw, t1), q.wait(&hw, t2)), (Outcome::Ok, Outcome::Ok));
    assert_eq!(hw.count(HwOp::Flush), 2, "the later request is not covered by a flush that began before it");
    assert_eq!(hw.count(HwOp::Write), 2);
}

#[test]
fn preflush_proceeds_when_the_device_has_nothing_to_flush_and_stops_when_it_fails() {
    let (q, hw) = (queue(), Fake::new(64, 8, 2));
    *hw.flush_status.lock().unwrap() = HwStatus::Unsupported;
    write(q, &hw, 4, 4, FLAG_PREFLUSH, 1).unwrap();
    assert_eq!(hw.count(HwOp::Write), 1, "Unsupported: nothing to order, the write goes");

    let (q, hw) = (queue(), Fake::new(64, 8, 2));
    *hw.flush_status.lock().unwrap() = HwStatus::Io;
    let e = write(q, &hw, 4, 4, FLAG_PREFLUSH, 1);
    assert_eq!(e, Err(Failure::Ended(Outcome::PreFlush)));
    assert_eq!(BlockError::from(e.unwrap_err()), BlockError::PreFlush, "taken for a write that failed");
    assert_eq!(hw.count(HwOp::Write), 0, "a failed flush: the write is never started");
}

/// One request fails to write, and a later one of the same call fails to flush: the flush is what the caller has to know.
///
/// Mutant: `queue-first-error-only`.
#[test]
fn failed_preflush_outranks_a_write() {
    let depth = azos_limits::BLK_QUEUE_DEPTH as u32;
    let (q, hw) = (queue(), Fake::new(256, 1, 4));
    // A queue full of requests goes behind one flush. The next one needs its own.
    hw.flushes_left.store(1, Ordering::SeqCst);
    *hw.bad_lba.lock().unwrap() = Some(1);
    assert_eq!(write(q, &hw, 0, depth + 1, FLAG_PREFLUSH, 1), Err(Failure::Ended(Outcome::PreFlush)));
    assert_eq!(hw.count(HwOp::Flush), 2, "premise");
    // The write alone is an error of its own.
    let (q, hw) = (queue(), Fake::new(256, 8, 4));
    *hw.bad_lba.lock().unwrap() = Some(1);
    assert_eq!(write(q, &hw, 0, 4, FLAG_PREFLUSH, 1), Err(Failure::Ended(Outcome::Io)));
}

#[test]
fn discard_reaches_a_device_that_has_it_and_is_refused_by_one_that_has_not() {
    let (q, hw) = (queue(), Fake::new(256, 8, 2));
    write(q, &hw, 8, 8, 0, 1).unwrap();
    q.discard(&hw, 7, 0, &[(8, 20)], false).unwrap();
    assert_eq!(hw.log().iter().filter(|c| c.op == HwOp::Discard).map(|c| c.sectors).collect::<Vec<_>>(), vec![8, 8, 4]);
    assert_eq!(hw.medium(8, 8), vec![0u8; 8 * SECTOR]);

    let (q, mut hw) = (queue(), Fake::new(64, 8, 2));
    hw.max_discard = 0;
    assert_eq!(q.discard(&hw, 7, 0, &[(8, 4)], false), Err(Failure::Refused(outcome::UNSUPPORTED)));
    let r = BlockRequest { op: REQ_DISCARD, ..BlockRequest::rw(false, 8, 4, 7) };
    assert_eq!(unsafe { q.submit(&hw, &r, core::ptr::null_mut()) }.unwrap_err(), Failure::Refused(outcome::UNSUPPORTED));
    assert_eq!(hw.starts.load(Ordering::SeqCst), 0);
}

#[test]
fn a_discard_is_cut_at_the_discard_limit_not_the_transfer_limit() {
    let (q, mut hw) = (queue(), Fake::new(512, 8, 2));
    hw.max_discard = 64;
    q.discard(&hw, 7, 0, &[(0, 150)], false).unwrap();
    assert_eq!(hw.log().iter().map(|c| c.sectors).collect::<Vec<_>>(), vec![64, 64, 22]);
    // A request over the limit is refused, not truncated.
    let r = BlockRequest { op: REQ_DISCARD, ..BlockRequest::rw(false, 0, 65, 7) };
    assert_eq!(unsafe { q.submit(&hw, &r, core::ptr::null_mut()) }.unwrap_err(), Failure::Refused(outcome::BAD_ARGUMENT));
}

#[test]
fn discard_ranges_go_one_at_a_time_or_together() {
    let ranges = [(0u64, 8u32), (16, 8), (32, 8), (48, 8)];
    for (together, at_most_one) in [(false, true), (true, false)] {
        let (q, hw) = (queue(), Fake::new(256, 8, 4));
        for (s, n) in ranges {
            write(q, &hw, s, n, 0, 3).unwrap();
        }
        hw.inner.lock().unwrap().in_flight_max = 0;
        // Hold completions so the in-flight count is visible, then thaw. Every discard is waited for.
        hw.hold.store(true, Ordering::SeqCst);
        std::thread::scope(|sc| {
            sc.spawn(|| {
                crate::clint::sleep(std::time::Duration::from_millis(50));
                hw.thaw();
            });
            q.discard(&hw, 7, 0, &ranges, together).unwrap();
        });
        let mut lbas: Vec<u64> = hw.log().iter().filter(|c| c.op == HwOp::Discard).map(|c| c.lba).collect();
        lbas.sort();
        assert_eq!(lbas, vec![0, 16, 32, 48], "every range, once");
        for (s, n) in ranges {
            assert_eq!(hw.medium(s, n), vec![0u8; n as usize * SECTOR], "range {s} is discarded");
        }
        let max = hw.inner.lock().unwrap().in_flight_max;
        assert_eq!(max <= 1, at_most_one, "together={together}: {max} in the device at once");
        assert!(hw.inner.lock().unwrap().slots.iter().all(|s| s.is_none()), "every ticket collected");
    }
}

#[test]
fn a_discard_batch_that_fails_still_waits_for_the_rest() {
    let (q, hw) = (queue(), Fake::new(256, 8, 4));
    *hw.discard_status.lock().unwrap() = HwStatus::Unsupported;
    let r = q.discard(&hw, 7, 0, &[(0, 8), (16, 8), (32, 8)], true);
    assert_eq!(r, Err(Failure::Ended(Outcome::Unsupported)));
    assert!(hw.inner.lock().unwrap().slots.iter().all(|s| s.is_none()), "no ticket left behind");
}

#[test]
fn fua_is_refused_by_a_device_that_has_none() {
    let (q, mut hw) = (queue(), Fake::new(64, 8, 2));
    hw.fua = false;
    assert_eq!(write(q, &hw, 4, 4, FLAG_FUA, 2), Err(Failure::Refused(outcome::UNSUPPORTED)));
    assert_eq!(hw.starts.load(Ordering::SeqCst), 0);
    write(q, &hw, 4, 4, FLAG_PREFLUSH, 2).unwrap();
}

#[test]
fn a_failed_command_fails_every_request_it_carries_and_only_those() {
    let (q, hw) = (queue(), Fake::new(128, 16, 4));
    let (mut b1, mut b2, mut b3) = (Vec::new(), Vec::new(), Vec::new());
    hw.fail_write.store(true, Ordering::SeqCst);
    let (t1, t2, t3);
    {
        let p = q.plug(&hw);
        t1 = plugged_write(&p, 7, 8, 4, 0, &mut b1);
        t2 = plugged_write(&p, 7, 12, 4, 0, &mut b2); // merged with the first
        t3 = plugged_write(&p, 7, 60, 4, 0, &mut b3); // a command of its own
    }
    let outs = [q.wait(&hw, t1), q.wait(&hw, t2), q.wait(&hw, t3)];
    // The merged command is started first (earlier arrival) and fails.
    assert_eq!(outs, [Outcome::Io, Outcome::Io, Outcome::Ok]);
    assert_eq!(hw.medium(60, 4), pattern(60, 4, 1));
}

#[test]
fn a_dead_device_ends_the_request_instead_of_hanging_it() {
    let (q, hw) = (queue(), Fake::new(64, 8, 2));
    hw.dead.store(true, Ordering::SeqCst);
    assert_eq!(write(q, &hw, 4, 4, 0, 1), Err(Failure::Ended(Outcome::NoDevice)));
    assert_eq!(read(q, &hw, 4, 4).unwrap_err(), Failure::Ended(Outcome::NoDevice));
    assert_eq!(q.flush(&hw, 7), Err(Failure::Ended(Outcome::NoDevice)));
    assert_eq!(write(q, &hw, 4, 4, FLAG_PREFLUSH, 1), Err(Failure::Ended(Outcome::PreFlush)), "the flush ahead found it dead");
}

/// A request is whole logical blocks, or it is refused: only `read`, `write` and `discard` cut a run.
/// Canary (`blk-ignore-logical-size-canary`): it reaches the device.
#[test]
fn a_run_inside_a_logical_block_is_refused() {
    let (q, hw) = (queue(), Fake::new(256, 16, 2));
    hw.block_shift.store(12, Ordering::SeqCst);
    let mut b = vec![0u8; 16 * SECTOR];
    for (sector, count) in [(0, 1), (4, 8), (0, 12)] {
        for w in [false, true] {
            // SAFETY: `b` holds 16 sectors and outlives any ticket, which is waited for here.
            let r = unsafe { q.submit(&hw, &BlockRequest::rw(w, sector, count, 7), b.as_mut_ptr()) };
            let r = r.map(|t| q.wait(&hw, t));
            assert_eq!(r, Err(Failure::Refused(outcome::BAD_ARGUMENT)), "{sector}+{count}");
        }
    }
    assert_eq!(hw.starts.load(Ordering::SeqCst), 0);
    hw.block_shift.store(13, Ordering::SeqCst);
    assert_eq!(write(q, &hw, 0, 16, 0, 1), Err(Failure::Refused(outcome::UNSUPPORTED)), "no driver takes 8 KiB blocks");
}

/// `split` against the definition: the pieces are the run, in order, and only the ends cut a block.
#[test]
fn a_run_splits_into_its_whole_blocks_and_the_two_it_cuts() {
    for per in [2u32, 8] {
        for sector in 0..20u64 {
            for count in 0..30u32 {
                let s = crate::sub_block::split(per, sector, count);
                let mut seen = Vec::new();
                for e in [s.head, s.tail].into_iter().flatten() {
                    assert!(e.block % per as u64 == 0 && e.n > 0 && e.n < per && e.from + e.n <= per, "{e:?}");
                }
                if let Some(e) = s.head {
                    seen.extend((0..e.n).map(|i| e.block + (e.from + i) as u64));
                }
                assert!(s.body.1 % per == 0 && (s.body.1 == 0 || s.body.0 % per as u64 == 0), "{s:?}");
                seen.extend((0..s.body.1).map(|i| s.body.0 + i as u64));
                if let Some(e) = s.tail {
                    seen.extend((0..e.n).map(|i| e.block + (e.from + i) as u64));
                }
                assert_eq!(seen, (sector..sector + count as u64).collect::<Vec<_>>(), "{per}: {sector}+{count}");
            }
        }
    }
}

/// On a 4 KiB disk every run works, the device sees whole blocks, and the sectors around it keep their bytes.
/// Mutation: skip the edge read in `write` (the neighbours read back as zeros).
#[test]
fn a_small_run_on_a_4kn_disk_keeps_its_neighbours() {
    for (sector, count) in [(33u64, 1u32), (32, 3), (37, 3), (30, 5), (33, 20), (40, 8), (32, 21), (63, 1)] {
        let (q, hw) = (queue(), Fake::new(64, 16, 3));
        write(q, &hw, 0, 64, 0, 1).unwrap();
        hw.block_shift.store(12, Ordering::SeqCst);
        write(q, &hw, sector, count, 0, 2).unwrap();
        let mut want = pattern(0, 64, 1);
        want[sector as usize * SECTOR..(sector as usize + count as usize) * SECTOR].copy_from_slice(&pattern(sector, count, 2));
        assert_eq!(hw.medium(0, 64), want, "{sector}+{count}");
        assert_eq!(read(q, &hw, sector, count).unwrap(), pattern(sector, count, 2));
        let log = hw.log();
        let after = &log[log.iter().position(|c| c.lba + c.sectors as u64 == 64).unwrap() + 1..];
        assert!(after.iter().all(|c| c.lba % 8 == 0 && c.sectors % 8 == 0), "{after:?}");
    }
    let (q, hw) = (queue(), Fake::new(64, 16, 3));
    hw.block_shift.store(12, Ordering::SeqCst);
    assert_eq!(write(q, &hw, 60, 5, 0, 1), Err(Failure::Refused(outcome::BAD_ARGUMENT)), "past the medium");
    assert_eq!(read(q, &hw, u64::MAX, 1).unwrap_err(), Failure::Refused(outcome::BAD_ARGUMENT));
    assert_eq!(q.write(&hw, 7, 1, 2, 0, &[0u8; SECTOR]), Err(Failure::Refused(outcome::BAD_ARGUMENT)), "a short buffer");
    assert_eq!(hw.starts.load(Ordering::SeqCst), 0);
}

/// One flush goes ahead of the pieces, each piece carries `FUA`, and the reads come before both.
#[test]
fn a_small_durable_write_on_a_4kn_disk_is_ordered_once() {
    let (q, hw) = (queue(), Fake::new(64, 16, 3));
    write(q, &hw, 0, 64, 0, 1).unwrap();
    hw.block_shift.store(12, Ordering::SeqCst);
    let before = hw.log().len();
    write(q, &hw, 33, 20, FLAG_PREFLUSH | FLAG_FUA, 2).unwrap();
    let cmds: Vec<_> = hw.log()[before..].iter().map(|c| (c.op, c.lba, c.sectors, c.fua)).collect();
    assert_eq!(cmds, [
        (HwOp::Read, 32, 8, false),
        (HwOp::Read, 48, 8, false),
        (HwOp::Flush, 0, 0, false),
        (HwOp::Write, 32, 8, true),
        (HwOp::Write, 40, 8, true),
        (HwOp::Write, 48, 8, true),
    ]);
    assert_eq!(hw.durable(33, 20), pattern(33, 20, 2));
}

/// Mutation: write the pieces as their reads end (the head is on the medium when the tail's read fails).
#[test]
fn a_block_that_cannot_be_read_is_not_written() {
    let (q, hw) = (queue(), Fake::new(64, 16, 3));
    write(q, &hw, 0, 64, 0, 1).unwrap();
    hw.block_shift.store(12, Ordering::SeqCst);
    let before = hw.count(HwOp::Write);
    hw.fail_read_medium.store(true, Ordering::SeqCst);
    assert_eq!(write(q, &hw, 33, 1, 0, 2), Err(Failure::Ended(Outcome::Medium)));
    hw.fail_read_medium.store(true, Ordering::SeqCst);
    assert_eq!(read(q, &hw, 33, 1).unwrap_err(), Failure::Ended(Outcome::Medium));
    assert_eq!(hw.count(HwOp::Write), before);
    assert_eq!(hw.medium(0, 64), pattern(0, 64, 1));
    // The claim went with the failure: the next write of the block does not wait for it.
    write(q, &hw, 33, 1, 0, 2).unwrap();
}

/// A run that cuts a block copies the sectors beside it, which may hold keys: every copy is wiped, after a failure too.
///
/// **Canary** (mutant `blk-cut-block-kept`): the copy goes back to the heap as it was.
#[test]
fn copies_of_cut_blocks_are_wiped() {
    let (q, hw) = (queue(), Fake::new(64, 16, 3));
    write(q, &hw, 0, 64, 0, 1).unwrap();
    hw.block_shift.store(12, Ordering::SeqCst);
    let dropped = || crate::sub_block::DROPPED.with(|d| core::mem::take(&mut *d.borrow_mut()));
    dropped();
    assert_eq!(read(q, &hw, 33, 1).unwrap(), pattern(0, 64, 1)[33 * SECTOR..34 * SECTOR]);
    assert_eq!(dropped(), [(4096, true)]);
    write(q, &hw, 33, 20, 0, 2).unwrap();
    assert_eq!(dropped(), [(8192, true)], "both ends of the run");
    hw.fail_read_medium.store(true, Ordering::SeqCst);
    assert!(write(q, &hw, 33, 1, 0, 3).is_err());
    assert_eq!(dropped(), [(4096, true)], "a failed run");
}

/// A discard is a hint: the blocks it only cuts keep their data.
#[test]
fn a_discard_on_a_4kn_disk_covers_whole_blocks_only() {
    let (q, hw) = (queue(), Fake::new(64, 16, 3));
    write(q, &hw, 0, 64, 0, 1).unwrap();
    hw.block_shift.store(12, Ordering::SeqCst);
    q.discard(&hw, 7, 4, &[(0, 3), (5, 18), (30, 0)], true).unwrap();
    let d: Vec<_> = hw.log().iter().filter(|c| c.op == HwOp::Discard).map(|c| (c.lba, c.sectors)).collect();
    assert_eq!(d, [(16, 8)], "4..7 cuts one block, 9..27 holds one whole");
    assert_eq!(hw.medium(0, 16), pattern(0, 16, 1));
    assert_eq!(hw.medium(24, 40), pattern(0, 64, 1)[24 * SECTOR..]);
}

#[test]
fn a_claim_keeps_out_only_writes_of_its_blocks() {
    let c = crate::sub_block::BlockClaims::new();
    let a = c.try_claim(8, 16).expect("nothing is held");
    assert!(c.try_claim(8, 16).is_none() && c.try_claim(0, 9).is_none() && c.try_claim(15, 40).is_none());
    let b = c.try_claim(16, 24).expect("the next block");
    assert!(c.try_claim(0, 8).is_some());
    drop(a);
    assert!(c.try_claim(8, 16).is_some());
    assert!(c.try_claim(16, 17).is_none());
    drop(b);
    let all: Vec<_> = (0..64u64).map_while(|i| c.try_claim(i, i + 1)).collect();
    assert!(!all.is_empty() && all.len() < 64, "a full table refuses");
}

/// Tasks that each own one sector of one 4 KiB block lose no write.
/// Canary (`blk-rmw-unclaimed-canary`): one writes back the block it read before another's write.
#[test]
fn small_writes_in_one_block_do_not_lose_each_other() {
    let (q, hw) = (queue(), Fake::new(64, 16, 8));
    hw.block_shift.store(12, Ordering::SeqCst);
    // Time inside the device, so a read and its write have others in between.
    hw.reap_us.store(100, Ordering::SeqCst);
    let start = std::sync::Barrier::new(4);
    // Counted, not asserted in place: a task that panics leaves the others at the barrier.
    let lost = AtomicUsize::new(0);
    std::thread::scope(|s| {
        for n in 0..4u64 {
            let (hw, start, lost) = (&hw, &start, &lost);
            s.spawn(move || {
                CPU.with(|c| c.set(n as usize));
                for round in 0..20u8 {
                    start.wait();
                    let wrote = write(q, hw, 8 + n, 1, 0, round);
                    start.wait();
                    if wrote.is_err() || hw.medium(8 + n, 1) != pattern(8 + n, 1, round) {
                        lost.fetch_add(1, Ordering::SeqCst);
                    }
                }
            });
        }
    });
    assert_eq!(lost.load(Ordering::SeqCst), 0, "a write put back a sector another had changed");
}

/// Canary (`queue-foreign-tag-canary`): the foreign tag is dropped and the layer keeps starting commands.
#[test]
fn a_completion_for_a_tag_nobody_holds_cuts_the_device_off() {
    let (q, hw) = (queue(), Fake::new(64, 8, 2));
    hw.ghost.store(true, Ordering::SeqCst);
    assert_eq!(write(q, &hw, 4, 4, 0, 1), Ok(()), "the command the device really finished");
    assert_eq!(write(q, &hw, 8, 4, 0, 1), Err(Failure::Ended(Outcome::NoDevice)), "nothing is started on a device that lies about tags");
    assert_eq!(hw.starts.load(Ordering::SeqCst), 1);
}

#[test]
fn a_command_that_times_out_fails_its_request_and_is_reported_once() {
    set_timeout_sink(capture);
    let (q, hw) = (queue(), Fake::new(1024, 8, 2));
    hw.stall.store(true, Ordering::SeqCst);
    assert_eq!(write(q, &hw, 400, 4, 0, 1), Err(Failure::Ended(Outcome::Timeout)), "the waiter is released with an error");
    // The device is dead. Later requests end at once, and the offline report happens once.
    assert_eq!(write(q, &hw, 440, 4, 0, 1), Err(Failure::Ended(Outcome::NoDevice)));
    assert_eq!(read(q, &hw, 480, 4).unwrap_err(), Failure::Ended(Outcome::NoDevice));
    let r = reported_for(&[400, 440, 480]);
    assert_eq!(r.len(), 2, "{r:?}");
    assert_eq!((r[0].0, r[0].1), (TimeoutAction::Failed, 400));
    assert!(r[0].2 >= STALL_BUDGET_MS, "waited {} ms: the time in the device, not zero", r[0].2);
    assert_eq!(r[1], (TimeoutAction::Offline, 440, 0));
}

/// The sink runs with the dispatch lock released: a pump from inside it dispatches.
/// Canary: call `report` for the offline event inside `dispatch_all`, under the lock.
#[test]
fn the_offline_report_runs_after_the_dispatch_lock_is_released() {
    set_timeout_sink(capture);
    let (q, hw) = (queue(), Fake::new(1024, 8, 2));
    let live: &'static Fake = Box::leak(Box::new(Fake::new(1024, 8, 2)));
    *REENTER.lock().unwrap() = Some(Reenter { sector: 1016, q, live });
    hw.stall.store(true, Ordering::SeqCst);
    assert_eq!(write(q, &hw, 1008, 4, 0, 1), Err(Failure::Ended(Outcome::Timeout)));
    assert_eq!(write(q, &hw, 1016, 4, 0, 1), Err(Failure::Ended(Outcome::NoDevice)));
    let (started, t) = REENTERED.lock().unwrap().take().expect("the offline report reached the sink");
    assert_eq!(started, 1, "a pump inside the sink started the read: the dispatch lock was free");
    assert_eq!(q.wait(live, t), Outcome::Ok);
    assert_eq!(reported_for(&[1016]), [(TimeoutAction::Offline, 1016, 0)]);
}

/// The device's stop was confirmed, so the command is started again.
/// Canary: map `HwStatus::Reset` to `Outcome::Ok` in `complete` and the write succeeds with nothing on the medium.
#[test]
fn a_command_a_reset_abandoned_is_started_again() {
    set_timeout_sink(capture);
    let (q, hw) = (queue(), Fake::new(1024, 8, 2));
    let retried = azos_limits::BLK_RETRIES != 0;
    let ended = if retried { Ok(()) } else { Err(Failure::Ended(Outcome::Reset)) };
    hw.abandon.store(true, Ordering::SeqCst);
    assert_eq!(write(q, &hw, 700, 4, 0, 1), ended);
    assert_eq!(hw.count(HwOp::Write), 1 + retried as usize);
    hw.abandon.store(true, Ordering::SeqCst);
    assert_eq!(read(q, &hw, 700, 4).map(|_| ()), ended);
    assert_eq!(write(q, &hw, 740, 4, 0, 1), Ok(()), "the device is alive after its reset");
    assert!(reported_for(&[700, 740]).is_empty(), "an abandoned command is not a timeout");
    // Mutation: drop the exception for a flush (it then answers for a cache the reset may have emptied).
    hw.abandon.store(true, Ordering::SeqCst);
    assert_eq!(q.flush(&hw, 7), Err(Failure::Ended(Outcome::Reset)));
    assert_eq!(hw.count(HwOp::Flush), 1);
}

/// A failure the device says may pass is tried `BLK_RETRIES` more times, and then it is the request's own, by name.
/// Canary `blk-no-retry-canary`. Mutations: drop `e.tries < RETRIES` (it never ends), or retry a failure without `again`.
#[test]
fn a_failure_the_device_says_may_pass_is_tried_again() {
    let retries = azos_limits::BLK_RETRIES as usize;
    host_needs!(retries != 0, "CONFIG_BLK_RETRIES=1");
    let (q, hw) = (queue(), Fake::new(1024, 8, 2));
    write(q, &hw, 40, 4, 0, 7).unwrap();
    let good = read(q, &hw, 40, 4).unwrap();
    let reads = |hw: &Fake| hw.count(HwOp::Read);

    hw.passing.store(true, Ordering::SeqCst);
    *hw.bad.lock().unwrap() = (41, retries as u32);
    let before = reads(&hw);
    assert_eq!(read(q, &hw, 40, 4).unwrap(), good, "the last try is a good read");
    assert_eq!(reads(&hw) - before, 1 + retries);
    *hw.bad.lock().unwrap() = (41, u32::MAX);
    let before = reads(&hw);
    assert_eq!(read(q, &hw, 40, 4).unwrap_err(), Failure::Ended(Outcome::Medium), "it keeps its name");
    assert_eq!(reads(&hw) - before, 1 + retries, "a device that always says so is not asked for ever");
    // A flush in front of a write, too.
    *hw.flush_status.lock().unwrap() = HwStatus::Io;
    let before = hw.count(HwOp::Flush);
    assert_eq!(write(q, &hw, 4, 4, FLAG_PREFLUSH, 1), Err(Failure::Ended(Outcome::PreFlush)));
    assert_eq!(hw.count(HwOp::Flush) - before, 1 + retries);

    // The device says it would fail again.
    hw.passing.store(false, Ordering::SeqCst);
    let before = reads(&hw);
    assert_eq!(read(q, &hw, 40, 4).unwrap_err(), Failure::Ended(Outcome::Medium));
    assert_eq!(reads(&hw) - before, 1);
}

/// Each device status keeps its name up to the block device type.
/// Canary: map `HwStatus::Medium` to `Outcome::Io` in `outcome_of`.
#[test]
fn a_failed_command_keeps_the_name_of_its_failure() {
    let (q, hw) = (queue(), Fake::new(64, 8, 2));
    for (status, out, err) in [
        (HwStatus::Io, Outcome::Io, BlockError::Io),
        (HwStatus::Medium, Outcome::Medium, BlockError::Medium),
        (HwStatus::DataCheck, Outcome::DataCheck, BlockError::DataCheck),
        (HwStatus::Timeout, Outcome::Timeout, BlockError::Timeout),
        (HwStatus::Reset, Outcome::Reset, BlockError::Io),
        (HwStatus::Unsupported, Outcome::Unsupported, BlockError::Unsupported),
    ] {
        *hw.flush_status.lock().unwrap() = status;
        let f = q.flush(&hw, 7).unwrap_err();
        assert_eq!((f, BlockError::from(f)), (Failure::Ended(out), err));
        let ahead = write(q, &hw, 4, 4, FLAG_PREFLUSH, 1);
        let want = if status == HwStatus::Unsupported { Ok(()) } else { Err(Failure::Ended(Outcome::PreFlush)) };
        assert_eq!(ahead, want, "a write behind a flush that ended {status:?}");
    }
    assert_eq!(Outcome::Deadline.result(), Err(BlockError::Deadline));
    assert_eq!(Outcome::NoDevice.result(), Err(BlockError::NoDevice));
    assert_eq!(BlockError::from(Failure::Refused(outcome::BAD_ARGUMENT)), BlockError::Invalid);
    assert_eq!(BlockError::from(Failure::Refused(outcome::UNSUPPORTED)), BlockError::Unsupported);
    assert_eq!(BlockError::from(Failure::Refused(outcome::REFUSED)), BlockError::Refused);
}

#[test]
fn an_ordinary_io_error_is_not_a_timeout() {
    set_timeout_sink(capture);
    let (q, hw) = (queue(), Fake::new(1024, 8, 2));
    hw.fail_write.store(true, Ordering::SeqCst);
    assert_eq!(write(q, &hw, 520, 4, 0, 1), Err(Failure::Ended(Outcome::Io)));
    assert_eq!(write(q, &hw, 560, 4, 0, 1), Ok(()), "the device is alive");
    assert!(reported_for(&[520, 560]).is_empty());
}

#[test]
fn a_flush_that_times_out_fails_the_write_that_waited_for_it() {
    set_timeout_sink(capture);
    let (q, hw) = (queue(), Fake::new(1024, 8, 2));
    // PREFLUSH: the first command the layer starts is the flush, sector 0.
    hw.stall.store(true, Ordering::SeqCst);
    assert_eq!(write(q, &hw, 600, 4, FLAG_PREFLUSH, 1), Err(Failure::Ended(Outcome::PreFlush)));
    let r = reported_for(&[0, 600]);
    assert!(r.iter().any(|&(a, s, _)| a == TimeoutAction::Failed && s == 0), "{r:?}");
    assert_eq!(hw.count(HwOp::Write), 0, "the write never reached a device that could not flush");
}

#[test]
fn fewer_device_slots_than_requests_still_completes_everything() {
    let (q, hw) = (queue(), Fake::new(512, 4, 1));
    let mut bufs: Vec<Vec<u8>> = (0..12).map(|_| Vec::new()).collect();
    let mut t = Vec::new();
    {
        let p = q.plug(&hw);
        for i in 0..12 {
            // Not adjacent, so every request is its own command.
            t.push(plugged_write(&p, 7, i as u64 * 20, 2, 0, &mut bufs[i]));
        }
    }
    for x in t {
        assert_eq!(q.wait(&hw, x), Outcome::Ok);
    }
    assert_eq!(hw.count(HwOp::Write), 12);
    assert_eq!(hw.inner.lock().unwrap().in_flight_max, 1);
}

#[test]
fn several_tasks_on_several_harts_each_get_their_own_data() {
    let (q, hw) = (queue(), &*Box::leak(Box::new(Fake::new(4096, 8, 3))));
    let handles: Vec<_> = (0..4usize)
        .map(|n| {
            std::thread::spawn(move || {
                CPU.with(|c| c.set(n));
                let base = n as u64 * 1000;
                for round in 0..20u64 {
                    let sector = base + round * 40;
                    let salt = (n * 16 + round as usize) as u8;
                    let b = pattern(sector, 37, salt);
                    q.write(hw, 10 + n as u32, sector, 37, 0, &b).unwrap();
                    let mut r = vec![0u8; 37 * SECTOR];
                    q.read(hw, 10 + n as u32, sector, 37, &mut r).unwrap();
                    assert_eq!(r, pattern(sector, 37, salt), "task {n} round {round}");
                }
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
    assert!(hw.inner.lock().unwrap().slots.iter().all(|s| s.is_none()));
}

/// A device with two queues is started on by two CPUs at once: the copy of one command's data does not hold up the other CPU's.
/// Canary `blk-single-dispatch-lock-canary`: one lock for the device, and the second start comes after the first has given up.
#[test]
fn two_queues_start_together() {
    let (q, hw) = (queue(), &*Box::leak(Box::new(Fake::new(4096, 8, 4))));
    hw.queues.store(2, Ordering::SeqCst);
    hw.meet.store(2, Ordering::SeqCst);
    let tasks: Vec<_> = (0..2usize)
        .map(|n| {
            std::thread::spawn(move || {
                CPU.with(|c| c.set(n));
                write(q, hw, 100 + 1000 * n as u64, 4, 0, n as u8)
            })
        })
        .collect();
    for t in tasks {
        assert_eq!(t.join().unwrap(), Ok(()));
    }
    assert!(hw.met.load(Ordering::SeqCst), "one start waited for the other to end");
    assert_eq!(hw.starts.load(Ordering::SeqCst), 2);
}

/// Dispatchers that scan the same requests start each of them once.
/// Mutation: `take` without the look at `st` and `gen` (it starts one twice, on some runs).
#[test]
fn lanes_start_each_once() {
    let (q, hw) = (queue(), &*Box::leak(Box::new(Fake::new(1 << 16, 8, 8))));
    hw.queues.store(4, Ordering::SeqCst);
    let tasks: Vec<_> = (0..4usize)
        .map(|n| {
            std::thread::spawn(move || {
                CPU.with(|c| c.set(n));
                // Never adjacent: each write is a command.
                for i in 0..200u64 {
                    write(q, hw, (n as u64 * 200 + i) * 10, 2, 0, i as u8).unwrap();
                }
            })
        })
        .collect();
    for t in tasks {
        t.join().unwrap();
    }
    assert_eq!(hw.count(HwOp::Write), 800);
    for n in 0..4u64 {
        for i in 0..200u64 {
            assert_eq!(hw.medium((n * 200 + i) * 10, 2), pattern((n * 200 + i) * 10, 2, i as u8));
        }
    }
    assert!(hw.inner.lock().unwrap().slots.iter().all(|s| s.is_none()));
}

/// The one tag is freed while a dispatcher holds the request it could not start. The other lane saw nothing queued, so this one looks again.
/// Canary `blk-freed-tag-missed-canary`: the request stays until somebody's slice ends.
#[test]
fn a_freed_tag_is_seen() {
    let (q, hw) = (queue(), &*Box::leak(Box::new(Fake::new(4096, 8, 1))));
    hw.queues.store(2, Ordering::SeqCst);
    hw.hold.store(true, Ordering::SeqCst);
    let (mut a, mut b) = (pattern(10, 1, 1), pattern(50, 1, 2));
    let req = |at: u64| BlockRequest::rw(true, at, 1, 7);
    // SAFETY: both buffers outlive the waits below.
    let first = unsafe { q.submit(hw, &req(10), a.as_mut_ptr()) }.unwrap();
    *hw.on_busy.lock().unwrap() = Some(Box::new(move || {
        std::thread::spawn(move || {
            CPU.with(|c| c.set(1));
            hw.thaw();
            q.pump(hw);
        })
        .join()
        .unwrap();
    }));
    // SAFETY: as above.
    let second = unsafe { q.submit(hw, &req(50), b.as_mut_ptr()) }.unwrap();
    assert!(hw.on_busy.lock().unwrap().is_none(), "the premise: the claim found no slot");
    assert_eq!(hw.starts.load(Ordering::SeqCst), 2, "nobody has waited yet");
    assert_eq!((q.wait(hw, first), q.wait(hw, second)), (Outcome::Ok, Outcome::Ok));
}

/// The task whose turns end a disk's commands never waits for one: refused, with nothing queued. It may queue one for another task.
/// Canary `blk-self-wait-canary`: it waits, and on a real disk for ever.
#[test]
fn a_server_never_waits_itself() {
    crate::wait_fake::install();
    let (q, hw) = (queue(), Fake::new(512, 8, 2));
    azos_sync::waitqueue::set_caller_tid(33);
    hw.server.store(33, Ordering::SeqCst);
    let refused = Err(Failure::Refused(outcome::REFUSED));
    assert_eq!((write(q, &hw, 10, 1, 0, 1), read(q, &hw, 10, 1).map(|_| ())), (refused, refused));
    assert_eq!((q.flush(&hw, 7), q.discard(&hw, 7, 0, &[(8, 8)], true)), (refused, refused));
    assert!(q.idle() && hw.starts.load(Ordering::SeqCst) == 0);
    let mut b = pattern(20, 1, 1);
    // SAFETY: `b` outlives the wait below.
    let t = unsafe { q.enqueue_only(&hw, &BlockRequest::rw(true, 20, 1, 7), b.as_mut_ptr(), u64::MAX) }.unwrap();
    azos_sync::waitqueue::set_caller_tid(34);
    assert_eq!(q.wait(&hw, t), Outcome::Ok);
    assert_eq!(write(q, &hw, 10, 1, 0, 1), Ok(()));
    azos_sync::waitqueue::set_caller_tid(u32::MAX);
}

/// Canary `queue-bind-overwrite-canary`: the second device replaces the first.
#[test]
fn second_bind_is_refused() {
    let first: &'static Fake = Box::leak(Box::new(Fake::new(256, 8, 3)));
    let second: &'static Fake = Box::leak(Box::new(Fake::new(512, 8, 3)));
    let slot = azos_sync::SpinLock::new(None);
    assert_eq!(bind_in(&slot, Bound::Host(first)), Ok(()));
    assert_eq!(bind_in(&slot, Bound::Host(second)), Err(AlreadyBound));
    assert_eq!(bind_in(&slot, Bound::Host(first)), Err(AlreadyBound), "the same device is not a rebind either");
    let held = (*slot.lock()).expect("the first device stays bound");
    let Bound::Host(h) = held else { panic!("not the host device") };
    assert!(core::ptr::addr_eq(h, first), "the first device is still the bound one");
    assert!(!core::ptr::addr_eq(h, second));
}

/// The only test that binds the global queue. `write_run` puts one flush ahead of the data.
#[test]
fn blkdev_over_a_bound_device_is_the_synchronous_facade_of_the_queue() {
    let hw: &'static Fake = Box::leak(Box::new(Fake::new(256, 8, 3)));
    assert!(crate::queue::bound().is_none());
    assert_eq!(crate::queue::bind(crate::queue::Bound::Host(hw)), Ok(()));
    // No owner source registered yet: the kernel's.
    assert_eq!(crate::blkdev::init(), Ok(()));
    assert_eq!(crate::blkdev::capacity_sectors(), 256);
    let data = pattern(30, 20, 8);
    crate::blkdev::write(30, 20, &data).unwrap();
    let mut back = vec![0u8; 20 * SECTOR];
    crate::blkdev::read(30, 20, &mut back).unwrap();
    assert_eq!(back, data);
    // One sector of a 4 KiB disk goes through the block that holds it.
    hw.block_shift.store(12, Ordering::SeqCst);
    let mut one = [0u8; SECTOR];
    crate::blkdev::read(33, 1, &mut one).unwrap();
    assert_eq!(one[..], data[3 * SECTOR..4 * SECTOR]);
    let last = hw.log().last().unwrap().clone();
    assert_eq!((crate::blkdev::block_shift(), last.lba, last.sectors), (12, 32, 8));
    crate::blkdev::write(33, 1, &one).unwrap();
    assert_eq!(hw.medium(30, 20), data);
    for (write, sector, count) in [(true, 32, 8), (true, 33, 1), (false, 33, 1)] {
        let mut b = [0u8; 8 * SECTOR];
        // SAFETY: refused, so nothing keeps `b`.
        let r = unsafe { crate::blkdev::submit_raw(crate::registry::Disk::Boot, 7, write, sector, count, b.as_mut_ptr(), 0) };
        assert_eq!(r.err(), Some(crate::blkdev::Unqueued::Never), "queued without a claim or a whole block: {write} {sector}+{count}");
    }
    hw.block_shift.store(9, Ordering::SeqCst);
    // A source that answers "no Domain" is the kernel too. One that names a Domain is used.
    crate::blkdev::set_owner_source(|| 0);
    crate::blkdev::read(30, 1, &mut back[..SECTOR]).unwrap();
    crate::blkdev::set_owner_source(|| 0x0002_0007);
    crate::blkdev::read(30, 1, &mut back[..SECTOR]).unwrap();
    assert_eq!(hw.durable(30, 20), vec![0u8; 20 * SECTOR], "a plain write is not durable until flushed");
    // The epoch rule in one call: one flush, then the data.
    let before = hw.events().len();
    crate::blkdev::write_run(100, 8, &pattern(100, 8, 1), true, false).unwrap();
    let ev: Vec<Ev> = hw.events()[before..].to_vec();
    assert_eq!(ev, vec![Ev::Start(HwOp::Flush), Ev::Done(HwOp::Flush), Ev::Start(HwOp::Write), Ev::Done(HwOp::Write)]);
    assert_eq!(hw.durable(30, 20), data, "the flush ahead of the run made the earlier write durable");
    assert_eq!(hw.durable(100, 8), vec![0u8; 8 * SECTOR], "the run itself is only cached");
    assert_eq!(crate::blkdev::flush(), Ok(()));
    assert_eq!(hw.durable(100, 8), pattern(100, 8, 1));
    *hw.flush_status.lock().unwrap() = HwStatus::Unsupported;
    assert_eq!(crate::blkdev::flush(), Err(azos_drv_api::block::FlushError::Unsupported));
    *hw.flush_status.lock().unwrap() = HwStatus::Io;
    assert_eq!(crate::blkdev::flush(), Err(azos_drv_api::block::FlushError::Io));
    let r = crate::blkdev::write_run(100, 8, &pattern(100, 8, 1), true, false);
    assert_eq!(r, Err(azos_drv_api::block::BlockError::PreFlush), "a failed flush: no write");
    *hw.flush_status.lock().unwrap() = HwStatus::Ok;
    // PREFLUSH + FUA, durable at once, on a device whose FUA is native (BLK_FUA is on in this configuration).
    assert_eq!(crate::blkdev::fua_commit(), azos_limits::BLK_FUA);
    if azos_limits::BLK_FUA {
        let before = hw.events().len();
        crate::blkdev::write_run(110, 4, &pattern(110, 4, 5), true, true).unwrap();
        let ev: Vec<Ev> = hw.events()[before..].to_vec();
        assert_eq!(ev, vec![Ev::Start(HwOp::Flush), Ev::Done(HwOp::Flush), Ev::Start(HwOp::Write), Ev::Done(HwOp::Write)]);
        assert!(hw.log().last().unwrap().fua);
        assert_eq!(hw.durable(110, 4), pattern(110, 4, 5), "FUA: stable when the call returns");
    }
    if crate::blkdev::DISCARD {
        crate::blkdev::discard(&[(30, 4), (40, 4)]).unwrap();
        assert_eq!(hw.medium(30, 4), vec![0u8; 4 * SECTOR]);
        *hw.discard_status.lock().unwrap() = HwStatus::Unsupported;
        assert_eq!(crate::blkdev::discard(&[(30, 4)]), Err(crate::blkdev::DiscardError::Unsupported));
        *hw.discard_status.lock().unwrap() = HwStatus::Io;
        assert_eq!(crate::blkdev::discard(&[(30, 4)]), Err(crate::blkdev::DiscardError::Io));
        assert_eq!(crate::blkdev::discard(&[]), Ok(()));
        *hw.discard_status.lock().unwrap() = HwStatus::Ok;
        // Canary: `Queued` ignores `req.sector` of a discard, so sectors 0..4 are zeroed and 10..14 are not.
        crate::blkdev::write(0, 4, &pattern(0, 4, 3)).unwrap();
        crate::blkdev::write(10, 4, &pattern(10, 4, 4)).unwrap();
        let mut part = azos_drv_api::block::Part::new(crate::blkdev::Boot::observed(), 10, 20).unwrap();
        azos_drv_api::block::BlockDev::discard(&mut part, &[(0, 4)]).unwrap();
        assert_eq!(hw.medium(10, 4), vec![0u8; 4 * SECTOR], "the partition's sectors are discarded");
        assert_eq!(hw.medium(0, 4), pattern(0, 4, 3), "the disk's first sectors are not");
    }
    // BLK_DISCARD off refuses every discard behind the facade, and none reaches the hardware queue.
    if !crate::blkdev::DISCARD {
        let before = hw.events().len();
        let mut part = azos_drv_api::block::Part::new(crate::blkdev::Boot::observed(), 10, 20).unwrap();
        assert_eq!(
            azos_drv_api::block::BlockDev::discard(&mut part, &[(0, 4)]),
            Err(azos_drv_api::block::BlockError::Unsupported)
        );
        assert_eq!(hw.events().len(), before, "no discard command was started");
    }
    assert!(crate::blkdev::write(300, 1, &[0u8; SECTOR]).is_err(), "past the medium");
    use azos_drv_api::block::BlockError;
    assert_eq!(crate::blkdev::read_raw(crate::registry::Disk::Boot, 300, 1, &mut [0u8; SECTOR]), Err(BlockError::Invalid));
    hw.fail_read_medium.store(true, Ordering::SeqCst);
    assert_eq!(crate::blkdev::read_raw(crate::registry::Disk::Boot, 30, 1, &mut [0u8; SECTOR]), Err(BlockError::Medium));
    hw.fail_read_medium.store(true, Ordering::SeqCst);
    assert!(crate::blkdev::read(30, 20, &mut back).is_err(), "a failed read reaches the caller");
    let mut sector = [0u8; SECTOR];
    // SAFETY: `sector` is one sector and outlives the ticket, which is collected below.
    let t = unsafe { crate::blkdev::submit_raw(crate::registry::Disk::Boot, 7, false, 40, 1, sector.as_mut_ptr(), 0) }.expect("a free slot");
    hw.fail_read_medium.store(true, Ordering::SeqCst);
    assert_eq!(crate::blkdev::wait_raw(t), Err(BlockError::Medium), "the queued form keeps the status");
    // A hart's queue with no free slot says so, and takes a request again once one is collected.
    let raw = |b: &mut [u8; SECTOR]| {
        // SAFETY: as above.
        unsafe { crate::blkdev::submit_raw(crate::registry::Disk::Boot, 7, false, 40, 1, b.as_mut_ptr(), 0) }
    };
    let mut bufs = vec![[0u8; SECTOR]; 256];
    let mut tickets = Vec::new();
    let why = bufs.iter_mut().find_map(|b| raw(b).map(|t| tickets.push(t)).err());
    assert_eq!(why, Some(crate::blkdev::Unqueued::Full));
    assert!(!crate::blkdev::raw_has_room(crate::registry::Disk::Boot));
    assert_eq!(crate::blkdev::wait_raw(tickets.remove(0)), Ok(()));
    assert!(crate::blkdev::raw_has_room(crate::registry::Disk::Boot));
    tickets.push(raw(&mut sector).expect("the slot that was collected"));
    for t in tickets {
        assert_eq!(crate::blkdev::wait_raw(t), Ok(()));
    }
    // A start-by time already behind, and one far ahead.
    for (start_by, want) in [(1, Err(BlockError::Deadline)), (u64::MAX, Ok(()))] {
        let starts = hw.starts.load(Ordering::SeqCst);
        // SAFETY: as above.
        let t = unsafe { crate::blkdev::submit_raw(crate::registry::Disk::Boot, 7, false, 40, 1, sector.as_mut_ptr(), start_by) }.expect("a free slot");
        assert_eq!(crate::blkdev::wait_raw(t), want);
        assert_eq!(hw.starts.load(Ordering::SeqCst) - starts, want.is_ok() as usize, "start by {start_by}");
    }

    // A real-time task is refused before any request or class exists, in every build. Canary: skip `rt_io_check` in an entry and its count and its error stay behind.
    static REFUSE: AtomicBool = AtomicBool::new(false);
    static ASKED: Mutex<Vec<(u8, u64)>> = Mutex::new(Vec::new());
    crate::blkdev::set_rt_io_refusal(|op, sector| {
        ASKED.lock().unwrap().push((op, sector));
        REFUSE.load(Ordering::SeqCst)
    });
    set_serving_record(true);
    crate::blkdev::set_owner_source(|| 0);
    let entries: [(&dyn Fn() -> bool, u8); 6] = [
        (&|| crate::blkdev::read(30, 1, &mut [0u8; SECTOR]).is_err(), crate::blkdev::RT_OP_READ),
        (&|| crate::blkdev::read_quiet(30, 1, &mut [0u8; SECTOR]).is_err(), crate::blkdev::RT_OP_READ),
        (&|| crate::blkdev::write(30, 1, &[0u8; SECTOR]).is_err(), crate::blkdev::RT_OP_WRITE),
        (&|| crate::blkdev::write_quiet(30, 1, &[0u8; SECTOR]).is_err(), crate::blkdev::RT_OP_WRITE),
        (&|| crate::blkdev::write_run(30, 1, &[0u8; SECTOR], false, false).is_err(), crate::blkdev::RT_OP_WRITE),
        (&|| crate::blkdev::flush().is_err(), crate::blkdev::RT_OP_FLUSH),
    ];
    for (n, (entry, op)) in entries.iter().enumerate() {
        REFUSE.store(false, Ordering::SeqCst);
        assert!(!entry(), "facade entry {n} fails when nobody is refused");
        REFUSE.store(true, Ordering::SeqCst);
        let (events, refused, asked) = (hw.events().len(), crate::blkdev::rt_io_refused(), ASKED.lock().unwrap().len());
        assert!(entry(), "facade entry {n} did not run the RT check");
        assert_eq!(crate::blkdev::rt_io_refused(), refused + 1, "entry {n}: the refusal is counted");
        assert_eq!(hw.events().len(), events, "entry {n}: a refused task starts no command");
        assert_eq!(ASKED.lock().unwrap()[asked], (*op, 30 * (*op != crate::blkdev::RT_OP_FLUSH) as u64), "entry {n}: the hook is told the op and sector");
    }
    let mut part = azos_drv_api::block::Part::new(crate::blkdev::Boot::observed(), 10, 20).unwrap();
    assert_eq!(azos_drv_api::block::BlockDev::read(&mut part, 0, &mut [0u8; SECTOR]), Err(azos_drv_api::block::BlockError::Refused));
    let mut raw = [0u8; SECTOR];
    // SAFETY: `raw` is one sector and outlives the ticket, which is collected below.
    if let Ok(t) = unsafe { crate::blkdev::submit_raw(crate::registry::Disk::Boot, 7, false, 40, 1, raw.as_mut_ptr(), 0) } {
        assert_eq!(crate::blkdev::wait_raw(t), Err(azos_drv_api::block::BlockError::Refused), "the wait of a refused task fails");
        assert_eq!(ASKED.lock().unwrap().last().unwrap().0, crate::blkdev::RT_OP_WAIT);
        REFUSE.store(false, Ordering::SeqCst);
        crate::blkdev::wait_raw(t).unwrap();
    }
    REFUSE.store(false, Ordering::SeqCst);
    set_serving_record(false);
    data_disks_are_reached_by_guid_and_die_alone();
    the_disk_the_loader_booted_from_is_the_only_one_taken(hw);
}

/// The first three sectors of a disk of 256: a GPT of one entry, sectors 40 to 99, with this GUID. Header on sector 1, its array on sector 2.
fn gpt_of(guid: &[u8; 16]) -> Vec<u8> {
    use azos_drv_api::partition::crc32_update;
    let mut gpt = vec![0u8; 3 * SECTOR];
    gpt[446 + 4] = 0xEE;
    gpt[510..512].copy_from_slice(&[0x55, 0xAA]);
    let e = 2 * SECTOR;
    gpt[e..e + 16].fill(0x11);
    gpt[e + 16..e + 32].copy_from_slice(guid);
    gpt[e + 32..e + 40].copy_from_slice(&40u64.to_le_bytes());
    gpt[e + 40..e + 48].copy_from_slice(&99u64.to_le_bytes());
    let crc = crc32_update(0, &gpt[e..e + 128]);
    let h = &mut gpt[SECTOR..2 * SECTOR];
    h[..8].copy_from_slice(b"EFI PART");
    h[12..16].copy_from_slice(&92u32.to_le_bytes());
    for (at, v) in [(24, 1u64), (32, 255), (40, 34), (48, 200), (72, 2)] {
        h[at..at + 8].copy_from_slice(&v.to_le_bytes());
    }
    for (at, v) in [(80, 1u32), (84, 128), (88, crc)] {
        h[at..at + 4].copy_from_slice(&v.to_le_bytes());
    }
    let crc = crc32_update(0, &h[..92]);
    h[16..20].copy_from_slice(&crc.to_le_bytes());
    gpt
}

/// A disk with that table on it.
fn disk_with(guid: &[u8; 16]) -> &'static Fake {
    let hw: &'static Fake = Box::leak(Box::new(Fake::new(256, 8, 3)));
    {
        let mut g = hw.inner.lock().unwrap();
        let gpt = gpt_of(guid);
        g.cache[..gpt.len()].copy_from_slice(&gpt);
    }
    hw
}

/// Part of the test below, which owns the hooks of `blkdev`. Two data disks: each partition is reached by its own GUID, one that dies takes only its own names with it, and its place
/// is free once the last request to it was collected.
/// Canaries: `data-disk-shared-queue-canary` (the live disk answers `NoDevice` with the dead one), `data-disk-any-life-canary` (a volume follows the place to the next disk). Mutation: `free` without `idle`
/// (the place is given away under a queued request). Mutants `data-disk-next-in-place`, `data-disk-place-in-use`, `data-disk-held-is-full`, `data-disk-waits-for-nobody`.
fn data_disks_are_reached_by_guid_and_die_alone() {
    use crate::blkdev::{raw_max_sectors, read_raw, submit_raw, wait_raw, write_raw, Medium};
    use crate::data_disks::{self, AddError};
    use crate::queue::Bound;
    use crate::registry::{resolve, Disk, Miss, DATA_DISKS};
    use azos_devif::block::badge_of_guid;
    use azos_drv_api::block::{BlockDev, BlockError, BOOT_DISK};
    if DATA_DISKS < 2 {
        return;
    }
    let (a, b) = ([0xA1u8; 16], [0xB2u8; 16]);
    let (one, two) = (disk_with(&a), disk_with(&b));
    // No table, no name: not driven.
    let blank: &'static Fake = Box::leak(Box::new(Fake::new(256, 8, 3)));
    assert_eq!(data_disks::add(Bound::Host(blank)), Err(AddError::Nameless));
    // Found in the other order than their names.
    data_disks::add(Bound::Host(two)).unwrap();
    data_disks::add(Bound::Host(one)).unwrap();
    let at = |g: &[u8; 16], rel| resolve(badge_of_guid(g), rel, 1);
    let (disk_a, lba) = at(&a, 3).unwrap();
    assert_eq!(lba, 43);
    let (disk_b, _) = at(&b, 3).unwrap();
    assert_ne!(disk_a, disk_b);
    write_raw(disk_a, lba, 1, &pattern(lba, 1, 5)).unwrap();
    assert_eq!(one.medium(lba, 1), pattern(lba, 1, 5));
    assert_eq!(two.medium(lba, 1), vec![0; SECTOR], "the write went to another disk");

    assert!(data_disks::flush_all());
    assert!([one, two].iter().all(|d| d.last_call.load(Ordering::SeqCst)), "a disk may hold the power-off up");
    assert_eq!(one.durable(lba, 1), pattern(lba, 1, 5));

    room::data_disk_slot_wakes(disk_a, disk_b);

    // One request waits in `one`'s queue when it dies.
    let mut buf = [0u8; SECTOR];
    // SAFETY: `buf` is one sector and outlives the ticket, which is collected below.
    let t = unsafe { submit_raw(disk_a, 7, false, lba, 1, buf.as_mut_ptr(), 0) }.unwrap();
    one.dead.store(true, Ordering::SeqCst);
    assert_eq!(read_raw(disk_a, lba, 1, &mut [0; SECTOR]), Err(BlockError::NoDevice));
    assert_eq!(at(&a, 3), Err(Miss::Gone), "its name outlived it");
    assert_eq!(read_raw(disk_b, 40, 1, &mut [0; SECTOR]), Ok(()), "the other disk went with it");
    assert!(at(&b, 0).is_ok());
    for _ in 0..DATA_DISKS - 2 {
        let more = disk_with(&std::array::from_fn(|i| (one.starts.load(Ordering::SeqCst) + i) as u8));
        let _ = data_disks::add(Bound::Host(more));
    }
    assert!(!data_disks::room(), "a place with a request out was given away");
    assert_eq!(wait_raw(t), Err(BlockError::NoDevice), "the request ends");
    assert!(data_disks::room());
    // The same disk, back.
    one.dead.store(false, Ordering::SeqCst);
    data_disks::add(Bound::Host(one)).unwrap();
    let (disk_a, lba) = at(&a, 3).unwrap();
    read_raw(disk_a, lba, 1, &mut buf).unwrap();
    assert_eq!(buf[..], pattern(lba, 1, 5)[..]);

    // A volume on it holds the disk, not its place: another disk there is not written.
    let mut vol = Medium::of(disk_a).unwrap();
    assert_eq!((vol.geometry().sectors, vol.medium_start()), (256, None), "its sectors are not the boot disk's");
    vol.write(50, &pattern(50, 1, 9)).unwrap();
    vol.flush().unwrap();
    assert_eq!(one.medium(50, 1), pattern(50, 1, 9));
    data_disks::device_gone(Bound::Host(one));
    let c = [0xC3u8; 16];
    let three = disk_with(&c);
    // A USB disk is one too.
    data_disks::add(Bound::Usb(three)).unwrap();
    let disk_c = at(&c, 0).unwrap().0;
    let place = |d: Disk| if let Disk::Data(l) = d { l } else { panic!("the boot disk") };
    assert_eq!(place(disk_c).n, place(disk_a).n, "the premise: the same place");
    assert_eq!(vol.write(50, &pattern(50, 1, 9)), Err(BlockError::NoDevice), "a volume wrote to another disk");
    // Nor by a request that found its disk before the other one came.
    assert_eq!(write_raw(disk_a, 50, 1, &pattern(50, 1, 9)), Err(BlockError::NoDevice), "a request went to the next disk in the place");
    assert_eq!(read_raw(disk_a, 50, 1, &mut buf), Err(BlockError::NoDevice));
    // SAFETY: nothing is queued.
    assert!(unsafe { submit_raw(disk_a, 7, true, 50, 1, buf.as_mut_ptr(), 0) }.is_err());
    assert!(raw_max_sectors(disk_a).is_none() && Medium::of(disk_a).is_none());
    assert_eq!(three.medium(50, 1), vec![0; SECTOR]);
    assert_eq!(vol.geometry().sectors, 0);
    let next = Medium::of(disk_c).unwrap();
    let (was, is) = (vol.disk_start().unwrap(), next.disk_start().unwrap());
    assert_eq!((was.1, is.1), (0, 0));
    assert!(was.0 != is.0 && was.0 != BOOT_DISK && is.0 != BOOT_DISK, "two disks have one number");
    assert_eq!(Medium::of(Disk::Boot).unwrap().disk_start(), Medium::of(Disk::Boot).unwrap().medium_start().map(|s| (BOOT_DISK, s)));
    assert!(Medium::of(Disk::Boot).unwrap().medium_start().is_some(), "a swap file on the boot disk has no sectors");
    assert!(Medium::of(disk_c).unwrap().read(50, &mut buf).is_ok(), "the new disk ended with the old one's volume");
    data_disks::device_gone(Bound::Usb(one));
    assert!(at(&c, 0).is_ok(), "another disk of its kind went");
    // Whoever is at a disk when it goes keeps its place from the next one.
    let late = data_disks::of(place(disk_c)).unwrap();
    data_disks::device_gone(Bound::Usb(three));
    assert!(at(&c, 0).is_err());
    assert!(!data_disks::room(), "the place of a disk somebody is at was given away");
    assert_eq!(late.q.write(late.hw, 7, 50, 1, 0, &pattern(50, 1, 9)).map_err(BlockError::from), Err(BlockError::NoDevice));
    assert_eq!(three.medium(50, 1), vec![0; SECTOR], "written after it was gone");
    // The next stick waits for the place, not for ever, and only when somebody is about to leave one.
    let d = [0xD4u8; 16];
    let next_stick = Bound::Usb(disk_with(&d));
    let mut naps = 0;
    assert_eq!(data_disks::add_waiting(next_stick, 3, || naps += 1), Err(AddError::Held));
    assert_eq!(naps, 3);
    let mut late = Some(late);
    data_disks::add_waiting(next_stick, 3, || drop(late.take())).expect("its place came free after the first look");
    assert!(at(&d, 0).is_ok());
    let one_more = Bound::Host(disk_with(&[0xE5; 16]));
    assert_eq!(data_disks::add_waiting(one_more, 3, || panic!("nobody is leaving")), Err(AddError::Full));
    data_disks::device_gone(next_stick);
    assert!(data_disks::room());
    a_blank_disk_is_written_on_a_persons_word_alone();
}

/// Part of the test above, for its hooks. An installer's disk: one with nothing on it that says which it is, only after the person's yes to
/// that question, only that one, and closed again when its table names partitions or the task that asked ends. A used one is erased first.
/// Canaries: `install-open-unasked-canary` (it is open before the answer), `install-any-disk-canary` (a disk with data is offered as blank),
/// `install-open-outlives-holder-canary`, `install-twin-named-canary` (a GUID the disk beside it has is taken).
/// Mutation: `answer` without looking at the number (an old yes opens the new one).
/// Canary `install-erase-mounted-canary` (a volume comes to be on a disk under the zeros).
/// Mutants `install-open-not-looked-at`, `install-open-any-stick`, `install-write-any-stick`, `install-next-disk-used`, `install-yes-never-ends`, `install-open-yes-never-ends`, `install-pulled-disk-open`, `install-erase-any-stick`, `install-erase-any-size`, `install-erase-looks-once`.
/// `take_to_erase` without `held` (a volume's disk is wiped under it); `answer` that erases itself (the disk's own server waits for it); `erase` without `withdraw` (the old partition still has a name).
fn a_blank_disk_is_written_on_a_persons_word_alone() {
    use crate::blkdev::{write_raw, Medium};
    use crate::data_disks::{self, AddError};
    use crate::install::{self, answer, answered, ask, erase_due, holder_gone, named, number, offered, open_due, Answer, Erase, Why};
    use crate::queue::Bound;
    use crate::registry::{find, resolve, sectors, Miss};
    use azos_devif::block::{badge_of_guid, INSTALL_TARGET};
    use azos_drv_api::block::{DiskId, DiskPath};
    use azos_drv_api::partition::crc32_update;
    if !install::ON {
        return;
    }
    install::reset_for_tests();
    const N: u64 = 4096;
    const ME: u32 = 7;
    /// When each question ends.
    const END: u64 = 1000;
    let name = |serial: &[u8; 20]| DiskName { path: DiskPath::Pci { function: 0x20, port: None }, id: DiskId::serial(serial).unwrap() };
    let disk = |name: Option<DiskName>| -> &'static Fake { Box::leak(Box::new(Fake { name, ..Fake::new(N, 8, 3) })) };
    let table = |guid: &[u8; 16]| {
        let mut gpt = gpt_of(guid);
        let h = &mut gpt[SECTOR..2 * SECTOR];
        for (o, v) in [(32, N - 1), (48, N - 34)] {
            h[o..o + 8].copy_from_slice(&v.to_le_bytes());
        }
        h[16..20].fill(0);
        let crc = crc32_update(0, &h[..92]);
        h[16..20].copy_from_slice(&crc.to_le_bytes());
        gpt
    };
    // The one disk listed, asked for.
    let asked = |erase: bool| ask(number(&offered(0, erase).unwrap().name).unwrap(), erase, ME).unwrap().question;

    assert_eq!(data_disks::add(Bound::Host(disk(None))), Err(AddError::Nameless), "it does not say which it is");
    let new = disk(Some(name(b"  S5XX1234          ")));
    data_disks::add(Bound::Host(new)).unwrap();
    let seen = offered(0, false).unwrap();
    assert_eq!((seen.name.id.to_string(), seen.sectors), ("serial S5XX1234".into(), N));
    assert_eq!((offered(1, false), offered(0, true)), (None, None));
    let digest = number(&seen.name).unwrap();
    assert_eq!((ask(1, false, ME), ask(digest, true, ME)), (Err(Why::NoDisk), Err(Why::NoDisk)));
    assert_eq!(resolve(INSTALL_TARGET, 0, 1), Err(Miss::Closed));
    let first = asked(false);
    assert_eq!((answered(), ask(digest, false, ME)), (Answer::Waiting, Err(Why::Busy)));
    assert_eq!(resolve(INSTALL_TARGET, 0, 1), Err(Miss::Closed), "written before the answer");
    answer(first, false, END);
    answer(first, true, END);
    assert_eq!((answered(), sectors(INSTALL_TARGET)), (Answer::Refused, Err(Miss::Closed)), "a late yes");

    // Another disk comes to the place of the one on the screen.
    let second = asked(false);
    answer(first, true, END);
    assert_eq!(answered(), Answer::Waiting, "the yes to an earlier question");
    data_disks::device_gone(Bound::Host(new));
    let other = disk(Some(name(b"OTHER               ")));
    data_disks::add(Bound::Host(other)).unwrap();
    assert!(!answer(second, true, END), "there is nothing left to do for the one that asked");
    assert_eq!((answered(), resolve(INSTALL_TARGET, 0, 1)), (Answer::NotDone, Err(Miss::Closed)));

    // The yes opens nothing by itself: the one that asked looks at the disk again, and no other task.
    let opened = || open_due(ME, END - 1).map(|(_, open)| open);
    assert_eq!(opened(), None);
    let before = other.starts.load(Ordering::SeqCst);
    assert!(answer(asked(false), true, END));
    assert_eq!((open_due(ME + 1, 0), answered(), sectors(INSTALL_TARGET)), (None, Answer::Waiting, Err(Miss::Closed)));
    let heard = other.starts.load(Ordering::SeqCst);
    assert_eq!((opened(), answered(), sectors(INSTALL_TARGET)), (Some(true), Answer::Open, Ok(N)));
    assert!(before < heard && heard < other.starts.load(Ordering::SeqCst), "it was not read again after the answer");
    // Another stick in the same device once it is open: no request reaches it.
    *other.now.lock().unwrap() = Some((Some(name(b"SWAPPED             ")), N));
    assert_eq!((answered(), resolve(INSTALL_TARGET, 0, 1), named()), (Answer::NotDone, Err(Miss::Gone), Err(Why::Closed)));
    *other.now.lock().unwrap() = None;
    assert!(holder_gone(ME));
    // Between the question and the write: another by its name, another by its size, and this one with something on it.
    for (name, sectors) in [(Some(name(b"SWAPPED             ")), N), (other.name(), N - 8)] {
        answer(asked(false), true, END);
        *other.now.lock().unwrap() = Some((name, sectors));
        assert_eq!(opened(), Some(false), "a disk nobody was asked about is open");
        *other.now.lock().unwrap() = None;
        assert_eq!((answered(), resolve(INSTALL_TARGET, 0, 1)), (Answer::NotDone, Err(Miss::Closed)));
        assert!(offered(0, false).is_some(), "the disk that was asked about is a used one");
    }
    // The same disk, pulled and put back: once it is open, and before the yes is acted on.
    let pulled = || other.arrivals.fetch_add(1, Ordering::SeqCst);
    answer(asked(false), true, END);
    assert_eq!((opened(), answered()), (Some(true), Answer::Open));
    pulled();
    assert_eq!((answered(), resolve(INSTALL_TARGET, 0, 1), named()), (Answer::NotDone, Err(Miss::Gone), Err(Why::Closed)));
    answer(asked(false), true, END);
    pulled();
    assert_eq!((opened(), resolve(INSTALL_TARGET, 0, 1)), (Some(false), Err(Miss::Closed)), "nobody saw it all the time");
    // A write that a reset cut is sent again to the disk that was opened, and to no other. One that was resolved before that disk left is not sent at all.
    let there: &'static Fake = other;
    let starts = || there.starts.load(Ordering::SeqCst);
    let comes = || Some(Box::new(move || { there.arrivals.fetch_add(1, Ordering::SeqCst); }) as Box<dyn FnOnce() + Send>);
    answer(asked(false), true, END);
    assert_eq!(opened(), Some(true));
    let (at, lba) = resolve(INSTALL_TARGET, 0, 1).unwrap();
    let before = starts();
    there.abandon.store(true, Ordering::SeqCst);
    assert_eq!((write_raw(at, lba, 1, &[0; SECTOR]), starts()), (Ok(()), before + 2), "the disk was there all the time");
    there.abandon.store(true, Ordering::SeqCst);
    *there.on_start.lock().unwrap() = comes();
    assert_eq!((write_raw(at, lba, 1, &[0; SECTOR]), starts()), (Err(BlockError::Io), before + 3), "sent again to the disk that came");
    assert_eq!((write_raw(at, lba, 1, &[0; SECTOR]), starts()), (Err(BlockError::Io), before + 3), "sent to it at all");
    assert_eq!(answered(), Answer::NotDone);
    // The time of the question is over.
    answer(asked(false), true, END);
    assert_eq!((open_due(ME, END).map(|(_, open)| open), answered()), (Some(false), Answer::NotDone), "an old yes");
    assert!(offered(0, false).is_some(), "the disk of an old yes is a used one");

    answer(asked(false), true, END);
    other.inner.lock().unwrap().cache[(N as usize - 1) * SECTOR] = 1;
    assert_eq!((opened(), answered()), (Some(false), Answer::NotDone), "written over though it is not blank");
    assert_eq!((offered(0, false), offered(0, true).is_some()), (None, true));
    // Emptied, and found so when it is put in again.
    other.inner.lock().unwrap().cache.fill(0);
    data_disks::device_gone(Bound::Host(other));
    data_disks::add(Bound::Host(other)).unwrap();
    // Another disk has the place by the time the yes is acted on: it is not the one that is called used.
    answer(asked(false), true, END);
    data_disks::device_gone(Bound::Host(other));
    let third = disk(Some(name(b"THIRD               ")));
    data_disks::add(Bound::Host(third)).unwrap();
    assert_eq!((opened(), offered(0, false).map(|b| b.name)), (Some(false), third.name));
    data_disks::device_gone(Bound::Host(third));
    data_disks::add(Bound::Host(other)).unwrap();

    // It ends with the task that asked, asked or open.
    asked(false);
    assert!(!holder_gone(ME + 1) && holder_gone(ME));
    assert_eq!(answered(), Answer::None);
    answer(asked(false), true, END);
    assert_eq!((holder_gone(ME), opened()), (true, None), "a yes nobody is left to act on");
    answer(asked(false), true, END);
    assert_eq!((opened(), answered()), (Some(true), Answer::Open));
    assert!(holder_gone(ME));
    assert_eq!(sectors(INSTALL_TARGET), Err(Miss::Closed), "open to whoever has the right next");

    // Written, with a GUID the disk beside it has, then with one of its own.
    answer(asked(false), true, END);
    assert_eq!((opened(), sectors(INSTALL_TARGET), named()), (Some(true), Ok(N), Err(Why::Table)));
    *other.flush_status.lock().unwrap() = HwStatus::Io;
    assert_eq!((named(), answered()), (Err(Why::Lost), Answer::Open), "an installer took a failed flush for a durable image");
    *other.flush_status.lock().unwrap() = HwStatus::Ok;
    assert_eq!(resolve(INSTALL_TARGET, N - 1, 2), Err(Miss::Range));
    let (at, lba) = resolve(INSTALL_TARGET, 0, 3).unwrap();
    let taken = [0xB2u8; 16];
    assert!(find(&taken).is_some_and(|f| f.0 != at), "the premise: a named partition of another disk");
    write_raw(at, lba, 3, &table(&taken)).unwrap();
    assert_eq!((named(), answered()), (Err(Why::Twin), Answer::Open));
    let guid = [0xE5u8; 16];
    write_raw(at, lba, 3, &table(&guid)).unwrap();
    assert_eq!(named(), Ok(1));
    assert_eq!((answered(), sectors(INSTALL_TARGET), offered(0, false)), (Answer::None, Err(Miss::Closed), None), "it stayed open");
    assert_eq!(resolve(badge_of_guid(&guid), 0, 1), Ok((at, 40)));

    // It is a used disk now: refused, until all of it may be erased, which is another question.
    let used = number(&offered(0, true).unwrap().name).unwrap();
    assert_eq!(ask(used, false, ME), Err(Why::Used));
    // The answer is heard by the task that reads the keyboards, which may be the one that serves this disk: it writes nothing. The one that asked does.
    let question = asked(true);
    let before = other.starts.load(Ordering::SeqCst);
    answer(question, true, END);
    assert_eq!((other.starts.load(Ordering::SeqCst), answered()), (before, Answer::Waiting), "the disk was written where the answer was heard");
    assert_eq!((erase_due(ME + 1, 0), holder_gone(ME)), (None, true), "a yes nobody is left to act on");
    assert_eq!((erase_due(ME, END - 1), answered()), (None, Answer::None));
    answer(asked(true), true, END);
    // No volume comes to be on it between the look at who uses it and the last zero.
    let mounted: &'static Mutex<Option<bool>> = Box::leak(Box::new(Mutex::new(None)));
    *other.on_start.lock().unwrap() = Some(Box::new(move || *mounted.lock().unwrap() = Some(Medium::of(at).is_some())));
    let done = erase_due(ME, END - 1).map(|(name, how)| (number(&name).unwrap(), how));
    assert_eq!((*mounted.lock().unwrap(), done), (Some(false), Some((used, Erase::Edges))), "a volume on a disk under the zeros");
    assert_eq!((answered(), sectors(INSTALL_TARGET)), (Answer::Erased(Erase::Edges), Err(Miss::Closed)), "one yes was enough to write");
    assert_eq!((find(&guid), other.medium(0, 3)), (None, vec![0; 3 * SECTOR]));
    assert_eq!((offered(0, true), offered(0, false).and_then(|b| number(&b.name))), (None, Some(used)));

    // The yes ends with its question, however late the one that asked comes for it.
    write_raw(at, lba, 3, &table(&guid)).unwrap();
    assert_eq!(ask(used, false, ME), Err(Why::Used), "blank when it was found, not when it was asked for");
    let writes = || other.medium(0, 3);
    let kept = writes();
    let came_to = |now: u64| erase_due(ME, now).map(|(_, how)| how);
    answer(asked(true), true, END);
    assert_eq!(came_to(END), Some(Erase::Failed), "an old yes");
    assert_eq!((answered(), writes() == kept), (Answer::NotDone, true));

    // Another stick in the same device: the place and the object are the ones that were asked about. By its name, then by its size.
    for (name, sectors) in [(Some(name(b"SWAPPED             ")), N), (other.name(), N - 8)] {
        answer(asked(true), true, END);
        *other.now.lock().unwrap() = Some((name, sectors));
        assert_eq!(came_to(END - 1), Some(Erase::Failed));
        *other.now.lock().unwrap() = None;
        assert_eq!((answered(), writes() == kept), (Answer::NotDone, true), "zeros over a disk nobody was asked about");
    }
    answer(asked(true), true, END);
    pulled();
    assert_eq!((came_to(END - 1), writes() == kept), (Some(Erase::Failed), true), "it was pulled after it was shown");
    // Pulled and put back before the question, and again after it: the second time is not taken for the first.
    other.unmet.store(true, Ordering::SeqCst);
    answer(asked(true), true, END);
    other.unmet.store(true, Ordering::SeqCst);
    assert_eq!((came_to(END - 1), writes() == kept), (Some(Erase::Failed), true), "a disk that came after the question");
    // It leaves between two writes: the rest is not written.
    answer(asked(true), true, END);
    let swapped: &'static Fake = other;
    *other.on_start.lock().unwrap() = Some(Box::new(move || *swapped.now.lock().unwrap() = Some((None, N))));
    let before = other.starts.load(Ordering::SeqCst);
    assert_eq!(came_to(END - 1), Some(Erase::Failed));
    *other.now.lock().unwrap() = None;
    // One run of 64 sectors, eight to a command.
    assert_eq!(other.starts.load(Ordering::SeqCst), before + 8);

    // Another comes under the first zeros, with the same name, and a reset ends them: neither they nor the rest go to it.
    write_raw(at, lba, 3, &table(&guid)).unwrap();
    answer(asked(true), true, END);
    there.abandon.store(true, Ordering::SeqCst);
    *there.on_start.lock().unwrap() = comes();
    let before = starts();
    assert_eq!((came_to(END - 1), starts()), (Some(Erase::Failed), before + 1));

    // One the kernel has a volume on is not erased.
    write_raw(at, lba, 3, &table(&guid)).unwrap();
    let _volume = Medium::of(at).unwrap();
    assert_eq!(ask(used, true, ME), Err(Why::Busy));
    data_disks::device_gone(Bound::Host(other));
    a_disk_that_erases_itself_is_not_believed();
}

/// Part of the test above, for its hooks. The disk's own erase counts only when what it held is gone; zeros go over the tables whatever it says.
/// It goes on without whoever asked, and over a power cut, and the disk is no blank one until it has ended.
/// Mutants `erase-own-believed`, `erase-own-begun-twice`, `erase-own-unfinished-ignored`, `erase-own-left-erasing`, `erase-own-no-zeros`, `install-yes-ends-midway`.
fn a_disk_that_erases_itself_is_not_believed() {
    use crate::data_disks;
    use crate::install::{answer, answered, ask, erase_due, holder_gone, number, offered, Answer, Erase, Why};
    use crate::queue::Bound;
    use azos_drv_api::block::{DiskId, DiskPath};
    const N: u64 = 4096;
    const ME: u32 = 9;
    const FAR: u64 = 2048;
    let name = DiskName { path: DiskPath::Pci { function: 0x28, port: None }, id: DiskId::serial(b"ERASES ITSELF       ").unwrap() };
    // A disk with something in every sector, found in the state `step`.
    let found = |step: EraseStep| -> &'static Fake {
        let d: &'static Fake = Box::leak(Box::new(Fake { name: Some(name), own: true, step: Mutex::new(Some(step)), ..Fake::new(N, 8, 3) }));
        for (s, b) in d.inner.lock().unwrap().cache.chunks_mut(SECTOR).enumerate() {
            b[..8].copy_from_slice(&(s as u64 + 1).to_le_bytes());
        }
        data_disks::add(Bound::Host(d)).unwrap();
        d
    };
    let says = |d: &Fake, step| *d.step.lock().unwrap() = Some(step);
    let cleared = |d: &Fake| d.inner.lock().unwrap().cache.fill(0xFF);
    // The time of the question is over from the second turn on: an erase that has begun goes on.
    let now = Cell::new(0);
    let yes = || {
        now.set(0);
        answer(ask(number(&offered(0, true).unwrap().name).unwrap(), true, ME).unwrap().question, true, 1)
    };
    let turn = || erase_due(ME, now.replace(1)).map(|(_, how)| how);
    let far = |d: &Fake| d.medium(FAR, 1)[..8] == (FAR + 1).to_le_bytes();
    let zeros = |d: &Fake| d.medium(0, 8) == vec![0; 8 * SECTOR] && d.medium(N - 8, 8) == vec![0; 8 * SECTOR];
    let gone = |d: &'static Fake| data_disks::device_gone(Bound::Host(d));

    let d = found(EraseStep::Idle);
    yes();
    assert_eq!((turn(), answered(), d.begun.load(Ordering::SeqCst)), (None, Answer::Erasing(0), 1));
    assert_eq!(ask(number(&name).unwrap(), true, ME), Err(Why::Busy));
    says(d, EraseStep::Running(0x4000));
    assert_eq!((erase_due(ME + 1, 0), answered()), (None, Answer::Erasing(0)), "another task's turn");
    assert_eq!((turn(), answered()), (None, Answer::Erasing(0x4000)));
    // It says nothing for a while.
    *d.step.lock().unwrap() = None;
    assert_eq!((turn(), answered()), (None, Answer::Erasing(0x4000)));
    cleared(d);
    says(d, EraseStep::Done);
    assert_eq!((turn(), answered(), zeros(d)), (Some(Erase::Whole), Answer::Erased(Erase::Whole), true));
    assert_eq!((offered(0, true), offered(0, false).map(|b| b.name)), (None, Some(name)));
    gone(d);

    // It says that it did, and what it held is still there.
    let d = found(EraseStep::Idle);
    yes();
    assert_eq!(turn(), None);
    says(d, EraseStep::Done);
    assert_eq!((turn(), far(d), zeros(d)), (Some(Erase::EdgesOnly), true, true), "a disk that lies was believed");
    gone(d);

    // It refuses, at once or in the middle.
    let d = found(EraseStep::Idle);
    d.refuses_erase.store(true, Ordering::SeqCst);
    yes();
    assert_eq!((turn(), zeros(d), d.given_up.load(Ordering::SeqCst)), (Some(Erase::EdgesOnly), true, 1));
    gone(d);
    let d = found(EraseStep::Idle);
    yes();
    assert_eq!(turn(), None);
    says(d, EraseStep::Failed);
    assert_eq!((turn(), zeros(d), d.given_up.load(Ordering::SeqCst)), (Some(Erase::EdgesOnly), true, 1));
    gone(d);

    // Whoever asked ends. The disk goes on, and the next one who asks waits for the same erase.
    let d = found(EraseStep::Idle);
    yes();
    assert_eq!(turn(), None);
    assert!(holder_gone(ME));
    assert_eq!((answered(), offered(0, false), offered(0, true).map(|b| b.name)), (Answer::None, None, Some(name)));
    yes();
    assert_eq!((turn(), d.begun.load(Ordering::SeqCst)), (None, 1), "begun again over itself");
    cleared(d);
    says(d, EraseStep::Done);
    assert_eq!((turn(), zeros(d)), (Some(Erase::EdgesOnly), true), "what it held was not known any more");
    gone(d);

    // The power went. It is found still at it, reading nothing.
    let d = found(EraseStep::Running(9));
    assert_eq!((offered(0, false), offered(0, true).map(|b| b.name)), (None, Some(name)), "a disk that erases itself was lost, or taken for a blank one");
    yes();
    assert_eq!((turn(), answered(), d.begun.load(Ordering::SeqCst)), (None, Answer::Erasing(9), 0));
    gone(d);
    assert_eq!((turn(), answered()), (Some(Erase::Failed), Answer::NotDone), "taken out in the middle");
}

/// Mutant `erase-own-waits-for-ever`.
#[test]
fn standing_erase_given_up() {
    use crate::own_erase::Patience;
    let quiet = azos_limits::BLK_ERASE_QUIET_MIN as u64 * 60_000;
    let mut p = Patience::new(0, 0);
    assert!(p.hears(Some(0), quiet - 1));
    assert!(p.hears(Some(1), quiet), "a step forward");
    assert!(p.hears(None, 2 * quiet - 1));
    assert!(!p.hears(Some(1), 2 * quiet), "it stood still");
}

/// Part of the test above, which owns the bound disk.
/// Mutants `boot-part-why-one-copy`, `boot-part-why-unasked-lost`.
/// Canaries: `boot-part-any-disk-canary` takes a disk without the partition, `boot-part-first-copy-canary` the first of two that have it.
fn the_disk_the_loader_booted_from_is_the_only_one_taken(hw: &'static Fake) {
    use crate::boot_part::{self, ask, ask_queue, virtio_blk_wants, why_absent, worth_asking, Absent, Boot, Found, Named};
    use crate::{blkdev, queue};
    use azos_drv_api::partition::{crc32_update, guid_from_text};
    let mine = guid_from_text(b"01020304-0506-0708-090a-0b0c0d0e0f10").unwrap();
    let gpt = gpt_of(&mine);
    blkdev::write(0, 3, &gpt).unwrap();
    let expect = |boot: Option<Boot>, all_asked| boot_part::expect(boot.map_or(Named::Nothing, Named::Partition), all_asked);

    // One boot: what the loader said, the bound disk asked first and then a second one with the table `second`, and how it ended.
    let boot = |said: Option<Boot>, second: Option<(Option<u32>, &[u8])>| {
        expect(said, false);
        let _ = queue::bind(queue::Bound::Host(hw));
        let first = ask_queue(None, hw);
        if let Some((function, table)) = second {
            let took = ask(function, 256, 9, |lba, buf| {
                buf.copy_from_slice(table.get(lba as usize * SECTOR..).and_then(|t| t.get(..SECTOR)).ok_or(())?);
                Ok(())
            });
            assert!(!(first && took), "two boot disks");
        }
        let up = blkdev::init().is_ok();
        assert_eq!(up, blkdev::capacity_sectors() == 256);
        assert_eq!(up, queue::bound().is_some(), "no boot disk: nothing answers for it");
        (up, boot_part::found().holders)
    };
    let named = Boot { partition: mine, disk: None, function: None, port: None };
    assert_eq!(boot(Some(named), None), (true, 1));
    assert_eq!(why_absent(), None);
    // A disk whose table cannot be read is not the one.
    hw.fail_read_medium.store(true, Ordering::SeqCst);
    assert_eq!(boot(Some(named), None), (false, 0));
    let mut other = mine;
    other[15] ^= 1;
    assert_eq!(boot(Some(Boot { partition: other, ..named }), None), (false, 0), "another disk was taken");
    assert_eq!(why_absent(), Some(Absent::Nowhere));
    assert_eq!(boot(None, None), (true, 0), "a loader that names none: the first disk");

    // A whole copy: nothing in the tables tells it apart.
    assert_eq!(boot(Some(named), Some((None, &gpt[..]))), (false, 2), "one of two copies was taken");
    assert_eq!(why_absent(), Some(Absent::TwoCopies));
    // The same partition in the table of another disk.
    let mut copy = gpt.clone();
    copy[SECTOR + 56..SECTOR + 72].fill(0xD2);
    let h = &mut copy[SECTOR..2 * SECTOR];
    h[16..20].fill(0);
    let crc = crc32_update(0, &h[..92]);
    h[16..20].copy_from_slice(&crc.to_le_bytes());
    assert_eq!(boot(Some(named), Some((None, &copy[..]))), (false, 2));
    let with_disk = |disk| Some(Boot { disk: Some(disk), ..named });
    assert_eq!(boot(with_disk([0; 16]), Some((None, &copy[..]))), (true, 1), "the disk's GUID is the loader's");
    assert_eq!(boot(with_disk([0xD1; 16]), Some((None, &copy[..]))), (false, 0), "the partition is on two other disks");

    // The firmware said which controller: the others are not asked, copy or not.
    expect(Some(named), false);
    boot_part::behind(0x18);
    assert!(worth_asking(Some(0x18), false) && !worth_asking(Some(0x18), true));
    assert!(!worth_asking(Some(0x20), false) && !worth_asking(None, false));
    assert!(!ask(Some(0x20), 256, 9, |_, _| panic!("asked")));
    assert_eq!(boot_part::found(), Found { holders: 0, unasked: 0 });
    // The virtio-blk driver holds one disk: the loader's, if that is its own function.
    assert!(virtio_blk_wants(0x18, false) && !virtio_blk_wants(0x20, false), "another function took the driver");
    assert!(!virtio_blk_wants(0x18, true));
    assert_eq!(boot_part::found(), Found { holders: 0, unasked: 1 }, "a disk nobody could ask is counted");
    // With the boot disk bound, another function's disk is a data disk.
    queue::bind(queue::Bound::Host(hw)).unwrap();
    assert!(virtio_blk_wants(0x20, false) && !virtio_blk_wants(0x20, true));
    queue::unbind();
    // A second controller of a driver that drives one: it may hold a copy. Only a build that verifies its boot stops there.
    for (all_asked, up) in [(false, true), (true, false)] {
        expect(Some(named), all_asked);
        let _ = queue::bind(queue::Bound::Host(hw));
        assert!(ask_queue(None, hw));
        boot_part::note_unasked();
        assert_eq!((blkdev::init().is_ok(), blkdev::capacity_sectors() != 0), (up, up), "all_asked {all_asked}");
        assert_eq!(why_absent(), (!up).then_some(Absent::Unasked), "all_asked {all_asked}");
    }
    assert_eq!(boot_part::found(), Found { holders: 1, unasked: 1 });
    // Without it, a disk bound already does not end the search.
    expect(Some(named), false);
    assert!(worth_asking(None, true));
    expect(None, false);
    assert!(worth_asking(None, false) && !worth_asking(None, true));
    assert!(virtio_blk_wants(0x20, false));
    a_name_that_is_no_guid_is_not_silence(hw);
    let _ = queue::bind(queue::Bound::Host(hw));
}

/// Mutants `boot-part-bad-name-silent`, `boot-part-bad-name-no-disk`, `boot-part-why-no-guid`.
fn a_name_that_is_no_guid_is_not_silence(hw: &'static Fake) {
    use crate::boot_part::{absent, ask_queue, expect, settle, why_absent, Absent, Named};
    use crate::queue;
    for (said, missing) in [(Named::Nothing, false), (Named::Unusable, true)] {
        expect(said, false);
        assert!(!settle(false));
        assert_eq!(absent(), missing, "{said:?} and no disk");
        assert_eq!(why_absent(), missing.then_some(Absent::NoGuid), "{said:?} and no disk");
        expect(said, false);
        let _ = queue::bind(queue::Bound::Host(hw));
        assert!(ask_queue(None, hw) && settle(true), "{said:?}: the first disk is taken");
        assert!(!absent() && queue::bound().is_some(), "{said:?}");
    }
}

/// Mutants `boot-part-bad-name-unsaid`, `boot-part-bad-name-admitted`.
#[test]
fn bad_name_with_no_disk_is_reported() {
    let kernel = include_str!("../../../../kernel/src/boot/boot_part.rs");
    assert!(kernel.contains("    part::expect(said, "), "the search is not told of a name that is no GUID");
    let report = kernel.split("pub(crate) fn report(").nth(1).and_then(|r| r.split("\n}\n").next()).unwrap();
    assert_eq!(report.matches("return").count(), 1);
    assert!(report.contains("        Named::Nothing if !up => return,\n"), "only a loader that names nothing goes unsaid");
    assert!(report.contains("Reason::NotAllAsked | Reason::LoaderUnusable => !up,"), "recorded as refused");
    assert!(report.contains("Reason::LoaderUnusable if !up => azos_records::kerr!("));
}

/// A firmware that read the loader from an MBR disk names a partition, whatever the command line leaves out; and where the
/// disk is decides what the person is told to do.
/// Mutants `boot-part-mbr-unnamed`, `boot-part-mbr-kernel-silent`, `boot-part-usb-untold`.
#[test]
fn mbr_medium_names_a_partition() {
    use crate::boot_part::{from_cmdline, Named};
    let said = |line: &str| from_cmdline(line.as_bytes()).from_a_partition();
    assert_eq!(said("console=ttyS0"), Named::Unusable);
    let own = "azos.part=c12a7328-f81f-11d2-ba4b-00a0c93ec93b";
    assert_eq!(said(own), from_cmdline(own.as_bytes()), "a GUID on the command line still counts");
    let kernel = include_str!("../../../../kernel/src/boot/boot_part.rs");
    let body = |name: &str| kernel.split(name).nth(1).and_then(|r| r.split("\n}\n").next()).unwrap();
    let note = body("pub(crate) fn note(");
    assert!(note.contains("*FIRMWARE.lock() = firmware.map(|b| b.usb);"));
    assert!(note.contains("if firmware.is_some() { said.from_a_partition() } else { said }"));
    let why: Vec<&str> = body("pub(crate) fn no_volume(").lines().map(str::trim).filter(|l| l.contains(" => ")).collect();
    assert_eq!(why, [
        "_ if disk => NoVolume::Damaged,",
        "None => NoVolume::NoDisk,",
        "Some(Absent::TwoCopies) => NoVolume::TwoCopies,",
        "Some(Absent::Unasked) => NoVolume::Unasked,",
        "Some(_) if firmware == Some(true) => NoVolume::OnUsb,",
        "Some(Absent::NoGuid) if firmware.is_none() => NoVolume::BadName,",
        "Some(_) => NoVolume::Missing,",
    ]);
}

/// A command line that names another partition than the firmware's leaves neither chosen by name; the console and the record have both or the firmware's.
/// Mutants `boot-part-names-differ`, `boot-part-other-no-guid`, `boot-part-differ-chosen`, `boot-part-differ-unsaid`.
#[test]
fn two_names_choose_neither() {
    use crate::boot_part::from_cmdline;
    let text = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b";
    let own = from_cmdline(format!("azos.part={text}").as_bytes());
    let is_not = |line: &str| own.is_not(from_cmdline(line.as_bytes()));
    assert!(!is_not("console=ttyS0") && !is_not(&format!("azos.part={}", text.to_uppercase())), "nothing said, or the same");
    assert!(is_not("azos.part=00010203-0405-0607-0809-0a0b0c0d0e0f"));
    assert!(is_not("azos.part=9f3ad6b2-01") && is_not("azos.part="), "one with no GUID is another");
    let kernel = include_str!("../../../../kernel/src/boot/boot_part.rs");
    let body = |name: &str| kernel.split(name).nth(1).and_then(|r| r.split("\n}\n").next()).unwrap();
    assert!(body("pub(crate) fn note(").contains("if own.is_not(said) {\n                *DIFFER.lock() = Some((partition, said));\n                Named::Unusable\n"));
    assert!(body("pub(crate) fn names_differ(").contains("DIFFER.lock().is_some()"));
    let report = body("pub(crate) fn report(");
    assert!(report.contains("|(own, _)| (own, Reason::NamesDiffer))"), "the record does not say it");
    assert!(report.contains("and azos.part= names {}\", GuidText(&guid), GuidText(&line.partition))"), "both names");
}

#[test]
fn the_loader_names_a_partition_on_the_command_line() {
    use crate::boot_part::{from_cmdline, Boot, Named};
    use azos_drv_api::partition::{guid_from_text, GuidText};
    let text = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b";
    let guid = guid_from_text(text.as_bytes()).unwrap();
    assert_eq!(guid[..10], [0x28, 0x73, 0x2a, 0xc1, 0x1f, 0xf8, 0xd2, 0x11, 0xba, 0x4b], "as on the medium");
    assert_eq!(GuidText(&guid).to_string(), text);
    assert_eq!(guid_from_text(text.to_uppercase().as_bytes()), Some(guid));
    let named = |disk| Named::Partition(Boot { partition: guid, disk, function: None, port: None });
    let line = format!("console=ttyS0 azos.part={text} azos.slot=a");
    assert_eq!(from_cmdline(line.as_bytes()), named(None));
    assert_eq!(from_cmdline(format!("azos.part=x azos.part={text}\0").as_bytes()), named(None), "the last one wins");
    let disk = "00010203-0405-0607-0809-0a0b0c0d0e0f";
    assert_eq!(from_cmdline(format!("azos.disk={disk} azos.part={text}").as_bytes()), named(guid_from_text(disk.as_bytes())));
    assert_eq!(from_cmdline(format!("azos.part={text} azos.disk=9f3ad6b2").as_bytes()), named(None), "a disk that is no GUID is not named");
    assert_eq!(from_cmdline(format!("azos.disk={disk}").as_bytes()), Named::Nothing, "a disk alone names no partition");
    for none in ["", "console=ttyS0", "xazos.part=1"] {
        assert_eq!(from_cmdline(none.as_bytes()), Named::Nothing, "{none}");
    }
    // An MBR disk's `part uuid`, a cut text, a misplaced dash, no text, the GUID that names nothing.
    for bad in ["9f3ad6b2-01", &text[..35], "c12a7328f-81f-11d2-ba4b-00a0c93ec93b", "", "00000000-0000-0000-0000-000000000000"] {
        assert_eq!(from_cmdline(format!("azos.part={bad}").as_bytes()), Named::Unusable, "{bad}");
    }
}

/// A task that sleeps for a slot while holding finished tickets deadlocks the other task on the same hart.
#[test]
fn two_tasks_on_one_hart_with_more_requests_than_slots_do_not_starve_each_other() {
    for sched in ALL_SCHEDS {
        two_tasks_on_one_hart_do_not_starve(sched);
    }
}

fn two_tasks_on_one_hart_do_not_starve(sched: Sched) {
    let depth = azos_limits::BLK_QUEUE_DEPTH as usize;
    let (q, hw) = (queue_with(sched), &*Box::leak(Box::new(Fake::new(8192, 1, 1))));
    hw.reap_us.store(30, Ordering::SeqCst);
    let (tx, rx) = std::sync::mpsc::channel();
    for n in 0..2usize {
        let tx = tx.clone();
        std::thread::spawn(move || {
            CPU.with(|c| c.set(0));
            let count = (depth * 3 + 5) as u32;
            let sector = n as u64 * 4000;
            for round in 0..40u8 {
                let b = pattern(sector, count, n as u8 + round);
                q.write(hw, 20 + n as u32, sector, count, 0, &b).unwrap();
                let mut r = vec![0u8; b.len()];
                q.read(hw, 20 + n as u32, sector, count, &mut r).unwrap();
                assert_eq!(r, b);
            }
            tx.send(n).unwrap();
        });
    }
    for _ in 0..2 {
        rx.recv_timeout(std::time::Duration::from_secs(60)).expect("both transfers finish: no deadlock on a shared hart queue");
    }
}

#[test]
fn a_full_queue_answers_full_to_a_task_that_holds_tickets_and_a_collect_frees_a_slot() {
    for sched in ALL_SCHEDS {
        a_full_queue_answers_full(sched);
    }
}

fn a_full_queue_answers_full(sched: Sched) {
    // Under `rt-deadline` the last slot is not an ordinary request's.
    let depth = azos_limits::BLK_QUEUE_DEPTH as usize - if sched == Sched::RtDeadline { 1 } else { 0 };
    let (q, hw) = (queue_with(sched), Fake::new(8192, 1, 1));
    let mut bufs: Vec<Vec<u8>> = (0..depth + 1).map(|_| vec![0u8; SECTOR]).collect();
    let mut tickets = Vec::new();
    // Two tasks' worth of requests fill the hart's queue (not adjacent: no merge).
    for i in 0..depth {
        let r = BlockRequest::rw(false, i as u64 * 4, 1, 30 + (i % 2) as u32);
        // SAFETY: every ticket is waited for below.
        tickets.push(unsafe { q.try_submit(&hw, &r, bufs[i].as_mut_ptr()).unwrap() });
    }
    let r = BlockRequest::rw(false, 4000, 1, 30);
    let e = unsafe { q.try_submit(&hw, &r, bufs[depth].as_mut_ptr()) };
    assert_eq!(e.unwrap_err(), Failure::Full, "no slot: told so, not put to sleep");
    {
        let p = q.plug(&hw);
        assert_eq!(unsafe { p.submit(&r, bufs[depth].as_mut_ptr()) }.unwrap_err(), Failure::Full);
    }
    assert_eq!(q.wait(&hw, tickets.remove(0)), Outcome::Ok);
    tickets.push(unsafe { q.try_submit(&hw, &r, bufs[depth].as_mut_ptr()).unwrap() });
    for t in tickets {
        assert_eq!(q.wait(&hw, t), Outcome::Ok);
    }
}

static LEDGER: Mutex<Vec<(u32, u64)>> = Mutex::new(Vec::new());

/// The hook is global, so only owners this test invents are kept.
fn ledger_sink(owner: u32, bytes: u64) {
    if owner >> 16 == 0xA11C {
        LEDGER.lock().unwrap().push((owner, bytes));
    }
}

fn ledger_of(owner: u32) -> u64 {
    LEDGER.lock().unwrap().iter().filter(|e| e.0 == owner).map(|e| e.1).sum()
}

/// Members of a merged command are counted separately. A read, a flush, and a failed write count nothing.
#[test]
fn completed_writes_are_accounted_to_their_owner() {
    crate::write_observer::set_account(ledger_sink);
    let (a, b) = (0xA11C_0001u32, 0xA11C_0002u32);
    let (q, hw) = (queue(), Fake::new(1024, 16, 4));
    let mut bufs: Vec<Vec<u8>> = (0..4).map(|_| Vec::new()).collect();
    let mut t = Vec::new();
    {
        let p = q.plug(&hw);
        // `a` twice, adjacent: one command, two members; `b` once, elsewhere.
        t.push(plugged_write(&p, a, 16, 4, 0, &mut bufs[0]));
        t.push(plugged_write(&p, a, 20, 4, 0, &mut bufs[1]));
        t.push(plugged_write(&p, b, 100, 2, 0, &mut bufs[2]));
        t.push(plugged_write(&p, a, 200, 1, 0, &mut bufs[3]));
    }
    for ticket in t {
        assert_eq!(q.wait(&hw, ticket), Outcome::Ok);
    }
    assert_eq!(ledger_of(a), 9 * SECTOR as u64);
    assert_eq!(ledger_of(b), 2 * SECTOR as u64);
    let mut rb = vec![0u8; 4 * SECTOR];
    q.read(&hw, a, 16, 4, &mut rb).unwrap();
    q.flush(&hw, a).unwrap();
    hw.fail_write.store(true, Ordering::SeqCst);
    let wb = pattern(300, 4, 1);
    assert_eq!(
        q.write(&hw, a, 300, 4, 0, &wb),
        Err(Failure::Ended(Outcome::Io))
    );
    assert_eq!(ledger_of(a), 9 * SECTOR as u64, "a read, a flush and a failed write count nothing");
}

// A wake before the block leaves a per-TID stamp. The block ends on that stamp or on the deadline.

pub(crate) mod sleep_model {
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Condvar, Mutex};
    use crate::clint::Instant;
    use std::time::Duration;

    pub static WAKES: AtomicBool = AtomicBool::new(true);
    /// The block ignores the deadline. Only a wake ends it, or `GIVE_UP_MS`.
    pub static IGNORE_DEADLINE: AtomicBool = AtomicBool::new(false);
    pub const GIVE_UP_MS: u64 = 3_000;
    pub static BLOCKS: AtomicUsize = AtomicUsize::new(0);
    pub static WAKE_CALLS: AtomicUsize = AtomicUsize::new(0);
    /// The longest span a sleeper asked to sleep, in nanoseconds.
    pub static LONGEST_ASK_NS: AtomicUsize = AtomicUsize::new(0);
    /// Held by a test for its whole run: the hooks and these knobs are global.
    pub static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

    static STAMPS: Mutex<Option<HashMap<u32, bool>>> = Mutex::new(None);
    static CV: Condvar = Condvar::new();

    pub fn block_until(deadline: u64) -> bool {
        let tid = azos_sync::waitqueue::caller_tid();
        let now = azos_time::now();
        let ask_ns = (deadline.saturating_sub(now) as u128 * 1_000_000_000 / azos_time::TIMER_FREQ as u128) as usize;
        BLOCKS.fetch_add(1, Ordering::SeqCst);
        LONGEST_ASK_NS.fetch_max(ask_ns, Ordering::SeqCst);
        let limit = if IGNORE_DEADLINE.load(Ordering::SeqCst) {
            Duration::from_millis(GIVE_UP_MS)
        } else {
            Duration::from_nanos(ask_ns as u64)
        };
        let end = Instant::now() + limit;
        let mut g = STAMPS.lock().unwrap();
        loop {
            let stamps = g.get_or_insert_with(HashMap::new);
            if stamps.insert(tid, false) == Some(true) {
                return true;
            }
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                stamps.remove(&tid);
                return true;
            }
            g = crate::clint::wait_timeout(&CV, g, left).unwrap().0;
            if g.as_ref().is_some_and(|m| m.get(&tid) == Some(&true)) {
                g.as_mut().unwrap().remove(&tid);
                return true;
            }
        }
    }

    pub fn wake(tid: u32) {
        WAKE_CALLS.fetch_add(1, Ordering::SeqCst);
        if !WAKES.load(Ordering::SeqCst) {
            return;
        }
        STAMPS.lock().unwrap().get_or_insert_with(HashMap::new).insert(tid, true);
        CV.notify_all();
    }

    pub fn begin() -> std::sync::MutexGuard<'static, ()> {
        let g = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
        crate::wait_fake::install();
        WAKES.store(true, Ordering::SeqCst);
        IGNORE_DEADLINE.store(false, Ordering::SeqCst);
        BLOCKS.store(0, Ordering::SeqCst);
        WAKE_CALLS.store(0, Ordering::SeqCst);
        LONGEST_ASK_NS.store(0, Ordering::SeqCst);
        *STAMPS.lock().unwrap() = None;
        g
    }
}

/// Reaper sleeps in the device, the other task in the layer. Returns how long the sleeper took after a `hold_ms` thaw.
fn reaper_and_sleeper(hold_ms: u64) -> std::time::Duration {
    let (q, hw) = (queue(), &*Box::leak(Box::new(Fake::new(256, 8, 4))));
    hw.hold.store(true, Ordering::SeqCst);
    hw.wait_ms.store(5, Ordering::SeqCst);
    let started = crate::clint::Instant::now();
    let reaper = std::thread::spawn(move || {
        azos_sync::waitqueue::set_caller_tid(101);
        CPU.with(|c| c.set(0));
        let b = pattern(0, 1, 1);
        q.write(hw, 10, 0, 1, 0, &b).unwrap();
    });
    // The reaper is in the device before the sleeper arrives.
    crate::clint::sleep(std::time::Duration::from_millis(2));
    let sleeper = std::thread::spawn(move || {
        azos_sync::waitqueue::set_caller_tid(102);
        CPU.with(|c| c.set(1));
        let b = pattern(8, 1, 2);
        q.write(hw, 11, 8, 1, 0, &b).unwrap();
        crate::clint::Instant::now()
    });
    crate::clint::sleep(std::time::Duration::from_millis(hold_ms));
    hw.thaw();
    reaper.join().unwrap();
    sleeper.join().unwrap().duration_since(started)
}

/// Canary: if the waiter never sleeps on a timer, `BLOCKS` stays 0.
#[test]
fn a_waiter_whose_wake_never_arrives_wakes_on_its_slice() {
    let _one = sleep_model::begin();
    sleep_model::WAKES.store(false, Ordering::SeqCst);
    let took = reaper_and_sleeper(40);
    assert!(sleep_model::BLOCKS.load(Ordering::SeqCst) > 0, "the waiter never slept on a timer");
    let longest = sleep_model::LONGEST_ASK_NS.load(Ordering::SeqCst);
    assert!(longest <= 10_000_000 + 2_000_000, "a sleep of {longest} ns is longer than the longest slice");
    assert!(took.as_millis() < 1_000, "finished after {took:?}");
}

/// Many rounds, so a wake between the epoch check and the block is carried by the stamp. Canary: a dropped wake ends only at `GIVE_UP_MS`.
#[test]
fn a_waiter_is_woken_by_the_reaper_and_not_only_by_its_timer() {
    let _one = sleep_model::begin();
    sleep_model::IGNORE_DEADLINE.store(true, Ordering::SeqCst);
    for round in 0..40u64 {
        let took = reaper_and_sleeper(round % 7);
        assert!(took.as_millis() < (sleep_model::GIVE_UP_MS / 2) as u128, "round {round}: asleep for {took:?} despite the wake");
    }
    assert!(sleep_model::WAKE_CALLS.load(Ordering::SeqCst) > 0);
}

/// A dropped wake whose epoch moved is booked LOST at `block_done`, the evidence a board boot reads. Canary: delete `note_expiry` in `Sleepers::sleep` and both deltas are 0.
#[test]
fn a_waiter_whose_wake_is_dropped_books_its_expiry_and_the_lost_wake() {
    let _one = sleep_model::begin();
    sleep_model::WAKES.store(false, Ordering::SeqCst);
    let (e0, l0) = azos_sync::waitstat::stats(azos_sync::waitstat::Site::BlockDone);
    let took = reaper_and_sleeper(40);
    let (e1, l1) = azos_sync::waitstat::stats(azos_sync::waitstat::Site::BlockDone);
    assert!(took.as_millis() < 1_000, "finished after {took:?}");
    assert!(e1 > e0, "the sleeper's slices ended at their deadline: expired {e0} -> {e1}");
    assert!(l1 > l0, "the reaper signalled, the wake was dropped, the slice ended with the epoch moved: lost {l0} -> {l1}");
}

mod room;

mod device_wait {
    use azos_drv_api::block::{DeviceWait, IrqWatch};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    /// Canary: drop `ready()` in `DeviceWait::park` and the `block` closure runs.
    #[test]
    fn recheck_catches_event_before_listing() {
        let w = DeviceWait::new();
        let event = AtomicBool::new(false);
        // The waker: the event first, then who is listed (nobody).
        event.store(true, Ordering::SeqCst);
        assert_eq!(w.sleeper(), 0, "nobody was listed: this wake reaches no one");
        let slept = w.park(7, || event.load(Ordering::SeqCst), || panic!("blocked with its event already posted"));
        assert!(slept, "the caller looks again at once");
        assert_eq!(w.sleeper(), 0, "the sleeper leaves the slot when it returns");
    }

    /// Ticks a second, and the first tick of a row that may be said.
    const HZ: u64 = 1_000;
    const LOST: u64 = IrqWatch::LOST_S * HZ;

    /// Said once, after a row of finished commands nobody told of that lasted. A slow command is not one, and one interrupt ends the row.
    /// Mutants `irq-watch-counts-slow`, `irq-watch-keeps-row`, `irq-watch-repeats`, `irq-watch-short-row`.
    #[test]
    fn silent_disk_is_said_once() {
        let w = IrqWatch::new();
        let mut now = 0;
        let mut after = |ticks| {
            now += ticks;
            now
        };
        for _ in 0..4 * IrqWatch::ROW {
            assert!(!w.silent(0, after(LOST), HZ, || false), "a command still in the disk");
        }
        for taken in 1..=3 {
            assert!(!w.silent(taken, after(LOST), HZ, || panic!("asked although an interrupt came")));
            for _ in 1..IrqWatch::ROW {
                assert!(!w.silent(taken, after(LOST), HZ, || true), "a few waits, however long");
            }
        }
        assert!(w.silent(3, after(0), HZ, || true), "the row is full");
        for _ in 0..4 * IrqWatch::ROW {
            assert!(!w.silent(3, after(LOST), HZ, || true), "said twice");
        }
    }

    /// An interrupt that comes late, however many waits ended before it, is counted and never said. The next row has its own time.
    /// Mutants `irq-watch-says-late`, `irq-watch-keeps-time`, `irq-watch-late-uncounted`.
    #[test]
    fn late_interrupts_only_counted() {
        let w = IrqWatch::new();
        let row = 10 * IrqWatch::ROW;
        for turn in 0..5u32 {
            let start = 7 + u64::from(turn) * LOST;
            for i in 0..row {
                let now = start + u64::from(i) * (LOST - 1) / u64::from(row - 1);
                assert!(!w.silent(turn, now, HZ, || true), "turn {turn}, wait {i}: late, not lost");
            }
            assert_eq!(w.late(), turn * row, "a row that has not ended is not late yet");
            assert!(!w.silent(turn + 1, start + LOST - 1, HZ, || true));
            assert_eq!(w.late(), (turn + 1) * row);
        }
        // None comes any more.
        let start = 7 + 5 * LOST;
        for i in 0..IrqWatch::ROW {
            assert!(!w.silent(5, start + u64::from(i), HZ, || true));
        }
        assert!(!w.silent(5, start + LOST - 1, HZ, || true));
        assert!(w.silent(5, start + LOST, HZ, || true), "lost");
        assert_eq!(w.late(), 5 * row, "no interrupt came for the last row");
    }

    #[test]
    fn waker_finds_listed_sleeper() {
        let w = DeviceWait::new();
        let found = AtomicUsize::new(0);
        let slept = w.park(7, || false, || {
            found.store(w.sleeper() as usize, Ordering::SeqCst);
            true
        });
        assert!(slept);
        assert_eq!(found.load(Ordering::SeqCst), 7);
        assert_eq!(w.sleeper(), 0);
    }

    /// Without the fences both loads can read stale values. x86 shows it within a few thousand rounds.
    /// Canary: remove the `fence` calls in `DeviceWait::park` and `sleeper` (accesses Acquire/Release) and `missed` becomes non-zero on x86_64. Weaker ISAs rely on the fence.
    #[test]
    fn blocked_sleeper_found_by_waker() {
        const ROUNDS: usize = 300_000;
        let w = DeviceWait::new();
        let event = AtomicBool::new(false);
        let blocked = AtomicBool::new(false);
        let found = AtomicUsize::new(0);
        let round = AtomicUsize::new(0);
        let done = AtomicUsize::new(0);
        let missed = AtomicUsize::new(0);
        // The waker sets this after looking. A blocked sleeper stays blocked until then.
        let looked = AtomicBool::new(false);
        std::thread::scope(|s| {
            s.spawn(|| {
                for r in 1..=ROUNDS {
                    while round.load(Ordering::Acquire) != r {
                        std::hint::spin_loop();
                    }
                    w.park(7, || event.load(Ordering::SeqCst), || {
                        blocked.store(true, Ordering::SeqCst);
                        while !looked.load(Ordering::SeqCst) {
                            std::hint::spin_loop();
                        }
                        true
                    });
                    done.fetch_add(1, Ordering::AcqRel);
                }
            });
            s.spawn(|| {
                for r in 1..=ROUNDS {
                    while round.load(Ordering::Acquire) != r {
                        std::hint::spin_loop();
                    }
                    event.store(true, Ordering::SeqCst);
                    found.store(w.sleeper() as usize, Ordering::SeqCst);
                    looked.store(true, Ordering::SeqCst);
                    done.fetch_add(1, Ordering::AcqRel);
                }
            });
            for r in 1..=ROUNDS {
                event.store(false, Ordering::SeqCst);
                blocked.store(false, Ordering::SeqCst);
                found.store(0, Ordering::SeqCst);
                looked.store(false, Ordering::SeqCst);
                done.store(0, Ordering::SeqCst);
                round.store(r, Ordering::Release);
                while done.load(Ordering::Acquire) != 2 {
                    std::hint::spin_loop();
                }
                // The sleeper blocked, and the waker that posted first found nobody.
                if blocked.load(Ordering::SeqCst) && found.load(Ordering::SeqCst) == 0 {
                    missed.fetch_add(1, Ordering::Relaxed);
                }
            }
        });
        assert_eq!(missed.load(Ordering::Relaxed), 0, "rounds in which the sleeper blocked and the waker found no one");
    }
}
