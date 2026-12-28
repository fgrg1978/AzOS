// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Per-hart request queues in front of a [`HwQueue`]: merge, plug, and schedule.
//! A task that holds tickets never sleeps for a slot, and a started request is never recalled.
//! A command that failed in a way the device says may pass goes back on the queue, alone.

use azos_devif::block::{BlockRequest, FLAG_FUA, FLAG_PREFLUSH, REQ_DISCARD, REQ_READ, REQ_WRITE};
use azos_devif::outcome;
use azos_drv_api::block::sectors_per_block;
use crate::sub_block::{split, BlockBuf, BlockClaims};
use azos_sync::kmutex::Mutex;
use azos_sync::waitstat::Site;
use azos_sync::SpinLock;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

/// Bytes per sector.
pub const SECTOR: usize = 512;
/// Harts that have a submission queue (Kconfig `NR_CPUS`).
const HARTS: usize = azos_limits::NR_CPUS;
/// Request slots per hart (Kconfig `BLK_QUEUE_DEPTH`).
const DEPTH: usize = azos_limits::BLK_QUEUE_DEPTH as usize;
/// Requests merged into one command (Kconfig `BLK_MERGE_MAX`).
const MERGE_MAX: usize = azos_limits::BLK_MERGE_MAX as usize;
/// Times a failed request is started again (Kconfig `BLK_RETRIES`), and for how long: what that many commands may take. A device that always says "again" does not hold its caller.
const RETRIES: u32 = azos_limits::BLK_RETRIES as u32;
const RETRY_FOR_MS: u64 = (RETRIES as u64 + 1) * (azos_limits::BLK_CMD_BUDGET_MS as u64 + azos_limits::BLK_FLUSH_BUDGET_MS as u64);
/// Reaper sleep (`WAIT_SLICE_US`): a slice, never a deadline. An idle CPU under
/// `-icount sleep=off` jumps to the next timer and would call a live device dead.
const SLICE_NS: u64 = azos_sync::waitstat::SLICE_NS;
/// How long a submitter sleeps for a free slot. Ticket holders may not be
/// waiting, so a wake is only the fast path and this bounds the sleep.
pub(crate) const SPACE_SLICE_NS: u64 = 10 * SLICE_NS;
/// Registered sleepers on one list. A task that finds it full still sleeps its slice, but is not woken early.
const SLEEPERS: usize = 16;

/// Per-hart request slots only `rt-deadline` may take. Hardware command tags are not reserved.
const RT_RESERVE: usize = 1;

const _: () = assert!(DEPTH >= 2 && DEPTH <= 64 && MERGE_MAX >= 1 && MERGE_MAX <= 16 && HARTS >= 1);
const _: () = assert!(DEPTH > RT_RESERVE);

/// Tasks that start commands at once on one device: one per hardware queue, up to this many.
const LANES: usize = if cfg!(feature = "blk-single-dispatch-lock-canary") || HARTS == 1 {
    1
} else if HARTS < 8 {
    HARTS
} else {
    8
};

/// How the request layer picks the next request (Kconfig `BLK_IOSCHED`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sched {
    /// Oldest first. A deadline still ends a request, but does not move it ahead.
    None,
    /// The earliest deadline first, then the oldest.
    MqDeadline,
    /// [`Sched::MqDeadline`], with the real-time class first and one reserved slot per hart.
    RtDeadline,
}

impl Sched {
    /// Kconfig `BLK_IOSCHED_RT_DEADLINE`, read apart from [`Sched::CONFIGURED`] so a boot test can expect it.
    pub const RT_CONFIGURED: bool = azos_limits::BLK_IOSCHED_RT_DEADLINE;
    /// The scheduler Kconfig `BLK_IOSCHED` chose.
    pub const CONFIGURED: Sched = if Self::RT_CONFIGURED {
        Sched::RtDeadline
    } else if azos_limits::BLK_IOSCHED_MQ_DEADLINE {
        Sched::MqDeadline
    } else {
        Sched::None
    };
}

azos_common::ro_hook! {
    /// Whether the caller's request serves a durable record waiting on the medium.
    /// Read at submit under `rt-deadline` only. Unset at boot: no request is real-time.
    static RT_CLASS_SRC: fn() -> bool;
}

/// Register who answers the real-time class. Only `rt-deadline` reads it.
pub fn set_rt_class_source(f: fn() -> bool) {
    RT_CLASS_SRC.set(f);
}

static RT_ADMITTED: AtomicU32 = AtomicU32::new(0);

/// Requests of every queue that took a slot in the real-time class since boot (wraps).
pub fn rt_admitted() -> u32 {
    RT_ADMITTED.load(Ordering::Relaxed)
}

azos_common::ro_hook! {
    /// Where a timeout or a dead device is reported (`Rule::BlockTimeout`). Unset: not reported.
    static TIMEOUT_SINK: fn(TimeoutAction, u64, u64);
}

/// Request-layer actions in a `block-timeout` record. The driver reports [`azos_drv_api::recovery::Action`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum TimeoutAction {
    /// The request was failed: its command did not complete in time.
    Failed = 3,
    /// The device was taken offline: it is dead, nothing is started on it.
    Offline = 4,
}

/// Register the timeout report. Called with no queue lock held, and it must not
/// do block I/O. Arguments are action, first sector, and milliseconds (0 if offline).
pub fn set_timeout_sink(f: fn(TimeoutAction, u64, u64)) {
    TIMEOUT_SINK.set(f);
}

/// TIDs asleep for one queue. A wait has no deadline, so a dropped wake costs a
/// slice. The sleeper stores its TID, then reads the epoch; the waker does the opposite.
pub(crate) struct Sleepers {
    tids: [AtomicU32; SLEEPERS],
    /// Which counter an expiry with no wake is booked to.
    site: Site,
}

impl Sleepers {
    pub(crate) const fn new(site: Site) -> Self {
        Sleepers { tids: [const { AtomicU32::new(0) }; SLEEPERS], site }
    }

    /// Be woken as `tid`, which is a task. `None`: the list is full.
    fn enter(&self, tid: u32) -> Option<usize> {
        self.tids.iter().position(|s| s.compare_exchange(0, tid, Ordering::SeqCst, Ordering::SeqCst).is_ok())
    }

    fn leave(&self, slot: Option<usize>) {
        if let Some(i) = slot {
            self.tids[i].store(0, Ordering::SeqCst);
        }
    }

    /// Sleep at most `slice_ns` unless `changed()` already holds. An expiry that is already changed is a lost wake.
    pub(crate) fn sleep(&self, slice_ns: u64, changed: impl Fn() -> bool) {
        let tid = azos_sync::wait_seam::current();
        let can_block = tid != 0 && azos_sync::wait_seam::installed();
        let slot = if can_block { self.enter(tid) } else { None };
        let blocked = if !can_block {
            false
        } else if changed() {
            true
        } else {
            let deadline = azos_time::deadline_after_ns(slice_ns);
            let blocked = azos_sync::wait_seam::block_until(deadline);
            if blocked && azos_time::now() >= deadline {
                azos_sync::waitstat::note_expiry(self.site, changed());
            }
            blocked
        };
        self.leave(slot);
        if !blocked {
            // No scheduler, or the task cannot block: look again at once.
            core::hint::spin_loop();
        }
    }

    /// Wake every registered sleeper (after the epoch they re-check moved).
    pub(crate) fn wake_all(&self) {
        for s in &self.tids {
            let tid = s.load(Ordering::SeqCst);
            if tid != 0 {
                azos_sync::wait_seam::wake(tid);
            }
        }
    }
}

use azos_drv_api::block::{BlockData, BlockError, BlockOp, BlockReq};
pub use azos_drv_api::block::{Claim, HwCaps, HwCmd, HwDone, HwOp, HwQueue, HwStatus, HW_TAGS_MAX};

/// How a request ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Ok,
    /// The device failed the request, or died with it.
    Io,
    /// The device could not read or write the medium.
    Medium,
    /// The device's end-to-end check of the data failed.
    DataCheck,
    /// The command ran out of the driver's budget. A write may have reached the medium.
    Timeout,
    /// The device was already dead when the request's turn came: not started.
    NoDevice,
    /// Reset abandoned the request. A write may have reached the medium, and it is not retried. Or a disk has come to the device
    /// since, and the write was for the one before it ([`crate::install`]).
    Reset,
    /// The device does not implement it (see [`HwStatus::Unsupported`]).
    Unsupported,
    /// The request's deadline passed before it was started.
    Deadline,
    /// The flush ahead of a write failed: the write was not started, and which earlier writes are durable is not known.
    PreFlush,
}

impl Outcome {
    /// The block device type's answer for it.
    pub const fn result(self) -> Result<(), BlockError> {
        Err(match self {
            Outcome::Ok => return Ok(()),
            Outcome::Io | Outcome::Reset => BlockError::Io,
            Outcome::Medium => BlockError::Medium,
            Outcome::DataCheck => BlockError::DataCheck,
            Outcome::Timeout => BlockError::Timeout,
            Outcome::NoDevice => BlockError::NoDevice,
            Outcome::Unsupported => BlockError::Unsupported,
            Outcome::Deadline => BlockError::Deadline,
            Outcome::PreFlush => BlockError::PreFlush,
        })
    }
}

/// Why a transfer or a submit did not succeed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    /// Refused before queueing: `REFUSED` (no owner), `BAD_ARGUMENT`, or `UNSUPPORTED`.
    Refused(u32),
    /// Queued, and ended this way.
    Ended(Outcome),
    /// Not queued: no free slot, or no memory for a block the run cuts. Sleeping for one while holding tickets starves
    /// the other waiters. If holding tickets, collect one before retrying.
    Full,
}

impl From<Failure> for BlockError {
    fn from(f: Failure) -> BlockError {
        match f {
            Failure::Refused(outcome::UNSUPPORTED) => BlockError::Unsupported,
            Failure::Refused(outcome::REFUSED) => BlockError::Refused,
            Failure::Refused(_) => BlockError::Invalid,
            Failure::Ended(o) => o.result().err().unwrap_or(BlockError::Io),
            Failure::Full => BlockError::Io,
        }
    }
}

/// A submitted request. [`ReqQueue::wait`] collects it and holds the slot until then.
#[derive(Clone, Copy, Debug)]
pub struct Ticket {
    hart: u8,
    idx: u8,
    gen: u32,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum St {
    Free,
    /// Waiting to be picked.
    Queued,
    /// Handed to the device, or being handed over. A started request is not recalled.
    Picked,
    /// Over; the submitter has not collected it yet.
    Done,
}

/// Buffer lent under [`ReqQueue::submit`]'s safety contract until the ticket is collected.
#[derive(Clone, Copy)]
struct BufPtr(*mut u8);
// SAFETY: the loan covers dispatch and completion, whichever task runs them.
unsafe impl Send for BufPtr {}

#[derive(Clone, Copy)]
struct Entry {
    st: St,
    gen: u32,
    /// Arrival order (wrapping).
    seq: u32,
    /// Absolute monotonic nanoseconds the request must be started by.
    due_ns: u64,
    /// The plug that holds it back, 0 for none.
    plug: u32,
    /// The flush `PREFLUSH` asks for has happened.
    preflushed: bool,
    /// Real-time class under `rt-deadline`, stamped at submit from the kernel's source.
    rt: bool,
    /// Times it was started again after a failure.
    tries: u32,
    /// Timebase tick of its first start.
    since: u64,
    /// The one count of [`HwQueue::arrivals`] it may be started at.
    meant: Option<u32>,
    out: Outcome,
    req: BlockRequest,
    buf: BufPtr,
}

/// All zero bytes, so [`ReqQueue::init`] clears the slots instead of copying an image of them. A free slot's `due_ns` is never read.
const EMPTY_ENTRY: Entry = Entry {
    st: St::Free,
    gen: 0,
    seq: 0,
    due_ns: 0,
    plug: 0,
    preflushed: false,
    rt: false,
    tries: 0,
    since: 0,
    meant: None,
    out: Outcome::Ok,
    req: BlockRequest {
        op: 0,
        flags: 0,
        sector: 0,
        count: 0,
        deadline_ns: 0,
        owner: 0,
        mem: 0,
        mem_off: 0,
    },
    buf: BufPtr(core::ptr::null_mut()),
};

impl Entry {
    fn needs_preflush(&self) -> bool {
        self.req.flags & FLAG_PREFLUSH != 0 && !self.preflushed
    }
}

fn outcome_of(status: HwStatus) -> Outcome {
    match status {
        HwStatus::Ok => Outcome::Ok,
        HwStatus::Unsupported => Outcome::Unsupported,
        HwStatus::Io => Outcome::Io,
        HwStatus::Medium => Outcome::Medium,
        HwStatus::DataCheck => Outcome::DataCheck,
        HwStatus::Timeout => Outcome::Timeout,
        HwStatus::Reset => Outcome::Reset,
    }
}

/// Sectors per logical block for a run that may not be whole ones. The blocks around it are inside the medium only if it is.
fn larger_blocks(caps: &HwCaps, sector: u64, count: u32, buf_len: usize) -> Result<u32, Failure> {
    let per = sectors_per_block(caps.block_shift).ok_or(Failure::Refused(outcome::UNSUPPORTED))?;
    let inside = sector.checked_add(count as u64).is_some_and(|end| end <= caps.sectors);
    if per > 1 && !(inside && buf_len / SECTOR >= count as usize) {
        return Err(Failure::Refused(outcome::BAD_ARGUMENT));
    }
    Ok(per)
}

/// `bytes` zeroed bytes, wiped when dropped, or [`Failure::Full`].
fn block_buf(bytes: usize) -> Result<BlockBuf, Failure> {
    BlockBuf::new(bytes).ok_or(Failure::Full)
}

/// The caller is about to wait for a command of `hw`. The task whose turns end them would wait for itself for ever, so it is refused before anything is queued.
/// Canary `blk-self-wait-canary`: it is let through.
fn not_its_server<H: HwQueue + ?Sized>(hw: &H) -> Result<(), Failure> {
    let server = hw.server();
    if server == 0 || server != azos_sync::wait_seam::current() || cfg!(feature = "blk-self-wait-canary") {
        return Ok(());
    }
    azos_records::kerr!("[BLOCK] task {} serves this disk and asked to wait for it: refused", server);
    Err(Failure::Refused(outcome::REFUSED))
}

/// One request's end into its transfer's. A failed pre-flush is told over any other: more than this transfer may be lost with it.
fn note(result: &mut Result<(), Failure>, o: Outcome) {
    if o != Outcome::Ok && (result.is_ok() || o == Outcome::PreFlush) {
        *result = Err(Failure::Ended(o));
    }
}

fn hw_op(kind: Kind) -> HwOp {
    match kind {
        Kind::Read => HwOp::Read,
        Kind::Write => HwOp::Write,
        Kind::Discard => HwOp::Discard,
        Kind::Flush | Kind::PreFlush { .. } => HwOp::Flush,
    }
}

/// `a` arrived before `b` (wrapping order).
fn older(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}

/// A queued request's place in the pick order ([`ReqQueue::rank`]).
#[derive(Clone, Copy)]
struct Rank {
    /// 0 for real-time under `rt-deadline`, else 1. Other schedulers use 0 for every request.
    class: u8,
    /// Absolute deadline, `u64::MAX` for none (and under `none`).
    due: u64,
    seq: u32,
}

/// `a` starts before `b`: lower class, then earlier deadline, then older.
fn goes_before(a: &Rank, b: &Rank) -> bool {
    if a.class != b.class {
        return a.class < b.class;
    }
    if a.due != b.due {
        return a.due < b.due;
    }
    older(a.seq, b.seq)
}

#[derive(Clone, Copy)]
struct Member {
    hart: u8,
    idx: u8,
    gen: u32,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Read,
    Write,
    Discard,
    /// A flush request of a submitter.
    Flush,
    /// The flush that `PREFLUSH` requests submitted before `before` wait for.
    PreFlush { before: u32 },
}

/// A command in the device: the requests it carries.
#[derive(Clone, Copy)]
struct Group {
    kind: Kind,
    n: u8,
    m: [Member; MERGE_MAX],
    lba: u64,
    sectors: u32,
    fua: bool,
    /// Of the real-time class: the device is told, where it can be.
    urgent: bool,
    /// Timebase tick at which it was handed to the device.
    started: u64,
    /// As the requests' own.
    meant: Option<u32>,
}

const NO_MEMBER: Member = Member { hart: 0, idx: 0, gen: 0 };
const NO_GROUP: Group = Group { kind: Kind::Read, n: 0, m: [NO_MEMBER; MERGE_MAX], lba: 0, sectors: 0, fua: false, urgent: false, started: 0, meant: None };

enum Pick {
    Nothing,
    Group(Group),
}

/// The request layer for one device. Usable as a `static`.
pub struct ReqQueue {
    sched: Sched,
    harts: [SpinLock<[Entry; DEPTH]>; HARTS],
    /// Slots in use on each hart: a scan skips the harts that hold none.
    used: [AtomicU32; HARTS],
    seq: AtomicU32,
    /// Next ticket generation, and next plug token (never 0).
    gen: AtomicU32,
    /// The commands the device holds, by tag.
    inflight: SpinLock<[Option<Group>; HW_TAGS_MAX]>,
    /// One task dispatches at a time per lane. Each picks from every hart's queue, so the order is the same whoever starts it.
    dispatch: [Mutex<()>; LANES],
    /// Someone queued work, or freed a tag, since the lane's dispatcher last looked.
    pending: [AtomicBool; LANES],
    /// Tags given back. It moves after the tag is free.
    released: AtomicU32,
    /// A flush for `PREFLUSH` requests is in the device: one serves all.
    preflush_busy: AtomicBool,
    /// Times that flush was started again.
    preflush_tries: AtomicU32,
    /// The device answered [`Claim::Dead`]: reported once.
    offline: AtomicBool,
    /// A completion named an unknown tag, so the slot map is not trusted and nothing more starts.
    broken: AtomicBool,
    /// The task that sleeps in the device for everyone.
    reaper: AtomicBool,
    /// Bumped before waking `done` or `space`, so a wake cannot land between the
    /// check and the sleep. A wake that never arrives costs a slice, not the task.
    done_epoch: AtomicU32,
    space_epoch: AtomicU32,
    /// The oldest refusal of [`enqueue_only`](ReqQueue::enqueue_only) nobody slept on yet ([`sleep_for_room`]):
    /// `space_epoch` from before it, with [`REFUSED`] set. 0 for none.
    refused: AtomicU64,
    /// Waiters for `done_epoch` to move, and submitters for `space_epoch`.
    done: Sleepers,
    space: Sleepers,
    /// Writes in progress on a device of larger logical blocks.
    claims: BlockClaims,
}

impl ReqQueue {
    /// A new device is behind this queue: its next death is reported again.
    pub fn rearm(&self) {
        self.offline.store(false, Ordering::SeqCst);
    }

    /// Nothing is queued, in the device, or waiting to be collected.
    pub fn idle(&self) -> bool {
        self.used.iter().all(|n| n.load(Ordering::Acquire) == 0)
    }

    /// The device is gone: nothing more is started on it, and what is queued ends `NoDevice` as its owner waits for it.
    pub(crate) fn close(&self) {
        self.broken.store(true, Ordering::SeqCst);
        self.signal_done();
    }

    /// Another device takes the place of one that is gone. The queue is [`idle`](Self::idle).
    pub(crate) fn reopen(&self) {
        self.rearm();
        self.broken.store(false, Ordering::SeqCst);
    }

    /// A queue under the scheduler Kconfig `BLK_IOSCHED` chose.
    pub const fn new() -> Self {
        Self::with_sched(Sched::CONFIGURED)
    }

    /// [`ReqQueue::new`] in place, field by field: the slots are cleared, not copied from an image of the whole queue in `.rodata`.
    pub fn init(slot: &mut core::mem::MaybeUninit<Self>) -> &mut Self {
        let p = slot.as_mut_ptr();
        // SAFETY: `p` is valid and aligned for a `Self`, and each field is written once before `&mut *p` exists.
        unsafe {
            core::ptr::addr_of_mut!((*p).sched).write(Sched::CONFIGURED);
            core::ptr::addr_of_mut!((*p).harts).write(const { [const { SpinLock::new([EMPTY_ENTRY; DEPTH]) }; HARTS] });
            core::ptr::addr_of_mut!((*p).used).write([const { AtomicU32::new(0) }; HARTS]);
            core::ptr::addr_of_mut!((*p).seq).write(AtomicU32::new(0));
            core::ptr::addr_of_mut!((*p).gen).write(AtomicU32::new(1));
            core::ptr::addr_of_mut!((*p).inflight).write(SpinLock::new([None; HW_TAGS_MAX]));
            core::ptr::addr_of_mut!((*p).dispatch).write([const { Mutex::new(()) }; LANES]);
            core::ptr::addr_of_mut!((*p).pending).write([const { AtomicBool::new(false) }; LANES]);
            core::ptr::addr_of_mut!((*p).released).write(AtomicU32::new(0));
            core::ptr::addr_of_mut!((*p).preflush_busy).write(AtomicBool::new(false));
            core::ptr::addr_of_mut!((*p).preflush_tries).write(AtomicU32::new(0));
            core::ptr::addr_of_mut!((*p).offline).write(AtomicBool::new(false));
            core::ptr::addr_of_mut!((*p).broken).write(AtomicBool::new(false));
            core::ptr::addr_of_mut!((*p).reaper).write(AtomicBool::new(false));
            core::ptr::addr_of_mut!((*p).done_epoch).write(AtomicU32::new(0));
            core::ptr::addr_of_mut!((*p).space_epoch).write(AtomicU32::new(0));
            core::ptr::addr_of_mut!((*p).refused).write(AtomicU64::new(0));
            core::ptr::addr_of_mut!((*p).done).write(Sleepers::new(Site::BlockDone));
            core::ptr::addr_of_mut!((*p).space).write(Sleepers::new(Site::BlockSpace));
            core::ptr::addr_of_mut!((*p).claims).write(BlockClaims::new());
            &mut *p
        }
    }

    /// A queue under `sched`: for a test that drives each of them.
    pub const fn with_sched(sched: Sched) -> Self {
        ReqQueue {
            sched,
            harts: [const { SpinLock::new([EMPTY_ENTRY; DEPTH]) }; HARTS],
            used: [const { AtomicU32::new(0) }; HARTS],
            seq: AtomicU32::new(0),
            gen: AtomicU32::new(1),
            inflight: SpinLock::new([None; HW_TAGS_MAX]),
            dispatch: [const { Mutex::new(()) }; LANES],
            pending: [const { AtomicBool::new(false) }; LANES],
            released: AtomicU32::new(0),
            preflush_busy: AtomicBool::new(false),
            preflush_tries: AtomicU32::new(0),
            offline: AtomicBool::new(false),
            broken: AtomicBool::new(false),
            reaper: AtomicBool::new(false),
            done_epoch: AtomicU32::new(0),
            space_epoch: AtomicU32::new(0),
            refused: AtomicU64::new(0),
            done: Sleepers::new(Site::BlockDone),
            space: Sleepers::new(Site::BlockSpace),
            claims: BlockClaims::new(),
        }
    }

    /// Whether this submit is real-time: only under `rt-deadline`, as the kernel source answers.
    fn is_rt(&self) -> bool {
        self.sched == Sched::RtDeadline && RT_CLASS_SRC.get().is_some_and(|serves_record| serves_record())
    }

    /// Queue `req` and start it when the device can. `buf` is the kernel buffer
    /// (`count * 512` bytes; written on read, read on write), or null for no data.
    /// Sleeps for a slot, so a caller that holds tickets uses [`try_submit`](Self::try_submit).
    ///
    /// # Safety
    ///
    /// Keep the buffer valid until [`wait`](Self::wait) returns for the ticket.
    /// For a read the queue needs exclusive access. For a write the bytes must remain immutable.
    pub unsafe fn submit<H: HwQueue + ?Sized>(&self, hw: &H, req: &BlockRequest, buf: *mut u8) -> Result<Ticket, Failure> {
        not_its_server(hw)?;
        let t = self.enqueue(hw, hw.cpu() % HARTS, req, buf, 0, u64::MAX, true)?;
        self.pump(hw);
        Ok(t)
    }

    /// [`submit`](Self::submit) that answers [`Failure::Full`] instead of
    /// sleeping when the hart's queue has no free slot.
    ///
    /// # Safety
    ///
    /// As [`submit`](Self::submit).
    pub unsafe fn try_submit<H: HwQueue + ?Sized>(&self, hw: &H, req: &BlockRequest, buf: *mut u8) -> Result<Ticket, Failure> {
        let t = self.enqueue(hw, hw.cpu() % HARTS, req, buf, 0, u64::MAX, false)?;
        self.pump(hw);
        Ok(t)
    }

    /// Queue `req` and return without touching a device register. The next
    /// [`pump`](Self::pump) or [`wait`](Self::wait) starts it, for a submitter
    /// that must not do device work and hands the ticket to a task that does.
    /// It starts before `start_by`, absolute (`u64::MAX`: none), or never.
    /// After [`Failure::Full`], [`sleep_for_room`] waits for a slot.
    ///
    /// # Safety
    ///
    /// As [`submit`](Self::submit).
    pub unsafe fn enqueue_only<H: HwQueue + ?Sized>(&self, hw: &H, req: &BlockRequest, buf: *mut u8, start_by: u64) -> Result<Ticket, Failure> {
        let seen = self.space_epoch.load(Ordering::SeqCst);
        let t = self.enqueue(hw, hw.cpu() % HARTS, req, buf, 0, start_by, false);
        if matches!(t, Err(Failure::Full)) {
            self.note_refusal(seen);
        }
        t
    }

    /// Has this hart a slot for [`enqueue_only`](Self::enqueue_only)? Only a hint: another submitter may take it, or
    /// give one back. `false` is a refusal, which [`sleep_for_room`] waits on.
    pub(crate) fn has_room<H: HwQueue + ?Sized>(&self, hw: &H) -> bool {
        let seen = self.space_epoch.load(Ordering::SeqCst);
        let used = self.used[hw.cpu() % HARTS].load(Ordering::Acquire) as usize;
        let room = used + self.reserved(self.is_rt()) < DEPTH;
        if !room {
            self.note_refusal(seen);
        }
        room
    }

    /// Free slots a request leaves for the real-time class.
    fn reserved(&self, rt: bool) -> usize {
        if self.sched == Sched::RtDeadline && !rt { RT_RESERVE } else { 0 }
    }

    /// `seen`: the `space_epoch` from before the look that found no slot.
    fn note_refusal(&self, seen: u32) {
        // An older one stays: the slot freed since may be the one its submitter needs.
        let _ = self.refused.compare_exchange(0, REFUSED | u64::from(seen), Ordering::SeqCst, Ordering::SeqCst);
    }

    /// The refusal to sleep on, taken: the `space_epoch` from before it.
    pub(crate) fn take_refusal(&self) -> Option<u32> {
        let r = self.refused.swap(0, Ordering::SeqCst);
        (r != 0).then_some(r as u32)
    }

    /// The tasks listed for a free slot now.
    #[cfg(test)]
    pub(crate) fn asleep_for_room(&self) -> usize {
        self.space.tids.iter().filter(|t| t.load(Ordering::SeqCst) != 0).count()
    }

    /// Hold this task's submissions until the plug drops. Submit through [`Plug::submit`].
    pub fn plug<'q, H: HwQueue + ?Sized>(&'q self, hw: &'q H) -> Plug<'q, H> {
        let mut token = self.gen.fetch_add(1, Ordering::Relaxed);
        if token == 0 {
            token = self.gen.fetch_add(1, Ordering::Relaxed);
        }
        Plug { q: self, hw, hart: hw.cpu() % HARTS, token }
    }

    /// Put `req` on `hart`'s queue. Sleep for a slot when `block` (no ticket held), or return [`Failure::Full`].
    fn enqueue<H: HwQueue + ?Sized>(&self, hw: &H, hart: usize, req: &BlockRequest, buf: *mut u8, plug: u32, start_by: u64, block: bool) -> Result<Ticket, Failure> {
        let due_ns = self.admit(&hw.caps(), req, buf)?.min(start_by);
        let meant = if matches!(req.op, REQ_WRITE | REQ_DISCARD) { crate::data_disks::meant(self) } else { None };
        loop {
            match self.place(hart, req, buf, plug, due_ns, meant) {
                Ok(t) => return Ok(t),
                // Full: the slots are held by submitters who have not collected.
                Err(_) if !block => return Err(Failure::Full),
                Err(seen) => {
                    self.pump(hw);
                    self.space.sleep(SPACE_SLICE_NS, || self.space_epoch.load(Ordering::SeqCst) != seen);
                }
            }
        }
    }

    /// The request's start-by time, or why it is refused. A MemObj is unsupported:
    /// this layer reaches kernel buffers only.
    fn admit(&self, caps: &HwCaps, req: &BlockRequest, buf: *mut u8) -> Result<u64, Failure> {
        req.check().map_err(Failure::Refused)?;
        if req.mem != 0 {
            return Err(Failure::Refused(outcome::UNSUPPORTED));
        }
        if req.op == REQ_DISCARD && caps.max_discard_sectors == 0 {
            return Err(Failure::Refused(outcome::UNSUPPORTED));
        }
        // FUA is a bit of the write. A device without it is refused here, rather
        // than a flush invented behind the caller's back.
        if req.flags & FLAG_FUA != 0 && !caps.fua {
            return Err(Failure::Refused(outcome::UNSUPPORTED));
        }
        if req.op == REQ_DISCARD && req.count > caps.max_discard_sectors {
            return Err(Failure::Refused(outcome::BAD_ARGUMENT));
        }
        if req.has_data() && (buf.is_null() || req.count > caps.max_sectors) {
            return Err(Failure::Refused(outcome::BAD_ARGUMENT));
        }
        // A device moves whole logical blocks. `read`, `write` and `discard` cut a run at them; a request is refused.
        let per = sectors_per_block(caps.block_shift).ok_or(Failure::Refused(outcome::UNSUPPORTED))?;
        if (req.sector % per as u64 != 0 || req.count % per != 0) && !cfg!(feature = "blk-ignore-logical-size-canary") {
            return Err(Failure::Refused(outcome::BAD_ARGUMENT));
        }
        if req.count != 0 && req.sector.checked_add(req.count as u64).map_or(true, |end| end > caps.sectors) {
            return Err(Failure::Refused(outcome::BAD_ARGUMENT));
        }
        Ok(if req.deadline_ns == 0 { u64::MAX } else { now_ns().saturating_add(req.deadline_ns) })
    }

    /// One try for a slot on `hart`. `Err` is the `space_epoch` from before
    /// the try, so the sleep can wait for a change.
    fn place(&self, hart: usize, req: &BlockRequest, buf: *mut u8, plug: u32, due_ns: u64, meant: Option<u32>) -> Result<Ticket, u32> {
        let seen = self.space_epoch.load(Ordering::SeqCst);
        // Asked again after each sleep: a durable record may have started waiting.
        let rt = self.is_rt();
        let keep = self.reserved(rt);
        let mut q = self.harts[hart].lock();
        let (mut free, mut first) = (0usize, None);
        for (i, e) in q.iter().enumerate() {
            if e.st == St::Free {
                free += 1;
                first.get_or_insert(i);
            }
        }
        let Some(idx) = first.filter(|_| free > keep) else { return Err(seen) };
        let gen = self.gen.fetch_add(1, Ordering::Relaxed);
        q[idx] = Entry {
            st: St::Queued,
            gen,
            seq: self.seq.fetch_add(1, Ordering::Relaxed),
            due_ns,
            plug,
            preflushed: false,
            rt,
            tries: 0,
            since: 0,
            meant,
            out: Outcome::Ok,
            req: *req,
            buf: BufPtr(buf),
        };
        self.used[hart].fetch_add(1, Ordering::Release);
        if rt {
            RT_ADMITTED.fetch_add(1, Ordering::Relaxed);
        }
        Ok(Ticket { hart: hart as u8, idx: idx as u8, gen })
    }

    /// Release the requests plug `token` holds back on `hart`.
    fn unplug(&self, hart: usize, token: u32) {
        let mut q = self.harts[hart].lock();
        for e in q.iter_mut().filter(|e| e.plug == token) {
            e.plug = 0;
        }
    }

    /// Collect `t`, running the device until it finishes, then free its slot.
    pub fn wait<H: HwQueue + ?Sized>(&self, hw: &H, t: Ticket) -> Outcome {
        azos_sync::lockdep::might_wait_device("block request wait");
        loop {
            let seen = self.done_epoch.load(Ordering::SeqCst);
            if let Some(o) = self.collect(t) {
                return o;
            }
            self.pump(hw);
            if let Some(o) = self.collect(t) {
                return o;
            }
            self.sleep(hw, seen);
        }
    }

    fn collect(&self, t: Ticket) -> Option<Outcome> {
        let mut q = self.harts[t.hart as usize].lock();
        let e = &mut q[t.idx as usize];
        if e.gen != t.gen || e.st == St::Free {
            // A ticket that is not live: nothing can complete it.
            return Some(Outcome::Io);
        }
        if e.st != St::Done {
            return None;
        }
        let out = e.out;
        *e = EMPTY_ENTRY;
        self.used[t.hart as usize].fetch_sub(1, Ordering::Release);
        drop(q);
        self.space_epoch.fetch_add(1, Ordering::SeqCst);
        self.space.wake_all();
        Some(out)
    }

    /// A waiter may be waiting: bump the epoch, then wake.
    fn signal_done(&self) {
        self.done_epoch.fetch_add(1, Ordering::SeqCst);
        self.done.wake_all();
    }

    /// Wait for a change: the reaper sleeps in the device, everyone else on its
    /// list, for at most a slice. `seen` is the `done_epoch` from before the last look.
    fn sleep<H: HwQueue + ?Sized>(&self, hw: &H, seen: u32) {
        if self.reaper.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire).is_ok() {
            let slept = hw.wait(now_ns().saturating_add(SLICE_NS));
            self.reaper.store(false, Ordering::Release);
            if !slept {
                core::hint::spin_loop();
            }
            self.signal_done();
        } else {
            self.done.sleep(SLICE_NS, || self.done_epoch.load(Ordering::SeqCst) != seen || !self.reaper.load(Ordering::Acquire));
        }
    }

    /// Reap finished commands, then start queued work the device can take.
    pub fn pump<H: HwQueue + ?Sized>(&self, hw: &H) {
        let lane = hw.cpu() % hw.queues().clamp(1, LANES);
        let pending = &self.pending[lane];
        loop {
            self.reap(hw);
            // After the reap: a tag it freed is news to a dispatcher that found none.
            pending.store(true, Ordering::SeqCst);
            let Some(guard) = self.dispatch[lane].try_lock() else {
                // The dispatcher re-checks `pending` after it lets go.
                return;
            };
            pending.store(false, Ordering::SeqCst);
            let died_at = self.dispatch_all(hw);
            drop(guard);
            if let Some(lba) = died_at {
                report(TimeoutAction::Offline, lba, 0);
            }
            if !pending.load(Ordering::SeqCst) {
                return;
            }
        }
    }

    /// Queued work appeared outside a submit: a dispatcher that has scanned already looks again.
    fn look_again(&self) {
        for p in &self.pending {
            p.store(true, Ordering::SeqCst);
        }
    }

    fn release<H: HwQueue + ?Sized>(&self, hw: &H, tag: u8) {
        hw.release(tag);
        self.released.fetch_add(1, Ordering::SeqCst);
    }

    fn reap<H: HwQueue + ?Sized>(&self, hw: &H) {
        let mut out = [HwDone { tag: 0, status: HwStatus::Ok, again: false }; HW_TAGS_MAX];
        let n = hw.reap(&mut out);
        for d in &out[..n.min(HW_TAGS_MAX)] {
            let Some(g) = self.inflight.lock().get_mut(d.tag as usize).and_then(|s| s.take()) else {
                // Do not release the tag: it may be one a submitter claimed and has not
                // started, so the device is cut off instead.
                if !cfg!(feature = "queue-foreign-tag-canary") {
                    self.broken.store(true, Ordering::SeqCst);
                }
                azos_records::kerr!("[BLOCK] the device completed tag {} that no command holds: no more commands are started on it", d.tag);
                continue;
            };
            self.complete(hw, d.tag, g, d.status, d.again);
        }
        if n > 0 {
            self.signal_done();
        }
    }

    fn complete<H: HwQueue + ?Sized>(&self, hw: &H, tag: u8, g: Group, status: HwStatus, again: bool) {
        // A flush a reset cut is not asked again: nothing says the volatile cache outlived the reset, and a second flush would answer for writes it lost.
        let flush = matches!(g.kind, Kind::Flush | Kind::PreFlush { .. });
        let again = (again || (status == HwStatus::Reset && !flush)) && !cfg!(feature = "blk-no-retry-canary");
        match g.kind {
            Kind::Read if status == HwStatus::Ok => {
                let mut off = 0usize;
                for m in &g.m[..g.n as usize] {
                    let Some(dst) = self.read_dst(m) else { continue };
                    let len = dst.len();
                    hw.copy_out(tag, off, dst);
                    off += len;
                }
                self.release(hw, tag);
                self.finish(&g, Outcome::Ok);
            }
            Kind::PreFlush { before } => {
                self.release(hw, tag);
                if again && self.preflush_tries.fetch_add(1, Ordering::SeqCst) < RETRIES {
                    // The requests that wait for it are still queued: the next pick starts it again.
                    self.preflush_busy.store(false, Ordering::SeqCst);
                    self.look_again();
                } else {
                    self.preflush_tries.store(0, Ordering::SeqCst);
                    self.preflush_over(before, status);
                }
            }
            _ => {
                self.release(hw, tag);
                self.end(&g, outcome_of(status), again);
            }
        }
        if status == HwStatus::Timeout {
            let waited = azos_time::now().saturating_sub(g.started);
            let ms = waited.saturating_mul(1000) / azos_time::TIMER_FREQ.max(1);
            report(TimeoutAction::Failed, g.lba, ms);
        }
    }

    /// Where a live read member's sectors go.
    fn read_dst(&self, m: &Member) -> Option<&mut [u8]> {
        let (count, buf) = self.member(m)?;
        // SAFETY: the member's submitter waits for this request
        // (`BufPtr`), and `submit` checked the buffer is `count * 512`
        // bytes.
        Some(unsafe { core::slice::from_raw_parts_mut(buf.0, count as usize * SECTOR) })
    }

    /// The pre-flush ended with `status`.
    fn preflush_over(&self, before: u32, status: HwStatus) {
        self.preflush_busy.store(false, Ordering::SeqCst);
        // A device with nothing to flush (`Unsupported`) has nothing to order either.
        self.cover(before, matches!(status, HwStatus::Ok | HwStatus::Unsupported));
    }

    /// Sector count and buffer of a live member.
    fn member(&self, m: &Member) -> Option<(u32, BufPtr)> {
        let q = self.harts[m.hart as usize].lock();
        let e = &q[m.idx as usize];
        (e.gen == m.gen && e.st == St::Picked).then_some((e.req.count, e.buf))
    }

    /// Every member of `g` is over with `out`.
    fn finish(&self, g: &Group, out: Outcome) {
        self.end(g, out, false);
    }

    /// Every member of `g` is over with `out`. With `again` one is queued once more instead: at most [`RETRIES`] times, within [`RETRY_FOR_MS`] and before its deadline. Its buffer is still lent, and the device is done with it.
    fn end(&self, g: &Group, out: Outcome, again: bool) {
        let (tick, now) = (azos_time::now(), now_ns());
        for m in &g.m[..g.n as usize] {
            let mut q = self.harts[m.hart as usize].lock();
            let e = &mut q[m.idx as usize];
            if e.gen == m.gen && e.st == St::Picked {
                let waited_ms = tick.saturating_sub(e.since).saturating_mul(1000) / azos_time::TIMER_FREQ.max(1);
                if again && e.tries < RETRIES && waited_ms < RETRY_FOR_MS && now < e.due_ns {
                    e.tries += 1;
                    e.st = St::Queued;
                    continue;
                }
                e.st = St::Done;
                e.out = out;
                if g.kind == Kind::Write && out == Outcome::Ok {
                    // The write ledger only does atomics, so it may run under the hart lock.
                    crate::write_observer::account(e.req.owner, e.req.count as u64 * SECTOR as u64);
                }
            }
        }
        if again {
            self.look_again();
        }
        self.signal_done();
    }

    /// The pre-flush that started at sequence `before` is over: earlier `PREFLUSH` requests proceed, or fail with it.
    fn cover(&self, before: u32, flushed: bool) {
        for h in 0..HARTS {
            if self.used[h].load(Ordering::Acquire) == 0 {
                continue;
            }
            let mut q = self.harts[h].lock();
            for e in q.iter_mut() {
                if e.st == St::Queued && e.needs_preflush() && older(e.seq, before) {
                    if flushed {
                        e.preflushed = true;
                    } else {
                        e.st = St::Done;
                        e.out = Outcome::PreFlush;
                    }
                }
            }
        }
        self.signal_done();
    }

    /// Start what the device takes. Returns the first sector of the request that found the device dead, the
    /// first time: the caller reports it once the dispatch lock is released.
    fn dispatch_all<H: HwQueue + ?Sized>(&self, hw: &H) -> Option<u64> {
        let caps = hw.caps();
        let mut died_at = None;
        loop {
            let Pick::Group(mut g) = self.pick(&caps) else { return died_at };
            if g.meant.is_some_and(|n| n != hw.arrivals()) {
                self.fail(&g, Outcome::Reset);
                continue;
            }
            let seen = self.released.load(Ordering::SeqCst);
            let claim = if self.broken.load(Ordering::SeqCst) { Claim::Dead } else if g.urgent { hw.claim_urgent() } else { hw.claim() };
            let tag = match self.tag_of(&g, claim, &mut died_at) {
                Ok(tag) => tag,
                Err(true) => continue,
                // A tag freed since the claim: whoever freed it may have scanned while this lane held the request.
                Err(false) if self.released.load(Ordering::SeqCst) != seen && !cfg!(feature = "blk-freed-tag-missed-canary") => continue,
                Err(false) => return died_at,
            };
            g.started = azos_time::now();
            self.inflight.lock()[tag as usize] = Some(g);
            if !self.start(hw, tag, &g) {
                self.inflight.lock()[tag as usize] = None;
                self.release(hw, tag);
                // Out of service for a while: the request waits, as for `Busy`.
                if hw.parked() {
                    self.give_back(&g);
                    return died_at;
                }
                self.fail(&g, Outcome::Io);
            }
        }
    }

    /// The tag `claim` gives `g`; `Err(true)`: `g` is over, pick the next;
    /// `Err(false)`: `g` is back in the queue, the device cannot take more. A dead device, the first
    /// time, leaves `g`'s sector in `died_at`.
    fn tag_of(&self, g: &Group, claim: Claim, died_at: &mut Option<u64>) -> Result<u8, bool> {
        match claim {
            Claim::Tag(t) if (t as usize) < HW_TAGS_MAX => Ok(t),
            Claim::Tag(_) => {
                // More tags than the layer tracks breaks the `HwQueue` contract, so nothing starts.
                self.fail(g, Outcome::Io);
                Err(true)
            }
            Claim::Busy => {
                self.give_back(g);
                Err(false)
            }
            Claim::Dead => {
                self.fail(g, Outcome::NoDevice);
                if !self.offline.swap(true, Ordering::SeqCst) {
                    *died_at = Some(g.lba);
                }
                Err(true)
            }
        }
    }

    /// The group could not be started: back to the queue, or over.
    fn give_back(&self, g: &Group) {
        if let Kind::PreFlush { .. } = g.kind {
            self.preflush_busy.store(false, Ordering::SeqCst);
            return;
        }
        for m in &g.m[..g.n as usize] {
            let mut q = self.harts[m.hart as usize].lock();
            let e = &mut q[m.idx as usize];
            if e.gen == m.gen && e.st == St::Picked {
                e.st = St::Queued;
            }
        }
    }

    fn fail(&self, g: &Group, out: Outcome) {
        if let Kind::PreFlush { before } = g.kind {
            self.preflush_busy.store(false, Ordering::SeqCst);
            self.cover(before, false);
        } else {
            self.finish(g, out);
        }
    }

    fn start<H: HwQueue + ?Sized>(&self, hw: &H, tag: u8, g: &Group) -> bool {
        let empty: &[u8] = &[];
        let mut segs = [empty; MERGE_MAX];
        let Some(n) = self.segments(g, &mut segs) else { return false };
        let cmd = HwCmd { op: hw_op(g.kind), lba: g.lba, sectors: g.sectors, fua: g.fua, segs: &segs[..n] };
        hw.start(tag, &cmd).is_ok()
    }

    /// The buffers of a write group, in order; `None` if a member is gone.
    fn segments<'a>(&self, g: &Group, segs: &mut [&'a [u8]; MERGE_MAX]) -> Option<usize> {
        let mut n = 0;
        if g.kind == Kind::Write {
            for m in &g.m[..g.n as usize] {
                let (count, buf) = self.member(m)?;
                // SAFETY: the submitter waits for this request (`BufPtr`); the
                // buffer holds `count * 512` bytes (checked at submit) and a
                // write's is not modified while the request is queued.
                segs[n] = unsafe { core::slice::from_raw_parts(buf.0 as *const u8, count as usize * SECTOR) };
                n += 1;
            }
        }
        Some(n)
    }

    /// Sort key for a queued request: smaller starts first ([`goes_before`]).
    fn rank(&self, e: &Entry) -> Rank {
        match self.sched {
            Sched::None => Rank { class: 0, due: u64::MAX, seq: e.seq },
            Sched::MqDeadline => Rank { class: 0, due: e.due_ns, seq: e.seq },
            Sched::RtDeadline => Rank { class: if e.rt { 0 } else { 1 }, due: e.due_ns, seq: e.seq },
        }
    }

    /// Hart, slot and generation of the queued request that starts next. One past its deadline ends here.
    fn best(&self, now: u64) -> Option<(usize, usize, u32)> {
        let flush_busy = self.preflush_busy.load(Ordering::SeqCst);
        let mut head: Option<(Rank, usize, usize, u32)> = None;
        let mut expired = false;
        for h in 0..HARTS {
            if self.used[h].load(Ordering::Acquire) == 0 {
                continue;
            }
            let mut q = self.harts[h].lock();
            for (i, e) in q.iter_mut().enumerate() {
                if e.st != St::Queued || e.plug != 0 {
                    continue;
                }
                if e.due_ns != u64::MAX && now >= e.due_ns {
                    e.st = St::Done;
                    e.out = Outcome::Deadline;
                    expired = true;
                    continue;
                }
                if e.needs_preflush() && flush_busy {
                    continue;
                }
                let rank = self.rank(e);
                if head.map_or(true, |(best, ..)| goes_before(&rank, &best)) {
                    head = Some((rank, h, i, e.gen));
                }
            }
        }
        if expired {
            self.signal_done();
        }
        head.map(|(_, h, i, gen)| (h, i, gen))
    }

    /// Take request `gen` of slot `i` on `hart` for a command, and what it is. `None`: another lane has it. One that needs a flush first stays queued.
    fn take(&self, h: usize, i: usize, gen: u32) -> Option<(Member, Entry)> {
        let mut q = self.harts[h].lock();
        let e = &mut q[i];
        if e.gen != gen || e.st != St::Queued {
            return None;
        }
        if !e.needs_preflush() {
            e.st = St::Picked;
            if e.tries == 0 {
                e.since = azos_time::now();
            }
        }
        Some((Member { hart: h as u8, idx: i as u8, gen }, *e))
    }

    /// The next command: the best queued request, with neighbours merged in.
    /// What it takes is marked `Picked`. A request past its deadline ends here.
    fn pick(&self, caps: &HwCaps) -> Pick {
        let now = now_ns();
        let (mut g, head) = loop {
            let Some((h, i, gen)) = self.best(now) else { return Pick::Nothing };
            // Another lane may have taken it since the scan.
            let Some((m, e)) = self.take(h, i, gen) else { continue };
            if e.needs_preflush() {
                // The flush comes first, for every PREFLUSH request queued so far.
                if self.preflush_busy.swap(true, Ordering::SeqCst) {
                    continue;
                }
                return Pick::Group(Group { kind: Kind::PreFlush { before: self.seq.load(Ordering::Relaxed) }, urgent: e.rt, ..NO_GROUP });
            }
            let kind = match e.req.op {
                REQ_READ => Kind::Read,
                REQ_WRITE => Kind::Write,
                REQ_DISCARD => Kind::Discard,
                _ => Kind::Flush,
            };
            let mut g = Group { kind, n: 1, lba: e.req.sector, sectors: e.req.count, fua: e.req.flags & FLAG_FUA != 0, urgent: e.rt, meant: e.meant, ..NO_GROUP };
            g.m[0] = m;
            break (g, e);
        };
        let (hreq, hrt) = (head.req, head.rt);
        // One that failed goes alone, so a bad sector fails only the request that names it.
        if head.tries != 0 || !matches!(g.kind, Kind::Read | Kind::Write) {
            return Pick::Group(g);
        }
        // Merge same-owner neighbours of the same operation onto either end, within the device's largest command.
        while (g.n as usize) < MERGE_MAX {
            let mut found: Option<(usize, usize, u32, BlockRequest)> = None;
            'scan: for h in 0..HARTS {
                if self.used[h].load(Ordering::Acquire) == 0 {
                    continue;
                }
                let q = self.harts[h].lock();
                for (i, e) in q.iter().enumerate() {
                    if e.st != St::Queued || e.plug != 0 || e.needs_preflush() || e.tries != 0 {
                        continue;
                    }
                    if e.due_ns != u64::MAX && now >= e.due_ns {
                        continue;
                    }
                    let r = &e.req;
                    if e.rt != hrt
                        || e.meant != g.meant
                        || r.op != hreq.op
                        || r.owner != hreq.owner
                        || (r.flags & FLAG_FUA) != (hreq.flags & FLAG_FUA)
                        || g.sectors.checked_add(r.count).map_or(true, |t| t > caps.max_sectors)
                    {
                        continue;
                    }
                    if r.sector == g.lba + g.sectors as u64 || r.sector + r.count as u64 == g.lba {
                        found = Some((h, i, e.gen, *r));
                        break 'scan;
                    }
                }
            }
            let Some((h, i, gen, r)) = found else { break };
            let Some((m, _)) = self.take(h, i, gen) else { continue };
            if r.sector < g.lba {
                let n = g.n as usize;
                g.m.copy_within(0..n, 1);
                g.m[0] = m;
                g.lba = r.sector;
            } else {
                g.m[g.n as usize] = m;
            }
            g.n += 1;
            g.sectors += r.count;
        }
        Pick::Group(g)
    }

    /// Read `count` sectors at `sector` into `buf` and wait. A block the run cuts is read whole.
    pub fn read<H: HwQueue + ?Sized>(&self, hw: &H, owner: u32, sector: u64, count: u32, buf: &mut [u8]) -> Result<(), Failure> {
        let per = larger_blocks(&hw.caps(), sector, count, buf.len())?;
        if per == 1 {
            return self.read_blocks(hw, owner, sector, buf, count);
        }
        let run = split(per, sector, count);
        let mut block = block_buf(if run.head.is_some() || run.tail.is_some() { per as usize * SECTOR } else { 0 })?;
        let (head, rest) = buf[..count as usize * SECTOR].split_at_mut(run.head.map_or(0, |e| e.n as usize * SECTOR));
        let (body, tail) = rest.split_at_mut(run.body.1 as usize * SECTOR);
        for (edge, out) in [(run.head, head), (run.tail, tail)] {
            let Some(e) = edge else { continue };
            self.read_blocks(hw, owner, e.block, &mut block, per)?;
            out.copy_from_slice(&block[e.from as usize * SECTOR..][..out.len()]);
        }
        self.read_blocks(hw, owner, run.body.0, body, run.body.1)
    }

    /// Write `count` sectors from `buf` at `sector` and wait. `FUA` applies to each request, and one flush goes ahead of a `PREFLUSH` run.
    /// A block the run cuts is read, changed and written whole, with no other write of the run's blocks in between. A failed read leaves the medium as it was.
    pub fn write<H: HwQueue + ?Sized>(&self, hw: &H, owner: u32, sector: u64, count: u32, flags: u32, buf: &[u8]) -> Result<(), Failure> {
        let per = larger_blocks(&hw.caps(), sector, count, buf.len())?;
        if per == 1 || count == 0 {
            return self.write_blocks(hw, owner, sector, buf, count, flags);
        }
        let run = split(per, sector, count);
        let size = per as usize * SECTOR;
        // Before the claim: an allocation may wait for memory.
        let mut cut = block_buf(size * (run.head.is_some() as usize + run.tail.is_some() as usize))?;
        let (head, rest) = buf[..count as usize * SECTOR].split_at(run.head.map_or(0, |e| e.n as usize * SECTOR));
        let (body, tail) = rest.split_at(run.body.1 as usize * SECTOR);

        let (first, end) = (sector / per as u64 * per as u64, (sector + count as u64).next_multiple_of(per as u64));
        let _claim = self.claims.claim(first, end);
        let edges = [(run.head, head), (run.tail, tail)].into_iter().filter_map(|(e, data)| Some((e?, data)));
        for (block, (e, data)) in cut.chunks_exact_mut(size).zip(edges) {
            self.read_blocks(hw, owner, e.block, block, per)?;
            block[e.from as usize * SECTOR..][..data.len()].copy_from_slice(data);
        }
        let (head, tail) = cut.split_at(if run.head.is_some() { size } else { 0 });
        let mut flags = flags;
        for (at, data) in [(run.head.map_or(0, |e| e.block), head), (run.body.0, body), (run.tail.map_or(0, |e| e.block), tail)] {
            if !data.is_empty() {
                self.write_blocks(hw, owner, at, data, (data.len() / SECTOR) as u32, flags)?;
                // Each piece starts after the one before it, so the first one's flush is ahead of all.
                flags &= !FLAG_PREFLUSH;
            }
        }
        Ok(())
    }

    fn read_blocks<H: HwQueue + ?Sized>(&self, hw: &H, owner: u32, sector: u64, buf: &mut [u8], count: u32) -> Result<(), Failure> {
        self.transfer(hw, owner, false, sector, count, 0, buf.as_mut_ptr(), buf.len())
    }

    fn write_blocks<H: HwQueue + ?Sized>(&self, hw: &H, owner: u32, sector: u64, buf: &[u8], count: u32, flags: u32) -> Result<(), Failure> {
        // The queue only reads a write's buffer, so the `*mut u8` a request carries is never stored through.
        self.transfer(hw, owner, true, sector, count, flags, buf.as_ptr() as *mut u8, buf.len())
    }

    /// Transfer `count` sectors at `sector` and wait. Only the initial batch is plugged.
    /// `buf` and `buf_len` are those of the caller's slice, which every ticket is waited for within.
    fn transfer<H: HwQueue + ?Sized>(
        &self,
        hw: &H,
        owner: u32,
        write: bool,
        sector: u64,
        count: u32,
        flags: u32,
        buf: *mut u8,
        buf_len: usize,
    ) -> Result<(), Failure> {
        let total = (count as usize).checked_mul(SECTOR).ok_or(Failure::Refused(outcome::BAD_ARGUMENT))?;
        if buf_len < total {
            return Err(Failure::Refused(outcome::BAD_ARGUMENT));
        }
        not_its_server(hw)?;
        let max = hw.caps().max_sectors.max(1);
        let chunks = (count as usize).div_ceil(max as usize);
        let mut ring: [Option<Ticket>; DEPTH] = [None; DEPTH];
        let mut result: Result<(), Failure> = Ok(());
        let (mut next, mut waited) = (0usize, 0usize);
        let request = |k: usize| -> BlockRequest {
            let first = k as u32 * max;
            let mut req = BlockRequest::rw(write, sector + first as u64, (count - first).min(max), owner);
            req.flags = flags;
            req
        };
        // Request `k` lends a range of `buf`, and every ticket is waited for
        // before this returns, including after a failure.
        //
        // SAFETY: `k < chunks = ceil(count / max)`, so `k * max < count`, and
        // `buf_len >= count * SECTOR` was checked above: the offset stays
        // inside the caller's buffer.
        let ptr = |k: usize| unsafe { buf.add(k * max as usize * SECTOR) };
        // Plugged so these are all queued before the first starts.
        {
            let plug = self.plug(hw);
            while next < chunks && next - waited < DEPTH {
                // SAFETY: `ptr(next)` lies in `buf`, which the caller keeps
                // valid for the whole call, and every ticket made here is
                // waited for before the call returns (the loops below, also
                // after a failure), so the buffer outlives each `wait`.
                match unsafe { plug.submit(&request(next), ptr(next)) } {
                    Ok(t) => ring[next % DEPTH] = Some(t),
                    Err(Failure::Full) => break,
                    Err(e) => {
                        result = Err(e);
                        break;
                    }
                }
                next += 1;
            }
        }
        // Collect the oldest and submit in its place. A full queue is answered
        // by collecting while tickets are held. With none held, sleeping is safe.
        while result.is_ok() && waited < chunks {
            while result.is_ok() && next < chunks && next - waited < DEPTH {
                // SAFETY: as the plugged submit above: `ptr(next)` is in
                // `buf`, and this ticket is waited for before returning.
                let r = unsafe {
                    if next == waited {
                        self.submit(hw, &request(next), ptr(next))
                    } else {
                        self.try_submit(hw, &request(next), ptr(next))
                    }
                };
                match r {
                    Ok(t) => {
                        ring[next % DEPTH] = Some(t);
                        next += 1;
                    }
                    Err(Failure::Full) => break,
                    Err(e) => result = Err(e),
                }
            }
            if waited < next {
                if let Some(t) = ring[waited % DEPTH].take() {
                    note(&mut result, self.wait(hw, t));
                }
                waited += 1;
            }
        }
        // After a failure, still wait: the device may be writing those buffers.
        while waited < next {
            if let Some(t) = ring[waited % DEPTH].take() {
                note(&mut result, self.wait(hw, t));
            }
            waited += 1;
        }
        result
    }

    /// One request of a [`azos_drv_api::block::BlockDev`], finished on return.
    pub fn request<H: HwQueue + ?Sized>(&self, hw: &H, owner: u32, req: BlockReq<'_>) -> Result<(), BlockError> {
        match (req.op, req.data) {
            (BlockOp::Read, BlockData::Read(buf)) => self.read(hw, owner, req.sector, req.count, buf),
            (BlockOp::Write, BlockData::Write(buf)) => self.write(hw, owner, req.sector, req.count, req.flags, buf),
            (BlockOp::Flush, _) => self.flush(hw, owner),
            (BlockOp::Discard, BlockData::Runs(runs)) => self.discard(hw, owner, req.sector, runs, azos_limits::BLK_DISCARD_BATCHED),
            _ => return Err(BlockError::Invalid),
        }
        .map_err(BlockError::from)
    }

    /// Queue a flush: every write that completed so far is durable once [`Self::wait`] answers `Ok`.
    pub fn start_flush<H: HwQueue + ?Sized>(&self, hw: &H, owner: u32) -> Result<Ticket, Failure> {
        // SAFETY: a flush has no buffer.
        unsafe { self.submit(hw, &BlockRequest::flush(owner), core::ptr::null_mut()) }
    }

    /// [`Self::start_flush`], waited for.
    pub fn flush<H: HwQueue + ?Sized>(&self, hw: &H, owner: u32) -> Result<(), Failure> {
        match self.wait(hw, self.start_flush(hw, owner)?) {
            Outcome::Ok => Ok(()),
            o => Err(Failure::Ended(o)),
        }
    }

    /// Deallocate `ranges` off `base` (a hint: not ordered, and not a list of wanted sectors).
    /// `together` batches a queue depth; every request is waited for. A block a range only cuts is kept.
    pub fn discard<H: HwQueue + ?Sized>(&self, hw: &H, owner: u32, base: u64, ranges: &[(u64, u32)], together: bool) -> Result<(), Failure> {
        let caps = hw.caps();
        let per = sectors_per_block(caps.block_shift).ok_or(Failure::Refused(outcome::UNSUPPORTED))?;
        let max = caps.max_discard_sectors / per * per;
        if max == 0 {
            return Err(Failure::Refused(outcome::UNSUPPORTED));
        }
        let per = per as u64;
        // `(first, count)` of range `i`'s whole blocks, on the medium.
        let range = |i: usize| {
            let &(first, count) = ranges.get(i)?;
            let first = base.saturating_add(first);
            let end = first.saturating_add(count as u64) / per * per;
            let first = first.div_ceil(per).saturating_mul(per);
            Some((first, end.saturating_sub(first) as u32))
        };
        let depth = if together { DEPTH } else { 1 };
        let mut ring: [Option<Ticket>; DEPTH] = [None; DEPTH];
        let mut result: Result<(), Failure> = Ok(());
        let (mut ri, mut roff) = (0usize, 0u32);
        let (mut next, mut waited) = (0usize, 0usize);
        loop {
            while result.is_ok() && next - waited < depth {
                while range(ri).is_some_and(|(_, count)| roff >= count) {
                    ri += 1;
                    roff = 0;
                }
                let Some((first, count)) = range(ri) else { break };
                let n = (count - roff).min(max);
                let req = BlockRequest { op: REQ_DISCARD, ..BlockRequest::rw(false, first + roff as u64, n, owner) };
                // A full queue is collected, never slept on while tickets are held.
                // SAFETY: a discard has no buffer.
                let r = unsafe {
                    if next == waited {
                        self.submit(hw, &req, core::ptr::null_mut())
                    } else {
                        self.try_submit(hw, &req, core::ptr::null_mut())
                    }
                };
                match r {
                    Ok(t) => {
                        ring[next % DEPTH] = Some(t);
                        next += 1;
                        roff += n;
                    }
                    Err(Failure::Full) => break,
                    Err(e) => result = Err(e),
                }
            }
            if waited == next {
                return result;
            }
            if let Some(t) = ring[waited % DEPTH].take() {
                let o = self.wait(hw, t);
                if o != Outcome::Ok && result.is_ok() {
                    result = Err(Failure::Ended(o));
                }
            }
            waited += 1;
        }
    }
}

impl Default for ReqQueue {
    fn default() -> Self {
        Self::new()
    }
}

/// One task's held submissions on one hart. Dropping it releases them and runs the device.
pub struct Plug<'q, H: HwQueue + ?Sized = dyn HwQueue> {
    q: &'q ReqQueue,
    hw: &'q H,
    hart: usize,
    token: u32,
}

impl<H: HwQueue + ?Sized> Plug<'_, H> {
    /// [`ReqQueue::try_submit`], held until the plug drops. [`Failure::Full`]
    /// means drop the plug (that releases what is held), then wait and retry.
    ///
    /// # Safety
    ///
    /// As [`ReqQueue::submit`]: the buffer outlives the ticket's `wait`.
    pub unsafe fn submit(&self, req: &BlockRequest, buf: *mut u8) -> Result<Ticket, Failure> {
        self.q.enqueue(self.hw, self.hart, req, buf, self.token, u64::MAX, false)
    }
}

impl<H: HwQueue + ?Sized> Drop for Plug<'_, H> {
    fn drop(&mut self) {
        self.q.unplug(self.hart, self.token);
        self.q.pump(self.hw);
    }
}

static GLOBAL: ReqQueue = ReqQueue::new();

/// The boot disk's queue.
pub(crate) fn boot_queue() -> &'static ReqQueue {
    &GLOBAL
}

/// The mark of a refusal in [`ReqQueue`]'s `refused`, above the epoch.
const REFUSED: u64 = 1 << 32;

/// Sleep until one of `queues` gives a slot back that it lacked when it refused [`ReqQueue::enqueue_only`], at most a
/// slice. A slot freed since the refusal ends it at once. `false`: the caller cannot sleep.
pub(crate) fn sleep_for_room<const N: usize>(queues: [&ReqQueue; N]) -> bool {
    let tid = azos_sync::wait_seam::current();
    let seen = queues.map(|q| q.take_refusal());
    // On each list first, then the epochs: a slot freed meanwhile is seen here or wakes.
    let at: [Option<usize>; N] =
        core::array::from_fn(|n| if tid != 0 && seen[n].is_some() { queues[n].space.enter(tid) } else { None });
    let freed = || queues.iter().zip(seen).any(|(q, s)| s.is_some_and(|s| q.space_epoch.load(Ordering::SeqCst) != s));
    let slept = freed() || {
        let deadline = azos_time::deadline_after_ns(SLICE_NS);
        let blocked = azos_sync::wait_seam::block_until(deadline);
        if blocked && azos_time::now() >= deadline {
            azos_sync::waitstat::note_expiry(Site::BlockSpace, freed());
        }
        blocked
    };
    for (q, slot) in queues.iter().zip(at) {
        q.space.leave(slot);
    }
    slept
}

/// The one boot disk, bound at bring-up: the first PCI controller, else virtio-blk.
/// A closed set, so `blkdev` calls statically. Any other disk has its own queue ([`crate::data_disks`]).
#[derive(Clone, Copy)]
pub enum Bound {
    VirtioBlk,
    #[cfg(feature = "nvme")]
    Nvme(&'static crate::nvme::Nvme),
    #[cfg(feature = "ahci")]
    Ahci(&'static crate::ahci::Ahci<azos_drvkit::Window>),
    /// A USB disk. Never the boot disk: it can be pulled out.
    Usb(&'static dyn HwQueue),
    /// A host test's fake device.
    #[cfg(not(target_os = "none"))]
    Host(&'static dyn HwQueue),
}

impl Bound {
    pub(crate) fn device(self) -> &'static dyn HwQueue {
        match self {
            Bound::VirtioBlk => &azos_drv_virtio::virtio::blk::VIRTIO_BLK,
            #[cfg(feature = "nvme")]
            Bound::Nvme(c) => c,
            #[cfg(feature = "ahci")]
            Bound::Ahci(c) => c,
            Bound::Usb(d) => d,
            #[cfg(not(target_os = "none"))]
            Bound::Host(d) => d,
        }
    }

    pub(crate) fn same(self, other: Bound) -> bool {
        match (self, other) {
            (Bound::VirtioBlk, Bound::VirtioBlk) => true,
            #[cfg(feature = "nvme")]
            (Bound::Nvme(a), Bound::Nvme(b)) => core::ptr::eq(a, b),
            #[cfg(feature = "ahci")]
            (Bound::Ahci(a), Bound::Ahci(b)) => core::ptr::eq(a, b),
            (Bound::Usb(a), Bound::Usb(b)) => core::ptr::addr_eq(a, b),
            #[cfg(not(target_os = "none"))]
            (Bound::Host(a), Bound::Host(b)) => core::ptr::addr_eq(a, b),
            #[allow(unreachable_patterns, reason = "unreachable once every Bound variant is compiled in")]
            _ => false,
        }
    }
}

static BOUND: SpinLock<Option<Bound>> = SpinLock::new(None);

/// Another device is already the block device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AlreadyBound;

/// Put `dev` in `slot` unless it holds a device: the one decision `bind` makes, on any slot.
pub fn bind_in(slot: &SpinLock<Option<Bound>>, dev: Bound) -> Result<(), AlreadyBound> {
    let mut held = slot.lock();
    if held.is_some() && !cfg!(feature = "queue-bind-overwrite-canary") {
        return Err(AlreadyBound);
    }
    *held = Some(dev);
    Ok(())
}

/// Drive `dev` from now on. Once, at bring-up: reads, writes, and flushes become its requests.
/// A second device is refused and the first stays bound.
pub fn bind(dev: Bound) -> Result<(), AlreadyBound> {
    bind_in(&BOUND, dev)
}

/// No device is the block device any more. At bring-up only: nothing is queued.
pub(crate) fn unbind() {
    *BOUND.lock() = None;
}

/// The next device starts clean: a disk asked for its table before the boot disk was chosen may have died. Everything queued was waited for.
#[cfg(any(feature = "nvme", feature = "ahci", not(any(feature = "starfive", feature = "spacemit"))))]
pub(crate) fn forget_faults() {
    GLOBAL.offline.store(false, Ordering::SeqCst);
    GLOBAL.broken.store(false, Ordering::SeqCst);
}

/// `dev` was bound again after an unbind: its next death is reported again.
pub fn rebound(dev: Bound) {
    if BOUND.lock().is_some_and(|b| b.same(dev)) {
        GLOBAL.offline.store(false, Ordering::SeqCst);
        GLOBAL.broken.store(false, Ordering::SeqCst);
    }
}

/// The device bound by [`bind`], if any.
#[inline]
pub fn bound() -> Option<Bound> {
    *BOUND.lock()
}

/// [`ReqQueue::transfer`] on the bound device's queue: a read.
#[inline]
pub fn read<H: HwQueue + ?Sized>(hw: &H, owner: u32, sector: u64, count: u32, buf: &mut [u8]) -> Result<(), Failure> {
    GLOBAL.read(hw, owner, sector, count, buf)
}

/// Queue a read or write of `count` sectors at `sector` and do not start it.
/// Keep `buf` lent until [`wait`] returns for the ticket. `start_by_ns` is monotonic, 0 for none: one already behind still queues, and ends [`Outcome::Deadline`].
///
/// # Safety
///
/// As [`ReqQueue::submit`].
pub unsafe fn enqueue<H: HwQueue + ?Sized>(hw: &H, owner: u32, write: bool, sector: u64, count: u32, buf: *mut u8, start_by_ns: u64) -> Result<Ticket, Failure> {
    let start_by = if start_by_ns == 0 { u64::MAX } else { start_by_ns };
    GLOBAL.enqueue_only(hw, &BlockRequest::rw(write, sector, count, owner), buf, start_by)
}

/// [`ReqQueue::wait`] on the bound device's queue.
#[inline]
pub fn wait<H: HwQueue + ?Sized>(hw: &H, t: Ticket) -> Outcome {
    GLOBAL.wait(hw, t)
}

/// [`ReqQueue::request`] on the bound device's queue.
#[inline]
pub fn request<H: HwQueue + ?Sized>(hw: &H, owner: u32, req: BlockReq<'_>) -> Result<(), BlockError> {
    GLOBAL.request(hw, owner, req)
}

/// Tell the kernel's sink, if it registered one ([`set_timeout_sink`]).
fn report(action: TimeoutAction, sector: u64, waited_ms: u64) {
    if let Some(sink) = TIMEOUT_SINK.get() {
        sink(action, sector, waited_ms);
    }
}

/// Monotonic nanoseconds.
pub(crate) fn now_ns() -> u64 {
    let t = azos_time::now();
    let f = azos_time::TIMER_FREQ;
    (t / f).saturating_mul(1_000_000_000).saturating_add((t % f) * 1_000_000_000 / f)
}
