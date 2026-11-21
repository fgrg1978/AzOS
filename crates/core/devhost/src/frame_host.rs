// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The `Frame` interface the kernel hosts (`frame.0`) and its pool.
//!
//! The pool starts empty; the boot lends on the first attach. [`LINK`] is the
//! companion sender; `1..` are ring-3 readers. A first `next` needs the `cam`
//! effect (default-deny) and learns nothing of the pool without it. Grant,
//! refusal and the first frame are `cam-capture` records. `close` and
//! [`release_all`] drop the cursor so a dead reader does not hold capture.
//! The buffer is checked before a frame is taken. Not on an io_ring: the copy
//! runs under the region table's lock.

use azos_abi::cap::CapPerms;
use azos_cam_ring::{FrameFormat, FramePool, Policy};
use azos_decision::{Rule, Verdict};
use azos_topology::EffectKind;
use azos_devif::frame::{self, Meta};
use azos_devif::{outcome, Cap, Out};
use azos_sync::SpinLock;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use crate::caller::Caller;

/// Buffers of the pool.
pub const SLOTS: usize = azos_limits::FRAME_POOL_SLOTS as usize;
/// Bytes of a buffer.
pub const BYTES: usize = azos_limits::FRAME_BYTES as usize;
/// Ring-3 readers at once.
pub const RING3_READERS: usize = azos_limits::FRAME_READERS as usize;
/// The reader the companion link's sender is.
pub const LINK: usize = 0;
/// Cursors of the pool: the sender and the ring-3 readers.
pub const READERS: usize = 1 + RING3_READERS;

pub const POLICY: Policy = if azos_limits::FRAME_POOL_BACKPRESSURE {
    Policy::Backpressure
} else {
    Policy::OverwriteOldest
};

const _: () = assert!(
    SLOTS >= RING3_READERS + 3,
    "FRAME_POOL_SLOTS must be at least FRAME_READERS + 3 (a buffer per reader, the sender's, the newest frame and the one being written): raise FRAME_POOL_SLOTS or lower FRAME_READERS"
);

pub type Pool = FramePool<SLOTS, BYTES, READERS>;

/// The pool. All zero until the boot lends it buffers, so `.bss`.
pub static POOL: Pool = Pool::new(POLICY);

azos_common::ro_hook! {
    /// Wake the pool's producers. `first`: this attach is the first reader.
    static PRODUCER_WAKE: fn(bool);
}

azos_common::ro_hook! {
    /// Lend the pool its buffers. The first attach that finds it empty calls this.
    static LEND: fn();
}

/// Install the lender of the pool's buffers. Called once at boot.
pub fn set_lend(lend: fn()) {
    LEND.set(lend);
}

/// Install the producers' wake. Called once at boot, before any reader.
pub fn set_producer_wake(wake: fn(bool)) {
    PRODUCER_WAKE.set(wake);
}

/// Failed lends before the boot stops trying. `frame-lend-once-canary` tries once.
pub const LEND_TRIES: u32 = if cfg!(feature = "frame-lend-once-canary") { 1 } else { 8 };

/// Each attach or read that finds the pool empty tries `lend` again, one at a time, until [`LEND_TRIES`] fail.
pub struct Lender {
    failures: AtomicU32,
    busy: AtomicBool,
}

impl Lender {
    pub const fn new() -> Self {
        Lender { failures: AtomicU32::new(0), busy: AtomicBool::new(false) }
    }

    /// Whether the pool is ready, lending first when empty, one lend at a time, under [`LEND_TRIES`] failures.
    pub fn ensure(&self, ready: impl Fn() -> bool, lend: impl FnOnce()) -> bool {
        if ready() {
            return true;
        }
        if self.failures.load(Ordering::Acquire) >= LEND_TRIES || self.busy.swap(true, Ordering::AcqRel) {
            return ready();
        }
        lend();
        self.busy.store(false, Ordering::Release);
        let ok = ready();
        if !ok {
            self.failures.fetch_add(1, Ordering::AcqRel);
        }
        ok
    }

    /// Lends that left the pool without buffers.
    pub fn failures(&self) -> u32 {
        self.failures.load(Ordering::Acquire)
    }
}

static LENDER: Lender = Lender::new();

/// How many lends of the pool's buffers failed.
pub fn lend_failures() -> u32 {
    LENDER.failures()
}

/// Whether the pool has its buffers, lending them first if it has none.
fn lent() -> bool {
    LENDER.ensure(|| POOL.ready(), || {
        if let Some(lend) = LEND.get() {
            lend();
        }
    })
}

/// Attach reader `c` and wake the producers if it is the first. `false`: no buffers.
pub fn attach(c: usize) -> bool {
    lent();
    let first = !POOL.any_attached();
    // The sender is owed a cursor; a ring-3 reader must not hold capture.
    let attached = if c == LINK { POOL.attach_owed(c) } else { POOL.attach(c) };
    if attached {
        if let Some(wake) = PRODUCER_WAKE.get() {
            wake(first);
        }
    }
    attached
}

/// A ring-3 reader slot: the task (0: free) and whether its first frame was read. Cursor `1 + i`.
#[derive(Clone, Copy)]
struct Holder {
    tid: u32,
    read: bool,
}

/// Who holds each ring-3 reader slot. A leaf lock.
static HOLDERS: SpinLock<[Holder; RING3_READERS]> = SpinLock::new([Holder { tid: 0, read: false }; RING3_READERS]);

/// Does `tid` hold a reader slot?
fn is_reader(tid: u32) -> bool {
    HOLDERS.lock().iter().any(|h| h.tid == tid)
}

/// The cursor of `tid`, taking a free slot if it has none. `None`: all taken.
fn cursor_of(tid: u32) -> Option<usize> {
    let mut h = HOLDERS.lock();
    #[cfg(not(feature = "frame-slot-per-call-canary"))]
    if let Some(i) = h.iter().position(|x| x.tid == tid) {
        return Some(1 + i);
    }
    let i = h.iter().position(|x| x.tid == 0)?;
    h[i] = Holder { tid, read: false };
    Some(1 + i)
}

/// `tid`'s first frame was read: `true` once per slot.
fn first_read(tid: u32) -> bool {
    let mut h = HOLDERS.lock();
    match h.iter_mut().find(|x| x.tid == tid) {
        Some(x) if !x.read => {
            x.read = true;
            true
        }
        _ => false,
    }
}

/// End `tid`'s reading, if it has any.
fn end_reading(tid: u32) {
    let ended = {
        let mut h = HOLDERS.lock();
        h.iter().position(|x| x.tid == tid).map(|i| {
            h[i] = Holder { tid: 0, read: false };
            POOL.detach(1 + i);
        })
    };
    if ended.is_some() {
        azos_records::kwarn!("[CAMERA] frame reader of tid {} ended", tid);
    }
}

/// One `cam-capture` decision record.
fn record(verdict: Verdict, tid: u32, seq: u64, why: u32) {
    #[cfg(not(feature = "frame-unrecorded-canary"))]
    azos_decision::record(Rule::CamCapture, verdict, tid, [0, seq, why as u64]);
    #[cfg(feature = "frame-unrecorded-canary")]
    let _ = (verdict, tid, seq, why);
}

/// The pool could not be made: `have` of its buffers were (the boot refuses it).
pub fn refuse_pool(have: usize) {
    record(Verdict::Refuse, 0, have as u64, frame::reason::POOL);
}

/// A task exited: it reads no more.
pub(crate) fn release_all(tid: u32) {
    #[cfg(not(feature = "frame-exit-keeps-canary"))]
    end_reading(tid);
    #[cfg(feature = "frame-exit-keeps-canary")]
    let _ = tid;
}

/// The `Frame` interface served for one caller.
pub struct Server(pub Caller);

impl azos_devif::Frame for Server {
    fn buffer_bytes(&self) -> Out<u32> {
        if let Err(o) = self.0.gate::<u32>(CapPerms::READ) {
            return o;
        }
        if self.0.badge >= frame::CAMERAS {
            return Out::err(outcome::NO_RESOURCE);
        }
        Out::ok(BYTES as u32)
    }

    /// `READ`, then the camera, then the `cam` effect for a new reader. The buffer
    /// is checked first. Grant, refusal and a first frame are `cam-capture` records.
    fn next(&mut self, buf: Cap<frame::FrameBuf>) -> Out<Meta> {
        if let Err(o) = self.0.gate::<Meta>(CapPerms::READ) {
            return o;
        }
        if self.0.badge >= frame::CAMERAS {
            return Out::err(outcome::NO_RESOURCE);
        }
        let tid = self.0.tid;
        let newcomer = !is_reader(tid);
        #[cfg(not(feature = "frame-effect-ignored-canary"))]
        if newcomer && !crate::effect::task_has(EffectKind::Cam, tid) {
            record(Verdict::Refuse, tid, 0, frame::reason::NO_EFFECT);
            return Out::err(outcome::REFUSED);
        }
        #[cfg(not(feature = "frame-check-late-canary"))]
        let held = match self.0.pin_buffer(buf.raw(), BYTES, BYTES) {
            Ok(h) => Some(h),
            Err(code) => return Out::err(code),
        };
        #[cfg(feature = "frame-check-late-canary")]
        let held = None;
        // After the buffer: a caller whose buffer is refused does not make the pool.
        if !lent() {
            return Out::err(outcome::NOT_READY);
        }
        let Some(c) = cursor_of(tid) else {
            record(Verdict::Refuse, tid, 0, frame::reason::NO_SLOT);
            return Out::err(outcome::BUSY);
        };
        if newcomer {
            record(Verdict::Admit, tid, 0, frame::reason::GRANTED);
            azos_records::kwarn!("[CAMERA] frame reader opened by tid {}", tid);
        }
        if !attach(c) {
            return Out::err(outcome::NOT_READY);
        }
        let Some(f) = POOL.acquire_latest(c) else { return Out::err(outcome::NOT_READY) };
        let bytes = f.bytes();
        let held = match held {
            Some(h) => h,
            None => match self.0.pin_buffer(buf.raw(), BYTES, BYTES) {
                Ok(h) => h,
                Err(_) => return Out::err(outcome::FAULT),
            },
        };
        if !cfg!(feature = "frame-copy-skip-canary") {
            held.write(bytes);
        }
        drop(held);
        #[cfg(not(feature = "frame-first-read-always-canary"))]
        let first = first_read(tid);
        #[cfg(feature = "frame-first-read-always-canary")]
        let first = true;
        if first {
            record(Verdict::Admit, tid, f.seq(), frame::reason::FIRST_FRAME);
        }
        let info = f.info();
        Out::ok(Meta {
            len: bytes.len() as u32,
            skipped: f.skipped().min(u32::MAX as u64) as u32,
            seq: f.seq(),
            acq_ns: f.stamp(),
            format: match info.format {
                FrameFormat::Jpeg => frame::format::JPEG,
                FrameFormat::Yuyv => frame::format::YUYV,
            },
            size: u32::from(info.width) << 16 | u32::from(info.height),
        })
    }

    fn close(&mut self) -> Out<()> {
        if let Err(o) = self.0.gate::<()>(CapPerms::READ) {
            return o;
        }
        if self.0.badge >= frame::CAMERAS {
            return Out::err(outcome::NO_RESOURCE);
        }
        end_reading(self.0.tid);
        Out::ok(())
    }
}

/// The row of `Frame` in the kernel's endpoint table.
pub const ROW: crate::row::Hosted = crate::hosted!(azos_devif::key::FRAME, azos_devif::FrameIdl, Server);
