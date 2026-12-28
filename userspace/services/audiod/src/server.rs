// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Decisions for the `Sound` interface (`azos_devif::sound`) on
//! `endpoint.audio`, in front of the kernel's `sound.0`.
//!
//! No system call happens here. Kernel and console access go through
//! [`Env`]. `main.rs` implements that over the kernel. The host test
//! `tests/host/audiod-tests` implements it over a heap and a fake device, and
//! pulls this file in with `#[path]`, so the test runs the code `AUDIOD.ELF`
//! is built from.
//!
//! # Playback, mixed into one device stream
//!
//! A client opens here the way it would on the kernel: `Sound::open` with a
//! `ready` queue, a `done` queue, and an arena it made. The three objects are
//! lent (`Lent`). The client keeps its own caps and mappings; the server maps
//! them too. Periods are not arguments of the call. The server pops `ready`,
//! mixes ([`mixer`]) into the one playback stream it holds on the device, and
//! pushes each played period back on `done`.
//!
//! * Rate, channels, and format are the device's. Signed 16-bit, the device's
//!   rate, the device's channel count, or `open` answers `UNSUPPORTED`.
//!   Nothing is resampled: that cost would be hidden from the client that
//!   caused it.
//! * The mix saturates. Each live stream is mixed at
//!   [`mixer::headroom_gain`] for the number of streams currently live.
//! * One stream's underrun is only its own. It adds silence for the rest of
//!   the pass, its next returned period carries `PERIOD_XRUN`, and the device
//!   and the other streams stay as they were.
//! * A client's period is not a device period. Frames are taken across device
//!   periods, at whatever length the client picked.
//!
//! The device stream opens when a stream first runs, and is drained and closed
//! when none does ([`Server::tick`]). A stream that starts during a drain
//! waits for the drain to finish. Then the device opens again.
//!
//! # Who a stream belongs to
//!
//! A call carries the badge of the capability it arrived on. That badge is
//! the only identity available. The kernel does not tell a ring-3 server which
//! task called. One badge, one stream: the client derives a badged copy
//! (`cap_derive`) and calls through it. Badge 0 is unidentified and refused
//! (`DENIED`). The holder picks the badge. Clients that cooperate keep
//! distinct badges. A client that learns another's badge can stop that
//! stream, so the endpoint is for principals a row already trusts with one
//! speaker. Slots are global, up to `max_streams`, one per badge. A client
//! that may `transfer` can mint a badge per slot and fill them all, each with
//! an arena of up to `arena_bytes_max` mapped here. Acceptable when the row
//! shares a speaker.
//! An endpoint opened toward a less trusted row needs kernel-stamped badges
//! (the input server's trusted badge works that way) and a quota per row.
//!
//! A stream lasts as long as its client. `open` lends the client the only send
//! right to an endpoint made for the stream (`Opened::life`), and a stream
//! runs only once the kernel was asked to say when nobody holds it
//! ([`Env::watch`]). The client's Domain ending takes the right with it, and
//! the stream ends there with everything still posted
//! ([`Server::client_gone`]): the device plays out the [`DEV_AHEAD`] periods it
//! was given and no more. A client that lives and feeds nothing shows up as
//! silence. A running stream that feeds the mixer nothing for [`STALL_NS`] is
//! closed. So is a stream that is not running and has not been called for
//! [`IDLE_NS`].
//!
//! # Capture is lent, never mixed
//!
//! Capture affects the person in the room, and it cannot be undone, so this
//! server adds no policy of its own. The client's three objects go to
//! `sound.0` as they are. The kernel resolves the queues and the arena in
//! place. Nothing is copied through this task. The gate is the `mic`
//! effect on the client's scheduler class, plus Kconfig `AUDIO_CAPTURE` and
//! the microphone indicator. The kernel writes the `audio-capture` record for
//! every attempt that reaches it, admitted or refused. Ring 3 cannot write
//! one.
//!
//! The kernel has one caller on this path: this server. The server asks only
//! for a client that called, never for itself. The client's authority goes out
//! with the open: the warrant of the call being served. That is the handle
//! `SYS_IPC_ACCEPT` returned for the client's `open`. The kernel gave it to
//! this thread alone, it lives only until the reply, and it names the task
//! that called. The server passes it as `Sound::open`'s `on_behalf`. The
//! kernel resolves it to that task, decides the effect on its class, records
//! that task as the subject, and names it on the indicator. A client without
//! the effect gets `REFUSED`, and the record names the client, not this
//! server, whatever class the server is in. A client's own `on_behalf` is
//! never forwarded. A client has no call to name, and a nonzero value is
//! `BAD_ARGUMENT`. `REFUSED` goes back unchanged. The three objects are
//! released and no lease is taken. One console line per attempt that reached
//! the gate, naming the badge. At most one capture stream: the kernel allows
//! one stream per direction. A badge that already has playback is `BUSY`
//! before the kernel is asked, so that refusal is not a gate record. Nothing
//! was attempted at the device.
//!
//! The kernel binds a stream to the thread that opened it, and grants `mic`
//! only to a thread seeded from a topology row. Capture calls stay on the
//! main thread. It serves the endpoint, holds the call's warrant, and owns
//! the capture stream. The pump thread mixes playback. The two run together.
//!
//! # Who holds what time
//!
//! The row gives the process no profile. The main thread sleeps on its event
//! port and is best-effort. The pump asks for its own deadline reservation at
//! start (`main.rs`), on the row's `time` warrant. Until that exists, no
//! playback stream is served ([`Server::set_playback`]). If admission
//! refuses for good, no playback stream is ever served. Real-time mixing needs the
//! reservation.
//!
//! Known limits:
//!
//! * The server is trusted to pair a call's warrant with that call's objects.
//!   The kernel checks that the server holds the warrant, and decides on the
//!   warrant's maker. It does not check that the three objects came from the
//!   same client. A server that went wrong could capture into memory of its
//!   own while a client with the effect waits in a call. It could not do that
//!   for a client that is not in a call to it. The kernel also allows
//!   `on_behalf` 0, decided on this server's own class. That class has `mic`
//!   only through a `mic` row that does not contain this server. A deployment
//!   that has to rule self-capture out gives this row a class with no `mic`
//!   row, or a contained one.
//! * The client's class is the topology row its calling thread was seeded
//!   from. A client thread other than the image's main thread has no row, so
//!   no grant.
//! * A lease whose client lives and stopped posting room (device xruns grow by
//!   [`LEASE_STALL_XRUNS`] between looks [`LEASE_POLL_NS`] apart) is closed
//!   only when a call next arrives.

use crate::mixer::{self, ACC_MAX};
use azos_devif::outcome;
use azos_devif::sound::{
    self as snd, Info, Opened, Params, Period, Posted, Status, DIR_CAPTURE, DIR_PLAYBACK, FMT_S16, NO_PERIOD,
    PERIOD_CANCELLED, PERIOD_END, PERIOD_XRUN, SLOT_WORDS, STATE_DRAINING, STATE_OPEN, STATE_RUNNING,
};
use azos_abi::cap::HandleWord;
use azos_devif::{Lent, Out};
use azos_rings::region::{RingCap, RingStep, SharedMap, SpscSlots};
use core::sync::atomic::{AtomicU8, Ordering};

/// Table capacity. `AUDIO_MAX_STREAMS` may be lower, not higher.
pub const STREAMS_MAX: usize = 32;
/// Frames of one device period the server asks for (21 ms at 48 kHz).
pub const DEV_PERIOD_FRAMES: u32 = 1024;
/// Periods in the device stream's arena.
pub const DEV_PERIODS: u32 = 4;
/// Periods mixed ahead of the one playing. A late stream hears this much delay.
pub const DEV_AHEAD: u32 = 2;
/// Bytes of a client's arena copied out at a time by the mixer.
const PULL_PIECE: usize = 256;
/// Close a running stream that fed the mixer nothing for this long (ns).
pub const STALL_NS: u64 = 3_000_000_000;
/// Close an idle stream that has gone this long with no call (ns).
pub const IDLE_NS: u64 = 60_000_000_000;
/// Cut a device drain short after this long (ns).
pub const DRAIN_NS: u64 = 1_000_000_000;
/// Wait this long after a failed device open before trying again (ns).
pub const RETRY_NS: u64 = 1_000_000_000;
/// How often a capture lease is checked (ns).
pub const LEASE_POLL_NS: u64 = 500_000_000;
/// Xrun growth, between two looks, that means the client stopped posting room.
/// The lease is then closed.
pub const LEASE_STALL_XRUNS: u32 = 256;

/// A memory object mapped into this task.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mapped {
    pub map: SharedMap<'static>,
    /// Writable: the object is read-write and the lent cap has `WRITE`.
    pub rw: bool,
}

/// Device playback as opened here: both queues, the arena, and the geometry
/// the device agreed to.
#[derive(Clone, Copy)]
pub struct DevMem {
    pub ready: SpscSlots<'static, SLOT_WORDS>,
    pub done: SpscSlots<'static, SLOT_WORDS>,
    pub arena: usize,
    pub geo: snd::Geometry,
}

/// Kernel and console operations the server needs.
pub trait Env {
    /// Monotonic time, ns.
    fn now_ns(&mut self) -> u64;
    /// Map the memory object behind a capability this task holds.
    fn map(&mut self, cap: azos_abi::cap::HandleWord) -> Option<Mapped>;
    /// Unmap what [`Env::map`] mapped, with nothing made from it still in use.
    fn unmap(&mut self, m: &Mapped);
    /// Close the handle `cap`. Another stream may map the same object through its own handle: that stays.
    fn release(&mut self, cap: azos_abi::cap::HandleWord);
    /// Have [`Server::client_gone`] called with `id` once no client holds a send right to the endpoint `end`, at once if none
    /// does. `false` when the kernel will not say.
    fn watch(&mut self, end: HandleWord, id: u64) -> bool;
    /// Wake the sleeper on the ring index word at `addr`.
    fn wake(&mut self, addr: usize);
    /// Write one console line.
    fn log(&mut self, line: &[u8]);
    /// What the device behind `sound.0` can do.
    fn dev_info(&mut self) -> Result<Info, u32>;
    /// Create the three objects and open device playback at `params`. The stream
    /// comes back `OPEN`.
    fn dev_open(&mut self, params: Params) -> Result<DevMem, u32>;
    /// Start device playback.
    fn dev_start(&mut self) -> Result<(), u32>;
    /// Drain device playback. Posted periods play, then the end marker arrives.
    fn dev_drain(&mut self) -> Result<(), u32>;
    /// Close device playback and release its three objects.
    fn dev_close(&mut self);
    /// Open capture on the device with the client's three objects, for the task
    /// `on_behalf` names. Resolved in this task's table; `Ok` leaves them there.
    fn lease_open(&mut self, params: Params, ready: azos_abi::cap::HandleWord, done: azos_abi::cap::HandleWord, arena: azos_abi::cap::HandleWord, on_behalf: u64) -> Result<Opened, u32>;
    fn lease_start(&mut self) -> Result<(), u32>;
    fn lease_stop(&mut self) -> Result<(), u32>;
    fn lease_drain(&mut self) -> Result<(), u32>;
    fn lease_close(&mut self) -> Result<(), u32>;
    fn lease_status(&mut self) -> Result<Status, u32>;
}

/// Per-build limits, from Kconfig `AUDIO_*`.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub max_streams: usize,
    pub max_periods: u32,
    pub arena_bytes_max: u64,
    pub capture: bool,
}

/// The queue in a writable `map`, as many slots as fit. Same rule as the
/// kernel and the client, so the three agree on the wrap. `None` when fewer
/// than two slots fit.
pub fn queue_in(map: SharedMap<'static>) -> Option<SpscSlots<'static, SLOT_WORDS>> {
    SpscSlots::with_cap(map, RingCap::largest(map.len(), SLOT_WORDS * 8)?)
}

#[derive(Clone, Copy)]
struct Cur {
    index: u32,
    frames: u32,
    pos: u32,
}

/// The server's half of a stream's life: the endpoint whose send right the client holds (`Opened::life`).
struct Life {
    end: HandleWord,
    /// Never used twice: a notice that comes after the stream's close names no other.
    id: u64,
    watched: bool,
}

impl Life {
    /// Ask the kernel, once, to say when the client is gone.
    fn watch<E: Env>(&mut self, env: &mut E) -> Result<(), u32> {
        if !self.watched && !env.watch(self.end, self.id) {
            return Err(outcome::NO_RESOURCE);
        }
        self.watched = true;
        Ok(())
    }
}

struct Stream {
    badge: u32,
    life: Life,
    geo: snd::Geometry,
    caps: [azos_abi::cap::HandleWord; 3],
    maps: [Mapped; 3],
    ready: SpscSlots<'static, SLOT_WORDS>,
    done: SpscSlots<'static, SLOT_WORDS>,
    arena: SharedMap<'static>,
    state: u32,
    cur: Option<Cur>,
    /// Gain of its last frame. `None` before the first: a stream starts at the gain it is due.
    gain: Option<u32>,
    /// The next period returned carries `PERIOD_XRUN`.
    xrun_owed: bool,
    xruns: u32,
    frames: u64,
    /// End marker `done` had no room for.
    end_owed: bool,
    /// Last call, or the last time this stream gave the mixer data.
    active_ns: u64,
}

impl Stream {
    fn running(&self) -> bool {
        self.state == STATE_RUNNING || self.state == STATE_DRAINING
    }

    fn give<E: Env>(&mut self, env: &mut E, p: Period) {
        match self.done.try_push(&p.to_slot()) {
            // The client is not reading `done`. This period is lost to it.
            RingStep::Blocked => {}
            RingStep::DoneWake { addr } => env.wake(addr),
            RingStep::Done => {}
        }
    }

    /// Push the end marker once. If `done` is full, owe it.
    fn give_end<E: Env>(&mut self, env: &mut E) {
        let end = Period { index: NO_PERIOD, frames: 0, flags: PERIOD_END, time_ns: 0 };
        match self.done.try_push(&end.to_slot()) {
            RingStep::Blocked => self.end_owed = true,
            RingStep::DoneWake { addr } => {
                self.end_owed = false;
                env.wake(addr);
            }
            RingStep::Done => self.end_owed = false,
        }
    }

    /// Oldest valid period the client posted.
    /// A bad slot is consumed and dropped: it names nothing held here.
    /// One period is in hand at a time (`cur`), so a period posted twice plays
    /// twice, after the first comes back. The client lied about ownership, and
    /// only its own stream pays.
    fn next_posted<E: Env>(&mut self, env: &mut E) -> Option<Cur> {
        for _ in 0..self.geo.queue_slots {
            let mut w = [0u64; SLOT_WORDS];
            match self.ready.try_pop(&mut w) {
                RingStep::Blocked => return None,
                RingStep::DoneWake { addr } => env.wake(addr),
                RingStep::Done => {}
            }
            let Some(p) = Period::from_slot(&w) else { continue };
            if p.check(&self.geo, DIR_PLAYBACK).is_err() {
                continue;
            }
            return Some(Cur { index: p.index, frames: p.frames, pos: 0 });
        }
        None
    }

    /// Mix up to `frames` of this stream into `acc` (`channels` samples a frame).
    /// Frames this stream did not have stay silence from it. Its gain is `gain` at the last of them.
    fn pull<E: Env>(&mut self, env: &mut E, acc: &mut [i32], frames: u32, channels: usize, gain: u32) -> u32 {
        let from = self.gain.replace(gain).unwrap_or(gain);
        let fb = self.geo.frame_bytes as usize;
        let mut at = 0u32;
        while at < frames {
            if self.cur.is_none() {
                self.cur = self.next_posted(env);
            }
            let Some(c) = self.cur else { break };
            let take = (frames - at).min(c.frames - c.pos);
            let off = c.index as usize * self.geo.period_bytes as usize + c.pos as usize * fb;
            // The client shares the arena and may change a sample while it is read: each piece is copied out
            // byte by byte first, so a change is a torn sample in the mix and nothing else.
            let per = (PULL_PIECE / fb.max(1)) as u32;
            let mut piece = [0u8; PULL_PIECE];
            let mut done = 0u32;
            while per > 0 && done < take {
                let n = (take - done).min(per);
                let bytes = n as usize * fb;
                let Some(cells) = self.arena.cells::<AtomicU8>(off + done as usize * fb, bytes) else { break };
                for (b, cell) in piece.iter_mut().zip(cells) {
                    *b = cell.load(Ordering::Relaxed);
                }
                let lo = (at + done) as usize * channels;
                let ramp = mixer::Ramp { from, to: gain, at: at + done, of: frames };
                mixer::accumulate_ramp(&mut acc[lo..lo + n as usize * channels], &piece[..bytes], channels, ramp);
                done += n;
            }
            at += take;
            let pos = c.pos + take;
            if pos == c.frames {
                self.cur = None;
                let flags = if core::mem::take(&mut self.xrun_owed) { PERIOD_XRUN } else { 0 };
                self.give(env, Period { index: c.index, frames: c.frames, flags, time_ns: 0 });
            } else {
                self.cur = Some(Cur { pos, ..c });
            }
        }
        self.frames += u64::from(at);
        at
    }

    /// Hand back everything held for this stream, cancelled: the period in play
    /// (frames already mixed) and every period still posted.
    fn cancel<E: Env>(&mut self, env: &mut E) {
        if let Some(c) = self.cur.take() {
            self.give(env, Period { index: c.index, frames: c.pos, flags: PERIOD_CANCELLED, time_ns: 0 });
        }
        while let Some(c) = self.next_posted(env) {
            self.give(env, Period { index: c.index, frames: 0, flags: PERIOD_CANCELLED, time_ns: 0 });
        }
    }
}

/// Capture stream lent through to one client.
struct Lease {
    badge: u32,
    life: Life,
    caps: [azos_abi::cap::HandleWord; 3],
    xruns_seen: u32,
    polled_ns: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Running,
    /// Draining. Wait for the end marker until this instant.
    Draining(u64),
}

struct Dev {
    mem: DevMem,
    phase: Phase,
    /// Periods the device holds right now.
    held: Posted,
    /// Periods posted since open, and the most streams any of them held.
    /// Printed when the stream ends.
    posted: u32,
    peak: u32,
}

/// Every stream's endpoint, the lease's too, and the one kept ready.
const ENDS_MAX: usize = STREAMS_MAX + 2;

/// Playback streams, the capture lease, and the device stream.
pub struct Server<E: Env> {
    pub env: E,
    limits: Limits,
    /// Badge of the call being served. 0 is unidentified. The loop sets this
    /// before each dispatch.
    pub caller: u32,
    /// Warrant of the call being served: the `SYS_IPC_ACCEPT` handle, or 0.
    /// Set with `caller`. The client's authority for a capture open.
    pub call: u64,
    streams: [Option<Stream>; STREAMS_MAX],
    lease: Option<Lease>,
    lease_cache: Option<Status>,
    /// The endpoint the next stream takes. None: no stream opens.
    spare: Option<HandleWord>,
    /// Endpoints of streams that ended, for the thread that made them to close.
    retired: [Option<HandleWord>; ENDS_MAX],
    last_id: u64,
    dev: Option<Dev>,
    info: Option<Info>,
    retry_at: u64,
    acc: [i32; ACC_MAX],
    /// Mixer holds its deadline reservation ([`Server::set_playback`]).
    /// Playback stays closed without one.
    playback: bool,
}

fn digits(mut v: u32) -> ([u8; 10], usize) {
    let mut buf = [0u8; 10];
    let mut n = 0;
    loop {
        buf[9 - n] = b'0' + (v % 10) as u8;
        n += 1;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    let mut out = [0u8; 10];
    out[..n].copy_from_slice(&buf[10 - n..]);
    (out, n)
}

fn out_err<T: Default>(code: u32) -> Out<T> {
    Out::err(code)
}

impl<E: Env> Server<E> {
    /// Construct directly in the server's permanent storage before either thread can use it.
    pub fn init_in(dst: &mut core::mem::MaybeUninit<Self>, env: E, limits: Limits) {
        let p = dst.as_mut_ptr();
        // SAFETY: dst is exclusive and aligned. Initialize each field before the caller
        // publishes the server. Raw field pointers never reference an uninitialized Stream.
        unsafe {
            (&raw mut (*p).env).write(env);
            (&raw mut (*p).limits).write(limits);
            (&raw mut (*p).caller).write(0);
            (&raw mut (*p).call).write(0);
            let slots = (&raw mut (*p).streams).cast::<Option<Stream>>();
            for i in 0..STREAMS_MAX {
                slots.add(i).write(None);
            }
            (&raw mut (*p).lease).write(None);
            (&raw mut (*p).lease_cache).write(None);
            (&raw mut (*p).spare).write(None);
            (&raw mut (*p).retired).write([None; ENDS_MAX]);
            (&raw mut (*p).last_id).write(0);
            (&raw mut (*p).dev).write(None);
            (&raw mut (*p).info).write(None);
            (&raw mut (*p).retry_at).write(0);
            (&raw mut (*p).acc).write_bytes(0, 1);
            (&raw mut (*p).playback).write(false);
        }
    }

    #[cfg(test)]
    pub fn new(env: E, limits: Limits) -> Self {
        let mut dst = core::mem::MaybeUninit::uninit();
        Self::init_in(&mut dst, env, limits);
        // SAFETY: init_in initialized every field.
        unsafe { dst.assume_init() }
    }

    /// Playback serving on or off. The mixer thread reports this once, after
    /// admission. Without a deadline reservation the mix is real-time work
    /// with no budget, so a refusal makes every playback `open` return
    /// `UNSUPPORTED`. Capture does not use the mixer.
    pub fn set_playback(&mut self, on: bool) {
        self.playback = on;
    }

    /// Open playback streams, plus one when a capture lease is held.
    #[cfg(test)]
    pub fn open_streams(&self) -> usize {
        self.streams.iter().flatten().count() + self.lease.is_some() as usize
    }

    /// Playback streams mixing right now.
    pub fn live_streams(&self) -> usize {
        self.streams.iter().flatten().filter(|s| s.running()).count()
    }

    /// Whether device playback is open.
    #[cfg(test)]
    pub fn device_open(&self) -> bool {
        self.dev.is_some()
    }

    /// The pump should come back soon: device playback is open, a playback
    /// stream is running, or a capture lease is held.
    pub fn busy(&self) -> bool {
        self.dev.is_some() || self.live_streams() > 0 || self.lease.is_some()
    }

    fn device_info(&mut self) -> Result<Info, u32> {
        if let Some(i) = self.info {
            return Ok(i);
        }
        let i = self.env.dev_info()?;
        self.info = Some(i);
        Ok(i)
    }

    fn slot_of(&self, badge: u32) -> Option<usize> {
        self.streams.iter().position(|s| s.as_ref().is_some_and(|s| s.badge == badge))
    }

    fn free_slot(&self) -> Option<usize> {
        let table = if cfg!(feature = "canary-audiod-no-slot-limit") { STREAMS_MAX } else { self.limits.max_streams.min(STREAMS_MAX) };
        self.streams.iter().take(table).position(Option::is_none)
    }

    /// Whether a stream could open but for its endpoint ([`Server::give_end`]).
    pub fn wants_end(&self) -> bool {
        self.spare.is_none() && (self.lease.is_none() || self.free_slot().is_some())
    }

    /// The endpoint for the next stream, made by the thread that serves the calls. No client holds a right to it yet.
    pub fn give_end(&mut self, end: HandleWord) {
        self.spare = Some(end);
    }

    /// An endpoint no stream uses any more. The thread that made it closes it: closed by another, it stays the kernel's.
    pub fn take_retired(&mut self) -> Option<HandleWord> {
        self.retired.iter_mut().find_map(Option::take)
    }

    fn retire(&mut self, life: Life) {
        if let Some(place) = self.retired.iter_mut().find(|e| e.is_none()) {
            *place = Some(life.end);
        }
    }

    /// The life of a stream that opens now, on the endpoint `end`, which was the spare.
    fn begin_life(&mut self, end: HandleWord) -> Life {
        self.spare = None;
        self.last_id += 1;
        Life { end, id: self.last_id, watched: false }
    }

    /// The client of the stream [`Env::watch`] was given `id` for is gone, and its stream goes with all it had posted. No
    /// stream has the id when it was closed first. Runs on the main thread, which owns the capture stream.
    pub fn client_gone(&mut self, id: u64) {
        if self.lease.as_ref().is_some_and(|l| l.life.id == id) {
            self.env.log(b"[audiod] closed the capture stream: its client ended\n");
            self.end_lease();
        }
        if let Some(i) = self.streams.iter().position(|s| s.as_ref().is_some_and(|s| s.life.id == id)) {
            self.env.log(b"[audiod] closed a stream: its client ended\n");
            self.drop_stream(i);
        }
    }

    fn lease_of_caller(&self) -> bool {
        self.lease.as_ref().is_some_and(|l| l.badge == self.caller)
    }

    fn release_all(&mut self, caps: [azos_abi::cap::HandleWord; 3]) {
        for c in caps {
            self.env.release(c);
        }
    }

    fn unmap_all(&mut self, maps: &[Mapped]) {
        for m in maps {
            self.env.unmap(m);
        }
    }

    /// All three objects, or none left mapped.
    fn map_all(&mut self, caps: [azos_abi::cap::HandleWord; 3]) -> Option<[Mapped; 3]> {
        let maps = caps.map(|cap| self.env.map(cap));
        if let [Some(r), Some(d), Some(a)] = maps {
            return Some([r, d, a]);
        }
        if !cfg!(feature = "canary-audiod-refused-open-kept") {
            for m in maps.iter().flatten() {
                self.env.unmap(m);
            }
        }
        None
    }

    /// Device playback parameters: its rate and channels, s16, a period no
    /// longer than one mix pass.
    fn dev_params(info: &Info) -> Option<Params> {
        if info.channels == 0 || info.channels as usize > ACC_MAX {
            return None;
        }
        let max = (ACC_MAX as u32 / info.channels).min(DEV_PERIOD_FRAMES);
        let period_frames = max.min(info.period_frames_max);
        if period_frames < info.period_frames_min.max(snd::PERIOD_FRAMES_MIN) {
            return None;
        }
        let p = Params {
            dir: DIR_PLAYBACK,
            format: FMT_S16,
            rate_hz: info.rate_hz,
            channels: info.channels,
            period_frames,
            periods: DEV_PERIODS,
        };
        p.check().ok().map(|_| p)
    }

    /// One pass. Close what a dead client left, then move the device stream:
    /// open it when a stream runs, mix and post while one does, drain and close
    /// when none does. Call every few milliseconds while [`busy`](Self::busy),
    /// and after a call changes a stream.
    pub fn tick(&mut self) {
        let now = self.env.now_ns();
        self.reap_stale(now);
        let Server { env, streams, .. } = self;
        for s in streams.iter_mut().flatten().filter(|s| s.end_owed) {
            s.give_end(env);
        }
        let live = self.live_streams();
        match self.dev.as_ref().map(|d| d.phase) {
            None => {
                if live > 0 && now >= self.retry_at {
                    self.open_device(now);
                }
            }
            Some(Phase::Running) => {
                self.reap_device();
                if live == 0 {
                    self.drain_device(now);
                } else {
                    self.fill_device(live);
                }
            }
            Some(Phase::Draining(by)) => {
                let ended = self.reap_device();
                if ended || now >= by {
                    self.close_device();
                    // A stream that arrived during the drain starts on this pass.
                    if live > 0 {
                        self.open_device(now);
                    }
                }
            }
        }
    }

    fn open_device(&mut self, now: u64) {
        let fail = |this: &mut Self, why: &[u8]| {
            this.retry_at = now.saturating_add(RETRY_NS);
            this.env.log(why);
        };
        let Ok(info) = self.device_info() else { return fail(self, b"[audiod] no sound device\n") };
        let Some(params) = Self::dev_params(&info) else { return fail(self, b"[audiod] the device runs a stream this server cannot mix\n") };
        let mem = match self.env.dev_open(params) {
            Ok(m) => m,
            Err(_) => return fail(self, b"[audiod] the device refused the playback stream\n"),
        };
        self.dev = Some(Dev { mem, phase: Phase::Running, held: Posted::new(), posted: 0, peak: 0 });
        let live = self.live_streams();
        for _ in 0..DEV_AHEAD {
            self.fill_device(live);
        }
        if self.env.dev_start().is_err() {
            self.close_device();
            fail(self, b"[audiod] the device would not start\n");
        }
    }

    fn close_device(&mut self) {
        if let Some(d) = self.dev.take() {
            self.env.dev_close();
            let (mut line, mut n) = ([0u8; 96], 0);
            let ((pd, pn), (kd, kn)) = (digits(d.posted), digits(d.peak));
            for part in [&b"[audiod] playback ended: periods "[..], &pd[..pn], &b", most streams at once "[..], &kd[..kn], &b"\n"[..]] {
                line[n..n + part.len()].copy_from_slice(part);
                n += part.len();
            }
            self.env.log(&line[..n]);
        }
    }

    fn drain_device(&mut self, now: u64) {
        if self.env.dev_drain().is_ok() {
            if let Some(d) = self.dev.as_mut() {
                d.phase = Phase::Draining(now.saturating_add(DRAIN_NS));
            }
        } else {
            self.close_device();
        }
    }

    /// Take back periods the device returned. `true` once a drain's end marker
    /// has arrived.
    fn reap_device(&mut self) -> bool {
        let Some(d) = self.dev.as_mut() else { return false };
        let mut ended = false;
        for _ in 0..DEV_PERIODS + 2 {
            let mut w = [0u64; SLOT_WORDS];
            match d.mem.done.try_pop(&mut w) {
                RingStep::Blocked => break,
                RingStep::DoneWake { addr } => self.env.wake(addr),
                RingStep::Done => {}
            }
            let Some(p) = Period::from_slot(&w) else { continue };
            if p.flags & PERIOD_END != 0 {
                ended = true;
                continue;
            }
            d.held.give_back(p.index);
        }
        ended
    }

    /// Mix and post while the device holds fewer than [`DEV_AHEAD`] periods and
    /// a free arena period remains.
    fn fill_device(&mut self, live: usize) {
        while let Some(d) = self.dev.as_ref() {
            if d.held.held() >= DEV_AHEAD {
                return;
            }
            let Some(idx) = (0..d.mem.geo.periods).find(|&i| {
                let mut h = d.held;
                h.post(i)
            }) else {
                return;
            };
            let geo = d.mem.geo;
            let ch = (geo.frame_bytes / 2) as usize;
            let n = geo.period_frames as usize * ch;
            self.acc[..n].fill(0);
            let gain = mixer::headroom_gain(live);
            let now = self.env.now_ns();
            let Server { env, streams, acc, .. } = self;
            for s in streams.iter_mut().flatten() {
                if !s.running() {
                    continue;
                }
                let got = s.pull(env, &mut acc[..n], geo.period_frames, ch, gain);
                if got > 0 {
                    s.active_ns = now;
                }
                if got < geo.period_frames {
                    if s.state == STATE_DRAINING && s.cur.is_none() {
                        // Everything posted has been mixed. The drain is done.
                        s.state = STATE_OPEN;
                        s.give_end(env);
                    } else {
                        s.xruns += 1;
                        s.xrun_owed = true;
                    }
                }
            }
            let d = self.dev.as_mut().expect("checked above");
            d.posted += 1;
            d.peak = d.peak.max(live as u32);
            // SAFETY: `idx` is below `periods`; the device arena is mapped for
            // `arena_bytes`, and this period is not held by the device (`held`
            // says so), so nothing reads it now.
            let out = unsafe {
                core::slice::from_raw_parts_mut((d.mem.arena + idx as usize * geo.period_bytes as usize) as *mut u8, geo.period_bytes as usize)
            };
            mixer::finish(&self.acc[..n], out);
            let slot = Period { index: idx, frames: geo.period_frames, flags: 0, time_ns: 0 }.to_slot();
            match d.mem.ready.try_push(&slot) {
                RingStep::Blocked => return,
                RingStep::DoneWake { addr } => self.env.wake(addr),
                RingStep::Done => {}
            }
            d.held.post(idx);
        }
    }

    /// Close streams whose clients went quiet: a running stream silent for
    /// [`STALL_NS`], any other with no call for [`IDLE_NS`].
    fn reap_stale(&mut self, now: u64) {
        for i in 0..STREAMS_MAX {
            let stale = self.streams[i].as_ref().is_some_and(|s| {
                let limit = if s.running() { STALL_NS } else { IDLE_NS };
                now.saturating_sub(s.active_ns) > limit
            });
            if stale {
                self.env.log(b"[audiod] closed a stream whose client stopped\n");
                self.drop_stream(i);
            }
        }
    }

    fn drop_stream(&mut self, slot: usize) {
        if let Some(s) = self.streams[slot].take() {
            self.release_all(s.caps);
            self.unmap_all(&s.maps);
            self.retire(s.life);
        }
    }

    fn poll_lease(&mut self, now: u64) {
        let Some(l) = self.lease.as_mut() else { return };
        if now.saturating_sub(l.polled_ns) < LEASE_POLL_NS {
            return;
        }
        l.polled_ns = now;
        let seen = l.xruns_seen;
        let stalled = match self.env.lease_status() {
            Ok(st) => {
                if let Some(l) = self.lease.as_mut() {
                    l.xruns_seen = st.xruns;
                }
                st.state == STATE_RUNNING && st.xruns.wrapping_sub(seen) >= LEASE_STALL_XRUNS
            }
            Err(_) => true,
        };
        if stalled {
            self.env.log(b"[audiod] closed the capture stream: its client stopped posting room\n");
            self.end_lease();
        }
    }

    fn end_lease(&mut self) {
        if let Some(l) = self.lease.take() {
            let _ = self.env.lease_close();
            self.release_all(l.caps);
            self.retire(l.life);
        }
    }
}

impl<E: Env> snd::Sound for Server<E> {
    fn info(&self) -> Out<Info> {
        // Cached device answer. `prepare` fills it before the dispatch.
        match self.info {
            Some(i) => Out::ok(Info {
                dirs: i.dirs & (DIR_PLAYBACK | if self.limits.capture { DIR_CAPTURE } else { 0 }),
                formats: i.formats & snd::format_bit(FMT_S16),
                ..i
            }),
            None => out_err(outcome::NOT_READY),
        }
    }

    fn open(
        &mut self,
        params: Params,
        ready: Lent<snd::ReadyQueue>,
        done: Lent<snd::DoneQueue>,
        arena: Lent<snd::Arena>,
        on_behalf: u64,
    ) -> Out<Opened> {
        let lent = [ready.get().map(|c| c.raw()), done.get().map(|c| c.raw()), arena.get().map(|c| c.raw())];
        let r = match lent {
            // A client has no call of its own to name. The warrant is this
            // call, never a value the client picked.
            _ if on_behalf != 0 => out_err(outcome::BAD_ARGUMENT),
            [Some(r), Some(d), Some(a)] => self.open_inner(params, [r, d, a]),
            _ => out_err(outcome::BAD_ARGUMENT),
        };
        // A refused open still holds the lent copies. This task has no use for
        // them.
        if r.code != outcome::OK {
            for c in lent.into_iter().flatten() {
                self.env.release(c);
            }
        }
        r
    }

    fn start(&mut self) -> Out<()> {
        if self.caller == 0 {
            return out_err(outcome::DENIED);
        }
        if let Some(l) = self.lease.as_mut().filter(|l| l.badge == self.caller) {
            let watched = l.life.watch(&mut self.env);
            return into_out(watched.and_then(|()| self.env.lease_start()));
        }
        let Some(i) = self.slot_of(self.caller) else { return out_err(outcome::NOT_READY) };
        let now = self.env.now_ns();
        let Server { env, streams, .. } = self;
        let s = streams[i].as_mut().expect("slot_of found it");
        if let Err(c) = s.life.watch(env) {
            return out_err(c);
        }
        s.active_ns = now;
        match s.state {
            STATE_OPEN => s.state = STATE_RUNNING,
            STATE_DRAINING => return out_err(outcome::BUSY),
            _ => {}
        }
        Out::ok(())
    }

    fn stop(&mut self) -> Out<()> {
        if self.caller == 0 {
            return out_err(outcome::DENIED);
        }
        if self.lease_of_caller() {
            return into_out(self.env.lease_stop());
        }
        let Some(i) = self.slot_of(self.caller) else { return Out::ok(()) };
        let now = self.env.now_ns();
        let Server { env, streams, .. } = self;
        let s = streams[i].as_mut().expect("slot_of found it");
        s.active_ns = now;
        let was_draining = s.state == STATE_DRAINING;
        s.state = STATE_OPEN;
        s.gain = None;
        s.cancel(env);
        if was_draining {
            s.give_end(env);
        }
        Out::ok(())
    }

    fn drain(&mut self) -> Out<()> {
        if self.caller == 0 {
            return out_err(outcome::DENIED);
        }
        if self.lease_of_caller() {
            return into_out(self.env.lease_drain());
        }
        let Some(i) = self.slot_of(self.caller) else { return out_err(outcome::NOT_READY) };
        let now = self.env.now_ns();
        let Server { env, streams, .. } = self;
        let s = streams[i].as_mut().expect("slot_of found it");
        if let Err(c) = s.life.watch(env) {
            return out_err(c);
        }
        s.active_ns = now;
        s.state = STATE_DRAINING;
        Out::ok(())
    }

    fn close(&mut self) -> Out<()> {
        if self.caller == 0 {
            return out_err(outcome::DENIED);
        }
        if self.lease_of_caller() {
            self.end_lease();
            return Out::ok(());
        }
        if let Some(i) = self.slot_of(self.caller) {
            self.drop_stream(i);
        }
        Out::ok(())
    }

    fn status(&self) -> Out<Status> {
        if self.caller == 0 {
            return out_err(outcome::DENIED);
        }
        if self.lease_of_caller() {
            // Kernel count, read by `prepare` just before this.
            return match self.lease_cache {
                Some(st) => Out::ok(st),
                None => out_err(outcome::NOT_READY),
            };
        }
        match self.slot_of(self.caller).and_then(|i| self.streams[i].as_ref()) {
            Some(s) => Out::ok(Status { state: s.state, xruns: s.xruns, frames: s.frames }),
            None => Out::ok(Status::default()),
        }
    }
}

fn into_out(r: Result<(), u32>) -> Out<()> {
    match r {
        Ok(()) => Out::ok(()),
        Err(c) => out_err(c),
    }
}

impl<E: Env> Server<E> {
    /// Run before the call, once `caller` is set. Close a capture stream whose
    /// client stopped posting room, and fill what `info` and `status` will
    /// answer. Those two cannot call out: what the device can do, and the
    /// kernel's count when the caller holds the lease. Runs on the main
    /// thread, which owns the capture stream.
    pub fn prepare(&mut self) {
        let now = self.env.now_ns();
        self.poll_lease(now);
        let _ = self.device_info();
        self.lease_cache = if self.lease_of_caller() { self.env.lease_status().ok() } else { None };
    }

    fn open_inner(&mut self, params: Params, caps: [azos_abi::cap::HandleWord; 3]) -> Out<Opened> {
        if self.caller == 0 {
            return out_err(outcome::DENIED);
        }
        let geo = match params.check() {
            Ok(g) => g,
            Err(c) => return out_err(c),
        };
        if params.periods > self.limits.max_periods || geo.arena_bytes > self.limits.arena_bytes_max {
            return out_err(outcome::BAD_ARGUMENT);
        }
        let info = match self.device_info() {
            Ok(i) => i,
            Err(c) => return out_err(c),
        };
        if params.dir == DIR_CAPTURE {
            return self.open_capture(params, caps, &info);
        }
        if !self.playback {
            return out_err(outcome::UNSUPPORTED);
        }
        if info.dirs & DIR_PLAYBACK == 0
            || info.formats & snd::format_bit(params.format) == 0
            || params.format != FMT_S16
            || params.rate_hz != info.rate_hz
            || params.channels != info.channels
            || params.period_frames < info.period_frames_min
            || params.period_frames > info.period_frames_max
            || Self::dev_params(&info).is_none()
        {
            return out_err(outcome::UNSUPPORTED);
        }
        // One badge, one stream of either kind. The lease is checked first, so
        // playback under the capture badge could never be started, stopped, or
        // closed.
        if self.slot_of(self.caller).is_some() || self.lease_of_caller() {
            return out_err(outcome::BUSY);
        }
        let Some(slot) = self.free_slot() else { return out_err(outcome::BUSY) };
        let Some(end) = self.spare else { return out_err(outcome::NO_RESOURCE) };
        let Some(maps @ [r, d, a]) = self.map_all(caps) else { return out_err(outcome::BAD_ARGUMENT) };
        // Too small for two slots is too small for the periods.
        let Some((ready, done)) = queue_in(r.map).zip(queue_in(d.map)) else {
            self.unmap_all(&maps);
            return out_err(outcome::BAD_ARGUMENT);
        };
        // Each queue fits the periods and the end marker, the three objects are
        // distinct, and the arena holds every period.
        // Both ends write a queue (the consumer moves the tail). A read-only
        // queue faults this task on the first pop or push.
        if !r.rw
            || !d.rw
            || ready.cap() < geo.queue_slots
            || done.cap() < geo.queue_slots
            || r.map.base() == d.map.base()
            || r.map.base() == a.map.base()
            || d.map.base() == a.map.base()
            || (a.map.len() as u64) < geo.arena_bytes
        {
            self.unmap_all(&maps);
            return out_err(outcome::BAD_ARGUMENT);
        }
        let now = self.env.now_ns();
        let life = self.begin_life(end);
        self.streams[slot] = Some(Stream {
            badge: self.caller,
            life,
            geo,
            caps,
            maps,
            ready,
            done,
            arena: a.map,
            state: STATE_OPEN,
            cur: None,
            gain: None,
            xrun_owed: false,
            xruns: 0,
            frames: 0,
            end_owed: false,
            active_ns: now,
        });
        Out::ok(Opened { period_bytes: geo.period_bytes, latency_frames: DEV_AHEAD * DEV_PERIOD_FRAMES, life: Lent::dup_until(end, snd::LIFE_RIGHTS, 0) })
    }

    /// Capture. The kernel's gate decides, on the client's own objects.
    fn open_capture(&mut self, params: Params, caps: [azos_abi::cap::HandleWord; 3], info: &Info) -> Out<Opened> {
        if !self.limits.capture || info.dirs & DIR_CAPTURE == 0 {
            return out_err(outcome::UNSUPPORTED);
        }
        // Same rule as playback, reversed. A badge with a playback stream would
        // send every later call to the lease. Refused here, before the kernel
        // is asked, so there is no `audio-capture` record. Nothing was attempted
        // at the device.
        if self.slot_of(self.caller).is_some() {
            return out_err(outcome::BUSY);
        }
        // No call in hand, so there is no client to ask for. This server does
        // not ask for itself.
        if self.call == 0 {
            return out_err(outcome::DENIED);
        }
        let Some(end) = self.spare else { return out_err(outcome::NO_RESOURCE) };
        // Ask even when a lease is already held. The kernel refuses a task that
        // lacks the effect before it says the device is busy, and it records
        // every refusal under the client's name.
        let r = self.env.lease_open(params, caps[0], caps[1], caps[2], self.call);
        self.log_capture_attempt(r.as_ref().err().copied());
        match r {
            Ok(o) => {
                let now = self.env.now_ns();
                let life = self.begin_life(end);
                self.lease = Some(Lease { badge: self.caller, life, caps, xruns_seen: 0, polled_ns: now });
                Out::ok(Opened { life: Lent::dup_until(end, snd::LIFE_RIGHTS, 0), ..o })
            }
            Err(c) => out_err(c),
        }
    }

    /// One console line per capture attempt that reached the gate, with the badge.
    /// The gate's record names the client's task. This line ties that task to
    /// the badge its calls use. `failed` is the kernel's code: only `REFUSED` is
    /// the gate saying no.
    fn log_capture_attempt(&mut self, failed: Option<u32>) {
        let (mut line, mut n) = ([0u8; 96], 0);
        let (bd, bn) = digits(self.caller);
        let verdict: &[u8] = match failed {
            None => b": admitted\n",
            Some(outcome::REFUSED) => b": refused by the gate\n",
            Some(outcome::BUSY) => b": failed, device busy\n",
            Some(outcome::NOT_READY) => b": failed, device not ready\n",
            Some(outcome::UNSUPPORTED) => b": failed, format not supported\n",
            Some(_) => b": failed after the gate\n",
        };
        for part in [&b"[audiod] capture open by badge "[..], &bd[..bn], verdict] {
            line[n..n + part.len()].copy_from_slice(part);
            n += part.len();
        }
        self.env.log(&line[..n]);
    }
}
