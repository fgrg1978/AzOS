// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! virtio-sound period streams, device 0 (`azos_devif::sound`).
//!
//! One stream each way; a second `open` is `BUSY`. Queues re-resolve in
//! place, so a freed region ends the stream. The arena is a pinned `Contig`
//! the device DMAs until `close`; a device that will not reset keeps the pin.
//!
//! [`pump`] also polls (`ready` has no doorbell). [`release_all`] only marks
//! a dead stream: close talks to the device, and the exit hook must not wait.
//!
//! Capture needs the requester's `mic` effect (default-deny), recorded every
//! attempt. The requester is the caller or the task `on_behalf` names; a
//! warrant the caller lacks is `MIC_NO_REQUEST`. The server's class is not
//! asked. The console line is written before the device. `AUDIO_CAPTURE`
//! off: capture `open` is `UNSUPPORTED` and unrecorded.

use azos_abi::cap::CapPerms;
use azos_decision::{Rule, Verdict};
use azos_devif::sound::{
    self as snd, capture_reason, Info, Opened, Params, Period, Status, DIR_CAPTURE, DIR_PLAYBACK, MIC_ADMITTED, MIC_NO_REQUEST,
    NO_PERIOD, PERIOD_CANCELLED, PERIOD_END, SLOT_WORDS,
};
use azos_devif::{outcome, Lent, Out};
use azos_drv_virtio::virtio::snd as dev;
use azos_caps::cap::targets;
use azos_ipc::memobj::{
    memobj_describe_ref, memobj_kernel_page_phys_ref, MemKind, MemPerms, ATTR_NO_KERNEL_MAP, ATTR_SWAPPABLE,
};
use azos_sync::kmutex::Mutex;
use core::sync::atomic::{AtomicU32, Ordering};

use crate::devices::{kick_pump, wake_pump, QueueEnd};
use crate::display::{pin, resolve, unpin};
use crate::caller::Caller;

const PLAY: usize = 0;
const REC: usize = 1;

const fn dir_of(d: usize) -> u32 {
    if d == PLAY { DIR_PLAYBACK } else { DIR_CAPTURE }
}

/// Periods moved from `ready` in one pass, so a flood cannot starve the other stream.
const FEED_MAX: usize = snd::PERIODS_MAX as usize;

/// A stream a task opened.
struct Hosted {
    /// Who the stream is for. A server's capture names the client; `OWNER` names the opener.
    subject: u32,
    geo: snd::Geometry,
    ready: QueueEnd,
    done: QueueEnd,
    /// The arena, by packed reference; the kernel holds a pinned reference.
    arena: u32,
    /// A playback drain is under way: the end marker comes when everything
    /// posted has played.
    draining: bool,
    /// An end marker `done` had no room for; retried every pass.
    end_owed: bool,
    /// Completed periods `done` had no room for (the client is not reading it).
    lost: u32,
}

struct Host {
    s: [Option<Hosted>; 2],
}

/// The streams. A sleeping lock: a control request waits for the device.
static HOST: Mutex<Host> = Mutex::new(Host { s: [None, None] });

/// Owner of each direction (0: none), readable without [`HOST`] by `status` and the exit hook.
static OWNER: [AtomicU32; 2] = [AtomicU32::new(0), AtomicU32::new(0)];

/// Directions whose owner exited: bit `d`. The pump closes them.
static ORPHAN: AtomicU32 = AtomicU32::new(0);

fn code_of(e: dev::Error) -> u32 {
    match e {
        dev::Error::NoDevice | dev::Error::NotReady => outcome::NOT_READY,
        dev::Error::Busy => outcome::BUSY,
        dev::Error::Unsupported => outcome::UNSUPPORTED,
        dev::Error::BadArgument => outcome::BAD_ARGUMENT,
        dev::Error::Fault | dev::Error::ArenaHeld => outcome::FAULT,
    }
}

/// A class has `mic` only when an `[envelope.NAME]` row of that kind does not contain it.
pub fn mic_admitted(envelopes: &[azos_topology::EnvelopeSpec<'_>], class: &azos_topology::MaybeStr<'_>) -> bool {
    crate::effect::admitted(azos_topology::EffectKind::Mic, envelopes, class)
}

/// Grant the `mic` effect to every task (host suites only).
#[cfg(test)]
pub fn grant_mic_to_all() {
    crate::effect::grant_all(azos_topology::EffectKind::Mic);
}

/// Withhold the `mic` effect from `tid` (host suites only).
#[cfg(test)]
pub fn withhold_mic(tid: u32) {
    crate::effect::withhold(azos_topology::EffectKind::Mic, tid);
}

/// Take back every grant and withholding (host suites only).
#[cfg(test)]
pub fn clear_withheld_mic() {
    crate::effect::clear_withheld();
}

fn mic_effect(tid: u32) -> bool {
    crate::effect::task_has(azos_topology::EffectKind::Mic, tid)
}

/// The task whose unanswered call `call` names, when `server` is serving it:
/// who a capture is opened for. `None` for any other warrant.
fn call_requester(server: u32, call: u64) -> Option<u32> {
    azos_ipc::fastcall::warrant_peer(call, server).map(|(caller, _)| caller)
}

/// Tell the person a microphone is live. The console is the indicator every build has.
fn indicator_on(tid: u32) {
    azos_records::kwarn!("[AUDIO] microphone LIVE: capture stream opened by tid {}", tid);
}

fn indicator_off(tid: u32) {
    azos_records::kwarn!("[AUDIO] microphone off: capture stream of tid {} ended", tid);
}

/// Whether the indicator can be shown: always, the console being the channel.
const fn indicator_available() -> bool {
    true
}

impl Hosted {
    /// Return a period to the client. `false` when `done`'s region is gone: the stream ends.
    fn give(&mut self, p: Period) -> bool {
        match self.done.push::<SLOT_WORDS>(&p.to_slot()) {
            Ok(true) => true,
            Ok(false) => {
                // The client is not reading `done`; the period is lost to it.
                self.lost = self.lost.wrapping_add(1);
                true
            }
            Err(()) => false,
        }
    }

    /// The end marker, once; kept owed when `done` is full.
    fn give_end(&mut self) -> bool {
        let end = Period { index: NO_PERIOD, frames: 0, flags: PERIOD_END, time_ns: 0 };
        match self.done.push::<SLOT_WORDS>(&end.to_slot()) {
            Ok(fit) => {
                self.end_owed = !fit;
                true
            }
            Err(()) => false,
        }
    }

    /// Move the device's completed periods to `done`.
    fn deliver(&mut self, dir: u32) -> bool {
        while let Some(p) = dev::take_done(dir) {
            if !self.give(p) {
                return false;
            }
        }
        true
    }

    /// Take periods from `ready` while the device has room. `None` when a queue
    /// is gone; otherwise whether `ready` was empty (a drain may end).
    fn feed(&mut self, dir: u32) -> Option<bool> {
        for _ in 0..FEED_MAX {
            if !dev::room(dir) {
                return Some(false);
            }
            let w = match self.ready.pop::<SLOT_WORDS>() {
                Ok(Some(w)) => w,
                Ok(None) => return Some(true),
                Err(()) => return None,
            };
            // A slot the client wrote wrong is consumed and ignored: it names nothing held.
            let Some(p) = Period::from_slot(&w) else { continue };
            if p.check(&self.geo, dir).is_err() {
                continue;
            }
            match dev::submit(dir, p.index, p.frames) {
                dev::Submit::Queued | dev::Submit::Dup | dev::Submit::Bad | dev::Submit::NotOpen => {}
                dev::Submit::Full => {
                    // `room` said yes a moment ago; the client gets the period back to post again.
                    if !self.give(Period { index: p.index, frames: 0, flags: PERIOD_CANCELLED, time_ns: 0 }) {
                        return None;
                    }
                }
            }
        }
        Some(false)
    }

    /// Return every period still in `ready` as cancelled: they are posted,
    /// so the server holds them (`stop` and a capture drain give back all).
    fn cancel_ready(&mut self, dir: u32) -> bool {
        for _ in 0..self.geo.queue_slots {
            let w = match self.ready.pop::<SLOT_WORDS>() {
                Ok(Some(w)) => w,
                Ok(None) => return true,
                Err(()) => return false,
            };
            let Some(p) = Period::from_slot(&w) else { continue };
            if p.check(&self.geo, dir).is_err() {
                continue;
            }
            if !self.give(Period { index: p.index, frames: 0, flags: PERIOD_CANCELLED, time_ns: 0 }) {
                return false;
            }
        }
        true
    }
}

/// End direction `d`'s stream (host lock held): the device lets go and the pin
/// returns. `ArenaHeld` keeps the pin.
fn close_locked(h: &mut Host, d: usize) {
    let Some(s) = h.s[d].take() else { return };
    if dev::close(dir_of(d)) != Err(dev::Error::ArenaHeld) {
        unpin(s.arena);
    }
    OWNER[d].store(0, Ordering::Release);
    if d == REC {
        indicator_off(s.subject);
    }
}

/// One pass: close a dead task's stream, then reap, deliver, feed and end a drain. `None` when nothing is open.
pub fn pump(now_ns: u64, poll_ns: u64) -> Option<u64> {
    if OWNER.iter().all(|o| o.load(Ordering::Acquire) == 0) && ORPHAN.load(Ordering::Acquire) == 0 {
        return None;
    }
    let mut h = HOST.lock();
    let orphans = ORPHAN.swap(0, Ordering::AcqRel);
    for d in 0..2 {
        if orphans >> d & 1 != 0 {
            close_locked(&mut h, d);
        }
    }
    let mut live = false;
    for d in 0..2 {
        let Some(s) = h.s[d].as_mut() else { continue };
        let dir = dir_of(d);
        dev::reap(dir);
        let mut ok = s.deliver(dir);
        if ok && s.end_owed {
            ok = s.give_end();
        }
        let mut empty = false;
        if ok && !s.end_owed {
            match s.feed(dir) {
                Some(e) => empty = e,
                None => ok = false,
            }
        }
        if ok && s.draining && empty && dev::drained(dir) {
            // Everything posted has played: stop, return what is left, and the end marker.
            ok = dev::finish_drain(dir).is_ok() && s.deliver(dir) && s.give_end();
            s.draining = false;
        }
        if ok {
            live = true;
        } else {
            // A queue's region is gone: the stream cannot go on.
            close_locked(&mut h, d);
        }
    }
    live.then(|| now_ns.saturating_add(poll_ns))
}

/// `tid` exited: mark its streams for the pump to close. The exit hook must not wait for the device.
pub fn release_all(tid: u32) {
    let mut any = false;
    for d in 0..2 {
        if OWNER[d].load(Ordering::Acquire) == tid {
            ORPHAN.fetch_or(1 << d, Ordering::AcqRel);
            any = true;
        }
    }
    if any {
        let _ = wake_pump();
    }
}

/// The `Sound` interface for one caller, device 0. `open` and `start` are
/// contained; `stop`, `drain` and `close` are honoured either way.
pub struct Server(pub Caller);

impl Server {
    fn device(&self) -> Result<(), u32> {
        if self.0.badge == snd::device_badge(0) { Ok(()) } else { Err(outcome::NO_RESOURCE) }
    }

    /// Gate of an op that ends a stream: `WRITE` carried, containment ignored.
    fn end_gate<T: Default>(&self) -> Result<(), Out<T>> {
        if self.0.holds(CapPerms::WRITE) {
            return Ok(());
        }
        self.0.deny(CapPerms::WRITE);
        Err(Out::err(outcome::DENIED))
    }

    /// The direction this task holds a stream in.
    fn dir(&self) -> Option<usize> {
        (0..2).find(|&d| OWNER[d].load(Ordering::Acquire) == self.0.tid)
    }
}

impl snd::Sound for Server {
    fn info(&self) -> Out<Info> {
        if let Err(o) = self.0.gate::<Info>(CapPerms::READ) {
            return o;
        }
        if let Err(c) = self.device() {
            return Out::err(c);
        }
        let Some(c) = dev::caps() else { return Out::err(outcome::NOT_READY) };
        let dirs = if azos_limits::AUDIO_CAPTURE { c.dirs } else { c.dirs & !DIR_CAPTURE };
        if dirs == 0 {
            return Out::err(outcome::NOT_READY);
        }
        Out::ok(Info {
            dirs,
            formats: c.formats,
            rate_hz: c.rate_hz,
            channels: c.channels,
            period_frames_min: snd::PERIOD_FRAMES_MIN,
            period_frames_max: snd::PERIOD_FRAMES_MAX,
        })
    }

    fn open(
        &mut self,
        params: Params,
        ready: Lent<snd::ReadyQueue>,
        done: Lent<snd::DoneQueue>,
        arena: Lent<snd::Arena>,
        on_behalf: u64,
    ) -> Out<Opened> {
        if let Err(o) = self.0.gate::<Opened>(CapPerms::WRITE) {
            return o;
        }
        if let Err(c) = self.device() {
            return Out::err(c);
        }
        let who = self.0;
        let geo = match params.check() {
            Ok(g) => g,
            Err(c) => return Out::err(c),
        };
        // Lent: the entries name the caller's own capabilities, which stay
        // in its table.
        let (Some(ready), Some(done), Some(arena)) = (ready.get(), done.get(), arena.get()) else {
            return Out::err(outcome::BAD_ARGUMENT);
        };
        if params.periods > azos_limits::AUDIO_MAX_PERIODS as u32
            || geo.arena_bytes > azos_limits::AUDIO_ARENA_KB_MAX as u64 * 1024
        {
            return Out::err(outcome::BAD_ARGUMENT);
        }
        let d = if params.dir == DIR_PLAYBACK { PLAY } else { REC };
        // Playback names no call: `on_behalf` is capture only.
        let mut subject = who.tid;
        if d == PLAY && on_behalf != 0 {
            return Out::err(outcome::BAD_ARGUMENT);
        }
        if d == REC {
            if !azos_limits::AUDIO_CAPTURE {
                return Out::err(outcome::UNSUPPORTED);
            }
            // The requester's effect, never the messenger's: a task without it
            // learns nothing of the device.
            let reason = match snd::capture_subject(who.tid, on_behalf, |call| call_requester(who.tid, call)) {
                Some(requester) => {
                    subject = requester;
                    let held = OWNER[REC].load(Ordering::Acquire) != 0;
                    capture_reason(mic_effect(requester), indicator_available(), held)
                }
                None => MIC_NO_REQUEST,
            };
            let verdict = if reason == MIC_ADMITTED { Verdict::Admit } else { Verdict::Refuse };
            // Device 0 is the one the kernel drives. The record names the
            // requester, or the caller when there is none.
            azos_decision::record(Rule::AudioCapture, verdict, subject, [0, params.rate_hz as u64, reason as u64]);
            if reason != MIC_ADMITTED {
                return Out::err(outcome::REFUSED);
            }
        }
        let Some(caps) = dev::caps() else { return Out::err(outcome::NOT_READY) };
        if caps.dirs & params.dir == 0
            || caps.formats & snd::format_bit(params.format) == 0
            || params.rate_hz != caps.rate_hz
            || params.channels != caps.channels
        {
            return Out::err(outcome::UNSUPPORTED);
        }
        // The capabilities and the objects first, with the host lock free.
        let ready_end = match QueueEnd::resolve::<SLOT_WORDS>(&who, ready.raw(), CapPerms::READ) {
            Ok(e) => e,
            Err(c) => return Out::err(c),
        };
        let done_end = match QueueEnd::resolve::<SLOT_WORDS>(&who, done.raw(), CapPerms::WRITE) {
            Ok(e) => e,
            Err(c) => return Out::err(c),
        };
        // Each queue holds the periods and the end marker, and they are two regions.
        if ready_end.region == done_end.region || ready_end.slots < geo.queue_slots || done_end.slots < geo.queue_slots {
            return Out::err(outcome::BAD_ARGUMENT);
        }
        let need = if d == REC { CapPerms::WRITE } else { CapPerms::READ };
        let obj = match resolve::<targets::Shm>(&who, arena.raw(), need) {
            Ok(o) => o,
            Err(c) => return Out::err(c),
        };
        if obj == ready_end.region || obj == done_end.region {
            return Out::err(outcome::BAD_ARGUMENT);
        }
        let phys = match arena_object(obj, geo.arena_bytes) {
            Ok(p) => p,
            Err(c) => return Out::err(c),
        };
        let mut h = HOST.lock();
        let open = h.s.iter().flatten().count();
        if h.s[d].is_some() || self.dir().is_some() || open >= azos_limits::AUDIO_MAX_STREAMS as usize {
            return Out::err(outcome::BUSY);
        }
        if let Err(c) = pin(obj) {
            return Out::err(c);
        }
        if d == REC {
            indicator_on(subject);
        }
        if let Err(e) = dev::open(params.dir, &params, &geo, phys as u64) {
            if e != dev::Error::ArenaHeld {
                unpin(obj);
            }
            if d == REC {
                indicator_off(subject);
            }
            return Out::err(code_of(e));
        }
        h.s[d] = Some(Hosted { subject, geo, ready: ready_end, done: done_end, arena: obj, draining: false, end_owed: false, lost: 0 });
        OWNER[d].store(who.tid, Ordering::Release);
        drop(h);
        if !kick_pump() {
            // No task to move the periods: the stream would never run.
            close_locked(&mut HOST.lock(), d);
            return Out::err(outcome::NO_RESOURCE);
        }
        Out::ok(Opened { period_bytes: geo.period_bytes, latency_frames: 0 })
    }

    fn start(&mut self) -> Out<()> {
        if let Err(o) = self.0.gate::<()>(CapPerms::WRITE) {
            return o;
        }
        if let Err(c) = self.device() {
            return Out::err(c);
        }
        let Some(d) = self.dir() else { return Out::err(outcome::NOT_READY) };
        let _h = HOST.lock();
        match dev::start(dir_of(d)) {
            Ok(()) => Out::ok(()),
            Err(e) => Out::err(code_of(e)),
        }
    }

    fn stop(&mut self) -> Out<()> {
        if let Err(o) = self.end_gate::<()>() {
            return o;
        }
        if let Err(c) = self.device() {
            return Out::err(c);
        }
        let Some(d) = self.dir() else { return Out::ok(()) };
        let mut h = HOST.lock();
        let r = dev::stop(dir_of(d));
        if let Some(s) = h.s[d].as_mut() {
            let was_draining = core::mem::take(&mut s.draining);
            let alive = s.deliver(dir_of(d)) && s.cancel_ready(dir_of(d)) && (!was_draining || s.give_end());
            if !alive {
                close_locked(&mut h, d);
            }
        }
        match r {
            Ok(()) => Out::ok(()),
            Err(e) => Out::err(code_of(e)),
        }
    }

    fn drain(&mut self) -> Out<()> {
        if let Err(o) = self.end_gate::<()>() {
            return o;
        }
        if let Err(c) = self.device() {
            return Out::err(c);
        }
        let Some(d) = self.dir() else { return Out::err(outcome::NOT_READY) };
        let dir = dir_of(d);
        let mut h = HOST.lock();
        let Some(s) = h.s[d].as_mut() else { return Out::err(outcome::NOT_READY) };
        // Periods already posted are the server's: playback plays them before the drain.
        if d == PLAY && s.feed(dir).is_none() {
            close_locked(&mut h, d);
            return Out::err(outcome::FAULT);
        }
        match dev::drain(dir) {
            Ok(false) => {
                s.draining = true;
                Out::ok(())
            }
            Ok(true) => {
                // Capture: the buffer in flight came back short and the rest cancelled; open again at once.
                let alive = s.deliver(dir) && s.cancel_ready(dir) && s.give_end();
                if !alive {
                    close_locked(&mut h, d);
                    return Out::err(outcome::FAULT);
                }
                Out::ok(())
            }
            Err(e) => Out::err(code_of(e)),
        }
    }

    fn close(&mut self) -> Out<()> {
        if let Err(o) = self.end_gate::<()>() {
            return o;
        }
        if let Err(c) = self.device() {
            return Out::err(c);
        }
        if let Some(d) = self.dir() {
            close_locked(&mut HOST.lock(), d);
        }
        Out::ok(())
    }

    fn status(&self) -> Out<Status> {
        if let Err(o) = self.0.gate::<Status>(CapPerms::READ) {
            return o;
        }
        if let Err(c) = self.device() {
            return Out::err(c);
        }
        match self.dir() {
            Some(d) => Out::ok(dev::status(dir_of(d))),
            None => Out::ok(Status::default()),
        }
    }
}

/// The arena: read-write `Contig` (one bus address), not reclaimable, on the
/// direct map, at least `bytes` long. The physical address of its first frame.
fn arena_object(obj: u32, bytes: u64) -> Result<usize, u32> {
    let d = memobj_describe_ref(obj).map_err(|_| outcome::BAD_ARGUMENT)?;
    if d.perms != MemPerms::ReadWrite
        || d.kind != MemKind::Contig
        || d.attrs & (ATTR_SWAPPABLE | ATTR_NO_KERNEL_MAP) != 0
        || (d.page_count as u64) * (azos_arch::PAGE_SIZE as u64) < bytes
    {
        return Err(outcome::BAD_ARGUMENT);
    }
    memobj_kernel_page_phys_ref(obj, 0).ok().flatten().ok_or(outcome::BAD_ARGUMENT)
}

/// The row of `Sound` in the kernel's endpoint table.
pub const ROW: crate::row::Hosted = crate::hosted!(azos_devif::key::SOUND, azos_devif::SoundIdl, Server);
