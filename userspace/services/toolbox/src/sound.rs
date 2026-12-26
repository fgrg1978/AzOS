// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Prefer the audio server. Fall back to `sound.0`.
//! The ready queue, the done queue, and the contiguous arena are lent once and reused for every period.

use crate::beep::{self, Plan, Tone};
use crate::{fail, put, Role};
use azos_abi::cap::CapPerms;
use azos_abi::syscall_nr::{SHM_CREATE_KIND_SHIFT, SHM_KIND_ANON, SHM_KIND_CONTIG};
use azos_devif::sound::{
    self as snd, Params, Period, DIR_PLAYBACK, FMT_S16, NO_PERIOD, PERIOD_CANCELLED, PERIOD_END, PERIOD_XRUN, SLOT_WORDS,
};
use azos_libsys as sys;
use azos_libsys::{RingSleep, RingStep, SharedMap, SpscSlots};
use sys::dev::{Ep, Lent, SoundCall, SoundClient};

/// A period is about 21 ms. Past this, treat the device as stalled.
const STALL_NS: u64 = 2_000_000_000;
/// Cap on one sleep on the `done` doorbell. A wake usually ends it sooner.
const SLEEP_NS: u64 = 50_000_000;

struct Region {
    cap: azos_abi::cap::HandleWord,
    va: usize,
}

/// `kind` is `SHM_KIND_ANON` or `SHM_KIND_CONTIG`, packed into the creation word. A refusal is printed with the object's
/// name and the call that gave it.
fn make(what: &str, pages: usize, kind: u64) -> Option<Region> {
    let refused = |call: &str, status: isize| {
        let mut l = crate::Line { b: [0; 256], n: 0 };
        let _ = beep::write_no_memory(&mut l, what, pages, call, status);
        let _ = put(Role::Log, &l.b[..l.n]);
    };
    let word = sys::SHM_RW | kind << SHM_CREATE_KIND_SHIFT;
    let cap = sys::mem::create(pages as u64, word).inspect_err(|e| refused("create", e.word())).ok()?;
    match sys::mem::map(&cap) {
        Ok(va) => Some(Region { cap: cap.into_raw(), va: va.as_ptr() as usize }),
        Err(e) => {
            let _ = sys::mem::release(cap);
            refused("map", e.word());
            None
        }
    }
}

struct Stream {
    snd: SoundClient<Ep>,
    ready: SpscSlots<'static, SLOT_WORDS>,
    done: SpscSlots<'static, SLOT_WORDS>,
    arena: usize,
    period_bytes: usize,
    channels: u32,
}

impl Stream {
    /// Post a period this task owns. The ready ring has a slot per period; a full ring returns false.
    fn post(&self, tone: &mut Tone, index: u32, frames: u32) -> bool {
        // SAFETY: `arena` is the base of a mapping of `periods * period_bytes`
        // bytes this task owns, `index` is below `periods` (it came from the
        // post of that period or from the first `periods` indices), and the
        // period is ours: it was never posted, or the kernel returned it.
        let out = unsafe { core::slice::from_raw_parts_mut((self.arena + index as usize * self.period_bytes) as *mut u8, self.period_bytes) };
        tone.fill(out, frames, self.channels);
        let slot = Period { index, frames, flags: 0, time_ns: 0 }.to_slot();
        !matches!(self.ready.try_push(&slot), RingStep::Blocked)
    }

    /// A queued completion, or `None` after one wait on `done`. The caller watches for a stall.
    fn next(&self) -> Option<Period> {
        let mut w = [0u64; SLOT_WORDS];
        match self.done.try_pop(&mut w) {
            RingStep::Blocked => {
                if let RingSleep::Wait { addr, expected } = self.done.consumer_sleep() {
                    let _ = sys::futex::wait(addr, expected, SLEEP_NS);
                    self.done.consumer_woke();
                }
                None
            }
            step => {
                if let RingStep::DoneWake { addr } = step {
                    let _ = sys::futex::wake(addr, 1);
                }
                Period::from_slot(&w)
            }
        }
    }
}

/// Match the grant shape. Pool indices move with topology order, and there is no name lookup.
/// Two matches yield `None`: guessing a server would be the wrong call.
fn audio_endpoint() -> Option<azos_abi::cap::HandleWord> {
    beep::audio_endpoint_of((0..azos_limits::IPC_ENDPOINTS as u32).filter_map(|i| {
        let h = sys::caps::find::<sys::targets::Endpoint>(i).ok()?;
        let info = sys::caps::info(h).ok()?;
        Some(beep::Held { handle: h.raw(), ty: info.ty, rights: info.rights, badge: info.badge, expiry_ns: info.expiry_ns })
    }))
}

/// Badged audio endpoint, or else `sound.0`. `run` closes the handle this returns.
fn connect() -> Result<(SoundClient<Ep>, azos_abi::cap::HandleWord), &'static [u8]> {
    if let Some(ep) = audio_endpoint() {
        let badge = beep::stream_badge(sys::vdso_now_ns());
        let Ok(h) = sys::caps::derive(ep, CapPerms::WRITE, badge, 0).map(sys::Cap::into_raw) else {
            return Err(b"cannot derive this task's stream capability on the audio server");
        };
        return Ok((SoundClient::new(Ep(h)), h));
    }
    let Some(ep) = sys::dev::lookup(sys::dev::key::SOUND, snd::device_badge(0)) else {
        return Err(b"no sound endpoint: nobody logged in at this console, or this image's row does not grant it");
    };
    Ok((SoundClient::new(Ep(ep)), ep))
}

/// `beep [MS]`.
pub fn run() -> i32 {
    let ms = match beep::parse_ms(if sys::argc() > 1 { sys::arg(1) } else { None }) {
        Some(ms) if sys::argc() <= 2 => ms,
        _ => {
            fail(b"beep", b"usage: beep [MS]  (1 to 5000 milliseconds)");
            return 2;
        }
    };
    let (client, handle) = match connect() {
        Ok(c) => c,
        Err(why) => {
            fail(b"beep", why);
            return 1;
        }
    };
    let code = play(client, ms);
    // Close on the failure path too, so the endpoint slot is free before the task exits.
    let _ = sys::caps::close(handle);
    code
}

fn play(client: SoundClient<Ep>, ms: u32) -> i32 {
    let info = match sys::dev::value(client.info()) {
        Ok(i) => i,
        Err(code) => {
            fail(b"beep", beep::why(code).as_bytes());
            return 1;
        }
    };
    if info.dirs & DIR_PLAYBACK == 0 || info.formats & snd::format_bit(FMT_S16) == 0 {
        fail(b"beep", b"the device cannot play signed 16-bit audio");
        return 1;
    }
    let params = Params {
        dir: DIR_PLAYBACK,
        format: FMT_S16,
        rate_hz: info.rate_hz,
        channels: info.channels,
        period_frames: beep::PERIOD_FRAMES.clamp(info.period_frames_min, info.period_frames_max),
        periods: beep::PERIODS,
    };
    let Ok(geo) = params.check() else {
        fail(b"beep", b"the device runs at a rate or channel count this tool cannot ask for");
        return 1;
    };
    let plan = Plan::new(info.rate_hz, geo.period_frames, ms);

    // Each side sizes its queue from the region.
    let arena_pages = (geo.arena_bytes as usize).div_ceil(sys::page_size());
    let (Some(ready), Some(done), Some(arena)) =
        (make("ready queue", 1, SHM_KIND_ANON), make("done queue", 1, SHM_KIND_ANON), make("arena", arena_pages, SHM_KIND_CONTIG))
    else {
        return 1;
    };
    let Some(slots) = beep::queue_slots(sys::page_size(), SLOT_WORDS) else {
        fail(b"beep", b"a page is too small for a queue");
        return 1;
    };
    // SAFETY: `make` mapped a page of the queue's own read-write, and nothing unmaps it.
    let queue = |r: &Region| unsafe { SharedMap::from_mapping(r.va, sys::page_size()) }.and_then(|m| SpscSlots::new(m, slots));
    let (Some(ready_ring), Some(done_ring)) = (queue(&ready), queue(&done)) else {
        fail(b"beep", b"a page is too small for a queue");
        return 1;
    };
    let mut s = Stream {
        snd: client,
        ready: ready_ring,
        done: done_ring,
        arena: arena.va,
        period_bytes: geo.period_bytes as usize,
        channels: geo.frame_bytes / 2,
    };
    s.ready.init();
    s.done.init();

    // Lent, so this task keeps writing the arena and both queues.
    let opened = sys::dev::value(s.snd.open(
        params,
        Lent::dup(ready.cap, snd::QUEUE_RIGHTS),
        Lent::dup(done.cap, snd::QUEUE_RIGHTS),
        Lent::dup(arena.cap, snd::arena_rights(DIR_PLAYBACK)),
        0,
    ));
    // Held to the end: the server ends the stream when nobody holds it.
    let life = opened.as_ref().ok().and_then(|o| o.life.get()).map(|c| c.raw());
    match opened {
        Ok(o) if o.period_bytes == geo.period_bytes => {}
        Ok(_) => {
            fail(b"beep", b"the kernel computed another period size");
            let _ = s.snd.close();
            return 1;
        }
        Err(code) => {
            fail(b"beep", beep::why(code).as_bytes());
            return 1;
        }
    }

    let wanted = plan.periods();
    let mut tone = Tone::new(&plan, beep::FREQ_HZ);
    let mut posted = 0u32;
    let mut ok = true;
    // Prime the stream before starting it.
    while posted < wanted.min(geo.periods) {
        ok &= s.post(&mut tone, posted, plan.frames_of(posted));
        posted += 1;
    }
    let mut code = 0;
    if !ok || sys::dev::value(s.snd.start()).is_err() {
        fail(b"beep", b"the stream did not start");
        code = 1;
    }
    let (mut played, mut frames, mut xruns) = (0u32, 0u64, 0u32);
    let mut draining = false;
    let mut last = sys::vdso_now_ns();
    while code == 0 {
        if !draining && posted == wanted {
            if sys::dev::value(s.snd.drain()).is_err() {
                fail(b"beep", b"the stream did not drain");
                code = 1;
                break;
            }
            draining = true;
        }
        let Some(p) = s.next() else {
            if sys::vdso_now_ns().saturating_sub(last) > STALL_NS {
                fail(b"beep", b"the device stopped giving periods back");
                code = 1;
            }
            continue;
        };
        last = sys::vdso_now_ns();
        if p.flags & PERIOD_END != 0 && p.index == NO_PERIOD {
            break;
        }
        xruns += u32::from(p.flags & PERIOD_XRUN != 0);
        if p.flags & PERIOD_CANCELLED == 0 {
            played += 1;
            frames += u64::from(p.frames);
        }
        if posted < wanted {
            // The kernel returned this period. The next slice of the tone goes in it.
            if !s.post(&mut tone, p.index, plan.frames_of(posted)) {
                fail(b"beep", b"the ready queue is full");
                code = 1;
            }
            posted += 1;
        }
    }
    let status = sys::dev::value(s.snd.status()).unwrap_or_default();
    let _ = s.snd.close();
    if let Some(life) = life {
        let _ = sys::caps::close(life);
    }
    if code == 0 && played != wanted {
        fail(b"beep", b"the tone was cut short");
        code = 1;
    }
    if code == 0 {
        let mut l = crate::Line { b: [0; 256], n: 0 };
        let _ = beep::write_report(&mut l, played, wanted, frames, info.rate_hz, geo.frame_bytes / 2, status.xruns.max(xruns));
        let _ = put(Role::Out, &l.b[..l.n]);
    }
    code
}
