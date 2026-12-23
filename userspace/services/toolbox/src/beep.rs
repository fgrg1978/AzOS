// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `beep [MS]` plays a short tone on the kernel sound device.
//! Samples stay integer: some cores have no floating point.
//! These helpers make no syscalls, so host tests can call them as they stand.

use azos_abi::cap::{ty, CapPerms};
use azos_devif::outcome;
use core::fmt::{self, Write};

pub const FREQ_HZ: u32 = 440;
/// Longest tone accepted, in milliseconds.
pub const MS_MAX: u32 = 5_000;
/// Length used when the command line gives none.
pub const MS_DEFAULT: u32 = 250;
/// 1024 frames is about 21 ms at 48 kHz, one 4 KiB period of stereo S16.
pub const PERIOD_FRAMES: u32 = 1024;
/// The period playing, the ones queued, and a free slot to post into.
pub const PERIODS: u32 = 4;
/// Peak sample. Full scale for s16 is 32767.
pub const AMPLITUDE: i64 = 9_000;
/// Fade length, in frames, so the ends do not click.
pub const RAMP_FRAMES: u64 = 96;

/// Absent argument means `MS_DEFAULT`. Otherwise 1..=`MS_MAX`, or `None`.
pub fn parse_ms(arg: Option<&[u8]>) -> Option<u32> {
    let Some(a) = arg else { return Some(MS_DEFAULT) };
    if a.is_empty() || a.len() > 5 {
        return None;
    }
    let mut v = 0u32;
    for &c in a {
        if !c.is_ascii_digit() {
            return None;
        }
        v = v * 10 + u32::from(c - b'0');
    }
    (1..=MS_MAX).contains(&v).then_some(v)
}

/// Duration of one tone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Plan {
    pub rate_hz: u32,
    pub period_frames: u32,
    pub total_frames: u64,
}

impl Plan {
    /// `ms` at `rate_hz`, and at least one frame.
    pub fn new(rate_hz: u32, period_frames: u32, ms: u32) -> Plan {
        Plan { rate_hz, period_frames, total_frames: (u64::from(rate_hz) * u64::from(ms) / 1000).max(1) }
    }

    /// How many periods that spans. The last one can be short.
    pub fn periods(&self) -> u32 {
        self.total_frames.div_ceil(u64::from(self.period_frames)) as u32
    }

    /// Frames in period `n`. Zero once `n` runs past the tone.
    pub fn frames_of(&self, n: u32) -> u32 {
        let start = u64::from(n) * u64::from(self.period_frames);
        self.total_frames.saturating_sub(start).min(u64::from(self.period_frames)) as u32
    }
}

/// Approximate sine of a 32-bit phase. Range is -2^30..=2^30, error under 6%.
pub fn sine(phase: u32) -> i64 {
    const HALF: i64 = 1 << 31;
    let x = i64::from(phase as i32);
    (4 * x * (HALF - x.abs())) >> 32
}

#[derive(Clone, Copy, Debug)]
pub struct Tone {
    phase: u32,
    step: u32,
    played: u64,
    total: u64,
}

impl Tone {
    pub fn new(plan: &Plan, freq_hz: u32) -> Tone {
        let step = (u64::from(freq_hz) << 32) / u64::from(plan.rate_hz.max(1));
        Tone { phase: 0, step: step as u32, played: 0, total: plan.total_frames }
    }

    /// Interleaved little-endian s16. `out` needs `frames * channels * 2` bytes; the rest stays silent.
    pub fn fill(&mut self, out: &mut [u8], frames: u32, channels: u32) {
        let frame_bytes = channels as usize * 2;
        out.fill(0);
        for f in 0..frames as usize {
            let into = self.played;
            let left = self.total.saturating_sub(into + 1);
            let ramp = into.min(left).min(RAMP_FRAMES) as i64;
            // `sine` treats 2^30 as full scale.
            let v = (sine(self.phase) * AMPLITUDE >> 30) * ramp / RAMP_FRAMES as i64;
            let s = (v as i16).to_le_bytes();
            for c in 0..channels as usize {
                let at = f * frame_bytes + c * 2;
                out[at..at + 2].copy_from_slice(&s);
            }
            self.phase = self.phase.wrapping_add(self.step);
            self.played += 1;
        }
    }
}

/// Kernel ring rule: largest power of two after the 256-byte header. `None` below two slots.
pub fn queue_slots(bytes: usize, slot_words: usize) -> Option<u32> {
    let room = bytes.checked_sub(azos_rings::region::RING_SLOTS)? / (slot_words * 8);
    if room < 2 {
        return None;
    }
    Some(1u32 << (usize::BITS - 1 - room.leading_zeros()).min(31))
}

pub fn why(code: u32) -> &'static str {
    match code {
        outcome::DENIED => "the sound endpoint refused (rights or containment)",
        outcome::NOT_READY => "no sound device",
        outcome::NO_RESOURCE => "no such sound device",
        outcome::BUSY => "the sound device is in use",
        outcome::UNSUPPORTED => "the device cannot play this stream",
        outcome::BAD_ARGUMENT => "the stream was refused as malformed",
        outcome::REFUSED => "refused",
        outcome::FAULT => "the sound device failed",
        outcome::NO_SERVER => "the call did not reach the kernel's sound interface",
        _ => "the sound interface failed the call",
    }
}

pub fn write_report(w: &mut dyn Write, played: u32, wanted: u32, frames: u64, rate_hz: u32, channels: u32, xruns: u32) -> fmt::Result {
    writeln!(w, "beep: {} of {} periods played ({} frames, {} Hz, {} ch, {} xruns)", played, wanted, frames, rate_hz, channels, xruns)
}

/// Which object of the stream was refused, by which call, and with what status.
pub fn write_no_memory(w: &mut dyn Write, what: &str, pages: usize, call: &str, status: isize) -> fmt::Result {
    writeln!(w, "beep: no memory for the {what} ({pages} page(s)): {call} answered {status}")
}

/// One endpoint this task holds, in the shape `cap_info` returns.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Held {
    pub handle: azos_abi::cap::HandleWord,
    pub ty: u8,
    pub rights: u8,
    pub badge: u32,
    pub expiry_ns: u64,
}

/// WRITE plus DUP and TRANSFER. That is the mask the topology grants, and it is enough to derive a badged stream cap.
const AUDIO_GRANT_RIGHTS: u8 = CapPerms::WRITE.union(CapPerms::DELEGATE).bits();

/// Nonzero badge taken from `now_ns`. The server names streams by badge and rejects an unbadged call.
/// Task ids get reused, so a later task would collide with an earlier stream.
pub fn stream_badge(now_ns: u64) -> u32 {
    #[cfg(feature = "badge-from-pid-canary")]
    let now_ns = {
        let _ = now_ns;
        7u64
    };
    (now_ns ^ (now_ns >> 32)) as u32 | 1
}

/// Unbadged, non-expiring endpoint carrying the grant rights.
/// `None` if none matches, or if two do. An ambiguous match must not pick a server.
pub fn audio_endpoint_of(held: impl Iterator<Item = Held>) -> Option<azos_abi::cap::HandleWord> {
    let mut found = None;
    for h in held {
        if h.ty == ty::ENDPOINT.raw() && h.rights == AUDIO_GRANT_RIGHTS && h.badge == 0 && h.expiry_ns == 0 {
            if found.is_some() {
                return None;
            }
            found = Some(h.handle);
        }
    }
    found
}
