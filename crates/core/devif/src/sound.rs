// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One endpoint capability is one stream. Samples travel in an arena of periods, never in calls.
//! The client lends the arena and the `ready` and `done` queues and keeps its own capabilities. A move would drop its mapping, and the client's Domain stays charged.
//! Post on `ready`. Playback posts frames to play. Capture posts empty room. The server returns the period on `done`. Between the two, the period is the server's.
//! A period is an index into the arena, so [`Period::check`] is the bound a hostile slot needs. Samples are interleaved, little-endian, first channel first.
//! `open` leaves the stream `OPEN`, which is how playback is primed. `start` makes it `RUNNING`. `stop` makes it `OPEN` and returns held periods flagged [`PERIOD_CANCELLED`]. `drain` finishes what was already posted, then returns [`PERIOD_END`] with index [`NO_PERIOD`], and the stream is `OPEN`. `close` drops the three objects. A dead client closes the stream.
//! A period the hardware needed and the client had not posted is an xrun. [`Status::xruns`] counts it, and the next returned period carries [`PERIOD_XRUN`].
//! Capture needs the requester's `mic` effect (`azos_topology::EffectKind::Mic`), not the capability alone. An `[envelope.NAME]` row with `kind = "mic"` at a level other than `contained` grants it. No such row, or no topology, means no effect.
//! Every attempt is recorded (`azos_decision::Rule::AudioCapture`: device, rate, reason) against the requester. [`capture_reason`] is the order those reasons are decided in. A refusal is `REFUSED`.
//! `on_behalf` is 0 when the caller is the requester. A server passes the warrant of the call it is serving. The kernel decides, records and names that task. The server's own class is never consulted.
//! The warrant lasts only while that call is unanswered, only its holder can name it, and it ends with the reply. A warrant the caller is not serving is [`MIC_NO_REQUEST`]. A server refuses a non-zero value that came from a client (`BAD_ARGUMENT`).
//! `READ` is `info` and `status`. `DENIED` lacks `WRITE`. `NO_RESOURCE`: the badge names no device. `NOT_READY`: no hardware yet, or `start` with no open stream. `BAD_ARGUMENT`: bounds, size or rights. `UNSUPPORTED`: outside [`Info`]. `BUSY`: a stream is open, the device is held, or `start` while `DRAINING`. `FAULT`: the device failed the op. `open` is `once_only`, so a lost reply must not open a capture twice. The client carries on without sound. Every other op is idempotent.

use crate::outcome::{Out, BAD_ARGUMENT};
use azos_abi::cap::CapPerms;
use azos_idl::{azos_interface, Lent, Reader, Wire, Writer};

pub const SOUND_ID: u32 = 0x534F_554E;

/// Kernel-hosted `Sound` endpoints (`sound.0` ..). The one virtio-snd pair the kernel drives. Badge of `sound.<n>` is `n + 1`.
pub const DEVICES: u32 = 1;

pub const fn device_badge(n: u32) -> u32 {
    n + 1
}

/// Endpoint a topology row declares for the audio server.
pub const ENDPOINT: &str = "endpoint.audio";

/// That endpoint's name in the kernel's pool.
pub const ENDPOINT_NAME: &str = "audio";

/// A `Lent<ReadyQueue>`: [`Period`] slots, client produces, server needs `READ` and maps it.
pub struct ReadyQueue;
/// A `Lent<DoneQueue>`: [`Period`] slots, server produces, server needs `WRITE` and maps it.
pub struct DoneQueue;
/// A `Lent<Arena>`: the memory object periods live in. Server needs `READ` for playback and `WRITE` for capture.
pub struct Arena;
/// A `Lent<Life>`: the client's half of the stream's life, an endpoint only it can send to. It calls nothing with it: it holds it. When its Domain ends, or it closes the handle, the server ends the stream with what is still posted.
pub struct Life;

/// Rights lent on the [`Life`]: `WRITE` alone, so the client can neither copy it nor give it away, and it cannot outlast the client.
pub const LIFE_RIGHTS: u16 = CapPerms::WRITE.bits() as u16;

/// Rights lent on each queue: `READ|WRITE|MAP`. Both ends write the ring, so a queue lent without `WRITE` is `BAD_ARGUMENT` rather than a fault at map time.
pub const QUEUE_RIGHTS: u16 = CapPerms::RW.union(CapPerms::MAP).bits() as u16;

/// Rights lent on the arena for `dir`: `READ|MAP` for playback, `READ|WRITE|MAP` for capture.
pub const fn arena_rights(dir: u32) -> u16 {
    let rights = if dir == DIR_CAPTURE { CapPerms::RW } else { CapPerms::READ };
    rights.union(CapPerms::MAP).bits() as u16
}

pub const DIR_PLAYBACK: u32 = 1;
pub const DIR_CAPTURE: u32 = 2;

pub const FMT_S16: u32 = 1;
/// [`Params::format`]: signed 24-bit in the low bytes of a 32-bit word, 4 bytes a sample.
pub const FMT_S24: u32 = 2;
pub const FMT_S32: u32 = 3;
pub const FMT_F32: u32 = 4;
pub const fn format_bit(format: u32) -> u32 {
    1 << format
}
pub const FORMATS_ALL: u32 =
    format_bit(FMT_S16) | format_bit(FMT_S24) | format_bit(FMT_S32) | format_bit(FMT_F32);

/// Bytes of one sample. `None` if this interface does not define `format`.
pub const fn sample_bytes(format: u32) -> Option<u32> {
    match format {
        FMT_S16 => Some(2),
        FMT_S24 | FMT_S32 | FMT_F32 => Some(4),
        _ => None,
    }
}

/// Lowest rate a stream may name, Hz. The lower bound of `azos_topology::AUDIO_RATE_HZ`.
pub const RATE_HZ_MIN: u32 = 8_000;
/// Highest rate a stream may name, Hz (`azos_topology::AUDIO_RATE_HZ`).
pub const RATE_HZ_MAX: u32 = 384_000;
/// Most channels (`azos_topology::AUDIO_CHANNELS_MAX`).
pub const CHANNELS_MAX: u32 = 32;
pub const PERIOD_FRAMES_MIN: u32 = 16;
pub const PERIOD_FRAMES_MAX: u32 = 16_384;
/// Fewest periods: one in the hardware and one being posted.
pub const PERIODS_MIN: u32 = 2;
/// Most periods. Also the width of [`Posted`], one bit a period.
pub const PERIODS_MAX: u32 = 64;
/// Most bytes in an arena. `AUDIO_ARENA_KB_MAX` is at most this.
pub const ARENA_BYTES_MAX: u64 = 16 << 20;

const _: () = assert!(PERIODS_MAX <= u64::BITS, "Posted holds one bit a period");

/// Words in one slot of either queue. Half a cache line.
pub const SLOT_WORDS: usize = 4;
/// `Period::index` of the end marker returned when a drain finishes.
pub const NO_PERIOD: u32 = u32::MAX;

/// Returned period: an xrun happened before it. Playback went silent, or capture lost frames.
pub const PERIOD_XRUN: u32 = 1;
/// Returned period: not played or filled to the end, because of stop or a capture drain. `frames` is how much was done, 0 if none.
pub const PERIOD_CANCELLED: u32 = 2;
/// End marker only: the drain is over, the stream is `OPEN`, and every period is the client's.
pub const PERIOD_END: u32 = 4;
const PERIOD_FLAGS_ALL: u32 = PERIOD_XRUN | PERIOD_CANCELLED | PERIOD_END;

pub const STATE_CLOSED: u32 = 0;
pub const STATE_OPEN: u32 = 1;
pub const STATE_RUNNING: u32 = 2;
pub const STATE_DRAINING: u32 = 3;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Info {
    pub dirs: u32,
    pub formats: u32,
    /// The one sample rate it runs at (the `[audio.NAME]` row's), Hz.
    pub rate_hz: u32,
    /// The one channel count it runs with.
    pub channels: u32,
    pub period_frames_min: u32,
    pub period_frames_max: u32,
}

impl Wire for Info {
    const WORDS: usize = 6;
    const CAPS: usize = 0;
    fn put(&self, w: &mut Writer<'_>) {
        self.dirs.put(w);
        self.formats.put(w);
        self.rate_hz.put(w);
        self.channels.put(w);
        self.period_frames_min.put(w);
        self.period_frames_max.put(w);
    }
    fn get(r: &mut Reader<'_>) -> Self {
        let dirs = u32::get(r);
        let formats = u32::get(r);
        let rate_hz = u32::get(r);
        let channels = u32::get(r);
        let period_frames_min = u32::get(r);
        Info { dirs, formats, rate_hz, channels, period_frames_min, period_frames_max: u32::get(r) }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Params {
    /// Exactly one of [`DIR_PLAYBACK`], [`DIR_CAPTURE`].
    pub dir: u32,
    pub format: u32,
    pub rate_hz: u32,
    pub channels: u32,
    pub period_frames: u32,
    pub periods: u32,
}

/// Two `u32` fields in one word. The first is in the low half.
fn pair(lo: u32, hi: u32) -> u64 {
    u64::from(lo) | u64::from(hi) << 32
}

fn unpair(w: u64) -> (u32, u32) {
    (w as u32, (w >> 32) as u32)
}

/// Two fields a word. With the three lends' presence words and `on_behalf`, `open` fills the inline words exactly.
impl Wire for Params {
    const WORDS: usize = 3;
    const CAPS: usize = 0;
    fn put(&self, w: &mut Writer<'_>) {
        w.word(pair(self.dir, self.format));
        w.word(pair(self.rate_hz, self.channels));
        w.word(pair(self.period_frames, self.periods));
    }
    fn get(r: &mut Reader<'_>) -> Self {
        let (dir, format) = unpair(r.word());
        let (rate_hz, channels) = unpair(r.word());
        let (period_frames, periods) = unpair(r.word());
        Params { dir, format, rate_hz, channels, period_frames, periods }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Geometry {
    pub frame_bytes: u32,
    pub period_frames: u32,
    pub period_bytes: u32,
    pub periods: u32,
    pub arena_bytes: u64,
    /// Slots in each queue: periods plus the drain marker, rounded up to what `SpscSlots` needs. At most `periods` slots hold periods, so the marker still fits on `done` and neither queue fills on push.
    pub queue_slots: u32,
}

impl Params {
    /// `BAD_ARGUMENT` when a parameter is outside this module. The device's own limits are [`Info`] (`UNSUPPORTED`). Bounds come first so a hostile parameter cannot wrap.
    pub fn check(&self) -> Result<Geometry, u32> {
        let one_dir = self.dir == DIR_PLAYBACK || self.dir == DIR_CAPTURE;
        let Some(sample) = sample_bytes(self.format) else { return Err(BAD_ARGUMENT) };
        let in_range = |v: u32, lo: u32, hi: u32| (lo..=hi).contains(&v);
        if !one_dir
            || !in_range(self.rate_hz, RATE_HZ_MIN, RATE_HZ_MAX)
            || !in_range(self.channels, 1, CHANNELS_MAX)
            || !in_range(self.period_frames, PERIOD_FRAMES_MIN, PERIOD_FRAMES_MAX)
            || !in_range(self.periods, PERIODS_MIN, PERIODS_MAX)
        {
            return Err(BAD_ARGUMENT);
        }
        // At most 32 * 4 * 16_384: fits u32.
        let frame_bytes = self.channels * sample;
        let period_bytes = frame_bytes * self.period_frames;
        let arena_bytes = u64::from(period_bytes) * u64::from(self.periods);
        if arena_bytes > ARENA_BYTES_MAX {
            return Err(BAD_ARGUMENT);
        }
        Ok(Geometry {
            frame_bytes,
            period_frames: self.period_frames,
            period_bytes,
            periods: self.periods,
            arena_bytes,
            queue_slots: (self.periods + 1).next_power_of_two(),
        })
    }
}

impl Geometry {
    pub fn period_offset(&self, index: u32) -> Option<u64> {
        (index < self.periods).then(|| u64::from(index) * u64::from(self.period_bytes))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Period {
    pub index: u32,
    /// Posted: playback frames to play (`1..=period_frames`), or `period_frames` of capture room. Returned: frames played or captured.
    pub frames: u32,
    pub flags: u32,
    /// Posted: zero. Returned: monotonic nanoseconds of the first frame, or 0 if the device cannot say.
    pub time_ns: u64,
}

impl Period {
    pub fn to_slot(&self) -> [u64; SLOT_WORDS] {
        [self.index as u64, self.frames as u64, self.flags as u64, self.time_ns]
    }

    /// `None` when a field does not fit or a flag is not one this interface defines. A bad slot is refused, not guessed.
    pub fn from_slot(s: &[u64; SLOT_WORDS]) -> Option<Period> {
        let flags = u32::try_from(s[2]).ok()?;
        if flags & !PERIOD_FLAGS_ALL != 0 {
            return None;
        }
        Some(Period { index: u32::try_from(s[0]).ok()?, frames: u32::try_from(s[1]).ok()?, flags, time_ns: s[3] })
    }

    /// Index names a period, flags and time are zero, playback frames are `1..=period_frames`, and capture posts the whole period. Checked before any arena access, so a hostile slot reaches no byte outside it.
    pub fn check(&self, geo: &Geometry, dir: u32) -> Result<(), u32> {
        let frames_ok = match dir {
            DIR_CAPTURE => self.frames == geo.period_frames,
            _ => (1..=geo.period_frames).contains(&self.frames),
        };
        if geo.period_offset(self.index).is_none() || !frames_ok || self.flags != 0 || self.time_ns != 0 {
            return Err(BAD_ARGUMENT);
        }
        Ok(())
    }
}

/// Periods the server holds, one bit each. A second post of one still held is dropped.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Posted(u64);

impl Posted {
    pub const fn new() -> Posted {
        Posted(0)
    }

    /// Claim period `index` (below [`PERIODS_MAX`]). `false` if it is already held, or not a period. Nothing changes on `false`.
    pub fn post(&mut self, index: u32) -> bool {
        if index >= PERIODS_MAX || self.0 & (1 << index) != 0 {
            return false;
        }
        self.0 |= 1 << index;
        true
    }

    pub fn give_back(&mut self, index: u32) -> bool {
        if index >= PERIODS_MAX || self.0 & (1 << index) == 0 {
            return false;
        }
        self.0 &= !(1 << index);
        true
    }

    pub fn held(&self) -> u32 {
        self.0.count_ones()
    }
}

pub const MIC_ADMITTED: u32 = 0;
/// [`capture_reason`]: the requester's class has no microphone effect, or its row is `contained`.
pub const MIC_NO_GRANT: u32 = 1;
/// [`capture_reason`]: the indicator that a microphone is live is not available.
pub const MIC_NO_INDICATOR: u32 = 2;
/// Before [`capture_reason`] has a subject. `on_behalf` does not name a call this caller is serving. See [`capture_subject`].
pub const MIC_NO_REQUEST: u32 = 4;
/// The gate admitted the open and a later check or the device refused it: no stream, no indicator. Recorded as a refusal.
pub const MIC_OPEN_FAILED: u32 = 5;
/// A capture stream closed (`close`, a stop the stream does not survive, or its holder's exit). Pairs with the `MIC_ADMITTED` record of the same subject; its first number is the nanoseconds the stream was open.
pub const MIC_ENDED: u32 = 6;

/// Whose `mic` effect decides, and whom the record and indicator name. `None` is [`MIC_NO_REQUEST`]. `served` maps `on_behalf` to the task behind that call.
pub fn capture_subject(caller: u32, on_behalf: u64, served: impl FnOnce(u64) -> Option<u32>) -> Option<u32> {
    if on_behalf == 0 {
        Some(caller)
    } else {
        served(on_behalf)
    }
}

/// Reason word of the `audio-capture` record. No grant is reported before a missing indicator, so a task without the effect learns nothing about the device. A capture never opens while the person cannot be told it is live.
pub const fn capture_reason(mic_effect: bool, indicator: bool) -> u32 {
    if !mic_effect {
        MIC_NO_GRANT
    } else if !indicator {
        MIC_NO_INDICATOR
    } else {
        MIC_ADMITTED
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Opened {
    /// Bytes of one period, as the server computed them. A client that disagrees has the wrong format.
    pub period_bytes: u32,
    /// Frames from arena to converter (playback), or converter to arena (capture), at open. 0 if the device cannot say.
    pub latency_frames: u32,
    /// None from the kernel's own device, which sees its caller end.
    pub life: Lent<Life>,
}

impl Default for Opened {
    fn default() -> Self {
        Opened { period_bytes: 0, latency_frames: 0, life: Lent::none() }
    }
}

impl Wire for Opened {
    const WORDS: usize = 2 + <Lent<Life> as Wire>::WORDS;
    const CAPS: usize = <Lent<Life> as Wire>::CAPS;
    fn put(&self, w: &mut Writer<'_>) {
        self.period_bytes.put(w);
        self.latency_frames.put(w);
        self.life.put(w);
    }
    fn get(r: &mut Reader<'_>) -> Self {
        let period_bytes = u32::get(r);
        let latency_frames = u32::get(r);
        Opened { period_bytes, latency_frames, life: <Lent<Life> as Wire>::get(r) }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Status {
    pub state: u32,
    /// Xruns since `open`.
    pub xruns: u32,
    /// Frames played or captured since `open`.
    pub frames: u64,
}

impl Wire for Status {
    const WORDS: usize = 3;
    const CAPS: usize = 0;
    fn put(&self, w: &mut Writer<'_>) {
        self.state.put(w);
        self.xruns.put(w);
        self.frames.put(w);
    }
    fn get(r: &mut Reader<'_>) -> Self {
        let state = u32::get(r);
        let xruns = u32::get(r);
        Status { state, xruns, frames: u64::get(r) }
    }
}

#[azos_interface(id = 0x534F_554E, level = 1)]
pub trait Sound {
    #[idempotent]
    fn info(&self) -> Out<Info>;
    /// `ready` is consumed, `done` is produced. Each lend must meet [`Params::check`] and the rights on the types, else `BAD_ARGUMENT`. `BUSY` if a stream is open. A playback open passes `on_behalf` 0. Needs `WRITE`.
    #[once_only]
    #[on_failure(degrade)]
    #[deadline_ns = 20_000_000]
    #[budget_us = 500]
    fn open(
        &mut self,
        params: Params,
        ready: Lent<ReadyQueue>,
        done: Lent<DoneQueue>,
        arena: Lent<Arena>,
        on_behalf: u64,
    ) -> Out<Opened>;
    #[idempotent]
    fn start(&mut self) -> Out<()>;
    #[idempotent]
    #[deadline_ns = 2_000_000]
    #[budget_us = 100]
    fn stop(&mut self) -> Out<()>;
    /// Finish what is posted. The stream is `DRAINING` until [`PERIOD_END`] arrives on `done`, then `OPEN`. Answers when the drain begins, not when it ends. Already draining is success. `NOT_READY` with no stream. Needs `WRITE`.
    #[idempotent]
    fn drain(&mut self) -> Out<()>;
    #[idempotent]
    fn close(&mut self) -> Out<()>;
    #[idempotent]
    fn status(&self) -> Out<Status>;
}
