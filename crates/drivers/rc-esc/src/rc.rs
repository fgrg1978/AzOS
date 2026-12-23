// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU8, Ordering};

#[derive(Clone, Copy, PartialEq)]
pub enum RcMode {
    /// SBUS: 100000 baud, 8E2, inverted.
    Sbus,
    /// PPM: sum signal on a single wire, timer capture.
    Ppm,
    /// Fixed neutral sticks for QEMU. Not built for board targets, so selecting it there fails to compile.
    /// Starts ready with failsafe cleared, so `rc_age` never grows and link-loss failsafe cannot fire.
    #[cfg(not(any(feature = "starfive", feature = "spacemit", feature = "rpi5")))]
    Simulated,
}

pub const SBUS_FRAME_LEN: usize = 25;

pub const SBUS_START_BYTE: u8 = 0x0F;

/// End byte. Strict `0x00` rejects Futaba SBUS2 tags (`0x04` / `0x14` / `0x24` / `0x34`).
/// That is for the FrSky receiver this tree targets, and only a board can falsify it.
pub const SBUS_END_BYTE: u8 = 0x00;

/// Flags byte (`frame[23]`), bit 0: digital channel 17.
pub const SBUS_FLAG_CH17: u8 = 1 << 0;
/// Flags byte (`frame[23]`), bit 1: digital channel 18.
pub const SBUS_FLAG_CH18: u8 = 1 << 1;
/// Flags byte (`frame[23]`), bit 2: this frame was lost in transit. One drop on a healthy link, not loss of the transmitter.
pub const SBUS_FLAG_FRAME_LOST: u8 = 1 << 2;
/// Flags byte (`frame[23]`), bit 3: the receiver has entered failsafe. The bit an RC-link-loss failsafe turns on.
pub const SBUS_FLAG_FAILSAFE: u8 = 1 << 3;

/// Raw SBUS channel value at the low mechanical stop (-100%).
pub const SBUS_RAW_MIN: u16 = 172;
/// Raw SBUS channel value at centre.
pub const SBUS_RAW_CENTER: u16 = 992;
/// Raw SBUS channel value at the high mechanical stop (+100%).
pub const SBUS_RAW_MAX: u16 = 1811;

pub const RC_PULSE_MIN_US: u16 = 1000;
pub const RC_PULSE_MAX_US: u16 = 2000;

/// Decoded SBUS frame. `channels` are raw counts, 0..=2047, not microseconds.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SbusFrame {
    /// 16 proportional channels, raw 0..=2047.
    pub channels: [u16; 16],
    /// The receiver has lost the transmitter and entered failsafe.
    pub failsafe: bool,
    /// This particular frame was lost in transit.
    pub frame_lost: bool,
    pub ch17: bool,
    pub ch18: bool,
}

/// `None` when the start or end byte is wrong: the channel bits are at unknown offsets, so nothing is salvageable.
/// Sixteen 11-bit channels, LSB-first in `frame[1..=22]`. Channel `i` occupies stream bits `11*i ..= 11*i+10` from bit 0 of `frame[1]`.
pub fn sbus_decode(frame: &[u8; SBUS_FRAME_LEN]) -> Option<SbusFrame> {
    if frame[0] != SBUS_START_BYTE {
        return None;
    }
    if frame[SBUS_FRAME_LEN - 1] != SBUS_END_BYTE {
        return None;
    }

    let mut channels = [0u16; 16];
    for (i, ch) in channels.iter_mut().enumerate() {
        let bit = i * 11;
        let byte = 1 + bit / 8; // payload starts at frame[1]
        let shift = bit % 8;

        // Third byte only when `shift + 11 > 16`. Channel 15 has shift 5 and byte 21, so it reads `frame[21]` and `frame[22]` and stops short of the flags.
        // Not a bounds check (largest `byte + 2` is 23). When shift < 6 those bits sit at word bit `16 - shift >= 11` and `& 0x07FF` drops them, so the guard only skips a read.
        let lo = frame[byte] as u32;
        let mid = frame[byte + 1] as u32;
        let hi = if shift + 11 > 16 { frame[byte + 2] as u32 } else { 0 };

        let word = lo | (mid << 8) | (hi << 16);
        *ch = ((word >> shift) & 0x07FF) as u16;
    }

    let flags = frame[SBUS_FRAME_LEN - 2];
    Some(SbusFrame {
        channels,
        failsafe: flags & SBUS_FLAG_FAILSAFE != 0,
        frame_lost: flags & SBUS_FLAG_FRAME_LOST != 0,
        ch17: flags & SBUS_FLAG_CH17 != 0,
        ch18: flags & SBUS_FLAG_CH18 != 0,
    })
}

/// Raw count to the microseconds [`rc_read`] speaks. `raw * 5 / 8 + 880` puts 192, 992 and 1792 on 1000, 1500 and 2000 µs.
/// Stops 172 and 1811 land on 987 and 2011, then the result is clamped to [`RC_PULSE_MIN_US`]..=[`RC_PULSE_MAX_US`]. Raw counts stay on [`SbusFrame::channels`].
pub fn sbus_channel_to_us(raw: u16) -> u16 {
    let raw = (raw & 0x07FF) as u32;
    let us = raw * 5 / 8 + 880;
    if us < RC_PULSE_MIN_US as u32 {
        RC_PULSE_MIN_US
    } else if us > RC_PULSE_MAX_US as u32 {
        RC_PULSE_MAX_US
    } else {
        us as u16
    }
}

/// Pulse widths for [`rc_set_channels`] and [`rc_read`]. Kept out of [`sbus_decode`] so the clamp never touches a caller that asked for raw counts.
pub fn sbus_frame_to_pulses(frame: &SbusFrame) -> [u16; 16] {
    let mut out = [0u16; 16];
    for (o, raw) in out.iter_mut().zip(frame.channels.iter()) {
        *o = sbus_channel_to_us(*raw);
    }
    out
}

/// Inverse of [`sbus_decode`], so a frame pushed through [`rc_feed_byte`] decodes back to the same channels.
pub fn sbus_encode(frame: &SbusFrame) -> [u8; SBUS_FRAME_LEN] {
    let mut out = [0u8; SBUS_FRAME_LEN];
    out[0] = SBUS_START_BYTE;
    for (i, ch) in frame.channels.iter().enumerate() {
        let v = (*ch & 0x07FF) as u32;
        let bit = i * 11;
        let byte = 1 + bit / 8;
        let shift = bit % 8;
        let w = v << shift;
        out[byte] |= w as u8;
        out[byte + 1] |= (w >> 8) as u8;
        if shift + 11 > 16 { out[byte + 2] |= (w >> 16) as u8; }
    }
    let mut flags = 0u8;
    if frame.ch17 { flags |= SBUS_FLAG_CH17; }
    if frame.ch18 { flags |= SBUS_FLAG_CH18; }
    if frame.frame_lost { flags |= SBUS_FLAG_FRAME_LOST; }
    if frame.failsafe { flags |= SBUS_FLAG_FAILSAFE; }
    out[SBUS_FRAME_LEN - 2] = flags;
    out[SBUS_FRAME_LEN - 1] = SBUS_END_BYTE;
    out
}

/// Inverse of [`sbus_channel_to_us`] on 880..=2159 us, exact on every multiple of 5 us.
pub const fn sbus_us_to_raw(us: u16) -> u16 {
    let us = if us < 880 { 880 } else { us } as u32;
    let raw = (us - 880) * 8 / 5;
    if raw > 0x07FF { 0x07FF } else { raw as u16 }
}

struct SbusRx {
    buf: [u8; SBUS_FRAME_LEN],
    len: usize,
}

static SBUS_RX: azos_sync::SpinLock<SbusRx> =
    azos_sync::SpinLock::new(SbusRx { buf: [0; SBUS_FRAME_LEN], len: 0 });

/// Frames applied from the byte source this boot (saturating).
static RC_FRAMES: AtomicU32 = AtomicU32::new(0);
/// Frames dropped for bad framing (wrong end byte).
static RC_FRAMES_BAD: AtomicU32 = AtomicU32::new(0);

/// One byte from the receiver UART. `true` when this byte completed a frame that decoded and was applied.
/// Bytes are dropped until the start byte, and a 25-byte run with the wrong end byte is dropped whole.
pub fn rc_feed_byte(b: u8) -> bool {
    let frame = {
        let mut rx = SBUS_RX.lock();
        if rx.len == 0 && b != SBUS_START_BYTE { return false; }
        let at = rx.len;
        rx.buf[at] = b;
        rx.len += 1;
        if rx.len < SBUS_FRAME_LEN { return false; }
        rx.len = 0;
        sbus_decode(&rx.buf)
    };
    match frame {
        Some(f) => { rc_apply_sbus_frame(&f); true }
        None => { RC_FRAMES_BAD.fetch_add(1, Ordering::Relaxed); false }
    }
}

/// Whether any frame arrived through the byte source this boot. `Simulated` does not count: it is not a transmitter link.
pub fn rc_frames_seen() -> bool {
    RC_FRAMES.load(Ordering::Acquire) != 0
}

pub fn rc_frame_count() -> u32 {
    RC_FRAMES.load(Ordering::Acquire)
}

static RC_READY: AtomicBool = AtomicBool::new(false);
static RC_MODE: AtomicU8 = AtomicU8::new(0); // 0=Sbus, 1=Ppm, 2=Simulated

/// Channels, the time they were updated and the receiver's failsafe bit, published as one value so a reader never mixes two frames.
#[derive(Clone, Copy)]
struct RcSample {
    channels: [u16; 16],
    last_update: u64,
    failsafe: bool,
}

/// Neutral sticks, throttle low, until a frame lands.
static RC_STATE: azos_rings::Log<RcSample, 1> = azos_rings::Log::new(RcSample {
    channels: [
        1500, 1500, 1000, 1500,  // Roll, Pitch, Throttle, Yaw
        1000, 1500, 1500, 1500,  // Mode(low), Aux1-3
        1500, 1500, 1500, 1500,  // Aux4-7
        1500, 1500, 1500, 1500,  // Aux8-11
    ],
    last_update: 0,
    failsafe: true,
});

/// `RC_STATE`'s one writer, shared by the byte source and the simulated feed. The lock masks preemption for the store.
static RC_TX: azos_sync::SpinLock<Option<azos_rings::Writer<'static, RcSample, 1>>> =
    azos_sync::SpinLock::new(None);

fn rc_publish(sample: RcSample) {
    RC_STATE.publish(&mut RC_TX.lock(), sample);
}

/// `Simulated` starts ready with failsafe cleared. SBUS and PPM start not ready and in failsafe, so [`rc_read`] returns `None`.
/// SBUS becomes ready on the first frame from [`rc_feed_byte`]. PPM has no byte source and never does.
pub fn rc_init(mode: RcMode) {
    let mode_val = match mode {
        RcMode::Sbus => 0,
        RcMode::Ppm => 1,
        #[cfg(not(any(feature = "starfive", feature = "spacemit", feature = "rpi5")))]
        RcMode::Simulated => 2,
    };
    RC_MODE.store(mode_val, Ordering::Relaxed);
    RC_FRAMES.store(0, Ordering::Release);
    RC_FRAMES_BAD.store(0, Ordering::Relaxed);
    SBUS_RX.lock().len = 0;

    let held = matches!(mode, RcMode::Sbus | RcMode::Ppm);
    rc_publish(RcSample { channels: RC_STATE.latest().1.channels, last_update: azos_time::now(), failsafe: held });
    if held {
        azos_records::kwarn!(
            "[RC] {} receiver: held in failsafe (not ready) until a frame arrives",
            if mode_val == 0 { "SBUS" } else { "PPM" }
        );
    }
    RC_READY.store(!held, Ordering::Release);

    let mode_name = match mode {
        RcMode::Sbus => "SBUS",
        RcMode::Ppm => "PPM",
        #[cfg(not(any(feature = "starfive", feature = "spacemit", feature = "rpi5")))]
        RcMode::Simulated => "Simulated",
    };
    azos_records::kprintln!("[RC] Initialized (mode: {})", mode_name);
}

/// 16 channel values (1000-2000 µs) and the failsafe flag. `None` while not ready: before [`rc_init`], and for SBUS until a frame (PPM never). `Simulated` is ready from init.
pub fn rc_read() -> Option<([u16; 16], bool)> {
    if !RC_READY.load(Ordering::Acquire) { return None; }

    let sample = RC_STATE.latest().1;
    Some((sample.channels, sample.failsafe))
}

/// Age of the link in microseconds as the flight loop sees it: `None` while not ready or in failsafe; zero for the simulated receiver, which has no frames to lose; else the time since the last frame.
pub fn rc_link_age_us() -> Option<u64> {
    let (_, failsafe) = rc_read()?;
    if failsafe {
        return None;
    }
    if !rc_frames_seen() {
        return Some(0);
    }
    let ticks = azos_time::now().saturating_sub(rc_last_update());
    Some(ticks.saturating_mul(1_000_000) / azos_time::TIMER_FREQ.max(1))
}

pub fn rc_last_update() -> u64 {
    RC_STATE.latest().1.last_update
}

/// Publish these channels, stamp them now, and clear failsafe.
pub fn rc_set_channels(channels: &[u16; 16]) {
    rc_publish(RcSample { channels: *channels, last_update: azos_time::now(), failsafe: false });
}

/// One sample: the channels and the failsafe bit reach a reader together. Only flags bit 3 is stored. Bit 2 is one dropped frame at 100 Hz, and treating it as link loss would grow `rc_age` into `FailsafeAction::RTL`.
pub fn rc_apply_sbus_frame(frame: &SbusFrame) {
    // Deliberately NOT `frame.failsafe || frame.frame_lost`.
    rc_publish(RcSample { channels: sbus_frame_to_pulses(frame), last_update: azos_time::now(), failsafe: frame.failsafe });
    let _ = RC_FRAMES.fetch_update(Ordering::AcqRel, Ordering::Acquire,
                                   |n| Some(n.saturating_add(1)));
    RC_READY.store(true, Ordering::Release);
}

pub fn rc_set_failsafe(fs: bool) {
    let mut tx = RC_TX.lock();
    let sample = RcSample { failsafe: fs, ..RC_STATE.latest().1 };
    RC_STATE.publish(&mut tx, sample);
}

pub fn rc_is_ready() -> bool {
    RC_READY.load(Ordering::Acquire)
}

pub fn rc_info() {
    if !RC_READY.load(Ordering::Acquire) {
        azos_records::kconsoleln!("[RC] Not initialized");
        return;
    }
    let mode_val = RC_MODE.load(Ordering::Relaxed);
    let mode_name = match mode_val {
        0 => "SBUS",
        1 => "PPM",
        _ => "Simulated",
    };
    let failsafe = RC_STATE.latest().1.failsafe;
    azos_records::kconsoleln!("[RC] Mode: {}  Failsafe: {}  Frames: {} (bad {})", mode_name,
        failsafe, RC_FRAMES.load(Ordering::Acquire), RC_FRAMES_BAD.load(Ordering::Relaxed));

    let channels = RC_STATE.latest().1.channels;
    azos_records::kconsoleln!("[RC] CH1(roll)={} CH2(pitch)={} CH3(thr)={} CH4(yaw)={}",
        channels[0], channels[1], channels[2], channels[3]);
    azos_records::kconsoleln!("[RC] CH5(mode)={} CH6(aux)={}",
        channels[4], channels[5]);
}
