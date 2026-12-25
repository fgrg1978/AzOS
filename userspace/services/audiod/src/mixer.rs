// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Signed 16-bit PCM from several streams, summed into one device period.
//!
//! No system call, no allocation, no floating point. These cores have none.
//! A host test pulls this file in with `#[path]` (`tests/host/audiod-tests`).
//!
//! A pass clears the accumulator, calls [`accumulate`] for each stream that
//! has samples, then [`finish`]. The sum is 32-bit, so streams cannot wrap
//! it, and it is clamped to 16 bits once, at the end. A mix saturates. Two
//! loud streams go flat; they do not click to the opposite sign.
//!
//! Gain is Q15 ([`GAIN_UNITY`] is 1.0). The server updates it from
//! [`headroom_gain`] as streams come and go, so the sum has room before it
//! clips. A stream that is playing gets there over one period ([`Ramp`]).

/// Gain of 1.0, Q15.
pub const GAIN_UNITY: u32 = 1 << 15;

/// Samples one mix pass can hold (`period_frames * channels`). A longer device
/// period is shortened to fit.
pub const ACC_MAX: usize = 8192;

/// Gain for each of `live` streams: 1.0 alone, otherwise `2 / (n + 1)`
/// (2/3, 1/2, 2/5, ...). `n` equal streams then sum to `2n / (n + 1)` of
/// full scale, always under 2.0. Two at the same level sit at 1.33 and clip
/// only when both are near full scale.
pub const fn headroom_gain(live: usize) -> u32 {
    if live <= 1 {
        GAIN_UNITY
    } else {
        2 * GAIN_UNITY / (live as u32 + 1)
    }
}

/// Add little-endian s16 `pcm`, scaled by `gain`, into `acc` from `acc[0]`.
/// A short source leaves the tail of the pass alone: silence from this
/// stream. An underrun is not an error here. Gain above [`GAIN_UNITY`] counts
/// as unity, so a stream never gets louder than it was written.
pub fn accumulate(acc: &mut [i32], pcm: &[u8], gain: u32) {
    let g = i32::try_from(gain.min(GAIN_UNITY)).unwrap_or(1 << 15);
    for (a, s) in acc.iter_mut().zip(pcm.chunks_exact(2)) {
        let v = i32::from(i16::from_le_bytes([s[0], s[1]]));
        *a += (v * g) >> 15;
    }
}

/// A gain that moves from `from` to `to` in a straight line over `of` frames, met `at` frames into it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ramp {
    pub from: u32,
    pub to: u32,
    pub at: u32,
    pub of: u32,
}

/// [`accumulate`] of `channels`-sample frames, each frame at its gain on `ramp`. A gain that jumps between two samples is
/// a click.
pub fn accumulate_ramp(acc: &mut [i32], pcm: &[u8], channels: usize, ramp: Ramp) {
    if ramp.from == ramp.to || ramp.of == 0 {
        return accumulate(acc, pcm, ramp.to);
    }
    let (from, step) = (i64::from(ramp.from), i64::from(ramp.to) - i64::from(ramp.from));
    let frames = acc.chunks_mut(channels).zip(pcm.chunks(2 * channels));
    for (i, (a, s)) in (i64::from(ramp.at) + 1..).zip(frames) {
        let gain = from + step * i.min(i64::from(ramp.of)) / i64::from(ramp.of);
        accumulate(a, s, gain as u32);
    }
}

/// Write `acc` into `out` as little-endian s16, clamped to the 16-bit range.
/// Stops at the shorter side. Bytes past that stay as they were.
pub fn finish(acc: &[i32], out: &mut [u8]) {
    for (a, o) in acc.iter().zip(out.chunks_exact_mut(2)) {
        let v = (*a).clamp(i32::from(i16::MIN), i32::from(i16::MAX)) as i16;
        o.copy_from_slice(&v.to_le_bytes());
    }
}

/// One source of [`mix`].
#[cfg(test)]
#[derive(Clone, Copy)]
pub struct Source<'a> {
    pub pcm: &'a [u8],
    pub gain: u32,
}

/// Saturating sum of `sources` into `out`, each at its own gain.
/// Tests pass every source at once. The server accumulates one stream at a
/// time into its own pass.
#[cfg(test)]
pub fn mix(out: &mut [u8], sources: &[Source<'_>]) {
    let mut acc = [0i32; 512];
    let mut at = 0usize;
    while at + 1 < out.len() {
        let n = ((out.len() - at) / 2).min(acc.len());
        acc[..n].fill(0);
        for s in sources {
            if s.pcm.len() > at {
                accumulate(&mut acc[..n], &s.pcm[at..], s.gain);
            }
        }
        finish(&acc[..n], &mut out[at..at + 2 * n]);
        at += 2 * n;
    }
}
