// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! At most one camera frame per period. A frame that does not fit one message is skipped, never split.
//! The sealed message goes out a piece per cycle. Sensor frames offered while it is owed are dropped. [`STALL_MS`] ends the session.

use crate::wire::{self, FRAME_OVERHEAD, PAYLOAD_AT};

pub const PKT_CAMERA: u8 = 0x02;
/// width u16 LE, height u16 LE, pixel format u8.
pub const CAMERA_HDR_SIZE: usize = 5;
pub const CAMERA_FMT_JPEG: u8 = 1;

pub const MSG_MAX: usize = azos_crypto::secure_channel::MAX_MESSAGE_BYTES;
pub const JPEG_MAX: usize = MSG_MAX - FRAME_OVERHEAD - CAMERA_HDR_SIZE;

/// Milliseconds a queued message may stay owed before the session ends.
pub const STALL_MS: u64 = 2_000;

/// One frame per `period_ms`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pacer {
    period_ms: u64,
    next_ms: u64,
}

impl Pacer {
    pub const fn new(period_ms: u64) -> Pacer {
        Pacer { period_ms, next_ms: 0 }
    }

    pub fn due(&self, now_ms: u64) -> bool {
        now_ms >= self.next_ms
    }

    /// Call only when a frame went out. A cycle with nothing ready asks again next time.
    pub fn sent(&mut self, now_ms: u64) {
        self.next_ms = now_ms.saturating_add(self.period_ms);
    }

    /// Next session starts with a frame due.
    pub fn reset(&mut self) {
        self.next_ms = 0;
    }
}

/// Sealed bytes still owed. They go out whole and in order, a piece per cycle. Nothing waits on them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tx {
    pub off: usize,
    pub len: usize,
    since_ms: u64,
    /// Frames offered while one was owed.
    pub dropped: u32,
}

impl Tx {
    pub const fn new() -> Tx {
        Tx { off: 0, len: 0, since_ms: 0, dropped: 0 }
    }

    pub fn pending(&self) -> bool {
        self.off < self.len
    }

    pub fn queue(&mut self, len: usize, now_ms: u64) {
        self.off = 0;
        self.len = len;
        self.since_ms = now_ms;
    }

    /// Progress does not restart the clock. Slow drainage still stalls at [`STALL_MS`].
    pub fn advance(&mut self, n: usize) {
        self.off = (self.off + n).min(self.len);
        if self.off == self.len {
            self.off = 0;
            self.len = 0;
        }
    }

    pub fn dropped(&mut self) {
        self.dropped = self.dropped.saturating_add(1);
    }

    pub fn stalled(&self, now_ms: u64) -> bool {
        self.pending() && now_ms.saturating_sub(self.since_ms) >= STALL_MS
    }
}

/// `(width, height)` from the first SOF marker. `None` when `jpeg` is not a JPEG.
pub fn jpeg_size(jpeg: &[u8]) -> Option<(u16, u16)> {
    if jpeg.get(..2)? != [0xFF, 0xD8] {
        return None;
    }
    let mut at = 2;
    while at + 4 <= jpeg.len() {
        if jpeg[at] != 0xFF {
            return None;
        }
        let marker = jpeg[at + 1];
        if marker == 0xFF {
            at += 1;
            continue;
        }
        let len = u16::from_be_bytes([jpeg[at + 2], jpeg[at + 3]]) as usize;
        if matches!(marker, 0xC0..=0xC2) {
            let sof = jpeg.get(at + 5..at + 9)?;
            return Some((u16::from_be_bytes([sof[2], sof[3]]), u16::from_be_bytes([sof[0], sof[1]])));
        }
        at += 2 + len;
    }
    None
}

/// Sealed length. `None` when `jpeg` is empty, not a JPEG, or bigger than [`JPEG_MAX`].
pub fn frame_message(out: &mut [u8], jpeg: &[u8]) -> Option<usize> {
    if jpeg.is_empty() || jpeg.len() > JPEG_MAX {
        return None;
    }
    let (w, h) = jpeg_size(jpeg)?;
    let body = PAYLOAD_AT + CAMERA_HDR_SIZE;
    out.get_mut(..body + jpeg.len() + 1)?;
    wire::put_u16_le(out, PAYLOAD_AT, w);
    wire::put_u16_le(out, PAYLOAD_AT + 2, h);
    out[PAYLOAD_AT + 4] = CAMERA_FMT_JPEG;
    out[body..body + jpeg.len()].copy_from_slice(jpeg);
    Some(wire::seal_in_place(out, PKT_CAMERA, CAMERA_HDR_SIZE + jpeg.len()))
}
