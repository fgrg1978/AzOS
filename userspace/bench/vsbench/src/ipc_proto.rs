// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One definition of the round-trip constants, included by both binaries with `#[path]`.

/// Stop word. The trip count is unknown, so the last call would otherwise block on an exited peer.
pub const IPC_SENTINEL: u64 = u64::MAX;

/// Port round-trip setup; the Linux counterpart waits on the request pipe with `epoll_wait`.
pub mod port {
    pub const PORT_SETUP: u64 = 0x504F_5254_0000_0001; // "PORT"
    pub const PORT_END: u64 = 0x504F_5254_0000_0002;
}

/// Descriptor round-trip setup: descriptor-form accept is the only accept with a deadline.
#[allow(dead_code, reason = "The descriptor setup words are used by the azos feature and its server only")]
pub mod v2 {
    pub const V2_SETUP: u64 = 0x5632_0000_0000_0001; // "V2"
    pub const V2_END: u64 = 0x5632_0000_0000_0002;
}

#[allow(dead_code, reason = "Only the azos feature of the benchmark client uses the entire ring protocol")]
pub mod ring {
    use azos_libsys::{SharedMap, SpscRing};

    /// Moves the ring `Cap<Shm>` in `a5`. The reply is this plus 1, and that word shares `a0` with the error code, so it stays positive.
    pub const RING_SETUP: u64 = 0x5249_4E47_0000_0001; // "RING"
    pub const RING_CAP: u32 = 128;
    pub const RING_RESP_OFFSET: usize = 2048;
    pub const TAG_PING: u64 = 1;
    pub const TAG_STREAM: u64 = 2;
    /// `(items << 32) | kernel entries` since the first stream item, then the server's hart.
    pub const TAG_STREAM_END: u64 = 3;
    pub const TAG_STOP: u64 = 4;
    pub const RING_STOP_ACK: u64 = 0x5354_4F50; // "STOP"
    pub const fn ring_tag(tag: u64, v: u64) -> u64 { (tag << 56) | (v & ((1 << 56) - 1)) }

    /// The request and the response ring in `page`.
    pub fn ring_pair(page: SharedMap<'static>) -> Option<(SpscRing<'static>, SpscRing<'static>)> {
        SpscRing::new(page, RING_CAP).zip(SpscRing::new(page.part(RING_RESP_OFFSET, RING_RESP_OFFSET)?, RING_CAP))
    }
}

#[expect(dead_code, reason = "Each frame benchmark image uses only its side of the shared protocol")]
pub mod frame {
    use azos_libsys::{SharedMap, SpscBytes};

    pub const FRAME_SETUP: u64 = 0x4652_4D00_0000_0001; // "FRM"
    pub const FRAME_RING_SLOTS: u32 = 16;
    pub const FRAME_PAYLOAD_BYTES: usize = 1440;
    /// Frame plus a 16-byte header, rounded up to a 64-byte line.
    pub const FRAME_SLOT_BYTES: u32 = 1472;
    pub const FRAME_RING_BYTES: usize = 256 + 16 * 1472;
    pub const FRAME_STATS_BYTES: usize = 16;

    /// The frame ring in `map`, at least `FRAME_RING_BYTES`.
    pub fn frame_ring(map: SharedMap<'static>) -> Option<SpscBytes<'static>> {
        SpscBytes::new(map, FRAME_RING_SLOTS, FRAME_SLOT_BYTES)
    }

    #[inline(always)]
    pub const fn frame_word(i: u64, k: usize) -> u64 { (i << 16) | k as u64 }
    #[inline(always)]
    pub fn frame_fill(dst: *mut u8, room: usize, i: u64) -> usize {
        let len = FRAME_PAYLOAD_BYTES.min(room) & !7;
        let d = dst as *mut u64;
        for k in 0..len / 8 {
            // SAFETY: `dst` has `room` bytes inside the slot, 8-aligned.
            unsafe { d.add(k).write(frame_word(i, k)) };
        }
        len
    }
    #[inline(always)]
    pub fn frame_ok(buf: &[u8], len: u32, i: u64) -> bool {
        let w = |k: usize| u64::from_le_bytes([buf[k * 8], buf[k * 8 + 1], buf[k * 8 + 2], buf[k * 8 + 3],
                                               buf[k * 8 + 4], buf[k * 8 + 5], buf[k * 8 + 6], buf[k * 8 + 7]]);
        len as usize == FRAME_PAYLOAD_BYTES && w(0) == frame_word(i, 0) && w(FRAME_PAYLOAD_BYTES / 8 - 1) == frame_word(i, FRAME_PAYLOAD_BYTES / 8 - 1)
    }
}
