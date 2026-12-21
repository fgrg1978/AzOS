// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One CAN 2.0B controller. The badge is the controller (`endpoint = "can.0"`). `READ` receives, `WRITE` transmits, `EXEC` controls the bus. Listening is not a right to speak or to retune it.
//! A frame is the five words of [`Frame`], the control-rate path. A busy bus is read from the controller's stream ring. `send` is `once_only` so a lost reply cannot transmit twice, and bus-off answers `FAULT` with `degrade`. `recv` consumes a frame, so it is `at_most_once`.

use crate::outcome::Out;
use azos_idl::{azos_interface, Reader, Wire, Writer};

pub const CAN_ID: u32 = 0x4341_4E20;

pub const CONTROLLERS: u32 = 4;
pub const MAX_CLASSIC_LEN: u32 = 8;
pub const STD_ID_MAX: u32 = 0x7FF;
pub const EXT_ID_MAX: u32 = 0x1FFF_FFFF;
pub const BITRATE_MIN: u32 = 10_000;
pub const BITRATE_MAX: u32 = 1_000_000;

pub const FLAG_EXTENDED: u32 = 1;
pub const FLAG_RTR: u32 = 2;
/// `Frame::flags`: CAN FD bit-rate switch. Reserved: no driver sets it yet.
pub const FLAG_BRS: u32 = 1 << 4;
/// `Frame::flags`: CAN FD error-state indicator. Reserved.
pub const FLAG_ESI: u32 = 1 << 5;
pub const KIND_SHIFT: u32 = 8;
pub const KIND_MASK: u32 = 0xF << KIND_SHIFT;
pub const KIND_CLASSIC: u32 = 0;
pub const KIND_FD: u32 = 1;
pub const KIND_XL: u32 = 2;

pub const STATE_UNINIT: u32 = 0;
pub const STATE_ACTIVE: u32 = 1;
/// [`Can::state`]: off the bus after too many transmit errors. Only [`Can::recover`] brings it back.
pub const STATE_BUS_OFF: u32 = 2;

/// Identifier, flags, length in bytes, the first eight payload bytes packed little-endian into one word, and the receive time. FD and XL arrive as a ring record behind this header, never by growing this struct.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Frame {
    pub id: u32,
    pub flags: u32,
    /// Payload bytes, a count and not a DLC code. 0..=[`MAX_CLASSIC_LEN`] for a classic frame.
    pub len: u32,
    pub data: u64,
    /// Monotonic receive time in nanoseconds. 0 when not stamped. Ignored on send.
    pub ts_ns: u64,
}

impl Frame {
    pub fn new(id: u32, flags: u32, data: &[u8]) -> Frame {
        let n = data.len().min(MAX_CLASSIC_LEN as usize);
        let mut word = 0u64;
        for (i, b) in data[..n].iter().enumerate() {
            word |= (*b as u64) << (i * 8);
        }
        Frame { id, flags, len: n as u32, data: word, ts_ns: 0 }
    }

    pub fn copy_to(&self, out: &mut [u8]) -> usize {
        let n = (self.len.min(MAX_CLASSIC_LEN) as usize).min(out.len());
        for (i, o) in out[..n].iter_mut().enumerate() {
            *o = (self.data >> (i * 8)) as u8;
        }
        n
    }

    pub fn kind(&self) -> u32 {
        (self.flags & KIND_MASK) >> KIND_SHIFT
    }

    /// Classic kind, length at most eight, an identifier of the width its flag says, and data only where `len` says. A remote request carries none. `ts_ns` is not part of what is sent.
    pub fn is_valid(&self) -> bool {
        let id_max = if self.flags & FLAG_EXTENDED != 0 { EXT_ID_MAX } else { STD_ID_MAX };
        let used = if self.len >= 8 { u64::MAX } else { (1u64 << (self.len * 8)) - 1 };
        self.len <= MAX_CLASSIC_LEN
            && self.id <= id_max
            && self.flags & !(FLAG_EXTENDED | FLAG_RTR) == 0
            && self.data & !used == 0
            && (self.flags & FLAG_RTR == 0 || self.data == 0)
    }

    /// What `send` answers for a frame it must not transmit: `UNSUPPORTED` for a reserved FD or XL kind, `BAD_ARGUMENT` for any other invalid one.
    pub fn check_send(&self) -> Result<(), u32> {
        let fd_or_xl = if cfg!(feature = "can-fd-kind-canary") { false } else { matches!(self.kind(), KIND_FD | KIND_XL) };
        if fd_or_xl {
            Err(crate::outcome::UNSUPPORTED)
        } else if self.is_valid() {
            Ok(())
        } else {
            Err(crate::outcome::BAD_ARGUMENT)
        }
    }
}

impl Wire for Frame {
    const WORDS: usize = 5;
    const CAPS: usize = 0;
    fn put(&self, w: &mut Writer<'_>) {
        self.id.put(w);
        self.flags.put(w);
        self.len.put(w);
        self.data.put(w);
        self.ts_ns.put(w);
    }
    fn get(r: &mut Reader<'_>) -> Self {
        Frame { id: u32::get(r), flags: u32::get(r), len: u32::get(r), data: u64::get(r), ts_ns: u64::get(r) }
    }
}

#[azos_interface(id = 0x4341_4E20, level = 1)]
pub trait Can {
    /// Transmit `frame`. `BAD_ARGUMENT` when it is not [`Frame::is_valid`], `UNSUPPORTED` for an FD or XL kind. `NOT_READY` before the controller is started or while it listens for the bus rate (it joins after a good frame, `set_bitrate`, or `recover`).
    /// `FAULT` in [`STATE_BUS_OFF`]. `BUSY` when every transmit buffer that may take it is still pending (frames of one identifier leave in order, so a later one waits). Needs `WRITE`.
    #[once_only]
    #[on_failure(degrade)]
    #[deadline_ns = 2_000_000]
    #[budget_us = 100]
    fn send(&mut self, frame: Frame) -> Out<()>;
    /// The oldest received frame that passes the filters. `NOT_READY` when there is none. Needs `READ`.
    #[at_most_once]
    fn recv(&mut self) -> Out<Frame>;
    /// Identifier `x` passes when `x & mask == id & mask`. With no filter, every frame passes. `BUSY` when no filter is left or while transmitting (the filters stay as they were). Needs `EXEC`.
    #[at_most_once]
    fn add_filter(&mut self, id: u32, mask: u32) -> Out<()>;
    /// Remove every filter, so every frame passes again. `BUSY`, as `add_filter`, when the controller cannot be reprogrammed now. Needs `EXEC`.
    #[idempotent]
    fn clear_filters(&mut self) -> Out<()>;
    /// [`BITRATE_MIN`]..=[`BITRATE_MAX`], else `BAD_ARGUMENT`. `UNSUPPORTED` when the clock cannot make it. `BUSY` while transmitting, and the bitrate stays unchanged. Needs `EXEC`.
    #[idempotent]
    fn set_bitrate(&mut self, bps: u32) -> Out<()>;
    /// `STATE_*`. Needs `READ`.
    #[idempotent]
    fn state(&self) -> Out<u32>;
    /// Rejoin after bus-off, or join while still listening for the rate. A no-op when already on the bus. `NOT_READY` before the controller is started. Needs `EXEC`.
    #[idempotent]
    fn recover(&mut self) -> Out<()>;
}
