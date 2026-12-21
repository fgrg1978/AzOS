// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One serial port. The badge is the port (`endpoint = "uart.1"`). `READ` observes, `WRITE` attaches rings (bytes can leave the machine), and `EXEC` configures the line.
//! Bytes travel as [`Chunk`]s on rings, never in calls. Attenuate [`RxQueue`] write-only and [`TxQueue`] read-only, move those ends in `attach`, and keep the others. A chunk that does not fit is counted in [`Status::rx_lost`], and the next one that fits carries [`CHUNK_OVERRUN`]. `attach` is `once_only`, so a lost reply cannot attach twice. An undrivable port returns `FAULT` and the client degrades.

use crate::outcome::Out;
use azos_idl::{azos_interface, Cap, Reader, Wire, Writer};

pub const UART_ID: u32 = 0x5541_5254;

pub const PORTS: u32 = 4;
pub const BAUD_MIN: u32 = 300;
pub const BAUD_MAX: u32 = 4_000_000;
pub const PARITY_NONE: u32 = 0;
pub const PARITY_ODD: u32 = 1;
pub const PARITY_EVEN: u32 = 2;

pub struct RxQueue;
pub struct TxQueue;

pub const CHUNK_DATA: usize = 32;
pub const CHUNK_BYTES: usize = 8 + CHUNK_DATA;
/// Bytes were lost before this chunk (a full queue or a receiver overrun).
pub const CHUNK_OVERRUN: u32 = 1;
/// A break condition ended with this chunk.
pub const CHUNK_BREAK: u32 = 2;
/// A framing error in this chunk.
pub const CHUNK_FRAMING: u32 = 4;
/// A parity error in this chunk.
pub const CHUNK_PARITY: u32 = 8;

/// Up to [`CHUNK_DATA`] bytes, and what the line said about them. On the transmit queue `flags` is zero and ignored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Chunk {
    pub len: u32,
    pub flags: u32,
    pub data: [u8; CHUNK_DATA],
}

impl Chunk {
    pub fn new(bytes: &[u8], flags: u32) -> Chunk {
        let n = bytes.len().min(CHUNK_DATA);
        let mut data = [0u8; CHUNK_DATA];
        data[..n].copy_from_slice(&bytes[..n]);
        Chunk { len: n as u32, flags, data }
    }

    pub fn bytes(&self) -> &[u8] {
        &self.data[..(self.len as usize).min(CHUNK_DATA)]
    }

    pub fn encode(&self) -> [u8; CHUNK_BYTES] {
        let mut b = [0u8; CHUNK_BYTES];
        b[0..4].copy_from_slice(&self.len.to_le_bytes());
        b[4..8].copy_from_slice(&self.flags.to_le_bytes());
        b[8..].copy_from_slice(&self.data);
        b
    }

    /// `None` when `len` is past [`CHUNK_DATA`]. A slot the other end wrote wrong is refused, not clamped.
    pub fn decode(b: &[u8; CHUNK_BYTES]) -> Option<Chunk> {
        let len = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        if len as usize > CHUNK_DATA {
            return None;
        }
        let mut data = [0u8; CHUNK_DATA];
        data.copy_from_slice(&b[8..]);
        Some(Chunk { len, flags: u32::from_le_bytes([b[4], b[5], b[6], b[7]]), data })
    }
}

/// Host end of the receive queue, after the handle the client moved is resolved. `push` is true when the chunk fit.
pub trait ChunkSink {
    fn push(&mut self, chunk: &Chunk) -> bool;
}

pub trait ChunkSource {
    fn pop(&mut self) -> Option<Chunk>;
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Status {
    /// Received chunks the queue had no room for, plus bytes the receiver overran.
    pub rx_lost: u32,
    /// Transmit chunks the line did not take whole.
    pub tx_lost: u32,
}

impl Wire for Status {
    const WORDS: usize = 2;
    const CAPS: usize = 0;
    fn put(&self, w: &mut Writer<'_>) {
        self.rx_lost.put(w);
        self.tx_lost.put(w);
    }
    fn get(r: &mut Reader<'_>) -> Self {
        Status { rx_lost: u32::get(r), tx_lost: u32::get(r) }
    }
}

#[azos_interface(id = 0x5541_5254, level = 1)]
pub trait Uart {
    /// `baud` in [`BAUD_MIN`]..=[`BAUD_MAX`], `data_bits` 5..=8, `parity` a `PARITY_*`, `stop_bits` 1 or 2. Anything else is `BAD_ARGUMENT`. `UNSUPPORTED` when the board fixed the line. Needs `EXEC`.
    #[idempotent]
    fn configure(&mut self, baud: u32, data_bits: u32, parity: u32, stop_bits: u32) -> Out<()>;
    /// The driver pushes `rx` and pops `tx`. `BUSY` while rings are attached. `NOT_READY` when the port has no hardware. Needs `WRITE`.
    #[once_only]
    #[on_failure(degrade)]
    #[deadline_ns = 5_000_000]
    #[budget_us = 200]
    fn attach(&mut self, rx: Cap<RxQueue>, tx: Cap<TxQueue>) -> Out<()>;
    /// Stop the traffic and let go of both rings. Needs `WRITE`.
    #[idempotent]
    fn detach(&mut self) -> Out<()>;
    #[idempotent]
    fn status(&self) -> Out<Status>;
}
