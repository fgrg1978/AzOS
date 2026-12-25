// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A buffer the controller cannot reach is [`Status::Bounce`], not copied.

use azos_rings::{Consumer, Full, Producer, Queue};

use crate::PIPE_DEPTH;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dir {
    Out,
    In,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Transfer {
    /// Caller tag, copied into the completion.
    pub tag: u32,
    pub dir: Dir,
    /// Setup packet of a control pipe (its direction is used). On a pipe with streams: the stream's number ([`Transfer::on_stream`]). Ignored otherwise.
    pub setup: [u8; 8],
    /// Bus address of the buffer, `len` bytes.
    pub buf: u64,
    pub len: u32,
}

impl Transfer {
    /// The same transfer on stream `stream` (from 1) of its pipe.
    pub fn on_stream(mut self, stream: u16) -> Transfer {
        self.setup = [0; 8];
        self.setup[..2].copy_from_slice(&stream.to_le_bytes());
        self
    }
    pub fn stream(&self) -> u16 {
        u16::from_le_bytes([self.setup[0], self.setup[1]])
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    /// Done; `actual` bytes moved (fewer than asked is a short packet).
    Ok,
    /// Endpoint stalled. Clear the device side with CLEAR_FEATURE(ENDPOINT_HALT) on the control pipe.
    Stall,
    /// More data than the buffer held, or a packet the device should not have sent.
    Babble,
    /// A bus error that persisted through the controller's retries.
    Transaction,
    Disconnected,
    /// The buffer lies above what the controller can address.
    Bounce,
    /// A control request the claim does not allow.
    Denied,
    /// The transfer does not fit the pipe (direction, length, ring).
    Invalid,
    Other(u8),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Completion {
    pub tag: u32,
    pub status: Status,
    pub actual: u32,
}

pub struct PipeRings {
    pub(crate) sq: Queue<Transfer, PIPE_DEPTH>,
    pub(crate) cq: Queue<Completion, PIPE_DEPTH>,
}

impl PipeRings {
    pub const fn new() -> PipeRings {
        PipeRings { sq: Queue::new(Full::Backpressure), cq: Queue::new(Full::Backpressure) }
    }
}

impl Default for PipeRings {
    fn default() -> Self {
        PipeRings::new()
    }
}

pub struct PipeEnd<'q> {
    pub id: u8,
    pub sq: Producer<'q, Transfer, PIPE_DEPTH>,
    pub cq: Consumer<'q, Completion, PIPE_DEPTH>,
}

impl<'q> PipeEnd<'q> {
    /// Driver ends of `rings`. `None` while a previous holder still has either end.
    pub fn take(rings: &'q PipeRings, id: u8) -> Option<PipeEnd<'q>> {
        let sq = rings.sq.producer()?;
        let cq = rings.cq.consumer()?;
        Some(PipeEnd { id, sq, cq })
    }
}

pub(crate) struct CoreEnd<'q> {
    pub sq: Consumer<'q, Transfer, PIPE_DEPTH>,
    pub cq: Producer<'q, Completion, PIPE_DEPTH>,
    pub rings: &'q PipeRings,
}

impl<'q> CoreEnd<'q> {
    pub fn take(rings: &'q PipeRings) -> Option<CoreEnd<'q>> {
        let sq = rings.sq.consumer()?;
        let cq = rings.cq.producer()?;
        Some(CoreEnd { sq, cq, rings })
    }
}
