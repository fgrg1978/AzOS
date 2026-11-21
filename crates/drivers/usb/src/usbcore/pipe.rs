// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A pipe is a pair of `Queue` rings: the driver submits [`Transfer`]s and reaps
//! [`Completion`]s. Buffers are the driver's, named by bus address; one the
//! controller cannot reach is [`Status::Bounce`], not copied. Depth
//! ([`PIPE_DEPTH`]) caps outstanding transfers: a submission is pulled only
//! while the completion ring can hold it.

use azos_rings::{Consumer, Full, Producer, Queue};

use crate::PIPE_DEPTH;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dir {
    Out,
    In,
}

/// One transfer a class driver asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Transfer {
    /// Returned in the completion.
    pub tag: u32,
    pub dir: Dir,
    /// Setup packet of a control pipe; ignored otherwise (the setup's direction is used).
    pub setup: [u8; 8],
    /// Bus address of the buffer, `len` bytes.
    pub buf: u64,
    pub len: u32,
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
    /// The device went away.
    Disconnected,
    /// The buffer lies above what the controller can address.
    Bounce,
    /// A control request the claim does not allow.
    Denied,
    /// The transfer does not fit the pipe (direction, length, ring).
    Invalid,
    /// Another completion code of the controller.
    Other(u8),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Completion {
    pub tag: u32,
    pub status: Status,
    pub actual: u32,
}

/// The two rings of a pipe, indexed by the core's pipe table.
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

/// The class driver's end of a pipe: it submits and it reaps.
pub struct PipeEnd<'q> {
    pub id: u8,
    pub sq: Producer<'q, Transfer, PIPE_DEPTH>,
    pub cq: Consumer<'q, Completion, PIPE_DEPTH>,
}

impl<'q> PipeEnd<'q> {
    /// The driver's ends of `rings`. `None` while a previous holder still has either end.
    pub fn take(rings: &'q PipeRings, id: u8) -> Option<PipeEnd<'q>> {
        let sq = rings.sq.producer()?;
        let cq = rings.cq.consumer()?;
        Some(PipeEnd { id, sq, cq })
    }
}

/// The core's end of a pipe's rings.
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
