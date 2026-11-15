// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The slot formats of the region's rings.
//!
//! Every slot is a few words that the other side wrote, so nothing here reads
//! a Rust enum out of shared memory: the words are integers and each `decode`
//! checks every field against what it may be. A slot that does not decode is
//! `None` and the caller counts a strike.

use crate::class::Claim;
use crate::usbcore::pipe::{Completion, Dir, Status, Transfer};
use crate::MAX_PIPES;

pub const REQ_W: usize = 2;
pub const REP_W: usize = 2;
pub const EVT_W: usize = 4;
pub const SUB_W: usize = 4;
pub const COMP_W: usize = 2;

/// What a driver asks of its claim: the ops of [`UsbDevice`](crate::class::UsbDevice).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    Info = 1,
    Endpoint = 2,
    PipeOpen = 3,
    PipeClose = 4,
    Misbehaved = 5,
}

impl Op {
    fn of(b: u8) -> Option<Op> {
        Some(match b {
            1 => Op::Info,
            2 => Op::Endpoint,
            3 => Op::PipeOpen,
            4 => Op::PipeClose,
            5 => Op::Misbehaved,
            _ => return None,
        })
    }
}

/// A request: `op` on `claim` with one argument (the `what` of `info`, the
/// index of `endpoint`, the endpoint of `pipe_open`, the pipe of `pipe_close`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Request {
    pub seq: u32,
    pub op: Op,
    pub arg: u32,
    pub claim: Claim,
}

impl Request {
    pub fn encode(&self) -> [u64; REQ_W] {
        [self.op as u64 | (self.seq as u64 & 0xff_ffff) << 8 | (self.arg as u64) << 32, self.claim.0]
    }

    pub fn decode(w: [u64; REQ_W]) -> Option<Request> {
        Some(Request { seq: (w[0] >> 8) as u32 & 0xff_ffff, op: Op::of(w[0] as u8)?, arg: (w[0] >> 32) as u32, claim: Claim(w[1]) })
    }
}

/// The answer to a request: the [`Out`](azos_devif::Out) of the op.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reply {
    pub seq: u32,
    pub code: u32,
    pub value: u64,
}

impl Reply {
    pub fn encode(&self) -> [u64; REP_W] {
        [self.seq as u64 | (self.code as u64) << 32, self.value]
    }

    pub fn decode(w: [u64; REP_W]) -> Reply {
        Reply { seq: w[0] as u32, code: (w[0] >> 32) as u32, value: w[1] }
    }
}

/// What the kernel tells the driver: a claim it offers, a claim that is gone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    Attach { claim: Claim, vid_pid: u32, triple: u32, speed_port: u32 },
    Detach { claim: Claim },
}

impl Event {
    pub fn encode(&self) -> [u64; EVT_W] {
        match *self {
            Event::Attach { claim, vid_pid, triple, speed_port } => [1, claim.0, vid_pid as u64 | (triple as u64) << 32, speed_port as u64],
            Event::Detach { claim } => [2, claim.0, 0, 0],
        }
    }

    pub fn decode(w: [u64; EVT_W]) -> Option<Event> {
        match w[0] {
            1 => Some(Event::Attach { claim: Claim(w[1]), vid_pid: w[2] as u32, triple: (w[2] >> 32) as u32, speed_port: w[3] as u32 }),
            2 => Some(Event::Detach { claim: Claim(w[1]) }),
            _ => None,
        }
    }
}

/// A transfer on the wire: the pipe it goes to and the [`Transfer`] with `buf`
/// the offset of the buffer inside the window.
pub fn encode_sub(pipe: u8, t: &Transfer) -> [u64; SUB_W] {
    let dir = matches!(t.dir, Dir::In) as u64;
    [pipe as u64 | dir << 8 | (t.len as u64) << 32, t.tag as u64, u64::from_le_bytes(t.setup), t.buf]
}

/// The inverse of [`encode_sub`]; `None` for a pipe outside the table or a
/// direction that is neither.
pub fn decode_sub(w: [u64; SUB_W]) -> Option<(u8, Transfer)> {
    let pipe = w[0] as u8;
    let dir = match (w[0] >> 8) as u8 {
        0 => Dir::Out,
        1 => Dir::In,
        _ => return None,
    };
    if pipe as usize >= MAX_PIPES || (w[0] >> 16) & 0xffff != 0 || w[1] > u32::MAX as u64 {
        return None;
    }
    Some((pipe, Transfer { tag: w[1] as u32, dir, setup: w[2].to_le_bytes(), buf: w[3], len: (w[0] >> 32) as u32 }))
}

fn status_code(s: Status) -> (u8, u8) {
    match s {
        Status::Ok => (0, 0),
        Status::Stall => (1, 0),
        Status::Babble => (2, 0),
        Status::Transaction => (3, 0),
        Status::Disconnected => (4, 0),
        Status::Bounce => (5, 0),
        Status::Denied => (6, 0),
        Status::Invalid => (7, 0),
        Status::Other(c) => (8, c),
    }
}

fn status_of(code: u8, other: u8) -> Option<Status> {
    Some(match code {
        0 => Status::Ok,
        1 => Status::Stall,
        2 => Status::Babble,
        3 => Status::Transaction,
        4 => Status::Disconnected,
        5 => Status::Bounce,
        6 => Status::Denied,
        7 => Status::Invalid,
        8 => Status::Other(other),
        _ => return None,
    })
}

pub fn encode_comp(pipe: u8, c: &Completion) -> [u64; COMP_W] {
    let (code, other) = status_code(c.status);
    [pipe as u64 | (code as u64) << 8 | (other as u64) << 16 | (c.tag as u64) << 32, c.actual as u64]
}

pub fn decode_comp(w: [u64; COMP_W]) -> Option<(u8, Completion)> {
    let pipe = w[0] as u8;
    if pipe as usize >= MAX_PIPES || w[1] > u32::MAX as u64 {
        return None;
    }
    let status = status_of((w[0] >> 8) as u8, (w[0] >> 16) as u8)?;
    Some((pipe, Completion { tag: (w[0] >> 32) as u32, status, actual: w[1] as u32 }))
}
