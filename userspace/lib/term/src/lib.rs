// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One client of `termd` on the `term` capability. Not a pty: no ioctl, and the interrupt key is an event, not a signal.
//! Input is inline, chunked: IDL packs one word per element, so bytes are eight to a `u64`. Output skips this server, because TX has no single owner and a second path would order nothing.
#![no_std]
#![forbid(unsafe_code)]

use azos_abi::cap::CapPerms;
pub use azos_idl::{Cap, IdlError, Lent, MsgDesc, Transport};
use azos_idl::azos_interface;

/// The interface id (ASCII "TERM").
pub const TERMINAL_ID: u32 = 0x5445_524D;
/// `timeout_ms` meaning "wait for an event".
pub const WAIT_FOREVER: u32 = u32::MAX;
pub const CHUNK_BYTES: usize = 48;
pub const CHUNK_WORDS: usize = CHUNK_BYTES / 8;
pub const LINE_MAX: usize = 255;
pub const PROMPT_MAX: usize = 32;
pub const PROMPT_WORDS: usize = PROMPT_MAX / 8;
pub const DEFAULT_COLS: u16 = 80;
pub const DEFAULT_ROWS: u16 = 24;

pub struct JobTerminal;

pub const JOB_OPS: [u16; 5] = [
    TerminalIdl::OP_SIZE,
    TerminalIdl::OP_SET_MODE,
    TerminalIdl::OP_SET_ECHO,
    TerminalIdl::OP_READ_EVENT,
    TerminalIdl::OP_LINE_CHUNK,
];

/// The longest a job's `read_event` waits in the server, whatever it asks: the server has one accept loop, and the client's calls wait behind a job's. A job reads again when it wants to wait longer.
pub const JOB_WAIT_MAX_MS: u32 = 50;

/// The rights a lent job terminal carries to the client: the call right, and `TRANSFER` so the client can move it into the job (`CapPerms` bits).
pub const LENT_JOB_RIGHTS: u16 = CapPerms::WRITE.union(CapPerms::TRANSFER).bits() as u16;

#[azos_interface(id = 0x5445_524D, level = 2, words = 8)]
pub trait Terminal {
    /// The window size, columns in the high half: `cols << 16 | rows`.
    #[idempotent]
    fn size(&self) -> u32;
    fn set_size(&mut self, cols: u16, rows: u16);
    /// Raw (`true`): no line editing, bytes come back as [`Kind::Bytes`]. Cooked (`false`, the default): the server edits and delivers lines.
    /// The interrupt key is an event in both, but for a lent job in raw mode: its input carries the byte 3 (the secure attention key is the way back).
    fn set_mode(&mut self, raw: bool);
    /// Echo typed input (default on). The prompt and the interrupt echo (`^C`) follow it; the prompt does not (see [`Terminal::begin_line`]).
    fn set_echo(&mut self, on: bool);
    /// Focus: `0` is the client (it reads); any other value is the id of the job that has the terminal. While a job has it, the client gets no line and no bytes, only interrupts tagged with that id.
    fn set_foreground(&mut self, job: u32);
    /// The prompt of the next [`Terminal::begin_line`]: `len` bytes (at most [`PROMPT_MAX`]) packed by [`pack_bytes`].
    fn set_prompt(&mut self, len: u32, text: [u64; PROMPT_WORDS]);
    /// Start a line: print the prompt and clear the line being edited. What was typed while a job had the focus is replayed into it by the next [`Terminal::read_event`].
    fn begin_line(&mut self);
    /// Redraw the line being edited (prompt, text, cursor), for a client that wrote over it. Draws nothing with echo off.
    fn redraw(&mut self);
    /// The next event, waiting at most `timeout_ms` (0 polls, [`WAIT_FOREVER`] waits). The server's own wait: a blocked call does not wake on the caller's other events (a child's exit), so a client that has some polls.
    fn read_event(&mut self, timeout_ms: u32) -> [u64; 1 + CHUNK_WORDS];
    /// The bytes of the last [`Kind::Line`] from `off` on.
    #[idempotent]
    fn line_chunk(&self, off: u32) -> [u64; 1 + CHUNK_WORDS];
    /// History line `back` (0 = newest) from `off` on; word 0 has no [`Event::len`] when there is no such line.
    #[idempotent]
    fn history(&self, back: u32, off: u32) -> [u64; 1 + CHUNK_WORDS];
    /// End the session with `status`: the server exits with it, which releases console input.
    /// Status 0 gives the console back to the kernel's recovery shell; a non-zero one is a failed session, which the supervisor answers by restarting the server (and the shell).
    fn hangup(&mut self, status: i32);
    /// Lend job `job` (non-zero) a terminal of its own: a call capability badged `job`, with [`LENT_JOB_RIGHTS`], answered only while `job` has the focus and only for [`JOB_OPS`].
    /// One job at a time: a new lend, or the focus leaving `job`, revokes the capability wherever it sits and puts back the mode and echo the client had. Nothing is lent for job 0 or when the server cannot mint one.
    fn lend_job(&mut self, job: u32) -> Lent<JobTerminal>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    Timeout = 0,
    Line = 1,
    Bytes = 2,
    /// The interrupt key; [`Event::job`] is the foreground job.
    Interrupt = 3,
    /// End of input (`^D` on an empty line).
    Eof = 4,
}

impl Kind {
    pub const fn from_u8(v: u8) -> Option<Kind> {
        Some(match v {
            0 => Kind::Timeout,
            1 => Kind::Line,
            2 => Kind::Bytes,
            3 => Kind::Interrupt,
            4 => Kind::Eof,
            _ => return None,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Event {
    pub kind: Kind,
    /// Total length of the line, or bytes of this [`Kind::Bytes`] event.
    pub len: u16,
    pub job: u32,
    pub data: [u8; CHUNK_BYTES],
}

impl Event {
    pub const fn new(kind: Kind) -> Event {
        Event { kind, len: 0, job: 0, data: [0; CHUNK_BYTES] }
    }

    pub fn inline(&self) -> &[u8] {
        &self.data[..(self.len as usize).min(CHUNK_BYTES)]
    }
}

pub type EventWords = [u64; 1 + CHUNK_WORDS];

/// Pack an event: word 0 is `kind | len << 8 | job << 32`, then the bytes.
pub fn pack_event(e: &Event) -> EventWords {
    let mut w = [0u64; 1 + CHUNK_WORDS];
    w[0] = e.kind as u64 | (e.len as u64) << 8 | (e.job as u64) << 32;
    let mut d = [0u64; CHUNK_WORDS];
    pack_bytes(&e.data, &mut d);
    w[1..].copy_from_slice(&d);
    w
}

/// Decode an event. `None` for a kind this level does not know.
pub fn unpack_event(w: &EventWords) -> Option<Event> {
    let kind = Kind::from_u8(w[0] as u8)?;
    let mut e = Event::new(kind);
    e.len = (w[0] >> 8) as u16;
    e.job = (w[0] >> 32) as u32;
    unpack_bytes(&w[1..], &mut e.data);
    Some(e)
}

const CHUNK_VALID: u64 = 1 << 16;

/// Chunk of `src` from `off`: word 0 is `total_len | valid << 16`, then up to [`CHUNK_BYTES`] bytes. `src == None`: no such line (valid clear, length 0).
pub fn pack_chunk(src: Option<&[u8]>, off: usize) -> EventWords {
    let mut w = [0u64; 1 + CHUNK_WORDS];
    let Some(s) = src else { return w };
    w[0] = s.len() as u64 | CHUNK_VALID;
    let mut b = [0u8; CHUNK_BYTES];
    if off < s.len() {
        let n = (s.len() - off).min(CHUNK_BYTES);
        b[..n].copy_from_slice(&s[off..off + n]);
    }
    let mut d = [0u64; CHUNK_WORDS];
    pack_bytes(&b, &mut d);
    w[1..].copy_from_slice(&d);
    w
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Chunk {
    pub valid: bool,
    pub total: u16,
    pub data: [u8; CHUNK_BYTES],
}

pub fn unpack_chunk(w: &EventWords) -> Chunk {
    let mut c = Chunk { valid: w[0] & CHUNK_VALID != 0, total: w[0] as u16, data: [0; CHUNK_BYTES] };
    unpack_bytes(&w[1..], &mut c.data);
    c
}

pub fn pack_bytes(src: &[u8], out: &mut [u64]) {
    for (i, o) in out.iter_mut().enumerate() {
        let mut v = 0u64;
        for k in 0..8 {
            if let Some(&b) = src.get(i * 8 + k) {
                v |= (b as u64) << (8 * k);
            }
        }
        *o = v;
    }
}

pub fn unpack_bytes(words: &[u64], out: &mut [u8]) {
    for (i, o) in out.iter_mut().enumerate() {
        *o = words.get(i / 8).map_or(0, |w| (w >> (8 * (i % 8))) as u8);
    }
}

pub const fn pack_size(cols: u16, rows: u16) -> u32 {
    (cols as u32) << 16 | rows as u32
}

pub const fn unpack_size(v: u32) -> (u16, u16) {
    ((v >> 16) as u16, v as u16)
}

const _: () = assert!(azos_abi::ushell::TERMINAL_READ_EVENT == azos_idl::header(TerminalIdl::ID, TerminalIdl::LEVEL, TerminalIdl::OP_READ_EVENT));
