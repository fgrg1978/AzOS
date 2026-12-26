// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A shell spawn request, kept in caller-owned contiguous storage.

use azos_abi::{cap::{DirRights, HandleWord}, ushell::{Move, Role, SPAWN_REQ_SIZE}};
use crate::spawn;

const MAX_MOVES: usize = 32;
// The shell parser has a 1024-byte arena and at most sixteen words.
const ARGV_CAPACITY: usize = 1024 + 16;
pub const REQUEST_CAPACITY: usize = SPAWN_REQ_SIZE + MAX_MOVES * core::mem::size_of::<Move>() + ARGV_CAPACITY;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lend {
    Handle(HandleWord),
    Terminal(HandleWord),
    Directory(HandleWord, DirRights),
}

pub struct ReqBuilder {
    argv: [u8; ARGV_CAPACITY],
    argv_len: usize,
    moves: [Move; MAX_MOVES],
    nmoves: usize,
}

impl ReqBuilder {
    pub fn new() -> Self {
        Self { argv: [0; ARGV_CAPACITY], argv_len: 0, moves: [Move::default(); MAX_MOVES], nmoves: 0 }
    }

    pub fn arg(&mut self, a: &[u8]) -> bool {
        let Some(end) = self.argv_len.checked_add(a.len()).and_then(|n| n.checked_add(1)) else { return false };
        if a.contains(&0) || end > self.argv.len() { return false; }
        self.argv[self.argv_len..end - 1].copy_from_slice(a);
        self.argv[end - 1] = 0;
        self.argv_len = end;
        true
    }

    fn insert(&mut self, m: Move) -> bool {
        if let Some(old) = self.moves[..self.nmoves].iter_mut().find(|old| old.role == m.role) {
            *old = m;
            return true;
        }
        if self.nmoves == self.moves.len() { return false; }
        self.moves[self.nmoves] = m;
        self.nmoves += 1;
        true
    }

    pub fn role(&mut self, role: Role, what: Lend) -> bool {
        self.insert(match what {
            Lend::Handle(h) => Move::handle(role, h as u64),
            Lend::Terminal(h) => Move::endpoint(role, h as u64, true),
            Lend::Directory(h, rights) => Move::handle(role, h as u64).with_dir_rights(rights),
        })
    }

    pub fn console(&mut self) -> bool { self.insert(Move::console()) }

    pub fn argv_blob(&self) -> &[u8] { &self.argv[..self.argv_len] }

    pub fn finish<'a>(&self, flags: u32, out: &'a mut [u8]) -> Option<&'a mut [u8]> {
        spawn::encode(out, flags, &self.moves[..self.nmoves], self.argv_blob(), &[])
    }
}

/// An argument may be a password.
impl Drop for ReqBuilder {
    fn drop(&mut self) {
        self.argv.fill(0);
        // Nobody reads it again, so without this the compiler may leave the zeros out.
        core::hint::black_box(&self.argv);
    }
}

impl Default for ReqBuilder {
    fn default() -> Self { Self::new() }
}

pub fn failure_reason(rc: isize) -> &'static [u8] {
    match rc {
        r if r == -(azos_abi::error::Status::Denied as isize) => b"not permitted (no profile, no topology row, or no launch grant for this image)",
        r if r == -(azos_abi::error::Status::CapKind as isize) => b"a redirection named the wrong kind of handle",
        r if r == -(azos_abi::error::Status::CapPerms as isize) => b"a redirection asked for rights the shell does not hold",
        r if r == -(azos_abi::error::Status::CapStale as isize) => b"a redirection's handle is stale",
        r if r == -(azos_abi::error::Status::TableFull as isize) => b"too many handles for the child",
        r if r == -(azos_abi::error::Status::TooDeep as isize) => b"the folder was lent on too many times",
        r if r == -(azos_abi::error::Status::Invalid as isize) => b"bad request",
        r if r == -(azos_abi::error::Status::Quota as isize) => b"image exceeds its topology memory budget",
        r if r == -(azos_abi::error::Status::NoMemory as isize) => b"no room for the arguments",
        _ => b"could not start",
    }
}
