// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Building a `SYS_SPAWN_EX` request block.
//!
//! Pure: [`ReqBuilder::finish`] returns a `SpawnReq` whose pointers name the
//! builder's own buffers, so the builder must outlive the call. Limits are
//! enforced here as well as by the kernel, so the shell can say what was too
//! big instead of reporting `Invalid`. `tests/host/sh-tests` checks the
//! result against `SpawnReq::check_shape`, the kernel's own check.

use azos_abi::ushell::{
    Move, Role, SpawnReq, SPAWN_ARGC_MAX, SPAWN_ARGV_MAX, SPAWN_CWD_MAX, SPAWN_ENVC_MAX, SPAWN_ENV_MAX, SPAWN_MAX_MOVES,
    SPAWN_REQ_VERSION,
};

/// What a role lends the child.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lend {
    /// A handle of the caller's, moved to the child (a pipe's region: shared).
    Handle(u32),
    /// A terminal call right of the caller's, offered to the child: moved
    /// when the child's row receives `term`, else the child starts without
    /// the role.
    Terminal(u32),
}

/// A request under construction.
pub struct ReqBuilder {
    argv: [u8; SPAWN_ARGV_MAX],
    argv_len: usize,
    argc: usize,
    env: [u8; SPAWN_ENV_MAX],
    env_len: usize,
    envc: usize,
    cwd: [u8; SPAWN_CWD_MAX + 1],
    cwd_len: usize,
    lends: [(Role, Lend); SPAWN_MAX_MOVES],
    nlends: usize,
    console: bool,
}

fn push(buf: &mut [u8], len: &mut usize, s: &[u8]) -> bool {
    if s.contains(&0) || *len + s.len() + 1 > buf.len() {
        return false;
    }
    buf[*len..*len + s.len()].copy_from_slice(s);
    buf[*len + s.len()] = 0;
    *len += s.len() + 1;
    true
}

impl ReqBuilder {
    /// An empty request: no arguments, no environment, nothing lent.
    pub const fn new() -> Self {
        Self {
            argv: [0; SPAWN_ARGV_MAX],
            argv_len: 0,
            argc: 0,
            env: [0; SPAWN_ENV_MAX],
            env_len: 0,
            envc: 0,
            cwd: [0; SPAWN_CWD_MAX + 1],
            cwd_len: 0,
            lends: [(Role::Console, Lend::Handle(0)); SPAWN_MAX_MOVES],
            nlends: 0,
            console: false,
        }
    }

    /// Append an argument. `false` if it does not fit (or holds a NUL).
    pub fn arg(&mut self, a: &[u8]) -> bool {
        self.argc < SPAWN_ARGC_MAX && push(&mut self.argv, &mut self.argv_len, a) && {
            self.argc += 1;
            true
        }
    }

    /// Append a `KEY=VALUE` string. `false` if it does not fit.
    pub fn env(&mut self, kv: &[u8]) -> bool {
        self.envc < SPAWN_ENVC_MAX && push(&mut self.env, &mut self.env_len, kv) && {
            self.envc += 1;
            true
        }
    }

    /// Set the working directory (cut to the limit; the shell keeps its own
    /// shorter than that).
    pub fn cwd(&mut self, c: &[u8]) {
        let n = c.len().min(SPAWN_CWD_MAX);
        self.cwd[..n].copy_from_slice(&c[..n]);
        self.cwd[n] = 0;
        self.cwd_len = n;
    }

    /// Lend `what` as `role` (over an earlier lend of the role). `false`
    /// when the list is full.
    pub fn role(&mut self, role: Role, what: Lend) -> bool {
        if let Some(e) = self.lends[..self.nlends].iter_mut().find(|(r, _)| *r == role) {
            e.1 = what;
            return true;
        }
        if self.nlends + usize::from(self.console) >= SPAWN_MAX_MOVES {
            return false;
        }
        self.lends[self.nlends] = (role, what);
        self.nlends += 1;
        true
    }

    /// Lend the console: the child's `Out` and `Log` where no handle is lent.
    /// `false` when the list is full.
    pub fn console(&mut self) -> bool {
        if !self.console && self.nlends >= SPAWN_MAX_MOVES {
            return false;
        }
        self.console = true;
        true
    }

    /// The argv strings as laid out.
    pub fn argv_blob(&self) -> &[u8] {
        &self.argv[..self.argv_len]
    }

    /// The block. Its pointers name this builder's buffers.
    pub fn finish(&self, flags: u32) -> SpawnReq {
        let mut moves = [Move::default(); SPAWN_MAX_MOVES];
        let mut n = 0;
        for &(role, what) in &self.lends[..self.nlends] {
            moves[n] = match what {
                Lend::Handle(h) => Move::handle(role, h),
                Lend::Terminal(h) => Move::endpoint(role, h, true),
            };
            n += 1;
        }
        if self.console {
            moves[n] = Move::console();
            n += 1;
        }
        SpawnReq {
            version: SPAWN_REQ_VERSION,
            flags,
            argv_ptr: if self.argv_len == 0 { 0 } else { self.argv.as_ptr() as u64 },
            argv_bytes: self.argv_len as u32,
            argc: self.argc as u32,
            env_ptr: if self.env_len == 0 { 0 } else { self.env.as_ptr() as u64 },
            env_bytes: self.env_len as u32,
            envc: self.envc as u32,
            cwd_ptr: if self.cwd_len == 0 { 0 } else { self.cwd.as_ptr() as u64 },
            nmoves: n as u32,
            domain_cap: 0,
            reserved: 0,
            moves,
        }
    }
}

impl Default for ReqBuilder {
    fn default() -> Self {
        Self::new()
    }
}
