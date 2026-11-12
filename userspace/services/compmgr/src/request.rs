// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The `SYS_SPAWN_EX` request every child of the manager is started with.
//!
//! No environment and no handle; arguments only for a row that carries them
//! (a Linux driver server's module list, [`argv_block`]). The one descriptor lent is the
//! console, on fds 1 and 2: a `std` program (the package installer) writes
//! `println!` through its fd table and the startup block the kernel lays out
//! from the request, which closes every fd the request does not name, so
//! without the lend its banner and its diagnostics went nowhere. Lending the
//! console moves no authority: a child writes through the console
//! capability of its own row (`LOG_CONSOLE_WRITE`), as the programs that call
//! `console_write` directly always have.
//!
//! A child dies with the manager (as an Erlang supervisor's children die with
//! it): the kernel restarts the manager, which starts the rows again;
//! children orphaned and left running would collide with those starts.

use azos_abi::ushell::{
    Move, SpawnReq, SPAWN_ARGC_MAX, SPAWN_ARGV_MAX, SPAWN_F_DIE_WITH_PARENT, SPAWN_F_DOMAIN_CAP, SPAWN_REQ_VERSION,
};

/// The request that starts one child.
pub fn child_request() -> SpawnReq {
    let mut req = SpawnReq {
        version: SPAWN_REQ_VERSION,
        // The Domain handle is what `stop` ends a child with.
        flags: SPAWN_F_DIE_WITH_PARENT | SPAWN_F_DOMAIN_CAP,
        nmoves: 1,
        ..SpawnReq::default()
    };
    // The console for its output and diagnostics; no input (console input is
    // the terminal server's alone).
    req.moves[0] = Move::console();
    req
}

/// The argument block of a child started with `args` (space separated): the
/// image's own name, then each token, every string ending in a NUL. Written
/// to `buf`; `(bytes, count)`, `None` when it does not fit what the kernel
/// takes ([`SPAWN_ARGV_MAX`], [`SPAWN_ARGC_MAX`]).
pub fn argv_block(image: &[u8], args: &[u8], buf: &mut [u8; SPAWN_ARGV_MAX]) -> Option<(u32, u32)> {
    let (mut at, mut argc) = (0usize, 0u32);
    for tok in core::iter::once(image).chain(args.split(|&c| c == b' ').filter(|t| !t.is_empty())) {
        let end = at + tok.len() + 1;
        if end > buf.len() || argc as usize == SPAWN_ARGC_MAX {
            return None;
        }
        buf[at..at + tok.len()].copy_from_slice(tok);
        buf[end - 1] = 0;
        at = end;
        argc += 1;
    }
    Some((at as u32, argc))
}
