// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Spawn request for every child. The child dies with the manager. Console
//! is fds 1 and 2. Arguments are attached only when the row carries them.
//! The lend moves no authority (`LOG_CONSOLE_WRITE` stays the child's).
//! The kernel closes fds the request omits.

use azos_abi::ushell::{
    Move, SpawnReq, SPAWN_ARGC_MAX, SPAWN_ARGV_MAX, SPAWN_F_DIE_WITH_PARENT, SPAWN_F_DOMAIN_CAP, SPAWN_REQ_VERSION,
};

pub fn child_request() -> SpawnReq {
    let mut req = SpawnReq {
        version: SPAWN_REQ_VERSION,
        // `stop` ends the child through the Domain handle.
        flags: SPAWN_F_DIE_WITH_PARENT | SPAWN_F_DOMAIN_CAP,
        nmoves: 1,
        ..SpawnReq::default()
    };
    // Output only. Console input stays with the terminal server.
    req.moves[0] = Move::console();
    req
}

/// Image name, then each space-separated token, each ending in NUL, written to `buf`.
/// `(bytes, count)`, or `None` when it exceeds [`SPAWN_ARGV_MAX`] or [`SPAWN_ARGC_MAX`].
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
