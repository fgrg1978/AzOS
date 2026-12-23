// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Spawn request for every child. The child dies with the manager. Console
//! is fds 1 and 2. Arguments are attached only when the row carries them.
//! The lend moves no authority (`LOG_CONSOLE_WRITE` stays the child's).
//! The kernel closes fds the request omits.

use azos_abi::ushell::{Move, SPAWN_F_DIE_WITH_PARENT, SPAWN_F_DOMAIN_CAP};

pub fn child_request<'a>(out: &'a mut [u8], argv: &[u8]) -> Option<&'a mut [u8]> {
    crate::spawn::encode(out, SPAWN_F_DIE_WITH_PARENT | SPAWN_F_DOMAIN_CAP, &[Move::console()], argv, &[])
}

/// Image name, then each space-separated token, each ending in NUL, written to `buf`.
/// `(bytes, count)`, or `None` when it exceeds the supplied buffer.
pub fn argv_block(image: &[u8], args: &[u8], buf: &mut [u8]) -> Option<(u32, u32)> {
    let (mut at, mut argc) = (0usize, 0u32);
    for tok in core::iter::once(image).chain(args.split(|&c| c == b' ').filter(|t| !t.is_empty())) {
        let end = at.checked_add(tok.len())?.checked_add(1)?;
        if end > buf.len() || tok.contains(&0) {
            return None;
        }
        buf[at..at + tok.len()].copy_from_slice(tok);
        buf[end - 1] = 0;
        at = end;
        argc = argc.checked_add(1)?;
    }
    Some((at as u32, argc))
}
