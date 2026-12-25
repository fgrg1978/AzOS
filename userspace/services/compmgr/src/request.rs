// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Spawn request for every child. The child dies with the manager. Console
//! is fds 1 and 2.
//! The lend moves no authority (`LOG_CONSOLE_WRITE` stays the child's).
//! The kernel closes fds the request omits.

use azos_abi::ushell::{Move, SPAWN_F_DIE_WITH_PARENT, SPAWN_F_DOMAIN_CAP};

pub fn child_request(out: &mut [u8]) -> Option<&mut [u8]> {
    crate::spawn::encode(out, SPAWN_F_DIE_WITH_PARENT | SPAWN_F_DOMAIN_CAP, &[Move::console()], &[], &[])
}
