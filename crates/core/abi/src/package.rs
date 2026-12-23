// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The calls a package's program may make: a ceiling, the same for every package, that a package's signed metadata may lower for each
//! of its programs and never raise. What a program may reach comes from its topology row; this only takes calls away.

use crate::invoke::{
    DOMAIN_CREATE_ENDPOINT, DOMAIN_CREATE_PORT, DOMAIN_LABEL, DOMAIN_UPTIME, LOG_CONSOLE_WRITE, MEMOBJ_ACQUIRE, NODE_READ, NODE_WRITE,
    PORT_POLL,
};
use crate::syscall_nr::*;

/// The syscalls of the ceiling: those of an ordinary native service. None starts, stops or schedules another task, and none is the
/// Linux personality's.
pub const SYSCALLS: &[u16] = &[
    SYS_EXIT as u16, SYS_YIELD as u16, SYS_SLEEP_UNTIL as u16, SYS_INVOKE as u16,
    SYS_MO_CREATE as u16, SYS_MO_MAP as u16, SYS_MO_UNMAP as u16,
    SYS_IPC_CALL as u16, SYS_IPC_REPLY as u16, SYS_IPC_ACCEPT as u16, SYS_IPC_REPLY_ACCEPT as u16,
    SYS_RING_SETUP as u16, SYS_RING_ENTER as u16, SYS_PORT_WAIT as u16,
    SYS_FUTEX_WAIT as u16, SYS_FUTEX_WAKE as u16, SYS_THREAD_CREATE as u16, SYS_THREAD_EXIT as u16,
    SYS_CAP_INFO as u16, SYS_CAP_CLOSE as u16, SYS_CAP_DERIVE as u16, SYS_CAP_REVOKE as u16,
];

/// The [`SYS_INVOKE`] ops of the ceiling: console output, a port it holds, a memory object it was lent, the clock, the endpoint and
/// port it serves from, and read and write on a node it holds.
pub const OPS: &[u16] = &[
    LOG_CONSOLE_WRITE, DOMAIN_LABEL, PORT_POLL, MEMOBJ_ACQUIRE, DOMAIN_UPTIME, DOMAIN_CREATE_PORT, DOMAIN_CREATE_ENDPOINT, NODE_READ,
    NODE_WRITE,
];

/// The calls no program loses, whatever its package declares: it must be able to end.
const KEPT: [u16; 2] = [SYS_EXIT as u16, SYS_THREAD_EXIT as u16];

/// The syscalls of a program whose package declares `declared` (`None`: it declares nothing): the ceiling's that are declared, and the
/// ones that end it.
pub fn syscalls<'a>(declared: Option<&'a [u16]>) -> impl Iterator<Item = u16> + 'a {
    SYSCALLS.iter().copied().filter(move |n| declared.is_none_or(|d| d.contains(n) || KEPT.contains(n)))
}

/// The ops of a program whose package declares `declared`.
pub fn ops<'a>(declared: Option<&'a [u16]>) -> impl Iterator<Item = u16> + 'a {
    OPS.iter().copied().filter(move |o| declared.is_none_or(|d| d.contains(o)))
}
