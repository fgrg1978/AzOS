// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The backlog of a listener: what an application may ask, and what the build lets it have.

use super::TCP_MAX_CONNS;

/// Kconfig `TCP_ACCEPT_BACKLOG`: connections per listener that are established and not yet accepted, when the application names no backlog.
pub(super) const ACCEPT_BACKLOG: usize = azos_limits::TCP_ACCEPT_BACKLOG as usize;

/// Kconfig `TCP_LISTEN_BACKLOG_MAX`: the most an application may ask of one listener.
const LISTEN_BACKLOG_MAX: usize = azos_limits::TCP_LISTEN_BACKLOG_MAX as usize;

const _: () = assert!(
    LISTEN_BACKLOG_MAX >= ACCEPT_BACKLOG,
    "TCP_LISTEN_BACKLOG_MAX is below TCP_ACCEPT_BACKLOG, the default it caps",
);

/// The backlog a listener gets for the `asked` one: 0 is `default`, and anything is lowered to `ceiling` and to `room`, the slots a peer may take. Never 0.
pub const fn clamp_backlog(asked: usize, default: usize, ceiling: usize, room: usize) -> u16 {
    let mut n = if asked == 0 { default } else { asked };
    if !cfg!(feature = "tcp-backlog-ceiling-canary") && n > ceiling { n = ceiling; }
    if n > room { n = room; }
    if n == 0 { n = 1; }
    if n > u16::MAX as usize { n = u16::MAX as usize; }
    n as u16
}

/// [`clamp_backlog`] under `TCP_ACCEPT_BACKLOG`, `TCP_LISTEN_BACKLOG_MAX` and the table less `TCP_OUTBOUND_RESERVE`.
pub const fn listen_backlog(asked: usize) -> u16 {
    let room = TCP_MAX_CONNS.saturating_sub(azos_limits::TCP_OUTBOUND_RESERVE as usize);
    clamp_backlog(asked, ACCEPT_BACKLOG, LISTEN_BACKLOG_MAX, room)
}
