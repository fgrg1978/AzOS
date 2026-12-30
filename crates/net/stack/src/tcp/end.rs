// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Why a connection ended without this side closing it, kept past the slot's reuse.

use super::{conn_state, TcpHandle, TcpState, TCP_MAX_CONNS};
use core::sync::atomic::{AtomicU32, Ordering::Relaxed};

/// How a connection was cut.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum End {
    /// The peer sent an acceptable reset.
    Reset = 1,
    /// The peer stopped answering: retransmissions, keep-alive or window probes ran out.
    Lost = 2,
}

const CAUSE_BITS: u32 = 2;

/// Per slot: the generation that was cut, shifted, and its cause. 0: none.
static ENDS: [AtomicU32; TCP_MAX_CONNS] = [const { AtomicU32::new(0) }; TCP_MAX_CONNS];

fn word(gen: u32, end: End) -> u32 {
    gen.wrapping_shl(CAUSE_BITS) | end as u32
}

/// Records that generation `gen` of slot `idx` was cut by `end`, and answers the state it leaves the slot in.
pub(super) fn mark(idx: usize, gen: u32, end: End) -> TcpState {
    if let Some(e) = ENDS.get(idx) {
        if !cfg!(feature = "tcp-end-unmarked-canary") { e.store(word(gen, end), Relaxed); }
    }
    TcpState::Closed
}

/// How the connection `h` names was cut; `None` while it lives, and when it ended by a close or was never cut.
pub fn of(h: TcpHandle) -> Option<End> {
    if conn_state(h) != TcpState::Closed { return None; }
    let w = ENDS.get(h.slot as usize)?.load(Relaxed);
    [End::Reset, End::Lost].into_iter().find(|&e| w == word(h.gen, e))
}
