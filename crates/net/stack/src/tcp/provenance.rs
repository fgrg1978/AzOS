// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Where a stream's data comes from: the wire, or a connection of this node and what its senders had read.

use super::{note_conn, recv_inner, Ref, TcpLayer, TCP};
use azos_abi::ipc_msg::{LABEL_AGENT, LABEL_REMOTE};

/// Data of the wire.
const WIRE: u8 = LABEL_REMOTE as u8;
/// Data whose sender cannot be asked.
const UNKNOWN: u8 = (LABEL_REMOTE | LABEL_AGENT) as u8;
const _: () = assert!(UNKNOWN as u32 == LABEL_REMOTE | LABEL_AGENT, "a connection keeps its labels in a byte");

impl TcpLayer {
    /// Provenance of the data `r` receives: from the wire, or what the connection at the other end inside the node has sent. One that is gone cannot say, so both kinds are assumed.
    pub(super) fn data_label(&self, r: Ref, remote: bool) -> u8 {
        if remote { return WIRE; }
        if !self.live(r) { return 0; }
        let c = &self.conns[r.idx];
        self.find_conn(&c.remote_ip, c.remote_port, &c.local_ip, c.local_port)
            .map_or(UNKNOWN, |i| self.conns[i].tx_label)
    }
}

/// The data sent on `r` from here on has provenance `label`. Before the send: a reader inside the node has the bytes when it returns.
pub(crate) fn label_sent(r: impl Into<Ref>, label: u32) {
    if label == 0 { return; }
    if let Some(c) = TCP.lock().conn(r.into()) { c.tx_label |= label as u8; }
}

/// Bytes copied, 0 if none are queued, -1 if the connection is gone.
pub(crate) fn recv(r: impl Into<Ref>, buf: &mut [u8]) -> i32 {
    recv_labeled(r, buf, &mut 0)
}

/// [`recv`], with the provenance of the stream so far.
pub(crate) fn recv_labeled(r: impl Into<Ref>, buf: &mut [u8], label: &mut u32) -> i32 {
    let r = r.into();
    let n = recv_inner(r, buf, label);
    // A held window update has a delayed-ACK deadline.
    if n > 0 { note_conn(r.idx); }
    n
}
