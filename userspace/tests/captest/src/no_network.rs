// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The network of a program is the `net` grant of its topology row, and this program's row has none.

use azos_abi::invoke::{DOMAIN_NET_GETIP, DOMAIN_SELF, DOMAIN_SOCKET};
use azos_libsys as sys;

use crate::report;

pub(crate) fn run() {
    if !azos_limits::NET_CAP_REQUIRED {
        return;
    }
    report(b"net: this row grants no network", sys::net::authority().is_none(), 0);
    let udp = sys::SocketKind::UDP4.word();
    for (name, op, kind) in [
        (&b"net: a socket without a grant is refused [topology]"[..], DOMAIN_SOCKET, udp),
        (&b"net: the node's address is not told without a grant [topology]"[..], DOMAIN_NET_GETIP, 0),
    ] {
        // SAFETY: neither op is given an address.
        let rc = unsafe { sys::invoke(DOMAIN_SELF.to_word(), op, [kind, 0, 0, 0]) }.0;
        report(name, rc == -(sys::Status::Topology as isize), rc);
    }
}
