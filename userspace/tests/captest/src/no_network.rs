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
    let own = DOMAIN_SELF.to_word();
    let refused = |name: &[u8], rc: isize| report(name, rc == -(sys::Status::Topology as isize), rc);
    let udp = sys::SocketKind::UDP4.word();
    refused(b"net: a socket without a grant is refused [topology]", sys::invoke_args::<DOMAIN_SOCKET, _>(own, (udp, &b""[..])).0);
    refused(b"net: the node's address is not told without a grant [topology]", sys::invoke_values::<DOMAIN_NET_GETIP>(own, [0; 4]).0);
}
