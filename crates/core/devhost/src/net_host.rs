// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The `Net` interface the kernel hosts (`net`): the resolver and the SNTP client's state. Both need `READ`. A question leaves the node, so `resolve` is also held to containment and to the caller's egress envelope. It sleeps in [`nap`] on the caller's stack while the lookup waits.

use azos_abi::cap::CapPerms;
use azos_devif::net::{FAMILY_V4, FAMILY_V6, NAME_MAX};
use azos_devif::{outcome, Address, NtpStatus, Out, Query};

use crate::caller::Caller;

/// Sleep about a millisecond, or until woken. `task_yield` returns at once on an idle hart, so a wait built on it spins.
pub fn nap() {
    let now = azos_time::now();
    azos_sched::task_block(azos_sched::WaitReason::Timer(now + azos_time::TIMER_FREQ / 1000));
}

/// [`azos_net::ntp::status`] in the interface's units.
fn ntp_status() -> NtpStatus {
    let s = azos_net::ntp::status();
    let ms = azos_abi::time::ticks_to_ns(s.age_ticks, azos_time::TIMER_FREQ) / 1_000_000;
    NtpStatus {
        server: s.server.map_or(0, u32::from_be_bytes),
        synced: s.synced as u32,
        last_unix_sec: s.last_unix_sec,
        age_ms: ms,
        exchanges: s.exchanges,
        failures: s.failures,
    }
}

pub struct Server(pub Caller);

impl azos_devif::Net for Server {
    /// The right, then the family and the name, then whether the question may leave, then the lookup.
    fn resolve(&self, query: Query) -> Out<Address> {
        if let Err(refused) = self.0.gate::<Address>(CapPerms::READ) {
            return refused;
        }
        let mut buf = [0u8; NAME_MAX];
        let n = query.name(&mut buf);
        let Ok(name) = core::str::from_utf8(&buf[..n]) else {
            return Out::err(outcome::BAD_ARGUMENT);
        };
        if n == 0 {
            return Out::err(outcome::BAD_ARGUMENT);
        }
        let mut pass = azos_net::socket::QueryPass::new(azos_sched::group::proc_tid(self.0.tid)).on_thread(self.0.tid);
        let mut may = |server: &[u8; 4]| !azos_caps::cap::degraded_active() && pass.admits(server);
        let found = match query.family {
            FAMILY_V4 => azos_net::dns::resolve_for(name, nap, &mut may).map(|a| a.map(Address::v4)),
            FAMILY_V6 => azos_net::dns::resolve_aaaa_for(name, nap, &mut may).map(|a| a.map(Address::v6)),
            _ => return Out::err(outcome::BAD_ARGUMENT),
        };
        match found {
            Ok(Some(a)) => Out::ok(a),
            Ok(None) => Out::err(outcome::NO_RESOURCE),
            Err(_) => Out::err(outcome::DENIED),
        }
    }

    fn ntp_status(&self) -> Out<NtpStatus> {
        if let Err(refused) = self.0.gate::<NtpStatus>(CapPerms::READ) {
            return refused;
        }
        Out::ok(ntp_status())
    }
}

pub const ROW: crate::row::Hosted = crate::hosted!(azos_devif::key::NET, azos_devif::NetIdl, Server);
