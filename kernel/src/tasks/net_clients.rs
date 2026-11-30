// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The `net-clients` task: SNTP (Kconfig `NTP_CLIENT`) and the DHCP lease keeper (`dhcp::dhcp_maintain`).
//! Not the poller and not real-time. Between exchanges it sleeps.
//! The time server is the lease's option 42 while the lease names one, else `NTP_SERVER`.
//! After a failure the next try waits 16 s, doubling up to the poll period.
//! With a lease configured the sleep never exceeds `dhcp::RETRY_MIN_S`, so a lease taken on another link is picked up.

use crate::*;
use azos_time::{now, TIMER_FREQ};

/// How long a configured lease is awaited before the first exchange. It may name the server and the source address.
const DHCP_WAIT_S: u64 = 60;

/// `NTP_SERVER` has to fit the Net interface's name limit.
const _: () = assert!(azos_limits::NTP_SERVER.len() <= azos_devif::net::NAME_MAX, "NTP_SERVER: at most 48 characters");

/// Sleep `s` seconds. A wake that comes early does not shorten it.
fn sleep_s(s: u64) {
    sleep_until(now() + TIMER_FREQ * s);
}

fn sleep_until(until: u64) {
    while now() < until {
        azos_sched::task_block(azos_sched::WaitReason::Timer(until));
    }
}

const NIC_POLL_MAX_S: u64 = 30;

fn wait_for_network() {
    let mut pause = 1;
    let mut announced = false;
    while !azos_drv_net::net_queue::is_ready() {
        if !announced {
            kprintln!("[NET-CLIENTS] no network interface yet: the SNTP client waits for one");
            announced = true;
        }
        sleep_s(pause);
        pause = (pause * 2).min(NIC_POLL_MAX_S);
    }
    let lease_wanted = azos_config::CFG_NET_DHCP.load(Ordering::Relaxed) != 0;
    let mut waited = 0;
    loop {
        let lease_done = !lease_wanted || azos_net::dhcp::dhcp_state() == azos_net::dhcp::DhcpState::Bound;
        let has_ip = azos_net::net_get_ip() != [0, 0, 0, 0];
        if has_ip && (lease_done || waited >= DHCP_WAIT_S) {
            return;
        }
        sleep_s(1);
        waited += 1;
    }
}

/// Set the configured server, unless a lease names one. A name that does not resolve keeps the address already found.
fn refresh_server() {
    if azos_net::ntp::leased_server().is_some() {
        return;
    }
    let name = azos_limits::NTP_SERVER;
    if name.is_empty() {
        return;
    }
    let addr = azos_net::ntp::parse_ipv4(name)
        .or_else(|| azos_net::dns::resolve_with_yield(name, azos_syscall::net_host::nap));
    match addr {
        Some(a) => azos_net::ntp::set_ntp_server(a),
        None => azos_records::kwarn!("[NTP] cannot resolve {}", name),
    }
}

pub(crate) fn net_clients_task(_: usize) {
    let interval = azos_limits::NTP_INTERVAL_S as u64;
    let lease = azos_config::CFG_NET_DHCP.load(Ordering::Relaxed) != 0;
    wait_for_network();
    if azos_limits::NTP_CLIENT {
        kprintln!("[NET-CLIENTS] SNTP client: server {}, every {} s",
                  if azos_limits::NTP_SERVER.is_empty() { "from the lease" } else { azos_limits::NTP_SERVER },
                  interval);
    }
    if lease {
        kprintln!("[NET-CLIENTS] DHCP lease kept: renewed at T1, rebound at T2");
    }
    let mut failed_wait = azos_net::ntp::RETRY_FIRST_S;
    let mut ntp_due = now();
    loop {
        if azos_limits::NTP_CLIENT && now() >= ntp_due {
            refresh_server();
            let wait = if azos_net::ntp::ntp_sync_with_yield(azos_syscall::net_host::nap) != 0 {
                failed_wait = azos_net::ntp::RETRY_FIRST_S;
                interval
            } else {
                let w = failed_wait.min(interval);
                failed_wait = azos_net::ntp::retry_after_s(failed_wait, interval);
                w
            };
            ntp_due = now() + TIMER_FREQ * wait;
        }
        if lease {
            azos_net::dhcp::dhcp_maintain(azos_syscall::net_host::nap);
        }
        let mut until = if azos_limits::NTP_CLIENT { ntp_due } else { u64::MAX };
        if lease {
            let poll = now() + TIMER_FREQ * azos_net::dhcp::RETRY_MIN_S;
            until = until.min(azos_net::dhcp::lease_deadline().unwrap_or(poll).min(poll));
        }
        sleep_until(until);
    }
}
