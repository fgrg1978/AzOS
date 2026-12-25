// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! SNTP (`NTP_CLIENT`) and the DHCP lease keeper. It sleeps between exchanges, so it is not the poller and not real-time.
//! The time server is the lease's option 42 when the lease names one, otherwise `NTP_SERVER`.
//! After a failure the next try waits 16 s and doubles, up to the poll period.
//! With a lease configured (`dhcp=1`) this task takes it, retries an exchange nobody answered, and keeps it. Its sleep stays within
//! `dhcp::RETRY_MIN_S`, so a lease another task took is noticed.

use crate::*;
use azos_time::{now, TIMER_FREQ};
use core::sync::atomic::{AtomicBool, AtomicU32};

/// How long to wait for a configured lease before the first exchange. The lease can name the server and the source address.
const DHCP_WAIT_S: u64 = 60;

/// `NTP_SERVER` has to fit the Net interface's name limit.
const _: () = assert!(azos_limits::NTP_SERVER.len() <= azos_devif::net::NAME_MAX, "NTP_SERVER: at most 48 characters");

static TID: AtomicU32 = AtomicU32::new(0);
static KICK: AtomicBool = AtomicBool::new(false);

/// A NIC came for the primary interface: ask for a lease on it now. From the task that serves the NIC, with the machine running.
#[cfg(feature = "usb-net")]
pub(crate) fn lease_for_new_nic() {
    if !leases() || canary!("dhcp-replug-unasked") {
        return;
    }
    azos_net::dhcp::ask();
    KICK.store(true, Ordering::SeqCst);
    let tid = TID.load(Ordering::SeqCst);
    if tid != 0 {
        azos_sched::scheduler::wake_task_by_tid(tid, &|r| matches!(r, azos_sched::WaitReason::Timer(_)));
    } else if !boot::start_net_clients() {
        azos_records::kwarn!("[NET-CLIENTS] no room for the task: nobody asks for a lease");
    }
}

fn leases() -> bool {
    azos_config::CFG_NET_DHCP.load(Ordering::Relaxed) != 0
}

fn sleep_s(s: u64) {
    sleep_until(now() + TIMER_FREQ * s);
}

/// Only a NIC that came shortens the sleep. Its wake can land just before the block and be lost: the NIC then waits this sleep, at most `dhcp::RETRY_MIN_S` with a lease configured.
fn sleep_until(until: u64) {
    while now() < until && !KICK.swap(false, Ordering::SeqCst) {
        azos_sched::task_block(azos_sched::WaitReason::Timer(until));
    }
}

const NIC_POLL_MAX_S: u64 = 30;

fn primary_has_nic() -> bool {
    azos_net::ip::iface_get(azos_net::PRIMARY_IF).is_some_and(|i| i.attached())
}

/// Until there is an address to send from. With `dhcp=1` this sends the first DISCOVER of the boot, whichever NIC the machine has.
fn wait_for_network() {
    let mut pause = 1;
    let mut announced = false;
    while !primary_has_nic() {
        if !announced {
            kprintln!("[NET-CLIENTS] no network interface yet: waiting for one");
            announced = true;
        }
        sleep_s(pause);
        pause = (pause * 2).min(NIC_POLL_MAX_S);
    }
    let give_up = now() + TIMER_FREQ * DHCP_WAIT_S;
    let mut pause = 1;
    loop {
        if leases() {
            azos_net::dhcp::dhcp_maintain(azos_syscall::net_host::nap);
        }
        let lease_done = !leases() || azos_net::dhcp::dhcp_state() == azos_net::dhcp::DhcpState::Bound;
        let has_ip = azos_net::net_get_ip() != [0, 0, 0, 0];
        if has_ip && (lease_done || now() >= give_up) {
            return;
        }
        sleep_s(pause);
        pause = (pause * 2).min(NIC_POLL_MAX_S);
    }
}

/// Use the configured server, unless the lease already names one. A name that does not resolve leaves the address already found.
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
    TID.store(azos_sched::current_task_tid(), Ordering::SeqCst);
    // Runtime canary: the boot asks for no lease, so the machine stays on its configured address.
    if leases() && !canary!("dhcp-boot-unasked") {
        azos_net::dhcp::ask();
    }
    wait_for_network();
    if azos_limits::NTP_CLIENT {
        kprintln!("[NET-CLIENTS] SNTP client: server {}, every {} s",
                  if azos_limits::NTP_SERVER.is_empty() { "from the lease" } else { azos_limits::NTP_SERVER },
                  interval);
    }
    if leases() {
        if azos_net::dhcp::dhcp_state() == azos_net::dhcp::DhcpState::Bound {
            kprintln!("[NET-CLIENTS] DHCP lease kept: renewed at T1, rebound at T2");
        } else {
            kprintln!("[NET-CLIENTS] no DHCP lease yet: asked for each {} s", azos_net::dhcp::RETRY_MIN_S);
        }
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
        if leases() {
            azos_net::dhcp::dhcp_maintain(azos_syscall::net_host::nap);
        }
        let mut until = if azos_limits::NTP_CLIENT { ntp_due } else { u64::MAX };
        if leases() {
            let poll = now() + TIMER_FREQ * azos_net::dhcp::RETRY_MIN_S;
            until = until.min(azos_net::dhcp::maintain_due()).min(poll);
        }
        sleep_until(until);
    }
}
