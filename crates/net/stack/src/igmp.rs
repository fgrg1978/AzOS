// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! IPv4 multicast (RFC 1112, RFC 2236). Without it `ip::handle` admits only our address and the broadcasts, and `ip::send` would ARP a multicast destination.
//! Reports go out at once. RFC 2236 delays them and cancels on another member's report. One host never suppresses.

use core::sync::atomic::{AtomicU32, Ordering};
use azos_sync::SpinLock;

use super::ip;

pub const IP_PROTO_IGMP: u8 = 2;

pub const IGMP_MEMBERSHIP_QUERY: u8 = 0x11;
pub const IGMP_V2_REPORT:        u8 = 0x16;
pub const IGMP_V1_REPORT:        u8 = 0x12;
pub const IGMP_LEAVE_GROUP:      u8 = 0x17;

/// `224.0.0.1`, the all-hosts group. Every IPv4 host is a member and must not report it (RFC 2236 §6).
pub const ALL_HOSTS:   [u8; 4] = [224, 0, 0, 1];
/// `224.0.0.2`, all-routers. Leave Group is sent here.
pub const ALL_ROUTERS: [u8; 4] = [224, 0, 0, 2];

/// Explicit joins. `ALL_HOSTS` is not stored, so a full table cannot drop the group a host always belongs to.
pub const MAX_GROUPS: usize = 8;

/// `refs` shares this lock with `addr`. A second lock could clear the group between the lookup and the increment.
struct Groups {
    /// `[0, 0, 0, 0]` is free. `0.0.0.0` is not multicast.
    addr: [[u8; 4]; MAX_GROUPS],
    refs: [u32; MAX_GROUPS],
}

static GROUPS: SpinLock<Groups> = SpinLock::new(Groups {
    addr: [[0u8; 4]; MAX_GROUPS],
    refs: [0; MAX_GROUPS],
});
/// `join` writes the slot, then increments. A non-zero count is locked. A stale zero drops one datagram in the join window.
static GROUP_COUNT: AtomicU32 = AtomicU32::new(0);

#[inline]
pub fn is_multicast(addr: &[u8; 4]) -> bool {
    addr[0] & 0xF0 == 0xE0
}

/// 32 groups share one MAC (RFC 1112 §6.4), so `is_joined` cannot be replaced by NIC filtering.
#[inline]
pub fn multicast_mac(group: &[u8; 4]) -> [u8; 6] {
    [0x01, 0x00, 0x5E, group[1] & 0x7F, group[2], group[3]]
}

/// `ALL_HOSTS` is always joined (RFC 1112 §6.1).
pub fn is_joined(addr: &[u8; 4]) -> bool {
    if *addr == ALL_HOSTS { return true; }
    if GROUP_COUNT.load(Ordering::Relaxed) == 0 { return false; }
    let g = GROUPS.lock();
    g.addr.iter().any(|e| e == addr)
}

/// `Ok(true)`: first reference, so the caller reports with no lock held. `Ok(false)`: already a member. `Err(-1)` is not multicast. `Err(-2)` is full or saturated.
pub fn acquire(group: &[u8; 4]) -> Result<bool, i32> {
    if !is_multicast(group) { return Err(-1); }
    // `ALL_HOSTS` is implicit. Storing it would spend a slot and later report a group the RFC forbids.
    if *group == ALL_HOSTS { return Ok(false); }

    let mut g = GROUPS.lock();
    if let Some(i) = g.addr.iter().position(|e| e == group) {
        // A wrapped count could later clear a group somebody still holds.
        g.refs[i] = match g.refs[i].checked_add(1) { Some(r) => r, None => return Err(-2) };
        return Ok(false);
    }
    match g.addr.iter().position(|e| *e == [0u8; 4]) {
        Some(i) => {
            g.addr[i] = *group;
            g.refs[i] = 1;
            GROUP_COUNT.fetch_add(1, Ordering::Relaxed);
            Ok(true)
        }
        None => Err(-2),
    }
}

/// `Ok(true)`: last reference, so the caller leaves outside any lock. `Err(-1)` is not multicast or is `ALL_HOSTS`. `Err(-2)` means not joined.
pub fn release(group: &[u8; 4]) -> Result<bool, i32> {
    if !is_multicast(group) { return Err(-1); }
    if *group == ALL_HOSTS { return Err(-1); }
    let mut g = GROUPS.lock();
    match g.addr.iter().position(|e| e == group) {
        Some(i) if g.refs[i] > 1 => {
            g.refs[i] -= 1;
            Ok(false)
        }
        Some(i) => {
            g.addr[i] = [0u8; 4];
            g.refs[i] = 0;
            GROUP_COUNT.fetch_sub(1, Ordering::Relaxed);
            Ok(true)
        }
        None => Err(-2),
    }
}

/// 0 on success, -1 if not multicast, -2 if the table is full. Each join needs its own [`leave`].
pub fn join(group: &[u8; 4]) -> i32 {
    match acquire(group) {
        // After the lock: `send_report` reaches the driver.
        Ok(true) => { announce(group); 0 }
        Ok(false) => 0,
        Err(e) => e,
    }
}

/// 0 on success, -1 if not multicast, -2 if not joined. The Leave (RFC 2236 §3) goes out only for the last joiner.
pub fn leave(group: &[u8; 4]) -> i32 {
    match release(group) {
        Ok(true) => { withdraw(group); 0 }
        Ok(false) => 0,
        Err(e) => e,
    }
}

/// After the first reference: let the group through the NICs, then report it. No lock held.
pub fn announce(group: &[u8; 4]) {
    super::rx_filter_changed();
    send_report(group);
}

/// After the last reference: stop asking the NICs for the group, then leave it. No lock held.
pub fn withdraw(group: &[u8; 4]) {
    super::rx_filter_changed();
    send_leave(group);
}

pub fn joined_groups(out: &mut [[u8; 4]; MAX_GROUPS]) -> usize {
    let g = GROUPS.lock();
    let mut n = 0;
    for e in g.addr.iter() {
        if *e != [0u8; 4] { out[n] = *e; n += 1; }
    }
    n
}

pub fn build_message(kind: u8, max_resp: u8, group: &[u8; 4]) -> [u8; 8] {
    let mut m = [0u8; 8];
    m[0] = kind;
    m[1] = max_resp;
    m[4..8].copy_from_slice(group);
    let cs = ip::checksum(&m).to_be_bytes();
    m[2] = cs[0];
    m[3] = cs[1];
    m
}

/// IGMPv1 querier timeout, 400 seconds (RFC 2236 §8.11).
pub const V1_ROUTER_PRESENT_TIMEOUT_TICKS: u64 = 400 * azos_time::TIMER_FREQ;

/// Tick until a v1 querier counts as present (RFC 2236 §4). Not under `GROUPS`: it must not join the `SOCKS` to IGMP lock order.
static V1_QUERIER_UNTIL: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

pub fn v1_querier_present() -> bool {
    let until = V1_QUERIER_UNTIL.load(Ordering::Relaxed);
    until != 0 && azos_time::now() < until
}

/// Report to the group itself (RFC 2236 §2.9). Version 1 (RFC 1112 Appendix I) while a v1 querier is present. Carries Router Alert (RFC 2236 §2).
pub fn send_report(group: &[u8; 4]) {
    let kind = if v1_querier_present() { IGMP_V1_REPORT } else { IGMP_V2_REPORT };
    let msg = build_message(kind, 0, group);
    let me  = super::net_get_ip();
    let mac = super::net_get_mac();
    let _ = ip::send_with_options(&mac, &me, group, IP_PROTO_IGMP, &ip::IP_OPT_ROUTER_ALERT, &msg);
}

/// Leave Group to all-routers (RFC 2236 §2.9). Suppressed while a v1 querier is present (RFC 2236 §4).
pub fn send_leave(group: &[u8; 4]) {
    if v1_querier_present() { return; }
    let msg = build_message(IGMP_LEAVE_GROUP, 0, group);
    let me  = super::net_get_ip();
    let mac = super::net_get_mac();
    let _ = ip::send_with_options(&mac, &me, &ALL_ROUTERS, IP_PROTO_IGMP, &ip::IP_OPT_ROUTER_ALERT, &msg);
}

/// Answer Membership Queries. Reports from other hosts are ignored: nothing is delayed, so nothing is suppressed.
pub fn handle(data: &[u8]) {
    if data.len() < 8 { return; }
    // RFC 1071 over the whole message, not the first 8 octets (RFC 2236 §2.3, §2.5). A correct one sums to 0xFFFF.
    if ip::checksum(data) != 0 { return; }
    if data[0] != IGMP_MEMBERSHIP_QUERY { return; }
    // RFC 3376 §7.1: 8 octets is v1 or v2, 12 or more is v3. Nine to eleven is neither.
    if data.len() != 8 && data.len() < 12 { return; }

    // 8 octets and Max Resp Time 0 is IGMPv1 (RFC 3376 §7.1). A longer query may also carry 0. Recorded before the reply, so this query is answered as v1.
    if data.len() == 8 && data[1] == 0 {
        let until = azos_time::now()
            .saturating_add(V1_ROUTER_PRESENT_TIMEOUT_TICKS);
        V1_QUERIER_UNTIL.store(until, Ordering::Relaxed);
    }

    let group = [data[4], data[5], data[6], data[7]];
    if group == [0u8; 4] {
        let mut gs = [[0u8; 4]; MAX_GROUPS];
        let n = joined_groups(&mut gs);
        for g in gs.iter().take(n) { send_report(g); }
    } else if is_joined(&group) && group != ALL_HOSTS {
        // RFC 2236 §6 forbids a report for `ALL_HOSTS`, and `is_joined` is true for it.
        send_report(&group);
    }
}

/// Socket records in `socket.rs` are not touched. A later close must drop those too, or it gives back a reference this clear did not take.
pub fn clear() {
    let mut g = GROUPS.lock();
    g.addr = [[0u8; 4]; MAX_GROUPS];
    g.refs = [0; MAX_GROUPS];
    GROUP_COUNT.store(0, Ordering::Relaxed);
    V1_QUERIER_UNTIL.store(0, Ordering::Relaxed);
}
