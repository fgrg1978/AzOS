// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Which multicast frames each NIC is asked for: the groups the host belongs to, or all of them while somebody listens whose groups are not known.

use super::ip::{IfIndex, PRIMARY_IF};
use super::{ethernet, igmp, ipv6, nic_queue, socket};

/// Every joined IPv4 group and all-hosts, then IPv6 all-nodes and the solicited-node group; or what a taken queue names.
pub const MAX_MACS: usize = if igmp::MAX_GROUPS + 3 > nic_queue::MAX_GROUPS { igmp::MAX_GROUPS + 3 } else { nic_queue::MAX_GROUPS };

/// The group addresses of one interface.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Groups {
    macs: [[u8; 6]; MAX_MACS],
    n: usize,
}

impl Groups {
    fn push(&mut self, mac: [u8; 6]) {
        if !self.macs().contains(&mac) {
            self.macs[self.n] = mac;
            self.n += 1;
        }
    }

    pub fn macs(&self) -> &[[u8; 6]] {
        &self.macs[..self.n]
    }
}

/// What interface `ifindex` has to receive. `None`: every group. A ring-3 program that took the queue names its own, or none and gets them all;
/// an open packet socket names no group, and a stop frame (`estop-ingress-eth`) may be sent to any.
pub fn wanted(ifindex: IfIndex) -> Option<Groups> {
    let mut g = Groups { macs: [[0; 6]; MAX_MACS], n: 0 };
    if nic_queue::taken(ifindex) {
        let (macs, n) = nic_queue::groups(ifindex)?;
        macs[..n].iter().for_each(|mac| g.push(*mac));
        return Some(g);
    }
    if cfg!(feature = "estop-ingress-eth") || socket::packet_open() {
        return None;
    }
    // Not in the table of joins (RFC 1112 §6.1). Without it a querier's general query is lost, and a snooping switch then drops every group.
    if !cfg!(feature = "rx-filter-no-all-hosts-canary") {
        g.push(igmp::multicast_mac(&igmp::ALL_HOSTS));
    }
    let mut joined = [[0; 4]; igmp::MAX_GROUPS];
    let n = igmp::joined_groups(&mut joined);
    joined[..n].iter().for_each(|group| g.push(igmp::multicast_mac(group)));
    // Another link has no IPv6 stack to deliver to. The global address has the link-local's interface id, so one solicited-node group serves both.
    if ifindex == PRIMARY_IF {
        g.push(ethernet::multicast_mac6(&ipv6::MCAST_ALL_NODES));
        g.push(ethernet::multicast_mac6(&ipv6::solicited_node(&ipv6::ipv6_link_local())));
    }
    Some(g)
}
