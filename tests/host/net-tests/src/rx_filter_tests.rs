// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A NIC that lost a group loses frames nobody reports: each group the host belongs to is asked for, and all of them while somebody's groups are not known.

use super::socket::{self, SOCK_OWNER_KERNEL};
use super::{ethernet, igmp, ip, ipv6, nic_queue, rx_filter, FILTER_CHANGES, NET_SERIAL};
use std::sync::atomic::Ordering::SeqCst;

const MAC: [u8; 6] = [0x02, 0, 0, 0xAB, 0xCD, 0xEF];
const ALL_HOSTS: [u8; 6] = [0x01, 0x00, 0x5E, 0, 0, 1];
const ALL_NODES: [u8; 6] = [0x33, 0x33, 0, 0, 0, 1];

/// 33:33:ff and the low 24 bits of the link-local address, which does not show `MAC` (RFC 7217).
fn solicited() -> [u8; 6] {
    let a = ipv6::ipv6_link_local();
    [0x33, 0x33, 0xFF, a[13], a[14], a[15]]
}

/// Gives the interfaces back: the other tests have the one of the host seam.
struct Interfaces {
    _held: std::sync::MutexGuard<'static, ()>,
}

impl Drop for Interfaces {
    fn drop(&mut self) {
        igmp::clear();
        ip::ifaces_reset_for_test();
    }
}

fn begin() -> Interfaces {
    let g = NET_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    for fd in 0..socket::MAX_SOCKETS {
        socket::socket_close(fd as i32);
    }
    igmp::clear();
    nic_queue::reset_for_tests();
    ip::ifaces_reset_for_test();
    assert_eq!(ip::iface_attach(0, MAC, 1500, [0; 16]), Some(1));
    assert_eq!(ip::iface_attach(1, [2, 0, 0, 0, 0, 2], 1500, [0; 16]), Some(2));
    ipv6::ipv6_init(&MAC);
    Interfaces { _held: g }
}

/// **Canary** `rx-filter-no-all-hosts-canary`: the queries of an IGMP router are filtered out.
#[test]
fn filter_always_has_host_groups() {
    let _g = begin();
    assert_eq!(rx_filter::wanted(1).unwrap().macs(), [ALL_HOSTS, ALL_NODES, solicited()]);
    assert_eq!(rx_filter::wanted(2).unwrap().macs(), [ALL_HOSTS], "IPv6 runs on the primary interface only");
}

#[test]
fn filter_follows_the_joins() {
    let _g = begin();
    let mdns = [0x01, 0x00, 0x5E, 0, 0, 0xFB];
    let before = FILTER_CHANGES.load(SeqCst);
    let changes = || FILTER_CHANGES.load(SeqCst) - before;
    assert_eq!(igmp::join(&[224, 0, 0, 251]), 0);
    assert_eq!(changes(), 1);
    // The same address on the wire: bit 23 of the group is not in it (RFC 1112 section 6.4).
    assert_eq!(igmp::join(&[224, 128, 0, 251]), 0);
    assert_eq!(rx_filter::wanted(2).unwrap().macs(), [ALL_HOSTS, mdns]);
    assert_eq!(igmp::join(&[224, 0, 0, 251]), 0);
    assert_eq!(changes(), 2, "a second reference changes nothing");
    for _ in 0..2 {
        assert_eq!(igmp::leave(&[224, 0, 0, 251]), 0);
    }
    assert_eq!(rx_filter::wanted(2).unwrap().macs(), [ALL_HOSTS, mdns], "the other group still needs the address");
    assert_eq!(igmp::leave(&[224, 128, 0, 251]), 0);
    assert_eq!(rx_filter::wanted(2).unwrap().macs(), [ALL_HOSTS]);
    assert_eq!(changes(), 4);
}

/// A full table of joins fits beside the groups every host has.
#[test]
fn filter_holds_every_join() {
    let _g = begin();
    for i in 0..igmp::MAX_GROUPS as u8 {
        assert_eq!(igmp::join(&[239, 1, 0, i]), 0);
    }
    assert_eq!(rx_filter::wanted(1).unwrap().macs().len(), igmp::MAX_GROUPS + 3);
}

/// The NIC of a taken queue is asked for the groups its holder names, whatever the host joined there, and for none once the last is left.
/// Mutant `nicq-groups-ignored`: for all of them.
#[test]
fn taken_queue_names_its_groups() {
    const PTP: [u8; 6] = [0x01, 0x1B, 0x19, 0, 0, 0];
    let _g = begin();
    assert_eq!(nic_queue::group(2, PTP, true), Err(nic_queue::GroupError::NotTaken));
    assert!(nic_queue::take(7, 2, 0).is_ok());
    let before = FILTER_CHANGES.load(SeqCst);
    assert_eq!(nic_queue::group(2, PTP, true), Ok(()));
    assert_eq!(rx_filter::wanted(2).expect("a list").macs(), [PTP]);
    assert_eq!(nic_queue::group(2, PTP, false), Ok(()));
    assert_eq!(rx_filter::wanted(2).expect("still a list").macs(), [[0u8; 6]; 0]);
    assert_eq!(FILTER_CHANGES.load(SeqCst) - before, 2, "the NIC was not told");
    nic_queue::give_back(2);
    assert_ne!(rx_filter::wanted(2).expect("the host's own").macs(), [[0u8; 6]; 0]);
}

#[test]
fn unknown_groups_open_the_filter() {
    let _g = begin();
    assert_eq!(nic_queue::take(7, 2, 0).map(|_| ()), Ok(()));
    assert_eq!(rx_filter::wanted(2), None, "the program that took the queue lost its groups");
    assert!(rx_filter::wanted(1).is_some());
    nic_queue::give_back(2);
    assert!(rx_filter::wanted(2).is_some());

    let before = FILTER_CHANGES.load(SeqCst);
    let fd = socket::socket_create_packet(0x88F7, SOCK_OWNER_KERNEL);
    assert_eq!(rx_filter::wanted(1), None, "a packet socket lost its groups");
    socket::socket_close(fd);
    assert!(rx_filter::wanted(1).is_some());
    assert_eq!(FILTER_CHANGES.load(SeqCst) - before, 2, "the NICs were not told");
}

/// **Canary** `l2-foreign-unicast-canary`: another host's frame is taken.
#[test]
fn only_our_frames_are_taken() {
    for dst in [MAC, [0xFF; 6], ALL_HOSTS, solicited()] {
        assert!(ethernet::for_host(&dst, &MAC), "{dst:02x?}");
    }
    let mut other = MAC;
    other[5] ^= 1;
    assert!(!ethernet::for_host(&other, &MAC), "a flooded or promiscuous frame reached ARP and IP");
}
