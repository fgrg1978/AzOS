// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Each setting the primary interface took. The interface table itself decides, on a primary that has no NIC unless the test attaches one.

use crate::{ip, tcp};
use std::sync::Mutex;

pub static SET: Mutex<Vec<ip::Ipv4Setting>> = Mutex::new(Vec::new());

pub fn reset() {
    SET.lock().unwrap().clear();
    ip::ifaces_reset_for_test();
}

pub fn last() -> Option<ip::Ipv4Setting> {
    SET.lock().unwrap().last().copied()
}

pub fn net_set_ip(ip: [u8; 4], mask: [u8; 4], gw: [u8; 4]) -> bool {
    if !ip::iface_configure(ip::PRIMARY_IF, ip, mask, gw) {
        return false;
    }
    SET.lock().unwrap().push((ip, mask, gw));
    // TCP caches the local address for its checksum pseudo-header.
    tcp::set_our_ip(ip);
    true
}

pub fn net_address_held() -> bool {
    ip::iface_get(ip::PRIMARY_IF).is_some_and(|i| i.held())
}
