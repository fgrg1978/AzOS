// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The e-stop ingress's taps on the stack (Kconfig `ESTOP_INGRESS_ETH`,
//! `ESTOP_INGRESS_UDP`): frames of EtherType [`ETH_TYPE_AZES`] leave the
//! receive pass before ARP or IP looks at them, and datagrams to the ingress
//! port leave the UDP dispatch before the socket table. Both go to the
//! receiver the robot extension installs at boot; this crate judges nothing.
//! The way back (the robot's STATUS frame) is [`send_eth`] and [`send_udp`].

#[cfg(feature = "estop-ingress-eth")]
use crate::ethernet;
use crate::ip::IfIndex;

/// IEEE 802 local experimental EtherType 1: the AZES frame's.
pub const ETH_TYPE_AZES: u16 = 0x88B5;

/// `(interface, sender MAC, payload)` of a received [`ETH_TYPE_AZES`] frame.
pub type EthRx = fn(ifindex: IfIndex, src: &[u8; 6], payload: &[u8]);
/// `(sender address, sender port, payload)` of a datagram to the ingress port.
pub type UdpRx = fn(src_ip: &[u8; 4], src_port: u16, payload: &[u8]);

azos_common::ro_hook! {
    static ETH_RX: EthRx;
}
azos_common::ro_hook! {
    static UDP_RX: UdpRx;
}

/// Install the receivers (boot, once, before the first receive pass).
pub fn set_receivers(eth: EthRx, udp: UdpRx) {
    ETH_RX.set(eth);
    UDP_RX.set(udp);
}

#[cfg(feature = "estop-ingress-eth")]
#[inline]
pub(crate) fn eth_rx(ifindex: IfIndex, hdr: &ethernet::EthHdr, payload: &[u8]) {
    if let Some(f) = ETH_RX.get() {
        let src = hdr.src;
        f(ifindex, &src, payload);
    }
}

#[cfg(feature = "estop-ingress-udp")]
#[inline]
pub(crate) fn udp_rx(src_ip: &[u8; 4], src_port: u16, payload: &[u8]) {
    if let Some(f) = UDP_RX.get() {
        f(src_ip, src_port, payload);
    }
}

/// Send `payload` as one [`ETH_TYPE_AZES`] frame to `dst` on `ifindex`
/// (padded to the Ethernet minimum). `false` when the interface has no NIC,
/// a ring-3 program holds it, or the NIC refused the frame.
#[cfg(feature = "estop-ingress-eth")]
pub fn send_eth(ifindex: IfIndex, dst: &[u8; 6], payload: &[u8]) -> bool {
    const MIN_FRAME: usize = 60;
    let Some(link) = crate::ip::iface_get(ifindex).filter(|i| i.attached()) else { return false };
    let mut frame = [0u8; ethernet::EthHdr::SIZE + 112];
    if payload.len() > frame.len() - ethernet::EthHdr::SIZE {
        return false;
    }
    let n = ethernet::build(&mut frame, dst, &link.mac, ETH_TYPE_AZES, payload);
    crate::net_raw_send(&frame[..n.max(MIN_FRAME)]) > 0
}

/// Send `payload` as one datagram from the ingress port `src_port` to
/// `dst_ip:dst_port` (255.255.255.255 is the link's broadcast).
#[cfg(feature = "estop-ingress-udp")]
pub fn send_udp(src_port: u16, dst_ip: &[u8; 4], dst_port: u16, payload: &[u8]) -> bool {
    let (mac, ip) = (crate::net_get_mac(), crate::net_get_ip());
    crate::udp::send_raw(&mac, &ip, dst_ip, src_port, dst_port, payload) >= 0
}
