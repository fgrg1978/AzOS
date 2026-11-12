// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The e-stop ingress's tap on the stack (Kconfig `ESTOP_INGRESS_ETH`):
//! frames of EtherType [`ETH_TYPE_AZES`] leave the receive pass before ARP or
//! IP looks at them, for the receiver the robot extension installs at boot;
//! this crate judges nothing. The way back (the robot's STATUS frame) is
//! [`send_eth`].

use crate::ethernet;
use crate::ip::IfIndex;

/// IEEE 802 local experimental EtherType 1: the AZES frame's.
pub const ETH_TYPE_AZES: u16 = 0x88B5;

/// `(interface, sender MAC, payload)` of a received [`ETH_TYPE_AZES`] frame.
pub type EthRx = fn(ifindex: IfIndex, src: &[u8; 6], payload: &[u8]);

azos_common::ro_hook! {
    static ETH_RX: EthRx;
}

/// Install the receiver (boot, once, before the first receive pass).
pub fn set_receiver(eth: EthRx) {
    ETH_RX.set(eth);
}

#[inline]
pub(crate) fn eth_rx(ifindex: IfIndex, hdr: &ethernet::EthHdr, payload: &[u8]) {
    if let Some(f) = ETH_RX.get() {
        let src = hdr.src;
        f(ifindex, &src, payload);
    }
}

/// Send `payload` as one [`ETH_TYPE_AZES`] frame to `dst` on `ifindex`
/// (padded to the Ethernet minimum). `false` when the interface has no NIC,
/// a ring-3 program holds it, or the NIC refused the frame.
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
