// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

pub const ETH_ALEN:    usize = 6;
pub const ETH_TYPE_IP:   u16 = 0x0800;
pub const ETH_TYPE_ARP:  u16 = 0x0806;
pub const ETH_TYPE_IPV6: u16 = 0x86DD;

/// Header plus a 1500-byte MTU: 1514 bytes.
pub const ETH_FRAME_MAX: usize = 1514;

/// Packed Ethernet II header. `typ` is big-endian.
#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct EthHdr {
    pub dst:  [u8; 6],
    pub src:  [u8; 6],
    pub typ:  [u8; 2],
}

impl EthHdr {
    pub const SIZE: usize = core::mem::size_of::<EthHdr>();

    pub fn ethertype(&self) -> u16 {
        u16::from_be_bytes(self.typ)
    }
}

/// Header and payload, or `None` if `frame` is shorter than the header.
pub fn parse(frame: &[u8]) -> Option<(&EthHdr, &[u8])> {
    if frame.len() < EthHdr::SIZE { return None; }
    let hdr = unsafe { &*(frame.as_ptr() as *const EthHdr) };
    Some((hdr, &frame[EthHdr::SIZE..]))
}

/// Write the header and `payload` into `out`. Returns the byte count, or 0 if `out` is short.
pub fn build(out: &mut [u8], dst: &[u8; 6], src: &[u8; 6], ethertype: u16, payload: &[u8]) -> usize {
    let total = EthHdr::SIZE + payload.len();
    if out.len() < total { return 0; }
    out[0..6].copy_from_slice(dst);
    out[6..12].copy_from_slice(src);
    let et = ethertype.to_be_bytes();
    out[12] = et[0];
    out[13] = et[1];
    out[EthHdr::SIZE..total].copy_from_slice(payload);
    total
}

pub const MAC_BROADCAST: [u8; 6] = [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF];

/// Send an IPv6 frame whose payload is already at byte 14. True if the driver took it.
/// Multicast maps to 33:33 plus the low 32 bits (RFC 2464). Unicast is broadcast: there is no neighbour cache.
pub fn send_ipv6(frame: &mut [u8], frame_len: usize, dst_ipv6: &[u8; 16]) -> bool {
    let dst_mac = if dst_ipv6[0] == 0xFF {
        [0x33, 0x33, dst_ipv6[12], dst_ipv6[13], dst_ipv6[14], dst_ipv6[15]]
    } else {
        MAC_BROADCAST
    };
    send_ipv6_to_mac(frame, frame_len, &dst_mac)
}

/// [`send_ipv6`] to a MAC the caller already holds. True if the driver took the frame.
pub fn send_ipv6_to_mac(frame: &mut [u8], frame_len: usize, dst_mac: &[u8; 6]) -> bool {
    if frame_len > frame.len() || frame_len < EthHdr::SIZE { return false; }

    let our_mac = super::net_get_mac();

    frame[0..6].copy_from_slice(dst_mac);
    frame[6..12].copy_from_slice(&our_mac);
    let et = ETH_TYPE_IPV6.to_be_bytes();
    frame[12] = et[0];
    frame[13] = et[1];

    super::net_raw_send(&frame[..frame_len]) > 0
}
