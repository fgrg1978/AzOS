// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
pub const DESC_BYTES: usize = 8;
/// Ethernet header, a 1500-byte payload and a VLAN tag. No FCS.
pub const FRAME_MAX: usize = 1518;
pub const SLOT_PAYLOAD: usize = DESC_BYTES + FRAME_MAX;
pub const FRAME_MIN: usize = 14;
/// 16-byte slot header plus [`SLOT_PAYLOAD`], rounded up to 8.
pub const SLOT_BYTES: u32 = ((16 + SLOT_PAYLOAD + 7) & !7) as u32;
pub const RING_HEADER_BYTES: usize = 256;

pub const fn ring_bytes(slots: u32) -> usize {
    RING_HEADER_BYTES + slots as usize * SLOT_BYTES as usize
}

pub const DESC_RX: u8 = 1;
pub const DESC_TX: u8 = 2;
/// Receive ring, no frame. Carries the transmit slot's sequence.
pub const DESC_TX_DONE: u8 = 3;

/// The NIC's own clock.
pub const STAMP_HW: u8 = 1;
/// Monotonic ns at the driver boundary.
pub const STAMP_SW: u8 = 2;
pub const TX_STAMP: u8 = 4;
/// Shorter than an Ethernet header, longer than a slot, not from the interface MAC, or the NIC refused it.
pub const TX_REFUSED: u8 = 8;

/// `kind`, `flags`, two zero bytes, `tx_seq` (bytes 4..8), little-endian.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Desc {
    pub kind: u8,
    pub flags: u8,
    /// [`DESC_TX_DONE`]: that slot's `SlotInfo::seq`. 0 otherwise.
    pub tx_seq: u32,
}

impl Desc {
    pub const fn encode(&self) -> [u8; DESC_BYTES] {
        let s = self.tx_seq.to_le_bytes();
        [self.kind, self.flags, 0, 0, s[0], s[1], s[2], s[3]]
    }

    pub fn decode(b: &[u8]) -> Option<Desc> {
        let d = b.get(..DESC_BYTES)?;
        Some(Desc { kind: d[0], flags: d[1], tx_seq: u32::from_le_bytes([d[4], d[5], d[6], d[7]]) })
    }
}

/// `eth0` is 1.
pub const fn resource(ifindex: u8, queue: u8) -> u32 {
    (ifindex as u32) << 8 | queue as u32
}

pub const fn ifindex_of(resource: u32) -> u8 {
    (resource >> 8) as u8
}

pub const fn queue_of(resource: u32) -> u8 {
    resource as u8
}

/// Byte `i` in bits `8i..8i+8`.
pub const fn mac_word(mac: [u8; 6]) -> u64 {
    let mut w = 0u64;
    let mut i = 0;
    while i < 6 {
        w |= (mac[i] as u64) << (8 * i);
        i += 1;
    }
    w
}

pub const fn mac_of_word(w: u64) -> [u8; 6] {
    let mut m = [0u8; 6];
    let mut i = 0;
    while i < 6 {
        m[i] = (w >> (8 * i)) as u8;
        i += 1;
    }
    m
}
