// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Ring-3 packet rings on a NIC queue: what a `ty::NIC_QUEUE` capability
//! names and the slot format of the two rings its attach
//! (`invoke::QUEUE_NICQ_ATTACH`) runs the queue on.
//!
//! The shape is netmap's and AF_XDP's: one pair of rings per NIC queue, in
//! memory the program and the kernel both map, and no call per frame on
//! receive. Each ring is an `azos_rings::region::SpscBytes` (the frames form
//! of the region rings) in a region the program made: the receive ring's
//! producer is the kernel, the transmit ring's is the program. Every slot's
//! payload starts with a [`Desc`] ([`DESC_BYTES`]), then the frame, Ethernet
//! header first and no FCS; the slot's own header (`SlotInfo`) carries the
//! payload length, the producer's sequence number and the stamp.
//!
//! # Stamps
//!
//! A received frame carries when it arrived, a sent one (on request,
//! [`TX_STAMP`]) when it left, in the slot header's `acq_ns`, with the
//! descriptor saying who took it: [`STAMP_HW`] the NIC, on the wire,
//! [`STAMP_SW`] the kernel, at the driver boundary (the frame taken off the
//! NIC's receive ring, or just before it is handed to the NIC's transmit
//! ring). Either is in ns of the monotonic clock: the kernel converts a NIC's.
//! Neither flag: no stamp. A NIC may stamp some frames only (PTP event
//! messages), so a program looks at each descriptor.
//!
//! # Completions
//!
//! A transmit slot that asked for a stamp is answered on the receive ring by
//! a [`DESC_TX_DONE`] descriptor carrying the transmit slot's sequence number
//! ([`Desc::tx_seq`]) and no frame; [`TX_REFUSED`] says the frame did not
//! leave, with the reason in [`Desc::aux`] (`REFUSED_*`). A slot that sets
//! something the kernel does not serve is answered so whether it asked or not.
//!
//! # Growth
//!
//! A program reads each ring's slot size and the longest frame from the
//! attach ([`geometry_of_word`]), skips a receive slot whose `kind` it does
//! not know, and ignores flags and reasons it does not know. The kernel
//! refuses a transmit descriptor with a bit or field it does not serve.

/// Bytes of the [`Desc`] at the start of every slot's payload.
pub const DESC_BYTES: usize = 8;
/// The longest frame a slot of the default geometry carries: an Ethernet
/// header, a 1500-byte payload and a VLAN tag, no FCS.
pub const FRAME_MAX: usize = 1518;
/// Payload bytes of one slot: the descriptor and the longest frame.
pub const SLOT_PAYLOAD: usize = DESC_BYTES + FRAME_MAX;
/// The shortest frame the transmit ring may carry: an Ethernet header.
pub const FRAME_MIN: usize = 14;
/// Bytes of one slot of either ring in the default geometry: the 16-byte slot header
/// (`azos_rings::region::SLOT_HDR_BYTES`) and [`SLOT_PAYLOAD`], rounded up
/// to the 8 bytes a byte slot is a multiple of.
pub const SLOT_BYTES: u32 = ((16 + SLOT_PAYLOAD + 7) & !7) as u32;
/// Bytes of a ring's header before its first slot
/// (`azos_rings::region::RING_SLOTS`).
pub const RING_HEADER_BYTES: usize = 256;

/// Bytes a ring of `slots` slots needs: what a program sizes each region by
/// (the kernel lays out the largest power of two of slots that fits).
pub const fn ring_bytes(slots: u32) -> usize {
    RING_HEADER_BYTES + slots as usize * SLOT_BYTES as usize
}

/// The slot geometry as the attach replies it: the longest frame a slot
/// carries in bits 0..32, the bytes from one slot to the next in bits 32..64.
pub const fn geometry_word(frame_max: u32, slot_bytes: u32) -> u64 {
    (slot_bytes as u64) << 32 | frame_max as u64
}

/// The longest frame and the slot stride of a [`geometry_word`].
pub const fn geometry_of_word(w: u64) -> (u32, u32) {
    (w as u32, (w >> 32) as u32)
}

/// Attach flag (`invoke::QUEUE_NICQ_ATTACH` `w2`): the network poller drains the transmit ring while it runs, and says on the ring
/// (`RING_CONS_WAIT`, which a push answers with `Publish::Wake`) when it does not. A program then kicks only on `Wake`; a kick
/// that finds the poller at it answers `Busy`, and nothing is lost. The kernel may grant no flag ([`granted_of_word`]):
/// it grants none to a capability with a caveat checked at each use. A ring whose frames are mostly refused, twice in a row, is left to
/// its program: a good frame that lands behind them then waits for the push after it, a kick, or the poller's own turn.
pub const ATTACH_NEED_WAKEUP: u64 = 1;
/// Every attach flag.
pub const ATTACH_FLAGS: u64 = ATTACH_NEED_WAKEUP;

/// The third word an attach replies: the stamps its descriptors may carry (`STAMP_*`) in bits 0 to 7, the attach flags the
/// kernel granted in bits 8 to 15.
pub const fn grant_word(stamp: u8, granted: u64) -> u64 {
    stamp as u64 | (granted & 0xff) << 8
}

/// The attach flags of a [`grant_word`].
pub const fn granted_of_word(w: u64) -> u64 {
    w >> 8 & 0xff
}

/// [`Desc::kind`]: a frame the NIC received (receive ring).
pub const DESC_RX: u8 = 1;
/// [`Desc::kind`]: a frame to send (transmit ring).
pub const DESC_TX: u8 = 2;
/// [`Desc::kind`]: what became of a transmit slot that asked for it (receive
/// ring, no frame).
pub const DESC_TX_DONE: u8 = 3;

/// [`Desc::flags`]: the NIC took the stamp.
pub const STAMP_HW: u8 = 1;
/// [`Desc::flags`]: the kernel took the stamp, at the driver boundary.
pub const STAMP_SW: u8 = 2;
/// [`Desc::flags`] of a [`DESC_TX`]: answer with a [`DESC_TX_DONE`] carrying the
/// departure stamp.
pub const TX_STAMP: u8 = 4;
/// [`Desc::flags`] of a [`DESC_TX_DONE`]: the frame did not leave.
pub const TX_REFUSED: u8 = 8;
/// Every flag a [`DESC_TX`] may carry.
pub const TX_FLAGS: u8 = TX_STAMP;

/// [`Desc::aux`] of a [`TX_REFUSED`]: shorter than an Ethernet header, or
/// longer than a slot or the NIC takes.
pub const REFUSED_LENGTH: u16 = 1;
/// [`Desc::aux`] of a [`TX_REFUSED`]: the source is not the interface's MAC.
pub const REFUSED_SOURCE: u16 = 2;
/// [`Desc::aux`] of a [`TX_REFUSED`]: the descriptor is not a [`DESC_TX`], or
/// sets a flag or a field the kernel does not serve.
pub const REFUSED_FIELD: u16 = 3;
/// [`Desc::aux`] of a [`TX_REFUSED`]: the NIC is not running (no link, a reset
/// in progress, or gone).
pub const REFUSED_NIC: u16 = 5;

/// The descriptor at the start of a slot's payload, little-endian: `kind`
/// (byte 0), `flags` (byte 1), `aux` (bytes 2..4), `tx_seq` (bytes 4..8).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Desc {
    /// `DESC_*`.
    pub kind: u8,
    /// `STAMP_*`, [`TX_STAMP`], [`TX_REFUSED`].
    pub flags: u8,
    /// Of a [`TX_REFUSED`]: why (`REFUSED_*`). 0 otherwise.
    pub aux: u16,
    /// Of a [`DESC_TX_DONE`]: the sequence number of the transmit slot it
    /// answers (that slot's `SlotInfo::seq`). 0 otherwise.
    pub tx_seq: u32,
}

impl Desc {
    /// The descriptor's bytes.
    pub const fn encode(&self) -> [u8; DESC_BYTES] {
        let (a, s) = (self.aux.to_le_bytes(), self.tx_seq.to_le_bytes());
        [self.kind, self.flags, a[0], a[1], s[0], s[1], s[2], s[3]]
    }

    /// The descriptor at the start of `b`; `None` when `b` is shorter than
    /// one.
    pub fn decode(b: &[u8]) -> Option<Desc> {
        let d = b.get(..DESC_BYTES)?;
        Some(Desc {
            kind: d[0],
            flags: d[1],
            aux: u16::from_le_bytes([d[2], d[3]]),
            tx_seq: u32::from_le_bytes([d[4], d[5], d[6], d[7]]),
        })
    }
}

/// Bits of a [`resource`] that name the queue; the rest is the kernel's generation. A program looks its capability up by the
/// name alone (`SYS_CAP_LOOKUP` compares no more).
pub const NAME_MASK: u32 = 0x000f_ffff;
const QUEUE_BITS: u32 = 12;
const GENERATION_SHIFT: u32 = 20;
/// The generation of an interface whose NIC was replaced too often to tell the holders apart: no capability is valid there.
pub const GENERATION_SPENT: u16 = 0xfff;

/// What names queue `queue` of interface `ifindex` (`eth0` is 1): the queue in bits 0 to 11, the interface in bits 12 to 19.
pub const fn resource(ifindex: u8, queue: u16) -> u32 {
    (ifindex as u32) << QUEUE_BITS | (queue as u32 & ((1 << QUEUE_BITS) - 1))
}

/// `resource` for the `generation`-th NIC the interface has had, in bits 20 to 31: a capability does not carry over to the NIC
/// that takes the place of the one it was granted for.
pub const fn at_generation(resource: u32, generation: u16) -> u32 {
    resource & NAME_MASK | (generation as u32) << GENERATION_SHIFT
}

/// The interface a [`resource`] names.
pub const fn ifindex_of(resource: u32) -> u8 {
    (resource >> QUEUE_BITS) as u8
}

/// The queue a [`resource`] names.
pub const fn queue_of(resource: u32) -> u16 {
    (resource & ((1 << QUEUE_BITS) - 1)) as u16
}

/// The generation [`at_generation`] put in a resource.
pub const fn generation_of(resource: u32) -> u16 {
    (resource >> GENERATION_SHIFT) as u16
}

const _: () = {
    let r = at_generation(resource(u8::MAX, 0xabc), 0x123);
    assert!(ifindex_of(r) == u8::MAX && queue_of(r) == 0xabc && generation_of(r) == 0x123);
    assert!(r & NAME_MASK == resource(u8::MAX, 0xabc) && resource(0, 0xffff) & !NAME_MASK == 0);
};

/// A MAC as the attach replies it: byte `i` in bits `8i..8i+8`.
pub const fn mac_word(mac: [u8; 6]) -> u64 {
    let mut w = 0u64;
    let mut i = 0;
    while i < 6 {
        w |= (mac[i] as u64) << (8 * i);
        i += 1;
    }
    w
}

/// The MAC a [`mac_word`] carries.
pub const fn mac_of_word(w: u64) -> [u8; 6] {
    let mut m = [0u8; 6];
    let mut i = 0;
    while i < 6 {
        m[i] = (w >> (8 * i)) as u8;
        i += 1;
    }
    m
}
