// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Virtio 1.2 layouts shared by both ends of the device. Registers and status bits are `u32`. Feature bits are `u64` (`F_VERSION_1` is bit 32).
//! MMIO registers are section 4.2.2, device status section 2.1, device ids section 5, the split virtqueue section 2.7.
#![no_std]
#![forbid(unsafe_code)]

pub mod blk;
pub mod feature;
pub mod net;
pub mod transport;

/// Entries of a queue the driver wants `want` of, has room for `room` of and the device offers `offered` of (`QueueNumMax`): the most
/// all three allow that is a power of two (split ring, section 2.7), since a legacy device need not offer one. `None`: no queue.
pub const fn queue_entries(want: usize, room: usize, offered: u32) -> Option<u16> {
    let most = if (offered as usize) < want { offered as usize } else { want };
    if most == 0 || want > room || want > 1 << 15 {
        return None;
    }
    Some(1 << most.ilog2())
}

/// `MagicValue`: "virt" as a little-endian word.
pub const VIRTIO_MAGIC: u32 = 0x7472_6976;

pub const VIRTIO_MMIO_MAGIC: u32 = 0x000;
pub const VIRTIO_MMIO_VERSION: u32 = 0x004;
pub const VIRTIO_MMIO_DEVICE_ID: u32 = 0x008;
pub const VIRTIO_MMIO_VENDOR_ID: u32 = 0x00c;
pub const VIRTIO_MMIO_DEVICE_FEATURES: u32 = 0x010;
pub const VIRTIO_MMIO_DEVICE_FEATURES_SEL: u32 = 0x014;
pub const VIRTIO_MMIO_DRIVER_FEATURES: u32 = 0x020;
pub const VIRTIO_MMIO_DRIVER_FEATURES_SEL: u32 = 0x024;
/// Legacy (version 1) only.
pub const VIRTIO_MMIO_GUEST_PAGE_SIZE: u32 = 0x028;
pub const VIRTIO_MMIO_QUEUE_SEL: u32 = 0x030;
pub const VIRTIO_MMIO_QUEUE_NUM_MAX: u32 = 0x034;
pub const VIRTIO_MMIO_QUEUE_NUM: u32 = 0x038;
/// Legacy (version 1) only.
pub const VIRTIO_MMIO_QUEUE_ALIGN: u32 = 0x03c;
/// Legacy (version 1) only.
pub const VIRTIO_MMIO_QUEUE_PFN: u32 = 0x040;
/// Modern (version 2) only.
pub const VIRTIO_MMIO_QUEUE_READY: u32 = 0x044;
pub const VIRTIO_MMIO_QUEUE_NOTIFY: u32 = 0x050;
pub const VIRTIO_MMIO_INTERRUPT_STATUS: u32 = 0x060;
pub const VIRTIO_MMIO_INTERRUPT_ACK: u32 = 0x064;
pub const VIRTIO_MMIO_STATUS: u32 = 0x070;
pub const VIRTIO_MMIO_QUEUE_DESC_LOW: u32 = 0x080;
pub const VIRTIO_MMIO_QUEUE_DESC_HIGH: u32 = 0x084;
/// The driver area (the available ring); the specification's `QueueDriverLow`.
pub const VIRTIO_MMIO_QUEUE_AVAIL_LOW: u32 = 0x090;
pub const VIRTIO_MMIO_QUEUE_AVAIL_HIGH: u32 = 0x094;
/// The device area (the used ring); the specification's `QueueDeviceLow`.
pub const VIRTIO_MMIO_QUEUE_USED_LOW: u32 = 0x0a0;
pub const VIRTIO_MMIO_QUEUE_USED_HIGH: u32 = 0x0a4;
pub const VIRTIO_MMIO_CONFIG_GENERATION: u32 = 0x0fc;
pub const VIRTIO_MMIO_CONFIG: u32 = 0x100;

/// `InterruptStatus` bit 0: a used buffer.
pub const VIRTIO_MMIO_INT_VRING: u32 = 1;
/// `InterruptStatus` bit 1: the configuration changed.
pub const VIRTIO_MMIO_INT_CONFIG: u32 = 2;

pub const VIRTIO_STATUS_ACK: u32 = 1;
pub const VIRTIO_STATUS_DRIVER: u32 = 2;
pub const VIRTIO_STATUS_DRIVER_OK: u32 = 4;
pub const VIRTIO_STATUS_FEATURES_OK: u32 = 8;
pub const VIRTIO_STATUS_NEEDS_RESET: u32 = 0x40;
pub const VIRTIO_STATUS_FAILED: u32 = 128;

pub const RESET_WAIT_US: u64 = 100_000;

pub const VIRTIO_DEV_NET: u32 = 1;
pub const VIRTIO_DEV_BLOCK: u32 = 2;
pub const VIRTIO_DEV_CONSOLE: u32 = 3;
pub const VIRTIO_DEV_RNG: u32 = 4;
pub const VIRTIO_DEV_GPU: u32 = 16;
pub const VIRTIO_DEV_INPUT: u32 = 18;
pub const VIRTIO_DEV_SND: u32 = 25;

pub const VIRTQ_DESC_F_NEXT: u16 = 1;
/// The device writes this buffer. Otherwise it only reads it.
pub const VIRTQ_DESC_F_WRITE: u16 = 2;
pub const VIRTQ_DESC_F_INDIRECT: u16 = 4;

/// `avail.flags` bit 0, advisory: the device may still interrupt.
pub const VIRTQ_AVAIL_F_NO_INTERRUPT: u16 = 1;
/// `used.flags` bit 0 (`VRING_USED_F_NO_NOTIFY` on the legacy transport): no doorbell while the device is already processing the queue.
pub const VIRTQ_USED_F_NO_NOTIFY: u16 = 1;

#[repr(C, packed)]
pub struct VirtqDesc {
    pub addr: u64,
    pub len: u32,
    pub flags: u16,
    pub next: u16,
}

#[repr(C, packed)]
pub struct VirtqUsedElem {
    pub id: u32,
    pub len: u32,
}

pub const VIRTQ_DESC_BYTES: u64 = 16;
pub const VIRTQ_DESC_LEN_OFF: u64 = 8;
pub const VIRTQ_DESC_FLAGS_OFF: u64 = 12;
pub const VIRTQ_DESC_NEXT_OFF: u64 = 14;
pub const VIRTQ_AVAIL_IDX_OFF: u64 = 2;
pub const VIRTQ_AVAIL_RING_OFF: u64 = 4;
pub const VIRTQ_USED_IDX_OFF: u64 = 2;
pub const VIRTQ_USED_RING_OFF: u64 = 4;
pub const VIRTQ_USED_ELEM_BYTES: u64 = 8;
pub const VIRTQ_USED_ELEM_LEN_OFF: u64 = 4;

pub const VIRTQ_DESC_ALIGN: u64 = 16;
pub const VIRTQ_AVAIL_ALIGN: u64 = 2;
pub const VIRTQ_USED_ALIGN: u64 = 4;

/// Available-ring bytes for `n` entries, the `used_event` word included.
pub const fn virtq_avail_bytes(n: u64) -> u64 {
    VIRTQ_AVAIL_RING_OFF + 2 * n + 2
}

/// Used-ring bytes for `n` entries, the `avail_event` word included.
pub const fn virtq_used_bytes(n: u64) -> u64 {
    VIRTQ_USED_RING_OFF + VIRTQ_USED_ELEM_BYTES * n + 2
}

const _: () = {
    assert!(core::mem::size_of::<VirtqDesc>() as u64 == VIRTQ_DESC_BYTES);
    assert!(core::mem::offset_of!(VirtqDesc, len) as u64 == VIRTQ_DESC_LEN_OFF);
    assert!(core::mem::offset_of!(VirtqDesc, flags) as u64 == VIRTQ_DESC_FLAGS_OFF);
    assert!(core::mem::offset_of!(VirtqDesc, next) as u64 == VIRTQ_DESC_NEXT_OFF);
    assert!(core::mem::size_of::<VirtqUsedElem>() as u64 == VIRTQ_USED_ELEM_BYTES);
    assert!(core::mem::offset_of!(VirtqUsedElem, len) as u64 == VIRTQ_USED_ELEM_LEN_OFF);
};

/// EVENT_IDX (section 2.7.7.2): did `old -> new` pass `event`? Wrapping `u16` arithmetic.
#[inline(always)]
pub const fn vring_need_event(event: u16, new: u16, old: u16) -> bool {
    new.wrapping_sub(event).wrapping_sub(1) < new.wrapping_sub(old)
}
