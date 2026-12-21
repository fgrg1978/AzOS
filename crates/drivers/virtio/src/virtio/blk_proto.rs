// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Virtio-blk request types, feature bits, and queue arithmetic (virtio 1.2, section 5.2).

use azos_drv_api::block::HwStatus;
use azos_virtio_proto::blk as wire;

pub const OP_DATA: u8 = 0;
pub const OP_FLUSH: u8 = 1;
pub const OP_DISCARD: u8 = 2;

/// Wall-clock budget (500 ms), not a spin count. It bounds a dead device: one reset per boot (`azos_drv_api::recovery`), then the driver latches dead.
pub const BLK_TIMEOUT_US: u64 = 500_000;

/// For a command whose time scales with device state, not with one request.
pub const BLK_LONG_TIMEOUT_US: u64 = 4 * BLK_TIMEOUT_US;

/// Flush writes the whole volatile cache. Discard can erase or remap and is only a hint, so neither may be what kills the driver.
pub const fn budget_us(op: u8) -> u64 {
    match op {
        OP_FLUSH | OP_DISCARD => BLK_LONG_TIMEOUT_US,
        _ => BLK_TIMEOUT_US,
    }
}

pub use azos_virtio_proto::blk::{
    discard_segment, CFG_MAX_DISCARD_SECTORS, CFG_MAX_DISCARD_SEG, CFG_NUM_QUEUES_WORD, DISCARD_SEG_BYTES, S_OK,
    S_UNSUPP, T_DISCARD, T_FLUSH, T_IN, T_OUT,
};

pub const S_PENDING: u8 = 0xFF;
/// Driver-side only, never written by a device: the budget ran out and the device was reset or latched dead.
pub const S_TIMEOUT: u8 = 0xFE;
/// Driver-side only: the device was reset with this command still in it.
pub const S_RESET: u8 = 0xFD;

pub const F_RO: u32 = word0(wire::F_RO);
pub const F_FLUSH: u32 = word0(wire::F_FLUSH);
/// Several request queues; `num_queues` is valid.
pub const F_MQ: u32 = word0(wire::F_MQ);
/// `T_DISCARD` is implemented; the discard limits are valid.
pub const F_DISCARD: u32 = word0(wire::F_DISCARD);

const fn word0(bits: u64) -> u32 {
    azos_virtio_proto::feature::word(bits, 0)
}

pub const fn num_queues_of(word: u32) -> u16 {
    (word >> 16) as u16
}

/// Descriptors a request chain takes at most: header, data or discard segment, status.
pub const DESCS_PER_REQUEST: usize = 3;

/// `num_queues` when `F_MQ` is offered, else 1, capped by `wanted` and `cpus`, and at least 1. A reported 0 still uses queue 0.
pub fn queues_used(mq: bool, num_queues: u16, wanted: usize, cpus: usize) -> usize {
    if !mq {
        return 1;
    }
    (num_queues as usize).min(wanted).min(cpus).max(1)
}

pub fn slots_usable(configured: usize, queues: usize, queue_size: usize) -> usize {
    configured.min(queues * (queue_size / DESCS_PER_REQUEST)).max(1)
}

pub const fn queue_of(tag: usize, queues: usize) -> usize {
    tag % queues
}

/// Own-queue slots first, so two CPUs do not share a ring while one of their slots is free.
pub const fn tag_preferred(tag: usize, queues: usize, pref: usize) -> bool {
    queue_of(tag, queues) == pref
}

pub fn max_discard(offered: bool, max_sectors: u32, max_segments: u32) -> u32 {
    if offered && max_segments >= 1 { max_sectors } else { 0 }
}

/// `S_UNSUPP` fails a data command and means the device has no such command for flush or discard. `S_TIMEOUT` and `S_RESET` are the driver's own marks.
pub fn status_of(data: bool, status: u8) -> HwStatus {
    match status {
        S_OK => HwStatus::Ok,
        S_UNSUPP if !data => HwStatus::Unsupported,
        S_TIMEOUT => HwStatus::Timeout,
        S_RESET => HwStatus::Reset,
        _ => HwStatus::Io,
    }
}

/// A read owes `read_len` data bytes plus the status byte. Short `S_OK` is an I/O error: the unread tail of the staging buffer is stale.
pub fn status_for_written(status: u8, read_len: usize, written: usize) -> u8 {
    if cfg!(feature = "blk-short-len-canary") {
        return status;
    }
    if status == S_OK && written < read_len.saturating_add(1) {
        wire::S_IOERR
    } else {
        status
    }
}
