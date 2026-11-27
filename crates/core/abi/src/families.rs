// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

pub const FLIGHT_OP_ARM: u64 = 1;
pub const FLIGHT_OP_DISARM: u64 = 2;

pub const BEHAVIOR_OP_ENABLE: u64 = 1;
pub const BEHAVIOR_OP_DISABLE: u64 = 2;
pub const BEHAVIOR_OP_STATUS: u64 = 3;
pub const BEHAVIOR_LAYERS: u64 = 4;

pub const CONFIG_OP_GET: u64 = 1;
pub const CONFIG_OP_SET: u64 = 2;
pub const CONFIG_KEY_MAX: u64 = 24;
pub const CONFIG_VAL_MAX: u64 = 48;

/// Bits 0..8 active, 8..16 last good, 16..32 boot count, 32..40 bad-slot mask.
pub const OTA_OP_STATUS: u64 = 1;
pub const OTA_OP_ROLLBACK: u64 = 2;
pub const OTA_OP_SWITCH: u64 = 3;

pub const fn ota_status_unpack(w: u64) -> (u8, u8, u16, u8) {
    (w as u8, (w >> 8) as u8, (w >> 16) as u16, (w >> 32) as u8)
}

/// `boot_count` saturates at `u16::MAX`.
pub const fn ota_status_pack(active: u8, last_good: u8, boot_count: u32, bad_slots: u8) -> u64 {
    let bc = if boot_count > u16::MAX as u32 { u16::MAX as u64 } else { boot_count as u64 };
    active as u64 | (last_good as u64) << 8 | bc << 16 | (bad_slots as u64) << 32
}
