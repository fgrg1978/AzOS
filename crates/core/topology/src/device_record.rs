// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The device record: this device's id and the lowest `CONFIG.SIG` counter it
//! still accepts.
//!
//! One sector in the reserved tail past the FAT32 volume
//! (`kernel/src/reserved_tail.rs` `DEVICE`), which the USB
//! mass-storage export cannot address. Written from the host by
//! `tools/sign/device_provision.py` (floor 0) and by the kernel each time it accepts
//! a `CONFIG.INI` whose signed counter is above the floor.
//!
//! ```text
//!   0   4   magic "KDEV"
//!   4   1   version 1
//!   5  16   device id
//!   21  8   floor, u64 little-endian (0: no signed CONFIG.INI accepted yet)
//!   29  4   first 4 bytes of SHA-256(bytes 0..29)
//! ```
//!
//! The tag catches a torn or foreign sector, not an attacker: anyone who can
//! write this sector can write a matching tag. What keeps the USB-port
//! attacker out is the sector's position; a card-reader attacker can rewrite
//! it (only a hardware counter closes that).

use azos_crypto::sha256::sha256;

/// Bytes of a device id.
pub const DEVICE_ID_LEN: usize = 16;
/// Meaningful bytes of a record; the rest of the sector is zero.
pub const DEVICE_RECORD_LEN: usize = 4 + 1 + DEVICE_ID_LEN + 8 + 4;
const MAGIC: [u8; 4] = *b"KDEV";
const VERSION: u8 = 1;
const BODY: usize = DEVICE_RECORD_LEN - 4;

/// A decoded device record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceRecord {
    /// The id a `CONFIG.SIG` v2 must name.
    pub device_id: [u8; DEVICE_ID_LEN],
    /// The lowest counter accepted. 0: no signed `CONFIG.INI` was ever
    /// accepted on this device.
    pub floor: u64,
}

impl DeviceRecord {
    /// The record as it goes on the medium.
    pub fn encode(&self) -> [u8; DEVICE_RECORD_LEN] {
        let mut out = [0u8; DEVICE_RECORD_LEN];
        out[..4].copy_from_slice(&MAGIC);
        out[4] = VERSION;
        out[5..5 + DEVICE_ID_LEN].copy_from_slice(&self.device_id);
        out[5 + DEVICE_ID_LEN..BODY].copy_from_slice(&self.floor.to_le_bytes());
        let tag = sha256(&out[..BODY]);
        out[BODY..].copy_from_slice(&tag[..4]);
        out
    }

    /// Decode a sector: `None` for a wrong magic or version, a short buffer,
    /// or a tag that does not match. An absent record is never read as a
    /// zero id or a zero floor.
    pub fn decode(sector: &[u8]) -> Option<Self> {
        if sector.len() < DEVICE_RECORD_LEN || sector[..4] != MAGIC || sector[4] != VERSION {
            return None;
        }
        let tag = sha256(&sector[..BODY]);
        if sector[BODY..DEVICE_RECORD_LEN] != tag[..4] {
            return None;
        }
        let mut device_id = [0u8; DEVICE_ID_LEN];
        device_id.copy_from_slice(&sector[5..5 + DEVICE_ID_LEN]);
        let mut f = [0u8; 8];
        f.copy_from_slice(&sector[5 + DEVICE_ID_LEN..BODY]);
        Some(Self { device_id, floor: u64::from_le_bytes(f) })
    }
}

// ── The signed topology's counter floor (TOPOSIGN) ─────────────────
//
// A second record, in its own reserved-tail sector (Kconfig
// `TOPOLOGY_FLOOR_SECTOR`, default 3), so the CONFIG.SIG floor above and this
// one move independently and neither format changes:
//
//   0   4   magic "KTPF"
//   4   1   version 1
//   5   8   floor, u64 little-endian (0: no counter-bound topology accepted)
//   13  4   first 4 bytes of SHA-256(bytes 0..13)
//
// Same trust as the device record: the sector is out of the USB export's
// reach; a card-reader attacker can rewrite it.

/// Meaningful bytes of a topology floor record; the rest of the sector is 0.
pub const TOPO_FLOOR_LEN: usize = 4 + 1 + 8 + 4;
const TOPO_MAGIC: [u8; 4] = *b"KTPF";
const TOPO_VERSION: u8 = 1;
const TOPO_BODY: usize = TOPO_FLOOR_LEN - 4;

/// Encode the topology counter floor as it goes on the medium.
pub fn topo_floor_encode(floor: u64) -> [u8; TOPO_FLOOR_LEN] {
    let mut out = [0u8; TOPO_FLOOR_LEN];
    out[..4].copy_from_slice(&TOPO_MAGIC);
    out[4] = TOPO_VERSION;
    out[5..TOPO_BODY].copy_from_slice(&floor.to_le_bytes());
    let tag = sha256(&out[..TOPO_BODY]);
    out[TOPO_BODY..].copy_from_slice(&tag[..4]);
    out
}

/// Decode a topology floor sector: `None` for anything that is not a valid
/// record (an all-zero sector of a fresh image included), which the loader
/// reads as floor 0.
pub fn topo_floor_decode(sector: &[u8]) -> Option<u64> {
    if sector.len() < TOPO_FLOOR_LEN || sector[..4] != TOPO_MAGIC || sector[4] != TOPO_VERSION {
        return None;
    }
    if sector[TOPO_BODY..TOPO_FLOOR_LEN] != sha256(&sector[..TOPO_BODY])[..4] {
        return None;
    }
    let mut f = [0u8; 8];
    f.copy_from_slice(&sector[5..TOPO_BODY]);
    Some(u64::from_le_bytes(f))
}

// ── The boot counter ───────────────────────────────────────────────
//
// How many times this device has booted, kept in the device record's sector
// past the record (the record's own bytes are not touched by it, and it is not
// touched by the record's writers, which go through `device_sector`):
//
//   64  4   magic "KBTC"
//   68  8   count, u64 little-endian
//   76  4   first 4 bytes of SHA-256(bytes 64..76)
//
// It only goes up. The RPC server's boot epoch is it, so a Hello of an older
// boot is refused by comparison. A torn count is not restarted at 1 (below what
// the peers saw, so they would refuse this node until they reboot): the device
// keeps no count from then on, and its peers judge each boot within its own
// epoch. A reflash that clears the sector does restart it, with that cost.

/// Where the boot counter starts in the device record's sector.
pub const BOOT_COUNT_AT: usize = 64;
const BOOT_COUNT_BODY: usize = BOOT_COUNT_AT + 12;
const BOOT_COUNT_END: usize = BOOT_COUNT_BODY + 4;
const BOOT_MAGIC: [u8; 4] = *b"KBTC";

/// The boot count in `sector`, `None` when there is none (a sector of a device
/// that never kept one, or a torn one).
pub fn boot_count_get(sector: &[u8]) -> Option<u64> {
    if sector.len() < BOOT_COUNT_END || sector[BOOT_COUNT_AT..BOOT_COUNT_AT + 4] != BOOT_MAGIC {
        return None;
    }
    if sector[BOOT_COUNT_BODY..BOOT_COUNT_END] != sha256(&sector[BOOT_COUNT_AT..BOOT_COUNT_BODY])[..4] {
        return None;
    }
    let mut c = [0u8; 8];
    c.copy_from_slice(&sector[BOOT_COUNT_AT + 4..BOOT_COUNT_BODY]);
    Some(u64::from_le_bytes(c))
}

/// The count this boot takes from the device sector as read: one past the count
/// kept, or 1 on a sector that never kept one. `None` when the count is torn
/// (the magic is there, the tag does not match) or would overflow.
pub fn next_boot_count(sector: &[u8; 512]) -> Option<u64> {
    match boot_count_get(sector) {
        Some(n) => n.checked_add(1),
        None if sector[BOOT_COUNT_AT..BOOT_COUNT_AT + 4] != BOOT_MAGIC || cfg!(feature = "boot-count-torn-canary") => Some(1),
        None => None,
    }
}

/// Write `count` into `sector` and nothing else of it.
pub fn boot_count_put(sector: &mut [u8], count: u64) {
    sector[BOOT_COUNT_AT..BOOT_COUNT_AT + 4].copy_from_slice(&BOOT_MAGIC);
    sector[BOOT_COUNT_AT + 4..BOOT_COUNT_BODY].copy_from_slice(&count.to_le_bytes());
    let tag = sha256(&sector[BOOT_COUNT_AT..BOOT_COUNT_BODY]);
    sector[BOOT_COUNT_BODY..BOOT_COUNT_END].copy_from_slice(&tag[..4]);
}

/// The device sector as it goes on the medium: `old` (what the sector holds
/// now, or zeros) with the record `rec` written over its first bytes, the boot
/// counter and the rest left as they were.
pub fn device_sector(old: &[u8; 512], rec: &DeviceRecord) -> [u8; 512] {
    let mut out = if cfg!(feature = "boot-count-wipe-canary") { [0u8; 512] } else { *old };
    out[..DEVICE_RECORD_LEN].copy_from_slice(&rec.encode());
    out
}

/// The device sector to write for the record `rec`, from the sector as read
/// (`None`: the read failed). `None` without one: the write is refused rather
/// than rebuild the sector from zeros, which would clear the boot count.
pub fn floor_sector(old: Option<&[u8; 512]>, rec: &DeviceRecord) -> Option<[u8; 512]> {
    match old {
        Some(old) => Some(device_sector(old, rec)),
        None if cfg!(feature = "floor-write-blind-canary") => Some(device_sector(&[0u8; 512], rec)),
        None => None,
    }
}

/// The sector with the boot count `count`, the rest as in `old`.
pub fn bump_boot_count(old: &[u8; 512], count: u64) -> [u8; 512] {
    let mut out = *old;
    boot_count_put(&mut out, count);
    out
}
