// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! USB MSC Bulk-Only Transport (BBB). The host sends a 31-byte CBW, then optional data whose length is in the CBW, then the device sends a 13-byte CSW.
//! `bCBWCBLength` bounds the SCSI CDB to 1–16 bytes. The rest of the 16-byte block is reserved.

/// bInterfaceClass: Mass Storage.
pub const INTERFACE_CLASS: u8 = 0x08;
/// bInterfaceSubClass: SCSI transparent command set.
pub const INTERFACE_SUBCLASS_SCSI: u8 = 0x06;
/// bInterfaceProtocol: Bulk-Only Transport.
pub const INTERFACE_PROTOCOL_BBB: u8 = 0x50;
/// bInterfaceProtocol: USB Attached SCSI, a different transport (streams, command and status pipes, not BBB).
pub const INTERFACE_PROTOCOL_UAS: u8 = 0x62;

/// CBW signature: ASCII "USBC", little-endian.
pub const CBW_SIGNATURE: u32 = 0x4342_5355;
/// CSW signature: ASCII "USBS", little-endian.
pub const CSW_SIGNATURE: u32 = 0x5342_5355;

/// bCBWFlags bit 7: 0 = data-OUT (host→device), 1 = data-IN.
pub const CBW_DIR_OUT: u8 = 0x00;
pub const CBW_DIR_IN:  u8 = 0x80;

/// bCSWStatus values (USB MSC BBB §5.2 Table 5.3).
pub const CSW_STATUS_OK:          u8 = 0x00;
pub const CSW_STATUS_FAIL:        u8 = 0x01;
pub const CSW_STATUS_PHASE_ERROR: u8 = 0x02;

/// Bulk-Only Mass Storage Reset (BBB §3.1): host to interface, wValue 0, wIndex the interface, no data.
/// First step of Reset Recovery (§5.3.4), before CLEAR_FEATURE(ENDPOINT_HALT) on bulk-IN and then bulk-OUT.
pub const REQ_BULK_ONLY_RESET: u8 = 0xFF;
/// Get Max LUN (BBB §3.2): one byte, the last logical unit. A device with one unit may stall it.
pub const REQ_GET_MAX_LUN: u8 = 0xFE;
/// The last LUN a CBW can name.
pub const MAX_LUN: u8 = 15;

pub const CBW_CDB_MAX_LEN: usize = 16;
pub const CBW_TOTAL_LEN:   usize = 31;
pub const CSW_TOTAL_LEN:   usize = 13;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cbw {
    pub tag:               u32,
    pub data_transfer_len: u32,
    pub flags:             u8,
    pub lun:               u8,     // logical unit (0 for single-LUN)
    pub cdb_len:           u8,
    pub cdb:               [u8; CBW_CDB_MAX_LEN],
}

impl Cbw {
    /// `None` on a bad signature or a short buffer. The caller should STALL the endpoints and wait for reset recovery (BBB §6.6.1).
    /// Each `try_into().unwrap()` takes a 4-byte slice of `buf`. The `CBW_TOTAL_LEN` guard makes that slice in range, so the conversion cannot fail.
    pub fn parse(buf: &[u8]) -> Option<Self> {
        if buf.len() < CBW_TOTAL_LEN {
            return None;
        }
        let sig = u32::from_le_bytes(buf[0..4].try_into().unwrap());
        if sig != CBW_SIGNATURE {
            return None;
        }
        let cdb_len_raw = buf[14];
        if cdb_len_raw == 0 || (cdb_len_raw as usize) > CBW_CDB_MAX_LEN {
            return None;
        }
        let mut cdb = [0u8; CBW_CDB_MAX_LEN];
        cdb[..CBW_CDB_MAX_LEN].copy_from_slice(&buf[15..15 + CBW_CDB_MAX_LEN]);
        Some(Cbw {
            tag:               u32::from_le_bytes(buf[4..8].try_into().unwrap()),
            data_transfer_len: u32::from_le_bytes(buf[8..12].try_into().unwrap()),
            flags:             buf[12],
            lun:               buf[13] & 0x0F,
            cdb_len:           cdb_len_raw,
            cdb,
        })
    }

    pub const fn direction_is_in(&self) -> bool {
        self.flags & 0x80 != 0
    }

    pub fn encode(&self) -> [u8; CBW_TOTAL_LEN] {
        let mut b = [0u8; CBW_TOTAL_LEN];
        b[0..4].copy_from_slice(&CBW_SIGNATURE.to_le_bytes());
        b[4..8].copy_from_slice(&self.tag.to_le_bytes());
        b[8..12].copy_from_slice(&self.data_transfer_len.to_le_bytes());
        b[12] = self.flags;
        b[13] = self.lun & 0x0F;
        b[14] = self.cdb_len;
        b[15..15 + CBW_CDB_MAX_LEN].copy_from_slice(&self.cdb);
        b
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Csw {
    pub tag:          u32,
    pub data_residue: u32,
    pub status:       u8,
}

impl Csw {
    /// `None` unless `buf` is exactly [`CSW_TOTAL_LEN`] bytes with the right signature.
    /// BBB §6.3 calls anything else an invalid CSW, which only a reset recovers from.
    pub fn parse(buf: &[u8]) -> Option<Csw> {
        if buf.len() != CSW_TOTAL_LEN || u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) != CSW_SIGNATURE {
            return None;
        }
        Some(Csw {
            tag: u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]),
            data_residue: u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]),
            status: buf[12],
        })
    }

    pub const fn new(tag: u32, data_residue: u32, status: u8) -> Self {
        Self { tag, data_residue, status }
    }

    pub const fn encode(self) -> [u8; CSW_TOTAL_LEN] {
        let sig = CSW_SIGNATURE;
        let tag = self.tag;
        let res = self.data_residue;
        [
            (sig      & 0xFF) as u8, (sig >>  8 & 0xFF) as u8,
            (sig >>16 & 0xFF) as u8, (sig >>24 & 0xFF) as u8,
            (tag      & 0xFF) as u8, (tag >>  8 & 0xFF) as u8,
            (tag >>16 & 0xFF) as u8, (tag >>24 & 0xFF) as u8,
            (res      & 0xFF) as u8, (res >>  8 & 0xFF) as u8,
            (res >>16 & 0xFF) as u8, (res >>24 & 0xFF) as u8,
            self.status,
        ]
    }
}
