// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! ESC register map: FMMU and sync manager records (ETG.1000.4 section 6).

/// Type, revision, and build. 6 bytes.
pub const TYPE: u16 = 0x0000;
/// Station address the master sets. 16 bit, matched by FPxx.
pub const STATION_ADDR: u16 = 0x0010;
pub const DL_STATUS: u16 = 0x0110;
/// Requested state in bits 0..3, error acknowledge in bit 4.
pub const AL_CONTROL: u16 = 0x0120;
/// Current state in bits 0..3, error indication in bit 4.
pub const AL_STATUS: u16 = 0x0130;
pub const AL_STATUS_CODE: u16 = 0x0134;

/// Latched when a BWR to this address passes. 32 bit.
pub const RX_TIME_P0: u16 = 0x0900;
/// Latched together with port 0. 32 bit.
pub const RX_TIME_P1: u16 = 0x0904;
/// What the DC unit reads as now. 64 bit.
pub const SYS_TIME: u16 = 0x0910;
/// Latched with port 0. 64 bit.
pub const RX_TIME_PU: u16 = 0x0918;
/// System time = local time + this. 64 bit.
pub const SYS_TIME_OFFSET: u16 = 0x0920;
/// Propagation delay from the reference clock. 32 bit.
pub const SYS_TIME_DELAY: u16 = 0x0928;

pub const FMMU_BASE: u16 = 0x0600;
pub const FMMU_LEN: usize = 16;
pub const SM_BASE: u16 = 0x0800;
pub const SM_LEN: usize = 8;
/// Sync manager buffers live from here on.
pub const PDRAM_BASE: u16 = 0x1000;

pub const fn fmmu_addr(n: u8) -> u16 {
    FMMU_BASE + (n as u16) * FMMU_LEN as u16
}

pub const fn sm_addr(n: u8) -> u16 {
    SM_BASE + (n as u16) * SM_LEN as u16
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FmmuDir {
    /// Slave memory into the logical image (slave inputs).
    Read = 1,
    /// Logical image into slave memory (slave outputs).
    Write = 2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fmmu {
    pub logical_start: u32,
    pub len: u16,
    pub logical_start_bit: u8,
    pub logical_stop_bit: u8,
    pub phys_start: u16,
    pub phys_start_bit: u8,
    pub dir: FmmuDir,
    pub enabled: bool,
}

impl Fmmu {
    pub fn new(dir: FmmuDir, logical_start: u32, len: u16, phys_start: u16) -> Fmmu {
        Fmmu {
            logical_start,
            len,
            logical_start_bit: 0,
            logical_stop_bit: 7,
            phys_start,
            phys_start_bit: 0,
            dir,
            enabled: true,
        }
    }

    pub fn encode(&self) -> [u8; FMMU_LEN] {
        let mut b = [0u8; FMMU_LEN];
        b[0..4].copy_from_slice(&self.logical_start.to_le_bytes());
        b[4..6].copy_from_slice(&self.len.to_le_bytes());
        b[6] = self.logical_start_bit;
        b[7] = self.logical_stop_bit;
        b[8..10].copy_from_slice(&self.phys_start.to_le_bytes());
        b[10] = self.phys_start_bit;
        b[11] = self.dir as u8;
        b[12] = u8::from(self.enabled);
        b
    }

    pub fn decode(b: &[u8; FMMU_LEN]) -> Option<Fmmu> {
        let dir = match b[11] & 0x03 {
            1 => FmmuDir::Read,
            2 => FmmuDir::Write,
            _ => return None,
        };
        Some(Fmmu {
            logical_start: u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            len: u16::from_le_bytes([b[4], b[5]]),
            logical_start_bit: b[6] & 0x07,
            logical_stop_bit: b[7] & 0x07,
            phys_start: u16::from_le_bytes([b[8], b[9]]),
            phys_start_bit: b[10] & 0x07,
            dir,
            enabled: b[12] & 1 != 0,
        })
    }

    pub fn byte_aligned(&self) -> bool {
        self.logical_start_bit == 0 && self.logical_stop_bit == 7 && self.phys_start_bit == 0
    }
}

/// Bits 0..1 mode, 2..3 direction, 5 ECAT event, 6 PDI event.
/// Bit 7 (watchdog trigger) is left to the caller.
pub mod sm_control {
    /// Mailbox, written by the master, ECAT event enabled.
    pub const MAILBOX_OUT: u8 = 0x26;
    /// Mailbox, read by the master, ECAT event enabled.
    pub const MAILBOX_IN: u8 = 0x22;
    /// Three-buffer process data written by the master.
    pub const PROCESS_OUT: u8 = 0x64;
    /// Three-buffer process data read by the master.
    pub const PROCESS_IN: u8 = 0x20;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyncManager {
    pub phys_start: u16,
    pub len: u16,
    pub control: u8,
    pub enabled: bool,
}

impl SyncManager {
    pub fn new(phys_start: u16, len: u16, control: u8) -> SyncManager {
        SyncManager { phys_start, len, control, enabled: true }
    }

    /// Status byte is read only. PDI control stays 0 (PDI does not deactivate it).
    pub fn encode(&self) -> [u8; SM_LEN] {
        let mut b = [0u8; SM_LEN];
        b[0..2].copy_from_slice(&self.phys_start.to_le_bytes());
        b[2..4].copy_from_slice(&self.len.to_le_bytes());
        b[4] = self.control;
        b[6] = u8::from(self.enabled);
        b
    }

    pub fn decode(b: &[u8; SM_LEN]) -> SyncManager {
        SyncManager {
            phys_start: u16::from_le_bytes([b[0], b[1]]),
            len: u16::from_le_bytes([b[2], b[3]]),
            control: b[4],
            enabled: b[6] & 1 != 0,
        }
    }
}
