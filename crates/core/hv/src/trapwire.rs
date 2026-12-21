// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The ring is full once the indexes are [`TRAPS`] apart.

pub const TRAPS: u32 = 64;
pub const TRAP_BYTES: usize = 32;
pub const CPL_BYTES: usize = 16;
pub const TRAP_AT: usize = 0x40;
pub const CPL_AT: usize = TRAP_AT + TRAPS as usize * TRAP_BYTES;
pub const PAGE_BYTES: usize = CPL_AT + TRAPS as usize * CPL_BYTES;
const _: () = assert!(PAGE_BYTES <= 4096);

/// vmmd advances this index when it takes a trap.
pub const TRAP_HEAD: usize = 0x00;
/// The monitor advances this index when it posts a trap.
pub const TRAP_TAIL: usize = 0x04;
/// The monitor advances this index when it takes a completion.
pub const CPL_HEAD: usize = 0x08;
/// vmmd advances this index when it posts an answer.
pub const CPL_TAIL: usize = 0x0c;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Trap {
    pub seq: u32,
    pub vcpu: u8,
    /// A store (else a load).
    pub write: bool,
    /// Bytes accessed: 1, 2, 4 or 8.
    pub len: u8,
    pub gpa: u64,
    /// The value stored (a load: 0).
    pub data: u64,
}

pub mod cpl {
    /// Served; `data` is the loaded value.
    pub const OK: u32 = 0;
    /// No device answers there; a load reads 0 and a store is dropped.
    pub const NO_DEVICE: u32 = 1;
    /// An access size the bus does not decode (not 1, 2, 4 or 8 bytes).
    pub const BAD_ACCESS: u32 = 2;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Completion {
    pub seq: u32,
    pub status: u32,
    pub data: u64,
}

impl Trap {
    pub fn encode(&self) -> [u8; TRAP_BYTES] {
        let mut b = [0u8; TRAP_BYTES];
        b[0..4].copy_from_slice(&self.seq.to_le_bytes());
        b[4] = self.vcpu;
        b[5] = self.write as u8;
        b[6] = self.len;
        b[8..16].copy_from_slice(&self.gpa.to_le_bytes());
        b[16..24].copy_from_slice(&self.data.to_le_bytes());
        b
    }

    pub fn decode(b: &[u8; TRAP_BYTES]) -> Trap {
        Trap {
            seq: u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            vcpu: b[4],
            write: b[5] != 0,
            len: b[6],
            gpa: u64::from_le_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]),
            data: u64::from_le_bytes([b[16], b[17], b[18], b[19], b[20], b[21], b[22], b[23]]),
        }
    }
}

impl Completion {
    pub fn encode(&self) -> [u8; CPL_BYTES] {
        let mut b = [0u8; CPL_BYTES];
        b[0..4].copy_from_slice(&self.seq.to_le_bytes());
        b[4..8].copy_from_slice(&self.status.to_le_bytes());
        b[8..16].copy_from_slice(&self.data.to_le_bytes());
        b
    }

    pub fn decode(b: &[u8; CPL_BYTES]) -> Completion {
        Completion {
            seq: u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            status: u32::from_le_bytes([b[4], b[5], b[6], b[7]]),
            data: u64::from_le_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]),
        }
    }
}
