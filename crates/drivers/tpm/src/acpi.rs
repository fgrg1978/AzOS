// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The TCG `TPM2` table selects the driver. Without AML to read `_CRS`, TIS uses the fixed PC-client base.
//! CRB uses `ControlAreaAddress`, locality registers at control area minus 0x40, and buffer addresses from the control area.

use crate::crb::StartMethod;

/// Physical base of the PC-client TIS window (locality 0).
pub const TIS_DEFAULT_BASE: u64 = 0xFED4_0000;

const SIG: &[u8; 4] = b"TPM2";
const HEADER: usize = 36;
const MIN_LEN: usize = 52;
/// A table with the firmware's event log: LAML (u32) at 64, LASA (u64) at 68.
const WITH_LOG: usize = 76;

/// CRB, started through ACPI (the TCG ACPI table's "ACPI start method").
pub const START_METHOD_ACPI: u32 = 2;
/// TCG start method for the memory-mapped TIS/FIFO interface.
pub const START_METHOD_MMIO: u32 = 6;
/// TCG start method for CRB with the command started by CTRL_START.
pub const START_METHOD_CRB: u32 = 7;
/// TCG start method for CRB with the command started through ACPI.
pub const START_METHOD_CRB_ACPI: u32 = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tpm2Error {
    /// Input is shorter than the fixed fields, or the declared length falls outside the supplied bytes.
    Short,
    Signature,
    /// The bytes in the declared ACPI table length must sum to zero modulo 256.
    Checksum,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tpm2Table {
    pub revision: u8,
    pub platform_class: u16,
    pub control_area: u64,
    pub start_method: u32,
    /// Address and length of the memory the firmware logs its measurements in.
    pub log: Option<(u64, u32)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Interface {
    /// TIS/FIFO interface at this physical MMIO base.
    Tis { base: u64 },
    /// `control_area` is the physical CRB control area. `start` selects the command-start mechanism.
    Crb { control_area: u64, start: StartMethod },
    Unsupported(u32),
}

impl Tpm2Table {
    /// After the 36-byte ACPI header, read PlatformClass (u16), skip two reserved bytes,
    /// then read ControlAreaAddress (u64) and StartMethod (u32). Of what follows, only the log area is read.
    pub fn parse(t: &[u8]) -> Result<Tpm2Table, Tpm2Error> {
        if t.len() < MIN_LEN {
            return Err(Tpm2Error::Short);
        }
        if &t[0..4] != SIG {
            return Err(Tpm2Error::Signature);
        }
        let len = u32::from_le_bytes([t[4], t[5], t[6], t[7]]) as usize;
        if len < MIN_LEN || len > t.len() {
            return Err(Tpm2Error::Short);
        }
        if t[..len].iter().fold(0u8, |a, b| a.wrapping_add(*b)) != 0 {
            return Err(Tpm2Error::Checksum);
        }
        let u64_at = |o: usize| {
            let mut b = [0u8; 8];
            b.copy_from_slice(&t[o..o + 8]);
            u64::from_le_bytes(b)
        };
        let log = (len >= WITH_LOG)
            .then(|| (u64_at(68), u32::from_le_bytes([t[64], t[65], t[66], t[67]])))
            .filter(|&(base, bytes)| base != 0 && bytes != 0 && base.checked_add(u64::from(bytes)).is_some());
        Ok(Tpm2Table {
            revision: t[8],
            platform_class: u16::from_le_bytes([t[HEADER], t[HEADER + 1]]),
            control_area: u64_at(HEADER + 4),
            start_method: u32::from_le_bytes([t[48], t[49], t[50], t[51]]),
            log,
        })
    }

    pub fn interface(&self) -> Interface {
        match self.start_method {
            START_METHOD_MMIO => Interface::Tis { base: TIS_DEFAULT_BASE },
            START_METHOD_CRB => Interface::Crb { control_area: self.control_area, start: StartMethod::Crb },
            START_METHOD_ACPI | START_METHOD_CRB_ACPI => {
                Interface::Crb { control_area: self.control_area, start: StartMethod::Acpi }
            }
            m => Interface::Unsupported(m),
        }
    }
}
