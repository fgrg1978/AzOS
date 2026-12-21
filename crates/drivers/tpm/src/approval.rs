// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! KERN_<slot>.TPL carries the P-256 signature over the release policy hash.

use crate::Error;

pub const MAGIC: [u8; 4] = *b"TPOL";
pub const VERSION: u16 = 1;
pub const BYTES: usize = 4 + 2 + 2 + 4 + 32 + 64;
/// The epoch of an approval with no floor condition.
pub const NO_EPOCH: u32 = u32::MAX;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Approval {
    pub epoch: u32,
    pub image_id: [u8; 32],
    pub signature: [u8; 64],
}

impl Approval {
    pub fn parse(b: &[u8]) -> Result<Approval, Error> {
        let b: &[u8; BYTES] = b.try_into().map_err(|_| Error::Malformed)?;
        let u16_at = |i: usize| u16::from_le_bytes([b[i], b[i + 1]]);
        if b[..4] != MAGIC || u16_at(4) != VERSION || u16_at(6) != 0 {
            return Err(Error::Malformed);
        }
        let epoch = u32::from_le_bytes([b[8], b[9], b[10], b[11]]);
        if epoch != NO_EPOCH && epoch > crate::tpm::FLOOR_MAX {
            return Err(Error::BadApproval);
        }
        Ok(Self { epoch, image_id: b[12..44].try_into().unwrap(), signature: b[44..].try_into().unwrap() })
    }

    pub fn to_bytes(&self) -> [u8; BYTES] {
        let mut b = [0u8; BYTES];
        b[..4].copy_from_slice(&MAGIC);
        b[4..6].copy_from_slice(&VERSION.to_le_bytes());
        b[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        b[12..44].copy_from_slice(&self.image_id);
        b[44..].copy_from_slice(&self.signature);
        b
    }

    /// The floor condition the approved policy carries, if any.
    pub fn floor_epoch(&self) -> Option<u32> {
        (self.epoch != NO_EPOCH).then_some(self.epoch)
    }
}
