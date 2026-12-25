// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! KERN_<slot>.TPL carries two P-256 signatures by the release key: one over the release policy hash, which the TPM
//! turns into the root's PolicyAuthorize ticket, and one over the boot code the release may start from: the
//! Authenticode SHA-256 digests the firmware extends into PCR 4 for the loaders of this image.

use crate::policy::Digest;
use crate::Error;

pub const MAGIC: [u8; 4] = *b"TPOL";
pub const VERSION: u16 = 2;
/// The most loader digests one approval signs: shim, a boot manager and a stub fit with room to spare.
pub const BOOT_CODE_MAX: usize = 8;
pub const HEAD_BYTES: usize = 4 + 2 + 2 + 4 + 32 + 64 + 64;
pub const MAX_BYTES: usize = HEAD_BYTES + 32 * BOOT_CODE_MAX;
/// The epoch of an approval with no floor condition.
pub const NO_EPOCH: u32 = u32::MAX;
pub const BOOT_CODE_REF: &[u8] = b"azos/boot-code/v1\0";
pub const BOOT_CODE_MESSAGE_MAX: usize = BOOT_CODE_REF.len() + 4 + 32 + 2 + 32 * BOOT_CODE_MAX;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Approval {
    pub epoch: u32,
    pub image_id: [u8; 32],
    pub signature: [u8; 64],
    pub boot_code_signature: [u8; 64],
    boot_code: [Digest; BOOT_CODE_MAX],
    n_boot_code: usize,
}

impl Approval {
    /// `boot_code` holds 1 to [`BOOT_CODE_MAX`] digests.
    pub fn new(epoch: u32, image_id: [u8; 32], boot_code: &[Digest]) -> Result<Approval, Error> {
        if boot_code.is_empty() || boot_code.len() > BOOT_CODE_MAX {
            return Err(Error::BadArgument);
        }
        let mut list = [[0; 32]; BOOT_CODE_MAX];
        list[..boot_code.len()].copy_from_slice(boot_code);
        Ok(Self { epoch, image_id, signature: [0; 64], boot_code_signature: [0; 64], boot_code: list,
                  n_boot_code: boot_code.len() })
    }

    /// Exactly one record: a shorter or longer `b` is refused, as is a version other than [`VERSION`].
    pub fn parse(b: &[u8]) -> Result<Approval, Error> {
        if b.len() < HEAD_BYTES {
            return Err(Error::Malformed);
        }
        let u16_at = |i: usize| u16::from_le_bytes([b[i], b[i + 1]]);
        let n = usize::from(u16_at(6));
        if b[..4] != MAGIC || u16_at(4) != VERSION || n == 0 || n > BOOT_CODE_MAX || b.len() != HEAD_BYTES + 32 * n {
            return Err(Error::Malformed);
        }
        let epoch = u32::from_le_bytes([b[8], b[9], b[10], b[11]]);
        if epoch != NO_EPOCH && epoch > crate::tpm::FLOOR_BITS {
            return Err(Error::BadApproval);
        }
        let mut list = [[0; 32]; BOOT_CODE_MAX];
        for (d, chunk) in list.iter_mut().zip(b[HEAD_BYTES..].chunks_exact(32)) {
            d.copy_from_slice(chunk);
        }
        Ok(Self { epoch, image_id: b[12..44].try_into().unwrap(), signature: b[44..108].try_into().unwrap(),
                  boot_code_signature: b[108..172].try_into().unwrap(), boot_code: list, n_boot_code: n })
    }

    /// The record's bytes are `to_bytes()[..wire_len()]`.
    pub fn wire_len(&self) -> usize {
        HEAD_BYTES + 32 * self.n_boot_code
    }

    pub fn to_bytes(&self) -> [u8; MAX_BYTES] {
        let mut b = [0u8; MAX_BYTES];
        b[..4].copy_from_slice(&MAGIC);
        b[4..6].copy_from_slice(&VERSION.to_le_bytes());
        b[6..8].copy_from_slice(&(self.n_boot_code as u16).to_le_bytes());
        b[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        b[12..44].copy_from_slice(&self.image_id);
        b[44..108].copy_from_slice(&self.signature);
        b[108..172].copy_from_slice(&self.boot_code_signature);
        for (chunk, d) in b[HEAD_BYTES..].chunks_exact_mut(32).zip(self.boot_code()) {
            chunk.copy_from_slice(d);
        }
        b
    }

    /// The floor condition the approved policy carries, if any.
    pub fn floor_epoch(&self) -> Option<u32> {
        (self.epoch != NO_EPOCH).then_some(self.epoch)
    }

    /// The loader digests this release is signed to start from.
    pub fn boot_code(&self) -> &[Digest] {
        &self.boot_code[..self.n_boot_code]
    }

    /// What `boot_code_signature` signs, up to the length returned: the reference, the epoch, the image and the list,
    /// so a list cannot be moved to another release.
    pub fn boot_code_message(&self) -> ([u8; BOOT_CODE_MESSAGE_MAX], usize) {
        let mut m = [0u8; BOOT_CODE_MESSAGE_MAX];
        let mut n = 0;
        let (epoch, count) = (self.epoch.to_le_bytes(), (self.n_boot_code as u16).to_le_bytes());
        let parts: [&[u8]; 4] = [BOOT_CODE_REF, &epoch, &self.image_id, &count];
        for part in parts.into_iter().chain(self.boot_code().iter().map(|d| &d[..])) {
            m[n..n + part.len()].copy_from_slice(part);
            n += part.len();
        }
        (m, n)
    }

    pub fn boot_code_digest(&self) -> Digest {
        let (m, n) = self.boot_code_message();
        azos_crypto::sha256::sha256(&m[..n])
    }

    /// Every digest the firmware's log put into PCR 4 is either signed here or one of the specification's fixed
    /// markers, and at least one signed digest is there. Code that ran can extend a signed digest after its own, so
    /// finding the signed one is not enough: an unknown digest anywhere refuses.
    pub fn admits_boot_code(&self, logged: &[Digest]) -> bool {
        let markers = crate::eventlog::boot_code_markers();
        let signed = |d: &Digest| self.boot_code().contains(d);
        logged.iter().any(signed) && logged.iter().all(|d| signed(d) || markers.contains(d))
    }
}
