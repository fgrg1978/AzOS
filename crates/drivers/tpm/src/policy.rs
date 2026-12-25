// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! SHA-256 trial policy for the keystore NV index and the release's rollback floor.

use crate::tpm::{FLOOR_BITS, FLOOR_BYTES, FLOOR_INDEX, FLOOR_POLICY_ATTRS, NV_WRITTEN, PCR_COUNT, UNDELETABLE_ATTRS};
use crate::{wire, Error};
use azos_crypto::sha256::{sha256, Sha256};
pub use azos_crypto::sha256::Digest;

pub const NAME_BYTES: usize = 34;
pub type Name = [u8; NAME_BYTES];
pub const ZERO: Digest = [0; 32];
pub const POLICY_REF: &[u8] = b"azos/keystore-root/v1\0";
pub const KEY_PUBLIC_BYTES: usize = 88;
pub const ROOT_COMMANDS: [u32; 4] = [wire::CC_NV_READ, wire::CC_NV_WRITE, wire::CC_NV_READ_LOCK, wire::CC_NV_WRITE_LOCK];

pub(crate) fn hash(parts: &[&[u8]]) -> Digest {
    let mut h = Sha256::new();
    for part in parts {
        h.update(part);
    }
    h.finalize()
}

pub(crate) fn name(digest: Digest) -> Name {
    let mut name = [0; NAME_BYTES];
    name[..2].copy_from_slice(&wire::ALG_SHA256.to_be_bytes());
    name[2..].copy_from_slice(&digest);
    name
}

/// TPML_PCR_SELECTION for one SHA-256 bank.
pub fn selection(pcrs: u32) -> Result<[u8; 10], Error> {
    if pcrs == 0 || pcrs >> PCR_COUNT != 0 {
        return Err(Error::BadArgument);
    }
    let [a, b, c, _] = pcrs.to_le_bytes();
    let [hi, lo] = wire::ALG_SHA256.to_be_bytes();
    Ok([0, 0, 0, 1, hi, lo, 3, a, b, c])
}

pub fn pcr_values<'a>(values: impl IntoIterator<Item = &'a Digest>) -> Digest {
    let mut h = Sha256::new();
    for value in values {
        h.update(value);
    }
    h.finalize()
}

pub fn pcr(old: &Digest, pcrs: u32, values: &Digest) -> Result<Digest, Error> {
    Ok(hash(&[old, &wire::CC_POLICY_PCR.to_be_bytes(), &selection(pcrs)?, values]))
}

pub fn authorize(key: &Name) -> Digest {
    let reset = hash(&[&ZERO, &wire::CC_POLICY_AUTHORIZE.to_be_bytes(), key]);
    hash(&[&reset, POLICY_REF])
}

pub fn approval_hash(approved: &Digest) -> Digest {
    hash(&[approved, POLICY_REF])
}

/// TPMT_PUBLIC for an external ECDSA/SHA-256 verification key, including both TPM2B coordinates.
pub fn key_public(key: &[u8; 64]) -> [u8; KEY_PUBLIC_BYTES] {
    let mut public = [0; KEY_PUBLIC_BYTES];
    public[..2].copy_from_slice(&wire::ALG_ECC.to_be_bytes());
    public[2..4].copy_from_slice(&wire::ALG_SHA256.to_be_bytes());
    public[4..8].copy_from_slice(&(1u32 << 18).to_be_bytes()); // TPMA_OBJECT_SIGN_ENCRYPT
    let params = [0, wire::ALG_NULL, wire::ALG_ECDSA, wire::ALG_SHA256, wire::ECC_NIST_P256, wire::ALG_NULL, 32];
    for (field, value) in public[8..22].chunks_exact_mut(2).zip(params) {
        field.copy_from_slice(&value.to_be_bytes());
    }
    public[22..54].copy_from_slice(&key[..32]);
    public[54..56].copy_from_slice(&32u16.to_be_bytes());
    public[56..].copy_from_slice(&key[32..]);
    public
}

pub fn key_name(key: &[u8; 64]) -> Name {
    name(sha256(&key_public(key)))
}

pub fn nv_name(index: u32, attrs: u32, policy: &[u8], size: u16) -> Name {
    name(hash(&[&index.to_be_bytes(), &wire::ALG_SHA256.to_be_bytes(), &attrs.to_be_bytes(),
        &(policy.len() as u16).to_be_bytes(), policy, &size.to_be_bytes()]))
}

pub fn floor_names(key: &Name, written: bool) -> [Name; 2] {
    let attrs = FLOOR_POLICY_ATTRS | if written { NV_WRITTEN } else { 0 };
    [0, UNDELETABLE_ATTRS].map(|extra| nv_name(FLOOR_INDEX, attrs | extra, &authorize(key), FLOOR_BYTES))
}

pub fn floor_bits(epoch: u32) -> u64 {
    epoch.checked_sub(1).and_then(|bit| 1u64.checked_shl(bit)).unwrap_or(0)
}

pub fn floor_operand(epoch: u32) -> [u8; 8] {
    1u64.checked_shl(epoch).map_or(u64::MAX, |bit| bit - 1).to_be_bytes()
}

pub fn nv(old: &Digest, operand: &[u8], offset: u16, op: u16, index: &Name) -> Digest {
    let args = hash(&[operand, &offset.to_be_bytes(), &op.to_be_bytes()]);
    hash(&[old, &wire::CC_POLICY_NV.to_be_bytes(), &args, index])
}

pub fn command_code(old: &Digest, cc: u32) -> Digest {
    hash(&[old, &wire::CC_POLICY_COMMAND_CODE.to_be_bytes(), &cc.to_be_bytes()])
}

/// The policy of a bound NV index: its one command, then the board PCRs `mask` at `values`.
pub fn bound(cc: u32, mask: u32, values: &Digest) -> Result<Digest, Error> {
    pcr(&command_code(&ZERO, cc), mask, values)
}

pub fn or(branches: &[Digest]) -> Digest {
    let mut h = Sha256::new();
    h.update(&ZERO);
    h.update(&wire::CC_POLICY_OR.to_be_bytes());
    for branch in branches {
        h.update(branch);
    }
    h.finalize()
}

pub fn set_bits_cp_hash(index: &Name, bits: u64) -> Digest {
    hash(&[&wire::CC_NV_SET_BITS.to_be_bytes(), index, index, &bits.to_be_bytes()])
}

pub fn cp_branch(stage: &Digest, cp_hash: &Digest) -> Digest {
    hash(&[stage, &wire::CC_POLICY_CP_HASH.to_be_bytes(), cp_hash])
}

pub fn floor_branches(stage: &Digest, epoch: u32, key: &Name) -> [Digest; 2] {
    floor_names(key, true).map(|name| nv(stage, &floor_operand(epoch), 0, wire::EO_UNSIGNED_LE, &name))
}

/// Root commands require a written floor at or below the release epoch. A floor write may
/// set just this release's bit, or initialize an unwritten index to zero.
pub fn approved_branches(stage: &Digest, epoch: u32, key: &Name) -> [Digest; 8] {
    let checked = or(&floor_branches(stage, epoch, key));
    let mut branches = [ZERO; 8];
    for (branch, cc) in branches.iter_mut().zip(ROOT_COMMANDS) {
        *branch = command_code(&checked, cc);
    }
    let written = floor_names(key, true).map(|name| (name, floor_bits(epoch)));
    let unwritten = floor_names(key, false).map(|name| (name, 0));
    for (branch, (name, bits)) in branches[4..].iter_mut().zip(written.into_iter().chain(unwritten)) {
        *branch = cp_branch(stage, &set_bits_cp_hash(&name, bits));
    }
    branches
}

/// The kernel extends the SHA-256 bank directly with the image ID.
pub fn stage_value(image: &Digest) -> Digest {
    hash(&[&ZERO, image])
}

pub fn stage(kernel_pcr: u8, image: &Digest) -> Result<Digest, Error> {
    if kernel_pcr >= PCR_COUNT {
        return Err(Error::BadArgument);
    }
    pcr(&ZERO, 1 << kernel_pcr, &pcr_values([&stage_value(image)]))
}

pub fn approved(kernel_pcr: u8, image: &Digest, epoch: Option<u32>, key: &Name) -> Result<Digest, Error> {
    let stage = stage(kernel_pcr, image)?;
    match epoch {
        None => Ok(stage),
        Some(e) if e <= FLOOR_BITS => Ok(or(&approved_branches(&stage, e, key))),
        _ => Err(Error::BadApproval),
    }
}

/// Board PCRs in ascending order, independent of the signed kernel stage.
pub fn root(key: Option<&Name>, pcrs: u32, values: &[Digest]) -> Result<Digest, Error> {
    if values.len() != pcrs.count_ones() as usize || values.iter().all(|v| *v == ZERO || *v == [0xff; 32]) {
        return Err(Error::BadArgument);
    }
    pcr(&key.map_or(ZERO, authorize), pcrs, &pcr_values(values))
}
