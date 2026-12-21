// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What the measured boot publishes and what a verifier recomputes from the same events: the stage numbers, the markers of the
//! `Rule::MeasuredBoot` records, the public digest of the log and the PCR value a stage's extend leaves.

use crate::dice::{MeasureEvent, HOW_IMAGE_ID, KEY_LEN};
use crate::sha256::{sha256, Sha256};

pub const STAGE_KERNEL: u8 = 1;
pub const STAGE_CONFIG: u8 = 2;
pub const STAGE_TOPOLOGY: u8 = 3;
/// First number of the record that closes a boot: the event count and the log digest follow. Stage records carry their stage number.
pub const CHAIN_RECORD: u64 = 0;
/// Third number of a stage refused because the log is full: above the TPM response codes and the driver's error names (`error_code` in the kernel's `tpm.rs`).
pub const LOG_FULL: u64 = 12 << 32;
/// Third number of a stage refused because the log is sealed.
pub const LOG_SEALED: u64 = 13 << 32;

const DIGEST_LABEL: &[u8] = b"azos-dice log v1";

/// The first eight bytes of a digest, big-endian: what a decision record holds of it.
pub fn digest_prefix(d: &[u8; KEY_LEN]) -> u64 {
    u64::from_be_bytes(d[..8].try_into().unwrap_or([0; 8]))
}

/// Public digest of a measured sequence (stage, measurement and method of each event).
pub fn log_digest(events: &[MeasureEvent]) -> [u8; KEY_LEN] {
    let mut h = Sha256::new();
    h.update(DIGEST_LABEL);
    for e in events {
        h.update(&[e.stage]);
        h.update(&e.digest);
        h.update(&e.how.to_le_bytes());
    }
    h.finalize()
}

/// The value the TPM's SHA-256 bank takes for a stage: the image ID as it is, every other measurement hashed by `PCR_Event`.
pub fn extended(e: &MeasureEvent) -> [u8; KEY_LEN] {
    if e.stage == STAGE_KERNEL && e.how == HOW_IMAGE_ID { e.digest } else { sha256(&e.digest) }
}

/// A PCR that started at zero and took `extended` once.
pub fn pcr_after(extended: &[u8; KEY_LEN]) -> [u8; KEY_LEN] {
    let mut h = Sha256::new();
    h.update(&[0; KEY_LEN]);
    h.update(extended);
    h.finalize()
}
