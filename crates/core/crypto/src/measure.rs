// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What the measured boot publishes and what a verifier recomputes from the same events: the stage numbers, the markers of the
//! `Rule::MeasuredBoot` records, the public digest of the log and the PCR value a stage's extend leaves.

use crate::dice::{MeasureEvent, HOW_IMAGE_ID, KEY_LEN};
use crate::sha256::{sha256, Sha256};

pub const STAGE_KERNEL: u8 = 1;
pub const STAGE_CONFIG: u8 = 2;
pub const STAGE_TOPOLOGY: u8 = 3;
pub const STAGE_DMA: u8 = 4;
/// Separate MeasuredBoot record. Subject is the posture word, n[1] holds the
/// blocked (low) and pass-through (high) counts, n[2] the count without an IOMMU.
pub const DMA_COUNTS_RECORD: u64 = 0x100;
/// Separate MeasuredBoot record: the device tree of the boot. n[1] is the first bytes of the digest of the hardware it
/// describes, n[2] is 1 when the image carried it and 0 when the firmware did; refused, n[2] is the `MergeFault`. It is no link
/// of the chain: it names the board, not the software.
pub const DEVICE_TREE_RECORD: u64 = 0x102;

/// Separate MeasuredBoot record of the firmware's own log. Admitted: the log replays to PCRs 0 to 7; the subject
/// counts PCR 4's measurements, n[1] is the prefix of its value, n[2] the events. Refused: the subject is the PCR that differs,
/// or all ones for a log that is empty (n[2] 0), too long to read (its length) or does not parse (the error).
pub const FIRMWARE_LOG_RECORD: u64 = 0x101;

// A verifier tells the records apart by this number alone.
const _: () = assert!(DMA_COUNTS_RECORD != FIRMWARE_LOG_RECORD && DEVICE_TREE_RECORD != FIRMWARE_LOG_RECORD && DEVICE_TREE_RECORD != DMA_COUNTS_RECORD);

#[derive(Default, Clone, Copy)]
pub struct DmaCounts {
    pub blocked: u32,
    pub passed: u32,
    pub without_iommu: u32,
    /// Enumeration dropped a function or its attachment could not be confirmed.
    pub incomplete: bool,
}

impl DmaCounts {
    pub fn record(self) -> [u64; 3] {
        [DMA_COUNTS_RECORD, u64::from(self.blocked) | (u64::from(self.passed) << 32), u64::from(self.without_iommu)]
    }

    /// The sealing CDI may depend on the build policy, never on this boot's peripherals.
    pub fn measurement(self, fail_closed: bool, bypass: bool, ring3_without_iommu: bool) -> MeasureEvent {
        let word = fail_closed as u8 | ((bypass as u8) << 1) | ((ring3_without_iommu as u8) << 2);
        let digest = sha256(&[word]);
        #[cfg(feature = "measure-counts-in-seal-canary")]
        let digest = {
            let mut h = Sha256::new();
            h.update(&digest);
            for count in self.record() {
                h.update(&count.to_le_bytes());
            }
            h.finalize()
        };
        MeasureEvent { stage: STAGE_DMA, digest, how: u64::from(word) }
    }
}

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
    pcr_extended(&[0; KEY_LEN], extended)
}

/// The TCG separator event (`EV_SEPARATOR`): what closes a PCR once its measurements are in.
pub const SEPARATOR: [u8; 4] = [0; 4];

/// The PCR at `value` after its separator.
pub fn pcr_closed(value: &[u8; KEY_LEN]) -> [u8; KEY_LEN] {
    pcr_extended(value, &sha256(&SEPARATOR))
}

fn pcr_extended(value: &[u8; KEY_LEN], digest: &[u8; KEY_LEN]) -> [u8; KEY_LEN] {
    let mut h = Sha256::new();
    h.update(value);
    h.update(digest);
    h.finalize()
}
