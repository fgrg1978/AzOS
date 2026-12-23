// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The recovery console's `ota keys` (Kconfig `KEY_ROTATION`): the update key set.

use crate::MAX_ARGS;

/// One `key-rotation` decision record, for the boot's replay and for an applied record.
pub fn key_rotation_record(d: &azos_ota::KeySetDecision) {
    let o = &d.outcome;
    let verdict = if o.result.is_ok() { azos_decision::Verdict::Admit } else { azos_decision::Verdict::Refuse };
    azos_decision::record(azos_decision::Rule::KeyRotation, verdict, o.seq, d.numbers());
    match o.result {
        // The state a boot found, not a record.
        Ok(()) if o.op == 0 => {}
        Ok(()) if d.recovery_unchecked => azos_records::kconsoleln!(
            "[KEYS] record {} (op {}) applied UNCHECKED against the recovery slot (no recovery signature): key epoch floor {}",
            o.seq, o.op, o.floor),
        Ok(()) => azos_records::kconsoleln!("[KEYS] record {} (op {}) applied: key epoch floor {}", o.seq, o.op, o.floor),
        Err(why) => azos_records::kconsoleln!("[KEYS] record {} (op {}) REFUSED: {:?}", o.seq, o.op, why),
    }
    if d.one_mirror {
        azos_records::kerr!(
            "[KEYS] DEGRADED: the chain up to record {} is in ONE mirror only (KEYSET.A or KEYSET.B is lost or cannot be written): \
             replace the volume; until then a record that adds a key is refused, a revocation is not", o.seq);
    }
}

pub(crate) fn cmd_ota_keys(args: &[&[u8]; MAX_ARGS], argc: usize) {
    if argc >= 4 && args[2] == b"apply" {
        if !crate::authority::check_power_row(azos_caps::authority_policy::CMD_OTA_KEYS_APPLY) {
            return;
        }
        let mut rec = [0u8; azos_ota::KEY_RECORD_MAX_LEN + 1];
        let n = match azos_fs::vfs_read_whole(args[3], &mut rec, usize::MAX, &mut |_| {}) {
            azos_fs::WholeFile::Read(n) => n,
            azos_fs::WholeFile::TooLarge => rec.len(),
            azos_fs::WholeFile::Absent | azos_fs::WholeFile::Failed => {
                azos_records::kconsoleln!("[KEYS] cannot read the record file");
                return;
            }
        };
        azos_ota::key_set_apply(&rec[..n], &mut |o| key_rotation_record(o));
    } else if argc == 2 {
        let s = azos_ota::key_set_status();
        azos_records::kconsoleln!(
            "[KEYS] {} verifying key(s) of at most {}, key epoch floor {}, last record {}",
            s.verifying, azos_ota::KEY_SET_N, s.floor, s.seq);
        if s.one_mirror {
            azos_records::kconsoleln!("[KEYS] DEGRADED: the chain is in one mirror only");
        }
        if s.cut {
            azos_records::kconsoleln!("[KEYS] the chain on the volume is shorter than BOOTMETA remembers: no record is applied");
        }
    } else {
        azos_records::kconsoleln!("Usage: ota keys [apply <path>]");
    }
}
