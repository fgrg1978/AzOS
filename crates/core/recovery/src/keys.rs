// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The recovery console's `ota keys` (Kconfig `KEY_ROTATION`): the update key set.

use crate::MAX_ARGS;

/// The word that follows the path once the console said that the record leaves no recovery system.
const WITHOUT_RECOVERY: &[u8] = b"without-recovery";

/// One `key-rotation` decision record, for the boot's replay and for an applied record.
pub fn key_rotation_record(d: &azos_ota::KeySetDecision) {
    let o = &d.outcome;
    let verdict = if o.result.is_ok() { azos_decision::Verdict::Admit } else { azos_decision::Verdict::Refuse };
    azos_decision::record(azos_decision::Rule::KeyRotation, verdict, o.seq, d.numbers());
    match o.result {
        // The state a boot found, not a record.
        Ok(()) if o.op == 0 && d.recovery_unchecked => azos_records::kerr!(
            "[KEYS] DEGRADED: no recovery system of this machine starts with the update keys in force: it was damaged, or a retired key signed \
             it. The retired keys stay retired. Write KERN_R.BIN and KERN_R.SIG again from a stick, signed as recovery by a key in force"),
        Ok(()) if o.op == 0 => {}
        Ok(()) if d.recovery_unchecked => azos_records::kconsoleln!(
            "[KEYS] record {} (op {}) applied, and NO recovery system starts with the keys that stay: write one again from a stick. Key epoch floor {}",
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

/// Applies the record, with what it is about to change on the medium before the first write. A failure that may have left it in one
/// mirror stays open: the next boot says what the chain holds.
/// A record that leaves no recovery system changes nothing until a person who was told repeats it with [`WITHOUT_RECOVERY`].
fn apply(rec: &[u8], without_recovery: bool) {
    use azos_actuation::logger::{key_change_begin, key_change_end, KeyChange};
    let mut begun = None;
    let mut tell = |op: u8, seq: u32, id: u64| {
        let Some(act) = azos_decision::numbers::KeyAct::from_code(op) else { return false };
        let change = KeyChange { act, subject: seq, key: id };
        let kept = key_change_begin(&change);
        if !kept {
            azos_records::kerr!("[KEYS] the recorder cannot keep that record {} is about to be applied: {}", seq,
                if azos_ota::trust::takes_trust_away(op) { "it goes on, because it takes trust away" } else { "refused, and nothing changed" });
        }
        begun = Some((change, kept));
        kept
    };
    let mut unprotected = false;
    let o = azos_ota::key_set_apply(rec, &mut tell, &mut |o| {
        unprotected |= o.recovery_unchecked;
        key_rotation_record(o);
    }, without_recovery);
    match begun {
        Some((change, _)) if o.result.is_ok() => key_change_end(&change, true),
        Some((change, false)) if !azos_ota::trust::takes_trust_away(o.op) => key_change_end(&change, false),
        _ => {}
    }
    let asks = azos_ota::key_set_may_agree(&o);
    if asks {
        azos_records::kconsoleln!(
            "[KEYS] Nothing changed. The recovery system is signed only by a key that this record retires, and would not start afterwards.\n\
             [KEYS] Sign it again first: write KERN_R.BIN and KERN_R.SIG from a stick, signed as recovery by a key that stays, and repeat the command.\n\
             [KEYS] If the key was stolen and you cannot, retire it now and repair recovery later: ota keys apply <path> without-recovery");
    }
    if (asks || unprotected) && azos_ota::key_set_retires_running(rec) {
        azos_records::kerr!(
            "[KEYS] No key that stays signs the system that runs either: with no recovery system, this machine does not start again without \
             a stick. Install a version signed by a key that stays BEFORE you restart it");
    }
}

pub(crate) fn cmd_ota_keys(args: &[&[u8]; MAX_ARGS], argc: usize) {
    let without_recovery = argc == 5 && args[4] == WITHOUT_RECOVERY;
    if (argc == 4 || without_recovery) && args[2] == b"apply" {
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
        apply(&rec[..n], without_recovery);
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
        azos_records::kconsoleln!("Usage: ota keys [apply <path> [without-recovery]]");
    }
}
