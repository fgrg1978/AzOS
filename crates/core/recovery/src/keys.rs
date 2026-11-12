// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The recovery console's `ota keys` (Kconfig `KEY_ROTATION`): the update key set.

use crate::MAX_ARGS;

/// One `key-rotation` decision record for an outcome of the update key set
/// (the boot's replay and an applied record alike).
pub fn key_rotation_record(d: &azos_ota::KeySetDecision) {
    let o = &d.outcome;
    let verdict = if o.result.is_ok() { azos_decision::Verdict::Admit } else { azos_decision::Verdict::Refuse };
    azos_decision::record(azos_decision::Rule::KeyRotation, verdict, o.seq, d.numbers());
    match o.result {
        Ok(()) if d.recovery_unchecked => azos_drv_sys::kconsoleln!(
            "[KEYS] record {} (op {}) applied UNCHECKED against the recovery slot (no recovery signature): key epoch floor {}",
            o.seq, o.op, o.floor),
        Ok(()) => azos_drv_sys::kconsoleln!("[KEYS] record {} (op {}) applied: key epoch floor {}", o.seq, o.op, o.floor),
        Err(why) => azos_drv_sys::kconsoleln!("[KEYS] record {} (op {}) REFUSED: {:?}", o.seq, o.op, why),
    }
}

pub(crate) fn cmd_ota_keys(args: &[&[u8]; MAX_ARGS], argc: usize) {
    if argc >= 4 && args[2] == b"apply" {
        let mut fd_table = azos_fs::ScratchFds::new();
        let fd = azos_fs::vfs_open(&mut fd_table, args[3], azos_fs::O_RDONLY);
        if fd < 0 {
            azos_drv_sys::kconsoleln!("[KEYS] cannot open the record file");
            return;
        }
        let mut rec = [0u8; azos_ota::KEY_RECORD_MAX_LEN + 1];
        let mut n = 0usize;
        while n < rec.len() {
            let k = azos_fs::vfs_read(&mut fd_table, fd, rec[n..].as_mut_ptr(), rec.len() - n);
            if k <= 0 {
                break;
            }
            n += k as usize;
        }
        azos_fs::vfs_close(&mut fd_table, fd);
        // The outcome is printed and recorded by `key_rotation_record`.
        azos_ota::key_set_apply(&rec[..n], &mut |o| key_rotation_record(o));
    } else if argc == 2 {
        let s = azos_ota::key_set_status();
        azos_drv_sys::kconsoleln!(
            "[KEYS] {} verifying key(s) of at most {}, key epoch floor {}, last record {}",
            s.verifying, azos_ota::KEY_SET_N, s.floor, s.seq);
        if s.cut {
            azos_drv_sys::kconsoleln!("[KEYS] the chain on the volume is shorter than BOOTMETA remembers: no record is applied");
        }
    } else {
        azos_drv_sys::kconsoleln!("Usage: ota keys [apply <path>]");
    }
}
