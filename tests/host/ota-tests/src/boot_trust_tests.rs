// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The decisions of the boot's trust in the slot it runs: what a boot-good mark
//! may confirm, what the kernel-only receive may replace, which slot the loader
//! says ran, and the anti-rollback floors asked at boot. Each has a canary
//! (`update-canary-confirm-slot`, `-recv-guards`, `-running-slot`,
//! `-boot-floor`) that skips its check, and the test named in the gate row
//! goes red alone.

use crate::pure::*;

/// Slot A confirmed and running its first unconfirmed boot (count 1).
fn booted_a() -> BootMeta {
    let mut m = BootMeta::default();
    m.active_slot = SLOT_A;
    m.last_good = SLOT_A;
    m.boot_count = 1;
    m.authenticated_fw_version_a = 3;
    m.authenticated_fw_version_b = 9;
    m
}

#[test]
fn a_mark_after_a_kernel_install_confirms_nothing() {
    let mut meta = booted_a();
    // A LAN push lands in B before the 30 s mark: B active, count 0.
    ota_kernel_install_pure(&mut meta, SLOT_B, 9, Some(9), 1024, 0x1234);
    let before = meta;
    assert_eq!(
        ota_confirm_boot_pure(&mut meta, Some((SLOT_A, 1)), Some(SLOT_A)),
        Err(ConfirmRefusal::RecordMoved)
    );
    assert_eq!(meta, before, "a refused mark leaves the record alone");
    assert_eq!(meta.last_good, SLOT_A, "B never ran: it is not last_good");
    assert_eq!(meta.min_fw_version, 0, "and its version is not the floor");
}

#[test]
fn a_boot_that_wrote_the_mark_is_confirmed_while_the_record_holds_it() {
    let mut meta = booted_a();
    assert_eq!(ota_confirm_boot_pure(&mut meta, Some((SLOT_A, 1)), Some(SLOT_A)), Ok(()));
    assert_eq!((meta.last_good, meta.boot_count, meta.min_fw_version), (SLOT_A, 0, 3));
}

#[test]
fn an_unrecorded_boot_is_confirmed_only_for_the_slot_that_ran() {
    let mut on_b = booted_a();
    on_b.active_slot = SLOT_B;
    assert_eq!(
        ota_confirm_boot_pure(&mut on_b, None, Some(SLOT_A)),
        Err(ConfirmRefusal::WrongSlot { running: SLOT_A, record: SLOT_B })
    );
    assert_eq!(on_b.last_good, SLOT_A);
    assert_eq!(ota_confirm_boot_pure(&mut on_b, None, None), Err(ConfirmRefusal::UnknownRunning));
    assert_eq!(ota_confirm_boot_pure(&mut on_b, None, Some(SLOT_B)), Ok(()));
    assert_eq!(on_b.last_good, SLOT_B);
}

#[test]
fn a_receive_during_a_trial_is_refused() {
    let mut meta = booted_a();
    meta.active_slot = SLOT_B; // B on trial, A (the inactive one) is last_good
    assert_eq!(ota_recv_allowed_pure(&meta, false, 3, Some(meta.active_slot), true), Err(RecvRefusal::TrialPending));
    meta.last_good = SLOT_B;
    assert_eq!(ota_recv_allowed_pure(&meta, false, 3, Some(meta.active_slot), true), Ok(SLOT_A));
}

#[test]
fn no_fallback_trial_allows_receive() {
    let mut meta = booted_a();
    meta.active_slot = SLOT_B;
    assert_eq!(ota_recv_allowed_pure(&meta, false, 3, Some(meta.active_slot), false), Ok(SLOT_A));
    assert_eq!(ota_recv_allowed_pure(&meta, true, 3, Some(meta.active_slot), false), Err(RecvRefusal::BootUnconfirmed));
}

#[test]
fn hold_announced_once_per_reason() {
    let note = HoldNote::new();
    let up = BootHold { component: "A.ELF", why: "did not start" };
    let gone = BootHold { component: "A.ELF", why: "is not running" };
    let other = BootHold { component: "B.ELF", why: "did not start" };
    let announced: Vec<bool> = [up, up, up, gone, gone, other, up].iter().map(|h| note.changed(h)).collect();
    assert_eq!(announced, [true, false, false, true, false, true, true]);
}

#[test]
fn a_receive_before_the_boot_is_confirmed_is_refused() {
    let meta = booted_a();
    assert_eq!(ota_recv_allowed_pure(&meta, true, 3, Some(meta.active_slot), true), Err(RecvRefusal::BootUnconfirmed));
    assert_eq!(ota_recv_allowed_pure(&meta, false, 3, Some(meta.active_slot), true), Ok(SLOT_B));
}

#[test]
fn a_receive_in_safe_mode_is_allowed() {
    // Attempts spent: the boot never confirms, and the install is the way out.
    let mut meta = booted_a();
    meta.boot_count = 4;
    assert!(ota_boot_exhausted(&meta, 3));
    assert_eq!(ota_recv_allowed_pure(&meta, true, 3, Some(meta.active_slot), true), Ok(SLOT_B));
}

#[test]
fn the_loader_slot_is_read_from_the_command_line() {
    assert_eq!(ota_loader_slot_pure(b"console=ttyS0 azos.slot=b quiet"), Some(SLOT_B));
    assert_eq!(ota_loader_slot_pure(b"azos.slot=r"), Some(SLOT_R));
    assert_eq!(ota_loader_slot_pure(b"azos.slot=a azos.slot=b"), Some(SLOT_B), "the last one wins");
    for none in [&b""[..], b"console=ttyS0", b"azos.slot=", b"azos.slot=c", b"azos.slot=ab", b"xazos.slot=a"] {
        assert_eq!(ota_loader_slot_pure(none), None, "{:?}", core::str::from_utf8(none));
    }
}

#[test]
fn a_loader_that_ran_another_slot_is_a_mismatch() {
    assert_eq!(ota_running_slot_pure(SLOT_B, Some(SLOT_B), false), RunningSlot::Attested(SLOT_B));
    assert_eq!(ota_running_slot_pure(SLOT_B, None, false), RunningSlot::Unattested(SLOT_B));
    assert_eq!(
        ota_running_slot_pure(SLOT_B, Some(SLOT_A), false),
        RunningSlot::Mismatch { loader: SLOT_A, record: SLOT_B }
    );
}

#[test]
fn a_boot_the_loader_ran_elsewhere_is_not_confirmed() {
    // The record names B (a switch whose plain BOOTMETA write failed); U-Boot
    // loaded A. The boot is A's, and B's confirmation is refused.
    let mut meta = booted_a();
    meta.active_slot = SLOT_B;
    meta.boot_count = 1;
    let attested = ota_running_slot_pure(meta.active_slot, Some(SLOT_A), false);
    assert_eq!(attested.slot(), SLOT_A);
    assert_eq!(attested.confirmable(), None, "the boot cannot say which image ran");
    assert!(ota_confirm_boot_pure(&mut meta, None, attested.confirmable()).is_err());
    assert_eq!((meta.last_good, meta.min_fw_version), (SLOT_A, 0));
}

#[test]
fn an_older_signed_slot_put_back_is_refused_at_boot() {
    // Floors fw 5 / epoch 4 (from a confirmed newer system).
    assert_eq!(
        ota_boot_floor_pure(SLOT_B, 3, 0, 5, 4),
        Err(BootFloorRefusal::FwBelowFloor { fw_version: 3, floor: 5 })
    );
    assert_eq!(
        ota_boot_floor_pure(SLOT_B, 5, 2, 5, 4),
        Err(BootFloorRefusal::EpochBelowFloor { epoch: 2, floor: 4 })
    );
    assert_eq!(ota_boot_floor_pure(SLOT_B, 5, 4, 5, 4), Ok(()), "at the floor is allowed");
    assert_eq!(ota_boot_floor_pure(SLOT_R, 0, 0, 5, 4), Ok(()), "the recovery slot is exempt");
}

/// A slot of unknown epoch, such as one with its kernel put there alone, clears no epoch floor, at its start or as the way back
/// of a rollback. Where the start is enforced such an install is refused before it is written.
/// **Mutants** `boot-floor-no-epoch`, `kernel-alone-any-floor`: red.
#[test]
fn unknown_epoch_clears_no_floor() {
    for slot in [SLOT_A, SLOT_B] {
        assert_eq!(ota_boot_floor_pure(slot, 6, 0, 5, 4), Err(BootFloorRefusal::EpochBelowFloor { epoch: 0, floor: 4 }));
        assert_eq!(ota_boot_floor_pure(slot, 6, 0, 5, 0), Ok(()));
    }
    let updated = |min_sec_epoch| BootMeta { active_slot: SLOT_B, last_good: SLOT_A, sec_epoch_b: 4, min_sec_epoch, ..BootMeta::default() };
    assert_eq!(ota_way_back_pure(&updated(0), [true; 2], true), Ok(SLOT_A));
    assert_eq!(ota_way_back_pure(&updated(4), [true; 2], true), Err(NoWayBack::BelowFloor(SLOT_A)));
    assert_eq!(ota_way_back_pure(&updated(4), [true; 2], false), Ok(SLOT_A), "its start is admitted too");
    for (enforced, floor, starts) in [(true, 4, false), (true, 0, true), (false, 4, true)] {
        assert_eq!(ota_kernel_alone_starts_pure(enforced, floor), starts, "enforced {enforced}, floor {floor}");
    }
}

#[test]
fn a_receive_on_a_boot_whose_record_did_not_run_is_refused() {
    // Record: B active, A last_good; the loader ran A, so the record's inactive
    // slot (A) is the image executing. Nothing may be pushed over it, and the
    // mark that follows has nothing to confirm.
    let mut meta = booted_a();
    meta.active_slot = SLOT_B;
    meta.last_good = SLOT_B;
    let attested = ota_running_slot_pure(meta.active_slot, Some(SLOT_A), false);
    assert_eq!(
        ota_recv_allowed_pure(&meta, false, 3, attested.confirmable(), true),
        Err(RecvRefusal::RecordNotRunning)
    );
    let before = meta;
    assert_eq!(
        ota_confirm_boot_pure(&mut meta, None, attested.confirmable()),
        Err(ConfirmRefusal::UnknownRunning)
    );
    assert_eq!(meta, before);
}

#[test]
fn a_silent_loader_is_a_mismatch_where_the_build_requires_it() {
    let r = ota_running_slot_pure(SLOT_A, None, true);
    assert_eq!(r, RunningSlot::Missing(SLOT_A));
    assert_eq!(r.confirmable(), None);
    assert_eq!(ota_running_slot_pure(SLOT_A, None, false).confirmable(), Some(SLOT_A));
}

#[test]
fn own_kernel_slot_by_content() {
    let holds = |slots: &'static [u8]| move |s: u8| slots.contains(&s);
    assert_eq!(ota_own_kernel_slot_pure(SLOT_B, holds(&[SLOT_A, SLOT_B])), Some(SLOT_B), "the record's slot first");
    assert_eq!(ota_own_kernel_slot_pure(SLOT_R, holds(&[SLOT_A, SLOT_R])), Some(SLOT_R), "recovery with slot A's image");
    assert_eq!(ota_own_kernel_slot_pure(SLOT_B, holds(&[SLOT_A])), Some(SLOT_A));
    assert_eq!(ota_own_kernel_slot_pure(SLOT_A, holds(&[SLOT_R])), Some(SLOT_R));
    assert_eq!(ota_own_kernel_slot_pure(SLOT_A, holds(&[])), None);
}

/// Mutant `own-set-of-recovery`.
#[test]
fn own_set_is_no_recovery() {
    let meta = BootMeta { active_slot: SLOT_B, ..BootMeta::default() };
    let judged = |loader, own| ota_own_set_pure(meta, ota_running_slot_pure(SLOT_B, Some(loader), true), own);
    assert_eq!(judged(SLOT_A, true), (BootMeta { active_slot: SLOT_A, ..meta }, RunningSlot::Attested(SLOT_A)));
    for (loader, own) in [(SLOT_R, true), (SLOT_A, false)] {
        assert_eq!(judged(loader, own), (meta, RunningSlot::Mismatch { loader, record: SLOT_B }));
    }
}

#[test]
fn only_silence_needs_belief() {
    for trusted in [false, true] {
        for r in [
            RunningSlot::Attested(SLOT_B),
            RunningSlot::Missing(SLOT_A),
            RunningSlot::Mismatch { loader: SLOT_A, record: SLOT_B },
        ] {
            assert_eq!(r.believed(trusted), r);
        }
    }
    assert_eq!(RunningSlot::Unattested(SLOT_B).believed(true), RunningSlot::Unattested(SLOT_B));
    let unknown = RunningSlot::Unattested(SLOT_B).believed(false);
    assert_eq!((unknown, unknown.confirmable()), (RunningSlot::Unnamed(SLOT_B), None));
}

#[test]
fn unknown_slot_never_confirms() {
    let mut meta = booted_a();
    meta.boot_count = 1;
    let before = meta;
    let mark = Some((meta.active_slot, 1));
    assert_eq!(ota_confirm_boot_pure(&mut meta, mark, None), Err(ConfirmRefusal::UnknownRunning));
    assert_eq!(meta, before);
    let slot = meta.active_slot;
    assert!(!ota_settle_unnamed_pure(&mut meta, Some((slot, 2))), "another boot's mark");
    assert!(!ota_settle_unnamed_pure(&mut meta, None));
    assert_eq!(meta, before);
    assert!(ota_settle_unnamed_pure(&mut meta, mark));
    assert_eq!(meta, BootMeta { boot_count: 0, ..before });
}

#[test]
fn the_loader_slot_is_read_across_nul_separated_arguments() {
    assert_eq!(ota_loader_slot_pure(b"console=ttyS0\0azos.slot=b\0quiet"), Some(SLOT_B));
}

#[cfg(feature = "secure-boot-enforced")]
#[test]
fn enforced_boot_refuses_unsigned() {
    use crate::boot_trust::{BootTrust, REQUIRE_SIG};
    assert!(REQUIRE_SIG);
    assert!(!BootTrust::Unverified.is_bootable());
    assert!(!BootTrust::Failed.is_bootable());
    assert!(BootTrust::Verified.is_bootable());
}

#[cfg(not(feature = "secure-boot-enforced"))]
#[test]
fn dev_boot_takes_unsigned() {
    use crate::boot_trust::BootTrust;
    assert!(BootTrust::Unverified.is_bootable());
    assert!(!BootTrust::Failed.is_bootable());
}

/// A machine whose disk was installed again from an older image says what to do, on the screen and in the log, before it stops.
/// **Mutant** `too-old-says-nothing`: red.
#[test]
fn old_start_names_the_way() {
    let gate = include_str!("../../../../kernel/src/boot/ota.rs");
    let text = gate.split("const TOO_OLD: [&str; 5] = [").nth(1).and_then(|t| t.split("];").next()).unwrap();
    let lines: Vec<&str> = text.split('"').skip(1).step_by(2).collect();
    assert_eq!(lines.len(), 5);
    assert!(lines.iter().all(|l| l.len() <= 40), "{lines:?}: a line is cut on the screen");
    let all = lines.join(" ");
    assert!(all.contains("Install the newest version, or start its recovery USB if it has one, choose the disk and type the code."), "{all}");
    let said = gate.find("BelowFloor {\n                say_ended(TOO_OLD);").expect("nobody is told");
    let steered = gate.rfind("secure_boot_steer_to_recovery(").unwrap();
    assert!(steered < said, "a machine with a recovery system starts it instead");
    let say = gate.split("fn say_ended(lines: [&str; 5]) {").nth(1).and_then(|b| b.split("\n}\n").next()).unwrap();
    let steps = ["fb::init();", "trusted_screen::notice(&lines", "kerr!("].map(|step| say.find(step).expect(step));
    assert!(steps.is_sorted());
}

/// A volume with fewer key records than the machine counted trusts no key, that of a recovery medium as well: the start ends, and
/// says what to bring. **Mutants** `keys-missing-says-nothing`, `keys-missing-unseen`: red.
#[test]
fn missing_records_say_how() {
    let gate = include_str!("../../../../kernel/src/boot/ota.rs");
    let text = gate.split("const KEYS_MISSING: [&str; 5] = [").nth(1).and_then(|t| t.split("];").next()).unwrap();
    let lines: Vec<&str> = text.split('"').skip(1).step_by(2).collect();
    assert!(lines.len() == 5 && lines.iter().all(|l| l.len() <= 40), "{lines:?}: a line is cut on the screen");
    let all = lines.join(" ");
    assert!(all.contains("Start a recovery USB made with the newest copy of KEYSET.A, choose the disk and type the code."), "{all}");
    let load = gate.find("azos_ota::key_set_load(").unwrap();
    let seen = gate.find("    KEYS_CUT.store(s.cut, ").expect("nobody knows");
    let said = gate.find("if KEYS_CUT.load(core::sync::atomic::Ordering::Acquire) {\n                say_ended(KEYS_MISSING);").expect("nobody is told");
    let halt = said + gate[said..].find("wait_for_interrupt(").unwrap();
    assert!(load < seen && gate.rfind("secure_boot_steer_to_recovery(").unwrap() < said && !gate[said..halt].contains("return"));
}
