// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Crash counter, slot CRC and signature checks, and the hook that marks a boot good.

use crate::*;

/// The running slot's signed set is not on the volume, so this boot has the wrong files.
static BOOT_SET_REFUSED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Right after `/fat` is mounted, before config, topology, or any image: bind the running system's files.
/// A promised set the volume lacks is unconfirmable and counts toward rollback to the last good slot.
pub(crate) fn install_boot_set() {
    use azos_ota::BootSetOutcome;
    #[cfg(feature = "tpm")]
    super::tpm::settle_floors(azos_ota::ota_new_volume);
    azos_ota::ota_load_held_floors();
    #[cfg(feature = "key-rotation")]
    load_key_set();
    match azos_ota::ota_install_boot_set() {
        BootSetOutcome::RootFiles => {}
        BootSetOutcome::Set { slot, sec_epoch, files } => {
            kprintln!("[OTA] System set of slot {} (epoch {}) in force: {} file(s) resolve to {}",
                azos_ota::ota_slot_char(slot), sec_epoch, files,
                core::str::from_utf8(azos_ota::update::set_dir(slot).unwrap_or(b"?")).unwrap_or("?"));
        }
        BootSetOutcome::Refused { slot, why } => {
            BOOT_SET_REFUSED.store(true, core::sync::atomic::Ordering::Release);
            azos_records::kerr!("[OTA] REFUSED: cannot select system files for slot {} ({:?}): boot will not be confirmed",
                azos_ota::ota_slot_char(slot), why);
        }
    }
}

/// A record that no boot and no console of this machine counted before. One the console applied when the power went is told again as a
/// change that was cut ([`super::keys`]).
#[cfg(feature = "key-rotation")]
fn tell_new_record(op: u8, seq: u32, id: u64) {
    use azos_decision::numbers::{record_key_change, KeyAct, KeyWhy};
    let Some(act) = KeyAct::from_code(op) else { return };
    record_key_change(act, seq, id, KeyWhy::FoundNew);
    azos_records::kwarn!("[KEYS] record {} of the chain ({:?}, {:016x}) is new since the last boot: it is signed and in force. If nobody \
                          applied it here, somebody put it on the disk", seq, act, id);
}

/// Replay the key-set chain (`KEY_ROTATION`) before the system set, slots, or livepatches are verified.
#[cfg(feature = "key-rotation")]
fn load_key_set() {
    let s = azos_ota::key_set_load(&mut |o| azos_recovery::key_rotation_record(o), &mut tell_new_record);
    kprintln!("[KEYS] update key set: {} record(s) applied, key epoch floor {}, {} verifying key(s), genesis {:016x}",
        s.applied, s.floor, s.verifying, s.genesis8);
    if let Some((at, why)) = s.stopped {
        azos_records::kwarn!("[KEYS] the record chain stops at byte {}: {:?}", at, why);
    }
    #[cfg(feature = "secure-boot-enforced")]
    KEYS_CUT.store(s.cut, core::sync::atomic::Ordering::Release);
    if s.cut {
        azos_records::kwarn!("[KEYS] the record chain is shorter than BOOTMETA remembers: no record is applied until it is restored");
    }
    // arch-only: microcode is loaded on x86_64 alone.
    #[cfg(target_arch = "x86_64")]
    crate::entry::x86_64::ext::ucode::recheck_against_set();
}

/// Say at each boot after a key was retired that no recovery system starts. The image is hashed, so after the boot and not in it.
#[cfg(feature = "key-rotation")]
pub(crate) fn recovery_check_task(_: usize) {
    if let Some(found) = azos_ota::key_set_without_recovery() {
        azos_recovery::key_rotation_record(&found);
    }
}

/// Copy `azos.slot=` into OTA state. U-Boot sets it; a `-kernel` boot has none, so the record stands alone.
#[inline(never)]
pub(crate) fn note_loader_slot(read: impl FnOnce(&mut [u8]) -> Option<usize>) {
    let mut line = [0u8; azos_limits::KERNEL_CMDLINE_MAX as usize];
    let n = read(&mut line).unwrap_or(0).min(line.len());
    azos_ota::ota_set_loader_slot(azos_ota::ota_loader_slot_pure(&line[..n]));
}

/// The UEFI application of a device-tree machine starts the image it carries, whatever slot BOOTMETA names, and gives its
/// digest. x86_64's says so in its own handoff.
pub(crate) fn note_own_image(digest: Option<&[u8]>) {
    if let Some(d) = digest.and_then(|d| azos_crypto::sha256::Digest::try_from(d).ok()) {
        azos_ota::ota_set_boot_entry(azos_ota::BootEntry::OwnKernel(Some(d)));
    }
}

/// `boot_count` is the crash counter. Only `ota_mark_boot_good` clears it and the RAM copy.
/// The clear waits out `OTA_BOOT_GOOD_DELAY_S`.
fn boot_count_loaded(v: &azos_ota::BootValidation) {
    azos_wdt::crash_counter_set(v.prior_unconfirmed);
    // Staged packages are judged on this same counter once the topology is installed.
    #[cfg(feature = "pkg-boot-apply")]
    super::pkg_boot::note_boot(v);
    kprintln!("[BOOTCNT] {} unconfirmed boot(s) before this one ({}); this boot {}",
        v.prior_unconfirmed,
        if v.fresh { "no BOOTMETA.A/.B record on this volume" } else { "BOOTMETA boot_count" },
        if v.recorded { "recorded as unconfirmed" } else { "could not be recorded" });
    // This boot's own count is subtracted: a rollback restarts at 1, so that boot does not arm.
    // Only a slot with nowhere left to roll back arms. No board supplies a recovery button.
    let slot_crashes = v.meta.boot_count.saturating_sub(1);
    let reason = azos_ota::recovery::recovery_mode_should_enter(
        azos_ota::recovery::RecoveryInputs {
            crash_count: slot_crashes,
            recovery_button_held: None,
        });
    // Both use `RECOVERY_BOOT_LOOP_THRESHOLD` as `max_attempts`. A mismatch means the runtime value is not the default.
    let exhausted = azos_ota::ota_boot_exhausted(&v.meta, v.max_attempts);
    if reason.should_enter() != exhausted {
        azos_records::kwarn!("[RECOVERY] WARNING: recovery decision {:?} disagrees with the OTA FSM \
                   ({:?}, max {}); entering safe mode on either",
                  reason, v.outcome, v.max_attempts);
    }
    let wrong_set = BOOT_SET_REFUSED.load(core::sync::atomic::Ordering::Acquire);
    if reason.should_enter() || exhausted || wrong_set {
        // Nothing is energised, and nothing clears the hold. Later boots stay safe unless an OTA changes the slot.
        azos_actuation::estop::safe_mode_enter();
        azos_records::kwarn!("[RECOVERY] armed: {:?} ({:?}, slot {} boot_count={}) -- SAFE MODE: actuators \
                   held, no ring-3 program started, console and OTA alive, boot not confirmed; \
                   waiting for a good image",
                  reason, v.outcome, azos_ota::ota_slot_char(v.meta.active_slot),
                  v.meta.boot_count);
    } else {
        kprintln!("[RECOVERY] not armed (crash count {})", slot_crashes);
    }
    // Gate row `safe mode: attempts exhausted`: a boot not in safe mode crashes here, after the unconfirmed mark.
    // A fresh volume then walks 1, 2, 3, then 4 (exhausted) on one image.
    #[cfg(feature = "safe-mode-smoke")]
    if !azos_actuation::estop::safe_mode_active() {
        // A literal: panic text is kept only with no format args. The count is on the `[OTA] Boot:` line.
        panic!("safe-mode-smoke: deliberate crash before the boot is confirmed");
    }
    #[cfg(feature = "orderly-reboot-smoke")]
    ORDERLY_SMOKE_FRESH.store(v.fresh, core::sync::atomic::Ordering::Release);
    // Gate row `boot count: survives a crash`: no dual record, so crash after the unconfirmed mark.
    // Before sys-wdt could mark good. The next boot finds the record, so one image covers both.
    #[cfg(feature = "boot-count-smoke")]
    if v.fresh {
        panic!("boot-count-smoke: deliberate crash before the boot is confirmed clean");
    }
}

/// For whoever stands at a machine whose system is older than the one it ran, as after its disk was installed again.
#[cfg(feature = "secure-boot-enforced")]
const TOO_OLD: [&str; 5] = ["START ENDED: this system is too old", "This machine already ran a newer one.", "Install the newest version, or start its",
    "recovery USB if it has one, choose the", "disk and type the code."];

/// As well for one whose volume has fewer key records than were counted: a disk that lost them, or a recovery USB made without them.
#[cfg(all(feature = "secure-boot-enforced", feature = "key-rotation"))]
const KEYS_MISSING: [&str; 5] = ["START ENDED: its key records are missing", "This machine counted more of them. Start",
    "a recovery USB made with the newest copy", "of KEYSET.A, choose the disk and type", "the code."];
/// The boot replayed fewer key records than are counted.
#[cfg(all(feature = "secure-boot-enforced", feature = "key-rotation"))]
static KEYS_CUT: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// The boot brings the screen up after this point.
#[cfg(feature = "secure-boot-enforced")]
fn say_ended(lines: [&str; 5]) {
    #[cfg(feature = "fb-generic")]
    super::fb::init();
    super::trusted_screen::notice(&lines.map(str::as_bytes), true);
    let [what, why, a, b, c] = lines;
    azos_records::kerr!("[SECURE-BOOT] {}. {} {} {} {}", what, why, a, b, c);
}

/// Validate A/B, CRC the running slot, then the signature. Enforced refusal does not return.
/// `/fat` is mounted and CONFIG.INI applied; no secondary hart or task runs yet.
pub(crate) fn boot_validate_and_verify_slots() {
    // `Boot` in scope so `reboot` resolves.
    use azos_arch::Boot;

    let validation = azos_ota::ota_boot_validate();
    let boot_meta = validation.meta;
    if let Some(loss) = azos_ota::ota_meta_loss().filter(|_| azos_fs::fat32_mount_volume().is_ok()) {
        azos_decision::record_fallback(azos_decision::Guard::BootRecordLost, azos_decision::Verdict::Refuse,
            [super::isa::ISA_CODE, loss as u64, 0]);
    }
    // Only the recovery slot can write a new record, and this boot runs nothing meanwhile. A reset is safe here, as below.
    if azos_ota::ota_lost_record_steers(&validation) {
        match azos_ota::secure_boot_steer_to_recovery(validation.running_slot) {
            azos_ota::RecoverySteer::Steered => {
                azos_records::kerr!("[OTA] no boot record: the next boot is the recovery slot's, resetting");
                azos_console::uart::console_flush_for_reboot();
                azos_arch::ARCH.reboot();
            }
            why => azos_records::kerr!("[OTA] no boot record, and the recovery slot cannot take over: {:?}", why),
        }
    }
    boot_count_loaded(&validation);
    // No reference may step the wall clock before the issue date of the newest set switched to.
    azos_syscall::clock::raise_floor(u64::from(boot_meta.min_issued));

    // The slot in RAM. After a rollback `active_slot` is the next boot, and checking it would skip these gates.
    let active_slot = validation.running_slot;
    let slot_size = boot_meta.slot_size(active_slot);
    if slot_size > 0 {
        if azos_ota::ota_verify_slot(active_slot) {
            kprintln!("[OTA] Slot {} CRC OK (fw={}, size={})",
                azos_ota::ota_slot_char(active_slot),
                boot_meta.slot_version(active_slot), slot_size);
        } else {
            azos_records::kerr!("[OTA] ERROR: Slot {} CRC MISMATCH",
                azos_ota::ota_slot_char(active_slot));

            // The image is already in RAM, so a bad CRC only steers the next boot.
            // No reset: a robot or drone may be mid-motion, and the running code is fine.
            let last_good = boot_meta.last_good;
            if last_good != active_slot && azos_ota::ota_verify_slot(last_good) {
                if azos_ota::ota_choose_next_slot(last_good).is_ok() {
                    azos_records::kerr!("[OTA] ERROR: switching NEXT boot to slot {} \
                               (last_good, CRC verified) — slot {} keeps \
                               running for the rest of this boot but will \
                               not be selected again",
                        azos_ota::ota_slot_char(last_good),
                        azos_ota::ota_slot_char(active_slot));
                }
            } else if azos_ota::ota_verify_slot(azos_ota::SLOT_R) {
                // Last candidate is slot R. It verifies only if `image_size_r` and `image_crc_r` are set.
                // R is factory-flashed; this tree never writes those fields. Steer the next boot, do not reset.
                if azos_ota::ota_choose_next_slot(azos_ota::SLOT_R).is_ok() {
                    azos_records::kerr!("[OTA] ERROR: switching NEXT boot to slot R \
                               (recovery, CRC verified) — slot {} keeps \
                               running for the rest of this boot but will \
                               not be selected again",
                        azos_ota::ota_slot_char(active_slot));
                }
            } else {
                let last_good_status = if last_good == active_slot {
                    "== active slot, also corrupt"
                } else {
                    "CRC also failed"
                };
                azos_records::kerr!("[OTA] ERROR: no verified replacement slot \
                           available (last_good={} {}, R unverified or \
                           empty) — continuing boot on unverified slot \
                           {}; fix via OTA update or manual reflash",
                    azos_ota::ota_slot_char(last_good),
                    last_good_status,
                    azos_ota::ota_slot_char(active_slot));
            }
        }
    } else {
        kprintln!("[OTA] Slot {} — no firmware recorded",
            azos_ota::ota_slot_char(active_slot));
    }

    // `secure-boot-enforced` is compile-time only. Verify always runs; only the halt is cfg-gated.
    // One hart, before SMP and any task. Do not move this call later.
    let slot_char = azos_ota::ota_slot_char(active_slot);
    let (mut boot_trust, mut boot_trust_reason, floor_refusal) =
        azos_ota::secure_boot_verify_slot_floored(active_slot, &boot_meta);
    // Without the running slot it is open which image runs, so a verified signature is not a verified boot.
    // A named disagreement is already judged on the loader's slot, which is the one checked here.
    if matches!(validation.attested, azos_ota::RunningSlot::Missing(_) | azos_ota::RunningSlot::Unnamed(_))
        && boot_trust == azos_ota::BootTrust::Verified
    {
        boot_trust = azos_ota::BootTrust::Failed;
        boot_trust_reason = azos_ota::BootTrustReason::LoaderSlot;
    }
    if let Some(why) = floor_refusal {
        azos_records::kerr!("[SECURE-BOOT] slot {} is signed but refused: {:?}", slot_char, why);
    }
    azos_ota::ota_note_judged(boot_trust.is_bootable());
    if boot_trust == azos_ota::BootTrust::Verified {
        azos_ota::ota_retain_verified_epoch(active_slot, boot_meta.slot_sec_epoch(active_slot));
    }
    kprintln!("[SECURE-BOOT] Slot {} signature: {} ({})",
        slot_char, boot_trust.as_str(), boot_trust_reason.as_str());

    #[cfg(feature = "secure-boot-enforced")]
    {
        if boot_trust != azos_ota::BootTrust::Verified {
            azos_records::kerr!("[SECURE-BOOT] FATAL: slot {} rejected — {} — \
                       secure-boot-enforced is compiled in, refusing to boot",
                slot_char, boot_trust_reason.as_str());

            // Before the halt, point the next boot at slot R and reset so the loader reads KERN_R.BIN.
            // `Steered` means R verifies and the write read back, else `wfi` (a reset must not loop).
            // Reset is safe here: secondaries are parked, no task exists, and only the flushed volume was touched.
            match azos_ota::secure_boot_steer_to_recovery(active_slot) {
                azos_ota::RecoverySteer::Steered => {
                    azos_records::kerr!("[SECURE-BOOT] slot R verified — steering the \
                               next boot to the recovery slot and resetting");
                    azos_console::uart::console_flush_for_reboot();
                    azos_arch::ARCH.reboot();
                }
                azos_ota::RecoverySteer::AlreadyRecovery => {
                    azos_records::kerr!("[SECURE-BOOT] already running the recovery \
                               slot — nothing left to fall back to, halting");
                }
                azos_ota::RecoverySteer::RecoveryUnverified(r) => {
                    azos_records::kerr!("[SECURE-BOOT] recovery slot R unusable — {} \
                               — halting instead of resetting into it",
                        r.as_str());
                }
                azos_ota::RecoverySteer::SteerDidNotPersist => {
                    azos_records::kerr!("[SECURE-BOOT] recovery steer did not persist \
                               to BOOTMETA — halting instead of resetting \
                               into the same failure");
                }
            }
            if boot_trust_reason == azos_ota::BootTrustReason::BelowFloor {
                say_ended(TOO_OLD);
            }
            // No key is trusted then, so this start has no other reason.
            #[cfg(feature = "key-rotation")]
            if KEYS_CUT.load(core::sync::atomic::Ordering::Acquire) {
                say_ended(KEYS_MISSING);
            }
            loop { azos_arch::Cpu::wait_for_interrupt(&azos_arch::ARCH); }
        }

        // Record a failed inactive slot so rollback cannot select it. The running slot verified, or we halted.
        // A written inactive slot plus a boot loop would otherwise be selected.
        // This does not authenticate the file the loader reads. A payload already running never gets here.
        // Two extra image reads and Ed25519 checks: inside the enforced cfg, after the refusal.
        {
            let others = azos_ota::secure_boot_verify_other_slots(active_slot);
            for (i, verdict) in others.iter().enumerate() {
                let slot = i as u8;
                if let Some((trust, reason)) = verdict {
                    kprintln!("[SECURE-BOOT] Slot {} (inactive) signature: {} ({})",
                        azos_ota::ota_slot_char(slot),
                        trust.as_str(), reason.as_str());
                }
            }
            // Only `Failed` brands a slot. `Unverified` includes a missing `.SIG`, an uninstalled slot.
            let failed = others.iter().zip(0u8..)
                .filter(|(verdict, _)| matches!(verdict, Some((azos_ota::BootTrust::Failed, _))))
                .map(|(_, slot)| slot);
            match azos_ota::ota_mark_slots_bad(failed) {
                Ok(None) => {}
                Ok(Some(mask)) => kprintln!("[SECURE-BOOT] unfit slot(s) recorded, mask {:#04x} — \
                               a rollback will not select them", mask),
                Err(why) => azos_records::kerr!("[SECURE-BOOT] FAILED: the unfit slot(s) did not reach the volume: {:?}", why),
            }
        }
    }
    #[cfg(not(feature = "secure-boot-enforced"))]
    {
        if boot_trust != azos_ota::BootTrust::Verified {
            azos_records::kwarn!("[SECURE-BOOT] WARNING: slot {} not verified — {} \
                       (secure-boot-enforced not compiled in — booting anyway)",
                slot_char, boot_trust_reason.as_str());
        }
    }
}

fn boot_hold() -> Option<azos_ota::BootHold<'static>> {
    use azos_sched::scheduler::{row_done, row_since, row_started};
    let Some(topo) = azos_topology::get() else {
        return Some(azos_ota::BootHold { component: "topology", why: "is not installed" });
    };
    let missing = azos_topology::builder::missing_boot_start(
        topo,
        |name| azos_caps::seccomp::IMAGE_SHA256.iter().any(|(shipped, _)| *shipped == name),
        azos_ota::OTA_BOOT_GOOD_STEADY_S,
        |i| {
            let row = i as u16 + 1;
            azos_topology::builder::RowFacts {
                startable: super::row_startable(i),
                started: row_started(row),
                up_s: azos_topology::builder::up_seconds(row_since(row), azos_time::now(), azos_time::TIMER_FREQ),
                done: row_done(row),
            }
        },
    )
    .map(|g| azos_ota::BootHold { component: g.name, why: g.row.why() })
    .or_else(crate::console_mode::boot_hold);
    #[cfg(feature = "pkg-boot-apply")]
    let missing = missing.or_else(super::pkg_boot::boot_hold);
    missing.or_else(|| azos_actuation::providers::unhealthy().map(|(component, why)| azos_ota::BootHold { component, why }))
}

/// One ask of the boot-good mark. `true` once nothing more can change the answer.
fn ask_boot_good() -> bool {
    // Entered after the hook was installed: as below, safe mode never confirms.
    if azos_actuation::estop::safe_mode_active() {
        return true;
    }
    let mark = azos_ota::ota_mark_boot_good(boot_hold());
    super::floors::on_boot_mark(mark.confirmed());
    if mark.confirmed() {
        // tools/gate/prompt_memory.py judges it: nobody at the console may read every program's memory.
        let total = azos_mm::pmm::total_pages();
        kprintln!("[MM] Confirmed start: {} of {} pages in use, {} B each",
            total.saturating_sub(azos_mm::pmm::free_pages()), total, azos_arch::mmu::PAGE_SIZE);
    }
    let settled = mark.settles(|| {
        super::accounts::erase_retired();
        super::safety_authority::confirm_operator_key();
    });
    // Woken after this ask let BOOTMETA go: the TPM is never waited for here, in `log-flush`.
    if azos_ota::ota_floor_owed() {
        FLOOR_ASKS.fetch_add(1, core::sync::atomic::Ordering::SeqCst);
        FLOOR_WQ.wake_all();
    }
    settled
}

static FLOOR_ASKS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
static FLOOR_WQ: azos_sync::waitqueue::WaitQueue = azos_sync::waitqueue::WaitQueue::new();

/// `ota-floor`: the TPM's half of a confirmed boot (`azos_ota::ota_floor_pass`).
fn floor_task(_: usize) {
    use core::sync::atomic::Ordering::SeqCst;
    loop {
        let seen = FLOOR_ASKS.load(SeqCst);
        let _ = azos_ota::ota_floor_pass();
        FLOOR_WQ.wait_if(|| FLOOR_ASKS.load(SeqCst) == seen);
    }
}

/// The watchdog cannot call `ota_mark_boot_good`; install the hook before the sys-wdt task.
/// Without it `boot_count` climbs forever: rollback lands on a slot that also cannot mark itself good.
pub(crate) fn install_ota_boot_good_hook() {
    // Never confirm safe mode: it would bless the exhausted image, clear the count, and raise the rollback floor.
    if azos_actuation::estop::safe_mode_active() {
        azos_records::kwarn!("[SAFE-MODE] boot-good mark withheld: sys-wdt will not confirm this boot \
                   (BOOTMETA boot_count stays raised until an OTA install)");
        return;
    }
    // Without the task the mark writes the TPM itself, in `log-flush`: late records, never a floor left behind.
    let floor_task_made =
        azos_sched::task_create_if_room("ota-floor", floor_task, 0, azos_limits::LOG_FLUSHER_PRIORITY as u32, -1).is_some();
    azos_ota::ota_floor_task(floor_task_made);
    if !floor_task_made {
        azos_records::kwarn!("[OTA] no room for the ota-floor task: the boot-good mark writes the TPM inside log-flush");
    }
    azos_actuation::sys_wdt::set_boot_good_hook(azos_ota::OTA_BOOT_GOOD_DELAY_S, ask_boot_good);
}
