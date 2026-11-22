// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A/B boot trust (Kconfig `BOOT_SLOTS`): slots, BOOTMETA writes, the boot
//! counter, confirmation, and the whole-system switch.
//!
//! Without this the kernel only reads the floor ([`crate::ota_floor`]) and
//! writes nothing to the volume.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

const SLOT_UNKNOWN: u32 = 0xFF;

use super::*;

/// Slot this boot is running (0 = A, 1 = B). Filled from BOOTMETA.
pub static CFG_OTA_ACTIVE_SLOT: AtomicU32 = AtomicU32::new(0);

/// Unconfirmed boots of this slot. Reset when the boot is marked good.
pub static CFG_OTA_BOOT_COUNT: AtomicU32 = AtomicU32::new(0);

/// Unconfirmed boots allowed before rollback.
pub static CFG_OTA_MAX_BOOT_ATTEMPTS: AtomicU32 =
    AtomicU32::new(OTA_DEFAULT_MAX_BOOT_ATTEMPTS);

/// Slot a new image is written to.
pub fn ota_inactive_slot() -> u8 {
    pure::ota_inactive_slot_pure(CFG_OTA_ACTIVE_SLOT.load(Ordering::Acquire) as u8)
}

/// VFS path of `slot`. An unknown index is slot A.
#[must_use]
pub fn ota_slot_path(slot: u8) -> &'static [u8] {
    match slot {
        SLOT_A => OTA_SLOT_A_PATH,
        SLOT_B => OTA_SLOT_B_PATH,
        SLOT_R => OTA_SLOT_R_PATH,
        _      => OTA_SLOT_A_PATH,
    }
}

/// Slot named active in the in-memory copy of BOOTMETA.
pub fn ota_active_slot() -> u8 {
    CFG_OTA_ACTIVE_SLOT.load(Ordering::Acquire) as u8
}

/// The `/fat` volume as the VFS has it mounted. Unmounted, sync fails, and
/// nothing is reported written.
fn boot_volume() -> &'static dyn azos_fs::FileSystem {
    azos_fs::vfs_backend(b"/fat")
}

/// [`crate::vfs_store::replace_file`] on [`boot_volume`]. The error is the
/// step that failed, for the console.
pub(crate) fn fs_replace_file(path: &[u8], bytes: &[u8]) -> Result<(), &'static str> {
    crate::vfs_store::replace_file(boot_volume(), path, bytes)
}

/// Log which step failed when a BOOTMETA file was not written.
fn report_meta_write(path: &[u8], result: Result<(), &'static str>) {
    if let Err(step) = result {
        azos_records::kerr!(
            "[OTA] {} not written: {} failed",
            core::str::from_utf8(path).unwrap_or("BOOTMETA"),
            step
        );
    }
}

/// Write one dual-file record and flush the volume.
fn fs_write_meta_record(path: &[u8], record: &BootMetaRecord) {
    let mut buf = [0u8; OTA_META_RECORD_MAX_BYTES];
    let n = serialize_boot_meta_record(record, &mut buf);
    report_meta_write(path, fs_replace_file(path, &buf[..n.min(buf.len())]));
}

/// Plain `/fat/BOOTMETA` that `boot.cmd` imports with `env import -t`.
///
/// U-Boot does not know the CRC and `seq` pair. This file is that pair
/// projected into the format it does read. A torn write is tolerated.
/// `.A` and `.B` stay the kernel's copy and recover on their own. This
/// file only has to be right by the next time U-Boot boots.
fn fs_write_plain_boot_meta(meta: &BootMeta) {
    let mut buf = [0u8; OTA_META_RECORD_MAX_BYTES];
    let n = serialize_boot_meta(meta, &mut buf);
    report_meta_write(OTA_META_PATH, fs_replace_file(OTA_META_PATH, &buf[..n.min(buf.len())]));
}

/// Write `meta` to the older or invalid of `BOOTMETA.A` / `BOOTMETA.B`,
/// with the next `seq`, then project it into the plain file U-Boot reads.
/// A torn write leaves the other file valid.
pub fn ota_write_boot_meta(meta: &BootMeta) {
    let (rec_a, rec_b) = ota_read_boot_meta_records();
    let Some(target_slot) = ota_meta_write_target(rec_a, rec_b).filter(|_| !meta.refused) else {
        azos_records::kerr!("[OTA] BOOTMETA is refused: not written");
        return;
    };
    let current_best = ota_pick_boot_meta_record(rec_a.record(), rec_b.record());
    let next_seq = ota_next_seq(current_best);
    let target_path = if target_slot == SLOT_A {
        OTA_META_PATH_A
    } else {
        OTA_META_PATH_B
    };
    let record = BootMetaRecord { meta: *meta, seq: next_seq };
    fs_write_meta_record(target_path, &record);
    // U-Boot reads the plain file, not `.A`/`.B`.
    fs_write_plain_boot_meta(meta);
}

/// While BOOTMETA is refused, write only the plain file U-Boot reads, as
/// [`BootMeta::refused`] (slot R). The dual records stay. True when the
/// file reads back as R.
pub fn ota_steer_refused_to_recovery() -> bool {
    fs_write_plain_boot_meta(&BootMeta::refused());
    crate::read_plain_boot_meta().is_some_and(|m| m.active_slot == SLOT_R)
}

/// Floors still readable while BOOTMETA is refused. `None` if one cannot be read.
fn known_floors() -> Option<KnownFloors> {
    let fw_version = crate::secure_boot::secure_boot_recovery_fw_version()?;
    #[cfg(feature = "key-rotation")]
    let (key_epoch, mod_key_epoch, key_seq) = crate::keyset_dev::chain_floors()?;
    #[cfg(not(feature = "key-rotation"))]
    let (key_epoch, mod_key_epoch, key_seq) = (0, 0, 0);
    Some(KnownFloors { fw_version, sec_epoch: crate::floor::lift(0), key_epoch, key_seq, mod_key_epoch })
}

/// Rewrite a refused BOOTMETA from the signed recovery image. Both files and
/// the plain one, this build's format, every floor at what the boot can still
/// read ([`pure::ota_repair_allowed_pure`]). The record, read back.
pub fn ota_repair_boot_meta() -> Result<BootMeta, RepairRefusal> {
    let (a, b) = ota_read_boot_meta_records();
    let refused = ota_boot_meta_state(a, b) == MetaState::Refused;
    let known = known_floors().ok_or(RepairRefusal::Storage)?;
    let meta = pure::ota_repair_meta_pure(&known);
    pure::ota_repair_allowed_pure(refused, running_slot(), &meta, &known)?;
    let rec = BootMetaRecord { meta, seq: 1 };
    fs_write_meta_record(OTA_META_PATH_A, &rec);
    fs_write_meta_record(OTA_META_PATH_B, &rec);
    fs_write_plain_boot_meta(&meta);
    let (a, b) = ota_read_boot_meta_records();
    match ota_boot_meta_state(a, b) {
        MetaState::Record(r) if r.meta == meta => Ok(meta),
        _ => Err(RepairRefusal::Storage),
    }
}

/// Copy `active_slot` and `boot_count` into the runtime atomics.
pub fn ota_apply_meta(meta: &BootMeta) {
    CFG_OTA_ACTIVE_SLOT.store(u32::from(meta.active_slot), Ordering::Release);
    CFG_OTA_BOOT_COUNT.store(meta.boot_count, Ordering::Release);
}

/// This boot's unconfirmed mark, `slot << 32 | count`.
///
/// [`ota_boot_validate`] stores it once the record reads back. Whichever of
/// [`ota_mark_boot_good`] and [`ota_void_unconfirmed_boot`] runs first swaps
/// it to 0. Zero means nothing left to confirm or void. A validated boot
/// counts at least 1, so a count of 0 is never stored.
static UNCONFIRMED: AtomicU64 = AtomicU64::new(0);

/// One read-modify-write of BOOTMETA at a time. The watchdog's boot-good
/// mark and an orderly shutdown's void both take it.
static META_RMW: AtomicBool = AtomicBool::new(false);

struct MetaRmw;
impl MetaRmw {
    fn take() -> Self {
        while META_RMW
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        MetaRmw
    }
}
impl Drop for MetaRmw {
    fn drop(&mut self) {
        META_RMW.store(false, Ordering::Release);
    }
}

/// Hold `min_key_epoch`, `min_mod_key_epoch`, and `min_key_seq` at least at
/// the given values. Returns the update floor and sequence actually stored.
///
/// Under the confirmation lock. Read, raise, write, once, and only when
/// something rose.
#[cfg(feature = "key-rotation")]
pub(crate) fn ota_raise_key_floors(epoch: u32, mod_epoch: u32, seq: u32) -> (u32, u32) {
    let _g = MetaRmw::take();
    let mut meta = ota_read_boot_meta();
    if epoch > meta.min_key_epoch || mod_epoch > meta.min_mod_key_epoch || seq > meta.min_key_seq {
        meta.min_key_epoch = meta.min_key_epoch.max(epoch);
        meta.min_mod_key_epoch = meta.min_mod_key_epoch.max(mod_epoch);
        meta.min_key_seq = meta.min_key_seq.max(seq);
        ota_write_boot_meta(&meta);
    }
    (meta.min_key_epoch, meta.min_key_seq)
}

/// Rollback floor BOOTMETA keeps for native module `name`.
/// 0 when none is kept yet. `None` when every entry is taken by another name.
#[must_use]
pub fn ota_mod_floor(name: &[u8]) -> Option<u32> {
    ota_read_boot_meta().mod_floor(name)
}

/// Raise the module floor of `name` to `epoch`, under the confirmation lock.
/// Written only when it rose. `false` when it could not be kept.
pub fn ota_raise_mod_floor(name: &[u8], epoch: u32) -> bool {
    let _g = MetaRmw::take();
    let mut meta = ota_read_boot_meta();
    match meta.raise_mod_floor(name, epoch) {
        Ok(true) => {
            ota_write_boot_meta(&meta);
            true
        }
        Ok(false) => true,
        Err(_) => false,
    }
}

/// What [`ota_void_unconfirmed_boot`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VoidOutcome {
    /// This boot's +1 was taken back: `boot_count` went `from` -> `from - 1`.
    Voided { from: u32 },
    /// Nothing to void: the boot was already confirmed (or voided), or it
    /// never recorded a mark (no volume).
    NothingRecorded,
    /// The record no longer says what this boot wrote (an OTA install
    /// switched the slot and reset the count): left alone.
    RecordMoved,
}

/// An orderly reboot or power-off is about to happen. Take back this boot's
/// unconfirmed mark so the shutdown does not count as a crash.
///
/// Called from `sys_reboot` / `sys_shutdown` and the shell. Never from panic.
/// A crash or a reset still counts. Confirming instead would move `last_good`
/// and the floor for an image that has not run `OTA_BOOT_GOOD_DELAY_S`, and a
/// reboot out of safe mode would bless the image that put the device there.
/// Compare-and-decrement against what this boot wrote ([`ota_void_boot_pure`]),
/// under the same lock as the boot-good mark, so an install's fresh record
/// is not overwritten.
pub fn ota_void_unconfirmed_boot() -> VoidOutcome {
    let _g = MetaRmw::take();
    let packed = UNCONFIRMED.swap(0, Ordering::AcqRel);
    if packed == 0 {
        return VoidOutcome::NothingRecorded;
    }
    let (slot, count) = ((packed >> 32) as u8, packed as u32);
    let mut meta = ota_read_boot_meta();
    if !ota_void_boot_pure(&mut meta, slot, count) {
        azos_records::kprintln!(
            "[OTA] orderly shutdown: BOOTMETA no longer holds this boot's mark (slot={} count={}): left alone",
            ota_slot_char(meta.active_slot), meta.boot_count);
        return VoidOutcome::RecordMoved;
    }
    ota_write_boot_meta(&meta);
    ota_apply_meta(&meta);
    azos_records::kprintln!(
        "[OTA] orderly shutdown before the boot was confirmed: its mark voided (boot_count {} -> {})",
        count, meta.boot_count);
    VoidOutcome::Voided { from: count }
}

/// The slot the loader says it loaded (`azos.slot=` on the command line), or
/// [`SLOT_UNKNOWN`].
static LOADER_SLOT: AtomicU32 = AtomicU32::new(SLOT_UNKNOWN);

/// The slot whose image ran this boot, set by [`ota_boot_validate`]:
/// [`SLOT_UNKNOWN`] until then.
static RUNNING_SLOT: AtomicU32 = AtomicU32::new(SLOT_UNKNOWN);

/// Record what the loader said about the slot it loaded, from the kernel
/// command line. Before [`ota_boot_validate`]; `None` when it said nothing.
pub fn ota_set_loader_slot(slot: Option<u8>) {
    LOADER_SLOT.store(slot.map_or(SLOT_UNKNOWN, u32::from), Ordering::Release);
}

/// The slot whose image ran this boot, when the record and the loader agree.
fn running_slot() -> Option<u8> {
    match RUNNING_SLOT.load(Ordering::Acquire) {
        SLOT_UNKNOWN => None,
        r => Some(r as u8),
    }
}

/// Is this boot's unconfirmed mark still outstanding?
#[must_use]
pub fn ota_boot_unconfirmed() -> bool {
    UNCONFIRMED.load(Ordering::Acquire) != 0
}

/// Mark this boot good. `boot_count` goes to zero, `last_good` follows the slot.
///
/// Confirms only what ran. The record must still hold this boot's own mark
/// ([`ota_confirm_boot_pure`]), so an install that moved the slot is not
/// blessed and its floors do not advance from a slot that did not run.
/// A refusal leaves the record, the counters, and the mark alone.
///
/// This is where a boot stops counting as a crash. `boot_count` is the
/// watchdog's counter (see [`ota_boot_validate`]), so the in-memory copy is
/// cleared here, after the record is written.
pub fn ota_mark_boot_good() {
    let _g = MetaRmw::take();
    let packed = UNCONFIRMED.load(Ordering::Acquire);
    let recorded = (packed != 0).then(|| ((packed >> 32) as u8, packed as u32));
    let running = running_slot();
    let mut meta = ota_read_boot_meta();
    if let Err(why) = ota_confirm_boot_pure(&mut meta, recorded, running) {
        azos_records::kerr!(
            "[OTA] Boot NOT confirmed: {:?} (record: slot={} count={}); record, floors and counters left alone",
            why, ota_slot_char(meta.active_slot), meta.boot_count);
        return;
    }
    UNCONFIRMED.store(0, Ordering::Release);
    // Hardware floor first. A crash between the two leaves it ahead of the
    // volume, and the floor only moves up. The confirmed slot's epoch, never
    // `meta.min_sec_epoch`. That field is the volume's number, and a forged
    // one must not reach a floor that cannot come down.
    floor::commit(pure::ota_confirmed_epoch(&meta));
    ota_write_boot_meta(&meta);
    CFG_OTA_BOOT_COUNT.store(0, Ordering::Release);
    azos_wdt::crash_counter_reset();
    azos_records::kprintln!("[OTA] Boot marked good (slot={})",
        ota_slot_char(meta.active_slot));
}

/// May a kernel-only receive replace the inactive slot now? Asked before it
/// writes anything and again before it promotes (`ota_recv_allowed_pure`).
pub fn ota_recv_guard() -> Result<(), RecvRefusal> {
    let _g = MetaRmw::take();
    let meta = ota_read_boot_meta();
    ota_recv_allowed_pure(
        &meta, ota_boot_unconfirmed(), CFG_OTA_MAX_BOOT_ATTEMPTS.load(Ordering::Relaxed), running_slot())
}

/// The record side of a kernel-only install: under the lock the confirmation
/// takes, the guard is decided again on the record as it stands, and only then
/// does it name `target` active ([`ota_kernel_install_pure`]).
pub fn ota_commit_kernel_install(
    target: u8,
    fw_version: u32,
    authenticated: Option<u32>,
    image_size: u32,
    image_crc: u32,
) -> Result<(), RecvRefusal> {
    let _g = MetaRmw::take();
    let mut meta = ota_read_boot_meta();
    ota_recv_allowed_pure(
        &meta, ota_boot_unconfirmed(), CFG_OTA_MAX_BOOT_ATTEMPTS.load(Ordering::Relaxed), running_slot())?;
    ota_kernel_install_pure(&mut meta, target, fw_version, authenticated, image_size, image_crc);
    ota_write_boot_meta(&meta);
    ota_apply_meta(&meta);
    Ok(())
}

/// CRC-32 of the raw `.BIN` matches the size and CRC BOOTMETA recorded at receive.
#[must_use] 
pub fn ota_verify_slot(slot: u8) -> bool {
    let meta = ota_read_boot_meta();
    let expected_crc = meta.slot_crc(slot);
    let expected_size = meta.slot_size(slot);

    if expected_size == 0 {
        return false;
    }

    let path = ota_slot_path(slot);
    let mut fd_table = azos_fs::ScratchFds::new();
    let fd = azos_fs::vfs_open(&mut fd_table, path, azos_fs::O_RDONLY);
    if fd < 0 { return false; }

    let mut crc_state = Crc32State::new();
    let mut total_read = 0u32;
    let mut chunk = [0u8; OTA_RECV_BUF_SIZE];

    loop {
        let got = azos_fs::vfs_read(&mut fd_table, fd,
                                         chunk.as_mut_ptr(), chunk.len());
        if got <= 0 { break; }
        crc_state.update(&chunk[..got as usize]);
        total_read += got as u32;
    }
    azos_fs::vfs_close(&mut fd_table, fd);

    if total_read != expected_size {
        return false;
    }

    crc_state.finalize() == expected_crc
}

/// `(version, size, crc)` from BOOTMETA, for a status line. The version is
/// the sender's, not the authenticated one.
#[must_use] 
pub fn ota_slot_info(slot: u8) -> (u32, u32, u32) {
    let meta = ota_read_boot_meta();
    (meta.slot_version(slot), meta.slot_size(slot), meta.slot_crc(slot))
}

/// What [`ota_boot_validate`] found and wrote.
#[derive(Clone, Copy, Debug)]
pub struct BootValidation {
    /// The boot metadata as written back (possibly rolled back).
    pub meta: BootMeta,
    /// The slot whose image this boot runs (the one the bootloader loaded):
    /// after a rollback `meta.active_slot` is the NEXT boot's, not this one
    /// ([`pure::BootTick`]). The boot gate checks this slot.
    pub running_slot: u8,
    /// `boot_count` as read, before this boot's increment: the consecutive
    /// boots that were never marked good ([`ota_mark_boot_good`]). This is
    /// the watchdog's crash counter; the kernel loads it into
    /// `wdt::CRASH_COUNTER` and hands it to the recovery decision.
    pub prior_unconfirmed: u32,
    /// Neither `BOOTMETA.A` nor `BOOTMETA.B` held a valid record before this
    /// boot wrote one (a fresh volume, or one with only the legacy file).
    pub fresh: bool,
    /// A re-read after the write returned this boot's `boot_count`: the
    /// unconfirmed mark is on the volume, not only in memory.
    pub recorded: bool,
    /// What the FSM did. `Exhausted` and `RollbackRefused` are the boots
    /// whose attempts are spent ([`ota_boot_exhausted`]): safe mode.
    pub outcome: BootValidateOutcome,
    /// `max_attempts` the FSM ran with.
    pub max_attempts: u32,
    /// What the loader said about the slot it loaded, against the record.
    pub attested: pure::RunningSlot,
}

/// Count this boot, and roll back if the slot is stuck.
///
/// After the volume is mounted, before tasks start. This call increments
/// `boot_count`. [`ota_mark_boot_good`] (from `sys-wdt`, after
/// `OTA_BOOT_GOOD_DELAY_S`) clears it. A panic, hang, or power loss in
/// between leaves it raised. The next boot reads that as its crash count
/// ([`BootValidation::prior_unconfirmed`]).
pub fn ota_boot_validate() -> BootValidation {
    let (rec_a, rec_b) = ota_read_boot_meta_records();
    let fresh = rec_a == MetaFile::Unusable && rec_b == MetaFile::Unusable;
    let mut meta = ota_read_boot_meta();
    let prior_unconfirmed = meta.boot_count;
    let max_attempts = CFG_OTA_MAX_BOOT_ATTEMPTS.load(Ordering::Relaxed);

    // Increment, and maybe roll back. The slot in RAM is the one before that.
    let pure::BootTick { outcome, running: record_slot } = pure::ota_boot_tick_pure(&mut meta, max_attempts);
    let attested = pure::ota_running_slot_pure(record_slot, match LOADER_SLOT.load(Ordering::Acquire) {
        SLOT_UNKNOWN => None,
        l => Some(l as u8),
    }, cfg!(feature = "loader-attests-slot"));
    let running_slot = attested.slot();
    // Only a slot the record and the loader agree ran can be confirmed, and the
    // kernel-only receive compares the record against it: on a disagreement the
    // boot does not know which image executes.
    RUNNING_SLOT.store(attested.confirmable().map_or(SLOT_UNKNOWN, u32::from), Ordering::Release);
    match attested {
        pure::RunningSlot::Mismatch { loader, record } => azos_records::kerr!(
            "[OTA] The loader ran slot {} but BOOTMETA names slot {}: this boot is judged as slot {} \
             and will not be confirmed",
            ota_slot_char(loader), ota_slot_char(record), ota_slot_char(loader)),
        pure::RunningSlot::Missing(record) => azos_records::kerr!(
            "[OTA] The loader did not name the slot it loaded but this build requires it: BOOTMETA names slot {}, \
             this boot is judged as that slot and will not be confirmed",
            ota_slot_char(record)),
        pure::RunningSlot::Unattested(_) => azos_records::kprintln!(
            "[OTA] The loader did not name the slot it loaded: the running slot is taken from BOOTMETA"),
        pure::RunningSlot::Attested(_) => {}
    }

    if outcome == BootValidateOutcome::RolledBack {
        azos_records::kwarn!(
            "[OTA] Boot loop detected (max={}) — rolling back to slot {}",
            max_attempts,
            ota_slot_char(meta.last_good));
    } else if outcome == BootValidateOutcome::Exhausted {
        azos_records::kerr!(
            "[OTA] Boot loop detected (max={}) with nothing to roll back to: slot {} IS \
             last_good. Count kept at {}; boot attempts exhausted.",
            max_attempts,
            ota_slot_char(meta.active_slot),
            meta.boot_count);
    } else if outcome == BootValidateOutcome::RollbackRefused {
        // The fallback failed secure boot. Rolling back would select it.
        // Loud, because the device needs an install or a reflash, and a quiet
        // rollback is the attack.
        azos_records::kerr!(
            "[OTA] Boot loop detected (max={}) — REFUSING to roll back: slot {} \
             failed secure-boot verification (bad_slots={:#04x}). Staying on \
             slot {}; install a signed image or reflash.",
            max_attempts,
            ota_slot_char(meta.last_good),
            meta.bad_slots,
            ota_slot_char(meta.active_slot));
    }

    ota_write_boot_meta(&meta);
    ota_apply_meta(&meta);
    let recorded = ota_read_boot_meta().boot_count == meta.boot_count;
    // A boot whose loader ran another slot than the record names confirms
    // nothing: there is no mark of its own to compare against.
    if recorded && meta.boot_count != 0 && attested.confirmable().is_some() {
        UNCONFIRMED.store(
            (u64::from(meta.active_slot) << 32) | u64::from(meta.boot_count),
            Ordering::Release);
    }

    // `bad_slots` is on this line because the boot gate prints its own
    // "recorded" line only when the mask changes. A verdict from an earlier
    // boot would otherwise disappear, and the point of writing it is that it
    // is still there.
    azos_records::kprintln!("[OTA] Boot: slot={} count={}/{} last_good={} bad_slots={:#04x}",
        ota_slot_char(meta.active_slot),
        meta.boot_count, max_attempts,
        ota_slot_char(meta.last_good),
        meta.bad_slots);

    BootValidation { meta, running_slot, prior_unconfirmed, fresh, recorded, outcome, max_attempts, attested }
}

/// `KERN_<slot>.SIG` as the VFS spells it. The secure-boot gate reads the
/// same file by the root-relative name from `secure_boot_sig_path`.
fn ota_sig_path(slot: u8) -> &'static [u8] {
    match slot {
        SLOT_B => b"/fat/KERN_B.SIG",
        _      => b"/fat/KERN_A.SIG",
    }
}

/// Write the signature that arrived with a promoted kernel as `KERN_<slot>.SIG`.
/// After the image, not before. A cut between the two leaves them mismatched,
/// and the next boot brands the slot failed until another push.
pub fn ota_write_sidecar(slot: u8, sig: &[u8]) -> Result<(), &'static str> {
    fs_replace_file(ota_sig_path(slot), sig)
}

// Stage and switch share their numbers with the envelope's `OtaOp`.
const _: () = {
    assert!(update::Apply::Stage as u8 == azos_common::envelope::OtaOp::Stage as u8);
    assert!(update::Apply::Switch as u8 == azos_common::envelope::OtaOp::Switch as u8);
};

/// Why [`ota_update_switch`] did not switch. In every case BOOTMETA still
/// names the slot it named before.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UpdateError {
    /// No update key is installed (`SECURE_BOOT_PUBKEY` is all zeros): a
    /// whole-system update is never installed on trust.
    NoKey,
    /// The staged set is not valid or not admissible, or the kernel could not be
    /// promoted.
    Switch(update::SwitchError),
    /// The record was written and did not read back as written.
    Record,
    /// Another switch is running.
    Busy,
    /// This boot has not been confirmed yet ([`ota_mark_boot_good`] has not run):
    /// the system that is running has not proven itself, so it is not replaced,
    /// and the confirmation that is still to come would otherwise land on the
    /// slot just switched to.
    BootUnconfirmed,
}

/// Manifest buffers, about 3.6 KiB, in `.bss` rather than on the caller's stack.
/// [`ota_update_switch`] holds the claim for the whole call. The volume I/O
/// is long, so a second caller is refused instead of waited for, and no
/// spinlock is held across it.
static UPDATE_WORK: azos_sync::claim::Claim<update::Work> = azos_sync::claim::Claim::new(update::Work::new());

/// Make the staged set the one that boots.
///
/// The set is verified again here, against the key and the floors only this
/// side holds. Anyone can have written the directory. The kernel and its
/// signature are promoted and hashed where the boot will load them. Then one
/// BOOTMETA record names the slot active with a fresh count
/// ([`ota_switch_pure`]). Until that write, the old slot is still active.
///
/// The new system boots on trial. [`ota_mark_boot_good`] moves `last_good`
/// and both floors. `ota_boot_validate` rolls the whole slot back if it never
/// is confirmed. Ring 3 stages. It does not call this.
pub fn ota_update_switch() -> Result<update::Verified, UpdateError> {
    if azos_crypto::sig::TrustedKeys::is_empty(&crate::trusted_keys()) {
        return Err(UpdateError::NoKey);
    }
    let mut work = UPDATE_WORK.try_acquire().ok_or(UpdateError::Busy)?;
    if UNCONFIRMED.load(Ordering::Acquire) != 0 {
        return Err(UpdateError::BootUnconfirmed);
    }

    // Slow part, on a snapshot, without the BOOTMETA lock. Hashing a kernel
    // on FAT takes long, and `MetaRmw` is the spinlock sys-wdt's confirmation
    // takes at a higher priority.
    let snapshot = ota_read_boot_meta();
    let slot = pure::ota_inactive_slot_pure(snapshot.active_slot);
    let dev = update::Device {
        platform: Some(ota_current_platform()),
        meta: snapshot,
        max_kernel_size: OTA_MAX_IMAGE_SIZE.min(u32::MAX as usize) as u32,
    };
    let boot = update::BootPaths { kernel: ota_slot_path(slot), kernel_sig: ota_sig_path(slot) };

    let mut store = crate::vfs_store::VfsStore::new(boot_volume());
    let mut buf = [0u8; OTA_RECV_BUF_SIZE];
    let v = update::switch(&mut store, &dev, &crate::trusted_keys(), &boot, &mut work, &mut buf)
        .map_err(UpdateError::Switch)?;

    // Read the record again under the lock and decide again. A rollback or
    // another install during the copy shows up here, and the switch refuses
    // what no longer fits.
    let _g = MetaRmw::take();
    let mut meta = ota_read_boot_meta();
    ota_switch_pure(&mut meta, v.slot, &v.set())
        .map_err(|r| UpdateError::Switch(update::SwitchError::Refused(update::refusal_of(r))))?;
    ota_write_boot_meta(&meta);
    ota_apply_meta(&meta);
    let back = ota_read_boot_meta();
    if back.active_slot != meta.active_slot || back.sec_epoch_a != meta.sec_epoch_a
        || back.sec_epoch_b != meta.sec_epoch_b
    {
        return Err(UpdateError::Record);
    }
    azos_records::kprintln!(
        "[OTA] System update: slot {} (epoch {}, fw {}) switched to; reboot to apply, it confirms after the boot is good",
        ota_slot_char(v.slot), v.sec_epoch, v.fw_version);
    Ok(v)
}

/// Withdraw the signed set of `slot` (its marker), for an install that puts a
/// kernel into the slot without one: the files left there are the previous
/// system's, and nothing may treat them as a set. The record side is
/// [`ota_kernel_install_pure`], which zeroes the slot's epoch.
pub fn ota_unstage_slot(slot: u8) -> Result<(), update::IoErr> {
    update::unstage(&mut crate::vfs_store::VfsStore::new(boot_volume()), slot)
}

/// What [`ota_install_boot_set`] decided for this boot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootSetOutcome {
    /// The running slot holds no signed set (a kernel-only install, or one that
    /// never had a set): the files of the volume's root are the system's.
    RootFiles,
    /// The running slot's set is in force: `files` names of it now resolve to
    /// the set's directory.
    Set { slot: u8, sec_epoch: u32, files: usize },
    /// BOOTMETA says the slot holds a set of that epoch and the directory does
    /// not hold it, or holds one that does not verify. The root files stay,
    /// which are not this kernel's: the boot must not be confirmed.
    Refused { slot: u8, why: update::Refusal },
}

/// Resolve the running slot's files: the first thing the boot does once the
/// volume is mounted, before the configuration, the topology or any image is
/// read.
///
/// The running slot is the one BOOTMETA names active as it stands at boot (the
/// boot's own validation moves it only for the next boot), read here without
/// counting the boot. A slot with a signed set ([`update::boot_set`]) gets its
/// names installed in the VFS as the root overlay; any other leaves the
/// volume's root as the system.
pub fn ota_install_boot_set() -> BootSetOutcome {
    let meta = ota_read_boot_meta();
    let Some(mut work) = UPDATE_WORK.try_acquire() else {
        // Nothing else runs before the set is installed. A busy claim is a refusal.
        return BootSetOutcome::Refused { slot: meta.active_slot, why: update::Refusal::Io(update::Io::Read) };
    };
    let mut store = crate::vfs_store::VfsStore::new(boot_volume());
    match update::boot_set(&mut store, &meta, &crate::trusted_keys(), &mut work) {
        Ok(None) => BootSetOutcome::RootFiles,
        Ok(Some(set)) => {
            let files = set.names().count();
            if azos_fs::vfs_set_root_overlay(set.dir, set.names()) {
                BootSetOutcome::Set { slot: meta.active_slot, sec_epoch: set.sec_epoch, files }
            } else {
                BootSetOutcome::Refused { slot: meta.active_slot, why: update::Refusal::Format }
            }
        }
        Err(why) => BootSetOutcome::Refused { slot: meta.active_slot, why },
    }
}
