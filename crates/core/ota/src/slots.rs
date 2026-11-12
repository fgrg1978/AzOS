// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A/B boot trust (Kconfig `BOOT_SLOTS`): the slots, the BOOTMETA writes, the
//! boot counter and its confirmation, slot verification and the whole-system
//! update's switch. Without it the kernel reads BOOTMETA's floor only
//! ([`crate::ota_floor`]) and writes nothing to the volume.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

const SLOT_UNKNOWN: u32 = 0xFF;

use super::*;

// ── Runtime atomics (populated from BOOTMETA at boot) ──────────────────────

/// Active boot slot (0 = A, 1 = B).
pub static CFG_OTA_ACTIVE_SLOT: AtomicU32 = AtomicU32::new(0);

/// Current boot count (incremented each boot, reset on success).
pub static CFG_OTA_BOOT_COUNT: AtomicU32 = AtomicU32::new(0);

/// Maximum boot attempts before automatic rollback.
pub static CFG_OTA_MAX_BOOT_ATTEMPTS: AtomicU32 =
    AtomicU32::new(OTA_DEFAULT_MAX_BOOT_ATTEMPTS);

// ── Slot management (FS-aware wrappers) ────────────────────────────────────

/// Return the inactive slot (the slot we write new firmware to).
pub fn ota_inactive_slot() -> u8 {
    pure::ota_inactive_slot_pure(CFG_OTA_ACTIVE_SLOT.load(Ordering::Acquire) as u8)
}

/// Return the FAT32 path for the given slot.
#[must_use]
pub fn ota_slot_path(slot: u8) -> &'static [u8] {
    match slot {
        SLOT_A => OTA_SLOT_A_PATH,
        SLOT_B => OTA_SLOT_B_PATH,
        SLOT_R => OTA_SLOT_R_PATH,
        _      => OTA_SLOT_A_PATH, // defensive default
    }
}

/// Return the active slot index.
pub fn ota_active_slot() -> u8 {
    CFG_OTA_ACTIVE_SLOT.load(Ordering::Acquire) as u8
}

/// Replace the file at `path` with `bytes` (open with `O_CREAT|O_TRUNC`,
/// write, close) and flush the volume.
///
/// Returns the step that failed, for the console. Every BOOTMETA writer used
/// to ignore all three return values, so a record the volume refused — gate
/// 192: a new `/fat/BOOTMETA.B` on a root directory whose chain was full —
/// left no trace but its absence. For the FAT32 proxy the directory entry
/// and the data are written by the CLOSE, so that is the step a refused
/// create reports. The result is diagnostic only: every caller's decision
/// still rests on reading the record back (`secure_boot_steer_to_recovery`),
/// because a successful close is not proof that the record parses.
pub(crate) fn fs_replace_file(path: &[u8], bytes: &[u8]) -> Result<(), &'static str> {
    let mut fd_table = azos_fs::ScratchFds::new();
    let fd = azos_fs::vfs_open(&mut fd_table, path,
        azos_fs::O_WRONLY | azos_fs::O_CREAT | azos_fs::O_TRUNC);
    if fd < 0 {
        return Err("open");
    }
    let written = azos_fs::vfs_write(&mut fd_table, fd, bytes.as_ptr(), bytes.len());
    let closed = azos_fs::vfs_close(&mut fd_table, fd);
    // Flush the FAT32 dirty cache so the record is durable on disk
    // before we return. A torn write here is exactly the case
    // OT02.B is designed to survive — but we still want each record
    // to be as durable as possible, and a record the volume did not
    // flush is reported like one it did not take.
    let synced = azos_fs::fat32_sync().is_ok();
    pure::ota_replace_verdict_pure(written as isize, bytes.len(), closed, synced)
}

/// Say that a BOOTMETA file was not written, and at which step.
fn report_meta_write(path: &[u8], result: Result<(), &'static str>) {
    if let Err(step) = result {
        azos_drv_sys::kerr!(
            "[OTA] {} not written: {} failed",
            core::str::from_utf8(path).unwrap_or("BOOTMETA"),
            step
        );
    }
}

/// Write a BOOTMETA record to disk and request a flush.
fn fs_write_meta_record(path: &[u8], record: &BootMetaRecord) {
    let mut buf = [0u8; OTA_META_RECORD_MAX_BYTES];
    let n = serialize_boot_meta_record(record, &mut buf);
    report_meta_write(path, fs_replace_file(path, &buf[..n.min(buf.len())]));
}

/// Write the plain, single-file `/fat/BOOTMETA` that U-Boot's `boot.cmd`
/// reads via `env import -t`. This is the kernel's dual-file `.A`/`.B`
/// scheme's *view* projected into the legacy format U-Boot understands —
/// U-Boot has no knowledge of the CRC/seq dual-file protocol. A torn
/// write here is accepted: `.A`/`.B` remain the kernel's own source of
/// truth and recover independently; this file only has to be *eventually*
/// consistent for U-Boot's next boot decision.
fn fs_write_plain_boot_meta(meta: &BootMeta) {
    let mut buf = [0u8; OTA_META_RECORD_MAX_BYTES];
    let n = serialize_boot_meta(meta, &mut buf);
    report_meta_write(OTA_META_PATH, fs_replace_file(OTA_META_PATH, &buf[..n.min(buf.len())]));
}

/// Read both dual-file records and the legacy single-file fallback.
/// Write boot metadata using the dual-file scheme.
///
/// Picks the older (or invalid) of `BOOTMETA.A`/`BOOTMETA.B` as the
/// target, increments the sequence number, and writes the new record.
/// A torn write here is recoverable on next boot — the previous record
/// in the *other* file remains valid.
pub fn ota_write_boot_meta(meta: &BootMeta) {
    let (rec_a, rec_b) = ota_read_boot_meta_records();
    let current_best = ota_pick_boot_meta_record(rec_a, rec_b);
    let next_seq = ota_next_seq(current_best);
    let target_slot = ota_pick_meta_write_slot(rec_a, rec_b);
    let target_path = if target_slot == SLOT_A {
        OTA_META_PATH_A
    } else {
        OTA_META_PATH_B
    };
    let record = BootMetaRecord { meta: *meta, seq: next_seq };
    fs_write_meta_record(target_path, &record);
    // Keep U-Boot's view (boot.cmd's `env import -t` of the plain file)
    // in sync with what the kernel just decided.
    fs_write_plain_boot_meta(meta);
}

/// Apply boot metadata to runtime atomics.
pub fn ota_apply_meta(meta: &BootMeta) {
    CFG_OTA_ACTIVE_SLOT.store(u32::from(meta.active_slot), Ordering::Release);
    CFG_OTA_BOOT_COUNT.store(meta.boot_count, Ordering::Release);
}

/// What THIS boot recorded as its unconfirmed mark: `slot << 32 | count`,
/// written by [`ota_boot_validate`] once the record read back, and taken
/// (swapped to 0) by whichever of [`ota_mark_boot_good`] and
/// [`ota_void_unconfirmed_boot`] runs first. 0 = nothing left to confirm or
/// void (a count of 0 is never recorded: a validated boot counts at least 1).
static UNCONFIRMED: AtomicU64 = AtomicU64::new(0);

/// Serializes the two read-modify-write passes over BOOTMETA that can race
/// at run time: sys-wdt's boot-good mark and an orderly shutdown's void.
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

/// Hold BOOTMETA's raise-only `min_key_epoch` and `min_key_seq` (the floor and the last record of the
/// update key set) at least at `epoch` and `seq`, and return what it holds. Under the lock the
/// confirmation takes: the record is read, raised and written as one step, once, and only when something rose.
#[cfg(feature = "key-rotation")]
pub(crate) fn ota_raise_key_floors(epoch: u32, seq: u32) -> (u32, u32) {
    let _g = MetaRmw::take();
    let mut meta = ota_read_boot_meta();
    if epoch > meta.min_key_epoch || seq > meta.min_key_seq {
        meta.min_key_epoch = meta.min_key_epoch.max(epoch);
        meta.min_key_seq = meta.min_key_seq.max(seq);
        ota_write_boot_meta(&meta);
    }
    (meta.min_key_epoch, meta.min_key_seq)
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

/// An ORDERLY reboot or power-off is about to happen: take back this boot's
/// own unconfirmed mark, so the shutdown does not count as a crash.
/// Called by `sys_reboot`/`sys_shutdown` (through the
/// kernel's hook, `crates/core/syscall`) and by the shell's `reboot`/`shutdown`,
/// never by the panic path: a crash or a reset still counts.
///
/// Voids rather than confirms: confirming would move `last_good` and the
/// anti-rollback floor for an image that has not run its
/// `OTA_BOOT_GOOD_DELAY_S`, and would let a reboot out of safe mode bless the
/// image that put the device there. Compare-and-decrement against what this
/// boot wrote ([`ota_void_boot_pure`]), under the lock the boot-good mark
/// takes, so an OTA install's fresh record is never overwritten.
pub fn ota_void_unconfirmed_boot() -> VoidOutcome {
    let _g = MetaRmw::take();
    let packed = UNCONFIRMED.swap(0, Ordering::AcqRel);
    if packed == 0 {
        return VoidOutcome::NothingRecorded;
    }
    let (slot, count) = ((packed >> 32) as u8, packed as u32);
    let mut meta = ota_read_boot_meta();
    if !ota_void_boot_pure(&mut meta, slot, count) {
        azos_drv_sys::kprintln!(
            "[OTA] orderly shutdown: BOOTMETA no longer holds this boot's mark (slot={} count={}): left alone",
            ota_slot_char(meta.active_slot), meta.boot_count);
        return VoidOutcome::RecordMoved;
    }
    ota_write_boot_meta(&meta);
    ota_apply_meta(&meta);
    azos_drv_sys::kprintln!(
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

/// Mark the current boot as successful (reset `boot_count`, set `last_good`).
///
/// Confirms only what ran: the record must still hold this boot's own mark
/// ([`ota_confirm_boot_pure`]), so an install that moved the active slot since
/// is never blessed, and its floors never advance from a slot that did not run.
/// A refusal leaves the record, the counters and the mark as they were.
///
/// This is also the one point where a boot stops counting as a crash:
/// `boot_count` IS the watchdog's crash counter (see [`ota_boot_validate`]),
/// so its in-memory copy is cleared here, after the record is written.
pub fn ota_mark_boot_good() {
    let _g = MetaRmw::take();
    let packed = UNCONFIRMED.load(Ordering::Acquire);
    let recorded = (packed != 0).then(|| ((packed >> 32) as u8, packed as u32));
    let running = running_slot();
    let mut meta = ota_read_boot_meta();
    if let Err(why) = ota_confirm_boot_pure(&mut meta, recorded, running) {
        azos_drv_sys::kerr!(
            "[OTA] Boot NOT confirmed: {:?} (record: slot={} count={}); record, floors and counters left alone",
            why, ota_slot_char(meta.active_slot), meta.boot_count);
        return;
    }
    UNCONFIRMED.store(0, Ordering::Release);
    // The hardware floor first: a crash between the two leaves it ahead of the
    // volume's, which only holds the floor higher. It gets the confirmed
    // slot's epoch, never `meta.min_sec_epoch`: that is the volume's number,
    // and a forged one must not reach a floor that cannot come down.
    floor::commit(pure::ota_confirmed_epoch(&meta));
    ota_write_boot_meta(&meta);
    CFG_OTA_BOOT_COUNT.store(0, Ordering::Release);
    azos_drv_sys::wdt::crash_counter_reset();
    azos_drv_sys::kprintln!("[OTA] Boot marked good (slot={})",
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

// ── Slot CRC verification (FS) ─────────────────────────────────────────────

/// Verify CRC-32 of a raw firmware file against the expected CRC from BOOTMETA.
///
/// The .BIN file is a raw kernel binary (no header). The expected CRC and
/// size come from BOOTMETA, which was set during the OTA receive.
///
/// Returns `true` if the file exists, size matches, and CRC matches.
#[must_use] 
pub fn ota_verify_slot(slot: u8) -> bool {
    let meta = ota_read_boot_meta();
    let expected_crc = meta.slot_crc(slot);
    let expected_size = meta.slot_size(slot);

    if expected_size == 0 {
        return false; // no firmware recorded for this slot
    }

    let path = ota_slot_path(slot);
    let mut fd_table = azos_fs::ScratchFds::new();
    let fd = azos_fs::vfs_open(&mut fd_table, path, azos_fs::O_RDONLY);
    if fd < 0 { return false; }

    // Stream file and compute CRC-32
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

/// Get the slot info (version, size, crc) from BOOTMETA for display.
#[must_use] 
pub fn ota_slot_info(slot: u8) -> (u32, u32, u32) {
    let meta = ota_read_boot_meta();
    (meta.slot_version(slot), meta.slot_size(slot), meta.slot_crc(slot))
}

// ── Boot-time validation (called from kernel_main) ─────────────────────────

/// What [`ota_boot_validate`] found and did.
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

/// Boot-time OTA validation: increment `boot_count`, rollback if stuck.
///
/// Call after FAT32 is mounted and config is loaded, before starting tasks.
///
/// `boot_count` is the one unconfirmed-boot counter on the device: this call
/// counts the boot, [`ota_mark_boot_good`] (from `sys-wdt`, after
/// `OTA_BOOT_GOOD_DELAY_S` of uptime) clears it. A boot that panics, hangs or
/// loses power in between leaves it raised for the next boot, which reads it
/// as its crash count ([`BootValidation::prior_unconfirmed`]). It used to have
/// a twin, `/fat/BOOTCNT.BIN`, cleared at the end of late init instead.
pub fn ota_boot_validate() -> BootValidation {
    let (rec_a, rec_b) = ota_read_boot_meta_records();
    let fresh = rec_a.is_none() && rec_b.is_none();
    let mut meta = ota_read_boot_meta();
    let prior_unconfirmed = meta.boot_count;
    let max_attempts = CFG_OTA_MAX_BOOT_ATTEMPTS.load(Ordering::Relaxed);

    // Pure FSM does the increment + possible rollback.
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
        pure::RunningSlot::Mismatch { loader, record } => azos_drv_sys::kerr!(
            "[OTA] The loader ran slot {} but BOOTMETA names slot {}: this boot is judged as slot {} \
             and will not be confirmed",
            ota_slot_char(loader), ota_slot_char(record), ota_slot_char(loader)),
        pure::RunningSlot::Missing(record) => azos_drv_sys::kerr!(
            "[OTA] The loader did not name the slot it loaded but this build requires it: BOOTMETA names slot {}, \
             this boot is judged as that slot and will not be confirmed",
            ota_slot_char(record)),
        pure::RunningSlot::Unattested(_) => azos_drv_sys::kprintln!(
            "[OTA] The loader did not name the slot it loaded: the running slot is taken from BOOTMETA"),
        pure::RunningSlot::Attested(_) => {}
    }

    if outcome == BootValidateOutcome::RolledBack {
        azos_drv_sys::kwarn!(
            "[OTA] Boot loop detected (max={}) — rolling back to slot {}",
            max_attempts,
            ota_slot_char(meta.last_good));
    } else if outcome == BootValidateOutcome::Exhausted {
        azos_drv_sys::kerr!(
            "[OTA] Boot loop detected (max={}) with nothing to roll back to: slot {} IS \
             last_good. Count kept at {}; boot attempts exhausted.",
            max_attempts,
            ota_slot_char(meta.active_slot),
            meta.boot_count);
    } else if outcome == BootValidateOutcome::RollbackRefused {
        // The one case where a boot loop is NOT answered by a rollback: the
        // fallback slot is recorded in `bad_slots` as having failed secure
        // boot. Loud, because the device is now in a state that needs an OTA
        // or a reflash — and silent-and-rolling-back is precisely the attack.
        azos_drv_sys::kerr!(
            "[OTA] Boot loop detected (max={}) — REFUSING to roll back: slot {} \
             failed secure-boot verification (bad_slots={:#04x}). Staying on \
             slot {}; install a signed image or reflash.",
            max_attempts,
            ota_slot_char(meta.last_good),
            meta.bad_slots,
            ota_slot_char(meta.active_slot));
    }

    // Persist updated metadata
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

    // `bad_slots` is on this line, and not only on the boot gate's own
    // "recorded" line, because the gate prints that one ONLY when the mask
    // changes. Without this field, a verdict written by one boot would be
    // invisible on every boot after it — and "did it persist" is the whole
    // point of writing it down.
    azos_drv_sys::kprintln!("[OTA] Boot: slot={} count={}/{} last_good={} bad_slots={:#04x}",
        ota_slot_char(meta.active_slot),
        meta.boot_count, max_attempts,
        ota_slot_char(meta.last_good),
        meta.bad_slots);

    BootValidation { meta, running_slot, prior_unconfirmed, fresh, recorded, outcome, max_attempts, attested }
}

// ── Whole-system update: the switch (called by whoever holds the authority) ──

/// `KERN_<slot>.SIG` in the VFS's spelling (the secure-boot gate reads the same
/// files by their root-relative names, `secure_boot_sig_path`).
fn ota_sig_path(slot: u8) -> &'static [u8] {
    match slot {
        SLOT_B => b"/fat/KERN_B.SIG",
        _      => b"/fat/KERN_A.SIG",
    }
}

/// Write the signature file that arrived with a promoted kernel image as
/// `KERN_<slot>.SIG`, the sidecar the boot gate reads. Written after the image
/// is promoted: a cut between the two leaves the slot's image and sidecar
/// mismatched, which the next boot's check brands failed until a push repeats.
pub fn ota_write_sidecar(slot: u8, sig: &[u8]) -> Result<(), &'static str> {
    fs_replace_file(ota_sig_path(slot), sig)
}

/// The FAT32 volume as the stager's and the switch's [`update::Store`].
struct FatStore {
    fds: azos_fs::ScratchFds,
    /// Descriptors opened for writing: their close is followed by a flush.
    writing: u32,
}

impl FatStore {
    fn new() -> Self {
        FatStore { fds: azos_fs::ScratchFds::new(), writing: 0 }
    }

    fn missing(path: &[u8]) -> update::IoErr {
        if azos_fs::vfs_stat(path).is_none() { update::IoErr::Missing } else { update::IoErr::Io }
    }
}

// The step numbers of an update's two gated steps are the envelope's own.
const _: () = {
    assert!(update::Apply::Stage as u8 == azos_common::envelope::OtaOp::Stage as u8);
    assert!(update::Apply::Switch as u8 == azos_common::envelope::OtaOp::Switch as u8);
};

impl update::Store for FatStore {
    /// The effect gate's `ota` row for the calling Domain (a kernel task with
    /// no row, like the recovery console's, is not held).
    fn may_apply(&mut self, step: update::Apply, slot: u8) -> bool {
        use azos_common::envelope::{asked, Ask, OtaOp};
        let op = match step {
            update::Apply::Stage => OtaOp::Stage,
            update::Apply::Switch => OtaOp::Switch,
        };
        asked(Ask::Ota { op, slot })
    }

    fn open_read(&mut self, path: &[u8]) -> Result<u32, update::IoErr> {
        let fd = azos_fs::vfs_open(&mut self.fds, path, azos_fs::O_RDONLY);
        if fd < 0 { Err(Self::missing(path)) } else { Ok(fd as u32) }
    }

    fn read(&mut self, h: u32, buf: &mut [u8]) -> Result<usize, update::IoErr> {
        let n = azos_fs::vfs_read(&mut self.fds, h as i32, buf.as_mut_ptr(), buf.len());
        if n < 0 { Err(update::IoErr::Io) } else { Ok(n as usize) }
    }

    fn open_write(&mut self, path: &[u8]) -> Result<u32, update::IoErr> {
        let fd = azos_fs::vfs_open(&mut self.fds, path,
            azos_fs::O_WRONLY | azos_fs::O_CREAT | azos_fs::O_TRUNC);
        if fd < 0 {
            return Err(update::IoErr::Io);
        }
        self.writing |= 1 << fd;
        Ok(fd as u32)
    }

    fn write(&mut self, h: u32, data: &[u8]) -> Result<(), update::IoErr> {
        let n = azos_fs::vfs_write(&mut self.fds, h as i32, data.as_ptr(), data.len());
        if n < 0 || n as usize != data.len() { Err(update::IoErr::Io) } else { Ok(()) }
    }

    fn close(&mut self, h: u32) -> Result<(), update::IoErr> {
        let was_writing = self.writing & (1 << h) != 0;
        self.writing &= !(1 << h);
        let closed = azos_fs::vfs_close(&mut self.fds, h as i32);
        // The FAT32 proxy writes the entry and the data at the close; flush the
        // dirty cache so the file is on the medium before the record that
        // depends on it, as `fs_replace_file` does for BOOTMETA.
        let synced = !was_writing || azos_fs::fat32_sync().is_ok();
        if closed == 0 && synced { Ok(()) } else { Err(update::IoErr::Io) }
    }

    fn remove(&mut self, path: &[u8]) -> Result<(), update::IoErr> {
        azos_fs::vfs_unlink(path).map_err(|e| match e {
            azos_fs::FsErr::NotFound => update::IoErr::Missing,
            _ => update::IoErr::Io,
        })
    }

    fn ensure_dir(&mut self, path: &[u8]) -> Result<(), update::IoErr> {
        match azos_fs::vfs_stat(path) {
            Some(st) if st.is_dir => Ok(()),
            Some(_) => Err(update::IoErr::Io),
            None => azos_fs::vfs_mkdir(path).map_err(|_| update::IoErr::Io),
        }
    }

    fn entry(&mut self, dir: &[u8], index: usize, name: &mut [u8; update::NAME_BUF]) -> Option<usize> {
        let mut cookie = 0u64;
        let mut seen = 0usize;
        let mut ent = azos_fs::DirEnt::new();
        // The cookie is the backend's; walk it, skipping the dot entries a
        // backend may list, until the `index`-th real one.
        loop {
            cookie = azos_fs::vfs_readdir(dir, cookie, &mut ent).ok()??;
            let n = ent.name();
            if n == b"." || n == b".." {
                continue;
            }
            if seen == index {
                let len = n.len().min(update::NAME_BUF);
                name[..len].copy_from_slice(&n[..len]);
                return Some(len);
            }
            seen += 1;
        }
    }
}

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

/// The manifest buffers (~3.6 KiB): in `.bss`, not on the stack of whoever
/// asks. Owned by [`ota_update_switch`] while it runs: it does long volume
/// I/O, so it excludes by refusing a second caller (`try_acquire`), not by
/// spinning or queueing, and holds no lock across the I/O (a claim, rule F1).
static UPDATE_WORK: azos_sync::claim::Claim<update::Work> = azos_sync::claim::Claim::new(update::Work::new());

/// The switch of a whole-system update: the one step that makes the set staged
/// in the inactive slot (by the installer, or by anyone: it is verified here
/// again, against the key and the floors only this side holds) the one that
/// boots.
///
/// 1. The staged set is verified whole ([`update::verify_set`]) and admitted
///    against the boot record, including the epoch floor.
/// 2. The kernel and its signature are promoted into the slot's boot paths and
///    hashed where the boot will load them from.
/// 3. One BOOTMETA record names the slot active with a fresh boot count
///    ([`ota_switch_pure`]). Until it is written the old slot is the active one
///    and nothing about it has changed.
///
/// The new system then boots on trial: [`ota_mark_boot_good`] confirms it
/// (moving `last_good` and both floors), and `ota_boot_validate` rolls the whole
/// slot back if it never is.
///
/// Whoever calls this holds the authority to change the boot record; the
/// installer service in ring 3 does not, and only stages.
pub fn ota_update_switch() -> Result<update::Verified, UpdateError> {
    if azos_crypto::sig::TrustedKeys::is_empty(&crate::trusted_keys()) {
        return Err(UpdateError::NoKey);
    }
    let mut work = UPDATE_WORK.try_acquire().ok_or(UpdateError::Busy)?;
    if UNCONFIRMED.load(Ordering::Acquire) != 0 {
        return Err(UpdateError::BootUnconfirmed);
    }

    // The slow part, on a snapshot of the record and WITHOUT the BOOTMETA lock:
    // hashing and copying a kernel on FAT takes long, and `MetaRmw` is a spin
    // lock that sys-wdt's confirmation takes at a higher priority.
    let snapshot = ota_read_boot_meta();
    let slot = pure::ota_inactive_slot_pure(snapshot.active_slot);
    let dev = update::Device {
        platform: Some(ota_current_platform()),
        meta: snapshot,
        max_kernel_size: OTA_MAX_IMAGE_SIZE.min(u32::MAX as usize) as u32,
    };
    let boot = update::BootPaths { kernel: ota_slot_path(slot), kernel_sig: ota_sig_path(slot) };

    let mut store = FatStore::new();
    let mut buf = [0u8; OTA_RECV_BUF_SIZE];
    let v = update::switch(&mut store, &dev, &crate::trusted_keys(), &boot, &mut work, &mut buf)
        .map_err(UpdateError::Switch)?;

    // The record: read again under the lock, and decided again. If the record
    // moved while the kernel was being copied (a rollback, an install), the
    // pure switch sees the new state and refuses what no longer fits.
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
    azos_drv_sys::kprintln!(
        "[OTA] System update: slot {} (epoch {}, fw {}) switched to; reboot to apply, it confirms after the boot is good",
        ota_slot_char(v.slot), v.sec_epoch, v.fw_version);
    Ok(v)
}

/// Withdraw the signed set of `slot` (its marker), for an install that puts a
/// kernel into the slot without one: the files left there are the previous
/// system's, and nothing may treat them as a set. The record side is
/// [`ota_kernel_install_pure`], which zeroes the slot's epoch.
pub fn ota_unstage_slot(slot: u8) -> Result<(), update::IoErr> {
    update::unstage(&mut FatStore::new(), slot)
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
        // Nothing else runs before the boot has installed the set.
        return BootSetOutcome::Refused { slot: meta.active_slot, why: update::Refusal::Io(update::Io::Read) };
    };
    let mut store = FatStore::new();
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
