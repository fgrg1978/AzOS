// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A/B boot trust (Kconfig `BOOT_SLOTS`): slots, BOOTMETA writes, the boot counter, confirmation, and the whole-system switch.
//! Without this the kernel only reads the floor ([`crate::ota_floor`]) and writes nothing to the volume.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

const SLOT_UNKNOWN: u32 = 0xFF;

use super::*;
use azos_records::kerr;

/// Slot this boot is running (0 = A, 1 = B). Filled from BOOTMETA.
pub static CFG_OTA_ACTIVE_SLOT: AtomicU32 = AtomicU32::new(0);

/// Unconfirmed boots of this slot. Reset when the boot is marked good.
pub static CFG_OTA_BOOT_COUNT: AtomicU32 = AtomicU32::new(0);

/// Unconfirmed boots allowed before rollback.
pub static CFG_OTA_MAX_BOOT_ATTEMPTS: AtomicU32 =
    AtomicU32::new(OTA_DEFAULT_MAX_BOOT_ATTEMPTS);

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

/// The `/fat` volume as the VFS has it mounted. Unmounted, sync fails, and nothing is reported written.
fn boot_volume() -> &'static dyn azos_fs::FileSystem {
    azos_fs::vfs_backend(b"/fat")
}

/// [`crate::vfs_store::replace_file`] on [`boot_volume`]. The error is the step that failed, for the console.
pub(crate) fn fs_replace_file(path: &[u8], bytes: &[u8]) -> Result<(), &'static str> {
    crate::vfs_store::replace_file(boot_volume(), path, bytes)
}

/// [`crate::vfs_store::write_file_at`] on [`boot_volume`].
#[cfg(feature = "key-rotation")]
pub(crate) fn fs_write_at(path: &[u8], at: usize, bytes: &[u8]) -> Result<(), &'static str> {
    crate::vfs_store::write_file_at(boot_volume(), path, at, bytes)
}

fn report_meta_write(path: &[u8], result: Result<(), &'static str>) -> Result<(), &'static str> {
    if let Err(step) = result {
        kerr!(
            "[OTA] {} not written: {} failed",
            core::str::from_utf8(path).unwrap_or("BOOTMETA"),
            step
        );
    }
    result
}

/// The task inside an [`OwnWrite`], plus one; 0 for none.
static OWN_WRITER: AtomicU64 = AtomicU64::new(0);

/// While it lives, the calling task's changes to the boot record's names are this file's own.
struct OwnWrite;

impl OwnWrite {
    fn enter() -> Self {
        OWN_WRITER.store(u64::from(azos_sync::waitqueue::caller_tid()) + 1, Ordering::Release);
        OwnWrite
    }
}

impl Drop for OwnWrite {
    fn drop(&mut self) {
        OWN_WRITER.store(0, Ordering::Release);
    }
}

/// May the file layer open `path` (below the boot volume's root) for write, cut, rename, remove or make it? The files of the
/// boot record and of the floors change only by the writes here, whatever right a task holds on the volume.
pub fn boot_record_name_admitted(path: &[u8]) -> bool {
    static REFUSED: AtomicU32 = AtomicU32::new(0);
    let name = path.split(|&c| c == 0).next().unwrap_or(path);
    let name = name.strip_prefix(b"/").unwrap_or(name);
    let record = [OTA_META_PATH_A, OTA_META_PATH_B, OTA_META_PATH]
        .iter()
        .chain(&OTA_FLOOR_PATHS)
        .any(|p| p.strip_prefix(b"/fat/").is_some_and(|p| name.eq_ignore_ascii_case(p)));
    if !record || OWN_WRITER.load(Ordering::Acquire) == u64::from(azos_sync::waitqueue::caller_tid()) + 1 {
        return true;
    }
    let refused = REFUSED.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
    if refused.is_power_of_two() {
        azos_records::kwarn!("[OTA] a program's change to {} is refused ({} so far)", core::str::from_utf8(name).unwrap_or("?"), refused);
    }
    false
}

/// Write one dual-file record and flush the volume. `current` as in [`pure::serialize_boot_meta_record`].
fn fs_write_meta_record(path: &[u8], record: &BootMetaRecord, current: &[u8]) -> Result<(), &'static str> {
    let mut buf = [0u8; OTA_META_RECORD_MAX_BYTES];
    let n = serialize_boot_meta_record(record, current, &mut buf);
    let _own = OwnWrite::enter();
    report_meta_write(path, fs_replace_file(path, &buf[..n]))
}

/// Plain `/fat/BOOTMETA` that `boot.cmd` imports with `env import -t`. U-Boot does not know the CRC and `seq` pair. This file is that pair projected into the format it does read.
/// A torn write is tolerated. `.A` and `.B` stay the kernel's copy and recover on their own. This file only has to be right by the next time U-Boot boots.
fn fs_write_plain_boot_meta(meta: &BootMeta, current: &[u8]) -> Result<(), &'static str> {
    let mut buf = [0u8; OTA_META_RECORD_MAX_BYTES];
    let n = serialize_boot_meta(meta, current, &mut buf);
    let _own = OwnWrite::enter();
    report_meta_write(OTA_META_PATH, fs_replace_file(OTA_META_PATH, &buf[..n]))
}

/// The bytes of the file that holds `record`, `BOOTMETA.A` when `a` does, read again into `buf`.
fn record_text<'a>(a: MetaFile, record: BootMetaRecord, buf: &'a mut [u8]) -> Result<&'a [u8], &'static str> {
    let path = if a.record() == Some(record) { OTA_META_PATH_A } else { OTA_META_PATH_B };
    let read = crate::read_boot_file(path, buf);
    match read {
        FileRead::Read(n) if boot_meta_file(read, buf).record() == Some(record) => Ok(&buf[..n]),
        _ => Err("reading the record it replaces"),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MetaWriteErr {
    Refused,
    Record(&'static str),
    Projection(&'static str),
}

// A failed sync can leave the new record visible in the VFS cache.
static META_WRITE_PENDING: AtomicBool = AtomicBool::new(false);

/// Write `meta` to the older or invalid of `BOOTMETA.A` / `BOOTMETA.B`, with the next `seq`, then project it into the plain file U-Boot reads.
/// A torn write leaves the other file valid. A record that raises a floor goes into both files, one after the other:
/// losing either then lowers nothing. `Ok` once the first holds it. **Canary:** `update-canary-floor-one-copy` writes one.
pub fn ota_write_boot_meta(meta: &BootMeta) -> Result<(), MetaWriteErr> {
    let raised = write_meta_once(meta)?;
    if raised && !cfg!(feature = "update-canary-floor-one-copy") && write_meta_once(meta).is_err() {
        azos_records::kwarn!("[OTA] a raised floor is in one BOOTMETA file only");
    }
    Ok(())
}

/// One record into one file, with the lines of the current one this build does not know. `Ok(true)` when it holds a higher
/// floor than the record before it.
fn write_meta_once(meta: &BootMeta) -> Result<bool, MetaWriteErr> {
    if META_WRITE_PENDING.load(Ordering::Acquire) {
        boot_volume().sync().map_err(|_| MetaWriteErr::Record("sync"))?;
    }
    let (rec_a, rec_b) = ota_read_boot_meta_records();
    let Some(target_slot) = ota_meta_write_target(rec_a, rec_b).filter(|_| !meta.refused) else {
        kerr!("[OTA] BOOTMETA is refused: not written");
        return Err(MetaWriteErr::Refused);
    };
    let current_best = ota_pick_boot_meta_record(rec_a.record(), rec_b.record());
    let next_seq = ota_next_seq(current_best);
    let mut text = [0u8; OTA_META_RECORD_MAX_BYTES];
    let current = match current_best {
        Some(best) => record_text(rec_a, best, &mut text).map_err(MetaWriteErr::Record)?,
        None => &[],
    };
    let target_path = if target_slot == SLOT_A {
        OTA_META_PATH_A
    } else {
        OTA_META_PATH_B
    };
    let record = BootMetaRecord { meta: *meta, seq: next_seq };
    META_WRITE_PENDING.store(true, Ordering::Release);
    fs_write_meta_record(target_path, &record, current).map_err(MetaWriteErr::Record)?;
    let (a, b) = ota_read_boot_meta_records();
    if ota_boot_meta_state(a, b) != MetaState::Record(record) {
        return Err(MetaWriteErr::Record("readback"));
    }
    fs_write_plain_boot_meta(meta, current).map_err(MetaWriteErr::Projection)?;
    if crate::read_plain_boot_meta() != Some(*meta) {
        return Err(MetaWriteErr::Projection("readback"));
    }
    META_WRITE_PENDING.store(false, Ordering::Release);
    Ok(meta.raises_a_floor_of(&current_best.map_or(BootMeta::default(), |r| r.meta)))
}

/// The newer valid record, a new volume's own, or [`BootMeta::refused`] when there is none to go by.
/// `min_sec_epoch` is lifted by the hardware floor here, the others by the floors the anchor vouches for. [`ota_floor`] is what a caller may trust, and it is `None`
/// without `BOOT_SLOTS`.
#[must_use]
pub fn ota_read_boot_meta() -> BootMeta {
    let mut meta = read_boot_meta_stored();
    // Higher of the volume and the TPM. A rolled-back BOOTMETA cannot lower it.
    meta.min_sec_epoch = floor::lift(meta.min_sec_epoch);
    if meta.refused || lift_held_floors(&mut meta) { meta } else { refused_boot_meta(MetaLoss::Floors) }
}

/// Changed only with BOOTMETA owned.
static HELD_FLOORS: azos_sync::SpinLock<floor_anchor::Held> = azos_sync::SpinLock::new(Ok(None));

struct FloorFiles;

impl floor_anchor::Home for FloorFiles {
    fn read(&mut self, i: usize, out: &mut [u8]) -> Option<usize> {
        match crate::read_boot_file(OTA_FLOOR_PATHS[i], out) {
            FileRead::Read(n) => Some(n),
            FileRead::Absent | FileRead::Unreadable => None,
        }
    }
    fn write(&mut self, i: usize, bytes: &[u8]) -> bool {
        let _own = OwnWrite::enter();
        report_meta_write(OTA_FLOOR_PATHS[i], fs_replace_file(OTA_FLOOR_PATHS[i], bytes)).is_ok()
    }
    fn anchor(&mut self) -> Option<azos_crypto::sha256::Digest> {
        floor_anchor::anchor()
    }
    fn extend(&mut self, data: &azos_crypto::sha256::Digest) -> bool {
        floor_anchor::extend(data)
    }
    fn moved(&mut self) -> bool {
        floor_anchor::moved()
    }
    fn renewable(&mut self) -> bool {
        floor_anchor::renewable()
    }
    fn renew(&mut self, data: &azos_crypto::sha256::Digest) -> bool {
        floor_anchor::renew(data)
    }
}

/// Did no boot of this volume prove a floor? One whose TPM did not answer may have written a record. A slot nobody names is
/// never confirmed, so a floor in the record counts as well.
#[must_use]
pub fn ota_new_volume() -> bool {
    let (a, b) = ota_read_boot_meta_records();
    match ota_boot_meta_state(a, b) {
        MetaState::Record(r) => r.meta.good == 0 && !r.meta.raises_a_floor_of(&BootMeta::default()),
        MetaState::Nothing => !read_boot_meta_stored().refused,
        MetaState::Unreadable | MetaState::Refused => false,
    }
}

/// Raise the floors put back in hardware to what this boot verified (the slot's once confirmed), never to BOOTMETA's.
pub fn ota_floors_back() {
    ota_load_held_floors();
    crate::key_floor::commit_keys_again();
    let _own = ota_own_boot_meta();
    if let (true, Some(slot)) = (CONFIRMED.load(Ordering::Acquire), running_slot()) {
        raise_to_verified(slot, ota_read_boot_meta().min_fw_version);
    }
}

/// With BOOTMETA owned, for the slot that ran and is confirmed.
fn raise_to_verified(slot: u8, min_fw_version: u32) {
    floor::commit(verified(&VERIFIED_EPOCH, slot));
    anchor_floor(b"min_fw_version", verified(&VERIFIED_FW, slot).min(min_fw_version));
}

/// What the TPM still owes a confirmed boot: the slot and its `min_fw_version`, and the module floors kept.
#[derive(Clone, Copy)]
struct TpmDue {
    version: Option<(u8, u32)>,
    mods: [pure::ModFloor; pure::MOD_FLOORS_MAX],
}

impl TpmDue {
    const NONE: TpmDue = TpmDue { version: None, mods: [pure::ModFloor::FREE; pure::MOD_FLOORS_MAX] };

    fn is_empty(&self) -> bool {
        self.version.is_none() && self.mods.iter().all(|f| f.name().is_empty())
    }

    /// `false` when a floor found no room: BOOTMETA's floor holds alone.
    fn owe_mod(&mut self, f: &pure::ModFloor) -> bool {
        let at = self.mods.iter().position(|m| m.name() == f.name())
            .or_else(|| self.mods.iter().position(|m| m.name().is_empty()));
        match at {
            Some(i) => {
                let mut kept = *f;
                if !self.mods[i].name().is_empty() {
                    kept.epoch = kept.epoch.max(self.mods[i].epoch);
                }
                self.mods[i] = kept;
                true
            }
            None => false,
        }
    }
}

static TPM_DUE: azos_sync::SpinLock<TpmDue> = azos_sync::SpinLock::new(TpmDue::NONE);
/// A task of its own writes the TPM's half of the boot-good mark ([`ota_floor_pass`]); clear, the mark writes it itself.
static FLOOR_TASK: AtomicBool = AtomicBool::new(false);

/// Boot, before the boot-good hook: whether a task runs [`ota_floor_pass`]. With one, the caller of the mark (`log-flush`)
/// never waits for the TPM.
pub fn ota_floor_task(on: bool) {
    FLOOR_TASK.store(on, Ordering::Release);
}

/// Does the TPM owe a confirmed boot a floor? The caller of the mark then wakes the floor task.
#[must_use]
pub fn ota_floor_owed() -> bool {
    !TPM_DUE.lock().is_empty()
}

/// `false` without a floor task: the caller writes to the TPM itself.
fn owe_tpm(put: impl FnOnce(&mut TpmDue)) -> bool {
    if !FLOOR_TASK.load(Ordering::Acquire) {
        return false;
    }
    put(&mut TPM_DUE.lock());
    true
}

/// The floor task's pass: what the TPM owes, under BOOTMETA's ownership. `true` when something was owed.
pub fn ota_floor_pass() -> bool {
    let due = core::mem::replace(&mut *TPM_DUE.lock(), TpmDue::NONE);
    if due.is_empty() {
        return false;
    }
    let _own = ota_own_boot_meta();
    if let Some((slot, min_fw_version)) = due.version {
        raise_to_verified(slot, min_fw_version);
    }
    anchor_mods(&due.mods);
    true
}

/// [`anchor_floors`] of the named entries of `mods`.
fn anchor_mods(mods: &[pure::ModFloor]) {
    anchor_floors(|raise| {
        for f in mods.iter().filter(|f| !f.name().is_empty()) {
            module_key(f.name(), |key| raise(key, f.epoch));
        }
    });
}

/// Read the floors the TPM's anchor vouches for. Once the volume is mounted and before the first read of BOOTMETA.
pub fn ota_load_held_floors() {
    let _own = ota_own_boot_meta();
    let held = floor_anchor::load(&mut FloorFiles);
    if matches!(&held, Ok(Some(set)) if !set.lines().is_empty()) && floor_anchor::moved() {
        azos_records::kwarn!("[OTA] the TPM's anchor stays with an earlier loader or kernel: its floors hold, and the next raise or start binds it");
    }
    *HELD_FLOORS.lock() = held;
}

/// `false` when the floors are lost. **Canary:** `update-canary-anchor-ignored` lifts nothing.
fn lift_held_floors(meta: &mut BootMeta) -> bool {
    let held = *HELD_FLOORS.lock();
    match held {
        Ok(Some(set)) if !cfg!(feature = "update-canary-anchor-ignored") => set.each(|name, to| meta.lift_floor(name, to)),
        _ => {}
    }
    held.is_ok()
}

/// [`anchor_floors`] of one floor.
fn anchor_floor(name: &[u8], to: u32) {
    anchor_floors(|raise| raise(name, to));
}

/// Have the anchor vouch, in one extend, for the floors `each` gives: ones this boot verified, never what BOOTMETA says,
/// since a forged volume must not pin them. With BOOTMETA owned. A failure leaves BOOTMETA's floors alone until the next raise.
/// The files of a recovery medium are never the ones it vouches for ([`from_medium`]).
fn anchor_floors(each: impl FnOnce(&mut dyn FnMut(&[u8], u32))) {
    let Ok(Some(mut set)) = *HELD_FLOORS.lock() else { return };
    let mut rose = false;
    each(&mut |name, to| match set.raise(name, to) {
        Some(up) => rose |= up,
        None => azos_records::kerr!("[OTA] FLOORS.A/.B have no room for {}: BOOTMETA's floor holds alone",
            core::str::from_utf8(name).unwrap_or("?")),
    });
    if rose && !from_medium() {
        commit_held_floors(&set);
    }
}

fn commit_held_floors(set: &floor_anchor::FloorSet) -> bool {
    let Some(both) = floor_anchor::commit(&mut FloorFiles, set) else {
        azos_records::kerr!("[OTA] the TPM's anchor did not take the raised floors: BOOTMETA's hold alone");
        return false;
    };
    *HELD_FLOORS.lock() = Ok(Some(*set));
    if !both {
        azos_records::kwarn!("[OTA] the floors the TPM's anchor vouches for are in one file only");
    }
    true
}

/// While the held floors are lost, have the anchor vouch for those of `meta`: the repair's only, made by hand from the
/// signed recovery image. `true` with nothing lost.
fn repair_held_floors(meta: &BootMeta) -> bool {
    if HELD_FLOORS.lock().is_ok() {
        return true;
    }
    let mut set = floor_anchor::FloorSet::EMPTY;
    let mut fits = set.raise(b"min_fw_version", meta.min_fw_version).is_some() && set.raise(b"min_issued", meta.min_issued).is_some();
    for f in &meta.mod_floors {
        fits &= module_key(f.name(), |key| set.raise(key, f.epoch).is_some());
    }
    fits && commit_held_floors(&set)
}

/// `f` of the name module `name`'s floor goes by, at most [`pure::MOD_FLOOR_NAME_MAX`] bytes.
fn module_key<R>(name: &[u8], f: impl FnOnce(&[u8]) -> R) -> R {
    const PREFIX: &[u8] = b"azfloor.";
    let mut key = [0u8; PREFIX.len() + pure::MOD_FLOOR_NAME_MAX];
    let len = PREFIX.len() + name.len();
    key[..PREFIX.len()].copy_from_slice(PREFIX);
    key[PREFIX.len()..len].copy_from_slice(name);
    f(&key[..len])
}

/// While BOOTMETA is refused, write only the plain file U-Boot reads, as [`BootMeta::refused`] (slot R). The dual records stay. True when the file reads back as R. With BOOTMETA owned.
pub fn ota_steer_refused_to_recovery() -> bool {
    fs_write_plain_boot_meta(&BootMeta::refused(), &[]).is_ok()
        && crate::read_plain_boot_meta().is_some_and(|m| m.active_slot == SLOT_R)
}

/// Does this boot hand a lost record over to the recovery slot ([`pure::ota_lost_record_steers_pure`])? Asked before the
/// steer writes the plain file.
#[must_use]
pub fn ota_lost_record_steers(boot: &BootValidation) -> bool {
    pure::ota_lost_record_steers_pure(boot.meta.refused, boot.attested, crate::read_plain_boot_meta().map(|m| m.active_slot))
}

/// The slot a start that must end here may leave: only where the loader named what it loaded and the record says
/// the same. When it could not start recovery the two differ, so it is not asked twice.
#[must_use]
pub fn ota_slot_to_leave() -> Option<u8> {
    let named = LOADER_SLOT.load(Ordering::Acquire) != SLOT_UNKNOWN && !own_kernel();
    running_slot().filter(|slot| named && *slot != SLOT_R)
}

/// Where a start that must end for its floor goes ([`pure::ota_leave_pure`]). The record names the slot to go back to when
/// this returns; recovery is for the caller to name. Each restart counts in the record, so they come to an end.
#[must_use]
pub fn ota_leave_without_floor(unseeded: bool) -> pure::Leave {
    let Some(running) = ota_slot_to_leave() else { return pure::Leave::Stay };
    let usable = fallback_usable();
    let _own = ota_own_boot_meta();
    let mut meta = ota_read_boot_meta();
    let mark = UNCONFIRMED.load(Ordering::Acquire);
    let count = (mark != 0 && mark >> 32 == u64::from(running)).then_some(mark as u32);
    let leave = pure::ota_leave_pure(&meta, running, count, unseeded, usable, REQUIRE_SIG);
    if let pure::Leave::Back(slot) = leave {
        (meta.active_slot, meta.boot_count) = (slot, 0);
        meta.undone = Some(if unseeded { pure::Undone::Seed } else { pure::Undone::Floor });
        if ota_commit_slot_choice(&meta).is_err() {
            return pure::Leave::Stay;
        }
    }
    leave
}

/// Why the update this confirmed system took over from was undone, until [`ota_undone_told`].
#[must_use]
pub fn ota_undone() -> Option<pure::Undone> {
    let meta = ota_read_boot_meta();
    meta.undone.filter(|_| meta.last_good == meta.active_slot && meta.active_slot != SLOT_R && running_slot() == Some(meta.active_slot))
}

pub fn ota_undone_told() {
    let _own = ota_own_boot_meta();
    let mut meta = ota_read_boot_meta();
    if meta.undone.take().is_some() && ota_write_boot_meta(&meta).is_err() {
        azos_records::kwarn!("[OTA] the record does not take that the undone update was told: the next start tells it again");
    }
}

pub(crate) fn persist_recovery_steer() -> bool {
    let _own = ota_own_boot_meta();
    if ota_read_boot_meta().refused { ota_steer_refused_to_recovery() } else { name_next_slot(SLOT_R).is_ok() }
}

/// With BOOTMETA owned.
fn name_next_slot(slot: u8) -> Result<(), MetaWriteErr> {
    let mut meta = ota_read_boot_meta();
    meta.active_slot = slot;
    ota_commit_slot_choice(&meta)
}

/// Name `slot` for the next boot, in the record as it is now.
pub fn ota_choose_next_slot(slot: u8) -> Result<(), MetaWriteErr> {
    let _own = ota_own_boot_meta();
    name_next_slot(slot)
}

/// Record that the slots of `failed` did not pass secure boot, so that no rollback selects them. `Some`: the mask, when it changed.
pub fn ota_mark_slots_bad(failed: impl IntoIterator<Item = u8>) -> Result<Option<u8>, MetaWriteErr> {
    let _own = ota_own_boot_meta();
    let mut meta = ota_read_boot_meta();
    let before = meta.bad_slots;
    failed.into_iter().for_each(|slot| meta.mark_slot_bad(slot));
    if meta.bad_slots == before {
        return Ok(None);
    }
    ota_commit_slot_choice(&meta)?;
    Ok(Some(meta.bad_slots))
}

/// Floors still readable while BOOTMETA is refused, a whole record's among them when only the held floors are lost. `None`
/// if one cannot be read.
fn known_floors(stored: &BootMeta) -> Option<KnownFloors> {
    let fw_version = crate::secure_boot::secure_boot_recovery_fw_version()?;
    #[cfg(feature = "key-rotation")]
    let (key_epoch, mod_key_epoch, key_seq) = crate::keyset_dev::chain_floors()?;
    #[cfg(not(feature = "key-rotation"))]
    let (key_epoch, mod_key_epoch, key_seq) = (0, 0, 0);
    Some(KnownFloors {
        fw_version: fw_version.max(stored.min_fw_version),
        sec_epoch: crate::floor::lift(stored.min_sec_epoch),
        key_epoch: key_epoch.max(stored.min_key_epoch),
        key_seq: key_seq.max(stored.min_key_seq),
        mod_key_epoch: mod_key_epoch.max(stored.min_mod_key_epoch),
    })
}

/// Does this start run from a recovery medium? The entry carries recovery's kernel and its volume has no other slot. A machine
/// that starts this way from its own disk keeps slot A there.
fn from_medium() -> bool {
    own_kernel() && running_slot() == Some(SLOT_R)
        && [SLOT_A, SLOT_B].iter().all(|&s| azos_fs::vfs_stat(ota_slot_path(s)).is_none())
}

/// Rewrite a refused BOOTMETA from the signed recovery image. Both files and the plain one, this build's format, every floor at what the boot can still read ([`pure::ota_repair_allowed_pure`]). The record, read back.
pub fn ota_repair_boot_meta() -> Result<BootMeta, RepairRefusal> {
    let _own = ota_own_boot_meta();
    let refused = ota_read_boot_meta().refused;
    if from_medium() {
        return Err(RepairRefusal::Medium);
    }
    let stored = Some(read_boot_meta_stored()).filter(|m| !m.refused).unwrap_or(BootMeta::default());
    let known = known_floors(&stored).ok_or(RepairRefusal::Storage)?;
    let mut meta = pure::ota_repair_meta_pure(&known);
    meta.min_issued = stored.min_issued;
    // Nobody repairs the record of a new volume ([`ota_new_volume`]).
    meta.good = stored.good.max(1);
    meta.mod_floors = stored.mod_floors;
    pure::ota_repair_allowed_pure(refused, running_slot(), &meta, &known)?;
    let rec = BootMetaRecord { meta, seq: 1 };
    fs_write_meta_record(OTA_META_PATH_A, &rec, &[]).map_err(|_| RepairRefusal::Storage)?;
    fs_write_meta_record(OTA_META_PATH_B, &rec, &[]).map_err(|_| RepairRefusal::Storage)?;
    fs_write_plain_boot_meta(&meta, &[]).map_err(|_| RepairRefusal::Storage)?;
    let (a, b) = ota_read_boot_meta_records();
    match ota_boot_meta_state(a, b) {
        MetaState::Record(r) if r.meta == meta && crate::read_plain_boot_meta() == Some(meta) && repair_held_floors(&meta) => Ok(meta),
        _ => Err(RepairRefusal::Storage),
    }
}

/// Copy `active_slot` and `boot_count` into the runtime atomics.
pub fn ota_apply_meta(meta: &BootMeta) {
    CFG_OTA_ACTIVE_SLOT.store(u32::from(meta.active_slot), Ordering::Release);
    CFG_OTA_BOOT_COUNT.store(meta.boot_count, Ordering::Release);
}

/// Publish a slot change in memory once the record and its projection agree. With BOOTMETA owned since `meta` was read.
pub fn ota_commit_slot_choice(meta: &BootMeta) -> Result<(), MetaWriteErr> {
    ota_write_boot_meta(meta)?;
    ota_apply_meta(meta);
    Ok(())
}

/// This boot's unconfirmed mark, `slot << 32 | count`. [`ota_boot_validate`] stores it once the record reads back. Whichever of [`ota_mark_boot_good`] and [`ota_void_unconfirmed_boot`] persists its change first clears the mark.
/// Zero means nothing left to confirm or void. A validated boot counts at least 1, so a count of 0 is never stored.
static UNCONFIRMED: AtomicU64 = AtomicU64::new(0);

/// The mark [`UNCONFIRMED`] held when this boot was settled, zero before: what [`ota_fail_boot`] puts back.
static SETTLED: AtomicU64 = AtomicU64::new(0);

/// The record on the volume counts this boot, confirmable or not.
static RECORDED: AtomicBool = AtomicBool::new(false);

/// Nothing says which slot this boot runs ([`RunningSlot::Unnamed`]).
static UNNAMED: AtomicBool = AtomicBool::new(false);

/// This boot failed ([`ota_fail_boot`]): nothing confirms or voids it any more.
static FAILED: AtomicBool = AtomicBool::new(false);

/// The slot and epoch this boot's signature and floor check passed, `1 << 40 | slot << 32 | epoch`; zero until it did. The hardware floor is raised from this alone, never from a BOOTMETA read again at confirmation.
static VERIFIED_EPOCH: AtomicU64 = AtomicU64::new(0);

static CONFIRMED: AtomicBool = AtomicBool::new(false);

/// As [`VERIFIED_EPOCH`], the version the slot's signature binds.
static VERIFIED_FW: AtomicU64 = AtomicU64::new(0);

fn retain(kept: &AtomicU64, slot: u8, number: u32) {
    kept.store((1 << 40) | (u64::from(slot) << 32) | u64::from(number), Ordering::Release);
}

/// Keep the epoch the running `slot` was verified with, for [`ota_mark_boot_good`].
pub fn ota_retain_verified_epoch(slot: u8, epoch: u32) {
    retain(&VERIFIED_EPOCH, slot, epoch);
}

pub(crate) fn retain_verified_fw(slot: u8, fw_version: u32) {
    retain(&VERIFIED_FW, slot, fw_version);
}

fn verified(kept: &AtomicU64, slot: u8) -> u32 {
    let kept = kept.load(Ordering::Acquire);
    if kept >> 32 == (1 << 8) | u64::from(slot) { kept as u32 } else { 0 }
}

/// One read-modify-write of BOOTMETA at a time. The owner waits for the disk, so a contender sleeps.
static META_RMW: azos_sync::claim::Claim<()> = azos_sync::claim::Claim::new(());

/// Own BOOTMETA until the guard drops, for a caller that reads it, decides and writes it back. Task context. Nothing in
/// this crate that takes it may be called meanwhile.
pub fn ota_own_boot_meta() -> azos_sync::claim::ClaimGuard<'static, ()> {
    META_RMW.acquire()
}

/// Hold `min_key_epoch`, `min_mod_key_epoch`, and `min_key_seq` at least at the given values. Reports whether the requested floors were stored.
/// Under the confirmation lock. Read, raise, write, once, and only when something rose. A new volume whose start ends for its
/// floor stays new: the chain says the same at the next one.
#[cfg(feature = "key-rotation")]
pub(crate) fn ota_raise_key_floors(epoch: u32, mod_epoch: u32, seq: u32) -> Result<(), MetaWriteErr> {
    let _g = ota_own_boot_meta();
    if floor::halts() && ota_new_volume() {
        return Ok(());
    }
    let mut meta = ota_read_boot_meta();
    if epoch > meta.min_key_epoch || mod_epoch > meta.min_mod_key_epoch || seq > meta.min_key_seq
        || META_WRITE_PENDING.load(Ordering::Acquire) {
        meta.min_key_epoch = meta.min_key_epoch.max(epoch);
        meta.min_mod_key_epoch = meta.min_mod_key_epoch.max(mod_epoch);
        meta.min_key_seq = meta.min_key_seq.max(seq);
        ota_write_boot_meta(&meta)?;
    }
    Ok(())
}

/// Rollback floor BOOTMETA keeps for native module `name`. 0 when none is kept yet. `None` when every entry is taken by another name.
#[must_use]
pub fn ota_mod_floor(name: &[u8]) -> Option<u32> {
    ota_read_boot_meta().mod_floor(name)
}

/// Raise the module floor of `name` to `epoch`, under the confirmation lock. Written only when it rose. `false` when it could not be kept.
pub fn ota_raise_mod_floor(name: &[u8], epoch: u32) -> bool {
    let _g = ota_own_boot_meta();
    let mut meta = ota_read_boot_meta();
    let kept = match meta.raise_mod_floor(name, epoch) {
        Ok(rose) if rose || META_WRITE_PENDING.load(Ordering::Acquire) => ota_write_boot_meta(&meta).is_ok(),
        Ok(_) => true,
        Err(_) => false,
    };
    if kept {
        module_key(name, |key| anchor_floor(key, epoch));
    }
    kept
}

/// Module floors admitted this boot, held for the boot-good mark (`pure::ModFloorGate`).
static MOD_GATE: azos_sync::claim::Claim<crate::pure::ModFloorGate> = azos_sync::claim::Claim::new(crate::pure::ModFloorGate::NEW);

/// The floor of module `name` was admitted at `epoch`, its entry having returned success: held until the boot-good
/// mark ([`ota_commit_mod_floors`]), or raised now once the boot is confirmed. `false` when it cannot be kept.
pub fn ota_admit_mod_floor(name: &[u8], epoch: u32) -> bool {
    let step = MOD_GATE.acquire().admit(name, epoch);
    match step {
        crate::pure::ModFloorStep::Held => true,
        crate::pure::ModFloorStep::RaiseNow => ota_raise_mod_floor(name, epoch),
        crate::pure::ModFloorStep::Full => false,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ModFloorsCommit {
    pub raised: usize,
    /// A floor could not be kept: no entry for its name, or BOOTMETA could not be written.
    pub failed: bool,
}

/// The boot-good mark was asked and `granted` says whether it was: a granted mark raises the held module floors in
/// one BOOTMETA write, and the anchor vouches for them in one extend, for one BOOTMETA held already too.
pub fn ota_commit_mod_floors(granted: bool) -> ModFloorsCommit {
    let held = MOD_GATE.acquire().on_boot_mark(granted);
    if held.iter().all(|f| f.name().is_empty()) {
        return ModFloorsCommit { raised: 0, failed: false };
    }
    let _g = ota_own_boot_meta();
    let mut meta = ota_read_boot_meta();
    let (raised, full) = crate::pure::raise_held_mod_floors(&mut meta, &held);
    let wrote = (raised == 0 && !META_WRITE_PENDING.load(Ordering::Acquire)) || ota_write_boot_meta(&meta).is_ok();
    if wrote {
        let mut kept = held;
        for f in kept.iter_mut().filter(|f| !meta.mod_floor(f.name()).is_some_and(|k| k >= f.epoch)) {
            *f = pure::ModFloor::FREE;
        }
        let mut lost = false;
        if !owe_tpm(|due| lost = !kept.iter().filter(|f| !f.name().is_empty()).fold(true, |all, f| due.owe_mod(f) && all)) {
            anchor_mods(&kept);
        }
        if lost {
            azos_records::kerr!("[OTA] the TPM owes more module floors than it can hold: BOOTMETA's hold alone");
        }
    }
    ModFloorsCommit { raised: if wrote { raised } else { 0 }, failed: full || !wrote }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VoidOutcome {
    /// This boot's +1 was taken back: `boot_count` went `from` -> `from - 1`.
    Voided { from: u32 },
    /// Nothing to void: the boot was already confirmed (or voided), or it never recorded a mark (no volume).
    NothingRecorded,
    /// The record no longer says what this boot wrote (an OTA install switched the slot and reset the count): left alone.
    RecordMoved,
    Storage,
}

/// An orderly reboot or power-off is about to happen. Take back this boot's unconfirmed mark so the shutdown does not count as a crash. Never from panic. A crash or a reset still counts.
/// Confirming instead would move `last_good` and the floor for an image that has not run `OTA_BOOT_GOOD_DELAY_S`, and a reboot out of safe mode would bless the image that put the device there.
/// Compare-and-decrement against what this boot wrote ([`ota_void_boot_pure`]), under the same lock as the boot-good mark, so an install's fresh record is not overwritten.
pub fn ota_void_unconfirmed_boot() -> VoidOutcome {
    let _g = ota_own_boot_meta();
    let packed = UNCONFIRMED.load(Ordering::Acquire);
    if packed == 0 {
        return VoidOutcome::NothingRecorded;
    }
    let (slot, count) = ((packed >> 32) as u8, packed as u32);
    let mut meta = ota_read_boot_meta();
    if !ota_void_boot_pure(&mut meta, slot, count) {
        azos_records::kprintln!(
            "[OTA] orderly shutdown: BOOTMETA no longer holds this boot's mark (slot={} count={}): left alone",
            ota_slot_char(meta.active_slot), meta.boot_count);
        UNCONFIRMED.store(0, Ordering::Release);
        return VoidOutcome::RecordMoved;
    }
    if ota_write_boot_meta(&meta).is_err() {
        return VoidOutcome::Storage;
    }
    UNCONFIRMED.store(0, Ordering::Release);
    ota_apply_meta(&meta);
    azos_records::kprintln!(
        "[OTA] orderly shutdown before the boot was confirmed: its mark voided (boot_count {} -> {})",
        count, meta.boot_count);
    VoidOutcome::Voided { from: count }
}

/// The slot the loader says it loaded (`azos.slot=` on the command line), or [`SLOT_UNKNOWN`].
static LOADER_SLOT: AtomicU32 = AtomicU32::new(SLOT_UNKNOWN);

/// The slot whose image ran this boot, set by [`ota_boot_validate`]: [`SLOT_UNKNOWN`] until then.
static RUNNING_SLOT: AtomicU32 = AtomicU32::new(SLOT_UNKNOWN);

/// Record what the loader said about the slot it loaded, from the kernel command line. Before [`ota_boot_validate`]. `None` when it said nothing.
pub fn ota_set_loader_slot(slot: Option<u8>) {
    LOADER_SLOT.store(slot.map_or(SLOT_UNKNOWN, u32::from), Ordering::Release);
}

/// Where the running kernel came from, as the boot entry knows it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootEntry {
    /// A loader read it from somewhere and may name the slot (`azos.slot=`).
    Loader,
    /// The entry carries the kernel itself and reads no slot. The digest of that image, when the entry has it.
    OwnKernel(Option<azos_crypto::sha256::Digest>),
}

static ENTRY: azos_sync::SpinLock<BootEntry> = azos_sync::SpinLock::new(BootEntry::Loader);

/// The slot that holds an [`BootEntry::OwnKernel`], [`SLOT_UNKNOWN`] when none does, [`OWN_UNASKED`] until the volume was asked.
static OWN_SLOT: AtomicU32 = AtomicU32::new(OWN_UNASKED);
const OWN_UNASKED: u32 = 0xFE;

/// Record how the kernel was started. Before [`ota_install_boot_set`]. Without a call it is [`BootEntry::Loader`].
pub fn ota_set_boot_entry(entry: BootEntry) {
    *ENTRY.lock() = entry;
    OWN_SLOT.store(OWN_UNASKED, Ordering::Release);
}

fn own_kernel() -> bool {
    *ENTRY.lock() != BootEntry::Loader
}

/// The digest of the kernel that runs, when the boot entry carried it.
#[cfg(feature = "repair-target")]
pub(crate) fn own_kernel_digest() -> Option<azos_crypto::sha256::Digest> {
    match *ENTRY.lock() {
        BootEntry::OwnKernel(digest) => digest,
        BootEntry::Loader => None,
    }
}

/// The slot files are hashed once a boot, with no lock held.
fn own_kernel_slot(record_slot: u8, image: Option<azos_crypto::sha256::Digest>) -> Option<u8> {
    if OWN_SLOT.load(Ordering::Acquire) == OWN_UNASKED {
        let slot = image.and_then(|own| {
            pure::ota_own_kernel_slot_pure(record_slot, |s| {
                crate::secure_boot::hash_slot_image(s).is_some_and(|(digest, _)| digest == own)
            })
        });
        OWN_SLOT.store(slot.map_or(SLOT_UNKNOWN, u32::from), Ordering::Release);
    }
    match OWN_SLOT.load(Ordering::Acquire) {
        SLOT_UNKNOWN => None,
        s => Some(s as u8),
    }
}

fn loader_attestation(record_slot: u8) -> RunningSlot {
    let entry = *ENTRY.lock();
    if let BootEntry::OwnKernel(image) = entry {
        return match own_kernel_slot(record_slot, image) {
            Some(own) => pure::ota_running_slot_pure(record_slot, Some(own), true),
            None => RunningSlot::Unnamed(record_slot),
        };
    }
    pure::ota_running_slot_pure(record_slot, match LOADER_SLOT.load(Ordering::Acquire) {
        SLOT_UNKNOWN => None,
        l => Some(l as u8),
    }, cfg!(feature = "loader-attests-slot"))
    .believed(crate::silent_loader_trusted())
}

/// The slot whose image ran this boot, when the record and the loader agree.
pub fn running_slot() -> Option<u8> {
    match RUNNING_SLOT.load(Ordering::Acquire) {
        SLOT_UNKNOWN => None,
        r => Some(r as u8),
    }
}

/// The record and the slot that runs, after whoever is changing the record: the installer asks once it said it is writing a
/// set ([`update::stage`]), and [`ota_update_switch`] looks for that word before it writes the record.
pub fn ota_settled_slots() -> (BootMeta, Option<u8>) {
    let _own = ota_own_boot_meta();
    (ota_read_boot_meta(), running_slot())
}

static RECOVERY_JUDGED: AtomicBool = AtomicBool::new(false);

/// Whether the boot gate takes the running slot's image, said once it has judged it.
pub fn ota_note_judged(bootable: bool) {
    RECOVERY_JUDGED.store(bootable, Ordering::Release);
}

/// Does this start have the recovery system's rules? Its image was taken for that role: anybody with the volume writes the slot's name.
#[must_use]
pub fn ota_runs_recovery() -> bool {
    running_slot() == Some(SLOT_R) && RECOVERY_JUDGED.load(Ordering::Acquire)
}

/// Does this start run an update that no start confirmed yet?
#[must_use]
pub fn ota_on_trial() -> bool {
    running_slot().is_some_and(|slot| slot != SLOT_R && ota_read_boot_meta().last_good != slot)
}

/// Is this boot's unconfirmed mark still outstanding?
#[must_use]
pub fn ota_boot_unconfirmed() -> bool {
    UNCONFIRMED.load(Ordering::Acquire) != 0
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootMark {
    Confirmed,
    /// A required component is not up yet. Nothing was written; try again.
    Held,
    /// The record refused or could not be written, or nothing says which slot ran. Trying again changes nothing.
    Refused,
}

impl BootMark {
    #[must_use]
    pub fn confirmed(self) -> bool {
        self == BootMark::Confirmed
    }

    /// Runs `confirmed`, what only a confirmed boot may do for good, and answers whether nothing more can change this mark.
    pub fn settles(self, confirmed: impl FnOnce()) -> bool {
        if self.confirmed() {
            confirmed();
        }
        self != BootMark::Held
    }
}

static PACKAGES_RUN: azos_sync::SpinLock<pure::PackagesRun> = azos_sync::SpinLock::new(pure::PackagesRun::Unasked);

/// Say what this boot runs with, for its confirmation to record. Without a call the record keeps what it has.
pub fn ota_note_packages(run: pure::PackagesRun) {
    *PACKAGES_RUN.lock() = run;
}

static HOLD_NOTE: pure::HoldNote = pure::HoldNote::new();

/// Mark this boot good. `boot_count` goes to zero, `last_good` follows the slot. Confirms only what ran. The record must still hold this boot's own mark ([`ota_confirm_boot_pure`]), so an install that moved the slot is not blessed and its floors do not advance from a slot that did not run. A refusal leaves the record, the counters, and the mark alone.
/// `hold` names a required component that is not up: the boot stays unconfirmed, the reason is printed when it changes, and the caller asks again.
/// This is where a boot stops counting as a crash. `boot_count` is the watchdog's counter (see [`ota_boot_validate`]), so the in-memory copy is cleared here, after the record is written.
pub fn ota_mark_boot_good(hold: Option<pure::BootHold<'_>>) -> BootMark {
    #[cfg(all(test, feature = "boot-good-unconditional-canary"))]
    let hold = hold.filter(|_| false);
    if let Some(h) = hold.filter(|_| !FAILED.load(Ordering::Acquire)) {
        if HOLD_NOTE.changed(&h) {
            azos_records::kwarn!("[OTA] Boot not confirmed yet: required {} {}", h.component, h.why);
        }
        return BootMark::Held;
    }
    let _g = ota_own_boot_meta();
    if FAILED.load(Ordering::Acquire) {
        return BootMark::Refused;
    }
    let packed = UNCONFIRMED.load(Ordering::Acquire);
    let recorded = (packed != 0).then(|| ((packed >> 32) as u8, packed as u32));
    let running = running_slot();
    let mut meta = ota_read_boot_meta();
    if UNNAMED.load(Ordering::Acquire) {
        if pure::ota_settle_unnamed_pure(&mut meta, recorded) && ota_write_boot_meta(&meta).is_ok() {
            boot_settled();
        }
        azos_records::kwarn!("[OTA] Boot up, NOT confirmed: nothing says which slot runs; last_good and floors left alone");
        return BootMark::Refused;
    }
    if let Err(why) = ota_confirm_boot_pure(&mut meta, recorded, running) {
        kerr!(
            "[OTA] Boot NOT confirmed: {:?} (record: slot={} count={}); record, floors and counters left alone",
            why, ota_slot_char(meta.active_slot), meta.boot_count);
        return BootMark::Refused;
    }
    pure::ota_record_packages_pure(&mut meta, *PACKAGES_RUN.lock());
    if ota_write_boot_meta(&meta).is_err() {
        return BootMark::Refused;
    }
    boot_settled();
    let version = (meta.active_slot, meta.min_fw_version);
    if !owe_tpm(|due| due.version = Some(version)) {
        raise_to_verified(version.0, version.1);
    }
    CONFIRMED.store(true, Ordering::Release);
    azos_records::kprintln!("[OTA] Boot marked good (slot={})",
        ota_slot_char(meta.active_slot));
    BootMark::Confirmed
}

/// This boot no longer counts as a crash: the record says so, and the copies in memory follow.
fn boot_settled() {
    let mark = UNCONFIRMED.swap(0, Ordering::AcqRel);
    if mark != 0 {
        SETTLED.store(mark, Ordering::Release);
    }
    CFG_OTA_BOOT_COUNT.store(0, Ordering::Release);
    azos_wdt::crash_counter_reset();
}

/// This boot failed, confirmed or not: it counts as a crash whatever ends it, so boots that fail this way reach the
/// rollback or safe mode like any other. The floors never go down. `false` when no record counts it.
pub fn ota_fail_boot() -> bool {
    let _g = ota_own_boot_meta();
    FAILED.store(true, Ordering::Release);
    // Never settled: the mark in the record stands, and no orderly reboot takes it back.
    if UNCONFIRMED.swap(0, Ordering::AcqRel) != 0 {
        return true;
    }
    let mark = SETTLED.swap(0, Ordering::AcqRel);
    if mark == 0 {
        return RECORDED.load(Ordering::Acquire);
    }
    let mut meta = ota_read_boot_meta();
    // A record that moved on names another image for the next boot.
    !pure::ota_fail_boot_pure(&mut meta, (mark >> 32) as u8, mark as u32) || ota_commit_slot_choice(&meta).is_ok()
}

/// The loader boots a slot from its file: it named the slot this boot, or this build requires it to.
fn loader_boots_slot_file() -> bool {
    cfg!(feature = "loader-attests-slot") || LOADER_SLOT.load(Ordering::Acquire) != SLOT_UNKNOWN
}

/// Can `slot` be booted? Where no loader reads the slot file the record is a label and nothing is missing.
fn slot_usable(slot: u8) -> bool {
    !loader_boots_slot_file() || azos_fs::vfs_stat(ota_slot_path(slot)).is_some_and(|s| !s.is_dir && s.size != 0)
}

/// Is `last_good` something a rollback could boot? Asked before the BOOTMETA lock: it reads the volume.
fn fallback_usable() -> bool {
    slot_usable(ota_read_boot_meta().last_good)
}

/// [`ota_recv_allowed_pure`] on `meta`, once the installed image has an entry that would boot it.
fn install_allowed(meta: &BootMeta, fallback: bool) -> Result<u8, RecvRefusal> {
    if install_never_runs() {
        return Err(RecvRefusal::OwnKernel);
    }
    ota_recv_allowed_pure(meta, ota_boot_unconfirmed(), CFG_OTA_MAX_BOOT_ATTEMPTS.load(Ordering::Relaxed), running_slot(), fallback)
}

/// [`install_allowed`] for a kernel that comes without a set.
fn recv_allowed(meta: &BootMeta, fallback: bool) -> Result<u8, RecvRefusal> {
    let free = install_allowed(meta, fallback)?;
    if !pure::ota_kernel_alone_starts_pure(REQUIRE_SIG, meta.min_sec_epoch) {
        return Err(RecvRefusal::NoEpoch);
    }
    Ok(free)
}

fn install_never_runs() -> bool {
    own_kernel() && !cfg!(feature = "update-canary-own-kernel-installs")
}

/// The slot a kernel-only receive may replace now (`ota_recv_allowed_pure`). Before it writes, so it asks nobody.
pub fn ota_recv_guard() -> Result<u8, RecvRefusal> {
    if floor::takes_none() {
        return Err(RecvRefusal::FloorUnknown);
    }
    recv_allowed_now()
}

/// The one right to write `target`, for as long as it lives: no system update runs meanwhile, and it begins during none.
pub struct SlotClaim {
    target: u8,
    _work: azos_sync::claim::ClaimGuard<'static, update::Work>,
}

pub(crate) fn claim_slot(target: u8) -> Result<SlotClaim, RecvRefusal> {
    let work = UPDATE_WORK.try_acquire().ok_or(RecvRefusal::Busy)?;
    Ok(SlotClaim { target, _work: work })
}

/// [`ota_recv_guard`] for the image received, before it is promoted to `target`. `authenticated` as in [`ota_commit_kernel_install`]: an
/// image nobody signed is not taken while the hardware floor is lost, and no person is asked about it.
/// The slot is the caller's before the record is read, so that nothing it is judged by moves until the claim ends.
pub fn ota_install_guard(target: u8, authenticated: Option<u32>, image_size: u32, image_crc: u32) -> Result<SlotClaim, RecvRefusal> {
    let slot = claim_slot(target)?;
    still_free(recv_allowed_now()?, target)?;
    let refused = match authenticated {
        Some(version) => floor::refuses_update(&floor::Update::kernel(version, image_size, image_crc)),
        None => floor::updates_refused(),
    };
    if refused { Err(RecvRefusal::FloorUnknown) } else { Ok(slot) }
}

fn still_free(free: u8, target: u8) -> Result<(), RecvRefusal> {
    if free == target { Ok(()) } else { Err(RecvRefusal::NotInactive) }
}

fn recv_allowed_now() -> Result<u8, RecvRefusal> {
    allowed_now(recv_allowed)
}

fn allowed_now(rule: fn(&BootMeta, bool) -> Result<u8, RecvRefusal>) -> Result<u8, RecvRefusal> {
    let fallback = fallback_usable();
    let _g = ota_own_boot_meta();
    rule(&ota_read_boot_meta(), fallback)
}

/// The record side of a kernel-only install: under the lock the confirmation takes, the guard is decided again on the record as it stands, and only then does it name the slot active ([`ota_kernel_install_pure`]). The claim ends with it.
pub fn ota_commit_kernel_install(
    slot: SlotClaim,
    fw_version: u32,
    authenticated: Option<u32>,
    image_size: u32,
    image_crc: u32,
) -> Result<(), RecvRefusal> {
    let target = slot.target;
    let fallback = fallback_usable();
    let _g = ota_own_boot_meta();
    let mut meta = ota_read_boot_meta();
    still_free(recv_allowed(&meta, fallback)?, target)?;
    let update = authenticated.map(|version| floor::Update::kernel(version, image_size, image_crc));
    if update.as_ref().map_or_else(floor::updates_refused, floor::refuses) {
        return Err(RecvRefusal::FloorUnknown);
    }
    ota_kernel_install_pure(&mut meta, target, fw_version, authenticated, image_size, image_crc);
    ota_commit_slot_choice(&meta).map_err(|_| RecvRefusal::Storage)?;
    if let Some(update) = &update {
        floor::taken(update);
    }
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

/// `(version, size, crc)` from BOOTMETA, for a status line. The version is the sender's, not the authenticated one.
#[must_use] 
pub fn ota_slot_info(slot: u8) -> (u32, u32, u32) {
    let meta = ota_read_boot_meta();
    (meta.slot_version(slot), meta.slot_size(slot), meta.slot_crc(slot))
}

#[derive(Clone, Copy, Debug)]
pub struct BootValidation {
    /// The boot metadata as written back (possibly rolled back).
    pub meta: BootMeta,
    /// The slot whose image this boot runs (the one the bootloader loaded). After a rollback `meta.active_slot` is the NEXT boot's, not this one ([`pure::BootTick`]). The boot gate checks this slot.
    pub running_slot: u8,
    /// `boot_count` as read, before this boot's increment: the consecutive boots that were never marked good ([`ota_mark_boot_good`]).
    /// The watchdog's crash counter. The kernel loads it into `wdt::CRASH_COUNTER` and hands it to the recovery decision.
    pub prior_unconfirmed: u32,
    /// A new volume: no boot had written a record on it.
    pub fresh: bool,
    /// A re-read after the write returned this boot's `boot_count`: the unconfirmed mark is on the volume, not only in memory.
    pub recorded: bool,
    /// What the FSM did. `Exhausted` and `RollbackRefused` are the boots whose attempts are spent ([`ota_boot_exhausted`]): safe mode.
    pub outcome: BootValidateOutcome,
    pub max_attempts: u32,
    /// What the loader said about the slot it loaded, against the record.
    pub attested: pure::RunningSlot,
}

/// Count this boot, and roll back if the slot is stuck. After the volume is mounted, before tasks start. This call increments `boot_count`. [`ota_mark_boot_good`] (after `OTA_BOOT_GOOD_DELAY_S`) clears it.
/// A panic, hang, or power loss in between leaves it raised. The next boot reads that as its crash count ([`BootValidation::prior_unconfirmed`]).
pub fn ota_boot_validate() -> BootValidation {
    let _own = ota_own_boot_meta();
    FAILED.store(false, Ordering::Release);
    CONFIRMED.store(false, Ordering::Release);
    SETTLED.store(0, Ordering::Release);
    ota_note_packages(pure::PackagesRun::Unasked);
    let (rec_a, rec_b) = ota_read_boot_meta_records();
    let stored = ota_read_boot_meta();
    let fresh = ota_boot_meta_state(rec_a, rec_b) == MetaState::Nothing && !stored.refused;
    let mut meta = stored;
    let prior_unconfirmed = meta.boot_count;
    let max_attempts = CFG_OTA_MAX_BOOT_ATTEMPTS.load(Ordering::Relaxed);

    // Increment, and maybe roll back. The slot in RAM is the one before that.
    let pure::BootTick { outcome, running: record_slot } =
        pure::ota_boot_tick_with_fallback(&mut meta, max_attempts, slot_usable);
    let attested = loader_attestation(record_slot);
    let running_slot = attested.slot();
    // Only a slot the record and the loader agree ran can be confirmed, and the kernel-only receive compares the record against it: on a disagreement the boot does not know which image executes.
    RUNNING_SLOT.store(attested.confirmable().map_or(SLOT_UNKNOWN, u32::from), Ordering::Release);
    match attested {
        pure::RunningSlot::Mismatch { loader, record } => kerr!(
            "[OTA] The loader ran slot {} but BOOTMETA names slot {}: this boot is judged as slot {} \
             and will not be confirmed",
            ota_slot_char(loader), ota_slot_char(record), ota_slot_char(loader)),
        pure::RunningSlot::Missing(record) => kerr!(
            "[OTA] The loader did not name the slot it loaded but this build requires it: BOOTMETA names slot {}, \
             this boot is judged as that slot and will not be confirmed",
            ota_slot_char(record)),
        pure::RunningSlot::Unnamed(record) => kerr!(
            "[OTA] Nothing says which slot this kernel came from (no azos.slot=, no slot file with its digest): \
             BOOTMETA names slot {}, this boot will not be confirmed",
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
        kerr!(
            "[OTA] Boot loop detected (max={}) with nothing to roll back to: slot {} IS \
             last_good. Count kept at {}; boot attempts exhausted.",
            max_attempts,
            ota_slot_char(meta.active_slot),
            meta.boot_count);
    } else if outcome == BootValidateOutcome::FallbackMissing {
        kerr!("[OTA] Last good slot {} has no image; staying on slot {} with attempts exhausted",
            ota_slot_char(meta.last_good), ota_slot_char(meta.active_slot));
    } else if outcome == BootValidateOutcome::RollbackRefused {
        // The fallback failed secure boot. Rolling back would select it. Loud, because the device needs an install or a reflash, and a quiet rollback is the attack.
        kerr!(
            "[OTA] Boot loop detected (max={}) — REFUSING to roll back: slot {} \
             failed secure-boot verification (bad_slots={:#04x}). Staying on \
             slot {}; install a signed image or reflash.",
            max_attempts,
            ota_slot_char(meta.last_good),
            meta.bad_slots,
            ota_slot_char(meta.active_slot));
    }

    let recorded = ota_write_boot_meta(&meta).is_ok();
    // Even a read-only volume can name B. An unrecorded tick must not leave the default A in the atomics used to choose an install target.
    ota_apply_meta(if recorded { &meta } else { &stored });
    // A boot whose loader ran another slot than the record names confirms nothing: there is no mark of its own to compare against.
    // An unnamed one still settles or voids its own count.
    let unnamed = matches!(attested, pure::RunningSlot::Unnamed(_)) && attested.confirmable().is_none();
    UNNAMED.store(unnamed, Ordering::Release);
    RECORDED.store(recorded, Ordering::Release);
    let own_mark = unnamed || attested.confirmable().is_some();
    if recorded && meta.boot_count != 0 && own_mark {
        UNCONFIRMED.store(
            (u64::from(meta.active_slot) << 32) | u64::from(meta.boot_count),
            Ordering::Release);
    }

    // `bad_slots` is on this line because the boot gate prints its own "recorded" line only when the mask changes. A verdict from an earlier boot would otherwise disappear, and the point of writing it is that it is still there.
    azos_records::kprintln!("[OTA] Boot: slot={} count={}/{} last_good={} bad_slots={:#04x}",
        ota_slot_char(meta.active_slot),
        meta.boot_count, max_attempts,
        ota_slot_char(meta.last_good),
        meta.bad_slots);

    BootValidation { meta, running_slot, prior_unconfirmed, fresh, recorded, outcome, max_attempts, attested }
}

/// `KERN_<slot>.SIG` as the VFS spells it. The secure-boot gate reads the same file by the root-relative name from `secure_boot_sig_path`.
fn ota_sig_path(slot: u8) -> &'static [u8] {
    match slot {
        SLOT_B => b"/fat/KERN_B.SIG",
        _      => b"/fat/KERN_A.SIG",
    }
}

/// Write the signature that arrived with a promoted kernel as `KERN_<slot>.SIG`. After the image, not before.
/// A cut between the two leaves them mismatched, and the next boot brands the slot failed until another push.
pub fn ota_write_sidecar(slot: &SlotClaim, sig: &[u8]) -> Result<(), &'static str> {
    fs_replace_file(ota_sig_path(slot.target), sig)
}

// Stage and switch share their numbers with the envelope's `OtaOp`.
const _: () = {
    assert!(update::Apply::Stage as u8 == azos_common::envelope::OtaOp::Stage as u8);
    assert!(update::Apply::Switch as u8 == azos_common::envelope::OtaOp::Switch as u8);
};

/// Why [`ota_update_switch`] did not complete. The selected record holds the previous selection unless only the loader projection failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UpdateError {
    /// No update key is installed (`SECURE_BOOT_PUBKEY` is all zeros): a whole-system update is never installed on trust.
    NoKey,
    /// The hardware floor is lost and this build then takes no update ([`floor::OnLoss`]), or none before a person's yes.
    FloorUnknown,
    /// The staged set is not valid or not admissible, or the kernel could not be promoted.
    Switch(update::SwitchError),
    /// There is no record to go by, or it was written and did not read back as written.
    Record,
    /// Another update is writing the slot, a kernel install among them.
    Busy,
    /// This boot has not been confirmed yet ([`ota_mark_boot_good`] has not run): the system that is running has not proven itself, so it is not replaced, and the confirmation that is still to come would otherwise land on the slot just switched to.
    BootUnconfirmed,
}

/// Manifest buffers, about 3.6 KiB, in `.bss` rather than on the caller's stack. Whoever writes a slot holds the claim: [`ota_update_switch`] for the whole call, a kernel install from its guard to its commit ([`SlotClaim`]).
/// The volume I/O is long, so a second caller is refused instead of waited for, and no spinlock is held across it.
pub(crate) static UPDATE_WORK: azos_sync::claim::Claim<update::Work> = azos_sync::claim::Claim::new(update::Work::new());

/// Make the staged set the one that boots. The set is verified again here, against the key and the floors only this side holds. Anyone can have written the directory. The kernel and its signature are promoted and hashed where the boot will load them. Then one BOOTMETA record names the slot active with a fresh count ([`ota_switch_pure`]). Until that write, the old slot is still active.
/// `clock` is the wall clock in UTC seconds (0 without one): a set past its `expires` is refused ([`update::Refusal::Expired`]).
/// The new system boots on trial. [`ota_mark_boot_good`] moves `last_good` and both floors. `ota_boot_validate` rolls the whole slot back if it never is confirmed. Ring 3 stages. It does not call this.
pub fn ota_update_switch(clock: u32) -> Result<update::Verified, UpdateError> {
    let work = update_claim()?;
    if UNCONFIRMED.load(Ordering::Acquire) != 0 {
        return Err(UpdateError::BootUnconfirmed);
    }
    switch_staged(work, clock, &mut [0u8; OTA_RECV_BUF_SIZE])
}

/// Why [`ota_install_set`] left the record as it was.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SetRefusal {
    /// No slot may be written now.
    Slot(RecvRefusal),
    /// The set was refused, or its copy failed.
    Stage(update::Refusal),
    Switch(UpdateError),
}

/// Install the signed system set `set` for the console, where no installer runs: into the slot a kernel alone could go to
/// ([`ota_recv_guard`]), by the update's own [`update::stage`] and the switch of [`ota_update_switch`]. In the safe mode of a slot whose
/// attempts are spent it is a way out, as that install is. Nothing is written before the manifest is verified and admitted.
pub fn ota_install_set<R: update::Source>(set: &mut R, clock: u32) -> Result<update::Verified, SetRefusal> {
    let mut work = update_claim().map_err(SetRefusal::Switch)?;
    allowed_now(install_allowed).map_err(SetRefusal::Slot)?;
    let mut store = crate::vfs_store::VfsStore::for_stage(boot_volume(), slot_is_free);
    let mut buf = [0u8; OTA_RECV_BUF_SIZE];
    let dev = update_device(ota_read_boot_meta(), clock);
    update::stage(&mut store, set, &dev, &crate::trusted_keys(), &mut work, &mut buf).map_err(SetRefusal::Stage)?;
    switch_staged(work, clock, &mut buf).map_err(SetRefusal::Switch)
}

fn slot_is_free(slot: u8) -> bool {
    let _own = ota_own_boot_meta();
    update::free_slot(ota_read_boot_meta().active_slot, running_slot()) == Ok(slot)
}

fn update_device(meta: BootMeta, clock: u32) -> update::Device {
    update::Device {
        platform: Some(ota_current_platform()),
        meta,
        max_kernel_size: OTA_MAX_IMAGE_SIZE.min(u32::MAX as usize) as u32,
        clock,
    }
}

/// The right to write a slot with a system set, where one could start.
fn update_claim() -> Result<azos_sync::claim::ClaimGuard<'static, update::Work>, UpdateError> {
    if azos_crypto::sig::TrustedKeys::is_empty(&crate::trusted_keys()) {
        return Err(UpdateError::NoKey);
    }
    if floor::takes_none() {
        return Err(UpdateError::FloorUnknown);
    }
    // With the running slot unknown, the inactive one may hold the kernel that runs.
    if install_never_runs() || running_slot().is_none() {
        return Err(UpdateError::Switch(update::SwitchError::Refused(update::Refusal::LoaderSlot)));
    }
    UPDATE_WORK.try_acquire().ok_or(UpdateError::Busy)
}

fn switch_staged(mut work: azos_sync::claim::ClaimGuard<'static, update::Work>, clock: u32, buf: &mut [u8]) -> Result<update::Verified, UpdateError> {
    // Slow part, on a snapshot, without owning BOOTMETA. Hashing a kernel on FAT takes long, and the confirmation waits for it.
    let snapshot = ota_read_boot_meta();
    if snapshot.refused {
        return Err(UpdateError::Record);
    }
    let slot = pure::ota_free_slot_pure(snapshot.active_slot, running_slot())
        .ok_or(UpdateError::Switch(update::SwitchError::Refused(update::Refusal::NotInactive)))?;
    let dev = update_device(snapshot, clock);
    let boot = update::BootPaths { kernel: ota_slot_path(slot), kernel_sig: ota_sig_path(slot) };

    let mut store = crate::vfs_store::VfsStore::new(boot_volume());
    let v = update::switch(&mut store, &dev, &crate::trusted_keys(), &boot, &mut work, buf)
        .map_err(|e| if e == update::SwitchError::FloorUnknown { UpdateError::FloorUnknown } else { UpdateError::Switch(e) })?;

    // Read the record again under the lock and decide again. A rollback or another install during the copy shows up here, and the switch refuses what no longer fits.
    let _g = ota_own_boot_meta();
    let mut meta = ota_read_boot_meta();
    ota_switch_pure(&mut meta, v.slot, &v.set())
        .map_err(|r| UpdateError::Switch(update::SwitchError::Refused(update::refusal_of(r))))?;
    // The installer writes set directories from ring 3, where it cannot hold the claim above.
    update::still_staged(&mut store, &v, &mut work)
        .map_err(|r| UpdateError::Switch(update::SwitchError::Refused(r)))?;
    ota_commit_slot_choice(&meta).map_err(|_| UpdateError::Record)?;
    floor::taken(&floor::Update::system(v.fw_version, v.id));
    anchor_floor(b"min_issued", v.issued);
    azos_records::kprintln!(
        "[OTA] System update: slot {} (epoch {}, fw {}) switched to; reboot to apply, it confirms after the boot is good",
        ota_slot_char(v.slot), v.sec_epoch, v.fw_version);
    Ok(v)
}

/// Withdraw the signed set of `slot` (its marker), for an install that puts a kernel into the slot without one: the files left there are the previous system's, and nothing may treat them as a set. The record side is [`ota_kernel_install_pure`], which zeroes the slot's epoch.
pub fn ota_unstage_slot(slot: &SlotClaim) -> Result<(), update::IoErr> {
    update::unstage(&mut crate::vfs_store::VfsStore::new(boot_volume()), slot.target)
}

/// Early boot measures the live slot before mounting its overlay. The signature gate consumes that same measurement once, for the same slot.
static BOOT_SET_IMAGE: azos_sync::SpinLock<Option<(u8, azos_crypto::sha256::Digest, u32)>> =
    azos_sync::SpinLock::new(None);

pub(crate) fn take_boot_set_image(slot: u8) -> Option<(azos_crypto::sha256::Digest, u32)> {
    BOOT_SET_IMAGE.lock().take().filter(|v| v.0 == slot).map(|(_, digest, size)| (digest, size))
}

/// What [`ota_install_boot_set`] decided for this boot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootSetOutcome {
    /// The running slot holds no signed set (a kernel-only install, or one that never had a set): the files of the volume's root are the system's.
    RootFiles,
    /// The running slot's set is in force: `files` names of it now resolve to the set's directory.
    Set { slot: u8, sec_epoch: u32, files: usize },
    /// The running slot or its signed set could not be verified. Boot in safe mode.
    Refused { slot: u8, why: update::Refusal },
}

// A set the update takes is one the start serves whole.
const _: () = assert!(update::MAX_PARTS <= azos_fs::vfs::OVERLAY_NAMES_MAX);

/// Resolve the running slot's files: the first thing the boot does once the volume is mounted, before the configuration, the topology or any image is read.
/// Resolve the loader slot against BOOTMETA before selecting a directory. Install a verified set's names as the root overlay. A legacy slot uses the volume's root.
pub fn ota_install_boot_set() -> BootSetOutcome {
    let meta = ota_read_boot_meta();
    let Some(mut work) = UPDATE_WORK.try_acquire() else {
        // Nothing else runs before the set is installed. A busy claim is a refusal.
        return BootSetOutcome::Refused { slot: meta.active_slot, why: update::Refusal::Io(update::Io::Read) };
    };
    let mut store = crate::vfs_store::VfsStore::new(boot_volume());
    let (meta, running) = pure::ota_own_set_pure(meta, loader_attestation(meta.active_slot), own_kernel());
    match update::boot_set(&mut store, &meta, running, &crate::trusted_keys(), &mut work,
        |_, slot| secure_boot::hash_slot_image(slot)) {
        Ok(None) => BootSetOutcome::RootFiles,
        Ok(Some(set)) => {
            let files = set.names().count();
            if azos_fs::vfs_set_root_overlay(set.dir, set.names()) {
                *BOOT_SET_IMAGE.lock() = Some((meta.active_slot, set.kernel.sha256, set.kernel.size));
                BootSetOutcome::Set { slot: meta.active_slot, sec_epoch: set.sec_epoch, files }
            } else {
                BootSetOutcome::Refused { slot: meta.active_slot, why: update::Refusal::Format }
            }
        }
        Err(why) => BootSetOutcome::Refused { slot: meta.active_slot, why },
    }
}
