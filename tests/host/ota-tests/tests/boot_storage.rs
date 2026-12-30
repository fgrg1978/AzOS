// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Exercise the slot operations over the VFS with a boot volume that can fail
//! a streamed write, a proxy close, or a flush independently.

use azos_fs_tests::tmpfs::TmpFs;
use azos_ota_tests::{boot_trust::REQUIRE_SIG, floor, floor_anchor, key_floor, pure, update};
use pure::*;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU8, Ordering::SeqCst};
use std::sync::{Mutex, MutexGuard, Once};

extern crate self as azos_fs;
extern crate self as azos_records;
extern crate self as azos_sync;
extern crate self as azos_wdt;
pub use azos_fs_tests::vfs::{self, *};
pub use std::{eprintln as kerr, eprintln as kwarn, println as kprintln};

#[expect(dead_code, reason = "the boot volume fixture exercises slot I/O without the OTA daemon")]
#[expect(unexpected_cfgs, reason = "the shared slot code carries the kernel key-rotation gate")]
#[path = "../../../../crates/core/ota/src/slots.rs"]
mod slots;
#[path = "../../../../crates/core/ota/src/vfs_store.rs"]
mod vfs_store;
#[path = "../src/signed_set.rs"]
mod signed_set;
use signed_set::{bundle, bundle_with, signer, spec, Spec};

pub struct SpinLock<T>(Mutex<T>);
impl<T> SpinLock<T> {
    pub const fn new(v: T) -> Self {
        Self(Mutex::new(v))
    }
    pub fn lock(&self) -> MutexGuard<'_, T> {
        self.0.lock().unwrap()
    }
    pub fn acquire(&self) -> MutexGuard<'_, T> {
        self.lock()
    }
    pub fn try_acquire(&self) -> Option<MutexGuard<'_, T>> {
        self.0.try_lock().ok()
    }
}
static TID: AtomicU32 = AtomicU32::new(7);
pub mod waitqueue {
    pub fn caller_tid() -> u32 {
        super::TID.load(super::SeqCst)
    }
}
pub mod claim {
    pub use super::SpinLock as Claim;
    pub use std::sync::MutexGuard as ClaimGuard;
}

fn crash_counter_reset() {}
static DEV_BUILD: AtomicBool = AtomicBool::new(true);
fn silent_loader_trusted() -> bool {
    DEV_BUILD.load(SeqCst)
}
fn ota_current_platform() -> u8 {
    OTA_PLATFORM_QEMU
}
/// The build embeds no key.
static NO_KEY: AtomicBool = AtomicBool::new(false);
fn trusted_keys() -> [u8; 32] {
    if NO_KEY.load(SeqCst) { [0; 32] } else { signed_set::pubkey() }
}
mod secure_boot {
    pub fn secure_boot_recovery_fw_version() -> Option<u32> {
        Some(3)
    }
    pub fn hash_slot_image(slot: u8) -> Option<([u8; 32], u32)> {
        super::whole(super::slots::ota_slot_path(slot)).map(|b| (azos_crypto::sha256::sha256(&b), b.len() as u32))
    }
}
#[cfg(feature = "key-rotation")]
mod keyset_dev {
    pub fn chain_floors() -> Option<(u32, u32, u32)> {
        None
    }
}
const OTA_SLOT_A_PATH: &[u8] = b"/fat/KERN_A.BIN";
const OTA_SLOT_B_PATH: &[u8] = b"/fat/KERN_B.BIN";
const OTA_SLOT_R_PATH: &[u8] = b"/fat/KERN_R.BIN";
const OTA_META_RECORD_MAX_BYTES: usize = META_RECORD_MAX_BYTES;
const OTA_RECV_BUF_SIZE: usize = 4096;
const OTA_MAX_IMAGE_SIZE: usize = 8 << 20;

fn read<T>(path: &[u8], parse: impl FnOnce(&[u8]) -> T) -> Option<T> {
    let mut fds = ScratchFds::new();
    let fd = vfs_open(&mut fds, path, O_RDONLY);
    if fd < 0 {
        return None;
    }
    let mut buf = [0; META_RECORD_MAX_BYTES];
    let n = vfs_read(&mut fds, fd, buf.as_mut_ptr(), buf.len());
    vfs_close(&mut fds, fd);
    Some(parse(buf.get(..usize::try_from(n).ok()?)?))
}

/// A file of any size.
fn whole(path: &[u8]) -> Option<Vec<u8>> {
    use update::Source;
    let mut file = vfs_store::Bundle::open(path)?;
    let mut bytes = vec![0; file.len() as usize];
    let mut got = 0;
    while got < bytes.len() {
        got += file.read(got as u64, &mut bytes[got..]).ok().filter(|&n| n != 0)?;
    }
    Some(bytes)
}

/// The files a read of fails, by their place in [`META_FILES`].
static UNREADABLE: AtomicU8 = AtomicU8::new(0);
const META_FILES: [&[u8]; 3] = [OTA_META_PATH_A, OTA_META_PATH_B, OTA_META_PATH];

fn read_boot_file(path: &[u8], out: &mut [u8]) -> FileRead {
    let place = META_FILES.iter().position(|f| *f == path);
    if place.is_some_and(|i| UNREADABLE.load(SeqCst) & 1 << i != 0) {
        return FileRead::Unreadable;
    }
    read(path, <[u8]>::to_vec).map_or(FileRead::Absent, |b| {
        out[..b.len()].copy_from_slice(&b);
        FileRead::Read(b.len())
    })
}
fn read_meta<T>(i: usize, parse: impl FnOnce(FileRead, &[u8]) -> T) -> T {
    let mut buf = [0; META_RECORD_MAX_BYTES];
    let got = read_boot_file(META_FILES[i], &mut buf);
    parse(got, &buf)
}
fn ota_read_boot_meta_records() -> (MetaFile, MetaFile) {
    (read_meta(0, boot_meta_file), read_meta(1, boot_meta_file))
}
fn read_plain_boot_meta() -> Option<BootMeta> {
    read(OTA_META_PATH, parse_boot_meta)
}
fn refused_boot_meta(why: MetaLoss) -> BootMeta {
    LOSS.store(why as u8, SeqCst);
    BootMeta::refused()
}
static LOSS: AtomicU8 = AtomicU8::new(0);
fn read_boot_meta_stored() -> BootMeta {
    let (a, b) = ota_read_boot_meta_records();
    let new_volume = || read_meta(2, |r, b| ota_new_volume_pure(r, b, silent_loader_trusted()));
    ota_stored_meta_pure(a, b, new_volume).unwrap_or_else(|_| BootMeta::refused())
}

#[repr(u8)]
#[derive(Clone, Copy)]
enum Fault {
    None,
    Write,
    Close,
    Sync,
    PlainClose,
    StalePlain,
    StaleRecord,
}

static FAULT: AtomicU8 = AtomicU8::new(0);
fn fails(fault: Fault) -> bool {
    FAULT.load(SeqCst) == fault as u8
}

static HELD: AtomicU32 = AtomicU32::new(7);
static RAISES: AtomicU32 = AtomicU32::new(0);
fn raise(to: u32) -> Option<u32> {
    RAISES.fetch_add(1, SeqCst);
    Some(HELD.fetch_max(to, SeqCst).max(to))
}
static BACKEND: floor::Backend = floor::Backend { raise };

/// The extend index, `None` for a machine with none.
static NV: Mutex<Option<[u8; 32]>> = Mutex::new(None);
/// The loader and kernel that run, and the ones the index is bound to.
static KERNEL: AtomicU32 = AtomicU32::new(0);
static BOUND: AtomicU32 = AtomicU32::new(0);
/// Writes of `FLOORS.A` and `.B`.
static FLOOR_WRITES: AtomicU32 = AtomicU32::new(0);
/// The TPM defines no index: its owner has a password.
static OWNED: AtomicBool = AtomicBool::new(false);
static ANCHOR: floor_anchor::Backend = floor_anchor::Backend {
    read: || *NV.lock().unwrap(),
    moved: || BOUND.load(SeqCst) != KERNEL.load(SeqCst),
    renewable: || !OWNED.load(SeqCst),
    renew: |data| {
        let mut nv = NV.lock().unwrap();
        let on = nv.is_some() && !OWNED.load(SeqCst);
        if on {
            *nv = Some(floor_anchor::extended(&[0; 32], data));
            BOUND.store(KERNEL.load(SeqCst), SeqCst);
        }
        on
    },
    extend: |data| {
        if BOUND.load(SeqCst) != KERNEL.load(SeqCst) {
            return false;
        }
        let mut nv = NV.lock().unwrap();
        *nv = nv.map(|old| floor_anchor::extended(&old, data));
        nv.is_some()
    },
};

/// From here on the machine has a TPM whose anchor was never extended.
fn with_anchor() {
    *NV.lock().unwrap() = Some([0; 32]);
    slots::ota_load_held_floors();
}

/// Another update asks for slot B when a file whose name begins like this is next looked for, and what it is told.
static CLAIM_AT: Mutex<(Option<&'static [u8]>, Option<Result<(), RecvRefusal>>)> = Mutex::new((None, None));

/// What another update is told that asks for slot B while `f` looks for the file `at`.
fn claimed_during(at: &'static [u8], f: impl FnOnce()) -> Option<Result<(), RecvRefusal>> {
    *CLAIM_AT.lock().unwrap() = (Some(at), None);
    f();
    std::mem::replace(&mut *CLAIM_AT.lock().unwrap(), (None, None)).1
}

static FILES: TmpFs = TmpFs::new(false);
/// Its keys are names, as those of the file systems a machine boots from.
struct Volume;
fn stored(key: &InodeKey) -> InodeKey {
    FILES.key_for(key.bytes.split(|&c| c == 0).next().unwrap()).unwrap()
}
impl FileSystem for Volume {
    fn fs_type(&self) -> u32 {
        FILES.fs_type()
    }
    fn mount(&self) -> Result<(), FsErr> {
        Ok(())
    }
    fn sync(&self) -> Result<(), FsErr> {
        if fails(Fault::Sync) {
            Err(FsErr::Io)
        } else {
            Ok(())
        }
    }
    fn key_for(&self, name: &[u8]) -> Option<InodeKey> {
        let mut asked = CLAIM_AT.lock().unwrap();
        if asked.0.is_some_and(|at| name.starts_with(at)) {
            *asked = (None, Some(slots::claim_slot(SLOT_B).map(drop)));
        }
        drop(asked);
        FILES.key_for(name)?;
        let mut key = InodeKey { bytes: [0; vfs::INODE_KEY_LEN] };
        key.bytes[..name.len()].copy_from_slice(name);
        Some(key)
    }
    fn stat(&self, key: &InodeKey) -> Result<FileStat, FsErr> {
        FILES.stat(&stored(key))
    }
    fn unlink(&self, key: &InodeKey) -> Result<(), FsErr> {
        FILES.unlink(&stored(key))
    }
    fn create(&self, key: &InodeKey) -> Result<(), FsErr> {
        FILES.create(&stored(key))
    }
    fn truncate(&self, key: &InodeKey, len: u64) -> Result<(), FsErr> {
        FILES.truncate(&stored(key), len)
    }
    fn streaming(&self) -> bool {
        fails(Fault::Write)
    }
    fn read_all(&self, k: &InodeKey, s: &FileStat, out: &mut [u8]) -> Result<usize, FsErr> {
        FILES.read_all(&stored(k), s, out)
    }
    fn read_at(&self, k: &InodeKey, off: u64, out: &mut [u8]) -> Result<usize, FsErr> {
        FILES.read_at(&stored(k), off, out)
    }
    fn write_at(&self, _: &InodeKey, _: u64, _: &[u8]) -> Result<usize, FsErr> {
        Err(FsErr::Io)
    }
    fn write_inside(&self, _: &InodeKey, _: u64, _: &[u8]) -> Result<usize, FsErr> {
        Err(FsErr::Io)
    }
    fn write_all(&self, k: &InodeKey, bytes: &[u8]) -> Result<(), FsErr> {
        let plain = k.bytes.starts_with(b"BOOTMETA\0");
        FLOOR_WRITES.fetch_add(u32::from(k.bytes.starts_with(b"FLOORS.")), SeqCst);
        if fails(Fault::Close) || (plain && fails(Fault::PlainClose)) {
            return Err(FsErr::Io);
        }
        if (plain && fails(Fault::StalePlain)) || (!plain && fails(Fault::StaleRecord)) {
            return Ok(());
        }
        FILES.write_all(&stored(k), bytes)
    }
    fn mkdir(&self, name: &[u8]) -> Result<(), FsErr> {
        FILES.mkdir(name)
    }
    fn readdir_each(&self, dir: &[u8], cookie: u64, each: DirEach<'_>) -> Result<bool, FsErr> {
        FILES.readdir_each(dir, cookie, each)
    }
}

fn reset() -> MutexGuard<'static, ()> {
    static LOCK: Mutex<()> = Mutex::new(());
    static INIT: Once = Once::new();
    let guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    INIT.call_once(|| {
        vfs::init();
        vfs_mount_fs(b"/fat", &Volume).unwrap();
        floor_anchor::install(&ANCHOR);
    });
    slots::ota_floor_task(false);
    let _ = slots::ota_floor_pass();
    floor::install(&BACKEND, HELD.load(SeqCst));
    FAULT.store(Fault::None as u8, SeqCst);
    UNREADABLE.store(0, SeqCst);
    for path in META_FILES.into_iter().chain(OTA_FLOOR_PATHS) {
        let _ = vfs_unlink(path);
    }
    // A set another test staged would be taken by the next switch.
    for slot in [SLOT_A, SLOT_B] {
        let _ = vfs_unlink(&marker_of(slot));
    }
    *NV.lock().unwrap() = None;
    BOUND.store(KERNEL.load(SeqCst), SeqCst);
    OWNED.store(false, SeqCst);
    NO_KEY.store(false, SeqCst);
    slots::ota_load_held_floors();
    DEV_BUILD.store(true, SeqCst);
    floor::allow_updates_for_test();
    slots::ota_set_boot_entry(slots::BootEntry::Loader);
    slots::ota_set_loader_slot(Some(SLOT_A));
    assert!(slots::ota_boot_validate().recorded);
    assert!(slots::ota_mark_boot_good(None).confirmed());
    guard
}

/// The record side of an install, for a caller whose guard passed before what the test changed.
fn commit_install(target: u8, fw_version: u32, authenticated: Option<u32>, size: u32, crc: u32) -> Result<(), RecvRefusal> {
    slots::ota_commit_kernel_install(slots::claim_slot(target)?, fw_version, authenticated, size, crc)
}

#[test]
fn module_floor_requires_durable_record() {
    for fault in [Fault::Write, Fault::Close, Fault::Sync, Fault::StaleRecord] {
        let _guard = reset();
        assert!(slots::ota_raise_mod_floor(b"ADC", 4));
        FAULT.store(fault as u8, SeqCst);
        assert!(!slots::ota_raise_mod_floor(b"ADC", 5));
        assert!(!slots::ota_raise_mod_floor(b"ADC", 5));
        assert_eq!(read_plain_boot_meta().unwrap().mod_floor(b"ADC"), Some(4));
        FAULT.store(Fault::None as u8, SeqCst);
        assert!(slots::ota_raise_mod_floor(b"ADC", 5));
        assert_eq!(slots::ota_mod_floor(b"ADC"), Some(5));
    }
}

#[test]
fn recovery_steer_requires_plain_meta() {
    for fault in [Fault::PlainClose, Fault::StalePlain] {
        let _guard = reset();
        FAULT.store(fault as u8, SeqCst);
        assert!(!slots::persist_recovery_steer());
        assert_eq!(slots::ota_read_boot_meta().active_slot, SLOT_R);
        assert_eq!(read_plain_boot_meta().unwrap().active_slot, SLOT_A);
        assert_eq!(slots::ota_active_slot(), SLOT_A);
        FAULT.store(Fault::None as u8, SeqCst);
        assert!(slots::persist_recovery_steer());
        assert_eq!(read_plain_boot_meta().unwrap().active_slot, SLOT_R);
    }
}

#[test]
fn failed_writes_keep_mark_slot() {
    for fault in [Fault::Write, Fault::Close, Fault::Sync] {
        let _guard = reset();
        FAULT.store(fault as u8, SeqCst);
        assert_eq!(
            commit_install(SLOT_B, 2, Some(2), 10, 20),
            Err(RecvRefusal::Storage)
        );
        assert_eq!(slots::ota_active_slot(), SLOT_A);
    }
    for fault in [Fault::Write, Fault::Close, Fault::Sync] {
        for confirm in [false, true] {
            let _guard = reset();
            assert!(slots::ota_boot_validate().recorded);
            let count = slots::CFG_OTA_BOOT_COUNT.load(SeqCst);
            FAULT.store(fault as u8, SeqCst);
            if confirm {
                assert_eq!(slots::ota_mark_boot_good(None), slots::BootMark::Refused);
            } else {
                assert_eq!(
                    slots::ota_void_unconfirmed_boot(),
                    slots::VoidOutcome::Storage
                );
            }
            assert!(slots::ota_boot_unconfirmed());
            assert_eq!(slots::CFG_OTA_BOOT_COUNT.load(SeqCst), count);
        }
    }
}

#[cfg(feature = "key-rotation")]
#[test]
fn key_floor_reports_sync_failure() {
    let _guard = reset();
    FAULT.store(Fault::Sync as u8, SeqCst);
    assert!(slots::ota_raise_key_floors(4, 5, 6).is_err());
    assert!(slots::ota_raise_key_floors(4, 5, 6).is_err());
}

#[test]
fn unrecorded_tick_keeps_install_target() {
    let _guard = reset();
    let mut meta = slots::ota_read_boot_meta();
    meta.active_slot = SLOT_B;
    slots::ota_write_boot_meta(&meta).unwrap();
    slots::ota_set_loader_slot(Some(SLOT_B));
    FAULT.store(Fault::Close as u8, SeqCst);
    assert!(!slots::ota_boot_validate().recorded);
    assert_eq!(slots::ota_active_slot(), SLOT_B);
}

#[test]
fn only_recorded_boot_good_advances() {
    let _guard = reset();
    let baseline = slots::ota_read_boot_meta().good;
    assert!(slots::ota_boot_validate().recorded);
    assert!(matches!(
        slots::ota_void_unconfirmed_boot(),
        slots::VoidOutcome::Voided { .. }
    ));
    assert_eq!(slots::ota_read_boot_meta().good, baseline);
    assert!(slots::ota_boot_validate().recorded);
    assert!(slots::ota_mark_boot_good(None).confirmed());
    assert_eq!(slots::ota_read_boot_meta().good, baseline + 1);
    assert!(slots::ota_mark_boot_good(None).confirmed());
    assert_eq!(slots::ota_read_boot_meta().good, baseline + 1);
}

/// The record keeps how many packages the last confirmed boot ran with. A boot that could not ask keeps the count, one that ran with none clears it.
/// Mutant `packages-last-removed-log-lost`.
#[test]
fn packages_are_counted_at_confirmation() {
    let _guard = reset();
    let whole = |count| pure::PackagesRun::Whole { count, log: 7 };
    let boot = |ran: Option<u32>| {
        assert!(slots::ota_boot_validate().recorded);
        if let Some(n) = ran {
            slots::ota_note_packages(whole(n));
        }
        let before = slots::ota_read_boot_meta().packages;
        assert_eq!(slots::ota_mark_boot_good(Some(NOT_UP)), slots::BootMark::Held);
        assert_eq!(slots::ota_read_boot_meta().packages, before, "a boot nobody confirmed says nothing");
        assert!(slots::ota_mark_boot_good(None).confirmed());
        slots::ota_read_boot_meta().packages
    };
    assert_eq!(boot(None), 0);
    assert_eq!(boot(Some(3)), 3);
    assert_eq!(boot(None), 3, "the volume did not open: they are still missed at the next boot");
    assert!(slots::ota_boot_validate().recorded);
    slots::ota_note_packages(whole(9));
    assert_eq!(boot(None), 3, "nor what a boot that was never confirmed ran with");
    assert_eq!(boot(Some(1)), 1);
    assert!(slots::ota_boot_validate().recorded);
    slots::ota_note_packages(pure::PackagesRun::Lacking { any: false });
    assert!(slots::ota_mark_boot_good(None).confirmed());
    let meta = slots::ota_read_boot_meta();
    assert_eq!((meta.packages, meta.pkg_log, meta.pkg_out), (1, 7, true), "the record says the last confirmed boot went without");
    assert_eq!(boot(Some(0)), 0);
}

const NOT_UP: BootHold<'static> = BootHold { component: "COMPMGR.ELF", why: "did not start" };
const GONE: BootHold<'static> = BootHold { component: "COMPMGR.ELF", why: "is not running" };

fn trial_on_b() -> slots::BootValidation {
    let mut meta = slots::ota_read_boot_meta();
    meta.active_slot = SLOT_B;
    slots::ota_write_boot_meta(&meta).unwrap();
    slots::ota_set_loader_slot(Some(SLOT_B));
    let trial = slots::ota_boot_validate();
    assert!(trial.recorded);
    trial
}

/// Only a confirmed boot does what cannot be undone, and only a held one is asked again.
///
/// Mutant `boot-mark-refused-settles-all`.
#[test]
fn only_a_confirmed_boot_settles() {
    use slots::BootMark::{Confirmed, Held, Refused};
    for (mark, ran, last) in [(Confirmed, true, true), (Held, false, false), (Refused, false, true)] {
        let mut did = false;
        assert_eq!(mark.settles(|| did = true), last, "{mark:?}");
        assert_eq!(did, ran, "{mark:?}");
    }
}

#[test]
fn refused_manager_rolls_back() {
    let _guard = reset();
    slots::fs_replace_file(OTA_SLOT_A_PATH, b"factory image").unwrap();
    let trial = trial_on_b();
    assert_eq!(slots::ota_mark_boot_good(Some(NOT_UP)), slots::BootMark::Held);
    assert_eq!(slots::ota_read_boot_meta(), trial.meta);
    assert!(slots::ota_boot_unconfirmed());
    for _ in 1..trial.max_attempts {
        assert_eq!(slots::ota_boot_validate().outcome, BootValidateOutcome::Normal);
    }
    assert_eq!(slots::ota_boot_validate().meta.active_slot, SLOT_A);
}

#[test]
fn late_component_still_confirms() {
    let _guard = reset();
    slots::fs_replace_file(OTA_SLOT_A_PATH, b"factory image").unwrap();
    let trial = trial_on_b();
    for hold in [NOT_UP, NOT_UP, GONE, NOT_UP] {
        assert_eq!(slots::ota_mark_boot_good(Some(hold)), slots::BootMark::Held);
        assert_eq!(slots::ota_read_boot_meta(), trial.meta, "a held boot writes nothing");
    }
    assert!(slots::ota_mark_boot_good(None).confirmed());
    let meta = slots::ota_read_boot_meta();
    assert_eq!((meta.last_good, meta.active_slot, meta.boot_count), (SLOT_B, SLOT_B, 0));
    assert!(!slots::ota_boot_unconfirmed());
}

#[test]
fn first_boot_unconfirmed_updates() {
    let _guard = reset();
    for path in [OTA_META_PATH_A, OTA_META_PATH_B, OTA_META_PATH] {
        let _ = vfs_unlink(path);
    }
    let first = slots::ota_boot_validate();
    assert!(first.fresh && first.recorded);
    assert_eq!(slots::ota_mark_boot_good(Some(NOT_UP)), slots::BootMark::Held);
    assert_eq!(slots::ota_read_boot_meta(), first.meta);
    for _ in 1..first.max_attempts {
        assert_eq!(slots::ota_boot_validate().outcome, BootValidateOutcome::Normal);
    }
    let exhausted = slots::ota_boot_validate();
    assert_eq!(exhausted.outcome, BootValidateOutcome::Exhausted);
    assert_eq!(exhausted.meta.active_slot, SLOT_A);
    assert_eq!(exhausted.meta.good, 0);
    assert_eq!(slots::ota_boot_validate().outcome, BootValidateOutcome::Exhausted, "no loop: the count stays spent");
    assert_eq!(slots::ota_recv_guard(), Ok(SLOT_B), "safe mode is the way out: an install is accepted");
}

#[test]
fn trial_without_fallback_replaceable() {
    let _guard = reset();
    let _ = vfs_unlink(OTA_SLOT_A_PATH);
    let trial = trial_on_b();
    assert_eq!(slots::ota_mark_boot_good(Some(NOT_UP)), slots::BootMark::Held);
    for _ in 1..trial.max_attempts {
        slots::ota_boot_validate();
    }
    let spent = slots::ota_boot_validate();
    assert_eq!(spent.outcome, BootValidateOutcome::FallbackMissing);
    assert_eq!((spent.meta.active_slot, spent.meta.last_good), (SLOT_B, SLOT_A));
    assert_eq!(slots::ota_recv_guard(), Ok(SLOT_A), "the trial protects no image");
    slots::fs_replace_file(OTA_SLOT_A_PATH, b"factory image").unwrap();
    assert_eq!(slots::ota_recv_guard(), Err(RecvRefusal::TrialPending), "with an image to return to the trial stays protected");
}

#[test]
fn rollback_without_loader_ignores_file() {
    let _guard = reset();
    let _ = vfs_unlink(OTA_SLOT_A_PATH);
    let mut meta = slots::ota_read_boot_meta();
    meta.active_slot = SLOT_B;
    meta.boot_count = slots::ota_boot_validate().max_attempts;
    slots::ota_write_boot_meta(&meta).unwrap();
    slots::ota_set_loader_slot(None);
    let boot = slots::ota_boot_validate();
    assert_eq!(boot.outcome, BootValidateOutcome::RolledBack);
    assert_eq!(boot.meta.active_slot, SLOT_A);
}

#[test]
fn missing_fallback_stays_unselected() {
    let _guard = reset();
    let _ = vfs_unlink(OTA_SLOT_B_PATH);
    let mut meta = slots::ota_read_boot_meta();
    meta.last_good = SLOT_B;
    meta.boot_count = slots::ota_boot_validate().max_attempts;
    slots::ota_write_boot_meta(&meta).unwrap();
    let boot = slots::ota_boot_validate();
    assert_eq!(boot.outcome, BootValidateOutcome::FallbackMissing);
    assert_eq!(boot.meta.active_slot, SLOT_A);
    assert!(ota_boot_exhausted(&boot.meta, boot.max_attempts));
    assert_eq!(read_plain_boot_meta().unwrap().active_slot, SLOT_A);
}

#[test]
fn late_failure_reaches_safe_mode() {
    let _guard = reset();
    let good = slots::ota_read_boot_meta();
    for lost in 1..=OTA_DEFAULT_MAX_BOOT_ATTEMPTS {
        assert_eq!(slots::ota_boot_validate().outcome, BootValidateOutcome::Normal);
        assert!(slots::ota_mark_boot_good(None).confirmed());
        assert!(slots::ota_fail_boot());
        let meta = slots::ota_read_boot_meta();
        assert_eq!((meta.boot_count, meta.last_good), (lost, SLOT_A));
        assert_eq!(meta.min_fw_version, good.min_fw_version);
        assert_eq!(slots::ota_void_unconfirmed_boot(), slots::VoidOutcome::NothingRecorded, "an orderly reboot keeps the count");
    }
    assert_eq!(slots::ota_boot_validate().outcome, BootValidateOutcome::Exhausted);
}

#[test]
fn boot_without_loss_clears_count() {
    let _guard = reset();
    slots::ota_boot_validate();
    assert!(slots::ota_mark_boot_good(None).confirmed());
    assert!(slots::ota_fail_boot());
    assert_eq!(slots::ota_boot_validate().prior_unconfirmed, 1);
    assert!(slots::ota_mark_boot_good(None).confirmed());
    assert_eq!(slots::ota_boot_validate().prior_unconfirmed, 0);
}

#[test]
fn failed_boot_is_never_confirmed() {
    let _guard = reset();
    let trial = trial_on_b();
    assert!(slots::ota_fail_boot());
    for hold in [Some(NOT_UP), None] {
        assert_eq!(slots::ota_mark_boot_good(hold), slots::BootMark::Refused);
    }
    assert_eq!(slots::ota_void_unconfirmed_boot(), slots::VoidOutcome::NothingRecorded);
    assert_eq!(slots::ota_read_boot_meta(), trial.meta, "the trial's own mark stands");
}

#[test]
fn unrecorded_failure_says_so() {
    let _guard = reset();
    FAULT.store(Fault::Write as u8, SeqCst);
    assert!(!slots::ota_boot_validate().recorded);
    assert!(!slots::ota_fail_boot(), "no counter would bound a reset");
    let _guard = { drop(_guard); reset() };
    slots::ota_boot_validate();
    assert!(slots::ota_mark_boot_good(None).confirmed());
    FAULT.store(Fault::Write as u8, SeqCst);
    assert!(!slots::ota_fail_boot());
}

#[test]
fn silent_loader_confirms_nothing() {
    let _guard = reset();
    slots::ota_set_loader_slot(None);
    DEV_BUILD.store(false, SeqCst);
    let before = switched_to(SLOT_A);
    let (held, raised) = (HELD.load(SeqCst), raises());
    assert_eq!(slots::ota_boot_validate().attested, RunningSlot::Unnamed(SLOT_A));
    assert_eq!(slots::ota_mark_boot_good(None), slots::BootMark::Refused);
    let after = slots::ota_read_boot_meta();
    assert_eq!((floors(&after), after.boot_count), (floors(&before), 0));
    assert_eq!((HELD.load(SeqCst), raises()), (held, raised));
    let refused = update::SwitchError::Refused(update::Refusal::LoaderSlot);
    assert_eq!(slots::ota_update_switch(0).err(), Some(slots::UpdateError::Switch(refused)));
    assert_eq!(slots::ota_recv_guard(), Err(RecvRefusal::RecordNotRunning));
    slots::ota_set_loader_slot(Some(SLOT_A));
    assert_eq!(slots::ota_boot_validate().attested, RunningSlot::Attested(SLOT_A));
    assert!(slots::ota_mark_boot_good(None).confirmed(), "a loader that names the slot is believed in any build");
}

#[test]
fn silent_loader_trusted_in_development() {
    let _guard = reset();
    slots::ota_set_loader_slot(None);
    assert_eq!(slots::ota_boot_validate().attested, RunningSlot::Unattested(SLOT_A));
    assert!(slots::ota_mark_boot_good(None).confirmed());
}

#[test]
fn failure_spares_a_later_install() {
    let _guard = reset();
    slots::ota_boot_validate();
    assert!(slots::ota_mark_boot_good(None).confirmed());
    commit_install(SLOT_B, 2, Some(2), 10, 20).unwrap();
    let installed = slots::ota_read_boot_meta();
    assert!(slots::ota_fail_boot());
    assert_eq!(slots::ota_read_boot_meta(), installed, "the image just installed has not failed");
}

/// No install goes to the slot that runs. The record names it inactive after an install and before the restart, and a
/// rollback then makes that record look settled: an image made ready for it in between is refused at both steps.
/// **Mutants** `install-target-unasked`, `install-commit-target-unasked`: red.
#[test]
fn install_spares_running_slot() {
    let _guard = reset();
    slots::fs_replace_file(OTA_SLOT_A_PATH, b"known good").unwrap();
    assert_eq!(slots::ota_recv_guard(), Ok(SLOT_B));
    commit_install(SLOT_B, 2, Some(2), 10, 20).unwrap();
    assert_eq!(slots::ota_recv_guard(), Err(RecvRefusal::RecordNotRunning), "the record's inactive slot is the one running");

    slots::ota_choose_next_slot(SLOT_A).unwrap();
    let back = slots::ota_read_boot_meta();
    assert_eq!((back.active_slot, back.last_good), (SLOT_A, SLOT_A));
    assert_eq!(slots::ota_install_guard(SLOT_A, Some(3), 10, 20).map(drop), Err(RecvRefusal::NotInactive));
    assert_eq!(commit_install(SLOT_A, 3, Some(3), 10, 20), Err(RecvRefusal::NotInactive));
    assert_eq!(slots::ota_read_boot_meta(), back);
    assert_eq!(slots::ota_recv_guard(), Ok(SLOT_B), "the next push goes to the other one");
    assert_eq!(slots::ota_install_guard(SLOT_B, Some(3), 10, 20).map(drop), Ok(()));
}

/// A kernel install and a system switch never write the slot at once, whichever begins first, and a refused or finished one
/// leaves it free. The install owns it before it reads the record, and until it wrote it.
/// **Mutants** `install-slot-unclaimed`, `install-claims-late`, `install-commit-unclaimed`: red.
#[test]
fn install_and_switch_exclude() {
    let _guard = reset();
    let busy = Some(slots::UpdateError::Busy);
    assert_eq!(slots::ota_install_guard(SLOT_A, Some(9), 10, 20).map(drop), Err(RecvRefusal::NotInactive));
    let held = slots::ota_install_guard(SLOT_B, Some(9), 10, 20).ok();
    assert!(held.is_some(), "a refused install kept the slot");
    assert_eq!(slots::ota_update_switch(0).err(), busy, "the install came first");
    drop(held);
    assert_ne!(slots::ota_update_switch(0).err(), busy);

    let second = Some(Err(RecvRefusal::Busy));
    assert_eq!(claimed_during(b"PKG/SYS_B", || { let _ = slots::ota_update_switch(0); }), second, "the switch came first");
    assert_eq!(claimed_during(b"KERN_A.BIN", || drop(slots::ota_install_guard(SLOT_B, Some(9), 10, 20))), second);
    assert_eq!(claimed_during(b"KERN_A.BIN", || commit_install(SLOT_B, 9, Some(9), 10, 20).unwrap()), second);
    assert_ne!(slots::ota_update_switch(0).err(), busy, "a finished install kept the slot");
}

/// The system switch goes by the same slot: a failed trial whose record already names the way back still runs its own.
/// **Mutant** `switch-running-unasked`: red.
#[test]
fn switch_spares_running_slot() {
    let _guard = reset();
    slots::fs_replace_file(OTA_SLOT_A_PATH, b"known good").unwrap();
    trial_on_b();
    assert!(slots::ota_fail_boot() && !slots::ota_boot_unconfirmed());
    slots::ota_choose_next_slot(SLOT_A).unwrap();
    assert_eq!(slots::ota_recv_guard(), Err(RecvRefusal::RecordNotRunning));
    let refused = update::SwitchError::Refused(update::Refusal::NotInactive);
    assert_eq!(slots::ota_update_switch(0).err(), Some(slots::UpdateError::Switch(refused)));
}

/// A confirmed boot of slot A with raised floors.
fn confirmed_with_floors() -> BootMeta {
    switched_to(SLOT_A);
    assert!(slots::ota_boot_validate().recorded);
    assert!(slots::ota_mark_boot_good(None).confirmed());
    slots::ota_read_boot_meta()
}

#[test]
fn raised_floor_survives_lost_copy() {
    for lost in [0, 1] {
        let _guard = reset();
        let before = confirmed_with_floors();
        assert_ne!(before.min_fw_version, 0);
        UNREADABLE.store(1 << lost, SeqCst);
        assert_eq!(slots::ota_read_boot_meta(), before, "file {lost} cannot be read: the other holds as much");
        UNREADABLE.store(0, SeqCst);
        slots::fs_replace_file(META_FILES[lost], b"damaged").unwrap();
        assert_eq!(slots::ota_read_boot_meta(), before, "file {lost} is damaged");
        assert!(slots::ota_boot_validate().recorded, "and the next write replaces it");
    }
}

/// The switch raises `min_issued` through [`slots::ota_commit_slot_choice`], which writes once unless a floor rose.
/// **Canary:** `update-canary-floor-one-copy`.
#[test]
fn issued_floor_survives_lost_copy() {
    for lost in [0, 1] {
        let _guard = reset();
        let mut meta = slots::ota_read_boot_meta();
        meta.active_slot = SLOT_B;
        meta.min_issued += 5;
        slots::ota_commit_slot_choice(&meta).unwrap();
        UNREADABLE.store(1 << lost, SeqCst);
        assert_eq!(slots::ota_read_boot_meta(), meta, "file {lost} is lost: the other holds the floor and the slot");
    }
}

/// A record that raises nothing is written once, and leaves the one before it.
#[test]
fn unraised_record_is_written_once() {
    let _guard = reset();
    let seqs = || {
        let (a, b) = ota_read_boot_meta_records();
        [a, b].map(|f| f.record().map_or(0, |r| r.seq))
    };
    let mut meta = slots::ota_read_boot_meta();
    // The read may lift the epoch floor to the hardware's: that raise is stored first.
    slots::ota_write_boot_meta(&meta).unwrap();
    let before = seqs();
    meta.boot_count += 1;
    slots::ota_write_boot_meta(&meta).unwrap();
    let after = seqs();
    assert_eq!((0..2).filter(|&i| before[i] != after[i]).count(), 1);
    meta.min_key_seq += 1;
    slots::ota_write_boot_meta(&meta).unwrap();
    assert_eq!((0..2).filter(|&i| seqs()[i] != after[i]).count(), 2);
}

/// `text` as a record file, its CRC good.
fn sealed(text: &str) -> Vec<u8> {
    format!("{text}crc=0x{:08x}\n", crc32(text.as_bytes())).into_bytes()
}

/// A newer slot adds a floor and fails; the older one counts, confirms and raises its own floors: the added one stays in
/// both records and the plain file. **Canary:** `update-canary-kept-dropped`.
#[test]
fn older_slot_keeps_newer_floor() {
    for newer in [0, 1] {
        let _guard = reset();
        slots::fs_replace_file(META_FILES[newer], &sealed("format=1\nseq=50\nactive_slot=a\nlast_good=a\nmin_wall=99\n")).unwrap();
        confirmed_with_floors();
        assert!(slots::ota_raise_mod_floor(b"ADC", 9));
        for file in META_FILES {
            let text = read(file, |b| String::from_utf8(b.to_vec()).unwrap()).unwrap();
            assert_eq!(text.matches("\nmin_wall=99\n").count(), 1, "{text}");
        }
    }
}

#[test]
fn full_record_is_not_rewritten() {
    let _guard = reset();
    let text = sealed(&format!("format=1\nseq=50\nactive_slot=a\nk={}\n", "7".repeat(META_KEPT_MAX)));
    slots::fs_replace_file(OTA_META_PATH_B, &text).unwrap();
    assert!(slots::ota_read_boot_meta().refused);
    assert!(!slots::ota_boot_validate().recorded);
    assert_eq!(read(OTA_META_PATH_B, <[u8]>::to_vec), Some(text));
}

/// Every way both records can be lost, the plain file left as the last write made it.
fn lose_records(how: usize) {
    match how {
        0 => UNREADABLE.store(0b011, SeqCst),
        1 => META_FILES[..2].iter().for_each(|f| slots::fs_replace_file(f, b"damaged").unwrap()),
        2 => META_FILES[..2].iter().for_each(|f| assert!(vfs_unlink(f).is_ok())),
        _ => {
            UNREADABLE.store(0b001, SeqCst);
            slots::fs_replace_file(META_FILES[1], b"damaged").unwrap();
        }
    }
}

#[test]
fn lost_records_fail_closed() {
    for how in 0..4 {
        let _guard = reset();
        slots::ota_set_loader_slot(None);
        let before = confirmed_with_floors();
        let (held, raised) = (HELD.load(SeqCst), raises());
        lose_records(how);
        let lost = slots::ota_read_boot_meta();
        assert!(lost.refused, "{how}");
        assert!(lost.min_fw_version > before.min_fw_version && lost.min_sec_epoch > before.min_sec_epoch, "{how}");
        let boot = slots::ota_boot_validate();
        assert!(!boot.recorded && !boot.fresh, "{how}");
        assert_eq!(slots::ota_mark_boot_good(None), slots::BootMark::Refused, "{how}");
        assert_eq!(slots::ota_recv_guard(), Err(RecvRefusal::NoRecord), "{how}");
        assert_eq!(slots::ota_update_switch(0).err(), Some(slots::UpdateError::Record), "{how}");
        assert_eq!((HELD.load(SeqCst), raises()), (held, raised), "{how}");
        assert!(slots::ota_read_boot_meta().refused, "{how}: nothing wrote a new record over the loss");
    }
}

/// Each value of `TPM_ABSENT` and `OTA_FLOOR_UNREADABLE`: whether the loss is recorded, whether an install is taken before
/// anyone says yes, and whether a receive or a system switch even begins. A record already on the volume and its
/// confirmation are left alone.
/// **Mutants** `floor-loss-open`, `floor-loss-recv-open`, `floor-loss-switch-open`, `floor-loss-commit-open`: red.
// covers: CONFIG_TPM_ABSENT_GO_ON test
// covers: CONFIG_TPM_ABSENT_RECORD test
// covers: CONFIG_TPM_ABSENT_REFUSE test
#[test]
fn floor_loss_follows_the_policy() {
    use floor::OnLoss;
    for (on, recorded, refused) in [(OnLoss::GoOn, false, false), (OnLoss::Record, true, false), (OnLoss::AskPerson, true, true), (OnLoss::RefuseUpdates, true, true), (OnLoss::Halt, true, true)] {
        let _guard = reset();
        assert_eq!(slots::ota_recv_guard(), Ok(SLOT_B), "{on:?}: taken before the loss");
        assert_eq!(on.apply(), recorded, "{on:?}");
        let when = |refused: bool| if refused { Err(RecvRefusal::FloorUnknown) } else { Ok(()) };
        let none = refused && on != OnLoss::AskPerson;
        assert_eq!(slots::ota_recv_guard().map(drop), when(none), "{on:?}");
        let switch = slots::ota_update_switch(0).err();
        assert_eq!(switch == Some(slots::UpdateError::FloorUnknown), none, "{on:?}: {switch:?}");
        let before = slots::ota_read_boot_meta().active_slot;
        assert_eq!(slots::ota_install_guard(SLOT_B, Some(9), 10, 20).map(drop), when(refused), "{on:?}");
        assert_eq!(slots::ota_install_guard(SLOT_B, None, 10, 20).map(drop), when(refused), "{on:?}: nobody signed it");
        assert_eq!(commit_install(SLOT_B, 9, Some(9), 10, 20), when(refused), "{on:?}");
        assert_eq!(slots::ota_read_boot_meta().active_slot, if refused { before } else { SLOT_B }, "{on:?}");
    }
}

/// A TPM taken out costs at least what a floor that cannot be read does, where the image keeps a floor in it.
/// **Mutant** `floor-loss-unplugged-weaker`: the answer for no TPM stands alone, red.
#[test]
fn unplugged_tpm_is_no_weaker() {
    use floor::OnLoss::{AskPerson, GoOn, Halt, Record, RefuseUpdates};
    for (absent, unreadable, both) in [
        (GoOn, Record, Record), (GoOn, AskPerson, AskPerson), (Record, Halt, Halt), (RefuseUpdates, Record, RefuseUpdates),
        (RefuseUpdates, AskPerson, RefuseUpdates), (RefuseUpdates, Halt, Halt),
    ] {
        assert_eq!(absent.without_tpm(None), absent, "no floor was ever in it");
        assert_eq!(absent.without_tpm(Some(unreadable)), both);
    }
    let _guard = reset();
    assert!(Record.without_tpm(Some(RefuseUpdates)).apply(), "said");
    assert_eq!(slots::ota_recv_guard(), Err(RecvRefusal::FloorUnknown));
    assert_eq!(slots::ota_update_switch(0).err(), Some(slots::UpdateError::FloorUnknown));
}

/// The updates a person was asked about.
static ASKED: Mutex<Vec<floor::Update>> = Mutex::new(Vec::new());

/// A signed update that is refused is put before the person at the machine, and their yes is for that one alone, once. An
/// image nobody signed asks nobody, and no yes lifts a refusal that is not theirs to lift.
/// **Mutants** `floor-loss-unasked`, `floor-loss-install-unasked`, `floor-loss-yes-for-any`, `floor-loss-yes-kept`,
/// `floor-loss-yes-outlives-loss`, `floor-loss-yes-lifts-all`: red.
#[test]
fn one_yes_takes_one_update() {
    use floor::OnLoss::{AskPerson, Halt, Record, RefuseUpdates};
    let asks = |want: &[floor::Update], what: &str| assert_eq!(std::mem::take(&mut *ASKED.lock().unwrap()), want, "{what}");
    let refused = Err(RecvRefusal::FloorUnknown);
    let guard = |version: u32, crc: u32| slots::ota_install_guard(SLOT_B, Some(version), 10, crc).map(drop);
    let _guard = reset();
    ASKED.lock().unwrap().clear();
    floor::set_ask(|update| ASKED.lock().unwrap().push(*update));
    let nine = floor::Update::kernel(9, 10, 20);
    assert!(Record.apply() && guard(9, 20).is_ok() && !floor::person_agrees_to(&nine));
    assert!(AskPerson.apply());
    assert_eq!((slots::ota_recv_guard(), slots::ota_install_guard(SLOT_B, None, 10, 20).map(drop)), (Ok(SLOT_B), refused));
    asks(&[], "no signed update is there yet");
    assert_eq!(guard(9, 20), refused);
    asks(&[nine], "the version is what the signature says");

    assert!(floor::person_agrees_to(&nine));
    for (version, crc) in [(8, 20), (9, 21)] {
        assert_eq!(guard(version, crc), refused, "another update");
        assert_eq!(commit_install(SLOT_B, 9, Some(version), 10, crc), refused);
        asks(&[floor::Update::kernel(version, 10, crc)], "it asks for itself");
    }
    let system = floor::Update { kind: floor::Kind::System, ..nine };
    assert!(floor::refuses(&system), "a system is no kernel");
    assert_eq!(guard(9, 20), Ok(()), "the yes stands until it is used");
    asks(&[], "it was answered");
    assert_eq!(commit_install(SLOT_B, 9, Some(9), 10, 20), Ok(()));
    assert!(floor::refuses(&nine), "the same update a second time");

    assert!(floor::person_agrees_to(&nine) && AskPerson.apply());
    assert!(floor::refuses(&nine), "another floor was lost since");
    for stronger in [RefuseUpdates, Halt] {
        assert!(floor::person_agrees_to(&nine) && stronger.apply());
        assert!(!floor::person_agrees_to(&nine) && floor::refuses_update(&nine), "{stronger:?}");
        asks(&[], "nobody there can allow it");
        floor::allow_updates_for_test();
        assert!(AskPerson.apply());
    }
}

/// `OTA_FLOOR_UNREADABLE_HALT` ends the start of every system but recovery, which takes an update after a yes, and none where
/// `TPM_ABSENT` refuses them.
/// **Mutants** `floor-loss-halt-starts`, `floor-loss-recovery-open`: red.
#[test]
fn only_recovery_starts_without_floor() {
    use floor::OnLoss::{AskPerson, GoOn, Halt, Record, RefuseUpdates};
    for on in [GoOn, Record, AskPerson, RefuseUpdates] {
        let _guard = reset();
        let _ = on.apply();
        assert!(!floor::ends_boot(false) && !floor::ends_boot(true), "{on:?}");
    }
    let _guard = reset();
    assert!(Halt.apply() && floor::ends_boot(false) && floor::ends_boot(false));
    assert!(!floor::ends_boot(true), "the repair is made from there");
    let update = floor::Update::kernel(9, 10, 20);
    assert_eq!(slots::ota_install_guard(SLOT_B, Some(9), 10, 20).map(drop), Err(RecvRefusal::FloorUnknown), "not before a yes");
    assert!(floor::person_agrees_to(&update));
    assert_eq!(slots::ota_install_guard(SLOT_B, Some(9), 10, 20).map(drop), Ok(()));
    floor::allow_updates_for_test();
    assert!(RefuseUpdates.apply() && Halt.apply() && !floor::ends_boot(true));
    assert!(!floor::person_agrees_to(&update), "a machine whose TPM is gone");
    assert!(floor::updates_refused());
}

/// The recovery slot's name gives nothing: its image must have been taken for that role by the boot gate, and no other slot has it.
/// **Mutants** `recovery-role-by-slot-name`, `recovery-role-any-slot`: red.
#[test]
fn recovery_rules_need_judged_role() {
    let _guard = reset();
    let start = |slot| {
        let mut meta = slots::ota_read_boot_meta();
        meta.active_slot = slot;
        slots::ota_write_boot_meta(&meta).unwrap();
        slots::ota_set_loader_slot(Some(slot));
        assert_eq!(slots::ota_boot_validate().running_slot, slot);
    };
    start(SLOT_R);
    for judged in [false, true, false] {
        slots::ota_note_judged(judged);
        assert_eq!((slots::running_slot(), slots::ota_runs_recovery()), (Some(SLOT_R), judged));
    }
    start(SLOT_A);
    slots::ota_note_judged(true);
    assert!(!slots::ota_runs_recovery());
    slots::ota_note_judged(false);
}

/// A start that ends for its floor is made once more. Then a slot on trial goes back to the last confirmed one, and only a
/// confirmed slot leaves for recovery. With no seed there is nothing recovery could read better.
/// **Mutants** `floor-loss-no-second-start`, `floor-loss-trial-to-recovery`, `floor-loss-no-seed-to-recovery`,
/// `floor-loss-back-unrecorded`: red.
#[test]
fn lost_floor_goes_back_first() {
    for unseeded in [false, true] {
        let _guard = reset();
        slots::fs_replace_file(OTA_SLOT_A_PATH, b"a").unwrap();
        assert!(trial_on_b().recorded);
        let before = slots::ota_read_boot_meta();
        assert_eq!(slots::ota_leave_without_floor(unseeded), Leave::Again);
        assert_eq!(slots::ota_read_boot_meta(), before, "the count stands, so there is no third start of it");
        assert!(slots::ota_boot_validate().recorded);
        assert_eq!(slots::ota_leave_without_floor(unseeded), Leave::Back(SLOT_A));
        let named = slots::ota_read_boot_meta();
        assert_eq!((named.active_slot, named.last_good, named.boot_count), (SLOT_A, SLOT_A, 0));
        slots::ota_set_loader_slot(Some(SLOT_A));
        assert!(slots::ota_boot_validate().recorded);
        assert_eq!(slots::ota_leave_without_floor(unseeded), Leave::Again);
        assert!(slots::ota_boot_validate().recorded);
        let end = if unseeded { Leave::Stay } else { Leave::Recovery(SLOT_A) };
        assert_eq!(slots::ota_leave_without_floor(unseeded), end);
    }
    let _guard = reset();
    slots::ota_set_loader_slot(None);
    assert!(slots::ota_boot_validate().recorded);
    assert_eq!(slots::ota_leave_without_floor(false), Leave::Stay, "no loader reads the record");
}

/// A start that ends for its floor is no crash. However many there were, the first one with the TPM back is confirmed, also
/// where the machine has no other slot to start. **Mutant** `floor-loss-halt-kept-counted`: red.
#[test]
fn halted_starts_are_no_crashes() {
    for own in [true, false] {
        let _guard = reset();
        if own {
            own_kernel(EMBEDDED, b"an older kernel");
        }
        for n in 0..4 {
            let start = slots::ota_boot_validate();
            assert_eq!((start.recorded, start.outcome), (true, BootValidateOutcome::Normal), "{own} {n}");
            let mut leave = slots::ota_leave_without_floor(false);
            if leave == Leave::Again {
                assert_eq!((own, n), (false, 0), "one restart, not one for each start");
                assert!(slots::ota_boot_validate().recorded);
                leave = slots::ota_leave_without_floor(false);
            }
            assert_eq!(leave, if own { Leave::Stay } else { Leave::Recovery(SLOT_A) });
            assert!(matches!(slots::ota_void_unconfirmed_boot(), slots::VoidOutcome::Voided { .. }), "{own} {n}");
        }
        assert_eq!(slots::ota_boot_validate().outcome, BootValidateOutcome::Normal);
        assert!(slots::ota_mark_boot_good(None).confirmed(), "{own}");
    }
}

/// On trial is an update no start confirmed: its starts stay counted when they are held, so that the one before it comes back.
/// **Mutant** `on-trial-confirmed-too`: red.
#[test]
fn unconfirmed_update_is_on_trial() {
    let _guard = reset();
    assert!(!slots::ota_on_trial(), "no loader named a slot");
    trial_on_b();
    assert!(slots::ota_on_trial());
    assert!(slots::ota_mark_boot_good(None).confirmed());
    assert!(!slots::ota_on_trial());
    assert!(slots::ota_boot_validate().recorded);
    assert!(!slots::ota_on_trial(), "a later start of a confirmed system");
}

/// The system an update was undone for says so once, with the reason. The update's own start does not, nor does a later one that
/// stands. **Mutants** `update-undone-unrecorded`, `update-undone-told-again`, `update-undone-told-late`, `update-undone-told-by-trial`: red.
#[test]
fn undone_update_is_told_once() {
    for (unseeded, why) in [(false, Undone::Floor), (true, Undone::Seed)] {
        let _guard = reset();
        slots::fs_replace_file(OTA_SLOT_A_PATH, b"a").unwrap();
        assert_eq!(slots::ota_undone(), None);
        let undo = || {
            trial_on_b();
            assert_eq!(slots::ota_leave_without_floor(unseeded), Leave::Again);
            assert!(slots::ota_boot_validate().recorded);
            assert_eq!(slots::ota_leave_without_floor(unseeded), Leave::Back(SLOT_A));
            slots::ota_set_loader_slot(Some(SLOT_A));
            assert!(slots::ota_boot_validate().recorded);
        };
        undo();
        assert!(slots::ota_mark_boot_good(None).confirmed());
        assert_eq!(slots::ota_undone(), Some(why), "it stays until a person was told");
        slots::ota_undone_told();
        assert!(slots::ota_boot_validate().recorded);
        assert_eq!(slots::ota_undone(), None);
        assert!(slots::ota_mark_boot_good(None).confirmed());

        undo();
        trial_on_b();
        assert_eq!(slots::ota_undone(), None, "the next update is on trial");
        assert!(slots::ota_mark_boot_good(None).confirmed());
        assert!(slots::ota_boot_validate().recorded);
        assert_eq!(slots::ota_undone(), None, "and it stands");
    }
}

/// What the way out depends on: a slot to go back to that a start would accept, and a count on the volume.
/// **Mutants** `floor-loss-back-unfit`, `floor-loss-uncounted-again`: red.
#[test]
fn lost_floor_way_out() {
    let trial = BootMeta { active_slot: SLOT_B, last_good: SLOT_A, authenticated_fw_version_a: 3, min_fw_version: 3, ..BootMeta::default() };
    let leave = |m: &BootMeta, usable| ota_leave_pure(m, SLOT_B, Some(2), false, usable, true);
    assert_eq!(leave(&trial, true), Leave::Back(SLOT_A));
    assert_eq!(leave(&trial, false), Leave::Recovery(SLOT_B), "no image there");
    let mut bad = trial;
    bad.mark_slot_bad(SLOT_A);
    let old = BootMeta { min_fw_version: 4, ..trial };
    let from_recovery = BootMeta { last_good: SLOT_R, ..trial };
    for (m, why) in [(&bad, "unsigned"), (&old, "below the floor"), (&from_recovery, "recovery installed it")] {
        assert_eq!(leave(m, true), Leave::Recovery(SLOT_B), "{why}");
    }
    assert_eq!(ota_leave_pure(&from_recovery, SLOT_B, Some(2), true, true, true), Leave::Recovery(SLOT_B));
    assert_eq!(ota_leave_pure(&bad, SLOT_B, Some(2), true, true, true), Leave::Stay);
    assert_eq!(ota_leave_pure(&trial, SLOT_B, None, false, true, true), Leave::Back(SLOT_A), "a start nobody counted is not repeated");
    let rolled_back = BootMeta { active_slot: SLOT_A, ..trial };
    assert_eq!(ota_leave_pure(&rolled_back, SLOT_B, None, false, true, true), Leave::Again, "the record names another slot already");
    let lost = BootMeta { refused: true, ..trial };
    assert_eq!(ota_leave_pure(&lost, SLOT_B, Some(1), false, true, true), Leave::Recovery(SLOT_B));
}

/// A confirmed recovery system is its own last good slot. `ota rollback` there names an installed system all the same: one
/// whose signature holds, that no start marked and that clears the floors, and of two the one that was confirmed last.
/// **Mutants** `rollback-recovery-stuck`, `rollback-recovery-newest`, `rollback-recovery-unverified`: red.
#[test]
fn recovery_rolls_back_to_installed() {
    use NoWayBack::{Already, Bad, BelowFloor};
    let r = BootMeta {
        active_slot: SLOT_R, last_good: SLOT_R, min_fw_version: 5,
        authenticated_fw_version_a: 6, authenticated_fw_version_b: 5, ..BootMeta::default()
    };
    assert_eq!(ota_way_back_pure(&r, [true; 2], true), Ok(SLOT_B), "6 never raised the floor: it was not confirmed");
    assert_eq!(ota_way_back_pure(&r, [true, false], true), Ok(SLOT_A));
    assert_eq!(ota_way_back_pure(&r, [false; 2], true), Err(Already(SLOT_R)));
    let mut bad = r;
    bad.mark_slot_bad(SLOT_B);
    assert_eq!(ota_way_back_pure(&bad, [true; 2], true), Ok(SLOT_A));
    let above = BootMeta { min_fw_version: 7, ..r };
    assert_eq!(ota_way_back_pure(&above, [true; 2], true), Err(Already(SLOT_R)), "each would be refused at its start");
    // Everywhere else the last good slot is the only one.
    let a = BootMeta { active_slot: SLOT_A, last_good: SLOT_A, ..r };
    assert_eq!(ota_way_back_pure(&a, [true; 2], true), Err(Already(SLOT_A)));
    let unconfirmed = BootMeta { last_good: SLOT_A, ..r };
    assert_eq!(ota_way_back_pure(&unconfirmed, [false; 2], true), Ok(SLOT_A), "its signature is checked at its start");
    assert_eq!(ota_way_back_pure(&BootMeta { last_good: SLOT_B, ..bad }, [true; 2], true), Err(Bad(SLOT_B)));
    assert_eq!(ota_way_back_pure(&BootMeta { last_good: SLOT_B, min_fw_version: 6, ..r }, [true; 2], true), Err(BelowFloor(SLOT_B)));
}

/// A start that must end leaves for recovery only from the slot its loader named, and once.
/// **Mutant** `floor-loss-steer-loops`: red.
#[test]
fn halted_start_steers_once() {
    for loader in [SLOT_A, SLOT_B, SLOT_R] {
        let _guard = reset();
        let mut meta = slots::ota_read_boot_meta();
        meta.active_slot = loader;
        slots::ota_write_boot_meta(&meta).unwrap();
        slots::ota_set_loader_slot(Some(loader));
        assert!(slots::ota_boot_validate().recorded);
        assert_eq!(slots::ota_slot_to_leave(), (loader != SLOT_R).then_some(loader), "{loader}");
    }
    let _guard = reset();
    slots::ota_set_loader_slot(None);
    assert!(slots::ota_boot_validate().recorded);
    assert!(slots::running_slot().is_some());
    assert_eq!(slots::ota_slot_to_leave(), None, "no loader reads the record");
    slots::ota_set_loader_slot(Some(SLOT_A));
    assert!(slots::persist_recovery_steer());
    assert!(slots::ota_boot_validate().recorded);
    assert_eq!(slots::ota_slot_to_leave(), None, "the loader started slot A again: a reset would not end");
}

#[test]
fn deleted_records_not_new_volume() {
    const FACTORY: &[u8] = b"format=1\nfactory=1\nactive_slot=a\nboot_count=0\nlast_good=a\n";
    let _guard = reset();
    DEV_BUILD.store(false, SeqCst);
    let clear = || META_FILES.iter().for_each(|f| { let _ = vfs_unlink(f); });
    clear();
    assert!(slots::ota_read_boot_meta().refused, "an empty volume proves nothing outside a development build");
    slots::fs_replace_file(OTA_META_PATH, FACTORY).unwrap();
    let first = slots::ota_boot_validate();
    assert!(first.fresh && first.recorded);
    assert!(slots::ota_mark_boot_good(None).confirmed());
    for dev in [false, true] {
        DEV_BUILD.store(dev, SeqCst);
        lose_records(2);
        assert!(slots::ota_read_boot_meta().refused, "the projection a boot wrote is no factory file");
        slots::fs_replace_file(OTA_META_PATH, FACTORY).unwrap();
        assert!(slots::ota_boot_validate().recorded);
        assert!(slots::ota_mark_boot_good(None).confirmed());
    }
}

#[test]
fn lost_record_steers_once() {
    for loader in [SLOT_A, SLOT_B] {
        let _guard = reset();
        slots::ota_set_loader_slot(Some(loader));
        assert!(!slots::ota_lost_record_steers(&slots::ota_boot_validate()), "the record is there, whatever it names");
        lose_records(0);
        assert!(slots::ota_lost_record_steers(&slots::ota_boot_validate()));
        assert!(slots::persist_recovery_steer());
        assert!(!slots::ota_lost_record_steers(&slots::ota_boot_validate()), "the loader could not start recovery: no loop");
        slots::ota_set_loader_slot(Some(SLOT_R));
        assert!(!slots::ota_lost_record_steers(&slots::ota_boot_validate()), "recovery is running");
    }
}

#[test]
fn lost_record_needs_a_loader() {
    let _guard = reset();
    lose_records(0);
    slots::ota_set_loader_slot(None);
    for dev in [false, true] {
        DEV_BUILD.store(dev, SeqCst);
        assert!(!slots::ota_lost_record_steers(&slots::ota_boot_validate()), "nobody reads the file: a reset changes nothing");
    }
}

/// **Mutant** `floor-gone-repaired-is-new`: red.
#[cfg(not(feature = "key-rotation"))]
#[test]
fn recovery_repairs_lost_records() {
    let _guard = reset();
    slots::ota_boot_validate();
    assert_eq!(slots::ota_repair_boot_meta(), Err(RepairRefusal::NotRefused));
    lose_records(1);
    slots::ota_boot_validate();
    assert_eq!(slots::ota_repair_boot_meta(), Err(RepairRefusal::NotRecovery), "slot A does not repair");
    slots::ota_set_loader_slot(Some(SLOT_R));
    slots::ota_boot_validate();
    let repaired = slots::ota_repair_boot_meta().unwrap();
    assert_eq!((repaired.min_fw_version, repaired.active_slot), (3, SLOT_R));
    assert!(!slots::ota_read_boot_meta().refused);
    assert!(repaired.good != 0 && !slots::ota_new_volume(), "a repaired volume was in use, whatever its floors");
}

const EMBEDDED: &[u8] = b"the kernel BOOTX64.EFI carries";

/// The boot entry carries `EMBEDDED`; the volume's slots hold these files.
fn own_kernel(slot_a: &[u8], slot_b: &[u8]) {
    slots::fs_replace_file(OTA_SLOT_A_PATH, slot_a).unwrap();
    slots::fs_replace_file(OTA_SLOT_B_PATH, slot_b).unwrap();
    slots::ota_set_loader_slot(None);
    slots::ota_set_boot_entry(slots::BootEntry::OwnKernel(Some(azos_crypto::sha256::sha256(EMBEDDED))));
}

/// The record a switch to `slot` leaves: active, on trial, with signed numbers above both floors.
fn switched_to(slot: u8) -> BootMeta {
    let mut meta = slots::ota_read_boot_meta();
    meta.active_slot = slot;
    meta.boot_count = 0;
    (meta.authenticated_fw_version_a, meta.authenticated_fw_version_b) = (meta.min_fw_version + 5, meta.min_fw_version + 5);
    (meta.sec_epoch_a, meta.sec_epoch_b) = (meta.min_sec_epoch + 5, meta.min_sec_epoch + 5);
    slots::ota_write_boot_meta(&meta).unwrap();
    meta
}

fn floors(meta: &BootMeta) -> (u8, u32, u32, u32) {
    (meta.last_good, meta.good, meta.min_fw_version, meta.min_sec_epoch)
}

#[test]
fn own_kernel_in_slot_confirms() {
    let _guard = reset();
    own_kernel(EMBEDDED, b"another kernel");
    let before = switched_to(SLOT_A);
    let boot = slots::ota_boot_validate();
    assert_eq!(boot.attested, RunningSlot::Attested(SLOT_A));
    assert!(slots::ota_mark_boot_good(None).confirmed());
    let after = slots::ota_read_boot_meta();
    assert_eq!((after.last_good, after.boot_count), (SLOT_A, 0));
    assert_eq!(after.min_fw_version, before.authenticated_fw_version_a);
}

#[test]
fn update_never_booted_unconfirmed() {
    let _guard = reset();
    own_kernel(EMBEDDED, b"the update");
    let before = switched_to(SLOT_B);
    let (held, raised) = (HELD.load(SeqCst), raises());
    let boot = slots::ota_boot_validate();
    assert_eq!(boot.attested, RunningSlot::Mismatch { loader: SLOT_A, record: SLOT_B });
    assert_eq!(boot.running_slot, SLOT_A);
    assert_eq!(slots::ota_mark_boot_good(None), slots::BootMark::Refused);
    assert_eq!(floors(&slots::ota_read_boot_meta()), floors(&before));
    assert_eq!((HELD.load(SeqCst), raises()), (held, raised));
    for _ in 1..boot.max_attempts {
        slots::ota_boot_validate();
    }
    assert_eq!(slots::ota_boot_validate().outcome, BootValidateOutcome::RolledBack);
    assert_eq!(slots::ota_boot_validate().attested, RunningSlot::Attested(SLOT_A), "the record is back on what runs");
}

/// Mutant `own-kernel-set-unasked`: it is refused, and the machine starts in safe mode.
#[test]
fn own_kernel_runs_own_system() {
    let _guard = reset();
    own_kernel(EMBEDDED, b"the update");
    let mut meta = switched_to(SLOT_B);
    // Delivered in slot A: that one never had a set.
    meta.sec_epoch_a = 0;
    slots::ota_write_boot_meta(&meta).unwrap();
    assert_eq!(slots::ota_install_boot_set(), slots::BootSetOutcome::RootFiles);
}

#[test]
fn unnamed_kernel_never_confirms() {
    for digest in [Some(azos_crypto::sha256::sha256(EMBEDDED)), None] {
        let _guard = reset();
        own_kernel(b"an older kernel", b"the update");
        slots::ota_set_boot_entry(slots::BootEntry::OwnKernel(digest));
        for record in [SLOT_A, SLOT_B] {
            let before = switched_to(record);
            let (held, raised) = (HELD.load(SeqCst), raises());
            assert_eq!(slots::ota_boot_validate().attested, RunningSlot::Unnamed(record));
            assert_eq!(slots::running_slot(), None);
            assert_eq!(slots::ota_mark_boot_good(None), slots::BootMark::Refused);
            let after = slots::ota_read_boot_meta();
            assert_eq!((floors(&after), after.active_slot), (floors(&before), record));
            assert_eq!(after.boot_count, 0, "a boot that came up is no crash");
            assert_eq!((HELD.load(SeqCst), raises()), (held, raised));
        }
    }
}

#[test]
fn unnamed_crash_loop_ends_safe() {
    let _guard = reset();
    own_kernel(b"an older kernel", b"the update");
    let first = slots::ota_boot_validate();
    assert_eq!(slots::ota_mark_boot_good(Some(NOT_UP)), slots::BootMark::Held);
    for _ in 1..first.max_attempts {
        assert_eq!(slots::ota_boot_validate().outcome, BootValidateOutcome::Normal);
    }
    assert_eq!(slots::ota_boot_validate().outcome, BootValidateOutcome::Exhausted);
}

#[test]
fn own_kernel_refuses_installs() {
    let _guard = reset();
    own_kernel(EMBEDDED, b"another kernel");
    assert!(slots::ota_boot_validate().recorded);
    assert!(slots::ota_mark_boot_good(None).confirmed());
    let before = slots::ota_read_boot_meta();
    assert_eq!(slots::ota_recv_guard(), Err(RecvRefusal::OwnKernel));
    assert_eq!(commit_install(SLOT_B, 2, Some(2), 10, 20), Err(RecvRefusal::OwnKernel));
    let refused = update::SwitchError::Refused(update::Refusal::LoaderSlot);
    assert_eq!(slots::ota_update_switch(0).err(), Some(slots::UpdateError::Switch(refused)));
    assert_eq!(slots::ota_read_boot_meta(), before);
    slots::ota_set_boot_entry(slots::BootEntry::Loader);
    assert_eq!(slots::ota_recv_guard(), Ok(SLOT_B), "a loader that reads the slots boots what is installed");
}

fn raises() -> u32 {
    RAISES.load(SeqCst)
}

// REQ-014
#[test]
fn confirm_commits_the_verified_epoch() {
    let _guard = reset();
    let held = HELD.load(SeqCst);
    let (verified, planted) = (held + 2, held + 30);
    assert!(slots::ota_boot_validate().recorded);
    slots::ota_retain_verified_epoch(SLOT_A, verified);
    let mut meta = slots::ota_read_boot_meta();
    meta.sec_epoch_a = planted;
    slots::ota_write_boot_meta(&meta).unwrap();
    let before = raises();
    assert!(slots::ota_mark_boot_good(None).confirmed());
    assert_eq!(HELD.load(SeqCst), verified, "the hardware took the epoch the boot verified");
    assert_eq!(raises(), before + 1);
}

/// With a floor task the boot-good mark, run in `log-flush`, leaves the TPM alone: the verified epoch reaches it in the
/// task's pass, once. The kernel makes the task before the mark can be asked, and wakes it after the ask let BOOTMETA go.
/// **Mutants** `mark-writes-tpm-in-flush`, `floor-pass-forgets-version`, `floor-owed-unseen`, `floor-task-unasked`, `floor-woken-inside-ask`: red.
#[test]
fn tpm_floor_in_own_task() {
    let _guard = reset();
    let held = HELD.load(SeqCst);
    assert!(slots::ota_boot_validate().recorded);
    slots::ota_retain_verified_epoch(SLOT_A, held + 2);
    slots::ota_floor_task(true);
    let before = raises();
    assert!(!slots::ota_floor_owed());
    assert!(slots::ota_mark_boot_good(None).confirmed());
    assert_eq!((HELD.load(SeqCst), raises()), (held, before), "the mark reached the TPM");
    assert!(slots::ota_floor_owed(), "nobody is told to wake the floor task");
    assert!(slots::ota_floor_pass());
    assert_eq!((HELD.load(SeqCst), raises()), (held + 2, before + 1));
    assert!(!slots::ota_floor_owed() && !slots::ota_floor_pass(), "a floor owed twice");
    slots::ota_floor_task(false);

    let squeezed = |s: &str| s.lines().map(|l| l.split("//").next().unwrap()).flat_map(str::chars).filter(|c| !c.is_whitespace()).collect::<String>();
    let kernel = squeezed(include_str!("../../../../kernel/src/boot/ota.rs"));
    let at = |s: &str| kernel.find(s).unwrap_or_else(|| panic!("kernel/src/boot/ota.rs lost `{s}`"));
    assert!(at("azos_ota::ota_floor_task(floor_task_made);") < at("set_boot_good_hook(azos_ota::OTA_BOOT_GOOD_DELAY_S,ask_boot_good);"));
    assert!(at("letsettled=mark.settles(") < at("FLOOR_WQ.wake_all()"), "the task is woken while the ask holds BOOTMETA");
    assert!(kernel.contains("ifazos_ota::ota_floor_owed(){FLOOR_ASKS.fetch_add(1,core::sync::atomic::Ordering::SeqCst);FLOOR_WQ.wake_all();}"));
    assert!(kernel.contains("letseen=FLOOR_ASKS.load(SeqCst);let_=azos_ota::ota_floor_pass();FLOOR_WQ.wait_if(||FLOOR_ASKS.load(SeqCst)==seen);"));
}

/// A hardware floor that was gone and is there again rises to what this boot verified: at the confirmation, or at once in a
/// boot that is confirmed already. The anchor's files are written from the next raise on.
/// **Mutants** `floor-back-unraised`, `floor-back-before-good`, `floor-back-anchor-unread`: red.
#[test]
fn floor_back_rises_to_verified() {
    let _guard = reset();
    let held = HELD.load(SeqCst);
    assert!(floor::OnLoss::AskPerson.apply());
    assert!(slots::ota_boot_validate().recorded);
    slots::ota_retain_verified_epoch(SLOT_A, held + 1);
    slots::ota_floors_back();
    assert_eq!(HELD.load(SeqCst), held, "this boot is not confirmed");
    assert!(slots::ota_mark_boot_good(None).confirmed());
    anchored(6);
    assert_eq!(HELD.load(SeqCst), held + 1);

    *NV.lock().unwrap() = Some([0; 32]);
    slots::ota_retain_verified_epoch(SLOT_A, held + 2);
    slots::ota_floors_back();
    assert_eq!(HELD.load(SeqCst), held + 2, "nothing else raises it in this boot");
    let anchor = NV.lock().unwrap().unwrap();
    let kept = read(OTA_FLOOR_PATHS[0], |b| floor_anchor::vouched(b, &anchor).map(|(_, set)| set.get(b"min_fw_version")));
    assert_eq!(kept, Some(Some(6)));
    assert!(floor::updates_refused() && floor::put_back() && !floor::updates_refused());
    assert!(!floor::put_back(), "nothing waited for a person");
    assert!(floor::OnLoss::RefuseUpdates.apply() && !floor::put_back() && floor::updates_refused());
}

/// The volume as its recipe makes it, in a machine whose TPM gives no floor.
fn factory_volume() {
    for path in META_FILES {
        let _ = vfs_unlink(path);
    }
    slots::fs_replace_file(OTA_META_PATH, b"format=1\nfactory=1\nactive_slot=a\nboot_count=0\nlast_good=a\n").unwrap();
    floor::install(&BACKEND, 0);
}

/// A slot nobody names is never confirmed: there a floor in the record says that the volume was used.
/// **Mutant** `floor-gone-unnamed-stays-new`: red.
#[test]
fn kept_floor_ends_new_volume() {
    let raised: [fn(&mut BootMeta); 5] = [
        |m| m.min_fw_version = 1,
        |m| m.min_sec_epoch = 1,
        |m| m.min_key_epoch = 1,
        |m| m.min_mod_key_epoch = 1,
        |m| assert!(m.raise_mod_floor(b"ADC", 1).is_ok()),
    ];
    for raise in raised {
        let _guard = reset();
        factory_volume();
        own_kernel(b"an older kernel", b"the update");
        slots::ota_set_boot_entry(slots::BootEntry::OwnKernel(None));
        assert_eq!(slots::ota_boot_validate().attested, RunningSlot::Unnamed(SLOT_A));
        assert_eq!(slots::ota_mark_boot_good(None), slots::BootMark::Refused);
        assert!(slots::ota_new_volume(), "it proved nothing yet");
        let mut meta = slots::ota_read_boot_meta();
        raise(&mut meta);
        slots::ota_write_boot_meta(&meta).unwrap();
        assert_eq!(slots::ota_read_boot_meta().good, 0);
        assert!(!slots::ota_new_volume());
    }
}

/// A key chain an image is shipped with does not make a volume used by a start that ends for its floor.
/// **Mutants** `floor-gone-shipped-keys-ask`, `floor-gone-halt-forgets-keys`: red.
#[cfg(feature = "key-rotation")]
#[test]
fn ended_start_keeps_volume_new() {
    let _guard = reset();
    factory_volume();
    let raise = |epoch| {
        assert!(slots::ota_raise_key_floors(epoch, 0, epoch).is_ok());
        slots::ota_read_boot_meta().min_key_epoch
    };
    assert!(floor::OnLoss::Halt.apply());
    assert_eq!((raise(4), slots::ota_new_volume()), (0, true));
    floor::allow_updates_for_test();
    assert_eq!((raise(4), slots::ota_new_volume()), (4, false), "the next start holds them");
    assert!(floor::OnLoss::Halt.apply());
    assert_eq!(raise(5), 5, "a used volume holds them in any start");
}

/// Only a volume of which no boot was confirmed counts as a new one, so only there an index the TPM lacks is made without a
/// word. A first start whose TPM did not answer leaves it new.
/// **Mutants** `floor-gone-any-volume-new`, `floor-gone-first-start-spent`, `floor-gone-any-record-new`: red.
#[test]
fn started_volume_is_not_new() {
    let _guard = reset();
    assert!(!slots::ota_new_volume(), "this one was started");
    for path in META_FILES {
        let _ = vfs_unlink(path);
    }
    slots::fs_replace_file(OTA_META_PATH, b"format=1\nactive_slot=a\nboot_count=0\nlast_good=a\n").unwrap();
    assert!(!slots::ota_new_volume(), "its records were deleted");
    factory_volume();
    assert!(slots::ota_new_volume(), "as its recipe made it");
    for _ in 0..2 {
        assert!(slots::ota_boot_validate().recorded);
        assert!(slots::ota_new_volume(), "a start that nothing confirmed");
    }
    assert!(slots::ota_mark_boot_good(None).confirmed());
    assert!(!slots::ota_new_volume());
    assert!(slots::ota_boot_validate().recorded);
    assert!(!slots::ota_new_volume(), "confirmed once is enough");
}

// REQ-014
#[test]
fn forged_floor_never_reaches_backend() {
    let _guard = reset();
    let held = HELD.load(SeqCst);
    assert!(slots::ota_boot_validate().recorded);
    let mut meta = slots::ota_read_boot_meta();
    meta.sec_epoch_a = held + 30;
    meta.min_sec_epoch = held + 40;
    slots::ota_write_boot_meta(&meta).unwrap();
    let before = raises();
    assert!(slots::ota_mark_boot_good(None).confirmed());
    assert_eq!((HELD.load(SeqCst), raises()), (held, before), "a boot that verified nothing raises nothing");
    assert!(slots::ota_boot_validate().recorded);
    slots::ota_retain_verified_epoch(SLOT_B, held + 5);
    assert!(slots::ota_mark_boot_good(None).confirmed());
    assert_eq!((HELD.load(SeqCst), raises()), (held, before), "the epoch kept for another slot is not this slot's");
}

#[test]
fn boot_meta_lifts_hardware_floor() {
    let _guard = reset();
    let hardware = floor::lift(0);
    assert!(hardware >= 7);
    let mut stale = slots::ota_read_boot_meta();
    stale.min_sec_epoch = 0;
    slots::ota_write_boot_meta(&stale).unwrap();
    assert_eq!(read_boot_meta_stored().min_sec_epoch, 0);
    let validation = slots::ota_boot_validate();
    let below = hardware - 2;
    assert_eq!(validation.meta.min_sec_epoch, hardware);
    assert_eq!(
        ota_boot_floor_pure(SLOT_B, 1, below, 0, validation.meta.min_sec_epoch),
        Err(BootFloorRefusal::EpochBelowFloor { epoch: below, floor: hardware })
    );
    assert_eq!(ota_boot_floor_pure(SLOT_B, 1, hardware, 0, validation.meta.min_sec_epoch), Ok(()));
}

/// A kernel alone has no epoch: where the start is enforced and the volume has an epoch floor, it is refused before anything is
/// written and again at the commit. **Mutant** `kernel-alone-unasked`: red.
#[cfg(feature = "secure-boot-enforced")]
#[test]
fn kernel_alone_needs_zero_floor() {
    let _guard = reset();
    assert_ne!(slots::ota_read_boot_meta().min_sec_epoch, 0);
    assert_eq!(slots::ota_recv_guard(), Err(RecvRefusal::NoEpoch));
    assert_eq!(commit_install(SLOT_B, 9, Some(9), 10, 20), Err(RecvRefusal::NoEpoch));
    floor::install(&BACKEND, 0);
    let mut meta = slots::ota_read_boot_meta();
    meta.min_sec_epoch = 0;
    slots::ota_write_boot_meta(&meta).unwrap();
    assert_eq!(slots::ota_recv_guard(), Ok(SLOT_B));
    assert_eq!(commit_install(SLOT_B, 9, Some(9), 10, 20), Ok(()));
}

/// Slot A confirmed at the version its signature binds, with a module floor and an issue date, the anchor installed.
fn anchored(fw: u32) -> BootMeta {
    let mut meta = slots::ota_read_boot_meta();
    meta.authenticated_fw_version_a = fw;
    slots::ota_write_boot_meta(&meta).unwrap();
    assert!(slots::ota_boot_validate().recorded);
    slots::retain_verified_fw(SLOT_A, fw);
    assert!(slots::ota_mark_boot_good(None).confirmed());
    assert!(slots::ota_raise_mod_floor(b"ADC", fw));
    slots::ota_read_boot_meta()
}

fn volume() -> Vec<(&'static [u8], Option<Vec<u8>>)> {
    META_FILES.into_iter().chain(OTA_FLOOR_PATHS).map(|f| (f, read(f, <[u8]>::to_vec))).collect()
}

fn put_back(files: &[(&'static [u8], Option<Vec<u8>>)]) {
    for (path, bytes) in files {
        match bytes {
            Some(b) => slots::fs_replace_file(path, b).unwrap(),
            None => { let _ = vfs_unlink(path); }
        }
    }
}

/// An older BOOTMETA with a good CRC brings no floor down. **Canary:** `update-canary-anchor-ignored`.
#[test]
fn old_record_keeps_held_floors() {
    let _guard = reset();
    with_anchor();
    anchored(3);
    let old = volume();
    let now = anchored(8);
    assert_eq!((now.min_fw_version, now.mod_floor(b"ADC")), (8, Some(8)));
    put_back(&old[..3]);
    slots::ota_load_held_floors();
    assert_eq!(read_boot_meta_stored().min_fw_version, 3, "the volume says the old floor");
    let read = slots::ota_read_boot_meta();
    assert_eq!((read.min_fw_version, read.mod_floor(b"ADC")), (8, Some(8)));
}

/// The module floors held for the boot-good mark reach the anchor in one extend, one the record already had with them, and
/// an older BOOTMETA brings none down. A refused mark anchors nothing. One test: a granted mark holds for the process.
/// With a floor task the extend waits for its pass: the mark, in `log-flush`, leaves the TPM alone.
/// **Mutants** `mod-floor-held-unanchored`, `mod-floor-anchored-one-by-one`, `mod-floors-in-flush`, `floor-pass-forgets-modules`: red.
#[test]
fn held_module_floors_reach_the_anchor() {
    let _guard = reset();
    with_anchor();
    let old = volume();
    let mut kept = slots::ota_read_boot_meta();
    assert!(kept.raise_mod_floor(b"ADC", 9).is_ok());
    slots::ota_write_boot_meta(&kept).unwrap();
    assert!(slots::ota_admit_mod_floor(b"ADC", 9) && slots::ota_admit_mod_floor(b"IMU", 4));
    let before = NV.lock().unwrap().unwrap();
    assert_eq!(slots::ota_commit_mod_floors(false), slots::ModFloorsCommit { raised: 0, failed: false });
    assert_eq!(*NV.lock().unwrap(), Some(before), "a refused mark reached the anchor");

    slots::ota_floor_task(true);
    assert_eq!(slots::ota_commit_mod_floors(true), slots::ModFloorsCommit { raised: 1, failed: false });
    assert_eq!(*NV.lock().unwrap(), Some(before), "the mark reached the TPM");
    assert!(slots::ota_floor_owed() && slots::ota_floor_pass());
    assert_ne!(*NV.lock().unwrap(), Some(before), "the floor task anchored nothing");
    slots::ota_floor_task(false);
    let made_over = read(OTA_FLOOR_PATHS[0], |f| f[4..36].to_vec()).expect("no floor file");
    assert_eq!(made_over, before, "more than one extend");
    put_back(&old[..3]);
    slots::ota_load_held_floors();
    let read = slots::ota_read_boot_meta();
    assert_eq!((read.mod_floor(b"ADC"), read.mod_floor(b"IMU")), (Some(9), Some(4)));
}

/// The whole older volume, or one without the floor files, is refused until the signed recovery image repairs it.
#[cfg(not(feature = "key-rotation"))]
#[test]
fn lost_floor_files_refuse_boot() {
    for whole in [true, false] {
        let _guard = reset();
        with_anchor();
        anchored(3);
        let old = volume();
        anchored(8);
        if whole {
            put_back(&old);
        } else {
            OTA_FLOOR_PATHS.iter().for_each(|f| assert!(vfs_unlink(f).is_ok()));
        }
        slots::ota_load_held_floors();
        assert!(slots::ota_read_boot_meta().refused);
        assert_eq!(LOSS.load(SeqCst), MetaLoss::Floors as u8);
        assert!(!slots::ota_boot_validate().recorded);
        assert!(!slots::ota_raise_mod_floor(b"ADC", 9));
        slots::ota_set_loader_slot(Some(SLOT_R));
        slots::ota_boot_validate();
        let floor = if whole { 3 } else { 8 };
        let repaired = slots::ota_repair_boot_meta().unwrap();
        assert_eq!((repaired.min_fw_version, repaired.mod_floor(b"ADC")), (floor, Some(floor)), "what the record still says is kept");
        slots::ota_load_held_floors();
        assert!(!slots::ota_read_boot_meta().refused, "the anchor vouches for the repaired floors");
    }
}

/// The first boot of another loader or kernel.
fn updated() {
    KERNEL.fetch_add(1, SeqCst);
    slots::ota_load_held_floors();
}

/// An update of the kernel costs no floor and no later update: an old BOOTMETA lowers nothing, the floors rise, and the next
/// update is taken, one after another. **Mutant** `floor-anchor-move-unseen`: red.
#[test]
fn updates_follow_updates() {
    let _guard = reset();
    with_anchor();
    anchored(3);
    let old = volume();
    let mut held = anchored(5).min_fw_version;
    for fw in [8, 11, 14] {
        put_back(&old[..3]);
        updated();
        let read = slots::ota_read_boot_meta();
        assert_eq!((read.min_fw_version, read.mod_floor(b"ADC")), (held, Some(held)));
        assert!(!floor::updates_refused());
        assert_eq!(slots::ota_recv_guard(), Ok(SLOT_B), "the next update is taken");
        held = anchored(fw).min_fw_version;
        assert_eq!(held, fw);
        assert_eq!(commit_install(SLOT_B, fw, Some(fw), 10, 20), Ok(()));
    }
}

/// An index that cannot be bound again keeps its floors in force and takes updates, and the first raise that can bind it does.
/// **Mutant** `floor-anchor-frozen-is-lost`: red.
#[test]
fn frozen_anchor_takes_updates() {
    let _guard = reset();
    with_anchor();
    anchored(3);
    let old = volume();
    anchored(5);
    OWNED.store(true, SeqCst);
    for _ in 0..2 {
        put_back(&old[..3]);
        updated();
        assert_eq!(slots::ota_read_boot_meta().min_fw_version, 5);
        assert_eq!(slots::ota_recv_guard(), Ok(SLOT_B));
    }
    assert_eq!(anchored(7).min_fw_version, 7, "BOOTMETA holds what the anchor did not take");
    OWNED.store(false, SeqCst);
    anchored(9);
    put_back(&old[..3]);
    slots::ota_load_held_floors();
    assert_eq!(slots::ota_read_boot_meta().min_fw_version, 9);
}

/// Under such an index every start leaves both floor files as they were, and writes neither.
/// **Mutant** `floor-anchor-stuck-unasked`: red.
#[test]
fn frozen_anchor_keeps_two_files() {
    let _guard = reset();
    with_anchor();
    let before = FLOOR_WRITES.load(SeqCst);
    anchored(3);
    anchored(5);
    let written = FLOOR_WRITES.load(SeqCst);
    assert!(written > before, "the writes are counted");
    OWNED.store(true, SeqCst);
    let anchor = NV.lock().unwrap().unwrap();
    for start in 0..3 {
        updated();
        assert_eq!(slots::ota_read_boot_meta().min_fw_version, 5);
        for file in OTA_FLOOR_PATHS {
            assert!(read(file, |b| floor_anchor::vouched(b, &anchor).is_some()).unwrap(), "start {start}: {}", String::from_utf8_lossy(file));
        }
    }
    assert_eq!(FLOOR_WRITES.load(SeqCst), written);
}

/// An index that never binds to the new kernel still tells an older volume from the last one, at every start.
#[test]
fn frozen_anchor_refuses_old_volume() {
    let _guard = reset();
    with_anchor();
    anchored(3);
    let old = volume();
    anchored(5);
    let last = volume();
    OWNED.store(true, SeqCst);
    for _ in 0..2 {
        put_back(&old);
        updated();
        assert!(slots::ota_read_boot_meta().refused);
        put_back(&last);
        updated();
        let read = slots::ota_read_boot_meta();
        assert_eq!((read.refused, read.min_fw_version), (false, 5), "the last volume is taken");
    }
}

/// An older volume put back over an update is refused, and the recovery image, another kernel, repairs it for the next one.
#[cfg(not(feature = "key-rotation"))]
#[test]
fn update_hides_no_old_volume() {
    let _guard = reset();
    with_anchor();
    anchored(3);
    let old = volume();
    anchored(8);
    put_back(&old);
    updated();
    assert!(slots::ota_read_boot_meta().refused);
    slots::ota_set_loader_slot(Some(SLOT_R));
    updated();
    slots::ota_boot_validate();
    assert!(slots::ota_read_boot_meta().refused);
    assert_eq!(slots::ota_repair_boot_meta().unwrap().min_fw_version, 3);
    updated();
    assert!(!slots::ota_read_boot_meta().refused, "the next kernel goes on from the repaired floors");
}

/// A start of a recovery medium: its application carries recovery's kernel, and its volume has no other slot nor floor file.
#[cfg(not(feature = "key-rotation"))]
fn recovery_medium() {
    own_kernel(b"", b"");
    for path in [OTA_SLOT_A_PATH, OTA_SLOT_B_PATH].into_iter().chain(OTA_FLOOR_PATHS) {
        let _ = vfs_unlink(path);
    }
    slots::fs_replace_file(OTA_SLOT_R_PATH, EMBEDDED).unwrap();
    updated();
    slots::ota_boot_validate();
}

/// Neither a floor raised in a start of a recovery medium nor the order that repairs its record moves the TPM's anchor to the
/// medium's files. A machine that starts recovery from its own disk, with slot A there, is repaired as before.
/// **Canary:** `update-canary-anchor-zero-bound`. **Mutants** `medium-repairs-its-record`, `medium-raise-anchored`: red.
#[cfg(not(feature = "key-rotation"))]
#[test]
fn medium_never_moves_the_anchor() {
    let _guard = reset();
    with_anchor();
    switched_to(SLOT_R);
    recovery_medium();
    assert!(slots::ota_raise_mod_floor(b"ADC", 4));
    assert_eq!(*NV.lock().unwrap(), Some([0; 32]), "the machine's disk would count as an old copy");
    assert_eq!(slots::ota_repair_boot_meta(), Err(RepairRefusal::Medium));

    assert!(slots::on_medium());
    slots::fs_replace_file(OTA_SLOT_A_PATH, b"the machine's own").unwrap();
    assert!(!slots::on_medium(), "the machine's own disk would never raise the count of its key records");
    assert!(slots::ota_raise_mod_floor(b"ADC", 5));
    let anchor = *NV.lock().unwrap();
    assert_ne!(anchor, Some([0; 32]));
    recovery_medium();
    assert!(slots::ota_read_boot_meta().refused, "the medium has none of the files the anchor vouches for");
    let before = volume();
    assert_eq!(slots::ota_repair_boot_meta(), Err(RepairRefusal::Medium));
    assert_eq!((*NV.lock().unwrap(), volume() == before), (anchor, true));

    slots::fs_replace_file(OTA_SLOT_A_PATH, b"the machine's own").unwrap();
    let repaired = slots::ota_repair_boot_meta();
    let _ = vfs_unlink(OTA_SLOT_R_PATH);
    assert_eq!(repaired.map(|m| m.mod_floor(b"ADC")), Ok(Some(5)));
    assert_ne!(*NV.lock().unwrap(), anchor);
}

/// The anchor takes what this boot verified, never BOOTMETA's word: a forged floor goes away with the forged file.
#[test]
fn forged_floors_stay_unanchored() {
    let _guard = reset();
    with_anchor();
    anchored(3);
    let honest = volume();
    let mut forged = slots::ota_read_boot_meta();
    forged.authenticated_fw_version_a = 900;
    forged.min_issued = 900;
    slots::ota_write_boot_meta(&forged).unwrap();
    assert!(slots::ota_boot_validate().recorded);
    slots::retain_verified_fw(SLOT_A, 4);
    assert!(slots::ota_mark_boot_good(None).confirmed());
    assert_eq!(slots::ota_read_boot_meta().min_fw_version, 900);
    put_back(&honest[..3]);
    slots::ota_load_held_floors();
    let read = slots::ota_read_boot_meta();
    assert_eq!((read.min_fw_version, read.min_issued), (4, 0));
}

/// A machine whose anchor is gone or cannot be read goes by BOOTMETA, and writes no floor file.
#[test]
fn no_anchor_keeps_record() {
    let _guard = reset();
    let now = anchored(5);
    assert_eq!(now.min_fw_version, 5);
    assert!(OTA_FLOOR_PATHS.iter().all(|f| read(f, |_| ()).is_none()));
    slots::ota_load_held_floors();
    assert_eq!(slots::ota_read_boot_meta(), now);
}

/// The gate as the kernel installs it, for one test.
struct Gated;
impl Gated {
    fn on() -> Self {
        vfs::set_name_gate(|path, _| slots::boot_record_name_admitted(path));
        Gated
    }
}
impl Drop for Gated {
    fn drop(&mut self) {
        vfs::clear_name_gate_for_test();
    }
}

/// The boot record's files are written by the OTA code alone. A program with write on the volume cannot open one for
/// write, remove it, put another in its place or move it away, in any case.
/// **Mutants** `bootmeta-name-open`, `bootmeta-own-write-shut`, `bootmeta-floor-files-open`: red.
#[test]
fn programs_cannot_write_the_record() {
    let _guard = reset();
    with_anchor();
    slots::fs_replace_file(b"/fat/OTHER", b"mine").unwrap();
    let _gate = Gated::on();
    let before = slots::ota_read_boot_meta();
    for path in [&b"/fat/BOOTMETA.A"[..], b"/fat/BOOTMETA.B", b"/fat/BOOTMETA", b"/fat/bootmeta.a", OTA_FLOOR_PATHS[0], OTA_FLOOR_PATHS[1]] {
        let name = String::from_utf8_lossy(path);
        assert!(vfs_replace_file(path, b"format=1").is_err(), "{name}: replaced");
        assert!(slots::fs_replace_file(path, b"format=1").is_err(), "{name}: opened for write");
        assert_eq!(vfs_unlink(path), Err(FsErr::Denied), "{name}: removed");
        assert_eq!(vfs_rename(b"/fat/OTHER", path), Err(FsErr::Denied), "{name}: replaced by a rename");
        assert_eq!(vfs_rename(path, b"/fat/ELSE"), Err(FsErr::Denied), "{name}: moved away");
        assert_eq!(vfs_truncate(path, 0), Err(FsErr::Denied), "{name}: cut");
    }
    assert_eq!(slots::ota_read_boot_meta(), before);
    assert!(slots::fs_replace_file(b"/fat/OTHER", b"still mine").is_ok());
    assert!(slots::ota_raise_mod_floor(b"ADC", 9), "the kernel's own write is not refused");
    assert_eq!(slots::ota_mod_floor(b"ADC"), Some(9));
    assert!(OTA_FLOOR_PATHS.iter().all(|f| read(f, |_| ()).is_some()), "nor of the floor files");
    assert!(slots::ota_steer_refused_to_recovery());
}

/// The kernel's write opens the names to the task that makes it, not to one that runs meanwhile.
/// **Mutant** `bootmeta-any-writer`: any task passes while a write is on, red.
#[test]
fn own_write_is_one_task() {
    let _guard = reset();
    let _gate = Gated::on();
    static SEEN: AtomicU32 = AtomicU32::new(0);
    // Asked in the middle of the kernel's write, as another task.
    vfs::clear_name_gate_for_test();
    vfs::set_name_gate(|path, _| {
        TID.store(8, SeqCst);
        SEEN.fetch_add(1 + 100 * u32::from(slots::boot_record_name_admitted(path)), SeqCst);
        TID.store(7, SeqCst);
        slots::boot_record_name_admitted(path)
    });
    assert!(slots::ota_raise_mod_floor(b"ADC", 9));
    let seen = SEEN.load(SeqCst);
    assert!(seen > 0 && seen < 100, "asked {seen}");
    assert!(!slots::boot_record_name_admitted(b"BOOTMETA.A"), "and to nobody once it is over");
}

/// Run `op` in another thread while this one owns the record: it has to wait. `mine` is what the owner then writes, and `op`
/// starts from it.
fn waits_for_owner<R: Send>(op: impl FnOnce() -> R + Send, mine: impl FnOnce()) -> R {
    let own = slots::ota_own_boot_meta();
    std::thread::scope(|s| {
        let (done, wait) = std::sync::mpsc::channel();
        s.spawn(move || done.send(op()));
        let early = wait.recv_timeout(std::time::Duration::from_millis(300)).is_ok();
        mine();
        drop(own);
        assert!(!early, "it did not wait for the record's owner");
        wait.recv().unwrap()
    })
}

/// A repair asked while another task writes the record judges what that task wrote: a record that is whole again is not
/// replaced. **Mutant** `bootmeta-repair-unowned`: red.
#[cfg(not(feature = "key-rotation"))]
#[test]
fn repair_waits_for_the_owner() {
    let _guard = reset();
    slots::ota_set_loader_slot(Some(SLOT_R));
    let whole = volume();
    lose_records(1);
    slots::ota_boot_validate();
    let repaired = waits_for_owner(slots::ota_repair_boot_meta, || put_back(&whole));
    assert_eq!(repaired, Err(RepairRefusal::NotRefused));
    assert_eq!(volume(), whole);
}

/// The boot's own writers keep what another writer put in the record while they waited.
/// **Mutants** `bootmeta-validate-unowned`, `bootmeta-steer-unowned`, `bootmeta-choose-unowned`, `bootmeta-brand-unowned`: red.
#[test]
fn boot_writers_wait_for_owner() {
    let writers: [(&str, fn() -> bool, fn(&BootMeta) -> bool); 4] = [
        ("validate", || slots::ota_boot_validate().recorded, |m| m.boot_count == 1),
        ("steer", slots::persist_recovery_steer, |m| m.active_slot == SLOT_R),
        ("choose", || slots::ota_choose_next_slot(SLOT_B).is_ok(), |m| m.active_slot == SLOT_B),
        ("brand", || slots::ota_mark_slots_bad([SLOT_B]).is_ok_and(|mask| mask.is_some()), |m| m.slot_is_bad(SLOT_B)),
    ];
    for (what, writer, wrote) in writers {
        let _guard = reset();
        let mut meta = slots::ota_read_boot_meta();
        meta.min_fw_version += 7;
        assert!(waits_for_owner(writer, || slots::ota_write_boot_meta(&meta).unwrap()), "{what}");
        let after = slots::ota_read_boot_meta();
        assert_eq!(after.min_fw_version, meta.min_fw_version, "{what}: the owner's floor is gone");
        assert!(wrote(&after), "{what}: {after:?}");
    }
}

/// Whoever asks for the slots waits for the record's writer and is told what it wrote, with the slot that runs beside it.
/// **Mutant** `settled-slots-unowned`: red.
#[test]
fn slots_are_told_after_the_owner() {
    let _guard = reset();
    let mut meta = slots::ota_read_boot_meta();
    meta.active_slot = SLOT_B;
    let (told, running) = waits_for_owner(slots::ota_settled_slots, || slots::ota_write_boot_meta(&meta).unwrap());
    assert_eq!((told.active_slot, running), (SLOT_B, Some(SLOT_A)));
}

/// A slot that failed secure boot is written once, and says nothing when the record has it.
#[test]
fn failed_slot_is_recorded_once() {
    let _guard = reset();
    let mask = slots::ota_mark_slots_bad([SLOT_B]).unwrap().expect("a new verdict");
    assert_eq!(slots::ota_read_boot_meta().bad_slots, mask);
    let before = volume();
    assert_eq!(slots::ota_mark_slots_bad([SLOT_B]), Ok(None));
    assert_eq!(slots::ota_mark_slots_bad([]), Ok(None));
    assert_eq!(volume(), before);
}

/// The kernel's boot step writes the record through the calls that own it.
/// **Mutant** `bootmeta-kernel-stale-copy`: red.
#[test]
fn kernel_leaves_record_to_owner() {
    let boot = include_str!("../../../../kernel/src/boot/ota.rs");
    for raw in ["ota_commit_slot_choice(", "ota_write_boot_meta("] {
        assert!(!boot.contains(raw), "{raw}");
    }
    assert_eq!(boot.matches("azos_ota::ota_choose_next_slot(").count(), 2);
}

/// Within the life of every set [`spec`] makes.
const NOW: u32 = signed_set::ISSUED + signed_set::DAY;

/// A set of which only `bytes` come in before the line is cut.
struct Sent {
    bytes: Vec<u8>,
    len: u64,
}

impl update::Source for Sent {
    fn len(&self) -> u64 {
        self.len
    }
    fn read(&mut self, off: u64, buf: &mut [u8]) -> Result<usize, update::IoErr> {
        let here = self.bytes.get(off as usize..).filter(|here| !here.is_empty()).ok_or(update::IoErr::Io)?;
        let n = here.len().min(buf.len());
        buf[..n].copy_from_slice(&here[..n]);
        Ok(n)
    }
}

fn install(bytes: Vec<u8>) -> Result<update::Verified, slots::SetRefusal> {
    let len = bytes.len() as u64;
    slots::ota_install_set(&mut Sent { bytes, len }, NOW)
}

fn marker_of(slot: u8) -> Vec<u8> {
    [update::set_dir(slot).unwrap(), b"/", update::MARKER].concat()
}

/// Where the console installs a set, the slot that runs and the record are as `before`, and the other slot holds no set.
fn nothing_installed(before: &[(&'static [u8], Option<Vec<u8>>)]) {
    assert_eq!(volume(), before);
    assert_eq!(whole(OTA_SLOT_B_PATH).as_deref(), Some(&b"the kernel before"[..]));
    assert_eq!(whole(&marker_of(SLOT_B)), None);
}

/// A machine with an epoch floor, slot A confirmed and a kernel in slot B. Its record and its floor.
fn machine_with_floor() -> (Vec<(&'static [u8], Option<Vec<u8>>)>, u32) {
    slots::fs_replace_file(OTA_SLOT_B_PATH, b"the kernel before").unwrap();
    let floor = slots::ota_read_boot_meta().min_sec_epoch;
    assert_ne!(floor, 0);
    (volume(), floor)
}

/// The console installs a signed set over a floor that no kernel alone clears, and the next start runs it whole.
/// Mutants `set-install-not-staged-free`, `set-install-as-kernel`.
#[test]
fn console_installs_signed_set() {
    let _guard = reset();
    let (_, floor) = machine_with_floor();
    assert_eq!(slots::ota_recv_guard().is_err(), REQUIRE_SIG);
    let set = spec(floor, 3);
    assert_eq!(install(bundle(&set)).unwrap().slot, SLOT_B);
    let meta = slots::ota_read_boot_meta();
    assert_eq!((meta.active_slot, meta.last_good, meta.sec_epoch_b, meta.authenticated_fw_version_b), (SLOT_B, SLOT_A, floor, 3));
    assert_eq!(whole(OTA_SLOT_B_PATH).as_ref(), Some(&set.parts[0].bytes));
    slots::ota_set_loader_slot(Some(SLOT_B));
    let started = slots::ota_install_boot_set();
    assert!(matches!(started, slots::BootSetOutcome::Set { slot: SLOT_B, sec_epoch, .. } if sec_epoch == floor), "{started:?}");
    vfs_set_root_overlay(b"", std::iter::empty());
}

/// Below the floor, signed by another or for another machine, a set changes nothing. Neither does one from a file that is not there.
#[test]
fn console_refuses_what_updates_refuse() {
    let _guard = reset();
    let (before, floor) = machine_with_floor();
    let good = spec(floor, 3);
    let forger = ed25519_dalek::SigningKey::from_bytes(&[0x13; 32]);
    let elsewhere = Spec { platform: OTA_PLATFORM_VF2, ..good.clone() };
    for (set, key, why) in [
        (&spec(floor - 1, 3), &signer(), update::Refusal::EpochFloor),
        (&good, &forger, update::Refusal::Signature),
        (&elsewhere, &signer(), update::Refusal::Platform),
    ] {
        assert_eq!(install(bundle_with(set, key)).unwrap_err(), slots::SetRefusal::Stage(why));
        nothing_installed(&before);
    }
    assert!(vfs_store::Bundle::open(b"/fat/SYSTEM.AZU").is_none());
}

/// A build that trusts no key takes no set. Mutant `set-install-keyless`.
#[test]
fn keyless_build_takes_no_set() {
    let _guard = reset();
    let (before, floor) = machine_with_floor();
    NO_KEY.store(true, SeqCst);
    assert_eq!(install(bundle(&spec(floor, 3))).unwrap_err(), slots::SetRefusal::Switch(slots::UpdateError::NoKey));
    nothing_installed(&before);
}

/// Cut anywhere, a set that comes in leaves the machine as it was, and the next whole one is taken.
#[test]
fn cut_set_changes_nothing() {
    let _guard = reset();
    let (before, floor) = machine_with_floor();
    let set = bundle(&spec(floor, 3));
    for at in [0, 40, 1000, set.len() / 2, set.len() - 1] {
        let mut sent = Sent { bytes: set[..at].to_vec(), len: set.len() as u64 };
        assert!(matches!(slots::ota_install_set(&mut sent, NOW), Err(slots::SetRefusal::Stage(_))), "cut at {at}");
        nothing_installed(&before);
    }
    assert!(install(set).is_ok());
}

/// A start that may still be confirmed keeps its slots. One whose attempts are spent never is, and a set is its way out, though an
/// update's switch is not. Mutant `set-install-unconfirmed`.
#[test]
fn spent_start_takes_a_set() {
    let _guard = reset();
    let (_, floor) = machine_with_floor();
    let set = bundle(&spec(floor, 3));
    let first = slots::ota_boot_validate();
    assert_eq!(install(set.clone()).unwrap_err(), slots::SetRefusal::Slot(RecvRefusal::BootUnconfirmed));
    for _ in 0..first.max_attempts {
        slots::ota_boot_validate();
    }
    assert_eq!(slots::ota_update_switch(NOW).unwrap_err(), slots::UpdateError::BootUnconfirmed);
    assert_eq!(install(set).unwrap().slot, SLOT_B);
}

/// The volume of an image as `make build` leaves it: a new one, with slot A's set and the epoch `claimed` for it.
fn delivered(set: &Spec, claimed: u32) {
    for path in META_FILES {
        let _ = vfs_unlink(path);
    }
    let meta = format!("format=1\nfactory=1\nactive_slot=a\nboot_count=0\nlast_good=a\nsec_epoch_a={claimed}\n");
    slots::fs_replace_file(OTA_META_PATH, meta.as_bytes()).unwrap();
    slots::fs_replace_file(OTA_SLOT_A_PATH, &set.parts[0].bytes).unwrap();
    let dir = update::set_dir(SLOT_A).unwrap();
    update::Store::ensure_dir(&mut vfs_store::VfsStore::new(&Volume), dir).unwrap();
    for part in &set.parts {
        slots::fs_replace_file(&[dir, b"/", part.name.as_bytes()].concat(), &part.bytes).unwrap();
    }
    slots::fs_replace_file(&marker_of(SLOT_A), &signed_set::manifest_with(set, &signer())).unwrap();
}

/// A machine whose TPM holds a floor starts a disk installed again from an image at the floor or above it, and refuses an older one.
/// An epoch the image's set does not have is not believed.
#[test]
fn delivered_image_meets_the_floor() {
    let _guard = reset();
    let floor = HELD.load(SeqCst);
    for (epoch, starts) in [(floor - 1, false), (floor, true), (floor + 1, true)] {
        delivered(&spec(epoch, 3), epoch);
        let set = slots::ota_install_boot_set();
        assert!(matches!(set, slots::BootSetOutcome::Set { slot: SLOT_A, sec_epoch, .. } if sec_epoch == epoch), "{set:?}");
        let boot = slots::ota_boot_validate();
        assert!(boot.fresh);
        let meta = boot.meta;
        let judged = ota_boot_floor_pure(SLOT_A, 0, meta.slot_sec_epoch(SLOT_A), meta.min_fw_version, meta.min_sec_epoch);
        assert_eq!(judged.is_ok(), starts, "epoch {epoch} over floor {floor}");
    }
    delivered(&spec(floor - 1, 3), floor);
    assert!(matches!(slots::ota_install_boot_set(), slots::BootSetOutcome::Refused { slot: SLOT_A, .. }));
    vfs_set_root_overlay(b"", std::iter::empty());
}
