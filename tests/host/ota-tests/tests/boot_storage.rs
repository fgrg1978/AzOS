// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Exercise the slot operations over the VFS with a boot volume that can fail
//! a streamed write, a proxy close, or a flush independently.

use azos_fs_tests::tmpfs::TmpFs;
use azos_ota_tests::{floor, pure, update};
use pure::*;
use std::sync::atomic::{AtomicU32, AtomicU8, Ordering::SeqCst};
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

pub struct SpinLock<T>(Mutex<T>);
impl<T> SpinLock<T> {
    pub const fn new(v: T) -> Self {
        Self(Mutex::new(v))
    }
    pub fn lock(&self) -> MutexGuard<'_, T> {
        self.0.lock().unwrap()
    }
    pub fn try_acquire(&self) -> Option<MutexGuard<'_, T>> {
        self.0.try_lock().ok()
    }
}
pub mod claim {
    pub use super::SpinLock as Claim;
}

fn crash_counter_reset() {}
fn ota_current_platform() -> u8 {
    OTA_PLATFORM_QEMU
}
fn trusted_keys() -> [u8; 32] {
    [1; 32]
}
mod secure_boot {
    pub fn secure_boot_recovery_fw_version() -> Option<u32> {
        None
    }
    pub fn hash_slot_image(_: u8) -> Option<([u8; 32], u32)> {
        None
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
const OTA_META_PATH_A: &[u8] = b"/fat/BOOTMETA.A";
const OTA_META_PATH_B: &[u8] = b"/fat/BOOTMETA.B";
const OTA_META_PATH: &[u8] = b"/fat/BOOTMETA";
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

fn ota_read_boot_meta_records() -> (MetaFile, MetaFile) {
    let record = |path: &[u8]| read(path, read_boot_meta_file).unwrap_or(MetaFile::Unusable);
    (record(OTA_META_PATH_A), record(OTA_META_PATH_B))
}
fn read_plain_boot_meta() -> Option<BootMeta> {
    read(OTA_META_PATH, parse_boot_meta)
}
fn read_boot_meta_stored() -> BootMeta {
    let (a, b) = ota_read_boot_meta_records();
    match ota_boot_meta_state(a, b) {
        MetaState::Record(r) => r.meta,
        MetaState::Refused => BootMeta::refused(),
        MetaState::Nothing => read_plain_boot_meta().unwrap_or_else(BootMeta::default),
    }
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

static FILES: TmpFs = TmpFs::new(false);
struct Volume;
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
        FILES.key_for(name)
    }
    fn stat(&self, key: &InodeKey) -> Result<FileStat, FsErr> {
        FILES.stat(key)
    }
    fn unlink(&self, key: &InodeKey) -> Result<(), FsErr> {
        FILES.unlink(key)
    }
    fn create(&self, key: &InodeKey) -> Result<(), FsErr> {
        FILES.create(key)
    }
    fn truncate(&self, key: &InodeKey, len: u64) -> Result<(), FsErr> {
        FILES.truncate(key, len)
    }
    fn streaming(&self) -> bool {
        fails(Fault::Write)
    }
    fn read_all(&self, k: &InodeKey, s: &FileStat, out: &mut [u8]) -> Result<usize, FsErr> {
        FILES.read_all(k, s, out)
    }
    fn read_at(&self, k: &InodeKey, off: u64, out: &mut [u8]) -> Result<usize, FsErr> {
        FILES.read_at(k, off, out)
    }
    fn write_at(&self, _: &InodeKey, _: u64, _: &[u8]) -> Result<usize, FsErr> {
        Err(FsErr::Io)
    }
    fn write_all(&self, k: &InodeKey, bytes: &[u8]) -> Result<(), FsErr> {
        let plain = FILES
            .key_for(b"BOOTMETA")
            .is_some_and(|p| p.bytes == k.bytes);
        if fails(Fault::Close) || (plain && fails(Fault::PlainClose)) {
            return Err(FsErr::Io);
        }
        if (plain && fails(Fault::StalePlain)) || (!plain && fails(Fault::StaleRecord)) {
            return Ok(());
        }
        FILES.write_all(k, bytes)
    }
}

fn reset() -> MutexGuard<'static, ()> {
    static LOCK: Mutex<()> = Mutex::new(());
    static INIT: Once = Once::new();
    let guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    INIT.call_once(|| {
        vfs::init();
        vfs_mount_fs(b"/fat", &Volume).unwrap();
        floor::install(&BACKEND, HELD.load(SeqCst));
    });
    FAULT.store(Fault::None as u8, SeqCst);
    for path in [OTA_META_PATH_A, OTA_META_PATH_B, OTA_META_PATH] {
        let _ = vfs_unlink(path);
    }
    slots::ota_set_loader_slot(Some(SLOT_A));
    assert!(slots::ota_boot_validate().recorded);
    assert!(slots::ota_mark_boot_good());
    guard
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
            slots::ota_commit_kernel_install(SLOT_B, 2, Some(2), 10, 20),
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
                assert!(!slots::ota_mark_boot_good());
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
    assert_eq!(slots::ota_inactive_slot(), SLOT_A);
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
    assert!(slots::ota_mark_boot_good());
    assert_eq!(slots::ota_read_boot_meta().good, baseline + 1);
    assert!(slots::ota_mark_boot_good());
    assert_eq!(slots::ota_read_boot_meta().good, baseline + 1);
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
    assert!(slots::ota_mark_boot_good());
    assert_eq!(HELD.load(SeqCst), verified, "the hardware took the epoch the boot verified");
    assert_eq!(raises(), before + 1);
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
    assert!(slots::ota_mark_boot_good());
    assert_eq!((HELD.load(SeqCst), raises()), (held, before), "a boot that verified nothing raises nothing");
    assert!(slots::ota_boot_validate().recorded);
    slots::ota_retain_verified_epoch(SLOT_B, held + 5);
    assert!(slots::ota_mark_boot_good());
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
