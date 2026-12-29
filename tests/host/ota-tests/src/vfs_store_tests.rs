// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The update's store (`crates/core/ota/src/vfs_store.rs`) over the real VFS
//! with a tmpfs mounted where the update's volume is (`/fat`): the files go
//! through the VFS, and a written file counts as written only once the
//! volume handed in has synced.

use std::sync::atomic::{AtomicU32, Ordering::SeqCst};
use std::sync::{Mutex, MutexGuard, Once};

use azos_fs::tmpfs::TmpFs;
use azos_fs::vfs::{self, FileStat, FileSystem, FsErr, InodeKey};

use super::update::{IoErr, Source, Store, NAME_BUF};
use super::vfs_store::{replace_file, write_file_at, Bundle, VfsStore};

static TMP: TmpFs = TmpFs::new(false);
/// A volume that answers for no file, mounted at `/bad`.
static BAD: Volume = Volume { syncs: AtomicU32::new(0), fails: true };

fn mounted() -> MutexGuard<'static, ()> {
    static ONE: Mutex<()> = Mutex::new(());
    static ONCE: Once = Once::new();
    let g = ONE.lock().unwrap_or_else(|e| e.into_inner());
    ONCE.call_once(|| {
        vfs::init();
        vfs::vfs_mount_fs(b"/fat", &TMP).expect("the mount table has room");
        vfs::vfs_mount_fs(b"/bad", &BAD).expect("the mount table has room");
    });
    g
}

/// The volume as the store syncs it: tmpfs's own answers, the syncs counted,
/// and a sync and a stat that fail when asked to.
struct Volume {
    syncs: AtomicU32,
    fails: bool,
}

impl FileSystem for Volume {
    fn fs_type(&self) -> u32 { TMP.fs_type() }
    fn mount(&self) -> Result<(), FsErr> { Ok(()) }
    fn sync(&self) -> Result<(), FsErr> {
        self.syncs.fetch_add(1, SeqCst);
        if self.fails { Err(FsErr::Io) } else { TMP.sync() }
    }
    fn key_for(&self, name: &[u8]) -> Option<InodeKey> { TMP.key_for(name) }
    fn stat(&self, key: &InodeKey) -> Result<FileStat, FsErr> { if self.fails { Err(FsErr::Io) } else { TMP.stat(key) } }
    fn read_all(&self, key: &InodeKey, st: &FileStat, dst: &mut [u8]) -> Result<usize, FsErr> { TMP.read_all(key, st, dst) }
    fn write_all(&self, key: &InodeKey, src: &[u8]) -> Result<(), FsErr> { TMP.write_all(key, src) }
    fn unlink(&self, key: &InodeKey) -> Result<(), FsErr> { TMP.unlink(key) }
    fn read_at(&self, key: &InodeKey, off: u64, dst: &mut [u8]) -> Result<usize, FsErr> { TMP.read_at(key, off, dst) }
    fn write_at(&self, key: &InodeKey, off: u64, src: &[u8]) -> Result<usize, FsErr> { TMP.write_at(key, off, src) }
    fn write_inside(&self, key: &InodeKey, off: u64, src: &[u8]) -> Result<usize, FsErr> { TMP.write_inside(key, off, src) }
}

fn volume(fails: bool) -> Volume {
    Volume { syncs: AtomicU32::new(0), fails }
}

fn read_back(store: &mut VfsStore<'_>, path: &[u8]) -> Result<Vec<u8>, IoErr> {
    let h = store.open_read(path)?;
    let mut out = Vec::new();
    let mut buf = [0u8; 64];
    loop {
        match store.read(h, &mut buf)? {
            0 => break,
            n => out.extend_from_slice(&buf[..n]),
        }
    }
    store.close(h)?;
    Ok(out)
}

/// Writing in place keeps what is before it, never leaves a hole, and refuses a volume that would write the file back whole.
#[test]
fn write_in_place_keeps_prefix() {
    let _g = mounted();
    replace_file(&TMP, b"/fat/CHAIN", b"first+tail").unwrap();
    assert_eq!(write_file_at(&TMP, b"/fat/CHAIN", 5, b"SECOND"), Ok(()));
    let mut s = VfsStore::new(&TMP);
    assert_eq!(read_back(&mut s, b"/fat/CHAIN").unwrap(), b"firstSECOND");
    assert!(write_file_at(&TMP, b"/fat/CHAIN", 12, b"x").is_err());
    assert!(write_file_at(&TMP, b"/fat/NONE", 0, b"x").is_err());
    assert!(write_file_at(&volume(false), b"/fat/CHAIN", 5, b"x").is_err());
    assert_eq!(read_back(&mut s, b"/fat/CHAIN").unwrap(), b"firstSECOND");
}

#[test]
fn a_written_file_is_synced_on_its_volume_and_reads_back() {
    let _g = mounted();
    let v = volume(false);
    let mut s = VfsStore::new(&v);
    s.ensure_dir(b"/fat/PKG").unwrap();
    let h = s.open_write(b"/fat/PKG/ONE").unwrap();
    s.write(h, b"slot image").unwrap();
    assert_eq!(s.close(h), Ok(()));
    assert_eq!(v.syncs.load(SeqCst), 1, "the close of a written file syncs the volume once");
    assert_eq!(read_back(&mut s, b"/fat/PKG/ONE").unwrap(), b"slot image");
    assert_eq!(v.syncs.load(SeqCst), 1, "a read is not synced");
    let mut name = [0u8; NAME_BUF];
    let n = s.entry(b"/fat/PKG", 0, &mut name).unwrap().expect("the directory lists the file");
    assert_eq!(&name[..n], b"ONE");
    s.remove(b"/fat/PKG/ONE").unwrap();
    assert_eq!(s.open_read(b"/fat/PKG/ONE"), Err(IoErr::Missing));
    assert_eq!(s.remove(b"/fat/PKG/ONE"), Err(IoErr::Missing));
}

/// A volume that never held a set gets the directory of one with the directory above it. Mutant `set-dir-parent-missing`.
#[test]
fn set_directory_gets_its_parent() {
    let _g = mounted();
    let mut s = VfsStore::new(&TMP);
    s.ensure_dir(b"/fat/NEW/SYS_B").unwrap();
    assert!(vfs::vfs_stat(b"/fat/NEW/SYS_B").is_some_and(|st| st.is_dir));
    vfs::vfs_rmdir(b"/fat/NEW/SYS_B").unwrap();
    vfs::vfs_rmdir(b"/fat/NEW").unwrap();
}

#[test]
fn bundle_reads_at_any_offset() {
    let _g = mounted();
    replace_file(&TMP, b"/fat/SET.AZU", b"manifest+parts").unwrap();
    let mut set = Bundle::open(b"/fat/SET.AZU").unwrap();
    let mut buf = [0; 8];
    assert_eq!(set.len(), 14);
    assert_eq!((set.read(9, &mut buf), &buf[..5]), (Ok(5), &b"parts"[..]));
    assert_eq!((set.read(0, &mut buf), &buf[..]), (Ok(8), &b"manifest"[..]));
    assert_eq!(set.read(14, &mut buf), Ok(0));
    drop(set);
    vfs::vfs_unlink(b"/fat/SET.AZU").unwrap();
    assert!(Bundle::open(b"/fat/SET.AZU").is_none());
}

/// Canary (by hand): `VfsStore::missing` answering `Missing` for every failed open.
#[test]
fn unread_file_is_not_missing() {
    let _g = mounted();
    let v = volume(false);
    let mut s = VfsStore::new(&v);
    assert_eq!(s.open_read(b"/bad/ONE"), Err(IoErr::Io), "no one can say");
    assert_eq!(s.open_read(b"/fat/NONE"), Err(IoErr::Missing));
}

#[test]
fn a_write_the_volume_did_not_sync_is_not_written() {
    let _g = mounted();
    let v = volume(true);
    let mut s = VfsStore::new(&v);
    let h = s.open_write(b"/fat/TWO").unwrap();
    s.write(h, b"x").unwrap();
    assert_eq!(s.close(h), Err(IoErr::Io), "a switch must not rest on a file the volume did not sync");
    assert_eq!(v.syncs.load(SeqCst), 1);
}

#[test]
fn a_record_replaced_is_reported_by_the_step_that_failed() {
    let _g = mounted();
    assert_eq!(replace_file(&volume(false), b"/fat/BOOTMETA", b"a=1"), Ok(()));
    let mut s = VfsStore::new(&TMP);
    assert_eq!(read_back(&mut s, b"/fat/BOOTMETA").unwrap(), b"a=1");
    assert!(replace_file(&volume(true), b"/fat/BOOTMETA", b"a=2").is_err(), "an unsynced record is not written");
    assert_eq!(replace_file(&volume(false), b"/nowhere/BOOTMETA", b"a=3"), Err("open"));
}

#[test]
fn the_volume_of_a_file_is_the_backend_the_vfs_puts_it_on() {
    let _g = mounted();
    let tmp: *const dyn FileSystem = &TMP;
    assert!(core::ptr::addr_eq(vfs::vfs_backend(b"/fat/BOOTMETA"), tmp), "the /fat mount");
    assert!(!core::ptr::addr_eq(vfs::vfs_backend(b"/elsewhere/BOOTMETA"), tmp), "not the /fat mount");
}

#[test]
fn promotion_refuses_failed_flush() {
    let _g = mounted();
    let staging = volume(false);
    let failing = volume(true);
    let tmp = b"/fat/PROMOTE.TMP";
    let bin = b"/fat/PROMOTE.BIN";
    let image = b"kernel image spanning several copy chunks";
    replace_file(&staging, tmp, image).unwrap();

    assert!(!super::receive::promote(
        tmp, bin, image.len() as u32, super::pure::crc32(image), &mut [0; 8],
        || failing.sync().is_ok(),
    ));
    assert_eq!(failing.syncs.load(SeqCst), 1);
    let mut store = VfsStore::new(&staging);
    assert_eq!(read_back(&mut store, tmp).unwrap(), image);
    store.remove(tmp).unwrap();
    store.remove(bin).unwrap();
}

/// An install from a volume copies the whole image or none. Mutants `stage-empty-taken`, `stage-too-large-taken`, `stage-crc-of-nothing`,
/// `stage-other-processor-taken`.
#[test]
fn staging_copies_whole_image() {
    let _g = mounted();
    let vol = volume(false);
    let (source, tmp) = (b"/fat/STICK.BIN", b"/fat/STAGED.TMP");
    let image = b"a kernel on a stick";
    let stage = |max: usize| super::receive::stage(source, tmp, max, &mut [0; 8], |head| head == &image[..8]);
    assert_eq!(stage(64), None, "no image there");
    replace_file(&vol, source, b"").unwrap();
    assert_eq!(stage(64), None, "an empty image");
    replace_file(&vol, source, image).unwrap();
    assert_eq!(stage(image.len() - 1), None, "one byte too large");
    assert_eq!(super::receive::stage(source, tmp, 64, &mut [0; 8], |_| false), None, "for another processor");
    assert_eq!(stage(image.len()), Some((image.len() as u32, super::pure::crc32(image))));
    let mut store = VfsStore::new(&vol);
    assert_eq!(read_back(&mut store, tmp).unwrap(), image);
    store.remove(source).unwrap();
    store.remove(tmp).unwrap();
}

/// Each push asks for its slot after the wait for a connection, and the slot asked for is the one staged and written.
/// Mutant `recv-target-before-wait`.
#[test]
fn receiver_asks_slot_per_push() {
    let ota = include_str!("../../../../crates/core/recovery/src/ota.rs");
    let recv = ota.split("fn cmd_ota_recv(").nth(1).unwrap().split("\n}\n").next().unwrap();
    let mut from = 0;
    for step in ["'accept_loop: loop {", "socket_accept(listen_fd)", "let target = match azos_ota::ota_recv_guard() {", "break 'accept_loop (cfd, hdr, target);",
        "let target_path = staging_path(target_slot);", "put_in_slot(target_slot, &image, authenticated, chunk)"] {
        from += recv[from..].find(step).unwrap_or_else(|| panic!("no {step} there")) + step.len();
    }
    assert_eq!(recv.matches("ota_recv_guard()").count(), 1);
}

/// A set that is pushed is whole in its manifest before anything waits for its sender, and it goes the same way as one from a
/// volume: into the update's own installer. Mutants `recv-set-as-kernel`, `recv-set-unread-head`.
#[test]
fn receiver_hands_sets_to_updates() {
    let ota = include_str!("../../../../crates/core/recovery/src/ota.rs");
    let body = |name: &str| ota.split(name).nth(1).unwrap().split("\n}\n").next().unwrap();
    for (name, steps) in [
        ("fn cmd_ota_recv(", &["ota_validate_header(&hdr, platform,", "if hdr.flags & azos_ota::OTA_FLAG_SET != 0 {",
            "receive_set(cfd, u64::from(hdr.image_size), chunk);", "continue 'accept_loop;", "azos_ota::ota_recv_guard()"][..]),
        ("fn receive_set(", &["if recv(head).is_err() {", "return;", "install_set(&mut receive::Arriving::new(len, head, recv));"][..]),
        ("fn cmd_ota_install_set(", &["Bundle::open(source)", "install_set(&mut set)"][..]),
        ("fn install_set(", &["azos_ota::ota_install_set(set, families::wall_secs())"][..]),
    ] {
        let (body, mut from) = (body(name), 0);
        for step in steps {
            from += body[from..].find(step).unwrap_or_else(|| panic!("{name}: no {step} there")) + step.len();
        }
    }
}

/// An image from a stick goes through the receiver's guards, and without a valid signature it goes nowhere. Mutants
/// `stick-unsigned-taken`, `stick-floor-unasked`, `stick-guard-unasked`, `stick-processor-unasked`.
#[test]
fn stick_image_needs_signature() {
    let ota = include_str!("../../../../crates/core/recovery/src/ota.rs");
    let install = ota.split("fn cmd_ota_install(").nth(1).unwrap().split("\n}\n").next().unwrap();
    let mut from = 0;
    for step in ["let target_slot = match azos_ota::ota_recv_guard() {", "            return;", "receive::stage(source, staged, azos_ota::OTA_MAX_IMAGE_SIZE, chunk, for_this_processor)",
        "secure_boot_verify_staged_with_sidecar(target_slot, sidecar)", "if trust != azos_ota::BootTrust::Verified {", "        return;",
        "if !azos_ota::ota_check_rollback_pure(fw_version, floor) {", "        return;", "put_in_slot(target_slot, &image, Some(fw_version), chunk)"] {
        from += install[from..].find(step).unwrap_or_else(|| panic!("no {step} there")) + step.len();
    }
    assert!(ota.contains("ota_image_machine(head).is_none_or(|m| m == <azos_arch::ArchImpl as azos_arch::ArchPlatform>::ELF_MACHINE)"));
}

/// An image says for which processor it is in its ELF, Image or PE header, and a short or damaged one says nothing. Mutants
/// `image-machine-arm-unknown`, `image-machine-pe-unknown`.
#[test]
fn image_names_its_processor() {
    let machine = super::pure::ota_image_machine;
    let with = |parts: &[(usize, &[u8])]| {
        let mut head = [0u8; 512];
        for (at, bytes) in parts {
            head[*at..*at + bytes.len()].copy_from_slice(bytes);
        }
        head
    };
    assert_eq!(machine(&with(&[(0, b"\x7fELF"), (18, &[0x3e, 0])])), Some(0x3e));
    assert_eq!(machine(&with(&[(0x38, b"ARM\x64")])), Some(0xb7));
    assert_eq!(machine(&with(&[(0, b"MZ"), (0x38, b"RSC\x05")])), Some(0xf3), "an Image that is a PE too");
    for (pe, elf) in [(0x8664u16, 0x3e), (0xaa64, 0xb7), (0x5064, 0xf3)] {
        let image = with(&[(0, b"MZ"), (0x3c, &[0x80]), (0x80, b"PE\0\0"), (0x84, &pe.to_le_bytes())]);
        assert_eq!(machine(&image), Some(elf));
        assert_eq!(machine(&image[..0x85]), None, "cut short");
    }
    assert_eq!(machine(&with(&[(0, b"MZ"), (0x3c, &[0xff, 0xff])])), None, "its header is nowhere");
    assert_eq!((machine(b""), machine(b"\x7fELF"), machine(&[0; 512])), (None, None, None));
}

#[test]
fn promotion_rechecks_size_and_crc() {
    let _g = mounted();
    let vol = volume(false);
    let tmp = b"/fat/VERIFY.TMP";
    let bin = b"/fat/VERIFY.BIN";
    let image = b"kernel image";
    let size = image.len() as u32;
    let crc = super::pure::crc32(image);
    replace_file(&vol, tmp, image).unwrap();

    for (size, crc, expected) in [(size - 1, crc, false), (size, crc ^ 1, false), (size, crc, true)] {
        assert_eq!(
            super::receive::promote(tmp, bin, size, crc, &mut [0; 8], || vol.sync().is_ok()),
            expected,
        );
    }

    assert!(!super::receive::promote(
        tmp, bin, size, crc, &mut [0; 8],
        || replace_file(&vol, bin, b"broken data!").is_ok(),
    ));

    let mut store = VfsStore::new(&vol);
    store.remove(tmp).unwrap();
    store.remove(bin).unwrap();
}
