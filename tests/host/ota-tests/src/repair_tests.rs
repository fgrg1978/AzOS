// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The repair of a machine's disk from the medium that started it (`repair.rs`): every refusal, the order of the writes, and a
//! cut at each of them. The disk is `/repair` of the update tests' volume, the medium is its `/fat`.

use crate::floor_anchor::extended;
use crate::pure::*;
use crate::repair::*;
use crate::update::*;
use crate::update_tests::{bundle, bundle_with, data, kernel_sig, part, pubkey, spec, Bytes, Mem, Spec, ISSUED, MONTH};
use azos_crypto::sha256::sha256;
use ed25519_dalek::SigningKey;

const DISK: &[u8] = b"/repair";
const APP: &str = "/repair/EFI/BOOT/BOOTX64.EFI";
const APP_NEW: &str = "/repair/EFI/BOOT/BOOTX64.NEW";
const A: &str = "/repair/BOOTMETA.A";
const B: &str = "/repair/BOOTMETA.B";
/// A line no record of this version has.
const LATER: &[u8] = b"later=5\n";

impl Volume for Mem {
    fn settle(&mut self) -> Result<(), IoErr> {
        self.settled = true;
        if self.unwritable { Err(IoErr::Io) } else { Ok(()) }
    }
    fn replace(&mut self, from: &[u8], to: &[u8]) -> Result<(), IoErr> {
        self.mutate()?;
        let f = self.files.remove(from).ok_or(IoErr::Missing)?;
        self.files.insert(to.to_vec(), f);
        Ok(())
    }
}

/// The set of epoch `epoch`, with the application that carries its kernel.
fn set(epoch: u32) -> Spec {
    let mut s = spec(epoch, epoch);
    s.parts.push(part(6, "BOOTX64.EFI", app(epoch)));
    s
}

fn app(epoch: u32) -> Vec<u8> {
    data(epoch + 100, 12000)
}

fn old_kernel() -> Vec<u8> {
    data(90, 8000)
}

fn put(m: &mut Mem, path: &str, bytes: impl Into<Vec<u8>>) {
    m.files.insert(path.as_bytes().to_vec(), bytes.into());
}

fn record(m: &mut Mem, path: &str, meta: BootMeta, seq: u32) {
    let mut b = [0; META_RECORD_MAX_BYTES];
    // Only what a CRC covers is kept.
    let later = [LATER, format!("crc=0x{:08x}\n", crate::pure::crc32(LATER)).as_bytes()].concat();
    let n = serialize_boot_meta_record(&BootMetaRecord { meta, seq }, &later, &mut b);
    put(m, path, &b[..n]);
}

fn used() -> BootMeta {
    BootMeta { good: 4, min_fw_version: 2, min_sec_epoch: 3, ..BootMeta::default() }
}

/// A machine that starts its kernel of slot A, with files of its own.
fn disk() -> Mem {
    let mut m = Mem::default();
    put(&mut m, APP, b"the application of the old kernel".to_vec());
    put(&mut m, "/repair/KERN_A.BIN", old_kernel());
    put(&mut m, "/repair/KERN_A.SIG", kernel_sig(2, &old_kernel()));
    put(&mut m, "/repair/HOME.TXT", b"a file of a person".to_vec());
    put(&mut m, "/fat/BOOTMETA.A", b"the medium's own".to_vec());
    record(&mut m, A, used(), 6);
    record(&mut m, B, used(), 7);
    m
}

fn medium<'a>(keys: &'a [u8; 32], epoch: u32) -> Medium<'a, [u8; 32]> {
    Medium {
        keys,
        kernel: sha256(&spec(epoch, epoch).parts[0].bytes),
        record: BootMeta::default(),
        sec_epoch: 0,
        key_floors: [0; 3],
        anchor: None,
        floor_unknown: false,
        platform: OTA_PLATFORM_QEMU,
        clock: ISSUED,
    }
}

fn with(m: &mut Mem, s: &Spec, medium: &Medium<'_, [u8; 32]>) -> Result<Verified, Refused> {
    let mut buf = [0u8; 4096];
    repair(&mut At::new(m, DISK), &mut Bytes(bundle(s)), medium, &mut Work::new(), &mut buf)
}

fn run(m: &mut Mem, epoch: u32) -> Result<Verified, Refused> {
    with(m, &set(epoch), &medium(&pubkey(), epoch))
}

fn meta_of(m: &Mem) -> BootMeta {
    let [a, b] = [A, B].map(|p| m.files.get(p.as_bytes()).map_or(MetaFile::Absent, |f| read_boot_meta_file(f)));
    match ota_boot_meta_state(a, b) {
        MetaState::Record(r) => r.meta,
        state => panic!("no record: {state:?}"),
    }
}

/// The slot the disk starts: the application carries a kernel, that kernel is whole in a slot, and the slot's system can be taken.
fn starts(m: &Mem, epoch: u32) -> u8 {
    let at = |p: String| m.files.get(p.as_bytes()).cloned().unwrap_or_default();
    let there = at(APP.into());
    let kernel = if there == app(epoch) {
        spec(epoch, epoch).parts[0].bytes.clone()
    } else {
        assert_eq!(there, b"the application of the old kernel", "half an application");
        old_kernel()
    };
    let meta = meta_of(m);
    let kernel_of = |s: u8| at(format!("/repair/KERN_{}.BIN", ota_slot_char(s)));
    let own = ota_own_kernel_slot_pure(meta.active_slot, |s| kernel_of(s) == kernel).expect("no slot holds the kernel that starts");
    let (meta, running) = ota_own_set_pure(meta, ota_running_slot_pure(meta.active_slot, Some(own), true), true);
    let mut m = m.clone();
    let mut volume = At::new(&mut m, DISK);
    let set = boot_set(&mut volume, &meta, running, &pubkey(), &mut Work::new(), |_, s| Some((sha256(&kernel_of(s)), kernel_of(s).len() as u32)));
    assert_eq!(set.expect("the set of the slot is refused").is_some(), meta.slot_sec_epoch(own) != 0);
    own
}

#[test]
fn repaired_disk_starts_the_medium() {
    let mut m = disk();
    let before = m.files.clone();
    assert_eq!(starts(&m, 7), SLOT_A);
    assert_eq!(run(&mut m, 7).unwrap().slot, SLOT_B);
    assert_eq!(starts(&m, 7), SLOT_B);
    let meta = meta_of(&m);
    assert_eq!((meta.active_slot, meta.last_good, meta.boot_count, meta.sec_epoch_b), (SLOT_B, SLOT_A, 0, 7), "on trial");
    assert_eq!((meta.min_fw_version, meta.min_sec_epoch, meta.good), (2, 3, 4), "the floors rise when a start is confirmed");
    assert_eq!(m.files[A.as_bytes()], m.files[B.as_bytes()]);
    assert!(m.files[A.as_bytes()].windows(LATER.len()).any(|w| w == LATER), "a line of a later version is gone");
    for name in ["/repair/HOME.TXT", "/repair/KERN_A.BIN", "/repair/KERN_A.SIG", "/fat/BOOTMETA.A"] {
        assert_eq!(m.files.get(name.as_bytes()), before.get(name.as_bytes()), "{name}");
    }
    assert!(m.files.keys().filter(|p| p.starts_with(b"/fat")).count() == 1, "the medium was written");
    assert!(!m.files.contains_key(APP_NEW.as_bytes()));
}

/// The slot that starts is the one whose set has the application, not the one the record prefers.
#[test]
fn second_repair_takes_other_slot() {
    let mut m = disk();
    run(&mut m, 7).unwrap();
    assert_eq!(run(&mut m, 8).unwrap().slot, SLOT_A);
    assert_eq!(starts(&m, 8), SLOT_A);
    assert_eq!(m.files["/repair/KERN_B.BIN".as_bytes()], spec(7, 7).parts[0].bytes, "what started it is still there");
}

/// An update that waits for its trial does not start: the application is the old one's.
#[test]
fn pending_trial_is_replaced() {
    let mut m = disk();
    let trial = BootMeta { active_slot: SLOT_B, last_good: SLOT_A, boot_count: 2, ..used() };
    record(&mut m, B, trial, 8);
    assert_eq!(run(&mut m, 7).unwrap().slot, SLOT_B);
    assert_eq!(starts(&m, 7), SLOT_B);
}

/// Every write cut: the disk starts the old kernel or the new one, and the same repair ends.
/// Canary: `update-canary-repair-loader-first`. Mutant `repair-own-set-lost`.
#[test]
fn cut_at_each_write_starts() {
    let mut whole = disk();
    run(&mut whole, 7).unwrap();
    let writes = whole.ops;
    assert!(writes > 30, "the repair wrote little: {writes}");
    let (mut old, mut new) = (0, 0);
    for at in 1..=writes {
        let mut m = disk();
        m.crash_at = Some(at);
        assert!(run(&mut m, 7).is_err(), "cut at {at}");
        m.reboot();
        match starts(&m, 7) {
            SLOT_A => old += 1,
            _ => new += 1,
        }
        run(&mut m, 7).unwrap_or_else(|e| panic!("cut at {at}, and again: {e:?}"));
        assert_eq!(starts(&m, 7), SLOT_B, "cut at {at}, and again");
    }
    assert_eq!((old, new), (writes, 0), "the application is the last write");
}

/// The release of the medium is the one the disk has, and the power goes twice: the slot that starts is never the one written.
/// Mutant `repair-same-release`.
#[test]
fn same_release_survives_two_cuts() {
    let kernel = spec(7, 7).parts[0].bytes.clone();
    let mut same = disk();
    put(&mut same, APP, app(7));
    put(&mut same, "/repair/KERN_A.SIG", kernel_sig(7, &kernel));
    put(&mut same, "/repair/KERN_A.BIN", kernel);
    let cut = |from: &Mem, at: usize| {
        let mut m = from.clone();
        m.crash_at = Some(at);
        let cut = run(&mut m, 7).is_err();
        m.reboot();
        cut.then_some(m)
    };
    let mut twice = 0;
    for first in (1..).map_while(|at| cut(&same, at)) {
        starts(&first, 7);
        if first.files.get("/repair/PKG/SYS_B/BOOTX64.EFI".as_bytes()) != Some(&app(7)) {
            continue;
        }
        for second in (1..).map_while(|at| cut(&first, at)) {
            starts(&second, 7);
            twice += 1;
        }
    }
    assert!(twice > 100, "few cuts: {twice}");
}

/// The record is written over a whole slot and beside a whole application, and the application goes last.
#[test]
fn writes_go_in_order() {
    let mut m = disk();
    m.trail = Some(Vec::new());
    run(&mut m, 7).unwrap();
    let is_record = |p: &[u8]| p.starts_with(b"/repair/BOOTMETA");
    let first = disk().files[A.as_bytes()].clone();
    for (i, files) in m.trail.as_ref().unwrap().iter().enumerate() {
        let valid = |p: &str| matches!(files.get(p.as_bytes()).map(|f| read_boot_meta_file(f)), Some(MetaFile::Record(_)));
        assert!(valid(A) || valid(B), "no record before write {i}");
        assert_eq!(files[APP.as_bytes()], disk().files[APP.as_bytes()], "the application changed before write {i}");
        if files[A.as_bytes()] != first {
            for (path, bytes) in m.files.iter().filter(|(p, _)| !is_record(p) && p.as_slice() != APP.as_bytes()) {
                assert_eq!(files.get(path), Some(bytes), "the record changed before {}", String::from_utf8_lossy(path));
            }
            assert_eq!(files[APP_NEW.as_bytes()], app(7));
        }
    }
}

/// Mutants `repair-floor-record`, `repair-floor-tpm`, `repair-floor-own`.
#[test]
fn older_set_is_refused() {
    let older = Refused { why: RepairRefusal::Older, set: Some(Refusal::EpochFloor) };
    let older_fw = Refused { why: RepairRefusal::Older, set: Some(Refusal::FwFloor) };
    let keys = pubkey();
    let refused = |m: Mem, medium: Medium<'_, [u8; 32]>, want| {
        let mut m = m;
        let before = m.files.clone();
        assert_eq!(with(&mut m, &set(7), &medium).err(), Some(want));
        assert_eq!(m.files, before);
    };
    let mut m = disk();
    record(&mut m, B, BootMeta { min_sec_epoch: 8, ..used() }, 8);
    refused(m, medium(&keys, 7), older);
    let mut m = disk();
    record(&mut m, B, BootMeta { min_fw_version: 8, ..used() }, 8);
    refused(m, medium(&keys, 7), older_fw);
    refused(disk(), Medium { sec_epoch: 8, ..medium(&keys, 7) }, older);
    refused(disk(), Medium { record: BootMeta { min_fw_version: 8, ..used() }, ..medium(&keys, 7) }, older_fw);
    // What the TPM vouches for, whatever the record says.
    let (m, anchor) = vouched(b"min_fw_version=8\n");
    refused(m, Medium { anchor: Some(anchor), ..medium(&keys, 7) }, older_fw);
    // A medium whose own record is refused adds no floor, and is no way around the disk's.
    let lost = Medium { record: BootMeta::refused(), ..medium(&keys, 7) };
    assert!(with(&mut disk(), &set(7), &lost).is_ok());
}

/// The disk with a floor file the anchor vouches for.
fn vouched(lines: &[u8]) -> (Mem, azos_crypto::sha256::Digest) {
    let prev = [3u8; 32];
    let mut m = disk();
    put(&mut m, "/repair/FLOORS.B", [&b"AZF1"[..], &prev, lines].concat());
    (m, extended(&prev, &sha256(lines)))
}

/// Mutant `repair-lost-keys`.
#[test]
fn lost_record_needs_the_tpm() {
    let keys = pubkey();
    let lose = |mut m: Mem| {
        put(&mut m, A, b"torn".to_vec());
        m.files.remove(B.as_bytes());
        m
    };
    let mut m = lose(disk());
    assert_eq!(run(&mut m, 7).err(), Some(RepairRefusal::RecordLost.into()));
    // Zeros: the TPM vouches for nothing yet.
    let blank = Medium { anchor: Some([0; 32]), ..medium(&keys, 7) };
    assert_eq!(with(&mut m, &set(7), &blank).err(), Some(RepairRefusal::RecordLost.into()));
    let (m, anchor) = vouched(b"min_fw_version=6\n");
    let held = Medium { anchor: Some(anchor), ..medium(&keys, 7) };
    let mut m = lose(m);
    // How many key records there were went with the record.
    put(&mut m, "/repair/KEYSET.A", b"a record".to_vec());
    assert_eq!(with(&mut m, &set(7), &held).err(), Some(RepairRefusal::KeyRecords.into()));
    m.files.remove("/repair/KEYSET.A".as_bytes());
    with(&mut m, &set(7), &held).unwrap();
    assert_eq!((starts(&m, 7), meta_of(&m).min_fw_version, meta_of(&m).good), (SLOT_B, 6, 1), "no new volume");
}

/// Where this build goes on without the TPM's floors, the person who is asked reads so and the record says it, whatever the end.
/// Mutants `repair-floor-unsaid`, `repair-floor-unrecorded`.
#[test]
fn untold_floor_is_said() {
    let [screen, serial] = floor_warning(true).expect("nobody is told");
    assert!(screen.len() <= 40 && screen.contains("not known"), "{screen}");
    assert!(serial.contains("the TPM does not say which versions are too old"));
    assert_eq!(floor_warning(false), None);
    let ends = [None, Some(Refusal::Truncated), Some(Refusal::Io(Io::Dir)), Some(Refusal::LoaderSlot)];
    for set in ends {
        let code = set.map_or(0, |r| r.code());
        assert_eq!((record_detail(set, false), record_detail(set, true)), (code, code + FLOOR_UNTOLD));
    }
    // Both ends are recorded by the state the question was asked in.
    let repair = include_str!("../../../../kernel/src/boot/repair_disk.rs");
    assert!(repair.contains("show_repair(&asked, floor_untold)") && repair.contains("super::tpm::floor_lost()"));
    assert_eq!(repair.matches("floor_untold)]);").count(), 2);
}

/// Each reason, and nothing written with it.
/// Mutants `repair-any-owner`, `repair-old-floors`, `repair-key-records`, `repair-other-kernel`.
#[test]
fn refusals_leave_the_disk() {
    let keys = pubkey();
    let refused = |m: &mut Mem, s: &Spec, medium: Medium<'_, [u8; 32]>, want: RepairRefusal| {
        let before = m.files.clone();
        let got = with(m, s, &medium).expect_err("repaired");
        assert_eq!(got.why, want);
        assert!(m.files == before && m.ops == 0, "{want:?} wrote something");
        assert!(!m.settled, "{want:?} is said after the volume was changed");
        got.set
    };
    let theirs = SigningKey::from_bytes(&[0x51; 32]);
    let mut m = disk();
    let other = crate::stream_tests::sidecar(&theirs, azos_crypto::sig::RsigKind::Kernel, 2, &old_kernel(), old_kernel().len());
    put(&mut m, "/repair/KERN_A.SIG", other);
    refused(&mut m, &set(7), medium(&keys, 7), RepairRefusal::OtherKey);
    m.files.remove("/repair/KERN_A.SIG".as_bytes());
    refused(&mut m, &set(7), medium(&keys, 7), RepairRefusal::OtherKey);

    let mut m = disk();
    put(&mut m, A, vec![b'x'; META_RECORD_MAX_BYTES]);
    refused(&mut m, &set(7), medium(&keys, 7), RepairRefusal::OtherFormat);

    let (mut m, _) = vouched(b"min_fw_version=1\n");
    refused(&mut m, &set(7), Medium { anchor: Some([9; 32]), ..medium(&keys, 7) }, RepairRefusal::NotVouched);
    refused(&mut disk(), &set(7), Medium { floor_unknown: true, ..medium(&keys, 7) }, RepairRefusal::FloorUnknown);

    for changed in [
        BootMeta { min_key_seq: 1, ..used() },
        BootMeta { min_key_epoch: 1, ..used() },
        BootMeta { min_mod_key_epoch: 1, ..used() },
    ] {
        let mut m = disk();
        record(&mut m, B, changed, 8);
        refused(&mut m, &set(7), medium(&keys, 7), RepairRefusal::KeyRecords);
        assert!(with(&mut m, &set(7), &Medium { record: changed, ..medium(&keys, 7) }).is_ok(), "the medium follows them too");
    }
    for i in 0..3 {
        let mut key_floors = [0; 3];
        key_floors[i] = 1;
        refused(&mut disk(), &set(7), Medium { key_floors, ..medium(&keys, 7) }, RepairRefusal::KeyRecords);
    }

    refused(&mut disk(), &set(8), medium(&keys, 7), RepairRefusal::OtherSystem);
    refused(&mut disk(), &spec(7, 7), medium(&keys, 7), RepairRefusal::OtherSystem);

    let mut m = disk();
    let forged = bundle_with(&set(7), &theirs);
    let got = repair(&mut At::new(&mut m, DISK), &mut Bytes(forged), &medium(&keys, 7), &mut Work::new(), &mut [0; 4096]);
    assert_eq!(got.err(), Some(Refused { why: RepairRefusal::Set, set: Some(Refusal::Signature) }));
    assert_eq!((m.ops, m.settled), (0, false));
}

/// What the volume's check has to end first is ended, and then the set is judged as any update.
/// Mutant `repair-loader-unread`.
#[test]
fn unusable_set_leaves_the_system() {
    let keys = pubkey();
    let mut m = disk();
    let late = Medium { clock: ISSUED + MONTH, ..medium(&keys, 7) };
    assert_eq!(with(&mut m, &set(7), &late).err(), Some(Refused { why: RepairRefusal::Set, set: Some(Refusal::Expired) }));
    assert_eq!((m.files == disk().files, m.settled), (true, true));

    // What the disk does not take is not the medium's fault. Mutants `repair-write-is-set`, `repair-unwritable-ignored`.
    let mut m = disk();
    m.crash_at = Some(1);
    assert_eq!(run(&mut m, 7).err(), Some(Refused { why: RepairRefusal::Storage, set: Some(Refusal::Io(Io::Dir)) }));
    let mut m = disk();
    m.unwritable = true;
    assert_eq!(run(&mut m, 7).err(), Some(RepairRefusal::Volume.into()));
    assert_eq!(m.files, disk().files);

    for lies in ["/repair/KERN_B.BIN", APP_NEW, B, A, "/repair/BOOTMETA"] {
        let mut m = disk();
        m.corrupt = Some(lies.as_bytes().to_vec());
        assert_eq!(run(&mut m, 7).err(), Some(RepairRefusal::Storage.into()), "{lies}");
        assert_eq!(starts(&m, 7), SLOT_A, "{lies}");
    }
}
