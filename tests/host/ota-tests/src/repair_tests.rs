// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The repair of a machine's disk from the medium that started it (`repair.rs`): every refusal, the order of the writes, and a
//! cut at each of them. The disk is `/repair` of the update tests' volume, the medium is its `/fat`.

use crate::floor_anchor::{self, extended, Backend, FloorSet};
use crate::pure::*;
use crate::repair::*;
use crate::trust::CHAIN_MAX;
use crate::trust_tests::{pk, record as key_record, sk, R};
use crate::update::*;
use crate::update_tests::{bundle, bundle_with, data, kernel_sig, part, pubkey, spec, Bytes, Mem, Spec, ISSUED, MONTH};
use azos_crypto::keyset::{KeySet, Op};
use azos_crypto::sha256::{sha256, Digest};
use azos_crypto::sig::{Rsig, RsigKind};
use ed25519_dalek::SigningKey;
use std::cell::Cell;

const DISK: &[u8] = b"/repair";
const APP: &str = "/repair/EFI/BOOT/BOOTX64.EFI";
const APP_NEW: &str = "/repair/EFI/BOOT/BOOTX64.NEW";
const A: &str = "/repair/BOOTMETA.A";
const B: &str = "/repair/BOOTMETA.B";
const KEYS: [&str; 2] = ["/repair/KEYSET.A", "/repair/KEYSET.B"];
const FLOORS: [&str; 2] = ["/repair/FLOORS.A", "/repair/FLOORS.B"];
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

/// The machine's TPM, as the medium's start finds it.
#[derive(Clone, Copy)]
struct Tpm {
    anchor: Option<Digest>,
    /// The anchor is bound to the loader and kernel of the machine's disk.
    moved: bool,
    /// Its owner has a password, and it says so.
    owned: bool,
    /// It refuses, and that is known when it is tried.
    refuses: bool,
}

const TPM_OF_ANOTHER_DISK: Tpm = Tpm { anchor: Some([9; 32]), moved: true, owned: false, refuses: false };

thread_local!(static TPM: Cell<Tpm> = const { Cell::new(TPM_OF_ANOTHER_DISK) });
static TPM_SIDE: Backend = Backend {
    read: || TPM.get().anchor,
    extend: |data| takes(TPM.get().moved, |tpm| tpm.anchor.map(|old| extended(&old, data))),
    moved: || TPM.get().moved,
    renewable: || !TPM.get().owned,
    renew: |data| takes(TPM.get().owned, |_| Some(extended(&[0; 32], data))),
};

fn takes(refused: bool, new: impl FnOnce(Tpm) -> Option<Digest>) -> bool {
    let tpm = TPM.get();
    let on = !refused && !tpm.refuses;
    if on {
        TPM.set(Tpm { anchor: new(tpm), moved: false, ..tpm });
    }
    on
}

/// The machine has this TPM from here on.
fn has(tpm: Tpm) -> Option<&'static Backend> {
    TPM.set(tpm);
    Some(&TPM_SIDE)
}

fn anchored(anchor: Digest) -> Option<&'static Backend> {
    has(Tpm { anchor: Some(anchor), ..TPM_OF_ANOTHER_DISK })
}

/// The floors of the disk, where the TPM vouches for them: without, its system is refused as too old.
fn held(m: &Mem) -> Option<FloorSet> {
    let anchor = TPM.get().anchor.unwrap();
    FLOORS.iter().find_map(|f| floor_anchor::vouched(m.files.get(f.as_bytes())?, &anchor).map(|(_, set)| set))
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

fn medium<'a>(keys: &'a [u8; 32], epoch: u32) -> Medium<'a, [u8; 32], 4> {
    Medium {
        keys,
        kernel: sha256(&spec(epoch, epoch).parts[0].bytes),
        record: BootMeta::default(),
        sec_epoch: 0,
        key_floors: [0; 3],
        key_chain: KeyChain::none(KeySet::anchor(&pubkey(), &pk(R))),
        anchor: None,
        vouches_elsewhere: false,
        floor_unknown: false,
        platform: OTA_PLATFORM_QEMU,
        clock: ISSUED,
    }
}

fn with(m: &mut Mem, s: &Spec, medium: &Medium<'_, [u8; 32], 4>) -> Result<Verified, Refused> {
    ended(m, s, medium).map(|done| done.set)
}

fn ended(m: &mut Mem, s: &Spec, medium: &Medium<'_, [u8; 32], 4>) -> Result<Repaired, Refused> {
    carried(m, bundle(s), medium)
}

fn carried(m: &mut Mem, bundle: Vec<u8>, medium: &Medium<'_, [u8; 32], 4>) -> Result<Repaired, Refused> {
    repair(&mut At::new(m, DISK), &mut Bytes(bundle), medium, &mut Work::new(), &mut [0; CHAIN_MAX])
}

/// The key set `file` leads to.
fn set_of(file: &[u8]) -> KeySet<4> {
    KeySet::replay(&pubkey(), &pk(R), file, 0, |_| {}).set
}

/// The chain of a start that has the records of `file`.
fn chain(file: &[u8]) -> KeyChain<'_, 4> {
    KeyChain::of(KeySet::anchor(&pubkey(), &pk(R)), &set_of(file), file).unwrap()
}

/// The set of epoch 7, all of it signed by key `who`.
fn set_by(who: u8) -> Vec<u8> {
    let mut s = set(7);
    let kernel = s.parts[0].bytes.clone();
    s.parts[1].bytes = crate::signed_set::sidecar(&sk(who), RsigKind::Kernel, 7, &kernel, kernel.len());
    bundle_with(&s, &sk(who))
}

fn give(m: &mut Mem, files: [&[u8]; 2]) {
    for (path, bytes) in KEYS.into_iter().zip(files).filter(|(_, bytes)| !bytes.is_empty()) {
        put(m, path, bytes);
    }
}

/// Does the disk start by the keys its own records lead to? Then whether it is the new system.
fn trusted(m: &Mem) -> Option<bool> {
    let set = KEYS.map(|f| set_of(m.files.get(f.as_bytes()).map_or(&[][..], Vec::as_slice))).into_iter().max_by_key(|set| set.seq())?;
    let new = m.files[APP.as_bytes()] == app(7);
    let kernel = if new { spec(7, 7).parts[0].bytes.clone() } else { old_kernel() };
    let file = |slot: char, ext: &str| m.files.get(format!("/repair/KERN_{slot}.{ext}").as_bytes());
    let slot = ['A', 'B'].into_iter().find(|&slot| file(slot, "BIN") == Some(&kernel))?;
    let signed = Rsig::parse(file(slot, "SIG")?)?.names_key(&set);
    (signed && set.seq() >= meta_of(m).min_key_seq).then_some(new)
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
    let refused = |m: Mem, medium: Medium<'_, [u8; 32], 4>, want| {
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
    let (mut m, anchor) = vouched(b"min_fw_version=8\n");
    let seen = |m: &mut Mem, anchor| crate::repair::vouched(&mut At::new(m, DISK), &anchor).map(|set| set.get(b"min_fw_version"));
    assert_eq!((seen(&mut m, anchor), seen(&mut m, [9; 32]), seen(&mut disk(), anchor)), (Some(8), None, None));
    refused(m, Medium { anchor: anchored(anchor), ..medium(&keys, 7) }, older_fw);
    // Floors that begin again never go below the TPM's epoch.
    refused(disk(), Medium { anchor: has(TPM_OF_ANOTHER_DISK), sec_epoch: 8, ..medium(&keys, 7) }, older);
    // A medium whose own record is refused adds no floor, and is no way around the disk's.
    let lost = Medium { record: BootMeta::refused(), ..medium(&keys, 7) };
    assert!(with(&mut disk(), &set(7), &lost).is_ok());
}

/// The disk with a floor file the anchor vouches for.
fn vouched(lines: &[u8]) -> (Mem, Digest) {
    let prev = [3u8; 32];
    let mut m = disk();
    put(&mut m, "/repair/FLOORS.B", [&b"AZF1"[..], &prev, lines].concat());
    (m, extended(&prev, &sha256(lines)))
}

fn reinstalled() -> Mem {
    let mut m = disk();
    let mut meta = BootMeta { good: 0, min_fw_version: 0, min_sec_epoch: 0, ..used() };
    meta.raise_mod_floor(b"ADC", 4).unwrap();
    [(A, 1), (B, 2)].into_iter().for_each(|(file, seq)| record(&mut m, file, meta, seq));
    m
}

/// An older image was installed over the disk, and the TPM vouches for the floors of the one before: they begin again at the
/// medium's version, and only then does the disk start. A disk whose floors it vouches for leaves the TPM alone.
/// Mutants `repair-floors-unvouched`, `repair-anew-any-version`.
#[test]
fn reinstalled_disk_gets_floors() {
    let keys = pubkey();
    for moved in [true, false] {
        let mut m = reinstalled();
        let medium = Medium { anchor: has(Tpm { moved, ..TPM_OF_ANOTHER_DISK }), record: BootMeta::refused(), sec_epoch: 7, ..medium(&keys, 7) };
        assert!(held(&m).is_none(), "the premise");
        let done = ended(&mut m, &set(7), &medium).unwrap();
        assert!(done.anew);
        assert_eq!((done.set.slot, starts(&m, 7)), (SLOT_B, SLOT_B));
        let floors = held(&m).expect("the repaired disk is refused as too old");
        assert_eq!([&b"min_fw_version"[..], b"min_issued", b"azfloor.ADC"].map(|name| floors.get(name)), [7, ISSUED, 4]);
        assert_eq!((meta_of(&m).min_fw_version, meta_of(&m).min_sec_epoch, TPM.get().moved), (7, 7, false));
        assert_eq!(m.files[FLOORS[0].as_bytes()], m.files[FLOORS[1].as_bytes()], "in one file only");
        assert_eq!(m.files["/repair/HOME.TXT".as_bytes()], b"a file of a person");

        let anchor = TPM.get().anchor;
        let again = ended(&mut m, &set(8), &Medium { kernel: sha256(&spec(8, 8).parts[0].bytes), ..medium }).unwrap();
        assert!(!again.anew && TPM.get().anchor == anchor, "the TPM vouched for this disk already");
    }
}

/// Every write and the TPM's step cut: the older system never starts, and the same repair ends. Mutant `repair-floors-before-system`.
#[test]
fn cut_reinstalled_disk_repairs_again() {
    let keys = pubkey();
    let medium = Medium { anchor: Some(&TPM_SIDE), sec_epoch: 7, ..medium(&keys, 7) };
    let app_of = |files: &std::collections::BTreeMap<Vec<u8>, Vec<u8>>| files[APP.as_bytes()].clone();
    TPM.set(TPM_OF_ANOTHER_DISK);
    let mut whole = reinstalled();
    whole.trail = Some(Vec::new());
    ended(&mut whole, &set(7), &medium).unwrap();
    for files in whole.trail.as_ref().unwrap() {
        assert!(app_of(files) == app(7) || !files.contains_key(FLOORS[0].as_bytes()), "floors for the older system");
    }
    let mut unvouched = 0;
    for at in 1..=whole.ops {
        TPM.set(TPM_OF_ANOTHER_DISK);
        let mut m = reinstalled();
        m.crash_at = Some(at);
        let cut = ended(&mut m, &set(7), &medium);
        m.reboot();
        // One file is enough, and the start writes the other.
        assert_eq!(cut.is_ok(), held(&m).is_some(), "cut at {at}");
        assert!(held(&m).is_none() || app_of(&m.files) == app(7), "cut at {at}: the older system starts");
        unvouched += usize::from(app_of(&m.files) == app(7) && held(&m).is_none());
        ended(&mut m, &set(7), &medium).unwrap_or_else(|e| panic!("cut at {at}, and again: {e:?}"));
        starts(&m, 7);
        assert!(held(&m).is_some() && app_of(&m.files) == app(7), "cut at {at}, and again");
    }
    assert!(unvouched > 0, "no cut between the application and the TPM");

    // A TPM that refuses when it is tried: the person is told, and the same repair is made again.
    let mut m = reinstalled();
    TPM.set(Tpm { refuses: true, ..TPM_OF_ANOTHER_DISK });
    assert_eq!(ended(&mut m, &set(7), &medium).err(), Some(RepairRefusal::Storage.into()));
    TPM.set(TPM_OF_ANOTHER_DISK);
    assert!(ended(&mut m, &set(7), &medium).unwrap().anew && held(&m).is_some());
}

/// An image as it is delivered has the plain record alone, marked as the factory's: every write cut, and the same repair ends.
#[test]
fn delivered_image_is_repaired() {
    let keys = pubkey();
    let medium = Medium { anchor: Some(&TPM_SIDE), sec_epoch: 7, ..medium(&keys, 7) };
    let delivered = || {
        TPM.set(TPM_OF_ANOTHER_DISK);
        let mut m = disk();
        for file in [A, B] {
            m.files.remove(file.as_bytes());
        }
        put(&mut m, "/repair/BOOTMETA", b"format=1\nfactory=1\nactive_slot=a\n".to_vec());
        m
    };
    let mut whole = delivered();
    assert!(ended(&mut whole, &set(7), &medium).unwrap().anew);
    for at in 1..=whole.ops {
        let mut m = delivered();
        m.crash_at = Some(at);
        let _ = ended(&mut m, &set(7), &medium);
        m.reboot();
        ended(&mut m, &set(7), &medium).unwrap_or_else(|e| panic!("cut at {at}, and again: {e:?}"));
        starts(&m, 7);
        let floors = held(&m).unwrap_or_else(|| panic!("cut at {at}: refused as too old"));
        assert_eq!((floors.get(b"min_fw_version"), meta_of(&m).min_sec_epoch), (7, 7), "cut at {at}");
    }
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
    let blank = Medium { anchor: anchored([0; 32]), ..medium(&keys, 7) };
    assert_eq!(with(&mut m, &set(7), &blank).err(), Some(RepairRefusal::RecordLost.into()));
    let other = Medium { anchor: has(TPM_OF_ANOTHER_DISK), ..medium(&keys, 7) };
    assert_eq!(with(&mut m, &set(7), &other).err(), Some(RepairRefusal::RecordLost.into()), "nothing says which floors it had");
    let (m, anchor) = vouched(b"min_fw_version=6\n");
    let held = Medium { anchor: anchored(anchor), ..medium(&keys, 7) };
    let mut m = lose(m);
    // How many key records there were went with the record, unless the TPM counts them.
    let added = key_record(R, 1, Op::Add, 0, &pk(NEW));
    put(&mut m, KEYS[0], added.clone());
    let follows = Medium { key_chain: chain(&added), ..held };
    assert_eq!(with(&mut m, &set(7), &follows).err(), Some(RepairRefusal::RecordLost.into()));
    assert!(with(&mut m.clone(), &set(7), &Medium { key_floors: [0, 0, 1], ..follows }).is_ok());
    m.files.remove(KEYS[0].as_bytes());
    with(&mut m, &set(7), &held).unwrap();
    assert_eq!((starts(&m, 7), meta_of(&m).min_fw_version, meta_of(&m).good), (SLOT_B, 6, 1), "no new volume");
}

/// Where this build goes on without the TPM's floors, the person who is asked reads so and the record says it, whatever the end.
/// Mutants `repair-floor-unsaid`, `repair-floor-unrecorded`, `repair-anew-unsaid`, `floor-made-unasked`,
/// `floor-zero-unasked`, `repair-anew-unshown`, `repair-one-disk-unsaid`.
#[test]
fn untold_floor_is_said() {
    let [screen, serial] = floor_warning(true).expect("nobody is told");
    assert!(screen.len() <= 40 && screen.contains("not known"), "{screen}");
    assert!(serial.contains("the TPM does not say which versions are too old"));
    assert_eq!(floor_warning(false), None);
    for set in [Refusal::Truncated, Refusal::Io(Io::Dir), Refusal::LoaderSlot] {
        let end = Err(Refused { why: RepairRefusal::Set, set: Some(set) });
        assert_eq!((record_detail(&end, false), record_detail(&end, true)), (set.code(), set.code() + FLOOR_UNTOLD));
    }
    let set = run(&mut disk(), 7).unwrap();
    let detail = |anew, untold| record_detail(&Ok(Repaired { set, anew }), untold);
    assert_eq!([detail(false, false), detail(false, true), detail(true, false)], [0, FLOOR_UNTOLD, FLOORS_ANEW]);
    // Both ends are recorded by the state the question was asked in.
    let repair = include_str!("../../../../kernel/src/boot/repair_disk.rs");
    assert!(repair.contains("show_repair(&asked, floor_untold)") && repair.contains("super::tpm::floor_lost() || super::tpm::floors_made() || super::tpm::floor_at_zero();"));
    let tpm = include_str!("../../../../kernel/src/boot/tpm.rs");
    assert!(tpm.contains("fn floor_at_zero() -> bool {\n    floor::active() && floor::lift(0) == 0\n}"), "a cleared TPM looks healthy in the second start");
    // And the person reads that the older floors count no more, and what to do where another disk has them.
    assert!(repair.contains("(Text::<40>::of(format_args!(\"Disk {tag}: its floors began again\")), DONE, \" Its floors began again.\")"));
    assert!(repair.contains("RepairRefusal::NotVouched => ONE_DISK,"));
    assert!(repair.contains("record_detail(&ended, floor_untold)"));
    assert_eq!(repair.matches(", detail]);").count(), 2);
}

/// The volume side hands over what only this start knows.
/// Mutants `repair-other-disk-unasked`, `repair-other-disk-unseen`, `repair-chain-not-in-force`, `medium-raises-key-count`.
#[test]
fn start_hands_over_its_floors() {
    let volume = include_str!("../../../../crates/core/ota/src/repair_volume.rs");
    for told in ["sec_epoch: floor::lift(0),", "key_floors: key_floor::keys(),", "        key_chain,\n", "anchor: floor_anchor::backend(),",
        "vouches_elsewhere: elsewhere || slots::held_floors_vouched(),", "floor_unknown: floor::updates_refused(),"] {
        assert!(volume.contains(told), "{told}");
    }
    // The records behind the keys that judge the set, not what the medium's files say by now.
    assert!(volume.contains("    with_chain_in_force(|key_chain| {\n"));
    let keys = include_str!("../../../../crates/core/ota/src/keyset_dev.rs");
    let body = keys.split("pub fn with_chain_in_force").nth(1).and_then(|b| b.split("\n}\n").next()).unwrap();
    let steps = ["CHAIN.try_acquire()?", "InForce::Set(held) = *SET.lock() else { return None }", "KeyChain::of(anchor(), &held, "].map(|s| body.find(s).expect(s));
    assert!(steps.is_sorted());
    // A start of the medium that ends in a no leaves the machine's disk with as many records as the TPM counts.
    assert!(keys.contains("    if !crate::slots::on_medium() {\n        crate::key_floor::commit_keys(proven);\n"));
    assert_eq!(keys.matches("key_floor::commit_keys(").count(), 1);
    let task = include_str!("../../../../kernel/src/boot/repair_disk.rs");
    assert!(task.contains("mounted(target, another_is_vouched(&asked.name))") && task.contains("REPAIR_PATH, elsewhere, clock, "));
}

/// The person is told of each disk that nobody can be asked about before the first question, and none is read past its time.
/// Mutants `unasked-disk-untold`, `unfit-disk-untold`, `other-disk-no-limit`.
#[test]
fn unfit_disks_are_told_first() {
    let task = include_str!("../../../../kernel/src/boot/repair_disk.rs");
    let body = |name: &str| task.split(name).nth(1).and_then(|b| b.split("\n}\n").next()).unwrap_or_else(|| panic!("{name}"));
    let turn = body("fn repair_task(");
    let steps = ["= data_disks::untold() {\n            nobody_is_asked(disk.name, disk.sectors, disk.why);", "install::look_at(&new.name, is_used, &time_is_over()) {\n                nobody_is_asked(Some(new.name), new.sectors, why);",
        "if one(&blank) {"].map(|s| turn.find(s).expect(s));
    assert!(steps.is_sorted());
    assert!(body("fn one(").contains("Err(why) => {\n            nobody_is_asked(Some(disk.name), disk.sectors, why);"));
    let said = body("fn nobody_is_asked(");
    assert!(said.contains("keep_up(&[NOT_ASKED.as_bytes(), place.bytes(), why.as_bytes()]") && said.matches("kwarn!(").count() == 2);
    assert!(body("fn time_is_over(").contains("saturating_add(install_target::ASK_MS)"));
    let other = body("fn another_is_vouched(");
    assert!(other.contains("install::look_at(name, is_used, &late)") && other.contains("mount(target, late)"));
}

/// Each reason, and nothing written with it.
/// Mutants `repair-any-owner`, `repair-old-floors`, `repair-other-disk-dropped`, `repair-silent-anchor`, `repair-key-records`,
/// `repair-key-chain-ignored`, `repair-longer-chain-lost`, `repair-forked-chain`, `repair-one-chain-file`, `repair-other-kernel`.
#[test]
fn refusals_leave_the_disk() {
    let keys = pubkey();
    let refused = |m: &mut Mem, s: &Spec, medium: Medium<'_, [u8; 32], 4>, want: RepairRefusal| {
        let before = m.files.clone();
        let got = with(m, s, &medium).expect_err("repaired");
        assert_eq!(got.why, want);
        assert!(m.files == before && m.ops == 0, "{want:?} wrote something");
        assert!(!m.settled, "{want:?} is said after the volume was changed");
        got.set
    };
    let theirs = SigningKey::from_bytes(&[0x51; 32]);
    let mut m = disk();
    let other = crate::signed_set::sidecar(&theirs, azos_crypto::sig::RsigKind::Kernel, 2, &old_kernel(), old_kernel().len());
    put(&mut m, "/repair/KERN_A.SIG", other);
    refused(&mut m, &set(7), medium(&keys, 7), RepairRefusal::OtherKey);
    m.files.remove("/repair/KERN_A.SIG".as_bytes());
    refused(&mut m, &set(7), medium(&keys, 7), RepairRefusal::OtherKey);

    let mut m = disk();
    put(&mut m, A, vec![b'x'; META_RECORD_MAX_BYTES]);
    refused(&mut m, &set(7), medium(&keys, 7), RepairRefusal::OtherFormat);

    // Other floors, which the TPM's owner or another disk of this machine keep there: with the wrong disk chosen, the right one
    // would start no more.
    let (mut m, _) = vouched(b"min_fw_version=1\n");
    refused(&mut m, &set(7), Medium { anchor: has(Tpm { owned: true, ..TPM_OF_ANOTHER_DISK }), ..medium(&keys, 7) }, RepairRefusal::NotVouched);
    refused(&mut m, &set(7), Medium { anchor: has(TPM_OF_ANOTHER_DISK), vouches_elsewhere: true, ..medium(&keys, 7) }, RepairRefusal::NotVouched);
    refused(&mut m, &set(7), Medium { anchor: has(Tpm { anchor: None, ..TPM_OF_ANOTHER_DISK }), ..medium(&keys, 7) }, RepairRefusal::FloorUnknown);
    refused(&mut disk(), &set(7), Medium { floor_unknown: true, ..medium(&keys, 7) }, RepairRefusal::FloorUnknown);

    for changed in [
        BootMeta { min_key_seq: 1, ..used() },
        BootMeta { min_key_epoch: 1, ..used() },
        BootMeta { min_mod_key_epoch: 1, ..used() },
    ] {
        let mut m = disk();
        record(&mut m, B, changed, 8);
        refused(&mut m, &set(7), medium(&keys, 7), RepairRefusal::KeyRecords);
    }
    for i in 0..3 {
        let mut key_floors = [0; 3];
        key_floors[i] = 1;
        refused(&mut disk(), &set(7), Medium { key_floors, ..medium(&keys, 7) }, RepairRefusal::KeyRecords);
    }
    // A medium that follows one record does not reach the second, whoever has or counts it, nor another one in its place.
    let first = key_record(R, 1, Op::Add, 0, &pk(NEW));
    let second = [first.clone(), key_record(R, 2, Op::Add, 0, &pk(NEWER))].concat();
    let follows = Medium { key_chain: chain(&first), record: BootMeta::refused(), ..medium(&keys, 7) };
    for i in 0..3 {
        let mut key_floors = [0, 0, 1];
        key_floors[i] += 1;
        refused(&mut disk(), &set(7), Medium { key_floors, ..follows }, RepairRefusal::KeyRecords);
    }
    let mut m = disk();
    record(&mut m, B, BootMeta { min_key_seq: 2, ..used() }, 8);
    let counts = || Medium { key_floors: [0, 0, 1], ..follows };
    refused(&mut m, &set(7), counts(), RepairRefusal::KeyRecords);
    for i in 0..2 {
        let mut m = disk();
        put(&mut m, KEYS[i], second.clone());
        refused(&mut m, &set(7), counts(), RepairRefusal::KeyRecords);
        let mut m = disk();
        put(&mut m, KEYS[i], key_record(R, 1, Op::Add, 0, &pk(NEWER)));
        refused(&mut m, &set(7), counts(), RepairRefusal::KeyRecords);
    }
    // The same one, or what is left of one, is none that it lacks.
    for left in [&first[..], &second[..first.len() + 9], &first[..9]] {
        let mut m = disk();
        give(&mut m, [left, left]);
        assert!(with(&mut m, &set(7), &counts()).is_ok());
    }

    refused(&mut disk(), &set(8), medium(&keys, 7), RepairRefusal::OtherSystem);
    refused(&mut disk(), &spec(7, 7), medium(&keys, 7), RepairRefusal::OtherSystem);

    let mut m = disk();
    let forged = bundle_with(&set(7), &theirs);
    let got = repair(&mut At::new(&mut m, DISK), &mut Bytes(forged), &medium(&keys, 7), &mut Work::new(), &mut [0; CHAIN_MAX]);
    assert_eq!(got.err(), Some(Refused { why: RepairRefusal::Set, set: Some(Refusal::Signature) }));
    assert_eq!((m.ops, m.settled), (0, false));
}

/// Keys of later releases.
const NEW: u8 = crate::trust_tests::B;
const NEWER: u8 = 0x43;

/// The disk is given the records of the medium in both files, after its application, and a cut at any write leaves the old system, or
/// a disk the same repair ends on. The one with an older image, signed by a key that was retired since, is this owner's too.
/// Mutants `repair-records-kept-back`, `repair-records-before-system`, `repair-records-uncounted`, `repair-count-raised-early`,
/// `repair-better-records-first`, `repair-records-rewritten`, `repair-retired-owner`.
#[test]
fn repaired_disk_gets_key_records() {
    const OLD: u8 = crate::trust_tests::A;
    let first = key_record(R, 1, Op::Add, 0, &pk(NEW));
    let both = [first.clone(), key_record(R, 2, Op::Rotate, 1, &pk(NEWER))].concat();
    let more = [first.clone(), key_record(R, 2, Op::Add, 0, &pk(NEWER))].concat();
    let none: &[u8] = &[];
    // The medium's records and who signed its set, the disk's files and who signed its system, and may a cut leave it with neither?
    for (i, (records, by, files, was, waits)) in [
        (&both, NEWER, [none, none], OLD, true),
        (&both, NEWER, [&first[..], &first[..]], OLD, true),
        (&both, NEWER, [&first[..], &both[..40]], OLD, true),
        (&both, NEWER, [&both[..], &first[..]], NEWER, false),
        (&both, NEWER, [&both[..], &both[..]], NEWER, false),
        (&more, NEW, [&first[..], none], OLD, false),
        (&more, NEW, [none, &first[..]], OLD, false),
    ].into_iter().enumerate() {
        let start = || {
            let mut m = disk();
            put(&mut m, "/repair/KERN_A.SIG", crate::signed_set::sidecar(&sk(was), RsigKind::Kernel, 2, &old_kernel(), old_kernel().len()));
            give(&mut m, files);
            m
        };
        let keys = pk(by);
        let medium = Medium { key_chain: chain(records), key_floors: [0, 0, set_of(files[0]).seq()], ..medium(&keys, 7) };
        let given = |m: &Mem| KEYS.iter().all(|f| m.files.get(f.as_bytes()) == Some(records)) && trusted(m) == Some(true);
        assert_eq!(trusted(&start()), Some(false), "{i}: the premise");
        let mut whole = start();
        whole.trail = Some(Vec::new());
        carried(&mut whole, set_by(by), &medium).unwrap_or_else(|e| panic!("{i}: {e:?}"));
        assert!(given(&whole), "{i}");
        let floors = set_of(records);
        assert_eq!((meta_of(&whole).min_key_seq, meta_of(&whole).min_key_epoch), (floors.seq(), floors.floor()), "{i}: judged again at its start");
        let trail = whole.trail.as_ref().unwrap();
        for (f, had) in KEYS.iter().zip(files).filter(|(_, had)| had == records) {
            assert!(trail.iter().all(|t| t[f.as_bytes()] == had), "{i}: written over itself");
        }
        let renamed = trail.iter().position(|t| t[APP.as_bytes()] == app(7)).unwrap();
        let mut neither = 0;
        // Before the rename one disk is as another.
        for at in if i == 0 { 1 } else { renamed }..=whole.ops {
            let mut m = start();
            m.crash_at = Some(at);
            assert!(carried(&mut m, set_by(by), &medium).is_err(), "{i}: cut at {at}, and told that it is repaired");
            m.reboot();
            let new = m.files[APP.as_bytes()] == app(7);
            assert!(new || trusted(&m) == Some(false), "{i}: cut at {at}, the old system does not start");
            neither += usize::from(trusted(&m).is_none());
            carried(&mut m, set_by(by), &medium).unwrap_or_else(|e| panic!("{i}: cut at {at}, and again: {e:?}"));
            assert!(given(&m), "{i}: cut at {at}, and again");
        }
        assert_eq!(neither != 0, waits, "{i}: {neither} cuts leave no system");
        for f in KEYS.iter().zip(files).filter(|(_, had)| had != records).map(|(f, _)| f) {
            let mut m = start();
            m.corrupt = Some(f.as_bytes().to_vec());
            assert_eq!(carried(&mut m, set_by(by), &medium).err(), Some(RepairRefusal::Storage.into()), "{i}: {f}");
        }
    }
}

/// The records of a start end where its set does, and a file that leads to another set has none of them.
/// Mutants `repair-records-beyond-set`, `repair-records-of-another-set`.
#[test]
fn records_end_at_the_set() {
    let first = key_record(R, 1, Op::Add, 0, &pk(NEW));
    let more = [first.clone(), key_record(R, 2, Op::Rotate, 1, &pk(NEWER))].concat();
    let anchor = KeySet::<4>::anchor(&pubkey(), &pk(R));
    let of = |held: &KeySet<4>, file| KeyChain::of(anchor, held, file).map(|c| (c.records.len(), c.floors));
    assert_eq!(of(&set_of(&first), &more), Some((first.len(), [0, 0, 1])));
    assert_eq!(of(&set_of(&more), &more), Some((more.len(), [1, 0, 2])));
    assert_eq!(of(&anchor, &more), Some((0, [0; 3])));
    assert_eq!(of(&set_of(&more), &first), None);
    assert_eq!(of(&set_of(&first), &key_record(R, 1, Op::Add, 0, &pk(NEWER))), None);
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
