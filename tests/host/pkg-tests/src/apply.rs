// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The boot-time apply of staged packages (`crates/core/ota/src/pkg_apply.rs`),
//! compiled unchanged over the REAL azvol engine on a device that can replay a
//! power cut. What stands in for the kernel: [`Log`] for the decision ring and
//! the console, and a topology built from the fixture device's signed texts.
//!
//! Three buckets. DISCRIMINATING (each red under the canary or the change
//! named): the repeated signature, signer and image checks
//! (`pkg-verify-skip-canary`, `pkg-signer-canary`, `pkg-image-canary`), the
//! epoch floor (`pkg-epoch-canary`), the trial's rollback
//! (`pkg-trial-canary`), the atomicity of the apply (the cut sweep: images written
//! outside the group show up as a half-applied volume) and the restore of `APPS/`
//! from the snapshot. The rest check shape.
//!
//! Wired into the suite by `mod apply;` in `src/lib.rs`.

use crate::blk_units::BlkUnit;
use super::*;
use crate::azvol_mount::azvol as engine;
use azos_decision::{ProvenanceRecord, Rule, Verdict};
use azos_pkg::apply::{self as proto, SnapState};
use azos_pkg::Package;
use engine::{DevError, FormatOptions, Kind, Volume, BLOCK_SIZE};
use std::collections::BTreeMap;

#[path = "../../../../crates/core/ota/src/pkg_apply.rs"]
pub(crate) mod pkg_apply;
use pkg_apply::{apply, undo, Applied, Boot, Sink, Stock};

mod on_trial;

const SECTOR: usize = 512;

// ── the device ────────────────────────────────────────────────────

#[derive(Clone)]
enum Op {
    Write { blk: u64, data: Vec<u8> },
    Flush,
}

pub(crate) struct MemDev {
    img: Vec<u8>,
    log: Vec<Op>,
    /// Blocks whose every read fails.
    bad: Vec<u64>,
}

impl MemDev {
    fn new(blocks: u64) -> MemDev {
        MemDev { img: vec![0u8; blocks as usize * BLOCK_SIZE], log: Vec::new(), bad: Vec::new() }
    }
    fn from_image(img: Vec<u8>) -> MemDev {
        MemDev { img, log: Vec::new(), bad: Vec::new() }
    }
    /// Every read of the blocks that hold `bytes` fails from now on.
    fn fail_reads_of(&mut self, bytes: &[u8]) {
        self.bad = (0..self.img.len() / BLOCK_SIZE)
            .filter(|b| self.img[b * BLOCK_SIZE..(b + 1) * BLOCK_SIZE].windows(bytes.len()).any(|w| w == bytes))
            .map(|b| b as u64)
            .collect();
        assert!(!self.bad.is_empty(), "the bytes are on the medium, inside one block");
    }
}

impl BlkUnit for MemDev {
    type Err = DevError;
    fn unit_count(&self) -> u64 {
        (self.img.len() / BLOCK_SIZE) as u64
    }
    fn unit_read(&mut self, first: u64, buf: &mut [u8]) -> Result<(), DevError> {
        let o = first as usize * BLOCK_SIZE;
        if buf.is_empty() || buf.len() % BLOCK_SIZE != 0 || o + buf.len() > self.img.len() {
            return Err(DevError);
        }
        let end = first + (buf.len() / BLOCK_SIZE) as u64;
        if self.bad.iter().any(|b| (first..end).contains(b)) {
            return Err(DevError);
        }
        buf.copy_from_slice(&self.img[o..o + buf.len()]);
        Ok(())
    }
    fn unit_write(&mut self, first: u64, buf: &[u8]) -> Result<(), DevError> {
        let o = first as usize * BLOCK_SIZE;
        if buf.is_empty() || buf.len() % BLOCK_SIZE != 0 || o + buf.len() > self.img.len() {
            return Err(DevError);
        }
        self.img[o..o + buf.len()].copy_from_slice(buf);
        for (i, c) in buf.chunks(BLOCK_SIZE).enumerate() {
            self.log.push(Op::Write { blk: first + i as u64, data: c.to_vec() });
        }
        Ok(())
    }
    fn unit_flush(&mut self) -> Result<(), DevError> {
        self.log.push(Op::Flush);
        Ok(())
    }
}

block_dev_of_units!(MemDev);

#[derive(Clone, Copy)]
enum Fate {
    Lost,
    Whole,
    Torn(usize),
}

/// The disk after a cut before log op `cut`: everything behind the last flush
/// is durable, the writes after it get their `fate`.
fn crash_image(base: &[u8], log: &[Op], cut: usize, fate: &dyn Fn(usize) -> Fate) -> Vec<u8> {
    let mut img = base.to_vec();
    let barrier = log[..cut].iter().rposition(|o| matches!(o, Op::Flush)).map_or(0, |i| i + 1);
    for (i, op) in log[..cut].iter().enumerate() {
        if let Op::Write { blk, data } = op {
            let dst = &mut img[*blk as usize * BLOCK_SIZE..(*blk as usize + 1) * BLOCK_SIZE];
            if i < barrier {
                dst.copy_from_slice(data);
            } else {
                match fate(i) {
                    Fate::Lost => {}
                    Fate::Whole => dst.copy_from_slice(data),
                    Fate::Torn(n) => dst[..n * SECTOR].copy_from_slice(&data[..n * SECTOR]),
                }
            }
        }
    }
    img
}

// ── the kernel's side ─────────────────────────────────────────────

#[derive(Default)]
pub(crate) struct Log {
    pub(crate) records: Vec<ProvenanceRecord>,
    pub(crate) notes: Vec<String>,
}

impl Sink for Log {
    fn record(&mut self, p: &ProvenanceRecord) {
        self.records.push(*p);
    }
    fn note(&mut self, line: core::fmt::Arguments<'_>) {
        self.notes.push(line.to_string());
    }
}

impl Log {
    fn verdicts(&self) -> Vec<(u8, u64)> {
        self.records.iter().map(|p| (p.verdict, p.n[2])).collect()
    }
}

pub(crate) fn signed_device() -> &'static Device0 {
    Box::leak(Box::new(Device0::with_signers(&signer_text("acme", &author(), CEILING))))
}

fn topo(d: &'static Device0) -> Box<Topology<'static>> {
    d.topology()
}

pub(crate) fn boot(prior: u32) -> Boot<'static> {
    // The normal clean-reboot fixture includes a watchdog confirmation.
    thread_local! { static GOOD: std::cell::Cell<u32> = const { std::cell::Cell::new(0) }; }
    let good = GOOD.with(|count| {
        count.set(count.get() + u32::from(prior == 0));
        count.get()
    });
    Boot { device: device(), now_ns: 7_000, good, had: 0, log_seen: 0, prior_unconfirmed: prior, max_attempts: 3, on_trial: false, sec_floor_enforce: false, marks: &azos_pkg::index::NoMarks, shipped: |_| false }
}

pub(crate) fn volume() -> Volume<MemDev> {
    let o = FormatOptions { block_count: None, label: b"pkgvol", uuid: [3; 16], time_ns: 1_000 };
    Volume::format(MemDev::new(2048), &o).expect("format")
}

/// The staged file name of a package: the first four bytes of its id.
pub(crate) fn staged_name_of(bytes: &[u8]) -> String {
    let id = Package::parse(bytes).expect("a package").id();
    format!("{:02X}{:02X}{:02X}{:02X}.AZP", id[0], id[1], id[2], id[3])
}

/// What pkgd leaves: the package as a file in the volume root, committed.
pub(crate) fn stage(v: &mut Volume<MemDev>, bytes: &[u8]) -> String {
    let name = staged_name_of(bytes);
    let root = v.root();
    let ino = v.create(root, name.as_bytes(), Kind::File, 0o644).expect("create");
    assert_eq!(v.write(ino, 0, bytes).expect("write"), bytes.len());
    v.commit().expect("commit");
    name
}

fn staged(v: &mut Volume<MemDev>) -> Vec<String> {
    let root = v.root();
    v.readdir(root)
        .unwrap()
        .into_iter()
        .filter(|e| proto::staged_name(&e.name))
        .map(|e| String::from_utf8(e.name).unwrap())
        .collect()
}

pub(crate) fn apps(v: &mut Volume<MemDev>) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    let root = v.root();
    let Ok(dir) = v.lookup(root, proto::APPS_DIR) else { return out };
    for e in v.readdir(dir.ino).unwrap() {
        let size = v.stat(e.ino).unwrap().size as usize;
        let mut data = vec![0u8; size];
        let mut done = 0;
        while done < size {
            done += v.read(e.ino, done as u64, &mut data[done..]).unwrap();
        }
        out.insert(String::from_utf8(e.name).unwrap(), data);
    }
    out
}

fn table(v: &mut Volume<MemDev>) -> Vec<(u64, SnapState)> {
    let root = v.root();
    let Ok(e) = v.lookup(root, proto::TABLE) else { return Vec::new() };
    let size = v.stat(e.ino).unwrap().size as usize;
    let mut b = vec![0u8; size];
    v.read(e.ino, 0, &mut b).unwrap();
    proto::Table::parse(&b).expect("the table parses").snaps().map(|s| (s.id, s.state)).collect()
}

fn journal(v: &mut Volume<MemDev>) -> Vec<ProvenanceRecord> {
    let root = v.root();
    let Ok(e) = v.lookup(root, proto::JOURNAL) else { return Vec::new() };
    let size = v.stat(e.ino).unwrap().size as usize;
    let mut b = vec![0u8; size];
    v.read(e.ino, 0, &mut b).unwrap();
    b.chunks_exact(azos_decision::PROVENANCE_SIZE).map(|c| ProvenanceRecord::from_bytes(c).unwrap()).collect()
}

pub(crate) fn run(v: &mut Volume<MemDev>, d: &'static Device0, prior: u32) -> (Box<Topology<'static>>, Applied, Log) {
    let mut t = topo(d);
    let mut log = Log::default();
    let a = apply(v, &mut t, &boot(prior), &mut log);
    (t, a, log)
}

fn acme() -> Vec<u8> {
    build(&Spec::acme(), &author())
}

fn other() -> Vec<u8> {
    let mut s = Spec::acme();
    s.name = "acme-other".into();
    s.images = vec![("OTHER.ELF".into(), (0..500u32).map(|i| (i * 3) as u8).collect())];
    s.rows = row("OTHER.ELF", "best_effort", 21, "{ kind = \"endpoint\", target = \"endpoint.acme\", perm = \"rw\" }");
    build(&s, &author())
}

// ── the apply ─────────────────────────────────────────────────────

/// **Canary** `pkg-verify-skip-canary`, `pkg-signer-canary`: the forged and the
/// foreign package are applied although the installer "admitted" them.
#[test]
fn what_the_installer_staged_is_judged_again() {
    let d = signed_device();
    let mut v = volume();
    let mut forged = acme();
    forged[HEADER_LEN + 32 + 5] ^= 1; // one bit of the signature
    stage(&mut v, &forged);
    stage(&mut v, &build(&other_with_stranger(), &stranger()));
    let before = topo(d).tasks_len();
    let (t, a, log) = run(&mut v, d, 0);
    assert_eq!((t.tasks_len(), a.rows, a.packages), (before, 0, 0), "no row joined");
    assert!(apps(&mut v).is_empty(), "no program written");
    assert!(a.trial.is_none() && table(&mut v).is_empty(), "no trial: nothing was applied");
    assert_eq!(log.records.len(), 2);
    assert!(log.records.iter().all(|p| p.verdict == Verdict::Refuse as u8 && p.rule == Rule::PackageInstall as u8));
    let codes: Vec<u64> = log.records.iter().map(|p| p.n[2] >> 24).collect();
    assert!(codes.contains(&4), "signature (step 4): {codes:?}");
    assert!(codes.contains(&3), "unknown signer (step 3): {codes:?}");
}

fn other_with_stranger() -> Spec {
    let mut s = Spec::acme();
    s.name = "stranger".into();
    s
}

/// **Canary** `pkg-image-canary`: an image that is not the signed one is applied.
#[test]
fn an_image_that_is_not_the_signed_one_is_not_applied() {
    let d = signed_device();
    let mut v = volume();
    let mut bytes = acme();
    let last = bytes.len() - 1;
    bytes[last] ^= 0x40;
    stage(&mut v, &bytes);
    let (t, a, log) = run(&mut v, d, 0);
    assert_eq!((a.packages, t.tasks_len()), (0, topo(d).tasks_len()));
    assert!(apps(&mut v).is_empty());
    assert_eq!(log.records.len(), 1);
    assert_eq!(log.records[0].n[2] >> 24, 6, "images (step 6)");
}

/// **Canary** `pkg-epoch-canary`: a package signed against an epoch below the
/// device's floor is applied.
#[test]
fn a_package_below_the_epoch_floor_is_not_applied() {
    let d = signed_device();
    let mut v = volume();
    let mut s = Spec::acme();
    s.sec_epoch = 1;
    stage(&mut v, &build(&s, &author()));
    let mut t = topo(d);
    let mut log = Log::default();
    let b = Boot { device: Device { epoch_floor: 2, ..device() }, ..boot(0) };
    let a = apply(&mut v, &mut t, &b, &mut log);
    assert_eq!((a.packages, a.rows), (0, 0));
    assert!(apps(&mut v).is_empty());
    assert_eq!(log.records[0].n[2] >> 24, 18, "epoch (step 18)");
    // At the floor it applies.
    let mut t = topo(d);
    let b = Boot { device: Device { epoch_floor: 1, ..device() }, ..boot(0) };
    assert_eq!(apply(&mut v, &mut t, &b, &mut Log::default()).packages, 1);
}

#[test]
fn a_staged_package_is_applied_after_a_snapshot_and_begins_a_trial() {
    let d = signed_device();
    let mut v = volume();
    let name = stage(&mut v, &acme());
    let before = topo(d).tasks_len();
    let (t, a, log) = run(&mut v, d, 0);
    assert_eq!((a.first_row, a.rows, a.packages), (before, 1, 1));
    assert_eq!(t.tasks()[before].name.as_bytes(), b"ACME.ELF");
    assert_eq!(apps(&mut v).get("ACME.ELF").map(|d| d.len()), Some(300), "the program is on the volume");
    let id = a.trial.expect("a trial began");
    assert_eq!(table(&mut v), vec![(id, SnapState::Trial)]);
    assert_eq!(v.snapshots().len(), 1);
    assert_eq!(v.snapshots()[0].label, proto::SNAPSHOT_LABEL);
    assert_eq!(staged(&mut v), vec![name], "the staged package stays: it is the installed set");
    assert_eq!(log.verdicts(), vec![(Verdict::Admit as u8, 0)]);
    assert_eq!(a.fresh.len(), 1);
    // What the kernel binds to the row: the digest of the bytes on the volume.
    let on_volume = apps(&mut v).remove("ACME.ELF").unwrap();
    assert_eq!(a.images.len(), 1);
    assert_eq!(a.images[0].name, b"ACME.ELF");
    assert_eq!(a.images[0].sha256, azos_crypto::sha256::sha256(&on_volume), "the signed digest is that of the written program");
    assert_eq!(a.images[0].package, Package::parse(&acme()).unwrap().id(), "and the program names the package that carries it");
    // The decision is on the volume too, with the package id.
    let j = journal(&mut v);
    assert_eq!(j.len(), 1);
    assert_eq!(j[0].image_hash_prefix, receipt_prefix(&acme()));
    assert!(v.check(true).unwrap().is_clean());
}

fn receipt_prefix(bytes: &[u8]) -> u64 {
    azos_pkg::receipt::id_prefix(&Package::parse(bytes).unwrap().id())
}

#[test]
fn the_next_boot_merges_the_same_rows_and_confirms_the_trial() {
    let d = signed_device();
    let mut v = volume();
    stage(&mut v, &acme());
    let (_, a, _) = run(&mut v, d, 0);
    let id = a.trial.unwrap();
    // Boot 2: the counter is 0 (the first boot was confirmed good).
    let (t, a2, log) = run(&mut v, d, 0);
    assert_eq!((a2.rows, a2.packages, a2.fresh.len(), a2.trial), (1, 1, 0, None), "the rows join again, nothing is rewritten");
    assert_eq!(t.tasks().last().unwrap().name.as_bytes(), b"ACME.ELF");
    assert_eq!(a2.images.len(), 1, "a program already on the volume is bound at every boot, not only at its first");
    assert_eq!(a2.images[0].sha256, a.images[0].sha256);
    assert_eq!(a2.images[0].package, a.images[0].package, "the same package at the next boot");
    assert_eq!(table(&mut v), vec![(id, SnapState::Kept)], "the snapshot is a restore point now");
    assert_eq!(v.snapshots().len(), 1);
    assert_eq!(log.verdicts(), vec![(Verdict::Admit as u8, 0)]);
    assert_eq!(journal(&mut v).len(), 1, "a repeat is not journalled again");
}

/// **Canary** `pkg-trial-canary`: the attempts are spent and the package stays.
#[test]
fn a_trial_that_never_confirms_is_rolled_back_to_the_snapshot() {
    let d = signed_device();
    let mut v = volume();
    // An earlier package, applied and confirmed: its program must survive.
    stage(&mut v, &other());
    run(&mut v, d, 0);
    run(&mut v, d, 0);
    let kept = apps(&mut v);
    assert_eq!(kept.keys().collect::<Vec<_>>(), vec!["OTHER.ELF"]);
    let new = stage(&mut v, &acme());
    let (_, a, _) = run(&mut v, d, 0);
    let trial = a.trial.expect("trial");
    assert_eq!(apps(&mut v).len(), 2);
    // One failed boot later it is still on probation: rows merge, nothing moves.
    let (t, a, log) = run(&mut v, d, 1);
    assert_eq!(a.packages, 2, "both packages are still applied");
    assert!(t.tasks().iter().any(|r| r.name.as_bytes() == b"ACME.ELF"));
    assert!(log.notes.iter().any(|n| n.contains("not confirmed yet")), "{:?}", log.notes);
    // The second one leaves the slot its last attempt (3): the boot that uses it has the package no more.
    let (t, a, log) = run(&mut v, d, 2);
    assert_eq!(a.packages, 1, "only the confirmed package is applied");
    assert!(t.tasks().iter().all(|r| r.name.as_bytes() != b"ACME.ELF"));
    assert_eq!(apps(&mut v), kept, "APPS/ is what the snapshot held");
    assert!(!staged(&mut v).contains(&new), "the trial's package is out of the staging directory");
    assert_eq!(table(&mut v).iter().filter(|(_, s)| *s == SnapState::Trial).count(), 0);
    assert!(!v.snapshots().iter().any(|s| s.id == trial), "the trial's snapshot is gone");
    let refused: Vec<u64> = log.records.iter().filter(|p| p.verdict == Verdict::Refuse as u8).map(|p| p.n[2] >> 24).collect();
    assert_eq!(refused, vec![20], "unconfirmed trial (step 20)");
    assert!(journal(&mut v).iter().any(|p| p.verdict == Verdict::Refuse as u8), "and the journal says so");
    assert!(v.check(true).unwrap().is_clean());
}

#[test]
fn a_new_package_waits_while_a_trial_is_on_probation() {
    let d = signed_device();
    let mut v = volume();
    stage(&mut v, &acme());
    run(&mut v, d, 0);
    stage(&mut v, &other());
    let (_, a, log) = run(&mut v, d, 1);
    assert_eq!((a.packages, a.trial), (1, None), "one trial at a time");
    assert!(!apps(&mut v).contains_key("OTHER.ELF"));
    assert!(log.notes.iter().any(|n| n.contains("waits for the trial")));
    // Once the boot is confirmed, the waiting one is applied.
    let (_, a, _) = run(&mut v, d, 0);
    assert_eq!(a.fresh.len(), 1);
    assert!(apps(&mut v).contains_key("OTHER.ELF"));
}

#[test]
fn the_kernels_check_refusing_the_merge_undoes_the_trial() {
    let d = signed_device();
    let mut v = volume();
    stage(&mut v, &other());
    run(&mut v, d, 0);
    run(&mut v, d, 0);
    let kept = apps(&mut v);
    let new = stage(&mut v, &acme());
    let (_, a, _) = run(&mut v, d, 0);
    assert_eq!(apps(&mut v).len(), 2);
    // The kernel's memory/deadline check refused the merged topology.
    let mut log = Log::default();
    undo(&mut v, &a, &boot(0), &mut log);
    assert_eq!(apps(&mut v), kept, "the new program is gone, the old one is untouched");
    assert!(!staged(&mut v).contains(&new));
    assert_eq!(log.records.len(), 1);
    assert_eq!(log.records[0].n[2] >> 24, 19, "boot admission (step 19)");
    assert!(table(&mut v).iter().all(|(_, s)| *s == SnapState::Kept));
    assert_eq!(v.snapshots().len(), 1, "only the old restore point is left");
    // An apply that began no trial has nothing to undo (and binds nothing).
    assert!(Applied::default().images.is_empty());
    let mut log = Log::default();
    undo(&mut v, &Applied::default(), &boot(0), &mut log);
    assert!(log.records.is_empty());
}

#[test]
fn a_removed_package_takes_its_program_with_it() {
    let d = signed_device();
    let mut v = volume();
    let a = stage(&mut v, &acme());
    stage(&mut v, &other());
    run(&mut v, d, 0);
    run(&mut v, d, 0);
    assert_eq!(apps(&mut v).len(), 2);
    let root = v.root();
    v.unlink(root, a.as_bytes()).unwrap();
    v.commit().unwrap();
    let (t, r, _) = run(&mut v, d, 0);
    assert_eq!(r.packages, 1);
    assert!(t.tasks().iter().all(|x| x.name.as_bytes() != b"ACME.ELF"));
    assert_eq!(apps(&mut v).keys().collect::<Vec<_>>(), vec!["OTHER.ELF"], "the stray program is removed");
}

/// Bytes of `a` where it first differs from `b`: on the medium only where `a`'s file is.
fn own_bytes<'a>(a: &'a [u8], b: &[u8]) -> &'a [u8] {
    let at = a.iter().zip(b).position(|(x, y)| x != y).expect("two packages");
    &a[at..at + 32]
}

/// A staged package the medium does not give is not a package that is gone: its programs stay, and nothing new is judged without it.
/// **Canary** `pkg-apply-unread-canary`: its program is removed as a stray.
#[test]
fn unread_package_keeps_its_programs() {
    let d = signed_device();
    let mut v = volume();
    stage(&mut v, &acme());
    stage(&mut v, &other());
    run(&mut v, d, 0);
    run(&mut v, d, 0);
    let before = apps(&mut v);
    assert_eq!(before.len(), 2);
    let mut third = Spec::acme();
    third.name = "acme-third".into();
    third.images = vec![("THIRD.ELF".into(), vec![7; 200])];
    third.rows = row("THIRD.ELF", "best_effort", 21, "{ kind = \"endpoint\", target = \"endpoint.acme\", perm = \"rw\" }");
    stage(&mut v, &build(&third, &author()));

    v.device_mut().fail_reads_of(own_bytes(&acme(), &other()));
    let (t, a, log) = run(&mut v, d, 0);
    assert_eq!((a.packages, a.trial), (1, None), "{:?}", log.notes);
    assert!(t.tasks().iter().any(|r| r.name.as_bytes() == b"OTHER.ELF"), "the one that reads is applied");
    assert_eq!(apps(&mut v), before, "no program went and none came");
    assert!(log.records.iter().any(|r| r.n[2] == Refusal::Boot(proto::BootWhy::Volume).code()), "it is on record");

    v.device_mut().bad.clear();
    let (_, a, _) = run(&mut v, d, 0);
    assert_eq!((a.packages, a.fresh.len()), (3, 1), "all three once the medium reads");
}

/// A volume that opens is not a volume with its packages: a formatted one has none, and one whose state does not read was never asked.
/// What the installer removed is not missed, once.
#[test]
fn fewer_packages_than_before_are_told() {
    let d = signed_device();
    let go = |v: &mut Volume<MemDev>, had, log_seen| apply(v, &mut topo(d), &Boot { had, log_seen, ..boot(0) }, &mut Log::default());
    let mut v = volume();
    stage(&mut v, &acme());
    let gone = stage(&mut v, &other());
    let a = go(&mut v, 0, 0);
    assert_eq!((a.packages, a.stock, a.log), (2, Stock::Whole, 2));
    let seen = a.log;
    assert_eq!(go(&mut v, 2, seen).stock, Stock::Whole);

    let root = v.root();
    v.unlink(root, gone.as_bytes()).unwrap();
    v.commit().unwrap();
    let a = go(&mut v, 2, seen);
    assert_eq!((a.packages, a.stock), (1, Stock::Fewer), "a file went and nothing says who took it");
    let mut rec = ProvenanceRecord::new(Rule::PackageInstall as u8, Verdict::Deny as u8, 1, [1, 0, 0]);
    rec.image_hash_prefix = 1;
    let e = v.lookup(root, proto::JOURNAL).unwrap();
    let end = v.stat(e.ino).unwrap().size;
    v.write(e.ino, end, &rec.to_bytes()).unwrap();
    v.commit().unwrap();
    let a = go(&mut v, 2, seen);
    assert_eq!((a.stock, a.log), (Stock::Whole, seen + 1), "removed by the installer");
    assert_eq!(go(&mut v, 2, seen + 1).stock, Stock::Fewer, "a removal explains one boot's difference");

    let a = go(&mut volume(), 2, seen);
    assert_eq!((a.packages, a.stock), (0, Stock::Fewer), "a blank volume in its place");
    assert_eq!(go(&mut volume(), 0, 0).stock, Stock::Whole, "blank, and nothing to miss");

    let e = v.lookup(root, proto::TABLE).unwrap();
    let mut bytes = vec![0u8; v.stat(e.ino).unwrap().size as usize];
    v.read(e.ino, 0, &mut bytes).unwrap();
    v.device_mut().fail_reads_of(&bytes);
    let a = go(&mut v, 1, seen);
    assert_eq!((a.packages, a.stock), (0, Stock::Unread));
}

/// Without the table an open trial would pass for a restore point.
/// Canary (by hand): `load_state` taking an unreadable table for none.
#[test]
fn unread_table_keeps_the_trial() {
    let d = signed_device();
    let mut v = volume();
    stage(&mut v, &acme());
    let (_, a, _) = run(&mut v, d, 0);
    let trial = a.trial.expect("a trial");
    let root = v.root();
    let e = v.lookup(root, proto::TABLE).unwrap();
    let mut bytes = vec![0u8; v.stat(e.ino).unwrap().size as usize];
    v.read(e.ino, 0, &mut bytes).unwrap();
    v.device_mut().fail_reads_of(&bytes);
    let (_, a, log) = run(&mut v, d, 4);
    assert_eq!((a.packages, a.trial), (0, None), "{:?}", log.notes);
    v.device_mut().bad.clear();
    assert_eq!(table(&mut v), vec![(trial, SnapState::Trial)], "still on trial");
    run(&mut v, d, 4);
    assert!(apps(&mut v).is_empty(), "and rolled back when its attempts are spent");
}

/// Canary (by hand): `read_supersede` taking an unreadable list for an empty one: the pair is not waited for.
#[test]
fn unread_upgrade_list_starts_nothing() {
    let d = signed_device();
    let mut v = volume();
    let (old, new) = (acme_at("1.0.0", 7), acme_at("1.3.0", 11));
    stage(&mut v, &old);
    run(&mut v, d, 0);
    run(&mut v, d, 0);
    let before = apps(&mut v);
    stage_upgrade(&mut v, &old, &new);
    let pair = [Package::parse(&old).unwrap().id(), Package::parse(&new).unwrap().id()].concat();
    v.device_mut().fail_reads_of(&pair);
    let (_, a, log) = run(&mut v, d, 0);
    assert_eq!((a.packages, a.trial), (1, None), "{:?}", log.notes);
    assert_eq!(apps(&mut v), before, "the old version runs");
    assert_eq!(staged(&mut v).len(), 2);
    v.device_mut().bad.clear();
    assert!(run(&mut v, d, 0).1.trial.is_some(), "the upgrade goes on once the list reads");
}

/// A new version whose head cannot be read is not one that is gone: the pair stands and the upgrade goes on later.
/// Canary (by hand): `staged_heads` answering that every head was read.
#[test]
fn unread_head_keeps_the_pair() {
    let d = signed_device();
    let mut v = volume();
    let (old, new) = (acme_at("1.0.0", 7), acme_at("1.3.0", 11));
    stage(&mut v, &old);
    run(&mut v, d, 0);
    run(&mut v, d, 0);
    let before = apps(&mut v);
    stage_upgrade(&mut v, &old, &new);
    v.device_mut().fail_reads_of(own_bytes(&new, &old));
    let (_, a, log) = run(&mut v, d, 0);
    assert_eq!((a.packages, a.trial), (1, None), "{:?}", log.notes);
    assert_eq!(apps(&mut v), before, "the old version runs");
    v.device_mut().bad.clear();
    let root = v.root();
    assert!(v.lookup(root, proto::SUPERSEDE).is_ok(), "the pair stands");
    let (t, a, log) = run(&mut v, d, 0);
    assert!(a.trial.is_some(), "{:?}", log.notes);
    assert_eq!(rows_named(&t, b"ACME.ELF"), 1, "the new version in place of the old");
}

/// Canary (by hand): deletion requests that cannot be read taken for none and cleared.
#[test]
fn unread_delete_requests_stand() {
    let d = signed_device();
    let mut v = volume();
    stage(&mut v, &acme());
    let first = run(&mut v, d, 0).1.trial.unwrap();
    run(&mut v, d, 0);
    assert_eq!(table(&mut v), vec![(first, SnapState::Kept)]);
    let root = v.root();
    let req = v.create(root, proto::DELETE_REQUESTS, Kind::File, 0o644).unwrap();
    // Ids nobody has make the bytes the file's alone.
    let body = [proto::request(first), proto::request(0x5EED_1234_ABCD_0077), proto::request(0x0BAD_CAFE_7788_9911)].concat();
    v.write(req, 0, &body).unwrap();
    v.commit().unwrap();
    v.device_mut().fail_reads_of(&body);
    let (_, a, log) = run(&mut v, d, 0);
    assert_eq!(a.packages, 1, "{:?}", log.notes);
    assert!(log.notes.iter().any(|n| n.contains("deletion requests")), "{:?}", log.notes);
    v.device_mut().bad.clear();
    assert_eq!(table(&mut v), vec![(first, SnapState::Kept)]);
    assert!(v.lookup(root, proto::DELETE_REQUESTS).is_ok(), "they stand");
    run(&mut v, d, 0);
    assert!(table(&mut v).is_empty(), "and are served once they read");
}

/// The upgrade cannot be applied and the old version's program is not what it was: the component is out this boot. That is on
/// record, its files stay, and the apply says so to the boot, which is not confirmed.
/// **Canary** `pkg-reinstate-silent-canary`: nothing says it.
#[test]
fn skipped_old_version_is_recorded() {
    let d = signed_device();
    let mut v = volume();
    let (old, mut bad) = (acme_at("1.0.0", 7), acme_at("1.3.0", 11));
    let last = bad.len() - 1;
    bad[last] ^= 1;
    stage(&mut v, &old);
    run(&mut v, d, 0);
    assert_eq!(run(&mut v, d, 0).1.skipped, 0);
    let root = v.root();
    let dir = v.lookup(root, proto::APPS_DIR).unwrap().ino;
    let ino = v.lookup(dir, b"ACME.ELF").unwrap().ino;
    v.write(ino, 10, &[0xEE; 4]).unwrap();
    v.commit().unwrap();
    let before = apps(&mut v);
    stage_upgrade(&mut v, &old, &bad);
    let (_, a, log) = run(&mut v, d, 0);
    assert_eq!((a.packages, a.skipped), (0, 1), "{:?}", log.notes);
    let id = azos_pkg::receipt::id_prefix(&Package::parse(&old).unwrap().id());
    let why = Refusal::Boot(proto::BootWhy::Volume).code();
    assert_eq!(log.records.iter().filter(|r| r.image_hash_prefix == id && r.n[2] == why).count(), 1, "on record once");
    assert_eq!(apps(&mut v), before, "its files are not strays");
    let (_, a, log) = run(&mut v, d, 0);
    assert_eq!((a.packages, a.skipped), (1, 0), "the next boot writes it again: {:?}", log.notes);
}

/// Canary (by hand): an unreadable index taken for no index: the package is not held.
#[test]
fn unread_index_holds_its_packages() {
    let d = signed_device();
    let mut v = volume();
    stage(&mut v, &acme());
    let index = floor_index(None, &author());
    put_index(&mut v, &index);
    let floors = |v: &mut Volume<MemDev>| floors_of(&apply(v, &mut topo(d), &enforcing(), &mut Log::default()));
    assert_eq!(floors(&mut v), [("ACME.ELF".to_string(), false)], "the index names no floor");
    v.device_mut().fail_reads_of(&index[index.len() - 32..]);
    assert_eq!(floors(&mut v), [("ACME.ELF".to_string(), true)], "no one can say");
}

#[test]
fn a_program_changed_on_the_volume_is_written_back() {
    let d = signed_device();
    let mut v = volume();
    stage(&mut v, &acme());
    run(&mut v, d, 0);
    run(&mut v, d, 0);
    let root = v.root();
    let dir = v.lookup(root, proto::APPS_DIR).unwrap().ino;
    let ino = v.lookup(dir, b"ACME.ELF").unwrap().ino;
    v.write(ino, 10, &[0xEE; 4]).unwrap();
    v.commit().unwrap();
    let (_, a, _) = run(&mut v, d, 0);
    assert_eq!(a.fresh.len(), 1, "what runs is what was signed, not what a writer left");
    assert_eq!(apps(&mut v)["ACME.ELF"], Spec::acme().images[0].1);
}

#[test]
fn snapshots_the_installer_asked_to_drop_are_dropped_but_never_the_trial() {
    let d = signed_device();
    let mut v = volume();
    stage(&mut v, &acme());
    let (_, a, _) = run(&mut v, d, 0);
    let first = a.trial.unwrap();
    run(&mut v, d, 0); // confirmed: a restore point
    stage(&mut v, &other());
    let (_, a, _) = run(&mut v, d, 0);
    let second = a.trial.unwrap();
    assert_eq!(table(&mut v), vec![(first, SnapState::Kept), (second, SnapState::Trial)]);
    // The installer asks for both.
    let root = v.root();
    let req = v.create(root, proto::DELETE_REQUESTS, Kind::File, 0o644).unwrap();
    let mut b = Vec::new();
    b.extend_from_slice(&proto::request(first));
    b.extend_from_slice(&proto::request(second));
    b.extend_from_slice(&proto::request(999));
    v.write(req, 0, &b).unwrap();
    v.commit().unwrap();
    run(&mut v, d, 1);
    assert_eq!(table(&mut v), vec![(second, SnapState::Trial)], "the restore point went, the trial stayed");
    assert!(v.snapshots().iter().all(|s| s.id == second));
    assert!(v.lookup(root, proto::DELETE_REQUESTS).is_err(), "the requests are consumed");
    assert!(v.check(true).unwrap().is_clean());
}

#[test]
fn a_new_package_is_not_applied_when_the_snapshots_are_all_taken() {
    let d = signed_device();
    let mut v = volume();
    for _ in 0..proto::SNAP_MAX {
        v.snapshot_create(proto::SNAPSHOT_LABEL).unwrap();
    }
    stage(&mut v, &acme());
    let before = topo(d).tasks_len();
    let (t, a, log) = run(&mut v, d, 0);
    assert_eq!((a.packages, t.tasks_len(), a.trial), (0, before, None), "the rows are not merged without the programs");
    assert!(apps(&mut v).is_empty());
    assert_eq!(log.records[0].n[2] >> 24, 21, "volume (step 21)");
}

/// The atomicity of an apply: at every device write of it, with the writes
/// since the last flush lost, whole or torn, the volume that comes back is
/// either as it was before (staged package, no program, no trial) or holds the
/// whole apply (program, trial in the table, the journal record), never a
/// program without its trial. And the boot after the cut applies it either way.
#[test]
fn power_cut_at_any_device_write_of_an_apply_leaves_the_old_volume_or_the_whole_apply() {
    let d = signed_device();
    let mut v = volume();
    stage(&mut v, &acme());
    let base = v.device().img.clone();
    v.device_mut().log.clear();
    let (_, a, _) = run(&mut v, d, 0);
    assert!(a.trial.is_some());
    let log = v.device().log.clone();
    assert!(log.len() > 8, "the apply wrote something to cut ({})", log.len());
    let want = Spec::acme().images[0].1.clone();
    let fates: [(&str, &dyn Fn(usize) -> Fate); 3] =
        [("lost", &|_| Fate::Lost), ("whole", &|_| Fate::Whole), ("torn", &|i| if i % 2 == 0 { Fate::Torn(3) } else { Fate::Lost })];
    let (mut old, mut new) = (0, 0);
    for cut in 0..=log.len() {
        for (fname, fate) in &fates {
            let img = crash_image(&base, &log, cut, *fate);
            let mut w = Volume::mount(MemDev::from_image(img)).unwrap_or_else(|e| panic!("cut {cut} {fname}: mount {e:?}"));
            let programs = apps(&mut w);
            let t = table(&mut w);
            match (programs.len(), t.len()) {
                (0, 0) => old += 1,
                (1, 1) => {
                    assert_eq!(programs["ACME.ELF"], want, "cut {cut} {fname}: the program is whole");
                    assert_eq!(t[0].1, SnapState::Trial);
                    assert_eq!(journal(&mut w).len(), 1, "cut {cut} {fname}: and its record with it");
                    new += 1;
                }
                (p, s) => panic!("cut {cut} {fname}: {p} program(s) and {s} snapshot(s) in the table: a half apply"),
            }
            assert!(w.check(true).unwrap().is_clean(), "cut {cut} {fname}: the volume checks");
            // The next boot finishes the job from whichever state came back.
            let (t, a, _) = run(&mut w, d, 0);
            assert_eq!(a.packages, 1, "cut {cut} {fname}: the package is applied after the cut");
            assert!(t.tasks().iter().any(|r| r.name.as_bytes() == b"ACME.ELF"));
            assert_eq!(apps(&mut w)["ACME.ELF"], want);
        }
    }
    assert!(old > 0 && new > 0, "the sweep saw both sides ({old} old, {new} new)");
}

#[test]
fn the_table_round_trips_and_a_file_that_is_not_one_is_refused() {
    let snaps = [
        proto::SnapRec::new(3, 100, 2, SnapState::Kept, b"pkg-apply"),
        proto::SnapRec::new(9, 200, 0, SnapState::Trial, b"pkg-apply"),
    ];
    let ids = [[1u8; 32], [2u8; 32]];
    let mut buf = vec![0u8; proto::TABLE_MAX];
    let n = proto::encode_table(&snaps, &ids, &mut buf).unwrap();
    let t = proto::Table::parse(&buf[..n]).unwrap();
    assert_eq!(t.snaps().collect::<Vec<_>>(), snaps);
    assert_eq!(t.ids().collect::<Vec<_>>(), ids);
    assert_eq!(t.trial().map(|s| s.id), Some(9));
    for cut in [0, 7, 15, n - 1] {
        assert!(proto::Table::parse(&buf[..cut]).is_err(), "truncated at {cut}");
    }
    let mut bad_state = buf[..n].to_vec();
    bad_state[16 + 20] = 9;
    assert_eq!(proto::Table::parse(&bad_state).err(), Some(proto::TableError::Record));
    let mut magic = buf[..n].to_vec();
    magic[0] ^= 1;
    assert_eq!(proto::Table::parse(&magic).err(), Some(proto::TableError::Format));
}

#[test]
fn the_installers_retention_keeps_the_newest_restore_points_and_never_the_trial() {
    let snaps: Vec<_> = (1..=6u64)
        .map(|i| proto::SnapRec::new(i, i * 10, 0, if i == 6 { SnapState::Trial } else { SnapState::Kept }, b"pkg-apply"))
        .collect();
    let mut buf = vec![0u8; proto::TABLE_MAX];
    let n = proto::encode_table(&snaps, &[], &mut buf).unwrap();
    let t = proto::Table::parse(&buf[..n]).unwrap();
    assert_eq!(proto::excess(&t, 3, &[]).collect::<Vec<_>>(), vec![1, 2], "five restore points, three kept");
    assert_eq!(proto::excess(&t, 5, &[]).count(), 0);
    assert_eq!(proto::excess(&t, 0, &[]).collect::<Vec<_>>(), vec![1, 2, 3, 4, 5], "the trial is never offered");
    // Ones already asked for count as gone.
    let asked = proto::request(1);
    assert_eq!(proto::excess(&t, 3, &asked).collect::<Vec<_>>(), vec![2], "four live, three kept");
}

/// **Canary** `pkg-trial-canary`.
#[test]
fn the_trial_rule_is_the_ab_rule() {
    use proto::{trial_next, Next};
    assert_eq!(trial_next(0, 0, 3, 4, 5), Next::Confirm);
    assert_eq!(trial_next(5, 0, 3, 4, 5), Next::Confirm, "a later good boot confirms");
    assert_eq!(trial_next(0, 1, 3, 4, 4), Next::Wait);
    assert_eq!(trial_next(0, 2, 3, 4, 4), Next::RollBack);
    assert_eq!(trial_next(2, 2, 3, 4, 4), Next::Wait, "an orderly reboot spends nothing");
    assert_eq!(trial_next(2, 3, 3, 4, 4), Next::RollBack);
}

/// A package that fails its boots is out before the machine is in safe mode: the counter of the boot that takes it out
/// (`prior + 1`) is not past the slot's attempts (`ota_boot_exhausted`), so that boot runs and can be confirmed.
#[test]
fn failed_trial_leaves_an_attempt() {
    use proto::{trial_next, Next};
    for max in 2..=8u32 {
        for base in 0..max - 1 {
            let ends = (base + 1..=max + 1).find(|&prior| trial_next(base, prior, max, 0, 0) == Next::RollBack).expect("it ends");
            assert!(ends + 1 <= max, "{max} attempts, begun at {base}: rolled back at {ends}, in safe mode");
        }
    }
}

/// A trial begun in safe mode, and then a kernel whose count starts at 0: the package may not spend the new kernel's last attempt.
#[test]
fn restarted_count_ends_the_trial() {
    use proto::{trial_next, Next};
    for base in 3..=6 {
        let told: Vec<Next> = (0..3).map(|prior| trial_next(base, prior, 3, 0, 0)).collect();
        assert_eq!(told, vec![Next::Wait, Next::Wait, Next::RollBack], "begun at {base}");
    }
}

/// A new package takes no boot of a slot that already failed one, nor of one in safe mode: it waits, staged, and is told.
#[test]
fn trial_waits_for_confirmed_boot() {
    let d = signed_device();
    let mut v = volume();
    let name = stage(&mut v, &acme());
    for prior in 1..=4 {
        let (t, a, log) = run(&mut v, d, prior);
        assert_eq!((a.packages, a.trial, a.fresh.len()), (0, None, 0), "{prior} failed boot(s): {:?}", log.notes);
        assert_eq!(rows_named(&t, b"ACME.ELF"), 0);
        assert!(log.notes.iter().any(|n| n.contains("applied at the first start after a confirmed boot")), "{:?}", log.notes);
        assert!(apps(&mut v).is_empty() && v.snapshots().is_empty());
        assert_eq!(staged(&mut v), vec![name.clone()], "it is still there");
    }
    assert!(run(&mut v, d, 0).1.trial.is_some());
    assert_eq!(run(&mut v, d, 1).1.packages, 1, "its second boot");
    assert_eq!(run(&mut v, d, 2).1.packages, 0, "and no third one");
}

/// An upgrade that waits for a confirmed boot leaves the old version running.
#[test]
fn waiting_upgrade_keeps_old_version() {
    let d = signed_device();
    let mut v = volume();
    let (old, new) = (acme_at("1.0.0", 7), acme_at("1.3.0", 11));
    stage(&mut v, &old);
    run(&mut v, d, 0);
    run(&mut v, d, 0);
    let before = apps(&mut v);
    stage_upgrade(&mut v, &old, &new);
    let (t, a, log) = run(&mut v, d, 1);
    assert_eq!((a.packages, a.trial, a.skipped), (1, None, 0), "{:?}", log.notes);
    assert_eq!(rows_named(&t, b"ACME.ELF"), 1);
    assert_eq!(apps(&mut v), before);
    assert!(run(&mut v, d, 0).1.trial.is_some(), "the upgrade goes on");
}

/// A rollback the volume fails is on record, by package, and is tried again.
#[test]
fn failed_rollback_is_recorded() {
    let d = signed_device();
    let mut v = volume();
    let (package, unlike) = (acme(), other());
    stage(&mut v, &package);
    run(&mut v, d, 0);
    v.device_mut().fail_reads_of(own_bytes(&package, &unlike));
    let (_, _, log) = run(&mut v, d, 2);
    let id = azos_pkg::receipt::id_prefix(&Package::parse(&package).unwrap().id());
    let of_it: Vec<u64> = log.records.iter().filter(|p| p.verdict == Verdict::Refuse as u8 && p.image_hash_prefix == id).map(|p| p.n[2]).collect();
    assert_eq!(of_it, vec![azos_pkg::Refusal::Boot(proto::BootWhy::NotUndone).code()], "{:?}", log.notes);
    v.device_mut().bad.clear();
    assert!(table(&mut v).iter().any(|(_, s)| *s == SnapState::Trial), "the trial stays");
    run(&mut v, d, 3);
    assert!(apps(&mut v).is_empty() && staged(&mut v).is_empty(), "and the next boot ends it");
}

// ── launch grants: a package row that starts ──────────────────────

#[expect(dead_code, reason = "the fixture checks composition without starting the service")]
#[path = "../../../../userspace/services/compmgr/src/tree.rs"]
mod tree;

use azos_abi::cap::{CapKind, CapPerms};
use azos_topology::builder::{manager_starts, MANAGER_CAPS_MAX, TASK_COMPMGR_IMAGE};
use azos_topology::MaybeStr;

/// A package whose one row, `START.ELF`, says `start = true`.
fn starting() -> Vec<u8> {
    let mut s = Spec::acme();
    s.name = "acme-start".into();
    s.images = vec![("START.ELF".into(), (0..400u32).map(|i| (i * 5) as u8).collect())];
    s.rows = "[task.START.ELF]\nclass = \"best_effort\"\npriority = 20\nmem_pages = 32\nstart = true\n\
              caps = [\n    { kind = \"endpoint\", target = \"endpoint.acme\", perm = \"rw\" },\n]\n"
        .into();
    build(&s, &author())
}

/// The component manager's grants, as (kind, permission bits, target, transfer).
fn manager_caps(t: &Topology<'static>) -> Vec<(CapKind, u8, String, bool)> {
    let row = t.find_task(&MaybeStr::from_bytes(TASK_COMPMGR_IMAGE)).expect("the fixture topology has the component manager's row");
    t.caps_of(row).iter().map(|c| (c.kind, c.perms.bits(), c.target.as_str().to_string(), c.transfer)).collect()
}

fn launch_grants(t: &Topology<'static>, image: &str) -> usize {
    manager_caps(t).iter().filter(|c| c.0 == CapKind::Node && c.1 == CapPerms::EXEC.bits() && c.2 == image).count()
}

/// The records that are launch grants.
fn grant_records(log: &Log) -> Vec<&ProvenanceRecord> {
    log.records.iter().filter(|p| p.n[2] & pkg_apply::LAUNCH_GRANT != 0).collect()
}

/// **Canary** `pkg-launch-grant-canary`: the apply leaves the grant out, and
/// the manager's row is as the signed topology had it.
#[test]
fn a_merged_row_that_starts_gets_a_launch_grant_on_exactly_that_row() {
    let d = signed_device();
    let mut v = volume();
    stage(&mut v, &starting());
    let before = manager_caps(&topo(d));
    let (t, a, log) = run(&mut v, d, 0);
    assert_eq!((a.rows, a.packages), (1, 1));
    let row = &t.tasks()[a.first_row];
    assert!(manager_starts(row), "the row starts and the manager is the one to start it");
    let after = manager_caps(&t);
    assert_eq!(after[..before.len()], before[..], "the grants the signed topology gave are untouched, in order");
    assert_eq!(
        after[before.len()..],
        [(CapKind::Node, CapPerms::EXEC.bits(), "START.ELF".to_string(), false)],
        "one grant: EXEC on the row's name, not transferable"
    );
    assert_eq!(launch_grants(&t, "START.ELF"), 1);
    // The decision: the install, then the grant of the row.
    assert_eq!(log.records.len(), 2);
    let g = grant_records(&log);
    assert_eq!(g.len(), 1);
    assert_eq!((g[0].rule, g[0].verdict), (Rule::PackageInstall as u8, Verdict::Admit as u8));
    assert_eq!((g[0].subject, g[0].topology_row_id), (a.first_row as u32 + 1, a.first_row as u32 + 1));
    assert_eq!(g[0].n[2], pkg_apply::LAUNCH_GRANT, "granted: no denial code");
    assert_eq!(g[0].image_hash_prefix, u64::from_be_bytes(a.images[0].sha256[..8].try_into().unwrap()));
    // The manager's row is the only one whose grants changed.
    assert!(t.tasks().iter().all(|r| r.name.as_bytes() == TASK_COMPMGR_IMAGE || r.name.as_bytes() == b"START.ELF" || {
        let was = topo(d);
        let same = was.find_task(&r.name).map(|o| was.caps_of(o).len() == t.caps_of(r).len());
        same == Some(true)
    }));
}

/// The kernel's check at `SYS_SPAWN_EX`, over what the topology gives the
/// manager: a launch grant with `EXEC` on the image's name.
struct Manager<'t> {
    topo: &'t Topology<'static>,
    spawned: Vec<(String, String)>,
    refused: Vec<String>,
}

impl tree::Host for Manager<'_> {
    fn spawn(&mut self, dir: &[u8], image: &[u8]) -> Result<u32, i32> {
        let name = String::from_utf8(image.to_vec()).unwrap();
        if launch_grants(self.topo, &name) == 0 {
            self.refused.push(name);
            return Err(-13);
        }
        self.spawned.push((name, String::from_utf8(dir.to_vec()).unwrap()));
        Ok(100 + self.spawned.len() as u32)
    }
    fn stop(&mut self, _: u32) {}
    fn now_ns(&mut self) -> u64 {
        10_000_000_000
    }
    fn record(&mut self, _: &tree::Event<'_>) {}
    fn contract(&mut self, _: &[u8]) -> Option<azos_idl::OnFailure> {
        None
    }
}

/// The plan the `inspect.components` view gives the manager: the rows it
/// starts, in row order, the ones a package brought with their directory.
fn plan(t: &Topology<'static>, first_package_row: usize) -> Vec<tree::Row<'static>> {
    t.tasks()
        .iter()
        .enumerate()
        .filter(|(_, r)| manager_starts(r))
        .map(|(i, r)| tree::Row {
            image: r.name.as_bytes(),
            restart: b"on-failure",
            serves: b"-",
            needs: b"-",
            dir: if i >= first_package_row { b"/pkg/APPS" } else { b"" },
            path: b"",
            lazy: r.lazy,
            deferred: r.install == azos_topology::types::InstallMode::Deferred,
            unneeded: false,
        })
        .collect()
}

fn start_all<'a>(t: &'a Topology<'static>, first_package_row: usize) -> Manager<'a> {
    let mut m = Manager { topo: t, spawned: Vec::new(), refused: Vec::new() };
    let mut tree = tree::Tree::new(tree::Intensity { burst: 3, interval_ns: 300_000_000_000, cooldown_ns: 1_000_000_000 });
    tree.load(&plan(t, first_package_row), true, &mut m);
    tree.start_all(&mut m);
    m
}

/// **Canary** `pkg-launch-grant-canary`: without the grant the manager's spawn
/// of the merged row is refused (the boot bug), and the rows of the signed
/// topology still start.
#[test]
fn the_manager_starts_a_merged_row_from_the_package_directory_like_a_static_one() {
    let d = signed_device();
    let mut v = volume();
    stage(&mut v, &starting());
    let (t, a, _) = run(&mut v, d, 0);
    let m = start_all(&t, a.first_row);
    assert!(m.refused.is_empty(), "no spawn refused: {:?}", m.refused);
    assert!(m.spawned.contains(&("START.ELF".to_string(), "/pkg/APPS".to_string())), "{:?}", m.spawned);
    let statics = topo(d).tasks().iter().filter(|r| manager_starts(r)).count();
    assert_eq!(m.spawned.len(), statics + 1, "every static row started, and the package's");
}

/// A package refused at the repeated checks has no row, so no grant and no
/// start; a row that does not say `start` is not granted either.
#[test]
fn a_row_that_failed_admission_or_does_not_start_gets_no_grant() {
    let d = signed_device();
    // Refused: one bit of the signature.
    let mut v = volume();
    let mut forged = starting();
    forged[HEADER_LEN + 32 + 5] ^= 1;
    stage(&mut v, &forged);
    let before = manager_caps(&topo(d));
    let (t, a, log) = run(&mut v, d, 0);
    assert_eq!((a.rows, a.packages), (0, 0));
    assert_eq!(manager_caps(&t), before, "the manager's row is as the signed topology had it");
    assert!(grant_records(&log).is_empty());
    assert_eq!((log.records.len(), log.records[0].verdict), (1, Verdict::Refuse as u8), "refused, with its receipt");
    let m = start_all(&t, a.first_row);
    assert!(!m.spawned.iter().any(|s| s.0 == "START.ELF") && m.refused.is_empty());
    // Refused: asks for more than the signer's ceiling.
    let mut v = volume();
    let mut s = Spec::acme();
    s.images = vec![("START.ELF".into(), vec![7; 64])];
    s.rows = "[task.START.ELF]\nclass = \"best_effort\"\npriority = 20\nmem_pages = 32\nstart = true\n\
              caps = [\n    { kind = \"endpoint\", target = \"endpoint.power\", perm = \"rw\" },\n]\n"
        .into();
    stage(&mut v, &build(&s, &author()));
    let (t, _, log) = run(&mut v, d, 0);
    assert_eq!(launch_grants(&t, "START.ELF"), 0);
    assert!(grant_records(&log).is_empty() && log.records.iter().all(|p| p.verdict == Verdict::Refuse as u8));
    // Admitted, but it does not start at boot: nothing to grant.
    let mut v = volume();
    stage(&mut v, &acme());
    let (t, a, log) = run(&mut v, d, 0);
    assert_eq!(a.rows, 1);
    assert_eq!(manager_caps(&t), before);
    assert!(grant_records(&log).is_empty());
}

/// **Canary** `pkg-launch-grant-canary`: the boot after the apply merges the
/// same rows from the staged package (the trial's, no new write) and the grant
/// is made again: the candidate is rebuilt from the signed texts every boot.
#[test]
fn the_grant_is_made_at_every_boot_the_row_is_merged() {
    let d = signed_device();
    let mut v = volume();
    stage(&mut v, &starting());
    let (_, first, _) = run(&mut v, d, 0);
    assert_eq!(first.fresh.len(), 1);
    let (t, again, log) = run(&mut v, d, 0);
    assert!(again.fresh.is_empty() && again.packages == 1, "the staged package is merged, not written again");
    assert_eq!(launch_grants(&t, "START.ELF"), 1);
    assert_eq!(grant_records(&log).len(), 1);
}

/// The manager keeps `MANAGER_CAPS_MAX - 1` components; a row past its table
/// is not started by it, so it is not granted, and the record says so.
#[test]
fn a_row_past_the_managers_table_is_denied_with_a_record() {
    let d = signed_device();
    let mut v = volume();
    stage(&mut v, &starting());
    let mut t = topo(d);
    let have = t.tasks().iter().filter(|r| manager_starts(r)).count();
    for i in 0..(MANAGER_CAPS_MAX - 1).saturating_sub(have) {
        let name = Box::leak(format!("FILL{i}.ELF").into_boxed_str());
        t.push_task(MaybeStr::from_bytes(name.as_bytes()), MaybeStr::from_bytes(b"best_effort"), 20, &[]).unwrap();
        assert!(t.set_last_task_start(true));
    }
    let before = manager_caps(&t);
    let mut log = Log::default();
    let a = apply(&mut v, &mut t, &boot(0), &mut log);
    assert_eq!(a.rows, 1);
    assert_eq!(manager_caps(&t), before, "no grant");
    let g = grant_records(&log);
    assert_eq!(g.len(), 1);
    assert_eq!((g[0].verdict, g[0].n[2]), (Verdict::Deny as u8, pkg_apply::LAUNCH_GRANT | pkg_apply::GrantDenied::PastTable as u64));
}

/// Without a component manager row nobody would start the row: denied.
#[test]
fn a_topology_without_a_manager_denies_the_grant() {
    let d = signed_device();
    let mut v = volume();
    stage(&mut v, &starting());
    let mut t = Box::new(Topology::empty());
    let sched: &'static str = Box::leak(d.sched.replace("COMPMGR.ELF", "COMPMGX.ELF").into_boxed_str());
    let caps: &'static str = Box::leak(d.caps.replace("COMPMGR.ELF", "COMPMGX.ELF").into_boxed_str());
    azos_topology::parse_sched(sched.as_bytes(), &mut t).unwrap();
    azos_topology::parse_caps(caps.as_bytes(), &mut t).unwrap();
    let mut log = Log::default();
    let a = apply(&mut v, &mut t, &boot(0), &mut log);
    assert_eq!(a.rows, 1);
    let g = grant_records(&log);
    assert_eq!(g.len(), 1);
    assert_eq!((g[0].verdict, g[0].n[2]), (Verdict::Deny as u8, pkg_apply::LAUNCH_GRANT | pkg_apply::GrantDenied::NoManager as u64));
}

/// The kernel interns a bounded number of image names for launch grants: a
/// row whose name would be one too many is denied, not granted a capability
/// that cannot be minted.
#[test]
fn a_row_whose_name_the_launch_table_cannot_intern_is_denied() {
    let d = signed_device();
    let mut v = volume();
    stage(&mut v, &starting());
    let mut t = topo(d);
    let named = |t: &Topology<'static>| {
        let mut n: Vec<Vec<u8>> = Vec::new();
        for r in t.tasks() {
            for c in t.caps_of(r).iter().filter(|c| c.kind == CapKind::Node && !c.target.as_bytes().starts_with(b"/")) {
                if !n.contains(&c.target.as_bytes().to_vec()) {
                    n.push(c.target.as_bytes().to_vec());
                }
            }
        }
        n.len()
    };
    let mut i = 0;
    while named(&t) < pkg_apply::LAUNCH_NAMES_MAX {
        let name: &'static str = Box::leak(format!("NAME{i}.ELF").into_boxed_str());
        let grant = azos_topology::CapSpec { kind: CapKind::Node, perms: CapPerms::EXEC, target: MaybeStr::from_bytes(name.as_bytes()), transfer: false, actuator: false, ops: 0 };
        t.push_task(MaybeStr::from_bytes(format!("HOLD{i}.ELF").leak().as_bytes()), MaybeStr::from_bytes(b"best_effort"), 20, &[grant]).unwrap();
        i += 1;
    }
    let before = manager_caps(&t);
    let mut log = Log::default();
    apply(&mut v, &mut t, &boot(0), &mut log);
    assert_eq!(manager_caps(&t), before);
    let g = grant_records(&log);
    assert_eq!((g.len(), g[0].verdict, g[0].n[2]), (1, Verdict::Deny as u8, pkg_apply::LAUNCH_GRANT | pkg_apply::GrantDenied::NamesFull as u64));
}

/// A package grant takes no slot of the table of image names: a topology that
/// grants `MAX_LAUNCH_PACKAGES` packages and one name short of the table still
/// gives the started row its launch grant.
///
/// **Canary.** Count every non-tree `node` target in `grant_launches`: the
/// grant is denied (`NamesFull`).
#[test]
fn package_grants_do_not_count_against_the_image_names() {
    let d = signed_device();
    let mut v = volume();
    stage(&mut v, &starting());
    let mut t = topo(d);
    let names = |t: &Topology<'static>| {
        let mut n: Vec<Vec<u8>> = Vec::new();
        for r in t.tasks() {
            for c in t.caps_of(r).iter().filter(|c| c.kind == CapKind::Node && !c.target.as_bytes().starts_with(b"/") && !c.target.as_bytes().starts_with(b"pkg.")) {
                if !n.contains(&c.target.as_bytes().to_vec()) {
                    n.push(c.target.as_bytes().to_vec());
                }
            }
        }
        n.len()
    };
    let mut i = 0;
    while names(&t) < pkg_apply::LAUNCH_NAMES_MAX - 1 {
        let name: &'static str = Box::leak(format!("NAME{i}.ELF").into_boxed_str());
        let grant = azos_topology::CapSpec { kind: CapKind::Node, perms: CapPerms::EXEC, target: MaybeStr::from_bytes(name.as_bytes()), transfer: false, actuator: false, ops: 0 };
        t.push_task(MaybeStr::from_bytes(format!("HOLD{i}.ELF").leak().as_bytes()), MaybeStr::from_bytes(b"best_effort"), 20, &[grant]).unwrap();
        i += 1;
    }
    for i in 0..8 {
        let target: &'static str = Box::leak(format!("pkg.{:064x}", i + 1).into_boxed_str());
        let grant = azos_topology::CapSpec { kind: CapKind::Node, perms: CapPerms::EXEC, target: MaybeStr::from_bytes(target.as_bytes()), transfer: false, actuator: false, ops: 0 };
        t.push_task(MaybeStr::from_bytes(format!("PKGH{i}.ELF").leak().as_bytes()), MaybeStr::from_bytes(b"best_effort"), 20, &[grant]).unwrap();
    }
    let mut log = Log::default();
    apply(&mut v, &mut t, &boot(0), &mut log);
    assert_eq!(launch_grants(&t, "START.ELF"), 1);
    let g = grant_records(&log);
    assert_eq!((g.len(), g[0].verdict), (1, Verdict::Admit as u8));
}

/// `Topology::extend_task_caps`: a row that is not the last keeps its grants
/// in order and gains the new ones; the last row grows in place; a bad request
/// changes nothing.
#[test]
fn extending_the_grants_of_a_row_keeps_its_grants_and_the_others() {
    let g = |t: &'static [u8]| azos_topology::CapSpec { kind: CapKind::Node, perms: CapPerms::EXEC, target: MaybeStr::from_bytes(t), transfer: false, actuator: false, ops: 0 };
    let mut t = Box::new(Topology::empty());
    let push = |t: &mut Topology<'static>, n: &'static [u8], caps: &[azos_topology::CapSpec<'static>]| {
        t.push_task(MaybeStr::from_bytes(n), MaybeStr::from_bytes(b"best_effort"), 20, caps).unwrap();
    };
    push(&mut t, b"A.ELF", &[g(b"X.ELF"), g(b"Y.ELF")]);
    push(&mut t, b"B.ELF", &[g(b"Z.ELF")]);
    let a = MaybeStr::from_bytes(b"A.ELF");
    let b = MaybeStr::from_bytes(b"B.ELF");
    let targets = |t: &Topology<'static>, n: &MaybeStr<'static>| -> Vec<String> {
        t.caps_of(t.find_task(n).unwrap()).iter().map(|c| c.target.as_str().to_string()).collect()
    };
    assert!(t.extend_task_caps(&a, &[g(b"P.ELF"), g(b"Q.ELF")]), "not the last row: moved");
    assert_eq!(targets(&t, &a), ["X.ELF", "Y.ELF", "P.ELF", "Q.ELF"]);
    assert_eq!(targets(&t, &b), ["Z.ELF"], "the other row's grants are where they were");
    assert!(t.extend_task_caps(&a, &[g(b"R.ELF")]), "now the last grants of the pool: grown in place");
    assert_eq!(targets(&t, &a), ["X.ELF", "Y.ELF", "P.ELF", "Q.ELF", "R.ELF"]);
    assert_eq!(targets(&t, &b), ["Z.ELF"]);
    let null = azos_topology::CapSpec { kind: CapKind::Null, ..g(b"N.ELF") };
    assert!(!t.extend_task_caps(&a, &[null]) && !t.extend_task_caps(&MaybeStr::from_bytes(b"NONE.ELF"), &[g(b"P.ELF")]));
    assert_eq!(targets(&t, &a).len(), 5);
}

// ── security floors ───────────────────────────────────────────────

/// What pkgd leaves beside the packages: the verified index of the author, in its slot in the volume root.
fn put_index(v: &mut Volume<MemDev>, bytes: &[u8]) {
    let root = v.root();
    let name = azos_pkg::index::slot_name(&key_id(SigAlg::Ed25519 as u16, author().verifying_key().as_bytes()));
    let ino = match v.lookup(root, &name) {
        Ok(e) => {
            v.truncate(e.ino, 0).unwrap();
            e.ino
        }
        Err(_) => v.create(root, &name, Kind::File, 0o644).expect("create"),
    };
    assert_eq!(v.write(ino, 0, bytes).expect("write"), bytes.len());
    v.commit().expect("commit");
}

fn drop_index(v: &mut Volume<MemDev>) {
    let root = v.root();
    let name = azos_pkg::index::slot_name(&key_id(SigAlg::Ed25519 as u16, author().verifying_key().as_bytes()));
    v.unlink(root, &name).unwrap();
    v.commit().unwrap();
}

/// The device's memory of the indexes: the real store over a tail in RAM.
type MemMarks = azos_pkg::index::MarkStore<&'static RamTail>;

fn mem_marks() -> &'static MemMarks {
    mem_marks_with(5)
}

fn mem_marks_with(quota: usize) -> &'static MemMarks {
    mem_marks_on(Box::leak(Box::new(RamTail::new(4))), quota)
}

fn mem_marks_on(tail: &'static RamTail, quota: usize) -> &'static MemMarks {
    Box::leak(Box::new(MemMarks::load(tail, 2, quota)))
}

fn enforcing() -> Boot<'static> {
    Boot { sec_floor_enforce: true, ..boot(0) }
}

fn enforcing_with(marks: &'static MemMarks) -> Boot<'static> {
    Boot { sec_floor_enforce: true, marks, ..boot(0) }
}

fn floor_index(floor: Option<&str>, key: &SigningKey) -> Vec<u8> {
    floor_index_at(4, floor, key)
}

fn floor_index_at(serial: u32, floor: Option<&str>, key: &SigningKey) -> Vec<u8> {
    // The index lists a newer build of the package, with `floor` as its floor.
    let mut s = Spec::acme();
    s.version = "1.9.0".into();
    build_index(&index_body(serial, &[Offer::of(&build(&s, &author()), "ACME190.PKG", floor)]), key)
}

fn floors_of(a: &Applied) -> Vec<(String, bool)> {
    a.images.iter().map(|i| (String::from_utf8(i.name.clone()).unwrap(), i.below_floor)).collect()
}

/// A package installed below the floor the stored, verified index names is
/// applied (its rows join, its programs are written) and marked: the exec check
/// does the refusing. At or above the floor, it is not marked.
///
/// **Canary** `pkg-floor-canary`: the package below the floor is not marked.
#[test]
fn a_package_below_its_floor_is_marked_when_the_policy_enforces_floors() {
    let d = signed_device();
    for (floor, marked) in [("1.3.0", true), ("1.2.0", false), ("1.1.9", false)] {
        let mut v = volume();
        stage(&mut v, &acme());
        put_index(&mut v, &floor_index(Some(floor), &author()));
        let mut t = topo(d);
        let mut log = Log::default();
        let a = apply(&mut v, &mut t, &enforcing(), &mut log);
        assert_eq!((a.packages, a.rows), (1, 1), "{floor}: applied either way");
        assert_eq!(floors_of(&a), [("ACME.ELF".to_string(), marked)], "floor {floor}");
        assert_eq!(log.notes.iter().any(|n| n.contains("below its security floor")), marked, "{floor}: {:?}", log.notes);
        // A boot that finds it applied already judges it the same way.
        let mut t = topo(d);
        let a = apply(&mut v, &mut t, &enforcing(), &mut Log::default());
        assert_eq!(floors_of(&a), [("ACME.ELF".to_string(), marked)], "floor {floor}, second boot");
    }
}

/// The policy is the build's: off, nothing is marked; and an index that is not
/// there, or does not verify against the signed topology, names no floor.
///
/// **Canary** `pkg-verify-skip-canary` (the forged index) and
/// `pkg-signer-canary` (the stranger's).
#[test]
fn floors_come_only_from_a_verified_index_and_only_when_enforced() {
    let d = signed_device();
    let below = floor_index(Some("1.3.0"), &author());
    let mut forged = below.clone();
    let at = forged.len() - 3;
    forged[at] ^= 1;
    let cases: Vec<(&str, Option<Vec<u8>>, Boot<'static>)> = vec![
        ("enforcement off", Some(below.clone()), boot(0)),
        ("no index", None, enforcing()),
        ("forged index", Some(forged), enforcing()),
        ("stranger's index", Some(floor_index(Some("1.3.0"), &stranger())), enforcing()),
    ];
    for (what, index, b) in cases {
        let mut v = volume();
        stage(&mut v, &acme());
        if let Some(i) = index {
            put_index(&mut v, &i);
        }
        let mut t = topo(d);
        let a = apply(&mut v, &mut t, &b, &mut Log::default());
        assert_eq!(a.packages, 1, "{what}: the package is applied");
        assert_eq!(floors_of(&a), [("ACME.ELF".to_string(), false)], "{what}");
    }
}

/// The step after `azpkg upgrade`: the staging directory holds the new version
/// only (its programs have the old one's names), and the boot replaces `APPS/`'s
/// copy under a snapshot, as a trial.
#[test]
fn a_staged_upgrade_replaces_the_applied_programs_of_the_old_version() {
    let d = signed_device();
    let mut v = volume();
    let old = acme();
    let old_name = stage(&mut v, &old);
    let (_, a, _) = run(&mut v, d, 0);
    assert_eq!((a.packages, a.rows), (1, 1));
    let old_apps = apps(&mut v);
    assert_eq!(old_apps.len(), 1);

    // What pkgd leaves after the upgrade: the old file gone, the new one staged.
    let mut s = Spec::acme();
    s.version = "1.3.0".into();
    s.images = vec![("ACME.ELF".into(), (0..300u32).map(|i| (i * 11) as u8).collect())];
    let new = build(&s, &author());
    let root = v.root();
    v.unlink(root, old_name.as_bytes()).unwrap();
    v.commit().unwrap();
    let new_name = stage(&mut v, &new);
    assert_ne!(old_name, new_name);

    let (t, a, log) = run(&mut v, d, 0);
    assert_eq!((a.packages, a.rows, a.fresh.len()), (1, 1, 1), "{:?}", log.notes);
    assert!(a.trial.is_some(), "a new package is a trial, with a restore point");
    let now = apps(&mut v);
    assert_eq!(now.keys().collect::<Vec<_>>(), old_apps.keys().collect::<Vec<_>>());
    assert_ne!(now["ACME.ELF"], old_apps["ACME.ELF"], "the program is the new version's");
    assert_eq!(now["ACME.ELF"], s.images[0].1);
    assert_eq!(t.tasks().iter().filter(|r| r.name.as_bytes() == b"ACME.ELF").count(), 1, "one row, the new one");
    assert_eq!(staged(&mut v), vec![new_name]);
}

/// The device remembers the newest index it judged by, and the floors it named:
/// a signed index put back that is older, one that differs at the same serial,
/// and no file at all are not used, and the remembered floors stand, stopping
/// only the packages below them; a newer index, signed, takes over.
///
/// **Canary** `pkg-mark-canary`: the device remembers nothing and the replayed,
/// diverging and deleted index each pass as the first one.
#[test]
fn a_replayed_or_deleted_index_cannot_lift_a_floor() {
    use azos_pkg::index::{mark_key, Marks};
    let d = signed_device();
    let marks = mem_marks();
    let key = mark_key(&key_id(SigAlg::Ed25519 as u16, author().verifying_key().as_bytes()));
    let mut v = volume();
    stage(&mut v, &acme());
    stage(&mut v, &other());
    let judged = |v: &mut Volume<MemDev>| {
        let mut t = topo(d);
        let mut log = Log::default();
        let a = apply(v, &mut t, &enforcing_with(marks), &mut log);
        let low = |n: &str| a.images.iter().find(|i| i.name == n.as_bytes()).unwrap().below_floor;
        ((low("ACME.ELF"), low("OTHER.ELF")), log)
    };
    let index = |serial: u32, floor: &str| {
        // The index names a floor for `acme-vision` only.
        let mut s = Spec::acme();
        s.version = "1.9.0".into();
        build_index(&index_body(serial, &[Offer::of(&build(&s, &author()), "ACME190.PKG", Some(floor))]), &author())
    };

    // Serial 7 puts the package (1.2.0) below its floor (1.3.0); the device remembers both.
    put_index(&mut v, &index(7, "1.3.0"));
    let (low, log) = judged(&mut v);
    assert_eq!(low, (true, false), "only the package below its floor");
    assert_eq!(marks.mark(&key).map(|m| m.serial), Some(7));
    assert_eq!(marks.floor(&key, "acme-vision").map(|f| f.0), Some([1, 3, 0, 0]));
    assert!(log.records.iter().any(|p| p.rule == Rule::PackageIndex as u8 && p.verdict == Verdict::Admit as u8));

    // Older, signed, with a lower floor: put back by a writer of the volume.
    put_index(&mut v, &index(6, "1.0.0"));
    let (low, log) = judged(&mut v);
    assert_eq!(low, (true, false), "an older signed index does not lift the floor");
    assert!(log.records.iter().any(|p| p.rule == Rule::PackageIndex as u8 && p.verdict == Verdict::Refuse as u8));
    // The same serial, another body.
    put_index(&mut v, &index(7, "1.0.0"));
    assert_eq!(judged(&mut v).0, (true, false), "another body at the same serial does not lift it");
    // No file: the remembered floors stop the package below them, and no other.
    drop_index(&mut v);
    assert_eq!(judged(&mut v).0, (true, false), "a deleted index does not lift it, and does not stop the rest");
    assert_eq!(marks.mark(&key).map(|m| m.serial), Some(7), "and the mark did not move");

    // A newer index, signed, is the one to go by, and replaces the floors.
    put_index(&mut v, &index(8, "1.2.0"));
    assert_eq!(judged(&mut v).0, (false, false));
    assert_eq!((marks.mark(&key).map(|m| m.serial), marks.floor(&key, "acme-vision").map(|f| f.0)), (Some(8), Some([1, 2, 0, 0])));
    drop_index(&mut v);
    assert_eq!(judged(&mut v).0, (false, false), "and the lower floor is the one remembered now");
}

/// **A package out of the staging directory for a boot keeps its floor.** A
/// writer of the volume deletes the package (or spoils its head) for one boot
/// while another package of the signer is staged, then puts back an older signed
/// build and deletes the index: the floor the device remembered still stops it.
/// Only a newer index that stops flooring the package lets its floor go.
///
/// **Canary** `pkg-floor-forget-canary`: the boot without the package forgets its
/// floor and the old build runs.
#[test]
fn a_floor_outlives_a_boot_without_its_package() {
    use azos_pkg::index::{mark_key, Marks};
    let d = signed_device();
    let marks = mem_marks();
    let key = mark_key(&key_id(SigAlg::Ed25519 as u16, author().verifying_key().as_bytes()));
    let judged = |v: &mut Volume<MemDev>| {
        let mut t = topo(d);
        let a = apply(v, &mut t, &enforcing_with(marks), &mut Log::default());
        a.images.iter().map(|i| (String::from_utf8(i.name.clone()).unwrap(), i.below_floor)).collect::<Vec<_>>()
    };
    let index = |serial: u32, floor: Option<&str>| {
        let mut s = Spec::acme();
        s.version = "1.9.0".into();
        build_index(&index_body(serial, &[Offer::of(&build(&s, &author()), "ACME190.PKG", floor)]), &author())
    };
    let mut v = volume();
    let new_name = stage(&mut v, &acme_at("1.3.0", 11));
    stage(&mut v, &other());
    put_index(&mut v, &index(6, Some("1.3.0")));
    assert!(judged(&mut v).iter().all(|(_, low)| !low), "1.3.0 meets its floor");
    assert_eq!(marks.floor(&key, "acme-vision").map(|f| f.0), Some([1, 3, 0, 0]));

    // Boot k+1: the package is gone; the index (same serial) is judged for the other one.
    let root = v.root();
    v.unlink(root, new_name.as_bytes()).unwrap();
    v.commit().unwrap();
    assert_eq!(judged(&mut v), [("OTHER.ELF".to_string(), false)]);
    assert_eq!(marks.floor(&key, "acme-vision").map(|f| f.0), Some([1, 3, 0, 0]), "the floor stays");

    // Boot k+2: the old signed build is put back and the index deleted.
    stage(&mut v, &acme());
    drop_index(&mut v);
    let mut got = judged(&mut v);
    got.sort();
    assert_eq!(got, [("ACME.ELF".to_string(), true), ("OTHER.ELF".to_string(), false)], "1.2.0 is below the remembered floor");

    // A newer index that names no floor for it is the one way the floor goes.
    put_index(&mut v, &index(7, None));
    assert!(judged(&mut v).iter().all(|(_, low)| !low));
    assert_eq!(marks.floor(&key, "acme-vision"), None);
    assert_eq!(marks.mark(&key).map(|m| m.serial), Some(7));
}

/// Past the signer's quota the mark is raised all the same, the floors the device
/// remembers already are kept first, and the ones left out are on record (event 3,
/// with their number): the boot judges by the volume's index either way.
///
/// Canary (by hand): `MarkTable::accept` refusing past the quota leaves the mark at
/// 6 and no record of the excess.
#[test]
fn past_the_quota_the_mark_rises_and_the_excess_is_recorded() {
    use azos_pkg::index::{mark_key, MarkEvent, Marks};
    let d = signed_device();
    let marks = mem_marks_with(1);
    let key = mark_key(&key_id(SigAlg::Ed25519 as u16, author().verifying_key().as_bytes()));
    let mut v = volume();
    stage(&mut v, &acme());
    let both = |serial: u32| {
        let offers = [Offer::of(&acme(), "ACME.PKG", Some("1.0.0")), Offer::of(&other(), "OTHER.PKG", Some("1.0.0"))];
        build_index(&index_body(serial, &offers), &author())
    };
    let judged = |v: &mut Volume<MemDev>| {
        let mut t = topo(d);
        let mut log = Log::default();
        apply(v, &mut t, &enforcing_with(marks), &mut log);
        log.records.iter().filter(|p| p.rule == Rule::PackageIndex as u8).map(|p| (p.verdict, p.n)).collect::<Vec<_>>()
    };
    put_index(&mut v, &both(6));
    assert_eq!(judged(&mut v), [(Verdict::Admit as u8, [2, 6, 0])], "one floor staged, within the quota");
    // The other package arrives: two floors, room for one, and the remembered one stays.
    stage(&mut v, &other());
    put_index(&mut v, &both(7));
    let over = (Verdict::Refuse as u8, [1, 7, MarkEvent::OverQuota as u64]);
    assert_eq!(judged(&mut v), [(Verdict::Admit as u8, [2, 7, 0]), over]);
    assert_eq!(marks.mark(&key).map(|m| m.serial), Some(7), "the mark rises past the quota");
    assert!(marks.floor(&key, "acme-vision").is_some() && marks.floor(&key, "acme-other").is_none(), "the remembered floor first");
    assert_eq!(judged(&mut v), [over], "and every boot says so");
}

/// **A memory that cannot be written says so.** A failed write, a failed flush and
/// generations run out are each a record (event 1, the first number 2) at every
/// boot it happens, while the boot judges by the volume's index; a device with no
/// records store has nowhere to remember and records nothing.
///
/// Canary (by hand): recording only a full table leaves the three write failures
/// silent.
#[test]
fn a_failed_write_of_the_marks_is_on_record_and_no_store_is_not() {
    use azos_pkg::index::{MarkEvent, MarkTable};
    let d = signed_device();
    let index_records = |v: &mut Volume<MemDev>, marks: &'static dyn azos_pkg::index::Marks| {
        let mut t = topo(d);
        let mut log = Log::default();
        let a = apply(v, &mut t, &Boot { sec_floor_enforce: true, marks, ..boot(0) }, &mut log);
        assert_eq!(floors_of(&a), [("ACME.ELF".to_string(), true)], "judged by the volume's index");
        log.records.iter().filter(|p| p.rule == Rule::PackageIndex as u8).map(|p| (p.verdict, p.n)).collect::<Vec<_>>()
    };
    let mut v = volume();
    stage(&mut v, &acme());
    put_index(&mut v, &floor_index_at(6, Some("1.3.0"), &author()));
    let failed = [(Verdict::Refuse as u8, [2, 6, MarkEvent::NotRemembered as u64])];
    let tail: &'static RamTail = Box::leak(Box::new(RamTail::new(4)));
    let marks = mem_marks_on(tail, 5);
    tail.budget.set(Some(0));
    assert_eq!(index_records(&mut v, marks), failed, "a write that fails");
    tail.budget.set(None);
    tail.flush_fails.set(true);
    assert_eq!(index_records(&mut v, marks), failed, "a flush that fails");
    tail.flush_fails.set(false);
    assert_eq!(index_records(&mut v, marks), [(Verdict::Admit as u8, [1, 6, 0])]);
    // A bank at the last generation: there is no next one.
    let spent: &'static RamTail = Box::leak(Box::new(RamTail::new(4)));
    let bank = MarkTable::new(2, 5).encode_bank(u32::MAX);
    spent.sectors.borrow_mut()[..2].copy_from_slice(&bank[..2]);
    assert_eq!(index_records(&mut v, mem_marks_on(spent, 5)), failed, "the generations ran out");
    // No records store: nothing to say, every boot.
    let none: &'static RamTail = Box::leak(Box::new(RamTail::new(4)));
    none.no_store.set(true);
    assert_eq!(index_records(&mut v, mem_marks_on(none, 5)), []);
    assert_eq!(index_records(&mut v, &azos_pkg::index::NoMarks), []);
}

/// A boot that cannot read a sector of the memory says so (event 4, and event 5 for
/// the bank it ignores), judges by the volume's index with the package held below its
/// floor, and rewrites the memory from the signed index over the bank that reads (event 7), so
/// a sector that never reads again does not keep the packages held.
#[test]
fn a_boot_that_cannot_read_the_marks_says_so_and_recovers_from_a_signed_index() {
    use azos_pkg::index::{mark_key, MarkEvent, Marks};
    let d = signed_device();
    let key = mark_key(&key_id(SigAlg::Ed25519 as u16, author().verifying_key().as_bytes()));
    let tail: &'static RamTail = Box::leak(Box::new(RamTail::new(4)));
    let mut v = volume();
    stage(&mut v, &acme());
    let boot_with = |v: &mut Volume<MemDev>, marks: &'static MemMarks| {
        let mut t = topo(d);
        let mut log = Log::default();
        let a = apply(v, &mut t, &enforcing_with(marks), &mut log);
        let recs = log.records.iter().filter(|p| p.rule == Rule::PackageIndex as u8).map(|p| (p.subject, p.verdict, p.n)).collect::<Vec<_>>();
        (floors_of(&a), recs)
    };
    for serial in [5, 6] {
        put_index(&mut v, &floor_index_at(serial, Some("1.3.0"), &author()));
        boot_with(&mut v, mem_marks_on(tail, 5));
    }
    put_index(&mut v, &floor_index_at(7, Some("1.3.0"), &author()));
    let before = tail.sectors.borrow().clone();
    // Bank 1 holds serial 6, bank 0 serial 5: a sector of bank 1 does not read.
    tail.unreadable.borrow_mut().push(2);
    let marks = mem_marks_on(tail, 5);
    let (low, recs) = boot_with(&mut v, marks);
    assert_eq!(low, [("ACME.ELF".to_string(), true)], "judged by the volume's index");
    let refuse = Verdict::Refuse as u8;
    assert_eq!(recs, [
        (0, refuse, [0, 0, MarkEvent::Unreadable as u64]),
        (0, refuse, [1, 0, MarkEvent::BankIgnored as u64]),
        (1, Verdict::Admit as u8, [1, 7, MarkEvent::Recovered as u64]),
    ]);
    assert_ne!(*tail.sectors.borrow(), before, "the signed index rewrote the memory over the bank that reads");
    assert_eq!(marks.mark(&key).map(|m| m.serial), Some(7));
    // The sector still does not read: the rewritten bank is the newest that reads, and judges.
    let marks = mem_marks_on(tail, 5);
    assert_eq!(marks.mark(&key).map(|m| m.serial), Some(7));
    assert!(!marks.condition().untrusted, "the unread bank is shown older");
    tail.unreadable.borrow_mut().clear();
    assert_eq!(boot_with(&mut v, mem_marks_on(tail, 5)).1, []);
}

/// **An unreadable newest bank does not let the older table judge the boot.**
/// The volume holds an older signed index with a weaker floor than the one the
/// newest bank remembers; with a sector of that bank unreadable, the older
/// bank's mark would take it, and the package would pass. The boot holds the
/// package below its floor instead (the exec check refuses it) and writes
/// nothing; the next boot that reads the memory judges as before. A bank that
/// is shown older (a sector of it reads, with a lower generation) does not
/// hold anything.
///
/// **Canary** `pkg-unreadable-canary`: the older bank's table judges.
#[test]
fn an_unreadable_newest_bank_holds_the_packages_instead_of_the_older_table_judging() {
    let d = signed_device();
    let tail: &'static RamTail = Box::leak(Box::new(RamTail::new(4)));
    let mut v = volume();
    stage(&mut v, &acme());
    for serial in [5, 6, 7] {
        put_index(&mut v, &floor_index_at(serial, Some("1.3.0"), &author()));
        apply(&mut v, &mut topo(d), &enforcing_with(mem_marks_on(tail, 5)), &mut Log::default());
    }
    // Bank generations: bank 0 holds serial 7, bank 1 serial 6.
    let before = tail.sectors.borrow().clone();
    // A replayed signed index, newer than the older bank's mark and with a floor the package meets.
    put_index(&mut v, &floor_index_at(6, Some("1.1.0"), &author()));
    let judged = |v: &mut Volume<MemDev>, marks: &'static MemMarks| {
        let mut log = Log::default();
        let a = apply(v, &mut topo(d), &enforcing_with(marks), &mut log);
        (floors_of(&a), log.notes.iter().any(|n| n.contains("holds every package below its floor")))
    };
    tail.unreadable.borrow_mut().push(0);
    assert_eq!(judged(&mut v, mem_marks_on(tail, 5)), (vec![("ACME.ELF".to_string(), true)], true), "the newest bank does not read");
    assert_eq!(*tail.sectors.borrow(), before, "nothing written");
    // The older bank's sector does not read: the newest bank is whole and judges.
    tail.unreadable.borrow_mut().clear();
    tail.unreadable.borrow_mut().push(2);
    assert_eq!(judged(&mut v, mem_marks_on(tail, 5)), (vec![("ACME.ELF".to_string(), true)], false), "the newest reads: its mark refuses the replay");
    tail.unreadable.borrow_mut().clear();
    assert_eq!(judged(&mut v, mem_marks_on(tail, 5)).1, false);
}

/// The boot says the memory is lost, and how (event 2: 0 damaged, 1 erased on a
/// provisioned medium), and the indexes it accepts rebuild it, each on record as a
/// rebuild (event 6) with the serial it rebuilt from: once, in that boot.
///
/// Canary (by hand): an ordinary acceptance record in the lost boot turns it red.
#[test]
fn a_lost_memory_is_on_record_with_how_it_was_lost() {
    use azos_pkg::index::{MarkEvent, Marks};
    let d = signed_device();
    let mut v = volume();
    stage(&mut v, &acme());
    put_index(&mut v, &floor_index_at(6, Some("1.3.0"), &author()));
    for erased in [false, true] {
        let tail: &'static RamTail = Box::leak(Box::new(RamTail::new(4)));
        tail.provisioned.set(true);
        if !erased {
            tail.sectors.borrow_mut()[3] = [0x55; 512];
        }
        let marks = mem_marks_on(tail, 5);
        let recs = |v: &mut Volume<MemDev>| {
            let mut t = topo(d);
            let mut log = Log::default();
            apply(v, &mut t, &enforcing_with(marks), &mut log);
            log.records.iter().filter(|p| p.rule == Rule::PackageIndex as u8).map(|p| (p.verdict, p.n)).collect::<Vec<_>>()
        };
        assert_eq!(recs(&mut v), [
            (Verdict::Refuse as u8, [erased as u64, 0, MarkEvent::Lost as u64]),
            (Verdict::Admit as u8, [1, 6, MarkEvent::Rebuilt as u64]),
        ], "erased {erased}: lost, and rebuilt from serial 6, not an ordinary acceptance");
        assert_eq!(recs(&mut v), [], "erased {erased}: once");
        assert!(!mem_marks_on(tail, 5).lost(), "erased {erased}: the next boot reads the rebuilt bank");
    }
}

/// A device that never saw an index has no floors to lose, and the policy off
/// reads no slot at all.
#[test]
fn without_a_mark_or_an_index_there_is_no_floor() {
    let d = signed_device();
    let mut v = volume();
    stage(&mut v, &acme());
    let mut t = topo(d);
    let a = apply(&mut v, &mut t, &enforcing_with(mem_marks()), &mut Log::default());
    assert_eq!(floors_of(&a), [("ACME.ELF".to_string(), false)]);
}

// ── upgrades in flight ────────────────────────────────────────────

pub(crate) fn acme_at(version: &str, fill: u32) -> Vec<u8> {
    let mut s = Spec::acme();
    s.version = version.into();
    s.images = vec![("ACME.ELF".into(), (0..300u32).map(|i| (i * fill) as u8).collect())];
    build(&s, &author())
}

/// What pkgd leaves for an upgrade: the new version staged beside the old, and
/// the pair in SUPERSEDE.REQ.
pub(crate) fn stage_upgrade(v: &mut Volume<MemDev>, old: &[u8], new: &[u8]) -> String {
    let name = stage(v, new);
    let root = v.root();
    let mut body = [0u8; proto::SUPERSEDE_REC];
    let (o, n) = (Package::parse(old).unwrap().id(), Package::parse(new).unwrap().id());
    let len = proto::supersede_push(&mut body, 0, &o, &n).unwrap();
    let ino = v.create(root, proto::SUPERSEDE, Kind::File, 0o644).expect("create");
    v.write(ino, 0, &body[..len]).unwrap();
    v.commit().unwrap();
    name
}

fn rows_named(t: &Topology<'_>, name: &[u8]) -> usize {
    t.tasks().iter().filter(|r| r.name.as_bytes() == name).count()
}

/// **A failed upgrade does not delete the component.** The new version is
/// applied on trial while the old one stays staged but out of the topology; the
/// trial is rolled back (the boots never confirmed), the new version is dropped
/// and the old one is applied again, from its still-staged file, with its own
/// program back in `APPS/`.
///
/// **Canary** `pkg-supersede-canary`: the apply ignores the pair (and the
/// installer removes the old version, as it did): the old version is gone.
#[test]
fn an_upgrade_whose_trial_rolls_back_leaves_the_old_version_applied() {
    let d = signed_device();
    let mut v = volume();
    let (old, new) = (acme_at("1.0.0", 7), acme_at("1.3.0", 11));
    let old_name = stage(&mut v, &old);
    let (_, a, _) = run(&mut v, d, 0);
    assert_eq!(a.packages, 1);
    let old_apps = apps(&mut v);
    assert_eq!(run(&mut v, d, 0).1.trial, None, "the first boot confirmed");

    let new_name = stage_upgrade(&mut v, &old, &new);
    if cfg!(feature = "pkg-supersede-canary") {
        // The installer of before: the old file goes with the upgrade.
        let root = v.root();
        v.unlink(root, old_name.as_bytes()).unwrap();
        v.commit().unwrap();
    }
    let (t, a, log) = run(&mut v, d, 0);
    assert_eq!((a.packages, a.fresh.len()), (1, 1), "the new version is the one applied: {:?}", log.notes);
    assert!(a.trial.is_some());
    assert_eq!(rows_named(&t, b"ACME.ELF"), 1, "one row, not two: the old version is left out");
    assert_eq!(apps(&mut v)["ACME.ELF"], (0..300u32).map(|i| (i * 11) as u8).collect::<Vec<_>>());
    let mut both = staged(&mut v);
    both.sort();
    assert_eq!(both.len(), if cfg!(feature = "pkg-supersede-canary") { 1 } else { 2 }, "the old version stays staged");

    // The trial is not confirmed in three boots: it rolls back.
    let (t, a, log) = run(&mut v, d, 3);
    assert_eq!(a.packages, 1, "{:?}", log.notes);
    assert_eq!(rows_named(&t, b"ACME.ELF"), 1);
    assert_eq!(a.images.len(), 1);
    assert_eq!(a.images[0].sha256, azos_crypto::sha256::sha256(&old_apps["ACME.ELF"]), "the old version's program is the one bound");
    assert_eq!(apps(&mut v), old_apps, "the old version's program is back");
    assert_eq!(staged(&mut v), vec![old_name], "the new version is dropped, the old one is still staged");
    assert!(!staged(&mut v).contains(&new_name));
    assert!(log.records.iter().any(|p| p.verdict == Verdict::Refuse as u8), "the dropped version is on record");
    // The pair is gone with the version it named, and the next boot is the plain old one.
    let root = v.root();
    assert!(v.lookup(root, proto::SUPERSEDE).is_err() || run(&mut v, d, 0).1.packages == 1);
}

/// When the new version's trial is confirmed, the old version's staged file goes
/// with a `Deny` record that counts the OLD package's images.
#[test]
fn a_confirmed_upgrade_removes_the_old_version() {
    let d = signed_device();
    let mut v = volume();
    let mut s = Spec::acme();
    s.version = "1.0.0".into();
    // The old version has two images, the new one has one.
    s.images.push(("SECOND.ELF".into(), vec![5; 40]));
    s.rows = format!("{}{}", s.rows, row("SECOND.ELF", "best_effort", 21, "{ kind = \"endpoint\", target = \"endpoint.acme\", perm = \"rw\" }"));
    let old = build(&s, &author());
    let new = acme_at("1.3.0", 11);
    let old_name = stage(&mut v, &old);
    run(&mut v, d, 0);
    run(&mut v, d, 0);
    let new_name = stage_upgrade(&mut v, &old, &new);
    let (_, a, _) = run(&mut v, d, 0);
    assert!(a.trial.is_some());
    assert_eq!(staged(&mut v).len(), 2);

    // The boot after the trial finds the counter at 0: confirmed.
    let (t, a, log) = run(&mut v, d, 0);
    assert_eq!(a.packages, 1);
    assert_eq!(rows_named(&t, b"ACME.ELF"), 1);
    assert_eq!(staged(&mut v), vec![new_name]);
    assert!(!staged(&mut v).contains(&old_name));
    let deny: Vec<_> = log.records.iter().filter(|p| p.verdict == Verdict::Deny as u8).collect();
    assert_eq!(deny.len(), 1, "{:?}", log.records.len());
    assert_eq!((deny[0].n[0], deny[0].image_hash_prefix), (2, azos_pkg::receipt::id_prefix(&Package::parse(&old).unwrap().id())), "the old package's two images");
    let root = v.root();
    assert!(v.lookup(root, proto::SUPERSEDE).is_err(), "nothing left to settle");
    assert!(!apps(&mut v).contains_key("SECOND.ELF"), "the old version's other program is cleaned up as a stray");
}

/// A new version that has to wait (another trial is still running) does not
/// take the old version away.
#[test]
fn the_old_version_keeps_running_while_the_new_one_waits() {
    let d = signed_device();
    let mut v = volume();
    let (old, new) = (acme_at("1.0.0", 7), acme_at("1.3.0", 11));
    stage(&mut v, &old);
    run(&mut v, d, 0);
    // Another package starts a trial and is not confirmed.
    stage(&mut v, &other());
    let (_, a, _) = run(&mut v, d, 0);
    assert!(a.trial.is_some());
    stage_upgrade(&mut v, &old, &new);
    // Still unconfirmed: the upgrade waits, and the old version is applied.
    let (t, a, log) = run(&mut v, d, 1);
    assert_eq!(rows_named(&t, b"ACME.ELF"), 1, "{:?}", log.notes);
    assert!(a.images.iter().any(|i| i.name == b"ACME.ELF" && i.sha256 == azos_crypto::sha256::sha256(&(0..300u32).map(|i| (i * 7) as u8).collect::<Vec<_>>())));
}

/// **A new version that is staged and verifies by its head, and then cannot be
/// applied, does not take the component with it.** A row over the signer's
/// ceiling is refused at admission, an image byte changed after signing at the
/// full verification: either way the old version is applied in the same boot,
/// with its programs in `APPS/` kept, and the new version is taken out of the
/// staging directory with its refusal on record, so the next boot is the plain
/// old one.
///
/// **Canary** `pkg-park-canary`: the old version is parked as soon as the new
/// one's head verifies and never applied again; the component is gone.
#[test]
fn an_upgrade_that_cannot_be_applied_leaves_the_old_version_applied() {
    let d = signed_device();
    let old = acme_at("1.0.0", 7);
    let new = acme_at("1.3.0", 11);
    let over_ceiling = {
        let mut s = Spec::acme();
        s.version = "1.3.0".into();
        s.rows = s.rows.replace("mem_pages = 32", "mem_pages = 500");
        build(&s, &author())
    };
    let mut flipped = new.clone();
    let last = flipped.len() - 1;
    flipped[last] ^= 1;
    for (what, bad) in [("a row over the signer's ceiling", over_ceiling), ("an image changed after signing", flipped)] {
        let mut v = volume();
        let old_name = stage(&mut v, &old);
        run(&mut v, d, 0);
        run(&mut v, d, 0);
        let old_apps = apps(&mut v);
        stage_upgrade(&mut v, &old, &bad);
        for boot_no in 0..2 {
            let (t, a, log) = run(&mut v, d, 0);
            assert_eq!(a.packages, 1, "{what}, boot {boot_no}: {:?}", log.notes);
            assert_eq!(rows_named(&t, b"ACME.ELF"), 1, "{what}, boot {boot_no}");
            assert_eq!(a.images.len(), 1);
            assert_eq!(a.images[0].sha256, azos_crypto::sha256::sha256(&old_apps["ACME.ELF"]), "{what}: the old version's program is the one bound");
            assert_eq!(apps(&mut v), old_apps, "{what}, boot {boot_no}: its program is still in APPS/");
            assert_eq!(staged(&mut v), vec![old_name.clone()], "{what}, boot {boot_no}: the new version is out of the staging directory");
            if boot_no == 0 {
                assert!(log.records.iter().any(|p| p.verdict == Verdict::Refuse as u8), "{what}: the refusal is on record");
                let bad_id = azos_pkg::receipt::id_prefix(&Package::parse(&bad).unwrap().id());
                assert!(
                    journal(&mut v).iter().any(|p| p.verdict == Verdict::Refuse as u8 && p.image_hash_prefix == bad_id),
                    "{what}: and in the volume's journal, as a rolled-back package's is"
                );
            }
        }
    }
}

/// **The volume cannot take the new version's snapshot** (all the restore points are
/// taken): the new version stays staged and is tried again, and the old one is applied in
/// that boot, its programs where they were, with its admit receipt on record once. The
/// first attempt at applying it is rolled back with the new version's rows and is not
/// on record twice.
///
/// **Canary** `pkg-park-canary`: the old version is out, and the component with it.
#[test]
fn an_upgrade_the_volume_cannot_snapshot_leaves_the_old_version_applied() {
    let d = signed_device();
    let mut v = volume();
    let (old, new) = (acme_at("1.0.0", 7), acme_at("1.3.0", 11));
    let old_name = stage(&mut v, &old);
    run(&mut v, d, 0);
    run(&mut v, d, 0);
    let old_apps = apps(&mut v);
    while v.snapshots().len() < proto::SNAP_MAX {
        v.snapshot_create(proto::SNAPSHOT_LABEL).unwrap();
    }
    let new_name = stage_upgrade(&mut v, &old, &new);
    let old_id = Package::parse(&old).unwrap().id();
    for boot_no in 0..2 {
        let (t, a, log) = run(&mut v, d, 0);
        assert_eq!((a.packages, a.trial), (1, None), "boot {boot_no}: {:?}", log.notes);
        assert_eq!(rows_named(&t, b"ACME.ELF"), 1, "boot {boot_no}: the old version's row, and only it");
        assert_eq!(a.images.len(), 1);
        assert_eq!(a.images[0].sha256, azos_crypto::sha256::sha256(&old_apps["ACME.ELF"]));
        assert_eq!(apps(&mut v), old_apps, "boot {boot_no}: its program is where it was");
        let mut both = staged(&mut v);
        both.sort();
        let mut want = vec![old_name.clone(), new_name.clone()];
        want.sort();
        assert_eq!(both, want, "boot {boot_no}: the new version is kept to be tried again");
        let admits = log
            .records
            .iter()
            .filter(|p| p.rule == Rule::PackageInstall as u8 && p.verdict == Verdict::Admit as u8 && p.image_hash_prefix == azos_pkg::receipt::id_prefix(&old_id))
            .count();
        assert_eq!(admits, 1, "boot {boot_no}: the old version's receipt once");
    }
}

#[test]
fn orderly_reboot_keeps_trial_pending() {
    let d = signed_device();
    let mut vol = volume();
    stage(&mut vol, &acme());
    let mut boot = boot(0);
    boot.good = 7;
    let mut log = Log::default();
    let id = apply(&mut vol, &mut topo(d), &boot, &mut log).trial.unwrap();
    apply(&mut vol, &mut topo(d), &boot, &mut log);
    assert_eq!(table(&mut vol), vec![(id, SnapState::Trial)]);
    boot.good += 1;
    apply(&mut vol, &mut topo(d), &boot, &mut log);
    assert_eq!(table(&mut vol), vec![(id, SnapState::Kept)]);
}

#[test]
fn bounded_staging_receipts_each_skip() {
    let mut vol = volume();
    let root = vol.root();
    let bytes = acme();
    let id = Package::parse(&bytes).unwrap().id();
    let max = proto::IDS_MAX;
    let mut names = vec![proto::stage_filename(&id.as_chunks::<4>().0[0]),
                         proto::stage_filename(&id.as_chunks::<4>().0[1])];
    for i in 0..max + 1 {
        let name = proto::stage_filename(&(i as u32).to_be_bytes());
        if !names.contains(&name) { names.push(name); }
    }
    for name in &names {
        let ino = vol.create(root, name, Kind::File, 0o644).unwrap();
        vol.write(ino, 0, &bytes).unwrap();
    }
    vol.commit().unwrap();
    let (_, applied, log) = run(&mut vol, signed_device(), 0);
    assert!(applied.fresh.len() <= 1);
    let count = |why| log.records.iter().filter(|r| r.n[2] == Refusal::Boot(why).code()).count();
    assert_eq!(count(proto::BootWhy::StageLimit), names.len() - max);
    assert_eq!(count(proto::BootWhy::StageName) + count(proto::BootWhy::Duplicate) + applied.fresh.len(), max);
}
