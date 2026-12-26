// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `pkgd` staging on a native volume (L15): the installer's own library
//! (`userspace/lib/packages`) running on `userspace/services/pkgd/src/stage.rs`,
//! compiled unchanged, over the REAL azvol engine on a device that can replay
//! a power cut. Cutting power at every device write of an install (and of a
//! removal) leaves the staged package and its journal record both, or neither;
//! never one without the other.
//!
//! What stands in for ring 3: [`Files`] is implemented here over the engine
//! with the mount's rules (`crates/fs/src/azvol/mount.rs`, tested against
//! the real `FileSystem` in `tests/host/fs-tests/src/azvol_mount.rs`): a plain
//! write joins the open transaction, only `fsync` commits. The mount's fence
//! (a transaction has one owner; another task's change or commit is `Busy`)
//! is tested on the real mount, with an installer-shaped cut sweep, in
//! `fs-tests`. The boot volume is a map of files, as in `service.rs`.
//!
//! Three buckets. DISCRIMINATING, each red under the change named:
//! `Paths::write_file` fsyncing too (the cut sweep finds a package without its
//! record), `Paths::append` not fsyncing (the journal is not durable on
//! return), the route sending slot directories to the volume. The rest check
//! shape.
//!
//! Wired into the suite by `mod azvol_mount;` in `src/lib.rs`.

use crate::blk_units::BlkUnit;
use super::service::NoRemote;
use super::*;
use azos_decision::{ProvenanceRecord, Rule, Verdict, PROVENANCE_SIZE};
use azos_idl::Cap;
use azos_packages::update::{FileHandle, IoErr, NAME_BUF};
use azos_packages::{id_words, step, step_name, Packages, PkgMem, Service, VolErr, Work};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::rc::Rc;
use std::sync::{Arc, Mutex};

#[expect(dead_code, reason = "the package fixture uses azvol to construct mountable images")]
#[expect(unused_imports, reason = "the package fixture uses azvol to construct mountable images")]
#[path = "../../../../crates/fs/src/azvol/mod.rs"]
pub(crate) mod azvol;

#[path = "../../../../userspace/services/pkgd/src/stage.rs"]
mod stage;

// The restore points the installer lists and prunes: `pkgd`'s own file.
#[expect(dead_code, reason = "the fixture exercises snapshot handling without starting pkgd")]
#[path = "../../../../userspace/services/pkgd/src/snap.rs"]
mod snap;

use azvol::{DevError, FormatOptions, Kind, Volume, BLOCK_SIZE};
use stage::{locate, package_dir, Files, OpenFlags, Paths, Platform, Stage, Tree, Unlinked, PATH_MAX, STAGE_MOUNT};

const SECTOR: usize = 512;

// ── the device ────────────────────────────────────────────────────

#[derive(Clone)]
enum DevOp {
    Write { blk: u64, data: Vec<u8> },
    Flush,
}

struct Inner {
    img: Vec<u8>,
    log: Vec<DevOp>,
    /// `flush` fails (a device that takes writes and cannot make them durable).
    fail_flush: bool,
}

#[derive(Clone)]
struct Dev(Arc<Mutex<Inner>>);

impl Dev {
    fn blank(blocks: u64) -> Dev {
        Dev(Arc::new(Mutex::new(Inner { img: vec![0; blocks as usize * BLOCK_SIZE], log: vec![], fail_flush: false })))
    }
    fn from_image(img: Vec<u8>) -> Dev {
        Dev(Arc::new(Mutex::new(Inner { img, log: vec![], fail_flush: false })))
    }
    fn image(&self) -> Vec<u8> {
        self.0.lock().unwrap().img.clone()
    }
    fn log(&self) -> Vec<DevOp> {
        self.0.lock().unwrap().log.clone()
    }
    fn clear_log(&self) {
        self.0.lock().unwrap().log.clear();
    }
}

impl BlkUnit for Dev {
    type Err = DevError;
    fn unit_count(&self) -> u64 {
        (self.0.lock().unwrap().img.len() / BLOCK_SIZE) as u64
    }
    fn unit_read(&mut self, first: u64, buf: &mut [u8]) -> Result<(), DevError> {
        let g = self.0.lock().unwrap();
        let o = first as usize * BLOCK_SIZE;
        if buf.is_empty() || buf.len() % BLOCK_SIZE != 0 || o + buf.len() > g.img.len() {
            return Err(DevError);
        }
        buf.copy_from_slice(&g.img[o..o + buf.len()]);
        Ok(())
    }
    fn unit_write(&mut self, first: u64, buf: &[u8]) -> Result<(), DevError> {
        let mut g = self.0.lock().unwrap();
        let o = first as usize * BLOCK_SIZE;
        if buf.is_empty() || buf.len() % BLOCK_SIZE != 0 || o + buf.len() > g.img.len() {
            return Err(DevError);
        }
        g.img[o..o + buf.len()].copy_from_slice(buf);
        for (i, c) in buf.chunks(BLOCK_SIZE).enumerate() {
            g.log.push(DevOp::Write { blk: first + i as u64, data: c.to_vec() });
        }
        Ok(())
    }
    fn unit_flush(&mut self) -> Result<(), DevError> {
        let mut g = self.0.lock().unwrap();
        if g.fail_flush {
            return Err(DevError);
        }
        g.log.push(DevOp::Flush);
        Ok(())
    }
}

block_dev_of_units!(Dev);

#[derive(Clone, Copy)]
enum Fate {
    Lost,
    Whole,
    Torn(usize),
}

/// The disk after a cut before log op `cut`: everything up to the last flush
/// barrier before it is durable, the writes after it get their `fate`.
fn crash_image(base: &[u8], log: &[DevOp], cut: usize, fate: Fate) -> Vec<u8> {
    let mut img = base.to_vec();
    let barrier = log[..cut].iter().rposition(|o| matches!(o, DevOp::Flush)).map_or(0, |i| i + 1);
    for (i, op) in log[..cut].iter().enumerate() {
        if let DevOp::Write { blk, data } = op {
            let dst = &mut img[*blk as usize * BLOCK_SIZE..(*blk as usize + 1) * BLOCK_SIZE];
            if i < barrier {
                dst.copy_from_slice(data);
            } else {
                match fate {
                    Fate::Lost => {}
                    Fate::Whole => dst.copy_from_slice(data),
                    Fate::Torn(n) => dst[..n * SECTOR].copy_from_slice(&data[..n * SECTOR]),
                }
            }
        }
    }
    img
}

// ── the machine: a boot volume of files and, maybe, a native volume ──

enum Open {
    Vol { ino: u64, pos: u64, append: bool },
    Boot { path: Vec<u8>, pos: usize, buf: Vec<u8>, write: bool },
}

struct World {
    /// The native volume at `/pkg`, if the topology declares one.
    vol: Option<Volume<Dev>>,
    /// The boot volume: files and directories.
    boot: BTreeMap<Vec<u8>, Vec<u8>>,
    boot_dirs: BTreeSet<Vec<u8>>,
    caps: HashMap<azos_abi::cap::HandleWord, Vec<u8>>,
    opens: HashMap<FileHandle, Open>,
    next: FileHandle,
    clock: u64,
    /// Paths that exist but refuse to open.
    deny_open: BTreeSet<Vec<u8>>,
    /// Paths the volume cannot say anything about.
    no_stat: BTreeSet<Vec<u8>>,
    /// The active, last confirmed and running slot the kernel tells, and what it tells from the second time on.
    slots: (u8, u8, Option<u8>),
    slots_later: Option<(u8, u8, Option<u8>)>,
}

/// `/pkg/x/y` as `x/y`, by the installer's own mapping, or `None` when `path` is not on the native volume.
fn vol_path(path: &[u8]) -> Option<Vec<u8>> {
    let mut name = [0u8; PATH_MAX];
    match locate(b"/fat", path, &mut name)? {
        (Tree::Package, n) => Some(if n == 2 && name[0] == b'.' { Vec::new() } else { name[..n - 1].to_vec() }),
        (Tree::Boot, _) => None,
    }
}

fn split(p: &[u8]) -> (&[u8], &[u8]) {
    match p.iter().rposition(|&c| c == b'/') {
        Some(i) => (&p[..i], &p[i + 1..]),
        None => (&[], p),
    }
}

/// The `n`th open file as the kernel names it: a capability word, with its type, check and generation above the slot.
fn file_word(n: FileHandle) -> FileHandle {
    7 << 57 | 0x1_5A5A << 40 | 0x101 << 24 | n
}

#[derive(Clone)]
struct EngineFiles(Rc<RefCell<World>>);

impl Files for EngineFiles {
    fn open(&mut self, path: &[u8], flags: OpenFlags) -> Option<FileHandle> {
        let mut w = self.0.borrow_mut();
        let write = flags.contains(OpenFlags::WRITE);
        if w.deny_open.contains(path) {
            return None;
        }
        w.next += 1;
        let h = file_word(w.next);
        if let Some(rel) = vol_path(path) {
            let v = w.vol.as_mut()?;
            let (parent, name) = split(&rel);
            let dir = v.lookup_path(parent).ok()?;
            let ino = match v.lookup(dir, name) {
                Ok(e) => e.ino,
                Err(azvol::Error::NotFound) if flags.contains(OpenFlags::CREATE) => v.create(dir, name, Kind::File, 0o644).ok()?,
                Err(_) => return None,
            };
            if flags.contains(OpenFlags::TRUNCATE) {
                v.truncate(ino, 0).ok()?;
            }
            w.opens.insert(h, Open::Vol { ino, pos: 0, append: flags.contains(OpenFlags::APPEND) });
            return Some(h);
        }
        let existing = w.boot.get(path).cloned();
        let buf = match (existing, write) {
            (Some(b), false) => b,
            (None, false) => return None,
            (Some(b), true) if flags.contains(OpenFlags::APPEND) => b,
            (Some(_), true) if flags.contains(OpenFlags::TRUNCATE) => Vec::new(),
            (Some(b), true) => b,
            (None, true) if flags.contains(OpenFlags::CREATE) => Vec::new(),
            (None, true) => return None,
        };
        w.opens.insert(h, Open::Boot { path: path.to_vec(), pos: 0, buf, write });
        Some(h)
    }

    fn read(&mut self, h: FileHandle, out: &mut [u8]) -> Result<usize, ()> {
        let mut w = self.0.borrow_mut();
        let World { vol, opens, .. } = &mut *w;
        match opens.get_mut(&h).ok_or(())? {
            Open::Vol { ino, pos, .. } => {
                let n = vol.as_mut().ok_or(())?.read(*ino, *pos, out).map_err(|_| ())?;
                *pos += n as u64;
                Ok(n)
            }
            Open::Boot { pos, buf, .. } => {
                let n = out.len().min(buf.len().saturating_sub(*pos));
                out[..n].copy_from_slice(&buf[*pos..*pos + n]);
                *pos += n;
                Ok(n)
            }
        }
    }

    fn write(&mut self, h: FileHandle, data: &[u8]) -> Result<usize, ()> {
        let mut w = self.0.borrow_mut();
        let World { vol, opens, .. } = &mut *w;
        match opens.get_mut(&h).ok_or(())? {
            Open::Vol { ino, pos, append } => {
                let v = vol.as_mut().ok_or(())?;
                if *append {
                    *pos = v.stat(*ino).map_err(|_| ())?.size;
                }
                let n = v.write(*ino, *pos, data).map_err(|_| ())?;
                *pos += n as u64;
                Ok(n)
            }
            Open::Boot { buf, write, .. } => {
                if !*write {
                    return Err(());
                }
                buf.extend_from_slice(data);
                Ok(data.len())
            }
        }
    }

    /// `fsync`: the native volume commits its open transaction; the boot
    /// volume has nothing to add.
    fn sync(&mut self, h: FileHandle) -> Result<(), ()> {
        let mut w = self.0.borrow_mut();
        if matches!(w.opens.get(&h), Some(Open::Vol { .. })) {
            w.vol.as_mut().ok_or(())?.commit().map_err(|_| ())?;
        }
        Ok(())
    }

    fn close(&mut self, h: FileHandle) -> Result<(), ()> {
        let mut w = self.0.borrow_mut();
        if let Some(Open::Boot { path, buf, write: true, .. }) = w.opens.remove(&h) {
            w.boot.insert(path, buf);
        }
        Ok(())
    }

    fn unlink(&mut self, path: &[u8]) -> Unlinked {
        let mut w = self.0.borrow_mut();
        if let Some(rel) = vol_path(path) {
            let Some(v) = w.vol.as_mut() else { return Unlinked::Failed };
            let (parent, name) = split(&rel);
            let Ok(dir) = v.lookup_path(parent) else { return Unlinked::Missing };
            return match v.unlink(dir, name) {
                Ok(()) => Unlinked::Done,
                Err(azvol::Error::NotFound) => Unlinked::Missing,
                Err(_) => Unlinked::Failed,
            };
        }
        if w.boot.remove(path).is_some() { Unlinked::Done } else { Unlinked::Missing }
    }

    fn exists(&mut self, path: &[u8]) -> Result<bool, ()> {
        let mut w = self.0.borrow_mut();
        if w.no_stat.contains(path) {
            return Err(());
        }
        if let Some(rel) = vol_path(path) {
            return match w.vol.as_mut().map(|v| v.lookup_path(&rel)) {
                Some(Ok(_)) => Ok(true),
                None | Some(Err(azvol::Error::NotFound | azvol::Error::NotDir)) => Ok(false),
                Some(Err(_)) => Err(()),
            };
        }
        Ok(w.boot.contains_key(path) || w.boot_dirs.contains(path))
    }

    fn mkdir(&mut self, path: &[u8]) -> bool {
        let mut w = self.0.borrow_mut();
        if let Some(rel) = vol_path(path) {
            let Some(v) = w.vol.as_mut() else { return false };
            let (parent, name) = split(&rel);
            return v.lookup_path(parent).ok().is_some_and(|d| v.create(d, name, Kind::Dir, 0o755).is_ok());
        }
        w.boot_dirs.insert(path.to_vec());
        true
    }

    fn entry(&mut self, dir: &[u8], index: usize, name: &mut [u8; NAME_BUF]) -> Result<Option<usize>, ()> {
        let mut w = self.0.borrow_mut();
        if let Some(rel) = vol_path(dir) {
            let v = w.vol.as_mut().ok_or(())?;
            let d = v.lookup_path(&rel).map_err(|_| ())?;
            let Some(e) = v.readdir(d).map_err(|_| ())?.into_iter().nth(index) else { return Ok(None) };
            name[..e.name.len()].copy_from_slice(&e.name);
            return Ok(Some(e.name.len()));
        }
        let prefix = [dir, b"/"].concat();
        // A FAT32 subdirectory lists `.` and `..` first, as the kernel's
        // `readdir` returns them (the installer's `Paths` leaves them out).
        let dots: [&[u8]; 2] = [b".", b".."];
        let Some(e) = dots.into_iter()
            .chain(w.boot.keys().filter_map(|k| k.strip_prefix(&prefix[..])).filter(|r| !r.contains(&b'/')))
            .nth(index)
        else {
            return Ok(None);
        };
        name[..e.len()].copy_from_slice(e);
        Ok(Some(e.len()))
    }
}

struct MemBundle(Vec<u8>);

impl azos_packages::update::Source for MemBundle {
    fn len(&self) -> u64 {
        self.0.len() as u64
    }
    fn read(&mut self, off: u64, buf: &mut [u8]) -> Result<usize, IoErr> {
        let off = off as usize;
        if off > self.0.len() {
            return Err(IoErr::Io);
        }
        let n = buf.len().min(self.0.len() - off);
        buf[..n].copy_from_slice(&self.0[off..off + n]);
        Ok(n)
    }
}

struct TestPlatform(Rc<RefCell<World>>);

impl Platform for TestPlatform {
    type Memory = Vec<u8>;
    fn memory(&mut self, bytes: usize) -> Option<Vec<u8>> {
        Some(vec![0; bytes])
    }

    type Bundle = MemBundle;

    fn read_package(&mut self, cap: Cap<PkgMem>, len: usize, buf: &mut [u8]) -> Result<usize, VolErr> {
        let obj = self.0.borrow_mut().caps.remove(&cap.raw()).ok_or(VolErr::Io)?;
        if len > buf.len() {
            return Err(VolErr::TooLarge);
        }
        if obj.len() < len {
            return Err(VolErr::Io);
        }
        buf[..len].copy_from_slice(&obj[..len]);
        Ok(len)
    }
    fn open_bundle(&mut self, cap: Cap<PkgMem>, len: usize) -> Result<MemBundle, VolErr> {
        let obj = self.0.borrow_mut().caps.remove(&cap.raw()).ok_or(VolErr::Io)?;
        if obj.len() < len {
            return Err(VolErr::Io);
        }
        Ok(MemBundle(obj[..len].to_vec()))
    }
    fn boot_slots(&mut self) -> Option<(u8, u8, Option<u8>)> {
        let mut w = self.0.borrow_mut();
        let said = w.slots;
        w.slots = w.slots_later.take().unwrap_or(said);
        Some(said)
    }
    fn now_ns(&mut self) -> u64 {
        let mut w = self.0.borrow_mut();
        w.clock += 1;
        w.clock
    }
    fn wall_secs(&mut self) -> u32 {
        0
    }
}

// ── the rig ───────────────────────────────────────────────────────

/// A device (the signed topology on its boot volume, optionally a native
/// volume at `/pkg`) and the installer running on `stage.rs` over it.
struct Az {
    world: Rc<RefCell<World>>,
    dev: Dev,
    work: Box<Work>,
    topo: Box<Topology<'static>>,
    /// The badge the installer's calls carry: by default a row whose `ota` ceiling is `full`.
    caller: u64,
}

fn boot_files() -> (BTreeMap<Vec<u8>, Vec<u8>>, BTreeSet<Vec<u8>>) {
    let d = Device0::with_signers(&signer_text("acme", &author(), CEILING));
    let m = service::MemVol::device(&d, &owner());
    (m.files, m.dirs)
}

impl Az {
    /// With a freshly formatted native volume at `/pkg`.
    fn with_volume() -> Az {
        let dev = Dev::blank(2048);
        let o = FormatOptions { block_count: None, label: b"pkg", uuid: [3; 16], time_ns: 1_000 };
        let v = Volume::format(dev.clone(), &o).expect("format");
        Az::over(Some(v), dev)
    }

    /// With no native volume: the installer stages on the boot volume.
    fn boot_only() -> Az {
        Az::over(None, Dev::blank(1))
    }

    fn over(vol: Option<Volume<Dev>>, dev: Dev) -> Az {
        let (boot, mut boot_dirs) = boot_files();
        // The build provisions the staging directory with the boot volume.
        boot_dirs.insert(b"/fat/PKG".to_vec());
        let world = World { vol, boot, boot_dirs, caps: HashMap::new(), opens: HashMap::new(), next: 0, clock: 1000, deny_open: BTreeSet::new(), no_stat: BTreeSet::new(), slots: (0, 0, Some(0)), slots_later: None };
        Az { world: Rc::new(RefCell::new(world)), dev, work: Box::new(Work::new()), topo: Box::new(Topology::empty()), caller: azos_common::envelope::ota_badge(0) as u64 }
    }

    fn service(&mut self) -> Service<'_, Stage<EngineFiles, TestPlatform>, NoRemote> {
        let paths = Paths::new(EngineFiles(self.world.clone()));
        let vol = Stage { paths, plat: TestPlatform(self.world.clone()), caller: self.caller };
        Service::new(vol, NoRemote, &mut self.work, &mut self.topo, *owner().verifying_key().as_bytes(), device())
    }

    fn put(&self, handle: azos_abi::cap::HandleWord, bytes: &[u8]) -> (Cap<PkgMem>, u32) {
        self.world.borrow_mut().caps.insert(handle, bytes.to_vec());
        (Cap::from_raw(handle), bytes.len() as u32)
    }
}

/// What a volume image durably holds of the installer's: the packages staged
/// (their ids) and the journal's records.
fn durable(img: Vec<u8>) -> (Vec<[u8; 32]>, Vec<ProvenanceRecord>) {
    let mut v = Volume::mount(Dev::from_image(img)).expect("mount");
    let report = v.check(true).expect("check");
    assert!(report.is_clean(), "the volume does not check clean: {:?}", report.problems);
    let root = v.root();
    let mut staged = Vec::new();
    let mut journal = Vec::new();
    for e in v.readdir(root).unwrap() {
        let size = v.stat(e.ino).unwrap().size as usize;
        let mut data = vec![0u8; size];
        if size > 0 {
            assert_eq!(v.read(e.ino, 0, &mut data).unwrap(), size);
        }
        if e.name.ends_with(b".AZP") {
            staged.push(azos_pkg::Package::parse(&data).expect("a staged file is a whole package").id());
        } else if e.name == b"JOURNAL.BIN" {
            assert_eq!(data.len() % PROVENANCE_SIZE, 0, "the journal ends in the middle of a record");
            journal = data.chunks(PROVENANCE_SIZE).map(|c| ProvenanceRecord::from_bytes(c).unwrap()).collect();
        }
    }
    (staged, journal)
}

fn prefix(id: &[u8; 32]) -> u64 {
    u64::from_be_bytes(id[..8].try_into().unwrap())
}

const FATES: [Fate; 3] = [Fate::Lost, Fate::Whole, Fate::Torn(2)];

// ── tests ─────────────────────────────────────────────────────────

#[test]
fn install_stages_on_the_volume_and_journals_there_and_touches_no_boot_path() {
    let mut a = Az::with_volume();
    let bytes = build(&Spec::acme(), &author());
    let id = azos_pkg::Package::parse(&bytes).unwrap().id();
    let (cap, len) = a.put(7, &bytes);
    let boot_before = a.world.borrow().boot.clone();
    let reply = a.service().install(cap, len);
    assert_eq!(reply[0], 0, "{}", step_name(reply[0]));
    // On return both are durable: no cut, no replay, just the device as it is.
    let (staged, journal) = durable(a.dev.image());
    assert_eq!(staged, vec![id]);
    assert_eq!(journal.len(), 1);
    assert_eq!((journal[0].rule, journal[0].verdict), (Rule::PackageInstall as u8, Verdict::Admit as u8));
    assert_eq!(journal[0].image_hash_prefix, prefix(&id));
    // The boot volume was only read.
    assert_eq!(a.world.borrow().boot, boot_before, "an install wrote to the boot volume");
    // And the installer lists it from the volume.
    assert_eq!(a.service().installed(0), id_words(&id));
    assert_eq!(a.service().installed(1), [0; 4]);
}

/// **Canary.** Make `Paths::write_file` `fsync` too (or `Paths::append` not
/// `fsync` at all): the first turns this red by a cut that finds the package
/// without its record, the second by the no-cut check that the install is
/// durable when it returns.
#[test]
fn power_cut_at_any_device_write_of_an_install_leaves_the_package_and_its_record_or_neither() {
    let mut a = Az::with_volume();
    let base = a.dev.image();
    a.dev.clear_log();
    let bytes = build(&Spec::acme(), &author());
    let id = azos_pkg::Package::parse(&bytes).unwrap().id();
    let (cap, len) = a.put(7, &bytes);
    assert_eq!(a.service().install(cap, len)[0], 0);
    let log = a.dev.log();
    assert!(log.iter().filter(|o| matches!(o, DevOp::Write { .. })).count() > 4, "{}", log.len());
    let (mut none, mut both) = (0, 0);
    for cut in 0..=log.len() {
        for fate in FATES {
            let (staged, journal) = durable(crash_image(&base, &log, cut, fate));
            match (staged.len(), journal.len()) {
                (0, 0) => none += 1,
                (1, 1) => {
                    assert_eq!(staged[0], id);
                    assert_eq!(journal[0].image_hash_prefix, prefix(&id));
                    both += 1;
                }
                (s, j) => panic!("cut {cut}: {s} staged package(s) and {j} journal record(s)"),
            }
        }
    }
    assert!(none > 0 && both > 0, "the sweep must see both ends: none {none} both {both}");
    // Nothing is durable before the journal append's commit: every cut before
    // the last flush-and-superblock pair is the empty volume.
    let first_flush = log.iter().position(|o| matches!(o, DevOp::Flush)).unwrap();
    let (s, j) = durable(crash_image(&base, &log, first_flush, Fate::Whole));
    assert_eq!((s.len(), j.len()), (0, 0), "something was committed before the journal append");
}

#[test]
fn power_cut_at_any_device_write_of_a_removal_leaves_the_package_or_its_removal_record() {
    let mut a = Az::with_volume();
    let bytes = build(&Spec::acme(), &author());
    let id = azos_pkg::Package::parse(&bytes).unwrap().id();
    let (cap, len) = a.put(7, &bytes);
    assert_eq!(a.service().install(cap, len)[0], 0);
    let base = a.dev.image();
    a.dev.clear_log();
    let reply = a.service().remove(id_words(&id));
    assert_eq!(reply[0], 0, "{}", step_name(reply[0]));
    let log = a.dev.log();
    let (mut present, mut gone) = (0, 0);
    for cut in 0..=log.len() {
        for fate in FATES {
            let (staged, journal) = durable(crash_image(&base, &log, cut, fate));
            match (staged.len(), journal.len()) {
                (1, 1) => present += 1,
                (0, 2) => {
                    assert_eq!((journal[1].rule, journal[1].verdict), (Rule::PackageInstall as u8, Verdict::Deny as u8));
                    gone += 1;
                }
                (s, j) => panic!("cut {cut}: {s} staged, {j} journal records"),
            }
        }
    }
    assert!(present > 0 && gone > 0, "present {present} gone {gone}");
}

#[test]
fn a_journal_append_whose_commit_fails_leaves_the_volume_as_it_was() {
    let mut a = Az::with_volume();
    let first = build(&Spec::acme(), &author());
    let (cap, len) = a.put(1, &first);
    assert_eq!(a.service().install(cap, len)[0], 0);
    let before = durable(a.dev.image());
    let mut s = Spec::acme();
    s.name = "second".into();
    s.images = vec![("TWO.ELF".into(), (0..64u8).collect())];
    s.rows = row("TWO.ELF", "best_effort", 20, "{ kind = \"endpoint\", target = \"endpoint.acme\", perm = \"rw\" }");
    let second = build(&s, &author());
    // The device takes the writes and refuses the flush: the commit fails.
    a.dev.0.lock().unwrap().fail_flush = true;
    let (cap, len) = a.put(2, &second);
    let reply = a.service().install(cap, len);
    assert_eq!(reply[0] >> 24, step::IO, "{}", step_name(reply[0]));
    assert_eq!(reply[0] & 0xFF_FFFF, azos_packages::io::JOURNAL);
    let after = durable(a.dev.image());
    assert_eq!(after.0, before.0, "the failed install left a staged package behind");
    assert_eq!(after.1.len(), before.1.len(), "and a journal record");
}

#[test]
fn the_library_paths_are_mapped_to_the_volume_and_the_boot_sets_stay_on_the_boot_volume() {
    let a = Az::with_volume();
    let mut p = Paths::new(EngineFiles(a.world.clone()));
    assert!(p.on_volume());
    // A staged package and the journal: the volume.
    p.write_file(b"/fat/PKG/0A0B0C0D.AZP", b"pkg").unwrap();
    // A whole-system update's slot directory: the boot volume.
    p.write_file(b"/fat/PKG/SYS_B/KERN.BIN", b"kernel").unwrap();
    p.write_file(b"/fat/PKG/SYS_A", b"x").unwrap();
    let w = a.world.borrow();
    assert!(!w.boot.contains_key(&b"/fat/PKG/0A0B0C0D.AZP"[..]));
    assert_eq!(w.boot.get(&b"/fat/PKG/SYS_B/KERN.BIN"[..]).map(|v| &v[..]), Some(&b"kernel"[..]));
    assert!(w.boot.contains_key(&b"/fat/PKG/SYS_A"[..]));
    drop(w);
    // The topology is read from the boot volume, not mapped.
    // The whole signed topology in one read: the default topology is past
    // 8 KiB, so the buffer is a size it fits with room (`!r.more` is the check).
    let mut buf = vec![0u8; 16384];
    let r = p.read_file(b"/fat/CAPS.TOM", &mut buf).unwrap();
    assert!(r.n > 0 && !r.more);
    // The library's directory and its listing are the volume's.
    assert!(p.dir_exists(b"/fat/PKG"));
    let mut name = [0u8; NAME_BUF];
    use azos_packages::update::Store as _;
    let n = p.entry(b"/fat/PKG", 0, &mut name).unwrap().unwrap();
    assert_eq!(&name[..n], b"0A0B0C0D.AZP");
    drop(p);
    // Only the volume's root lists it.
    let staged_names = {
        let mut w = a.world.borrow_mut();
        let v = w.vol.as_mut().unwrap();
        let root = v.root();
        v.readdir(root).unwrap().into_iter().map(|e| e.name).collect::<Vec<_>>()
    };
    assert_eq!(staged_names, vec![b"0A0B0C0D.AZP".to_vec()]);
    // Names of other directories sharing a prefix are not the library's.
    let mut p = Paths::new(EngineFiles(a.world.clone()));
    p.write_file(b"/fat/PKGX", b"not under the stage directory").unwrap();
    assert!(a.world.borrow().boot.contains_key(&b"/fat/PKGX"[..]));
}

/// A file that does not open and whose name cannot be read is not a missing file: the scan of the staged packages would skip it.
/// Canary (by hand): `Paths::open` answering `Missing` for it.
#[test]
fn unanswered_name_is_not_missing() {
    let a = Az::boot_only();
    let mut p = Paths::new(EngineFiles(a.world.clone()));
    let path = b"/fat/CAPS.TOM";
    let mut buf = vec![0u8; 16384];
    a.world.borrow_mut().deny_open.insert(path.to_vec());
    assert_eq!(p.read_file(path, &mut buf), Err(VolErr::Io), "it is there");
    a.world.borrow_mut().no_stat.insert(path.to_vec());
    assert_eq!(p.read_file(path, &mut buf), Err(VolErr::Io), "no one can say");
    assert_eq!(p.read_file(b"/fat/NONE.TOM", &mut buf), Err(VolErr::Missing));
    use azos_packages::update::{IoErr, Store as _};
    assert_eq!(p.open_read(path), Err(IoErr::Io), "the update's reader answers the same");
    assert_eq!(p.open_read(b"/fat/NONE.TOM"), Err(IoErr::Missing));
}

/// Each path is a name beneath the directory of its own volume, and beneath no other.
/// Mutant `pkg-volume-has-no-name`: `/pkg` is on no volume.
#[test]
fn a_path_is_named_beneath_its_own_volume() {
    let at = |path: &[u8]| {
        let mut out = [0xffu8; PATH_MAX];
        locate(b"/fat", path, &mut out).map(|(tree, n)| (tree, out[..n].to_vec()))
    };
    assert_eq!(at(STAGE_MOUNT), Some((Tree::Package, b".\0".to_vec())));
    assert_eq!(at(b"/pkg/JOURNAL.BIN"), Some((Tree::Package, b"JOURNAL.BIN\0".to_vec())));
    assert_eq!(at(b"/fat"), Some((Tree::Boot, b".\0".to_vec())));
    assert_eq!(at(b"/fat/PKG/SYS_B/KERN.BIN"), Some((Tree::Boot, b"PKG/SYS_B/KERN.BIN\0".to_vec())));
    for elsewhere in [&b"/"[..], b"/pkgx/A", b"/fatx", b"/tmp/pkg", b"pkg/A", b""] {
        assert_eq!(at(elsewhere), None, "{elsewhere:?}");
    }
    let long = |n: usize| [&b"/pkg/"[..], &vec![b'A'; n]].concat();
    assert_eq!(at(&long(PATH_MAX - 1)).map(|(_, name)| name.len()), Some(PATH_MAX));
    assert_eq!(at(&long(PATH_MAX)), None, "the NUL has no room");
}

/// The package volume is the granted directory on an azvol volume. Two of them name none.
#[test]
fn the_package_directory_is_the_one_on_azvol() {
    let (fat, tmpfs, azvol) = (1, 2, 4);
    assert_eq!(package_dir([("own", fat), ("slots", fat), ("packages", azvol)]), Some("packages"));
    assert_eq!(package_dir([("own", fat), ("unmounted", tmpfs)]), None);
    assert_eq!(package_dir([("a", azvol), ("b", azvol)]), None);
}

/// **Canary**: `dir_exists` answering for `/fat/PKG` on the boot volume stages
/// a package the kernel's apply never reads.
#[test]
fn with_no_volume_an_install_is_refused_because_nothing_would_apply_it() {
    let mut a = Az::boot_only();
    assert!(!Paths::new(EngineFiles(a.world.clone())).on_volume());
    let bytes = build(&Spec::acme(), &author());
    let (cap, len) = a.put(7, &bytes);
    let r = a.service().install(cap, len);
    assert_eq!(r[0], azos_packages::status(step::IO, azos_packages::io::NO_STAGE_DIR), "{r:?}");
    assert_eq!(step_name(r[0]), "no package volume mounted at /pkg");
    let w = a.world.borrow();
    assert!(!w.boot.keys().any(|k| k.ends_with(b".AZP")), "nothing is staged on the boot volume");
    assert!(!w.boot.contains_key(&b"/fat/PKG/JOURNAL.BIN"[..]), "and no decision is written for it");
}

/// A distinct package per `i`: its own name, program and row.
fn numbered(i: usize) -> Vec<u8> {
    let mut s = Spec::acme();
    s.name = format!("acme-{i}");
    let image = format!("PKG{i}.ELF");
    s.images = vec![(image.clone(), (0..200u32).map(|b| (b as usize * 5 + i) as u8).collect())];
    s.rows = row(&image, "best_effort", 20, "{ kind = \"endpoint\", target = \"endpoint.acme\", perm = \"rw\" }");
    build(&s, &author())
}

/// One kernel boot's apply over the volume.
fn kernel_boot(a: &mut Az, prior: u32) -> crate::apply::pkg_apply::Applied {
    use crate::apply::{boot, pkg_apply, signed_device, Log};
    let mut t = signed_device().topology();
    let mut w = a.world.borrow_mut();
    pkg_apply::apply(w.vol.as_mut().unwrap(), &mut t, &boot(prior), &mut Log::default())
}

/// `n` packages, each installed, applied on a boot and confirmed on the next: `n` restore points.
fn keep_restore_points(a: &mut Az, n: usize) {
    for i in 0..n {
        let (cap, len) = a.put(10 + i, &numbered(i));
        assert_eq!(a.service().install(cap, len)[0], 0, "install {i}");
        assert!(kernel_boot(a, 0).trial.is_some(), "boot applying package {i}");
        kernel_boot(a, 0);
    }
}

/// The installer and the kernel's apply on one volume: the installer stages,
/// the kernel applies and keeps a restore point per confirmed trial, the
/// installer lists them and asks for the old ones to go, the next boot deletes
/// them. **Canary**: `excess` offering the trial (or `prune` not reading the
/// requests already made) turns the second half red.
#[test]
fn the_installer_prunes_the_restore_points_and_the_next_boot_drops_them() {
    let mut a = Az::with_volume();
    let mut buf = Box::new([0u8; snap::BUF]);
    let mut paths = Paths::new(EngineFiles(a.world.clone()));
    assert!(paths.on_volume());
    assert_eq!(snap::list(&mut paths, &mut buf), Ok(snap::Points { kept: 0, trial: false }), "nothing applied yet");
    assert_eq!(snap::prune(&mut paths, 3, &mut buf), Ok(0));
    keep_restore_points(&mut a, 5);
    assert_eq!(snap::list(&mut paths, &mut buf), Ok(snap::Points { kept: 5, trial: false }));
    // The installer keeps three: it asks for the two oldest, once.
    let ids: Vec<u64> = a.world.borrow_mut().vol.as_mut().unwrap().snapshots().iter().map(|s| s.id).collect();
    assert_eq!(snap::prune(&mut paths, 3, &mut buf), Ok(2));
    assert_eq!(snap::prune(&mut paths, 3, &mut buf), Ok(0), "already asked");
    let asked = {
        let mut w = a.world.borrow_mut();
        let v = w.vol.as_mut().unwrap();
        let root = v.root();
        let e = v.lookup(root, azos_pkg::apply::DELETE_REQUESTS).expect("the requests are on the volume");
        let mut b = vec![0u8; v.stat(e.ino).unwrap().size as usize];
        v.read(e.ino, 0, &mut b).unwrap();
        azos_pkg::apply::requested(&b).collect::<Vec<_>>()
    };
    assert_eq!(asked, ids[..2].to_vec(), "the oldest two");
    // Nothing is deleted until the kernel's next boot.
    assert_eq!(a.world.borrow_mut().vol.as_mut().unwrap().snapshots().len(), 5);
    kernel_boot(&mut a, 0);
    let left: Vec<u64> = a.world.borrow_mut().vol.as_mut().unwrap().snapshots().iter().map(|s| s.id).collect();
    assert_eq!(left, ids[2..].to_vec(), "the restore points the installer kept");
    assert_eq!(snap::list(&mut paths, &mut buf), Ok(snap::Points { kept: 3, trial: false }));
    assert_eq!(snap::prune(&mut paths, 3, &mut buf), Ok(0));
    // A new package begins a trial; retention 0 asks for every restore point
    // and never for the one on probation.
    let (cap, len) = a.put(40, &numbered(5));
    assert_eq!(a.service().install(cap, len)[0], 0);
    let trial = kernel_boot(&mut a, 0).trial.expect("a trial");
    assert_eq!(snap::list(&mut paths, &mut buf), Ok(snap::Points { kept: 3, trial: true }));
    assert_eq!(snap::prune(&mut paths, 0, &mut buf), Ok(3));
    kernel_boot(&mut a, 1);
    let left: Vec<u64> = a.world.borrow_mut().vol.as_mut().unwrap().snapshots().iter().map(|s| s.id).collect();
    assert_eq!(left, vec![trial], "only the trial's snapshot is left");
    // The volume checks clean after all of it.
    assert!(a.world.borrow_mut().vol.as_mut().unwrap().check(true).unwrap().is_clean());
}

const TABLE_AT: &[u8] = b"/fat/PKG/APPLY.TBL";
const REQUESTS_AT: &[u8] = b"/fat/PKG/SNAPDEL.REQ";

/// A volume whose table lists the restore points 1 to 5, and `asked` as the requests file.
fn five_points(asked: &[u8]) -> (Az, Paths<EngineFiles>) {
    use azos_pkg::apply::{encode_table, SnapRec, SnapState, TABLE_MAX};
    let a = Az::with_volume();
    let mut paths = Paths::new(EngineFiles(a.world.clone()));
    let recs: Vec<SnapRec> = (1..=5).map(|id| SnapRec::new(id, id, 0, SnapState::Kept, b"t")).collect();
    let mut t = vec![0u8; TABLE_MAX];
    let n = encode_table(&recs, &[], &mut t).unwrap();
    paths.append(TABLE_AT, &t[..n]).unwrap();
    paths.append(REQUESTS_AT, asked).unwrap();
    (a, paths)
}

/// `n` requests for ids the table does not list.
fn filler(n: usize) -> Vec<u8> {
    (0..n as u64).flat_map(|i| azos_pkg::apply::request(1000 + i)).collect()
}

fn asked_len(paths: &mut Paths<EngineFiles>) -> usize {
    let mut b = vec![0u8; azos_pkg::apply::DELETE_REQUESTS_MAX + 64];
    paths.read_file(REQUESTS_AT, &mut b).unwrap().n
}

/// A file that is there but will not open is an error: read as absent, the
/// installer asks again for the ids it already asked for.
#[test]
fn a_table_or_request_file_that_will_not_open_is_an_error_and_not_an_absent_file() {
    let asked: Vec<u8> = (1..=2).flat_map(azos_pkg::apply::request).collect();
    let (a, mut paths) = five_points(&asked);
    let mut buf = Box::new([0u8; snap::BUF]);
    a.world.borrow_mut().deny_open.insert(b"/pkg/SNAPDEL.REQ".to_vec());
    assert_eq!(snap::prune(&mut paths, 3, &mut buf), Err(VolErr::Io));
    a.world.borrow_mut().deny_open.clear();
    assert_eq!(asked_len(&mut paths), asked.len(), "nothing was appended");
    assert_eq!(snap::prune(&mut paths, 3, &mut buf), Ok(0), "ids 1 and 2 were already asked for");
    a.world.borrow_mut().deny_open.insert(b"/pkg/APPLY.TBL".to_vec());
    assert_eq!(snap::list(&mut paths, &mut buf), Err(VolErr::Io));
    assert_eq!(snap::prune(&mut paths, 3, &mut buf), Err(VolErr::Io));
}

#[test]
fn a_request_file_with_a_partial_record_is_refused_and_left_alone() {
    let mut asked = filler(1);
    asked.extend_from_slice(&[1, 2, 3, 4]);
    let (_a, mut paths) = five_points(&asked);
    let mut buf = Box::new([0u8; snap::BUF]);
    assert_eq!(snap::prune(&mut paths, 3, &mut buf), Err(VolErr::Io));
    assert_eq!(asked_len(&mut paths), asked.len());
}

#[test]
fn a_request_file_past_the_limit_is_refused_even_with_nothing_to_add() {
    let max = azos_pkg::apply::DELETE_REQUESTS_MAX;
    let (_a, mut paths) = five_points(&filler(max / 8 + 1));
    let mut buf = Box::new([0u8; snap::BUF]);
    assert_eq!(snap::prune(&mut paths, 5, &mut buf), Err(VolErr::TooLarge));
    assert_eq!(asked_len(&mut paths), max + 8);
}

/// The limit is inclusive: a file of exactly `DELETE_REQUESTS_MAX` is read, and
/// a request that would take it past the limit is refused whole.
#[test]
fn request_file_grows_to_limit() {
    let max = azos_pkg::apply::DELETE_REQUESTS_MAX;
    let mut buf = Box::new([0u8; snap::BUF]);
    let (_a, mut paths) = five_points(&filler(max / 8));
    assert_eq!(snap::prune(&mut paths, 5, &mut buf), Ok(0), "a full file is read");
    assert_eq!(snap::prune(&mut paths, 3, &mut buf), Err(VolErr::TooLarge), "no room for two more");
    assert_eq!(asked_len(&mut paths), max);
    let (_a, mut paths) = five_points(&filler(max / 8 - 2));
    assert_eq!(snap::prune(&mut paths, 3, &mut buf), Ok(2), "two fit exactly");
    assert_eq!(asked_len(&mut paths), max);
    let (_a, mut paths) = five_points(&filler(max / 8 - 1));
    assert_eq!(snap::prune(&mut paths, 3, &mut buf), Err(VolErr::TooLarge), "two do not fit in one");
    assert_eq!(asked_len(&mut paths), max - 8, "and none is written");
}

/// The kernel reads the requests up to the installer's limit: a request in the
/// last record that fits is honoured, the one after it is not.
#[test]
fn kernel_honours_requests_to_limit() {
    use azos_pkg::apply::{request, DELETE_REQUESTS_MAX as MAX};
    let mut a = Az::with_volume();
    keep_restore_points(&mut a, 2);
    let ids: Vec<u64> = a.world.borrow_mut().vol.as_mut().unwrap().snapshots().iter().map(|s| s.id).collect();
    assert_eq!(ids.len(), 2);
    let mut asked = filler(MAX / 8 - 1);
    asked.extend(request(ids[0]));
    asked.extend(request(ids[1]));
    assert_eq!(asked.len(), MAX + 8);
    Paths::new(EngineFiles(a.world.clone())).append(REQUESTS_AT, &asked).unwrap();
    kernel_boot(&mut a, 0);
    let left: Vec<u64> = a.world.borrow_mut().vol.as_mut().unwrap().snapshots().iter().map(|s| s.id).collect();
    assert_eq!(left, vec![ids[1]], "the request inside the limit was honoured, the one past it was not");
}

/// A device with the installer's volume gone has nothing to prune.
#[test]
fn no_volume_no_restore_points() {
    let a = Az::boot_only();
    let mut paths = Paths::new(EngineFiles(a.world.clone()));
    let mut buf = Box::new([0u8; snap::BUF]);
    assert_eq!(snap::list(&mut paths, &mut buf), Ok(snap::Points::default()));
    assert_eq!(snap::prune(&mut paths, 0, &mut buf), Ok(0));
}

/// **An update staged over the files of a FAT32 boot volume**: the slot's
/// directory is listed with `.` and `..` (a FAT32 subdirectory has them), and
/// the second stage into the same slot clears the first set's files, not the
/// directory itself. `Paths` leaves the dot entries out of what the stager
/// sees; with them in, `clear_dir` tries to remove `.` and the stage is
/// refused `Io(Dir)`.
#[test]
fn staged_twice_clears_old_set() {
    let mut az = Az::boot_only();
    for epoch in [5u32, 6] {
        let bundle = super::update::good(epoch);
        let (cap, len) = az.put(7, &bundle);
        let reply = az.service().update(cap, len);
        assert_eq!(reply[0], 0, "epoch {epoch}: {}", step_name(reply[0]));
    }
    let w = az.world.borrow();
    for (_, name, bytes) in &super::update::parts(6, 3, &super::owner()) {
        assert_eq!(w.boot.get(format!("/fat/PKG/SYS_B/{name}").as_bytes()), Some(bytes), "{name}");
    }
    assert!(w.boot.keys().all(|k| !k.ends_with(b"/.") && !k.ends_with(b"/..")), "no dot entry was ever written or removed");
}

/// The installer asks the kernel again which slot is free before it replaces a set, and hears the slot that runs.
/// **Mutants** `pkgd-slot-not-asked-again`, `pkgd-running-untold`: red.
#[test]
fn installer_asks_for_the_slot_again() {
    let mut az = Az::boot_only();
    let (cap, len) = az.put(7, &super::update::good(5));
    assert_eq!(az.service().update(cap, len)[0], 0);
    let sets = |az: &Az| az.world.borrow().boot.iter().filter(|(k, _)| k.starts_with(b"/fat/PKG/SYS_")).map(|(k, v)| (k.clone(), v.clone())).collect::<Vec<_>>();
    let chosen = sets(&az);
    az.world.borrow_mut().slots_later = Some((1, 0, Some(0)));
    let (cap, len) = az.put(8, &super::update::good(6));
    let reply = az.service().update(cap, len);
    assert_eq!(step_name(reply[0]), "update slot");
    assert_eq!(sets(&az), chosen);

    let main = include_str!("../../../../userspace/services/pkgd/src/main.rs");
    assert!(main.contains("Some((active, last_good, sys::families::ota_status_running(o.value)))"));
}

/// **The installer keeps a file's handle whole.** Every file the machine opens here is named by a word with bits above
/// 32 ([`file_word`]), as a capability is on a 64-bit kernel.
///
/// **Canary** (`pkg-handle-narrow-canary`): the word is cut to 32 bits, names no open file, and nothing is staged.
#[test]
fn wide_handles_stage_an_update() {
    let mut az = Az::boot_only();
    let (cap, len) = az.put(7, &super::update::good(5));
    let _ = az.service().update(cap, len);
    let w = az.world.borrow();
    assert!(w.boot.keys().any(|k| k.starts_with(b"/fat/PKG/SYS_B/")), "staged");
    assert!(w.next > 0 && w.opens.is_empty(), "every file opened was closed by its own handle");
}

/// **An update is staged only for a caller whose `ota` ceiling holds the
/// stage**, read from the badge the kernel stamped on its call capability
/// (`azos_common::envelope::ota_badge`): `full` and `cautious` stage; `slow`,
/// `contained` and a call with no badge are refused `Envelope` before a file is
/// written, and the refusal is journalled.
///
/// **Canary** (`pkg-stage-gate-canary`): the installer's store asks nothing,
/// and the refused callers below stage.
#[test]
fn update_staged_with_ota_row() {
    use azos_packages::update::Refusal;
    for (badge, held) in [
        (azos_common::envelope::ota_badge(0) as u64, true),
        (azos_common::envelope::ota_badge(1) as u64, true),
        (azos_common::envelope::ota_badge(2) as u64, false),
        (azos_common::envelope::ota_badge(3) as u64, false),
        (0, false),
        (u64::MAX, false),
    ] {
        let mut az = Az::boot_only();
        az.caller = badge;
        let bundle = super::update::good(5);
        let (cap, len) = az.put(7, &bundle);
        let reply = az.service().update(cap, len);
        let w = az.world.borrow();
        let staged = w.boot.keys().any(|k| k.starts_with(b"/fat/PKG/SYS_B/"));
        assert_eq!(staged, held, "badge {badge}: files staged");
        if held {
            assert_eq!(reply[0], 0, "badge {badge}: {}", step_name(reply[0]));
        } else {
            assert_eq!(reply[0], Refusal::Envelope.code(), "badge {badge}: {}", step_name(reply[0]));
            let journal = w.boot.get(&b"/fat/PKG/JOURNAL.BIN"[..]).expect("the refusal is journalled");
            assert_eq!(journal.len() % PROVENANCE_SIZE, 0);
            let last = ProvenanceRecord::from_bytes(&journal[journal.len() - PROVENANCE_SIZE..]).unwrap();
            assert_eq!((last.rule, last.verdict), (Rule::PackageInstall as u8, Verdict::Refuse as u8));
            assert_eq!(last.n[2], Refusal::Envelope.code(), "badge {badge}: the record names the envelope");
        }
    }
}
