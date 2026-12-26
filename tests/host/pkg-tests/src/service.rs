// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The installer (`userspace/lib/packages`) over an in-memory volume: the same
//! code `pkgd` runs, with the volume's failures under the test's control.

use super::*;
use azos_decision::{ProvenanceRecord, Rule, Verdict, PROVENANCE_SIZE};
use azos_idl::{Cap, MsgDesc, Transport};
use azos_packages::service::REQUEST_MAX;
use azos_packages::update::{FileHandle, IoErr, Source, Store, NAME_BUF};
use azos_packages::{
    id_words, step, step_name, status, FetchErr, Packages, PackagesClient, PackagesIdl, PkgMem, Read, Remote, Service,
    VolErr, Volume, Work,
};
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::rc::Rc;

#[derive(Default)]
pub struct MemVol {
    pub files: BTreeMap<Vec<u8>, Vec<u8>>,
    pub dirs: BTreeSet<Vec<u8>>,
    pub caps: HashMap<azos_abi::cap::HandleWord, Vec<u8>>,
    pub fail_append: bool,
    pub fail_write: bool,
    pub fail_remove: bool,
    pub clock: u64,
    /// The wall clock in UTC seconds.
    pub wall: u32,
    /// The active and last confirmed slot the OTA endpoint reports; `None` is
    /// an installer whose row grants no OTA endpoint.
    pub slots: Option<(u8, u8)>,
    /// What it says once it was asked: the record changed meanwhile.
    pub slots_later: Option<(u8, u8)>,
    /// The slot this boot runs from, when it is not the active one; `Some(None)`: nothing says which.
    pub running: Option<Option<u8>>,
    /// Open files: path, read position, buffer being written (committed at
    /// close, as a FAT volume does), whether it is a write.
    pub handles: HashMap<FileHandle, (Vec<u8>, usize, Vec<u8>, bool)>,
    pub next_handle: FileHandle,
    /// Writes of the stager's streams fail.
    pub fail_stream_write: bool,
    /// The entry of any directory from which its listing fails.
    pub unlisted_from: Option<usize>,
    /// A file that is there and cannot be read.
    pub unread: Option<Vec<u8>>,
    /// A request gets no memory.
    pub no_memory: bool,
    /// The bytes each request took, and those not given back yet.
    pub taken: Vec<usize>,
    pub held: Rc<Cell<usize>>,
}

/// The memory of a request, counted until it is dropped.
pub struct Lent {
    bytes: Vec<u8>,
    held: Rc<Cell<usize>>,
}

impl AsMut<[u8]> for Lent {
    fn as_mut(&mut self) -> &mut [u8] {
        &mut self.bytes
    }
}

impl Drop for Lent {
    fn drop(&mut self) {
        self.held.set(self.held.get() - self.bytes.len());
    }
}

impl MemVol {
    /// A volume holding a device's signed topology (CAPS.TOM, CAPS.SIG,
    /// SCHED.TOM), signed by `signer`.
    pub fn device(d: &Device0, signer: &SigningKey) -> Self {
        let mut v = MemVol { clock: 1000, slots: Some((0, 0)), ..Default::default() };
        // The build provisions the staging directory with the volume.
        v.dirs.insert(b"/fat/PKG".to_vec());
        v.files.insert(b"/fat/CAPS.TOM".to_vec(), d.caps.clone().into_bytes());
        v.files.insert(b"/fat/CAPS.SIG".to_vec(), dsig(signer, d.caps.as_bytes()));
        v.files.insert(b"/fat/SCHED.TOM".to_vec(), d.sched.clone().into_bytes());
        v
    }

    pub fn staged(&self) -> Vec<String> {
        self.files
            .keys()
            .filter(|k| k.starts_with(b"/fat/PKG/") && k.ends_with(b".AZP"))
            .map(|k| String::from_utf8_lossy(k).into_owned())
            .collect()
    }

    pub fn journal(&self) -> Vec<ProvenanceRecord> {
        let j = self.files.get(&b"/fat/PKG/JOURNAL.BIN"[..]).cloned().unwrap_or_default();
        assert_eq!(j.len() % PROVENANCE_SIZE, 0);
        j.chunks(PROVENANCE_SIZE).map(|c| ProvenanceRecord::from_bytes(c).unwrap()).collect()
    }
}

/// The source of a test that fetches nothing: the installer is never sent to it.
pub struct NoRemote;

impl Remote for NoRemote {
    fn get(&mut self, _rows: &[u8], _buf: &mut [u8]) -> Result<usize, FetchErr> {
        panic!("this test fetches nothing");
    }
    fn get_sibling(&mut self, _rows: &[u8], _name: &str, _buf: &mut [u8]) -> Result<usize, FetchErr> {
        panic!("this test fetches nothing");
    }
}

fn fill(src: &[u8], buf: &mut [u8]) -> Read {
    let n = src.len().min(buf.len());
    buf[..n].copy_from_slice(&src[..n]);
    Read { n, more: src.len() > buf.len() }
}

/// The volume the service is given: a handle on the test's own, so the test
/// can look at what the service did.
pub struct Shared<'a>(pub &'a RefCell<MemVol>);

/// The update bundle: the client's object, read from a copy.
pub struct MemBundle(pub Vec<u8>);

impl Source for MemBundle {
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

impl Store for Shared<'_> {
    fn slot_is_free(&mut self, slot: u8) -> bool {
        self.boot_slots().is_some_and(|(active, _, running)| azos_packages::update::free_slot(active, running) == Ok(slot))
    }
    fn open_read(&mut self, path: &[u8]) -> Result<FileHandle, IoErr> {
        let mut v = self.0.borrow_mut();
        if !v.files.contains_key(path) {
            return Err(IoErr::Missing);
        }
        v.next_handle += 1;
        let h = v.next_handle;
        v.handles.insert(h, (path.to_vec(), 0, Vec::new(), false));
        Ok(h)
    }
    fn read(&mut self, h: FileHandle, buf: &mut [u8]) -> Result<usize, IoErr> {
        let mut v = self.0.borrow_mut();
        let (path, pos, _, _) = v.handles.get(&h).cloned().ok_or(IoErr::Io)?;
        let f = v.files.get(&path).ok_or(IoErr::Missing)?;
        let n = buf.len().min(f.len().saturating_sub(pos));
        buf[..n].copy_from_slice(&f[pos..pos + n]);
        v.handles.get_mut(&h).unwrap().1 += n;
        Ok(n)
    }
    fn open_write(&mut self, path: &[u8]) -> Result<FileHandle, IoErr> {
        let mut v = self.0.borrow_mut();
        v.files.insert(path.to_vec(), Vec::new());
        v.next_handle += 1;
        let h = v.next_handle;
        v.handles.insert(h, (path.to_vec(), 0, Vec::new(), true));
        Ok(h)
    }
    fn write(&mut self, h: FileHandle, data: &[u8]) -> Result<(), IoErr> {
        let mut v = self.0.borrow_mut();
        if v.fail_stream_write {
            return Err(IoErr::Io);
        }
        v.handles.get_mut(&h).ok_or(IoErr::Io)?.2.extend_from_slice(data);
        Ok(())
    }
    fn close(&mut self, h: FileHandle) -> Result<(), IoErr> {
        let mut v = self.0.borrow_mut();
        if let Some((path, _, buf, true)) = v.handles.remove(&h) {
            v.files.insert(path, buf);
        }
        Ok(())
    }
    fn remove(&mut self, path: &[u8]) -> Result<(), IoErr> {
        let mut v = self.0.borrow_mut();
        if v.fail_remove {
            return Err(IoErr::Io);
        }
        v.files.remove(path).map(|_| ()).ok_or(IoErr::Missing)
    }
    fn ensure_dir(&mut self, path: &[u8]) -> Result<(), IoErr> {
        self.0.borrow_mut().dirs.insert(path.to_vec());
        Ok(())
    }
    fn entry(&mut self, dir: &[u8], index: usize, name: &mut [u8; NAME_BUF]) -> Result<Option<usize>, IoErr> {
        let v = self.0.borrow();
        if v.unlisted_from.is_some_and(|i| index >= i) {
            return Err(IoErr::Io);
        }
        let prefix = [dir, b"/"].concat();
        let mut names = v.files.keys().filter_map(|k| k.strip_prefix(&prefix[..])).filter(|r| !r.contains(&b'/'));
        let Some(e) = names.nth(index) else { return Ok(None) };
        name[..e.len()].copy_from_slice(e);
        Ok(Some(e.len()))
    }
}

impl<'a> Volume for Shared<'a> {
    type Memory = Lent;
    type Bundle = MemBundle;
    type Reader = Shared<'a>;

    fn memory(&mut self, bytes: usize) -> Option<Lent> {
        let mut v = self.0.borrow_mut();
        if v.no_memory {
            return None;
        }
        v.taken.push(bytes);
        v.held.set(v.held.get() + bytes);
        Some(Lent { bytes: vec![0; bytes], held: v.held.clone() })
    }

    fn reader(&mut self) -> Shared<'a> {
        Shared(self.0)
    }

    fn read_file(&mut self, path: &[u8], buf: &mut [u8]) -> Result<Read, VolErr> {
        let v = self.0.borrow();
        if v.unread.as_deref() == Some(path) {
            return Err(VolErr::Io);
        }
        v.files.get(path).map(|f| fill(f, buf)).ok_or(VolErr::Missing)
    }
    fn read_package(&mut self, cap: Cap<PkgMem>, len: usize, buf: &mut [u8]) -> Result<usize, VolErr> {
        // The object is the installer's after the call: reading releases it.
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
        // Released whether or not it opens: the object is the installer's.
        let obj = self.0.borrow_mut().caps.remove(&cap.raw()).ok_or(VolErr::Io)?;
        if obj.len() < len {
            return Err(VolErr::Io);
        }
        Ok(MemBundle(obj[..len].to_vec()))
    }
    fn boot_slots(&mut self) -> Option<(u8, u8, Option<u8>)> {
        let mut v = self.0.borrow_mut();
        let (active, last_good) = v.slots?;
        if let Some(later) = v.slots_later.take() {
            v.slots = Some(later);
        }
        Some((active, last_good, v.running.unwrap_or(Some(active))))
    }
    fn write_file(&mut self, path: &[u8], data: &[u8]) -> Result<(), VolErr> {
        let mut v = self.0.borrow_mut();
        if v.fail_write {
            return Err(VolErr::Io);
        }
        v.files.insert(path.to_vec(), data.to_vec());
        Ok(())
    }
    fn append(&mut self, path: &[u8], data: &[u8]) -> Result<(), VolErr> {
        let mut v = self.0.borrow_mut();
        if v.fail_append {
            return Err(VolErr::Io);
        }
        v.files.entry(path.to_vec()).or_default().extend_from_slice(data);
        Ok(())
    }
    fn dir_exists(&mut self, dir: &[u8]) -> bool {
        self.0.borrow().dirs.contains(dir)
    }
    fn now_ns(&mut self) -> u64 {
        let mut v = self.0.borrow_mut();
        v.clock += 1;
        v.clock
    }
    fn wall_secs(&mut self) -> u32 {
        self.0.borrow().wall
    }
}

/// The installer, with a topology key it trusts and this fixture's device.
pub struct Rig {
    pub vol: RefCell<MemVol>,
    work: Box<Work>,
    topo: Box<Topology<'static>>,
}

impl Rig {
    pub fn new(vol: MemVol) -> Self {
        Rig { vol: RefCell::new(vol), work: Box::new(Work::new()), topo: Box::new(Topology::empty()) }
    }

    pub fn service(&mut self) -> Service<'_, Shared<'_>, NoRemote> {
        self.service_with(NoRemote)
    }

    /// The installer fetching from `remote`.
    pub fn service_with<R: Remote>(&mut self, remote: R) -> Service<'_, Shared<'_>, R> {
        Service::new(Shared(&self.vol), remote, &mut self.work, &mut self.topo, *owner().verifying_key().as_bytes(), device())
    }

    /// A memory object holding `bytes`, as the capability and the length.
    pub fn put(&self, handle: azos_abi::cap::HandleWord, bytes: &[u8]) -> (Cap<PkgMem>, u32) {
        self.vol.borrow_mut().caps.insert(handle, bytes.to_vec());
        (Cap::from_raw(handle), bytes.len() as u32)
    }
}

fn dev() -> Device0 {
    Device0::with_signers(&signer_text("acme", &author(), CEILING))
}

fn rig() -> Rig {
    Rig::new(MemVol::device(&dev(), &owner()))
}

/// A package of one program, whose bytes are its name's alone: one digest has one row.
fn spec(name: &str) -> Spec {
    let mut s = Spec::acme();
    s.images = vec![(name.into(), (0..64u8).chain(name.bytes()).collect())];
    s.rows = row(name, "best_effort", 20, "{ kind = \"endpoint\", target = \"endpoint.acme\", perm = \"rw\" }");
    s
}

#[test]
fn install_stages_the_package_and_journals_the_decision() {
    let mut r = rig();
    let bytes = build(&Spec::acme(), &author());
    let (cap, len) = r.put(7, &bytes);
    let reply = r.service().install(cap, len);
    assert_eq!(reply[0], 0, "{}", step_name(reply[0]));
    assert_eq!(reply[2], 1, "one row");
    let staged = r.vol.borrow().staged();
    assert_eq!(staged.len(), 1);
    assert!(staged[0].starts_with("/fat/PKG/") && staged[0].ends_with(".AZP"));
    assert_eq!(r.vol.borrow().files[staged[0].as_bytes()], bytes, "the whole signed package is what is staged");
    assert!(r.vol.borrow().caps.is_empty(), "the capability is the installer's, and is closed");
    let j = r.vol.borrow().journal();
    assert_eq!(j.len(), 1);
    assert_eq!((j[0].rule, j[0].verdict), (Rule::PackageInstall as u8, Verdict::Admit as u8));
    assert_eq!(j[0].image_hash_prefix, reply[1]);
    assert!(j[0].clock_ns > 1000);
    // It is listed, by id.
    let id = azos_pkg::Package::parse(&bytes).unwrap().id();
    assert_eq!(r.service().installed(0), id_words(&id));
    assert_eq!(r.service().installed(1), [0; 4]);
}

/// A source that delivers what it is told to, and keeps what it was asked.
pub struct Fake {
    out: Result<Vec<u8>, FetchErr>,
    pub rows: Vec<u8>,
    pub calls: u32,
    /// The files beside the one the rows name, by name.
    pub siblings: std::collections::BTreeMap<String, Result<Vec<u8>, FetchErr>>,
    /// The names asked of `get_sibling`, in order.
    pub asked: Vec<String>,
}

impl Fake {
    pub fn new(out: Result<Vec<u8>, FetchErr>) -> Self {
        Fake { out, rows: Vec::new(), calls: 0, siblings: Default::default(), asked: Vec::new() }
    }

    /// A source that delivers `files` by name and nothing as the package itself.
    pub fn repository(files: &[(&str, Vec<u8>)]) -> Self {
        let mut f = Fake::new(Err(FetchErr::Status));
        f.siblings = files.iter().map(|(n, b)| (n.to_string(), Ok(b.clone()))).collect();
        f
    }
}

impl Remote for Fake {
    fn get(&mut self, rows: &[u8], buf: &mut [u8]) -> Result<usize, FetchErr> {
        self.calls += 1;
        self.rows = rows.to_vec();
        let bytes = self.out.clone()?;
        buf[..bytes.len()].copy_from_slice(&bytes);
        Ok(bytes.len())
    }
    fn get_sibling(&mut self, rows: &[u8], name: &str, buf: &mut [u8]) -> Result<usize, FetchErr> {
        self.calls += 1;
        self.rows = rows.to_vec();
        self.asked.push(name.to_string());
        let bytes = self.siblings.get(name).cloned().unwrap_or(Err(FetchErr::Status))?;
        if bytes.len() > buf.len() {
            return Err(FetchErr::TooLarge);
        }
        buf[..bytes.len()].copy_from_slice(&bytes);
        Ok(bytes.len())
    }
}

pub const SOURCE_ROWS: &[u8] = b"host=packages.example.org\naddr=203.0.113.7:443\npath=/acme.pkg\npin_1=00\n";

/// A package that arrives from the source is installed as one a client hands
/// over: the same staged file, the same journal record.
#[test]
fn fetch_installs_what_the_source_delivers() {
    let mut r = rig();
    let bytes = build(&Spec::acme(), &author());
    r.vol.borrow_mut().files.insert(b"/fat/PKG/SOURCE.CFG".to_vec(), SOURCE_ROWS.to_vec());
    let mut svc = r.service_with(Fake::new(Ok(bytes.clone())));
    let reply = svc.fetch();
    assert_eq!(reply[0], 0, "{}", step_name(reply[0]));
    assert_eq!(reply[2], 1, "one row");
    assert_eq!((svc.remote.calls, svc.remote.rows.as_slice()), (1, SOURCE_ROWS), "the source was given the rows of the volume");
    drop(svc);
    let staged = r.vol.borrow().staged();
    assert_eq!(staged.len(), 1);
    assert_eq!(r.vol.borrow().files[staged[0].as_bytes()], bytes);
    let j = r.vol.borrow().journal();
    assert_eq!(j.len(), 1);
    assert_eq!((j[0].rule, j[0].verdict), (Rule::PackageInstall as u8, Verdict::Admit as u8));
    // The same package, again, is a duplicate.
    assert_eq!(azos_packages::step_of(r.service_with(Fake::new(Ok(bytes))).fetch()[0]), step::ALREADY_STAGED as usize);
}

/// The connection decides nothing about the package: bytes the device's
/// signers did not sign are refused and journalled however they came.
#[test]
fn fetch_refuses_a_package_the_signers_did_not_sign() {
    let mut r = rig();
    let mut bytes = build(&Spec::acme(), &author());
    let last = bytes.len() - 1;
    bytes[last] ^= 0xFF;
    r.vol.borrow_mut().files.insert(b"/fat/PKG/SOURCE.CFG".to_vec(), SOURCE_ROWS.to_vec());
    let reply = r.service_with(Fake::new(Ok(bytes))).fetch();
    assert_ne!(reply[0], 0);
    assert_ne!(azos_packages::step_of(reply[0]), step::FETCH as usize, "the package arrived; it was refused");
    assert!(r.vol.borrow().staged().is_empty());
    let j = r.vol.borrow().journal();
    assert_eq!(j.len(), 1, "a refusal is journalled");
    assert_eq!(j[0].verdict, Verdict::Refuse as u8);
}

/// A package that does not arrive is a status and records nothing.
#[test]
fn a_fetch_that_fails_is_a_status_and_leaves_no_trace() {
    let mut r = rig();
    // No rows on the volume: there is no source, and the transport is not tried.
    let mut svc = r.service_with(Fake::new(Ok(Vec::new())));
    assert_eq!(svc.fetch()[0], status(step::FETCH, FetchErr::NoSource.code()));
    assert_eq!(svc.remote.calls, 0);
    drop(svc);
    r.vol.borrow_mut().files.insert(b"/fat/PKG/SOURCE.CFG".to_vec(), SOURCE_ROWS.to_vec());
    for e in [FetchErr::Rows, FetchErr::Connect, FetchErr::Tls, FetchErr::Status, FetchErr::Io] {
        let reply = r.service_with(Fake::new(Err(e))).fetch();
        assert_eq!(reply, [status(step::FETCH, e.code()), 0, 0, 0], "{e:?}");
        assert_ne!(step_name(reply[0]), "?");
    }
    assert!(r.vol.borrow().staged().is_empty());
    assert!(r.vol.borrow().journal().is_empty(), "no package arrived: nothing to record");
    // One that does not fit is the refusal a client's too-large package gets.
    let reply = r.service_with(Fake::new(Err(FetchErr::TooLarge))).fetch();
    assert_eq!(step_name(reply[0]), "container");
    assert_eq!(r.vol.borrow().journal().len(), 1);
}

/// A staged file is named by four bytes of the package id, so another package
/// can have the same name. It must be staged under another one, and the
/// package already there left as it was.
///
/// The collision is made by hand (a 32-bit prefix is not ground in a test): the
/// victim's file is put where the newcomer's first name is.
#[test]
fn a_package_whose_name_is_taken_by_another_package_is_staged_elsewhere() {
    let mut r = rig();
    let victim = build(&spec("VICTIM.ELF"), &author());
    let attacker = build(&spec("ATTACK.ELF"), &author());
    let aid = azos_pkg::Package::parse(&attacker).unwrap().id();
    assert_ne!(azos_pkg::Package::parse(&victim).unwrap().id(), aid);
    let hex: String = aid[..4].iter().map(|b| format!("{b:02X}")).collect();
    let taken = format!("/fat/PKG/{hex}.AZP").into_bytes();
    r.vol.borrow_mut().files.insert(taken.clone(), victim.clone());

    let (cap, len) = r.put(1, &attacker);
    let reply = r.service().install(cap, len);
    assert_eq!(reply[0], 0, "{}", step_name(reply[0]));
    let v = r.vol.borrow();
    assert_eq!(v.files[&taken], victim, "the package that was there is untouched");
    let staged = v.staged();
    assert_eq!(staged.len(), 2, "{staged:?}");
    let other = staged.iter().find(|p| p.as_bytes() != &taken[..]).unwrap();
    assert_eq!(v.files[other.as_bytes()], attacker);
    // Its name is the next four bytes of its id.
    let next: String = aid[4..8].iter().map(|b| format!("{b:02X}")).collect();
    assert_eq!(*other, format!("/fat/PKG/{next}.AZP"));
    drop(v);
    // A second request for the same package is a duplicate, whichever name it
    // is under, and the journal holds the one install.
    let (cap, len) = r.put(2, &attacker);
    assert_eq!(azos_packages::step_of(r.service().install(cap, len)[0]), step::ALREADY_STAGED as usize);
    assert_eq!(r.vol.borrow().journal().len(), 1);
    // A failed journal removes the file the install wrote and no other.
    let mut s = spec("THIRD.ELF");
    s.version = "3.0".into();
    let third = build(&s, &author());
    let tid = azos_pkg::Package::parse(&third).unwrap().id();
    let thex: String = tid[..4].iter().map(|b| format!("{b:02X}")).collect();
    let tpath = format!("/fat/PKG/{thex}.AZP").into_bytes();
    r.vol.borrow_mut().files.insert(tpath.clone(), victim.clone());
    r.vol.borrow_mut().fail_append = true;
    let (cap, len) = r.put(3, &third);
    assert_eq!(azos_packages::step_of(r.service().install(cap, len)[0]), step::IO as usize);
    assert_eq!(r.vol.borrow().files[&tpath], victim, "the victim of a failed install is still there");
}

/// A dry run changes nothing and records nothing.
#[test]
fn admit_changes_nothing() {
    let mut r = rig();
    let before = r.vol.borrow().files.clone();
    let (cap, len) = r.put(1, &build(&Spec::acme(), &author()));
    assert_eq!(r.service().admit(cap, len)[0], 0);
    assert_eq!(r.vol.borrow().files, before);
    // And it refuses what install would, without a record.
    let (cap, len) = r.put(2, &build(&Spec::acme(), &stranger()));
    assert_eq!(azos_packages::step_of(r.service().admit(cap, len)[0]), 3);
    assert_eq!(r.vol.borrow().files, before);
}

/// The three refusals the plan names, through the whole service: each is a
/// refusal, a journal record, and no staged file.
///
/// **Canary** `pkg-verify-skip-canary`, `pkg-signer-canary` (crate features of
/// the suite) and `neverallow-canary`.
#[test]
fn unsigned_wrong_signer_and_neverallow_manifests_are_refused_and_recorded() {
    let mut r = Rig::new(MemVol::device(
        &Device0::with_signers(&signer_text("acme", &author(), "mem_pages_max = 64\nwarrants = [\"endpoint:\"]\n")),
        &owner(),
    ));
    let s = Spec::acme();
    let images: Vec<u8> = s.images.iter().flat_map(|(_, d)| d.clone()).collect();
    let unsigned = assemble(0, &[], &[], s.meta().as_bytes(), s.rows.as_bytes(), &images);
    let wrong = build(&s, &stranger());
    let mut bad = Spec::acme();
    bad.rows = row("ACME.ELF", "best_effort", 20, "{ kind = \"endpoint\", target = \"pwm.6\", perm = \"rw\" }");
    let violating = build(&bad, &author());
    let mut forged = build(&s, &author());
    forged[azos_pkg::container::HEADER_LEN + 32 + 9] ^= 0x10;
    let cases = [
        ("unsigned", unsigned, 2usize),
        ("wrong signer", wrong, 3),
        ("neverallow", violating, 16),
        ("forged signature", forged, 4),
    ];
    for (i, (what, bytes, step_no)) in cases.iter().enumerate() {
        let (cap, len) = r.put(10 + i, bytes);
        let reply = r.service().install(cap, len);
        assert_eq!(azos_packages::step_of(reply[0]), *step_no, "{what}: {}", step_name(reply[0]));
        assert!(r.vol.borrow().staged().is_empty(), "{what} was staged");
    }
    let j = r.vol.borrow().journal();
    assert_eq!(j.len(), 4, "every refusal is a decision");
    assert!(j.iter().all(|p| p.rule == Rule::PackageInstall as u8 && p.verdict == Verdict::Refuse as u8));
    assert_eq!(j[2].n[1], 1, "the neverallow package was the first signer's");
    assert_eq!(j[1].n[1], 0, "the stranger matched no signer");
}

/// Two packages that cannot both be in the topology: the second is judged
/// against the first, which is staged, and not against the device as it was.
#[test]
fn a_package_is_admitted_against_the_packages_already_staged() {
    let mut r = rig();
    let a = build(&Spec::acme(), &author());
    let mut s = Spec::acme();
    s.version = "2.0".into();
    let b = build(&s, &author());
    let (cap, len) = r.put(1, &b);
    assert_eq!(r.service().admit(cap, len)[0], 0, "alone, the second is fine");
    let (cap, len) = r.put(2, &a);
    assert_eq!(r.service().install(cap, len)[0], 0);
    let (cap, len) = r.put(3, &b);
    let reply = r.service().install(cap, len);
    // The first one's row is in the topology, so the second one's parses into
    // a name the topology already has.
    assert_eq!(azos_packages::step_of(reply[0]), 11, "{}", step_name(reply[0]));
    assert_eq!(r.vol.borrow().staged().len(), 1);
    // Removing the first makes room for the second.
    let id = azos_pkg::Package::parse(&a).unwrap().id();
    assert_eq!(r.service().remove(id_words(&id))[0], 0);
    let (cap, len) = r.put(4, &b);
    assert_eq!(r.service().install(cap, len)[0], 0);
    let j = r.vol.borrow().journal();
    let verdicts: Vec<u8> = j.iter().map(|p| p.verdict).collect();
    assert_eq!(verdicts, [Verdict::Admit as u8, Verdict::Refuse as u8, Verdict::Deny as u8, Verdict::Admit as u8]);
}

#[test]
fn installing_twice_and_removing_what_is_not_staged_are_refused() {
    let mut r = rig();
    let bytes = build(&Spec::acme(), &author());
    let (cap, len) = r.put(1, &bytes);
    assert_eq!(r.service().install(cap, len)[0], 0);
    let (cap, len) = r.put(2, &bytes);
    assert_eq!(r.service().install(cap, len)[0], status(step::ALREADY_STAGED, 0));
    assert_eq!(r.service().remove([1, 2, 3, 4])[0], status(step::NOT_STAGED, 0));
    assert_eq!(r.vol.borrow().staged().len(), 1);
}

#[test]
fn only_so_many_packages_are_staged() {
    let mut r = rig();
    let max = azos_limits::PKG_MAX_STAGED as usize;
    for i in 0..max {
        let (cap, len) = r.put(i, &build(&spec(&format!("P{i:02}.ELF")), &author()));
        let reply = r.service().install(cap, len);
        assert_eq!(reply[0], 0, "package {i}: {}", step_name(reply[0]));
    }
    let (cap, len) = r.put(99, &build(&spec("LAST.ELF"), &author()));
    assert_eq!(r.service().install(cap, len)[0], status(step::NO_ROOM, 0));
    assert_eq!(r.vol.borrow().staged().len(), max);
}

#[test]
fn a_device_without_a_signed_topology_admits_nothing() {
    let none = step::NO_TOPOLOGY;
    let bytes = build(&Spec::acme(), &author());
    // No files at all.
    let mut r = Rig::new(MemVol::default());
    let (cap, len) = r.put(1, &bytes);
    assert_eq!(azos_packages::step_of(r.service().install(cap, len)[0]) as u64, none);
    // A topology signed by somebody else.
    let mut r = Rig::new(MemVol::device(&dev(), &stranger()));
    let (cap, len) = r.put(1, &bytes);
    let reply = r.service().install(cap, len);
    assert_eq!(azos_packages::step_of(reply[0]) as u64, none);
    assert_eq!(reply[0] & 0xFF_FFFF, 3, "the signature step of the topology loader");
    // A topology with a byte changed after it was signed.
    let mut v = MemVol::device(&dev(), &owner());
    v.files.get_mut(&b"/fat/CAPS.TOM"[..]).unwrap().push(b'\n');
    let mut r = Rig::new(v);
    let (cap, len) = r.put(1, &bytes);
    assert_eq!(azos_packages::step_of(r.service().install(cap, len)[0]) as u64, none);
    // A topology with no signers: nobody is admitted.
    let mut r = Rig::new(MemVol::device(&Device0::with_signers(""), &owner()));
    let (cap, len) = r.put(1, &bytes);
    assert_eq!(azos_packages::step_of(r.service().install(cap, len)[0]), 3);
}

#[test]
fn garbage_is_refused_and_recorded() {
    let mut r = rig();
    let (cap, len) = r.put(1, b"not a package");
    let reply = r.service().install(cap, len);
    assert_eq!(reply[0], Refusal::Container(azos_pkg::container::ParseError::Short).code(), "{}", step_name(reply[0]));
    assert!(r.vol.borrow().staged().is_empty());
    assert_eq!(r.vol.borrow().journal().last().map(|p| p.verdict), Some(Verdict::Refuse as u8));
}

#[test]
fn a_volume_that_fails_leaves_no_install_behind() {
    let bytes = build(&Spec::acme(), &author());
    let mut r = rig();
    r.vol.borrow_mut().fail_append = true;
    let (cap, len) = r.put(1, &bytes);
    let reply = r.service().install(cap, len);
    assert_eq!(reply[0], status(step::IO, azos_packages::io::JOURNAL));
    assert!(r.vol.borrow().staged().is_empty(), "an install that cannot be recorded is undone");
    let mut r = rig();
    r.vol.borrow_mut().fail_write = true;
    let (cap, len) = r.put(1, &bytes);
    assert_eq!(r.service().install(cap, len)[0], status(step::IO, azos_packages::io::WRITE_PACKAGE));
    assert!(r.vol.borrow().journal().is_empty());
    // A capability that cannot be read.
    let mut r = rig();
    assert_eq!(r.service().install(Cap::from_raw(5), 10)[0], status(step::IO, azos_packages::io::READ_PACKAGE));
}

/// A removal the volume refuses leaves the package; one the journal does not take is done, and says it was not recorded.
#[test]
fn failed_removal_names_its_part() {
    let (mut r, _, id) = rig_with_one();
    let told = r.vol.borrow().journal().len();
    r.vol.borrow_mut().fail_remove = true;
    assert_eq!(r.service().remove(id)[0], status(step::IO, azos_packages::io::REMOVE));
    assert_eq!((r.vol.borrow().staged().len(), r.vol.borrow().journal().len()), (1, told), "still there, and not recorded as gone");
    r.vol.borrow_mut().fail_remove = false;
    r.vol.borrow_mut().fail_append = true;
    assert_eq!(r.service().remove(id)[0], status(step::IO, azos_packages::io::JOURNAL));
    assert!(r.vol.borrow().staged().is_empty(), "a removal that cannot be recorded is still a removal");
}

/// The record of upgrades says which installed package is not in use: while it does not read, nothing is decided.
#[test]
fn unread_upgrade_record_refuses_changes() {
    let (mut r, _, id) = rig_with_one();
    r.vol.borrow_mut().unread = Some(b"/fat/PKG/SUPERSEDE.REQ".to_vec());
    let failed = status(step::IO, azos_packages::io::SUPERSEDE);
    let other = build(&spec("OTHER.ELF"), &author());
    let (cap, len) = r.put(2, &other);
    assert_eq!(r.service().install(cap, len)[0], failed);
    let (cap, len) = r.put(3, &other);
    assert_eq!(r.service().admit(cap, len)[0], failed);
    assert_eq!(r.service().remove(id)[0], failed);
    assert_eq!(r.vol.borrow().staged().len(), 1);
    r.vol.borrow_mut().unread = None;
    assert_eq!(r.service().remove(id)[0], 0);
}

/// What is staged decides what may be installed: a listing that fails answers `LISTING`, and nothing is written.
/// **Canary** `pkg-listing-end-canary`: the install is admitted against no package at all.
#[test]
fn unlisted_packages_refuse_every_request() {
    let bytes = build(&Spec::acme(), &author());
    let mut r = rig();
    let (cap, len) = r.put(1, &bytes);
    r.vol.borrow_mut().unlisted_from = Some(0);
    let failed = status(step::IO, azos_packages::io::LISTING);
    assert_eq!(r.service().install(cap, len)[0], failed);
    let (cap, len) = r.put(2, &bytes);
    assert_eq!(r.service().admit(cap, len)[0], failed);
    assert_eq!(r.service().remove([1, 2, 3, 4])[0], failed);
    assert_eq!(r.service().installed(0), [failed, 0, 0, 0], "not the end of the list");
    assert!(r.vol.borrow().staged().is_empty() && r.vol.borrow().journal().is_empty());
    r.vol.borrow_mut().unlisted_from = None;
    let (cap, len) = r.put(3, &bytes);
    assert_eq!(r.service().install(cap, len)[0], 0);
}

/// A package already staged that cannot be read: the new one may collide with it, so nothing is decided.
/// **Canary** `pkg-staged-unread-canary`: the install is judged as if the staged one were not there.
#[test]
fn unread_staged_package_refuses_install() {
    let mut r = rig();
    let first = build(&Spec::acme(), &author());
    let (cap, len) = r.put(1, &first);
    assert_eq!(r.service().install(cap, len)[0], 0);
    let path = r.vol.borrow().staged()[0].clone().into_bytes();
    let word = azos_packages::staged_file_word(&path[9..]).unwrap();
    let journal = r.vol.borrow().journal().len();
    r.vol.borrow_mut().unread = Some(path);
    let failed = status(step::IO, azos_packages::io::STAGED);
    let id = azos_pkg::Package::parse(&first).unwrap().id();
    let (cap, len) = r.put(2, &first);
    assert_eq!(r.service().install(cap, len)[0], failed);
    let (cap, len) = r.put(3, &first);
    assert_eq!(r.service().admit(cap, len)[0], failed);
    assert_eq!(r.service().remove(id_words(&id))[0], failed, "no one knows that it is this one");
    assert_eq!(r.service().installed(0), [failed, 0, word, 0], "the file is named");
    assert_eq!((r.vol.borrow().staged().len(), r.vol.borrow().journal().len()), (1, journal), "something was written");
    r.vol.borrow_mut().unread = None;
    let (cap, len) = r.put(4, &first);
    assert_eq!(azos_packages::step_of(r.service().install(cap, len)[0]), azos_packages::step_of(status(step::ALREADY_STAGED, 0)));
}

/// The one way out of a staged package that cannot be read: that file goes by its name, on record, and nothing else does.
/// **Canary** `pkg-unread-stays-canary`: the device refuses every install for good.
#[test]
fn unread_file_goes_by_name() {
    let mut r = rig();
    let first = build(&Spec::acme(), &author());
    let mut s = Spec::acme();
    s.name = "second".into();
    s.images = vec![("TWO.ELF".into(), (0..64u8).collect())];
    s.rows = row("TWO.ELF", "best_effort", 20, "{ kind = \"endpoint\", target = \"endpoint.acme\", perm = \"rw\" }");
    let second = build(&s, &author());
    for (cap, bytes) in [(1, &first), (2, &second)] {
        let (cap, len) = r.put(cap, bytes);
        assert_eq!(r.service().install(cap, len)[0], 0);
    }
    let first_id = azos_pkg::Package::parse(&first).unwrap().id();
    let second_id = azos_pkg::Package::parse(&second).unwrap().id();
    let path = [&b"/fat/PKG/"[..], &azos_pkg::apply::stage_filename(&first_id.as_chunks::<4>().0[0])].concat();
    let name = azos_packages::staged_file_words(&path[9..]).unwrap();
    let reads = status(step::NOT_STAGED, azos_packages::READS);
    assert_eq!(r.service().remove(name)[0], reads, "a file that reads goes by its id");
    r.vol.borrow_mut().unread = Some(path);
    let failed = status(step::IO, azos_packages::io::STAGED);
    assert_eq!(r.service().remove(id_words(&second_id))[0], failed, "the other one stays");
    assert_eq!(r.vol.borrow().staged().len(), 2);

    let journal = r.vol.borrow().journal().len();
    assert_eq!(r.service().remove(name)[0], 0);
    assert_eq!(r.vol.borrow().staged().len(), 1);
    let rec = r.vol.borrow().journal()[journal..].to_vec();
    assert_eq!(rec.len(), 1, "on record");
    assert_eq!((rec[0].verdict, rec[0].image_hash_prefix >> 32), (Verdict::Deny as u8, azos_pkg::receipt::id_prefix(&first_id) >> 32));
    assert_eq!(r.service().installed(0), id_words(&second_id));
    r.vol.borrow_mut().unread = None;
    assert_eq!(r.service().remove(name)[0], status(step::NOT_STAGED, 0), "once");
    let (cap, len) = r.put(3, &first);
    assert_eq!(r.service().install(cap, len)[0], 0, "and the device installs again");
}

/// A stored index that is there and cannot be read may name a floor for the package.
/// Canary (by hand): `past_floor_quota` answering `Ok(false)` for it.
#[test]
fn unread_index_refuses_install() {
    let mut r = rig();
    let slot = slot_path(&author());
    r.vol.borrow_mut().files.insert(slot.clone(), b"index".to_vec());
    r.vol.borrow_mut().unread = Some(slot);
    let bytes = build(&Spec::acme(), &author());
    let (cap, len) = r.put(1, &bytes);
    assert_eq!(r.service().install(cap, len)[0], status(step::IO, azos_packages::io::INDEX_SLOT));
    assert!(r.vol.borrow().staged().is_empty());
    r.vol.borrow_mut().unread = None;
    let (cap, len) = r.put(2, &bytes);
    assert_eq!(r.service().install(cap, len)[0], 0, "one that does not verify names none");
}

/// The installer cannot make its own directory (a tree grant does not cover
/// its own root): a volume without `/fat/PKG` is an error it names.
#[test]
fn a_volume_without_the_staging_directory_is_an_error_not_an_install() {
    let mut v = MemVol::device(&dev(), &owner());
    v.dirs.clear();
    let mut r = Rig::new(v);
    let (cap, len) = r.put(1, &build(&Spec::acme(), &author()));
    assert_eq!(r.service().install(cap, len)[0], status(step::IO, azos_packages::io::NO_STAGE_DIR));
    assert!(r.vol.borrow().staged().is_empty() && r.vol.borrow().journal().is_empty());
}

#[test]
fn a_package_larger_than_the_buffer_is_refused_unread() {
    let mut r = rig();
    let big = vec![0u8; azos_limits::PKG_MAX_KB as usize * 1024 + 1];
    let (cap, len) = r.put(1, &big);
    assert!(len as usize > azos_limits::PKG_MAX_KB as usize * 1024);
    let reply = r.service().install(cap, len);
    assert_eq!(azos_packages::step_of(reply[0]), 1, "container");
    assert!(r.vol.borrow().staged().is_empty());
}

/// Junk in `/fat/PKG` is not a staged package: wrong names are skipped, and
/// a right name with no package in it is skipped too.
#[test]
fn files_that_are_not_staged_packages_are_ignored() {
    let mut r = rig();
    {
        let mut v = r.vol.borrow_mut();
        v.files.insert(b"/fat/PKG/README.TXT".to_vec(), b"hello".to_vec());
        v.files.insert(b"/fat/PKG/DEADBEEF.AZP".to_vec(), b"not a package".to_vec());
        v.files.insert(b"/fat/PKG/deadbeef.pkg".to_vec(), b"x".to_vec());
    }
    assert_eq!(r.service().installed(0), [0; 4]);
    let (cap, len) = r.put(1, &build(&Spec::acme(), &author()));
    assert_eq!(r.service().install(cap, len)[0], 0);
    assert_eq!(r.service().installed(1), [0; 4]);
}

/// The same thing through the generated client stub and dispatcher: the
/// package crosses as a capability, the answer as four words.
struct Loop<'a, 'w>(&'a RefCell<Service<'w, Shared<'a>, NoRemote>>);

impl Transport for Loop<'_, '_> {
    fn call(&self, msg: &mut MsgDesc) -> azos_idl::Result {
        let req = *msg;
        let mut rep = MsgDesc::default();
        PackagesIdl::dispatch(&mut *self.0.borrow_mut(), &req, &mut rep)?;
        *msg = rep;
        Ok(())
    }
}

#[test]
fn the_interface_carries_the_package_as_a_capability() {
    let vol = RefCell::new(MemVol::device(&dev(), &owner()));
    let mut work = Box::new(Work::new());
    let mut topo = Box::new(Topology::empty());
    let bytes = build(&Spec::acme(), &author());
    vol.borrow_mut().caps.insert(42, bytes.clone());
    let len = bytes.len() as u32;
    let svc = RefCell::new(Service::new(Shared(&vol), NoRemote, &mut work, &mut topo, *owner().verifying_key().as_bytes(), device()));
    let mut c = PackagesClient::new(Loop(&svc));
    let reply = azos_packages::PackagesCall::install(&mut c, Cap::from_raw(42), len).expect("served");
    assert_eq!(reply[0], 0);
    assert_eq!(vol.borrow().staged().len(), 1);
    let listed = azos_packages::PackagesCall::installed(&mut c, 0).unwrap();
    assert_eq!(listed, id_words(&azos_pkg::Package::parse(&bytes).unwrap().id()));
    // `install` is never retried; `installed` may be.
    assert!(!PackagesIdl::OPS[1].retry_safe() && PackagesIdl::OPS[1].once_only());
    assert!(PackagesIdl::OPS[3].idempotent());
}

/// Each request of the interface over `r`, by name, with its reply. `id` is a staged package's.
fn every_request(r: &mut Rig, bytes: &[u8], id: [u64; 4]) -> Vec<(&'static str, [u64; 4])> {
    let source = || Fake::repository(&[]);
    let file = azos_packages::staged_file_words(b"00000000.AZP").unwrap();
    let mut out = Vec::new();
    let (cap, len) = r.put(90, bytes);
    out.push(("admit", r.service().admit(cap, len)));
    let (cap, len) = r.put(91, bytes);
    out.push(("install", r.service().install(cap, len)));
    let (cap, len) = r.put(92, bytes);
    out.push(("update", r.service().update(cap, len)));
    out.push(("fetch", r.service_with(source()).fetch()));
    out.push(("fetch_update", r.service_with(source()).fetch_update()));
    out.push(("refresh", r.service_with(source()).refresh()));
    out.push(("installed", r.service().installed(0)));
    out.push(("listed", r.service().listed(0, 0)));
    out.push(("remove a file", r.service().remove(file)));
    out.push(("remove", r.service().remove(id)));
    out
}

/// A rig with a source and one package staged, and the package's id.
fn rig_with_one() -> (Rig, Vec<u8>, [u64; 4]) {
    let mut r = rig();
    r.vol.borrow_mut().files.insert(b"/fat/PKG/SOURCE.CFG".to_vec(), SOURCE_ROWS.to_vec());
    let bytes = build(&Spec::acme(), &author());
    let (cap, len) = r.put(1, &bytes);
    assert_eq!(r.service().install(cap, len)[0], 0);
    let id = id_words(&azos_pkg::Package::parse(&bytes).unwrap().id());
    (r, bytes, id)
}

#[test]
fn no_memory_refuses_every_request() {
    let (mut r, bytes, id) = rig_with_one();
    let before = r.vol.borrow().files.clone();
    r.vol.borrow_mut().no_memory = true;
    for (name, reply) in every_request(&mut r, &bytes, id) {
        assert_eq!(reply, [status(step::NO_MEMORY, 0), 0, 0, 0], "{name}");
        assert_eq!(step_name(reply[0]), "not enough memory for the request, nothing changed");
    }
    assert!(r.vol.borrow().files == before, "neither the packages nor the journal changed");
    // The same request is served once there is memory.
    r.vol.borrow_mut().no_memory = false;
    assert_eq!(r.service().remove(id)[0], 0);
    let (cap, len) = r.put(2, &bytes);
    assert_eq!(r.service().install(cap, len)[0], 0);
}

#[test]
fn requests_give_their_memory_back() {
    let (mut r, bytes, id) = rig_with_one();
    r.vol.borrow_mut().taken.clear();
    let replies = every_request(&mut r, &bytes, id);
    assert_eq!(r.vol.borrow().taken.len(), replies.len(), "each request takes its memory once");
    assert_eq!(r.vol.borrow().held.get(), 0, "every byte is back when the reply is made");
    let taken = r.vol.borrow().taken.clone();
    assert!(taken.iter().all(|&n| n <= REQUEST_MAX), "{taken:?}");
    let ceiling = azos_packages::service::PKG_BUF;
    assert_eq!(taken[1], REQUEST_MAX - ceiling + bytes.len(), "an install takes the size of its package, not of the largest");
    // A length past the ceiling is refused for its length, and takes no more than the ceiling.
    let (cap, _) = r.put(3, &bytes);
    assert_eq!(azos_packages::step_of(r.service().install(cap, u32::MAX)[0]), 1);
    assert_eq!(r.vol.borrow().taken.last(), Some(&REQUEST_MAX));
    assert_eq!(r.vol.borrow().held.get(), 0);
}

/// The static buffers, a request's memory and the TLS heap are resident at once.
#[test]
fn the_installers_row_budgets_its_working_set() {
    // A small board has neither row (the budget below is then not spent).
    if !azos_topology::builder::PKGD_ROW {
        let topo = azos_topology::default_minimal();
        assert!(topo.find_task(&azos_topology::MaybeStr::from_bytes(b"PKGD.ELF")).is_none());
        assert!(topo.find_task(&azos_topology::MaybeStr::from_bytes(b"AZPKG.ELF")).is_none());
        return;
    }
    assert!(std::mem::size_of::<Work>() <= 32 * 1024, "{} bytes kept between requests", std::mem::size_of::<Work>());
    let request = azos_topology::builder::PKGD_REQUEST_PAGES as usize * 4096;
    assert!(request >= REQUEST_MAX, "{request} bytes budgeted for a request, {REQUEST_MAX} taken");
    let working_set = std::mem::size_of::<Work>() + std::mem::size_of::<Topology<'static>>() + REQUEST_MAX;
    let budget = azos_topology::builder::PKGD_MEM_PAGES as usize * 4096;
    let heap = azos_limits::PKGD_WORK_PAGES * 4096;
    assert!(budget >= working_set + heap, "{budget} bytes budgeted, {working_set} resident and {heap} for TLS");
    // The row is the one the tool and the installer agree on.
    let topo = azos_topology::default_minimal();
    let row = topo.find_task(&azos_topology::MaybeStr::from_bytes(b"PKGD.ELF")).expect("the installer's row");
    assert_eq!(row.mem_pages, azos_topology::builder::PKGD_MEM_PAGES);
    let caps = topo.caps_of(row);
    assert_eq!(caps.len(), 8, "the network, the staging tree, the boot slots (read), the entropy pool (read; TLS keys), its own directory /fat (read), the power assertion and the device view, nothing else");
    assert!(caps.iter().any(|c| c.target.as_bytes() == b"inspect.device" && c.perms == azos_abi::cap::CapPerms::READ.union(azos_abi::cap::CapPerms::MAP)));
    // Kept awake while it serves: `hold`/`release` on `powerassert`, never
    // the `power` endpoint's WRITE (the shutdown).
    assert!(caps.iter().any(|c| c.target.as_bytes() == b"powerassert" && c.perms == azos_abi::cap::CapPerms::WRITE));
    assert!(!caps.iter().any(|c| c.target.as_bytes() == b"power"), "the installer never holds the shutdown right");
    assert!(caps.iter().any(|c| c.target.as_bytes() == b"entropy" && c.perms == azos_abi::cap::CapPerms::READ));
    assert!(caps.iter().any(|c| c.target.as_bytes() == b"/fat" && c.kind == azos_abi::cap::CapKind::Node
        && c.perms == azos_abi::cap::CapPerms::READ), "the installer's files are opened beneath /fat, read-only");
    assert!(!caps.iter().any(|c| c.target.as_bytes() == b"/"), "no root directory");
    assert!(caps.iter().any(|c| c.target.as_bytes() == b"endpoint.packages" && c.perms.contains(azos_abi::cap::CapPerms::READ)));
    assert!(caps.iter().any(|c| c.target.as_bytes() == b"/fat/PKG" && c.kind == azos_abi::cap::CapKind::Node));
    // The boot slots are read, never switched: the switch is the kernel's.
    let ota = caps.iter().find(|c| c.target.as_bytes() == b"ota").expect("the ota status grant");
    assert!(ota.perms.contains(azos_abi::cap::CapPerms::READ) && !ota.perms.contains(azos_abi::cap::CapPerms::WRITE));
    let tool = topo.find_task(&azos_topology::MaybeStr::from_bytes(b"AZPKG.ELF")).expect("the tool's row");
    // The tool holds the file it installs whole (a memory object it creates),
    // up to the installer's ceiling, beyond its small image. The budget was 32
    // pages and refused any file past ~30 KiB.
    assert_eq!(tool.mem_pages, azos_topology::builder::PKG_MEM_PAGES);
    let file_ceiling = azos_limits::PKG_MAX_KB as u64 * 1024;
    assert!(tool.mem_pages as u64 * 4096 > file_ceiling, "the running tool must also hold the package");
    let tool_caps = topo.caps_of(tool);
    assert_eq!(tool_caps.len(), 2, "the call right and /fat to read, nothing else");
    assert!(tool_caps[0].perms.contains(azos_abi::cap::CapPerms::WRITE) && !tool_caps[0].perms.contains(azos_abi::cap::CapPerms::READ));
    assert!(tool_caps[1].kind == azos_abi::cap::CapKind::Node && tool_caps[1].target.as_bytes() == b"/fat"
        && tool_caps[1].dir_rights() == Some(azos_abi::cap::DirRights::READ), "a file from elsewhere is lent to it");
    // The built-in topology is judged by the same rules: it is admitted.
    assert_eq!(topo.admission_check(), Ok(()));
}

/// The length a client states is the installer's to distrust: more than the
/// object holds is an error, less than the package is a package that is cut
/// short, and the installer reads no further than the length.
#[test]
fn the_length_a_client_states_is_checked() {
    let bytes = build(&Spec::acme(), &author());
    let mut r = rig();
    let (cap, len) = r.put(1, &bytes);
    assert_eq!(r.service().install(cap, len + 10)[0], status(step::IO, azos_packages::io::READ_PACKAGE));
    let (cap, len) = r.put(2, &bytes);
    let reply = r.service().install(cap, len - 1);
    assert_eq!(azos_packages::step_of(reply[0]), 1, "container: {}", step_name(reply[0]));
    let (cap, _) = r.put(3, &bytes);
    assert_eq!(azos_packages::step_of(r.service().install(cap, 0)[0]), 1);
    assert!(r.vol.borrow().staged().is_empty());
    assert!(r.vol.borrow().caps.is_empty(), "every object was released");
    // Trailing bytes in the object past `len` are not read.
    let mut padded = bytes.clone();
    padded.extend_from_slice(&[0xAA; 100]);
    let (cap, _) = r.put(4, &padded);
    assert_eq!(r.service().install(cap, bytes.len() as u32)[0], 0);
}
