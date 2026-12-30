// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The installer verifies the signed topology and judges candidates against staged packages.
//! A request works in one piece of memory taken when it arrives and given back when it ends ([`Volume::memory`]).

use azos_crypto::sig::KEY_LEN;
use azos_decision::{ProvenanceRecord, Rule, Verdict};
use azos_idl::Cap;
use azos_pkg::apply::{is_parked, supersede_iter, supersede_push, unbindable, BootWhy, SUPERSEDE_FILE_MAX, SUPERSEDE_REC};
use azos_pkg::container::{ParseError, HEADER_LEN, KEY_LEN_MAX, SIG_LEN_MAX};
use azos_pkg::index::{
    assess, check_upgrade, mark_key, name_hash, upgrade_entry, Availability, Entry, Floor, IndexWhy, Installed, UpgradeWhy, Version,
};
use azos_pkg::{admit, receipt, verify, verify_head, Device, Package, Refusal};
use azos_topology::signed::{fill_signed, DeviceContext, SignedFiles};
use azos_topology::{Topology, CAPS_SIG_PATH, CAPS_TOML_PATH, SCHED_TOML_PATH};

use crate::pure::{BootMeta, DeltaSource, SetBase, DELTA_MAGIC};
use crate::update::{self, Source, Store};
use crate::{id_words, io, staged_file_word, standing, status, step, words_id, words_name, words_staged_file, Packages, PkgMem};

/// Where packages are staged.
pub const STAGE_DIR: &[u8] = b"/fat/PKG";
/// The install journal: `ProvenanceRecord` wire records, appended.
pub const JOURNAL: &[u8] = b"/fat/PKG/JOURNAL.BIN";
/// Source rows name the server, request path and pinned keys as `key=value` lines.
/// Absent rows mean no source.
pub const SOURCE: &[u8] = b"/fat/PKG/SOURCE.CFG";

/// Each signer has its own accepted index slot; boot verifies that index again before reading its floors.
fn slot_path(key_id: &[u8; 32]) -> [u8; 21] {
    let mut p = *b"/fat/PKG/I0000000.AZX";
    p[9..].copy_from_slice(&azos_pkg::index::slot_name(key_id));
    p
}
/// The upgrades in flight (`azos_pkg::apply::SUPERSEDE`).
const SUPERSEDE_PATH: &[u8] = b"/fat/PKG/SUPERSEDE.REQ";
/// The index's file name beside the package the source rows name.
pub const INDEX_FILE: &str = "INDEX.AZX";

const META_MAX: usize = azos_limits::PKG_META_MAX_KB as usize * 1024;
/// Packages staged at once (Kconfig `PKG_MAX_STAGED`).
pub const MAX_STAGED: usize = azos_limits::PKG_MAX_STAGED as usize;
/// Copy buffer sized for efficient FAT writes.
pub const UPDATE_IO: usize = 16 * 1024;
/// The package buffer (Kconfig `PKG_MAX_KB`).
pub const PKG_BUF: usize = azos_limits::PKG_MAX_KB as usize * 1024;
/// What the installer reads of a staged package: everything but the images.
pub const HEAD_BUF: usize = HEADER_LEN + KEY_LEN_MAX + SIG_LEN_MAX + 2 * META_MAX;
const CAPS_BUF: usize = azos_limits::TOPOLOGY_CAPS_MAX_KB as usize * 1024;
const SCHED_BUF: usize = azos_limits::TOPOLOGY_SCHED_MAX_KB as usize * 1024;
/// Memory to list what is staged with the names it verifies under.
const LISTED_BYTES: usize = HEAD_BUF + CAPS_BUF + azos_topology::SIDECAR_MAX + SCHED_BUF;
/// Memory to judge a package, without the package.
const JUDGE_BYTES: usize = LISTED_BYTES + MAX_STAGED * META_MAX + SUPERSEDE_FILE_MAX + azos_pkg::index::FILE_MAX;
/// The most memory one request takes.
pub const REQUEST_MAX: usize = JUDGE_BYTES + PKG_BUF;
/// Memory an update works in, without its bundle: the copy buffer, and the running slot's manifest for a delta.
const UPDATE_BYTES: usize = UPDATE_IO + update::MANIFEST_MAX + update::MSG_MAX;
const _: () = assert!(HEAD_BUF + UPDATE_BYTES + PKG_BUF <= REQUEST_MAX, "an update takes no more than a package");
/// Directory entries one scan reads before it stops.
const SCAN_MAX: usize = 4 * MAX_STAGED + 8;

/// Why the volume refused an access.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum VolErr {
    /// No such file.
    Missing,
    /// Anything else.
    Io,
    /// More bytes than the buffer holds.
    TooLarge,
}

/// A read: how many bytes, and whether the file has more than the buffer held.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Read {
    /// Bytes read.
    pub n: usize,
    /// The buffer was filled and the file goes on.
    pub more: bool,
}

/// Machine operations required by the installer.
pub trait Volume: Store {
    /// The memory a request works in; dropping it gives it back.
    type Memory: AsMut<[u8]>;
    /// Exactly `bytes` of it, zeroed. `None` refuses the request ([`step::NO_MEMORY`]) before it reads or writes a file.
    fn memory(&mut self, bytes: usize) -> Option<Self::Memory>;
    /// The update bundle, as the stager reads it.
    type Bundle: Source;
    /// The file at `path`, from its start, into `buf`.
    fn read_file(&mut self, path: &[u8], buf: &mut [u8]) -> Result<Read, VolErr>;
    /// Copy the first `len` bytes before checking them because the client retains its mapping.
    /// Always release `cap`; return `TooLarge` for a short buffer or `Io` for a short object.
    fn read_package(&mut self, cap: Cap<PkgMem>, len: usize, buf: &mut [u8]) -> Result<usize, VolErr>;
    /// Stream the first `len` bytes in place so large images need no full buffer.
    /// Release `cap` on drop or failed open; return `Io` if the object is short.
    fn open_bundle(&mut self, cap: Cap<PkgMem>, len: usize) -> Result<Self::Bundle, VolErr>;
    /// Read the running slot through a separate [`Store`] while staging the inactive slot.
    type Reader: Store;
    /// A new reader of the volume.
    fn reader(&mut self) -> Self::Reader;
    /// The active slot, the last confirmed one and the one this boot runs from (`None` when nothing says which), or `None` if
    /// the OTA endpoint is unreadable. Without them there is no safe update destination.
    fn boot_slots(&mut self) -> Option<(u8, u8, Option<u8>)>;
    /// Create or replace the file at `path` with `data`.
    fn write_file(&mut self, path: &[u8], data: &[u8]) -> Result<(), VolErr>;
    /// Append `data` to the file at `path`, creating it.
    fn append(&mut self, path: &[u8], data: &[u8]) -> Result<(), VolErr>;
    /// The installer cannot create `/fat/PKG` itself; the volume must provide it.
    fn dir_exists(&mut self, dir: &[u8]) -> bool;
    /// The clock, in nanoseconds, for the journal.
    fn now_ns(&mut self) -> u64;
    /// The wall clock in UTC seconds, 0 until a source or the RTC has set it. It judges expiry, never the journal.
    fn wall_secs(&mut self) -> u32;
}

/// Fetch failure; [`FetchErr::code`] supplies the [`step::FETCH`] status detail.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FetchErr {
    /// The volume has no source rows ([`SOURCE`]).
    NoSource,
    /// The rows are not a source.
    Rows,
    /// The server could not be reached.
    Connect,
    /// The TLS handshake or stream failed, including an unpinned key, invalid certificate, or unset clock.
    Tls,
    /// The server answered with something other than the package.
    Status,
    /// The package is larger than the buffer (`PKG_MAX_KB`).
    TooLarge,
    /// The transfer broke or ended early.
    Io,
}

impl FetchErr {
    /// Status detail follows [`crate::FETCH_REASONS`]; `TooLarge` uses the client-package refusal instead.
    pub const fn code(self) -> u64 {
        match self {
            Self::NoSource => 1,
            Self::Rows => 2,
            Self::Connect => 3,
            Self::Tls => 4,
            Self::Status => 5,
            Self::Io | Self::TooLarge => 6,
        }
    }
}

/// Package transport; admission depends on package signatures, not the connection.
pub trait Remote {
    /// Fetch into `buf`; returns `TooLarge` if the package does not fit.
    fn get(&mut self, rows: &[u8], buf: &mut [u8]) -> Result<usize, FetchErr>;
    /// Fetch from the same server and directory as the source rows name.
    /// A name outside the single-segment format returns `Rows`.
    fn get_sibling(&mut self, rows: &[u8], name: &str, buf: &mut [u8]) -> Result<usize, FetchErr>;
}

/// Every remote must reject paths, `.` and `..` even when the name came from a signed index.
pub fn sibling_name_ok(name: &str) -> bool {
    azos_pkg::index::file_name_ok(name.as_bytes())
}

/// An offer of the index for an installed package: the entry's fields, owned.
#[derive(Clone, Copy)]
struct Offer {
    version: Version,
    sec_floor: Option<Version>,
    id: [u8; 32],
    file: [u8; 32],
    file_len: u8,
}

impl Offer {
    const ZERO: Offer = Offer { version: Version([0; 4]), sec_floor: None, id: [0; 32], file: [0; 32], file_len: 0 };

    fn of(e: &Entry<'_>) -> Self {
        let mut file = [0u8; 32];
        file[..e.file.len()].copy_from_slice(e.file.as_bytes());
        Self { version: e.version, sec_floor: e.sec_floor, id: e.id, file, file_len: e.file.len() as u8 }
    }

    fn file(&self) -> &str {
        core::str::from_utf8(&self.file[..self.file_len as usize]).unwrap_or("")
    }

    fn entry<'a>(&'a self, name: &'a str) -> Entry<'a> {
        Entry { name, version: self.version, sec_floor: self.sec_floor, id: self.id, file: self.file() }
    }
}

/// One staged package in the report `refresh` makes.
#[derive(Clone, Copy)]
struct Row {
    name: [u8; 32],
    name_len: u8,
    version: [u8; 24],
    version_len: u8,
    signer: usize,
    id: [u8; 32],
    availability: Availability,
    floor: Floor,
    /// Valid when `has_offer`; the zero-initialised representation keeps the report and buffers in BSS.
    offer: Offer,
    has_offer: bool,
    /// `Some(why)` when an upgrade of it is refused before anything is fetched.
    blocked: Option<UpgradeWhy>,
}

impl Row {
    const EMPTY: Row = Row {
        name: [0; 32],
        name_len: 0,
        version: [0; 24],
        version_len: 0,
        signer: 0,
        id: [0; 32],
        availability: Availability::NotListed,
        floor: Floor::NoFloor,
        offer: Offer::ZERO,
        has_offer: false,
        blocked: None,
    };

    fn offer(&self) -> Option<Offer> {
        self.has_offer.then_some(self.offer)
    }

    fn name(&self) -> &str {
        core::str::from_utf8(&self.name[..self.name_len as usize]).unwrap_or("")
    }

    fn version(&self) -> &str {
        core::str::from_utf8(&self.version[..self.version_len as usize]).unwrap_or("")
    }

    fn set_version(&mut self, v: Version) {
        use core::fmt::Write;
        struct Buf<'a>(&'a mut [u8], usize);
        impl Write for Buf<'_> {
            fn write_str(&mut self, s: &str) -> core::fmt::Result {
                let end = self.1 + s.len();
                self.0.get_mut(self.1..end).ok_or(core::fmt::Error)?.copy_from_slice(s.as_bytes());
                self.1 = end;
                Ok(())
            }
        }
        let mut w = Buf(&mut self.version, 0);
        // A version prints in at most 23 bytes.
        let _ = write!(w, "{v}");
        self.version_len = w.1 as u8;
    }

    fn installed(&self) -> Installed<'_> {
        Installed { name: self.name(), version: self.version(), signer_index: self.signer, id: self.id }
    }

    fn standing(&self) -> u64 {
        let a = match self.availability {
            Availability::NotListed => standing::NOT_LISTED,
            Availability::OtherSigner => standing::OTHER_SIGNER,
            Availability::Current => standing::CURRENT,
            Availability::Behind(_) => standing::BEHIND,
            Availability::Ahead(_) => standing::AHEAD,
            Availability::Unordered => standing::UNORDERED,
        };
        let (f, below) = match self.floor {
            Floor::NoFloor => (standing::NO_FLOOR, 0),
            Floor::Met(_) => (standing::FLOOR_MET, 0),
            Floor::Below(_) => (standing::FLOOR_BELOW, standing::BELOW),
            Floor::Unordered(_) => (standing::FLOOR_UNORDERED, standing::BELOW),
        };
        let has = |b: bool, bit: u64| if b { bit } else { 0 };
        a | f
            | below
            | has(Version::parse(self.version()).is_ok(), standing::HAS_INSTALLED)
            | has(self.has_offer, standing::HAS_OFFERED)
            | has(self.offer().is_some_and(|o| o.sec_floor.is_some()), standing::HAS_FLOOR)
    }
}

/// Where every staged package stands against the index `refresh` last accepted.
struct Report {
    valid: bool,
    n: usize,
    rows: [Row; MAX_STAGED],
}

impl Report {
    const fn new() -> Self {
        Self { valid: false, n: 0, rows: [Row::EMPTY; MAX_STAGED] }
    }

    fn find(&self, name: &[u8]) -> Option<usize> {
        self.rows[..self.n].iter().position(|r| r.name[..r.name_len as usize] == *name)
    }
}

/// Where the bytes of a request are.
enum Input {
    /// In the client's memory object, to be copied out (`Volume::read_package`).
    Object(Cap<PkgMem>, usize),
    /// Already in the package buffer: the first `n` bytes.
    Loaded(usize),
}

/// What the installer keeps between requests, and an update's manifest. All zero: place it in a static.
pub struct Work {
    upd: update::Work,
    report: Report,
}

impl Work {
    /// Empty buffers.
    pub const fn new() -> Self {
        Self {
            upd: update::Work::new(),
            report: Report::new(),
        }
    }
}

/// The first `n` bytes of `mem`, which keeps the rest.
fn cut<'r>(mem: &mut &'r mut [u8], n: usize) -> &'r mut [u8] {
    let (first, rest) = core::mem::take(mem).split_at_mut(n);
    *mem = rest;
    first
}

/// [`JUDGE_BYTES`] and a package, cut into what judging one reads.
struct Bufs<'r> {
    head: &'r mut [u8],
    caps: &'r mut [u8],
    sig: &'r mut [u8],
    sched: &'r mut [u8],
    /// The rows of the staged packages.
    arena: &'r mut [u8],
    supersede: &'r mut [u8],
    /// A signer's stored index, read to judge an install against its floor quota.
    index: &'r mut [u8],
    /// The rest.
    pkg: &'r mut [u8],
}

impl<'r> Bufs<'r> {
    fn of(mut mem: &'r mut [u8]) -> Self {
        Self {
            head: cut(&mut mem, HEAD_BUF),
            caps: cut(&mut mem, CAPS_BUF),
            sig: cut(&mut mem, azos_topology::SIDECAR_MAX),
            sched: cut(&mut mem, SCHED_BUF),
            arena: cut(&mut mem, MAX_STAGED * META_MAX),
            supersede: cut(&mut mem, SUPERSEDE_FILE_MAX),
            index: cut(&mut mem, azos_pkg::index::FILE_MAX),
            pkg: mem,
        }
    }
}

struct Parts<'r> {
    /// The device and the topology counter floor the signed topology is verified against.
    ctx: DeviceContext,
    bufs: Bufs<'r>,
    topo: &'r mut Topology<'r>,
}

/// A topology that is emptied when this is dropped.
struct Emptied<'t>(&'t mut Topology<'static>);

impl Emptied<'_> {
    fn borrowing<'r>(&'r mut self) -> &'r mut Topology<'r> {
        // SAFETY: the two types differ in a lifetime only. The topology holds `MaybeStr`s and nothing else, and is empty
        // here. What the caller fills it with lives for `'r`, and this value, which it cannot outlive, empties it on drop.
        unsafe { core::mem::transmute::<&mut Topology<'static>, &mut Topology<'_>>(&mut *self.0) }
    }
}

impl Drop for Emptied<'_> {
    fn drop(&mut self) {
        self.0.clear();
    }
}

/// `f` over `mem` and a topology that borrows from it: empty when `f` starts, and again before `mem` can be given back.
fn with_topology<T>(mem: &mut [u8], topo: &mut Topology<'static>, f: impl for<'r> FnOnce(&'r mut [u8], &'r mut Topology<'r>) -> T) -> T {
    topo.clear();
    let mut topo = Emptied(topo);
    f(mem, topo.borrowing())
}

/// The reply when there is no memory for the request.
const NO_MEMORY: [u64; 4] = [status(step::NO_MEMORY, 0), 0, 0, 0];

impl Default for Work {
    fn default() -> Self {
        Self::new()
    }
}

/// Installer state and its volume, source, buffers, topology key, and device.
pub struct Service<'w, V: Volume, R: Remote> {
    /// The volume.
    pub vol: V,
    /// Where `fetch` gets a package from.
    pub remote: R,
    work: &'w mut Work,
    topo: &'w mut Topology<'static>,
    key: [u8; KEY_LEN],
    dev: Device<'w>,
    /// Set this from the kernel device view. If unset, verify without device binding or a counter floor.
    pub ctx: DeviceContext,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Admit,
    Install,
}

impl<'w, V: Volume, R: Remote> Service<'w, V, R> {
    /// Create an installer with the topology verification `key` and admission device `dev`.
    pub fn new(vol: V, remote: R, work: &'w mut Work, topo: &'w mut Topology<'static>, key: [u8; KEY_LEN], dev: Device<'w>) -> Self {
        Self { vol, remote, work, topo, key, dev, ctx: DeviceContext { device_id: None, floor: 0, bind_device: false, enforce_floor: false } }
    }

    fn request(&mut self, cap: Cap<PkgMem>, len: u32, mode: Mode) -> [u64; 4] {
        let now = self.vol.now_ns();
        let Self { vol, topo, key, dev, ctx, .. } = self;
        // A longer package than the ceiling is refused by `read_package`, for its length.
        let Some(mut mem) = vol.memory(JUDGE_BYTES + PKG_BUF.min(len as usize)) else { return NO_MEMORY };
        with_topology(mem.as_mut(), topo, |mem, topo| {
            let p = Parts { ctx: *ctx, bufs: Bufs::of(mem), topo };
            install_or_admit(vol, p, key, dev, Input::Object(cap, len as usize), mode, now, None)
        })
    }
}

impl<V: Volume, R: Remote> Service<'_, V, R> {
    /// Delete the staged file `name`, which cannot be read: until it is gone every other request is refused, and no id names it. A file that
    /// reads is removed by its id, with the checks that takes.
    fn discard(&mut self, name: &[u8; 12], now: u64) -> [u64; 4] {
        let path = StagePath::of_name(name);
        let word = staged_file_word(name).unwrap_or(0);
        let Some(mut head) = self.vol.memory(HEAD_BUF) else { return NO_MEMORY };
        match self.vol.read_file(&path.bytes(), head.as_mut()) {
            Err(VolErr::Missing) => return [status(step::NOT_STAGED, 0), 0, word, 0],
            Ok(_) => return [status(step::NOT_STAGED, crate::READS), 0, word, 0],
            Err(_) => {}
        }
        if self.vol.remove(&path.bytes()).is_err() {
            return [status(step::IO, io::REMOVE), 0, word, 0];
        }
        let mut rec = ProvenanceRecord::new(Rule::PackageInstall as u8, Verdict::Deny as u8, 0, [0; 3]);
        // The name is four bytes of the id, as a rule its first.
        rec.image_hash_prefix = word << 32;
        rec.clock_ns = now;
        if self.vol.append(JOURNAL, &rec.to_bytes()).is_err() {
            return [status(step::IO, io::JOURNAL), 0, word, 0];
        }
        [0, 0, word, 0]
    }
}

impl<V: Volume, R: Remote> Packages for Service<'_, V, R> {
    fn admit(&mut self, pkg: Cap<PkgMem>, len: u32) -> [u64; 4] {
        self.request(pkg, len, Mode::Admit)
    }

    fn install(&mut self, pkg: Cap<PkgMem>, len: u32) -> [u64; 4] {
        self.request(pkg, len, Mode::Install)
    }

    fn remove(&mut self, id: [u64; 4]) -> [u64; 4] {
        let now = self.vol.now_ns();
        if let Some(name) = words_staged_file(&id).filter(|_| !cfg!(feature = "pkg-unread-stays-canary")) {
            return self.discard(&name, now);
        }
        let want = words_id(&id);
        let Some(mut mem) = self.vol.memory(HEAD_BUF + SUPERSEDE_FILE_MAX) else { return NO_MEMORY };
        let (head, supersede) = mem.as_mut().split_at_mut(HEAD_BUF);
        // Keep the old version available if the trial rolls back.
        let sup_len = match read_supersede(&mut self.vol, supersede) {
            Ok(n) => n,
            Err(()) => return [status(step::IO, io::SUPERSEDE), 0, 0, 0],
        };
        let (staged, staged_n) = match staged_ids(&mut self.vol, head, None) {
            Ok(ids) => ids,
            Err(e) => return e.reply(receipt::id_prefix(&want)),
        };
        if supersede_iter(&supersede[..sup_len]).any(|(o, n)| o == want && staged[..staged_n].contains(&n)) {
            return [Refusal::Upgrade(UpgradeWhy::Pending).code(), receipt::id_prefix(&want), 0, 0];
        }
        let mut i = 0;
        loop {
            let (path, pk) = match staged_at(&mut self.vol, head, &mut i) {
                Ok(Some(found)) => found,
                Ok(None) => break,
                Err(e) => return e.reply(receipt::id_prefix(&want)),
            };
            if pk.id() != want {
                continue;
            }
            if self.vol.remove(&path.bytes()).is_err() {
                return [status(step::IO, io::REMOVE), receipt::id_prefix(&want), 0, 0];
            }
            let rows = azos_pkg::Meta::parse(pk.meta).map_or(0, |m| m.images().len() as u32);
            let mut rec = ProvenanceRecord::new(Rule::PackageInstall as u8, Verdict::Deny as u8, rows, [rows as u64, 0, 0]);
            rec.image_hash_prefix = receipt::id_prefix(&want);
            rec.clock_ns = now;
            // A removal that cannot be recorded is still a removal; say so.
            if self.vol.append(JOURNAL, &rec.to_bytes()).is_err() {
                return [status(step::IO, io::JOURNAL), receipt::id_prefix(&want), rows as u64, 0];
            }
            return [0, receipt::id_prefix(&want), rows as u64, 0];
        }
        [status(step::NOT_STAGED, 0), receipt::id_prefix(&want), 0, 0]
    }

    /// Fetch and install with the same checks as a client package.
    /// Fetch failures record nothing; delivered packages refused by the device are journalled.
    fn fetch(&mut self) -> [u64; 4] {
        let now = self.vol.now_ns();
        let failed = |e: FetchErr| [status(step::FETCH, e.code()), 0, 0, 0];
        let Self { vol, remote, topo, key, dev, ctx, .. } = self;
        let Some(mut mem) = vol.memory(REQUEST_MAX) else { return NO_MEMORY };
        // The scan buffer is unused until installation begins.
        let Bufs { head, pkg, .. } = Bufs::of(mem.as_mut());
        let rows = match source_rows(vol, head) {
            Ok(rows) => rows,
            Err(e) => return failed(e),
        };
        let n = match remote.get(rows, pkg) {
            Ok(n) if n <= PKG_BUF => n,
            Ok(_) => return failed(FetchErr::Io),
            Err(FetchErr::TooLarge) => return refuse(vol, Mode::Install, &[0u8; 32], 0, Refusal::Container(ParseError::Length), now),
            Err(e) => return failed(e),
        };
        with_topology(mem.as_mut(), topo, |mem, topo| {
            let p = Parts { ctx: *ctx, bufs: Bufs::of(mem), topo };
            install_or_admit(vol, p, key, dev, Input::Loaded(n), Mode::Install, now, None)
        })
    }

    fn refresh(&mut self) -> [u64; 4] {
        let now = self.vol.now_ns();
        let failed = |e: FetchErr| [status(step::FETCH, e.code()), 0, 0, 0];
        let Self { vol, remote, work, topo, key, ctx, .. } = self;
        let Some(mut mem) = vol.memory(REQUEST_MAX) else { return NO_MEMORY };
        work.report.valid = false;
        let Bufs { head, pkg, .. } = Bufs::of(mem.as_mut());
        let rows = match source_rows(vol, head) {
            Ok(rows) => rows,
            Err(e) => return failed(e),
        };
        let n = match remote.get_sibling(rows, INDEX_FILE, pkg) {
            Ok(n) if n <= PKG_BUF => n,
            Ok(_) => return failed(FetchErr::Io),
            Err(FetchErr::TooLarge) => return refuse_index(vol, IndexWhy::Length, 0, now),
            Err(e) => return failed(e),
        };
        with_topology(mem.as_mut(), topo, |mem, topo| {
            refresh_index(vol, Parts { ctx: *ctx, bufs: Bufs::of(mem), topo }, &mut work.report, key, n, now)
        })
    }

    fn outdated(&mut self, index: u32, part: u32) -> [u64; 4] {
        let r = &self.work.report;
        if !r.valid {
            return [status(step::NO_REPORT, 0), 0, 0, 0];
        }
        let Some(row) = r.rows[..r.n].get(index as usize) else { return [0; 4] };
        let v = |x: Option<Version>| x.map_or(0, Version::packed);
        match part {
            0 => crate::name_words(row.name().as_bytes()).unwrap_or([0; 4]),
            1 => [
                status(step::ROW, row.standing()),
                Version::parse(row.version()).ok().map_or(0, Version::packed),
                v(row.offer().map(|o| o.version)),
                v(row.offer().and_then(|o| o.sec_floor)),
            ],
            _ => [status(step::BAD_ARG, 1), 0, 0, 0],
        }
    }

    fn upgrade(&mut self, name: [u64; 4]) -> [u64; 4] {
        let now = self.vol.now_ns();
        let failed = |e: FetchErr| [status(step::FETCH, e.code()), 0, 0, 0];
        let Self { vol, remote, work, topo, key, dev, ctx } = self;
        if !work.report.valid {
            return [status(step::NO_REPORT, 0), 0, 0, 0];
        }
        let (nb, nl) = words_name(&name);
        let Some(at) = work.report.find(&nb[..nl]) else {
            return refuse(vol, Mode::Install, &[0u8; 32], 0, Refusal::Upgrade(UpgradeWhy::NotInstalled), now);
        };
        let row = work.report.rows[at];
        if let Some(why) = row.blocked {
            return refuse(vol, Mode::Install, &row.id, row.signer as u64 + 1, Refusal::Upgrade(why), now);
        }
        let Some(offer) = row.offer() else {
            return refuse(vol, Mode::Install, &row.id, row.signer as u64 + 1, Refusal::Upgrade(UpgradeWhy::NotListed), now);
        };
        let Some(mut mem) = vol.memory(REQUEST_MAX) else { return NO_MEMORY };
        let Bufs { head, pkg, .. } = Bufs::of(mem.as_mut());
        let rows = match source_rows(vol, head) {
            Ok(rows) => rows,
            Err(e) => return failed(e),
        };
        let n = match remote.get_sibling(rows, offer.file(), pkg) {
            Ok(n) if n <= PKG_BUF => n,
            Ok(_) => return failed(FetchErr::Io),
            Err(FetchErr::TooLarge) => {
                return refuse(vol, Mode::Install, &offer.id, row.signer as u64 + 1, Refusal::Container(ParseError::Length), now)
            }
            Err(e) => return failed(e),
        };
        let replace = Replace { id: row.id, installed: row.installed(), entry: offer.entry(row.name()) };
        let reply = with_topology(mem.as_mut(), topo, |mem, topo| {
            let p = Parts { ctx: *ctx, bufs: Bufs::of(mem), topo };
            install_or_admit(vol, p, key, dev, Input::Loaded(n), Mode::Install, now, Some(&replace))
        });
        if reply[0] == 0 {
            let r = &mut work.report.rows[at];
            r.set_version(offer.version);
            r.id = offer.id;
            r.availability = Availability::Current;
            r.floor = offer.sec_floor.map_or(Floor::NoFloor, Floor::Met);
            r.blocked = Some(UpgradeWhy::Pending);
        }
        reply
    }

    fn update(&mut self, bundle: Cap<PkgMem>, len: u32) -> [u64; 4] {
        let now = self.vol.now_ns();
        let Self { vol, work, key, .. } = self;
        let Some(mut mem) = vol.memory(UPDATE_BYTES) else { return NO_MEMORY };
        let src = match vol.open_bundle(bundle, len as usize) {
            Ok(s) => s,
            Err(_) => return [status(step::IO, io::READ_PACKAGE), 0, 0, 0],
        };
        stage_update(vol, StageBufs::of(&mut work.upd, mem.as_mut()), key, src, now)
    }

    /// Fetch an update from [`SOURCE`] into the package buffer and stage it.
    fn fetch_update(&mut self) -> [u64; 4] {
        let now = self.vol.now_ns();
        let failed = |e: FetchErr| [status(step::FETCH, e.code()), 0, 0, 0];
        let Self { vol, remote, work, key, .. } = self;
        let Some(mut mem) = vol.memory(HEAD_BUF + UPDATE_BYTES + PKG_BUF) else { return NO_MEMORY };
        let mut pkg = mem.as_mut();
        let (head, bufs) = (cut(&mut pkg, HEAD_BUF), cut(&mut pkg, UPDATE_BYTES));
        let rows = match source_rows(vol, head) {
            Ok(rows) => rows,
            Err(e) => return failed(e),
        };
        let n = match remote.get(rows, pkg) {
            Ok(n) if n <= PKG_BUF => n,
            Ok(_) => return failed(FetchErr::Io),
            Err(FetchErr::TooLarge) => {
                // A bundle that does not fit is a bundle shorter than it says.
                let code = update::Refusal::Length.code();
                let failed = vol.append(JOURNAL, &update_refused(0, code, now).to_bytes()).is_err();
                return [code | recorded(failed), 0, 0, 0];
            }
            Err(e) => return failed(e),
        };
        stage_update(vol, StageBufs::of(&mut work.upd, bufs), key, Loaded(&pkg[..n]), now)
    }

    fn installed(&mut self, index: u32) -> [u64; 4] {
        let Some(mut head) = self.vol.memory(HEAD_BUF) else { return NO_MEMORY };
        let (mut i, mut n) = (0, 0u32);
        loop {
            match staged_at(&mut self.vol, head.as_mut(), &mut i) {
                Ok(Some((_, pk))) if n == index => return id_words(&pk.id()),
                Ok(Some(_)) => n += 1,
                Ok(None) => return [0; 4],
                Err(e) => return e.reply(0),
            }
        }
    }

    fn listed(&mut self, index: u32, part: u32) -> [u64; 4] {
        if part > 1 {
            return [status(step::BAD_ARG, 1), 0, 0, 0];
        }
        let Self { vol, topo, key, ctx, .. } = self;
        let Some(mut mem) = vol.memory(LISTED_BYTES) else { return NO_MEMORY };
        with_topology(mem.as_mut(), topo, |mut mem, topo| {
            let (head, caps, sig) = (cut(&mut mem, HEAD_BUF), cut(&mut mem, CAPS_BUF), cut(&mut mem, azos_topology::SIDECAR_MAX));
            if let Err(r) = load_topology(vol, caps, sig, mem, topo, key, ctx) {
                return r;
            }
            let (mut i, mut n) = (0, 0u32);
            loop {
                match staged_at(vol, head, &mut i) {
                    Ok(Some((_, pk))) if n == index => {
                        return listed_row(verify_head(pk, topo).map(|v| (v.meta.name, v.meta.version)), part);
                    }
                    Ok(Some(_)) => n += 1,
                    Ok(None) => return [0; 4],
                    Err(e) => return e.reply(0),
                }
            }
        })
    }
}

/// [`Packages::listed`]'s answer for one staged package: the name and version its verified head carries, or why it
/// does not verify. A name or a version longer than its words is refused, not cut.
pub(crate) fn listed_row(head: Result<(&str, &str), Refusal>, part: u32) -> [u64; 4] {
    let row = |detail| status(step::ROW, detail);
    match head {
        Ok((name, version)) if name.len() <= 32 && version.len() <= 24 => match part {
            0 => {
                let w = crate::name_words(version.as_bytes()).unwrap_or([0; 4]);
                [row(crate::LISTED_VERIFIED), w[0], w[1], w[2]]
            }
            _ => crate::name_words(name.as_bytes()).unwrap_or([0; 4]),
        },
        Ok(_) => listed_row(Err(Refusal::Meta(azos_pkg::MetaError::Value)), part),
        Err(r) => match part {
            0 => [row(crate::LISTED_UNVERIFIED), pkg_status(&r), 0, 0],
            _ => [0; 4],
        },
    }
}

/// Where packages come from: the whole file, or why it cannot be used.
fn source_rows<'h, V: Volume>(vol: &mut V, head: &'h mut [u8]) -> Result<&'h [u8], FetchErr> {
    match vol.read_file(SOURCE, head) {
        Ok(Read { n, more: false }) => Ok(&head[..n]),
        Ok(_) => Err(FetchErr::Rows),
        Err(VolErr::Missing) => Err(FetchErr::NoSource),
        Err(_) => Err(FetchErr::Io),
    }
}

/// Try successive four-byte ID windows for the 8.3 filename.
/// Use the first free name or one holding the same package.
#[derive(Clone, Copy)]
struct StagePath {
    b: [u8; 21],
}

/// Names one id can have (the 32 bytes of an id, four to a name).
const STAGE_NAMES: usize = 8;

impl StagePath {
    fn of_id(id: &[u8; 32], try_: usize) -> Self {
        Self::of_name(&azos_pkg::apply::stage_filename(&id.as_chunks::<4>().0[try_]))
    }

    fn of_name(name: &[u8]) -> Self {
        let mut b = *b"/fat/PKG/00000000.AZP";
        b[9..].copy_from_slice(name);
        Self { b }
    }

    fn bytes(&self) -> [u8; 21] {
        self.b
    }
}

/// Find the first free slot or one holding `id`; an unparsable file is free in this private directory.
/// Return `Err(true)` if already staged, or `Err(false)` if all names hold other packages.
fn stage_path<V: Volume>(vol: &mut V, head: &mut [u8], id: &[u8; 32]) -> Result<StagePath, bool> {
    for t in 0..STAGE_NAMES {
        let path = StagePath::of_id(id, t);
        match vol.read_file(&path.bytes(), head) {
            Err(VolErr::Missing) => return Ok(path),
            // A name that cannot be read is not known to be free.
            Err(_) => {}
            Ok(r) => match Package::parse_head(&head[..r.n]) {
                Err(_) => return Ok(path),
                Ok(p) if p.id() == *id => return Err(true),
                Ok(_) => {}
            },
        }
    }
    Err(false)
}

/// Is a directory entry the name a staged package has?
fn staged_name(n: &[u8]) -> bool {
    n.len() == 12 && n[8..] == *b".AZP" && n[..8].iter().all(|c| c.is_ascii_digit() || (b'A'..=b'F').contains(c))
}

/// Why what is staged is not known: a status, and the words of the file's name when it is one file that cannot be read.
struct Unknown {
    status: u64,
    name: u64,
}

impl Unknown {
    /// The reply to a request on package `id`.
    fn reply(&self, id: u64) -> [u64; 4] {
        [self.status, id, self.name, 0]
    }
}

/// Read the next staged package head without verifying it; advance `*i` past its entry.
fn staged_at<'h, V: Volume>(vol: &mut V, head: &'h mut [u8], i: &mut usize) -> Result<Option<(StagePath, Package<'h>)>, Unknown> {
    let mut name = [0u8; update::NAME_BUF];
    let (path, n) = loop {
        if *i >= SCAN_MAX {
            return Ok(None);
        }
        let len = match vol.entry(STAGE_DIR, *i, &mut name) {
            Ok(Some(len)) => len,
            Ok(None) => return Ok(None),
            Err(_) if cfg!(feature = "pkg-listing-end-canary") => return Ok(None),
            Err(_) => return Err(Unknown { status: status(step::IO, io::LISTING), name: 0 }),
        };
        *i += 1;
        if !staged_name(&name[..len]) {
            continue;
        }
        let path = StagePath::of_name(&name[..len]);
        let r = match vol.read_file(&path.bytes(), head) {
            Ok(r) => r,
            Err(VolErr::Missing) => continue,
            Err(_) if cfg!(feature = "pkg-staged-unread-canary") => continue,
            Err(_) => return Err(Unknown { status: status(step::IO, io::STAGED), name: staged_file_word(&name[..len]).unwrap_or(0) }),
        };
        if Package::parse_head(&head[..r.n]).is_ok() {
            break (path, r.n);
        }
    };
    Ok(Package::parse_head(&head[..n]).ok().map(|pk| (path, pk)))
}

/// The status flag of a journal append that failed.
const fn recorded(failed: bool) -> u64 {
    if failed && !cfg!(feature = "pkg-unrecorded-canary") { crate::UNRECORDED } else { 0 }
}

fn pkg_status(r: &Refusal) -> u64 {
    r.code()
}

/// The reply of a refused package, journalled when it was an install.
fn refuse<V: Volume>(vol: &mut V, mode: Mode, id: &[u8; 32], signer: u64, r: Refusal, now: u64) -> [u64; 4] {
    let mut word = pkg_status(&r);
    if mode == Mode::Install {
        let rec = receipt::refused(id, signer, &r, now);
        word |= recorded(vol.append(JOURNAL, &rec.to_bytes()).is_err());
    }
    [word, receipt::id_prefix(id), 0, signer]
}

/// The reply of an index refused, journalled.
fn refuse_index<V: Volume>(vol: &mut V, why: IndexWhy, signer: u64, now: u64) -> [u64; 4] {
    refuse(vol, Mode::Install, &[0u8; 32], signer, Refusal::Index(why), now)
}

/// Read and verify the signed topology, or return a refusal reply.
fn load_topology<'r, V: Volume>(
    vol: &mut V,
    caps_buf: &'r mut [u8],
    sig_buf: &'r mut [u8],
    sched_buf: &'r mut [u8],
    topo: &mut Topology<'r>,
    key: &[u8; KEY_LEN],
    ctx: &DeviceContext,
) -> Result<(), [u64; 4]> {
    let no_topology = |detail: u64| [status(step::NO_TOPOLOGY, detail), 0, 0, 0];
    let Ok(Read { n: nc, more: false }) = vol.read_file(CAPS_TOML_PATH, caps_buf) else { return Err(no_topology(0)) };
    let Ok(Read { n: ns, more: false }) = vol.read_file(CAPS_SIG_PATH, sig_buf) else { return Err(no_topology(0)) };
    let Ok(Read { n: nh, more: false }) = vol.read_file(SCHED_TOML_PATH, sched_buf) else { return Err(no_topology(0)) };
    let (caps, _) = caps_buf.split_at_mut(nc);
    let (sched, _) = sched_buf.split_at_mut(nh);
    let files = SignedFiles { caps, caps_sig: &sig_buf[..ns], sched };
    // The device id and the counter floor are the kernel's (`inspect.device`); the
    // canary verifies against none, as a ring-3 program that could not read them did.
    let none = DeviceContext { device_id: None, floor: 0, bind_device: false, enforce_floor: false };
    let ctx = if cfg!(feature = "pkg-topology-context-canary") { &none } else { ctx };
    fill_signed(topo, &files, key, ctx).map(|_| ()).map_err(|r| no_topology(r.code() as u64 >> 28))
}

/// Verify and store the index, then report staged packages against it.
fn refresh_index<V: Volume>(vol: &mut V, p: Parts<'_>, report: &mut Report, key: &[u8; KEY_LEN], n: usize, now: u64) -> [u64; 4] {
    let Parts { ctx, bufs: Bufs { pkg, head, caps, sig, sched, arena: kept, supersede, .. }, topo } = p;
    if let Err(r) = load_topology(vol, caps, sig, sched, topo, key, &ctx) {
        return r;
    }
    // Reject an index that cannot be read back whole into the rows arena.
    if n > kept.len() {
        return refuse_index(vol, IndexWhy::Length, 0, now);
    }
    let bytes = &pkg[..n];
    let ix = match azos_pkg::index::verify(bytes, topo) {
        Ok(ix) => ix,
        Err(why) => return refuse_index(vol, why, 0, now),
    };
    let signer = ix.signer_index as u64 + 1;

    // A verified prior index guards its signer's serial and same-serial body and is retained for rollback.
    // This refresh touches only that signer's slot.
    let slot = slot_path(&ix.key_id());
    let stored_len = match vol.read_file(&slot, kept) {
        Ok(Read { n, more: false }) => Some(n),
        Err(VolErr::Missing) => None,
        // A slot that is there and cannot be read whole cannot be put back.
        _ => return [status(step::IO, io::INDEX_SLOT), 0, 0, 0],
    };
    let stored = stored_len.and_then(|n| azos_pkg::index::verify(&kept[..n], topo).ok());
    if stored.is_some_and(|s| s.key_id() != ix.key_id()) {
        return refuse_index(vol, IndexWhy::SlotTaken, signer, now);
    }
    if let Err(why) = ix.check_against(stored.map(|s| s.mark())).and_then(|()| ix.fresh(vol.wall_secs(), stored.map(|s| s.issued))) {
        return refuse_index(vol, why, signer, now);
    }

    // Exclude the old version during trial and do not upgrade the new one before confirmation.
    let sup_len = match read_supersede(vol, supersede) {
        Ok(n) => n,
        Err(()) => return [status(step::IO, io::SUPERSEDE), 0, 0, 0],
    };
    let (ok_ids, ok_n) = match staged_ids(vol, head, Some(topo)) {
        Ok(ids) => ids,
        Err(e) => return e.reply(0),
    };
    report.n = 0;
    let mut i = 0;
    while report.n < MAX_STAGED {
        let pk = match staged_at(vol, head, &mut i) {
            Ok(Some((_, pk))) => pk,
            Ok(None) => break,
            Err(e) => return e.reply(0),
        };
        if is_parked(supersede_iter(&supersede[..sup_len]), &pk.id(), |n| ok_ids[..ok_n].contains(n)) {
            continue;
        }
        let Ok(v) = verify_head(pk, topo) else { continue };
        let a = assess(&Installed { name: v.meta.name, version: v.meta.version, signer_index: v.signer_index, id: v.id }, &ix);
        let mut row = Row::EMPTY;
        row.name[..v.meta.name.len()].copy_from_slice(v.meta.name.as_bytes());
        row.name_len = v.meta.name.len() as u8;
        row.version[..v.meta.version.len()].copy_from_slice(v.meta.version.as_bytes());
        row.version_len = v.meta.version.len() as u8;
        row.signer = v.signer_index;
        row.id = v.id;
        row.availability = a.availability;
        row.floor = a.floor;
        let offer = a.entry.as_ref().map(Offer::of);
        row.has_offer = offer.is_some();
        row.offer = offer.unwrap_or(Offer::ZERO);
        row.blocked = if supersede_iter(&supersede[..sup_len]).any(|(_, new)| new == v.id) {
            Some(UpgradeWhy::Pending)
        } else {
            upgrade_entry(&a).err()
        };
        report.rows[report.n] = row;
        report.n += 1;
    }

    if !vol.dir_exists(STAGE_DIR) {
        return [status(step::IO, io::NO_STAGE_DIR), 0, 0, 0];
    }
    let undo = |vol: &mut V| match stored_len {
        Some(n) => {
            let _ = vol.write_file(&slot, &kept[..n]);
        }
        None => {
            let _ = vol.remove(&slot);
        }
    };
    if vol.write_file(&slot, bytes).is_err() {
        undo(vol);
        return [status(step::IO, io::WRITE_PACKAGE), 0, 0, 0];
    }
    if vol.append(JOURNAL, &receipt::index_accepted(&ix, now).to_bytes()).is_err() {
        undo(vol);
        return [status(step::IO, io::JOURNAL), 0, 0, 0];
    }
    report.valid = true;
    [0, ix.serial as u64, report.n as u64, ix.entries as u64]
}

/// Staged package ids, separated by whether their signed heads verify against `topo`, up to `MAX_STAGED`.
fn staged_ids<V: Volume>(vol: &mut V, head: &mut [u8], topo: Option<&Topology<'_>>) -> Result<([[u8; 32]; MAX_STAGED], usize), Unknown> {
    let mut ids = [[0u8; 32]; MAX_STAGED];
    let (mut n, mut i) = (0, 0);
    while n < MAX_STAGED {
        let Some((_, pk)) = staged_at(vol, head, &mut i)? else { break };
        if topo.is_none_or(|t| verify_head(pk, t).is_ok()) {
            ids[n] = pk.id();
            n += 1;
        }
    }
    Ok((ids, n))
}

/// The supersede file into `buf`: how many bytes (0 when there is none).
fn read_supersede<V: Volume>(vol: &mut V, buf: &mut [u8]) -> Result<usize, ()> {
    match vol.read_file(SUPERSEDE_PATH, buf) {
        Ok(Read { n, more: false }) => Ok(n - n % SUPERSEDE_REC),
        Err(VolErr::Missing) => Ok(0),
        _ => Err(()),
    }
}

/// The staged package and the index entry replacing it.
struct Replace<'a> {
    id: [u8; 32],
    installed: Installed<'a>,
    entry: Entry<'a>,
}

#[expect(clippy::too_many_arguments, reason = "Package admission takes the validated parts and the transaction policy as separate inputs")]
fn install_or_admit<'r, V: Volume>(
    vol: &mut V,
    p: Parts<'r>,
    key: &[u8; KEY_LEN],
    dev: &Device<'_>,
    input: Input,
    mode: Mode,
    now: u64,
    replace: Option<&Replace<'_>>,
) -> [u64; 4] {
    let Parts { ctx, bufs, topo } = p;
    let Bufs { pkg: pkg_buf, head, caps: caps_buf, sig: sig_buf, sched: sched_buf, arena, supersede, index: ix_buf } = bufs;
    let none = [0u8; 32];

    let n = match input {
        Input::Loaded(n) => n,
        Input::Object(cap, len) => match vol.read_package(cap, len, pkg_buf) {
            Ok(n) => n,
            Err(VolErr::TooLarge) => return refuse(vol, mode, &none, 0, Refusal::Container(ParseError::Length), now),
            Err(_) => return [status(step::IO, io::READ_PACKAGE), 0, 0, 0],
        },
    };
    let (pkg_bytes, _) = pkg_buf.split_at_mut(n);
    let pkg_bytes: &'r [u8] = pkg_bytes;
    let id = Package::parse(pkg_bytes).map_or(none, |p| p.id());

    if let Err(r) = load_topology(vol, caps_buf, sig_buf, sched_buf, topo, key, &ctx) {
        return r;
    }

    // Admit the candidate against the device as it will be, including staged packages.
    let sup_len = match read_supersede(vol, supersede) {
        Ok(n) => n,
        Err(()) => return [status(step::IO, io::SUPERSEDE), 0, 0, 0],
    };
    let (ok_ids, ok_n) = match staged_ids(vol, head, Some(topo)) {
        Ok(ids) => ids,
        Err(e) => return e.reply(0),
    };
    let judged = verify(pkg_bytes, topo);
    // Would the boot refuse to bind its programs, alone or beside what is staged? A refusal of `judged` or of the rows is told first.
    let mut unbound = judged.as_ref().is_ok_and(|new| unbindable(new, None));
    let mut ids = [[0u8; 32]; MAX_STAGED];
    let mut staged = 0usize;
    // The floor quota counts the signer and name hash of each verified staged package.
    let mut names = [(0usize, 0u64); MAX_STAGED];
    let mut named = 0usize;
    let mut arena: &'r mut [u8] = arena;
    let mut i = 0;
    let mut old_path: Option<StagePath> = None;
    while staged < MAX_STAGED {
        let (path, pk) = match staged_at(vol, head, &mut i) {
            Ok(Some(found)) => found,
            Ok(None) => break,
            Err(e) => return e.reply(receipt::id_prefix(&id)),
        };
        // Exclude the replaced package so its rows cannot collide with its successor’s.
        if replace.is_some_and(|r| r.id == pk.id()) {
            old_path = Some(path);
            continue;
        }
        // A package that no longer verifies retains its slot but contributes no rows.
        ids[staged] = pk.id();
        staged += 1;
        // Boot also excludes the old version while its upgrade is on trial.
        if is_parked(supersede_iter(&supersede[..sup_len]), &pk.id(), |n| ok_ids[..ok_n].contains(n)) {
            // It comes back whole if its upgrade fails, so no other package takes a file of it.
            if let (Ok(new), Ok(old)) = (&judged, verify_head(pk, topo)) {
                unbound |= new.meta.images().iter().any(|im| old.meta.images().iter().any(|o| o.name == im.name));
            }
            continue;
        }
        let Ok(v) = verify_head(pk, topo) else { continue };
        names[named] = (v.signer_index, name_hash(&mark_key(&v.signer.key_id), v.meta.name));
        named += 1;
        let (slot, rest) = core::mem::take(&mut arena).split_at_mut(META_MAX);
        arena = rest;
        let (rows, _) = slot.split_at_mut(pk.rows.len());
        rows.copy_from_slice(pk.rows);
        let rows: &'r [u8] = rows;
        // Staged again, `id` parks the version its upgrade record names: that one never counts against it.
        let succeeded = supersede_iter(&supersede[..sup_len]).any(|(o, n)| o == v.id && n == id);
        if admit(&v, rows, topo, dev).is_ok() && !succeeded {
            unbound |= judged.as_ref().is_ok_and(|new| unbindable(new, Some(&v)));
        }
    }
    let full = staged == MAX_STAGED;
    if ids[..staged].contains(&id) {
        return [status(step::ALREADY_STAGED, 0), receipt::id_prefix(&id), 0, 0];
    }
    if mode == Mode::Install && full {
        return [status(step::NO_ROOM, 0), receipt::id_prefix(&id), 0, 0];
    }

    let signer_of_key = Package::parse(pkg_bytes)
        .ok()
        .and_then(|p| topo.signers().iter().position(|s| s.key_id == p.key_id()))
        .map_or(0, |i| i as u64 + 1);
    let v = match judged {
        Ok(v) => v,
        Err(r) => return refuse(vol, mode, &id, signer_of_key, r, now),
    };
    let signer = v.signer_index as u64 + 1;
    if let Some(r) = replace {
        let why = if old_path.is_none() {
            Some(UpgradeWhy::NotInstalled)
        } else {
            check_upgrade(&r.installed, &r.entry, &v.meta, &v.id, v.signer_index).err()
        };
        if let Some(why) = why {
            return refuse(vol, mode, &id, signer, Refusal::Upgrade(why), now);
        }
    }
    let replacing = replace.map(|r| r.installed.name);
    match past_floor_quota(vol, ix_buf, topo, &v, &names[..named], replacing) {
        Ok(false) => {}
        Ok(true) => return refuse(vol, mode, &id, signer, Refusal::FloorQuota(FLOOR_QUOTA as u16), now),
        Err(()) => return [status(step::IO, io::INDEX_SLOT), receipt::id_prefix(&id), 0, 0],
    }
    let a = match admit(&v, v.pkg.rows, topo, dev) {
        Ok(a) => a,
        Err(r) => return refuse(vol, mode, &id, signer, r, now),
    };
    if unbound {
        return refuse(vol, mode, &id, signer, Refusal::Boot(BootWhy::Binding), now);
    }
    let [rows, first] = crate::RowsReply {
        rows: a.rows as u32,
        first_row: a.first_row as u32,
        filled: a.filled as u32,
        first_filled: a.first_filled as u32,
    }
    .words();
    if mode == Mode::Admit {
        return [0, receipt::id_prefix(&id), rows, first];
    }

    // Undo an install that cannot be journalled.
    if !vol.dir_exists(STAGE_DIR) {
        return [status(step::IO, io::NO_STAGE_DIR), receipt::id_prefix(&id), 0, 0];
    }
    let path = match stage_path(vol, head, &id) {
        Ok(p) => p,
        Err(true) => return [status(step::ALREADY_STAGED, 0), receipt::id_prefix(&id), 0, 0],
        Err(false) => return [status(step::NO_ROOM, 0), receipt::id_prefix(&id), 0, 0],
    };
    if vol.write_file(&path.bytes(), pkg_bytes).is_err() {
        let _ = vol.remove(&path.bytes());
        return [status(step::IO, io::WRITE_PACKAGE), receipt::id_prefix(&id), 0, 0];
    }
    // Commit the supersede pair with the new file and journal entry.
    // Boot skips the old version on trial, removes it on confirmation, and reapplies it on rollback.
    if let (Some(r), Some(_)) = (replace, old_path) {
        let Some(len) = supersede_push(supersede, sup_len, &r.id, &id) else {
            let _ = vol.remove(&path.bytes());
            return [status(step::NO_ROOM, 0), receipt::id_prefix(&id), 0, 0];
        };
        if vol.write_file(SUPERSEDE_PATH, &supersede[..len]).is_err() {
            let _ = vol.remove(&path.bytes());
            return [status(step::IO, io::SUPERSEDE), receipt::id_prefix(&id), 0, 0];
        }
    }
    if vol.append(JOURNAL, &receipt::admitted(&v, &a, now).to_bytes()).is_err() {
        // Boot drops a pair whose new package is absent.
        let _ = vol.remove(&path.bytes());
        return [status(step::IO, io::JOURNAL), receipt::id_prefix(&id), 0, 0];
    }
    if cfg!(feature = "pkg-supersede-canary") {
        if let Some(old) = old_path {
            let _ = vol.remove(&old.bytes());
        }
    }
    [0, receipt::id_prefix(&id), rows, first]
}

/// Floors the device remembers per signer (Kconfig `PKG_INDEX_FLOORS_PER_SIGNER`).
const FLOOR_QUOTA: usize = azos_limits::PKG_INDEX_FLOORS_PER_SIGNER as usize;

/// Charge a floored name only if newly staged and its signer's stored index still verifies. `Err`: that index is there and cannot be read.
/// Boot also counts retained floors for packages no longer staged.
fn past_floor_quota<V: Volume>(
    vol: &mut V,
    buf: &mut [u8],
    topo: &Topology<'_>,
    v: &azos_pkg::Verified<'_, '_>,
    staged: &[(usize, u64)],
    replacing: Option<&str>,
) -> Result<bool, ()> {
    if replacing == Some(v.meta.name) {
        return Ok(false);
    }
    let key = mark_key(&v.signer.key_id);
    let n = match vol.read_file(&slot_path(&v.signer.key_id), buf) {
        Ok(Read { n, more: false }) => n,
        Err(VolErr::Missing) => return Ok(false),
        _ => return Err(()),
    };
    let Ok(ix) = azos_pkg::index::verify(&buf[..n], topo) else { return Ok(false) };
    if ix.signer_index != v.signer_index {
        return Ok(false);
    }
    let floored = |h: u64| ix.floors(&key).any(|(x, _)| x == h);
    let mine = (v.signer_index, name_hash(&key, v.meta.name));
    if !floored(mine.1) || staged.contains(&mine) {
        return Ok(false);
    }
    let others = staged
        .iter()
        .enumerate()
        .filter(|&(i, e)| e.0 == v.signer_index && floored(e.1) && !staged[..i].contains(e))
        .count();
    Ok(others + 1 > FLOOR_QUOTA)
}


/// A `PackageInstall` update record carries the part count, no signer, and the epoch above slot + 1.
/// The manifest supplies `image_hash_prefix`; package admits carry a signer and a zero third number.
fn update_admitted(v: &update::Verified, now: u64) -> ProvenanceRecord {
    let mut p = ProvenanceRecord::new(
        Rule::PackageInstall as u8,
        Verdict::Admit as u8,
        u32::from(v.parts),
        [u64::from(v.parts), 0, u64::from(v.sec_epoch) << 8 | (u64::from(v.slot) + 1)],
    );
    p.image_hash_prefix = v.id;
    p.clock_ns = now;
    p
}

/// An update refusal puts its status in the third number; steps 38 and 48.. are distinct from package refusals.
fn update_refused(id: u64, code: u64, now: u64) -> ProvenanceRecord {
    let mut p = ProvenanceRecord::new(Rule::PackageInstall as u8, Verdict::Refuse as u8, 0, [0, 0, code]);
    p.image_hash_prefix = id;
    p.clock_ns = now;
    p
}

/// A bundle already in memory: the package buffer after a fetch.
struct Loaded<'a>(&'a [u8]);

impl Source for Loaded<'_> {
    fn len(&self) -> u64 {
        self.0.len() as u64
    }

    fn read(&mut self, off: u64, buf: &mut [u8]) -> Result<usize, update::IoErr> {
        let off = usize::try_from(off).map_err(|_| update::IoErr::Io)?;
        let from = self.0.get(off..).ok_or(update::IoErr::Io)?;
        let n = from.len().min(buf.len());
        buf[..n].copy_from_slice(&from[..n]);
        Ok(n)
    }
}

/// Buffers for the manifest, its parts, copying, and the running slot’s delta base.
struct StageBufs<'w> {
    upd: &'w mut update::Work,
    io: &'w mut [u8],
    base: &'w mut [u8],
}

impl<'w> StageBufs<'w> {
    /// `mem` is [`UPDATE_BYTES`] of a request's memory.
    fn of(upd: &'w mut update::Work, mut mem: &'w mut [u8]) -> Self {
        Self { upd, io: cut(&mut mem, UPDATE_IO), base: mem }
    }
}

/// The manifest ID identifies the refused update only after manifest verification.
struct Refused {
    code: u64,
    manifest_seen: bool,
}

/// A delta is a patch against the running slot’s set.
fn is_delta<R: Source>(src: &mut R) -> bool {
    let mut m = [0u8; 4];
    src.len() >= 4 && matches!(src.read(0, &mut m), Ok(4)) && m == DELTA_MAGIC
}

/// Check the patch against the running slot before writing; the resulting bundle still requires manifest and part verification.
fn stage_delta<V: Volume, S: Source>(
    vol: &mut V,
    patch: S,
    active: u8,
    key: &[u8; KEY_LEN],
    dev: &update::Device,
    w: StageBufs<'_>,
) -> Result<update::Verified, Refused> {
    let StageBufs { upd, io: buf, base } = w;
    let refused = |code| Refused { code, manifest_seen: false };
    let no_memory = || refused(status(step::NO_MEMORY, 0));
    let (base_mb, rest) = base.split_first_chunk_mut().ok_or_else(no_memory)?;
    let base_msg = rest.first_chunk_mut().ok_or_else(no_memory)?;
    let base = SetBase::open(vol.reader(), active, key, base_mb, base_msg).map_err(|r| refused(r.code()))?;
    // Bound the result by the request length word; the stager checks the kernel size and part hashes.
    let mut src = DeltaSource::open(base, patch, u32::MAX, buf).map_err(|e| refused(status(step::DELTA, e.code())))?;
    update::stage(vol, &mut src, dev, key, upd, buf).map_err(|r| Refused { code: r.code(), manifest_seen: true })
}

/// Stage a whole or delta update into the slot opposite the running one, while the record names that one; undo it if the decision cannot be recorded.
fn stage_update<V: Volume, S: Source>(
    vol: &mut V,
    work: StageBufs<'_>,
    key: &[u8; KEY_LEN],
    mut src: S,
    now: u64,
) -> [u64; 4] {
    let Some((active, last_good, running)) = vol.boot_slots() else { return [status(step::NO_BOOT_RECORD, 0), 0, 0, 0] };

    // The kernel checks floors, platform and trial state against its boot record.
    let mut meta = BootMeta::default();
    meta.active_slot = active;
    meta.last_good = last_good;
    let dev = update::Device {
        platform: None,
        meta,
        max_kernel_size: azos_limits::OTA_MAX_IMAGE_SIZE_BYTES.min(u32::MAX as usize) as u32,
        clock: vol.wall_secs(),
    };

    let staged = if let Err(r) = update::free_slot(active, running) {
        Err(Refused { code: r.code(), manifest_seen: false })
    } else if is_delta(&mut src) {
        stage_delta(vol, src, active, key, &dev, StageBufs { upd: &mut *work.upd, io: &mut *work.io, base: &mut *work.base })
    } else {
        update::stage(vol, &mut src, &dev, key, &mut *work.upd, &mut *work.io).map_err(|r| Refused { code: r.code(), manifest_seen: true })
    };
    match staged {
        Ok(v) => {
            if vol.append(JOURNAL, &update_admitted(&v, now).to_bytes()).is_err() {
                let _ = update::unstage(vol, v.slot);
                return [status(step::IO, io::JOURNAL), v.id, 0, 0];
            }
            [0, v.id, u64::from(v.sec_epoch), u64::from(v.slot)]
        }
        Err(r) => {
            let id = if r.manifest_seen { work.upd.last_id() } else { 0 };
            let failed = vol.append(JOURNAL, &update_refused(id, r.code, now).to_bytes()).is_err();
            [r.code | recorded(failed), id, 0, 0]
        }
    }
}
