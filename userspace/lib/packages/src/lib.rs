// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The `Packages` object: installing a signed application package as a request
//! to a service, not as a command that writes where it likes.
//!
//! `userspace/services/pkgd` serves it on `endpoint.packages`. A client holds
//! the call right on that endpoint (its topology row says so) and hands the
//! package as a **memory object** ([`Cap<PkgMem>`]) with the number of bytes it
//! holds: the installer reads what it is given and nothing else of the client's.
//! A path is not authority, and the interface has none; a file capability would
//! not do either, because a `Cap<File>` names a descriptor of the task that
//! opened it, not of whoever it is moved to.
//!
//! The installer copies the bytes out of the object before it looks at them: the
//! client keeps its mapping, and what is verified must be what is staged.
//!
//! * [`Packages::admit`]: would the device take this package now? It verifies
//!   the package against the signers of the signed topology, merges its rows
//!   into the topology AND the packages already staged, and judges the result
//!   with the same admission a signed CAPS.TOM gets (`azos_pkg`). Nothing is
//!   changed, nothing is recorded.
//! * [`Packages::install`]: `admit`, and if the answer is yes, stage the
//!   package (one file under `/fat/PKG`) and append the decision, with the
//!   package's id as provenance, to the journal. A refusal is journalled too.
//! * [`Packages::remove`]: unstage a package by id, and record it.
//! * [`Packages::installed`]: the id of the n-th staged package.
//! * [`Packages::update`]: stage a whole-system update (one signed manifest over
//!   a kernel, the userspace images, the topology and the configuration) into
//!   the inactive boot slot, and record the decision. Staging is all it does:
//!   the switch changes the boot record, which the installer holds no authority
//!   over, and the system confirms or rolls back as one slot. See
//!   `crates/core/ota/src/update.rs`.
//!   The bundle may be a **delta** (`tools/image/ota_delta.py`; it starts with
//!   `AZDL`): a patch against the set the running slot was staged from. The
//!   installer reads that set as the base, checks the patch against it before
//!   writing a byte, and stages the bundle it makes exactly as a whole one;
//!   the signed manifest and the part hashes still decide.
//!
//! * [`Packages::fetch`]: get the package from the pinned HTTPS source the rows
//!   in `/fat/PKG/SOURCE.CFG` describe, and install it as `install` does. The
//!   connection (`azos_tls`, behind `service::Remote`) decides nothing about the
//!   package; its signature does. A package that does not arrive is a
//!   `step::FETCH` status.
//! * [`Packages::fetch_update`]: the same for a whole-system update: the bundle
//!   (or delta) the source delivers is staged into the inactive slot as
//!   `update` stages one a client handed over. It arrives whole, in the package
//!   buffer (Kconfig `PKG_MAX_KB`); the signed manifest and the part hashes
//!   decide, as for any bundle.
//!
//! * [`Packages::refresh`]: get the repository's signed index (`INDEX.AZX`, next
//!   to the package the source rows name), verify it with the same steps as a
//!   package (`azos_pkg::index`), keep it on the staging volume for the
//!   boot-time apply (the security floors) and compute, for every staged
//!   package, where it stands against it. The index never goes backwards (its
//!   serial is checked against the stored one).
//! * [`Packages::outdated`]: row `index` of that report, in two calls (the
//!   package's name, then its versions and standing).
//! * [`Packages::upgrade`]: install the newer version the index lists for a
//!   package, through the same verification, admission, staging and journal
//!   as `install`, in place of the version staged. The file fetched is pinned
//!   by the index to one build (its id), must be signed by the signer of the
//!   package it replaces, and may not be older than it or below its floor. The
//!   old version stays staged beside the new one until the boot confirms it
//!   (`SUPERSEDE.REQ`): a new version whose trial is rolled back leaves the old
//!   one applied.
//!
//! **Staging is not installing.** Nothing applies a staged package yet: its
//! rows join no topology and none of its images runs. The kernel's boot-time
//! application is not built. The staged file is the installer's own record (the
//! next request is judged against it) and the journal is the decision. The
//! application, when it is built, must repeat the verification and the
//! admission against the topology it boots, with the device id and counter
//! floor: the volume is a file system, and whoever can write it can write
//! `/fat/PKG`.
//!
//! # Replies
//!
//! Four words. Word 0 is the status: 0, or a code whose bits 24.. are the step
//! that said no. Steps 1..17 are `azos_pkg::Refusal::code`'s (the package or
//! its fit with this device); 32.. are the installer's own ([`step`]).
//! For `admit` and `install` word 1 is the package id's first eight bytes as a
//! big-endian number (0 when the file was not a package), word 2 the rows it
//! adds, word 3 the first row's index (admitted) or the signer's index plus
//! one (refused; 0 when none matched). `installed` answers a package id as
//! four big-endian words, all zero past the last.
#![no_std]

pub use azos_idl::{Cap, IdlError, MsgDesc, Transport};
use azos_idl::azos_interface;

pub mod cli;
/// The client links no `azos_pkg`: its topology build wants a key.
#[path = "../../../../crates/core/pkg/src/staged.rs"]
#[doc(hidden)]
pub mod staged;
#[cfg(feature = "service")]
pub mod service;

#[cfg(feature = "service")]
pub use service::{sibling_name_ok, FetchErr, Read, Remote, Service, VolErr, Volume, Work};

// The whole-system update lives in the OTA crate, which links the drivers and so
// cannot be linked here; its two pure files are included by path, as the host
// suite includes them. `update` reaches `pure` as `crate::pure`.
#[cfg(feature = "service")]
#[doc(hidden)]
#[path = "../../../../crates/core/ota/src/pure.rs"]
pub mod pure;
/// The signed manifest of a whole-system update, its stager and its switch.
#[cfg(feature = "service")]
#[path = "../../../../crates/core/ota/src/update.rs"]
pub mod update;

/// The interface id (ASCII "PKGS").
pub const PACKAGES_ID: u32 = 0x504B_4753;
/// The endpoint a topology row declares for this object.
pub const ENDPOINT: &str = "endpoint.packages";

/// What a package capability names: a memory object (`CapKind::MemObj`) holding
/// the package's bytes, at least `len` of them, from its start.
pub struct PkgMem;

/// The Packages interface.
#[azos_interface(id = 0x504B_4753, level = 5)]
pub trait Packages {
    /// Would the device take the package in the first `len` bytes of `pkg`
    /// now? Changes nothing.
    ///
    /// Reply (`install` and `fetch` too): the status, the package id's first
    /// eight bytes, and the rows it adds and fills ([`RowsReply`]).
    fn admit(&mut self, pkg: Cap<PkgMem>, len: u32) -> [u64; 4];
    /// Admit the package in the first `len` bytes of `pkg` and stage it,
    /// journalling the decision. Never retried by a transport. If the
    /// installer fails the device keeps the packages it has.
    #[once_only]
    #[on_failure(degrade)]
    fn install(&mut self, pkg: Cap<PkgMem>, len: u32) -> [u64; 4];
    /// Unstage the package whose id is `id` (four big-endian words),
    /// journalling it. Never retried by a transport. If the installer fails
    /// the device keeps the packages it has. A staged file that cannot be read has no known id: its name is given instead
    /// ([`staged_file_words`]), and it is deleted.
    #[once_only]
    #[on_failure(degrade)]
    fn remove(&mut self, id: [u64; 4]) -> [u64; 4];
    /// The id of the `index`-th staged package file, as four big-endian words;
    /// all zero past the last. A failed listing is a status, 0, the third word of
    /// [`staged_file_words`] when one file cannot be read, and 0. Read from the file's head and not verified: the
    /// installer lists what is on the volume, the boot decides what applies.
    #[idempotent]
    fn installed(&mut self, index: u32) -> [u64; 4];
    /// Stage the whole-system update in the first `len` bytes of `bundle` into
    /// the inactive boot slot: a signed manifest and, behind it, the kernel, the
    /// userspace images, the topology and the configuration it covers. Nothing
    /// switches: the running system is not touched, and the switch is the
    /// boot record's, made by whoever holds that authority. Journals the
    /// decision. Never retried by a transport. If the installer fails the
    /// device keeps the system it has.
    ///
    /// Reply: the status, the manifest's id (the first eight bytes of its
    /// signature), its `sec_epoch`, and the slot it was staged into.
    #[once_only]
    #[on_failure(degrade)]
    fn update(&mut self, bundle: Cap<PkgMem>, len: u32) -> [u64; 4];
    /// Get the package from the source the rows in `/fat/PKG/SOURCE.CFG`
    /// describe (a pinned HTTPS server: the installer dials it, no client
    /// hands bytes over) and admit and stage it exactly as `install` does a
    /// package a client handed over: the same verification, admission, staging
    /// and journal, and the same reply. A package that does not arrive is a
    /// `step::FETCH` status and records nothing. Never retried by a transport.
    /// If the installer fails the device keeps the packages it has.
    #[once_only]
    #[on_failure(degrade)]
    fn fetch(&mut self) -> [u64; 4];
    /// `update` for a bundle the installer fetches itself: the source the rows
    /// in `/fat/PKG/SOURCE.CFG` describe delivers the bundle (or a delta
    /// against the running slot's set), which is staged into the inactive boot
    /// slot exactly as `update` stages one a client handed over, and the same
    /// reply. The bundle arrives whole, so it is at most the package buffer
    /// (Kconfig `PKG_MAX_KB`). The way it came decides nothing: the signed
    /// manifest and the hash of every part do. A bundle that does not arrive
    /// is a `step::FETCH` status and records nothing; one that is refused is
    /// journalled. Never retried by a transport. If the installer fails the
    /// device keeps the system it has.
    #[once_only]
    #[on_failure(degrade)]
    fn fetch_update(&mut self) -> [u64; 4];
    /// Get the repository's signed index from the source the rows in
    /// `/fat/PKG/SOURCE.CFG` describe (the file `INDEX.AZX` beside the one the
    /// rows name), verify it, keep it on the volume and work out where every
    /// staged package stands against it. A refused index is journalled and
    /// changes nothing; one that does not arrive is a `step::FETCH` status.
    ///
    /// Reply: the status, the index's serial, the packages in the report, the
    /// entries the index lists.
    #[once_only]
    #[on_failure(degrade)]
    fn refresh(&mut self) -> [u64; 4];
    /// Row `index` of the report `refresh` made. `part` 0 answers the
    /// package's name (32 bytes, zero padded, as four big-endian words); `part`
    /// 1 answers `[status(step::ROW, standing), installed, offered, floor]`:
    /// the versions as `azos_pkg::index::Version::packed`, the standing (which
    /// of them are there included) as [`standing`]. All zero past the last row.
    #[idempotent]
    fn outdated(&mut self, index: u32, part: u32) -> [u64; 4];
    /// Install the newer version the index lists for the staged package named
    /// `name` (32 bytes, zero padded, four big-endian words), in place of the
    /// version staged: fetched from the source, verified, admitted, staged and
    /// journalled as `install` does, and refused if it is older than the
    /// staged version or below the package's floor. Never retried by a
    /// transport. If the installer fails the device keeps the package it has.
    ///
    /// Reply as `install`.
    #[once_only]
    #[on_failure(degrade)]
    fn upgrade(&mut self, name: [u64; 4]) -> [u64; 4];
    /// What the signed metadata of the `index`-th staged package file says, in
    /// `installed`'s order, never its file name: its head is verified against
    /// the signers of the signed topology first. `part` 0 answers
    /// `[status(step::ROW, LISTED_VERIFIED), version]`, the version as three
    /// big-endian words (24 bytes, zero padded), or `[status(step::ROW,
    /// LISTED_UNVERIFIED), the refusal's status, 0, 0]` for a head that does
    /// not verify; `part` 1 the name as four big-endian words (32 bytes, zero
    /// padded), all zero for a head that does not verify. All zero past the
    /// last. No signed topology, or a listing that fails, is a status.
    #[idempotent]
    fn listed(&mut self, index: u32, part: u32) -> [u64; 4];
}

/// Detail of a [`Packages::listed`] row whose head verified.
pub const LISTED_VERIFIED: u64 = 0;
/// Detail of a [`Packages::listed`] row whose head does not verify.
pub const LISTED_UNVERIFIED: u64 = 1;

/// Installer steps (bits 24.. of a status), after the 16 of `azos_pkg`.
pub mod step {
    /// The device has no signed topology to admit against (detail: the
    /// `SignedRefusal::code` step, or 0 when a file is missing).
    pub const NO_TOPOLOGY: u64 = 32;
    /// The package is already staged.
    pub const ALREADY_STAGED: u64 = 33;
    /// `PKG_MAX_STAGED` packages are staged.
    pub const NO_ROOM: u64 = 34;
    /// The volume failed (detail: which access, [`super::io`]).
    pub const IO: u64 = 35;
    /// No staged package has that id.
    pub const NOT_STAGED: u64 = 36;
    /// The installer cannot tell which slot is the inactive one (the OTA
    /// endpoint is not among its grants): an update has nowhere to go. The
    /// refusals of the update itself are steps 48.. (`update::Refusal::code`).
    pub const NO_BOOT_RECORD: u64 = 37;
    /// The update is a delta that cannot be applied (detail: the
    /// `DeltaError::code`; [`super::DELTA_REASONS`] names it). A running slot
    /// whose set cannot be the base is the update's own `not staged` or
    /// `signature` refusal, steps 48...
    pub const DELTA: u64 = 38;
    /// The package could not be fetched from the source (detail: the
    /// `FetchErr::code`; [`super::FETCH_REASONS`] names it). Nothing is
    /// recorded: no package arrived.
    pub const FETCH: u64 = 39;
    /// No report: `refresh` has not been asked since the installer started.
    pub const NO_REPORT: u64 = 40;
    /// An argument outside what the call takes (detail: 1 for `outdated`'s
    /// `part`).
    pub const BAD_ARG: u64 = 41;
    /// A row of the report; the detail is its [`super::standing`].
    pub const ROW: u64 = 42;
    /// The installer has no memory for the request. Nothing was read, changed or recorded: ask again.
    pub const NO_MEMORY: u64 = 43;
}

/// Which access failed, the detail of a [`step::IO`] status.
pub mod io {
    /// Reading the package's memory object.
    pub const READ_PACKAGE: u64 = 1;
    /// `/fat/PKG` is not on the volume (the build provisions it).
    pub const NO_STAGE_DIR: u64 = 2;
    /// Writing the staged file.
    pub const WRITE_PACKAGE: u64 = 3;
    /// Appending to the journal.
    pub const JOURNAL: u64 = 4;
    /// Removing the staged file.
    pub const REMOVE: u64 = 5;
    /// A stored index slot that is there and cannot be read whole.
    pub const INDEX_SLOT: u64 = 6;
    /// The supersede file (`azos_pkg::apply::SUPERSEDE`) cannot be read or written.
    pub const SUPERSEDE: u64 = 7;
    /// `/fat/PKG` could not be listed to its end: what is staged is not known.
    pub const LISTING: u64 = 8;
    /// A staged package is there and cannot be read: a new one cannot be judged against it. The reply's third word names the file
    /// ([`super::staged_file_word`]), and `remove` takes that name.
    pub const STAGED: u64 = 9;
}

/// The standing of a report row, the detail of a [`step::ROW`] status: bits 0..3
/// the availability, bits 3..6 the floor, bit 6 set when the package is below
/// its floor (or cannot be shown to meet it), and bits 7..10 say which of the
/// three version words that follow the status mean anything (a version of 0 is
/// a version: absence is not encoded in the word).
pub mod standing {
    /// The index does not list the package.
    pub const NOT_LISTED: u64 = 0;
    /// The index is signed by another signer than the package's.
    pub const OTHER_SIGNER: u64 = 1;
    /// Up to date.
    pub const CURRENT: u64 = 2;
    /// A newer version is on offer.
    pub const BEHIND: u64 = 3;
    /// Newer than the one on offer.
    pub const AHEAD: u64 = 4;
    /// The installed version has no order.
    pub const UNORDERED: u64 = 5;
    /// Mask of the availability.
    pub const AVAILABILITY: u64 = 7;
    /// The index names no floor.
    pub const NO_FLOOR: u64 = 0;
    /// At or above the floor.
    pub const FLOOR_MET: u64 = 1 << 3;
    /// Below the floor.
    pub const FLOOR_BELOW: u64 = 2 << 3;
    /// A floor and a version with no order.
    pub const FLOOR_UNORDERED: u64 = 3 << 3;
    /// Mask of the floor.
    pub const FLOOR: u64 = 7 << 3;
    /// Below the floor, or not shown to meet it.
    pub const BELOW: u64 = 1 << 6;
    /// The installed version has an order: word 1 is it.
    pub const HAS_INSTALLED: u64 = 1 << 7;
    /// The index offers a version: word 2 is it.
    pub const HAS_OFFERED: u64 = 1 << 8;
    /// The index names a floor: word 3 is it.
    pub const HAS_FLOOR: u64 = 1 << 9;
}

/// A status word from a step and its detail.
pub const fn status(step: u64, detail: u64) -> u64 {
    step << 24 | detail & 0xFF_FFFF
}

/// Set in the status of a refusal whose journal record could not be written:
/// the refusal stands, but nothing durable says it happened.
pub const UNRECORDED: u64 = 1 << 62;

/// Was the decision this status answers left out of the journal?
pub const fn unrecorded(status: u64) -> bool {
    status & UNRECORDED != 0
}

/// The step of a status word.
pub const fn step_of(status: u64) -> usize {
    ((status & !UNRECORDED) >> 24) as usize
}

/// A status word's step name, with a note when its decision was not recorded.
pub struct StepName(pub u64);

impl core::fmt::Display for StepName {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(step_name(self.0))?;
        if step_of(self.0) == 16 {
            let detail = ((self.0 & 0xff) as usize).wrapping_sub(1);
            if let Some(reason) = ADMISSION_REASONS.get(detail) {
                write!(f, " {reason}")?;
            }
        }
        if unrecorded(self.0) {
            f.write_str(" (decision not recorded)")?;
        }
        Ok(())
    }
}

/// The step number of the first refusal of an update (`update::STEP_FIRST`;
/// the host suite holds the two together).
pub const UPDATE_STEP_FIRST: usize = 48;

/// The names of the update's refusal steps (`update::Refusal::code`), in order
/// from [`UPDATE_STEP_FIRST`]. Here and not in `update`, because the client of
/// this interface links none of the update's code and still prints them.
pub const UPDATE_STEPS: [&str; 21] = [
    "update truncated", "update format", "update signature", "update reserved field", "update part",
    "update shape", "update platform", "update trial pending", "update epoch floor", "update firmware floor",
    "update slot", "update length", "update kernel too large", "update volume", "update part hash",
    "update not staged", "update extra file", "update kernel signature", "update held by envelope",
    "update expired", "update boot slot not reported",
];

/// Why a delta was refused, by `DeltaError::code` minus one.
pub const DELTA_REASONS: [&str; 8] = [
    "delta truncated", "delta format", "delta result too large", "delta base length", "delta base hash",
    "delta op", "delta result hash", "delta io",
];

/// Why a package was not fetched, by `FetchErr::code` minus one.
pub const FETCH_REASONS: [&str; 6] = ["no source rows", "source rows", "connect", "tls", "http status", "transfer"];

/// Low-byte reasons of step 16, in `azos_topology::AdmissionError::code` order.
const ADMISSION_REASONS: [&str; 38] = [
    "budget-overflow", "unknown-class", "duplicate-task", "duplicate-class",
    "invalid-priority-range", "unknown-cap-kind", "motor-write-conflict", "flight-without-drivetrain",
    "deadline", "edge-deadline", "memory", "duplicate-pipeline",
    "duplicate-device", "bad-device", "lease", "foreign-row-holds-hardware",
    "linux-server-row-holds-effect", "bad-import", "too-many-imports", "unknown-import",
    "unknown-receive", "lent-login-call", "bad-signer", "too-many-signers",
    "bad-export", "too-many-exports", "unknown-export", "bad-peer",
    "duplicate-peer", "bad-row", "duplicate-row", "neverallow",
    "too-many-msi-slots", "wake-set-open", "too-many-classes", "too-many-tasks",
    "too-many-caps", "too-many-components",
];

/// Why an index was refused, by `IndexWhy` minus one.
pub const INDEX_REASONS: [&str; 19] = [
    "index truncated", "index magic", "index format", "index length", "index algorithm", "index signer",
    "index signature", "index text", "index syntax", "index unknown key", "index repeated key", "index value",
    "index missing key", "index too many entries", "index body format: write 1 or \"1.0\"", "index older than the stored one",
    "index differs from the stored one at the same serial", "index slot belongs to another signer",
    "index expired",
];

/// Why an upgrade was refused, by `UpgradeWhy` minus one.
pub const UPGRADE_REASONS: [&str; 12] = [
    "not installed", "not in the index", "index signed by another signer", "installed version has no order",
    "nothing newer on offer", "file is another package than listed", "file is not the build listed",
    "file carries another version than listed", "file signed by another signer than the installed package",
    "older than the installed version", "below the security floor",
    "the previous upgrade is not confirmed yet",
];

/// What step 13 names in place of a grant, from `azos_pkg::step::WARRANT_CLASS` (0xFFF) down (the host suite holds them together).
pub const WARRANT_KEYS: [&str; 6] = [
    "class outside the signer's", "principal outside the class's", "trust class is the kernel's to give",
    "partition in use by another", "CPU weight past a package's", "kernel memory past the signer's",
];

/// Which part of the volume failed, by [`io`] detail minus one.
pub const IO_REASONS: [&str; 9] = [
    "the package could not be read from the program that sent it", "no package volume mounted at /pkg",
    "volume: the file could not be written", "volume: the journal could not be written",
    "volume: the package could not be removed", "volume: a stored index could not be read",
    "volume: the record of upgrades could not be read or written", "volume: the packages could not be listed",
    "volume: an installed package could not be read",
];

/// Why the boot refused a package over the volume, by the detail of `azos_pkg`'s step 21.
pub const BOOT_VOLUME_REASONS: [&str; 7] = [
    "volume: more packages than this device takes", "volume: a file not named after its package",
    "volume: the package is there twice", "volume: its program belongs to another package",
    "volume: the package volume did not open", "volume: packages are missing since the last confirmed boot",
    "volume: its trial failed and it could not be taken out",
];

/// Why there is no signed topology to admit against, by the step of `SignedRefusal::code`; 0 is a missing file.
pub const TOPOLOGY_REASONS: [&str; 16] = [
    "no signed topology: a file of it is missing", "no signed topology: incomplete",
    "no signed topology: a file is too large", "no signed topology: its signature does not verify",
    "no signed topology: it does not parse", "no signed topology: not admitted", "no signed topology: huge pages",
    "no signed topology: its schedule is another's", "no signed topology: signed for another device",
    "no signed topology: older than the last one", "no signed topology: names no device",
    "no signed topology: this device has no identity", "no signed topology: partitions",
    "no signed topology: boot volume", "no signed topology: device tree",
    "no signed topology: its counter could not be read",
];

/// The names of the steps of a status word, by step number: 1..=30 are
/// `azos_pkg::Refusal::code`'s, 32.. the installer's [`step`]s. Empty where no
/// step has the number.
pub fn step_name(status: u64) -> &'static str {
    const PACKAGE: [&str; 31] = [
        "ok", "container", "algorithm", "signer", "signature", "metadata", "images", "hardware", "abi",
        "interface level", "foreign section", "rows", "rows and images", "warrants", "real time", "frames",
        "admission", "imports", "epoch floor", "boot admission", "unconfirmed trial", "volume", "repository index",
        "upgrade", "floor quota", "receives", "auditor", "required", "deferred filler",
        "profile", "driver match",
    ];
    let detail = ((status & 0xFF_FFFF) as usize).wrapping_sub(1);
    match step_of(status) {
        3 if detail == 0 => "no signer (this device's topology names nobody whose packages it takes)",
        13 => WARRANT_KEYS.get(0xFFF - (status & 0xFFF) as usize).copied().unwrap_or("warrants"),
        21 => BOOT_VOLUME_REASONS.get(detail).copied().unwrap_or("volume"),
        22 => INDEX_REASONS.get(detail).copied().unwrap_or("repository index"),
        23 => UPGRADE_REASONS.get(detail).copied().unwrap_or("upgrade"),
        n if n < PACKAGE.len() => PACKAGE[n],
        32 => TOPOLOGY_REASONS.get((status & 0xFF_FFFF) as usize).copied().unwrap_or("no signed topology"),
        33 => "already staged",
        34 => "no room",
        35 => IO_REASONS.get(detail).copied().unwrap_or("volume"),
        36 => "not staged",
        37 => "no boot record",
        40 => "no index report (run refresh first)",
        41 => "bad argument",
        42 => "row",
        43 => "not enough memory for the request, nothing changed",
        39 => FETCH_REASONS.get(((status & 0xFF_FFFF) as usize).wrapping_sub(1)).copied().unwrap_or("fetch"),
        38 => DELTA_REASONS.get(((status & 0xFF_FFFF) as usize).wrapping_sub(1)).copied().unwrap_or("delta"),
        n if (UPDATE_STEP_FIRST..UPDATE_STEP_FIRST + UPDATE_STEPS.len()).contains(&n) => {
            UPDATE_STEPS[n - UPDATE_STEP_FIRST]
        }
        _ => "?",
    }
}

/// A version as `azos_pkg::index::Version::packed` carries it, written as
/// `a.b.c` (and `.d` when the fourth component is not 0); the client of this
/// interface links none of `azos_pkg`, so it prints from the wire form. The
/// host suite compares it with `Version`'s own `Display`.
pub fn write_version(out: &mut impl core::fmt::Write, packed: u64) -> core::fmt::Result {
    let c = |shift: u32| (packed >> shift) as u16;
    write!(out, "{}.{}.{}", c(48), c(32), c(16))?;
    match c(0) {
        0 => Ok(()),
        d => write!(out, ".{d}"),
    }
}

/// A package name (at most 32 bytes) as the four big-endian words `upgrade` and
/// `outdated` carry, zero padded.
pub fn name_words(name: &[u8]) -> Option<[u64; 4]> {
    if name.len() > 32 {
        return None;
    }
    let mut b = [0u8; 32];
    b[..name.len()].copy_from_slice(name);
    let mut w = [0u64; 4];
    for (i, c) in b.chunks_exact(8).enumerate() {
        w[i] = u64::from_be_bytes([c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]]);
    }
    Some(w)
}

/// The name four words stand for, with its length.
pub fn words_name(w: &[u64; 4]) -> ([u8; 32], usize) {
    let mut b = [0u8; 32];
    for (i, x) in w.iter().enumerate() {
        b[i * 8..i * 8 + 8].copy_from_slice(&x.to_be_bytes());
    }
    let n = b.iter().position(|&c| c == 0).unwrap_or(32);
    (b, n)
}

/// Detail of [`step::NOT_STAGED`]: the file named reads, so its package is removed by its id.
pub const READS: u64 = 1;

/// Set in the word that carries a staged file's name.
const STAGED_FILE: u64 = 1 << 32;

/// The name `XXXXXXXX.AZP` of a staged file as one word, never 0.
pub fn staged_file_word(name: &[u8]) -> Option<u64> {
    let digits = name.strip_suffix(b".AZP").filter(|d| d.len() == 8)?;
    digits.iter().try_fold(0u64, |v, &c| match c {
        b'0'..=b'9' => Some(v << 4 | (c - b'0') as u64),
        b'A'..=b'F' => Some(v << 4 | (c - b'A' + 10) as u64),
        _ => None,
    }).map(|v| v | STAGED_FILE)
}

/// The words `remove` takes for a staged file's name. No id has them: its second half is not zero.
pub fn staged_file_words(name: &[u8]) -> Option<[u64; 4]> {
    Some([0, 0, staged_file_word(name)?, 0])
}

/// The file [`staged_file_words`] names, `None` for an id.
pub fn words_staged_file(w: &[u64; 4]) -> Option<[u8; 12]> {
    if w[0] != 0 || w[1] != 0 || w[3] != 0 || w[2] >> 32 != 1 {
        return None;
    }
    Some(staged::stage_filename(&(w[2] as u32).to_be_bytes()))
}

/// The rows an admitted package adds and fills, as words 2 and 3 of the `admit` and `install` replies: the rows added and
/// the first of them in the low halves, the deferred rows filled and the first of them in the high halves.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct RowsReply {
    /// Rows the package appends.
    pub rows: u32,
    /// The first row appended.
    pub first_row: u32,
    /// Deferred rows it fills in place.
    pub filled: u32,
    /// The first row filled; meaningful when `filled` is not 0.
    pub first_filled: u32,
}

impl RowsReply {
    /// Words 2 and 3 of the reply.
    pub fn words(&self) -> [u64; 2] {
        [
            u64::from(self.rows) | u64::from(self.filled) << 32,
            u64::from(self.first_row) | u64::from(self.first_filled) << 32,
        ]
    }

    /// The rows words 2 and 3 of a reply stand for.
    pub fn of(w2: u64, w3: u64) -> Self {
        Self { rows: w2 as u32, filled: (w2 >> 32) as u32, first_row: w3 as u32, first_filled: (w3 >> 32) as u32 }
    }
}

/// A package id as the four big-endian words `remove` and `installed` carry.
pub fn id_words(id: &[u8; 32]) -> [u64; 4] {
    let mut w = [0u64; 4];
    for (i, c) in id.chunks_exact(8).enumerate() {
        w[i] = u64::from_be_bytes([c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]]);
    }
    w
}

/// The id four words stand for.
pub fn words_id(w: &[u64; 4]) -> [u8; 32] {
    let mut id = [0u8; 32];
    for (i, x) in w.iter().enumerate() {
        id[i * 8..i * 8 + 8].copy_from_slice(&x.to_be_bytes());
    }
    id
}
