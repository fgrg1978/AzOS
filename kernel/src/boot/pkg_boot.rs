// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The kernel's side of the boot-time apply of staged packages: where the
//! staged packages are, who the device is, and what the boot knows about itself.
//! The decision is `pkg_apply.rs`'s (host-tested over the real volume engine);
//! the calls are made from the signed topology's candidate
//! (`topology::signed_candidate`), on the boot hart, before the topology is
//! published and so before anything is started, on every ISA.
//!
//! ```text
//!   signed_candidate: fill_signed ─► apply (staged packages) ─► kernel check ─┬─ ok ──► publish, finish (bind)
//!                                                                              └─ refused: the signed topology alone
//!                                                                                 ├─ ok ──► the packages did it: undo
//!                                                                                 └─ refused too: not theirs, keep
//! ```
//!
//! A candidate that the kernel's check refuses with packages merged is tried
//! once more without them. Only when that passes did the packages cause the
//! refusal: the trial is then undone (the packages that were new are removed
//! from the staging directory with a refusal on record). When the signed
//! topology alone is refused as well, the packages are not to blame and are
//! neither undone nor quarantined: the apply stays a trial the A/B rule ends.
//!
//! A merged row that says `start = true` is started by the component manager
//! like a static row because the apply adds to the manager's row a launch grant
//! on it (`pkg_apply`, *Launch grants*), before the candidate is checked.
//!
//! A program of a package below its security floor is bound like the others
//! but marked (`PackageImage::below_floor`): the exec check refuses it
//! (`azos_syscall::exec_grant`, basis `BelowSecFloor`).
//!
//! Applied programs start because [`Staged::finish`] binds the SHA-256 of each
//! to its row (`azos_caps::seccomp::register_package_images`): the exec
//! sites start only an image whose digest is bound, and a program swapped into
//! `APPS/` after the apply has a digest nobody bound.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};

use azos_decision::{Rule, Verdict};
use azos_fs::azvol::Volume;
use azos_pkg::apply::{APPS_DIR, STAGE_MOUNT};
use azos_pkg::Device;
use azos_syscall::package_files::PackageFile;
use azos_topology::Topology;

use super::azvol::{clock_ns, engine_mount, open, PartDev};
use azos_ota::pkg_apply::{self, Applied, AppliedImage, Boot, Sink, Stock};
use azos_caps::seccomp::PackageImage;
use crate::kprintln;

/// `BootValidation::prior_unconfirmed` and `max_attempts`, as `ota.rs` read
/// them: what the trial rule needs of the boot counter.
static PRIOR_UNCONFIRMED: AtomicU32 = AtomicU32::new(0);
static GOOD_BOOTS: AtomicU32 = AtomicU32::new(0);
static MAX_ATTEMPTS: AtomicU32 = AtomicU32::new(azos_ota::OTA_DEFAULT_MAX_BOOT_ATTEMPTS);
/// The slot that runs is not the last confirmed one: its apply removes nothing.
static ON_TRIAL: AtomicBool = AtomicBool::new(false);

/// Record the boot counter. Called by the OTA boot validation, which runs
/// before the topology is installed.
pub(super) fn note_boot(v: &azos_ota::BootValidation) {
    GOOD_BOOTS.store(v.meta.good, Ordering::Release);
    PRIOR_UNCONFIRMED.store(v.prior_unconfirmed, Ordering::Release);
    MAX_ATTEMPTS.store(v.max_attempts, Ordering::Release);
    PACKAGES_HAD.store(v.meta.packages, Ordering::Release);
    PACKAGES_LOG.store(v.meta.pkg_log, Ordering::Release);
    let on_trial = v.running_slot != v.meta.last_good;
    ON_TRIAL.store(on_trial, Ordering::Release);
    let gone = azos_ota::ota_packages_gone_pure(&v.meta, on_trial);
    HOLD_IF_GONE.store(gone == azos_ota::PackagesGone::Held, Ordering::Release);
}

/// `BootMeta::packages`, `BootMeta::pkg_log`, and whether this boot is held when the volume gives nothing.
static PACKAGES_HAD: AtomicU32 = AtomicU32::new(0);
static PACKAGES_LOG: AtomicU32 = AtomicU32::new(0);
static HOLD_IF_GONE: AtomicBool = AtomicBool::new(false);

/// The first row a package added to the published topology, `usize::MAX` for
/// none, and how many rows packages added.
static FIRST_ROW: AtomicUsize = AtomicUsize::new(usize::MAX);
static ROWS: AtomicUsize = AtomicUsize::new(0);

/// Installed components this boot runs without because the staging volume did not give them back.
static SKIPPED: AtomicUsize = AtomicUsize::new(0);

/// The slot is on trial and gets nothing from the volume whose packages the one before it ran.
static VOLUME_HELD: AtomicBool = AtomicBool::new(false);

/// A boot that runs without an installed component is not confirmed.
#[cfg(feature = "boot-slots")]
pub(super) fn boot_hold() -> Option<azos_ota::BootHold<'static>> {
    if VOLUME_HELD.load(Ordering::Acquire) {
        return Some(azos_ota::BootHold { component: "package volume", why: "gives no package, and the last confirmed boot ran with them" });
    }
    (SKIPPED.load(Ordering::Acquire) != 0)
        .then_some(azos_ota::BootHold { component: "package", why: "is installed and could not be put back after a failed upgrade" })
}

/// Say which packages this boot lacks, on the console and on record. `now`: what it runs with when the volume opened with fewer,
/// `None` when it gave nothing.
fn say_lacking(now: Option<usize>) {
    azos_ota::ota_note_packages(azos_ota::PackagesRun::Lacking { any: now.is_some_and(|n| n != 0) });
    let had = PACKAGES_HAD.load(Ordering::Acquire);
    let Some(why) = azos_pkg::receipt::lacking(now, had) else { return };
    match now {
        Some(n) => {
            azos_records::kwarn!("[PKG] {} package(s) on the volume, {} at the last boot that had them all, and no removal on record", n, had);
        }
        None => {
            let held = HOLD_IF_GONE.load(Ordering::Acquire);
            VOLUME_HELD.store(held, Ordering::Release);
            azos_records::kwarn!("[PKG] this boot runs without its {} package(s): their volume does not open or does not read{}",
                had, if held { "; the slot is on trial and is not confirmed" } else { "" });
        }
    }
    Kernel.record(&azos_pkg::receipt::refused(&[0; 32], 0, &azos_pkg::Refusal::Boot(why), clock_ns()));
}

/// The decision ring and the console.
struct Kernel;

impl Sink for Kernel {
    fn record(&mut self, p: &azos_decision::ProvenanceRecord) {
        let verdict = match p.verdict {
            v if v == Verdict::Admit as u8 => Verdict::Admit,
            v if v == Verdict::Deny as u8 => Verdict::Deny,
            _ => Verdict::Refuse,
        };
        // The package (its id's prefix) and the first row it adds go with the
        // verdict: the receipt is what `why` explains an install by.
        // An index record is filed as one: the ring and `why` read the rule.
        let rule = if p.rule == Rule::PackageIndex as u8 { Rule::PackageIndex } else { Rule::PackageInstall };
        azos_decision::Receipt::new(rule, verdict, p.subject, p.n)
            .row(p.topology_row_id, p.signer)
            .image(p.image_hash_prefix)
            .site(p.site)
            .write();
    }

    fn note(&mut self, line: core::fmt::Arguments<'_>) {
        kprintln!("{}", line);
    }
}

/// An apply whose candidate topology the kernel has yet to check.
pub(super) struct Staged {
    vol: Volume<PartDev>,
    applied: Applied,
    /// The epoch floor the apply judged by (`azos_ota::ota_floor`).
    floor: u32,
}

/// The first of the tail sectors the index marks and floors span: the last two
/// banks of `PKG_INDEX_MARK_SECTORS` sectors of the reserved tail.
const MARK_FIRST: u32 = crate::reserved_tail::PKG_MARK_FIRST;
// The marks must not share a sector with the topology counter floor, or each
// write would clobber the other and the floor would silently read 0.
const _: () = assert!(
    azos_limits::TOPOLOGY_FLOOR_SECTOR as u32 >= crate::reserved_tail::DEVICE + 1
        && (azos_limits::TOPOLOGY_FLOOR_SECTOR as u32) < crate::reserved_tail::FLOOR_COPY
        && crate::reserved_tail::FLOOR_COPY < MARK_FIRST,
    "PKG_INDEX_MARK_SECTORS reaches the topology floor or its second copy: lower it or move the topology floor sector"
);

// Every signer the topology may admit has room for its mark and a full quota of
// floors, so no signer is refused for another's.
#[cfg(feature = "pkg-sec-floor")]
const _: () = assert!(
    azos_limits::PKG_INDEX_MARK_SECTORS as usize * azos_pkg::index::SECTOR_ENTRIES
        >= azos_limits::TOPOLOGY_MAX_SIGNERS * (1 + azos_limits::PKG_INDEX_FLOORS_PER_SIGNER as usize),
    "the index marks do not hold TOPOLOGY_MAX_SIGNERS x (1 + PKG_INDEX_FLOORS_PER_SIGNER) entries (13 a sector): raise PKG_INDEX_MARK_SECTORS or lower the quota or the signers"
);

/// The reserved tail, as the marks read and write it (`azos_pkg::index::MarkStore`
/// holds the logic: two banks, generations, digests).
struct KernelTail;

impl azos_pkg::index::Tail for KernelTail {
    fn writable(&self) -> bool {
        super::config_auth::tail_writable()
    }
    fn read(&self, sector: usize, out: &mut [u8; 512]) -> bool {
        crate::reserved_tail::read(MARK_FIRST + sector as u32, out).is_ok()
    }
    fn write(&self, sector: usize, data: &[u8; 512]) -> bool {
        crate::reserved_tail::write(crate::reserved_tail::Whole::PkgMark(sector as u32), data).is_ok()
    }
    fn flush(&self) -> bool {
        azos_drv_block::blkdev::flush().is_ok()
    }
    fn provisioned(&self) -> bool {
        super::config_auth::read_device_record().is_some()
    }
}

/// The interface table and the epoch floor, built where the device is judged.
fn judge<R>(floor: u32, f: impl FnOnce(&Boot<'_>) -> R) -> R {
    let api = azos_pkg::api::device_api();
    let marks = azos_pkg::index::MarkStore::load(
        KernelTail,
        azos_limits::PKG_INDEX_MARK_SECTORS as usize,
        azos_limits::PKG_INDEX_FLOORS_PER_SIGNER as usize,
    );
    let boot = Boot {
        device: Device::this(&api).with_epoch_floor(floor),
        now_ns: clock_ns(),
        good: GOOD_BOOTS.load(Ordering::Acquire),
        had: PACKAGES_HAD.load(Ordering::Acquire),
        log_seen: PACKAGES_LOG.load(Ordering::Acquire),
        prior_unconfirmed: PRIOR_UNCONFIRMED.load(Ordering::Acquire),
        max_attempts: MAX_ATTEMPTS.load(Ordering::Acquire),
        on_trial: ON_TRIAL.load(Ordering::Acquire),
        sec_floor_enforce: cfg!(feature = "pkg-sec-floor"),
        marks: &marks,
        shipped: azos_caps::seccomp::is_shipped_digest,
    };
    f(&boot)
}

/// Apply the staged packages to `topo`, the signed candidate. `None` when the
/// topology declares no staging volume or the volume cannot be opened, and
/// nothing was merged; otherwise the apply, to be `finish`ed once the kernel's
/// check passes or `undo`ne when it does not.
pub(super) fn apply(topo: &mut Topology<'static>) -> Option<Staged> {
    let Some(row) = topo.volumes().iter().find(|v| v.mount.as_bytes() == STAGE_MOUNT).copied() else {
        azos_ota::ota_note_packages(azos_ota::PackagesRun::Whole { count: 0, log: 0 });
        return None;
    };
    let staged = open_and_apply(topo, &row);
    match staged.as_ref().map(|s| (s.applied.stock, s.applied.packages)) {
        None | Some((Stock::Unread, _)) => say_lacking(None),
        Some((Stock::Fewer, n)) => say_lacking(Some(n)),
        Some((Stock::Whole, _)) => {}
    }
    staged
}

fn open_and_apply(topo: &mut Topology<'static>, row: &azos_topology::VolumeSpec<'static>) -> Option<Staged> {
    let (name, partition, aead) = (row.name.as_bytes(), row.partition, row.aead);
    if row.read_only || row.verity_root.is_some() {
        kprintln!("[PKG] the staging volume {} is read-only or hash-checked: no package is applied", row.name.as_str());
        return None;
    }
    let Some(floor) = azos_ota::ota_floor() else {
        kprintln!("[PKG] no epoch floor this build may trust: no package is applied");
        return None;
    };
    // Without the partition the mount says so (`install_azvol`), once.
    let dev = open(&partition)?;
    let mut vol = match engine_mount(dev, name, aead) {
        Ok(v) => v,
        Err(why) => {
            kprintln!("[PKG] the staging volume cannot be opened ({:?}): no package is applied", why);
            return None;
        }
    };
    let applied = judge(floor, |boot| pkg_apply::apply(&mut vol, topo, boot, &mut Kernel));
    SKIPPED.store(applied.skipped, Ordering::Release);
    Some(Staged { vol, applied, floor })
}

impl Staged {
    /// The kernel's check refused the candidate: end the trial, if this apply
    /// began one. The caller tries the signed topology again, without packages.
    pub(super) fn undo(mut self) {
        kprintln!("[PKG] the kernel's admission refused the topology with {} package row(s): trial undone", self.applied.rows + self.applied.filled);
        judge(self.floor, |boot| pkg_apply::undo(&mut self.vol, &self.applied, boot, &mut Kernel));
    }

    /// The signed topology alone is refused as well as the one with packages:
    /// the packages did not cause it. The volume is left as the apply made it
    /// (its trial ends by the A/B rule at a later boot), and no row is bound.
    pub(super) fn keep(self) {
        kprintln!(
            "[PKG] the signed topology is refused without the {} package row(s) too: the packages stay applied, on trial, and are merged by a boot that accepts it",
            self.applied.rows + self.applied.filled
        );
    }

    /// The candidate was published: say what it holds, bind the programs to
    /// their rows and let the loader find them. The volume is closed here; the
    /// VFS mounts it next.
    pub(super) fn finish(self) {
        let a = &self.applied;
        if a.stock == Stock::Whole {
            azos_ota::ota_note_packages(azos_ota::PackagesRun::Whole { count: a.packages as u32, log: a.log });
        }
        if a.rows != 0 {
            FIRST_ROW.store(a.first_row, Ordering::Release);
            ROWS.store(a.rows, Ordering::Release);
        }
        let bound = bind(&a.images);
        kprintln!(
            "[PKG] {} package(s) applied: {} row(s) merged into the topology{}, {} new{}",
            a.packages, a.rows + a.filled, if a.filled != 0 { " (in deferred rows)" } else { "" }, a.fresh.len(),
            if a.trial.is_some() { ", on trial until the boot is confirmed" } else { "" },
        );
        if !a.images.is_empty() {
            kprintln!("[PKG] {} of {} package program(s) bound by SHA-256 to their rows", bound, a.images.len());
        }
    }
}

/// Bind each program the apply admitted to the profile its row gives it: its
/// own row, or the one of the image that leads its set, so a spawn, an `execve`
/// and the autorun loader find that one row for any program of the set. The
/// row's kernel-hosted endpoint grants are the interfaces the profile lists, and the
/// package's metadata may have given calls of this program up
/// ([`azos_caps::seccomp::package_profile`]). A program whose bytes are
/// already bound by the build's tables (a package carrying a shipped ELF) is
/// left to them: the shipped binding wins. Returns how many were bound.
fn bind(images: &[AppliedImage]) -> usize {
    let Some(topo) = azos_topology::get() else { return 0 };
    let mut table: Vec<PackageImage> = Vec::new();
    let mut bound = 0;
    for im in images {
        if azos_caps::seccomp::is_shipped_digest(&im.sha256) {
            kprintln!("[PKG] {} carries a shipped program: its shipped binding stands", core::str::from_utf8(&im.name).unwrap_or("?"));
            continue;
        }
        // One program under two file names of one set: one row and the same calls, or the apply refused it (`binding_conflict`).
        if table.iter().any(|t| t.digest == im.sha256) {
            bound += 1;
            continue;
        }
        let Ok(name) = core::str::from_utf8(&im.row) else { continue };
        // A row named after a shipped image this build has no row for would hand
        // the SHIPPED binary the package's row (the key of its capabilities is
        // the name the build copied it under): not bound.
        if azos_caps::seccomp::profile_named(&im.row).is_some() {
            kprintln!("[PKG] row {} is named after a shipped program: not bound", name);
            continue;
        }
        let Some(row) = im.row_in(topo) else { continue };
        let mut ifaces: Vec<u16> = Vec::new();
        for c in topo.caps_of(row).iter().filter(|c| c.kind == azos_abi::cap::CapKind::Endpoint) {
            if let Some((iface, _)) = azos_devif::parse_target(c.target.as_str()) {
                if !ifaces.contains(&iface.key) {
                    ifaces.push(iface.key);
                }
            }
        }
        // Held for the life of the boot, as the topology's own text is.
        let image: &'static str = Box::leak(alloc::string::String::from(name).into_boxed_str());
        let ifaces: &'static [u16] = Box::leak(ifaces.into_boxed_slice());
        let syscalls: &'static [u16] = Box::leak(azos_abi::package::syscalls(im.syscalls.as_deref()).collect());
        let ops: &'static [u16] = Box::leak(azos_abi::package::ops(im.ops.as_deref()).collect());
        let Some(profile) = azos_caps::seccomp::package_profile(image, ifaces, syscalls, ops) else {
            kprintln!("[PKG] {} declares a call past the ceiling: not bound", core::str::from_utf8(&im.name).unwrap_or("?"));
            continue;
        };
        bound += 1;
        table.push(PackageImage {
            digest: im.sha256,
            package: im.package,
            owner: im.owner,
            below_floor: im.below_floor,
            profile,
        });
    }
    // Before the table goes: the files whose row has another name.
    let files: Vec<PackageFile> = images
        .iter()
        .filter(|im| im.name != im.row)
        .filter_map(|im| {
            let row = table.iter().find(|t| t.digest == im.sha256)?.profile.image;
            let file = alloc::string::String::from_utf8(im.name.clone()).ok()?;
            Some(PackageFile { file: Box::leak(file.into_boxed_str()), row })
        })
        .collect();
    if bound != 0 && !azos_caps::seccomp::register_package_images(Box::leak(table.into_boxed_slice())) {
        kprintln!("[PKG] the package programs were already bound: none bound again");
        return 0;
    }
    if !files.is_empty() && !azos_syscall::package_files::register(Box::leak(files.into_boxed_slice())) {
        kprintln!("[PKG] the package files were already listed: none listed again");
    }
    bound
}

/// Did a package bring topology row `name`?
fn is_package_row(name: &[u8]) -> bool {
    let Some(topo) = azos_topology::get() else { return false };
    let first = FIRST_ROW.load(Ordering::Acquire);
    let rows = ROWS.load(Ordering::Acquire);
    let appended = first != usize::MAX && topo.tasks().iter().skip(first).take(rows).any(|r| r.name.as_bytes() == name);
    appended || topo.tasks().iter().any(|r| r.filled && r.name.as_bytes() == name)
}

/// The directory of the program of row `name` when it is not on `/fat`: the
/// applied packages' (`/pkg/APPS`), for a row a package brought. The component
/// manager spawns `<dir>/<name>` (`components/<n>/dir` of the `inspect.components` view), the kernel's
/// own launcher the same through [`image_path`].
pub(crate) fn image_dir<'b>(name: &[u8], out: &'b mut [u8; 16]) -> Option<&'b [u8]> {
    if !is_package_row(name) {
        return None;
    }
    let (mount, apps) = (STAGE_MOUNT, APPS_DIR);
    let n = mount.len() + 1 + apps.len();
    if n > out.len() {
        return None;
    }
    out[..mount.len()].copy_from_slice(mount);
    out[mount.len()] = b'/';
    out[mount.len() + 1..n].copy_from_slice(apps);
    Some(&out[..n])
}

/// Where the program of topology row `name` is, when a package brought it:
/// `/pkg/APPS/NAME` on the staging volume. `None` for a row the topology had
/// of its own, whose program is on the boot volume.
pub(crate) fn image_path<'b>(name: &[u8], out: &'b mut [u8; 48]) -> Option<&'b [u8]> {
    let mut dir = [0u8; 16];
    let dir = image_dir(name, &mut dir)?;
    let n = dir.len() + 1 + name.len();
    if n > out.len() {
        return None;
    }
    out[..dir.len()].copy_from_slice(dir);
    out[dir.len()] = b'/';
    out[dir.len() + 1..n].copy_from_slice(name);
    Some(&out[..n])
}
