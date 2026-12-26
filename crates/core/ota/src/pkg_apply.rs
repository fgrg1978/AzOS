// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The boot-time apply of staged packages.
//!
//! The installer (`userspace/services/pkgd`, ring 3) stages a signed package
//! as `XXXXXXXX.AZP` on the staging volume and says it admitted it. Nothing it
//! says is trusted here: the volume is a file system any writer of it can
//! change. At boot, while the topology is still a candidate (before it is
//! published, so before anything is started), this step repeats the whole
//! decision for every staged package, with what the installer cannot know: the
//! signature and the images' hashes, the signer table of the SIGNED topology,
//! the device's interface levels and security epoch floor
//! (`azos_pkg::admit`), and, over the merged topology, the kernel's own boot
//! admission (the caller's `check`). A package that passes has its rows merged
//! into the candidate and its programs written to `APPS/NAME.ELF` on the
//! staging volume, where the loader finds them (`image_path`); once the
//! candidate is published, each program's SHA-256 is bound to its row
//! (`pkg_boot::Staged::finish`), without which no exec site would start it.
//!
//! ```text
//!   staged  XXXXXXXX.AZP ─ verify ─ admit ─┬─ rows ──► the candidate topology ─► kernel check
//!                                          └─ images ► APPS/NAME.ELF   (a trial: see below)
//! ```
//!
//! # Atomic, and undone by a snapshot
//!
//! The programs of a package that was not applied before are written as one
//! change group after a snapshot of the volume (`Volume::snapshot_create`): a
//! power cut or an I/O error leaves the volume as it was, and the apply is a
//! **trial** (`azos_pkg::apply`): the boot is on probation like the first
//! boot of an updated slot. The trial ends at a later boot by the A/B rule
//! (`trial_next`): confirmed (the snapshot stays as a restore point, which the
//! installer prunes), still waiting, or rolled back, which restores `APPS/` from
//! the snapshot (`SnapView`) and removes the trial's packages from the staging
//! directory with a refusal on record. The same rollback runs at once when the
//! kernel's check of the merged topology refuses it AND passes without the
//! packages (`undo`): the packages did not fit this device, whatever their
//! signers allowed. When the signed topology alone is refused as well, the
//! packages are not to blame and the trial stands. A trial begins only at a boot whose slot has no failed boot behind it,
//! so it has its two boots and never the slot's last one; until then a new package waits, staged, and the console says so.
//!
//! # A system on trial
//!
//! A system that is not the last confirmed one ([`Boot::on_trial`]) may refuse a package the confirmed one runs, and may
//! be rolled back to it. So it takes nothing away: it merges the packages it admits, records its refusals, and leaves
//! `APPS/`, the staged files, the upgrades in flight and a package trial as they are. No new package is written either: its
//! programs could take the file names of one that is only refused here. The first boot of a confirmed system does it all.
//!
//! # Launch grants
//!
//! A row that says `start = true` is started at boot by the component manager
//! (`userspace/services/compmgr`), and `SYS_SPAWN_EX` starts an image only for a
//! caller that holds a launch grant on it. The manager's row holds one per
//! static row of the signed topology; a row a package brought is not in the
//! signed text, so after the last merge [`grant_launches`] adds to the manager's
//! row one grant per admitted package row that starts: `EXEC` on exactly that
//! row's name, `transfer = false`, nothing wider. The child holds what its own
//! row grants (merge held every grant of it under the signer's warrants), never
//! the manager's. A row that failed admission is not in the topology, so no
//! grant names it. The manager's row is where the grants live, not a mint after
//! its spawn: the kernel seeds them from the row at every start of the
//! manager, so a restart of it keeps them.
//!
//! # Decisions
//!
//! Every package gets a decision record (`Rule::PackageInstall`): admitted or
//! refused, with the package id. Every row that starts gets one more, for its
//! launch grant: the subject is the row's id (1-based), `reason` carries
//! [`LAUNCH_GRANT`] (and, for a grant that could not be made, the [`GrantDenied`]
//! code); `images` and `signer` are 0, the record's `image_hash_prefix` is the
//! program's digest. [`Sink`] is the kernel's ring; the records of
//! a new apply and of a rollback are also appended to the installer's journal
//! (`JOURNAL.BIN`) in the same group, so the volume tells the same story as the
//! ring after a restart.
//!
//! # What this file is not
//!
//! It touches the volume through the engine (`azos_fs::azvol::Volume`), not the
//! VFS, because it runs before the VFS serves the volume, and it keeps no state
//! beyond the call: the state is `APPLY.TBL`, the snapshots and `APPS/`.
//! `tests/host/pkg-tests/src/apply.rs` includes this file unchanged over the real
//! engine and cuts power at every device write.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;

use azos_abi::cap::{launch_name, CapKind, CapPerms};
use azos_decision::{ProvenanceRecord, Rule, Verdict};
use super::engine::{BlockDev, DirEntry, Error, Kind, SnapView, Volume};
use azos_pkg::apply::{
    binding_conflict, encode_table, file_taken, requested, staged_name, trial_next, BootWhy, Next, SnapRec, SnapState, Table, APPS_DIR,
    is_parked, supersede_iter, DELETE_REQUESTS, DELETE_REQUESTS_MAX, JOURNAL, SNAPSHOT_LABEL, SNAP_MAX, SUPERSEDE, SUPERSEDE_FILE_MAX, TABLE, TABLE_MAX,
};
use azos_pkg::index::{self, assess, Installed};
use azos_pkg::container::{HEADER_LEN, KEY_LEN_MAX, SIG_LEN_MAX};
use azos_pkg::{admit, receipt, verify, Admitted, Device, Package, Refusal, Verified};
use azos_topology::builder::{manager_starts, MANAGER_CAPS_MAX, TASK_COMPMGR_IMAGE};
use azos_topology::{CapSpec, MaybeStr, Topology};

/// A package file this large is not read (Kconfig `PKG_MAX_KB`).
const PKG_MAX: usize = azos_limits::PKG_MAX_KB as usize * 1024;
/// What of a staged package decides its id: everything but the images.
const HEAD_MAX: usize = HEADER_LEN + KEY_LEN_MAX + SIG_LEN_MAX + 2 * azos_limits::PKG_META_MAX_KB as usize * 1024;
/// Bytes moved per read of a snapshot's file.
const COPY: usize = 64 * 1024;

/// Where the apply says what it did.
pub trait Sink {
    /// One decision. The kernel writes it to the decision ring; the host
    /// suite collects it.
    fn record(&mut self, p: &ProvenanceRecord);
    /// A line for the console.
    fn note(&mut self, line: core::fmt::Arguments<'_>);
}

/// What the apply needs to know about this boot.
pub struct Boot<'d> {
    /// The device a package is admitted on, with the epoch floor in force.
    pub device: Device<'d>,
    /// The clock, ns.
    pub now_ns: u64,
    /// `BootValidation::prior_unconfirmed`: boots in a row never confirmed.
    pub prior_unconfirmed: u32,
    pub good: u32,
    /// `BootMeta::packages` and `BootMeta::pkg_log`.
    pub had: u32,
    pub log_seen: u32,
    /// `BootValidation::max_attempts`.
    pub max_attempts: u32,
    /// The slot that runs is not the record's `last_good`.
    pub on_trial: bool,
    /// Kconfig `PKG_SEC_FLOOR_ENFORCE`: read each signer's stored repository
    /// index and mark the programs of a package below its security floor
    /// ([`AppliedImage::below_floor`]).
    pub sec_floor_enforce: bool,
    /// What the device remembers of each signer's newest index, where the
    /// volume's writers do not reach.
    pub marks: &'d dyn index::Marks,
    /// Whether a SHA-256 is a shipped program's, whose binding no package changes.
    pub shipped: fn(&[u8; 32]) -> bool,
}

/// What the volume holds against what the last confirmed boot had.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub enum Stock {
    /// As many, or the journal says which were removed and this boot which were refused.
    #[default]
    Whole,
    /// Fewer, and nothing says why: a volume that was formatted, or a file that is gone.
    Fewer,
    /// The volume opened and its state or a directory does not read: no package was judged.
    Unread,
}

/// What an apply left in the candidate topology.
#[derive(Default)]
pub struct Applied {
    /// Index of the first row a package added.
    pub first_row: usize,
    /// Rows packages added.
    pub rows: usize,
    /// Deferred rows packages filled, which keep their place in the topology.
    pub filled: usize,
    /// Packages whose rows joined.
    pub packages: usize,
    /// Of those, the ones whose programs were written by this apply.
    pub fresh: Vec<[u8; 32]>,
    /// The snapshot of the trial this apply began, if it began one.
    pub trial: Option<u64>,
    /// Every program of the packages whose rows joined: the name of its row
    /// and the SHA-256 the signed metadata states, which is the digest of the
    /// bytes in `APPS/` (checked byte for byte at every apply).
    pub images: Vec<AppliedImage>,
    /// Installed versions whose upgrade could not be applied and that could not be put back either: a component this boot runs without.
    pub skipped: usize,
    pub stock: Stock,
    /// Records in the installer's journal when the apply ended.
    pub log: u32,
}

/// What the apply knows of one signer's floors.
enum SignerFloors {
    /// The bytes of the signer's index, verified against the signed topology
    /// and at or above the mark the device holds for it.
    Known(Vec<u8>),
    /// The device has seen an index from this signer and finds none at or above
    /// it: the floors are the ones it remembered from the newest index it
    /// accepted.
    Remembered,
    /// No index from this signer was ever seen: no floors.
    Nothing,
    /// The volume holds one that cannot be read, and the device remembers none: any floor may be missed.
    Unread,
}

/// What the apply keeps while it judges floors: each signer's floors once read,
/// and the packages staged under each signer (a floor is remembered for them
/// and kept for the ones remembered already).
struct FloorCtx {
    cache: Vec<(usize, SignerFloors)>,
    staged: Vec<(usize, String)>,
    /// The memory was lost when the boot began: every index accepted in it
    /// rebuilds it from what the volume holds, and is recorded as such.
    rebuild: bool,
    /// The memory's table could not be trusted when the boot began: only a
    /// signed index newer than its mark, accepted in this boot, judges for its
    /// signer, and the others' packages are held below their floors.
    untrusted: bool,
    /// The signers whose index was accepted in this boot over such a memory.
    recovered: Vec<usize>,
}

/// Is the verified package `v` below its security floor? Reads the slot of
/// `v`'s signer once per apply and judges it against the mark the device holds
/// (`azos_pkg::index::judge`). A newer index replaces what the device remembers
/// (its mark and its floors) and is assessed. An older, deleted or diverging one
/// is not used: the floors are the remembered ones, which stop only the packages
/// below them. `false` when the policy does not ask for floors.
fn below_floor<D: BlockDev>(
    vol: &mut Volume<D>,
    topo: &Topology<'static>,
    boot: &Boot<'_>,
    sink: &mut dyn Sink,
    cx: &mut FloorCtx,
    v: &azos_pkg::Verified<'_, '_>,
) -> bool {
    if !boot.sec_floor_enforce {
        return false;
    }
    let signer = v.signer_index;
    let key = index::mark_key(&v.signer.key_id);
    if !cx.cache.iter().any(|(s, _)| *s == signer) {
        let root = vol.root();
        let stored = match find(vol, root, &index::slot_name(&v.signer.key_id)) {
            Ok(Some(e)) => read_file(vol, e.ino, index::FILE_MAX, true).map(Some),
            Ok(None) => Ok(None),
            Err(e) => Err(e),
        };
        let unread = stored.is_err();
        let bytes = stored.ok().flatten();
        let (floors, raise) = index::judge(bytes.as_deref(), topo, signer, boot.marks.mark(&key));
        let state = match floors {
            index::Floors::Known(ix) => {
                // Remember the index (a newer one replaces what the device held) and
                // the floors it names for the packages staged under this signer or
                // remembered already: a package out of the staging directory for a
                // boot keeps its floor.
                let staged: Vec<u64> =
                    cx.staged.iter().filter(|(s, _)| *s == signer).map(|(_, n)| index::name_hash(&key, n)).collect();
                let floors: Vec<(u64, azos_pkg::index::Version)> = index::floors_to_remember(
                    &ix,
                    &key,
                    &|h| staged.contains(&h),
                    &|h| boot.marks.remembered(&key, h).is_some(),
                )
                .collect();
                let subject = signer as u32 + 1;
                match boot.marks.accept(&key, ix.mark(), &floors) {
                    Ok(taken) => {
                        if raise.is_some() && cx.untrusted {
                            cx.recovered.push(signer);
                        }
                        if raise.is_some() && cx.rebuild {
                            sink.note(format_args!(
                                "[PKG] signer {}: the index marks are rebuilt from the stored index (serial {}), whichever signed one the volume held",
                                signer + 1, ix.serial
                            ));
                            sink.record(&receipt::index_rebuilt(&ix, boot.now_ns));
                        } else if raise.is_some() && cx.untrusted {
                            sink.note(format_args!(
                                "[PKG] signer {}: the index marks are rewritten from the index (serial {}): the newest copy did not read",
                                signer + 1, ix.serial
                            ));
                            sink.record(&receipt::index_recovered(&ix, boot.now_ns));
                        } else if raise.is_some() {
                            sink.record(&receipt::index_accepted(&ix, boot.now_ns));
                        }
                        if taken.left_out != 0 {
                            sink.note(format_args!(
                                "[PKG] signer {}: {} floor(s) of the index (serial {}) past the signer's quota are not remembered; the volume alone holds them",
                                signer + 1, taken.left_out, ix.serial
                            ));
                            let n = taken.left_out as u64;
                            sink.record(&receipt::index_event(subject, n, ix.serial, index::MarkEvent::OverQuota, boot.now_ns));
                        }
                    }
                    Err(e) => {
                        sink.note(format_args!(
                            "[PKG] signer {}: the index (serial {}) and its floors were not remembered ({:?}); the volume alone holds them",
                            signer + 1, ix.serial, e
                        ));
                        if let Some(why) = e.recorded() {
                            sink.record(&receipt::index_event(subject, why, ix.serial, index::MarkEvent::NotRemembered, boot.now_ns));
                        }
                    }
                }
                SignerFloors::Known(bytes.unwrap_or_default())
            }
            index::Floors::Remembered => {
                sink.note(format_args!(
                    "[PKG] signer {}: no repository index at or above the one the device recorded; the floors it remembered stand",
                    signer + 1
                ));
                sink.record(&receipt::index_event(signer as u32 + 1, 0, 0, index::MarkEvent::Judged, boot.now_ns));
                SignerFloors::Remembered
            }
            index::Floors::None if unread => {
                sink.note(format_args!(
                    "[PKG] signer {}: its repository index cannot be read and the device remembers none; its packages are held below their floors",
                    signer + 1
                ));
                SignerFloors::Unread
            }
            index::Floors::None => SignerFloors::Nothing,
        };
        cx.cache.push((signer, state));
    }
    // A table that may be older than the memory's newest copy judges nothing:
    // a signer without a signed index accepted in this boot has its packages
    // held below their floors.
    let judged = match cx.cache.iter().find(|(s, _)| *s == signer).map(|(_, f)| f) {
        Some(SignerFloors::Known(b)) => index::verify(b, topo).ok().is_some_and(|ix| {
            assess(&Installed { name: v.meta.name, version: v.meta.version, signer_index: signer, id: v.id }, &ix).below_floor()
        }),
        Some(SignerFloors::Remembered) => {
            boot.marks.floor(&key, v.meta.name).is_some_and(|f| index::below_remembered(v.meta.version, f))
        }
        Some(SignerFloors::Unread) => true,
        _ => false,
    };
    judged || (cx.untrusted && !cx.recovered.contains(&signer))
}

/// A staged package as the supersede logic sees it: read from its head only.
struct Staged {
    /// Its file name in the staging directory.
    name: Vec<u8>,
    id: [u8; 32],
    /// Images it carries (the rows a removal accounts for).
    images: u32,
    /// Its signed head verifies.
    verifies: bool,
    /// The package's name and the topology index of its signer, when the head
    /// verifies: what a floor is remembered for.
    pkg: Option<(String, usize)>,
}

fn package_name_matches(name: &[u8], id: &[u8; 32]) -> bool {
    id.as_chunks::<4>().0.iter().any(|word| azos_pkg::apply::stage_filename(word) == name)
}

/// The staged packages' heads, and whether every one could be read.
fn staged_heads<D: BlockDev>(vol: &mut Volume<D>, root: u64, names: &[Vec<u8>], topo: &Topology<'static>) -> (Vec<Staged>, bool) {
    let mut out = Vec::new();
    let mut whole = true;
    for name in names {
        let head = match find(vol, root, name) {
            Ok(Some(e)) => read_file(vol, e.ino, HEAD_MAX, false),
            Ok(None) => continue,
            Err(e) => Err(e),
        };
        let Ok(head) = head else {
            whole = false;
            continue;
        };
        let Ok(pk) = Package::parse_head(&head) else { continue };
        if !package_name_matches(name, &pk.id()) {
            continue;
        }
        let (images, verifies, pkg) = match azos_pkg::verify_head(pk, topo) {
            Ok(v) => (v.meta.images().len() as u32, true, Some((String::from(v.meta.name), v.signer_index))),
            Err(_) => (azos_pkg::Meta::parse(pk.meta).map_or(0, |m| m.images().len() as u32), false, None),
        };
        out.push(Staged { name: name.clone(), id: pk.id(), images, verifies, pkg });
    }
    (out, whole)
}

/// The upgrades the installer recorded and the boot has not settled yet.
fn read_supersede<D: BlockDev>(vol: &mut Volume<D>, root: u64) -> Result<Vec<([u8; 32], [u8; 32])>, Error> {
    match find(vol, root, SUPERSEDE)? {
        Some(e) => read_file(vol, e.ino, SUPERSEDE_FILE_MAX, true).map(|b| supersede_iter(&b).collect()),
        None => Ok(Vec::new()),
    }
}

/// Settle the upgrades. The new version applied and is not on trial (it was
/// applied by an earlier boot and confirmed): the old one's staged file goes (a
/// `Deny` record, with the old package's own image count), and so does the
/// pair. The new version gone (rolled back and quarantined, or removed): only
/// the pair goes. Anything else stands. Returns the pairs that stand.
fn settle_supersede<D: BlockDev>(
    vol: &mut Volume<D>,
    root: u64,
    sup: Vec<([u8; 32], [u8; 32])>,
    staged: &[Staged],
    applied: &[[u8; 32]],
    on_trial: &[[u8; 32]],
    boot: &Boot<'_>,
    sink: &mut dyn Sink,
) -> Vec<([u8; 32], [u8; 32])> {
    let mut keep = Vec::new();
    let mut gone: Vec<&Staged> = Vec::new();
    for &(old, new) in &sup {
        if !staged.iter().any(|s| s.id == new) {
            continue;
        }
        if applied.contains(&new) && !on_trial.contains(&new) {
            gone.extend(staged.iter().find(|s| s.id == old));
        } else {
            keep.push((old, new));
        }
    }
    if keep.len() == sup.len() {
        return sup;
    }
    let records: Vec<ProvenanceRecord> = gone
        .iter()
        .map(|s| {
            let mut p = ProvenanceRecord::new(Rule::PackageInstall as u8, Verdict::Deny as u8, s.images, [s.images as u64, 0, 0]);
            p.image_hash_prefix = receipt::id_prefix(&s.id);
            p.clock_ns = boot.now_ns;
            p
        })
        .collect();
    let body: Vec<u8> = keep.iter().flat_map(|(o, n)| o.iter().chain(n.iter()).copied()).collect();
    let r = grouped(vol, |v| {
        for s in &gone {
            remove(v, root, &s.name)?;
        }
        for p in &records {
            journal(v, p)?;
        }
        if body.is_empty() {
            remove(v, root, SUPERSEDE)
        } else {
            put(v, root, SUPERSEDE, &body)
        }
    });
    match r {
        Ok(()) => {
            for p in &records {
                sink.record(p);
            }
            keep
        }
        Err(e) => {
            sink.note(format_args!("[PKG] settling the upgrades failed ({:?}): they stand as they were", e));
            sup
        }
    }
}

/// An old version applied again in the boot its upgrade could not be applied.
struct Reinstated {
    /// The package's name and its admit receipt, recorded once the final set is known.
    name: String,
    receipt: ProvenanceRecord,
    images: Vec<AppliedImage>,
}

/// Apply the parked old versions `olds` (staged file name and id) as the kept
/// path does: their programs are in `APPS/` still, only their rows have to join.
/// The second list is the versions the volume did not give back. One the signed topology refuses is on record as such and is not in it.
fn reinstate<D: BlockDev>(
    vol: &mut Volume<D>,
    root: u64,
    apps: Option<u64>,
    olds: &[(Vec<u8>, [u8; 32])],
    topo: &mut Topology<'static>,
    boot: &Boot<'_>,
    sink: &mut dyn Sink,
    floors: &mut FloorCtx,
    bound: &mut Bound,
) -> (Vec<Reinstated>, Vec<[u8; 32]>) {
    let (mut out, mut skipped) = (Vec::new(), Vec::new());
    for (name, id) in olds {
        let shown = core::str::from_utf8(name).unwrap_or("?");
        let read = match find(vol, root, name) {
            Ok(Some(e)) => read_file(vol, e.ino, PKG_MAX, true),
            Ok(None) => Err(Error::NotFound),
            Err(e) => Err(e),
        };
        let bytes = match read {
            Ok(b) => b,
            Err(e) => {
                sink.note(format_args!("[PKG] {}: its upgrade cannot be applied and it cannot be read ({:?})", shown, e));
                skipped.push(*id);
                continue;
            }
        };
        let v = match verify(&bytes, topo) {
            Ok(v) => v,
            Err(r) => {
                sink.record(&receipt::refused(id, 0, &r, boot.now_ns));
                continue;
            }
        };
        if !holds_images(vol, apps, &v) {
            sink.note(format_args!("[PKG] {}: its upgrade cannot be applied and its own programs are not in place", shown));
            skipped.push(*id);
            continue;
        }
        let rows: &'static [u8] = Box::leak(v.pkg.rows.to_vec().into_boxed_slice());
        match admit_bound(&v, rows, topo, boot, bound) {
            Ok(a) => {
                let low = below_floor(vol, topo, boot, sink, floors, &v);
                out.push(Reinstated {
                    name: String::from(v.meta.name),
                    receipt: receipt::admitted(&v, &a, boot.now_ns),
                    images: v.meta.images().iter().map(|im| AppliedImage::new(&v, im, low)).collect(),
                });
            }
            Err(r) => sink.record(&receipt::refused(id, v.signer_index as u64 + 1, &r, boot.now_ns)),
        }
    }
    if cfg!(feature = "pkg-reinstate-silent-canary") {
        skipped.clear();
    }
    (out, skipped)
}

/// This boot's program bindings: row name, SHA-256, owner, file name.
type Bound = Vec<(Vec<u8>, [u8; 32], [u8; 32], Vec<u8>)>;

/// [`admit`], refused first when a program of `v` is bound to another owner
/// or row name, or its file in `APPS/` is another package's; the admitted
/// package's programs join `bound`. Two programs that each have a row of the
/// name are left to the row check.
fn admit_bound(v: &Verified<'_, 'static>, rows: &'static [u8], topo: &mut Topology<'static>, boot: &Boot<'_>, bound: &mut Bound) -> Result<Admitted, Refusal> {
    let owner = v.owner();
    if file_taken(bound.iter().map(|(row, _, _, file)| (row.as_slice(), file.as_slice())), v.meta.images())
        || binding_conflict(bound.iter().map(|(n, s, o, _)| (n.as_slice(), s, o)), &owner, v.meta.images(), boot.shipped)
    {
        return Err(Refusal::Boot(BootWhy::Binding));
    }
    let a = admit(v, rows, topo, &boot.device)?;
    bound.extend(v.meta.images().iter().map(|im| (im.row_name().as_bytes().to_vec(), im.sha256, owner, im.name.as_bytes().to_vec())));
    Ok(a)
}

/// One program of an applied package.
pub struct AppliedImage {
    /// Its file name in `APPS/`.
    pub name: Vec<u8>,
    /// The row it runs under: of its own name, or of the image of its package that leads its set.
    pub row: Vec<u8>,
    /// Its SHA-256.
    pub sha256: [u8; 32],
    /// The id of the package that carries it.
    pub package: [u8; 32],
    /// [`azos_pkg::service_owner`] of the package.
    pub owner: [u8; 32],
    /// The package is installed below the security floor the stored, verified
    /// repository index names for it (or at a version that cannot be shown to
    /// meet it), and the policy says to enforce it: the exec check refuses to
    /// start the program.
    pub below_floor: bool,
    /// The calls its package's metadata declares for it; `None`: nothing declared.
    pub syscalls: Option<Vec<u16>>,
    /// The invoke ops it declares.
    pub ops: Option<Vec<u16>>,
}

impl AppliedImage {
    /// Program `im` of the admitted package `v`.
    fn new(v: &Verified<'_, '_>, im: &azos_pkg::meta::Image<'_>, below_floor: bool) -> Self {
        Self {
            name: im.name.as_bytes().to_vec(),
            row: im.row_name().as_bytes().to_vec(),
            sha256: im.sha256,
            package: v.id,
            owner: v.owner(),
            below_floor,
            syscalls: im.syscalls.map(|c| c.iter().collect()),
            ops: im.ops.map(|c| c.iter().collect()),
        }
    }

    /// Its row in the published topology `topo`. Its bytes are bound to that row; the path an exec names decides nothing.
    pub fn row_in<'t, 'a>(&self, topo: &'t Topology<'a>) -> Option<&'t azos_topology::TaskSpec<'a>> {
        topo.tasks().iter().find(|r| r.name.as_bytes() == self.row.as_slice())
    }
}

// ─── The volume, through the engine ──────────────────────────────────────────

fn find<D: BlockDev>(v: &mut Volume<D>, dir: u64, name: &[u8]) -> Result<Option<DirEntry>, Error> {
    match v.lookup(dir, name) {
        Ok(e) => Ok(Some(e)),
        Err(Error::NotFound) => Ok(None),
        Err(e) => Err(e),
    }
}

/// The first `max` bytes of file `ino` (all of it if shorter); `TooBig` when
/// `whole` and it is longer.
fn read_file<D: BlockDev>(v: &mut Volume<D>, ino: u64, max: usize, whole: bool) -> Result<Vec<u8>, Error> {
    let size = v.stat(ino)?.size;
    if whole && size > max as u64 {
        return Err(Error::TooBig);
    }
    let n = size.min(max as u64) as usize;
    let mut out = Vec::new();
    out.try_reserve_exact(n).map_err(|_| Error::NoSpace)?;
    out.resize(n, 0);
    let mut at = 0;
    while at < n {
        match v.read(ino, at as u64, &mut out[at..])? {
            0 => return Err(Error::Corrupt("file shorter than its size")),
            r => at += r,
        }
    }
    Ok(out)
}

fn write_all<D: BlockDev>(v: &mut Volume<D>, ino: u64, mut off: u64, mut data: &[u8]) -> Result<(), Error> {
    while !data.is_empty() {
        match v.write(ino, off, data)? {
            0 => return Err(Error::Io),
            n => {
                off += n as u64;
                data = &data[n..];
            }
        }
    }
    Ok(())
}

/// Create or replace file `name` of `dir` with `data`.
fn put<D: BlockDev>(v: &mut Volume<D>, dir: u64, name: &[u8], data: &[u8]) -> Result<(), Error> {
    let ino = match find(v, dir, name)? {
        Some(e) => {
            v.truncate(e.ino, 0)?;
            e.ino
        }
        None => v.create(dir, name, Kind::File, 0o644)?,
    };
    write_all(v, ino, 0, data)
}

fn append<D: BlockDev>(v: &mut Volume<D>, dir: u64, name: &[u8], data: &[u8]) -> Result<(), Error> {
    let (ino, end) = match find(v, dir, name)? {
        Some(e) => (e.ino, v.stat(e.ino)?.size),
        None => (v.create(dir, name, Kind::File, 0o644)?, 0),
    };
    write_all(v, ino, end, data)
}

fn remove<D: BlockDev>(v: &mut Volume<D>, dir: u64, name: &[u8]) -> Result<(), Error> {
    match v.unlink(dir, name) {
        Ok(()) | Err(Error::NotFound) => Ok(()),
        Err(e) => Err(e),
    }
}

/// `f` as one change group: durable whole, or the volume as it was.
fn grouped<D: BlockDev, R>(v: &mut Volume<D>, f: impl FnOnce(&mut Volume<D>) -> Result<R, Error>) -> Result<R, Error> {
    v.begin_group()?;
    match f(v) {
        Ok(r) => {
            v.commit_group()?;
            Ok(r)
        }
        Err(e) => {
            let _ = v.abort_group();
            Err(e)
        }
    }
}

/// The apply's state on the volume: the snapshots it took (the engine is the
/// truth for which exist; the table says which is the trial) and the open
/// trial's package ids.
struct State {
    recs: Vec<SnapRec>,
    ids: Vec<[u8; 32]>,
}

fn load_state<D: BlockDev>(v: &mut Volume<D>) -> Result<State, Error> {
    let root = v.root();
    let bytes = match find(v, root, TABLE)? {
        // Without it an open trial would pass for a restore point, and never roll back.
        Some(e) => Some(read_file(v, e.ino, TABLE_MAX, true)?),
        None => None,
    };
    let table = bytes.as_deref().and_then(|b| Table::parse(b).ok());
    let mut recs = Vec::new();
    for s in v.snapshots() {
        if s.label != SNAPSHOT_LABEL {
            continue;
        }
        // A snapshot the table does not know (its write was cut, or it is a
        // rolled-back trial whose deletion was) is a restore point.
        let known = table.and_then(|t| t.snaps().find(|r| r.id == s.id));
        recs.push(known.unwrap_or_else(|| SnapRec::new(s.id, s.created_ns, 0, SnapState::Kept, SNAPSHOT_LABEL)));
    }
    let ids = match table {
        Some(t) if recs.iter().any(|r| r.state == SnapState::Trial) => t.ids().collect(),
        _ => Vec::new(),
    };
    Ok(State { recs, ids })
}

fn write_table<D: BlockDev>(v: &mut Volume<D>, st: &State) -> Result<(), Error> {
    let root = v.root();
    let from = st.recs.len().saturating_sub(SNAP_MAX);
    let mut buf = Vec::new();
    buf.try_reserve_exact(TABLE_MAX).map_err(|_| Error::NoSpace)?;
    buf.resize(TABLE_MAX, 0);
    let n = encode_table(&st.recs[from..], &st.ids, &mut buf).ok_or(Error::TooBig)?;
    put(v, root, TABLE, &buf[..n])
}

fn journal<D: BlockDev>(v: &mut Volume<D>, p: &ProvenanceRecord) -> Result<(), Error> {
    let root = v.root();
    append(v, root, JOURNAL, &p.to_bytes())
}

// ─── Restoring a snapshot ────────────────────────────────────────────────────

/// Put `APPS/` back to what snapshot `view` held: entries it did not have are
/// removed, the ones it had are rewritten if they differ. `APPS/` is the whole
/// of what an apply writes besides the table, so this IS the volume restored,
/// for the part a rollback is about.
fn restore_apps<D: BlockDev>(v: &mut Volume<D>, view: &mut SnapView) -> Result<(), Error> {
    let root = v.root();
    let snap_dir = match view.lookup(v, root, APPS_DIR) {
        Ok(e) => Some(e.ino),
        Err(Error::NotFound) => None,
        Err(e) => return Err(e),
    };
    let live = find(v, root, APPS_DIR)?;
    let Some(snap_dir) = snap_dir else {
        if let Some(l) = live {
            for e in v.readdir(l.ino)? {
                v.unlink(l.ino, &e.name)?;
            }
            v.unlink(root, APPS_DIR)?;
        }
        return Ok(());
    };
    let live_ino = match live {
        Some(l) => l.ino,
        None => v.create(root, APPS_DIR, Kind::Dir, 0o755)?,
    };
    let want = view.readdir(v, snap_dir)?;
    for e in v.readdir(live_ino)? {
        if !want.iter().any(|w| w.name == e.name) {
            v.unlink(live_ino, &e.name)?;
        }
    }
    for w in want.iter().filter(|w| w.kind == Kind::File) {
        let size = view.stat(v, w.ino)?.size as usize;
        let mut data = Vec::new();
        data.try_reserve_exact(size).map_err(|_| Error::NoSpace)?;
        data.resize(size, 0);
        let mut at = 0;
        while at < size {
            let end = (at + COPY).min(size);
            match view.read(v, w.ino, at as u64, &mut data[at..end])? {
                0 => return Err(Error::Corrupt("snapshot file shorter than its size")),
                r => at += r,
            }
        }
        let same = match find(v, live_ino, &w.name)? {
            Some(c) => read_file(v, c.ino, size, true).is_ok_and(|cur| cur == data),
            None => false,
        };
        if !same {
            put(v, live_ino, &w.name, &data)?;
        }
    }
    Ok(())
}

/// Remove the staged file of package `id`, if the staging directory holds it.
fn quarantine<D: BlockDev>(v: &mut Volume<D>, id: &[u8; 32]) -> Result<bool, Error> {
    let root = v.root();
    for e in v.readdir(root)? {
        if e.kind != Kind::File || !staged_name(&e.name) {
            continue;
        }
        let head = read_file(v, e.ino, HEAD_MAX, false)?;
        if Package::parse_head(&head).is_ok_and(|p| p.id() == *id) {
            v.unlink(root, &e.name)?;
            return Ok(true);
        }
    }
    Ok(false)
}

/// The volume that failed the rollback cannot be trusted with its journal, so the record is the kernel's alone.
fn record_not_undone(ids: &[[u8; 32]], boot: &Boot<'_>, sink: &mut dyn Sink) {
    for id in ids {
        sink.record(&receipt::refused(id, 0, &Refusal::Boot(BootWhy::NotUndone), boot.now_ns));
    }
}

/// End trial `snap`: `APPS/` back to the snapshot, the trial's packages out of
/// the staging directory with a refusal on record, the snapshot deleted.
fn roll_back<D: BlockDev>(
    v: &mut Volume<D>,
    st: &mut State,
    snap: SnapRec,
    why: BootWhy,
    boot: &Boot<'_>,
    sink: &mut dyn Sink,
) -> bool {
    let ids = core::mem::take(&mut st.ids);
    let mut view = match v.snapshot_open(snap.id) {
        Ok(view) => view,
        Err(e) => {
            sink.note(format_args!("[PKG] trial snapshot {} cannot be opened ({:?}): the trial stays", snap.id, e));
            record_not_undone(&ids, boot, sink);
            st.ids = ids;
            return false;
        }
    };
    let recs_before = st.recs.clone();
    st.recs.retain(|r| r.id != snap.id);
    let mut records = Vec::new();
    let done = grouped(v, |v| {
        restore_apps(v, &mut view)?;
        for id in &ids {
            let p = receipt::refused(id, 0, &Refusal::Boot(why), boot.now_ns);
            if quarantine(v, id)? {
                journal(v, &p)?;
            }
            records.push(p);
        }
        write_table(v, st)
    });
    match done {
        Ok(()) => {
            for p in &records {
                sink.record(p);
            }
            if let Err(e) = v.snapshot_delete(snap.id) {
                sink.note(format_args!("[PKG] snapshot {} kept after the rollback ({:?})", snap.id, e));
            }
            sink.note(format_args!(
                "[PKG] trial of snapshot {} rolled back ({:?}): APPS/ restored, {} package(s) removed", snap.id, why, ids.len()
            ));
            true
        }
        Err(e) => {
            sink.note(format_args!("[PKG] rollback of snapshot {} FAILED ({:?}): the volume is as it was", snap.id, e));
            record_not_undone(&ids, boot, sink);
            st.recs = recs_before;
            st.ids = ids;
            false
        }
    }
}

// ─── The apply ───────────────────────────────────────────────────────────────

/// The signer of `bytes`' key, as the receipt spells it (index plus one).
fn signer_of(pkg: &Package<'_>, topo: &Topology<'_>) -> u64 {
    topo.signers().iter().position(|s| s.key_id == pkg.key_id()).map_or(0, |i| i as u64 + 1)
}

/// Does `APPS/` hold every image of `v`, byte for byte?
fn holds_images<D: BlockDev>(vol: &mut Volume<D>, apps: Option<u64>, v: &azos_pkg::Verified<'_, '_>) -> bool {
    let Some(apps) = apps else { return false };
    v.meta.images().iter().enumerate().all(|(i, im)| {
        let Some(want) = v.image(i) else { return false };
        match find(vol, apps, im.name.as_bytes()) {
            Ok(Some(e)) => read_file(vol, e.ino, want.len(), true).is_ok_and(|have| have == want),
            _ => false,
        }
    })
}

/// Bit of a launch grant's `reason` field: this record is the grant of a row
/// to start, not the install of a package (a refusal code is below 2^32).
pub const LAUNCH_GRANT: u64 = 1 << 32;

/// Why a row that starts got no launch grant (the low bits of `reason` beside
/// [`LAUNCH_GRANT`]).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum GrantDenied {
    /// The topology has no component manager row: nobody would start it.
    NoManager = 1,
    /// The row falls beyond the table of components the manager keeps
    /// (`MANAGER_CAPS_MAX - 1`): it would not start it either.
    PastTable = 2,
    /// The kernel interns at most [`LAUNCH_NAMES_MAX`] image names for launch
    /// grants and the topology already names that many.
    NamesFull = 3,
    /// The capability pool has no room for the grants.
    PoolFull = 4,
}

/// The image names launch grants can name at once. A grant on a name past them cannot be minted, so none is made.
pub use azos_limits::LAUNCH_NAMES_MAX;

/// The record of the launch grant of row `row` (an index into the topology):
/// `denied` says why there is none.
fn grant_receipt(row: usize, sha256: Option<&[u8; 32]>, denied: Option<GrantDenied>, clock_ns: u64) -> ProvenanceRecord {
    let (verdict, reason) = match denied {
        None => (Verdict::Admit, LAUNCH_GRANT),
        Some(d) => (Verdict::Deny, LAUNCH_GRANT | d as u64),
    };
    let mut p = ProvenanceRecord::new(Rule::PackageInstall as u8, verdict as u8, row as u32 + 1, [0, 0, reason]);
    p.topology_row_id = row as u32 + 1;
    if let Some(h) = sha256 {
        p.image_hash_prefix = u64::from_be_bytes([h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]]);
    }
    p.clock_ns = clock_ns;
    p
}

/// Give the component manager a launch grant on each row of `topo` from
/// `first_row` on that it starts (`manager_starts`): `EXEC` on the row's name
/// (see the module's *Launch grants*). Called once, after the last merge, on a
/// candidate that is never rolled back. Every row gets a decision record.
fn grant_launches(topo: &mut Topology<'static>, first_row: usize, images: &[AppliedImage], boot: &Boot<'_>, sink: &mut dyn Sink) {
    if cfg!(feature = "pkg-launch-grant-canary") {
        return;
    }
    let wanted: Vec<usize> = (first_row..topo.tasks_len()).filter(|&i| manager_starts(&topo.tasks()[i])).collect();
    if wanted.is_empty() {
        return;
    }
    let manager = MaybeStr::from_bytes(TASK_COMPMGR_IMAGE);
    let has_manager = topo.find_task(&manager).is_some();
    // Where each row stands in the manager's table, and the names launch
    // grants already intern (a name is interned once however many rows name it).
    let mut slot = topo.tasks()[..first_row].iter().filter(|t| manager_starts(t)).count();
    let mut names: Vec<&[u8]> = Vec::new();
    for t in topo.tasks() {
        for c in topo.caps_of(t).iter().filter(|c| {
            c.kind == CapKind::Node && matches!(launch_name::parse(c.target.as_bytes()), Some(launch_name::Target::Image(_)))
        }) {
            if !names.contains(&c.target.as_bytes()) {
                names.push(c.target.as_bytes());
            }
        }
    }
    let mut grants: Vec<CapSpec<'static>> = Vec::new();
    let mut verdicts: Vec<(usize, Option<GrantDenied>)> = Vec::new();
    for &i in &wanted {
        let name = topo.tasks()[i].name;
        let denied = if !has_manager {
            Some(GrantDenied::NoManager)
        } else if slot >= MANAGER_CAPS_MAX - 1 {
            Some(GrantDenied::PastTable)
        } else if !names.contains(&name.as_bytes()) && names.len() >= LAUNCH_NAMES_MAX {
            Some(GrantDenied::NamesFull)
        } else {
            if !names.contains(&name.as_bytes()) {
                names.push(name.as_bytes());
            }
            grants.push(CapSpec { kind: CapKind::Node, perms: CapPerms::EXEC, target: name, transfer: false, actuator: false, ops: 0 });
            None
        };
        slot += 1;
        verdicts.push((i, denied));
    }
    if !grants.is_empty() && !topo.extend_task_caps(&manager, &grants) {
        for v in verdicts.iter_mut().filter(|v| v.1.is_none()) {
            v.1 = Some(GrantDenied::PoolFull);
        }
    }
    for (i, denied) in verdicts {
        let name = topo.tasks()[i].name;
        let sha = images.iter().find(|im| im.name.as_slice() == name.as_bytes()).map(|im| &im.sha256);
        if let Some(d) = denied {
            sink.note(format_args!("[PKG] {} starts at boot but gets no launch grant ({:?}): the manager does not start it", name.as_str(), d));
        }
        sink.record(&grant_receipt(i, sha, denied, boot.now_ns));
    }
}

/// Apply the staged packages of `vol` to `topo`, the signed candidate.
///
/// The volume is left durable and consistent whatever happens; a failure of
/// the volume costs the packages that needed it, never the topology.
pub fn apply<D: BlockDev>(
    vol: &mut Volume<D>,
    topo: &mut Topology<'static>,
    boot: &Boot<'_>,
    sink: &mut dyn Sink,
) -> Applied {
    let fills_before = topo.fills_len();
    let mut out = Applied { first_row: topo.tasks_len(), ..Applied::default() };
    vol.set_time_ns(boot.now_ns);
    let mut st = match load_state(vol) {
        Ok(s) => s,
        Err(e) => {
            sink.note(format_args!("[PKG] the staging volume's state cannot be read ({:?}): no package applied", e));
            out.stock = Stock::Unread;
            return out;
        }
    };

    // 1. A trial from an earlier boot ends, or goes on.
    let mut waiting = false;
    if let Some(trial) = st.recs.iter().copied().find(|r| r.state == SnapState::Trial) {
        match trial_next(trial.base_prior, boot.prior_unconfirmed, boot.max_attempts, trial.base_good, boot.good) {
            Next::RollBack if boot.on_trial => {
                sink.note(format_args!("[PKG] trial of snapshot {} is left to a confirmed system: this one is on trial", trial.id));
                waiting = true;
            }
            Next::Confirm => {
                for r in st.recs.iter_mut().filter(|r| r.id == trial.id) {
                    r.state = SnapState::Kept;
                }
                let ids = core::mem::take(&mut st.ids);
                match grouped(vol, |v| write_table(v, &st)) {
                    Ok(()) => sink.note(format_args!("[PKG] trial of snapshot {} confirmed: kept as a restore point", trial.id)),
                    Err(e) => {
                        sink.note(format_args!("[PKG] confirming snapshot {} failed ({:?}): the trial stays", trial.id, e));
                        for r in st.recs.iter_mut().filter(|r| r.id == trial.id) {
                            r.state = SnapState::Trial;
                        }
                        st.ids = ids;
                        waiting = true;
                    }
                }
            }
            Next::Wait => {
                sink.note(format_args!(
                    "[PKG] trial of snapshot {} not confirmed yet ({} unconfirmed boot(s)); no new package this boot",
                    trial.id, boot.prior_unconfirmed
                ));
                waiting = true;
            }
            Next::RollBack => {
                if !roll_back(vol, &mut st, trial, BootWhy::Unconfirmed, boot, sink) {
                    waiting = true;
                }
            }
        }
    }

    // 2. Snapshots the installer asked to drop.
    let root = vol.root();
    let requests = match find(vol, root, DELETE_REQUESTS) {
        Ok(Some(req)) => read_file(vol, req.ino, DELETE_REQUESTS_MAX, false).map(Some),
        Ok(None) => Ok(None),
        Err(e) => Err(e),
    };
    match requests {
        Ok(None) => {}
        Err(e) => sink.note(format_args!("[PKG] the deletion requests cannot be read ({:?}): they stand", e)),
        Ok(Some(bytes)) => {
            for id in requested(&bytes) {
                // Never the trial's: a rollback needs it.
                if !st.recs.iter().any(|r| r.id == id && r.state == SnapState::Kept) {
                    continue;
                }
                match vol.snapshot_delete(id) {
                    Ok(()) => st.recs.retain(|r| r.id != id),
                    Err(e) => sink.note(format_args!("[PKG] snapshot {} not deleted ({:?})", id, e)),
                }
            }
            if let Err(e) = grouped(vol, |v| {
                remove(v, root, DELETE_REQUESTS)?;
                write_table(v, &st)
            }) {
                sink.note(format_args!("[PKG] the deletion requests could not be cleared ({:?})", e));
            }
        }
    }

    // 3. The staged packages. Applied ones first, so a new package that clashes
    // with one cannot displace it.
    let apps = match find(vol, root, APPS_DIR) {
        Ok(Some(e)) if e.kind == Kind::Dir => Some(e.ino),
        Ok(_) => None,
        Err(e) => {
            sink.note(format_args!("[PKG] the programs' directory cannot be read ({:?}): no package applied", e));
            out.stock = Stock::Unread;
            return out;
        }
    };
    let entries = match vol.readdir(root) {
        Ok(entries) => entries,
        Err(e) => {
            sink.note(format_args!("[PKG] the staging directory cannot be read ({:?}): no package applied", e));
            out.stock = Stock::Unread;
            return out;
        }
    };
    let mut names = Vec::new();
    for entry in entries.into_iter().filter(|e| e.kind == Kind::File && staged_name(&e.name)) {
        if names.len() == azos_pkg::apply::IDS_MAX {
            let id = read_file(vol, entry.ino, HEAD_MAX, false).ok()
                .and_then(|head| Package::parse_head(&head).ok().map(|p| p.id())).unwrap_or_default();
            sink.record(&receipt::refused(&id, 0, &Refusal::Boot(BootWhy::StageLimit), boot.now_ns));
            continue;
        }
        names.push(entry.name);
    }
    // Staged names follow the package id, so the first binding of a program does not hang on directory order.
    names.sort_unstable();
    // 3a. Upgrades in flight (`SUPERSEDE.REQ`). An old version whose new one is
    // staged and verifies is left out of the candidate (their rows would
    // collide) -- but only for as long as the new one is applied: whatever then
    // keeps the new version from being applied (a refusal, the snapshot, the
    // volume) applies the old one in this same boot, so the component is never
    // out for a failed upgrade.
    let canary_supersede = cfg!(feature = "pkg-supersede-canary");
    let pairs = match read_supersede(vol, root) {
        _ if canary_supersede => Vec::new(),
        Ok(pairs) => pairs,
        Err(e) => {
            sink.note(format_args!("[PKG] the upgrades in flight cannot be read ({:?}): no new package this boot", e));
            waiting = true;
            Vec::new()
        }
    };
    if boot.sec_floor_enforce {
        let cond = boot.marks.condition();
        if cond.unreadable {
            sink.note(format_args!(
                "[PKG] index marks: a sector of the device's memory of the repository indexes cannot be read; this boot writes none{}",
                if cond.untrusted { " and holds every package below its floor: the unread bank may be newer than the one that reads" } else { "" }
            ));
            sink.record(&receipt::index_event(0, 0, 0, index::MarkEvent::Unreadable, boot.now_ns));
        }
        if let Some(b) = cond.ignored {
            sink.note(format_args!("[PKG] index marks: bank {} does not read whole and is ignored; the other one stands", b));
            sink.record(&receipt::index_event(0, b as u64, 0, index::MarkEvent::BankIgnored, boot.now_ns));
        }
        if cond.lost {
            sink.note(format_args!(
                "[PKG] index marks lost{}: no copy of the device's memory of the repository indexes can be read; each signer's stored index stands until it is written again",
                if cond.erased { " (erased on a provisioned medium)" } else { "" }
            ));
            sink.record(&receipt::index_event(0, cond.erased as u64, 0, index::MarkEvent::Lost, boot.now_ns));
        }
    }
    let (heads, heads_whole) = if pairs.is_empty() && !boot.sec_floor_enforce { (Vec::new(), true) } else { staged_heads(vol, root, &names, topo) };
    let new_verifies = |n: &[u8; 32]| heads.iter().any(|h| h.id == *n && h.verifies);
    let mut parked: Vec<(Vec<u8>, [u8; 32])> = Vec::new();
    // The programs of the parked versions, by id: theirs in `APPS/` until the upgrade is settled.
    let mut parked_files: Vec<([u8; 32], Vec<u8>)> = Vec::new();
    let mut floors = FloorCtx {
        cache: Vec::new(),
        staged: heads.iter().filter_map(|h| h.pkg.as_ref().map(|(n, s)| (*s, n.clone()))).collect(),
        rebuild: boot.marks.condition().lost,
        untrusted: boot.marks.condition().untrusted,
        recovered: Vec::new(),
    };
    let mut seen = Vec::new();
    let mut fresh: Vec<Vec<u8>> = Vec::new();
    let mut kept_images: Vec<Vec<u8>> = Vec::new();
    let mut kept_ok: Vec<[u8; 32]> = Vec::new();
    // Packages the apply refused for what they are (not for the volume's state).
    let mut refused: Vec<([u8; 32], u64, Refusal)> = Vec::new();
    let mut bound: Bound = Vec::new();
    // A staged package that could not be read: its rows and programs are not known, so nothing is judged against the rest alone.
    let mut unread = false;
    for name in &names {
        let read = match find(vol, root, name) {
            Ok(Some(e)) => read_file(vol, e.ino, PKG_MAX, true),
            Ok(None) => continue,
            Err(e) => Err(e),
        };
        let bytes = match read {
            Ok(b) => b,
            // Larger than a package may be: not one.
            Err(Error::TooBig) => continue,
            Err(e) => {
                sink.note(format_args!("[PKG] {} cannot be read ({:?}): not applied, its programs stay on the volume", core::str::from_utf8(name).unwrap_or("?"), e));
                sink.record(&receipt::refused(&[0; 32], 0, &Refusal::Boot(BootWhy::Volume), boot.now_ns));
                unread = !cfg!(feature = "pkg-apply-unread-canary");
                continue;
            }
        };
        let Ok(pkg) = Package::parse(&bytes) else { continue };
        let id = pkg.id();
        let v = match verify(&bytes, topo) {
            Ok(v) => v,
            Err(r) => {
                let signer = signer_of(&pkg, topo);
                sink.record(&receipt::refused(&id, signer, &r, boot.now_ns));
                refused.push((id, signer, r));
                continue;
            }
        };
        let why = if !package_name_matches(name, &id) {
            Some(BootWhy::StageName)
        } else if seen.contains(&id) {
            Some(BootWhy::Duplicate)
        } else {
            None
        };
        if let Some(why) = why {
            sink.record(&receipt::refused(&id, v.signer_index as u64 + 1, &Refusal::Boot(why), boot.now_ns));
            continue;
        }
        seen.push(id);
        if is_parked(pairs.iter().copied(), &id, &new_verifies) {
            sink.note(format_args!("[PKG] {} is superseded by a version on trial: left out while that one is applied", core::str::from_utf8(name).unwrap_or("?")));
            parked.push((name.clone(), id));
            parked_files.extend(v.meta.images().iter().map(|im| (id, im.name.as_bytes().to_vec())));
            continue;
        }
        if !holds_images(vol, apps, &v) {
            if waiting {
                sink.note(format_args!("[PKG] {} waits for the trial to end", core::str::from_utf8(name).unwrap_or("?")));
            } else if boot.on_trial {
                sink.note(format_args!(
                    "[PKG] {} waits: this system is on trial; it is applied at the first start after a confirmed boot",
                    core::str::from_utf8(name).unwrap_or("?")
                ));
            } else if boot.prior_unconfirmed != 0 {
                sink.note(format_args!(
                    "[PKG] {} waits: {} boot(s) before this one were not confirmed; it is applied at the first start after a confirmed boot",
                    core::str::from_utf8(name).unwrap_or("?"), boot.prior_unconfirmed
                ));
            } else {
                fresh.push(bytes);
            }
            continue;
        }
        let rows: &'static [u8] = Box::leak(v.pkg.rows.to_vec().into_boxed_slice());
        match admit_bound(&v, rows, topo, boot, &mut bound) {
            Ok(a) => {
                sink.record(&receipt::admitted(&v, &a, boot.now_ns));
                out.packages += 1;
                kept_ok.push(id);
                let low = below_floor(vol, topo, boot, sink, &mut floors, &v);
                if low {
                    sink.note(format_args!("[PKG] {} {} is below its security floor: its programs are not launched", v.meta.name, v.meta.version));
                }
                for im in v.meta.images() {
                    kept_images.push(im.name.as_bytes().to_vec());
                    out.images.push(AppliedImage::new(&v, im, low));
                }
            }
            Err(r) => {
                sink.record(&receipt::refused(&id, v.signer_index as u64 + 1, &r, boot.now_ns));
                refused.push((id, v.signer_index as u64 + 1, r));
            }
        }
    }

    if unread && !fresh.is_empty() {
        sink.note(format_args!("[PKG] {} new package(s) wait: one already staged cannot be read", fresh.len()));
        fresh.clear();
    }

    // Settle: a new version applied and confirmed takes its old version's staged
    // file away; a pair whose new version is gone is dropped.
    let pairs = if pairs.is_empty() || !heads_whole || boot.on_trial {
        // A version whose head cannot be read is not a version that is gone.
        pairs
    } else {
        settle_supersede(vol, root, pairs, &heads, &kept_ok, &st.ids, boot, sink)
    };

    // 4. The new ones: admitted into the candidate, then their programs written
    // after a snapshot, in one group.
    let mark = topo.checkpoint();
    let kept_bound = bound.len();
    let mut admitted: Vec<(azos_pkg::Verified<'_, 'static>, azos_pkg::Admitted)> = Vec::new();
    for bytes in &fresh {
        let v = match verify(bytes, topo) {
            Ok(v) => v,
            Err(r) => {
                if let Ok(p) = Package::parse(bytes) {
                    let signer = signer_of(&p, topo);
                    sink.record(&receipt::refused(&p.id(), signer, &r, boot.now_ns));
                    refused.push((p.id(), signer, r));
                }
                continue;
            }
        };
        // Only its own upgrade writes over a program of a version that may be applied again this boot.
        let kept_back = |file: &[u8]| {
            parked_files.iter().any(|(old, f)| f == file && pairs.iter().any(|(o, n)| o == old && *n != v.id))
        };
        let result = if v.meta.images().iter().any(|im| kept_back(im.name.as_bytes())) {
            Err(Refusal::Boot(BootWhy::Binding))
        } else {
            admit_bound(&v, Box::leak(v.pkg.rows.to_vec().into_boxed_slice()), topo, boot, &mut bound)
        };
        match result {
            Ok(a) => admitted.push((v, a)),
            Err(r) => {
                sink.record(&receipt::refused(&v.id, v.signer_index as u64 + 1, &r, boot.now_ns));
                refused.push((v.id, v.signer_index as u64 + 1, r));
            }
        }
    }
    // The parked old versions whose new version is not going to be applied.
    let olds_to_apply = |applied: &dyn Fn(&[u8; 32]) -> bool| -> Vec<(Vec<u8>, [u8; 32])> {
        parked
            .iter()
            .filter(|(_, id)| pairs.iter().any(|(o, n)| o == id && !applied(n)))
            .cloned()
            .collect()
    };
    // Canary `pkg-park-canary`: the old version is out as soon as the new one's head verifies,
    // whatever becomes of the new one (the behaviour before the old version was applied again).
    let kept_or_admitted = |n: &[u8; 32]| cfg!(feature = "pkg-park-canary") || kept_ok.contains(n) || admitted.iter().any(|(v, _)| v.id == *n);
    let (mut reinstated, mut skipped) = reinstate(vol, root, apps, &olds_to_apply(&kept_or_admitted), topo, boot, sink, &mut floors, &mut bound);
    let wanted: Vec<&[u8]> = kept_images
        .iter()
        .map(|n| n.as_slice())
        .chain(admitted.iter().flat_map(|(v, _)| v.meta.images().iter().map(|im| im.name.as_bytes())))
        .chain(reinstated.iter().flat_map(|r| r.images.iter().map(|im| im.name.as_slice())))
        .collect();
    // The programs of a package that is staged and not applied are not strays.
    let keep_programs = unread || !skipped.is_empty() || boot.on_trial;
    let stray = !keep_programs && apps.is_some_and(|a| vol.readdir(a).is_ok_and(|es| es.iter().any(|e| !wanted.contains(&e.name.as_slice()))));

    if !admitted.is_empty() {
        let fail = |topo: &mut Topology<'static>, sink: &mut dyn Sink, why: &str, admitted: &[(azos_pkg::Verified<'_, 'static>, azos_pkg::Admitted)]| {
            topo.rollback(mark);
            sink.note(format_args!("[PKG] {} new package(s) not applied: {}", admitted.len(), why));
            for (v, _) in admitted {
                sink.record(&receipt::refused(&v.id, v.signer_index as u64 + 1, &Refusal::Boot(BootWhy::Volume), boot.now_ns));
            }
        };
        let mut failed = false;
        if st.recs.len() >= SNAP_MAX {
            fail(topo, sink, "the volume holds the most snapshots it may; prune the restore points", &admitted);
            failed = true;
        } else {
            match vol.snapshot_create(SNAPSHOT_LABEL) {
                Err(_) => {
                    fail(topo, sink, "the volume cannot take a snapshot", &admitted);
                    failed = true;
                }
                Ok(snap_id) => {
                    let mut ids: Vec<[u8; 32]> = Vec::new();
                    let mut records = Vec::new();
                    let mut rec = SnapRec::new(snap_id, boot.now_ns, boot.prior_unconfirmed, SnapState::Trial, SNAPSHOT_LABEL);
                    rec.base_good = boot.good;
                    let wrote = grouped(vol, |v| {
                        let dir = match find(v, root, APPS_DIR)? {
                            Some(e) => e.ino,
                            None => v.create(root, APPS_DIR, Kind::Dir, 0o755)?,
                        };
                        for (pv, a) in &admitted {
                            for (i, im) in pv.meta.images().iter().enumerate() {
                                let data = pv.image(i).ok_or(Error::Corrupt("image"))?;
                                put(v, dir, im.name.as_bytes(), data)?;
                            }
                            let p = receipt::admitted(pv, a, boot.now_ns);
                            journal(v, &p)?;
                            records.push(p);
                            ids.push(pv.id);
                        }
                        for e in v.readdir(dir)? {
                            if !keep_programs && !wanted.contains(&e.name.as_slice()) {
                                v.unlink(dir, &e.name)?;
                            }
                        }
                        let mut next = State { recs: st.recs.clone(), ids: ids.clone() };
                        next.recs.push(rec);
                        write_table(v, &next)
                    });
                    match wrote {
                        Ok(()) => {
                            st.recs.push(rec);
                            st.ids = ids.clone();
                            for p in &records {
                                sink.record(p);
                            }
                            out.packages += admitted.len();
                            for (pv, _) in &admitted {
                                let low = below_floor(vol, topo, boot, sink, &mut floors, pv);
                                if low {
                                    sink.note(format_args!("[PKG] {} {} is below its security floor: its programs are not launched", pv.meta.name, pv.meta.version));
                                }
                                for im in pv.meta.images() {
                                    out.images.push(AppliedImage::new(pv, im, low));
                                }
                            }
                            out.fresh = ids;
                            out.trial = Some(snap_id);
                        }
                        Err(e) => {
                            let _ = vol.snapshot_delete(snap_id);
                            sink.note(format_args!("[PKG] writing the programs failed ({:?}): the volume is as it was", e));
                            fail(topo, sink, "the volume refused the programs", &admitted);
                            failed = true;
                        }
                    }
                }
            }
        }
        if failed {
            bound.truncate(kept_bound);
            // None of the new versions is applied: every parked old version is.
            // The rollback took the rows of the ones reinstated above with it.
            (reinstated, skipped) = reinstate(vol, root, apps, &olds_to_apply(&|n: &[u8; 32]| cfg!(feature = "pkg-park-canary") || kept_ok.contains(n)), topo, boot, sink, &mut floors, &mut bound);
        }
    } else if stray {
        // Programs of packages that are gone: removed, no snapshot (it only
        // makes the system smaller).
        let _ = grouped(vol, |v| {
            if let Some(dir) = find(v, root, APPS_DIR)? {
                for e in v.readdir(dir.ino)? {
                    if !wanted.contains(&e.name.as_slice()) {
                        v.unlink(dir.ino, &e.name)?;
                    }
                }
            }
            Ok(())
        });
    }
    out.packages += reinstated.len();
    for r in &mut reinstated {
        // Once, for the set that stands: a first attempt rolled back with the new
        // versions' rows is not on record.
        sink.record(&r.receipt);
        sink.note(format_args!("[PKG] {} stays applied: the version that was to replace it could not be", r.name));
        out.images.append(&mut r.images);
    }

    for id in &skipped {
        sink.record(&receipt::refused(id, 0, &Refusal::Boot(BootWhy::Volume), boot.now_ns));
    }
    out.skipped = skipped.len();

    // A new version refused for what it is (not applied this boot) is taken out
    // of the staging directory with its refusal on record, so the pair ends and
    // its old version is simply the package: the next boot does not try again.
    let dead: Vec<&([u8; 32], u64, Refusal)> = refused.iter().filter(|(id, _, _)| pairs.iter().any(|(_, n)| n == id)).collect();
    if !dead.is_empty() && !canary_supersede && !boot.on_trial {
        // Journalled with the removal, as a rolled-back trial's packages are.
        let _ = grouped(vol, |v| {
            for (id, signer, why) in &dead {
                if quarantine(v, id)? {
                    journal(v, &receipt::refused(id, *signer, why, boot.now_ns))?;
                }
            }
            Ok(())
        });
    }

    out.rows = topo.tasks_len() - out.first_row;
    out.filled = topo.fills_len() - fills_before;
    let (log, removed) = read_log(vol, boot.log_seen).unwrap_or_else(|e| {
        sink.note(format_args!("[PKG] the journal cannot be read ({:?}): no removal in it counts", e));
        (boot.log_seen, 0)
    });
    out.log = log;
    refused.sort_unstable_by_key(|r| r.0);
    refused.dedup_by_key(|r| r.0);
    if boot.had as usize > out.packages + removed + refused.len() {
        out.stock = Stock::Fewer;
    }
    grant_launches(topo, out.first_row, &out.images, boot, sink);
    out
}

/// The records of the journal, and the removals among those after the first `seen`. A shorter journal is another one: all of it counts.
fn read_log<D: BlockDev>(v: &mut Volume<D>, seen: u32) -> Result<(u32, usize), Error> {
    use azos_decision::PROVENANCE_SIZE;
    let root = v.root();
    let Some(e) = find(v, root, JOURNAL)? else { return Ok((0, 0)) };
    let len = v.stat(e.ino)?.size / PROVENANCE_SIZE as u64;
    let first = if u64::from(seen) <= len { u64::from(seen) } else { 0 };
    let mut removed = 0;
    for i in first..len {
        let mut rec = [0u8; PROVENANCE_SIZE];
        let mut at = 0;
        while at < rec.len() {
            match v.read(e.ino, i * PROVENANCE_SIZE as u64 + at as u64, &mut rec[at..])? {
                0 => return Err(Error::Corrupt("file shorter than its size")),
                n => at += n,
            }
        }
        // The installer writes `Deny` for a removal alone (`Packages::remove`).
        removed += usize::from(ProvenanceRecord::from_bytes(&rec).is_ok_and(|p| p.rule == Rule::PackageInstall as u8 && p.verdict == Verdict::Deny as u8));
    }
    Ok((u32::try_from(len).unwrap_or(u32::MAX), removed))
}

/// The kernel's check refused the merged topology and passed the signed one
/// without the packages: end the trial this apply began. The packages it wrote are removed from the staging directory
/// with a refusal on record (they do not fit this device); the others stay and
/// are tried again next boot, with no package merged this time.
pub fn undo<D: BlockDev>(vol: &mut Volume<D>, applied: &Applied, boot: &Boot<'_>, sink: &mut dyn Sink) {
    let Some(snap_id) = applied.trial else { return };
    vol.set_time_ns(boot.now_ns);
    let Ok(mut st) = load_state(vol) else { return };
    let Some(trial) = st.recs.iter().copied().find(|r| r.id == snap_id) else { return };
    st.ids = applied.fresh.clone();
    roll_back(vol, &mut st, trial, BootWhy::Admission, boot, sink);
}
