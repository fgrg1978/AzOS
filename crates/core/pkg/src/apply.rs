// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Shared staging-volume files. The installer owns staging; the kernel owns `APPS/`, `APPLY.TBL`, and snapshots.
//! The kernel consumes the installer's `SNAPDEL.REQ` at boot. Package trials read the boot counters maintained by OTA.

/// The staging volume's mount point (a `[volume.NAME]` row of the topology).
pub const STAGE_MOUNT: &[u8] = azos_topology::builder::PKG_MOUNT;
/// Applied programs, `APPS/NAME.ELF`, written by the kernel into the volume root.
pub const APPS_DIR: &[u8] = b"APPS";
/// Appended `ProvenanceRecord` wire records.
pub const JOURNAL: &[u8] = b"JOURNAL.BIN";
/// Old id, then new id. The old stays out of the topology while the new is on trial.
/// Removed when the trial is confirmed, restored on rollback. Written with the new version.
pub const SUPERSEDE: &[u8] = b"SUPERSEDE.REQ";
/// Bytes of one supersede record: the old package's id and the new one's.
pub const SUPERSEDE_REC: usize = 64;

/// Largest supersede file: one pair per staged package, plus one.
pub const SUPERSEDE_FILE_MAX: usize = (azos_limits::PKG_MAX_STAGED as usize + 1) * SUPERSEDE_REC;

/// True when a pair parks `old` and `new_verifies` accepts the new id.
/// The same boot still applies `old` if the new version cannot be applied.
pub fn is_parked(
    pairs: impl IntoIterator<Item = ([u8; 32], [u8; 32])>,
    old: &[u8; 32],
    new_verifies: impl Fn(&[u8; 32]) -> bool,
) -> bool {
    pairs.into_iter().any(|(o, n)| o == *old && new_verifies(&n))
}

/// `(old, new)` pairs in a supersede file. A trailing partial record is skipped.
pub fn supersede_iter(bytes: &[u8]) -> impl Iterator<Item = ([u8; 32], [u8; 32])> + '_ {
    bytes.chunks_exact(SUPERSEDE_REC).map(|r| {
        let (mut o, mut n) = ([0u8; 32], [0u8; 32]);
        o.copy_from_slice(&r[..32]);
        n.copy_from_slice(&r[32..]);
        (o, n)
    })
}

/// Record `old -> new`, replacing an existing pair for `old`. `None` when `buf` is full.
pub fn supersede_push(buf: &mut [u8], len: usize, old: &[u8; 32], new: &[u8; 32]) -> Option<usize> {
    let len = len - len % SUPERSEDE_REC;
    for at in (0..len).step_by(SUPERSEDE_REC) {
        if buf[at..at + 32] == *old {
            buf[at + 32..at + SUPERSEDE_REC].copy_from_slice(new);
            return Some(len);
        }
    }
    let end = len + SUPERSEDE_REC;
    if end > buf.len() {
        return None;
    }
    buf[len..len + 32].copy_from_slice(old);
    buf[len + 32..end].copy_from_slice(new);
    Some(end)
}

/// The snapshot table the kernel keeps ([`Table`]).
pub const TABLE: &[u8] = b"APPLY.TBL";
/// 8-byte little-endian ids. No snapshot call from ring 3, so the kernel applies these next boot.
pub const DELETE_REQUESTS: &[u8] = b"SNAPDEL.REQ";
/// Most bytes of [`DELETE_REQUESTS`] that the installer writes and the kernel reads; the rest is ignored.
pub const DELETE_REQUESTS_MAX: usize = 8 * 1024;
pub use crate::staged::{stage_filename, staged_name, STAGED_LEN};

/// The label of the snapshot an apply takes.
pub const SNAPSHOT_LABEL: &[u8] = b"pkg-apply";

/// Most snapshots the table holds. Pruning to `PKG_SNAPSHOTS_KEPT` stops below this.
pub const SNAP_MAX: usize = 32;
/// Package ids a trial lists: `PKG_MAX_STAGED`.
pub const IDS_MAX: usize = azos_limits::PKG_MAX_STAGED as usize;
const MAGIC: [u8; 8] = *b"AZPKGTB2";
const HEAD: usize = 16;
/// Bytes of one snapshot record.
pub const SNAP_REC: usize = GOOD_AT + 4;
const LABEL_LEN: usize = 40;
const GOOD_AT: usize = 24 + LABEL_LEN;
/// The largest table: header, [`SNAP_MAX`] snapshots, [`IDS_MAX`] ids.
pub const TABLE_MAX: usize = HEAD + SNAP_MAX * SNAP_REC + IDS_MAX * 32;

/// What a snapshot is for.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum SnapState {
    /// Taken by the apply whose boot is still on probation.
    Trial = 1,
    /// The trial was confirmed: a restore point, deleted on request.
    Kept = 2,
}

/// One snapshot of the table.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SnapRec {
    /// The engine's id.
    pub id: u64,
    /// When it was taken, ns.
    pub created_ns: u64,
    /// `boot_count` before the boot that took it. Failed boots of the trial count from here.
    pub base_prior: u32,
    /// Confirmed boots when this trial began.
    pub base_good: u32,
    /// Trial or restore point.
    pub state: SnapState,
    label_len: u8,
    label: [u8; LABEL_LEN],
}

impl SnapRec {
    /// A record for snapshot `id`.
    pub fn new(id: u64, created_ns: u64, base_prior: u32, state: SnapState, label: &[u8]) -> Self {
        let n = label.len().min(LABEL_LEN);
        let mut l = [0u8; LABEL_LEN];
        l[..n].copy_from_slice(&label[..n]);
        SnapRec { id, created_ns, base_prior, base_good: 0, state, label_len: n as u8, label: l }
    }

    /// Its label.
    pub fn label(&self) -> &[u8] {
        &self.label[..self.label_len as usize]
    }

    fn encode(&self, out: &mut [u8]) {
        out[..SNAP_REC].fill(0);
        out[0..8].copy_from_slice(&self.id.to_le_bytes());
        out[8..16].copy_from_slice(&self.created_ns.to_le_bytes());
        out[16..20].copy_from_slice(&self.base_prior.to_le_bytes());
        out[GOOD_AT..SNAP_REC].copy_from_slice(&self.base_good.to_le_bytes());
        out[20] = self.state as u8;
        out[21] = self.label_len;
        out[24..24 + LABEL_LEN].copy_from_slice(&self.label);
    }

    fn decode(b: &[u8]) -> Option<Self> {
        let state = match b[20] {
            1 => SnapState::Trial,
            2 => SnapState::Kept,
            _ => return None,
        };
        let label_len = b[21];
        if label_len as usize > LABEL_LEN {
            return None;
        }
        let mut label = [0u8; LABEL_LEN];
        label.copy_from_slice(&b[24..24 + LABEL_LEN]);
        Some(SnapRec {
            id: u64::from_le_bytes(b[0..8].try_into().ok()?),
            created_ns: u64::from_le_bytes(b[8..16].try_into().ok()?),
            base_good: u32::from_le_bytes(b[GOOD_AT..SNAP_REC].try_into().ok()?),
            base_prior: u32::from_le_bytes(b[16..20].try_into().ok()?),
            state,
            label_len,
            label,
        })
    }
}

/// Why a table is not read.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TableError {
    /// Short, wrong magic, a count past its ceiling, or a length other than the counts'.
    Format,
    /// Unknown state, or a label longer than its field.
    Record,
}

/// Snapshots and the open trial's package ids, borrowed from the file bytes.
#[derive(Clone, Copy, Debug)]
pub struct Table<'a> {
    snaps: &'a [u8],
    ids: &'a [u8],
}

impl<'a> Table<'a> {
    /// Parse `b`. On failure the kernel starts a fresh table; the snapshots stay in the engine.
    pub fn parse(b: &'a [u8]) -> Result<Self, TableError> {
        if b.len() < HEAD || b[..8] != MAGIC {
            return Err(TableError::Format);
        }
        let ns = u32::from_le_bytes([b[8], b[9], b[10], b[11]]) as usize;
        let ni = u32::from_le_bytes([b[12], b[13], b[14], b[15]]) as usize;
        if ns > SNAP_MAX || ni > IDS_MAX || b.len() != HEAD + ns * SNAP_REC + ni * 32 {
            return Err(TableError::Format);
        }
        let (snaps, ids) = b[HEAD..].split_at(ns * SNAP_REC);
        let t = Table { snaps, ids };
        if t.snapshots().any(|s| s.is_none()) {
            return Err(TableError::Record);
        }
        Ok(t)
    }

    /// Oldest first. `None` only before [`Table::parse`] rejects an undecodable record.
    fn snapshots(&self) -> impl Iterator<Item = Option<SnapRec>> + 'a {
        self.snaps.chunks_exact(SNAP_REC).map(SnapRec::decode)
    }

    /// The snapshots, oldest first.
    pub fn snaps(&self) -> impl Iterator<Item = SnapRec> + 'a {
        self.snapshots().flatten()
    }

    /// How many snapshots.
    pub fn snap_count(&self) -> usize {
        self.snaps.len() / SNAP_REC
    }

    /// The snapshot on probation, if there is one.
    pub fn trial(&self) -> Option<SnapRec> {
        self.snaps().find(|s| s.state == SnapState::Trial)
    }

    /// The ids of the packages of the open trial.
    pub fn ids(&self) -> impl Iterator<Item = [u8; 32]> + 'a {
        self.ids.chunks_exact(32).map(|c| {
            let mut id = [0u8; 32];
            id.copy_from_slice(c);
            id
        })
    }
}

/// Bytes written. `None` when a count is past its ceiling or `out` is too short.
pub fn encode_table(snaps: &[SnapRec], ids: &[[u8; 32]], out: &mut [u8]) -> Option<usize> {
    let n = HEAD + snaps.len() * SNAP_REC + ids.len() * 32;
    if snaps.len() > SNAP_MAX || ids.len() > IDS_MAX || out.len() < n {
        return None;
    }
    out[..8].copy_from_slice(&MAGIC);
    out[8..12].copy_from_slice(&(snaps.len() as u32).to_le_bytes());
    out[12..16].copy_from_slice(&(ids.len() as u32).to_le_bytes());
    for (i, s) in snaps.iter().enumerate() {
        s.encode(&mut out[HEAD + i * SNAP_REC..HEAD + (i + 1) * SNAP_REC]);
    }
    let at = HEAD + snaps.len() * SNAP_REC;
    for (i, id) in ids.iter().enumerate() {
        out[at + i * 32..at + (i + 1) * 32].copy_from_slice(id);
    }
    Some(n)
}

/// Snapshot ids in a deletion request. A trailing partial record is not one.
pub fn requested(b: &[u8]) -> impl Iterator<Item = u64> + '_ {
    b.chunks_exact(8).map(|c| u64::from_le_bytes([c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]]))
}

/// The record that asks for snapshot `id` to be deleted.
pub const fn request(id: u64) -> [u8; 8] {
    id.to_le_bytes()
}

/// Oldest restore points past `kept`. Never the trial, and never an id already in `asked`.
/// `PKG_SNAPSHOTS_KEPT` is applied only here.
pub fn excess<'a>(t: &'a Table<'a>, kept: usize, asked: &'a [u8]) -> impl Iterator<Item = u64> + 'a {
    let live = t.snaps().filter(move |s| s.state == SnapState::Kept && !requested(asked).any(|r| r == s.id)).count();
    t.snaps()
        .filter(move |s| s.state == SnapState::Kept && !requested(asked).any(|r| r == s.id))
        .take(live.saturating_sub(kept))
        .map(|s| s.id)
}

/// What the boot after a trial does with it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Next {
    /// The boot was confirmed: the trial's snapshot is kept as a restore point.
    Confirm,
    /// Still on probation.
    Wait,
    /// The slot has one attempt left: restore the snapshot, and this boot runs without the package.
    RollBack,
}

/// `base_prior` and `prior_unconfirmed` are BOOTMETA `boot_count`; `base_good` and `good` are confirmed boots.
/// `max_attempts` is the slot's: the boot that finds that many behind it is in safe mode, so a trial that fails ends one
/// boot before. A restored volume in a machine that runs nothing would be of no use.
/// A kernel installed over a slot in safe mode starts `boot_count` at 0: a count below `base_prior` is failed boots of its own.
#[must_use]
pub fn trial_next(base_prior: u32, prior_unconfirmed: u32, max_attempts: u32, base_good: u32, good: u32) -> Next {
    if good > base_good {
        Next::Confirm
    } else if !cfg!(feature = "pkg-trial-canary") && prior_unconfirmed != base_prior && prior_unconfirmed.saturating_add(1) >= max_attempts {
        Next::RollBack
    } else {
        Next::Wait
    }
}

/// Why boot apply refused a package the installer had admitted ([`crate::Refusal::Boot`]).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BootWhy {
    /// Boot admission (deadlines, band, memory) that the package checks cannot see.
    Admission,
    /// The boots of its trial went unconfirmed until the slot had one attempt left.
    Unconfirmed,
    /// The staging volume could not take the package's programs.
    Volume,
    /// More staged files than the configured package budget.
    StageLimit,
    /// The filename does not identify the package.
    StageName,
    /// Another staged file already supplied this authenticated package.
    Duplicate,
    /// A program's SHA-256 is already bound to another owner or row name, or
    /// stands twice in the package with other calls ([`binding_conflict`]), or
    /// its file name in `APPS/` is another package's.
    Binding,
    /// No package was judged: the volume the topology declares did not open or its state does not read, and the last confirmed boot had packages on it.
    NoVolume,
    /// The volume opened with fewer packages than the last confirmed boot had, and its journal does not say they were removed.
    Fewer,
    /// Its trial is over and the volume failed the rollback: it is still there.
    NotUndone,
}

/// Would binding `images` to `owner` give a program's SHA-256 a second owner,
/// row name or set of declared calls? `bound` holds this boot's bindings `(row name, SHA-256,
/// owner)`. The kernel finds a program's key and floor by digest alone, so
/// the binding applied first stands. Digests `shipped` says belong to a
/// shipped program are bound by the image, never by a package.
pub fn binding_conflict<'b>(
    bound: impl Iterator<Item = (&'b [u8], &'b [u8; 32], &'b [u8; 32])> + Clone,
    owner: &[u8; 32],
    images: &[crate::meta::Image<'_>],
    shipped: impl Fn(&[u8; 32]) -> bool,
) -> bool {
    images.iter().enumerate().filter(|(_, im)| !shipped(&im.sha256)).any(|(i, im)| {
        let name = im.row_name().as_bytes();
        bound.clone().any(|(n, s, o)| *s == im.sha256 && (o != owner || n != name))
            || images[..i].iter().any(|p| p.sha256 == im.sha256 && !p.runs_as(im))
    })
}

/// Is the file in `APPS/` of one of `images` another package's? `files` holds
/// `(row name, file name)` of what is there. Two programs that each have a row
/// of the name are left to the row check.
pub fn file_taken<'b>(files: impl Iterator<Item = (&'b [u8], &'b [u8])> + Clone, images: &[crate::meta::Image<'_>]) -> bool {
    images.iter().any(|im| {
        files.clone().any(|(row, file)| file == im.name.as_bytes() && (row != file || !im.row.is_empty()))
    })
}

/// Would a boot that applies `beside` refuse `new` as [`BootWhy::Binding`], by
/// the programs of either? With `None`, by `new`'s own programs. The installer
/// asks. It cannot tell a shipped program by its digest, so it also refuses the
/// second package that carries one.
pub fn unbindable(new: &crate::Verified<'_, '_>, beside: Option<&crate::Verified<'_, '_>>) -> bool {
    let there: &[crate::meta::Image<'_>] = match beside {
        Some(v) => v.meta.images(),
        None => &[],
    };
    let owner = beside.map_or([0; 32], |v| v.owner());
    let images = new.meta.images();
    file_taken(there.iter().map(|i| (i.row_name().as_bytes(), i.name.as_bytes())), images)
        || binding_conflict(there.iter().map(|i| (i.row_name().as_bytes(), &i.sha256, &owner)), &new.owner(), images, |_| false)
}
