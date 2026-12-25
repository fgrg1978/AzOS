// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Azvol as a [`FileSystem`](crate::vfs::FileSystem).
//!
//! A descriptor's key is the inode and its generation at open. It follows a
//! rename and answers [`FsErr::Stale`] once that inode is gone or reused.
//! Only `fsync` and `sync` commit. The task that opened the transaction owns
//! it: another live task gets `Busy`, and a dead owner's transaction is
//! discarded by the next change. The volume is a [`Claim`] because the owner
//! waits on the device while holding it. A `verity_root` is read-only, and a
//! block that does not hash into the root is never returned. A served row hands
//! out its swap area by name ([`swap_extents_open`]), never by path.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use azos_abi::fs::RenameMode;
use azos_sync::claim::Claim;
use azos_sync::SpinLock;

use super::azvol::verity::{Hash, OpenError, Record, Tamper, VerityDev};
use super::azvol::{BlockDev, Blocks, CheckReport, Error, Kind, MountReport, Volume, VolumeKey, BLOCK_SIZE};
use super::probe::{probe_volume, VolumeKind};
use crate::vfs::{
    DirEach,
    DirEnt, FileStat, FileSystem, FsCheck, FsErr, InodeKey, SectorRun, StatFs, FS_TYPE_AZVOL, INODE_KEY_LEN, NAME_MAX, PATH_KEY_LEN,
    S_IFDIR, S_IFREG,
};

/// Clock, calling task, and where a verity failure is recorded.
pub trait Env: Sync {
    /// Wall-ish time stamped on created and changed files.
    fn now_ns(&self) -> u64;
    /// The calling task (the owner of the open transaction).
    fn tid(&self) -> u32;
    /// Still running? A dead owner's transaction is discarded by the next user.
    fn alive(&self, tid: u32) -> bool;
    /// A verity block failed its hash, on the open or on a later read. Must not block.
    fn tampered(&self, t: &Tamper);
}

/// Entries read from the volume before they are handed on.
const READDIR_CHUNK: usize = 16;

struct State<D: BlockDev> {
    vol: Volume<D>,
    /// Owner of the open transaction. `Some` exactly while the change group is open.
    txn: Option<u32>,
    /// Id of the swap object holding blocks, and the last id handed out.
    swap: Option<u64>,
    swaps: u64,
}

const BLOCK_SECTORS: u64 = (BLOCK_SIZE / azos_drv_api::block::SECTOR) as u64;

pub struct AzvolFs<D: BlockDev + Send> {
    read_only: bool,
    env: &'static dyn Env,
    report: MountReport,
    /// Damage from the check after an unclean mount. The volume is then read-only.
    damage: Option<Damage>,
    state: Claim<State<D>>,
}

fn fs_err(e: Error) -> FsErr {
    match e {
        Error::NoSpace | Error::TooBig => FsErr::NoSpace,
        Error::NotFound | Error::NoSnapshot => FsErr::NotFound,
        Error::Exists => FsErr::Exists,
        Error::NotDir => FsErr::NotDir,
        Error::IsDir => FsErr::IsDir,
        Error::NotEmpty => FsErr::NotEmpty,
        Error::Denied => FsErr::Denied,
        Error::NameInvalid | Error::TooSmall | Error::NoGroup => FsErr::Invalid,
        // A bad seal is damaged data. A spent nonce clears on the next commit.
        // Key errors are mount-time only: a mounted volume already holds its key.
        Error::GroupOpen | Error::NonceExhausted | Error::SwapHeld => FsErr::Busy,
        Error::KeyRequired | Error::WrongKey => FsErr::Invalid,
        Error::Io
        | Error::BadMagic
        | Error::NoSuperblock
        | Error::Unsupported(_)
        | Error::Corrupt(_)
        | Error::Checksum(_)
        | Error::Auth(_)
        | Error::Poisoned => FsErr::Io,
    }
}

impl From<Error> for FsErr {
    fn from(e: Error) -> FsErr {
        fs_err(e)
    }
}

fn key_path(key: &InodeKey) -> &[u8] {
    let n = key.bytes.iter().position(|&b| b == 0).unwrap_or(INODE_KEY_LEN);
    &key.bytes[..n]
}

/// Byte 1 of a descriptor's key; byte 0 is NUL, which no path key starts with.
const HANDLE_TAG: u8 = 0xA5;

fn inode_key(ino: u64, igen: u32) -> InodeKey {
    let mut bytes = [0u8; INODE_KEY_LEN];
    bytes[1] = HANDLE_TAG;
    bytes[8..16].copy_from_slice(&ino.to_le_bytes());
    bytes[16..20].copy_from_slice(&igen.to_le_bytes());
    InodeKey { bytes }
}

fn handle_of(key: &InodeKey) -> Option<(u64, u32)> {
    if key.bytes[0] != 0 || key.bytes[1] != HANDLE_TAG {
        return None;
    }
    let (mut ino, mut igen) = ([0u8; 8], [0u8; 4]);
    ino.copy_from_slice(&key.bytes[8..16]);
    igen.copy_from_slice(&key.bytes[16..20]);
    Some((u64::from_le_bytes(ino), u32::from_le_bytes(igen)))
}

/// A path is looked up. A descriptor key must still name that inode at its open generation.
fn ino_of<D: BlockDev>(v: &mut Volume<D>, key: &InodeKey) -> Result<u64, FsErr> {
    let Some((ino, igen)) = handle_of(key) else {
        return Ok(v.lookup_path(key_path(key))?);
    };
    match v.igen(ino) {
        Ok(now) if now == igen || cfg!(feature = "azvol-handle-igen-canary") => Ok(ino),
        Err(Error::NotFound) if cfg!(feature = "azvol-handle-free-canary") => Ok(ino),
        Ok(_) | Err(Error::NotFound) => Err(FsErr::Stale),
        Err(e) => Err(e.into()),
    }
}

/// Relative, no empty component, no `.` or `..`, no NUL, at most [`PATH_KEY_LEN`] bytes.
fn path_ok(p: &[u8]) -> bool {
    !p.is_empty()
        && p.len() <= PATH_KEY_LEN
        && p[0] != b'/'
        && p[p.len() - 1] != b'/'
        && p.split(|&c| c == b'/').all(|c| !c.is_empty() && c != b"." && c != b".." && !c.contains(&0))
}

fn split(p: &[u8]) -> (&[u8], &[u8]) {
    match p.iter().rposition(|&c| c == b'/') {
        Some(i) => (&p[..i], &p[i + 1..]),
        None => (&[], p),
    }
}

impl<D: BlockDev + Send> AzvolFs<D> {
    /// `read_only` refuses every change before it reaches the engine.
    pub fn new(mut volume: Volume<D>, read_only: bool, env: &'static dyn Env) -> Self {
        // A snapshot drop through this mount asks the effect gate first.
        volume.set_delete_gate(crate::vfs::delete_admitted);
        let report = volume.report();
        AzvolFs { read_only, env, report, damage: None, state: Claim::new(State { vol: volume, txn: None, swap: None, swaps: 0 }) }
    }

    pub fn damage(&self) -> Option<Damage> {
        self.damage
    }

    pub fn report(&self) -> MountReport {
        self.report
    }

    pub fn read_only(&self) -> bool {
        self.read_only
    }

    /// No transaction, or the caller's. Another live owner's is `Busy`. A dead owner's is discarded.
    fn fence(&self, g: &mut State<D>) -> Result<(), FsErr> {
        if let Some(owner) = g.txn {
            if owner == self.env.tid() {
                return Ok(());
            }
            if self.env.alive(owner) {
                return Err(FsErr::Busy);
            }
            g.txn = None;
            g.vol.abort_group().map_err(fs_err)?;
        }
        Ok(())
    }

    fn change<R>(&self, f: impl FnOnce(&mut Volume<D>) -> Result<R, FsErr>) -> Result<R, FsErr> {
        self.change_file(None, |v, _| f(v))
    }

    /// Make the empty file `key` names. A file that is there is left alone, or `Exists` when the name has to be free (`new`).
    fn make_file(&self, key: &InodeKey, new: bool) -> Result<(), FsErr> {
        let (parent, name) = split(key_path(key));
        self.change(|v| {
            let dir = v.lookup_path(parent)?;
            match v.lookup(dir, name) {
                Ok(_) if new => Err(FsErr::Exists),
                Ok(e) if e.kind == Kind::File => Ok(()),
                Ok(_) => Err(FsErr::IsDir),
                Err(Error::NotFound) => Ok(v.create(dir, name, Kind::File, 0o644).map(|_| ())?),
                Err(e) => Err(e.into()),
            }
        })
    }

    /// [`change`](Self::change) for `key`. Resolved first, so a missing key opens no transaction.
    fn change_file<R>(
        &self,
        key: Option<&InodeKey>,
        f: impl FnOnce(&mut Volume<D>, u64) -> Result<R, FsErr>,
    ) -> Result<R, FsErr> {
        if self.read_only {
            return Err(FsErr::ReadOnly);
        }
        let mut g = self.state.acquire();
        self.fence(&mut g)?;
        let ino = match key {
            Some(k) => ino_of(&mut g.vol, k)?,
            None => 0,
        };
        if g.txn.is_none() {
            // The group is empty here: every commit and discard ends it, so this commits nothing.
            g.vol.begin_group().map_err(fs_err)?;
            g.txn = Some(self.env.tid());
        }
        g.vol.set_time_ns(self.env.now_ns());
        f(&mut g.vol, ino)
    }

    fn look<R>(&self, f: impl FnOnce(&mut Volume<D>) -> Result<R, FsErr>) -> Result<R, FsErr> {
        let mut g = self.state.acquire();
        f(&mut g.vol)
    }

    /// Commit the caller's transaction. `Busy` if another live task owns it. Nothing open succeeds.
    fn commit(&self) -> Result<(), FsErr> {
        if self.read_only {
            return Ok(());
        }
        let mut g = self.state.acquire();
        self.fence(&mut g)?;
        if g.txn.take().is_none() {
            return Ok(());
        }
        g.vol.commit_group().map_err(fs_err)
    }

    /// The swap object of this volume. [`swap_extents_open`] reaches a served row's by its name.
    pub fn swap_extents(&'static self, sectors: u64) -> Result<SwapExtents, FsErr>
    where
        D: 'static,
    {
        Ok(SwapExtents { id: self.hold(sectors)?, host: self })
    }
}

/// Free blocks of one volume held for swap and written raw by the holder: the capability to that area.
/// The volume refuses a snapshot and a second hold while it lives. Dropping it releases the blocks.
pub struct SwapExtents {
    host: &'static dyn SwapHost,
    id: u64,
}

impl SwapExtents {
    /// The number of the disk its runs are sectors of ([`BlockDev::disk_start`]).
    pub fn disk(&self) -> Result<u32, FsErr> {
        self.host.disk()
    }

    /// The runs as sectors of that disk, ascending, adjacent runs joined. More than `out` holds is `NoSpace`.
    /// A device that is not a plain window onto the medium is `Unsupported`.
    pub fn runs(&self, out: &mut [SectorRun]) -> Result<usize, FsErr> {
        self.host.runs_of(self.id, out)
    }

    /// Free the blocks, once no write to them is in flight. Idempotent.
    pub fn release(&self) -> Result<(), FsErr> {
        self.host.release(self.id)
    }
}

impl Drop for SwapExtents {
    fn drop(&mut self) {
        let _ = self.release();
    }
}

trait SwapHost: Sync {
    fn disk(&self) -> Result<u32, FsErr>;
    fn hold(&self, sectors: u64) -> Result<u64, FsErr>;
    fn runs_of(&self, id: u64, out: &mut [SectorRun]) -> Result<usize, FsErr>;
    fn release(&self, id: u64) -> Result<(), FsErr>;
}

impl<D: BlockDev + Send> SwapHost for AzvolFs<D> {
    fn disk(&self) -> Result<u32, FsErr> {
        self.state.acquire().vol.device().disk_start().map(|(disk, _)| disk).ok_or(FsErr::Unsupported)
    }

    fn hold(&self, sectors: u64) -> Result<u64, FsErr> {
        if self.read_only {
            return Err(FsErr::Unsupported);
        }
        let mut g = self.state.acquire();
        if g.swap.is_some() {
            return Err(FsErr::Busy);
        }
        g.vol.swap_hold(sectors.div_ceil(BLOCK_SECTORS)).map_err(|e| match e {
            Error::Unsupported(_) => FsErr::Unsupported,
            e => fs_err(e),
        })?;
        g.swaps += 1;
        g.swap = Some(g.swaps);
        Ok(g.swaps)
    }

    fn runs_of(&self, id: u64, out: &mut [SectorRun]) -> Result<usize, FsErr> {
        let g = self.state.acquire();
        if g.swap != Some(id) {
            return Err(FsErr::Stale);
        }
        let mut n = 0;
        for &(first, count) in g.vol.swap_held() {
            let (_, lba) = g.vol.device().disk_sector(first).ok_or(FsErr::Unsupported)?;
            let sectors = u64::from(count) * BLOCK_SECTORS;
            if n > 0 && out[n - 1].lba + u64::from(out[n - 1].sectors) == lba {
                if let Ok(joined) = u32::try_from(u64::from(out[n - 1].sectors) + sectors) {
                    out[n - 1].sectors = joined;
                    continue;
                }
            }
            let slot = out.get_mut(n).ok_or(FsErr::NoSpace)?;
            *slot = SectorRun { lba, sectors: u32::try_from(sectors).map_err(|_| FsErr::Invalid)? };
            n += 1;
        }
        Ok(n)
    }

    fn release(&self, id: u64) -> Result<(), FsErr> {
        let mut g = self.state.acquire();
        if g.swap == Some(id) {
            g.vol.swap_release();
            g.swap = None;
        }
        Ok(())
    }
}

/// Served rows by name, for [`swap_extents_open`].
static SWAP_ROWS: SpinLock<Vec<(Vec<u8>, &'static dyn SwapHost)>> = SpinLock::new(Vec::new());

/// The swap object of the volume served for the topology row `row_name`: `sectors` rounded up to whole blocks, every block allocated.
/// `NotFound`: no such row is served. `Busy`: an object is held. `Unsupported`: the row is read-only or sealed. `NoSpace`.
pub fn swap_extents_open(row_name: &[u8], sectors: u64) -> Result<SwapExtents, FsErr> {
    let host = SWAP_ROWS.lock().iter().find(|(n, _)| n.as_slice() == row_name).map(|&(_, h)| h).ok_or(FsErr::NotFound)?;
    Ok(SwapExtents { id: host.hold(sectors)?, host })
}

/// One `[volume.NAME]` row, as the mount reads it.
#[derive(Clone, Copy, Debug)]
pub struct Row<'a> {
    pub name: &'a [u8],
    /// The partition's GPT GUID, as on the medium.
    pub partition: [u8; 16],
    pub mount: &'a [u8],
    pub read_only: bool,
    /// Blocks are sealed at rest. The mount needs the volume's key.
    pub aead: bool,
    /// Hash-tree root. The volume is served read-only, whatever `read_only` says.
    pub verity_root: Option<Hash>,
}

/// Why a row was not mounted. A protection this build cannot provide refuses the row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    /// Sealed, and no key: the board is not provisioned, or the caller gave none.
    NoKey,
    /// Sealed and hashed together. Neither check is defined over the other, so the row is refused.
    SealedAndHashed,
    /// The device is not the volume that root names.
    Verity(OpenError),
    /// A block the mount read did not hash. One failure refuses the row. Fallbacks do not paper over it.
    Tampered,
    NoDevice,
    /// Not a usable azvol volume. A blank partition is not formatted here.
    NotAzvol(VolumeKind),
    Engine(Error),
    /// Unclean-mount check found damage and Kconfig `FS_CHECK_FAILED` refuses the volume.
    CheckFailed(Damage),
    Vfs,
}

/// Problems the unclean-mount check cannot vouch for. Leaked blocks are not damage.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Damage {
    pub problems: u32,
    pub first: &'static str,
}

/// What to do when the check finds damage (Kconfig `FS_CHECK_FAILED`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OnDamage {
    ReadOnly,
    Refuse,
}

impl OnDamage {
    /// The choice this build's Kconfig made.
    pub const CONFIGURED: OnDamage = if azos_limits::FS_CHECK_FAILED_REFUSE { OnDamage::Refuse } else { OnDamage::ReadOnly };
}

/// No clean flag: a committed tree is whole. Unclean means the free-space map was rebuilt or a superblock copy failed.
pub fn unclean(r: &MountReport) -> bool {
    r.bitmap_rebuilt || !r.other_valid
}

/// Problems in `rep` except leaked blocks, which only cost space.
pub fn damage(rep: &CheckReport) -> Option<Damage> {
    if cfg!(feature = "azvol-check-never-fails-canary") {
        return None;
    }
    let mut hurt = rep.problems.iter().filter(|p| p.what != LEAKED);
    let first = hurt.next()?.what;
    Some(Damage { problems: 1 + hurt.count() as u32, first })
}

/// Text `Volume::check` uses for a leaked block.
const LEAKED: &str = "block marked used but named by nothing";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Mounted(MountReport),
    /// Mounted read-only after the unclean-mount check found damage.
    MountedReadOnly(MountReport, Damage),
    Refused(Why),
}

/// Mount an azvol partition. Not served yet. A `key` mounts it sealed: a plain volume is `Unsupported` and a wrong key is `WrongKey` before any data is read.
/// An unclean volume is checked, no scrub. Damage follows `on_damage`. A check that cannot run refuses the mount.
pub fn open_plain<D: BlockDev + Send>(
    mut dev: D,
    read_only: bool,
    env: &'static dyn Env,
    key: Option<&VolumeKey>,
    on_damage: OnDamage,
) -> Result<AzvolFs<D>, Why> {
    let kind = probe_volume(&mut |blk, buf| dev.read_blocks(blk, buf).is_ok());
    if !matches!(kind, VolumeKind::Azvol { .. }) {
        return Err(Why::NotAzvol(kind));
    }
    let mut vol = match key {
        Some(k) => Volume::mount_sealed(dev, k),
        None => Volume::mount(dev),
    }
    .map_err(Why::Engine)?;
    let mut found = None;
    if unclean(&vol.report()) && !cfg!(feature = "azvol-unclean-unchecked-canary") {
        // Nothing is pending after a mount, so the check's commit writes nothing, including on a read-only device.
        found = damage(&vol.check(false).map_err(Why::Engine)?);
    }
    let read_only = match (found, on_damage) {
        (Some(d), OnDamage::Refuse) => return Err(Why::CheckFailed(d)),
        (Some(_), OnDamage::ReadOnly) => true,
        (None, _) => read_only,
    };
    let mut fs = AzvolFs::new(vol, read_only, env);
    fs.damage = found;
    Ok(fs)
}

/// Counts verity failures the engine would report as I/O. A fallback must not mount a tampered volume.
pub struct Watch {
    env: &'static dyn Env,
    seen: Arc<AtomicU64>,
}

impl Record for Watch {
    fn tampered(&self, t: &Tamper) {
        self.seen.fetch_add(1, Ordering::Relaxed);
        self.env.tampered(t);
    }
}

/// [`open_plain`] through the hash tree `root` names. Read-only. A block that fails during the mount is [`Why::Tampered`].
pub fn open_verity<D: BlockDev + Send>(
    dev: D,
    root: &Hash,
    env: &'static dyn Env,
) -> Result<AzvolFs<VerityDev<D, Watch>>, Why> {
    let seen = Arc::new(AtomicU64::new(0));
    let checked = VerityDev::open(dev, root, Watch { env, seen: seen.clone() }).map_err(Why::Verity)?;
    let opened = open_plain(checked, true, env, None, OnDamage::CONFIGURED);
    if seen.load(Ordering::Relaxed) != 0 {
        return Err(Why::Tampered);
    }
    opened
}

/// Serve `fs` at the row's mount point for the rest of boot. A volume is not unmounted yet.
fn serve<D: BlockDev + Send + 'static>(fs: AzvolFs<D>, row: &Row<'_>) -> Result<Outcome, Why> {
    let outcome = match fs.damage() {
        Some(d) => Outcome::MountedReadOnly(fs.report(), d),
        None => Outcome::Mounted(fs.report()),
    };
    let fs: &'static AzvolFs<D> = Box::leak(Box::new(fs));
    crate::vfs::vfs_mount_fs(row.mount, fs).map_err(|()| Why::Vfs)?;
    let host: &'static dyn SwapHost = fs;
    SWAP_ROWS.lock().push((row.name.to_vec(), host));
    Ok(outcome)
}

/// Mount the row, through its hash tree when it has a `verity_root`.
/// A sealed row needs `key` ([`Why::NoKey`]). A key for an unsealed row is ignored.
pub fn mount_volume<D: BlockDev + Send + 'static>(
    dev: D,
    row: &Row<'_>,
    env: &'static dyn Env,
    key: Option<&VolumeKey>,
) -> Result<Outcome, Why> {
    if row.aead && row.verity_root.is_some() {
        return Err(Why::SealedAndHashed);
    }
    if row.aead && key.is_none() {
        return Err(Why::NoKey);
    }
    let key = key.filter(|_| row.aead);
    match &row.verity_root {
        Some(root) => serve(open_verity(dev, root, env)?, row),
        None => serve(open_plain(dev, row.read_only, env, key, OnDamage::CONFIGURED)?, row),
    }
}

/// Mount every row. `open` is the device of the partition with a GPT GUID. `key` is a sealed volume's key, or none.
/// One row failing leaves the others mounted.
pub fn mount_rows<'a, D: BlockDev + Send + 'static>(
    rows: impl IntoIterator<Item = Row<'a>>,
    open: &mut dyn FnMut(&[u8; 16]) -> Option<D>,
    key: &mut dyn FnMut(&Row<'a>) -> Option<VolumeKey>,
    env: &'static dyn Env,
    done: &mut dyn FnMut(&Row<'a>, Outcome),
) {
    for row in rows {
        let key = if row.aead { key(&row) } else { None };
        let outcome = if row.aead && row.verity_root.is_some() {
            Outcome::Refused(Why::SealedAndHashed)
        } else if row.aead && key.is_none() {
            Outcome::Refused(Why::NoKey)
        } else {
            match open(&row.partition) {
                None => Outcome::Refused(Why::NoDevice),
                Some(dev) => mount_volume(dev, &row, env, key.as_ref()).unwrap_or_else(Outcome::Refused),
            }
        };
        done(&row, outcome);
    }
}

fn file_stat(st: &super::azvol::Stat) -> FileStat {
    let is_dir = st.kind == Kind::Dir;
    let secs = |ns: u64| ns / 1_000_000_000;
    FileStat {
        size: if is_dir { 0 } else { st.size },
        is_dir,
        cookie: 0,
        mode: (if is_dir { S_IFDIR } else { S_IFREG }) | (st.mode as u32 & 0o7777),
        uid: 0,
        gid: 0,
        nlink: 1,
        atime: secs(st.mtime_ns),
        mtime: secs(st.mtime_ns),
        ctime: secs(st.ctime_ns),
    }
}

impl<D: BlockDev + Send> FileSystem for AzvolFs<D> {
    fn fs_type(&self) -> u32 {
        FS_TYPE_AZVOL
    }

    fn follows_links(&self) -> bool {
        false
    }

    /// Already mounted: [`AzvolFs::new`] takes a mounted volume.
    fn mount(&self) -> Result<(), FsErr> {
        Ok(())
    }

    fn sync(&self) -> Result<(), FsErr> {
        self.commit().map_err(|_| FsErr::Io)
    }

    fn key_for(&self, name: &[u8]) -> Option<InodeKey> {
        if !path_ok(name) {
            return None;
        }
        let mut bytes = [0u8; INODE_KEY_LEN];
        bytes[..name.len()].copy_from_slice(name);
        Some(InodeKey { bytes })
    }

    fn stat(&self, key: &InodeKey) -> Result<FileStat, FsErr> {
        self.look(|v| {
            let ino = ino_of(v, key)?;
            Ok(v.stat(ino)?)
        })
        .map(|st| file_stat(&st))
        .map_err(|e| if matches!(e, FsErr::Stale | FsErr::Io) { e } else { FsErr::NotFound })
    }

    fn handle_key(&self, key: &InodeKey) -> Result<InodeKey, FsErr> {
        if cfg!(feature = "azvol-handle-path-canary") {
            return Ok(*key);
        }
        self.look(|v| {
            let ino = ino_of(v, key)?;
            Ok(inode_key(ino, v.igen(ino)?))
        })
    }

    fn read_all(&self, key: &InodeKey, st: &FileStat, dst: &mut [u8]) -> Result<usize, FsErr> {
        let n = (st.size as usize).min(dst.len());
        self.read_at(key, 0, &mut dst[..n])
    }

    fn write_all(&self, key: &InodeKey, src: &[u8]) -> Result<(), FsErr> {
        let p = key_path(key);
        let (parent, name) = split(p);
        self.change(|v| {
            let dir = v.lookup_path(parent)?;
            let ino = match v.lookup(dir, name) {
                Ok(e) => e.ino,
                Err(Error::NotFound) => v.create(dir, name, Kind::File, 0o644)?,
                Err(e) => return Err(e.into()),
            };
            v.truncate(ino, 0)?;
            if v.write(ino, 0, src)? != src.len() {
                return Err(FsErr::NoSpace);
            }
            Ok(())
        })
        .map_err(|_| FsErr::Io)
    }

    fn unlink(&self, key: &InodeKey) -> Result<(), FsErr> {
        let (parent, name) = split(key_path(key));
        self.change(|v| {
            let dir = v.lookup_path(parent)?;
            if v.lookup(dir, name)?.kind == Kind::Dir {
                return Err(FsErr::IsDir);
            }
            Ok(v.unlink(dir, name)?)
        })
        .map_err(|_| FsErr::Io)
    }

    fn read_at(&self, key: &InodeKey, offset: u64, dst: &mut [u8]) -> Result<usize, FsErr> {
        let r = self.look(|v| {
            let ino = ino_of(v, key)?;
            Ok(v.read(ino, offset, dst)?)
        });
        if cfg!(feature = "azvol-read-eof-canary") {
            return r.or(Ok(0));
        }
        r
    }

    fn read_before_error(&self, key: &InodeKey, offset: u64, dst: &mut [u8]) -> Result<usize, FsErr> {
        crate::vfs::read_by_halves(offset, dst, BLOCK_SIZE, |at, part| self.read_at(key, at, part))
    }

    fn write_at(&self, key: &InodeKey, offset: u64, src: &[u8]) -> Result<usize, FsErr> {
        self.change_file(Some(key), |v, ino| Ok(v.write(ino, offset, src)?))
    }

    fn write_inside(&self, key: &InodeKey, offset: u64, src: &[u8]) -> Result<usize, FsErr> {
        self.change_file(Some(key), |v, ino| {
            let fits = src.len().min(v.stat(ino)?.size.saturating_sub(offset).min(usize::MAX as u64) as usize);
            let n = if fits == 0 { 0 } else { v.write(ino, offset, &src[..fits])? };
            Ok(if n == fits { src.len() } else { n })
        })
    }

    fn streaming(&self) -> bool {
        true
    }

    fn create(&self, key: &InodeKey) -> Result<(), FsErr> {
        self.make_file(key, false)
    }

    fn create_new(&self, key: &InodeKey) -> Result<(), FsErr> {
        self.make_file(key, true)
    }

    fn truncate(&self, key: &InodeKey, len: u64) -> Result<(), FsErr> {
        self.change_file(Some(key), |v, ino| Ok(v.truncate(ino, len)?))
    }

    /// Swap file. `len` is whole blocks. Grown blocks are real checksummed blocks, not holes. The tail is cut to shrink.
    /// Committed either way: the reclaim task never exits, and an open transaction would `Busy` every other writer.
    fn swap_resize(&self, key: &InodeKey, len: u64) -> Result<(), FsErr> {
        // Whole blocks. Cutting inside one rewrites it, because copy on write moves it.
        if len % BLOCK_SIZE as u64 != 0 {
            return Err(FsErr::Invalid);
        }
        let zeros = [0u8; BLOCK_SIZE];
        let r = self.change_file(Some(key), |v, ino| {
            let size = v.stat(ino)?.size;
            if len > size {
                let mut at = size;
                while at < len {
                    let n = ((len - at) as usize).min(BLOCK_SIZE);
                    if v.write(ino, at, &zeros[..n])? != n {
                        return Err(FsErr::NoSpace);
                    }
                    at += n as u64;
                }
                Ok(())
            } else if len < size {
                Ok(v.truncate(ino, len)?)
            } else {
                Ok(())
            }
        });
        let c = self.commit();
        r.and(c)
    }

    /// The file's block runs as medium sectors. A device that is not a plain window onto the medium is `Unsupported`.
    fn swap_runs(&self, key: &InodeKey, len: u64, out: &mut [SectorRun]) -> Result<usize, FsErr> {
        let mut g = self.state.acquire();
        let v = &mut g.vol;
        let ino = ino_of(v, key)?;
        if len > v.stat(ino).map_err(fs_err)?.size {
            return Err(FsErr::Invalid);
        }
        let mut blocks = vec![(0u64, 0u64); out.len()];
        let n = v.file_runs(ino, len, &mut blocks).map_err(fs_err)?;
        for (o, &(first, count)) in out.iter_mut().zip(&blocks[..n]) {
            let lba = v.device().raw_sector(first).ok_or(FsErr::Unsupported)?;
            let sectors = count.checked_mul(BLOCK_SECTORS).and_then(|c| u32::try_from(c).ok());
            *o = SectorRun { lba, sectors: sectors.ok_or(FsErr::Invalid)? };
        }
        Ok(n)
    }

    /// Commit the volume. The transaction is the volume, so there is no per-file durability.
    fn fsync(&self, _key: &InodeKey) -> Result<(), FsErr> {
        self.commit()
    }

    fn mkdir(&self, name: &[u8]) -> Result<(), FsErr> {
        if !path_ok(name) {
            return Err(FsErr::Invalid);
        }
        let (parent, leaf) = split(name);
        self.change(|v| {
            let dir = v.lookup_path(parent)?;
            Ok(v.create(dir, leaf, Kind::Dir, 0o755).map(|_| ())?)
        })
    }

    fn rmdir(&self, name: &[u8]) -> Result<(), FsErr> {
        if !path_ok(name) {
            return Err(FsErr::Invalid);
        }
        let (parent, leaf) = split(name);
        self.change(|v| {
            let dir = v.lookup_path(parent)?;
            if v.lookup(dir, leaf)?.kind != Kind::Dir {
                return Err(FsErr::NotDir);
            }
            Ok(v.unlink(dir, leaf)?)
        })
    }

    /// Keeps the time of the last change, in nanoseconds, and none of the last use.
    fn set_times(&self, key: &InodeKey, _: Option<u64>, mtime: Option<u64>) -> Result<(), FsErr> {
        self.change_file(Some(key), |v, ino| match mtime {
            Some(ns) => Ok(v.set_mtime(ino, ns)?),
            None => Ok(()),
        })
    }

    /// Atomic rename of the same inode, so an open descriptor follows it. An existing file is replaced and its descriptors go stale.
    /// Earlier changes commit first. Another live transaction is `Busy`. A directory cannot move under itself, and only an empty directory replaces a directory.
    fn rename(&self, from: &[u8], to: &[u8]) -> Result<(), FsErr> {
        self.rename_as(from, to, RenameMode::Replace)
    }

    fn rename_as(&self, from: &[u8], to: &[u8], mode: RenameMode) -> Result<(), FsErr> {
        if !path_ok(from) || !path_ok(to) {
            return Err(FsErr::Invalid);
        }
        if self.read_only {
            return Err(FsErr::ReadOnly);
        }
        if from == to && mode != RenameMode::NoReplace {
            return Ok(());
        }
        let mut g = self.state.acquire();
        self.fence(&mut g)?;
        if g.txn.take().is_some() {
            g.vol.commit_group().map_err(fs_err)?;
        }
        g.vol.set_time_ns(self.env.now_ns());
        let v = &mut g.vol;
        v.begin_group().map_err(fs_err)?;
        let (fp, fname) = split(from);
        let (tp, tname) = split(to);
        let r = (|| {
            let sdir = v.lookup_path(fp)?;
            let ddir = v.lookup_path(tp)?;
            match mode {
                RenameMode::Exchange => return v.exchange(sdir, fname, ddir, tname),
                RenameMode::NoReplace => {
                    v.lookup(sdir, fname)?;
                    match v.lookup(ddir, tname) {
                        Ok(_) => return Err(Error::Exists),
                        Err(Error::NotFound) => {}
                        Err(e) => return Err(e),
                    }
                }
                RenameMode::Replace => {}
            }
            v.rename(sdir, fname, ddir, tname)
        })();
        match r {
            Ok(()) => v.commit_group().map_err(fs_err),
            Err(e) => {
                let _ = v.abort_group();
                Err(fs_err(e))
            }
        }
    }

    fn statfs(&self) -> Result<StatFs, FsErr> {
        let s = self.state.acquire().vol.statfs();
        Ok(StatFs {
            fs_type: FS_TYPE_AZVOL,
            block_size: BLOCK_SIZE as u32,
            blocks: s.blocks_total,
            blocks_free: s.blocks_total.saturating_sub(s.blocks_used),
            // The inode table grows with the files, so there is no fixed count.
            files: 0,
            files_free: 0,
            name_max: NAME_MAX as u32,
        })
    }

    /// `Volume::check` under the claim. `Busy` while any transaction is open, because the check commits and only the owner may.
    /// With nothing open the commit writes nothing.
    fn check(&self, scrub: bool) -> Result<FsCheck, FsErr> {
        let mut g = self.state.acquire();
        if g.txn.is_some() {
            return Err(FsErr::Busy);
        }
        let rep = g.vol.check(scrub).map_err(fs_err)?;
        let leaked = rep.problems.iter().filter(|p| p.what == LEAKED).count() as u64;
        Ok(FsCheck {
            problems: damage(&rep).map_or(0, |d| d.problems),
            leaked,
            mismatched: 0,
            items: rep.inodes,
            scrubbed: rep.blocks_scrubbed,
            complete: true,
            read_only: self.damage.is_some(),
        })
    }

    /// Cookie is the byte of the directory file after the entry's record. A record never moves.
    fn readdir_each(&self, dir: &[u8], cookie: u64, each: DirEach<'_>) -> Result<bool, FsErr> {
        let mut g = self.state.acquire();
        let v = &mut g.vol;
        let d = v.lookup_path(dir).map_err(fs_err)?;
        let mut at = cookie;
        let mut ent = DirEnt::new();
        loop {
            let (list, end) = v.readdir_from(d, at, READDIR_CHUNK).map_err(fs_err)?;
            for (e, next) in &list {
                let is_dir = e.kind == Kind::Dir;
                let size = if is_dir { 0 } else { v.stat(e.ino).map_err(fs_err)?.size };
                at = *next;
                // A name the VFS cannot carry is skipped. The walk is not an error.
                if ent.set(&e.name, is_dir, size) && !each(&ent, at) {
                    return Ok(false);
                }
            }
            if end { return Ok(true); }
        }
    }
}
