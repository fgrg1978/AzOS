// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Swap over fixed extents of an azvol volume. The volume's mount hands the extents over as an object: blocks that are not copy-on-write, carry no checksum, and stay out of snapshots, scrub, defrag and free while the object is held. Nothing here names a path.
//! Attaching needs a [`Grant`], made by the boot code from a `[swap.NAME]` row of the topology that names the volume the object came from. Every extent is checked against the device and the volume's partition before the area is built. Every attach draws its own key.

use azos_sync::SpinLock;

use crate::swap::{Run, RunMap, SwapDev, SECTOR};

/// The medium the extents must lie in: the device, and inside it the volume's partition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bounds {
    pub device_sectors: u64,
    pub part_start: u64,
    pub part_sectors: u64,
}

/// What an azvol mount hands over.
pub trait Extents {
    /// The volume row of the topology the object belongs to.
    fn volume(&self) -> u8;
    /// The number of the disk the extents are sectors of. [`load`] refuses an area that writes another.
    fn disk(&self) -> u32;
    fn bounds(&self) -> Bounds;
    /// The extents in order, as sectors of that disk. More than `out.len()` runs is `Err`.
    fn runs(&self, out: &mut [Run]) -> Result<usize, ()>;
}

/// The swap authority a topology row grants: it names the volume whose extents may become swap. Made in the boot code from the row, nowhere else; it is not `Copy` and cannot be derived from another.
#[derive(Debug, PartialEq, Eq)]
pub struct Grant {
    volume: u8,
}

impl Grant {
    pub const fn for_volume(volume: u8) -> Grant {
        Grant { volume }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttachError {
    /// No grant, or one for another volume.
    NoAuthority,
    /// The object has no extents.
    Empty,
    /// More runs than the area holds.
    TooManyRuns,
    /// A run or the partition lies outside the device, or a run outside the partition.
    OutOfBounds,
    /// Two runs share a sector.
    Overlap,
    /// The area's block layer drives another disk than the one the extents lie on.
    OtherDisk,
    /// An area is attached already.
    Busy,
    /// No memory for the buffer a restore reads into when the pool and the area are full.
    NoMemory,
    /// The entropy pool gave no key.
    NoKey,
    /// Swap is not built in.
    Off,
}

/// What the block layer does for a run of the area. The sector is of the disk [`RunIo::disk`] names.
pub trait RunIo: Sync {
    /// The area changes length (a swap file); an area of fixed extents does not.
    const RESIZABLE: bool = false;

    /// The number of the disk it reads and writes. `None`: no disk yet.
    fn disk(&self) -> Option<u32>;

    fn write(&self, lba: u64, sectors: u32, buf: &[u8]) -> Result<(), ()>;
    fn read(&self, lba: u64, sectors: u32, buf: &mut [u8]) -> Result<(), ()>;
    fn discard(&self, lba: u64, sectors: u32) -> Result<(), ()>;

    /// Make the medium's side `sectors` long, `before` being the length now, then hand the runs that name it to `load`, which says whether they fit. Undoing a step that cannot be followed is this side's. No lock held.
    fn resize(&self, _before: u64, _sectors: u64, _load: &dyn Fn(&[Run]) -> bool) -> Result<(), ()> {
        Err(())
    }
}

/// An area made of runs: a request is cut along them. It changes length only when the medium's side says it can ([`RunIo::RESIZABLE`]).
pub struct RunsDev<const N: usize, I: RunIo> {
    map: SpinLock<RunMap<N>>,
    io: I,
}

impl<const N: usize, I: RunIo> RunsDev<N, I> {
    pub const fn new(io: I) -> Self {
        RunsDev { map: SpinLock::new(RunMap::new()), io }
    }

    /// Replace the runs. `false`: more than `N`, or an empty run.
    pub fn load(&self, runs: &[Run]) -> bool {
        self.map.lock().set_iter(runs.iter().copied())
    }

    pub fn clear(&self) {
        self.map.lock().set_iter(core::iter::empty());
    }

    pub fn sectors(&self) -> u64 {
        self.map.lock().sectors()
    }

    fn each(&self, sector: u64, count: u32, mut f: impl FnMut(u64, u32, u32) -> Result<(), ()>) -> Result<(), ()> {
        let mut done = 0u32;
        while done < count {
            let piece = self.map.lock().piece(sector + done as u64, count - done).ok_or(())?;
            f(piece.lba, piece.sectors, done)?;
            done += piece.sectors;
        }
        Ok(())
    }
}

impl<const N: usize, I: RunIo> SwapDev for RunsDev<N, I> {
    fn write(&self, sector: u64, buf: &[u8]) -> Result<(), ()> {
        self.each(sector, (buf.len() / SECTOR) as u32, |lba, n, done| {
            let at = done as usize * SECTOR;
            self.io.write(lba, n, &buf[at..at + n as usize * SECTOR])
        })
    }

    fn read(&self, sector: u64, buf: &mut [u8]) -> Result<(), ()> {
        self.each(sector, (buf.len() / SECTOR) as u32, |lba, n, done| {
            let at = done as usize * SECTOR;
            self.io.read(lba, n, &mut buf[at..at + n as usize * SECTOR])
        })
    }

    fn discard(&self, sector: u64, sectors: u32) -> Result<(), ()> {
        self.each(sector, sectors, |lba, n, _| self.io.discard(lba, n))
    }

    fn resizable(&self) -> bool {
        I::RESIZABLE
    }

    fn resize(&self, sectors: u64) -> Result<(), ()> {
        self.io.resize(self.sectors(), sectors, &|runs| self.load(runs))
    }
}

/// The runs inside the device and the partition, none empty, none sharing a sector.
pub fn validate(runs: &[Run], b: &Bounds) -> Result<u64, AttachError> {
    let part_end = b.part_start.checked_add(b.part_sectors).ok_or(AttachError::OutOfBounds)?;
    if part_end > b.device_sectors {
        return Err(AttachError::OutOfBounds);
    }
    if runs.is_empty() {
        return Err(AttachError::Empty);
    }
    let mut total = 0u64;
    for (i, r) in runs.iter().enumerate() {
        let end = r.lba.checked_add(r.sectors as u64).ok_or(AttachError::OutOfBounds)?;
        if r.sectors == 0 {
            return Err(AttachError::Empty);
        }
        let outside = r.lba < b.part_start || end > part_end;
        if outside && !cfg!(feature = "swap-extent-unchecked-canary") {
            return Err(AttachError::OutOfBounds);
        }
        if runs[..i].iter().any(|o| r.lba < o.lba + o.sectors as u64 && o.lba < end) {
            return Err(AttachError::Overlap);
        }
        total += r.sectors as u64;
    }
    Ok(total)
}

/// Check the grant and the extents and load them into `area`. The sectors the area has, whole.
pub fn load<const N: usize, I: RunIo>(grant: Option<&Grant>, ext: &dyn Extents, area: &RunsDev<N, I>) -> Result<u64, AttachError> {
    let granted = grant.is_some_and(|g| g.volume == ext.volume());
    if !granted && !cfg!(feature = "swap-path-attach-canary") {
        return Err(AttachError::NoAuthority);
    }
    if area.io.disk() != Some(ext.disk()) && !cfg!(feature = "swap-other-disk-canary") {
        return Err(AttachError::OtherDisk);
    }
    let mut runs = [Run { lba: 0, sectors: 0 }; N];
    let n = ext.runs(&mut runs).map_err(|()| AttachError::TooManyRuns)?;
    let sectors = validate(&runs[..n], &ext.bounds())?;
    if !area.load(&runs[..n]) {
        return Err(AttachError::TooManyRuns);
    }
    Ok(sectors)
}
