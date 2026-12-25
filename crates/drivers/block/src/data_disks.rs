// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Disks that are not the boot disk. Each has a request queue of its own, so one that stops answering holds up nobody else, and its partitions are named in [`crate::registry`].

use crate::install::{self, Blank, Erase, Why};
use crate::own_erase::{self, Own};
use crate::queue::{Bound, ReqQueue};
use crate::registry::{self, Disk, DATA_DISKS};
use azos_devif::block::{BlockRequest, OWNER_KERNEL};
use azos_drv_api::block::{BlockError, HwQueue};
use azos_drv_api::block::DiskName;
use azos_drv_api::partition::{parse, GuidText, PartError, Scheme, Table, SECTOR};
use azos_sync::SpinLock;

/// A place for a disk. A disk that is gone keeps it until the last request to it is collected.
#[derive(Clone, Copy)]
struct Place {
    dev: Option<Bound>,
    gone: bool,
    /// How many disks the place has had: which one a kernel-held [`Life`] is of.
    lives: u32,
    /// Which disk it says it is, for [`crate::install`]. Asked only in a build with it.
    name: Option<DiskName>,
    /// Something is written on it.
    used: bool,
    /// The kernel has a volume or its swap on it.
    held: bool,
    /// It is being erased: no volume and no swap comes to be on it meanwhile.
    erasing: bool,
}

const EMPTY: Place = Place { dev: None, gone: false, lives: 0, name: None, used: false, held: false, erasing: false };

/// One disk in one place. Another disk in the same place is not it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Life {
    n: u8,
    life: u32,
}

impl Life {
    pub(crate) fn disk(self) -> Disk {
        Disk::Data(self.n)
    }

    /// Of this disk alone, and never the boot disk's: a place counts its disks from 1.
    pub(crate) fn number(self) -> u32 {
        self.life.wrapping_mul(DATA_DISKS as u32).wrapping_add(self.n as u32)
    }
}

static PLACES: SpinLock<[Place; DATA_DISKS]> = SpinLock::new([EMPTY; DATA_DISKS]);
static QUEUES: [ReqQueue; DATA_DISKS] = [const { ReqQueue::new() }; DATA_DISKS];

/// The queue of place `n`. Canary `data-disk-shared-queue-canary`: one for all.
fn queue(n: usize) -> &'static ReqQueue {
    &QUEUES[if cfg!(feature = "data-disk-shared-queue-canary") { 0 } else { n }]
}

fn free(p: &Place, q: &ReqQueue) -> bool {
    p.dev.is_none() || (p.gone && q.idle())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddError {
    /// Every place is taken.
    Full,
    Table(PartError),
    /// No partition with a GUID: nobody could be granted anything on it.
    Nameless,
}

/// The device and the queue of data disk `n`. `None` once it is gone.
pub(crate) fn at(n: u8) -> Option<(&'static dyn HwQueue, &'static ReqQueue)> {
    let p = PLACES.lock().get(n as usize).copied()?;
    if p.gone { None } else { Some((p.dev?.device(), queue(n as usize))) }
}

/// The disk in place `n` now.
pub(crate) fn life(n: u8) -> Option<Life> {
    let p = PLACES.lock().get(n as usize).copied()?;
    p.dev.filter(|_| !p.gone).map(|_| Life { n, life: p.lives })
}

/// [`life`] for a volume or swap: the disk is not erased under it, and one that is being erased has none.
/// Canary `install-erase-mounted-canary`: it has.
pub(crate) fn hold(n: u8) -> Option<Life> {
    let mut places = PLACES.lock();
    let p = places.get_mut(n as usize).filter(|p| p.dev.is_some() && !p.gone)?;
    if p.erasing && !cfg!(feature = "install-erase-mounted-canary") {
        return None;
    }
    p.held = true;
    Some(Life { n, life: p.lives })
}

/// Take the disk of `l` to erase it, unless the kernel has something on it. [`erase`] gives it back.
fn take_to_erase(l: Life) -> bool {
    let mut places = PLACES.lock();
    let p = &mut places[l.n as usize];
    let ok = p.dev.is_some() && !p.gone && p.lives == l.life && !p.held && !p.erasing;
    p.erasing |= ok;
    ok
}

pub(crate) fn held(l: Life) -> bool {
    PLACES.lock()[l.n as usize].held
}

/// [`at`] while the disk is still the one `l` was taken of. Canary `data-disk-any-life-canary`: whichever is there.
pub(crate) fn of(l: Life) -> Option<(&'static dyn HwQueue, &'static ReqQueue)> {
    if life(l.n) == Some(l) || cfg!(feature = "data-disk-any-life-canary") { at(l.n) } else { None }
}

/// [`at`] for a request already queued, which has to be collected whatever became of the disk.
pub(crate) fn even_gone(n: u8) -> Option<(&'static dyn HwQueue, &'static ReqQueue)> {
    let p = PLACES.lock().get(n as usize).copied()?;
    Some((p.dev?.device(), queue(n as usize)))
}

/// Is there a place for one more?
pub fn room() -> bool {
    PLACES.lock().iter().enumerate().any(|(n, p)| free(p, queue(n)))
}

/// Drive `dev` as a data disk and name its partitions. On `Err` the caller still has the device.
pub fn add(dev: Bound) -> Result<(), AddError> {
    let n = {
        let mut places = PLACES.lock();
        let n = (0..DATA_DISKS).find(|&n| free(&places[n], queue(n))).ok_or(AddError::Full)?;
        places[n] = Place { dev: Some(dev), lives: places[n].lives.wrapping_add(1), ..EMPTY };
        n
    };
    let (hw, q) = (dev.device(), queue(n));
    q.reopen();
    // It does not read meanwhile, and what it held is lost.
    let unfinished = own_erase::unfinished(hw);
    let table = if unfinished { Err(PartError::Io) } else { table_of(hw, q) };
    // Before the names: with one out the queue has users, and the device is asked on it.
    let name = if install::ON { hw.name() } else { None };
    let named = table.as_ref().map_or(0, |t| registry::publish(Disk::Data(n as u8), t));
    let used = !matches!(&table, Ok(t) if t.scheme == Scheme::None) || !install::ON || !empty(hw, q);
    if named != 0 || (name.is_some() && (unfinished || table != Err(PartError::Io))) {
        let mut places = PLACES.lock();
        (places[n].name, places[n].used) = (name, used);
    }
    match (&table, name) {
        (Ok(t), _) if named != 0 => {
            azos_records::kprintln!("[DISK] data disk {}: {} partition(s) known by GUID", GuidText(&t.disk), named);
            return Ok(());
        }
        (_, Some(name)) if unfinished || table != Err(PartError::Io) => {
            let what = if unfinished { "an erase that has not ended" } else if used { "data with no name" } else { "nothing is written" };
            azos_records::kprintln!("[DISK] {what} on {}, {}: for an installer alone", name.path, name.id);
            return Ok(());
        }
        _ => {}
    }
    PLACES.lock()[n].dev = None;
    Err(table.map_or_else(AddError::Table, |_| AddError::Nameless))
}

fn table_of(hw: &dyn HwQueue, q: &ReqQueue) -> Result<Table, PartError> {
    let caps = hw.caps();
    parse(caps.sectors, caps.block_shift, &mut |lba, buf: &mut [u8; SECTOR]| q.read(hw, OWNER_KERNEL, lba, 1, buf).map_err(|_| ()))
}

/// Sectors read or written at a time over the edges.
const EDGE_RUN: u64 = 64;

/// The first MiB and the last 34 blocks, where every table and the head of most file systems are. `None` for a disk too small to have both.
fn edges(hw: &dyn HwQueue) -> Option<[(u64, u64); 2]> {
    const HEAD: u64 = 2048;
    let caps = hw.caps();
    let tail = 34u64 << (caps.block_shift - azos_drv_api::block::SECTOR_SHIFT);
    (caps.sectors >= HEAD + tail).then_some([(0, HEAD), (caps.sectors - tail, caps.sectors)])
}

/// Do the [`edges`] hold only zeros? A read that fails says no.
/// Canary `install-any-disk-canary`: whatever is written there.
fn empty(hw: &dyn HwQueue, q: &ReqQueue) -> bool {
    let mut buf = alloc::vec![0u8; EDGE_RUN as usize * SECTOR];
    let zero = edges(hw).is_some_and(|parts| {
        parts.into_iter().all(|(from, end)| {
            (from..end).step_by(EDGE_RUN as usize).all(|lba| {
                let n = (end - lba).min(EDGE_RUN);
                let run = &mut buf[..n as usize * SECTOR];
                q.read(hw, OWNER_KERNEL, lba, n as u32, run).is_ok() && run.iter().all(|&b| b == 0)
            })
        })
    });
    zero || cfg!(feature = "install-any-disk-canary")
}

/// The disks that say which they are.
pub(crate) fn offered() -> impl Iterator<Item = (Life, Blank)> {
    let places = *PLACES.lock();
    (0..DATA_DISKS as u8).filter_map(move |n| {
        let p = places[n as usize];
        let (dev, name) = (p.dev.filter(|_| !p.gone)?, p.name?);
        let caps = dev.device().caps();
        Some((Life { n, life: p.lives }, Blank { name, sectors: caps.sectors, block_shift: caps.block_shift, used: p.used, opens: false, question: 0 }))
    })
}

/// Look again. One that is not blank any more is a used disk.
pub(crate) fn still_blank(l: Life) -> bool {
    let blank = of(l).is_some_and(|(hw, q)| empty(hw, q));
    PLACES.lock()[l.n as usize].used |= !blank;
    blank
}

pub(crate) enum Step {
    /// The disk is still at it: parts of 65536.
    Running(u16),
    Over(Erase),
}

/// One turn of erasing a disk, the `first` or a later one. Its partitions end, and every capability to them. The disk erases itself when it can;
/// then, and also when that failed, zeros go over where every table and the head of most file systems are, so that nothing is found again by name.
/// [`Erase::Failed`]: a volume of the kernel is on it, or it is not blank afterwards.
pub(crate) fn erase(l: Life, first: bool) -> Step {
    if first && !take_to_erase(l) {
        return Step::Over(Erase::Failed);
    }
    let how = of(l).map_or(Ok(Erase::Failed), |(hw, q)| {
        let own = if first {
            registry::withdraw(l.disk());
            own_erase::begin(hw, q)
        } else {
            own_erase::go_on(hw, q)
        };
        let how = match own {
            Own::Running(part) => return Err(part),
            Own::Never => Erase::Edges,
            Own::Unproven => Erase::EdgesOnly,
            Own::Proven => Erase::Whole,
        };
        Ok(if wipe(hw, q) { how } else { Erase::Failed })
    });
    match how {
        Err(part) => Step::Running(part),
        Ok(how) => {
            over(l, how == Erase::Failed);
            Step::Over(how)
        }
    }
}

/// Whoever had the disk erased is gone. A disk that erases itself goes on, and is a used one: whoever asks for the same again waits for its end.
pub(crate) fn leave(l: Life) {
    over(l, true);
}

fn over(l: Life, used: bool) {
    own_erase::forget();
    // Another disk may have the place by now.
    if let Some(p) = PLACES.lock().get_mut(l.n as usize).filter(|p| p.lives == l.life) {
        (p.used, p.erasing) = (used, false);
    }
}

fn wipe(hw: &dyn HwQueue, q: &ReqQueue) -> bool {
    let zeros = alloc::vec![0u8; EDGE_RUN as usize * SECTOR];
    let wiped = edges(hw).is_some_and(|parts| {
        parts.into_iter().all(|(from, end)| {
            (from..end).step_by(EDGE_RUN as usize).all(|lba| {
                let n = (end - lba).min(EDGE_RUN);
                q.write(hw, OWNER_KERNEL, lba, n as u32, 0, &zeros[..n as usize * SECTOR]).is_ok()
            })
        })
    });
    wiped && durable(hw, q) && empty(hw, q)
}

fn durable(hw: &dyn HwQueue, q: &ReqQueue) -> bool {
    matches!(q.flush(hw, OWNER_KERNEL).map_err(BlockError::from), Ok(()) | Err(BlockError::Unsupported))
}

/// Read the table of a disk that was blank, once what was written is durable, and name its partitions. With an `Err` nothing changed.
pub(crate) fn name_again(l: Life) -> Result<usize, Why> {
    let (hw, q) = of(l).ok_or(Why::Closed)?;
    if !durable(hw, q) {
        return Err(Why::Lost);
    }
    let t = table_of(hw, q).map_err(|_| Why::Table)?;
    if registry::has_twin(&t) {
        return Err(Why::Twin);
    }
    let named = registry::publish(l.disk(), &t);
    if named == 0 {
        return Err(Why::Table);
    }
    PLACES.lock()[l.n as usize].used = true;
    azos_records::kprintln!("[DISK] data disk {}: {} partition(s) known by GUID", GuidText(&t.disk), named);
    Ok(named)
}

/// The disk is gone, taken out or latched dead: its names go, every capability to them ends, and what waits in its queue fails.
pub fn gone(disk: Disk) {
    let Disk::Data(n) = disk else { return };
    let was = {
        let mut places = PLACES.lock();
        let Some(p) = places.get_mut(n as usize).filter(|p| p.dev.is_some()) else { return };
        core::mem::replace(&mut p.gone, true)
    };
    if was {
        return;
    }
    registry::withdraw(disk);
    queue(n as usize).close();
    azos_records::kerr!("[DISK] a data disk is gone: its partitions are closed to everyone who had them");
}

/// [`gone`] for the disk of `l`, unless another has its place by now.
pub(crate) fn ended(l: Life) {
    if life(l.n) == Some(l) {
        gone(Disk::Data(l.n));
    }
}

/// The data disk behind `dev`, while it is there.
pub fn disk_of(dev: Bound) -> Option<Disk> {
    let n = PLACES.lock().iter().position(|p| !p.gone && p.dev.is_some_and(|d| d.same(dev)))?;
    Some(Disk::Data(n as u8))
}

/// [`gone`] for the disk behind `dev`: an unbind.
pub fn device_gone(dev: Bound) {
    if let Some(disk) = disk_of(dev) {
        gone(disk);
    }
}

/// Flush every data disk, for an orderly power-off, all side by side: one that does not answer takes no time from the others. `false` when one failed.
pub fn flush_all() -> bool {
    let disks: [_; DATA_DISKS] = core::array::from_fn(|n| at(n as u8));
    disks.iter().flatten().for_each(|(hw, _)| hw.last_call());
    // SAFETY: a flush has no buffer.
    let asked = disks.map(|d| d.map(|(hw, q)| (hw, q, unsafe { q.submit(hw, &BlockRequest::flush(OWNER_KERNEL), core::ptr::null_mut()) })));
    asked.into_iter().flatten().fold(true, |ok, (hw, q, t)| {
        let r = t.map_err(BlockError::from).and_then(|t| q.wait(hw, t).result());
        ok & matches!(r, Ok(()) | Err(BlockError::Unsupported))
    })
}
