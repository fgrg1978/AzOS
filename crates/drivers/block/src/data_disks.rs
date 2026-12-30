// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Disks that are not the boot disk. Each has a request queue of its own, so one that stops answering holds up nobody else, and its partitions are named in [`crate::registry`].

use crate::install::{self, Blank, Erase, Shown, Why};
use crate::own_erase::{self, Own};
use crate::queue::{Bound, ReqQueue};
pub use crate::registry::Life;
use crate::registry::{self, Disk, DATA_DISKS};
use azos_devif::block::OWNER_KERNEL;
use azos_drv_api::block::{BlockError, HwQueue};
use azos_drv_api::block::DiskName;
use azos_drv_api::partition::{parse, GuidText, PartError, Scheme, Table, SECTOR};
use azos_sync::SpinLock;
use core::sync::atomic::{AtomicU32, Ordering};

/// A place for a disk. A disk that is gone keeps it until the last request to it is collected.
#[derive(Clone, Copy)]
struct Place {
    dev: Option<Bound>,
    gone: bool,
    /// How many disks the place has had: which one a [`Life`] is of.
    lives: u32,
    /// Which disk it says it is, for [`crate::install`]. Asked only in a build with it.
    name: Option<DiskName>,
    /// Something is written on it.
    used: bool,
    /// The kernel has a volume or its swap on it.
    held: bool,
    /// It is being erased: no volume and no swap comes to be on it meanwhile.
    erasing: bool,
    /// Why no person can be asked about the disk that came here last, until they were told ([`untold`]).
    #[cfg(feature = "repair-target")]
    untold: Option<install::Unasked>,
}

const EMPTY: Place = Place {
    dev: None,
    gone: false,
    lives: 0,
    name: None,
    used: false,
    held: false,
    erasing: false,
    #[cfg(feature = "repair-target")]
    untold: None,
};

static PLACES: SpinLock<[Place; DATA_DISKS]> = SpinLock::new([EMPTY; DATA_DISKS]);
static QUEUES: [ReqQueue; DATA_DISKS] = [const { ReqQueue::new() }; DATA_DISKS];
/// Who is at the disk of a place now ([`InUse`]).
static USERS: [AtomicU32; DATA_DISKS] = [const { AtomicU32::new(0) }; DATA_DISKS];

/// The queue of place `n`. Canary `data-disk-shared-queue-canary`: one for all.
pub(crate) fn queue(n: usize) -> &'static ReqQueue {
    &QUEUES[if cfg!(feature = "data-disk-shared-queue-canary") { 0 } else { n }]
}

fn free(p: &Place, n: usize) -> bool {
    p.dev.is_none() || (p.gone && queue(n).idle() && USERS[n].load(Ordering::Acquire) == 0)
}

/// Nothing is left to say of the disk that was at `p`.
#[cfg(feature = "repair-target")]
fn told(p: &Place) -> bool {
    p.untold.is_none()
}

#[cfg(not(feature = "repair-target"))]
fn told(_p: &Place) -> bool {
    true
}

/// A disk that came and that no person can be asked about, once. The place of one that nobody was told of is given away last.
#[cfg(feature = "repair-target")]
pub fn untold() -> Option<install::Unasked> {
    PLACES.lock().iter_mut().find_map(|p| p.untold.take())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddError {
    /// Every place is taken.
    Full,
    /// Every place is taken, one by a disk that is gone: it is free once the last request to that disk is collected.
    Held,
    Table(PartError),
    /// No partition with a GUID: nobody could be granted anything on it.
    Nameless,
}

impl core::fmt::Display for AddError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            AddError::Full => f.write_str("every place for a data disk is taken"),
            AddError::Held => f.write_str("a request to a disk that is gone was never collected"),
            AddError::Table(e) => write!(f, "its partition table cannot be used ({e:?})"),
            AddError::Nameless => f.write_str("no partition has a name"),
        }
    }
}

/// The device and the queue of a data disk. While it is held no other disk gets the place, so what is asked here after the disk is gone meets a closed queue.
pub(crate) struct InUse {
    pub hw: &'static dyn HwQueue,
    pub q: &'static ReqQueue,
    n: usize,
}

impl Drop for InUse {
    fn drop(&mut self) {
        USERS[self.n].fetch_sub(1, Ordering::Release);
    }
}

fn enter(n: usize, this: impl FnOnce(&Place) -> bool) -> Option<InUse> {
    // Counted under the lock the place is given away under.
    let places = PLACES.lock();
    let p = places.get(n).filter(|p| !p.gone)?;
    let hw = if this(p) { p.dev?.device() } else { return None };
    USERS[n].fetch_add(1, Ordering::Relaxed);
    Some(InUse { hw, q: queue(n), n })
}

/// Keep the disk of `l` for a volume or swap: it is not erased under it, and one that is being erased has none.
/// Canary `install-erase-mounted-canary`: it has.
pub(crate) fn hold(l: Life) -> Option<Life> {
    let mut places = PLACES.lock();
    let p = places.get_mut(l.n as usize).filter(|p| p.dev.is_some() && !p.gone && p.lives == l.life)?;
    if p.erasing && !cfg!(feature = "install-erase-mounted-canary") {
        return None;
    }
    p.held = true;
    Some(l)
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

/// The disk of `l`, while it is there. Canary `data-disk-any-life-canary`: whichever is there.
pub(crate) fn of(l: Life) -> Option<InUse> {
    enter(l.n as usize, |p| p.lives == l.life || cfg!(feature = "data-disk-any-life-canary"))
}

/// [`of`] for a request already queued, which has to be collected whatever became of the disk. Its place is nobody else's until then.
pub(crate) fn even_gone(l: Life) -> Option<(&'static dyn HwQueue, &'static ReqQueue)> {
    let p = PLACES.lock().get(l.n as usize).copied().filter(|p| p.lives == l.life)?;
    Some((p.dev?.device(), queue(l.n as usize)))
}

/// Is there a place for one more?
pub fn room() -> bool {
    PLACES.lock().iter().enumerate().any(|(n, p)| free(p, n))
}

/// Drive `dev` as a data disk and name its partitions. On `Err` the caller still has the device.
pub fn add(dev: Bound) -> Result<(), AddError> {
    let (n, l) = {
        let mut places = PLACES.lock();
        let free = |n: &usize| free(&places[*n], *n);
        let n = (0..DATA_DISKS).filter(free).find(|&n| told(&places[n])).or_else(|| (0..DATA_DISKS).find(free));
        let n = n.ok_or_else(|| if places.iter().any(|p| p.gone) { AddError::Held } else { AddError::Full })?;
        places[n] = Place { dev: Some(dev), lives: places[n].lives.wrapping_add(1), ..EMPTY };
        (n, Life { n: n as u8, life: places[n].lives })
    };
    let (hw, q) = (dev.device(), queue(n));
    q.reopen();
    // It does not read meanwhile, and what it held is lost.
    let unfinished = own_erase::unfinished(hw);
    let table = if unfinished { Err(PartError::Io) } else { table_of(hw, q, &|| false) };
    // Before the names: with one out the queue has users, and the device is asked on it.
    let name = if install::ASKS { hw.name() } else { None };
    // One nothing on it has a name of is an installer's alone.
    let nameless = name.filter(|_| install::ON);
    let named = table.as_ref().map_or(0, |t| registry::publish(Disk::Data(l), t));
    let used = !matches!(&table, Ok(t) if t.scheme == Scheme::None) || !install::ON || !empty(hw, q);
    let kept = named != 0 || (nameless.is_some() && (unfinished || table != Err(PartError::Io)));
    if kept {
        let mut places = PLACES.lock();
        (places[n].name, places[n].used) = (name, used);
    }
    #[cfg(feature = "repair-target")]
    if name.is_none() || !kept {
        use install::Unfit;
        let why = match &table {
            Err(e) => Unfit::of(*e),
            Ok(_) if named == 0 => Unfit::NoNames,
            Ok(_) => Unfit::NoSerial,
        };
        let untold = Some(install::Unasked { name, sectors: hw.caps().sectors, why });
        in_place(l, |p| p.untold = untold);
    }
    match (&table, nameless) {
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

/// [`add`], and on [`AddError::Held`] up to `looks` times more, each after a `nap`.
pub fn add_waiting(dev: Bound, looks: u32, mut nap: impl FnMut()) -> Result<(), AddError> {
    for _ in 0..looks {
        match add(dev) {
            Err(AddError::Held) => nap(),
            r => return r,
        }
    }
    add(dev)
}

/// Nothing more is read once `late` says so.
fn table_of(hw: &dyn HwQueue, q: &ReqQueue, late: &dyn Fn() -> bool) -> Result<Table, PartError> {
    let caps = hw.caps();
    parse(caps.sectors, caps.block_shift, &mut |lba, buf: &mut [u8; SECTOR]| {
        if late() { Err(()) } else { q.read(hw, OWNER_KERNEL, lba, 1, buf).map_err(|_| ()) }
    })
}

/// The first partition of the disk with a GUID that is not `taken` and a FAT32 volume on it, read before `late` says so.
#[cfg(feature = "repair-target")]
pub(crate) fn fat32_partition(l: Life, taken: impl Fn(&azos_drv_api::partition::Guid) -> bool, late: &dyn Fn() -> bool) -> Result<install::Part, install::Unfit> {
    use install::Unfit;
    let d = of(l).ok_or(Unfit::Gone)?;
    let t = table_of(d.hw, d.q, late).map_err(|e| if late() { Unfit::Slow } else { Unfit::of(e) })?;
    let mut why = Unfit::NoNames;
    let mut head = [0u8; SECTOR];
    for (p, guid) in t.parts[..t.count].iter().zip(t.guids).filter(|(_, guid)| *guid != [0; 16]) {
        if late() {
            return Err(Unfit::Slow);
        }
        if why == Unfit::NoNames {
            why = Unfit::NoSystem;
        }
        if taken(&guid) {
            continue;
        }
        match d.q.read(d.hw, OWNER_KERNEL, p.start, 1, &mut head) {
            Ok(()) if head[510..] == [0x55, 0xAA] && head[82..87] == *b"FAT32" => {
                return Ok(install::Part { guid, start: p.start, sectors: p.sectors });
            }
            Ok(()) => {}
            Err(_) => why = Unfit::Unread,
        }
    }
    Err(why)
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
    let blank = of(l).is_some_and(|d| empty(d.hw, d.q));
    in_place(l, |p| p.used |= !blank);
    blank
}

/// Change the place of `l`, unless another disk has it by now.
fn in_place(l: Life, change: impl FnOnce(&mut Place)) {
    if let Some(p) = PLACES.lock().get_mut(l.n as usize).filter(|p| p.lives == l.life) {
        change(p);
    }
}

/// Is the disk of `l` there, and the one a person was `shown`?
/// A USB device keeps its place and its object for the stick put in after this one, so the life alone does not say.
pub(crate) fn is(l: Life, shown: &Shown) -> bool {
    of(l).is_some_and(|d| same_disk(d.hw, shown))
}

fn same_disk(hw: &dyn HwQueue, shown: &Shown) -> bool {
    hw.still(&shown.name) && hw.caps().sectors == shown.sectors && hw.arrivals() == shown.arrivals
}

pub(crate) fn arrivals(l: Life) -> u32 {
    of(l).map_or(0, |d| d.hw.arrivals())
}

/// Have the disk take a command, which counts a disk that came before now: it is not counted as one with the next
/// ([`HwQueue::arrivals`]). A disk that erases itself answers it with an error, and that serves too.
pub(crate) fn meet(l: Life) {
    if let Some(d) = of(l) {
        let _ = d.q.read(d.hw, OWNER_KERNEL, 0, 1, &mut [0; SECTOR]);
    }
}

/// The arrivals a write to `q` is for alone: those of the disk a person said yes to, while it is open or being erased.
pub(crate) fn meant(q: &ReqQueue) -> Option<u32> {
    if !install::ASKS {
        return None;
    }
    let (l, arrivals) = install::writing()?;
    of(l).is_some_and(|d| core::ptr::eq(d.q, q)).then_some(arrivals)
}

pub(crate) enum Step {
    /// The disk is still at it: parts of 65536.
    Running(u16),
    Over(Erase),
}

/// One turn of erasing a disk, the `first` or a later one. Its partitions end, and every capability to them. The disk erases itself when it can;
/// then, and also when that failed, zeros go over where every table and the head of most file systems are, so that nothing is found again by name.
/// [`Erase::Failed`]: a volume of the kernel is on it, it is not the disk a person was `shown`, or it is not blank afterwards.
/// The name is looked at again in each turn and before each write, for the reason [`is`] has.
pub(crate) fn erase(l: Life, shown: &Shown, first: bool) -> Step {
    if first && !take_to_erase(l) {
        return Step::Over(Erase::Failed);
    }
    let how = of(l).map_or(Ok(Erase::Failed), |d| {
        let (hw, q) = (d.hw, d.q);
        let same = || same_disk(hw, shown);
        if !same() {
            return Ok(Erase::Failed);
        }
        let own = if first {
            registry::withdraw(Disk::Data(l));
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
        Ok(if wipe(hw, q, &same) { how } else { Erase::Failed })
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
    in_place(l, |p| (p.used, p.erasing) = (used, false));
}

fn wipe(hw: &dyn HwQueue, q: &ReqQueue, same: &dyn Fn() -> bool) -> bool {
    let zeros = alloc::vec![0u8; EDGE_RUN as usize * SECTOR];
    let wiped = edges(hw).is_some_and(|parts| {
        parts.into_iter().all(|(from, end)| {
            (from..end).step_by(EDGE_RUN as usize).all(|lba| {
                let n = (end - lba).min(EDGE_RUN);
                same() && q.write(hw, OWNER_KERNEL, lba, n as u32, 0, &zeros[..n as usize * SECTOR]).is_ok()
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
    let d = of(l).ok_or(Why::Closed)?;
    let (hw, q) = (d.hw, d.q);
    if !durable(hw, q) {
        return Err(Why::Lost);
    }
    let t = table_of(hw, q, &|| false).map_err(|_| Why::Table)?;
    if registry::has_twin(&t) {
        return Err(Why::Twin);
    }
    let named = registry::publish(Disk::Data(l), &t);
    if named == 0 {
        return Err(Why::Table);
    }
    PLACES.lock()[l.n as usize].used = true;
    azos_records::kprintln!("[DISK] data disk {}: {} partition(s) known by GUID", GuidText(&t.disk), named);
    Ok(named)
}

/// The disk of `l` is gone, taken out or latched dead: its names go, every capability to them ends, and what waits in its queue fails. Nothing when another has its place by now.
pub(crate) fn gone(l: Life) {
    let was = {
        let mut places = PLACES.lock();
        let Some(p) = places.get_mut(l.n as usize).filter(|p| p.dev.is_some() && p.lives == l.life) else { return };
        core::mem::replace(&mut p.gone, true)
    };
    if was {
        return;
    }
    registry::withdraw(Disk::Data(l));
    queue(l.n as usize).close();
    azos_records::kerr!("[DISK] a data disk is gone: its partitions are closed to everyone who had them");
}

fn life_of(dev: Bound) -> Option<Life> {
    let places = PLACES.lock();
    let n = places.iter().position(|p| !p.gone && p.dev.is_some_and(|d| d.same(dev)))?;
    Some(Life { n: n as u8, life: places[n].lives })
}

/// The data disk behind `dev`, while it is there.
pub fn disk_of(dev: Bound) -> Option<Disk> {
    life_of(dev).map(Disk::Data)
}

/// [`gone`] for the disk behind `dev`: an unbind.
pub fn device_gone(dev: Bound) {
    if let Some(l) = life_of(dev) {
        gone(l);
    }
}

/// Flush every data disk, for an orderly power-off, all side by side: one that does not answer takes no time from the others. `false` when one failed.
pub fn flush_all() -> bool {
    let disks: [_; DATA_DISKS] = core::array::from_fn(|n| enter(n, |_| true));
    disks.iter().flatten().for_each(|d| d.hw.last_call());
    let asked = disks.map(|d| d.map(|d| (d.q.start_flush(d.hw, OWNER_KERNEL), d)));
    asked.into_iter().flatten().fold(true, |ok, (t, d)| {
        let r = t.map_err(BlockError::from).and_then(|t| d.q.wait(d.hw, t).result());
        ok & matches!(r, Ok(()) | Err(BlockError::Unsupported))
    })
}
