// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Every partition ring 3 can be granted or a volume row can mount, by its GPT GUID and never by the order it was found in. This table names; [`crate::data_disks`] drives.
//! A name is good for one thing at a time: a GUID on two partitions names the boot disk's, and neither when it has none or both. Taking a disk out ends the capabilities of its partitions (`azos_common::devgen`), so the same disk back again needs a new grant.

use azos_common::devgen;
use azos_devif::block::{badge_of_guid, BY_GUID, INSTALL_TARGET};
use azos_drv_api::partition::{Guid, Table, MAX_PARTS};
use azos_sync::SpinLock;

/// Data disks beside the boot disk (Kconfig `BLK_DATA_DISKS`).
pub const DATA_DISKS: usize = azos_limits::BLK_DATA_DISKS as usize;
const NAMES: usize = (DATA_DISKS + 1) * MAX_PARTS;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Disk {
    Boot,
    /// One data disk, and not the next one in its place: a request for it reaches no other.
    Data(Life),
}

/// One disk in one place of [`crate::data_disks`]. Another disk in the same place is not it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Life {
    /// The place.
    pub n: u8,
    /// Which of the disks the place has had, from 1.
    pub life: u32,
}

impl Life {
    /// Of this disk alone, and never the boot disk's.
    pub fn number(self) -> u32 {
        self.life.wrapping_mul(DATA_DISKS as u32).wrapping_add(self.n as u32)
    }
}

#[derive(Clone, Copy)]
struct Name {
    guid: Guid,
    /// `None`: the generation table had no room to end the old capabilities, so the name is spent until reboot.
    disk: Option<Disk>,
    /// Its index in the boot disk's table, which hides the records partition.
    index: u32,
    start: u64,
    sectors: u64,
    /// Its type says swap.
    swap: bool,
    /// The kernel took it ([`claim_swap`]).
    kept: bool,
    /// Order of arrival: a capability already out keeps the partition it was minted for.
    seq: u32,
}

struct Names {
    by: [Option<Name>; NAMES],
    seq: u32,
}

static NAMED: SpinLock<Names> = SpinLock::new(Names { by: [None; NAMES], seq: 0 });

impl Name {
    /// Where it is now, relative to its disk. `None` when nobody may have it.
    fn extent(&self) -> Option<(u64, u64)> {
        if self.kept {
            return None;
        }
        match self.disk? {
            Disk::Boot => crate::partition::partition(self.index),
            Disk::Data(_) => Some((self.start, self.sectors)),
        }
    }
}

/// Name the partitions of `disk`. Returns how many. An entry with no GUID has no name, and another system's records stay its own.
pub fn publish(disk: Disk, t: &Table) -> usize {
    let mut names = NAMED.lock();
    let mut n = 0;
    for (i, p) in t.parts[..t.count].iter().enumerate() {
        if t.guids[i] == [0; 16] || p.is_records() {
            continue;
        }
        let seq = names.seq;
        let Some(free) = names.by.iter_mut().find(|e| e.is_none()) else { break };
        *free = Some(Name { guid: t.guids[i], disk: Some(disk), index: i as u32, start: p.start, sectors: p.sectors, swap: p.is_swap(), kept: false, seq });
        names.seq = seq.wrapping_add(1);
        n += 1;
    }
    n
}

/// Take the names of `disk` out and end every capability to them. A later twin of a name that stays was never granted, so it ends nothing.
/// Canary `registry-handles-outlive-disk-canary`: the capabilities are left as they were.
pub fn withdraw(disk: Disk) {
    let mut names = NAMED.lock();
    for i in 0..NAMES {
        let Some(name) = names.by[i].filter(|n| n.disk == Some(disk)) else { continue };
        let badge = badge_of_guid(&name.guid);
        let twin = first(&names, badge).is_some_and(|n| n.seq != name.seq);
        let ended = twin
            || cfg!(feature = "registry-handles-outlive-disk-canary")
            || devgen::bump(devgen::KEY_BLOCK, badge).is_some();
        names.by[i] = if ended { None } else { Some(Name { disk: None, ..name }) };
    }
}

/// May a capability to the partition `guid` be minted: one partition has it (or one of the boot disk), nothing else there has its badge, and it is there?
/// Canary `registry-twin-first-canary`: the first of two is taken.
pub fn grantable(guid: &Guid) -> bool {
    find(guid).is_some()
}

/// `(disk, start, sectors)` of the partition `guid` names, for the kernel's own use of it: what [`grantable`] would grant.
pub fn find(guid: &Guid) -> Option<(Disk, u64, u64)> {
    let names = NAMED.lock();
    names.by[only(&names, guid)?].and_then(|n| Some((n.disk?, n.extent()?))).map(|(disk, (start, n))| (disk, start, n))
}

/// This start leaves the partitions of every disk but the boot disk alone.
#[cfg(feature = "repair-target")]
static SHUT: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// No volume, no swap and no capability reaches a data disk from here on: this start is a recovery medium's, and those disks are the
/// machine's. Before the topology, whose rows name partitions.
#[cfg(feature = "repair-target")]
pub fn keep_data_disks_shut() {
    SHUT.store(true, core::sync::atomic::Ordering::Release);
}

fn is_shut(_n: &Name) -> bool {
    #[cfg(feature = "repair-target")]
    return SHUT.load(core::sync::atomic::Ordering::Acquire) && !on_boot(_n);
    #[cfg(not(feature = "repair-target"))]
    false
}

fn on_boot(n: &Name) -> bool {
    n.disk == Some(Disk::Boot)
}

/// The place of the one name with this GUID and its badge. The boot disk's own hide those of a copy of it put in beside it.
fn only(names: &Names, guid: &Guid) -> Option<usize> {
    let badge = badge_of_guid(guid);
    let named = |i: usize| names.by[i].filter(|n| badge_of_guid(&n.guid) == badge);
    let boot = (0..NAMES).any(|i| named(i).is_some_and(|n| on_boot(&n)));
    let mut with = (0..NAMES).filter(|&i| named(i).is_some_and(|n| !boot || on_boot(&n)));
    let i = with.next().filter(|&i| names.by[i].is_some_and(|n| n.guid == *guid && !is_shut(&n)))?;
    if with.next().is_some() && !cfg!(feature = "registry-twin-first-canary") {
        return None;
    }
    Some(i)
}

/// Has a partition of `t` a GUID, or the badge of one, that a named partition or another of `t` has already? Named, neither could be granted, and with the first disk out the other would pass for it.
/// Canary `install-twin-named-canary`: nobody looks.
pub fn has_twin(t: &Table) -> bool {
    let names = NAMED.lock();
    let badge = |i: usize| (t.guids[i] != [0; 16] && !t.parts[i].is_records()).then(|| badge_of_guid(&t.guids[i]));
    (0..t.count).filter_map(|i| badge(i).map(|b| (i, b))).any(|(i, b)| {
        names.by.iter().flatten().any(|n| badge_of_guid(&n.guid) == b) || (0..i).any(|j| badge(j) == Some(b))
    }) && !cfg!(feature = "install-twin-named-canary")
}

/// Why a swap row's partition was not taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unclaimed {
    /// On no disk, on two, or taken already.
    Absent,
    /// Its type is not swap: what is on it would be lost.
    NotSwap,
}

/// Take the partition a `[swap.NAME]` row names for the kernel, before any task holds a capability. [`find`] and [`grantable`] do not name it from then on.
/// Canary `swap-any-type-canary`: whatever its type.
pub fn claim_swap(guid: &Guid) -> Result<(Disk, u64, u64), Unclaimed> {
    let mut names = NAMED.lock();
    let i = only(&names, guid).ok_or(Unclaimed::Absent)?;
    let name = names.by[i].as_mut().ok_or(Unclaimed::Absent)?;
    let (start, sectors) = name.extent().ok_or(Unclaimed::Absent)?;
    let disk = name.disk.ok_or(Unclaimed::Absent)?;
    if !name.swap && !cfg!(feature = "swap-any-type-canary") {
        return Err(Unclaimed::NotSwap);
    }
    name.kept = true;
    Ok((disk, start, sectors))
}

/// Why a badge and a run of sectors reach nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Miss {
    /// Not a badge of a partition.
    Badge,
    /// The partition is not there (any more).
    Gone,
    /// The run is not inside it.
    Range,
    /// The disk of an installer that no person has opened.
    Closed,
}

/// The name capabilities with `badge` were minted for: the boot disk's, as [`only`] says, or the one that was there first.
fn first(names: &Names, badge: u32) -> Option<&Name> {
    names.by.iter().flatten().filter(|n| badge_of_guid(&n.guid) == badge).min_by_key(|n| (!on_boot(n), n.seq))
}

/// `(disk, start, sectors)` of the partition a capability's `badge` names.
fn place(badge: u32) -> Result<(Disk, u64, u64), Miss> {
    if crate::install::ON && badge == INSTALL_TARGET {
        return crate::install::window();
    }
    if badge & BY_GUID == 0 {
        return Err(Miss::Badge);
    }
    let names = NAMED.lock();
    let name = first(&names, badge).ok_or(Miss::Gone)?;
    let (start, n) = name.extent().ok_or(Miss::Gone)?;
    Ok((name.disk.ok_or(Miss::Gone)?, start, n))
}

/// Sectors of the partition.
pub fn sectors(badge: u32) -> Result<u64, Miss> {
    place(badge).map(|(_, _, n)| n)
}

/// The disk and the absolute sector of `count` sectors at `rel` of the partition.
pub fn resolve(badge: u32, rel: u64, count: u64) -> Result<(Disk, u64), Miss> {
    let (disk, start, n) = place(badge)?;
    let end = rel.checked_add(count.max(1)).ok_or(Miss::Range)?;
    // The table was checked before it was published: `start + n` does not overflow.
    if end <= n { Ok((disk, start + rel)) } else { Err(Miss::Range) }
}

#[cfg(not(target_os = "none"))]
pub fn reset_for_tests() {
    *NAMED.lock() = Names { by: [None; NAMES], seq: 0 };
    #[cfg(feature = "repair-target")]
    SHUT.store(false, core::sync::atomic::Ordering::Release);
}
