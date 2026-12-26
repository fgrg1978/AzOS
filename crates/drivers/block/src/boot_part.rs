// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The partition the loader booted from, by its GPT GUID. Only the disk that holds it becomes the boot disk.
//! A GUID proves nothing about a disk: a copy carries the same ones. So with a loader that says where its disk is, only that controller is asked, and otherwise every disk is, and two that answer leave no boot disk.

use azos_drv_api::partition::{guid_from_text, parse, Guid, SECTOR};
use azos_sync::SpinLock;

/// What the loader said of the partition it booted from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Boot {
    pub partition: Guid,
    /// GUID of the disk's own table, which tells two disks with one partition GUID apart, but not a whole copy.
    pub disk: Option<Guid>,
    /// Requester id of the PCI function that drives its disk.
    pub function: Option<u32>,
    /// The disk's port on that function, for a SATA HBA.
    pub port: Option<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Named {
    Nothing,
    /// A partition with no GPT GUID: an MBR disk has none to give, nor has a disk with no table.
    Unusable,
    Partition(Boot),
}

impl Named {
    /// With the firmware's word that it read the loader from a disk: that names a partition, GUID or not, where the command line names nothing.
    pub fn from_a_partition(self) -> Named {
        if self == Named::Nothing { Named::Unusable } else { self }
    }

    /// The command line names another partition than this one of the firmware's. One with no GUID is another.
    pub fn is_not(self, line: Named) -> bool {
        match (self, line) {
            (Named::Partition(own), Named::Partition(other)) => own.partition != other.partition,
            (Named::Partition(_), Named::Unusable) => true,
            _ => false,
        }
    }
}

/// `azos.part=<GUID>`, and `azos.disk=<GUID>` with it, on the command line. The last of each wins. A disk that is no GUID is not named.
/// An empty `azos.part=` names one all the same: U-Boot's `part uuid` gives that for a card with no partition table, and the card may be gone.
pub fn from_cmdline(line: &[u8]) -> Named {
    let last = |key: &[u8]| line.split(|&b| b == b' ' || b == 0).filter_map(|w| w.strip_prefix(key)).last().map(guid_from_text);
    match last(b"azos.part=") {
        None => Named::Nothing,
        Some(None) => Named::Unusable,
        Some(Some(partition)) => Named::Partition(Boot { partition, disk: last(b"azos.disk=").flatten(), function: None, port: None }),
    }
}

/// How the search ended.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Found {
    /// Disks that hold the partition.
    pub holders: u32,
    /// Storage controllers that could not be asked, so a second holder may be behind one.
    pub unasked: u32,
}

struct Search {
    boot: Option<Boot>,
    /// The loader named something, a GUID or not.
    named: bool,
    /// A controller that could not be asked leaves no boot disk: the build verifies what it boots.
    all_asked: bool,
    found: Found,
    /// There is no boot disk, whatever `blkdev`'s device is.
    absent: bool,
}

static SEARCH: SpinLock<Search> =
    SpinLock::new(Search { boot: None, named: false, all_asked: false, found: Found { holders: 0, unasked: 0 }, absent: false });

/// Before any storage controller attaches. With no partition in `said` the first disk found is the boot disk. `all_asked`: a second holder that could be there counts as one that is.
pub fn expect(said: Named, all_asked: bool) {
    let boot = if let Named::Partition(b) = said { Some(b) } else { None };
    *SEARCH.lock() = Search { boot, named: said != Named::Nothing, all_asked, found: Found::default(), absent: false };
}

/// The PCI function that drives the loader's disk, once the bus has been walked.
pub fn behind(function: u32) {
    if let Some(b) = &mut SEARCH.lock().boot {
        b.function = Some(function);
    }
}

pub fn expected() -> Option<Boot> {
    SEARCH.lock().boot
}

pub fn found() -> Found {
    SEARCH.lock().found
}

/// Settled with no boot disk although the loader named one: `blkdev` shows none.
pub fn absent() -> bool {
    SEARCH.lock().absent
}

/// Why there is no boot disk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Absent {
    Nowhere,
    TwoCopies,
    /// One disk has it, and a controller could not be asked for another.
    Unasked,
    /// The loader's partition has no GUID, and there is no disk at all.
    NoGuid,
}

/// [`absent`], and why.
pub fn why_absent() -> Option<Absent> {
    let s = SEARCH.lock();
    s.absent.then(|| match (s.boot, s.found) {
        (None, _) => Absent::NoGuid,
        (_, Found { holders: 2.., .. }) => Absent::TwoCopies,
        (_, Found { holders: 1, unasked: 1.. }) => Absent::Unasked,
        _ => Absent::Nowhere,
    })
}

/// Every controller has had its turn. `up`: one of them is the block device. `false` when it is not the boot disk after all: the partition is on no disk, on two, or may be.
/// Canary `boot-part-first-copy-canary`: the first of two holders is taken.
pub(crate) fn settle(up: bool) -> bool {
    let absent = {
        let mut s = SEARCH.lock();
        let alone = s.found.holders == 1 && !(s.all_asked && s.found.unasked != 0);
        let one = alone || (s.found.holders != 0 && cfg!(feature = "boot-part-first-copy-canary"));
        s.absent = s.named && !(up && (one || s.boot.is_none()));
        s.absent
    };
    if absent {
        crate::queue::unbind();
    }
    up && !absent
}

/// Is a controller worth bringing up? `function` is its requester id, `None` when it is not on PCI. `taken`: there is a boot disk already.
pub(crate) fn worth_asking(function: Option<u32>, taken: bool) -> bool {
    match expected() {
        None => !taken,
        Some(Boot { function: Some(f), .. }) => !taken && function == Some(f),
        Some(_) => true,
    }
}

/// Should the virtio-blk driver take PCI function `function`? It holds one disk; `held`: it has it. Its disk is asked later, in `blkdev::init`, so while there is no boot disk a loader that named a function gets that one here. With one, any is a data disk.
pub fn virtio_blk_wants(function: u32, held: bool) -> bool {
    if expected().is_none() {
        return true;
    }
    let taken = crate::queue::bound().is_some();
    let ask = worth_asking(Some(function), taken);
    if ask && held {
        note_unasked();
    }
    (ask || taken) && !held
}

/// A controller that is worth asking cannot be: its driver has one already.
pub(crate) fn note_unasked() {
    SEARCH.lock().found.unasked += 1;
}

/// Ask a disk of `sectors` sectors and `1 << shift` byte blocks, read one sector at a time. `true` when it becomes the boot disk.
/// Canary `boot-part-any-disk-canary`: every disk holds the partition.
pub(crate) fn ask(function: Option<u32>, sectors: u64, shift: u8, mut read: impl FnMut(u64, &mut [u8; SECTOR]) -> Result<(), ()>) -> bool {
    let Some(boot) = expected() else { return true };
    if !worth_asking(function, false) {
        return false;
    }
    let holds = cfg!(feature = "boot-part-any-disk-canary")
        || match parse(sectors, shift, &mut read) {
            Ok(t) => t.find(&boot.partition).is_some() && boot.disk.is_none_or(|d| d == t.disk),
            Err(e) => {
                azos_records::kwarn!("[DISK] partition table refused while looking for the boot partition: {:?}", e);
                false
            }
        };
    let mut s = SEARCH.lock();
    s.found.holders += holds as u32;
    holds && s.found.holders == 1
}

/// [`ask`] through the request queue, before the device is bound to it.
#[cfg(any(feature = "nvme", feature = "ahci", not(any(feature = "starfive", feature = "spacemit"))))]
pub(crate) fn ask_queue<H: azos_drv_api::block::HwQueue + ?Sized>(function: Option<u32>, hw: &H) -> bool {
    let caps = hw.caps();
    let take = ask(function, caps.sectors, caps.block_shift, |lba, buf| {
        crate::queue::read(hw, azos_devif::block::OWNER_KERNEL, lba, 1, buf).map_err(|_| ())
    });
    // A disk that died while it was asked says nothing of the next one.
    crate::queue::forget_faults();
    take
}
