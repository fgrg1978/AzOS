// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Which partition the loader booted from: the firmware's own word where the boot protocol has one (`ArchEntry::boot_partition`, or `/chosen/azos,boot-disk`), else `azos.part=` on the command line. When the two name different partitions neither is chosen by name, and the start is latched.
//! The disk that holds it becomes the boot disk, `/fat` is that partition and no other, and the signed topology can only check it (`[storage] root`): the topology is read from that volume, so it cannot choose it.

use azos_decision::numbers::{record_boot_stage, BootStage};
use azos_decision::Verdict;
use azos_arch_api::BootPartition;
use azos_actuation::logger::NoVolume;
use azos_drv_block::boot_part::{self as part, Absent, Boot, Named};
use azos_drv_block::partition::{self, Guid, GuidText};
use azos_records::{kprintln, kwarn};
use azos_sync::SpinLock;

/// `reason` of the record.
#[derive(Clone, Copy)]
#[repr(u64)]
enum Reason {
    Found = 0,
    LoaderSilent = 1,
    LoaderUnusable = 2,
    NoDiskHasIt = 3,
    /// Two disks hold it and the loader said nothing that tells them apart.
    TwoDisksHaveIt = 4,
    /// One disk holds it, but a controller could not be asked. Refused in a build that enforces a verified boot.
    NotAllAsked = 5,
    /// The firmware names one partition and the command line another. The record has the firmware's.
    NamesDiffer = 6,
}

static SAID: SpinLock<Named> = SpinLock::new(Named::Nothing);
/// The firmware's partition and what the command line names instead.
static DIFFER: SpinLock<Option<(Guid, Named)>> = SpinLock::new(None);
/// The firmware read the loader from a disk: whether that is a USB one.
static FIRMWARE: SpinLock<Option<bool>> = SpinLock::new(None);
/// The firmware's path to the disk, until the bus is walked.
static PATH: SpinLock<([(u8, u8); 4], usize)> = SpinLock::new(([(0, 0); 4], 0));

/// Before paging (`read` is `ArchEntry::kernel_cmdline`) and before any storage controller attaches.
pub(crate) fn note(firmware: Option<BootPartition>, read: impl FnOnce(&mut [u8]) -> Option<usize>) {
    *FIRMWARE.lock() = firmware.map(|b| b.usb);
    let mut line = [0u8; azos_limits::KERNEL_CMDLINE_MAX as usize];
    let n = read(&mut line).unwrap_or(0).min(line.len());
    let said = part::from_cmdline(&line[..n]);
    let said = match firmware {
        Some(b @ BootPartition { partition: Some(partition), .. }) => {
            let own = Named::Partition(Boot { partition, disk: b.disk, function: None, port: b.sata_port.and_then(|p| u8::try_from(p).ok()) });
            if own.is_not(said) {
                *DIFFER.lock() = Some((partition, said));
                Named::Unusable
            } else {
                *PATH.lock() = (b.path, b.steps.min(b.path.len()));
                own
            }
        }
        _ => if firmware.is_some() { said.from_a_partition() } else { said },
    };
    *SAID.lock() = said;
    part::expect(said, cfg!(feature = "secure-boot-enforced"));
}

/// The bus is walked and no driver is bound yet: from here on the disk the firmware's path leads to is the only one asked. A path this walk cannot follow is not used.
#[cfg(feature = "pci")]
pub(crate) fn locate<C: azos_pci::ConfigSpace>(cfg: &C, funcs: &[Option<azos_pci::FunctionInfo>]) {
    let (path, steps) = *PATH.lock();
    if steps == 0 {
        return;
    }
    match azos_pci::function_at(cfg, funcs, &path[..steps]) {
        Some(bdf) => {
            kprintln!("[DISK] the loader's disk is behind {}", bdf);
            part::behind(bdf.requester_id());
        }
        None => kwarn!("[DISK] the firmware's path to the loader's disk leads to no PCI function found"),
    }
}

/// The firmware and the command line name different partitions, so the one that is read may not be the one that keeps the stop.
pub(crate) fn names_differ() -> bool {
    DIFFER.lock().is_some()
}

/// Once the boot disk is settled (`up`), say and record how it was chosen.
pub(crate) fn report(up: bool) {
    let said = *SAID.lock();
    let differ = *DIFFER.lock();
    let (guid, reason) = match said {
        Named::Partition(b) => (
            b.partition,
            match part::found() {
                part::Found { unasked: 0, .. } if up => Reason::Found,
                part::Found { holders: 1, unasked: 1.. } => Reason::NotAllAsked,
                part::Found { holders: 2.., .. } => Reason::TwoDisksHaveIt,
                _ => Reason::NoDiskHasIt,
            },
        ),
        // No disk and nothing asked for: nothing was chosen.
        Named::Nothing if !up => return,
        Named::Nothing => ([0; 16], Reason::LoaderSilent),
        Named::Unusable => differ.map_or(([0; 16], Reason::LoaderUnusable), |(own, _)| (own, Reason::NamesDiffer)),
    };
    let refused = match reason {
        Reason::NoDiskHasIt | Reason::TwoDisksHaveIt => true,
        Reason::NamesDiffer | Reason::NotAllAsked | Reason::LoaderUnusable => !up,
        _ => false,
    };
    let verdict = if refused { Verdict::Refuse } else { Verdict::Admit };
    let g = u128::from_le_bytes(guid);
    record_boot_stage(verdict, BootStage::BootPartition, [g as u64, (g >> 64) as u64, reason as u64]);
    match reason {
        Reason::NamesDiffer => {
            match differ {
                Some((_, Named::Partition(line))) => azos_records::kerr!("[DISK] boot partition: the firmware read the loader from {} and azos.part= names {}", GuidText(&guid), GuidText(&line.partition)),
                _ => azos_records::kerr!("[DISK] boot partition: the firmware read the loader from {} and azos.part= names one with no GUID", GuidText(&guid)),
            }
            kwarn!("[DISK] boot partition: neither is chosen by name; {}", if up { "the first disk and its first FAT32 volume are used" } else { "there is no disk: nothing is mounted" });
        }
        Reason::Found => kprintln!("[DISK] boot partition {}: named by the loader", GuidText(&guid)),
        Reason::LoaderSilent => kprintln!("[DISK] boot partition: the loader names none; the first disk and its first FAT32 volume are used"),
        Reason::LoaderUnusable if !up => azos_records::kerr!("[DISK] boot partition: the loader's has no GPT GUID and there is no disk: nothing is mounted"),
        Reason::LoaderUnusable => kwarn!("[DISK] boot partition: the loader's has no GPT GUID; the first disk and its first FAT32 volume are used"),
        Reason::NotAllAsked if !up => azos_records::kerr!("[DISK] boot partition {}: {} storage controller(s) could not be asked for a copy: nothing is mounted", GuidText(&guid), part::found().unasked),
        Reason::NotAllAsked => kwarn!("[DISK] boot partition {}: named by the loader; {} storage controller(s) could not be asked for a copy", GuidText(&guid), part::found().unasked),
        Reason::TwoDisksHaveIt => azos_records::kerr!("[DISK] boot partition {} is on more than one disk and the loader does not say which is its own: nothing is mounted", GuidText(&guid)),
        Reason::NoDiskHasIt => azos_records::kerr!("[DISK] boot partition {} is on no disk: nothing is mounted in its place", GuidText(&guid)),
    }
}

/// Why there is no volume, for a boot that mounted none. `disk`: there is a boot disk.
pub(crate) fn no_volume(disk: bool) -> NoVolume {
    let firmware = *FIRMWARE.lock();
    match part::why_absent() {
        _ if disk => NoVolume::Damaged,
        None => NoVolume::NoDisk,
        Some(Absent::TwoCopies) => NoVolume::TwoCopies,
        Some(Absent::Unasked) => NoVolume::Unasked,
        Some(_) if firmware == Some(true) => NoVolume::OnUsb,
        Some(Absent::NoGuid) if firmware.is_none() => NoVolume::BadName,
        Some(_) => NoVolume::Missing,
    }
}

/// GUID of the partition `/fat` is on. `None` on a bare medium or an MBR disk.
pub(crate) fn mounted() -> Option<Guid> {
    let base = azos_fs::fat32::fat32_volume_base();
    (0..partition::count()).find(|&i| partition::partition(i).is_some_and(|(start, _)| start == base)).and_then(partition::guid)
}
