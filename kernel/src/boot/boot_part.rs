// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Which partition the loader booted from: the firmware's own word where the boot protocol has one (`ArchEntry::boot_partition`), else `azos.part=` on the command line.
//! The disk that holds it becomes the boot disk, `/fat` is that partition and no other, and the signed topology can only check it (`[storage] root`): the topology is read from that volume, so it cannot choose it.

use azos_decision::numbers::{record_boot_stage, BootStage};
use azos_decision::Verdict;
use azos_arch_api::BootPartition;
use azos_drv_block::boot_part::{self as part, Boot, Named};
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
}

static SAID: SpinLock<Named> = SpinLock::new(Named::Nothing);
/// The firmware's path to the disk, until the bus is walked.
static PATH: SpinLock<([(u8, u8); 4], usize)> = SpinLock::new(([(0, 0); 4], 0));

/// Before paging (`read` is `ArchEntry::kernel_cmdline`) and before any storage controller attaches.
pub(crate) fn note(firmware: Option<BootPartition>, read: impl FnOnce(&mut [u8]) -> Option<usize>) {
    let said = match firmware {
        Some(b) => {
            *PATH.lock() = (b.path, b.steps.min(b.path.len()));
            Named::Partition(Boot { partition: b.partition, disk: b.disk, function: None, port: b.sata_port.and_then(|p| u8::try_from(p).ok()) })
        }
        None => {
            let mut line = [0u8; azos_limits::KERNEL_CMDLINE_MAX as usize];
            let n = read(&mut line).unwrap_or(0).min(line.len());
            part::from_cmdline(&line[..n])
        }
    };
    *SAID.lock() = said;
    part::expect(if let Named::Partition(b) = said { Some(b) } else { None }, cfg!(feature = "secure-boot-enforced"));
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

/// Once the boot disk is settled (`up`), say and record how it was chosen.
pub(crate) fn report(up: bool) {
    let said = *SAID.lock();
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
        _ if !up => return,
        Named::Nothing => ([0; 16], Reason::LoaderSilent),
        Named::Unusable => ([0; 16], Reason::LoaderUnusable),
    };
    let refused = match reason {
        Reason::NoDiskHasIt | Reason::TwoDisksHaveIt => true,
        Reason::NotAllAsked => !up,
        _ => false,
    };
    let verdict = if refused { Verdict::Refuse } else { Verdict::Admit };
    let g = u128::from_le_bytes(guid);
    record_boot_stage(verdict, BootStage::BootPartition, [g as u64, (g >> 64) as u64, reason as u64]);
    match reason {
        Reason::Found => kprintln!("[DISK] boot partition {}: named by the loader", GuidText(&guid)),
        Reason::LoaderSilent => kprintln!("[DISK] boot partition: the loader names none; the first disk and its first FAT32 volume are used"),
        Reason::LoaderUnusable => kwarn!("[DISK] boot partition: azos.part= is not a GPT GUID; the first disk and its first FAT32 volume are used"),
        Reason::NotAllAsked if !up => azos_records::kerr!("[DISK] boot partition {}: {} storage controller(s) could not be asked for a copy: nothing is mounted", GuidText(&guid), part::found().unasked),
        Reason::NotAllAsked => kwarn!("[DISK] boot partition {}: named by the loader; {} storage controller(s) could not be asked for a copy", GuidText(&guid), part::found().unasked),
        Reason::TwoDisksHaveIt => azos_records::kerr!("[DISK] boot partition {} is on more than one disk and the loader does not say which is its own: nothing is mounted", GuidText(&guid)),
        Reason::NoDiskHasIt => azos_records::kerr!("[DISK] boot partition {} is on no disk: nothing is mounted in its place", GuidText(&guid)),
    }
}

/// GUID of the partition `/fat` is on. `None` on a bare medium or an MBR disk.
pub(crate) fn mounted() -> Option<Guid> {
    let base = azos_fs::fat32::fat32_volume_base();
    (0..partition::count()).find(|&i| partition::partition(i).is_some_and(|(start, _)| start == base)).and_then(partition::guid)
}
