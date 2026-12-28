// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A start of the recovery medium repairs the system of the machine's own disk (Kconfig `BLK_REPAIR_TARGET`; what is written, and
//! by which floors it is judged, is `azos_ota::repair`'s).
//! No program and no command asks for it. The kernel asks once a start about each disk that has a FAT32 partition, where only the person at
//! the machine reads, and they type the code. That partition is then mounted at [`REPAIR_PATH`] and is all that can be written.

use alloc::boxed::Box;
use alloc::vec::Vec;

use azos_decision::{Rule, Verdict};
use azos_drv_api::block::{DiskName, DiskTag, FlushError, SECTOR};
use azos_drv_block::install::{self, Blank, Target};
use azos_fs::usbvol;
use azos_ota::repair::{record_detail, Refused};
use azos_ota::RepairRefusal;
use azos_topology::REPAIR_PATH;

use super::install_target::{self, Text, Untold};
use super::seed_hold::nap;
use super::trusted_screen;

/// What a copy goes through.
const RUN: usize = 64 * 1024;
/// How long the end of a repair stays on the screen, seconds.
const TOLD_S: u64 = 60;

/// Before the topology: in a start of the medium its rows reach no other disk, so nothing but a repair writes the machine's.
pub(crate) fn keep_disks_shut() {
    if azos_ota::repair_volume::ota_can_repair() {
        azos_drv_block::registry::keep_data_disks_shut();
        azos_records::kprintln!("[REPAIR] a recovery medium: the volumes of the machine's disks stay closed");
    }
}

/// After the volumes: only a recovery medium with a set on it has the task.
pub(crate) fn create_task() {
    if !super::seed_hold::held() && azos_ota::repair_volume::ota_can_repair() {
        azos_sched::task_create("repair-disk", repair_task, 0, azos_sched::DEFAULT_PRIORITY);
    }
}

fn repair_task(_: usize) {
    if !trusted_screen::works() {
        azos_records::kwarn!("[REPAIR] no disk is repaired: nothing here shows a person the question");
        return;
    }
    let mut done: Vec<DiskName> = Vec::new();
    let mut in_the_way = false;
    // A USB disk comes when it comes.
    loop {
        nap();
        // The volume of a USB stick has the one place a repair mounts at.
        if usbvol::mounted() {
            if !in_the_way {
                azos_records::kwarn!("[REPAIR] nobody is asked about a disk while a USB volume is mounted: take that stick out");
            }
            in_the_way = true;
            continue;
        }
        in_the_way = false;
        let next = (0..).map_while(|n| install::offered(n, true)).find(|b| !done.contains(&b.name));
        if let Some(blank) = next {
            if one(&blank) {
                done.push(blank.name);
            }
        }
    }
}

fn is_used(guid: &[u8; 16]) -> bool {
    azos_topology::get().is_some_and(|t| t.uses_partition(guid))
}

/// Ask about one disk and do what the person says. `false`: something else is on the screen, or there is no code yet; again later.
fn one(disk: &Blank) -> bool {
    let me = azos_sync::waitqueue::caller_tid();
    let asked = match install::ask_repair(&disk.name, me, is_used) {
        Ok(asked) => asked,
        Err(install::Why::Busy) => return false,
        Err(why) => {
            azos_records::kwarn!("[REPAIR] {}, {}: nobody is asked about it, it has no system partition that can be repaired: {:?}", disk.name.path, disk.name.id, why);
            return true;
        }
    };
    let floor_untold = floor_untold();
    if let Err(untold) = install_target::show_repair(&asked, floor_untold) {
        install::answer(asked.question, false, 0);
        return untold == Untold::NoScreen;
    }
    while install::waiting(asked.question) {
        install_target::turn();
        nap();
    }
    match install::repair_due(me, azos_time::now_ms()) {
        None => return true,
        Some(Err(_)) => told(&asked.name, Err(RepairRefusal::Changed.into()), floor_untold),
        Some(Ok(target)) => {
            let ended = mounted(target);
            install::repair_over(me);
            told(&asked.name, ended, floor_untold);
        }
    }
    true
}

/// This image keeps a floor in the TPM, and the TPM does not say it in this start. The person who is asked is told.
fn floor_untold() -> bool {
    #[cfg(feature = "tpm")]
    return super::tpm::floor_lost();
    #[cfg(not(feature = "tpm"))]
    false
}

struct Written(Target);

impl usbvol::Disk for Written {
    fn sectors(&self) -> u64 {
        self.0.sectors()
    }
    fn block_shift(&self) -> u8 {
        self.0.block_shift()
    }
    fn read(&self, sector: u64, count: u32, buf: &mut [u8]) -> Result<(), ()> {
        let bytes = buf.get_mut(..count as usize * SECTOR).ok_or(())?;
        self.0.read(sector, bytes).map_err(|_| ())
    }
    fn write(&self, sector: u64, count: u32, buf: &[u8], preflush: bool) -> Result<(), ()> {
        let bytes = buf.get(..count as usize * SECTOR).ok_or(())?;
        let flags = if preflush { azos_devif::block::FLAG_PREFLUSH } else { 0 };
        self.0.write(sector, bytes, flags).map_err(|_| ())
    }
    fn is_taken(&self, guid: &[u8; 16]) -> bool {
        *guid != self.0.part().guid
    }
    fn flush(&self) -> Result<(), FlushError> {
        self.0.flush().map_err(FlushError::from)
    }
}

/// Mount the partition, repair the system on it, and let go of it. The floors in the disk's record on success.
fn mounted(target: Target) -> Result<u32, Refused> {
    // One for each disk a person says yes to: a descriptor may outlive the mount.
    let disk: &'static Written = Box::leak(Box::new(Written(target)));
    if let Err(why) = usbvol::mount(disk, REPAIR_PATH) {
        azos_records::kwarn!("[REPAIR] the partition is not mounted: {:?}", why);
        return Err(RepairRefusal::Volume.into());
    }
    let mut buf = alloc::vec![0u8; RUN];
    let clock = azos_recovery::families::wall_secs();
    let ended = azos_ota::repair_volume::ota_repair_volume(&usbvol::USB_FS, REPAIR_PATH, clock, &mut buf);
    let left = usbvol::eject_own();
    // The next volume with these stamps is another one.
    azos_syscall::image_cache::forget_fs(azos_syscall::file_ops::STAMP_FS_REMOVABLE);
    match (ended, left) {
        (Ok(set), Some(Ok(_))) => Ok(set.sec_epoch),
        (Ok(_), _) => Err(RepairRefusal::Storage.into()),
        (Err(why), _) => Err(why),
    }
}

/// The reason as the person reads it, 40 letters at most.
const fn words(why: RepairRefusal) -> &'static str {
    match why {
        RepairRefusal::NotRefused | RepairRefusal::NotRecovery | RepairRefusal::FloorLowered | RepairRefusal::Medium => "this is no start of a recovery medium",
        RepairRefusal::Storage => "the disk did not keep what was written",
        RepairRefusal::OtherKey => "no system signed by this medium's key",
        RepairRefusal::RecordLost => "its record is lost, and no TPM knows it",
        RepairRefusal::OtherFormat => "its record is of another version",
        RepairRefusal::NotVouched => "it is an old copy: the TPM knows better",
        RepairRefusal::FloorUnknown => "the TPM does not say what it knows",
        RepairRefusal::KeyRecords => "its keys changed since this medium",
        RepairRefusal::Older => "this medium is older than the disk",
        RepairRefusal::Set => "this medium's system cannot be used",
        RepairRefusal::OtherSystem => "this medium has not its own system",
        RepairRefusal::Volume => "its partition cannot be used",
        RepairRefusal::Changed => "too late, or it is another disk now",
    }
}

const ALL: [&str; 13] = {
    use RepairRefusal::*;
    [
        words(NotRecovery), words(Storage), words(OtherKey), words(RecordLost), words(OtherFormat), words(NotVouched), words(FloorUnknown),
        words(KeyRecords), words(Older), words(Set), words(OtherSystem), words(Volume), words(Changed),
    ]
};
const DONE: [&str; 2] = ["The system was repaired.", "Take the medium out and start again."];
const AS_BEFORE: &str = "It starts what it started before.";
const AGAIN: &str = "Repair it again before you trust it.";
const _: () = assert!(trusted_screen::fit(&ALL) && trusted_screen::fit(&DONE) && trusted_screen::fit(&[AS_BEFORE, AGAIN]), "a line is cut on the screen");

/// The `boot-meta-repair` subject of another disk's system, alone when it was repaired and with the [`RepairRefusal`] when not.
const OTHER_DISK: u32 = 16;

/// Record it, and leave it on the screen for a while.
fn told(name: &DiskName, ended: Result<u32, Refused>, floor_untold: bool) {
    let id = name.record_id();
    let tag = install::number(name).map_or(DiskTag(0), DiskTag);
    let (head, lines) = match ended {
        Ok(epoch) => {
            azos_decision::record(Rule::BootMetaRepair, Verdict::Admit, OTHER_DISK, [id, u64::from(epoch), record_detail(None, floor_untold)]);
            azos_records::kprintln!("[REPAIR] {}, {}, in the records {}: its system was repaired, epoch {}. It starts without the medium",
                name.path, name.id, id, epoch);
            (Text::<40>::of(format_args!("Disk {tag}")), DONE)
        }
        Err(Refused { why, set }) => {
            azos_decision::record(Rule::BootMetaRepair, Verdict::Refuse, OTHER_DISK + why as u32, [id, 0, record_detail(set, floor_untold)]);
            azos_records::kwarn!("[REPAIR] {}, {}, in the records {}: NOT repaired: {}{}",
                name.path, name.id, id, words(why), Detail(set));
            let after = if why == RepairRefusal::Storage { AGAIN } else { AS_BEFORE };
            (Text::of(format_args!("Disk {tag}: NOT repaired")), [words(why), after])
        }
    };
    let line = Text::<160>::of(format_args!("\n[TRUSTED] Disk {tag}: {} {}\n", lines[0], lines[1]));
    let until = azos_time::now_ms() + TOLD_S * 1000;
    while azos_time::now_ms() < until {
        let show = |_: &mut Option<install_target::Up>| {
            trusted_screen::show(&[head.bytes(), lines[0].as_bytes(), lines[1].as_bytes()], line.bytes())
        };
        if trusted_screen::vacant() {
            if let Some(shown) = install_target::unless_asking(show) {
                while azos_time::now_ms() < until {
                    nap();
                }
                if let Some(shown) = shown {
                    trusted_screen::clear(shown);
                }
            }
        }
        nap();
    }
}

struct Detail(Option<azos_ota::update::Refusal>);

impl core::fmt::Display for Detail {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.0.map_or(Ok(()), |r| write!(f, " ({r:?})"))
    }
}
