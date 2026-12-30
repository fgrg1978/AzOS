// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A start of the recovery medium repairs the system of the machine's own disk (Kconfig `BLK_REPAIR_TARGET`; what is written, and
//! by which floors it is judged, is `azos_ota::repair`'s).
//! No program and no command asks for it. The kernel asks once a start about each disk that has a FAT32 partition, where only the person at
//! the machine reads, and they type the code. That partition is then mounted at [`REPAIR_PATH`] and is all that can be written.
//! Before the first question they are told, on the same screen, of each disk that nobody can be asked about, and why.

use alloc::boxed::Box;
use alloc::vec::Vec;

use azos_decision::{Rule, Verdict};
use azos_drv_api::block::{DiskName, DiskTag, FlushError, SECTOR};
use azos_drv_block::data_disks;
use azos_drv_block::install::{self, Blank, Target, Unfit};
use azos_fs::usbvol;
use azos_ota::repair::{record_detail, Refused, Repaired};
use azos_ota::RepairRefusal;
use azos_topology::REPAIR_PATH;

use super::install_target::{self, Text, Untold};
use super::seed_hold::nap;
use super::trusted_screen;

/// What a copy goes through.
const RUN: usize = 64 * 1024;
/// How long the end of a repair stays on the screen, seconds.
const TOLD_S: u64 = 60;
/// How long the reason stays why nobody is asked about a disk, seconds: the question about another may wait for it.
const UNASKED_S: u64 = 20;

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
    let (mut looked, mut done): (Vec<DiskName>, Vec<DiskName>) = (Vec::new(), Vec::new());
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
        if let Some(disk) = data_disks::untold() {
            nobody_is_asked(disk.name, disk.sectors, disk.why);
            continue;
        }
        // All of them before a question: the one that cannot be repaired may be the one the person came for.
        if let Some(new) = used_disks().find(|b| !looked.contains(&b.name)) {
            looked.push(new.name);
            if let Err(why) = install::look_at(&new.name, is_used, &time_is_over()) {
                nobody_is_asked(Some(new.name), new.sectors, why);
                done.push(new.name);
            }
            continue;
        }
        if let Some(blank) = used_disks().find(|b| !done.contains(&b.name)) {
            if one(&blank) {
                done.push(blank.name);
            }
        }
    }
}

fn used_disks() -> impl Iterator<Item = Blank> {
    (0..).map_while(|n| install::offered(n, true))
}

/// One limit for all that is read of one disk, from now on. A request that is out then ends by the driver's own.
fn time_is_over() -> impl Fn() -> bool {
    let until = azos_time::now_ms().saturating_add(install_target::ASK_MS);
    move || azos_time::now_ms() >= until
}

fn is_used(guid: &[u8; 16]) -> bool {
    azos_topology::get().is_some_and(|t| t.uses_partition(guid))
}

/// Ask about one disk and do what the person says. `false`: something else is on the screen, or there is no code yet; again later.
fn one(disk: &Blank) -> bool {
    let me = azos_sync::waitqueue::caller_tid();
    let asked = match install::ask_repair(&disk.name, me, is_used, &time_is_over()) {
        Ok(asked) => asked,
        Err(Unfit::Busy) => return false,
        Err(why) => {
            nobody_is_asked(Some(disk.name), disk.sectors, why);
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
            let ended = mounted(target, another_is_vouched(&asked.name));
            install::repair_over(me);
            told(&asked.name, ended, floor_untold);
        }
    }
    true
}

/// This image keeps a floor in the TPM, and the TPM did not say it in this start, or had none: it may have been cleared. The person
/// who is asked is told.
fn floor_untold() -> bool {
    #[cfg(feature = "tpm")]
    return super::tpm::floor_lost() || super::tpm::floors_made() || super::tpm::floor_at_zero();
    #[cfg(not(feature = "tpm"))]
    false
}

/// `late`: nothing more is read of a disk that is only looked at.
struct Mounted<F> {
    target: Target,
    late: F,
}

impl<F: Fn() -> bool + Sync> usbvol::Disk for Mounted<F> {
    fn sectors(&self) -> u64 {
        self.target.sectors()
    }
    fn block_shift(&self) -> u8 {
        self.target.block_shift()
    }
    fn read(&self, sector: u64, count: u32, buf: &mut [u8]) -> Result<(), ()> {
        if (self.late)() {
            return Err(());
        }
        let bytes = buf.get_mut(..count as usize * SECTOR).ok_or(())?;
        self.target.read(sector, bytes).map_err(|_| ())
    }
    fn write(&self, sector: u64, count: u32, buf: &[u8], preflush: bool) -> Result<(), ()> {
        let bytes = buf.get(..count as usize * SECTOR).ok_or(())?;
        let flags = if preflush { azos_devif::block::FLAG_PREFLUSH } else { 0 };
        self.target.write(sector, bytes, flags).map_err(|_| ())
    }
    fn is_taken(&self, guid: &[u8; 16]) -> bool {
        *guid != self.target.part().guid
    }
    fn flush(&self) -> Result<(), FlushError> {
        self.target.flush().map_err(FlushError::from)
    }
}

fn mount(target: Target, late: impl Fn() -> bool + Sync + 'static) -> Result<(), RepairRefusal> {
    // One for each mount: a descriptor may outlive it.
    let disk: &'static Mounted<_> = Box::leak(Box::new(Mounted { target, late }));
    usbvol::mount(disk, REPAIR_PATH).map(drop).map_err(|why| {
        azos_records::kwarn!("[REPAIR] the partition is not mounted: {:?}", why);
        RepairRefusal::Volume
    })
}

fn let_go() -> bool {
    let left = usbvol::eject_own();
    // The next volume with these stamps is another one.
    azos_syscall::image_cache::forget_fs(azos_syscall::file_ops::STAMP_FS_REMOVABLE);
    matches!(left, Some(Ok(_)))
}

/// Does the TPM vouch for the floors of a disk of this machine that is not `asked`? It vouches for one: when the wrong disk was
/// chosen, the right one would start no more. The others are only read. The person was told of the ones that cannot be.
fn another_is_vouched(asked: &DiskName) -> bool {
    let others: Vec<DiskName> = used_disks().map(|b| b.name).filter(|name| name != asked).collect();
    others.iter().any(|name| {
        let late = time_is_over();
        let Ok(target) = install::look_at(name, is_used, &late) else { return false };
        if mount(target, late).is_err() {
            azos_records::kwarn!("[REPAIR] {}, {}: it is not known whether the TPM vouches for this disk", name.path, name.id);
            return false;
        }
        let vouched = azos_ota::repair_volume::ota_volume_vouched(&usbvol::USB_FS, REPAIR_PATH);
        let_go();
        if vouched {
            azos_records::kwarn!("[REPAIR] the TPM vouches for {}, {}", name.path, name.id);
        }
        vouched
    })
}

/// Mount the partition, repair the system on it, and let go of it.
fn mounted(target: Target, elsewhere: bool) -> Result<Repaired, Refused> {
    // It is written as long as it takes: cut, it would have to be repaired again.
    mount(target, || false)?;
    let mut buf = alloc::vec![0u8; RUN];
    let clock = azos_recovery::families::wall_secs();
    let ended = azos_ota::repair_volume::ota_repair_volume(&usbvol::USB_FS, REPAIR_PATH, elsewhere, clock, &mut buf);
    let left = let_go();
    ended.and_then(|done| if left { Ok(done) } else { Err(RepairRefusal::Storage.into()) })
}

/// The reason as the person reads it, 40 letters at most.
const fn words(why: RepairRefusal) -> &'static str {
    match why {
        RepairRefusal::NotRefused | RepairRefusal::NotRecovery | RepairRefusal::FloorLowered | RepairRefusal::Medium => "this is no start of a recovery medium",
        RepairRefusal::Storage => "the disk or the TPM did not keep it",
        RepairRefusal::OtherKey => "no system signed by this medium's key",
        RepairRefusal::RecordLost => "its record is lost, and no TPM knows it",
        RepairRefusal::OtherFormat => "its record is of another version",
        RepairRefusal::NotVouched => "the TPM takes no floors for this disk",
        RepairRefusal::FloorUnknown => "the TPM does not say what it knows",
        RepairRefusal::KeyRecords => "this medium lacks its newest key records",
        RepairRefusal::Older => "this medium is older than this machine",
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
const ONE_DISK: &str = "Take other disks out, then start again.";
const NOT_ASKED: &str = "Nobody is asked about this disk:";
const _: () = assert!(trusted_screen::fit(&ALL) && trusted_screen::fit(&[NOT_ASKED]) && trusted_screen::fit(&DONE) && trusted_screen::fit(&[AS_BEFORE, AGAIN, ONE_DISK]), "a line is cut on the screen");

/// The `boot-meta-repair` subject of another disk's system, alone when it was repaired and with the [`RepairRefusal`] when not.
const OTHER_DISK: u32 = 16;

/// Record it, and leave it on the screen for a while.
fn told(name: &DiskName, ended: Result<Repaired, Refused>, floor_untold: bool) {
    let (id, detail) = (name.record_id(), record_detail(&ended, floor_untold));
    let tag = install::number(name).map_or(DiskTag(0), DiskTag);
    let (head, lines, note) = match ended {
        Ok(Repaired { set, anew }) => {
            azos_decision::record(Rule::BootMetaRepair, Verdict::Admit, OTHER_DISK, [id, u64::from(set.sec_epoch), detail]);
            azos_records::kprintln!("[REPAIR] {}, {}, in the records {}: its system was repaired, epoch {}. It starts without the medium",
                name.path, name.id, id, set.sec_epoch);
            if anew {
                azos_records::kwarn!("[REPAIR] the TPM knew other floors than that disk's, an older image: it vouches for the disk's now, version {}", set.fw_version);
                (Text::<40>::of(format_args!("Disk {tag}: its floors began again")), DONE, " Its floors began again.")
            } else {
                (Text::of(format_args!("Disk {tag}")), DONE, "")
            }
        }
        Err(Refused { why, set }) => {
            azos_decision::record(Rule::BootMetaRepair, Verdict::Refuse, OTHER_DISK + why as u32, [id, 0, detail]);
            azos_records::kwarn!("[REPAIR] {}, {}, in the records {}: NOT repaired: {}{}",
                name.path, name.id, id, words(why), Detail(set));
            let after = match why {
                RepairRefusal::Storage => AGAIN,
                RepairRefusal::NotVouched => ONE_DISK,
                _ => AS_BEFORE,
            };
            (Text::of(format_args!("Disk {tag}: NOT repaired")), [words(why), after], "")
        }
    };
    let line = Text::<160>::of(format_args!("\n[TRUSTED] Disk {tag}: {} {}{note}\n", lines[0], lines[1]));
    keep_up(&[head.bytes(), lines[0].as_bytes(), lines[1].as_bytes()], line.bytes(), TOLD_S);
}

/// The system of this disk cannot be repaired: say which it is, and why.
fn nobody_is_asked(name: Option<DiskName>, sectors: u64, why: Unfit) {
    let (mb, why) = (sectors / 2048, why.words());
    let place = match name {
        Some(name) => {
            azos_records::kwarn!("[REPAIR] nobody is asked about {}, {}, {} MB: {}", name.path, name.id, mb, why);
            Text::<40>::of(format_args!("{}, {mb} MB", name.path))
        }
        None => {
            azos_records::kwarn!("[REPAIR] nobody is asked about a disk of {} MB: {}", mb, why);
            Text::of(format_args!("{mb} MB"))
        }
    };
    let line = Text::<160>::of(format_args!("\n[TRUSTED] {NOT_ASKED} {}: {why}. Its system is not repaired.\n", core::str::from_utf8(place.bytes()).unwrap_or("?")));
    keep_up(&[NOT_ASKED.as_bytes(), place.bytes(), why.as_bytes()], line.bytes(), UNASKED_S);
}

/// `lines` on the screen, or `serial` on the UART, for `secs`, or for what is left of them when a question goes.
fn keep_up(lines: &[&[u8]], serial: &[u8], secs: u64) {
    let until = azos_time::now_ms() + secs * 1000;
    while azos_time::now_ms() < until {
        let show = |_: &mut Option<install_target::Up>| trusted_screen::show(lines, serial);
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
