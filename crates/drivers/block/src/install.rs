// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The disk an installer may write whole (Kconfig `BLK_INSTALL_TARGET`). A blank disk has no GUID, so it is known by where it is and by its serial number or WWN, and no signed row can name it.
//! What stands in for the name is a person: the row holds the right to ask (`block.install_target`), the kernel shows the disk where no program can write, and only the answer opens it, for that disk and until its partitions are named.
//! Only a disk with nothing on it is opened. What becomes of one with data is the build's to say ([`UsedRule`]). The boot disk is never here: it has no place among the data disks. What was opened is closed when the task that asked ends.

use crate::data_disks::{self, Life, Step};
use crate::registry::{Disk, Miss};
use azos_drv_api::block::DiskName;
#[cfg(feature = "repair-target")]
use azos_drv_api::block::{BlockDev as _, BlockError, SECTOR};
use azos_sync::SpinLock;
use core::sync::atomic::{AtomicU32, Ordering};

pub const ON: bool = cfg!(feature = "install-target");
/// A person may be asked about a disk: for an installer, or for the kernel's own repair ([`ask_repair`], Kconfig `BLK_REPAIR_TARGET`).
pub const ASKS: bool = ON || cfg!(feature = "repair-target");

/// What becomes of a disk with something written on it (Kconfig choice `BLK_INSTALL_USED`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UsedRule {
    /// Refused, until a person said to a question of its own that all of it may be erased.
    Separate,
    /// One question for both: a yes erases it and opens it.
    OneYes,
    /// Refused, and never erased.
    Never,
}

const BUILT: UsedRule = if azos_limits::BLK_INSTALL_USED_ONE_YES {
    UsedRule::OneYes
} else if azos_limits::BLK_INSTALL_USED_SEPARATE {
    UsedRule::Separate
} else {
    UsedRule::Never
};

#[cfg(target_os = "none")]
fn used_rule() -> UsedRule {
    BUILT
}

#[cfg(not(target_os = "none"))]
static RULE: SpinLock<UsedRule> = SpinLock::new(BUILT);

#[cfg(not(target_os = "none"))]
fn used_rule() -> UsedRule {
    *RULE.lock()
}

/// Have `rule` instead of the build's: a test of each value in one build.
#[cfg(not(target_os = "none"))]
pub fn set_used_rule_for_tests(rule: UsedRule) {
    *RULE.lock() = rule;
}

/// A disk that is not the boot disk and says which it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Blank {
    pub name: DiskName,
    pub sectors: u64,
    /// Log2 of its logical block, which its partition table counts in.
    pub block_shift: u8,
    /// Something is written on it.
    pub used: bool,
    /// A yes to the question opens it. With `used`, it is erased first.
    pub opens: bool,
    /// The number of the question about it. 0: only listed.
    pub question: u32,
}

/// A disk as it was shown to a person.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Shown {
    pub name: DiskName,
    pub sectors: u64,
    /// `HwQueue::arrivals` then. One that was pulled since is asked about again, though it is the same.
    pub arrivals: u32,
}

/// What a question is about, and the task that asked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Asked {
    disk: Life,
    shown: Shown,
    by: u32,
    question: u32,
    /// Once erased it is open: the person said yes to both.
    opens: bool,
    /// When the question's time is over, in ms of the clock its caller reads. A yes nobody has acted on ends then too.
    until: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Idle,
    /// May the installer write it?
    Asked(Asked),
    /// May the kernel erase it?
    AskedErase(Asked),
    /// They said yes. It waits for [`open_due`].
    OpenDue(Asked),
    /// They said yes. It waits for [`erase_due`].
    EraseDue(Asked),
    /// [`open_due`] or a turn of [`erase_due`] is at it.
    Working(Asked),
    /// The disk erases itself, and is looked at in each turn of [`erase_due`]: parts of 65536.
    OwnErase(Asked, u16),
    Erased(Erase),
    Refused,
    /// They said yes, and it was not done.
    NotDone,
    Open(Asked),
    /// May the kernel repair the system on it?
    #[cfg(feature = "repair-target")]
    AskedRepair(Asked, Part),
    /// They said yes. It waits for [`repair_due`].
    #[cfg(feature = "repair-target")]
    RepairDue(Asked, Part),
    /// Its [`Target`] is written, until [`repair_over`].
    #[cfg(feature = "repair-target")]
    Repairing(Asked),
}

impl Phase {
    /// A question that is up, or whose yes has still to be done.
    fn busy(&self) -> bool {
        match self {
            Phase::Asked(_) | Phase::AskedErase(_) | Phase::OpenDue(_) | Phase::EraseDue(_) | Phase::Working(_) | Phase::OwnErase(..) => true,
            #[cfg(feature = "repair-target")]
            Phase::AskedRepair(..) | Phase::RepairDue(..) | Phase::Repairing(_) => true,
            Phase::Idle | Phase::Erased(_) | Phase::Refused | Phase::NotDone | Phase::Open(_) => false,
        }
    }

    /// The question that is up.
    fn asked(&self) -> Option<Asked> {
        match self {
            Phase::Asked(a) | Phase::AskedErase(a) => Some(*a),
            #[cfg(feature = "repair-target")]
            Phase::AskedRepair(a, _) => Some(*a),
            _ => None,
        }
    }
}

/// What an erase came to. After all but the first the disk is blank.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Erase {
    Failed,
    /// Zeros over the tables and the heads of its file systems. The disk has no command that erases all of it and nothing else.
    Edges,
    /// The same zeros. It has such a command, which failed, or after which what was there could still be read, or was not known.
    EdgesOnly,
    /// The disk erased all of itself, and nothing read before could be read after.
    Whole,
}

/// What became of the last question.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    None,
    Waiting,
    /// They said yes, and the disk erases itself: parts of 65536.
    Erasing(u16),
    Open,
    Refused,
    /// They said yes, and the disk is not the one they were shown or not as it was, or its erase failed.
    NotDone,
    /// It is a blank one now: to write it is another question.
    Erased(Erase),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    /// No disk has the name, or two have, or a blank one was to be erased.
    NoDisk,
    /// Something is written on it, and the build's [`UsedRule`] does not have this done to it.
    Used,
    /// Another question is before the person, or the kernel itself has a volume or swap on the disk.
    Busy,
    /// No disk is open.
    Closed,
    /// There is no partition table with names. What was written is durable, and the disk is still open.
    Table,
    /// What was written could not be made durable. The disk is still open.
    Lost,
    /// Its table gives a partition a GUID that another has already, or one that a grant could not tell from it. The disk is still open.
    Twin,
}

static PHASE: SpinLock<Phase> = SpinLock::new(Phase::Idle);
static QUESTIONS: AtomicU32 = AtomicU32::new(0);
/// Of the numbers of this boot ([`number`]).
static KEY: SpinLock<Option<[u64; 2]>> = SpinLock::new(None);

azos_common::ro_hook! {
    /// Fill it with secret random bytes. `false`: there is no seed for them yet.
    static DRAW: fn(&mut [u8]) -> bool;
}

pub fn set_draw(draw: fn(&mut [u8]) -> bool) {
    DRAW.set(draw);
}

/// What a program says a disk by, and a person tells it by in its short form. Its key is drawn once per boot, so nobody can prepare a disk that has the number of another. `None`: there is no seed yet.
pub fn number(name: &DiskName) -> Option<u64> {
    let key = *KEY.lock();
    let key = match key {
        Some(key) => key,
        None => {
            let mut b = [[0u8; 8]; 2];
            if !DRAW.get()?(b.as_flattened_mut()) {
                return None;
            }
            // The first one stays, whoever drew it.
            *KEY.lock().get_or_insert(b.map(u64::from_le_bytes))
        }
    };
    Some(name.digest(&key))
}

/// The `n`-th disk with nothing on it, or with something. The order says nothing: a disk is asked for by its [`number`].
pub fn offered(n: usize, used: bool) -> Option<Blank> {
    data_disks::offered().filter(|(_, b)| b.used == used).nth(n).map(|(_, b)| b)
}

/// Put the disk with [`number`] `called` before the person, for task `by`: to write it, or with `erase` to erase one that is used. The caller shows it, and [`answer`]s.
/// Canary `install-open-unasked-canary`: it is open at once.
pub fn ask(called: u64, erase: bool, by: u32) -> Result<Blank, Why> {
    let mut with = data_disks::offered().filter(|(_, b)| number(&b.name) == Some(called));
    let (disk, blank) = with.next().ok_or(Why::NoDisk)?;
    if with.next().is_some() || (erase && !blank.used) {
        return Err(Why::NoDisk);
    }
    let allowed = match used_rule() {
        UsedRule::Separate => erase,
        UsedRule::OneYes => true,
        UsedRule::Never => false,
    };
    if blank.used && !allowed {
        return Err(Why::Used);
    }
    if blank.used && data_disks::held(disk) {
        return Err(Why::Busy);
    }
    // Before it is looked at: what is read is then the disk of this count, or of a later one that `is` tells from it.
    let arrivals = data_disks::arrivals(disk);
    if blank.used {
        data_disks::meet(disk);
    }
    // Nobody holds a capability to a blank disk, but it was looked at a while ago.
    if !blank.used && !data_disks::still_blank(disk) {
        return Err(Why::Used);
    }
    let mut phase = PHASE.lock();
    if phase.busy() {
        return Err(Why::Busy);
    }
    let question = next_question();
    let shown = Shown { name: blank.name, sectors: blank.sectors, arrivals };
    let asked = Asked { disk, shown, by, question, opens: !erase, until: 0 };
    *phase = match blank.used {
        true => Phase::AskedErase(asked),
        false if cfg!(feature = "install-open-unasked-canary") => Phase::Open(asked),
        false => Phase::Asked(asked),
    };
    Ok(Blank { question, opens: !erase, ..blank })
}

fn next_question() -> u32 {
    QUESTIONS.fetch_add(1, Ordering::Relaxed).wrapping_add(1).max(1)
}

/// Is question number `question` still before the person?
pub fn waiting(question: u32) -> bool {
    PHASE.lock().asked().is_some_and(|a| a.question == question)
}

/// The person's word on question number `question`: a later one is not answered by it. A disk that left meanwhile is neither opened nor erased, and neither is another in its place.
/// It touches no disk, because the task that reads the keyboards may be the one that serves this disk. `until`: when the question ends.
/// `true`: the task that asked has the rest to do, in [`open_due`], [`erase_due`] or [`repair_due`].
pub fn answer(question: u32, yes: bool, until: u64) -> bool {
    let mut phase = PHASE.lock();
    let Some(asked) = phase.asked().filter(|a| a.question == question) else { return false };
    let due = yes && data_disks::of(asked.disk).is_some();
    let asked = Asked { until, ..asked };
    *phase = match *phase {
        _ if !due => if yes { Phase::NotDone } else { Phase::Refused },
        Phase::AskedErase(_) => Phase::EraseDue(asked),
        #[cfg(feature = "repair-target")]
        Phase::AskedRepair(_, part) => Phase::RepairDue(asked, part),
        _ => Phase::OpenDue(asked),
    };
    due
}

/// Open the blank disk a person said yes to, when task `by` is the one that asked. `true`: it is open. `false`: their question was over at `now`, it is not the disk they were shown, or something is written on it by now.
/// It reads the disk, so `by` calls it itself, with nothing held.
pub fn open_due(by: u32, now: u64) -> Option<(DiskName, bool)> {
    let asked = {
        let mut phase = PHASE.lock();
        let Phase::OpenDue(a) = *phase else { return None };
        if a.by != by {
            return None;
        }
        *phase = Phase::Working(a);
        a
    };
    // In this order: what was read as blank is then the disk that was asked about.
    let open = now < asked.until && data_disks::still_blank(asked.disk) && data_disks::is(asked.disk, &asked.shown);
    *PHASE.lock() = if open { Phase::Open(asked) } else { Phase::NotDone };
    Some((asked.shown.name, open))
}

/// A turn of erasing the disk a person said yes to, when task `by` is the one that asked. Once it is over: which it was, and what it came to.
/// It waits for the disk, so `by` calls it itself, with nothing held; for a disk that erases itself it does not wait, and has to be called again.
/// A yes whose question is over at `now`, and a disk that is not the one asked about, erase nothing: it is asked again.
pub fn erase_due(by: u32, now: u64) -> Option<(DiskName, Erase)> {
    let (asked, first) = {
        let mut phase = PHASE.lock();
        let (a, first) = match *phase {
            Phase::EraseDue(a) => (a, true),
            Phase::OwnErase(a, _) => (a, false),
            _ => return None,
        };
        if a.by != by {
            return None;
        }
        *phase = Phase::Working(a);
        (a, first)
    };
    let how = if first && now >= asked.until {
        Erase::Failed
    } else {
        match data_disks::erase(asked.disk, &asked.shown, first) {
            Step::Running(part) => {
                *PHASE.lock() = Phase::OwnErase(asked, part);
                return None;
            }
            Step::Over(how) => how,
        }
    };
    *PHASE.lock() = match how {
        Erase::Failed => Phase::NotDone,
        _ if asked.opens => Phase::Open(asked),
        how => Phase::Erased(how),
    };
    Some((asked.shown.name, how))
}

pub fn answered() -> Answer {
    // Not under the lock: a USB disk is asked with a mutex.
    let phase = *PHASE.lock();
    match phase {
        Phase::Idle => Answer::None,
        Phase::OwnErase(_, part) => Answer::Erasing(part),
        busy if busy.busy() => Answer::Waiting,
        Phase::Refused => Answer::Refused,
        Phase::Erased(how) => Answer::Erased(how),
        Phase::Open(a) if data_disks::is(a.disk, &a.shown) => Answer::Open,
        _ => Answer::NotDone,
    }
}

/// Task `by` ended. `true` when what it asked, or was given, ended with it: whoever has the right after it asks again.
/// Canary `install-open-outlives-holder-canary`: it stays open.
pub fn holder_gone(by: u32) -> bool {
    let mut phase = PHASE.lock();
    let theirs = matches!(*phase, Phase::Asked(a) | Phase::AskedErase(a) | Phase::OpenDue(a) | Phase::EraseDue(a) | Phase::OwnErase(a, _) | Phase::Open(a) if a.by == by);
    if theirs && !cfg!(feature = "install-open-outlives-holder-canary") {
        if let Phase::OwnErase(a, _) = *phase {
            data_disks::leave(a.disk);
        }
        *phase = Phase::Idle;
    }
    theirs
}

/// `(disk, start, sectors)` of the open disk: all of it. Asked for each request, and it says what is there now. A disk put in after
/// this is the queue's to notice, by [`writing`]: a write submitted while the window is open is not started, for the first time or
/// again after a reset, once [`HwQueue::arrivals`](azos_drv_api::block::HwQueue::arrivals) is not the person's any more.
/// That holds for a driver that counts arrivals. It does not hold for a read, nor for a write the device has already, which is the driver's to end.
pub(crate) fn window() -> Result<(Disk, u64, u64), Miss> {
    let Phase::Open(a) = *PHASE.lock() else { return Err(Miss::Closed) };
    if data_disks::is(a.disk, &a.shown) { Ok((Disk::Data(a.disk), 0, a.shown.sectors)) } else { Err(Miss::Gone) }
}

/// The disk that is open, being erased or repaired, and its arrivals when the person was asked.
pub fn writing() -> Option<(Life, u32)> {
    match *PHASE.lock() {
        Phase::Open(a) | Phase::Working(a) => Some((a.disk, a.shown.arrivals)),
        #[cfg(feature = "repair-target")]
        Phase::Repairing(a) => Some((a.disk, a.shown.arrivals)),
        _ => None,
    }
}

/// The installer is done: make what it wrote durable, read the table again and name the partitions. The disk is closed, and is a data disk like any other from here on. Returns how many partitions have a name.
pub fn named() -> Result<usize, Why> {
    let Phase::Open(a) = *PHASE.lock() else { return Err(Why::Closed) };
    if !data_disks::is(a.disk, &a.shown) {
        return Err(Why::Closed);
    }
    let n = data_disks::name_again(a.disk)?;
    *PHASE.lock() = Phase::Idle;
    Ok(n)
}

/// The one partition a repair writes.
#[cfg(feature = "repair-target")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Part {
    pub guid: azos_drv_api::partition::Guid,
    pub start: u64,
    pub sectors: u64,
}

/// Why no person is asked whether the system of a disk may be repaired.
#[cfg(feature = "repair-target")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unfit {
    /// Another question is before the person, or an installer has a disk open: it can be asked later.
    Busy,
    Gone,
    /// The kernel has a volume or swap on it, or had its repair in this start.
    Held,
    NoSerial,
    /// No table, or one whose partitions have no GUID.
    NoNames,
    Damaged,
    Unread,
    /// Its time was over before it was read.
    Slow,
    /// No FAT32 partition but those a signed row uses.
    NoSystem,
}

#[cfg(feature = "repair-target")]
impl Unfit {
    pub(crate) fn of(e: azos_drv_api::partition::PartError) -> Self {
        if e == azos_drv_api::partition::PartError::Io { Unfit::Unread } else { Unfit::Damaged }
    }

    /// For the person, 40 letters at most.
    #[must_use]
    pub const fn words(self) -> &'static str {
        match self {
            Unfit::Busy => "it has to wait for another question",
            Unfit::Gone => "it was taken out",
            Unfit::Held => "this start uses it already",
            Unfit::NoSerial => "it does not say its serial number",
            Unfit::NoNames => "its partitions have no names (no GPT)",
            Unfit::Damaged => "its partition table is damaged",
            Unfit::Unread => "it cannot be read",
            Unfit::Slow => "it did not answer in its time",
            Unfit::NoSystem => "it has no system partition (FAT32)",
        }
    }
}

/// A disk no person is asked about.
#[cfg(feature = "repair-target")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unasked {
    pub name: Option<DiskName>,
    pub sectors: u64,
    pub why: Unfit,
}

/// Put the used disk `name` before the person, for the kernel's task `by`: may the system on its first FAT32 partition that is not
/// `taken` be repaired? An installer's open disk is not taken from it. The disk is read until `late` says that its time is over.
#[cfg(feature = "repair-target")]
pub fn ask_repair(name: &DiskName, by: u32, taken: impl Fn(&azos_drv_api::partition::Guid) -> bool, late: &dyn Fn() -> bool) -> Result<Blank, Unfit> {
    let (disk, blank) = data_disks::offered().find(|(_, b)| b.used && b.name == *name).ok_or(Unfit::Gone)?;
    if data_disks::held(disk) {
        return Err(Unfit::Held);
    }
    let shown = Shown { name: blank.name, sectors: blank.sectors, arrivals: data_disks::arrivals(disk) };
    data_disks::meet(disk);
    let part = data_disks::fat32_partition(disk, taken, late)?;
    let mut phase = PHASE.lock();
    if phase.busy() || matches!(*phase, Phase::Open(_)) {
        return Err(Unfit::Busy);
    }
    let question = next_question();
    *phase = Phase::AskedRepair(Asked { disk, shown, by, question, opens: false, until: 0 }, part);
    Ok(Blank { question, ..blank })
}

/// The used disk `name`, for the kernel to know that a person can be asked about it, and what the TPM knows of it before another is
/// repaired. Nobody is asked, and nothing writes it. It is read until `late` says that its time is over.
#[cfg(feature = "repair-target")]
pub fn look_at(name: &DiskName, taken: impl Fn(&azos_drv_api::partition::Guid) -> bool, late: &dyn Fn() -> bool) -> Result<Target, Unfit> {
    let (disk, blank) = data_disks::offered().find(|(_, b)| b.used && b.name == *name).ok_or(Unfit::Gone)?;
    let shown = Shown { name: blank.name, sectors: blank.sectors, arrivals: data_disks::arrivals(disk) };
    let part = data_disks::fat32_partition(disk, taken, late)?;
    Ok(Target { disk, shown, part, asked: false })
}

/// The disk a person said yes to, when task `by` is the one that asked. `Err`: their question was
/// over at `now`, it is not the disk they were shown, or the kernel has something on it by now. [`repair_over`] ends it.
#[cfg(feature = "repair-target")]
pub fn repair_due(by: u32, now: u64) -> Option<Result<Target, DiskName>> {
    let mut phase = PHASE.lock();
    let Phase::RepairDue(a, part) = *phase else { return None };
    if a.by != by {
        return None;
    }
    // Working, not idle: the disk is asked with nothing held.
    *phase = Phase::Working(a);
    drop(phase);
    let theirs = now < a.until && data_disks::is(a.disk, &a.shown) && !data_disks::held(a.disk) && data_disks::hold(a.disk).is_some();
    *PHASE.lock() = if theirs { Phase::Repairing(a) } else { Phase::NotDone };
    Some(if theirs { Ok(Target { disk: a.disk, shown: a.shown, part, asked: true }) } else { Err(a.shown.name) })
}

/// Nothing writes the [`Target`] of task `by` any more.
#[cfg(feature = "repair-target")]
pub fn repair_over(by: u32) {
    let mut phase = PHASE.lock();
    if matches!(*phase, Phase::Repairing(a) if a.by == by) {
        *phase = Phase::Idle;
    }
}

/// The disk of a repair. It reads all of it, for its table, and writes one partition.
#[cfg(feature = "repair-target")]
#[derive(Clone, Copy, Debug)]
pub struct Target {
    disk: Life,
    shown: Shown,
    part: Part,
    /// A person was asked about it. Without, it is only read ([`look_at`]).
    asked: bool,
}

#[cfg(feature = "repair-target")]
impl Target {
    /// Only while the repair runs, and only the disk the person was shown.
    fn medium(&self) -> Result<crate::blkdev::Medium, BlockError> {
        let open = !self.asked || matches!(*PHASE.lock(), Phase::Repairing(a) if a.disk == self.disk && a.shown == self.shown);
        if open && data_disks::is(self.disk, &self.shown) { Ok(crate::blkdev::Medium::Data(self.disk)) } else { Err(BlockError::NoDevice) }
    }

    pub fn part(&self) -> &Part {
        &self.part
    }

    pub fn sectors(&self) -> u64 {
        self.shown.sectors
    }

    pub fn block_shift(&self) -> u8 {
        data_disks::of(self.disk).map_or(azos_drv_api::block::SECTOR_SHIFT, |d| d.hw.caps().block_shift)
    }

    pub fn read(&self, sector: u64, buf: &mut [u8]) -> Result<(), BlockError> {
        self.medium()?.read(sector, buf)
    }

    /// Canary `repair-any-sector-canary`: outside the partition too.
    pub fn write(&self, sector: u64, buf: &[u8], flags: u32) -> Result<(), BlockError> {
        let end = sector.checked_add((buf.len() / SECTOR) as u64);
        let inside = sector >= self.part.start && end.is_some_and(|end| end <= self.part.start.saturating_add(self.part.sectors));
        if !self.asked || (!inside && !cfg!(feature = "repair-any-sector-canary")) {
            return Err(BlockError::Refused);
        }
        self.medium()?.write_flagged(sector, buf, flags)
    }

    pub fn flush(&self) -> Result<(), BlockError> {
        self.medium()?.flush()
    }
}

/// Forget the key of the numbers, as at a boot.
#[cfg(not(target_os = "none"))]
pub fn forget_key_for_tests() {
    *KEY.lock() = None;
}

#[cfg(not(target_os = "none"))]
pub fn reset_for_tests() {
    *PHASE.lock() = Phase::Idle;
    *KEY.lock() = Some([1, 2]);
    set_used_rule_for_tests(UsedRule::Separate);
}
