// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The disk an installer may write whole (Kconfig `BLK_INSTALL_TARGET`). A blank disk has no GUID, so it is known by where it is and by its serial number or WWN, and no signed row can name it.
//! What stands in for the name is a person: the row holds the right to ask (`block.install_target`), the kernel shows the disk where no program can write, and only the answer opens it, for that disk and until its partitions are named.
//! Only a disk with nothing on it is opened. What becomes of one with data is the build's to say ([`UsedRule`]). The boot disk is never here: it has no place among the data disks. What was opened is closed when the task that asked ends.

use crate::data_disks::{self, Life, Step};
use crate::registry::{Disk, Miss};
use azos_drv_api::block::DiskName;
use azos_sync::SpinLock;
use core::sync::atomic::{AtomicU32, Ordering};

pub const ON: bool = cfg!(feature = "install-target");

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

/// What a question is about, and the task that asked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Asked {
    disk: Life,
    name: DiskName,
    by: u32,
    question: u32,
    /// Once erased it is open: the person said yes to both.
    opens: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Idle,
    /// May the installer write it?
    Asked(Asked),
    /// May the kernel erase it?
    AskedErase(Asked),
    /// They said yes. It waits for [`erase_due`].
    EraseDue(Asked),
    /// A turn of [`erase_due`] is at it.
    Erasing,
    /// The disk erases itself, and is looked at in each turn of [`erase_due`]: parts of 65536.
    OwnErase(Asked, u16),
    Erased(Erase),
    Refused,
    Open(Asked),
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

/// The `n`-th disk with nothing on it, or with something. The order says nothing: a disk is asked for by the digest of its name.
pub fn offered(n: usize, used: bool) -> Option<Blank> {
    data_disks::offered().filter(|(_, b)| b.used == used).nth(n).map(|(_, b)| b)
}

/// Put the disk whose name has `digest` before the person, for task `by`: to write it, or with `erase` to erase one that is used. The caller shows it, and [`answer`]s.
/// Canary `install-open-unasked-canary`: it is open at once.
pub fn ask(digest: u64, erase: bool, by: u32) -> Result<Blank, Why> {
    let mut with = data_disks::offered().filter(|(_, b)| b.name.digest() == digest);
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
    // Nobody holds a capability to a blank disk, but it was looked at a while ago.
    if !blank.used && !data_disks::still_blank(disk) {
        return Err(Why::Used);
    }
    let mut phase = PHASE.lock();
    if matches!(*phase, Phase::Asked(_) | Phase::AskedErase(_) | Phase::EraseDue(_) | Phase::Erasing | Phase::OwnErase(..)) {
        return Err(Why::Busy);
    }
    let question = QUESTIONS.fetch_add(1, Ordering::Relaxed).wrapping_add(1).max(1);
    let asked = Asked { disk, name: blank.name, by, question, opens: !erase };
    *phase = match blank.used {
        true => Phase::AskedErase(asked),
        false if cfg!(feature = "install-open-unasked-canary") => Phase::Open(asked),
        false => Phase::Asked(asked),
    };
    Ok(Blank { question, opens: !erase, ..blank })
}

/// Is question number `question` still before the person?
pub fn waiting(question: u32) -> bool {
    matches!(*PHASE.lock(), Phase::Asked(a) | Phase::AskedErase(a) if a.question == question)
}

/// The person's word on question number `question`: a later one is not answered by it. A disk that left meanwhile is neither opened nor erased, and neither is another in its place.
/// It touches no disk, because the task that reads the keyboards may be the one that serves this disk.
pub fn answer(question: u32, yes: bool) {
    let mut phase = PHASE.lock();
    let (asked, erase) = match *phase {
        Phase::Asked(a) if a.question == question => (a, false),
        Phase::AskedErase(a) if a.question == question => (a, true),
        _ => return,
    };
    *phase = match yes && data_disks::of(asked.disk).is_some() {
        false => Phase::Refused,
        true if erase => Phase::EraseDue(asked),
        true => Phase::Open(asked),
    };
}

/// A turn of erasing the disk a person said yes to, when task `by` is the one that asked. Once it is over: which it was, and what it came to.
/// It waits for the disk, so `by` calls it itself, with nothing held; for a disk that erases itself it does not wait, and has to be called again.
pub fn erase_due(by: u32) -> Option<(DiskName, Erase)> {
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
        *phase = Phase::Erasing;
        (a, first)
    };
    let how = match data_disks::erase(asked.disk, first) {
        Step::Running(part) => {
            *PHASE.lock() = Phase::OwnErase(asked, part);
            return None;
        }
        Step::Over(how) => how,
    };
    *PHASE.lock() = match how {
        Erase::Failed => Phase::Refused,
        _ if asked.opens => Phase::Open(asked),
        how => Phase::Erased(how),
    };
    Some((asked.name, how))
}

pub fn answered() -> Answer {
    match *PHASE.lock() {
        Phase::Idle => Answer::None,
        Phase::Asked(_) | Phase::AskedErase(_) | Phase::EraseDue(_) | Phase::Erasing => Answer::Waiting,
        Phase::OwnErase(_, part) => Answer::Erasing(part),
        Phase::Refused => Answer::Refused,
        Phase::Erased(how) => Answer::Erased(how),
        Phase::Open(a) => data_disks::of(a.disk).map_or(Answer::Refused, |_| Answer::Open),
    }
}

/// Task `by` ended. `true` when what it asked, or was given, ended with it: whoever has the right after it asks again.
/// Canary `install-open-outlives-holder-canary`: it stays open.
pub fn holder_gone(by: u32) -> bool {
    let mut phase = PHASE.lock();
    let theirs = matches!(*phase, Phase::Asked(a) | Phase::AskedErase(a) | Phase::EraseDue(a) | Phase::OwnErase(a, _) | Phase::Open(a) if a.by == by);
    if theirs && !cfg!(feature = "install-open-outlives-holder-canary") {
        if let Phase::OwnErase(a, _) = *phase {
            data_disks::leave(a.disk);
        }
        *phase = Phase::Idle;
    }
    theirs
}

/// `(disk, start, sectors)` of the open disk: all of it.
pub(crate) fn window() -> Result<(Disk, u64, u64), Miss> {
    let Phase::Open(a) = *PHASE.lock() else { return Err(Miss::Closed) };
    let (hw, _) = data_disks::of(a.disk).ok_or(Miss::Gone)?;
    Ok((a.disk.disk(), 0, hw.caps().sectors))
}

/// The installer is done: make what it wrote durable, read the table again and name the partitions. The disk is closed, and is a data disk like any other from here on. Returns how many partitions have a name.
pub fn named() -> Result<usize, Why> {
    let Phase::Open(a) = *PHASE.lock() else { return Err(Why::Closed) };
    let n = data_disks::name_again(a.disk)?;
    *PHASE.lock() = Phase::Idle;
    Ok(n)
}

#[cfg(not(target_os = "none"))]
pub fn reset_for_tests() {
    *PHASE.lock() = Phase::Idle;
    set_used_rule_for_tests(UsedRule::Separate);
}
