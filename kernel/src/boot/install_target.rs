// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The person's word for the disk an installer asks for (`azos_drv_block::install`, Kconfig `BLK_INSTALL_TARGET`).
//! The kernel draws the disk and a code on the trusted screen, so neither a wrong disk nor another text can be put before the person by the program that asks. The code typed with Ctrl and Alt held on an accepted keyboard reaches no program, and opens that disk alone.

use azos_decision::numbers::{DeviceBus, InstallWhy};
use azos_devif::outcome;
use azos_drv_api::block::{DiskName, DiskTag};
use azos_drv_block::install::{self, Answer, Blank, Erase};
use azos_drv_input::vouch::{Pause, Question, Verdict, KEYS};
use azos_records::kprintln;
use azos_sync::kmutex::Mutex;
use azos_sync::SpinLock;
use core::fmt::Write;

use super::trusted_screen;

/// How long the question stays up. The kernel reads each disk of a repair as long, before and after it.
pub(super) const ASK_MS: u64 = azos_limits::BLK_INSTALL_ASK_S as u64 * 1000;

/// What a person is asked about.
#[derive(Clone, Copy)]
pub(super) enum About {
    Disk(Blank),
    #[cfg(feature = "tpm")]
    Floor(super::floor_loss::Asked),
    /// Open safe mode in a start that is held for want of a seed?
    SafeMode,
    /// Repair the system on the disk, in a start of the recovery medium?
    #[cfg(feature = "blk-repair-target")]
    Repair(Blank),
}

impl About {
    /// Whoever can raise one kind of question makes nobody wait for another.
    fn pause(&self) -> &'static SpinLock<Pause> {
        static DISK: SpinLock<Pause> = SpinLock::new(Pause::new());
        static SAFE_MODE: SpinLock<Pause> = SpinLock::new(Pause::new());
        match self {
            About::Disk(_) => &DISK,
            #[cfg(feature = "tpm")]
            About::Floor(asked) => asked.pause(),
            About::SafeMode => &SAFE_MODE,
            #[cfg(feature = "blk-repair-target")]
            About::Repair(_) => {
                static REPAIR: SpinLock<Pause> = SpinLock::new(Pause::new());
                &REPAIR
            }
        }
    }
}

pub(super) struct Up {
    question: Question,
    about: About,
    /// When it comes down, ms.
    until: u64,
    shown: trusted_screen::Shown,
}

/// Taken after the USB gate's lock, never before it.
static UP: Mutex<Option<Up>> = Mutex::new(None);

/// Before the hooks are sealed.
pub(super) fn install() {
    if install::ASKS {
        install::set_draw(azos_crypto::rng::fill);
    }
    if install::ON {
        azos_syscall::block_host::set_install_hooks(show, look, erased, opened);
        if azos_limits::BLK_INSTALL_USED_WEAKER {
            kprintln!("[DISK] an installer may do more to a disk with data than this security level has by default");
            let bus = DeviceBus::InstallTarget.code();
            azos_decision::record(azos_decision::Rule::DeviceAdmission, azos_decision::Verdict::Admit, 0, [bus, 0, InstallWhy::WeakerRule.code()]);
        }
    }
}

/// Text cut at its room: the plane draws no more of a line than that.
pub(super) struct Text<const N: usize> {
    b: [u8; N],
    n: usize,
}

impl<const N: usize> Text<N> {
    pub(super) fn of(args: core::fmt::Arguments<'_>) -> Self {
        let mut t = Text { b: [0; N], n: 0 };
        let _ = t.write_fmt(args);
        t
    }

    pub(super) fn bytes(&self) -> &[u8] {
        &self.b[..self.n]
    }
}

impl<const N: usize> Write for Text<N> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let n = s.len().min(N - self.n);
        self.b[self.n..self.n + n].copy_from_slice(&s.as_bytes()[..n]);
        self.n += n;
        Ok(())
    }
}

/// `f` on the place of the question, or `None` while a new input device is being asked: it waits for the question from here on.
pub(super) fn unless_asking<R>(f: impl FnOnce(&mut Option<Up>) -> R) -> Option<R> {
    #[cfg(any(feature = "usb-hid", feature = "usb-cdc-console"))]
    let gate = super::usb::gate::GATE.lock();
    #[cfg(any(feature = "usb-hid", feature = "usb-cdc-console"))]
    if gate.asking() {
        return None;
    }
    Some(f(&mut UP.lock()))
}

/// Put a question before the person: `draw` shows it with the code that says yes. `Err`: the outcome its caller gets. After a
/// no the next one of its kind waits, so that a program cannot keep the screen from a new keyboard by asking again and again.
pub(super) fn ask(about: About, draw: impl FnOnce(&[u8; 6]) -> Option<trusted_screen::Shown>) -> Result<(), u32> {
    unless_asking(|up| {
        let now = azos_time::now_ms();
        // An installer's next question takes the place of its last one, and of no other's.
        let disk = |a: &About| matches!(a, About::Disk(_));
        let others = up.as_ref().is_some_and(|u| !disk(&u.about) || !disk(&about));
        if others || !about.pause().lock().over(now) {
            return Err(outcome::BUSY);
        }
        let mut random = [0u8; 8];
        if !super::seed_hold::code_bytes(&mut random) {
            return Err(outcome::NOT_READY);
        }
        let code = azos_drv_input::vouch::digits(u64::from_le_bytes(random));
        let shown = draw(&code).ok_or(outcome::NOT_READY)?;
        KEYS.watch(true);
        let until = now.saturating_add(ASK_MS);
        *up = Some(Up { question: Question::new(code, until), about, until, shown });
        Ok(())
    })
    .unwrap_or(Err(outcome::BUSY))
}

/// Put `blank` before the person. `Err`: the outcome its caller gets.
fn show(blank: &Blank) -> Result<(), u32> {
    let Some(number) = install::number(&blank.name) else { return Err(outcome::NOT_READY) };
    let (path, id, tag, mb) = (blank.name.path, blank.name.id, DiskTag(number), blank.sectors / 2048);
    let place = Text::<40>::of(format_args!("{path}, {mb} MB"));
    let which = Text::<40>::of(format_args!("{id}"));
    // The tag is what the installer's list calls the disk.
    let (heading, ask_for) = match (blank.used, blank.opens) {
        (false, _) => (Text::<40>::of(format_args!("Install on the blank disk {tag}?")), "Install the system on"),
        (true, false) => (Text::of(format_args!("ERASE ALL DATA on the disk {tag}?")), "ERASE ALL DATA on"),
        (true, true) => (Text::of(format_args!("ERASE ALL DATA of {tag} and install?")), "ERASE ALL DATA and install the system on"),
    };
    ask(About::Disk(*blank), |code| {
        let line = Text::<288>::of(format_args!(
            "\n[TRUSTED] {ask_for} the disk {path}, {id}, {mb} MB, listed as {tag}{}? To say yes, type {} on an accepted keyboard with Ctrl and Alt held.\n",
            if blank.used { "" } else { ", which is blank" },
            core::str::from_utf8(code).unwrap_or("?"),
        ));
        let shown = trusted_screen::show(
            &[heading.bytes(), place.bytes(), which.bytes(), b"Yes: type this with Ctrl+Alt held", &trusted_screen::spaced(code)],
            line.bytes(),
        );
        if shown.is_none() {
            record(&blank.name, InstallWhy::CannotAsk);
        }
        shown
    })?;
    record(&blank.name, if blank.used { InstallWhy::EraseAsked } else { InstallWhy::Asked });
    Ok(())
}

/// Why a question about a repair is not up.
#[cfg(feature = "blk-repair-target")]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Untold {
    /// Another question is, or nothing can draw a code yet.
    Later,
    NoScreen,
}

#[cfg(feature = "blk-repair-target")]
const _: () = assert!(match azos_ota::repair::floor_warning(true) { Some([line, _]) => trusted_screen::fit(&[line]), None => false }, "a line is cut on the screen");

/// Put `disk`, with the number of its question, before the person: may the system on it be repaired? `floor_untold`: the TPM does
/// not say its floors, which takes the line of the disk's name on the screen. The number in the heading is that name's.
#[cfg(feature = "blk-repair-target")]
pub(super) fn show_repair(disk: &Blank, floor_untold: bool) -> Result<(), Untold> {
    let (path, id, mb) = (disk.name.path, disk.name.id, disk.sectors / 2048);
    let tag = DiskTag(install::number(&disk.name).ok_or(Untold::Later)?);
    let heading = Text::<40>::of(format_args!("Repair the system on disk {tag}?"));
    let place = Text::<40>::of(format_args!("{path}, {mb} MB"));
    let [warning, note] = azos_ota::repair::floor_warning(floor_untold).unwrap_or([""; 2]);
    let which = if floor_untold { Text::<40>::of(format_args!("{warning}")) } else { Text::of(format_args!("{id}")) };
    let mut drawn = true;
    let up = ask(About::Repair(*disk), |code| {
        let line = Text::<400>::of(format_args!(
            "\n[TRUSTED] Repair the system on the disk {path}, {id}, {mb} MB, called {tag}, with the one of this medium? The files of people stay.{note} To say yes, type {} on an accepted keyboard with Ctrl and Alt held.\n",
            core::str::from_utf8(code).unwrap_or("?"),
        ));
        let shown = trusted_screen::show(
            &[heading.bytes(), place.bytes(), which.bytes(), b"Yes: type this with Ctrl+Alt held", &trusted_screen::spaced(code)],
            line.bytes(),
        );
        drawn = shown.is_some();
        shown
    });
    if !drawn {
        record(&disk.name, InstallWhy::CannotAsk);
        return Err(Untold::NoScreen);
    }
    up.map_err(|_| Untold::Later)?;
    record(&disk.name, InstallWhy::RepairAsked);
    Ok(())
}

/// Take what was typed since the last look, and end the question when it is answered, its time is over or whoever asked is gone.
fn look() {
    let mut up = UP.lock();
    let Some(u) = up.as_mut() else { return };
    for (digit, on_purpose) in KEYS.take() {
        u.question.heard(digit, on_purpose);
    }
    let now = azos_time::now_ms();
    let asked = match u.about {
        About::Disk(b) => install::waiting(b.question),
        #[cfg(feature = "tpm")]
        About::Floor(_) => true,
        About::SafeMode => true,
        #[cfg(feature = "blk-repair-target")]
        About::Repair(b) => install::waiting(b.question),
    };
    let yes = match u.question.verdict(now) {
        Verdict::Waiting if asked => return,
        verdict => asked && verdict == Verdict::Yes,
    };
    let (about, until, shown, tried) = (u.about, u.until, u.shown, u.question.tried());
    *up = None;
    KEYS.watch(false);
    trusted_screen::clear(shown);
    drop(up);
    // Only the kernel asks for safe mode, and nobody may be there for hours: silence costs no longer pause.
    if tried || !matches!(about, About::SafeMode) {
        about.pause().lock().answered(yes, now);
    }
    let blank = match about {
        About::Disk(blank) => blank,
        #[cfg(feature = "tpm")]
        About::Floor(asked) => return super::floor_loss::answered(asked, yes),
        About::SafeMode => return super::seed_hold::answered(yes),
        #[cfg(feature = "blk-repair-target")]
        About::Repair(disk) => disk,
    };
    // The task that asked looks at the disk again, or erases it, and `opened` or `erased` hears how that ended.
    if install::answer(blank.question, yes, until) {
        return;
    }
    let (why, what) = match yes {
        _ if !asked => (InstallWhy::AskerEnded, "left alone, the program that asked ended"),
        false => (InstallWhy::Refused, "left alone, nobody said yes"),
        true => (InstallWhy::Changed, "gone"),
    };
    ended(&blank.name, why, what);
}

const OPENED: &str = "opened for the installer, a person said yes";

fn opened(name: &DiskName, open: bool) {
    let (why, what) = match open {
        true => (InstallWhy::Opened, OPENED),
        false => (InstallWhy::Changed, "NOT opened, though a person said yes: the yes was too old, the disk was pulled out or is another one, or something is written on it by now"),
    };
    ended(name, why, what);
}

fn erased(name: &DiskName, how: Erase) {
    let (why, what) = match how {
        Erase::Whole => (InstallWhy::ErasedWhole, "erased, a person said yes: all of it, by the disk itself, and what it held is gone"),
        Erase::Edges => (InstallWhy::Erased, "erased, a person said yes: its tables alone, the disk has no command that erases it and nothing else"),
        Erase::EdgesOnly => (InstallWhy::ErasedEdgesOnly, "erased, a person said yes: its tables ALONE. The disk's own erase failed, or what it held may still be there"),
        Erase::Failed => (InstallWhy::EraseFailed, "not erased: the yes was too old, the disk was pulled out or is another one, it did not take the zeros, or the kernel uses it"),
    };
    ended(name, why, what);
    // One yes was for both.
    if how != Erase::Failed && install::answered() == Answer::Open {
        opened(name, true);
    }
}

/// A turn of whoever else reads the keyboards. Is a question still up?
pub(super) fn turn() -> bool {
    look();
    UP.lock().is_some()
}

/// The record says which disk by its number alone. The kernel log, which holds the serial number, says whose number that is.
fn ended(name: &DiskName, why: InstallWhy, what: &str) {
    record(name, why);
    kprintln!("[DISK] {}, {}, in the records {}: {}", name.path, name.id, name.record_id(), what);
}

fn record(name: &DiskName, why: InstallWhy) {
    let verdict = if matches!(why, InstallWhy::Asked | InstallWhy::RepairAsked | InstallWhy::Opened | InstallWhy::EraseAsked | InstallWhy::Erased | InstallWhy::ErasedWhole | InstallWhy::ErasedEdgesOnly) { azos_decision::Verdict::Admit } else { azos_decision::Verdict::Refuse };
    let id = name.record_id();
    azos_decision::record(azos_decision::Rule::DeviceAdmission, verdict, id as u32, [DeviceBus::InstallTarget.code(), id, why.code()]);
}
