// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The person's word for the disk an installer asks for (`azos_drv_block::install`, Kconfig `BLK_INSTALL_TARGET`).
//! The kernel draws the disk and a code on the trusted screen, so neither a wrong disk nor another text can be put before the person by the program that asks. The code typed with Ctrl and Alt held on an accepted keyboard reaches no program, and opens that disk alone.

use azos_decision::numbers::{DeviceBus, InstallWhy};
use azos_devif::outcome;
use azos_drv_api::block::DiskName;
use azos_drv_block::install::{self, Answer, Blank, Erase};
use azos_drv_input::vouch::{Pause, Question, Verdict, KEYS};
use azos_records::kprintln;
use azos_sync::kmutex::Mutex;
use azos_sync::SpinLock;
use core::fmt::Write;

use super::trusted_screen;

/// How long the question stays up.
const ASK_MS: u64 = azos_limits::BLK_INSTALL_ASK_S as u64 * 1000;

struct Up {
    question: Question,
    blank: Blank,
    /// When it comes down, ms.
    until: u64,
}

/// Taken after the USB gate's lock, never before it.
static UP: Mutex<Option<Up>> = Mutex::new(None);
/// So that a program cannot keep the screen from a new keyboard by asking again and again.
static PAUSE: SpinLock<Pause> = SpinLock::new(Pause::new());

/// Before the hooks are sealed.
pub(super) fn install() {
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

/// Put `blank` before the person. `Err`: the outcome its caller gets.
fn show(blank: &Blank) -> Result<(), u32> {
    // A new input device is asked first, and waits for this question from here on.
    #[cfg(any(feature = "usb-hid", feature = "usb-cdc-console"))]
    let gate = super::usb::gate::GATE.lock();
    #[cfg(any(feature = "usb-hid", feature = "usb-cdc-console"))]
    if gate.asking() {
        return Err(outcome::BUSY);
    }
    let now = azos_time::now_ms();
    if !PAUSE.lock().over(now) {
        return Err(outcome::BUSY);
    }
    let mut up = UP.lock();
    let mut random = [0u8; 8];
    // A code from an unseeded pool could be guessed.
    if !azos_crypto::rng::fill(&mut random) {
        return Err(outcome::NOT_READY);
    }
    let code = azos_drv_input::vouch::digits(u64::from_le_bytes(random));
    let (path, id, tag, mb) = (blank.name.path, blank.name.id, blank.name.tag(), blank.sectors / 2048);
    let place = Text::<40>::of(format_args!("{path}, {mb} MB"));
    let which = Text::<40>::of(format_args!("{id}"));
    // The tag is what the installer's list calls the disk.
    let (heading, ask) = match (blank.used, blank.opens) {
        (false, _) => (Text::<40>::of(format_args!("Install on the blank disk {tag}?")), "Install the system on"),
        (true, false) => (Text::of(format_args!("ERASE ALL DATA on the disk {tag}?")), "ERASE ALL DATA on"),
        (true, true) => (Text::of(format_args!("ERASE ALL DATA of {tag} and install?")), "ERASE ALL DATA and install the system on"),
    };
    let line = Text::<288>::of(format_args!(
        "\n[TRUSTED] {ask} the disk {path}, {id}, {mb} MB, listed as {tag}{}? To say yes, type {} on an accepted keyboard with Ctrl and Alt held.\n",
        if blank.used { "" } else { ", which is blank" },
        core::str::from_utf8(&code).unwrap_or("?"),
    ));
    let shown = trusted_screen::show(
        &[heading.bytes(), place.bytes(), which.bytes(), b"Yes: type this with Ctrl+Alt held", &trusted_screen::spaced(&code)],
        line.bytes(),
    );
    if !shown {
        record(&blank.name, InstallWhy::CannotAsk);
        return Err(outcome::NOT_READY);
    }
    KEYS.watch(true);
    let until = now.saturating_add(ASK_MS);
    *up = Some(Up { question: Question::new(code, until), blank: *blank, until });
    record(&blank.name, if blank.used { InstallWhy::EraseAsked } else { InstallWhy::Asked });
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
    let asked = install::waiting(u.blank.question);
    let yes = match u.question.verdict(now) {
        Verdict::Waiting if asked => return,
        verdict => asked && verdict == Verdict::Yes,
    };
    let (blank, until) = (u.blank, u.until);
    *up = None;
    KEYS.watch(false);
    trusted_screen::clear();
    drop(up);
    PAUSE.lock().answered(yes, now);
    // The task that asked looks at the disk again, or erases it, and `opened` or `erased` hears how that ended.
    if install::answer(blank.question, yes, until) {
        return;
    }
    let (why, what) = match yes {
        _ if !asked => (InstallWhy::AskerEnded, "left alone, the program that asked ended"),
        false => (InstallWhy::Refused, "left alone, nobody said yes"),
        true => (InstallWhy::Changed, "gone"),
    };
    record(&blank.name, why);
    kprintln!("[DISK] {}, {}: {}", blank.name.path, blank.name.id, what);
}

const OPENED: &str = "opened for the installer, a person said yes";

fn opened(name: &DiskName, open: bool) {
    let (why, what) = match open {
        true => (InstallWhy::Opened, OPENED),
        false => (InstallWhy::Changed, "NOT opened, though a person said yes: another disk is in its place, or something is written on it by now"),
    };
    record(name, why);
    kprintln!("[DISK] {}, {}: {}", name.path, name.id, what);
}

fn erased(name: &DiskName, how: Erase) {
    let (why, what) = match how {
        Erase::Whole => (InstallWhy::ErasedWhole, "erased, a person said yes: all of it, by the disk itself, and what it held is gone"),
        Erase::Edges => (InstallWhy::Erased, "erased, a person said yes: its tables alone, the disk has no command that erases it and nothing else"),
        Erase::EdgesOnly => (InstallWhy::ErasedEdgesOnly, "erased, a person said yes: its tables ALONE. The disk's own erase failed, or what it held may still be there"),
        Erase::Failed => (InstallWhy::EraseFailed, "not erased: the yes was too old, it is another disk, it did not take the zeros, or the kernel uses it"),
    };
    record(name, why);
    kprintln!("[DISK] {}, {}: {}", name.path, name.id, what);
    // One yes was for both.
    if how != Erase::Failed && install::answered() == Answer::Open {
        opened(name, true);
    }
}

/// A turn of whoever else reads the keyboards. Is a question of the installer still up?
#[cfg(any(feature = "usb-hid", feature = "usb-cdc-console"))]
pub(super) fn turn() -> bool {
    look();
    UP.lock().is_some()
}

fn record(name: &DiskName, why: InstallWhy) {
    let verdict = if matches!(why, InstallWhy::Asked | InstallWhy::Opened | InstallWhy::EraseAsked | InstallWhy::Erased | InstallWhy::ErasedWhole | InstallWhy::ErasedEdgesOnly) { azos_decision::Verdict::Admit } else { azos_decision::Verdict::Refuse };
    let id = name.digest();
    azos_decision::record(azos_decision::Rule::DeviceAdmission, verdict, id as u32, [DeviceBus::InstallTarget.code(), id, why.code()]);
}
