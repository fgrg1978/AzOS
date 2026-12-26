// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A start with no seed for its random numbers, in a build that does not start alone without one (Kconfig
//! `ENTROPY_UNSEEDED_HOLD`): safe mode in which no program runs. The machine starts again once a source gave the seed, and a
//! person at the machine may open safe mode before that, which gives them the recovery console (Kconfig `ENTROPY_HOLD_CONSOLE`).

use azos_crypto::rng;
use azos_crypto::seed_policy::{held_console, Start};
use azos_decision::{Guard, Verdict};
use azos_sync::SpinLock;
use core::sync::atomic::{AtomicBool, Ordering};

use super::install_target::{self, About, Text};
use super::trusted_screen::{self, fit};

static START: SpinLock<Start> = SpinLock::new(Start::Free);
/// The seed came, and starting again would not help: the hold goes on until a person opens safe mode or starts the machine again.
static LATE: AtomicBool = AtomicBool::new(false);

/// Between two questions: a new keyboard asks for its own code then, and only one that was let in can answer.
const ASK_AGAIN_MS: u64 = 15_000;
/// How long the sources are asked in one turn.
const SOURCES_MS: u64 = 20;

const HELD: [&str; 5] = ["START WAITS: no random numbers", "No key is safe without them, so no", "program runs and the network is off.", "It starts again once there are some.", "Look at its TPM, or its processor."];
/// Where nothing can be opened.
const HELD_ALONE: [&str; 5] = ["START WAITS: no random numbers", "It starts again once there are some.", "Nothing can be opened at this machine.", "If this stays, start it from recovery", "media, and look at its TPM or processor."];
const QUESTION: [&str; 4] = ["START WAITS: no random numbers", "It starts again once there are some.", "Open safe mode now, to look inside?", "Yes: type this with Ctrl+Alt held"];
const OPENED: [&str; 5] = ["SAFE MODE: no random numbers", "No key is made and the network is off.", "Look at its TPM, or its processor, and", "start it again after that.", ""];
/// The console says its answers on the serial line, not on this screen, and takes its orders from the keyboard.
const OPENED_CONSOLE: [&str; 5] = ["SAFE MODE: no random numbers", "No key is made and the network is off.", "Recovery console: type help here, and", "read it on the serial line. Then look at", "its TPM or its processor."];
const HELD_LATE: [&str; 5] = ["START WAITS: random numbers came late", "No seed can be kept on the disk, so", "starting again alone would not help.", "Start it again by hand, and look at its", "TPM, its processor and its disk."];
const HELD_LATE_ALONE: [&str; 5] = ["START WAITS: random numbers came late", "Starting again alone would not help.", "Start it again by hand. If this stays,", "start it from recovery media, and look", "at its TPM, its processor and its disk."];
const QUESTION_LATE: [&str; 4] = ["START WAITS: random numbers came late", "Starting again alone would not help.", "Open safe mode now, to look inside?", "Yes: type this with Ctrl+Alt held"];
const OPENED_LATE: [&str; 5] = ["SAFE MODE: random numbers came late", "The network is off in this start.", "Look at its TPM, its processor and its", "disk, and start it again after that.", ""];
const OPENED_LATE_CONSOLE: [&str; 5] = ["SAFE MODE: random numbers came late", "The network is off in this start.", "Recovery console: type help here, and", "read it on the serial line. Then look at", "its TPM, its processor and its disk."];
const _: () = assert!(fit(&HELD) && fit(&HELD_ALONE) && fit(&QUESTION) && fit(&OPENED) && fit(&OPENED_CONSOLE) && fit(&HELD_LATE) && fit(&HELD_LATE_ALONE)
    && fit(&QUESTION_LATE) && fit(&OPENED_LATE) && fit(&OPENED_LATE_CONSOLE), "a line is cut on the screen");

pub(crate) fn held() -> bool {
    *START.lock() == Start::Held
}

/// A person opened this start.
pub(crate) fn opened() -> bool {
    *START.lock() == Start::Opened
}

/// Hold this start if it has no seed and the build asks for one. `false`: it goes on. Before the network and the first task.
pub(crate) fn begin() -> bool {
    if Start::at_boot(azos_limits::ENTROPY_UNSEEDED_HOLD, !super::boot_unseeded()) != Start::Held {
        return false;
    }
    if held() {
        return true;
    }
    *START.lock() = Start::Held;
    super::safe_set::enter();
    // Nothing crashed. An update on trial stays counted: a system that finds no seed gives way to the one before it.
    #[cfg(feature = "boot-slots")]
    if !azos_ota::ota_on_trial() && azos_ota::ota_void_unconfirmed_boot() == azos_ota::VoidOutcome::Storage {
        azos_records::kerr!("[OTA] this start's mark could not be taken back: it stays counted as a crash");
    }
    let receipt = record(Verdict::Refuse);
    azos_records::kerr!("[ENTROPY] HELD: no seed, and this build does not start alone without one: no program, no network, receipt {}", receipt);
    true
}

fn record(verdict: Verdict) -> u64 {
    azos_decision::record_fallback(Guard::SeedMissing, verdict, [super::isa::ISA_CODE, rng::credited() as u64, 0])
}

pub(crate) fn create_task() {
    if held() {
        azos_sched::task_create("seed-hold", hold_task, 0, azos_sched::DEFAULT_PRIORITY);
        if azos_limits::ENTROPY_HOLD_CONSOLE {
            azos_sched::task_create("held-console", console_task, 0, azos_limits::TASK_RECOVERY_PRIORITY as u32);
        }
    }
}

fn is_late() -> bool {
    LATE.load(Ordering::Acquire)
}

/// Until programs may run.
pub(crate) fn wait() {
    while held() {
        nap();
    }
}

pub(super) fn nap() {
    azos_sched::task_block(azos_sched::WaitReason::Timer(azos_time::now() + azos_time::TIMER_FREQ / 2));
}

/// Random bytes for a code that a person types, never one from an unseeded pool where a program could guess it. In a start that is
/// held none runs, and only a device that types could try: the timing of the processor just before goes into its code, and a few wrong
/// digits end the question. How hard it is to guess is not shown, so it stands for nothing but that somebody reads the screen.
pub(super) fn code_bytes(out: &mut [u8; 8]) -> bool {
    if held() && !rng::seeded() {
        super::entropy::stir_timing();
    }
    let seeded = rng::fill_any(out);
    seeded || held()
}

/// Does this machine give the recovery console to whoever opens the start?
fn gives_console() -> bool {
    held_console(azos_limits::ENTROPY_HOLD_CONSOLE, trusted_screen::text_console(), trusted_screen::serial_line(),
                 azos_limits::SAFE_MODE_SET_SIGNED_MINIMAL)
}

/// Does safe mode have anything a person could look inside with?
fn opens() -> bool {
    super::safe_set::launcher_runs() || gives_console()
}

/// The recovery console, once a person opened the start and never before.
fn console_task(_: usize) {
    if !gives_console() || !crate::console_mode::take_for_held_start() {
        return;
    }
    trusted_screen::keep_for_console();
    wait();
    if !opened() {
        return;
    }
    crate::console_mode::forget_typed();
    trusted_screen::start_text_console();
    azos_recovery::recovery_run_held()
}

fn waits_with() -> [&'static str; 5] {
    match (is_late(), opens()) {
        (false, true) => HELD,
        (false, false) => HELD_ALONE,
        (true, true) => HELD_LATE,
        (true, false) => HELD_LATE_ALONE,
    }
}

fn hold_task(_: usize) {
    let mut ask_at = azos_time::now_ms() + ASK_AGAIN_MS;
    let mut news = false;
    if !opens() {
        azos_records::kerr!("[ENTROPY] nothing can be opened at this machine while it waits: if this stays, start it from recovery media");
    }
    while held() {
        if !is_late() && super::entropy::wait_for_seed(SOURCES_MS) {
            super::entropy::start_again_with_seed();
            LATE.store(true, Ordering::Release);
            news = true;
        }
        let now = azos_time::now_ms();
        if install_target::turn() {
            ask_at = now + ASK_AGAIN_MS;
        } else if now >= ask_at && opens() {
            ask();
            ask_at = now + ASK_AGAIN_MS;
        } else if trusted_screen::vacant() || core::mem::take(&mut news) {
            trusted_screen::notice(&waits_with().map(str::as_bytes), false);
        }
        nap();
    }
    let console = gives_console();
    let lines = match (is_late(), console) {
        (false, false) => OPENED,
        (false, true) => OPENED_CONSOLE,
        (true, false) => OPENED_LATE,
        (true, true) => OPENED_LATE_CONSOLE,
    };
    // A notice stays, and would cover what a console on the same screen says.
    if !(console && trusted_screen::text_console()) {
        trusted_screen::notice(&lines.map(str::as_bytes), false);
    }
    // An install from the console may ask about a floor that nobody can read.
    while console {
        install_target::turn();
        nap();
    }
}

/// Nothing but the kernel raises this question.
fn ask() {
    let (lines, why) = if is_late() {
        (QUESTION_LATE, "its random numbers came too late, and starting again alone would not help")
    } else {
        (QUESTION, "there are no random numbers to make a safe key with")
    };
    let asked = install_target::ask(About::SafeMode, |code| {
        let line = Text::<256>::of(format_args!(
            "\n[TRUSTED] The start waits: {why}. To open safe mode now, type {} on an accepted keyboard with Ctrl and Alt held.\n",
            core::str::from_utf8(code).unwrap_or("?"),
        ));
        let [head, next, what, how] = lines.map(str::as_bytes);
        trusted_screen::show(&[head, next, what, how, &trusted_screen::spaced(code)], line.bytes())
    });
    if asked.is_ok() {
        azos_records::kprintln!("[ENTROPY] the start waits for a seed, or for a yes at the machine to open safe mode");
    }
}

/// How the question ended.
pub(super) fn answered(yes: bool) {
    if !yes || !held() {
        return;
    }
    let start = Start::Held.opened(rng::stay_unseeded() || is_late());
    // A source was faster: the task starts the machine again.
    if start == Start::Held {
        return;
    }
    let receipt = record(Verdict::Admit);
    *START.lock() = start;
    azos_records::kwarn!("[ENTROPY] a person at the machine opened safe mode {}: the network stays off, receipt {}",
                         if is_late() { "with a seed that came late" } else { "without a seed, so no key is made" }, receipt);
}
