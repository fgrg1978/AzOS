// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What a machine does when it cannot read a rollback floor its TPM keeps, or the floor is gone from there (Kconfig
//! `OTA_FLOOR_UNREADABLE`): it ends the start, or it says so where the person at the machine reads and asks them, before an
//! update is taken and before a floor that is gone is begun again.

use azos_decision::{Guard, Verdict};
use azos_drv_input::vouch::Pause;
use azos_ota::floor::{self, Kind, Update};
use azos_sync::SpinLock;
use core::sync::atomic::{AtomicBool, Ordering};

use super::install_target::{self, About, Text};
use super::seed_hold::{self, nap};
use super::trusted_screen::{self, fit};
use super::tpm;

const NOTICE_S: u64 = 60;
const HEAD: &str = "WARNING: the rollback floor is not known";
const WHY: &str = "The TPM does not say which old versions";
const WHY_END: &str = "are too old. Look at its connection.";
const NOTICE: [&str; 5] = [HEAD, WHY, WHY_END, "The disk alone says it in this start.", ""];
const NOTICE_REFUSED: [&str; 5] = [HEAD, WHY, WHY_END, "No update is taken in this start.", ""];
const NOTICE_ASKS: [&str; 5] = [HEAD, WHY, WHY_END, "Each update waits until someone here", "says yes to it."];
const NOTICE_LINE: &[u8] = b"\n[TRUSTED] WARNING: the TPM does not say which old versions are too old. Look at its connection.\n";
/// In a recovery system that took over from one that may not start.
const NOTICE_RECOVERY: [&str; 5] = [HEAD, WHY, WHY_END, "Updates ask for a yes here. To go back", "to the installed system: ota rollback"];
const ENDED: [&str; 5] = ["START ENDED: rollback floor not known", WHY, WHY_END, "Start again. If this stays, reinstall,", "or start the recovery system if any."];
const WAITS_FOR_SEED: [&str; 5] = ["START WAITS: no random numbers yet", "The TPM's rollback floor is safe, but it", "is read with them. Then it starts again.", "If this stays, reinstall, or start the", "recovery system if there is one."];
const SEED_LATE: [&str; 5] = ["START ENDED: random numbers came late", "No seed can be kept on the disk, so", "starting again alone would not help.", "Start it again by hand, and look at its", "TPM, its processor and its disk."];
const BEGIN: [&str; 4] = ["Begin the TPM's rollback floor again?", "It was cleared or exchanged: look why.", "Older signed versions may pass until it", "rises. Yes: type this with Ctrl+Alt held"];
const UNDONE_FLOOR: [&str; 5] = ["WARNING: the last update was undone", "Its start did not get the rollback", "floor from the TPM, so the system that", "ran before it is back. Look at the TPM,", "then install the update again."];
const UNDONE_SEED: [&str; 5] = ["WARNING: the last update was undone", "Its start had no random numbers to read", "the TPM's rollback floor with, so the", "system that ran before it is back.", "Install the update again."];
/// Between two tries to ask about a floor that is gone.
const BEGIN_AGAIN_S: u64 = 60;
const QUESTION: [&str; 3] = [WHY, "are too old: this may be one of them.", "Yes: type this with Ctrl+Alt held"];

/// What a person is asked when a floor is not known.
#[derive(Clone, Copy)]
pub(super) enum Asked {
    /// Take this update without the TPM's floor?
    Take(Update),
    /// Begin the floor again that is gone from the TPM?
    Begin,
}

/// A person said yes to [`Asked::Begin`]. The task does it: whoever reads the keyboards must not wait for the TPM.
static BEGIN_NOW: AtomicBool = AtomicBool::new(false);

impl Asked {
    pub(super) fn pause(self) -> &'static SpinLock<Pause> {
        static TAKE: SpinLock<Pause> = SpinLock::new(Pause::new());
        static AGAIN: SpinLock<Pause> = SpinLock::new(Pause::new());
        match self {
            Asked::Take(_) => &TAKE,
            Asked::Begin => &AGAIN,
        }
    }
}

/// In the record of a yes, beside the numbers of [`Kind`].
const BEGUN: u64 = 4;
const _: () = assert!(BEGUN > Kind::KeyRecord as u64);

const fn named(kind: Kind) -> &'static str {
    match kind {
        Kind::Kernel => "kernel",
        Kind::System => "system",
        Kind::KeyRecord => "key record",
    }
}

const _: () = assert!(fit(&NOTICE) && fit(&NOTICE_REFUSED) && fit(&NOTICE_ASKS) && fit(&NOTICE_RECOVERY) && fit(&ENDED) && fit(&WAITS_FOR_SEED) && fit(&SEED_LATE) && fit(&BEGIN) && fit(&UNDONE_FLOOR) && fit(&UNDONE_SEED) && fit(&QUESTION), "a line is cut on the screen");

/// Before the hooks are sealed.
pub(super) fn install() {
    floor::set_ask(ask);
}

fn in_recovery() -> bool {
    #[cfg(feature = "boot-slots")]
    return azos_ota::ota_runs_recovery();
    #[cfg(not(feature = "boot-slots"))]
    false
}

/// Is there another start to make, now that the record names its slot?
#[cfg(feature = "boot-slots")]
fn leaves(no_seed: bool) -> bool {
    use azos_ota::{Leave, RecoverySteer};
    match azos_ota::ota_leave_without_floor(no_seed) {
        Leave::Again => azos_records::kerr!("[OTA] the rollback floor is not known: the next start reads it again, resetting"),
        Leave::Back(slot) => azos_records::kerr!("[OTA] the rollback floor is not known: the next start goes back to slot {}, resetting",
            azos_ota::ota_slot_char(slot)),
        Leave::Recovery(slot) => match azos_ota::secure_boot_steer_to_recovery(slot) {
            RecoverySteer::Steered => azos_records::kerr!("[OTA] the rollback floor is lost: the next start is the recovery slot's, resetting"),
            why => {
                azos_records::kerr!("[OTA] the rollback floor is lost, and the recovery slot cannot take over: {:?}", why);
                return false;
            }
        },
        Leave::Stay => return false,
    }
    true
}

/// Nothing is lost, so the machine is not left down: it starts again once a source gave the seed. It returns where the next start
/// would find no seed either.
fn restart_with_seed() {
    while !super::entropy::wait_for_seed(azos_crypto::seed_policy::FLOOR_SEED_WAIT_MS) {}
    super::entropy::start_again_with_seed();
}

/// End the start where this build does so for a floor it does not know. Before the network and the first task, so a reset is safe.
pub(crate) fn stop_without_floor(dtb_ptr: usize) {
    if !floor::ends_boot(in_recovery()) {
        return;
    }
    let no_seed = tpm::floor_waits_for_seed();
    #[cfg(feature = "boot-slots")]
    if leaves(no_seed) {
        azos_console::uart::console_flush_for_reboot();
        azos_arch::Boot::reboot(&azos_arch::ARCH);
    }
    // Nothing crashed. Were it counted, a few such starts would leave the machine in safe mode with its TPM back.
    #[cfg(feature = "boot-slots")]
    if azos_ota::ota_void_unconfirmed_boot() == azos_ota::VoidOutcome::Storage {
        azos_records::kerr!("[OTA] this start's mark could not be taken back: it stays counted as a crash");
    }
    // That start runs nothing, and takes no update without the floor.
    if no_seed && seed_hold::begin() {
        return;
    }
    #[cfg(feature = "fb-generic")]
    super::fb::init(dtb_ptr);
    #[cfg(not(feature = "fb-generic"))]
    let _ = dtb_ptr;
    let ended = if no_seed { WAITS_FOR_SEED } else { ENDED };
    trusted_screen::notice(&ended.map(str::as_bytes), true);
    if no_seed {
        azos_records::kerr!("[OTA] WAITING: no seed to read the TPM's rollback floor with, and this build does not start without it");
        restart_with_seed();
        trusted_screen::notice(&SEED_LATE.map(str::as_bytes), true);
    } else {
        azos_records::kerr!("[OTA] HALTED: the rollback floor is lost, and this build does not start without it");
    }
    loop {
        azos_arch::Cpu::wait_for_interrupt(&azos_arch::ARCH);
    }
}

pub(crate) fn create_task() {
    // The screen is for what holds the start. The next one tells the rest.
    if seed_hold::held() {
        return;
    }
    if tpm::floor_lost() {
        azos_sched::task_create("floor-lost", floor_lost_task, 0, azos_sched::DEFAULT_PRIORITY);
    }
    #[cfg(feature = "boot-slots")]
    if let Some(why) = azos_ota::ota_undone() {
        azos_sched::task_create("update-undone", undone_task, why as usize, azos_sched::DEFAULT_PRIORITY);
    }
}

/// Tell once, where the person at the machine reads, that the system went back from an update, and why.
#[cfg(feature = "boot-slots")]
fn undone_task(why: usize) {
    const UNDONE_FLOOR_LINE: &[u8] = b"\n[TRUSTED] WARNING: the last update was undone: its start did not get the rollback floor from the TPM. Look at the TPM, then install the update again.\n";
    const UNDONE_SEED_LINE: &[u8] = b"\n[TRUSTED] WARNING: the last update was undone: its start had no random numbers to read the TPM's rollback floor with. Install the update again.\n";
    // Where the number of a floor's index would be.
    const UPDATE_UNDONE: u64 = 1;
    let seed = why == azos_ota::Undone::Seed as usize;
    let (lines, line) = if seed { (UNDONE_SEED, UNDONE_SEED_LINE) } else { (UNDONE_FLOOR, UNDONE_FLOOR_LINE) };
    let receipt = azos_decision::record_fallback(Guard::FloorUnreadable, Verdict::Refuse, [super::isa::ISA_CODE, UPDATE_UNDONE, why as u64]);
    azos_records::kwarn!("[OTA] the last update was undone: its start {}, receipt {}",
        if seed { "had no seed to read the TPM's rollback floor with" } else { "did not get the TPM's rollback floor" }, receipt);
    let shown = loop {
        if trusted_screen::vacant() {
            let show = |_: &mut Option<install_target::Up>| trusted_screen::show(&lines.map(str::as_bytes), line);
            if let Some(shown) = install_target::unless_asking(show) {
                break shown;
            }
        }
        nap();
    };
    azos_ota::ota_undone_told();
    if let Some(shown) = shown {
        let until = azos_time::now_ms() + NOTICE_S * 1000;
        while azos_time::now_ms() < until {
            nap();
        }
        trusted_screen::clear(shown);
    }
}

/// Say it once nothing else is on the trusted screen, and look after the question that an update puts there.
fn floor_lost_task(_: usize) {
    let lines = match (floor::updates_refused(), floor::waits_for_person()) {
        (false, _) => NOTICE,
        (true, false) => NOTICE_REFUSED,
        (true, true) if in_recovery() => NOTICE_RECOVERY,
        (true, true) => NOTICE_ASKS,
    };
    // What was shown, and until when, ms.
    let mut said: Option<(Option<trusted_screen::Shown>, u64)> = None;
    let mut ask_at = 0;
    loop {
        let asking = floor::waits_for_person() && install_target::turn();
        if BEGIN_NOW.swap(false, Ordering::AcqRel) {
            begin_again();
        }
        let now = azos_time::now_ms();
        match said {
            None if trusted_screen::vacant() => {
                let show = |_: &mut Option<install_target::Up>| trusted_screen::show(&lines.map(str::as_bytes), NOTICE_LINE);
                said = install_target::unless_asking(show).map(|shown| (shown, now + NOTICE_S * 1000));
            }
            Some((Some(shown), until)) if now >= until => {
                trusted_screen::clear(shown);
                said = Some((None, until));
            }
            Some((None, _)) if !floor::waits_for_person() => return,
            Some((None, _)) if !asking && now >= ask_at && tpm::floors_gone() => {
                ask_to_begin();
                ask_at = now + BEGIN_AGAIN_S * 1000;
            }
            _ => {}
        }
        nap();
    }
}

/// Nothing but the kernel raises this question.
fn ask_to_begin() {
    let asked = install_target::ask(About::Floor(Asked::Begin), |code| {
        let line = Text::<256>::of(format_args!(
            "\n[TRUSTED] The rollback floor is gone from the TPM, which was cleared or is another one. Older signed versions may pass until it rises again. To begin it, type {} on an accepted keyboard with Ctrl and Alt held.\n",
            core::str::from_utf8(code).unwrap_or("?"),
        ));
        let [head, why, risk, how] = BEGIN.map(str::as_bytes);
        trusted_screen::show(&[head, why, risk, how, &trusted_screen::spaced(code)], line.bytes())
    });
    if asked.is_ok() {
        azos_records::kwarn!("[OTA] the TPM's rollback floor waits for a yes at the machine to begin again");
    }
}

fn begin_again() {
    let whole = floor::waits_for_person() && tpm::repair_floors();
    #[cfg(feature = "boot-slots")]
    azos_ota::ota_floors_back();
    if whole && floor::put_back() {
        let receipt = azos_decision::record_fallback(Guard::FloorUnreadable, Verdict::Admit, [super::isa::ISA_CODE, BEGUN, 0]);
        azos_records::kwarn!("[OTA] a person at the machine had the TPM's rollback floor begin again, receipt {}", receipt);
    } else {
        azos_records::kerr!("[OTA] the TPM's rollback floor is still not whole: each update waits for a yes");
    }
}

/// A verified update was refused: ask, unless a question is up or its answer lets this one through.
fn ask(update: &Update) {
    if install_target::turn() || !floor::refuses(update) {
        return;
    }
    let (what, version) = (named(update.kind), update.version);
    let asked = install_target::ask(About::Floor(Asked::Take(*update)), |code| {
        let line = Text::<256>::of(format_args!(
            "\n[TRUSTED] The {what} {version} waits to be installed, and the TPM does not say which old versions are too old. To take it all the same, type {} on an accepted keyboard with Ctrl and Alt held.\n",
            core::str::from_utf8(code).unwrap_or("?"),
        ));
        let head = Text::<40>::of(format_args!("Install the {what} {version}?"));
        let [why, risk, how] = QUESTION.map(str::as_bytes);
        trusted_screen::show(&[head.bytes(), why, risk, how, &trusted_screen::spaced(code)], line.bytes())
    });
    match asked {
        Ok(()) => azos_records::kwarn!("[OTA] the {} {} waits for a yes at the machine: its trusted screen shows how. Then try it again", what, version),
        Err(_) => azos_records::kwarn!("[OTA] the {} {} waits for a yes at the machine, and nobody can be asked there now", what, version),
    }
}

/// How the question ended.
pub(super) fn answered(asked: Asked, yes: bool) {
    let Asked::Take(update) = asked else {
        if yes {
            BEGIN_NOW.store(true, Ordering::Release);
        } else {
            azos_records::kwarn!("[OTA] nobody at the machine said yes: the TPM's rollback floor is not begun again");
        }
        return;
    };
    let (what, version) = (named(update.kind), update.version);
    if yes && floor::person_agrees_to(&update) {
        let receipt = azos_decision::record_fallback(Guard::FloorUnreadable, Verdict::Admit,
            [super::isa::ISA_CODE, update.kind as u64, u64::from(version)]);
        azos_records::kwarn!("[OTA] a person at the machine lets this start take the {} {} by the volume's floor alone, receipt {}", what, version, receipt);
    } else {
        azos_records::kwarn!("[OTA] nobody at the machine said yes: the {} {} is not taken without the TPM's floor", what, version);
    }
}
