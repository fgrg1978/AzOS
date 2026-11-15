// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The real-time clock when its chip is placed in ring 3 (Kconfig
//! `DRV_RTC_PLACEMENT`, kernel feature `rtc-ring3`): the kernel's half.
//!
//! The chip is `RTCDRV.ELF`'s (`userspace/drivers/rtc_drv`, over the same
//! `azos_rtc` source the kernel placement compiles). This file hosts the
//! `Clock` interface's two RTC ops over a call to the endpoint it serves
//! (`endpoint.rtc`, the `RtcChip` interface), keeps the write-ahead record of
//! a set ([`super::gated_set`]: the effect is the kernel's whoever holds the
//! chip, and only the kernel holds a capability on the endpoint), and seeds
//! the wall clock.
//!
//! # No driver yet
//!
//! At [`install`] the driver does not exist: it is a ring-3 task, started by
//! the component manager long after. The wall clock starts **unset**, exactly
//! as for a machine with no RTC or one whose chip says its time is lost, and
//! `Clock::status` says so (`STATE_UNSET`). [`start`] creates the task that
//! asks the driver for the time until it answers, then seeds the wall clock
//! from it, by the rules of the kernel placement (`RTC_FLOOR_YEAR`, and
//! `seed_wall` refuses a clock a reference already set, so a late answer can
//! never move a clock the network stepped). A driver that has not answered
//! within `RTC_RING3_WAIT_S` seconds is given up on, with a warning; a later
//! `rtc_read` still reaches it, and the first reference's step still writes
//! the chip back once it is up. What the boot records before the driver is up
//! therefore carry no date.
//!
//! # Waiting
//!
//! A call to a ring-3 server waits for it for as long as it takes
//! (`azos_syscall::kcall`), and the callers are tasks on their own syscall
//! paths, or the clock discipline's write-back. So [`CALLS`] makes the calls,
//! one at a time, and a caller waits for it at most `PROXY_REPLY_TIMEOUT_MS`:
//! a driver that is alive and not answering costs a caller that, then
//! `RtcFault::Bus`. A caller that may not block (`kcall::admit_blocking`)
//! gets `Bus` at once: the wall clock is right, only its backup is not.

use azos_devif::outcome;
use azos_devif::rtc::{request_observes, ENDPOINT_NAME};
use azos_devif::{IdlResult, MsgDesc, Out, RtcChipCall, RtcChipClient, Transport};
use azos_drv_sys::kprintln;
use azos_drv_sys::timebase::{freq, now};
use azos_rtc::civil::year_start;
use azos_syscall::clock::{RtcFault, RtcHost};
use azos_syscall::kcall::{KernelNamed, Purpose};

use super::Utc;
use crate::call_task::CallTask;

/// How long a caller waits for the driver's answer.
const REPLY_MS: u64 = azos_limits::PROXY_REPLY_TIMEOUT_MS;
/// Callers that can wait at once: the clock ops of tasks and the write-back.
const CALLERS: usize = 4;
/// Between two asks of a driver that is not up.
const ASK_EVERY_MS: u64 = 100;

static CALLS: CallTask<CALLERS, false, false> = CallTask::new("rtc-call", serve, |_, _| {});

/// One call to the driver, made by the call task as the kernel
/// (`kcall::call_named`): no task's table gets a capability on `endpoint.rtc`,
/// and a restarted driver is found by its name. A read is made as an
/// observation, a set as an act (what containment lets through).
fn serve(_: Option<u32>, msg: &mut MsgDesc) -> IdlResult {
    let observes = msg.n_words > 0 && request_observes(msg.words[0]);
    KernelNamed(ENDPOINT_NAME.as_bytes(), if observes { Purpose::Observe } else { Purpose::Act }).call(msg)
}

/// The generated client's transport: a request through the call task.
struct ViaCalls;

impl Transport for ViaCalls {
    fn call(&self, msg: &mut MsgDesc) -> IdlResult {
        CALLS.call(None, msg, REPLY_MS)
    }
}

/// What a call to the driver came to, as the chip's own faults.
fn served<T>(r: IdlResult<Out<T>>) -> Result<T, RtcFault> {
    match r {
        Ok(o) if o.is_ok() => Ok(o.value),
        Ok(o) => Err(match o.code {
            outcome::NOT_READY => RtcFault::Lost,
            outcome::BAD_ARGUMENT => RtcFault::Range,
            outcome::DENIED | outcome::REFUSED => RtcFault::Refused,
            _ => RtcFault::Bus,
        }),
        Err(_) => Err(RtcFault::Bus),
    }
}

/// The board's RTC, served by the driver in ring 3.
struct Remote;

static HOST: Remote = Remote;

impl RtcHost for Remote {
    fn read(&self) -> Result<u64, RtcFault> {
        served(RtcChipClient::new(ViaCalls).read())
    }

    fn set(&self, unix_secs: u64, tid: u32) -> Result<(), RtcFault> {
        super::gated_set(unix_secs, tid, || served(RtcChipClient::new(ViaCalls).set(unix_secs)))
    }
}

/// Host the `Clock` interface's RTC ops. The wall clock starts unset
/// (see the module doc); [`start`] seeds it once the driver answers.
pub(crate) fn install() {
    azos_syscall::clock::install_rtc(&HOST);
    kprintln!("[RTC] placed in ring 3 (RTCDRV.ELF): the wall clock starts unset until the driver answers");
}

/// Start the call task and the task that seeds the wall clock. From
/// `kernel_main` with the topology installed, so both are kernel roots.
pub(crate) fn start() {
    CALLS.start();
    azos_sched::task_create("rtc-seed", seed_task, 0, azos_sched::DEFAULT_PRIORITY);
}

/// Ask the driver for the time until it answers or `RTC_RING3_WAIT_S` have
/// passed, then seed the wall clock the way the kernel placement does.
fn seed_task(_: usize) {
    let floor = year_start(azos_limits::RTC_FLOOR_YEAR as u16);
    let give_up = now() + azos_limits::RTC_RING3_WAIT_S as u64 * freq();
    loop {
        match HOST.read() {
            Ok(t) if t >= floor => {
                if azos_syscall::clock::seed_wall(t) {
                    kprintln!("[RTC] ring 3: {}, the wall clock starts there", Utc(t));
                } else {
                    kprintln!("[RTC] ring 3: {}, the wall clock was already set", Utc(t));
                }
                return;
            }
            Ok(t) => {
                azos_drv_sys::kwarn!(
                    "[RTC] ring 3: {} is before {} (RTC_FLOOR_YEAR): not used, the wall clock stays unset",
                    Utc(t), azos_limits::RTC_FLOOR_YEAR);
                return;
            }
            Err(RtcFault::Lost) => {
                azos_drv_sys::kwarn!("[RTC] ring 3: the chip has no time: the wall clock stays unset");
                return;
            }
            Err(e) if now() >= give_up => {
                azos_drv_sys::kwarn!(
                    "[RTC] ring 3: no answer from the driver in {} s ({:?}): the wall clock stays unset",
                    azos_limits::RTC_RING3_WAIT_S, e);
                return;
            }
            Err(_) => {
                let next = now() + ASK_EVERY_MS * freq() / 1000;
                while now() < next {
                    azos_sched::task_block(azos_sched::WaitReason::Timer(next));
                }
            }
        }
    }
}
