// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The INA219 integrates charge over time, so it is not `stateless` and does not move while the system runs.

use core::sync::atomic::{AtomicU32, Ordering};

use azos_devif::powermon::ENDPOINT_NAME;
use azos_drv_sensor::ina219::{self, Placement};
use azos_records::kprintln;
use azos_devif::{IdlError, IdlResult, MsgDesc, Transport};
use azos_syscall::kcall::{self, KernelEndpoint, KernelNamed, Purpose};

use crate::call_task::CallTask;
use azos_topology::placement::Host;

/// By name, so a restarted host is found and no task table gains a capability on `endpoint.powermon`.
/// Runtime canary `powermon-mint`: the call mints a capability into the caller's table, and `a_power_read_leaves_no_capability_with_the_reader` goes red.
pub(crate) fn call_host(msg: &mut MsgDesc) -> IdlResult {
    if canary!("powermon-mint") {
        let h = kcall::endpoint_handle(ENDPOINT_NAME.as_bytes()).ok_or(IdlError::Transport(-1))?;
        KernelEndpoint(h).call(msg)?;
    } else {
        // Under containment only an op that reads is made (`OBSERVING_OPS`).
        let observes = msg.n_words > 0 && azos_devif::powermon::request_observes(msg.words[0]);
        let purpose = if observes { Purpose::Observe } else { Purpose::Act };
        KernelNamed(ENDPOINT_NAME.as_bytes(), purpose).call(msg)?;
    }
    // Word 5 is the first word of a `read` record: voltage_mv in its low bytes.
    if canary!("ina219-wrong-value") && msg.n_words > 5 {
        msg.words[5] = msg.words[5].wrapping_add(1);
    }
    Ok(())
}

// The kernel endpoint call waits for as long as the server takes, on the caller's syscall path.
// Readers of the request already in flight share its answer. A different request, or a reader past `READERS`, gets no data at once.

/// Kconfig `PROXY_REPLY_TIMEOUT_MS`, the reply budget of an in-kernel client of a ring-3 driver.
const REPLY_TIMEOUT_MS: u64 = azos_limits::PROXY_REPLY_TIMEOUT_MS;
const READERS: usize = 8;

static CALLS: CallTask<READERS, true, false> = CallTask::new("powermon-call", serve, |_, _| {});
static TIMED_OUT: AtomicU32 = AtomicU32::new(0);

fn serve(_: Option<azos_abi::cap::HandleWord>, msg: &mut MsgDesc) -> IdlResult {
    call_host(msg)
}

#[cfg(feature = "ktest")]
pub(crate) fn timed_out() -> u32 {
    TIMED_OUT.load(Ordering::Relaxed)
}

/// Once. A kernel root, not a child of the reader's domain.
pub(crate) fn start_call_task() {
    CALLS.start();
}

#[cfg(feature = "ktest")]
pub(crate) fn call_task_tid() -> u32 {
    CALLS.tid()
}

/// `ina219::Ring3` transport: an answer within `REPLY_TIMEOUT_MS`, or `IdlError::DeadlineExpired`.
/// Blocks the reader. Never from an interrupt handler or with a lock held.
pub(crate) fn endpoint_call(msg: &mut MsgDesc) -> IdlResult {
    // Runtime canary `powermon-unbounded`: the reader waits for the answer however long it takes (`a_power_read_of_a_hung_host_is_bounded` goes red).
    let reply_ms = if canary!("powermon-unbounded") { u64::MAX } else { REPLY_TIMEOUT_MS };
    let res = CALLS.call(None, msg, reply_ms);
    if res == Err(IdlError::DeadlineExpired) {
        TIMED_OUT.fetch_add(1, Ordering::Relaxed);
    }
    res
}

pub(crate) fn init() -> Option<Host> {
    let row = azos_topology::get().and_then(|t| t.row_place(azos_topology::builder::TASK_INADRV_IMAGE));
    let host = match row {
        // Not in `MOVABLE_DRIVERS`, so a `stateless` row still runs where its `place` says.
        Some(p) => {
            if p.stateless {
                kprintln!("[INA219] stateless ignored: the driver runs where its row's place says");
            }
            p.host
        }
        None if cfg!(any(feature = "ina219-kernel", feature = "ina219-kmodule")) => Host::Kernel,
        None => return None,
    };
    if host == Host::Kernel && crate::boot::sensors::power_monitor().is_none() {
        kprintln!("[INA219] no usable [sensor.NAME] row: not started");
        return None;
    }
    ina219::init(
        match host {
            Host::Kernel => Placement::Kernel,
            Host::Ring3 => Placement::Ring3,
        },
        endpoint_call,
    );
    if host == Host::Ring3 {
        start_call_task();
    }
    kprintln!("[INA219] placement: {}", host.as_str());
    Some(host)
}

#[cfg(any(feature = "ring3-drv-smoke", feature = "sup-smoke"))]
pub(crate) fn ring3_host_tid() -> Option<u32> {
    let r = azos_ipc::endpoint::endpoint_ref_by_name(ENDPOINT_NAME.as_bytes())?;
    azos_ipc::endpoint::endpoint_owner_ref(r).ok().filter(|&t| t != azos_ipc::endpoint::UNCLAIMED)
}

#[cfg(feature = "ring3-drv-smoke")]
pub(crate) fn driver_tid() -> Option<u32> {
    match ina219::placement()? {
        Placement::Kernel => azos_drv_sensor::ina219::kernel_host::host_tid(),
        Placement::Ring3 => ring3_host_tid(),
    }
}
