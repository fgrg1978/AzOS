// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What becomes of the frame a hardware error names: out of service, and whoever holds the memory object told.

use azos_arch_api::ras::{Action, BadAddr, Context, HwError, Severity};
use azos_decision::{record, Rule, Verdict};
use azos_mm::retire::{self, Cause, Retired};

/// Take the frame out of service and tell the ports that watch an object it belongs to. Every other holder that touches the page
/// meets the error itself.
fn retire_and_tell(phys: usize) -> Retired {
    let outcome = retire::retire(phys, Cause::Reported);
    if outcome != Retired::Refused {
        tell_holders(phys);
    }
    outcome
}

/// Canary `canary=ras-holder-untold`: nobody hears.
fn tell_holders(phys: usize) {
    if canary!("ras-holder-untold") {
        return;
    }
    let (objects, n) = azos_mm::memobj::memobj_holding_frame(phys);
    for &r in &objects[..n] {
        azos_ipc::port::port_object_lost(r);
    }
}

/// The reports that could not be acted on where they were made. The reclaim task calls it each poll.
#[cfg(feature = "mm-reclaim")]
pub(crate) fn take_deferred() {
    retire::take_deferred(azos_time::now_ms(), |phys, outcome| {
        azos_records::kwarn!("[RAS] a frame with an error leaves service: {:?}", outcome);
        if outcome != Retired::Refused {
            tell_holders(phys);
        }
    });
}

/// `FaultServices::hw_error`. The task that is about to end is in user mode's place: no lock is held, so its frame goes at once,
/// before the allocator has it back. Anything else may have interrupted the allocator and waits for [`take_deferred`].
///
/// The record holds the page of the task's own address, never a physical one.
#[cold]
pub(crate) fn note(cause: u32, e: &HwError) {
    const CORRECTED: u64 = 1;
    const UNCORRECTED: u64 = 2;
    const LOGGED: u64 = 1;
    const TASK_KILLED: u64 = 3;
    let ends = e.action() == Action::EndTask;
    let corrected = e.severity == Severity::Corrected;
    let phys = match e.addr {
        BadAddr::Phys(pa) => Some(pa as usize),
        // The copy read the frame through the map of RAM.
        BadAddr::Kernel(va) if e.context == Context::UserCopy => Some(azos_mm::addr::virt_to_phys(va as usize)),
        BadAddr::User(va) if ends => azos_sched::current_aspace().and_then(|s| azos_mm::vmm::translate_user(s.root(), va as usize, false)),
        BadAddr::User(_) | BadAddr::Kernel(_) | BadAddr::Unknown => None,
    };
    let outcome = match phys {
        Some(pa) if ends => Some(retire_and_tell(pa)),
        Some(pa) => {
            // Without the reclaim task nobody would take it.
            let _ = cfg!(feature = "mm-reclaim") && retire::defer(pa, corrected);
            None
        }
        None => None,
    };
    let page = if let BadAddr::User(va) = e.addr { va & !(azos_arch::PAGE_SIZE as u64 - 1) } else { 0 };
    let (verdict, action) = if ends { (Verdict::Deny, TASK_KILLED) } else { (Verdict::Admit, LOGGED) };
    record(Rule::Ras, verdict, azos_sched::smp::current_cpu_id() as u32, [if corrected { CORRECTED } else { UNCORRECTED }, page, action]);
    if e.context == Context::UserCopy {
        azos_records::kerr!("[RAS] cause {} syndrome {:#x} {:?}: the copy fails, frame {:?}", cause, e.syndrome, e.severity, outcome);
    } else if ends {
        azos_records::kerr!("[RAS] cause {} syndrome {:#x} {:?}: the task ends, frame {:?}", cause, e.syndrome, e.severity, outcome);
    } else {
        // It may have interrupted whoever holds the console. The record above says it in any case.
        azos_records::log::try_print(format_args!("[RAS] cause {} syndrome {:#x} {:?}: resumed\n", cause, e.syndrome, e.severity));
    }
}
