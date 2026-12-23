// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Firmware calls (`psci.rs`): which go down, with whose entry, and what a core finds when it comes up.

mod monitor;
use monitor::{record, state, PES_UP};

use azos_hyp_api::*;
use monitor::ops::{self, SECONDARY_ENTRY};
use monitor::{boot, pin, psci};

const CPU_ON: u64 = 0xC400_0003;
const CPU_SUSPEND: u64 = 0xC400_0001;
const POWER_DOWN: u64 = 1 << 16;
const ENTRY: u64 = boot::ENTRY;

/// The x0 the kernel gets back.
fn call(x: [u64; 4]) -> i64 {
    let mut r = boot::regs(&x);
    psci::hvc_call(r.as_mut_ptr());
    r[0] as i64
}

fn forwarded() -> Vec<[u64; 4]> {
    ops::with(|m| std::mem::take(&mut m.smcs))
}

/// **Canary** `hyp-cpu-on-leak-canary`: a core firmware refused keeps its slot.
#[test]
fn cores_start_through_the_monitor() {
    assert_eq!(call([CPU_ON, 0x100, ENTRY, 7]), DENIED, "no entry is legal before the lock");
    state::HYP.set_legal_entry(ENTRY);
    assert_eq!(call([CPU_ON, 0x100, ENTRY + 4, 7]), DENIED);
    assert!(forwarded().is_empty());

    assert_eq!(call([CPU_ON, 0x100, ENTRY, 7]), 0);
    let sent = forwarded();
    let slot = sent[0][3];
    assert_eq!(sent, [[CPU_ON, 0x100, SECONDARY_ENTRY, slot]], "firmware is given the monitor's entry");
    assert_eq!(call([CPU_ON, 0x100, ENTRY, 8]), DENIED, "it is on its way");
    assert_eq!(psci::hyp_secondary_resume(slot), ENTRY);
    assert_eq!((psci::hyp_secondary_ctx(slot), psci::hyp_secondary_ctx(slot)), (7, 0));
    assert!(forwarded().is_empty());

    // Firmware refuses: the slot is free for the next core.
    ops::with(|m| m.smc_answers.push_back(-2));
    assert_eq!(call([CPU_ON, 0x200, ENTRY, 9]), -2);
    assert_eq!(call([CPU_ON, 0x300, ENTRY, 10]), 0);
    let sent = forwarded();
    assert_eq!(sent[0][3], sent[1][3]);

    // A suspend firmware returns from leaves no context behind, and the core pins again.
    ops::with(|m| m.mpidr = 0x100);
    assert_eq!(call([CPU_SUSPEND, POWER_DOWN, ENTRY, 11]), 0);
    assert_eq!(forwarded(), [[CPU_SUSPEND, POWER_DOWN, SECONDARY_ENTRY, slot]]);
    assert_eq!((psci::hyp_secondary_ctx(slot), pin::this_pe_pinned()), (0, false));

    let mut r = boot::regs(&[0x8400_00FF]);
    psci::smc(r.as_mut_ptr(), 0);
    assert_eq!((r[0] as i64, ops::with(|m| m.elr)), (NOT_SUPPORTED, 4), "off the list: answered here, stepped over");
    assert!(forwarded().is_empty());
}
