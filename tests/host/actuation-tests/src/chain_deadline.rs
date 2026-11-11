// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! An effect under the deadline of the call that causes it (the deadline
//! chain, `docs`: ipc.md). A kernel-hosted op runs on its caller's stack; when
//! the call carries a deadline, `motor_host` hands the gate the sooner of the
//! op's own `#[deadline_ns]` and what is left of the call's
//! (`azos_abi::ipc_msg::effect_deadline_ns`). The gate is unchanged: it refuses
//! an effect whose placement plus commit no longer fit, with the numbers
//! `[effect, deadline it was held to, needed]`, and never refuses a stop.
//!
//! **Canary** `chain-deadline-canary` (`azos_abi`): the call's deadline is
//! ignored, the op's own is used, and the refusal below is not made.

use crate::effect_gate::{self, Class, Timing, Why, KIND_MOTOR};
use crate::safe_state;
use crate::tests::{effect, fresh};
use azos_abi::ipc_msg::effect_deadline_ns;
use azos_decision::{Rule, Verdict};

const MS: u64 = 1_000_000;
const OP_COAST: u8 = 1;
const OP_STOP: u8 = 2;
const EFFECT_WORD: u64 = (KIND_MOTOR as u64) << 8 | Class::Reversible as u64;

fn mock_drive(_: u16, _: u8) -> bool {
    true
}

/// The timing a kernel-hosted motor op declares: 2 ms from request to commit,
/// 200 us of placement, 500 us to commit.
fn op_timing(left_ns: Option<u64>) -> Timing {
    Timing {
        deadline_ns: effect_deadline_ns(2 * MS, left_ns),
        placement_ns: 200_000,
        commit_ns: 500_000,
        safe_op: OP_COAST,
        compensate_op: OP_STOP,
    }
}

/// **An effect under a chain deadline shorter than its placement plus commit is
/// refused with a receipt, and one that fits is issued**: 700 us are needed; with
/// 600 us left of the chain the op's 2 ms is cut to 600 us and the gate refuses
/// (`Why::Deadline`, the record `[effect, 600 us, 700 us]`); with exactly 700 us
/// left it is admitted; with no chain deadline the op's own 2 ms applies. A
/// stop is issued under any of them.
#[test]
fn an_effect_that_no_longer_fits_the_chains_deadline_is_refused_with_a_receipt() {
    let _g = fresh();
    safe_state::register(KIND_MOTOR, mock_drive, mock_drive, |_| true);
    safe_state::clear_holds_for_test();
    let ran = std::sync::atomic::AtomicU32::new(0);
    let op = || { ran.fetch_add(1, std::sync::atomic::Ordering::SeqCst); ((), true) };

    let Err(refusal) = effect_gate::issue(&effect(Class::Reversible, 1), &op_timing(Some(600_000)), op) else {
        panic!("an effect that cannot meet the chain's deadline was admitted")
    };
    assert_eq!(refusal.why, Why::Deadline);
    assert_eq!(ran.load(std::sync::atomic::Ordering::SeqCst), 0, "a refused effect reached the device");
    let rec = azos_decision::lookup(refusal.receipt).expect("the receipt is a decision record");
    assert_eq!((rec.rule, rec.verdict), (Rule::EffectDeadline as u8, Verdict::Refuse as u8));
    assert_eq!(rec.n, [EFFECT_WORD, 600_000, 700_000], "the deadline it was held to, and what it needed");

    effect_gate::issue(&effect(Class::Reversible, 2), &op_timing(Some(700_000)), op).expect("exactly what is needed fits");
    effect_gate::issue(&effect(Class::Reversible, 3), &op_timing(None), op).expect("no chain deadline: the op's own");
    effect_gate::issue(&effect(Class::Reversible, 4), &op_timing(Some(50 * MS)), op).expect("a long chain deadline does not stretch the op's");
    // A call whose deadline has all but passed is held to 1 ns, not to none.
    assert!(effect_gate::issue(&effect(Class::Reversible, 5), &op_timing(Some(0)), op).is_err());
    // A stop is never refused, whatever is left.
    effect_gate::issue(&effect(Class::Safe, 6), &Timing::NONE, op).expect("a stop is never refused");
    effect_gate::issue(&effect(Class::Safe, 7), &op_timing(Some(1)), op).expect("a stop under a spent chain still lands");
    assert_eq!(ran.load(std::sync::atomic::Ordering::SeqCst), 5);
}
