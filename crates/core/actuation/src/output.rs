// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The gate of an output the signed topology marks as an actuator, moved by a task through its pin, channel or bus.
//! It is judged as a wheel is: a move needs its record, the envelope of the data behind it and no latched stop.

use crate::effect_gate::{self, Class, Effect, Timing, KIND_OUTPUT};
use crate::estop::estop_is_active;

/// Record, then run `op`, which says whether the output took it. `pct` is how far from its rest `op` drives output `badge`
/// of interface `iface`; at 0 it is a stop, which is never refused. `stop_known`: a stop of this output would have come
/// with 0. `None`: refused, `op` did not run. `Some`: it ran; is its record committed?
pub fn issue(tid: u32, iface: u16, badge: u32, pct: u32, stop_known: bool, op: &mut dyn FnMut() -> bool) -> Option<bool> {
    // An op nobody can read may be the stop the latch wants. With no record, as a wheel's: a task that keeps asking
    // would fill the queue the others need.
    if pct != 0 && stop_known && estop_is_active() {
        return None;
    }
    let class = if pct == 0 { Class::Safe } else { Class::Reversible };
    let e = Effect { kind: KIND_OUTPUT, class, subject: iface, tid, a0: badge, a1: pct };
    effect_gate::issue_told(&e, &Timing::NONE, || ((), op())).ok().map(|((), committed)| committed)
}
