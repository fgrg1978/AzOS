// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What may run in safe mode: the one predicate every site that refuses ring 3 asks.

use core::sync::atomic::{AtomicBool, Ordering};

use azos_actuation::estop::safe_mode_active;
use azos_topology::signed::{set_launch_set, LaunchSet, SourceAction};
use azos_topology::TaskSpec;

static SIGNED_SOURCE: AtomicBool = AtomicBool::new(false);

/// Where the boot's topology came from; only a signature-verified one can name safe rows.
/// Recovery has decided safe mode by now, so the launch rights seeding mints are fixed here.
pub(crate) fn note_source(action: SourceAction) {
    SIGNED_SOURCE.store(action == SourceAction::Signed, Ordering::Release);
    set_launch_set(current());
}

/// Safe mode for the rest of this boot, and the launch set it brings.
pub(super) fn enter() {
    azos_actuation::estop::safe_mode_enter();
    set_launch_set(current());
}

pub(super) fn action() -> SourceAction {
    if SIGNED_SOURCE.load(Ordering::Acquire) { SourceAction::Signed } else { SourceAction::Builtin }
}

fn current() -> LaunchSet {
    let gated = safe_mode_active() && !cfg!(feature = "safe-set-canary");
    LaunchSet::new(gated, azos_limits::SAFE_MODE_SET_SIGNED_MINIMAL, action())
}

/// May `row` run now? Outside safe mode every row may.
pub(crate) fn admits(row: &TaskSpec<'_>) -> bool {
    if canary!("safe-plan-canary") && row.name.as_bytes() == azos_topology::builder::TASK_SH_IMAGE {
        return !super::seed_hold::held();
    }
    !super::seed_hold::held() && current().admits(row)
}

/// May the row named exactly `name` run now? In safe mode a name no row has may not.
pub(crate) fn admits_row(name: &[u8]) -> bool {
    !safe_mode_active() || (!super::seed_hold::held() && azos_topology::get().is_some_and(|t| current().admits_name(t, name)))
}

/// Does safe mode leave the boot launcher anything to start?
pub(crate) fn launcher_runs() -> bool {
    !safe_mode_active()
        || cfg!(feature = "safe-set-canary")
        || (azos_limits::SAFE_MODE_SET_SIGNED_MINIMAL && action() == SourceAction::Signed)
}
