// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The autorun loader's staging budget (`kernel/src/tasks/loader.rs`, which
//! does not build for the host; its filter refusal is the ktest
//! `autorun_refuses_exec_under_a_filter`).

#[allow(dead_code)]
#[path = "../../../../kernel/src/tasks/loader_admit.rs"]
mod admit_src;
use admit_src::{admit, staging_frames, Refusal};
use azos_topology::{frames_for, RING3_DEFAULT_PAGES};

const FRAME: u64 = 4096;
const LOADER: &str = include_str!("../../../../kernel/src/tasks/loader.rs");

/// An image whose row is unknown (no topology, or no row for it) is staged
/// within the ring-3 default, not without a budget.
///
/// **Canary.** Make `staging_frames` return 0 (no budget) for `None`: the first
/// assertion fails. An early `return 0` in the loader's `staging_limit`: the last.
#[test]
fn staging_without_topology_is_bounded() {
    let limit = staging_frames(None, FRAME);
    assert_eq!(limit as u64, frames_for(RING3_DEFAULT_PAGES as u64, FRAME));
    assert_eq!(
        admit((limit as u64 + 1) * FRAME, FRAME, limit, u32::MAX),
        Err(Refusal::OverBudget { frames: limit + 1, limit })
    );
    assert_eq!(staging_frames(Some(5), FRAME) as u64, frames_for(5, FRAME));
    let at = |needle: &str| LOADER.find(needle).unwrap_or_else(|| panic!("{needle} not in the loader"));
    let body = &LOADER[at("fn staging_limit(")..at("fn refuse_image_room(")];
    assert!(body.contains("staging_frames(") && !body.contains("return"), "the loader's lookup has its own way out");
}
