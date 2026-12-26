// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The autorun loader's staging budget (`kernel/src/tasks/loader.rs`, which
//! does not build for the host; its filter refusal is the ktest
//! `autorun_refuses_exec_under_a_filter`).

use azos_topology::loader_admit::{admit, staging_frames, Refusal};
use azos_topology::{frames_for, RING3_DEFAULT_PAGES};

const FRAME: u64 = 4096;
const LOADER: &str = include_str!("../../../../kernel/src/tasks/loader.rs");
const SPAWN: &str = include_str!("../../../../crates/core/syscall/src/spawn.rs");

/// An image whose row is unknown (no topology, or no row for it) is staged
/// within the ring-3 default, not without a budget.
///
/// **Canary.** Make `staging_frames` return 0 (no budget) for `None`: the first
/// assertion fails. An early `return 0` in the loader's `staging_limit`: the last but one.
/// Mutant `autorun-set-by-file-name`: the last.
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
    assert!(body.contains("package_files::row_of_file("), "a program of a package's set has the budget of its row");
}

/// A refused image is never kept for the next spawn. The frames the verified-image cache keeps are captured
/// after `spawn_prepare` accepted the image, so the next spawn of the same bytes finds nothing kept, reads and
/// walks the image again, and is refused again. A native interpreter refusal records at this site.
///
/// **Canary.** Move the `capture_image` call above the `match prepared`, or drop the native refusal record:
/// the order below fails.
#[test]
fn refused_image_is_never_kept() {
    let at = |from: usize, needle: &str| from + SPAWN[from..].find(needle).unwrap_or_else(|| panic!("{needle} not in spawn_path_ex"));
    let start = at(0, "pub fn spawn_path_ex(");
    let prepared = at(start, "let prepared = match &mut src {");
    let refused = at(prepared, "Err(e) => {");
    let record = at(refused, "record_interp_refused(&digest)");
    let ret = at(record, "return SpawnEx::Failed(refusal(e))");
    let capture = at(ret, "capture_image(");
    let keep = at(capture, "keep_frames(");
    assert!(prepared < refused && refused < record && record < ret && ret < capture && capture < keep);
    assert_eq!(SPAWN.matches("capture_image(").count(), 1, "another path keeps frames of an image");
    assert_eq!(SPAWN.matches("keep_frames(").count(), 1, "another path keeps frames of an image");
}
