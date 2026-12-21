// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A claim that loses its race gives back what it took, and only that.

use super::{init, serial, PAGE_SIZE};
use crate::{addr::PhysAddr, frame::*, pmm};

/// Canary: a blind store in `unclaim` overwrites the racer's state on the third frame.
#[test]
fn rollback_spares_a_moved_frame() {
    let _g = serial();
    init(4);
    let run = pmm::alloc_contiguous(4).expect("four frames");
    let i0 = pmm::frame_index(run.as_usize()).expect("managed");
    let desc = |k: usize| pmm::desc_of(run.as_usize() + k * PAGE_SIZE).expect("managed");
    for k in 0..4 {
        desc(k).flags.store(F_CACHED, core::sync::atomic::Ordering::Release);
    }
    desc(2).flags.store(F_ALLOCATED | F_PINNED, core::sync::atomic::Ordering::Release);
    pmm::unclaim(i0, 4, F_ALLOCATED);
    let state = |k: usize| pmm::frame_state(run.as_usize() + k * PAGE_SIZE);
    assert_eq!([state(0), state(1), state(3)], [Some(F_ALLOCATED); 3], "the claimed frames are given back");
    assert_eq!(state(2), Some(F_ALLOCATED | F_PINNED), "the racer's state stays");
    desc(2).flags.store(F_ALLOCATED, core::sync::atomic::Ordering::Release);
    pmm::free_run(PhysAddr::new(run.as_usize()), 4);
}

/// A refused run puts back what it claimed, frame by frame, with the state it found.
#[test]
fn run_free_refusal_returns_claims() {
    let _g = serial();
    init(4);
    let run = pmm::alloc_contiguous(4).expect("four frames");
    let at = |k: usize| run.as_usize() + k * PAGE_SIZE;
    assert!(pmm::set_frame_modifier(at(2), F_PINNED, true));
    assert!(pmm::try_free_run(PhysAddr::new(run.as_usize()), 4).is_err());
    for k in [0, 1, 3] {
        assert_eq!(pmm::frame_state(at(k)), Some(F_ALLOCATED), "frame {k}");
    }
    assert!(pmm::set_frame_modifier(at(2), F_PINNED, false));
    pmm::free_run(PhysAddr::new(run.as_usize()), 4);
}

/// The rollback publishes the frame's state to the other harts: the host cannot observe an ordering, so the source is read.
/// Canary: `Ordering::Release` in `unclaim` turned to `Relaxed`.
#[test]
fn claim_rollback_is_a_release() {
    let src = include_str!("../../../../../crates/core/mm/src/pmm.rs");
    let body = src.split("fn unclaim(").nth(1).and_then(|r| r.split("\n}\n").next()).expect("unclaim");
    assert!(body.contains("compare_exchange(F_CACHED, back, Ordering::Release,"), "{body}");
}
