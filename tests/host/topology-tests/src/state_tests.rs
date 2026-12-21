// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_topology::{default_minimal, get, init, is_ready, InitError};

/// Note: the state slot is a `static`. We can only exercise the
/// init→ready transition once per test binary. Rust runs each
/// `#[test]` in its own thread inside one process, so this test
/// can't be split — we drive the full sequence in one shot.
#[test]
fn init_then_get_then_double_init_fails() {
    // Pre: slot is empty, get() returns None.
    assert!(!is_ready());
    assert!(get().is_none());

    // Init succeeds.
    init(default_minimal()).expect("first init must succeed");
    assert!(is_ready());

    // get() now returns the loaded topology.
    let t = get().expect("post-init get must yield topology");
    assert_eq!(t.classes_len(), 6);
    assert_eq!(t.tasks_len(), crate::default_tasks_len());

    // A second init must fail with AlreadyInit, by either path, and
    // `init_with` must not run its fill on a slot it does not hold.
    let r = init(default_minimal());
    assert_eq!(r, Err(InitError::AlreadyInit));
    let mut filled = false;
    let r = azos_topology::init_with(|_| filled = true);
    assert_eq!(r, Err(InitError::AlreadyInit));
    assert!(!filled, "init_with ran its fill after the slot was published");

    // get() still returns the originally-loaded topology.
    let t = get().expect("topology still installed");
    assert_eq!(t.tasks_len(), crate::default_tasks_len());
}

/// The kernel installs `fill_default_minimal` in place
/// (`init_with`); host tests and tools use `default_minimal`. Both
/// must describe the same topology, entry by entry.
#[test]
fn fill_in_place_matches_default_minimal() {
    let built = default_minimal();
    let mut filled = azos_topology::Topology::empty();
    azos_topology::fill_default_minimal(&mut filled);

    assert_eq!(filled.classes_len(), built.classes_len());
    assert_eq!(filled.tasks_len(), built.tasks_len());
    assert_eq!(filled.caps_pool_len(), built.caps_pool_len());
    assert_eq!(filled.sched_config().partition_window_us, built.sched_config().partition_window_us);
    for (a, b) in filled.classes().iter().zip(built.classes()) {
        assert!(a.name == b.name && a.priority_range == b.priority_range);
    }
    for (a, b) in filled.tasks().iter().zip(built.tasks()) {
        assert!(a.name == b.name && a.class_name == b.class_name && a.priority == b.priority);
        let (ca, cb) = (filled.caps_of(a), built.caps_of(b));
        assert_eq!(ca.len(), cb.len());
        for (x, y) in ca.iter().zip(cb) {
            assert!(x.kind == y.kind && x.perms == y.perms && x.target == y.target);
        }
    }
    assert!(filled.admission_check().is_ok());
}
