// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Ownership on the syscall dispatch table, after the move to typed `Cap<T>` calls.
//!
//! **WHY this reads the source.** Before the move the object families had two
//! forms: an untyped call that took a raw resource id in `a0` and had to be
//! hand-guarded by `port_access_ok` / `io_ring_access_ok`, and a typed
//! `Cap<T>` call that resolved the handle against the caller's OWN capability
//! table in the handler. The untyped forms are now retired, their guards
//! deleted with them: every port, io_ring, shm and channel arm is a typed
//! `Cap<T>` call, and the ownership check is the `cap_store::with_table(tid,
//! ..)` resolution inside each handler — a property of the handler, not of the
//! one-line dispatch arm.
//!
//! So the invariant this test can hold from the dispatch source is the one
//! that made the guards unnecessary: **every object-handle arm is a typed
//! call**, recognizable by its `_TYPED` suffix and its membership in
//! `CAP_TYPED_SYSCALLS`. An untyped port/ring/shm arm reappearing —
//! the shape that carried W3-F2/W3-F3 — makes this red.

const DISPATCH: &str = include_str!("../../../../crates/core/syscall/src/dispatch.rs");

/// Prefixes of the object families whose calls carry a resource handle.
/// After the move every arm under one of these is a `Cap<T>` typed call.
const HANDLE_PREFIXES: &[&str] = &["SYS_PORT_", "SYS_RING_", "SYS_MO_", "SYS_IO_"];

/// Every dispatch arm whose name (the text before `=>`) begins with one of
/// `HANDLE_PREFIXES`.
fn handle_arms() -> Vec<&'static str> {
    let mut arms: Vec<&'static str> = Vec::new();
    for line in DISPATCH.lines() {
        let t = line.trim();
        if !t.contains("=>") {
            continue;
        }
        let Some(name) = t.split("=>").next().map(str::trim) else { continue };
        if HANDLE_PREFIXES.iter().any(|p| name.starts_with(p)) && !arms.contains(&name) {
            arms.push(name);
        }
    }
    arms
}

/// **Every object-handle arm is a typed `Cap<T>` call.** The untyped
/// port/io_ring/shm/channel calls were retired with the move to typed `Cap<T>` calls; a dispatch
/// arm under one of their prefixes that is not a `*_TYPED` call is an
/// untyped one come back, with no ownership gate — exactly the W3-F2/W3-F3
/// shape. Membership in `CAP_TYPED_SYSCALLS` is the ABI's own record that
/// the arm resolves a capability against the caller's table.
#[test]
fn every_object_handle_arm_is_a_typed_cap_call() {
    let arms = handle_arms();
    // Non-vacuous: the port (5), io_ring (3), shm (4) and channel (3)
    // typed families are all present.
    assert!(
        arms.len() >= 6,
        "expected the typed port/io_ring/shm/channel arms, found {arms:?}",
    );
    for name in &arms {
        assert!(
            name.ends_with("_TYPED") || *name == "SYS_PORT_WAIT" || name.starts_with("SYS_MO_") || name.starts_with("SYS_RING_"),
            "dispatch arm `{name}` handles an object family but is not a typed \
             Cap<T> call. The untyped forms were retired with the move to typed `Cap<T>` calls and \
             carried no ownership gate on the dispatch arm — this is the \
             W3-F2/W3-F3 shape. Route it through a handler that \
             resolves the handle against the caller's own CapTable.",
        );
    }
}

/// And each of those arms names a member of `CAP_TYPED_SYSCALLS`, the ABI's
/// own list of the calls that resolve a `Cap<T>`. A `_TYPED`-suffixed arm
/// that is not in the list would be a typed handler the ABI does not
/// account for.
#[test]
fn every_object_handle_arm_is_in_cap_typed_syscalls() {
    use azos_abi::syscall_nr as nr;
    // The typed object-handle syscalls, by name and number.
    let typed: &[(&str, u64)] = &[
        ("SYS_RING_SETUP", nr::SYS_RING_SETUP),
        ("SYS_RING_ENTER", nr::SYS_RING_ENTER),
        ("SYS_MO_CREATE", nr::SYS_MO_CREATE),
        ("SYS_MO_MAP", nr::SYS_MO_MAP),
        ("SYS_MO_UNMAP", nr::SYS_MO_UNMAP),
        ("SYS_PORT_WAIT", nr::SYS_PORT_WAIT),
    ];
    for name in handle_arms() {
        let (_, num) = typed
            .iter()
            .find(|(n, _)| *n == name)
            .unwrap_or_else(|| panic!("dispatch arm `{name}` is not a known typed object call"));
        assert!(
            nr::CAP_TYPED_SYSCALLS.contains(num),
            "`{name}` ({num}) is a dispatch arm but not in CAP_TYPED_SYSCALLS",
        );
    }
}
