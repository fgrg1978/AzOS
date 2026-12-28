// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use super::*;

/// The crate-wide serial lock (`tests/host/ipc-tests`): the port table,
/// `cap_store` and the scheduler shim's port-wake record are shared with
/// the `irq_bind`, shm and io_ring suites, and a wrap sweep walks every cap
/// table.
fn setup() -> std::sync::MutexGuard<'static, ()> {
    let g = crate::harness::serial();
    __port_reset_for_tests();
    azos_sched::shim_reset_port_wakes();
    g
}

/// **A port is kernel memory kept for its creator's Domain.** Charged at
/// create (`KmemClass::Port`), refused with nothing charged when the Domain's
/// ledger is full, and given back by every way a port goes: destroy, and the
/// owner's exit release.
/// **Canary** (by hand): drop the discharge in `clear_port_locked`: the
/// `used == 0` rows go red.
#[test]
fn a_port_is_charged_to_its_creators_kmem_ledger_and_given_back() {
    use crate::cap_store::{kmem_fake, KMEM_PORT};
    let _g = setup();
    kmem_fake::install();
    let key = crate::cap_store::domain_key_of(1);
    kmem_fake::forget(key);
    kmem_fake::set_limit(key, 2 * PORT_KMEM_BYTES);
    let a = port_create(1).unwrap();
    let b = port_create(1).unwrap();
    assert_eq!(kmem_fake::used(key, KMEM_PORT), 2 * PORT_KMEM_BYTES);
    assert!(port_create(1).is_none(), "the third is past the Domain's ledger");
    assert_eq!(kmem_fake::used(key, KMEM_PORT), 2 * PORT_KMEM_BYTES, "a refusal charges nothing");
    port_destroy(a);
    assert_eq!(kmem_fake::used(key, KMEM_PORT), PORT_KMEM_BYTES, "destroy gives the record back");
    port_destroy(a);
    assert_eq!(kmem_fake::used(key, KMEM_PORT), PORT_KMEM_BYTES, "a second destroy of a gone port gives nothing back");
    let _ = b;
    port_release_all(1);
    assert_eq!(kmem_fake::used(key, KMEM_PORT), 0, "the owner's exit gives the rest back");
    assert!(port_create(1).is_some(), "and the room is there again");
    port_release_all(1);
    kmem_fake::forget(key);
}

#[test]
fn release_all_frees_only_the_dying_tasks_ports() {
    let _g = setup();
    let a = port_create(1).unwrap();
    let b = port_create(2).unwrap();
    let c = port_create(1).unwrap();
    assert!(port_bind(a, PortSourceKind::Irq(7), 0xF00D));

    port_release_all(1);

    // Freed: slot back in the pool, owner reset to the unowned sentinel.
    assert_eq!(port_owner(a), usize::MAX);
    assert_eq!(port_owner(c), usize::MAX);
    // A stale bind must not survive the owner — `port_queue_event` from
    // IRQ context would otherwise deliver a dead task's events.
    assert!(!port_bind(a, PortSourceKind::Irq(7), 0xF00D));
    // The other task's port is untouched.
    assert_eq!(port_owner(b), 2);
    assert!(port_bind(b, PortSourceKind::Irq(8), 1));
}

#[test]
fn released_slots_are_reusable_and_carry_no_stale_events() {
    let _g = setup();
    let p = port_create(1).unwrap();
    port_queue_event(p, PortEvent { key: 0xDEAD, source_type: 3, source_id: 7, code: 0, cpu: 0 });
    assert!(port_has_events(p));

    port_release_all(1);

    let reused = port_create(9).unwrap();
    assert_eq!(reused, p);
    assert_eq!(port_owner(reused), 9);
    // The new owner must not inherit the dead task's queued events — the
    // `user_key` is how the old owner correlated them.
    assert!(!port_has_events(reused));
    assert!(port_poll(reused).is_none());
}

#[test]
fn exhausting_the_table_then_killing_an_owner_makes_ports_creatable_again() {
    let _g = setup();
    // TWO owners, because one can no longer fill the table: the per-task
    // quota landed the day the rule was written down that minting without one is
    // exhaustion. This test used to fill every slot from task 1 and its
    // premise WAS the behaviour the quota removes — so it is rewritten
    // rather than relaxed, and it still asserts the thing it was written
    // for: reclaiming a dead task's ports returns capacity.
    for i in 0..MAX_PORTS_PER_TASK {
        assert!(port_create(1).is_some(), "owner 1, slot {i}");
    }
    for i in 0..MAX_PORTS - MAX_PORTS_PER_TASK - PORTS_RESERVED {
        assert!(port_create(2).is_some(), "owner 2, slot {i}");
    }
    // Each of the last places goes to a task that has none.
    let mut later = 3..;
    for i in 0..PORTS_RESERVED {
        assert!(port_create(later.next().unwrap()).is_some(), "reserved place {i}");
    }
    // The permanent-failure state before IPC-3: nothing reclaimed ports,
    // so enough driver restarts killed port creation for good.
    let last = later.next().unwrap();
    assert!(port_create(last).is_none(), "the table is full");

    port_release_all(1);

    assert!(port_create(last).is_some());
}

/// Two programs take what they can, and the table still has a port for a third that has none: one, not a second. A copy its fork
/// made and another process of its Domain have one already. The kernel may take what is left.
///
/// **Canary (mutants `port-reserve-for-all`, `port-reserve-for-none`, `port-reserve-per-copy`, `port-reserve-per-process`).**
#[test]
fn third_program_gets_a_port() {
    let _g = setup();
    const THIRD: usize = 3;
    const COPY: usize = 4;
    const THREAD: usize = 5;
    const FOURTH: usize = 6;
    let key = |tid: usize| crate::cap_store::domain_key_of(tid as u32);
    let most = |tid: usize| core::iter::from_fn(|| port_create(tid)).count();
    assert_eq!(most(1) + most(2), MAX_PORTS - PORTS_RESERVED, "two programs");
    assert!(port_create(THIRD).is_some(), "nothing was kept for a program that has none");
    assert!(port_create(THIRD).is_none(), "its second port took the place of another program");
    if PORTS_RESERVED > 1 {
        azos_sched::shim_copy_domain(key(COPY), key(THIRD));
        azos_sched::shim_join_domain(THREAD as u32, THIRD as u32);
        let as_third = (port_create(COPY), port_create(THREAD));
        azos_sched::shim_copy_domain(key(COPY), 0);
        azos_sched::shim_join_domain(THREAD as u32, 0);
        assert_eq!(as_third, (None, None), "a program's copy or its other process counts as another program");
        assert!(port_create(FOURTH).is_some(), "a fourth program");
        port_release_all(FOURTH as u32);
    }
    port_release_all(THIRD as u32);
    assert!(port_create(0).is_some() && port_create(0).is_some() == (PORTS_RESERVED > 1), "the kernel was held back");
    (0..=FOURTH as u32).for_each(port_release_all);
}

#[test]
fn one_task_cannot_take_every_port_on_the_machine() {
    let _g = setup();
    for i in 0..MAX_PORTS_PER_TASK {
        assert!(port_create(1).is_some(), "slot {i}");
    }
    // The quota, and the negative half below it: the refusal must be the
    // QUOTA and not a table that is simply full, or this would pass
    // against a pool that had run out for an unrelated reason.
    assert!(port_create(1).is_none(), "one task took more than its share");
    assert!(port_create(2).is_some(), "another task still has room");
}

/// A full cap table must not cost a port. `port_create_cap` allocates the
/// port before it asks for the capability, and used to return `None`
/// with the port still allocated and owned — unreachable, because no
/// capability to it existed anywhere, and held until the task died.
#[test]
fn a_refused_grant_does_not_leak_the_port() {
    let _g = setup();
    const TID: u32 = 5;
    crate::cap_store::reset(TID);
    for i in 0..crate::cap::MAX_CAPS_PER_TASK {
        assert!(
            crate::cap_store::grant::<crate::cap::targets::Port>(
                TID, crate::cap::CapPerms::READ, 0).is_some(),
            "filling the cap table, slot {i}");
    }

    assert!(port_create_cap(TID).is_none(), "the cap table is full");
    for id in 0..MAX_PORTS as u32 {
        assert_ne!(port_owner(id), TID as usize,
                   "port {id} was left allocated with no capability to reach it");
    }

    crate::cap_store::reset(TID);
    assert!(port_create_cap(TID).is_some(), "with room, the call still works");
    crate::cap_store::reset(TID);
}

#[test]
fn release_all_ignores_uninvolved_tasks() {
    let _g = setup();
    let a = port_create(1).unwrap();
    port_release_all(42);
    assert_eq!(port_owner(a), 1);
    // `usize::MAX` is the unowned sentinel; a u32 TID can never equal it,
    // so passing an absurd TID must not sweep inactive slots into a state
    // that looks owned.
    port_release_all(u32::MAX);
    assert_eq!(port_owner(a), 1);
    assert_eq!(port_owner(MAX_PORTS as u32 - 1), usize::MAX);
}

#[test]
fn out_of_range_and_boundary_port_ids_never_panic() {
    let _g = setup();
    for id in [MAX_PORTS as u32, MAX_PORTS as u32 + 1, u32::MAX, u32::MAX - 1] {
        assert_eq!(port_owner(id), usize::MAX);
        assert!(!port_bind(id, PortSourceKind::Irq(1), 0));
        assert!(port_poll(id).is_none());
        assert!(!port_has_events(id));
        port_queue_event(id, PortEvent::default());
        port_destroy(id);
        assert_eq!(port_ref(id), None);
    }
    // Last valid index must still work.
    let last = MAX_PORTS as u32 - 1;
    assert!(!port_has_events(last));
    port_destroy(last);
}

/// Most sources one port holds in this build while the pool is untouched.
fn table_room() -> usize {
    __table_room_for_tests()
}

#[test]
fn bind_stops_at_table_room() {
    let _g = setup();
    let p = port_create(1).unwrap();
    for i in 0..table_room() {
        assert!(port_bind(p, PortSourceKind::Irq(i as u32), i as u64));
    }
    assert!(!port_bind(p, PortSourceKind::Irq(99_999), 99));
}

#[test]
fn queued_events_are_bounded_and_polled_in_order() {
    let _g = setup();
    let p = port_create(1).unwrap();
    for i in 0..PORT_MAX_SOURCES + 4 {
        port_queue_event(p, PortEvent { key: i as u64, source_type: 1, source_id: 0, code: 0, cpu: 0 });
    }
    for i in 0..PORT_MAX_SOURCES {
        assert_eq!(port_poll(p).unwrap().key, i as u64);
    }
    let lost = port_poll(p).unwrap();
    assert_eq!((lost.source_type, lost.code), (PORT_EVENT_OVERFLOW, 4));
    assert!(port_poll(p).is_none());
}

// ── The port generation ───────────────────────────────────────────────

use crate::cap::targets::Port as PortTarget;
use crate::cap::Cap;
use crate::cap_store;

// `tests/host/ipc-tests`' scheduler shim maps a TID below `MAX_TASKS` to
// the task-pool slot of the same number.
/// The handle word a binding reports in its event, where no test reads it: a binding ends by its table slot and its source.
const LABEL: u64 = 0x51;
const A: u32 = 31;
const B: u32 = 32;
const C: u32 = 33;
const D: u32 = 34;
const STALE: PortCapError = PortCapError::Cap(CapError::Stale);

fn fresh_tables() {
    for tid in [A, B, C, D] {
        cap_store::reset(tid);
    }
}

/// A port created by `tid` through the typed path: its capability and the
/// packed reference the capability stores.
fn create(tid: u32) -> (Cap<PortTarget>, u32) {
    let cap = port_create_cap(tid).expect("create");
    (cap, cap_store::get(tid, cap, CapPerms::READ).expect("a fresh capability resolves"))
}

/// Another holder's capability for the live port `r`.
fn mint(tid: u32, r: u32) -> Cap<PortTarget> {
    objref::grant_packed::<PortTarget>(tid, CapPerms::RW, r).expect("mint")
}

fn poll(tid: u32, cap: Cap<PortTarget>) -> Result<PortEvent, PortCapError> {
    cap_store::with_table(tid, |t| port_poll_cap(t, cap)).expect("a live tid")
}

fn destroy(tid: u32, cap: Cap<PortTarget>) -> Result<(), PortCapError> {
    cap_store::with_table(tid, |t| port_destroy_cap(t, cap, azos_abi::invoke::PORT_DESTROY)).expect("a live tid")
}

fn evt(key: u64) -> PortEvent {
    PortEvent { key, source_type: 3, source_id: 9, code: 0, cpu: 0 }
}

/// (1) A port destroyed and recreated at the same index is another object:
/// the old capability is `Stale` in the creator's table and in a second
/// table, and the new port keeps its event. The destroy is the untyped
/// `port_destroy`, which revokes nothing, so only the generation refuses.
///
/// **Canary.** Drop `port.generation != g` from `lock_live`: both old
/// capabilities poll the new port's event.
#[test]
fn a_recreated_index_is_stale_in_every_table_that_named_the_old_port() {
    let _g = setup();
    fresh_tables();
    let (cap_a, old) = create(A);
    let in_b = mint(B, old);
    assert_eq!(poll(B, in_b).map(|e| e.key), Err(PortCapError::Empty), "precondition: B's capability resolves");
    port_destroy(LAYOUT.idx(old));

    let (cap_c, new) = create(C);
    assert_eq!(LAYOUT.idx(new), LAYOUT.idx(old), "precondition: the index was reused");
    assert_ne!(LAYOUT.gen(new), LAYOUT.gen(old), "precondition: another generation");
    port_queue_event(LAYOUT.idx(new), evt(0xC0));

    assert_eq!(poll(A, cap_a).map(|e| e.key), Err(STALE), "the creator's table");
    assert_eq!(poll(B, in_b).map(|e| e.key), Err(STALE), "a second table");
    assert_eq!(destroy(B, in_b), Err(STALE), "an old destroy frees nothing");
    assert_eq!(poll(C, cap_c).map(|e| e.key), Ok(0xC0), "the new port kept its event");
}

/// (2) A kernel-context destroy (a kernel caller's bypass) stales a
/// ring-3 holder: the freed slot's generation is 0.
///
/// **Canary.** Keep the generation across `*port = Port::empty()` in
/// `port_destroy`: the slot's generation reads non-zero. (B's poll stays
/// `Stale` under that mutation, by construction: `lock_live` also requires
/// the slot to be active.)
#[test]
fn a_kernel_destroy_stales_a_holder() {
    let _g = setup();
    fresh_tables();
    let (_cap_a, r) = create(A);
    let in_b = mint(B, r);
    port_destroy(LAYOUT.idx(r));
    assert_eq!(__port_generation_for_tests(LAYOUT.idx(r)), 0, "the freed slot is vacant");
    assert_eq!(poll(B, in_b).map(|e| e.key), Err(STALE));
}

/// (3) The owner's exit (`port_release_all`) stales the capabilities in
/// other tables.
///
/// **Canary.** Skip the reset in `port_release_all`: B's poll reads
/// `Empty`.
#[test]
fn the_owners_exit_stales_the_other_tables() {
    let _g = setup();
    fresh_tables();
    let (_cap_a, r) = create(A);
    let in_b = mint(B, r);
    port_release_all(A);
    assert_eq!(port_owner(LAYOUT.idx(r)), usize::MAX, "precondition: A's exit freed the port");
    assert_eq!(poll(B, in_b).map(|e| e.key), Err(STALE));
}

/// (6) The fix: a slot that reaches `LAYOUT.gen_max()` is swept **at
/// its own index only** (`objref::sweep_index`) and reused from
/// generation 1 — instead of the old design's pool-wide counter, whose
/// exhaustion swept every `Cap<Port>` in every table, live or not (one
/// minted with `cap_store::grant` directly, bypassing `grant_packed`,
/// included). A's churn on slot 1 crosses the same ceiling; B's and D's
/// capabilities, on slot 0, read exactly as before it, and C's stale
/// capability on slot 1's previous incarnation — the sweep's one job — is
/// gone afterward. Reachable from ring 3 in `gen_max` create/destroy
/// cycles on one task's own port.
///
/// **Canary.** Drop the `ports.next_gen[i] != 0` guard from
/// `create_core`'s free-slot scan: a concurrent create could select slot 1
/// while it is mid-sweep. Compare the whole packed value instead of the
/// index alone in `revoke_kind_at_index`: C's capability (a different,
/// already-dead generation at the same index) would not be swept, and
/// `cap_store::occupied(C)` below would read 1, not 0.
#[test]
fn a_slots_own_wrap_sweeps_only_that_index_and_the_slot_still_comes_back() {
    let _g = setup();
    fresh_tables();

    // B's port: the "other task's live capability" the old sweep
    // revoked. Created first so it lands on slot 0.
    let (cap_b, r_b) = create(B);
    assert_eq!(LAYOUT.idx(r_b), 0, "precondition: B's port is slot 0");
    let direct: Cap<PortTarget> = cap_store::grant(D, CapPerms::RW, r_b).unwrap();

    // A churns slot 1 right up to and past its own generation ceiling.
    let r1 = port_create_ref(A as usize).expect("create");
    assert_eq!(LAYOUT.idx(r1), 1, "precondition: A's churn lands on slot 1");
    assert!(port_destroy_ref(r1).is_ok());
    __port_set_next_gen_for_tests(1, LAYOUT.gen_max() - 1);

    let r1 = port_create_ref(A as usize).expect("create at the second-to-last generation");
    assert_eq!(LAYOUT.idx(r1), 1);
    assert_eq!(LAYOUT.gen(r1), LAYOUT.gen_max() - 1);
    assert!(port_destroy_ref(r1).is_ok());

    let r1 = port_create_ref(A as usize).expect("create at the last generation");
    assert_eq!(LAYOUT.idx(r1), 1);
    assert_eq!(LAYOUT.gen(r1), LAYOUT.gen_max(), "the last generation slot 1 can carry");
    // C holds a capability on THIS incarnation, already unreachable
    // through the generation compare the moment it is destroyed below.
    let in_c: Cap<PortTarget> = cap_store::grant(C, CapPerms::RW, r1).unwrap();
    assert!(port_destroy_ref(r1).is_ok());

    // The next create on slot 1 wraps: swept at index 1 only, then reused.
    let r_next = port_create_ref(A as usize).expect("slot 1 wraps and is reused, not skipped");
    assert_eq!(LAYOUT.idx(r_next), 1, "the slot comes back — no permanent loss");
    assert_eq!(LAYOUT.gen(r_next), 1, "reused from generation 1 after its own wrap");

    assert_eq!(cap_store::get(B, cap_b, CapPerms::READ), Ok(r_b), "B's capability");
    assert_eq!(cap_store::get(D, direct, CapPerms::READ), Ok(r_b), "D's capability, minted directly");
    assert_eq!(port_ref(0), Some(r_b), "B's port is still live");
    assert_eq!(cap_store::get(C, in_c, CapPerms::READ), Err(CapError::Stale), "C's stale capability, swept");
    assert_eq!(port_ref(1), Some(r_next), "slot 1 now answers for the new incarnation");
}

/// (7) A bare in-range index (generation 0) resolves to nothing, whether
/// its slot is live or free.
///
/// **Canary.** Drop `g == 0` and the generation compare from `lock_live`:
/// the bare capability polls A's live port.
#[test]
fn a_bare_index_capability_never_resolves() {
    let _g = setup();
    fresh_tables();
    let (_cap_a, r) = create(A);
    let idx = LAYOUT.idx(r);
    port_queue_event(idx, evt(1));
    let bare: Cap<PortTarget> = cap_store::grant(B, CapPerms::RW, idx).unwrap();
    let bare_free: Cap<PortTarget> = cap_store::grant(B, CapPerms::RW, MAX_PORTS as u32 - 1).unwrap();
    assert_eq!(poll(B, bare).map(|e| e.key), Err(STALE), "a live port");
    assert_eq!(poll(B, bare_free).map(|e| e.key), Err(STALE), "a free slot");
    assert_eq!(port_poll_ref(idx).map(|e| e.key), Err(STALE));
    assert!(port_has_events(idx), "the event is still queued");
}

/// The packed-reference forms answer like their index forms for a live
/// reference, and `Stale` for an old one without touching the port now at
/// that index.
///
/// **Canary.** Resolve `port_bind_ref` by `LAYOUT.idx` instead of
/// `lock_live`: the stale bind reads `Ok`.
#[test]
fn the_reference_forms_refuse_an_old_reference() {
    let _g = setup();
    fresh_tables();
    let old = port_create_ref(A as usize).expect("create");
    assert_eq!(port_bind_ref(old, PortSourceKind::Timer(5), 7), Ok(()));
    assert_eq!(port_queue_event_ref(old, evt(2)), Ok(()));
    assert_eq!(port_poll_ref(old).map(|e| e.key), Ok(2));
    assert_eq!(port_poll_ref(old).map(|e| e.key), Err(PortCapError::Empty));
    assert_eq!(port_destroy_ref(old), Ok(()));

    let new = port_create_ref(B as usize).expect("create");
    assert_eq!(LAYOUT.idx(new), LAYOUT.idx(old), "precondition: the index was reused");
    port_queue_event_ref(new, evt(3)).unwrap();
    assert_eq!(port_bind_ref(old, PortSourceKind::Timer(5), 7), Err(STALE), "bind");
    assert_eq!(port_queue_event_ref(old, evt(4)), Err(STALE), "queue");
    assert_eq!(port_poll_ref(old).map(|e| e.key), Err(STALE), "poll");
    assert_eq!(port_destroy_ref(old), Err(STALE), "destroy");
    assert_eq!(port_poll_ref(new).map(|e| e.key), Ok(3), "the new port kept its one event");
    assert_eq!(port_owner(LAYOUT.idx(new)), B as usize, "and its owner");
}

// ── Waiters (R8.1): registration, TID-directed wakes, deregistration ──
//
// The scheduler shim records `wait::wake_port_waiter(tid, r)` as
// `(tid, r)`. Its TID-to-slot map is the identity below `MAX_TASKS`.

fn wakes() -> Vec<(u32, u32)> {
    azos_sched::shim_port_waiter_wakes()
}

/// The blocking wait for the host suites: [`port_wait_until_ref`] with no
/// deadline and no clock, blocking through `block`.
fn port_wait_ref(r: u32, tid: u32, mut block: impl FnMut()) -> Result<PortEvent, PortCapError> {
    match port_wait_until_ref(r, tid, u64::MAX, || 0, |_| {
        block();
        false
    }) {
        Ok(Some(e)) => Ok(e),
        Ok(None) => unreachable!("no deadline"),
        Err(e) => Err(e),
    }
}

fn registered(r: u32, tid: u32) -> PortWaitSlot {
    match port_wait_begin(r, tid) {
        Ok(PortWaitStart::Registered { slot, .. }) => slot,
        other => panic!("tid {tid} did not register on {r:#x}: {other:?}"),
    }
}

fn waiter_count(r: u32) -> u8 {
    lock_slot(LAYOUT.idx(r) as usize).waiter_count
}

fn waiter_state(tid: u32) -> WaiterState {
    WAITERS[tid as usize].get().state
}

/// (a) The lost wakeup R8.1 closes. An event lands after the waiter's
/// empty poll and before its block (here the IRQ delivery form): the
/// registration made in the poll's hold is found, the waiter is woken by
/// TID with the reference it blocks on — a TID-directed wake stamps a task
/// that has not blocked (`tests/host/sched-wake-tests`,
/// `a_port_event_before_the_waiter_blocks_is_not_lost`) — and the second
/// half returns the event and deregisters.
///
/// **Canaries.** Skip the registration in `port_wait_begin`: no wake is
/// recorded. Wake through a sweep of the pool in
/// `Detached::wake`: no TID-directed wake is recorded.
#[test]
fn an_event_between_the_poll_and_the_block_wakes_the_waiter_and_is_returned() {
    let _g = setup();
    let r = port_create_ref(A as usize).expect("create");
    let slot = registered(r, A);
    assert_eq!(waiter_count(r), 1, "registered in the poll's hold");
    use azos_caps_ipc_api::BoundPortEvents;

    assert!(BoundPort::queue_event_bound(r, port_live_epoch(r).unwrap(), evt(7)));
    assert_eq!(wakes(), vec![(A, r)], "woken by TID, with the packed reference");
    assert_eq!(waiter_state(A), WaiterState::Woken);
    assert_eq!(port_wait_end(slot, A, r).map(|e| e.key), Ok(7), "the event is returned, not lost");
    assert_eq!(waiter_state(A), WaiterState::Free, "deregistered");
    assert_eq!(waiter_count(r), 0);
}

/// Each queue form wakes the port's registered waiters once and detaches
/// them; a port nobody waits on wakes nobody (the gate); a waiter that
/// leaves without a wake unlinks itself and answers `Empty`.
///
/// **Canaries.** Skip the detach in `port_queue_event`: the index form
/// records no wake. Keep the list head in `detach_waiters_locked`: the
/// second event wakes the detached waiters again. Skip the unlink in
/// `clear_waiter_locked`: the port still counts D.
#[test]
fn each_queue_form_wakes_its_waiters_once_and_nobody_when_none_wait() {
    let _g = setup();
    let r = port_create_ref(A as usize).expect("create");
    port_queue_event_ref(r, evt(1)).unwrap();
    port_queue_event(LAYOUT.idx(r), evt(2));
    assert_eq!(wakes(), vec![], "nobody waits, nobody is woken");
    assert_eq!(port_poll_ref(r).map(|e| e.key), Ok(1));
    assert_eq!(port_poll_ref(r).map(|e| e.key), Ok(2));

    let sa = registered(r, A);
    let sb = registered(r, B);
    port_queue_event(LAYOUT.idx(r), evt(3));
    let mut w = wakes();
    w.sort();
    assert_eq!(w, vec![(A, r), (B, r)], "the index form wakes both, with the reference");
    assert_eq!(waiter_count(r), 0, "detached");
    port_queue_event_ref(r, evt(4)).unwrap();
    assert_eq!(wakes().len(), 2, "a detached waiter is not woken again");
    assert_eq!(port_wait_end(sb, B, r).map(|e| e.key), Ok(3));
    assert_eq!(port_wait_end(sa, A, r).map(|e| e.key), Ok(4));

    let sc = registered(r, C);
    port_queue_event_ref(r, evt(5)).unwrap();
    assert_eq!(wakes().last(), Some(&(C, r)), "the reference form");
    assert_eq!(port_wait_end(sc, C, r).map(|e| e.key), Ok(5));

    let sd = registered(r, D);
    assert_eq!(port_wait_end(sd, D, r).map(|e| e.key), Err(PortCapError::Empty), "no wake, nothing queued");
    assert_eq!(waiter_count(r), 0, "a waiter that leaves unwoken unlinks itself");
    assert_eq!(wakes().len(), 3);
}

/// (b) A destroy between the poll and the block wakes the waiter, marks its
/// registration gone, and the second half answers `Stale` — both destroy
/// forms.
///
/// **Canaries.** Skip the detach in `port_destroy_ref`: no wake is
/// recorded, the waiter would sleep on a reference nothing wakes. Mark
/// destroyed waiters `Woken`: the state reads `Woken` (the answer stays
/// `Stale` through `lock_live`, by construction).
#[test]
fn a_destroy_between_the_poll_and_the_block_ends_the_wait_with_stale() {
    let _g = setup();
    let r = port_create_ref(A as usize).expect("create");
    let slot = registered(r, B);
    assert_eq!(port_destroy_ref(r), Ok(()));
    assert_eq!(wakes(), vec![(B, r)], "the waiter is woken");
    assert_eq!(waiter_state(B), WaiterState::Gone);
    assert_eq!(port_wait_end(slot, B, r).map(|e| e.key), Err(STALE));
    assert_eq!(waiter_state(B), WaiterState::Free);

    let r2 = port_create_ref(A as usize).expect("create");
    let slot2 = registered(r2, C);
    port_destroy(LAYOUT.idx(r2));
    assert_eq!(wakes().last(), Some(&(C, r2)), "the index form");
    assert_eq!(waiter_state(C), WaiterState::Gone);
    assert_eq!(port_wait_end(slot2, C, r2).map(|e| e.key), Err(STALE));
}

/// (c) A waiter of one incarnation of an index is not woken by an event on
/// a later incarnation, an old reference registers nothing, and the second
/// half refuses a slot that does not hold the caller's registration for
/// that reference.
///
/// **Canaries.** Wake with `LAYOUT.idx(r)` in `Detached::wake`: the
/// recorded reference reads the index. Drop the `tid`/`port` test in
/// `port_wait_end`: B's call on C's slot deregisters C.
// ── The bounded wait (`SYS_PORT_WAIT`, 577) ───────────────────────

/// A queued event is returned without blocking, and one queued during the
/// block is returned after it, with the registration gone either way.
///
/// **Canary.** Skip `port_wait_end` after the block (poll again with
/// `port_wait_begin`): the event still returns, but the registration is
/// left and `waiter_count` reads 1.
#[test]
fn the_wait_returns_an_event_queued_before_or_during_the_block() {
    let _g = setup();
    let r = port_create_ref(A as usize).expect("create");
    assert_eq!(port_queue_event_ref(r, evt(5)), Ok(()));
    let mut blocks = 0;
    assert_eq!(port_wait_ref(r, A, || blocks += 1).map(|e| e.key), Ok(5));
    assert_eq!(blocks, 0, "an event already queued needs no block");

    let mut blocks = 0;
    let got = port_wait_ref(r, A, || {
        blocks += 1;
        assert_eq!(port_queue_event_ref(r, evt(6)), Ok(()));
    });
    assert_eq!(got.map(|e| e.key), Ok(6));
    assert_eq!(blocks, 1);
    assert_eq!(wakes(), vec![(A, r)], "the registered waiter was woken by TID");
    assert_eq!(waiter_count(r), 0, "deregistered");
    assert_eq!(waiter_state(A), WaiterState::Free);
}

/// A destroy while the caller is registered ends the wait at once with
/// `Stale`, after one block; an old
/// reference is refused before any block.
///
/// **Canary.** Wait on a gone port as on an empty one (block and go round
/// on any refusal but `Full`): the next `port_wait_begin` checks the
/// reference and answers `Stale` before any second block, so the block
/// count is what shows it.
#[test]
fn a_destroy_during_the_wait_answers_stale_at_once() {
    let _g = setup();
    let r = port_create_ref(A as usize).expect("create");
    let mut blocks = 0;
    let got = port_wait_ref(r, B, || {
        blocks += 1;
        assert_eq!(port_destroy_ref(r), Ok(()));
    });
    assert_eq!(got.map(|e| e.key), Err(STALE));
    assert_eq!(blocks, 1, "a destroyed port is not waited on again");
    assert_eq!(waiter_state(B), WaiterState::Free, "deregistered");

    let r2 = port_create_ref(A as usize).expect("create");
    assert_eq!(LAYOUT.idx(r2), LAYOUT.idx(r), "precondition: the index was reused");
    let mut blocks = 0;
    assert_eq!(port_wait_ref(r, B, || blocks += 1).map(|e| e.key), Err(STALE));
    assert_eq!(blocks, 0);
    assert_eq!(waiter_count(r2), 0, "nothing registered on the port now at the index");
}

/// A full waiter list refuses before any block.
///
/// **Canary.** Block before `port_wait_begin` answers: the full list blocks
/// once.
#[test]
fn a_full_waiter_list_never_blocks() {
    let _g = setup();
    let r = port_create_ref(A as usize).expect("create");
    let slots: Vec<PortWaitSlot> = (1..=PORT_MAX_WAITERS as u32).map(|t| registered(r, t)).collect();
    let mut blocks = 0;
    assert_eq!(port_wait_ref(r, 20, || blocks += 1).map(|e| e.key), Err(PortCapError::Full));
    assert_eq!(blocks, 0);
    for (t, s) in (1..=PORT_MAX_WAITERS as u32).zip(slots) {
        assert_eq!(port_wait_end(s, t, r).err(), Some(PortCapError::Empty));
    }
}

#[test]
fn a_waiter_of_another_incarnation_of_the_index_is_not_woken() {
    let _g = setup();
    let old = port_create_ref(A as usize).expect("create");
    let s_old = registered(old, A);
    port_destroy(LAYOUT.idx(old));
    let new = port_create_ref(B as usize).expect("create");
    assert_eq!(LAYOUT.idx(new), LAYOUT.idx(old), "precondition: the index was reused");
    assert_ne!(new, old);
    azos_sched::shim_reset_port_wakes();

    assert_eq!(port_wait_begin(old, C).err(), Some(STALE), "an old reference registers nothing");
    let s_new = registered(new, B);
    port_queue_event(LAYOUT.idx(new), evt(4));
    assert_eq!(wakes(), vec![(B, new)], "only the new incarnation's waiter");
    assert_ne!(new, LAYOUT.idx(new), "precondition: the reference is not the bare index");

    assert_eq!(port_wait_end(s_old, A, old).err(), Some(STALE));
    assert_eq!(port_wait_end(s_new, B, new).map(|e| e.key), Ok(4));

    let s_c = registered(new, C);
    assert_eq!(port_wait_end(PortWaitSlot(C as u16), B, new).err(), Some(STALE), "another task's slot");
    assert_eq!(port_wait_end(PortWaitSlot(C as u16), C, old).err(), Some(STALE), "another reference");
    assert_eq!(waiter_count(new), 1, "C is still registered");
    assert_eq!(port_wait_end(s_c, C, new).err(), Some(PortCapError::Empty));
}

/// A port refuses a waiter past `PORT_MAX_WAITERS` before it blocks, and a
/// TID with no task slot registers nothing; the refusals leave the
/// registered waiters intact and an event wakes every one. (The registry
/// itself cannot fill: one entry per task-pool slot.)
///
/// **Canary.** Drop the `waiter_count` test from `port_wait_begin`: the
/// extra waiter registers.
#[test]
fn a_full_waiter_list_refuses_the_wait_before_it_blocks() {
    let _g = setup();
    let r = port_create_ref(A as usize).expect("create");
    let tids: Vec<u32> = (1..=PORT_MAX_WAITERS as u32).collect();
    let slots: Vec<PortWaitSlot> = tids.iter().map(|&t| registered(r, t)).collect();
    assert_eq!(port_wait_begin(r, 20).err(), Some(PortCapError::Full), "one waiter too many");
    assert_eq!(waiter_state(20), WaiterState::Free);
    assert_eq!(port_wait_begin(r, 0).err(), Some(PortCapError::Full), "TID 0 names no task");
    assert_eq!(port_wait_begin(r, u32::MAX).err(), Some(PortCapError::Full), "no task slot");
    assert_eq!(waiter_count(r), PORT_MAX_WAITERS as u8);

    port_queue_event_ref(r, evt(9)).unwrap();
    let mut w = wakes();
    w.sort();
    assert_eq!(w, tids.iter().map(|&t| (t, r)).collect::<Vec<_>>(), "every registered waiter");
    let got: Vec<_> = tids.iter().zip(slots).map(|(&t, s)| port_wait_end(s, t, r).map(|e| e.key)).collect();
    assert_eq!(got.iter().filter(|g| **g == Ok(9)).count(), 1, "one waiter takes the event");
    assert_eq!(got.iter().filter(|g| **g == Err(PortCapError::Empty)).count(), PORT_MAX_WAITERS - 1);
}

/// Task exit (`port_release_all`) removes the dying task's own
/// registration on a port it does not own, and wakes the waiters of the
/// ports it owned, over more than one batch of `PORT_MAX_WAITERS`; they
/// then answer `Stale`.
///
/// **Canaries.** Skip the dying task's own registration: B's port still
/// counts A. Stop after the first batch (`break` instead of resuming): the
/// third port keeps its waiters and stays live.
#[test]
fn exit_removes_the_tasks_registration_and_wakes_the_waiters_of_its_ports() {
    let _g = setup();
    let theirs = port_create_ref(B as usize).expect("create");
    let _a_waits = registered(theirs, A);
    let mine: Vec<u32> = (0..3).map(|_| port_create_ref(A as usize).expect("create")).collect();
    let mut waiting = Vec::new();
    for (k, &r) in mine.iter().enumerate() {
        for j in 0..3u32 {
            let tid = 1 + k as u32 * 3 + j;
            waiting.push((tid, r, registered(r, tid)));
        }
    }

    port_release_all(A);

    assert_eq!(waiter_count(theirs), 0, "A's own registration is gone");
    assert_eq!(waiter_state(A), WaiterState::Free);
    let mut w = wakes();
    w.sort();
    let mut want: Vec<(u32, u32)> = waiting.iter().map(|&(t, r, _)| (t, r)).collect();
    want.sort();
    assert_eq!(w, want, "every waiter of every port A owned, over two batches");
    for &r in &mine {
        assert_eq!(port_owner(LAYOUT.idx(r)), usize::MAX, "freed");
    }
    for (t, r, s) in waiting {
        assert_eq!(port_wait_end(s, t, r).err(), Some(STALE));
    }
    port_queue_event_ref(theirs, evt(1)).unwrap();
    assert_eq!(wakes().len(), 9, "nobody waits on B's port any more");
}

/// A waiter that reaches its second half only after its port was destroyed
/// and a later port drew the same packed reference after a generation wrap
/// answers `Stale` and leaves that port's event queued: the epoch recorded
/// at registration.
///
/// **Canary.** Drop the epoch compare from `port_wait_end`: the late
/// waiter takes the later port's event.
#[test]
fn a_late_waiter_does_not_take_an_event_from_a_port_that_reused_its_reference_after_a_wrap() {
    let _g = setup();
    fresh_tables();
    let old = port_create_ref(A as usize).expect("create");
    let slot = registered(old, B);
    port_queue_event_ref(old, evt(8)).unwrap();
    assert_eq!(wakes(), vec![(B, old)], "precondition: B was woken, and runs late");
    assert_eq!(port_poll_ref(old).map(|e| e.key), Ok(8), "another caller takes the event");
    port_destroy_ref(old).unwrap();
    __port_set_next_gen_for_tests(LAYOUT.idx(old) as usize, LAYOUT.gen_max() + 1);
    let later = port_create_ref(C as usize).expect("create");
    assert_eq!(later, old, "precondition: the same index and generation, another epoch");
    port_queue_event_ref(later, evt(9)).unwrap();

    assert_eq!(port_wait_end(slot, B, old).err(), Some(STALE));
    assert_eq!(port_poll_ref(later).map(|e| e.key), Ok(9), "the later port kept its event");
}

/// A `port_wait_begin` from a slot that still holds a registration (left
/// by the slot's previous tenant) replaces it and unlinks it from its
/// port.
///
/// **Canary.** Drop `clear_waiter_locked` from `port_wait_begin`: the first
/// port still counts the waiter, and its event wakes it.
#[test]
fn a_leftover_registration_in_the_slot_is_replaced_and_unlinked() {
    let _g = setup();
    let p = port_create_ref(A as usize).expect("create");
    let q = port_create_ref(A as usize).expect("create");
    let _left = registered(p, B);
    let s = registered(q, B);
    assert_eq!(waiter_count(p), 0, "unlinked from the first port");
    port_queue_event_ref(p, evt(1)).unwrap();
    assert_eq!(wakes(), vec![], "nobody waits on the first port");
    assert_eq!(port_wait_end(s, B, q).err(), Some(PortCapError::Empty));
}

// ── Channel, io_ring and timer sources ─────────────

fn timed_wakes() -> Vec<u32> {
    azos_sched::shim_port_timed_wakes()
}

fn sources(r: u32) -> usize {
    lock_slot(LAYOUT.idx(r) as usize).source_count
}

const CH: PortSourceKind = PortSourceKind::Ring(0x0C01);
const CH2: PortSourceKind = PortSourceKind::Ring(0x0C02);
const RING: PortSourceKind = PortSourceKind::Ring(0x0A01);

#[test]
fn bind_spends_one_source_use() {
    use crate::cap::{caveat, targets::IoRing, CapExt, Caveat, Caveats, Warrant};
    let _g = setup();
    let r = port_create_ref(A as usize).unwrap();
    let op = azos_abi::invoke::op(ty::IORING.kind(), azos_abi::invoke::CLASS_CTL, 0);
    let caveats = Caveats::NONE.with(Caveat::new(caveat::QUOTA, 1)).unwrap();
    let h = cap_store::with_table(A, |t| {
        t.grant_warranted(ty::IORING, CapPerms::READ, 9, CapExt::NONE, Warrant { caveats, ..Warrant::ROOT }).unwrap()
    }).unwrap();
    let cap = Cap::<IoRing>::from_raw(h);
    let obj = cap_store::with_table(A, |t| t.get_op(cap, CapPerms::READ, op)).unwrap().unwrap();
    let kind = PortSourceKind::Ring(obj);
    let (link, _) = port_bind_object_as(r, kind, LABEL, 7, cap_store::table_slot(A)).unwrap();
    cap_store::with_table(A, |t| {
        assert!(source_still_held(t, cap, obj, op));
        assert_eq!(t.get_op(cap, CapPerms::READ, op), Err(CapError::Revoked));
    }).unwrap();
    assert!(port_signal(link, kind));
    assert_eq!(port_poll_ref(r).unwrap().key, 7);
    cap_store::with_table(A, |t| {
        assert!(t.revoke_raw(h));
        assert!(!source_still_held(t, cap, obj, op));
    }).unwrap();
}

#[test]
fn batch_stops_at_reuse() {
    let _g = setup();
    fresh_tables();
    let r = port_create_ref(A as usize).unwrap();
    port_queue_event_ref(r, evt(1)).unwrap();
    let n = port_wait_batch(r, A, 0, 2, || 0, |_| panic!("unexpected block"), |_, e| {
        assert_eq!(e.key, 1);
        port_destroy_ref(r).unwrap();
        __port_set_next_gen_for_tests(LAYOUT.idx(r) as usize, LAYOUT.gen_max() + 1);
        assert_eq!(port_create_ref(C as usize), Some(r));
        port_queue_event_ref(r, evt(2)).unwrap();
        true
    });
    assert_eq!(n, Ok(Some(1)));
    assert_eq!(port_poll_ref(r).unwrap().key, 2);
    port_destroy_ref(r).unwrap();
}

#[test]
fn batch_keeps_faulted_event() {
    let _g = setup();
    let r = port_create_ref(A as usize).unwrap();
    port_queue_event_ref(r, evt(1)).unwrap();
    port_queue_event_ref(r, evt(2)).unwrap();
    let n = port_wait_batch(r, A, u64::MAX, 2, || 0, |_| panic!("unexpected block"), |i, e| {
        assert_eq!(e.key, (i + 1) as u64);
        i == 0
    });
    assert_eq!(n, Ok(Some(1)));
    assert_eq!(port_poll_ref(r).unwrap().key, 2);
    port_destroy_ref(r).unwrap();
}

#[test]
fn copy_fault_keeps_the_event() {
    let _g = setup();
    for wait in [false, true] {
        let r = port_create_ref(A as usize).unwrap();
        let fault = |event: &PortEvent| {
            assert_eq!((event.key, event.source_type), (7, PORT_EVENT_TIMER));
            port_queue_event_ref(r, PortEvent { key: 6, ..PortEvent::default() }).unwrap();
            assert_eq!(port_poll_deliver(r, 0, |e| { assert_eq!(e.key, 6); true }), Ok(true));
            port_queue_event_ref(r, PortEvent { key: 8, ..PortEvent::default() }).unwrap();
            false
        };
        if wait {
            let delivered = port_wait_deliver(r, A, u64::MAX, || 0, |_| {
                port_arm_timer(r, 7, 0).unwrap();
                false
            }, fault);
            assert_eq!(delivered, Ok(Some(false)));
        } else {
            port_arm_timer(r, 7, 0).unwrap();
            assert_eq!(port_poll_deliver(r, 0, fault), Ok(false));
        }
        assert_eq!(port_poll_deliver(r, 0, |e| { assert_eq!(e.key, 7); true }), Ok(true));
        assert_eq!(port_poll_ref(r).unwrap().key, 8);
        assert_eq!(port_poll_ref(r), Err(PortCapError::Empty));
        port_destroy_ref(r).unwrap();
    }
}

/// A timer fires once, at the first poll at or after its deadline, with
/// its key and type 4, and its slot is freed.
///
/// **Canary.** Keep the slot after delivery (`pending`-style instead of
/// `free_source_locked`): the third poll returns the timer again.
#[test]
fn full_fault_drops_newest() {
    let _g = setup();
    let r = port_create_ref(A as usize).unwrap();
    for key in 1..=PORT_MAX_SOURCES as u64 {
        port_queue_event_ref(r, PortEvent { key, ..PortEvent::default() }).unwrap();
    }
    let fault = |event: &PortEvent| {
        assert_eq!(event.key, 1);
        port_queue_event_ref(r, PortEvent { key: 99, ..PortEvent::default() }).unwrap();
        false
    };
    assert_eq!(port_poll_deliver(r, 0, fault), Ok(false));
    for key in 1..=PORT_MAX_SOURCES as u64 {
        assert_eq!(port_poll_ref(r).unwrap().key, key);
    }
    let lost = port_poll_ref(r).unwrap();
    assert_eq!((lost.source_type, lost.code), (PORT_EVENT_OVERFLOW, 1));
    assert_eq!(port_poll_ref(r), Err(PortCapError::Empty));
    port_destroy_ref(r).unwrap();
}
#[test]
fn a_timer_fires_once_at_its_deadline_and_frees_its_slot() {
    let _g = setup();
    let r = port_create_ref(A as usize).expect("create");
    assert_eq!(port_arm_timer(r, 0x71, 1_000), Ok(()));
    assert_eq!(sources(r), 1);
    assert_eq!(port_poll_ref_at(r, 999), Err(PortCapError::Empty), "one ns early");
    assert_eq!(
        port_poll_ref_at(r, 1_000),
        Ok(PortEvent { key: 0x71, source_type: PORT_EVENT_TIMER, source_id: 0, code: 0, cpu: 0 }),
    );
    assert_eq!(port_poll_ref_at(r, u64::MAX), Err(PortCapError::Empty), "one-shot");
    assert_eq!(sources(r), 0, "the slot is free again");
}

/// Binding a timer with a key already armed moves its deadline (one slot),
/// and every arm wakes the registered waiters so they recompute the
/// instant their sleep ends: a waiter asleep with no deadline is woken on
/// `Port`, one asleep until an older deadline on `Timer`.
///
/// **Canaries.** Drop the detach from `port_arm_timer`: no wake is
/// recorded, the first waiter sleeps past the new timer. Register every
/// waiter untimed: the second wake is recorded as a `Port` wake.
#[test]
fn re_arming_a_key_moves_its_deadline_and_wakes_the_waiters() {
    let _g = setup();
    let r = port_create_ref(A as usize).expect("create");
    let first = match port_wait_begin_at(r, A, 0, u64::MAX) {
        Ok(PortWaitStart::Registered { slot, until }) => {
            assert_eq!(until, u64::MAX, "no deadline, no timer: blocks on Port");
            slot
        }
        other => panic!("{other:?}"),
    };
    assert_eq!(port_arm_timer(r, 9, 500), Ok(()));
    assert_eq!(wakes(), vec![(A, r)], "the untimed waiter is woken on Port");
    assert_eq!(port_wait_end_at(first, A, r, 10).err(), Some(PortCapError::Empty));

    let second = match port_wait_begin_at(r, A, 10, u64::MAX) {
        Ok(PortWaitStart::Registered { slot, until }) => {
            assert_eq!(until, 500, "bounded by the armed timer");
            slot
        }
        other => panic!("{other:?}"),
    };
    assert_eq!(port_arm_timer(r, 9, 800), Ok(()));
    assert_eq!(timed_wakes(), vec![A], "the timed waiter is woken on Timer");
    assert_eq!(sources(r), 1, "the same key re-armed, not a second timer");
    assert_eq!(port_wait_end_at(second, A, r, 600).err(), Some(PortCapError::Empty), "500 no longer fires");
    match port_wait_begin_at(r, A, 600, 700) {
        Ok(PortWaitStart::Registered { slot, until }) => {
            assert_eq!(until, 700, "the wait's own deadline is earlier");
            assert_eq!(port_wait_end_at(slot, A, r, 800).map(|e| e.key), Ok(9));
        }
        other => panic!("{other:?}"),
    }
}

/// A channel or io_ring source is edge-triggered and coalesced: any number
/// of signals before the event is one event (type 1, the bound handle as
/// `source_id`), and a signal after it is another.
///
/// **Canary.** Leave `pending` set in `take_source_locked`: the second poll
/// returns the channel again with no signal in between.
#[test]
fn a_channel_source_is_edge_triggered_and_coalesced() {
    let _g = setup();
    let r = port_create_ref(A as usize).expect("create");
    let (link, added) = port_bind_object(r, CH, 0x77, 0xC0).expect("bind");
    assert!(added);
    assert!(port_has_events(LAYOUT.idx(r)) == false);
    for _ in 0..3 {
        assert!(port_signal_ring(link, 0x0C01, lend::Hand::NOTHING));
    }
    assert!(port_has_events(LAYOUT.idx(r)), "a pending source counts as an event");
    assert_eq!(port_poll_ref(r), Ok(PortEvent { key: 0xC0, source_type: PORT_EVENT_RING, source_id: 0x77, code: 3, cpu: 0 }));
    assert_eq!(port_poll_ref(r), Err(PortCapError::Empty), "three sends, one event");
    assert!(port_signal_ring(link, 0x0C01, lend::Hand::NOTHING));
    assert_eq!(port_poll_ref(r).map(|e| e.key), Ok(0xC0), "a send after the event is another");

    let (rl, _) = port_bind_object(r, RING, 0x55, 0xA0).expect("bind ring");
    assert!(port_signal_ring(rl, 0x0A01, lend::Hand::NOTHING));
    assert_eq!(port_poll_ref(r), Ok(PortEvent { key: 0xA0, source_type: PORT_EVENT_RING, source_id: 0x55, code: 1, cpu: 0 }));
}

/// A signal through a link that no longer names a live source answers
/// `false` and marks nothing: the port destroyed, the source removed, the
/// slot holding another object, the link of another epoch.
/// `port_link_valid` answers the same.
///
/// **Canary.** Drop the kind compare from `link_slot_locked`: the signal
/// for `CH` through `CH2`'s slot reads `true`.
#[test]
fn a_signal_through_a_dead_link_marks_nothing() {
    let _g = setup();
    let r = port_create_ref(A as usize).expect("create");
    let (link, _) = port_bind_object(r, CH, 1, 1).expect("bind");
    assert!(port_link_valid(link, CH));
    assert!(!port_signal(link, CH2), "another object's ref");
    assert!(!port_signal(PortLink { epoch: link.epoch + 1, ..link }, CH), "another epoch");
    assert!(!port_link_valid(PortLink::NONE, CH));

    let gone = port_unbind_key(r, PORT_EVENT_RING, 1).expect("unbind");
    assert_eq!(gone.n, 1);
    assert_eq!(gone.items[0], (CH, link));
    assert!(!port_signal(link, CH), "removed");
    let (link2, _) = port_bind_object(r, CH2, 2, 2).expect("bind the slot to another channel");
    assert_eq!(link2.slot, link.slot, "precondition: the slot was reused");
    assert!(!port_signal(link, CH), "the slot now holds another channel");
    assert_eq!(port_poll_ref(r), Err(PortCapError::Empty));

    assert_eq!(port_destroy_ref(r), Ok(()));
    assert!(!port_signal(link2, CH2), "the port is gone");
    assert!(!port_link_valid(link2, CH2));
}

/// One object occupies one slot: a second bind updates its key and
/// handle. The table holds `PORT_MAX_SOURCES` sources and refuses the
/// next with `Full`; `port_unbind_link` frees an added slot; removing by
/// key takes only that type and key.
#[test]
fn the_source_table_is_bounded_and_one_object_takes_one_slot() {
    let _g = setup();
    let r = port_create_ref(A as usize).expect("create");
    let (first, added) = port_bind_object(r, CH, 1, 0x10).unwrap();
    assert!(added);
    let (again, added) = port_bind_object(r, CH, 2, 0x11).unwrap();
    assert!(!added, "a second bind of the same channel adds nothing");
    assert_eq!(again, first);
    assert!(port_signal(first, CH));
    assert_eq!(port_poll_ref(r).map(|e| (e.key, e.source_id)), Ok((0x11, 2)), "the new key and handle");

    for i in 1..table_room() as u32 {
        port_arm_timer(r, 0x100 + i as u64, u64::MAX).expect("room");
    }
    assert_eq!(sources(r), table_room());
    assert_eq!(port_bind_object(r, CH2, 3, 3).err(), Some(PortCapError::Full));
    assert_eq!(port_arm_timer(r, 0x999, 5), Err(PortCapError::Full));

    assert_eq!(port_unbind_key(r, PORT_EVENT_RING, 0x10).map(|g| g.n), Ok(0), "wrong type");
    assert_eq!(port_unbind_key(r, PORT_EVENT_TIMER, 0x101).map(|g| g.n), Ok(1));
    let (l2, added) = port_bind_object(r, CH2, 3, 3).unwrap();
    assert!(added, "the freed slot takes it");
    port_unbind_link(l2, CH2);
    assert_eq!(sources(r), table_room() - 1, "the undo freed it");
}

/// A call notice (`port_post_notice`, the endpoint's cancel and timeout
/// notices) is one event on the queue with the binding's key, the type,
/// code and id given; the source stays bound (it is not a gone event), and
/// a link that names no live source posts nothing.
///
/// **Canary.** Post with the source's handle instead of `id`: the
/// `source_id` assertion goes red.
#[test]
fn a_call_notice_is_one_queued_event_with_the_bindings_key() {
    let _g = setup();
    const EP: PortSourceKind = PortSourceKind::Endpoint(0x55);
    let r = port_create_ref(A as usize).expect("create");
    let (link, _) = port_bind_object(r, EP, 9, 0x77).expect("bind");
    assert!(port_post_notice(link, EP, PORT_EVENT_CALL_NOTICE, 125, 7 << 32 | 0xABCD, lend::Hand::NOTHING));
    let e = port_poll_ref(r).expect("the notice");
    assert_eq!((e.key, e.source_type, e.source_id, e.code), (0x77, PORT_EVENT_CALL_NOTICE, 7 << 32 | 0xABCD, 125));
    assert_eq!(port_poll_ref(r), Err(PortCapError::Empty), "one event per notice");
    assert!(port_link_valid(link, EP), "the endpoint stays bound");
    assert!(!port_post_notice(link, PortSourceKind::Endpoint(0x56), PORT_EVENT_CALL_NOTICE, 110, 1, lend::Hand::NOTHING), "another endpoint");
    assert!(!port_post_notice(PortLink::NONE, EP, PORT_EVENT_CALL_NOTICE, 110, 1, lend::Hand::NOTHING));
    assert_eq!(port_destroy_ref(r), Ok(()));
    assert!(!port_post_notice(link, EP, PORT_EVENT_CALL_NOTICE, 110, 1, lend::Hand::NOTHING), "the port is gone");
}

fn fill_queue(r: u32) {
    for k in 0..PORT_MAX_SOURCES as u64 {
        port_queue_event_ref(r, evt(k)).expect("room");
    }
}

/// The drop count is a per-test fact: the reset that starts every test zeroes
/// it, so a suite asserting an absolute count does not see another test's drops.
///
/// **Canary.** Drop the `QUEUE_DROPS` store in `__port_reset_for_tests`: the
/// count survives the reset.
#[test]
fn the_reset_zeroes_the_queue_drop_count() {
    let _g = setup();
    let r = port_create_ref(A as usize).expect("create");
    fill_queue(r);
    assert!(port_queue_event_ref(r, evt(0)).is_err(), "a full queue refuses");
    assert_ne!(port_queue_drops(), 0, "the refusal was counted");
    __port_reset_for_tests();
    assert_eq!(port_queue_drops(), 0);
}

/// A notice that finds the queue full is not queued, and says so: the
/// source stays bound, the drop is counted, and once the queue is drained
/// the next notice queues.
///
/// **Canary.** Make `queue_locked` answer `true` on a full queue:
/// `port_post_notice` reports a notice that was lost.
#[test]
fn notice_full_queue_reports_drop() {
    let _g = setup();
    const EP: PortSourceKind = PortSourceKind::Endpoint(0x57);
    let r = port_create_ref(A as usize).expect("create");
    let (link, _) = port_bind_object(r, EP, 9, 0x77).expect("bind");
    fill_queue(r);
    let drops = port_queue_drops();
    assert!(!port_post_notice(link, EP, PORT_EVENT_CALL_NOTICE, 125, 0xABCD, lend::Hand::NOTHING), "a dropped notice reported as posted");
    assert_eq!(port_queue_drops(), drops + 1);
    assert!(port_link_valid(link, EP), "the source stays bound");
    let mut taken = 0;
    while let Ok(e) = port_poll_ref(r) {
        assert_ne!(e.source_type, PORT_EVENT_CALL_NOTICE, "the dropped notice came out");
        taken += usize::from(e.source_type != PORT_EVENT_OVERFLOW);
    }
    assert_eq!(taken, PORT_MAX_SOURCES);
    assert!(port_post_notice(link, EP, PORT_EVENT_CALL_NOTICE, 125, 0xABCD, lend::Hand::NOTHING), "the drained queue takes it");
}

/// A reader whose port dropped events is told: once the queue is drained it gets one
/// `PORT_EVENT_OVERFLOW` carrying how many were dropped, and the next poll finds the port empty.
/// A wait that finds nothing else returns it at once, and a port with the notice owed has events.
///
/// **Canary** `port-overflow-silent-canary` (`overflow_locked` returns nothing): the reader never learns.
#[test]
fn reader_told_of_dropped_events() {
    let _g = setup();
    let r = port_create_ref(A as usize).expect("create");
    fill_queue(r);
    for k in 0..3 {
        assert_eq!(port_queue_event_ref(r, evt(100 + k)), Err(PortCapError::Full));
    }
    for k in 0..PORT_MAX_SOURCES as u64 {
        assert_eq!(port_poll_ref(r).map(|e| e.key), Ok(k), "the queued events come first, in order");
    }
    assert!(port_has_events(LAYOUT.idx(r)), "the notice is owed");
    let e = port_poll_ref(r).expect("the overflow notice");
    assert_eq!((e.source_type, e.code, e.key, e.source_id), (PORT_EVENT_OVERFLOW, 3, 0, 0));
    assert_eq!(port_poll_ref(r).err(), Some(PortCapError::Empty), "told once");
    assert!(!port_has_events(LAYOUT.idx(r)));
    assert_eq!(port_queue_event_ref(r, evt(7)), Ok(()), "and the queue takes events again");
}

/// The count of dropped events saturates and a notice that was dequeued but not copied out
/// goes back to the front of the queue with its count.
///
/// **Canary.** Make `lost` a plain `+ 1`: the count wraps to 0 and the reader is not told (debug builds panic).
#[test]
fn dropped_count_survives_faulted_copy() {
    let _g = setup();
    let r = port_create_ref(A as usize).expect("create");
    fill_queue(r);
    for _ in 0..70_000u32 {
        let _ = port_queue_event_ref(r, evt(9));
    }
    for _ in 0..PORT_MAX_SOURCES {
        port_poll_ref(r).expect("queued");
    }
    assert_eq!(port_poll_deliver(r, 0, |_| false), Ok(false), "the copy faulted");
    let e = port_poll_ref(r).expect("the notice went back");
    assert_eq!((e.source_type, e.code), (PORT_EVENT_OVERFLOW, u16::MAX));
}

/// An event a faulted copy puts back at the head of a queue that filled meanwhile pushes the
/// newest one out; that loss is owed to the reader like any other.
///
/// **Canary.** Drop the count in `requeue_front_locked`: the notice is never delivered.
#[test]
fn requeue_push_out_is_counted() {
    let _g = setup();
    let r = port_create_ref(A as usize).expect("create");
    assert_eq!(port_queue_event_ref(r, evt(1000)), Ok(()));
    let copy = |_: &PortEvent| {
        fill_queue(r);
        false
    };
    assert_eq!(port_poll_deliver(r, 0, copy), Ok(false));
    let mut keys = Vec::new();
    let mut lost = 0;
    while let Ok(e) = port_poll_ref(r) {
        if e.source_type == PORT_EVENT_OVERFLOW {
            lost = e.code;
        } else {
            keys.push(e.key);
        }
    }
    assert_eq!(keys.len(), PORT_MAX_SOURCES);
    assert_eq!(keys[0], 1000, "the event goes back first");
    assert_eq!(lost, 1, "the newest one was pushed out");
}

/// A gone notice with no free table slot rides the queue, and with the
/// queue full too reports that it was lost.
///
/// **Canary.** Ignore `queue_locked`'s answer in `port_post_gone`: the
/// lost notice reads as posted.
#[test]
fn gone_notice_no_room_drops() {
    host_needs!(azos_limits::IPC_PORT_NOTICES, "CONFIG_IPC_PORT_NOTICES=y");
    let _g = setup();
    let r = port_create_ref(A as usize).expect("create");
    for i in 0..table_room() as u32 {
        assert!(port_bind(LAYOUT.idx(r), PortSourceKind::Irq(100 + i), i as u64));
    }
    let epoch = port_live_epoch(r).unwrap();
    assert!(port_post_gone(r, epoch, PortSourceKind::Irq(7), 0x77, 7, 3), "a free queue takes it");
    assert_eq!(port_poll_ref(r).map(|e| (e.source_type, e.key)), Ok((PORT_EVENT_SOURCE_GONE, 0x77)));
    fill_queue(r);
    assert!(!port_post_gone(r, epoch, PortSourceKind::Irq(8), 0x78, 8, 3), "no slot and no room: lost");
    assert!(!port_post_gone(r, epoch.wrapping_add(1), PortSourceKind::Irq(8), 0x78, 8, 3), "another epoch");
}

/// An event posted to a full queue is refused by every entry that can say so.
///
/// **Canary.** Make `port_queue_event_ref` return `Ok` after a drop: the
/// `Full` assertion goes red.
#[test]
fn post_full_queue_says_so() {
    let _g = setup();
    let r = port_create_ref(A as usize).expect("create");
    assert!(port_queue_event(LAYOUT.idx(r), evt(1)));
    assert_eq!(port_poll_ref(r).map(|e| e.key), Ok(1));
    fill_queue(r);
    assert_eq!(port_queue_event_ref(r, evt(2)), Err(PortCapError::Full));
    assert!(!port_queue_event(LAYOUT.idx(r), evt(3)));
    let epoch = port_live_epoch(r).unwrap();
    assert_eq!(port_post_event_bound(r, epoch, evt(4)), PortPost::Full);
    assert!(port_queue_event_bound(r, epoch, evt(4)), "a full queue is still a live port");
    assert_eq!(port_post_event_bound(r, epoch.wrapping_add(1), evt(5)), PortPost::Gone);
    assert!(!port_queue_event_bound(r, epoch.wrapping_add(1), evt(5)));
    let mut keys = Vec::new();
    while let Ok(e) = port_poll_ref(r) {
        if e.source_type != PORT_EVENT_OVERFLOW {
            keys.push(e.key);
        }
    }
    assert_eq!(keys, (0..PORT_MAX_SOURCES as u64).collect::<Vec<_>>(), "only the first events queued");
    assert_eq!(port_post_event_bound(r, epoch, evt(6)), PortPost::Queued);
}

/// IRQ events (the queue) and table sources alternate when both are
/// ready, so neither class starves the other.
///
/// **Canary.** Always try the queue first in `take_event_locked`: the
/// channel comes out after all three IRQ events.
#[test]
fn queued_events_and_table_sources_alternate() {
    let _g = setup();
    let r = port_create_ref(A as usize).expect("create");
    let (link, _) = port_bind_object(r, CH, 0, 0xC).unwrap();
    for k in 1..=3 {
        port_queue_event_ref(r, evt(k)).unwrap();
    }
    assert!(port_signal(link, CH));
    let mut order = Vec::new();
    while let Ok(e) = port_poll_ref(r) {
        order.push(e.key);
        if e.key == 0xC {
            assert!(port_signal(link, CH), "the channel is busy again at once");
        }
        if order.len() == 6 {
            break;
        }
    }
    assert_eq!(order, vec![1, 0xC, 2, 0xC, 3, 0xC]);
}

/// 604's loop: a deadline with nothing bound times out after one block
/// until that deadline; a timer earlier than the deadline ends the block
/// at the timer and returns its event; a passed deadline polls without
/// blocking; a refused block answers `Refused` at once.
///
/// **Canaries.** Pass `deadline_ns` instead of `until` to `block`: the
/// timer case blocks until 10 000. Ignore `refused`: the refused wait loops
/// (the hook's turn assertion fires). Fire a timer only strictly after its
/// deadline (`d < now_ns`): the timer case blocks a second time at 4 000.
#[test]
fn the_deadline_wait_blocks_until_the_earlier_of_its_deadline_and_a_timer() {
    let _g = setup();
    let r = port_create_ref(A as usize).expect("create");
    let now = std::cell::Cell::new(0u64);
    let mut blocks = Vec::new();
    let got = port_wait_until_ref(r, A, 10_000, || now.get(), |until| {
        blocks.push(until);
        assert!(blocks.len() <= 1, "blocked again after the deadline: {blocks:?}");
        now.set(until.expect("a deadline bounds the block"));
        false
    });
    assert_eq!(got, Ok(None), "timed out");
    assert_eq!(blocks, vec![Some(10_000)]);
    assert_eq!(waiter_count(r), 0, "deregistered");

    port_arm_timer(r, 0x7, 4_000).unwrap();
    now.set(1_000);
    blocks.clear();
    let got = port_wait_until_ref(r, A, 10_000, || now.get(), |until| {
        blocks.push(until);
        assert!(blocks.len() <= 1, "blocked again at the timer's deadline: {blocks:?}");
        now.set(until.unwrap());
        false
    });
    assert_eq!(got.map(|e| e.map(|e| (e.key, e.source_type))), Ok(Some((0x7, PORT_EVENT_TIMER))));
    assert_eq!(blocks, vec![Some(4_000)], "woke at the timer, not the deadline");

    let mut blocked = false;
    assert_eq!(port_wait_until_ref(r, A, 0, || now.get(), |_| { blocked = true; false }), Ok(None));
    assert!(!blocked, "a passed deadline polls");

    let mut turns = 0;
    let got = port_wait_until_ref(r, A, u64::MAX, || now.get(), |until| {
        turns += 1;
        assert!(turns <= 1, "a refused block was retried");
        assert_eq!(until, None, "no deadline and no timer: blocks on Port");
        true
    });
    assert_eq!(got, Err(PortCapError::Refused));
    assert_eq!(waiter_state(A), WaiterState::Free);
}

/// The race 604 must not lose: an event arrives after the waiter found
/// nothing and before it blocks. The hook fires in exactly that gap (see
/// `WAIT_RACE_HOOK`); the waiter's block must then find a wake addressed to
/// it (a TID-directed wake stamps a task that has not blocked yet, so its
/// block returns at once — `tests/host/sched-wake-tests`), and the second
/// half must return the event.
///
/// **Canary.** `--features port-recheck-canary`: `port_wait_begin_at`
/// checks and registers in two holds; the signal in the gap wakes nobody
/// and this test fails at "no wake reached the waiter".
#[test]
fn an_event_between_the_check_and_the_sleep_is_not_lost() {
    let _g = setup();
    let r = port_create_ref(A as usize).expect("create");
    let (link, _) = port_bind_object(r, CH, 0x31, 0xEE).unwrap();
    *RACE_LINK.lock().unwrap() = Some(link);
    WAIT_RACE_HOOK.set(Some(race_signal));
    let mut blocks = 0;
    let got = port_wait_until_ref(r, A, u64::MAX, || 0, |_| {
        blocks += 1;
        let woken = wakes().contains(&(A, r)) || timed_wakes().contains(&A);
        WAIT_RACE_HOOK.set(None);
        assert!(woken, "no wake reached the waiter: the event in the gap is lost");
        false
    });
    WAIT_RACE_HOOK.set(None);
    assert_eq!(blocks, 1);
    assert_eq!(got.map(|e| e.map(|e| e.key)), Ok(Some(0xEE)), "the event is returned");
}

static RACE_LINK: std::sync::Mutex<Option<PortLink>> = std::sync::Mutex::new(None);

fn race_signal() {
    let link = RACE_LINK.lock().unwrap().take();
    if let Some(link) = link {
        assert!(port_signal(link, CH), "the race hook's signal");
    }
}

// ── A binding dies with its capability ─────────────

/// A channel binding made through a capability follows that capability
/// when it MOVES (events still arrive, and the binding now belongs to the
/// receiver's table), and dies when it is REVOKED there (`delete_moved`,
/// the path a moved capability whose message is never delivered takes):
/// the source slot is freed, a signal through the object's link answers
/// false, and nothing is delivered. A binding made through a second
/// capability, and an IRQ-free timer, are untouched. The exit reset
/// (`Wiped`) drops every binding of the dying table.
///
/// **Canary.** `--features port-revoke-canary` (`port_cap_event` ignores
/// every event): the revoked binding still delivers and the count stays.
#[test]
fn a_binding_dies_when_its_capability_is_revoked_and_survives_a_move() {
    use crate::cap::targets::IoRing as ChannelTarget;
    let _g = setup();
    fresh_tables();
    cap_store::set_cap_event_hook(port_cap_event);
    const CH_A: PortSourceKind = PortSourceKind::Ring(0x0C01);
    const CH_B: PortSourceKind = PortSourceKind::Ring(0x0C02);
    let r = port_create_ref(A as usize).expect("create");
    let slot_a = cap_store::table_slot(A).expect("A's table");
    let slot_b = cap_store::table_slot(B).expect("B's table");
    let ca: Cap<ChannelTarget> = cap_store::grant(A, CapPerms::RW_DELEGATE, 0x0C01).expect("grant");
    let cb: Cap<ChannelTarget> = cap_store::grant(A, CapPerms::RW_DELEGATE, 0x0C02).expect("grant");
    let (la, _) = port_bind_object_as(r, CH_A, LABEL, 0xA, Some(slot_a)).expect("bind a");
    let (lb, _) = port_bind_object_as(r, CH_B, LABEL, 0xB, Some(slot_a)).expect("bind b");
    assert_eq!(port_cap_bound_count(), 2);

    // MOVE: the binding follows the capability into B's table.
    let moved = cap_store::move_cap(A, B, ca.raw(), None).expect("move");
    assert!(port_signal(la, CH_A), "the binding survived the move");
    assert_eq!(port_poll_ref(r).map(|e| e.key), Ok(0xA));
    // A revoke in A's table of what A no longer holds removes nothing.
    cap_store::revoke(A, ca);
    assert!(port_link_valid(la, CH_A), "A's stale handle is not the binding's capability");

    // REVOKE where the capability now lives: the binding goes.
    assert!(cap_store::delete_moved(B, moved));
    assert!(!port_link_valid(la, CH_A), "the revoked capability's binding is gone");
    assert!(!port_signal(la, CH_A), "a send through the dead link marks nothing");
    assert_eq!(port_poll_ref(r), Err(PortCapError::Empty));
    assert_eq!(port_cap_bound_count(), 1);
    let _ = slot_b;

    // The other capability's binding was not touched; a timer neither.
    assert_eq!(port_arm_timer(r, 0x7, u64::MAX), Ok(()));
    assert!(port_signal(lb, CH_B));
    assert_eq!(port_poll_ref(r).map(|e| e.key), Ok(0xB));

    // The exit reset wipes A's table: its remaining binding goes.
    cap_store::reset(A);
    assert!(!port_link_valid(lb, CH_B), "the wiped table's binding is gone");
    assert_eq!(port_cap_bound_count(), 0);
    assert_eq!(
        port_unbind_key(r, PORT_EVENT_TIMER, 0x7).map(|g| g.n), Ok(1),
        "the timer source is still bound",
    );
    cap_store::set_cap_event_hook(|_| {});
}

/// A capability without `READ` made no binding (every bind takes
/// `READ`): a server that also holds a send capability (`WRITE` only)
/// to its own endpoint keeps its binding when it revokes or moves that
/// one; revoking the receive capability the bind was made through, or
/// moving it without `READ`, still frees it (the no-senders
/// notice must reach the port).
///
/// **Canary.** Drop the `READ` guard in `port_cap_event`: the revoke of
/// the send capability frees the binding and the first assert fails.
#[test]
fn a_send_only_capability_revoke_or_move_keeps_the_binding() {
    use crate::cap::targets::Endpoint as EpTarget;
    let _g = setup();
    fresh_tables();
    cap_store::set_cap_event_hook(port_cap_event);
    const EP: PortSourceKind = PortSourceKind::Endpoint(0x0E01);
    let r = port_create_ref(A as usize).expect("create");
    let slot_a = cap_store::table_slot(A).expect("A's table");
    let recv: Cap<EpTarget> = cap_store::grant(A, CapPerms::RW, 0x0E01).expect("grant");
    let send: Cap<EpTarget> = cap_store::grant(A, CapPerms::WRITE, 0x0E01).expect("grant");
    let send2: Cap<EpTarget> =
        cap_store::grant(A, CapPerms::WRITE.union(CapPerms::TRANSFER), 0x0E01).expect("grant");
    let (l, _) = port_bind_object_as(r, EP, LABEL, 0xE, Some(slot_a)).expect("bind");
    cap_store::revoke(A, send);
    assert!(port_link_valid(l, EP), "a send capability's revoke freed the receive one's binding");
    cap_store::move_cap(A, B, send2.raw(), None).expect("move");
    assert!(port_signal(l, EP), "a send capability's move took the binding along");
    assert_eq!(port_poll_ref(r).map(|e| e.key), Ok(0xE));
    cap_store::revoke(B, Cap::<EpTarget>::from_raw(send2.raw()));
    cap_store::revoke(A, recv);
    assert!(!port_link_valid(l, EP), "the receive capability's revoke frees the binding");
    assert_eq!(port_cap_bound_count(), 0);
    // A move that drops READ is the binding capability's revoke.
    const EP2: PortSourceKind = PortSourceKind::Endpoint(0x0E02);
    let recv2: Cap<EpTarget> = cap_store::grant(A, CapPerms::RW_DELEGATE, 0x0E02).expect("grant");
    let (l2, _) = port_bind_object_as(r, EP2, LABEL, 0xF, Some(slot_a)).expect("bind");
    cap_store::move_cap(A, B, recv2.raw(), Some(CapPerms::WRITE)).expect("move");
    assert!(!port_link_valid(l2, EP2), "a move that dropped READ kept the binding alive");
    assert_eq!(port_cap_bound_count(), 0);
    cap_store::set_cap_event_hook(|_| {});
}

/// An untyped/kernel bind (no binder) survives every capability event,
/// and the count of capability-made bindings stays exact across a
/// rebind and a port destroy.
#[test]
fn a_binding_without_a_binder_is_not_tied_to_any_capability() {
    let _g = setup();
    fresh_tables();
    cap_store::set_cap_event_hook(port_cap_event);
    let slot_a = cap_store::table_slot(A).expect("A's table");
    let r = port_create_ref(A as usize).expect("create");
    let (l, _) = port_bind_object(r, CH, 1, 1).expect("bind");
    cap_store::reset(A);
    assert!(port_link_valid(l, CH), "no binder: not dropped by a wipe");
    let (_, added) = port_bind_object_as(r, CH, 1, 1, Some(slot_a)).expect("rebind");
    assert!(!added);
    assert_eq!(port_cap_bound_count(), 1, "the rebind gave it a binder");
    assert_eq!(port_destroy_ref(r), Ok(()));
    assert_eq!(port_cap_bound_count(), 0, "a destroyed port's bindings are uncounted");
    cap_store::set_cap_event_hook(|_| {});
}

/// An endpoint's calls source reports one event for any number of
/// signals before it is taken, with the capability's handle as its id and the
/// number of signals as its code.
#[test]
fn a_calls_source_reports_once_per_signal_batch() {
    let _g = setup();
    let r = port_create_ref(1).unwrap();
    let ep = 0x0123;
    let (link, added) = port_bind_object(r, PortSourceKind::Calls(ep), 0x44, 0xCA11).unwrap();
    assert!(added);
    assert!(port_signal(link, PortSourceKind::Calls(ep)));
    assert!(port_signal(link, PortSourceKind::Calls(ep)));
    let e = port_poll_ref(r).unwrap();
    assert_eq!((e.source_type, e.key, e.source_id, e.code), (PORT_EVENT_CALLS, 0xCA11, 0x44, 2));
    assert_eq!(port_poll_ref(r), Err(PortCapError::Empty), "coalesced");
    assert!(!port_signal(link, PortSourceKind::Endpoint(ep)), "the notices are another source");
}

/// A doorbell is rung by its word only, reaches every port bound to that
/// word, and its entry is reaped once its port is gone. **Canary**
/// `port-doorbell-canary`: no ring reaches it.
#[test]
fn a_doorbell_reaches_the_ports_bound_to_its_word() {
    let _g = setup();
    let (a, b) = (port_create_ref(1).unwrap(), port_create_ref(2).unwrap());
    let (obj, off) = (0x0055, 8);
    port_bind_doorbell(a, obj, off, 3, 0xB0, None).unwrap();
    port_bind_doorbell(b, obj, off, 4, 0xB1, None).unwrap();
    port_ring_doorbell(obj, off + 4);
    port_ring_doorbell(obj + 1, off);
    assert_eq!(port_poll_ref(a), Err(PortCapError::Empty), "another word rings nothing");
    port_ring_doorbell(obj, off);
    port_ring_doorbell(obj, off);
    let e = port_poll_ref(a).expect("the doorbell rang");
    assert_eq!((e.source_type, e.key, e.source_id, e.code), (PORT_EVENT_DOORBELL, 0xB0, 3, 2), "the code counts the rings");
    assert_eq!(port_poll_ref(a), Err(PortCapError::Empty), "coalesced");
    assert_eq!(port_poll_ref(b).map(|e| e.key), Ok(0xB1));
    port_destroy_ref(b).unwrap();
    port_ring_doorbell(obj, off);
    assert_eq!(port_poll_ref(a).map(|e| e.key), Ok(0xB0), "the other port still hears it");
}

/// A lost page is one event of the object's own source, on every port that watches it, and the watch goes with the capability
/// that made it. **Canary** `port-object-silent-canary`: nobody is told.
#[test]
fn lost_page_told_to_watchers() {
    let _g = setup();
    let (a, b) = (port_create_ref(1).unwrap(), port_create_ref(2).unwrap());
    let obj = 0x0055;
    let watch = |r, h, key, binder| port_bind_object_as(r, PortSourceKind::Object(obj), h, key, binder).unwrap();
    watch(a, 3, 0xC0, Some(4));
    watch(b, 5, 0xC1, None);
    port_object_lost(obj + 1);
    assert_eq!(port_poll_ref(a), Err(PortCapError::Empty), "another object's loss");
    port_object_lost(obj);
    port_object_lost(obj);
    let e = port_poll_ref(a).expect("the watcher is told");
    assert_eq!((e.source_type, e.key, e.source_id, e.code), (PORT_EVENT_OBJECT, 0xC0, 3, 2), "two pages, one event");
    assert_eq!(port_poll_ref(b).map(|e| e.key), Ok(0xC1));
    port_cap_event(crate::cap_store::CapEvent::Revoked { slot: 4, kind: ty::SHM, perms: CapPerms::READ, resource: obj });
    port_object_lost(obj);
    assert_eq!(port_poll_ref(a), Err(PortCapError::Empty), "the capability is gone, and its watch with it");
}

/// A write revoke tells the Domain it will reach through the watches its table made, and no other.
#[test]
fn object_going_told_to_its_table_only() {
    host_needs!(azos_limits::IPC_PORT_NOTICES, "CONFIG_IPC_PORT_NOTICES=y");
    let _g = setup();
    let (a, b) = (port_create_ref(1).unwrap(), port_create_ref(2).unwrap());
    let obj = 0x0056;
    let watch = |r, h, key, binder| port_bind_object_as(r, PortSourceKind::Object(obj), h, key, binder).unwrap();
    watch(a, 3, 0xD0, Some(4));
    watch(b, 5, 0xD1, Some(6));
    assert!(!port_object_going(obj + 1, 4), "another object");
    assert!(!port_object_going(obj, 7), "a table with no watch");
    assert!(port_object_going(obj, 4));
    let e = port_poll_ref(a).expect("the borrower is told");
    assert_eq!((e.source_type, e.key, e.source_id, e.code), (PORT_EVENT_SOURCE_GONE, 0xD0, 3, azos_abi::error::Status::Revoked as u16));
    assert_eq!(port_poll_ref(b), Err(PortCapError::Empty), "another table's watch hears nothing");
    assert!(!port_object_going(obj, 4), "told once");
}

/// Every way a doorbell source goes (unbind, the port's destroy, its
/// capability's revoke) takes its count out of the filter, so a wake of
/// that region takes no lock again. **Canary** `port-bell-leak-canary`:
/// a freed source leaves its count, the filter stays live.
#[test]
fn a_freed_doorbell_leaves_the_filter_with_nothing_to_look_up() {
    let _g = setup();
    let obj = 0x0077;
    let (a, b, c) = (port_create_ref(1).unwrap(), port_create_ref(2).unwrap(), port_create_ref(3).unwrap());
    assert!(!port_doorbell_bucket_live(obj));
    port_bind_doorbell(a, obj, 0, 1, 1, None).unwrap();
    port_bind_doorbell(a, obj, 0, 1, 2, None).unwrap();
    port_bind_doorbell(b, obj, 4, 1, 1, None).unwrap();
    port_bind_doorbell(c, obj, 8, 1, 1, Some(6)).unwrap();
    assert!(port_doorbell_bucket_live(obj));
    port_unbind_kind(a, PortSourceKind::Doorbell { obj, offset: 0 });
    port_destroy_ref(b).unwrap();
    port_cap_event(crate::cap_store::CapEvent::Revoked { slot: 6, kind: ty::SHM, perms: CapPerms::READ, resource: obj });
    assert!(!port_doorbell_bucket_live(obj), "a freed doorbell is still counted");
}

/// A port's doorbells are the port's: one task filling its own table does
/// not stop another from binding. **Canary** `port-bells-shared-canary`:
/// the machine shares a port's worth, and the second bind is refused.
#[test]
fn a_full_port_does_not_take_another_tasks_doorbell() {
    let _g = setup();
    let (hog, inputd) = (port_create_ref(1).unwrap(), port_create_ref(2).unwrap());
    for k in 0..table_room() as u32 {
        port_bind_doorbell(hog, 0x0100_0000 + k, 0, 1, 1, None).unwrap();
    }
    assert_eq!(port_bind_doorbell(hog, 0x0200_0000, 0, 1, 1, None), Err(PortCapError::Full), "its own table is full");
    assert_eq!(port_bind_doorbell(inputd, 0x0300_0000, 0, 1, 1, None), Ok(()), "another port still binds");
}

/// A revoked region capability takes its doorbell with it.
#[test]
fn a_doorbell_dies_with_the_region_capability_that_bound_it() {
    let _g = setup();
    let r = port_create_ref(1).unwrap();
    port_bind_doorbell(r, 0x0066, 0, 9, 1, Some(4)).unwrap();
    port_cap_event(crate::cap_store::CapEvent::Revoked {
        slot: 4,
        kind: ty::SHM,
        perms: CapPerms::READ,
        resource: 0x0066,
    });
    port_ring_doorbell(0x0066, 0);
    assert_eq!(port_poll_ref(r), Err(PortCapError::Empty));
}

/// A Domain's end is one event in the binding's own slot: the key it was
/// bound with, the exit code as `source_id`, `PeerDied`; it is not lost to
/// a full queue of other events and it is reported once. Without Kconfig
/// DOMAIN_DEATH_NOTICE nothing reports. **Canary** `domain-gone-queued-canary`:
/// the notice joins the bounded queue and a full one drops it.
#[test]
fn a_domains_end_is_one_event_in_the_bindings_slot_that_a_full_queue_cannot_drop() {
    let _g = setup();
    let r = port_create_ref(1).unwrap();
    let dom = 0x0007_0003;
    port_bind_domain(r, dom, 5, 0xD0, None).unwrap();
    {
        let mut t = lock_live(r).unwrap();
        for n in 0..PORT_MAX_SOURCES {
            let _ = queue_locked(&mut t, PortEvent { key: n as u64, source_type: PORT_EVENT_IRQ, source_id: 0, code: 0, cpu: 0 });
        }
    }
    port_domain_gone(dom, 3);
    let mut taken = Vec::new();
    while let Ok(e) = port_poll_ref(r) {
        taken.push(e);
    }
    let gone: Vec<_> = taken.iter().filter(|e| e.source_type == PORT_EVENT_SOURCE_GONE).collect();
    if !azos_limits::DOMAIN_DEATH_NOTICE {
        assert!(gone.is_empty(), "no death notice in this build");
        return;
    }
    assert_eq!(taken.len(), PORT_MAX_SOURCES + 1, "the full queue and the notice");
    assert_eq!(gone.len(), 1);
    assert_eq!((gone[0].key, gone[0].source_id, gone[0].code), (0xD0, 3, azos_abi::error::Status::PeerDied as u16));
    port_domain_gone(dom, 4);
    assert_eq!(port_poll_ref(r), Err(PortCapError::Empty), "one end, one event");
}

/// The end of a Domain reaches every port bound to it and no port bound to
/// another Domain.
#[test]
fn a_domains_end_reaches_every_port_bound_to_it_and_no_other() {
    host_needs!(azos_limits::DOMAIN_DEATH_NOTICE, "CONFIG_DOMAIN_DEATH_NOTICE=y");
    let _g = setup();
    let (a, b, c) = (port_create_ref(1).unwrap(), port_create_ref(2).unwrap(), port_create_ref(3).unwrap());
    port_bind_domain(a, 0x0001_0001, 1, 0xA, None).unwrap();
    port_bind_domain(b, 0x0001_0001, 1, 0xB, None).unwrap();
    port_bind_domain(c, 0x0002_0001, 1, 0xC, None).unwrap();
    port_domain_gone(0x0001_0001, -9);
    let (ea, eb) = (port_poll_ref(a).unwrap(), port_poll_ref(b).unwrap());
    assert_eq!((ea.key, ea.source_id), (0xA, u64::from((-9i32) as u32)));
    assert_eq!(eb.key, 0xB);
    assert_eq!(port_poll_ref(c), Err(PortCapError::Empty), "another Domain's port hears nothing");
}

/// A revoked Domain handle takes its binding with it, and the count that
/// keeps a Domain's end to one load goes back to what it was. **Canary**
/// `port-revoke-canary`: nothing follows or dies with the capability.
#[test]
fn a_domain_binding_dies_with_the_handle_that_bound_it() {
    let _g = setup();
    let before = DOMAIN_BOUND.load(Ordering::Relaxed);
    let r = port_create_ref(1).unwrap();
    port_bind_domain(r, 0x0009_0001, 1, 0xE, Some(7)).unwrap();
    assert_eq!(DOMAIN_BOUND.load(Ordering::Relaxed), before + 1);
    port_cap_event(crate::cap_store::CapEvent::Revoked {
        slot: 7,
        kind: ty::DOMAIN,
        perms: CapPerms::READ,
        resource: 0x0009_0001,
    });
    port_domain_gone(0x0009_0001, 0);
    assert_eq!(port_poll_ref(r), Err(PortCapError::Empty), "nobody is told what nobody watches");
    assert_eq!(DOMAIN_BOUND.load(Ordering::Relaxed), before, "and the count is exact");
}

/// Undoing a fresh bind frees that bind's slot, not an older binding of the
/// same Domain whose end is marked and not yet taken.
#[test]
fn undoing_a_bind_leaves_an_untaken_end_of_the_same_domain() {
    host_needs!(azos_limits::DOMAIN_DEATH_NOTICE, "CONFIG_DOMAIN_DEATH_NOTICE=y");
    let _g = setup();
    let r = port_create_ref(1).unwrap();
    let dom = 0x000B_0004;
    port_bind_domain(r, dom, 5, 0xA1, None).unwrap();
    port_domain_gone(dom, 7);
    port_bind_domain(r, dom, 6, 0xA2, None).unwrap();
    port_unbind_kind(r, PortSourceKind::Domain(dom));
    let e = port_poll_ref(r).expect("the older binding's end is still there");
    assert_eq!((e.key, e.source_id), (0xA1, 7));
    assert_eq!(port_poll_ref(r), Err(PortCapError::Empty), "and the undone bind is gone");
}

/// `SYS_CAP_CLOSE` of the table's last `READ` handle to a Domain drops the
/// binding made through the table, as a revoke does; closing one of two
/// handles keeps it. The same close of an endpoint's last `READ`
/// capability drops the endpoint's binding.
///
/// **Canary.** `cap-close-no-event-canary`: the close raises no event and
/// the Domain's end still reaches the port.
#[test]
fn last_read_close_drops_binding() {
    use crate::cap::targets::{Domain as DomTarget, Endpoint as EpTarget};
    let _g = setup();
    fresh_tables();
    cap_store::set_cap_event_hook(port_cap_event);
    const DOM: u32 = 0x000A_0002;
    let before = DOMAIN_BOUND.load(Ordering::Relaxed);
    let r = port_create_ref(A as usize).expect("create");
    let slot_a = cap_store::table_slot(A).expect("A's table");
    let one: Cap<DomTarget> = cap_store::grant(A, CapPerms::RW, DOM).expect("grant");
    let two: Cap<DomTarget> = cap_store::grant(A, CapPerms::READ, DOM).expect("grant");
    port_bind_domain(r, DOM, LABEL, 0xD, Some(slot_a)).unwrap();
    let closed = cap_store::close(A, one.raw(), ty::DOMAIN).expect("a live handle");
    assert!(!closed.last_read, "another READ handle remains");
    assert_eq!(DOMAIN_BOUND.load(Ordering::Relaxed), before + 1, "the binding stays with it");
    assert!(cap_store::close(A, two.raw(), ty::DOMAIN).expect("a live handle").last_read);
    assert_eq!(cap_store::close(A, two.raw(), ty::DOMAIN), None, "closed once");
    port_domain_gone(DOM, 4);
    assert_eq!(port_poll_ref(r), Err(PortCapError::Empty), "the closed handle's binding is gone");
    assert_eq!(DOMAIN_BOUND.load(Ordering::Relaxed), before);

    const EP: PortSourceKind = PortSourceKind::Endpoint(0x0E07);
    let recv: Cap<EpTarget> = cap_store::grant(A, CapPerms::RW, 0x0E07).expect("grant");
    let (l, _) = port_bind_object_as(r, EP, LABEL, 0xE, Some(slot_a)).expect("bind");
    assert_eq!(cap_store::close(A, recv.raw(), ty::DOMAIN), None, "a close names its kind");
    assert!(cap_store::close(A, recv.raw(), ty::ENDPOINT).is_some());
    assert!(!port_link_valid(l, EP), "the endpoint's binding went with its last READ capability");
    cap_store::set_cap_event_hook(|_| {});
}

/// **Producers on different ports share no lock.** One port's lock is
/// held; an event queued and polled on another port completes meanwhile.
/// **Canary** `port-global-lock-canary`: every port lock is taken behind
/// one shared lock, and the producer waits for the holder.
#[test]
fn ports_share_no_lock() {
    let _g = setup();
    let a = port_create(1).unwrap();
    let b = port_create(1).unwrap();
    let held = lock_slot(a as usize);
    let (tx, rx) = std::sync::mpsc::channel();
    let t = std::thread::spawn(move || {
        let ev = PortEvent { key: 7, source_type: PORT_EVENT_IRQ, source_id: 0, code: 0, cpu: 0 };
        port_queue_event(b, ev);
        tx.send(port_poll(b)).unwrap();
    });
    let got = rx.recv_timeout(std::time::Duration::from_secs(3));
    drop(held);
    t.join().unwrap();
    let got = got.expect("the producer on the other port waited for the held lock");
    assert_eq!(got.map(|e| e.key), Some(7));
}

/// Producers on their own ports, with another thread creating and
/// destroying ports around them, lose and cross nothing.
#[test]
fn own_port_producers_lose_nothing() {
    let _g = setup();
    const PRODUCERS: u64 = 4;
    const ROUNDS: u64 = 2000;
    let ports: Vec<u32> = (0..PRODUCERS).map(|_| port_create(1).unwrap()).collect();
    let churn = std::thread::spawn(|| {
        for _ in 0..ROUNDS {
            if let Some(p) = port_create(2) {
                port_destroy(p);
            }
        }
    });
    let workers: Vec<_> = ports
        .iter()
        .enumerate()
        .map(|(t, &p)| {
            std::thread::spawn(move || {
                for n in 0..ROUNDS {
                    let key = (t as u64) << 32 | n;
                    port_queue_event(p, PortEvent { key, source_type: PORT_EVENT_IRQ, source_id: 0, code: 0, cpu: 0 });
                    assert_eq!(port_poll(p).map(|e| e.key), Some(key));
                }
            })
        })
        .collect();
    for w in workers {
        w.join().unwrap();
    }
    churn.join().unwrap();
    for &p in &ports {
        assert_eq!(port_poll(p), None);
    }
}

/// A scan skips a slot on the hints its last holder published, so they
/// must name what the port holds: live, sources, doorbells, owner.
/// **Canary** `port-hints-stale-canary`: nothing is published.
#[test]
fn scan_hints_name_the_port() {
    let _g = setup();
    let hints = |p: u32| SLOTS[p as usize].hints.load(Ordering::Acquire);
    let r = port_create_ref(5).unwrap();
    let p = LAYOUT.idx(r);
    assert_eq!(hints(p), HINT_LIVE);
    assert_eq!(SLOTS[p as usize].owner.load(Ordering::Relaxed), 5);
    port_bind_doorbell(r, 0x0B01, 8, 1, 0xB, None).unwrap();
    assert_eq!(hints(p), HINT_LIVE | HINT_SOURCES | HINT_BELLS);
    port_unbind_kind(r, PortSourceKind::Doorbell { obj: 0x0B01, offset: 8 });
    assert_eq!(hints(p), HINT_LIVE);
    port_release_all(5);
    assert_eq!(hints(p), 0, "the owner's exit freed it");
    assert_eq!(SLOTS[p as usize].owner.load(Ordering::Relaxed), usize::MAX);
}

/// Two ports' slots never share a cache line, so producers on different
/// ports do not bounce one.
/// **Canary** `port-slot-unaligned-canary`: the slots are packed.
#[test]
fn slots_own_their_cache_lines() {
    let size = core::mem::size_of::<PortSlot>();
    assert_eq!(size % 64, 0, "a slot is a whole number of lines");
    let at = |i: usize| &SLOTS[i] as *const PortSlot as usize;
    assert_eq!(at(0) % 64, 0, "and starts on one");
    assert_eq!(at(1) - at(0), size);
}

const VS: PortSourceKind = PortSourceKind::Vsync;

/// A bound producer's posts take its reserved entry, not the bounded queue:
/// with the queue full the event still arrives, once, with the count of the
/// posts, and nothing is dropped or counted.
///
/// **Canary** `port-bound-post-fifo-canary`: the posts take the full queue and
/// the event is lost.
#[test]
fn reserved_post_survives_full_queue() {
    let _g = setup();
    let r = port_create_ref(A as usize).unwrap();
    let epoch = port_live_epoch(r).unwrap();
    assert_eq!(port_reserve(r, epoch, VS, 0x5C, B), Ok(true));
    assert_eq!(port_reserve(r, epoch, VS, 0x5D, B), Ok(false), "a second reserve only replaces the key");
    fill_queue(r);
    let drops = port_queue_drops();
    for seq in 1..=3 {
        assert_eq!(port_post_bound(r, epoch, VS, B, seq, 2), PortPost::Queued);
    }
    assert_eq!(port_queue_drops(), drops, "nothing was refused");
    let mut seen = None;
    while let Ok(e) = port_poll_ref(r) {
        if e.key == 0x5D {
            seen = Some((e.source_type, e.source_id, e.code, e.cpu));
        }
    }
    assert_eq!(seen, Some((PORT_EVENT_FRAME, 3, 3, 2)), "one event: the last id, the count of three");
    assert_eq!(port_poll_ref(r), Err(PortCapError::Empty));
}

/// The count of a burst saturates at `u16::MAX` and starts again once taken.
///
/// **Canary.** Let the count wrap in `port_post_bound`: the burst reads 4464.
#[test]
fn bound_count_saturates() {
    let _g = setup();
    let r = port_create_ref(A as usize).unwrap();
    let epoch = port_live_epoch(r).unwrap();
    port_reserve(r, epoch, VS, 1, B).unwrap();
    for _ in 0..70_000 {
        port_post_bound(r, epoch, VS, B, 0, 0);
    }
    assert_eq!(port_poll_ref(r).map(|e| e.code), Ok(u16::MAX));
    port_post_bound(r, epoch, VS, B, 0, 0);
    assert_eq!(port_poll_ref(r).map(|e| e.code), Ok(1));
}

/// A post finds `Gone` for a port that is gone, another epoch, an entry that
/// was never reserved and one that was released; a producer stops on `Gone`
/// and on nothing else.
///
/// **Canary.** Answer `Full` where the entry is missing: the `Gone` rows go red.
#[test]
fn post_finds_gone_not_full() {
    let _g = setup();
    let r = port_create_ref(A as usize).unwrap();
    let epoch = port_live_epoch(r).unwrap();
    assert_eq!(port_post_bound(r, epoch, VS, B, 0, 0), PortPost::Gone, "never reserved");
    port_reserve(r, epoch, VS, 1, B).unwrap();
    assert_eq!(port_post_bound(r, epoch, VS, C, 0, 0), PortPost::Gone, "another binder's");
    assert_eq!(port_post_bound(r, epoch.wrapping_add(1), VS, B, 0, 0), PortPost::Gone, "another epoch");
    port_release_bound(r, epoch, VS, B);
    assert_eq!(port_post_bound(r, epoch, VS, B, 0, 0), PortPost::Gone, "released");
    port_reserve(r, epoch, VS, 1, B).unwrap();
    port_destroy_ref(r).unwrap();
    assert_eq!(port_post_bound(r, epoch, VS, B, 0, 0), PortPost::Gone, "the port is gone");
    assert_eq!(port_reserve(r, epoch, VS, 1, B), Err(PortCapError::Cap(CapError::Stale)));
}

/// A reserve is the binder's: the table's room, then the binder's quota, then
/// the share the owner keeps, each refused as `Full` to the one that asks.
///
/// **Canary.** Count the quota against the port's owner, or drop it: the
/// second binder takes the room and the owner's reserve answers `Full`.
#[test]
fn reserve_is_bounded_per_binder() {
    let _g = setup();
    host_needs!(table_room() >= PORT_SOURCES_CAP, "CONFIG_PORT_SOURCES_MAX=64+CONFIG_PORT_SOURCE_CHUNKS=32");
    let r = port_create_ref(A as usize).unwrap();
    let epoch = port_live_epoch(r).unwrap();
    let q = BINDER_QUOTA as u32;
    for i in 0..q {
        assert_eq!(port_reserve(r, epoch, PortSourceKind::Irq(i), 1, B), Ok(true));
    }
    assert_eq!(port_reserve(r, epoch, PortSourceKind::Irq(q), 1, B), Err(PortCapError::Full), "past the quota");
    assert_eq!(port_reserve(r, epoch, PortSourceKind::Irq(0), 2, B), Ok(false), "a repeat takes no room");
    let mut foreign = q as usize;
    let mut who = C;
    'binders: loop {
        for i in 0..q {
            match port_reserve(r, epoch, PortSourceKind::Irq(1000 * who + i), 1, who) {
                Ok(true) => foreign += 1,
                Err(PortCapError::Full) => break 'binders,
                other => panic!("{other:?}"),
            }
        }
        who += 1;
        assert!(who < C + 64, "the owner's share never held");
    }
    assert!(foreign + BINDER_QUOTA >= PORT_SOURCES_CAP, "refused only once the owner's share was at stake");
    for i in 0..q {
        assert_eq!(port_reserve(r, epoch, PortSourceKind::Irq(900_000 + i), 1, A), Ok(true), "the owner still reserves");
    }
}

/// Every way an entry's holder ends gives it back: the binder's exit, and the
/// owner's exit with the port.
///
/// **Canary.** Drop the sweep in `port_release_all`: the binder's entries stay
/// and the post after its exit still finds one.
#[test]
fn reserved_entries_end_with_holders() {
    let _g = setup();
    let r = port_create_ref(A as usize).unwrap();
    let epoch = port_live_epoch(r).unwrap();
    port_reserve(r, epoch, VS, 1, B).unwrap();
    port_reserve(r, epoch, PortSourceKind::Lazy, 1, B).unwrap();
    port_reserve(r, epoch, PortSourceKind::Vm(5), 1, C).unwrap();
    port_release_all(B);
    assert_eq!(port_post_bound(r, epoch, VS, B, 0, 0), PortPost::Gone);
    assert_eq!(port_post_bound(r, epoch, PortSourceKind::Lazy, B, 0, 0), PortPost::Gone);
    assert_eq!(port_post_bound(r, epoch, PortSourceKind::Vm(5), C, 0, 0), PortPost::Queued, "another binder's stays");
    port_release_all(A);
    assert_eq!(port_post_bound(r, epoch, PortSourceKind::Vm(5), C, 0, 0), PortPost::Gone, "the port went with its owner");
    let again = port_create_ref(A as usize).unwrap();
    let epoch = port_live_epoch(again).unwrap();
    for i in 0..PORT_MAX_SOURCES as u32 {
        assert_eq!(port_reserve(again, epoch, PortSourceKind::Irq(i), 1, A), Ok(true), "no entry leaked: {i}");
    }
}

/// The end of a reserved producer takes its entry, so a full table and a full
/// queue cannot lose it; without an entry it is the plain notice.
///
/// **Canary.** Post the end through `port_post_gone` only: the reserved row goes red.
#[test]
fn bound_end_keeps_its_entry() {
    host_needs!(azos_limits::IPC_PORT_NOTICES, "CONFIG_IPC_PORT_NOTICES=y");
    let _g = setup();
    let r = port_create_ref(A as usize).unwrap();
    let epoch = port_live_epoch(r).unwrap();
    port_reserve(r, epoch, VS, 0x5C, B).unwrap();
    for i in 0..table_room() as u32 - 1 {
        assert!(port_bind(LAYOUT.idx(r), PortSourceKind::Irq(100 + i), 0));
    }
    fill_queue(r);
    assert!(port_bound_gone(r, epoch, VS, B, 0x5C, 9, 4), "the entry takes it");
    assert!(!port_bound_gone(r, epoch, PortSourceKind::Irq(7), B, 0x77, 7, 4), "no entry, no slot, no room: lost");
    let mut seen = None;
    while let Ok(e) = port_poll_ref(r) {
        if e.key == 0x5C {
            seen = Some((e.source_type, e.source_id, e.code));
        }
    }
    assert_eq!(seen, Some((PORT_EVENT_SOURCE_GONE, 9, 4)));
}

/// A one-off notice finds a full queue and says so to its producer, which
/// counts it.
///
/// **Canary.** Answer `true` after the drop in `port_post_notice`: the `false` row goes red.
#[test]
fn notice_full_reports_full() {
    let _g = setup();
    let r = port_create_ref(A as usize).unwrap();
    let (link, _) = port_bind_object(r, CH, 0, 0xC).unwrap();
    assert!(port_post_notice(link, CH, PORT_EVENT_CALL_NOTICE, 5, 1, lend::Hand::NOTHING), "room");
    assert_eq!(port_poll_ref(r).map(|e| e.source_type), Ok(PORT_EVENT_CALL_NOTICE));
    fill_queue(r);
    let drops = port_queue_drops();
    assert!(!port_post_notice(link, CH, PORT_EVENT_CALL_NOTICE, 5, 1, lend::Hand::NOTHING));
    assert_eq!(port_queue_drops(), drops + 1);
}

/// **A refused grant's rollback destroys the port it created and no other.** The creator's
/// reference is `(slot 0, last generation)`. Before the grant resolves, that port goes, the slot
/// wraps, and another task draws the same packed reference under the next epoch: the rollback
/// must leave that port alone.
///
/// **Canary** `create-rollback-epochless-canary`: the rollback compares the generation alone and
/// destroys the other task's port.
#[test]
fn grant_rollback_spares_wrapped_port() {
    let _g = setup();
    fresh_tables();
    __port_set_next_gen_for_tests(0, LAYOUT.gen_max());
    let mut theirs = 0;
    let made = create_granted(A, false, |r| {
        assert_eq!((LAYOUT.idx(r), LAYOUT.gen(r)), (0, LAYOUT.gen_max()), "precondition: the last generation of slot 0");
        assert!(port_destroy_ref(r).is_ok());
        let wrapped = port_create_ref(B as usize).expect("the slot wraps and is reused");
        assert_eq!(LAYOUT.gen(wrapped), 1);
        assert!(port_destroy_ref(wrapped).is_ok());
        __port_set_next_gen_for_tests(0, LAYOUT.gen_max());
        theirs = port_create_ref(B as usize).expect("create");
        assert_eq!(theirs, r, "precondition: the same packed reference again");
        None
    });
    assert!(made.is_none());
    assert_eq!(port_owner(0), B as usize, "the other task's port survived the rollback");
    assert_eq!(port_ref(0), Some(theirs));
}

/// The rollback still frees the port when nothing intervened.
#[test]
fn refused_grant_destroys_its_port() {
    let _g = setup();
    fresh_tables();
    let made = create_granted(A, false, |r| {
        assert_eq!(port_owner(LAYOUT.idx(r)), A as usize);
        None
    });
    assert!(made.is_none());
    assert_eq!(port_owner(0), usize::MAX, "the port went with the refused grant");
}

/// Entries a take or a wait reads between two readings of the table's counter.
fn visited(f: impl FnOnce()) -> usize {
    let before = table::visits();
    f();
    table::visits() - before
}

/// A take reads the head of the ready list and nothing else, however many sources are
/// bound: the cost is the same with one source and with a thousand.
///
/// **Canary.** `port-ready-scan-canary`: the take scans the table for a ready entry.
#[test]
fn take_visits_one_entry() {
    let _g = setup();
    let r = port_create_ref(A as usize).unwrap();
    let epoch = port_live_epoch(r).unwrap();
    port_reserve(r, epoch, VS, 7, A).unwrap();
    port_post_bound(r, epoch, VS, A, 1, 0);
    let quiet = visited(|| assert!(port_poll_ref(r).is_ok()));
    for i in 0..table_room().min(1000) - 3 {
        assert!(port_bind(LAYOUT.idx(r), PortSourceKind::Irq(5000 + i as u32), 0));
    }
    let last = PortSourceKind::Vm(9);
    port_reserve(r, epoch, last, 8, A).unwrap();
    assert_eq!(port_post_bound(r, epoch, last, A, 2, 0), PortPost::Queued);
    let busy = visited(|| assert_eq!(port_poll_ref(r).map(|e| e.source_id), Ok(2)));
    assert_eq!(busy, quiet, "the same reads with the table full of sources");
    assert!(busy <= 8, "{busy} entries read");
}

/// Binding past the port's own entries takes a chunk of the pool and charges the
/// Domain that binds, never the port's owner; a bind its Domain cannot pay for
/// is `Full`, takes nothing and leaves the pool as it was; the entries and the
/// charge go when the binder does.
///
/// **Canary.** Charge the owner (`domain_key_of(owner)` in `port_reserve`): the
/// binder's row reads 0.
#[test]
fn growth_bills_the_binder() {
    use crate::cap_store::{kmem_fake, KMEM_PORT};
    let _g = setup();
    host_needs!(PORT_SOURCES_CAP >= PORT_MAX_SOURCES + 3 && table::POOL_CHUNKS > 0, "CONFIG_PORT_SOURCES_MAX=64+CONFIG_PORT_SOURCE_CHUNKS=32");
    kmem_fake::install();
    let (owner_key, key) = (crate::cap_store::domain_key_of(A), crate::cap_store::domain_key_of(B));
    kmem_fake::forget(owner_key);
    kmem_fake::forget(key);
    let r = port_create_ref(A as usize).unwrap();
    let epoch = port_live_epoch(r).unwrap();
    for i in 0..PORT_MAX_SOURCES {
        assert!(port_bind(LAYOUT.idx(r), PortSourceKind::Irq(i as u32), 0));
    }
    let owner_before = kmem_fake::used(owner_key, KMEM_PORT);
    let pool = table::pool_free();
    kmem_fake::set_limit(key, 2 * SOURCE_KMEM_BYTES);
    assert_eq!(port_reserve(r, epoch, PortSourceKind::Irq(900), 1, B), Ok(true));
    assert_eq!(port_reserve(r, epoch, PortSourceKind::Irq(901), 1, B), Ok(true));
    assert_eq!(kmem_fake::used(key, KMEM_PORT), 2 * SOURCE_KMEM_BYTES, "the binder pays");
    assert_eq!(kmem_fake::used(owner_key, KMEM_PORT), owner_before, "the owner does not");
    assert_eq!(table::pool_free(), pool - 1, "one chunk taken");
    assert_eq!(port_reserve(r, epoch, PortSourceKind::Irq(902), 1, B), Err(PortCapError::Full), "its ledger is full");
    assert_eq!(kmem_fake::used(key, KMEM_PORT), 2 * SOURCE_KMEM_BYTES, "a refusal charges nothing");
    assert_eq!(table::pool_free(), pool - 1, "and takes no chunk");
    port_release_all(B);
    assert_eq!(kmem_fake::used(key, KMEM_PORT), 0, "the binder's exit gives the charge back");
    assert_eq!(table::pool_free(), pool, "and the chunk");
    kmem_fake::forget(key);
    kmem_fake::forget(owner_key);
}

/// A refused charge on the first entry of a new chunk gives that chunk back.
///
/// **Canary.** Drop `trim` after the refusal in `insert_source_locked`: the pool
/// stays one short.
#[test]
fn refused_charge_returns_the_chunk() {
    use crate::cap_store::{kmem_fake, KMEM_PORT};
    let _g = setup();
    host_needs!(PORT_SOURCES_CAP > PORT_MAX_SOURCES && table::POOL_CHUNKS > 0, "CONFIG_PORT_SOURCES_MAX=64+CONFIG_PORT_SOURCE_CHUNKS=32");
    kmem_fake::install();
    let key = crate::cap_store::domain_key_of(A);
    kmem_fake::forget(key);
    let r = port_create_ref(A as usize).unwrap();
    let epoch = port_live_epoch(r).unwrap();
    for i in 0..PORT_MAX_SOURCES {
        assert!(port_bind(LAYOUT.idx(r), PortSourceKind::Irq(i as u32), 0));
    }
    let pool = table::pool_free();
    kmem_fake::set_limit(key, port_kmem_now(key) + SOURCE_KMEM_BYTES / 2);
    assert_eq!(port_reserve(r, epoch, PortSourceKind::Irq(900), 1, A), Err(PortCapError::Full));
    assert_eq!(table::pool_free(), pool, "the chunk went back");
    assert_eq!(kmem_fake::used(key, KMEM_PORT), port_kmem_now(key));
    kmem_fake::forget(key);
}

/// What the Domain `key` is charged for ports and entries now.
fn port_kmem_now(key: u32) -> u64 {
    crate::cap_store::kmem_fake::total(key)
}

/// A post takes no memory: with the table's own entries all used, a post to a source nobody
/// reserved is `Gone` and takes no chunk, and posts to a reserved one take none and charge
/// nothing, with the binder's ledger full.
///
/// **Canary.** Make `port_post_bound` reserve the entry it does not find: the pool and
/// the ledger rows go red.
#[test]
fn a_post_asks_for_nothing() {
    use crate::cap_store::{kmem_fake, KMEM_PORT};
    let _g = setup();
    kmem_fake::install();
    let key = crate::cap_store::domain_key_of(B);
    kmem_fake::forget(key);
    let r = port_create_ref(A as usize).unwrap();
    let epoch = port_live_epoch(r).unwrap();
    for i in 0..PORT_MAX_SOURCES - 1 {
        assert!(port_bind(LAYOUT.idx(r), PortSourceKind::Irq(i as u32), 0));
    }
    port_reserve(r, epoch, VS, 1, B).unwrap();
    kmem_fake::set_limit(key, kmem_fake::total(key).max(1));
    let (pool, used) = (table::pool_free(), kmem_fake::used(key, KMEM_PORT));
    let room = sources(r);
    assert_eq!(port_post_bound(r, epoch, PortSourceKind::Vm(77), B, 1, 0), PortPost::Gone);
    for _ in 0..1000 {
        assert_eq!(port_post_bound(r, epoch, VS, B, 0, 0), PortPost::Queued);
    }
    assert_eq!((table::pool_free(), kmem_fake::used(key, KMEM_PORT), sources(r)), (pool, used, room));
    assert_eq!(port_poll_ref(r).map(|e| e.code), Ok(1000));
    kmem_fake::forget(key);
}

/// Two sources that are always ready take turns, and one source posted again and again
/// before a take is one event: the ready list holds an entry once.
///
/// **Canary.** Chain an entry that is on the list already (drop the `listed` test in
/// `ready_push`): the second take returns the same source again.
#[test]
fn ready_sources_take_turns() {
    let _g = setup();
    let r = port_create_ref(A as usize).unwrap();
    let epoch = port_live_epoch(r).unwrap();
    let (a, b) = (PortSourceKind::Vm(1), PortSourceKind::Vm(2));
    port_reserve(r, epoch, a, 0xA, A).unwrap();
    port_reserve(r, epoch, b, 0xB, A).unwrap();
    for _ in 0..3 {
        port_post_bound(r, epoch, a, A, 1, 0);
    }
    port_post_bound(r, epoch, b, A, 2, 0);
    let first = port_poll_ref(r).unwrap();
    assert_eq!((first.key, first.code), (0xA, 3), "one event for three posts");
    assert_eq!(port_poll_ref(r).map(|e| e.key), Ok(0xB));
    assert_eq!(port_poll_ref(r), Err(PortCapError::Empty), "nothing left on the list");
    port_post_bound(r, epoch, a, A, 1, 0);
    port_post_bound(r, epoch, b, A, 2, 0);
    let mut order = Vec::new();
    for _ in 0..6 {
        let e = port_poll_ref(r).unwrap();
        order.push(e.key);
        port_post_bound(r, epoch, if e.key == 0xA { a } else { b }, A, 1, 0);
    }
    assert_eq!(order, vec![0xA, 0xB, 0xA, 0xB, 0xA, 0xB], "always-ready sources alternate");
}

/// A thousand timers armed: the next deadline is the head of a sorted list, a wait does
/// not walk the table, and the timers fire in deadline order.
///
/// **Canary.** Scan for the earliest deadline (the old `next_timer_locked`): the visit
/// count grows with the timers.
#[test]
fn timers_need_no_scan() {
    let _g = setup();
    let r = port_create_ref(A as usize).unwrap();
    let n = table_room().min(1000) as u64 - 1;
    for k in 0..n {
        port_arm_timer(r, 0x100 + k, 10_000 - k).unwrap();
    }
    let next = {
        let mut seen = u64::MAX;
        let used = visited(|| {
            let p = lock_live(r).unwrap();
            seen = next_timer_locked(&p);
        });
        assert!(used <= 4, "{used} entries read");
        seen
    };
    assert_eq!(next, 10_000 - (n - 1));
    port_arm_timer(r, 0x100, 5).unwrap();
    assert_eq!(lock_live(r).map(|p| next_timer_locked(&p)).unwrap(), 5, "a re-armed timer moves in the list");
    let mut deadlines = Vec::new();
    while let Ok(e) = port_poll_ref_at(r, u64::MAX) {
        deadlines.push(e.key);
    }
    assert_eq!(deadlines.len() as u64, n);
    assert_eq!(deadlines[0], 0x100, "the re-armed one is first");
    let rest: Vec<u64> = deadlines[1..].to_vec();
    let mut sorted = rest.clone();
    sorted.sort_by(|a, b| b.cmp(a));
    assert_eq!(rest, sorted, "later keys have earlier deadlines");
}

/// A source past index 255 is named by its link, and a signal through the link reaches it.
///
/// **Canary.** Make `PortLink::slot` a `u8` again: the link names another entry.
#[test]
fn link_names_slot_300() {
    let _g = setup();
    host_needs!(table_room() > 300 && PORT_MAX_SOURCES + table::DOMAIN_CHUNKS * table::CHUNK > 300, "CONFIG_PORT_SOURCES_MAX=512+CONFIG_PORT_DOMAIN_CHUNKS=32");
    let r = port_create_ref(A as usize).unwrap();
    for i in 0..300 {
        assert!(port_bind(LAYOUT.idx(r), PortSourceKind::Irq(i), 0));
    }
    let (link, added) = port_bind_object(r, CH, 5, 0xE1).unwrap();
    assert!(added && link.slot >= 300, "slot {}", link.slot);
    assert!(port_signal(link, CH));
    assert_eq!(port_poll_ref(r).map(|e| (e.key, e.source_id)), Ok((0xE1, 5)));
}

/// The ring of one-off notices keeps its order across the wrap of its head.
///
/// **Canary.** Index the ring from 0 on every dequeue (no `pending_head`): the order breaks.
#[test]
fn notice_ring_wraps() {
    let _g = setup();
    let r = port_create_ref(A as usize).unwrap();
    let mut next = 0u64;
    let mut expect = 0u64;
    for round in 0..3 {
        for _ in 0..PORT_MAX_SOURCES - usize::from(round != 0) {
            port_queue_event_ref(r, evt(next)).unwrap();
            next += 1;
        }
        assert_eq!(port_queue_event_ref(r, evt(next)), Err(PortCapError::Full));
        for _ in 0..PORT_MAX_SOURCES - 1 {
            assert_eq!(port_poll_ref(r).map(|e| e.key), Ok(expect));
            expect += 1;
        }
    }
    while expect < next {
        let e = port_poll_ref(r).unwrap();
        assert_eq!(e.key, expect);
        expect += 1;
    }
    assert_eq!(expect, next);
    assert_eq!(port_poll_ref(r), Ok(PortEvent { key: 0, source_type: PORT_EVENT_OVERFLOW, source_id: 0, code: 3, cpu: 0 }));
    assert_eq!(port_poll_ref(r), Err(PortCapError::Empty));
}

/// Destroying a port gives its chunks back to the pool.
///
/// **Canary.** Skip `release_all` in `clear_port_locked`: the pool stays short.
#[test]
fn destroy_gives_the_chunks_back() {
    let _g = setup();
    host_needs!(PORT_SOURCES_CAP > PORT_MAX_SOURCES && table::POOL_CHUNKS > 0, "CONFIG_PORT_SOURCES_MAX=64+CONFIG_PORT_SOURCE_CHUNKS=32");
    let pool = table::pool_free();
    let r = port_create_ref(A as usize).unwrap();
    for i in 0..PORT_MAX_SOURCES + 1 {
        assert!(port_bind(LAYOUT.idx(r), PortSourceKind::Irq(i as u32), 0));
    }
    assert_eq!(table::pool_free(), pool - 1);
    port_destroy_ref(r).unwrap();
    assert_eq!(table::pool_free(), pool);
}

/// One Domain takes at most `DOMAIN_CHUNKS` chunks of the pool, however many ports it
/// binds into, and the binds charged to no Domain are one more such share; the refusal
/// leaves the pool alone and another Domain still grows.
///
/// **Canary.** Drop the owner count in `SourceTable::grow`: the first Domain empties the pool.
#[test]
fn domain_takes_its_share_only() {
    let _g = setup();
    let (hog, other) = (0x0101_u32, 0x0202_u32);
    host_needs!(table::DOMAIN_CHUNKS > 0 && 2 * table::DOMAIN_CHUNKS + 2 <= table::POOL_CHUNKS && table::PORT_CHUNKS > 0, "CONFIG_PORT_SOURCES_MAX=64+CONFIG_PORT_SOURCE_CHUNKS=32+CONFIG_PORT_DOMAIN_CHUNKS=8");
    let mut tables = Vec::new();
    let mut taken = 0;
    loop {
        let mut t = table::SourceTable::empty();
        let before = taken;
        while t.chunks_held() < table::PORT_CHUNKS && t.grow(hog) {
            taken += 1;
        }
        tables.push(t);
        if taken == before {
            break;
        }
    }
    assert_eq!(taken, table::DOMAIN_CHUNKS, "the ceiling holds across ports");
    assert_eq!(table::pool_free(), table::POOL_CHUNKS - taken, "the refusal took nothing");
    let mut t = table::SourceTable::empty();
    assert!(t.grow(other), "another Domain still grows");
    t.release_all();
    let mut kernel = Vec::new();
    for _ in 0..table::DOMAIN_CHUNKS {
        let mut t = table::SourceTable::empty();
        assert!(t.grow(0), "the kernel's own binds take their share");
        kernel.push(t);
    }
    let mut t = table::SourceTable::empty();
    assert!(!t.grow(0), "and no more than a Domain's");
    for mut t in kernel {
        t.release_all();
    }
    for mut t in tables {
        t.release_all();
    }
    assert_eq!(table::pool_free(), table::POOL_CHUNKS);
    let mut t = table::SourceTable::empty();
    assert!(t.grow(hog), "the chunks it gave back count again");
    t.release_all();
}

const SERVER: u32 = 40;

/// A port with a reserved vsync entry, the stand-in scheduler installed and a fair publisher.
fn lending_port() -> (std::sync::MutexGuard<'static, ()>, u32, u32) {
    let g = setup();
    lend::fake::install();
    let r = port_create_ref(A as usize).unwrap();
    let epoch = port_live_epoch(r).unwrap();
    port_reserve(r, epoch, VS, 7, A).unwrap();
    (g, r, epoch)
}

fn take_as_server(r: u32) -> PortEvent {
    match port_wait_begin(r, SERVER).unwrap() {
        PortWaitStart::Event(e) => e,
        other => panic!("{other:?}"),
    }
}

/// A source keeps the most urgent urgency published to it and not taken, and the task that takes the event holds it: a real-time publisher over a fair one lends its level.
///
/// **Canary.** Do not keep the publisher's urgency in the entry (`post_bound`): nothing is lent.
#[test]
fn lend_carries_the_rt_urgency() {
    let (_g, r, epoch) = lending_port();
    lend::fake::publish_as(0);
    port_post_bound_lending(r, epoch, VS, A, 1, 0);
    lend::fake::publish_as(51);
    port_post_bound_lending(r, epoch, VS, A, 1, 0);
    lend::fake::publish_as(80);
    port_post_bound_lending(r, epoch, VS, A, 1, 0);
    assert_eq!(lend::fake::live(), 0, "nobody waits: nothing is lent yet");
    assert_eq!(take_as_server(r).code, 3);
    assert_eq!(lend::fake::held_for(LAYOUT.idx(r) as usize), vec![(SERVER, 51, lend::BOUND_NS)]);
}

/// The server that waits on the port again is no longer lent.
///
/// **Canary.** `port-lend-forever-canary`: a wait does not end the lend.
#[test]
fn lend_ends_at_next_wait() {
    let (_g, r, epoch) = lending_port();
    lend::fake::publish_as(51);
    port_post_bound_lending(r, epoch, VS, A, 1, 0);
    take_as_server(r);
    assert_eq!(lend::fake::live(), 1);
    let PortWaitStart::Registered { slot, .. } = port_wait_begin(r, SERVER).unwrap() else { panic!("a wait") };
    assert_eq!(lend::fake::live(), 0, "the server is back on the port");
    assert_eq!(port_wait_end(slot, SERVER, r), Err(PortCapError::Empty));
}

/// A server that does not wait again is lent for one fair slice and no longer.
///
/// **Canary.** `port-lend-unbounded-canary`: the lend carries no time bound.
#[test]
fn lend_ends_by_time_bound() {
    let (_g, r, epoch) = lending_port();
    lend::fake::publish_as(51);
    port_post_bound_lending(r, epoch, VS, A, 1, 0);
    take_as_server(r);
    lend::fake::expire(lend::fake::SLICE_NS - 1);
    assert_eq!(lend::fake::live(), 1, "still inside the slice");
    lend::fake::expire(1);
    assert_eq!(lend::fake::live(), 0, "the bound ended it");
}

/// A fair publisher lends nothing, to the waiter it wakes or to the task that takes.
///
/// **Canary.** Lend a fair publisher's `NONE` urgency (drop the `NONE` test in `lend::lend`): a lend appears.
#[test]
fn fair_publisher_lends_nothing() {
    let (_g, r, epoch) = lending_port();
    let PortWaitStart::Registered { slot, .. } = port_wait_begin(r, SERVER).unwrap() else { panic!("a wait") };
    port_post_bound_lending(r, epoch, VS, A, 1, 0);
    assert_eq!(lend::fake::live(), 0);
    assert!(port_wait_end(slot, SERVER, r).is_ok());
    assert_eq!(lend::fake::live(), 0);
}

/// A waiter the post wakes is lent at the post, before it runs.
///
/// **Canary.** Wake with `wake` instead of `wake_handing`: the waiter is not lent until it takes.
#[test]
fn waiter_is_lent_at_post() {
    let (_g, r, epoch) = lending_port();
    let PortWaitStart::Registered { slot, .. } = port_wait_begin(r, SERVER).unwrap() else { panic!("a wait") };
    lend::fake::publish_as(51);
    port_post_bound_lending(r, epoch, VS, A, 1, 0);
    assert_eq!(lend::fake::held_for(LAYOUT.idx(r) as usize), vec![(SERVER, 51, lend::BOUND_NS)]);
    assert!(port_wait_end(slot, SERVER, r).is_ok());
}

/// A post from an interrupt names no publisher: whatever task it interrupted is not one.
///
/// **Canary.** Make `port_post_bound` read the publisher: the interrupted task's urgency is lent.
#[test]
fn an_interrupt_post_lends_nothing() {
    let (_g, r, epoch) = lending_port();
    lend::fake::publish_as(51);
    port_post_bound(r, epoch, VS, A, 1, 0);
    take_as_server(r);
    assert_eq!(lend::fake::live(), 0);
}

/// Taking the event leaves no urgency behind for the next one.
///
/// **Canary.** Keep `urge` in the entry after the take: the next event, posted by a fair task, is lent the old level.
#[test]
fn a_take_clears_the_urgency() {
    let (_g, r, epoch) = lending_port();
    lend::fake::publish_as(51);
    port_post_bound_lending(r, epoch, VS, A, 1, 0);
    take_as_server(r);
    lend::fake::install();
    port_post_bound_lending(r, epoch, VS, A, 1, 0);
    take_as_server(r);
    assert_eq!(lend::fake::live(), 0);
}

/// A signal hands the waiter it wakes the urgency it names, whatever the task that signals runs at: the owner's level for a ring.
///
/// **Canary** `port-lend-ring-worker-canary`: the signal lends the signalling task's urgency in place of the one handed over.
#[test]
fn signal_lends_the_handed_urgency() {
    let _g = setup();
    lend::fake::install();
    let r = port_create_ref(A as usize).unwrap();
    let (link, _) = port_bind_object(r, CH, 0x77, 0xC0).unwrap();
    let PortWaitStart::Registered { slot, .. } = port_wait_begin(r, SERVER).unwrap() else { panic!("a wait") };
    lend::fake::publish_as(80);
    assert!(port_signal_ring(link, 0x0C01, lend::Hand::Now(51)));
    assert_eq!(lend::fake::held_for(LAYOUT.idx(r) as usize), vec![(SERVER, 51, lend::BOUND_NS)]);
    assert!(port_wait_end(slot, SERVER, r).is_ok());
}

/// A notice a pick or tick posts lends nothing there: the urgency waits in the queue and the task that takes the notice holds it.
///
/// **Canary.** Do not keep the urgency in `queue_urging_locked`: the take lends nothing.
#[test]
fn notice_lends_when_taken() {
    let _g = setup();
    lend::fake::install();
    const EP: PortSourceKind = PortSourceKind::Endpoint(0x55);
    let r = port_create_ref(A as usize).unwrap();
    let (link, _) = port_bind_object(r, EP, 9, 0x77).unwrap();
    assert!(port_post_notice(link, EP, PORT_EVENT_CALL_NOTICE, 110, 1, lend::Hand::Later(51)));
    assert_eq!(lend::fake::live(), 0, "nothing is lent where it was posted");
    take_as_server(r);
    assert_eq!(lend::fake::held_for(LAYOUT.idx(r) as usize), vec![(SERVER, 51, lend::BOUND_NS)]);
    lend::fake::install();
    assert!(port_post_notice(link, EP, PORT_EVENT_CALL_NOTICE, 110, 1, lend::Hand::NOTHING));
    take_as_server(r);
    assert_eq!(lend::fake::live(), 0, "a taken urgency is not held again");
}

/// A cancelled call's notice lends the caller's urgency to the waiter it wakes; the no-senders notice lends none, whoever drops the last sender.
///
/// **Canary.** Give `port_signal` the publisher's urgency: the no-senders half goes red.
#[test]
fn only_a_cancel_notice_lends() {
    let _g = setup();
    lend::fake::install();
    const EP: PortSourceKind = PortSourceKind::Endpoint(0x55);
    let r = port_create_ref(A as usize).unwrap();
    let (link, _) = port_bind_object(r, EP, 9, 0x77).unwrap();
    let PortWaitStart::Registered { slot, .. } = port_wait_begin(r, SERVER).unwrap() else { panic!("a wait") };
    lend::fake::publish_as(51);
    assert!(port_post_notice(link, EP, PORT_EVENT_CALL_NOTICE, 125, 1, lend::Hand::Now(lend::publisher())));
    assert_eq!(lend::fake::held_for(LAYOUT.idx(r) as usize), vec![(SERVER, 51, lend::BOUND_NS)]);
    assert!(port_wait_end(slot, SERVER, r).is_ok());
    lend::fake::install();
    let PortWaitStart::Registered { slot, .. } = port_wait_begin(r, SERVER).unwrap() else { panic!("a wait") };
    lend::fake::publish_as(51);
    assert!(port_signal(link, EP));
    assert_eq!(lend::fake::live(), 0, "a drop of the last sender is nobody's request");
    assert!(port_wait_end(slot, SERVER, r).is_ok());
    assert_eq!(lend::fake::live(), 0, "nor does the take lend it");
}

/// A writer's wake of a word a doorbell names lends the writer's urgency to the port's waiter; a fair writer lends none.
///
/// **Canary.** Wake the doorbell's waiters with `wake` instead of `wake_handing`: the waiter is not lent.
#[test]
fn doorbell_lends_the_writers_urgency() {
    let _g = setup();
    lend::fake::install();
    let r = port_create_ref(A as usize).unwrap();
    let (obj, off) = (0x0055, 8);
    port_bind_doorbell(r, obj, off, 3, 0xB0, None).unwrap();
    let PortWaitStart::Registered { slot, .. } = port_wait_begin(r, SERVER).unwrap() else { panic!("a wait") };
    port_ring_doorbell(obj, off);
    assert_eq!(lend::fake::live(), 0, "a fair writer");
    assert!(port_wait_end(slot, SERVER, r).is_ok());
    let PortWaitStart::Registered { slot, .. } = port_wait_begin(r, SERVER).unwrap() else { panic!("a wait") };
    lend::fake::publish_as(51);
    port_ring_doorbell(obj, off);
    assert_eq!(lend::fake::held_for(LAYOUT.idx(r) as usize), vec![(SERVER, 51, lend::BOUND_NS)]);
    assert!(port_wait_end(slot, SERVER, r).is_ok());
}

/// A queued notice's urgency reaches the take of that notice only: the event queued before it is taken at its own level, and one taken again is not lent twice.
///
/// **Canary** `port-lend-queue-shared-canary`: the urgency is left with the oldest queued event.
#[test]
fn notice_urgency_is_its_own() {
    let _g = setup();
    lend::fake::install();
    const EP: PortSourceKind = PortSourceKind::Endpoint(0x55);
    let r = port_create_ref(A as usize).unwrap();
    let (link, _) = port_bind_object(r, EP, 9, 0x77).unwrap();
    assert!(port_post_notice(link, EP, PORT_EVENT_CALL_NOTICE, 110, 1, lend::Hand::NOTHING));
    assert!(port_post_notice(link, EP, PORT_EVENT_CALL_NOTICE, 110, 2, lend::Hand::Later(51)));
    assert!(port_post_notice(link, EP, PORT_EVENT_CALL_NOTICE, 110, 3, lend::Hand::NOTHING));
    assert_eq!(take_as_server(r).source_id, 1);
    assert_eq!(lend::fake::live(), 0, "the older notice was posted at no level");
    assert_eq!(take_as_server(r).source_id, 2);
    assert_eq!(lend::fake::held_for(LAYOUT.idx(r) as usize), vec![(SERVER, 51, lend::BOUND_NS)]);
    lend::fake::install();
    assert_eq!(take_as_server(r).source_id, 3);
    assert_eq!(lend::fake::live(), 0, "nor the younger one");
}
