// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use super::*;

// ── Generation ─────────────────────────────────────────────────────────
//
// Destroys here go through `io_ring_destroy_cap`, which resolves without
// containment, so no assertion depends on the degrade level another suite
// in this binary may be holding.

const THIRD: u32 = 3;
const STALE: IoRingCapError = IoRingCapError::Cap(CapError::Stale);

fn setup_gen() -> std::sync::MutexGuard<'static, ()> {
    let g = setup();
    for tid in [OWNER, OTHER, THIRD] {
        cap_store::reset(tid);
    }
    g
}

/// A ring created by `tid` through the typed path: its capability and the
/// packed reference the capability stores.
fn create_for(tid: u32) -> (Cap<RingTarget>, u32) {
    let (cap, _) = io_ring_create_cap(tid).expect("create");
    (cap, cap_store::get(tid, cap, CapPerms::READ).expect("a fresh capability resolves"))
}

fn destroy(tid: u32, cap: Cap<RingTarget>) -> Result<(), IoRingCapError> {
    cap_store::with_table(tid, |t| io_ring_destroy_cap(t, cap)).expect("a live tid")
}

/// (1) A ring destroyed and recreated at the same index is another object:
/// the old capability is `Stale` in the creator's table and in a second
/// table, and the new ring survives. The destroy is the untyped one, which
/// revokes nothing, so only the generation can refuse.
///
/// **Canary.** Drop `rings[i].generation != g` from `live_index`: A's old
/// capability destroys the new ring.
#[test]
fn a_recreated_ring_index_is_stale_in_every_table_that_named_the_old_ring() {
    let _g = setup_gen();
    io_ring_register_ops(&TEST_OPS);
    let (cap_a, old) = create_for(OWNER);
    let in_b = mint(OTHER, old);
    assert!(io_ring_destroy(LAYOUT.idx(old)));
    let (cap_c, new) = create_for(THIRD);
    assert_eq!(LAYOUT.idx(new), LAYOUT.idx(old), "precondition: the index was reused");
    assert_ne!(LAYOUT.gen(new), LAYOUT.gen(old), "precondition: another generation");

    assert_eq!(destroy(OWNER, cap_a), Err(STALE), "the creator's table");
    assert_eq!(destroy(OTHER, in_b), Err(STALE), "a second table");
    assert_eq!(io_ring_submit_ref(OWNER, old), Err(STALE), "submit");
    assert_eq!(io_ring_owner(LAYOUT.idx(new)), Some(THIRD as usize), "the new ring survived");
    assert_eq!(destroy(THIRD, cap_c), Ok(()));
}

/// (2) A kernel-context destroy of a ring-3 task's ring, with no recreate,
/// stales that task's capability; the vacated slot's generation is 0.
///
/// **Canary.** Keep the generation across `*state = IoRingState::empty()`
/// in `destroy_locked`: the slot's generation reads non-zero.
#[test]
fn a_kernel_destroy_stales_a_ring3_holder() {
    let _g = setup_gen();
    azos_sched::shim_set_current(OWNER, 0x1000);
    let (cap, r) = create_for(OWNER);
    azos_sched::shim_set_current(0, 0);
    assert!(io_ring_destroy(LAYOUT.idx(r)), "the kernel destroys it");
    assert_eq!(__io_ring_generation_for_tests(LAYOUT.idx(r)), 0);
    assert_eq!(destroy(OWNER, cap), Err(STALE));
}

/// (3) The owner's exit (`io_ring_release_all`) stales the capabilities
/// naming its rings in other tables.
///
/// **Canary.** `continue` in `io_ring_release_all` for a ring not in
/// flight: the ring stays live and the second table's destroy succeeds.
#[test]
fn the_owners_exit_stales_the_other_tables() {
    let _g = setup_gen();
    let (_cap, r) = create_for(OWNER);
    let in_b = mint(OTHER, r);
    io_ring_release_all(OWNER);
    assert_eq!(__io_ring_generation_for_tests(LAYOUT.idx(r)), 0);
    assert_eq!(destroy(OTHER, in_b), Err(STALE));
}

/// (5) An orphaned slot (owner died mid-pass) is not reusable and keeps its
/// generation, but nothing resolves through it. When the pass ends the slot
/// is freed with its generation, and the next ring there carries another.
///
/// **Canaries.** Drop `!rings[i].orphaned` from `create_core`'s free test:
/// the create during the pass takes the orphan's index. Drop
/// `!rings[i].active` from `live_index`: the orphan's capability reads
/// `Closed` instead of `Stale`.
#[test]
fn an_orphaned_slot_is_not_reused_until_its_pass_ends_and_then_changes_generation() {
    let _g = setup_gen();
    let (cap, r) = create_for(OWNER);
    let in_b = mint(OTHER, r);
    let idx = LAYOUT.idx(r);
    let claim = claim_ring(idx).expect("a pass in flight, standing for another hart");
    io_ring_release_all(OWNER);
    assert!(__io_ring_slot_for_tests(idx).2, "precondition: orphaned");
    assert_eq!(__io_ring_generation_for_tests(idx), LAYOUT.gen(r), "the orphan keeps it");
    assert_eq!(destroy(OTHER, in_b), Err(STALE), "nothing resolves through an orphan");

    let (_during, r_during) = create_for(THIRD);
    assert_ne!(LAYOUT.idx(r_during), idx, "the orphan's slot is not free");

    claim.release(None, false);
    assert_eq!(__io_ring_generation_for_tests(idx), 0, "freed with its generation");
    let (_after, r_after) = create_for(THIRD);
    assert_eq!(LAYOUT.idx(r_after), idx, "precondition: the freed slot was reused");
    assert_ne!(LAYOUT.gen(r_after), LAYOUT.gen(r), "another generation");
    assert_eq!(destroy(OWNER, cap), Err(STALE));
    assert_eq!(destroy(OTHER, in_b), Err(STALE));
}

/// (6) The fix: a slot that reaches
/// `LAYOUT.gen_max()` is swept **at its own index only**
/// (`objref::sweep_index`) and reused from generation 1 — instead of the
/// old design's pool-wide counter, whose exhaustion swept every
/// `Cap<IoRing>` in every table, live or not. OWNER's ring (slot 0) and an
/// unrelated `Cap<Shm>` read exactly as before A's churn on slot 1 crosses
/// the same ceiling. THIRD's stale capability on slot 1's previous
/// incarnation — the targeted sweep's one job — is gone afterward, and
/// slot 1 itself comes back, not lost.
///
/// **Canary.** Drop the `rings.next_gen[i] != 0` guard from
/// `create_core`'s free-slot scan: a concurrent create could select slot 1
/// while it is mid-sweep.
#[test]
fn a_slots_own_wrap_sweeps_only_that_index_and_the_slot_still_comes_back() {
    let _g = setup_gen();

    // OWNER's ring: the "other task's live capability" the old sweep
    // revoked. Created first so it lands on slot 0.
    let (cap_owner, r_owner) = create_for(OWNER);
    assert_eq!(LAYOUT.idx(r_owner), 0, "precondition: OWNER's ring is slot 0");
    let shm: Cap<crate::cap::targets::Shm> =
        cap_store::grant(OWNER, CapPerms::RW, objref::SHM.pack(2, 9)).unwrap();

    // OTHER churns slot 1 right up to and past its own generation
    // ceiling.
    let (cap1, r1) = create_for(OTHER);
    assert_eq!(LAYOUT.idx(r1), 1, "precondition: OTHER's churn lands on slot 1");
    assert_eq!(destroy(OTHER, cap1), Ok(()));
    __io_ring_set_next_gen_for_tests(1, LAYOUT.gen_max() - 1);

    let (cap1, r1) = create_for(OTHER);
    assert_eq!(LAYOUT.idx(r1), 1);
    assert_eq!(LAYOUT.gen(r1), LAYOUT.gen_max() - 1);
    assert_eq!(destroy(OTHER, cap1), Ok(()));

    let (cap1, r1) = create_for(OTHER);
    assert_eq!(LAYOUT.idx(r1), 1);
    assert_eq!(LAYOUT.gen(r1), LAYOUT.gen_max(), "the last generation slot 1 can carry");
    // THIRD holds a capability on THIS incarnation, already unreachable
    // through the generation compare the moment it is destroyed below.
    let in_third = mint(THIRD, r1);
    assert_eq!(destroy(OTHER, cap1), Ok(()));

    // The next create on slot 1 wraps: swept at index 1 only, then reused.
    let (_cap_new, r_new) = create_for(OTHER);
    assert_eq!(LAYOUT.idx(r_new), 1, "the slot comes back — no permanent loss");
    assert_eq!(LAYOUT.gen(r_new), 1, "reused from generation 1 after its own wrap");

    assert_eq!(cap_store::get(OWNER, cap_owner, CapPerms::READ), Ok(r_owner), "OWNER's capability");
    assert_eq!(cap_store::get(OWNER, shm, CapPerms::READ), Ok(objref::SHM.pack(2, 9)), "another kind");
    assert_eq!(io_ring_ref(0), Some(r_owner), "OWNER's ring is still live");
    assert_eq!(
        cap_store::get(THIRD, in_third, CapPerms::READ),
        Err(CapError::Stale),
        "THIRD's stale capability, swept"
    );
    assert_eq!(io_ring_ref(1), Some(r_new), "slot 1 now answers for the new incarnation");
}

/// (7) A bare index (generation 0) resolves to nothing — live ring or free
/// slot, with or without an op table. With no table (the kernel today) a
/// live reference answers `IO_ERR_NO_OPS` and executes nothing.
///
/// **Canary.** Drop `g == 0` and the generation compare from `live_index`:
/// the bare capability destroys the live ring.
#[test]
fn a_bare_ring_index_never_resolves() {
    let _g = setup_gen();
    let (_cap, r) = create_for(OWNER);
    let idx = LAYOUT.idx(r);
    let bare: Cap<RingTarget> = cap_store::grant(OTHER, CapPerms::RW, idx).unwrap();
    let bare_free: Cap<RingTarget> = cap_store::grant(OTHER, CapPerms::RW, idx + 1).unwrap();

    __io_ring_unregister_ops_for_tests();
    assert_eq!(io_ring_submit_ref(OWNER, idx), Err(STALE), "no op table, bare index");
    assert_eq!(
        io_ring_submit_ref(OWNER, r),
        Err(IoRingCapError::SubmitError(IO_ERR_NO_OPS)),
        "no op table, live reference"
    );
    io_ring_register_ops(&TEST_OPS);
    assert_eq!(io_ring_submit_ref(OWNER, idx), Err(STALE), "with a table");
    assert_eq!(destroy(OTHER, bare), Err(STALE), "a live ring");
    assert_eq!(destroy(OTHER, bare_free), Err(STALE), "a free slot");
    assert_eq!(io_ring_owner(idx), Some(OWNER as usize), "the ring survived");
}

/// A task that receives a MOVED `Cap<IoRing>` (decision
/// 38, `cap_store::move_cap`, kind-erased — this needs no `Cap<Socket>`
/// dressing, only a capability a task did not create) must not borrow the
/// ring's ORIGINAL creator's device authority. Every entry is authorized
/// against `state.owner_task`, stamped once at create and never updated by
/// a move — so before this fix, `OTHER` submitting through a capability it
/// received from `OWNER` executed with `OWNER`'s sensor endpoint, which
/// `OTHER` never held.
///
/// `mint` stands in for the far side of a completed move: after
/// `cap_store::move_cap`, the receiver holds exactly this — a live,
/// correctly-generationed capability in its own table, naming an object it
/// did not create.
///
/// **Canary.** Delete the `caller_tid != owner_tid` check from
/// `io_ring_submit_ref`: `OTHER`'s submit succeeds, `CALLS` reads 1
/// instead of 0, and the final assertion (`OWNER` submitting its own entry)
/// finds nothing queued.
#[test]
fn a_moved_capability_does_not_borrow_the_creators_device_authority() {
    let (_g, id, phys) = setup_unpriv();
    let r = io_ring_ref(id).expect("live");

    // OTHER now holds a live Cap<IoRing> to a ring it did not create and
    // no sensor endpoint at all — exactly what a completed move leaves behind.
    let _in_other: Cap<RingTarget> = mint(OTHER, r);

    // SAFETY: `phys` is this test's live ring page, no other user (see `queue_calls`).
    unsafe { queue_calls(phys, 1); }
    assert_eq!(
        io_ring_submit_ref(OTHER, r),
        Err(IoRingCapError::Cap(CapError::MissingPerms)),
        "a task holding a moved Cap<IoRing> ran a device op under its \
         creator's authority",
    );
    assert_eq!(CALLS.load(AOrd::SeqCst), 0, "nothing ran under borrowed authority");

    // The queued entry is untouched: OWNER, the actual owner, still
    // submits it successfully.
    assert_eq!(io_ring_submit_ref(OWNER, r), Ok(1));
    assert_eq!(CALLS.load(AOrd::SeqCst), 1);
}

#[test]
fn nonowner_never_claims_ring() {
    let (_g, id, phys) = setup_unpriv();
    let r = io_ring_ref(id).unwrap();
    let cap = mint(OTHER, r);
    let resolved = cap_store::get(OTHER, cap, CapPerms::WRITE).unwrap();
    let denied = Err(IoRingCapError::Cap(CapError::MissingPerms));
    // SAFETY: this test is the only user of the live ring page.
    unsafe { queue_calls(phys, 1); }
    CLAIM_GAP.set(Some(|| panic!("a nonowner marked in_flight")));
    assert_eq!(io_ring_submit_ref(OTHER, resolved), denied);
    CLAIM_GAP.set(None);
    assert!(!IO_RINGS.lock_irqsave()[id as usize].in_flight);

    // Another holder submits during the owner's pass, with its claim held.
    assert_eq!(id, 0);
    OWNER_PASS_GAP.set(Some(|| {
        let r = io_ring_ref(0).unwrap();
        assert_eq!(io_ring_submit_ref(OTHER, r), Err(IoRingCapError::Cap(CapError::MissingPerms)));
    }));
    assert_eq!(io_ring_submit_ref(OWNER, r), Ok(1));
    assert_eq!(CALLS.load(AOrd::SeqCst), 1);
}

// ── The user mapping of the ring page ──────────────────────────────────

/// `(va, frees of the ring page when the unmap ran)` for each unmap call.
static UNMAPS: Mutex<Vec<(usize, u32)>> = Mutex::new(Vec::new());
static UNMAP_PHYS: AtomicUsize = AtomicUsize::new(0);
fn record_unmap(va: usize, _phys: usize, _pages: usize) {
    let frees = azos_mm::shim_free_count(UNMAP_PHYS.load(AOrd::SeqCst));
    UNMAPS.lock().unwrap_or_else(|e| e.into_inner()).push((va, frees));
}

/// **A mapped ring's page is freed only by the destroy that unmaps it,
/// only after the unmap, and only for its owner.** The plain destroys
/// refuse it; the owner's exit frees it without an unmap, since the dead
/// address space never runs again.
///
/// **Canaries.** Drop `state.user_va != 0` from `destroy_locked`: the plain
/// destroy frees a mapped page. Free before calling `unmap` in
/// `io_ring_destroy_mapped_ref`: the unmap sees one free. Drop the owner
/// test there: the stranger's destroy succeeds.
#[test]
fn a_mapped_ring_is_freed_only_after_its_unmap_and_only_for_its_owner() {
    const VA: usize = 0x6000_0000;
    let _g = setup_gen();
    UNMAPS.lock().unwrap_or_else(|e| e.into_inner()).clear();
    let (cap, r) = create_for(OWNER);
    let idx = LAYOUT.idx(r);
    let phys = __io_ring_slot_for_tests(idx).3;
    UNMAP_PHYS.store(phys, AOrd::SeqCst);

    assert_eq!(io_ring_record_user_va(r, OTHER, VA), Err(IoRingCapError::Closed), "not the owner");
    assert_eq!(io_ring_record_user_va(r, OWNER, VA), Ok(()));
    assert_eq!(io_ring_record_user_va(r, OWNER, VA + 0x1000), Err(IoRingCapError::Closed), "one mapping");
    assert_eq!(io_ring_user_va(r), Ok(VA));

    assert!(!io_ring_destroy(idx), "the untyped destroy freed a mapped page");
    assert_eq!(destroy(OWNER, cap), Err(IoRingCapError::Closed), "the unmapping-blind typed destroy");
    assert_eq!(
        io_ring_destroy_mapped_ref(r, OTHER, record_unmap),
        Err(IoRingCapError::Closed),
        "a stranger cannot reach the owner's PTE"
    );
    assert_eq!(azos_mm::shim_free_count(phys), 0);
    assert!(UNMAPS.lock().unwrap_or_else(|e| e.into_inner()).is_empty());

    assert_eq!(io_ring_destroy_mapped_ref(r, OWNER, record_unmap), Ok(()));
    assert_eq!(*UNMAPS.lock().unwrap_or_else(|e| e.into_inner()), vec![(VA, 0)], "unmapped, before the free");
    assert_eq!(azos_mm::shim_free_count(phys), 1);
    assert_eq!(io_ring_owner(idx), None);
    assert_eq!(io_ring_destroy_mapped_ref(r, OWNER, record_unmap), Err(STALE), "once");

    // The exit path: freed with no unmap.
    let (_cap2, r2) = create_for(OWNER);
    let phys2 = __io_ring_slot_for_tests(LAYOUT.idx(r2)).3;
    // The allocator may hand the first page back; count from here.
    let frees = azos_mm::shim_free_count(phys2);
    assert_eq!(io_ring_record_user_va(r2, OWNER, VA), Ok(()));
    io_ring_release_all(OWNER);
    assert_eq!(azos_mm::shim_free_count(phys2), frees + 1);
    assert_eq!(UNMAPS.lock().unwrap_or_else(|e| e.into_inner()).len(), 1);
}

/// **A ring is closed under a pass that holds it.** The page leaves the owner's address space at once; page, slot and
/// charge go back when the pass ends, or when the unmap does if that is later.
#[test]
fn close_finishes_after_both_holds() {
    static HELD: std::sync::Mutex<Option<Claim>> = std::sync::Mutex::new(None);
    fn finish_pass(va: usize, phys: usize, pages: usize) {
        let i = IO_RINGS.lock_irqsave().iter().position(|s| s.phys_addr == phys).unwrap();
        drop(HELD.lock().unwrap().take());
        record_unmap(va, phys, pages);
        assert!(IO_RINGS.lock_irqsave()[i].orphaned, "a mapped slot was reused");
    }
    let _g = setup_gen();
    let key = crate::cap_store::domain_key_of(OWNER);
    for during_unmap in [false, true] {
        let (_, r) = create_for(OWNER);
        let id = LAYOUT.idx(r);
        let claim = claim_ring(id).unwrap();
        let phys = claim.phys();
        *HELD.lock().unwrap() = Some(claim);
        let frees = azos_mm::shim_free_count(phys);
        UNMAP_PHYS.store(phys, AOrd::SeqCst);
        UNMAPS.lock().unwrap().clear();
        io_ring_record_user_va(r, OWNER, 0x6000_0000).unwrap();
        let unmap: fn(usize, usize, usize) = if during_unmap { finish_pass } else { record_unmap };
        assert_eq!(io_ring_destroy_mapped_ref(r, OWNER, unmap), Ok(()));
        assert_eq!(*UNMAPS.lock().unwrap(), [(0x6000_0000, frees)]);
        assert!(claim_ring(id).is_none());
        if !during_unmap {
            assert_eq!(azos_mm::shim_free_count(phys), frees);
            io_ring_with_charged_pages(key, &mut |pages| {
                assert_eq!(pages, 1);
                assert!(IO_RINGS.try_lock().is_none(), "a discharge could race the budget store");
            });
            drop(HELD.lock().unwrap().take());
        }
        io_ring_with_charged_pages(key, &mut |pages| assert_eq!(pages, 0));
        assert_eq!(__io_ring_slot_for_tests(id), (false, false, false, 0));
        assert_eq!(azos_mm::shim_free_count(phys), frees + 1);
    }
}

/// A ring closed under a pass counts against its owner until the pass ends.
#[test]
fn closing_ring_keeps_quota() {
    let _g = setup_gen();
    let (_, r) = create_for(OWNER);
    for _ in 1..MAX_IO_RINGS_PER_TASK {
        assert!(io_ring_create(OWNER as usize).is_some());
    }
    let claim = claim_ring(LAYOUT.idx(r)).unwrap();
    io_ring_destroy_mapped_ref(r, OWNER, record_unmap).unwrap();
    assert!(io_ring_create(OWNER as usize).is_none(), "a close under a pass made room");
    drop(claim);
    assert!(io_ring_create(OWNER as usize).is_some());
    io_ring_release_all(OWNER);
}

/// The owner's exit gives back the charge of a ring it closed under a pass that still runs, once.
#[test]
fn exit_discharges_closing_ring() {
    let _g = setup_gen();
    let before = azos_sched::shim_charged(OWNER);
    let (_, r) = create_for(OWNER);
    let claim = claim_ring(LAYOUT.idx(r)).unwrap();
    let phys = claim.phys();
    let frees = azos_mm::shim_free_count(phys);
    io_ring_destroy_mapped_ref(r, OWNER, record_unmap).unwrap();
    assert_eq!(azos_sched::shim_charged(OWNER), before + 1);
    io_ring_release_all(OWNER);
    assert_eq!(azos_sched::shim_charged(OWNER), before);
    assert_eq!(azos_mm::shim_free_count(phys), frees);
    drop(claim);
    assert_eq!(azos_mm::shim_free_count(phys), frees + 1);
}

/// **A refused grant's rollback destroys the ring it created and no other.** The creator's
/// reference is `(slot 0, last generation)`. Before the grant resolves, that ring goes, the slot
/// wraps, and another task draws the same packed reference under the next epoch: the rollback
/// must leave that ring alone.
///
/// **Canary** `create-rollback-epochless-canary`: the rollback compares the generation alone and
/// destroys the other task's ring.
#[test]
fn grant_rollback_spares_wrapped_ring() {
    let _g = setup_gen();
    __io_ring_set_next_gen_for_tests(0, LAYOUT.gen_max());
    let mut theirs = 0;
    let made = create_granted(OWNER, &RING_GEOMETRY, |r| {
        assert_eq!((LAYOUT.idx(r), LAYOUT.gen(r)), (0, LAYOUT.gen_max()), "precondition: the last generation of slot 0");
        assert_eq!(io_ring_destroy_ref(r), Ok(()));
        let (wrapped, _) = io_ring_create_ref(OTHER as usize).expect("the slot wraps and is reused");
        assert_eq!(LAYOUT.gen(wrapped), 1);
        assert_eq!(io_ring_destroy_ref(wrapped), Ok(()));
        __io_ring_set_next_gen_for_tests(0, LAYOUT.gen_max());
        theirs = io_ring_create_ref(OTHER as usize).expect("create").0;
        assert_eq!(theirs, r, "precondition: the same packed reference again");
        None
    });
    assert!(made.is_err());
    assert_eq!(io_ring_owner(0), Some(OTHER as usize), "the other task's ring survived the rollback");
    assert_eq!(io_ring_ref(0), Some(theirs));
}

/// The rollback of the create syscall's later steps takes the ring it created, not a reused one.
///
/// **Canary** `create-rollback-epochless-canary`.
#[test]
fn create_rollback_spares_wrapped_ring() {
    fn unmap(_va: usize, _phys: usize, _pages: usize) {}
    let _g = setup_gen();
    __io_ring_set_next_gen_for_tests(0, LAYOUT.gen_max());
    let (cap, r, _, epoch) = io_ring_create_cap_ref(OWNER, &RING_GEOMETRY).expect("create");
    assert_eq!(destroy(OWNER, cap), Ok(()));
    let (wrapped, _) = io_ring_create_ref(OTHER as usize).expect("the slot wraps and is reused");
    assert_eq!(io_ring_destroy_ref(wrapped), Ok(()));
    __io_ring_set_next_gen_for_tests(0, LAYOUT.gen_max());
    let theirs = io_ring_create_ref(OTHER as usize).expect("create").0;
    assert_eq!(theirs, r, "precondition: the same packed reference again");
    assert_eq!(io_ring_destroy_mapped_created(r, epoch, OWNER, unmap), Err(STALE));
    assert_eq!(io_ring_ref(0), Some(theirs), "the other task's ring survived");
    assert_eq!(io_ring_destroy_mapped_created(theirs, epoch.wrapping_add(1), OTHER, unmap), Ok(()), "its own epoch destroys it");
}

/// **A create is undone under a pass that holds the ring.** The worker, woken for the slot's last ring, holds the new one while
/// its create fails: the page leaves the creator's space at once and is freed as that pass ends.
/// Mutant `ring-undo-refused-busy`: the undo is refused, and the ring stays until its owner exits.
#[test]
fn held_ring_is_undone() {
    static UNMAPPED: AtomicUsize = AtomicUsize::new(0);
    fn unmap(va: usize, _phys: usize, _pages: usize) {
        UNMAPPED.store(va, AOrd::SeqCst);
    }
    const VA: usize = 0x4000_0000;
    let _g = setup_gen();
    let (r, phys, epoch) = io_ring_create_unnamed(OWNER, &RING_GEOMETRY).expect("create");
    let i = LAYOUT.idx(r);
    assert_eq!(io_ring_record_user_va(r, OWNER, VA), Ok(()));
    let claim = claim_ring(i).expect("the worker holds it");
    assert_eq!(io_ring_destroy_mapped_created(r, epoch, OWNER, unmap), Ok(()));
    assert_eq!(UNMAPPED.load(AOrd::SeqCst), VA, "the page left the address space");
    assert_eq!(azos_mm::shim_free_count(phys as usize), 0, "freed under the pass");
    claim.release(None, false);
    assert_eq!(azos_mm::shim_free_count(phys as usize), 1, "the ring stayed after the pass");
    assert_eq!(io_ring_ref(i), None);
}

/// The rollback still frees the ring when nothing intervened.
#[test]
fn refused_grant_destroys_its_ring() {
    let _g = setup_gen();
    let mut made_ref = 0;
    let made = create_granted(OWNER, &RING_GEOMETRY, |r| {
        made_ref = r;
        None
    });
    assert!(made.is_err());
    assert_eq!(io_ring_ref(LAYOUT.idx(made_ref)), None, "the ring went with the refused grant");
}
