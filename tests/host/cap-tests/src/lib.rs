// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `cap.rs` is `#[path]` because `azos_ipc` is RV64-only. `cap_store`'s `SpinLock` and scheduler are the host shims.

#[cfg(test)]
#[macro_use]
#[path = "../../host_skip.rs"]
mod host_skip;

#[path = "../../../../crates/core/caps/src/cap.rs"]
pub mod cap;

#[path = "../../../../crates/core/caps/src/cap_store.rs"]
pub mod cap_store;

#[path = "../../../../crates/core/caps/src/file_cap.rs"]
pub mod file_cap;

#[cfg(test)]
mod folders;

#[cfg(test)]
mod cap_store_tests {
    use crate::cap::targets::Port;
    use crate::cap::{Cap, CapError, CapPerms};
    use crate::cap_store;
    use azos_sched::{shim_bind, shim_kill};
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::{Mutex, MutexGuard};

    /// Process-global tables. `cargo test` runs these functions in parallel.
    static TEST_LOCK: Mutex<()> = Mutex::new(());

    /// A new TID at a reused slot is a new domain, the wipe-on-claim path.
    const WARRANT_SLOT0: usize = 44;

    /// TIDs are never reused, so a slot a later test takes again is a new domain and cannot show the owner row of an earlier test.
    static NEXT_ID: AtomicU32 = AtomicU32::new(1);

    /// The next free slot of the running test. [`guard`] gives every slot back when a test starts.
    static NEXT_SLOT: AtomicU32 = AtomicU32::new(1);

    struct Task {
        tid: u32,
        slot: usize,
    }

    fn fresh_task() -> Task {
        let tid = NEXT_ID.fetch_add(1, Ordering::SeqCst);
        let slot = NEXT_SLOT.fetch_add(1, Ordering::SeqCst) as usize;
        assert!(
            slot < WARRANT_SLOT0,
            "one test took more tasks than the pool's {WARRANT_SLOT0} slots below the warrant tests'"
        );
        // TID 0 is the "no current task" sentinel; the allocator starts at 1.
        shim_bind(tid, slot);
        Task { tid, slot }
    }

    /// Recovers from poisoning so one failure does not fail the rest.
    pub(super) fn guard() -> MutexGuard<'static, ()> {
        let g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        NEXT_SLOT.store(1, Ordering::SeqCst);
        g
    }

    #[test]
    fn foreign_handle_opens_nothing() {
        let _g = guard();
        let a = crate::cap::CapTable::empty();
        let b = crate::cap::CapTable::empty();
        let a_key = 0x10001;
        let b_key = 0x10002;
        a.set_owner(a_key);
        b.set_owner(b_key);
        let ha = a.grant::<Port>(CapPerms::READ, 1).unwrap().raw();
        let hb = b.grant::<Port>(CapPerms::READ, 2).unwrap().raw();
        assert_eq!(ha, hb);
        let ma = cap_store::mask_of(1, a_key);
        let mb = cap_store::mask_of(1, b_key);
        assert_ne!(ma.bits(), cap_store::mask_of(1, a_key + (1 << 16)).bits());
        assert_ne!(ma.bits(), cap_store::mask_of(2, a_key).bits());
        assert_ne!(ha.seal(ma), hb.seal(mb));
        assert_eq!(azos_abi::cap::CapHandle::open(ha.seal(ma), mb), None);
    }

    #[test]
    fn mask_is_nonzero_and_bounded() {
        use azos_abi::cap::HandleMask;
        for key in 0..1_000_000 {
            for mask in [cap_store::mask_of(1, key), cap_store::mask_of(u64::from(key), 1)] {
                let bits = mask.bits();
                assert_ne!(bits, 0);
                assert_eq!(bits & !HandleMask::SEAL_REGION, 0);
            }
        }
    }

    mod generation {
        include!("generation.rs");
    }


    mod macaroon {
        include!("macaroon.rs");
    }


    mod devgen {
        include!("devgen.rs");
    }


    mod quota {
        include!("quota.rs");
    }


    mod b3 {
        include!("b3.rs");
    }


    mod b4 {
        include!("b4.rs");
    }


    mod rights {
        include!("rights.rs");
    }


    mod holds_handle {
        include!("holds_handle.rs");
    }


    mod lease {
        include!("lease.rs");
    }

    mod shm_revoke {
        include!("shm_revoke.rs");
    }

    mod serve {
        include!("serve.rs");
    }

    mod sweep_kept {
        include!("sweep_kept.rs");
    }

    mod reuse {
        include!("reuse.rs");
    }

    mod message_handle {
        include!("message_handle.rs");
    }


    mod handle_mask {
        include!("handle_mask.rs");
    }

    mod net_scope {
        include!("net_scope.rs");
    }

    mod chunks {
        include!("chunks.rs");
    }

    mod window {
        include!("window.rs");
    }

    mod sweeps {
        include!("sweeps.rs");
    }

    mod made {
        include!("made.rs");
    }
    mod layout_doc {
        include!("layout_doc.rs");
    }


    mod file_label {
        include!("file_label.rs");
    }



    #[test]
    fn a_domain_is_charged_for_its_capability_table_once_when_it_claims_it() {
        use crate::cap_store::{kmem_fake, KMEM_CAP_TABLE};
        let _g = guard();
        kmem_fake::install();
        let a = fresh_task();
        let key = cap_store::domain_key_of(a.tid);
        assert_eq!(kmem_fake::used(key, KMEM_CAP_TABLE), 0, "nothing is charged before the table is used");
        let _c1: Cap<Port> = cap_store::grant(a.tid, CapPerms::RW_DELEGATE, 1).unwrap();
        let _c2: Cap<Port> = cap_store::grant(a.tid, CapPerms::RW_DELEGATE, 2).unwrap();
        assert_eq!(
            kmem_fake::used(key, KMEM_CAP_TABLE),
            kmem_fake::TABLE_BYTES,
            "one table, charged once however many capabilities it holds",
        );
        kmem_fake::forget(key);
    }

    /// Canary: drop the `ty::DOMAIN` arm of `objref::layout`; the sweep revokes nothing.
    #[test]
    fn domain_wrap_revokes_every_table() {
        use crate::cap::objref::{self, DOMAIN};
        use crate::cap::{targets::Domain, ty};
        let _g = wguard();
        let (a, b) = (wtask(WARRANT_SLOT0), wtask(WARRANT_SLOT0 + 1));
        let last = DOMAIN.pack(5, DOMAIN.gen_max());
        let beside = DOMAIN.pack(6, 1);
        let mine: Cap<Domain> = cap_store::grant(a.tid, CapPerms::RW, last).unwrap();
        let theirs: Cap<Domain> = cap_store::grant(b.tid, CapPerms::READ, last).unwrap();
        let other: Cap<Domain> = cap_store::grant(a.tid, CapPerms::RW, beside).unwrap();
        let port: Cap<Port> = cap_store::grant(a.tid, CapPerms::RW, 5).unwrap();
        assert_eq!(objref::sweep_index(ty::DOMAIN, 5), 2, "one handle per table at the wrapped slot");
        assert_eq!(cap_store::get(a.tid, mine, CapPerms::READ), Err(CapError::Stale));
        assert_eq!(cap_store::get(b.tid, theirs, CapPerms::READ), Err(CapError::Stale), "another table");
        assert_eq!(cap_store::read_table(a.tid, |t| t.lookup(ty::DOMAIN, 5)).flatten(), None, "nothing resolves at the slot");
        assert_eq!(cap_store::get(a.tid, other, CapPerms::READ), Ok(beside), "another slot");
        assert_eq!(cap_store::get(a.tid, port, CapPerms::READ), Ok(5), "another kind");
        assert_eq!(objref::sweep_index(ty::DOMAIN, 5), 0, "a second pass");
    }

    /// A device that leaves takes the capabilities of its slot with it, whatever their generation, and no other slot's; a table
    /// answers for the whole handle, not for the slot. Mutation: drop the `ty::MMIO` arm of `objref::layout`.
    #[test]
    fn device_sweep_takes_every_generation() {
        use crate::cap::objref::{self, MMIO};
        use crate::cap::{targets::Mmio, ty};
        let _g = wguard();
        let a = wtask(WARRANT_SLOT0);
        let grant = |r| -> Cap<Mmio> { cap_store::grant(a.tid, CapPerms::RW, r).unwrap() };
        let (old, new, beside) = (grant(MMIO.pack(5, 1)), grant(MMIO.pack(5, 2)), grant(MMIO.pack(6, 1)));
        let named = |r| cap_store::read_table(a.tid, |t| t.lookup(ty::MMIO, r)).flatten();
        assert_eq!((named(MMIO.pack(5, 2)), named(5)), (Some(new.raw()), None));
        assert_eq!(objref::sweep_index(ty::MMIO, 5), 2);
        for gone in [old, new] {
            assert_eq!(cap_store::get(a.tid, gone, CapPerms::READ), Err(CapError::Stale));
        }
        assert_eq!(cap_store::get(a.tid, beside, CapPerms::READ), Ok(MMIO.pack(6, 1)));
    }

    /// Canary: drop `holds` from `objref::idx`; the directory at tree 5 goes with descriptor 5.
    #[test]
    fn file_sweep_spares_directories() {
        use crate::cap::objref::{self, FILE};
        use crate::cap::{targets::File, ty};
        let _g = wguard();
        let (a, b) = (wtask(WARRANT_SLOT0), wtask(WARRANT_SLOT0 + 1));
        let tree = crate::file_cap::TREE_RESOURCE_BASE + 5;
        let old: Cap<File> = cap_store::grant(a.tid, CapPerms::RW, FILE.pack(5, 1)).unwrap();
        let last: Cap<File> = cap_store::grant(b.tid, CapPerms::READ, FILE.pack(5, FILE.gen_max())).unwrap();
        let beside: Cap<File> = cap_store::grant(a.tid, CapPerms::RW, FILE.pack(6, 1)).unwrap();
        let dir: Cap<File> = cap_store::grant(a.tid, CapPerms::READ, tree).unwrap();
        assert_eq!(objref::sweep_index(ty::FILE, 5), 2, "every reference to the descriptor, whatever its incarnation");
        assert_eq!(cap_store::get(a.tid, old, CapPerms::READ), Err(CapError::Stale));
        assert_eq!(cap_store::get(b.tid, last, CapPerms::READ), Err(CapError::Stale));
        assert_eq!(cap_store::get(a.tid, beside, CapPerms::READ), Ok(FILE.pack(6, 1)));
        assert_eq!(cap_store::get(a.tid, dir, CapPerms::READ), Ok(tree), "a directory is no descriptor");
    }

    #[test]
    fn a_domain_whose_kernel_memory_limit_cannot_hold_a_table_gets_no_capabilities() {
        use crate::cap_store::{kmem_fake, KMEM_CAP_TABLE};
        let _g = guard();
        kmem_fake::install();
        let a = fresh_task();
        let key = cap_store::domain_key_of(a.tid);
        kmem_fake::set_limit(key, kmem_fake::TABLE_BYTES - 1);
        assert!(cap_store::grant::<Port>(a.tid, CapPerms::RW_DELEGATE, 1).is_none(), "refused at the claim");
        assert_eq!(cap_store::occupied(a.tid), 0);
        assert_eq!(kmem_fake::used(key, KMEM_CAP_TABLE), 0, "a refusal charges nothing");
        kmem_fake::set_limit(key, kmem_fake::TABLE_BYTES);
        assert!(cap_store::grant::<Port>(a.tid, CapPerms::RW_DELEGATE, 1).is_some(), "room for exactly the table");
        assert_eq!(kmem_fake::used(key, KMEM_CAP_TABLE), kmem_fake::TABLE_BYTES);
        kmem_fake::forget(key);
    }

    #[test]
    fn a_move_installs_in_the_receiver_and_leaves_the_sender_holding_nothing() {
        let _g = guard();
        let a = fresh_task();
        let b = fresh_task();
        let src: Cap<Port> = cap_store::grant(a.tid, CapPerms::RW_DELEGATE, 7).unwrap();
        assert_eq!(cap_store::occupied(a.tid), 1);

        let moved = cap_store::move_cap(a.tid, b.tid, src.raw(), Some(CapPerms::RW))
            .expect("the move is allowed");


        assert_eq!(cap_store::occupied(a.tid), 0, "the sender still holds it — this is a COPY");
        assert_eq!(cap_store::occupied(b.tid), 1);
        assert_eq!(
            cap_store::get(a.tid, src, CapPerms::READ),
            Err(CapError::Stale),
            "the sender's old handle still resolves after the move",
        );

        let recv: Cap<Port> = Cap::from_raw(moved);
        assert_eq!(cap_store::get(b.tid, recv, CapPerms::RW), Ok(7));
    }

    #[test]
    fn a_move_may_lower_rights_but_never_raise_them() {
        let _g = guard();
        let a = fresh_task();
        let b = fresh_task();
        let src: Cap<Port> = cap_store::grant(a.tid, CapPerms::READ.union(CapPerms::DELEGATE), 3).unwrap();

        // `TRANSFER` is held, so this is the rights check.
        assert_eq!(
            cap_store::move_cap(a.tid, b.tid, src.raw(), Some(CapPerms::RW)),
            Err(CapError::MissingPerms),
        );
        assert_eq!(cap_store::occupied(a.tid), 1, "a refused move still took the capability");
        assert_eq!(cap_store::occupied(b.tid), 0, "a refused move still installed one");


        let c = fresh_task();
        let src2: Cap<Port> = cap_store::grant(a.tid, CapPerms::RW_DELEGATE, 4).unwrap();
        let moved = cap_store::move_cap(a.tid, c.tid, src2.raw(), Some(CapPerms::READ)).unwrap();
        let recv: Cap<Port> = Cap::from_raw(moved);
        assert_eq!(cap_store::get(c.tid, recv, CapPerms::READ), Ok(4));
        assert_eq!(
            cap_store::get(c.tid, recv, CapPerms::WRITE),
            Err(CapError::MissingPerms),
            "WRITE survived a move that asked for READ",
        );
    }

    #[test]
    fn a_move_with_no_rights_argument_keeps_exactly_what_the_sender_held() {
        let _g = guard();
        // `None` is the syscall path: it has not read the sender's slot.
        let a = fresh_task();
        let b = fresh_task();
        let src: Cap<Port> =
            cap_store::grant(a.tid, CapPerms::READ.union(CapPerms::DELEGATE), 21).unwrap();

        let moved = cap_store::move_cap(a.tid, b.tid, src.raw(), None).unwrap();
        let recv: Cap<Port> = Cap::from_raw(moved);
        assert_eq!(cap_store::get(b.tid, recv, CapPerms::READ), Ok(21));
        assert_eq!(
            cap_store::get(b.tid, recv, CapPerms::WRITE),
            Err(CapError::MissingPerms),
            "a kept move handed over WRITE the sender never had",
        );
    }

    #[test]
    fn a_move_to_the_same_task_does_not_deadlock_and_still_validates() {
        let _g = guard();
        // Both TIDs are one slot. Locking both tables takes one non-reentrant spinlock twice, and the test hangs.
        let a = fresh_task();
        let src: Cap<Port> = cap_store::grant(a.tid, CapPerms::RW, 9).unwrap();

        let same = cap_store::move_cap(a.tid, a.tid, src.raw(), Some(CapPerms::RW)).unwrap();
        assert_eq!(same, src.raw(), "a self-move churned the handle");
        assert_eq!(cap_store::occupied(a.tid), 1, "a self-move lost the capability");


        cap_store::revoke(a.tid, src);
        assert_eq!(
            cap_store::move_cap(a.tid, a.tid, src.raw(), Some(CapPerms::RW)),
            Err(CapError::Stale),
        );
        let src2: Cap<Port> = cap_store::grant(a.tid, CapPerms::READ, 10).unwrap();
        assert_eq!(
            cap_store::move_cap(a.tid, a.tid, src2.raw(), Some(CapPerms::RW)),
            Err(CapError::MissingPerms),
        );
    }

    #[test]
    fn a_move_with_a_stale_handle_is_refused_and_moves_nothing() {
        let _g = guard();
        let a = fresh_task();
        let b = fresh_task();
        let src: Cap<Port> = cap_store::grant(a.tid, CapPerms::RW, 5).unwrap();
        cap_store::revoke(a.tid, src);

        assert_eq!(
            cap_store::move_cap(a.tid, b.tid, src.raw(), Some(CapPerms::RW)),
            Err(CapError::Stale),
        );
        assert_eq!(cap_store::occupied(b.tid), 0, "a stale handle installed something");
    }

    #[test]
    fn a_move_into_a_full_table_refuses_and_the_sender_keeps_it() {
        let _g = guard();
        let a = fresh_task();
        let b = fresh_task();
        let src: Cap<Port> = cap_store::grant(a.tid, CapPerms::RW_DELEGATE, 11).unwrap();


        let mut filled = 0;
        while cap_store::grant::<Port>(b.tid, CapPerms::READ, 1).is_some() {
            filled += 1;
            assert!(filled <= crate::cap::MAX_CAPS_PER_TASK, "the table never filled");
        }

        assert_eq!(
            cap_store::move_cap(a.tid, b.tid, src.raw(), Some(CapPerms::RW)),
            Err(CapError::NoSpace),
        );
        // No half-moved state. The sender still holds it.
        assert_eq!(cap_store::get(a.tid, src, CapPerms::RW), Ok(11),
                   "the sender lost the capability to a move that failed");
    }

    /// `DUP` is the right to copy, not to give away. A self-move is not a transfer.
    #[test]
    fn a_capability_without_transfer_cannot_be_moved_to_another_task() {
        let _g = guard();
        let a = fresh_task();
        let b = fresh_task();
        let src: Cap<Port> = cap_store::grant(a.tid, CapPerms::RW, 13).unwrap();

        assert_eq!(
            cap_store::move_cap(a.tid, b.tid, src.raw(), None),
            Err(CapError::MissingPerms),
            "no TRANSFER, keep rights"
        );
        assert_eq!(
            cap_store::move_cap(a.tid, b.tid, src.raw(), Some(CapPerms::READ)),
            Err(CapError::MissingPerms),
            "no TRANSFER, even asking for fewer rights"
        );
        assert_eq!(cap_store::occupied(a.tid), 1, "the refused move still took the capability");
        assert_eq!(cap_store::occupied(b.tid), 0, "the refused move still installed one");
        assert_eq!(cap_store::get(a.tid, src, CapPerms::RW), Ok(13), "the sender's capability survives");


        let dup_only: Cap<Port> = cap_store::grant(a.tid, CapPerms::RW.union(CapPerms::DUP), 16).unwrap();
        assert_eq!(
            cap_store::move_cap(a.tid, b.tid, dup_only.raw(), None),
            Err(CapError::MissingPerms),
            "DUP without TRANSFER"
        );


        let xfer_only: Cap<Port> = cap_store::grant(a.tid, CapPerms::RW.union(CapPerms::TRANSFER), 17).unwrap();
        assert!(cap_store::move_cap(a.tid, b.tid, xfer_only.raw(), None).is_ok(), "TRANSFER held: the move succeeds");


        let src2: Cap<Port> = cap_store::grant(a.tid, CapPerms::RW_DELEGATE, 14).unwrap();
        assert!(cap_store::move_cap(a.tid, b.tid, src2.raw(), None).is_ok(), "TRANSFER held: the move succeeds");
    }

    /// Canary: the old sweep (no `SWEEPING` mark), or no source re-check in `fork_copy`; a copy survives the wrap.
    #[test]
    fn a_capability_moved_behind_a_wrap_sweep_does_not_survive_it() {
        use crate::cap::{objref::PORT, ty};
        let _g = guard();
        let (a, b) = (fresh_task(), fresh_task());
        let wrapped = PORT.pack(3, PORT.gen_max());
        let beside = PORT.pack(4, 1);
        let _made: Cap<Port> = cap_store::grant(a.tid, CapPerms::RW, beside).unwrap();
        let moved: Cap<Port> = cap_store::grant(b.tid, CapPerms::RW_DELEGATE, wrapped).unwrap();
        let sent: Cap<Port> = cap_store::grant(b.tid, CapPerms::RW_DELEGATE, wrapped).unwrap();
        let forked: Cap<Port> = cap_store::grant(b.tid, CapPerms::RW_DELEGATE, wrapped).unwrap();
        let live: Cap<Port> = cap_store::grant(b.tid, CapPerms::RW_DELEGATE, beside).unwrap();
        let swept_first = cap_store::table_slot(a.tid).unwrap();
        assert!(swept_first < cap_store::table_slot(b.tid).unwrap(), "the sweep reaches the receiver first");
        let mut during = None;
        cap_store::revoke_index_between(ty::PORT, 3, |i| {
            if i == swept_first {
                let mut out = [azos_abi::cap::CAP_NULL; 1];
                during = Some((
                    cap_store::move_cap(b.tid, a.tid, moved.raw(), None),
                    cap_store::move_caps(b.tid, a.tid, &[CapXfer::new(sent.raw(), false)], true, &mut out),
                    cap_store::move_cap(b.tid, a.tid, live.raw(), None),
                    cap_store::grant_like(b.tid, forked.raw(), a.tid, wrapped),
                ));
            }
        });
        let at_wrapped = |tid| cap_store::read_table(tid, |t| t.lookup(ty::PORT, 3)).flatten();
        assert_eq!(at_wrapped(a.tid), None, "a capability landed in a table the sweep had passed");
        assert_eq!(at_wrapped(b.tid), None);
        let (mv, msg, other, fork) = during.expect("the sweep visited the receiver");
        assert_eq!(mv, Err(CapError::Stale), "a move of a swept index");
        assert_eq!(msg, Err(CapError::Stale), "an IPC message move of a swept index");
        assert_eq!(fork, None, "a fork copy of a swept index");
        let other = Cap::<Port>::from_raw(other.expect("another index moves during the sweep"));
        assert_eq!(cap_store::get(a.tid, other, CapPerms::READ), Ok(beside));

        let forked: Cap<Port> = cap_store::grant(b.tid, CapPerms::RW_DELEGATE, wrapped).unwrap();
        let copy = cap_store::fork_copy(b.tid, forked.raw(), a.tid, wrapped, cap_store::ForkAt::FreeSlot, || {
            cap_store::revoke_index_in_every_table(ty::PORT, 3);
        });
        assert_eq!(at_wrapped(a.tid), None, "a fork copy read before a whole sweep landed after it");
        assert_eq!(copy, Err(CapError::Stale));
    }

    /// A fork placeholder is not installed at an index a wrap sweep is walking: a table the sweep already
    /// passed would keep a capability to the object that takes the index next. Another index installs.
    /// Canary `install-at-swept-canary`: the placeholder lands behind the sweep.
    #[test]
    fn fork_placeholder_survives_wrap_sweep() {
        use crate::cap::{objref::PORT, ty, Warrant};
        use azos_abi::cap::CapHandle;
        let _g = guard();
        let (a, b) = (fresh_task(), fresh_task());
        let wrapped = PORT.pack(3, PORT.gen_max());
        let beside = PORT.pack(4, 1);
        let _made: Cap<Port> = cap_store::grant(a.tid, CapPerms::RW, beside).unwrap();
        let swept_first = cap_store::table_slot(a.tid).unwrap();
        let at = CapHandle::pack_checked(ty::PORT, 1, 7).expect("handle fields fit");
        let next_to = CapHandle::pack_checked(ty::PORT, 1, 8).expect("handle fields fit");
        let mut during = None;
        cap_store::revoke_index_between(ty::PORT, 3, |i| {
            if i == swept_first {
                during = Some((
                    cap_store::with_table(b.tid, |t| t.install_at(at, CapPerms::RW, wrapped, &Warrant::ROOT)),
                    cap_store::with_table(b.tid, |t| t.install_at(next_to, CapPerms::RW, beside, &Warrant::ROOT)),
                ));
            }
        });
        let (swept, other) = during.expect("the sweep visited the first table");
        assert_eq!(swept, Some(false), "a placeholder for a swept index");
        assert_eq!(other, Some(true), "a placeholder for another index");
        let at_wrapped = cap_store::read_table(b.tid, |t| t.lookup(ty::PORT, 3)).flatten();
        assert_eq!(at_wrapped, None, "nothing landed behind the sweep");
        assert_eq!(cap_store::with_table(b.tid, |t| t.install_at(at, CapPerms::RW, wrapped, &Warrant::ROOT)), Some(true), "after the sweep it installs");
    }



    use crate::cap::targets::Endpoint;
    use crate::cap::CapExt;
    use crate::cap_store::CapXfer;
    use azos_abi::cap::CapHandle;

    fn badge_of(tid: u32, h: CapHandle) -> Option<u32> {
        cap_store::with_table(tid, |t| t.ext_of(h).map(|e| e.badge)).flatten()
    }

    // REQ-002
    #[test]
    fn revoking_a_capability_revokes_what_was_derived_from_it_and_keeps_it() {
        let _g = guard();
        host_needs!(crate::cap::SLOT_EXT, "CONFIG_CAP_SLOT_EXT=y");
        let srv = fresh_task();
        let cli = fresh_task();
        let ep: Cap<Endpoint> = cap_store::grant(srv.tid, CapPerms::RW_DELEGATE, 3).unwrap();
        let kept = cap_store::mint_badged(srv.tid, ep.raw(), 0xA, CapPerms::WRITE).unwrap();
        let lent = cap_store::mint_badged(srv.tid, ep.raw(), 0xB, CapPerms::RW_DELEGATE).unwrap();
        let moved = cap_store::move_cap(srv.tid, cli.tid, lent, None).unwrap();
        assert!(cap_store::get::<Endpoint>(cli.tid, Cap::from_raw(moved), CapPerms::WRITE).is_ok());

        let fresh = cap_store::revoke_derived(srv.tid, ep.raw()).expect("the capability is held");
        assert_ne!(fresh, ep.raw(), "the old handle value is retired");
        assert!(cap_store::get::<Endpoint>(srv.tid, Cap::from_raw(fresh), CapPerms::RW).is_ok(), "the capability stays");
        let gone = |tid: u32, h: CapHandle, need: CapPerms| {
            matches!(cap_store::get::<Endpoint>(tid, Cap::from_raw(h), need), Err(CapError::Stale | CapError::Revoked))
        };
        assert!(gone(srv.tid, ep.raw(), CapPerms::RW), "the old handle is stale");
        assert!(gone(srv.tid, kept, CapPerms::WRITE), "a copy kept by the holder is revoked");
        assert!(gone(cli.tid, moved, CapPerms::WRITE), "a copy lent to another task is revoked too");
        assert!(matches!(cap_store::revoke_derived(srv.tid, ep.raw()), Err(CapError::Stale | CapError::Revoked)));
    }

    /// `sticky-badge-dropped-canary`: the copy loses the source's bits.
    #[test]
    fn sticky_badge_survives_every_copy() {
        let _g = guard();
        host_needs!(crate::cap::SLOT_EXT, "CONFIG_CAP_SLOT_EXT=y");
        const STICKY: u32 = 1 << 30;
        let srv = fresh_task();
        let ep: Cap<Endpoint> = cap_store::grant_badged_sticky(srv.tid, CapPerms::RW_DELEGATE, 3, STICKY).unwrap();
        let ext = |h: CapHandle| cap_store::with_table(srv.tid, |t| t.ext_of(h)).flatten().unwrap();
        let a = cap_store::mint_badged(srv.tid, ep.raw(), 5, CapPerms::RW_DELEGATE).expect("a sticky source is derived from");
        assert_eq!(ext(a).badge, STICKY | 5);
        let b = cap_store::mint_badged(srv.tid, a, 9, CapPerms::WRITE).expect("and so is its copy");
        assert_eq!(ext(b).badge, STICKY | 9 | 5);
        let plain: Cap<Endpoint> = cap_store::grant_badged(srv.tid, CapPerms::RW_DELEGATE, 4, 7).unwrap();
        assert_eq!(cap_store::mint_badged(srv.tid, plain.raw(), 5, CapPerms::WRITE).err(), Some(CapError::MissingPerms));
    }

    /// A copy lapses at its own deadline, and never later than its source's.
    #[test]
    fn a_derived_copy_carries_the_earlier_of_the_two_deadlines() {
        let _g = guard();
        host_needs!(crate::cap::SLOT_EXT, "CONFIG_CAP_SLOT_EXT=y");
        let srv = fresh_task();
        let ep: Cap<Endpoint> = cap_store::grant(srv.tid, CapPerms::RW_DELEGATE, 3).unwrap();
        let h = cap_store::mint_badged_until(srv.tid, ep.raw(), 0xA, CapPerms::WRITE, 5_000).unwrap();
        let w = cap_store::with_table(srv.tid, |t| t.warrant_of(h)).flatten().unwrap();
        assert_eq!(w.expiry_ns, 5_000);
    }

    #[test]
    fn a_badged_endpoint_cap_keeps_its_badge_across_a_move() {
        let _g = guard();
        let srv = fresh_task();
        let cli = fresh_task();
        let ep: Cap<Endpoint> = cap_store::grant(srv.tid, CapPerms::RW_DELEGATE, 3).unwrap();
        assert_eq!(badge_of(srv.tid, ep.raw()), Some(0), "a granted capability is unbadged");
        if !crate::cap::SLOT_EXT {
            // `CAP_SLOT_EXT=n`: one-word slots, nothing is badged.
            let r = cap_store::mint_badged(srv.tid, ep.raw(), 0xC11E, CapPerms::RW_DELEGATE);
            assert_eq!(r, Err(CapError::MissingPerms));
            assert_eq!(cap_store::with_table(srv.tid, |t| t.ext_of(ep.raw())).flatten(), Some(CapExt::NONE));
            return;
        }
        let b = cap_store::mint_badged(srv.tid, ep.raw(), 0xC11E, CapPerms::RW_DELEGATE).unwrap();
        assert_eq!(badge_of(srv.tid, b), Some(0xC11E));
        let w = cap_store::with_table(srv.tid, |t| t.warrant_of(b)).flatten().unwrap();
        assert_eq!(
            w.parent,
            azos_decision::warrant_ref(azos_sched::task_domain(srv.slot), u16::try_from(ep.raw().slot()).expect("receipt slot fits"), u16::try_from(ep.raw().generation()).expect("receipt generation fits")),
            "the copy links to its parent slot"
        );
        assert_eq!(w.depth, 1);
        // A badge of 0 is no badge. Rights never grow.
        let again = cap_store::mint_badged(srv.tid, b, 9, CapPerms::RW_DELEGATE);
        assert_eq!(again, Err(CapError::MissingPerms));
        let zero = cap_store::mint_badged(srv.tid, ep.raw(), 0, CapPerms::RW_DELEGATE);
        assert_eq!(zero, Err(CapError::MissingPerms));
        let ch: Cap<Port> = cap_store::grant(srv.tid, CapPerms::RW_DELEGATE, 1).unwrap();
        let wrong = cap_store::mint_badged(srv.tid, ch.raw(), 5, CapPerms::RW_DELEGATE);
        assert_eq!(wrong, Err(CapError::WrongKind));
        let moved = cap_store::move_cap(srv.tid, cli.tid, b, None).unwrap();
        assert_eq!(badge_of(cli.tid, moved), Some(0xC11E), "the badge is the client's identity");
        let ext = cap_store::with_table(cli.tid, |t| t.ext_of(moved)).flatten().unwrap();
        assert_eq!(ext, CapExt { badge: 0xC11E, ..CapExt::NONE });
        let w2 = cap_store::with_table(cli.tid, |t| t.warrant_of(moved)).flatten().unwrap();
        assert_eq!(w2.parent, w.parent, "a move keeps the capability's place in the tree");
        assert_eq!(badge_of(srv.tid, b), None, "stale in the sender");
    }

    /// `canary_install_keeps_ext`: the store is skipped and the previous owner's badge shows through.
    #[test]
    fn a_fork_install_never_inherits_a_stale_badge() {
        let _g = guard();
        host_needs!(crate::cap::SLOT_EXT, "CONFIG_CAP_SLOT_EXT=y");
        let badge_after_reuse = || {
            let t = crate::cap::CapTable::empty();
            let ep = t.grant_raw(crate::cap::ty::ENDPOINT, CapPerms::RW_DELEGATE, 3).unwrap();
            let b = t.mint_badged(0x10001, ep, 0xBAD6E, CapPerms::RW_DELEGATE).unwrap();
            assert_eq!(t.ext_of(b).map(|e| e.badge), Some(0xBAD6E));
            // A fork child's claim wipes the table. The child gets the parent's handle at the same slot.
            t.clear_all();
            assert!(t.install_at(b, CapPerms::RW_DELEGATE, 3, &crate::cap::Warrant::ROOT));
            t.ext_of(b).map(|e| e.badge)
        };
        assert_eq!(badge_after_reuse(), Some(0), "a fork child reads a previous owner's badge");
        // Without the store the stale badge shows through. The canary bites.
        crate::cap::canary_install_keeps_ext(true);
        let stale = badge_after_reuse();
        crate::cap::canary_install_keeps_ext(false);
        assert_eq!(stale, Some(0xBAD6E), "the canary did not discriminate");
    }

    #[test]
    fn a_message_transfer_lands_every_capability_or_none() {
        let _g = guard();
        let a = fresh_task();
        let b = fresh_task();
        let c0: Cap<Port> = cap_store::grant(a.tid, CapPerms::RW_DELEGATE, 10).unwrap();
        let c1: Cap<Port> = cap_store::grant(a.tid, CapPerms::RW_DELEGATE, 11).unwrap();
        let c2: Cap<Port> = cap_store::grant(a.tid, CapPerms::RW_DELEGATE, 12).unwrap();
        let mv = |h: CapHandle| CapXfer::new(h, false);
        let mut out = [azos_abi::cap::CAP_NULL; 4];

        let nodup: Cap<Port> = cap_store::grant(a.tid, CapPerms::RW, 13).unwrap();
        let xs = [mv(c0.raw()), mv(c1.raw()), mv(nodup.raw())];
        assert_eq!(cap_store::move_caps(a.tid, b.tid, &xs, true, &mut out), Err(CapError::MissingPerms));
        assert_eq!((cap_store::occupied(a.tid), cap_store::occupied(b.tid)), (4, 0));

        let xs = [mv(c0.raw()), mv(c0.raw())];
        assert_eq!(cap_store::move_caps(a.tid, b.tid, &xs, true, &mut out), Err(CapError::MissingPerms));

        let xs = [mv(c0.raw()), CapXfer { rights: Some(CapPerms::READ), ..CapXfer::new(c1.raw(), true) }, mv(c2.raw())];
        assert_eq!(cap_store::move_caps(a.tid, b.tid, &xs, false, &mut out), Ok(3));
        assert_eq!(cap_store::occupied(b.tid), 3);
        assert_eq!(cap_store::get(a.tid, c0, CapPerms::READ), Err(CapError::Stale), "moved");
        assert_eq!(cap_store::get(a.tid, c1, CapPerms::READ), Ok(11), "duplicated: still held");
        let r1: Cap<Port> = Cap::from_raw(out[1]);
        assert_eq!(cap_store::get(b.tid, r1, CapPerms::WRITE), Err(CapError::MissingPerms), "attenuated");
        assert_eq!(cap_store::get(b.tid, r1, CapPerms::READ), Ok(11));
        // Consuming `c1` would revoke the copy `b` holds. That is the warrant rule.
        let c3: Cap<Port> = cap_store::grant(a.tid, CapPerms::RW_DELEGATE, 15).unwrap();
        let xs = [mv(c3.raw()), mv(nodup.raw())];
        assert_eq!(cap_store::move_caps(a.tid, b.tid, &xs, false, &mut out), Err(CapError::MissingPerms));
        assert_eq!(cap_store::get(a.tid, c3, CapPerms::READ), Err(CapError::Stale), "consumed");
        assert_eq!(cap_store::occupied(b.tid), 3, "and nothing landed");
    }

    #[test]
    fn a_message_needs_room_for_every_capability_before_any_moves() {
        let _g = guard();
        let a = fresh_task();
        let b = fresh_task();
        let c0: Cap<Port> = cap_store::grant(a.tid, CapPerms::RW_DELEGATE, 20).unwrap();
        let c1: Cap<Port> = cap_store::grant(a.tid, CapPerms::RW_DELEGATE, 21).unwrap();

        let free = cap_store::with_table(b.tid, |t| t.free_slots()).unwrap();
        for i in 0..free - 1 {
            let _: Cap<Port> = cap_store::grant(b.tid, CapPerms::RW, 1000 + i as u32).unwrap();
        }
        let xs = [CapXfer::new(c0.raw(), false), CapXfer::new(c1.raw(), false)];
        let mut out = [azos_abi::cap::CAP_NULL; 2];
        assert_eq!(cap_store::move_caps(a.tid, b.tid, &xs, true, &mut out), Err(CapError::NoSpace));
        assert_eq!(cap_store::get(a.tid, c0, CapPerms::READ), Ok(20), "N-1 free: nothing moved");
        assert_eq!(cap_store::get(a.tid, c1, CapPerms::READ), Ok(21));
    }

    /// `file-message-transfer-canary`: the check passes everything. A descriptor goes only to a receiver that took files, and never as a copy.
    #[test]
    fn a_message_may_not_carry_a_file_descriptor_capability() {
        use crate::cap::targets::File;
        let _g = guard();
        let a = fresh_task();
        let file: Cap<File> = cap_store::grant(a.tid, CapPerms::RW_DELEGATE, 3).unwrap();
        let port: Cap<Port> = cap_store::grant(a.tid, CapPerms::RW_DELEGATE, 80).unwrap();
        let mv = |h: CapHandle| CapXfer::new(h, false);
        assert_eq!(cap_store::check_message_caps(a.tid, &[mv(port.raw())], false), Ok(()));
        assert_eq!(cap_store::check_message_caps(a.tid, &[mv(port.raw()), mv(file.raw())], false), Err(CapError::MissingPerms));
        assert_eq!(cap_store::check_message_caps(a.tid, &[mv(port.raw()), mv(file.raw())], true), Ok(()), "a receiver that took files");
        assert_eq!(cap_store::check_message_caps(a.tid, &[CapXfer::new(file.raw(), true)], true), Err(CapError::MissingPerms));
        let sock: Cap<crate::cap::targets::Socket> = cap_store::grant(a.tid, CapPerms::RW_DELEGATE, 4).unwrap();
        assert_eq!(cap_store::check_message_caps(a.tid, &[mv(sock.raw())], false), Ok(()), "a socket's move re-stamps its owner");
        let tree: Cap<File> = cap_store::grant(a.tid, CapPerms::RW_DELEGATE, crate::file_cap::TREE_RESOURCE_BASE).unwrap();
        assert_eq!(cap_store::check_message_caps(a.tid, &[mv(tree.raw())], false), Ok(()), "a directory tree names no descriptor");
        assert_eq!(cap_store::get(a.tid, file, CapPerms::READ), Ok(3), "nothing was consumed");
    }

    /// `socket-dup-message-canary`: the copy passes. A socket has one owner.
    #[test]
    fn a_socket_copy_is_refused() {
        let _g = wguard();
        let a = wtask(44);
        let sock: Cap<crate::cap::targets::Socket> = cap_store::grant(a.tid, CapPerms::RW_DELEGATE, 4).unwrap();
        let port: Cap<Port> = cap_store::grant(a.tid, CapPerms::RW_DELEGATE, 80).unwrap();
        let copy = CapXfer::new(sock.raw(), true);
        assert_eq!(cap_store::check_message_caps(a.tid, &[CapXfer::new(sock.raw(), false)], false), Ok(()));
        assert_eq!(cap_store::check_message_caps(a.tid, &[copy], false), Err(CapError::MissingPerms), "a socket was copied");
        assert_eq!(cap_store::check_message_caps(a.tid, &[CapXfer::new(port.raw(), true), copy], false), Err(CapError::MissingPerms));
        assert_eq!(cap_store::get(a.tid, sock, CapPerms::READ), Ok(4), "nothing was consumed");
    }

    /// `move-without-transfer-canary`: the move lands.
    #[test]
    fn a_socket_without_transfer_stays() {
        let _g = wguard();
        let (a, b) = (wtask(44), wtask(45));
        let copy: Cap<crate::cap::targets::Socket> = cap_store::grant(a.tid, CapPerms::RW.union(CapPerms::DUP), 5).unwrap();
        let mut out = [azos_abi::cap::CAP_NULL; 1];
        let x = [CapXfer::new(copy.raw(), false)];
        assert_eq!(cap_store::move_caps(a.tid, b.tid, &x, true, &mut out), Err(CapError::MissingPerms), "moved without TRANSFER");
        assert_eq!(cap_store::occupied(b.tid), 0, "the receiver got one");
        assert_eq!(cap_store::get(a.tid, copy, CapPerms::READ), Ok(5), "the sender lost it");
    }

    /// `socket-refusal-consumes-canary`: the socket's handle goes. The socket stays open while a handle names it.
    #[test]
    fn refused_socket_move_keeps_it() {
        let _g = wguard();
        let (a, b) = (wtask(44), wtask(45));
        let sock: Cap<crate::cap::targets::Socket> = cap_store::grant(a.tid, CapPerms::RW, 6).unwrap();
        let port: Cap<Port> = cap_store::grant(a.tid, CapPerms::RW_DELEGATE, 81).unwrap();
        let xs = [CapXfer::new(port.raw(), false), CapXfer::new(sock.raw(), false)];
        let mut out = [azos_abi::cap::CAP_NULL; 2];
        assert_eq!(cap_store::move_caps(a.tid, b.tid, &xs, false, &mut out), Err(CapError::MissingPerms));
        assert_eq!(cap_store::get(a.tid, sock, CapPerms::READ), Ok(6), "the refusal consumed the socket's handle");
        assert!(cap_store::get(a.tid, port, CapPerms::READ).is_err(), "the port was not consumed");
        assert_eq!(cap_store::occupied(b.tid), 0);
    }

    static CLAIMS: Mutex<Vec<(u32, cap_store::MoveClaim)>> = Mutex::new(Vec::new());
    fn claim_first_refuse_second(
        _kind: crate::cap::CapType,
        resource: u32,
        _from: u32,
        _to: u32,
        c: cap_store::MoveClaim,
    ) -> Result<bool, CapError> {
        CLAIMS.lock().unwrap_or_else(|e| e.into_inner()).push((resource, c));
        match (resource, c) {
            (2, cap_store::MoveClaim::Task) => Err(CapError::NoSpace),
            _ => Ok(true),
        }
    }


    #[test]
    fn refused_claim_releases_the_rest() {
        let _g = wguard();
        let (a, b) = (wtask(44), wtask(45));
        CLAIMS.lock().unwrap_or_else(|e| e.into_inner()).clear();
        cap_store::set_move_claim_hook(claim_first_refuse_second);
        let one: Cap<Port> = cap_store::grant(a.tid, CapPerms::RW_DELEGATE, 1).unwrap();
        let two: Cap<Port> = cap_store::grant(a.tid, CapPerms::RW_DELEGATE, 2).unwrap();
        let xs = [CapXfer::new(one.raw(), false), CapXfer::new(two.raw(), false)];
        let mut out = [azos_abi::cap::CAP_NULL; 2];
        let r = cap_store::move_caps(a.tid, b.tid, &xs, false, &mut out);
        cap_store::__clear_move_claim_hook_for_tests();
        assert_eq!(r, Err(CapError::NoSpace));
        let log = CLAIMS.lock().unwrap_or_else(|e| e.into_inner()).clone();
        use cap_store::MoveClaim::{Release, Task};
        assert_eq!(log, vec![(1, Task), (2, Task), (1, Release)]);
        assert_eq!(cap_store::occupied(a.tid), 2, "a receiver's refusal consumed the sender's");
        assert_eq!(cap_store::occupied(b.tid), 0);
    }

    static SWEPT: Mutex<Vec<(u32, u32)>> = Mutex::new(Vec::new());
    fn record_swept(resource: u32, owner: u32, _kept: CapPerms) {
        SWEPT.lock().unwrap_or_else(|e| e.into_inner()).push((resource, owner));
    }

    /// `cap-refusal-consumes-always-canary`: the receiver's refusal consumes as well. A consumed `Cap<Shm>` reaches the swept hook.
    #[test]
    fn a_refusal_the_receiver_causes_leaves_the_senders_move_entries() {
        use crate::cap::targets::Shm;
        let _g = guard();
        let a = fresh_task();
        let b = fresh_task();
        cap_store::set_swept_hook(record_swept);
        SWEPT.lock().unwrap_or_else(|e| e.into_inner()).clear();
        let port: Cap<Port> = cap_store::grant(a.tid, CapPerms::RW_DELEGATE, 70).unwrap();
        let shm: Cap<Shm> = cap_store::grant(a.tid, CapPerms::RW_DELEGATE, 71).unwrap();
        let free = cap_store::with_table(b.tid, |t| t.free_slots()).unwrap();
        for i in 0..free {
            let _: Cap<Port> = cap_store::grant(b.tid, CapPerms::RW, 2000 + i as u32).unwrap();
        }
        let xs = [CapXfer::new(port.raw(), false), CapXfer::new(shm.raw(), false)];
        let mut out = [azos_abi::cap::CAP_NULL; 2];
        assert_eq!(cap_store::move_caps(a.tid, b.tid, &xs, false, &mut out), Err(CapError::NoSpace));
        assert_eq!(cap_store::get(a.tid, port, CapPerms::READ), Ok(70), "the receiver's full table costs the sender nothing");
        assert_eq!(cap_store::get(a.tid, shm, CapPerms::READ), Ok(71));
        assert!(SWEPT.lock().unwrap_or_else(|e| e.into_inner()).is_empty(), "no mapping released: the capability is still held");

        let nodup: Cap<Port> = cap_store::grant(a.tid, CapPerms::RW, 72).unwrap();
        let xs = [CapXfer::new(shm.raw(), false), CapXfer::new(nodup.raw(), false)];
        assert_eq!(cap_store::move_caps(a.tid, b.tid, &xs, false, &mut out), Err(CapError::MissingPerms));
        assert_eq!(cap_store::get(a.tid, shm, CapPerms::READ), Err(CapError::Stale), "consumed");
        let owner = cap_store::domain_key_of(a.tid);
        assert_eq!(*SWEPT.lock().unwrap_or_else(|e| e.into_inner()), vec![(71, owner)], "memobj is told");
        cap_store::__clear_swept_hook_for_tests();
    }

    #[test]
    fn undoing_a_message_destroys_the_dup_copies_and_moves_the_rest_back() {
        let _g = guard();
        let a = fresh_task();
        let b = fresh_task();
        let d: Cap<Port> = cap_store::grant(a.tid, CapPerms::RW_DELEGATE, 30).unwrap();
        let m: Cap<Port> = cap_store::grant(a.tid, CapPerms::RW_DELEGATE, 31).unwrap();
        // Putting it back is the kernel's, so the DUP gate must not refuse it.
        let xs = [
            CapXfer::new(d.raw(), true),
            CapXfer { rights: Some(CapPerms::READ), ..CapXfer::new(m.raw(), false) },
        ];
        let mut got = [azos_abi::cap::CAP_NULL; 2];
        assert_eq!(cap_store::move_caps(a.tid, b.tid, &xs, false, &mut got), Ok(2));
        assert_eq!((cap_store::occupied(a.tid), cap_store::occupied(b.tid)), (1, 2));
        let mut back = [azos_abi::cap::CAP_NULL; 2];
        assert_eq!(cap_store::undo_move_caps(a.tid, b.tid, &xs, &got, &mut back), 0, "every MOVE entry went back");
        assert!(back[0].is_null(), "a DUP entry has no new handle");
        assert_eq!(cap_store::get(a.tid, Cap::<Port>::from_raw(back[1]), CapPerms::READ), Ok(31), "the sender is not told where it is");
        assert_eq!(cap_store::get(a.tid, m, CapPerms::READ), Err(CapError::Stale), "the handle it left under names it again");
        assert_eq!(cap_store::occupied(b.tid), 0, "the holder keeps a capability of a message it never took");
        assert_eq!(cap_store::get(a.tid, d, CapPerms::RW), Ok(30), "the DUP sender lost its own handle");

        assert_eq!(cap_store::occupied(a.tid), 2, "the sender holds a DUP capability twice");
    }

    #[test]
    fn undoing_a_message_to_a_gone_sender_leaves_nothing_in_the_holder() {
        let _g = guard();
        let a = fresh_task();
        let b = fresh_task();
        let m: Cap<Port> = cap_store::grant(a.tid, CapPerms::RW_DELEGATE, 40).unwrap();
        let xs = [CapXfer::new(m.raw(), false)];
        let mut got = [azos_abi::cap::CAP_NULL; 1];
        assert_eq!(cap_store::move_caps(a.tid, b.tid, &xs, false, &mut got), Ok(1));
        shim_kill(a.tid);
        let mut back = [azos_abi::cap::CAP_NULL; 1];
        assert_eq!(cap_store::undo_move_caps(a.tid, b.tid, &xs, &got, &mut back), 1, "the MOVE entry had nowhere to go");
        assert!(back[0].is_null(), "a handle for a capability that is gone");
        assert_eq!(cap_store::occupied(b.tid), 0, "a capability that cannot go back stays with the holder");
    }

    #[test]
    fn a_reused_slot_wipes_the_previous_owners_table() {
        let _g = guard();
        // The `OWNER` wipe-on-claim is the backstop for a path that skips `reset`.
        let a = fresh_task();
        let slot = a.slot;
        let src: Cap<Port> = cap_store::grant(a.tid, CapPerms::RW_DELEGATE, 1).unwrap();
        assert_eq!(cap_store::occupied(a.tid), 1);


        shim_kill(a.tid);
        let heir_tid = NEXT_ID.fetch_add(1, Ordering::SeqCst);
        shim_bind(heir_tid, slot);


        assert_eq!(cap_store::occupied(heir_tid), 0);
        assert_eq!(
            cap_store::get(heir_tid, src, CapPerms::READ),
            Err(CapError::Stale)
        );

        // The claim is the domain's key. A dead TID matches a slot only across the 2^32 wrap.
        shim_kill(a.tid);
    }



    #[test]
    fn a_threads_table_is_its_domains_and_only_the_last_exit_wipes_it() {
        let _g = guard();
        let lead = fresh_task();
        let thread = fresh_task();
        azos_sched::shim_join(thread.tid, lead.tid);

        // One table. A grant by the thread is the leader's.
        let c: Cap<Port> = cap_store::grant(thread.tid, CapPerms::RW_DELEGATE, 7).unwrap();
        assert_eq!(cap_store::occupied(lead.tid), 1, "the thread's grant is in the domain's table");
        assert_eq!(cap_store::get(lead.tid, c, CapPerms::READ), Ok(7), "the leader resolves it");
        let d: Cap<Port> = cap_store::grant(lead.tid, CapPerms::RW, 8).unwrap();
        assert_eq!(cap_store::get(thread.tid, d, CapPerms::READ), Ok(8), "and the thread the leader's");
        assert_eq!(cap_store::table_slot(thread.tid), cap_store::table_slot(lead.tid));


        cap_store::reset(thread.tid);
        assert_eq!(cap_store::occupied(lead.tid), 2, "a thread's exit must not take the domain's table");
        shim_kill(thread.tid);
        cap_store::reset(lead.tid);
        assert_eq!(cap_store::occupied(lead.tid), 0, "the last member's exit wipes it");
        shim_kill(lead.tid);
    }

    /// A kernel task that acts for a process reads its domain, and the process ends: another takes its place in the pool and is
    /// granted a capability before the late caller claims the table, while it waits for the lock to claim it, or before it locks
    /// what it claimed. The late caller gets nothing and the new process keeps what it has. **Canary.** `claim-from-live-canary`:
    /// the claim wipes the live table, or the caller uses it.
    #[test]
    fn late_caller_spares_the_heir() {
        use cap_store::TableStep;
        let _g = guard();
        for step in [TableStep::Named, TableStep::Charged, TableStep::Claimed] {
            let a = fresh_task();
            let _: Cap<Port> = cap_store::grant(a.tid, CapPerms::RW, 1).unwrap();
            let mut heir = None;
            let late = cap_store::with_table_at(
                a.tid,
                |now| {
                    if now == TableStep::Named && step != TableStep::Claimed {
                        // Its table is nobody's, as its last exit leaves it.
                        cap_store::reset(a.tid);
                    }
                    if now == step {
                        shim_kill(a.tid);
                        let tid = NEXT_ID.fetch_add(1, Ordering::SeqCst);
                        shim_bind(tid, a.slot);
                        let cap: Cap<Port> = cap_store::grant(tid, CapPerms::RW, 9).unwrap();
                        heir = Some((tid, cap));
                    }
                },
                |t| t.occupied(),
            );
            assert_eq!(late, None, "{step:?}");
            let (tid, cap) = heir.expect("the window ran");
            assert_eq!(cap_store::get(tid, cap, CapPerms::READ), Ok(9), "{step:?}");
        }
    }

    /// A task of a process that ends is stopped between its look at the owner and its read: the next process of that table is granted
    /// a capability at the same slot and generation, and the late reader, whose old handle names it, gets nothing. Mutant
    /// `late-read-of-the-heir`: the owner is not read again after the read.
    #[test]
    fn late_reader_sees_no_heir() {
        let _g = guard();
        let a = fresh_task();
        let old: Cap<Port> = cap_store::grant(a.tid, CapPerms::RW, 1).unwrap();
        let heir = NEXT_ID.fetch_add(1, Ordering::SeqCst);
        let late = cap_store::read_table(a.tid, |t| {
            cap_store::reset(a.tid);
            shim_kill(a.tid);
            shim_bind(heir, a.slot);
            let cap: Cap<Port> = cap_store::grant(heir, CapPerms::RW, 9).unwrap();
            assert_eq!(cap.raw(), old.raw(), "the heir's first handle is the old one");
            t.get(old, CapPerms::READ)
        });
        assert_eq!(late, None);
        assert_eq!(cap_store::read_table(heir, |t| t.occupied()), Some(1), "the heir keeps what it has");
    }

    /// Objects a move booked to their receiver.
    static BOOKED: Mutex<Vec<u32>> = Mutex::new(Vec::new());

    fn book(entries: &[(crate::cap::CapType, u32)], _from: u32, _to: u32, _asked: bool) -> Result<(), CapError> {
        BOOKED.lock().unwrap_or_else(|e| e.into_inner()).extend(entries.iter().map(|e| e.1));
        Ok(())
    }

    /// **A Domain that closed its table takes nothing more.** Its last task still answers to its TID while it gives back what it held:
    /// a move that comes then is refused before the object is booked, and the sender keeps it. One that came before is wiped with the
    /// table. So is refused who was about to claim the table when it closed.
    ///
    /// **Canary (mutant `closed-table-claimed`).** The table is claimed again, and the object is booked to who gives nothing back.
    #[test]
    fn closed_table_takes_nothing() {
        use cap_store::TableStep;
        let _g = guard();
        let _closes = azos_sched::domain::shim_closes();
        cap_store::set_move_hook(book);
        BOOKED.lock().unwrap_or_else(|e| e.into_inner()).clear();
        let booked = || BOOKED.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let (a, early, late) = (fresh_task(), fresh_task(), fresh_task());
        let send = |to: u32, r: u32| {
            let c: Cap<Port> = cap_store::grant(a.tid, CapPerms::RW_DELEGATE, r).unwrap();
            let mut out = [azos_abi::cap::CAP_NULL; 1];
            (c, cap_store::move_caps(a.tid, to, &[CapXfer::new(c.raw(), false)], true, &mut out))
        };

        let (c, moved) = send(early.tid, 50);
        assert_eq!((moved, cap_store::get(a.tid, c, CapPerms::READ)), (Ok(1), Err(CapError::Stale)));
        cap_store::reset(early.tid);
        assert_eq!(cap_store::occupied_at_slot(early.slot), 0, "what came before the end goes with the table");

        cap_store::reset(late.tid);
        let (c, moved) = send(late.tid, 51);
        assert_eq!(moved, Err(CapError::Stale), "the sender is told");
        assert_eq!(cap_store::get(a.tid, c, CapPerms::READ), Ok(51), "and keeps it");
        assert_eq!(booked(), [50], "nothing is booked to a Domain that gave all back");
        assert_eq!((cap_store::table_of(late.tid), cap_store::occupied_at_slot(late.slot)), (None, 0));

        for step in [TableStep::Named, TableStep::Charged] {
            let t = fresh_task();
            let mut ends = Some(t.tid);
            let got = cap_store::with_table_at(
                t.tid,
                |now| {
                    if now == step {
                        ends.take().into_iter().for_each(cap_store::reset);
                    }
                },
                |_| (),
            );
            assert_eq!((got, cap_store::table_of(t.tid)), (None, None), "{step:?}");
        }
        cap_store::__clear_move_hook_for_tests();
    }

    /// A new domain is no owner to a reader until what the last one left is gone. **Canary.** `claim-owner-first-canary`: the owner is
    /// written before the wipe, and a second caller of the new domain opens the old one's table.
    #[test]
    fn owner_shows_after_the_wipe() {
        use cap_store::TableStep;
        let _g = guard();
        let a = fresh_task();
        let _: Cap<Port> = cap_store::grant(a.tid, CapPerms::RW, 1).unwrap();
        shim_kill(a.tid);
        let heir = NEXT_ID.fetch_add(1, Ordering::SeqCst);
        shim_bind(heir, a.slot);
        let mut seen = None;
        let left = cap_store::with_table_at(
            heir,
            |now| {
                if now == TableStep::Wiping {
                    seen = Some(cap_store::table_of(heir));
                }
            },
            |t| t.occupied(),
        );
        assert_eq!(seen, Some(None), "not the owner while the table is dirty");
        assert_eq!(left, Some(0));
        assert_eq!(cap_store::table_of(heir), Some(a.slot), "the owner after it");
    }

    // No `reset` before the kill. The `OWNER` wipe-on-claim is the backstop the fork grant leans on.
    #[test]
    fn a_re_let_slot_does_not_inherit_a_dead_predecessors_fork_grant() {
        let _g = guard();
        use crate::cap::targets::Endpoint;

        let child = fresh_task();
        let slot = child.slot;
        let inherited: Cap<Endpoint> =
            cap_store::grant(child.tid, CapPerms::WRITE, 0x4242).expect("fresh table has room");
        assert_eq!(cap_store::occupied(child.tid), 1);

        // `try_task_create_affinity` reuses the lowest free index.
        shim_kill(child.tid);
        let heir_tid = NEXT_ID.fetch_add(1, Ordering::SeqCst);
        shim_bind(heir_tid, slot);

        assert_eq!(
            cap_store::occupied(heir_tid), 0,
            "the heir inherited a dead predecessor's fork-granted capability",
        );
        assert_eq!(
            cap_store::get(heir_tid, inherited, CapPerms::WRITE),
            Err(CapError::Stale),
            "the dead child's fork-inherited handle still resolves on the heir's slot",
        );
        shim_kill(heir_tid);
    }



    use crate::cap::{Warrant, WARRANT_DEPTH_MAX, ty};
    use std::sync::atomic::AtomicU64;

    static NOW: AtomicU64 = AtomicU64::new(0);
    static WTID: AtomicU32 = AtomicU32::new(1000);

    fn clock() -> u64 {
        NOW.load(Ordering::SeqCst)
    }

    /// A fresh TID at a used slot is a new domain.
    fn wtask(slot: usize) -> Task {
        assert!((WARRANT_SLOT0..azos_sched::task::MAX_TASKS).contains(&slot), "warrant tests own slots {WARRANT_SLOT0}..");
        crate::cap::set_clock(clock);
        // A Domain key has 16 bits of it.
        let tid = 1000 + WTID.fetch_add(1, Ordering::SeqCst) % 64_000;
        shim_bind(tid, slot);
        Task { tid, slot }
    }

    fn wguard() -> MutexGuard<'static, ()> {
        let g = guard();
        NOW.store(0, Ordering::SeqCst);
        g
    }

    fn key(t: &Task) -> u32 {
        azos_sched::task_domain(t.slot)
    }

    fn ch(h: CapHandle) -> Cap<Port> {
        Cap::from_raw(h)
    }

    fn root(t: &Task, perms: CapPerms, res: u32) -> CapHandle {
        cap_store::grant::<Port>(t.tid, perms, res).unwrap().raw()
    }


    fn root_with(t: &Task, perms: CapPerms, res: u32, w: Warrant) -> CapHandle {
        cap_store::with_table(t.tid, |tb| tb.grant_warranted(ty::PORT, perms, res, CapExt::NONE, w))
            .unwrap()
            .unwrap()
    }

    fn dup_x(from: &Task, to: &Task, x: CapXfer) -> Result<CapHandle, CapError> {
        let mut out = [azos_abi::cap::CAP_NULL; 1];
        cap_store::move_caps(from.tid, to.tid, &[x], true, &mut out).map(|_| out[0])
    }

    fn dup(from: &Task, to: &Task, h: CapHandle) -> Result<CapHandle, CapError> {
        dup_x(from, to, CapXfer::new(h, true))
    }

    fn dup_rights(from: &Task, to: &Task, h: CapHandle, r: CapPerms) -> Result<CapHandle, CapError> {
        dup_x(from, to, CapXfer { rights: Some(r), ..CapXfer::new(h, true) })
    }

    fn warrant(t: &Task, h: CapHandle) -> Warrant {
        cap_store::with_table(t.tid, |tb| tb.warrant_of(h)).flatten().expect("a live warrant")
    }

    fn live(t: &Task, h: CapHandle) -> bool {
        cap_store::get(t.tid, ch(h), CapPerms::NONE).is_ok()
    }

    /// Is `parent` an anchor of `t`'s table: a place its closed capabilities left, past every slot?
    fn anchored(t: &Task, parent: u64) -> bool {
        (parent >> 32) as u32 == key(t) && (parent >> 16) as u16 as usize >= crate::cap::MAX_CAPS_PER_TASK
    }

    fn rref(t: &Task, h: CapHandle) -> u64 {
        azos_decision::warrant_ref(key(t), u16::try_from(h.slot()).expect("receipt slot fits"), u16::try_from(h.generation()).expect("receipt generation fits"))
    }


    #[test]
    fn derive_attenuates_and_records_its_parent() {
        let _g = wguard();
        let (a, b, c) = (wtask(44), wtask(45), wtask(46));
        let r = root(&a, CapPerms::RW_DELEGATE, 5);
        assert_eq!(warrant(&a, r), Warrant::ROOT);
        let b1 = dup_rights(&a, &b, r, CapPerms::READ.union(CapPerms::DELEGATE)).unwrap();
        assert_eq!(cap_store::get(b.tid, ch(b1), CapPerms::WRITE), Err(CapError::MissingPerms), "attenuated");
        assert_eq!(cap_store::get(b.tid, ch(b1), CapPerms::READ), Ok(5));
        let w = warrant(&b, b1);
        assert_eq!((w.parent, w.depth), (rref(&a, r), 1), "a child of the source, one link down");

        let c1 = dup_rights(&b, &c, b1, CapPerms::READ).unwrap();
        let w = warrant(&c, c1);
        assert_eq!((w.parent, w.depth), (rref(&b, b1), 2));
        assert_eq!(cap_store::get(c.tid, ch(c1), CapPerms::WRITE), Err(CapError::MissingPerms));
        // A move keeps the parent.
        let d = wtask(47);
        let c2 = cap_store::move_cap(c.tid, d.tid, dup(&b, &c, b1).unwrap(), None).unwrap();
        assert_eq!(warrant(&d, c2).parent, rref(&b, b1), "a moved copy is still a child of where it came from");
    }


    #[test]
    fn widening_is_refused() {
        let _g = wguard();
        let (a, b) = (wtask(44), wtask(45));
        let r = root_with(&a, CapPerms::RW_DELEGATE, 6, Warrant { expiry_ns: 1000, ..Warrant::ROOT });
        let read = CapPerms::READ.union(CapPerms::DELEGATE);
        let b1 = dup_rights(&a, &b, r, read).unwrap();

        let c = wtask(46);
        assert_eq!(dup_rights(&b, &c, b1, CapPerms::RW), Err(CapError::MissingPerms));
        assert_eq!(cap_store::occupied(c.tid), 0, "a refused derive leaves nothing behind");
        // Never later than the source's deadline.
        let later = dup_x(&a, &b, CapXfer { expiry_ns: 5000, ..CapXfer::new(r, true) }).unwrap();
        assert_eq!(warrant(&b, later).expiry_ns, 1000, "the earlier deadline wins");
        let sooner = dup_x(&a, &b, CapXfer { expiry_ns: 400, ..CapXfer::new(r, true) }).unwrap();
        assert_eq!(warrant(&b, sooner).expiry_ns, 400);
        assert_eq!(warrant(&b, b1).expiry_ns, 1000, "inherited when not asked");

        if crate::cap::SLOT_EXT {
            let ep: Cap<Endpoint> = cap_store::grant(a.tid, CapPerms::WRITE.union(CapPerms::DUP), 9).unwrap();
            assert_eq!(cap_store::mint_badged(a.tid, ep.raw(), 7, CapPerms::RW), Err(CapError::MissingPerms));
            assert!(cap_store::mint_badged(a.tid, ep.raw(), 7, CapPerms::WRITE).is_ok());
        }
        // `WARRANT_DEPTH_MAX` links is the longest chain.
        let (x, y) = (wtask(48), wtask(49));
        let mut cur = dup(&a, &x, r).unwrap(); // depth 1, held by x
        let mut from = (&x, &y);
        for _ in 1..WARRANT_DEPTH_MAX {
            cur = dup(from.0, from.1, cur).unwrap();
            from = (from.1, from.0);
        }
        assert_eq!(warrant(from.0, cur).depth as usize, WARRANT_DEPTH_MAX);
        assert_eq!(dup(from.0, from.1, cur), Err(CapError::TooDeep), "one link past the limit");
    }


    #[test]
    fn revoking_a_warrant_revokes_its_subtree_across_domains() {
        let _g = wguard();
        let (a, b, c) = (wtask(44), wtask(45), wtask(46));
        let r = root(&a, CapPerms::RW_DELEGATE, 5);
        let other = root(&a, CapPerms::RW_DELEGATE, 6);
        let b1 = dup(&a, &b, r).unwrap();
        let b2 = dup(&a, &b, r).unwrap();
        let c1 = dup(&b, &c, b1).unwrap(); // a grandchild in a third domain
        let c2 = dup(&b, &c, b2).unwrap();
        let unrelated = dup(&a, &c, other).unwrap();

        cap_store::revoke(b.tid, ch(b1));
        assert!(!live(&b, b1) && !live(&c, c1), "the subtree of b1 is gone");
        assert!(live(&b, b2) && live(&c, c2) && live(&a, r), "its sibling and its parent are not");

        cap_store::revoke(a.tid, ch(r));
        for (t, h) in [(&a, r), (&b, b2), (&c, c2)] {
            assert!(!live(t, h), "domain {} still holds a descendant of a revoked warrant", t.slot);
        }
        assert!(live(&a, other) && live(&c, unrelated), "another warrant is untouched");
        assert_eq!(cap_store::occupied(b.tid), 0);
    }

    // A close frees the slot. What was derived stays, hung under that slot's parent.


    fn close(t: &Task, h: CapHandle) {
        cap_store::with_table(t.tid, |tb| tb.delete(ch(h))).unwrap();
    }

    /// The re-parent row stands until the sweep runs.
    fn close_unswept(t: &Task, h: CapHandle) {
        cap_store::with_table(t.tid, |tb| {
            tb.delete(ch(h));
            assert!(crate::cap::sweep_take(), "the delete of a slot with copies owes a sweep");
        })
        .unwrap();
    }


    fn sweep_now() {
        crate::cap::sweep_owed();
        cap_store::sweep();
    }

    /// A close frees the slot and nothing below it. The copy hangs under an anchor of the closed slot's table.
    #[test]
    fn a_close_leaves_what_was_derived_and_an_explicit_revoke_still_reaches_it() {
        let _g = wguard();
        let (a, b, c) = (wtask(44), wtask(45), wtask(46));
        let r = root(&a, CapPerms::RW_DELEGATE, 5);
        let b1 = dup(&a, &b, r).unwrap();
        let c1 = dup_rights(&b, &c, b1, CapPerms::READ).unwrap();
        close(&b, b1);
        assert!(!live(&b, b1), "the closed slot is gone");
        assert!(live(&c, c1), "the copy it made stays");
        assert!(live(&a, r), "and its parent");
        let w = warrant(&c, c1);
        assert!(anchored(&b, w.parent) && w.depth == 2, "hung where the closed slot did, still a loan of its holder");
        assert_eq!(cap_store::get(c.tid, ch(c1), CapPerms::WRITE), Err(CapError::MissingPerms), "still attenuated");
        assert!(!crate::cap::revocation_in_flight(), "a delete opens no revocation window");
        cap_store::revoke(a.tid, ch(r));
        assert!(!live(&c, c1), "an explicit revoke of the ancestor reaches the copy");
    }

    /// Committed rows of domain `key` until neither its table's own nor the shared ones have room.
    fn fill_rows(key: u32) {
        let slot = 0xfff0u64 << 16;
        (1..).map(|i| u64::from(key) << 32 | slot | i).take_while(|&f| crate::cap::forward_push(f, 0)).for_each(crate::cap::forward_commit);
    }

    /// A Domain that took every shared row leaves each table its own: another Domain's close keeps the copies made from it, as many
    /// times as it has rows. Mutant `forward-no-own-rows`.
    #[test]
    fn close_keeps_its_own_rows() {
        let _g = wguard();
        let (a, b, hog) = (wtask(44), wtask(45), wtask(46));
        root(&hog, CapPerms::RW, 1);
        let lent: Vec<_> = (0..crate::cap::rows::OWN_ROWS as u32)
            .map(|i| {
                let r = root(&a, CapPerms::RW_DELEGATE, 5 + i);
                (r, dup(&a, &b, r).unwrap())
            })
            .collect();
        fill_rows(key(&hog));
        cap_store::with_table(a.tid, |t| lent.iter().for_each(|(r, _)| assert!(t.delete_raw(*r))));
        assert!(!crate::cap::revocation_in_flight(), "a close was turned into a revoke");
        sweep_now();
        for (i, (_, c)) in lent.iter().enumerate() {
            assert!(live(&b, *c), "copy {i} went with its parent's close");
            assert!(anchored(&a, warrant(&b, *c).parent));
        }
        sweep_now();
        assert!(!crate::cap::forwards_standing());
    }

    /// `forward-full-silent-canary`: the record is not written. `Revoked::ForwardFull` tells a cascade from a revoke the holder asked for.
    #[test]
    fn a_delete_with_no_spare_row_revokes_the_copies_and_records_why() {
        let _g = wguard();
        let (a, b) = (wtask(44), wtask(45));
        let r = root(&a, CapPerms::RW_DELEGATE, 5);
        let b1 = dup(&a, &b, r).unwrap();
        fill_rows(key(&a));
        let before = azos_decision::total();
        close(&a, r);
        let from = rref(&a, r);
        let recs: Vec<_> = (before + 1..=azos_decision::total())
            .filter_map(azos_decision::get)
            .filter(|x| x.rule == azos_decision::Rule::CapRevoke as u8 && x.n[2] == azos_decision::numbers::Revoked::ForwardFull.code())
            .collect();
        sweep_now();
        assert!(!live(&b, b1), "fails closed: the copy went with its parent's delete");
        assert_eq!(recs.len(), 1, "and the cascade is on record");
        assert_eq!((recs[0].verdict, recs[0].subject, recs[0].n[0]), (azos_decision::Verdict::Deny as u8, key(&a), from));

        for _ in 0..4 {
            sweep_now();
        }
        assert!(!crate::cap::forwards_standing(), "the filler rows retired");
    }

    /// `forward-full-per-slot-canary`: a record per slot.
    #[test]
    fn a_wipe_under_a_full_row_table_writes_one_record() {
        let _g = wguard();
        let (a, b) = (wtask(44), wtask(45));
        let roots: Vec<_> = (0..3).map(|i| root(&a, CapPerms::RW_DELEGATE, 5 + i)).collect();
        let copies: Vec<_> = roots.iter().map(|r| dup(&a, &b, *r).unwrap()).collect();
        fill_rows(key(&a));
        let before = azos_decision::total();
        cap_store::reset(a.tid);
        let recs: Vec<_> = (before + 1..=azos_decision::total())
            .filter_map(azos_decision::get)
            .filter(|x| x.rule == azos_decision::Rule::CapRevoke as u8 && x.n[2] == azos_decision::numbers::Revoked::ForwardFull.code())
            .collect();
        sweep_now();
        assert!(copies.iter().all(|c| !live(&b, *c)), "fails closed");
        assert_eq!(recs.len(), 1, "one record for the wipe");
        assert_eq!(recs[0].n[1], 3, "naming how many slots");
        for _ in 0..4 {
            sweep_now();
        }
        assert!(!crate::cap::forwards_standing());
    }


    #[test]
    fn closed_root_keeps_copy_limits() {
        let _g = wguard();
        let (a, b) = (wtask(44), wtask(45));
        let r = root(&a, CapPerms::RW_DELEGATE, 5);
        let deadline = CapXfer { expiry_ns: 5000, ..CapXfer::new(r, true) };
        let b1 = dup_x(&a, &b, deadline).unwrap();
        close(&a, r);
        assert!(live(&b, b1));
        let w = warrant(&b, b1);
        assert_eq!((w.depth, w.expiry_ns), (1, 5000), "as deep as it was, deadline kept");
        cap_store::reset(a.tid);
        sweep_now();
        assert_eq!(warrant(&b, b1).parent, 0, "a root once its lender is gone");
        assert_eq!(cap_store::with_table(b.tid, |t| t.derived()), Some(0), "no longer counted as derived");
        NOW.store(5000, Ordering::SeqCst);
        assert_eq!(cap_store::get(b.tid, ch(b1), CapPerms::READ), Err(CapError::Revoked), "its deadline still ends it");
    }

    /// An exit frees every slot. What was shared stays, hung under each slot's parent.
    #[test]
    fn a_domains_exit_leaves_what_it_shared() {
        let _g = wguard();
        let (a, b, c) = (wtask(44), wtask(45), wtask(46));
        let r = root(&a, CapPerms::RW_DELEGATE, 5);
        let b1 = dup(&a, &b, r).unwrap();
        let c1 = dup(&b, &c, b1).unwrap();
        cap_store::reset(a.tid);
        assert!(live(&b, b1) && live(&c, c1), "A's exit took its own slots only");
        assert_eq!(warrant(&b, b1).parent, 0, "B's copy is a root now");
        assert_eq!(warrant(&c, c1).parent, rref(&b, b1), "C's copy is still under B's");
        assert!(!crate::cap::revocation_in_flight());
        cap_store::revoke(b.tid, ch(b1));
        assert!(!live(&c, c1), "B revokes what it passed on");
    }

    /// While the row stands, the parent walk goes through the deleted link to the first live one.
    #[test]
    fn a_deleted_link_is_not_a_revoked_one_to_the_chain_walk() {
        let _g = wguard();
        let (a, b, c, d) = (wtask(44), wtask(45), wtask(46), wtask(47));
        let r = root(&a, CapPerms::RW_DELEGATE, 5);
        let b1 = dup(&a, &b, r).unwrap();
        let c1 = dup(&b, &c, b1).unwrap();
        let own = root(&b, CapPerms::RW_DELEGATE, 6);
        let d1 = dup(&b, &d, own).unwrap();
        // Delete, revoke, and take the sweep's duty so nothing is swept.
        cap_store::with_table(b.tid, |t| {
            t.delete(ch(b1));
            assert!(t.revoke_raw(own));
            assert!(crate::cap::sweep_take());
        })
        .unwrap();
        assert!(crate::cap::revocation_in_flight() && crate::cap::forwards_standing());
        assert_eq!(cap_store::get(c.tid, ch(c1), CapPerms::READ), Ok(5), "a deleted link is walked through");
        assert_eq!(cap_store::get(d.tid, ch(d1), CapPerms::READ), Err(CapError::Revoked), "a revoked one refuses");
        assert_eq!(warrant(&c, c1).parent, rref(&b, b1), "not re-parented yet");
        sweep_now();
        assert!(!crate::cap::revocation_in_flight() && !crate::cap::forwards_standing(), "window shut, row retired");
        assert!(anchored(&b, warrant(&c, c1).parent));
        assert_eq!(cap_store::get(c.tid, ch(c1), CapPerms::READ), Ok(5));
        assert!(!live(&d, d1));
    }


    #[test]
    fn several_deleted_links_resolve_to_the_first_live_ancestor() {
        let _g = wguard();
        let (a, b, c, d, e) = (wtask(44), wtask(45), wtask(46), wtask(47), wtask(48));
        let r = root(&a, CapPerms::RW_DELEGATE, 5);
        let b1 = dup(&a, &b, r).unwrap();
        let c1 = dup(&b, &c, b1).unwrap();
        let d1 = dup(&c, &d, c1).unwrap();
        close_unswept(&b, b1);
        close_unswept(&c, c1);
        assert_eq!(cap_store::get(d.tid, ch(d1), CapPerms::READ), Ok(5));

        let moved = cap_store::move_cap(d.tid, e.tid, d1, None).unwrap();
        assert!(anchored(&c, warrant(&e, moved).parent), "the live ancestor, not a deleted link");
        sweep_now();
        assert!(live(&e, moved) && !crate::cap::forwards_standing());
        cap_store::revoke(a.tid, ch(r));
        assert!(!live(&e, moved));
    }

    /// `move-lifts-depth-canary`: `sweep_dead` lowers the depth by one for every re-parent. Repeated moves would then walk past `WARRANT_DEPTH_MAX`.
    #[test]
    fn a_move_with_copies_keeps_their_depth_and_the_limit_binds() {
        let _g = wguard();
        let (a, b, d, c, e) = (wtask(44), wtask(45), wtask(46), wtask(47), wtask(48));
        let r = root(&a, CapPerms::RW_DELEGATE, 5);
        let mut s = dup(&a, &b, r).unwrap(); // depth 1
        let k = dup(&b, &c, s).unwrap(); // depth 2, a copy of `s`
        let mut at = (&b, &d);
        for n in 0..WARRANT_DEPTH_MAX + 4 {
            s = cap_store::move_cap(at.0.tid, at.1.tid, s, None).unwrap();
            sweep_now();
            let w = warrant(&c, k);
            assert_eq!(w.depth, 2, "move {n}: the copy is still two links below the root");
            assert_eq!(w.parent, rref(at.1, s), "move {n}: it follows the capability");
            assert_eq!(warrant(at.1, s).depth, 1, "the moved slot keeps its own depth");
            at = (at.1, at.0);
        }

        let (mut cur, mut from) = (k, (&c, &e));
        for _ in 2..WARRANT_DEPTH_MAX {
            cur = dup(from.0, from.1, cur).unwrap();
            from = (from.1, from.0);
        }
        assert_eq!(warrant(from.0, cur).depth as usize, WARRANT_DEPTH_MAX);
        assert_eq!(dup(from.0, from.1, cur), Err(CapError::TooDeep), "no link past the limit after the moves");

        cap_store::revoke(a.tid, ch(r));
        assert!(!live(from.0, cur) && !live(&c, k) && !live(at.0, s));
    }


    #[test]
    fn close_after_move_keeps_depth() {
        let _g = wguard();
        let (a, b, d, c) = (wtask(44), wtask(45), wtask(46), wtask(47));
        let r = root(&a, CapPerms::RW_DELEGATE, 5);
        let s = dup(&a, &b, r).unwrap();
        let k = dup(&b, &c, s).unwrap();
        let moved = cap_store::move_cap(b.tid, d.tid, s, None).unwrap();
        sweep_now();
        assert_eq!(warrant(&c, k).depth, 2);
        close(&d, moved);
        assert_eq!(warrant(&c, k).depth, 2, "hung where the closed one did");
        assert!(anchored(&d, warrant(&c, k).parent));
    }

    /// A row is `ROW_PENDING` while its slot is alive. Another hart's sweep must not retire it.
    #[test]
    fn a_pending_row_is_not_retired_before_its_slot_is_freed() {
        let _g = wguard();
        sweep_now();
        let from = azos_decision::warrant_ref(0x7777, 1, 1);
        assert!(crate::cap::forward_push(from, 0));
        assert_eq!(crate::cap::forward_lookup(from), Some(0), "found while its slot is alive");
        sweep_now();
        assert!(crate::cap::forwards_standing(), "a sweep did not retire a row whose slot is not freed yet");
        crate::cap::forward_commit(from);
        cap_store::sweep();
        assert!(!crate::cap::forwards_standing(), "committed, the next sweep retires it");
    }

    /// A full row table revokes instead. The copies do not survive unchecked.
    #[test]
    fn a_delete_with_no_row_to_spare_revokes_its_copies() {
        let _g = wguard();
        let leak = || -> &'static crate::cap::CapTable { Box::leak(Box::new(crate::cap::CapTable::empty())) };
        let fill = |t: &'static crate::cap::CapTable, key: u32| {
            t.set_owner(key);
            let caps: Vec<_> = (0..crate::cap::MAX_CAPS_PER_TASK)
                .map(|_| {
                    let c = t.grant::<Port>(CapPerms::RW_DELEGATE, 1).unwrap();
                    t.note_child(c.raw());
                    c
                })
                .collect();
            caps
        };
        let (t1, t2, t3) = (leak(), leak(), leak());
        let c1 = fill(t1, 0x7001);
        let c2 = fill(t2, 0x7002);
        let c3 = fill(t3, 0x7003);
        sweep_now();
        assert!(!crate::cap::forwards_standing(), "no row left over from another test");
        c1.iter().for_each(|c| t1.delete(*c));
        c2.iter().for_each(|c| t2.delete(*c));
        assert!(crate::cap::forwards_standing() && !crate::cap::revocation_in_flight(), "they fit the rows");
        t3.delete(c3[0]);
        assert!(crate::cap::revocation_in_flight(), "the overflow opened the revocation window");
        assert!(crate::cap::sweep_take(), "and owes the sweep");
        sweep_now();
        assert!(!crate::cap::revocation_in_flight() && !crate::cap::forwards_standing(), "the sweep shut it");
    }


    /// One notice per revoked slot, including a domain that never used the handle. The next refusal answers `Revoked`.
    #[test]
    fn every_revoked_holder_gets_a_notice() {
        let _g = wguard();
        let (a, b, c) = (wtask(44), wtask(45), wtask(46));
        let r = root(&a, CapPerms::RW_DELEGATE, 5);
        let b1 = dup(&a, &b, r).unwrap();
        let c1 = dup(&b, &c, b1).unwrap();
        cap_store::revoke(a.tid, ch(r));
        assert_eq!(cap_store::get(b.tid, ch(b1), CapPerms::READ), Err(CapError::Revoked), "told, in B");
        assert_eq!(cap_store::get(b.tid, ch(b1), CapPerms::READ), Err(CapError::Stale), "once");
        // A handle that never existed does not spend the notice.
        assert_eq!(cap_store::get(c.tid, ch(c1), CapPerms::READ), Err(CapError::Revoked), "told, in C");
        assert_eq!(cap_store::get(c.tid, ch(c1), CapPerms::READ), Err(CapError::Stale));

        assert_eq!(cap_store::get(a.tid, ch(r), CapPerms::READ), Err(CapError::Stale), "the revoker is not a revoked holder");
    }

    /// `revoke-chain-canary`: `revocation_in_flight` never opens, so a derived capability is used before the sweep frees it.
    #[test]
    fn a_descendant_of_a_revoked_warrant_is_refused_before_the_sweep() {
        let _g = wguard();
        let (a, b, c, d) = (wtask(44), wtask(45), wtask(46), wtask(47));
        let r = root(&a, CapPerms::RW_DELEGATE, 5);
        let other = root(&a, CapPerms::RW_DELEGATE, 6);
        let b1 = dup(&a, &b, r).unwrap();
        let c1 = dup(&b, &c, b1).unwrap(); // a grandchild, one more link down
        let live_child = dup(&a, &d, other).unwrap(); // under an ancestor that stays
        let tb = |t: &Task| cap_store::table_slot(t.tid).unwrap();
        assert_eq!(cap_store::get(c.tid, ch(c1), CapPerms::READ), Ok(5), "alive before the revoke");

        // The sweep is not run, so the child and the grandchild still hold their slots.
        cap_store::with_table(a.tid, |t| {
            assert!(t.revoke_raw(r));
            assert!(crate::cap::sweep_take());
        })
        .unwrap();
        assert_eq!((cap_store::occupied(b.tid), cap_store::occupied(c.tid)), (1, 1), "nothing swept yet");

        assert_eq!(cap_store::get(b.tid, ch(b1), CapPerms::READ), Err(CapError::Revoked), "the child is refused");
        assert_eq!(cap_store::get(c.tid, ch(c1), CapPerms::READ), Err(CapError::Revoked), "so is the grandchild: the walk reaches the root");
        assert_eq!(cap_store::get(d.tid, ch(live_child), CapPerms::READ), Ok(6), "a live ancestor refuses nothing");

        let (wb, wd) = (cap_store::slot_word(tb(&b), b1), cap_store::slot_word(tb(&d), live_child));
        assert_eq!(crate::cap::CapTable::word_grants(wb, b1, ty::PORT, CapPerms::READ), None);
        assert_eq!(crate::cap::CapTable::word_grants(wd, live_child, ty::PORT, CapPerms::READ), None, "no cache while a sweep is owed");

        assert!(cap_store::with_table(c.tid, |t| !t.holds_kind_with(ty::PORT, CapPerms::READ)).unwrap());
        assert!(cap_store::with_table(d.tid, |t| t.holds_kind_with(ty::PORT, CapPerms::READ)).unwrap());
        assert_eq!(dup(&c, &d, c1), Err(CapError::Revoked));
        assert_eq!(cap_store::move_cap(b.tid, d.tid, b1, None), Err(CapError::Revoked));


        crate::cap::sweep_owed();
        cap_store::sweep();
        assert!(!crate::cap::revocation_in_flight(), "a confirming sweep shuts the window");
        assert_eq!((cap_store::occupied(b.tid), cap_store::occupied(c.tid)), (0, 0));
        assert!(cap_store::get(c.tid, ch(c1), CapPerms::READ).is_err());
        let wd = cap_store::slot_word(tb(&d), live_child);
        assert_eq!(crate::cap::CapTable::word_grants(wd, live_child, ty::PORT, CapPerms::READ), Some(6));
    }

    /// A hosted call refuses an ungated capability whose parent is revoked, before the sweep frees it.
    #[test]
    fn a_hosted_view_of_a_revoked_chain_is_refused_before_the_sweep() {
        let _g = wguard();
        let (a, b, d) = (wtask(44), wtask(45), wtask(47));
        let r = root(&a, CapPerms::RW_DELEGATE, 5);
        let other = root(&a, CapPerms::RW_DELEGATE, 6);
        let b1 = dup(&a, &b, r).unwrap();
        let live_child = dup(&a, &d, other).unwrap();
        let view = |t: &Task, h| cap_store::with_table(t.tid, |tb| tb.hosted_view(h).map(|v| v.gated)).unwrap();
        assert_eq!(view(&b, b1), Ok(false), "an ungated child is visible before the revoke");

        cap_store::with_table(a.tid, |t| {
            assert!(t.revoke_raw(r));
            assert!(crate::cap::sweep_take());
        })
        .unwrap();
        assert_eq!(cap_store::occupied(b.tid), 1, "nothing swept yet");
        assert_eq!(view(&b, b1), Err(crate::cap::CapError::Revoked), "the child of a revoked parent is refused");
        assert_eq!(view(&d, live_child), Ok(false), "a live ancestor refuses nothing");

        crate::cap::sweep_owed();
        cap_store::sweep();
        assert!(!crate::cap::revocation_in_flight());
        assert_eq!(view(&b, b1), Err(crate::cap::CapError::Stale));
    }

    /// `WARRANT_DEPTH_MAX` links is walked to its root while another revocation is in flight.
    #[test]
    fn the_chain_walk_covers_the_deepest_legal_chain() {
        let _g = wguard();
        let n = WARRANT_DEPTH_MAX + 1;
        assert!(WARRANT_SLOT0 + n + 2 <= azos_sched::task::MAX_TASKS, "the chain needs {n} table slots and two more");
        let tasks: Vec<Task> = (0..n).map(|i| wtask(WARRANT_SLOT0 + n - 1 - i)).collect();
        let r = root(&tasks[0], CapPerms::RW_DELEGATE, 5);
        let mut cur = r;
        for i in 1..n {
            cur = dup(&tasks[i - 1], &tasks[i], cur).unwrap();
        }
        let deepest = &tasks[n - 1];
        assert_eq!(warrant(deepest, cur).depth as usize, WARRANT_DEPTH_MAX);

        let (x, y) = (wtask(WARRANT_SLOT0 + n), wtask(WARRANT_SLOT0 + n + 1));
        let xr = root(&x, CapPerms::RW_DELEGATE, 7);
        let _xc = dup(&x, &y, xr).unwrap();
        cap_store::with_table(x.tid, |t| {
            assert!(t.revoke_raw(xr));
            assert!(crate::cap::sweep_take());
        })
        .unwrap();
        assert_eq!(cap_store::get(deepest.tid, ch(cur), CapPerms::READ), Ok(5), "a live chain of the longest depth is walked");

        cap_store::with_table(tasks[0].tid, |t| {
            assert!(t.revoke_raw(r));
            assert!(crate::cap::sweep_take());
        })
        .unwrap();
        assert_eq!(cap_store::get(deepest.tid, ch(cur), CapPerms::READ), Err(CapError::Revoked));
        crate::cap::sweep_owed();
        cap_store::sweep();
        assert!(!crate::cap::revocation_in_flight());
        assert!(cap_store::get(deepest.tid, ch(cur), CapPerms::READ).is_err());
    }

    /// A cache keyed on the slot word never holds a warrant past its deadline.
    #[test]
    fn an_expired_warrant_fails_like_a_revoked_one() {
        let _g = wguard();
        let (a, b) = (wtask(44), wtask(45));
        let r = root_with(&a, CapPerms::RW_DELEGATE, 5, Warrant { expiry_ns: 1000, ..Warrant::ROOT });
        let plain = root(&a, CapPerms::RW_DELEGATE, 6);
        let b1 = dup(&a, &b, r).unwrap();
        NOW.store(999, Ordering::SeqCst);
        assert_eq!(cap_store::get(a.tid, ch(r), CapPerms::READ), Ok(5), "before the deadline");
        assert!(cap_store::with_table(a.tid, |t| t.holds_kind_with(ty::PORT, CapPerms::READ)).unwrap());
        NOW.store(1000, Ordering::SeqCst);
        assert_eq!(cap_store::get(a.tid, ch(r), CapPerms::READ), Err(CapError::Revoked), "at the deadline");
        assert_eq!(cap_store::get(b.tid, ch(b1), CapPerms::READ), Err(CapError::Revoked), "the child inherited it");
        assert_eq!(cap_store::get(a.tid, ch(plain), CapPerms::READ), Ok(6), "no deadline, no expiry");

        assert!(cap_store::with_table(b.tid, |t| !t.holds_kind_with(ty::PORT, CapPerms::READ)).unwrap());

        let c = wtask(46);
        assert_eq!(dup(&a, &c, r), Err(CapError::Revoked));
        assert_eq!(cap_store::move_cap(a.tid, c.tid, r, None), Err(CapError::Revoked));
        // A word with a deadline grants nothing. One without does.
        let w_exp = cap_store::slot_word(cap_store::table_slot(a.tid).unwrap(), r);
        let w_plain = cap_store::slot_word(cap_store::table_slot(a.tid).unwrap(), plain);
        assert_eq!(crate::cap::CapTable::word_grants(w_exp, r, ty::PORT, CapPerms::READ), None);
        assert_eq!(crate::cap::CapTable::word_grants(w_plain, plain, ty::PORT, CapPerms::READ), Some(6));
    }

    /// A slot generation never repeats. A domain key does not within 65,535 reuses.
    #[test]
    fn a_reused_slot_or_domain_does_not_resurrect_a_descendant() {
        let _g = wguard();
        let (a, b) = (wtask(44), wtask(45));
        let r = root(&a, CapPerms::RW_DELEGATE, 5);
        let b1 = dup(&a, &b, r).unwrap();
        cap_store::with_table(a.tid, |t| {
            for _ in 0..t.free_slots() {
                t.grant::<Port>(CapPerms::READ, 0).unwrap();
            }
        }).unwrap();
        // The sweep's duty is taken, so nothing has been swept.
        let again = cap_store::with_table(a.tid, |t| {
            assert!(t.revoke_raw(r));
            assert!(crate::cap::sweep_take());
            t.grant_raw(ty::PORT, CapPerms::RW_DELEGATE, 5).unwrap()
        })
        .unwrap();
        assert_eq!((again.slot(), again.generation() > r.generation()), (r.slot(), true), "same slot, newer generation");
        crate::cap::sweep_owed();
        cap_store::sweep();
        assert!(!live(&b, b1), "a child of generation g outlived a re-grant at g+1");
        assert!(live(&a, again), "and the new occupant is untouched");

        let c = wtask(46);
        cap_store::close(a.tid, again, ty::PORT).unwrap();
        let r2 = root(&a, CapPerms::RW_DELEGATE, 7);
        let c1 = dup(&a, &c, r2).unwrap();
        let a2 = wtask(44); // a new domain at A's table slot
        let _ = cap_store::grant::<Port>(a2.tid, CapPerms::RW_DELEGATE, 7).unwrap(); // the same slot and generation, maybe
        assert!(live(&c, c1), "the previous domain's wipe is a delete: its descendant stays");
        assert_eq!(warrant(&c, c1).parent, 0, "hung under the wiped slot's own parent, a root");
        // Same index and generation. The domain key tells them apart.
        let new_root = cap_store::grant::<Port>(a2.tid, CapPerms::RW_DELEGATE, 8).unwrap().raw();
        let stale_ref = azos_decision::warrant_ref(key(&a) ^ 0x10000, u16::try_from(new_root.slot()).expect("receipt slot fits"), u16::try_from(new_root.generation()).expect("receipt generation fits"));
        assert_ne!(stale_ref, rref(&a2, new_root));
        let orphan = root_with(&c, CapPerms::RW_DELEGATE, 8, Warrant { parent: stale_ref, depth: 1, ..Warrant::ROOT });
        crate::cap::sweep_owed();
        cap_store::sweep();
        assert!(!live(&c, orphan), "a reference to a replaced domain's slot named the new domain's");
        assert!(live(&a2, new_root));
    }

    /// The copies follow the capability to its new slot. It keeps its own parent.
    #[test]
    fn a_move_keeps_the_place_and_what_the_slot_delegated_follows() {
        let _g = wguard();
        let (a, b, c, d) = (wtask(44), wtask(45), wtask(46), wtask(47));
        let r = root(&a, CapPerms::RW_DELEGATE, 5);
        let b1 = dup(&a, &b, r).unwrap();
        let moved = cap_store::move_cap(a.tid, c.tid, r, None).unwrap();
        assert!(live(&b, b1), "what the moved slot delegated stays");
        assert!(live(&c, moved));
        assert_eq!(warrant(&b, b1).parent, rref(&c, moved), "under the capability's new slot");
        cap_store::revoke(c.tid, ch(moved));
        assert!(!live(&b, b1), "revoking the moved capability reaches its copies");
        let r = root(&a, CapPerms::RW_DELEGATE, 5);
        let moved = cap_store::move_cap(a.tid, c.tid, r, None).unwrap();

        let c1 = dup(&c, &b, moved).unwrap();
        let d1 = cap_store::move_cap(b.tid, d.tid, c1, None).unwrap();
        assert!(live(&d, d1));
        cap_store::revoke(c.tid, ch(moved));
        assert!(!live(&d, d1), "a moved descendant outlived its ancestor");
    }


    #[test]
    fn a_fork_copy_stays_under_every_ancestor() {
        let _g = wguard();
        let (a, b, child) = (wtask(44), wtask(45), wtask(46));
        let r = root_with(&a, CapPerms::RW_DELEGATE, 5, Warrant { expiry_ns: 1000, ..Warrant::ROOT });
        let b1 = dup(&a, &b, r).unwrap();
        let same = cap_store::fork_copy(b.tid, b1, child.tid, 5, cap_store::ForkAt::SameHandle, || {});
        assert_eq!(same, Ok(b1), "ring 3 keeps the parent's handle");
        assert_eq!(warrant(&child, b1), warrant(&b, b1), "the copy is a sibling: same parent, same depth, same deadline");
        NOW.store(1000, Ordering::SeqCst);
        assert_eq!(cap_store::get(child.tid, ch(b1), CapPerms::READ), Err(CapError::Revoked), "forking sheds no deadline");
        NOW.store(0, Ordering::SeqCst);
        assert_eq!(cap_store::get(child.tid, ch(b1), CapPerms::READ), Ok(5));
        cap_store::revoke(a.tid, ch(r));
        assert!(!live(&b, b1) && !live(&child, b1), "forking escaped a revoke of the ancestor");
    }

    /// `grant_like` keeps every ancestor and the deadline.
    #[test]
    fn a_linux_fork_copy_is_a_sibling_not_a_new_root() {
        let _g = wguard();
        let (a, b, child) = (wtask(44), wtask(45), wtask(46));
        let r = root_with(&a, CapPerms::RW_DELEGATE, 5, Warrant { expiry_ns: 1000, ..Warrant::ROOT });
        let b1 = dup(&a, &b, r).unwrap();
        let copy = cap_store::grant_like(b.tid, b1, child.tid, 77).expect("a live source copies");
        assert_eq!(cap_store::get(child.tid, ch(copy), CapPerms::READ), Ok(77), "the copy names the new resource");
        assert_eq!(warrant(&child, copy), warrant(&b, b1), "same parent, depth and deadline");
        NOW.store(1000, Ordering::SeqCst);
        assert_eq!(cap_store::get(child.tid, ch(copy), CapPerms::READ), Err(CapError::Revoked), "forking sheds no deadline");
        NOW.store(0, Ordering::SeqCst);
        assert_eq!(cap_store::get(child.tid, ch(copy), CapPerms::READ), Ok(77));
        cap_store::revoke(a.tid, ch(r));
        assert!(!live(&child, copy), "forking escaped a revoke of the ancestor");
        assert!(cap_store::grant_like(b.tid, b1, child.tid, 78).is_none(), "a revoked source is not copied");
    }

    /// The read and the install take different table locks, so a revoke can finish between them. Both forks look again after the install.
    #[test]
    fn a_fork_copy_made_across_a_revoke_is_not_kept() {
        let _g = wguard();
        for at in [cap_store::ForkAt::FreeSlot, cap_store::ForkAt::SameHandle] {
            let (a, b, child) = (wtask(44), wtask(45), wtask(46));
            let r = root_with(&a, CapPerms::RW_DELEGATE, 5, Warrant::ROOT);
            let b1 = dup(&a, &b, r).unwrap();
            let copy = cap_store::fork_copy(b.tid, b1, child.tid, 77, at, || cap_store::revoke(a.tid, ch(r)));
            assert_eq!(copy, Err(CapError::Stale), "{at:?}: a copy installed after its ancestor's revoke finished was kept");
            assert_eq!(
                cap_store::with_table(child.tid, |t| t.free_slots()),
                cap_store::with_table(wtask(47).tid, |t| t.free_slots()),
                "{at:?}: the refused copy left a slot behind"
            );
        }
    }

    const RESERVED_EP: u32 = 0x5eed_0f0f;
    static RESERVED_SENDS: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);

    fn count_reserved_sends(resource: u32, d: i32) -> bool {
        if resource == RESERVED_EP {
            RESERVED_SENDS.fetch_add(d, Ordering::SeqCst);
        }
        false
    }

    /// Send capabilities to `RESERVED_EP` counted in so far.
    fn reserved_sends() -> i32 {
        crate::cap::senders::set_hooks(count_reserved_sends, || {});
        RESERVED_SENDS.load(Ordering::SeqCst)
    }

    fn reserve(t: &Task, h: CapHandle, perms: CapPerms, res: u32) -> Option<bool> {
        cap_store::with_table(t.tid, |tb| tb.reserve_at(h, perms, res))
    }

    /// A fork reserves the parent's slot numbers in the child: a reserved slot resolves nothing, counts as no sender, is
    /// never granted, and a restart of parked slots passes it by. Canary `reservation-is-live-canary`: a live copy stands in.
    #[test]
    fn reserved_slot_is_no_sender() {
        let _g = wguard();
        let child = wtask(46);
        let free = cap_store::with_table(child.tid, |t| t.free_slots()).unwrap();
        let sends = reserved_sends();
        let held = CapHandle::pack_checked(ty::ENDPOINT, 5, 9).expect("handle fields fit");
        assert_eq!(reserve(&child, held, CapPerms::WRITE, RESERVED_EP), Some(true));
        assert_eq!(cap_store::get(child.tid, Cap::<Endpoint>::from_raw(held), CapPerms::WRITE), Err(CapError::Stale), "a reserved slot resolved");
        assert_eq!(cap_store::read_table(child.tid, |t| t.lookup(ty::ENDPOINT, RESERVED_EP)).flatten(), None);
        assert_eq!(reserved_sends(), sends, "a reserved slot counted as a sender");
        assert_eq!(cap_store::with_table(child.tid, |t| t.free_slots()), Some(free - 1), "a reserved slot counted as free");
        let top = CapHandle::pack_checked(ty::PORT, u32::from(CapHandle::MAX_GENERATION), 10).expect("handle fields fit");
        assert_eq!(cap_store::with_table(child.tid, |t| t.install_at(top, CapPerms::READ, 7, &Warrant::ROOT)), Some(true));
        cap_store::with_table(child.tid, |t| t.clear_slot(10));
        cap_store::with_table(child.tid, |t| t.unpark());
        assert_eq!(
            cap_store::with_table(child.tid, |t| (t.parked(), t.free_slots())),
            Some((0, free - 1)),
            "the restart of parked slots took the reservation"
        );
        let mut granted = 0;
        while let Some(c) = cap_store::grant::<Port>(child.tid, CapPerms::READ, 8) {
            assert_ne!(c.raw().slot(), held.slot(), "a grant landed on a reserved slot");
            granted += 1;
        }
        assert_eq!(granted, free - 1);
        assert_eq!(
            cap_store::with_table(child.tid, |t| t.fill_reserved(held, CapPerms::WRITE, RESERVED_EP, crate::cap::CapExt::NONE, &Warrant::ROOT)),
            Some(true),
            "the reservation was lost"
        );
        cap_store::with_table(child.tid, |t| t.clear_slot(held.slot() as usize));
    }

    /// The slot of a row capability the child keeps is filled with it at the parent's handle, and the end of seeding leaves it.
    #[test]
    fn reserved_slot_gets_its_cap() {
        let _g = wguard();
        let child = wtask(46);
        let held = CapHandle::pack_checked(ty::ENDPOINT, 5, 9).expect("handle fields fit");
        let later = CapHandle::pack_checked(ty::ENDPOINT, 6, 9).expect("handle fields fit");
        assert_eq!(reserve(&child, held, CapPerms::WRITE, RESERVED_EP), Some(true));
        let sends = reserved_sends();
        let fill = |h: CapHandle| cap_store::with_table(child.tid, |t| t.fill_reserved(h, CapPerms::WRITE, RESERVED_EP, crate::cap::CapExt::NONE, &Warrant::ROOT));
        assert_eq!(fill(later), Some(false), "another generation filled the reservation");
        assert_eq!(fill(held), Some(true));
        assert_eq!(cap_store::get(child.tid, Cap::<Endpoint>::from_raw(held), CapPerms::WRITE), Ok(RESERVED_EP));
        assert_eq!(reserved_sends(), sends + 1, "the filled slot is not counted as a sender");
        cap_store::with_table(child.tid, |t| t.release_reserved_all());
        assert_eq!(cap_store::get(child.tid, Cap::<Endpoint>::from_raw(held), CapPerms::WRITE), Ok(RESERVED_EP), "the end of seeding freed a filled slot");
        cap_store::with_table(child.tid, |t| t.clear_slot(held.slot() as usize));
        assert_eq!(reserved_sends(), sends);
    }

    /// A reservation the row did not fill is freed with the parent's generation: the handle stays stale and the next grant
    /// there takes the generation after it. One at the top generation is parked.
    #[test]
    fn leftover_reservation_freed_by_generation() {
        let _g = wguard();
        let child = wtask(46);
        let held = CapHandle::pack_checked(ty::ENDPOINT, 5, 9).expect("handle fields fit");
        let top = CapHandle::pack_checked(ty::PORT, u32::from(CapHandle::MAX_GENERATION), 10).expect("handle fields fit");
        assert_eq!(reserve(&child, held, CapPerms::WRITE, RESERVED_EP), Some(true));
        assert_eq!(reserve(&child, top, CapPerms::READ, 7), Some(true));
        let parked = cap_store::with_table(child.tid, |t| {
            t.clear_slot(10);
            let one = t.parked();
            t.release_reserved_all();
            (one, t.parked())
        });
        assert_eq!(parked, Some((1, 1)), "a reservation at the top generation was not parked");
        assert_eq!(cap_store::get(child.tid, Cap::<Endpoint>::from_raw(held), CapPerms::WRITE), Err(CapError::Stale));
        let mut at_held = None;
        while let Some(c) = cap_store::grant::<Port>(child.tid, CapPerms::READ, 8) {
            if c.raw().slot() == held.slot() {
                at_held = Some(c.raw().generation());
            }
        }
        assert_eq!(at_held, Some(6), "the freed slot did not keep the parent's generation");
    }

    /// A badge, an op mask, a deadline or a derive each fail `plain_root`.
    #[test]
    fn only_a_plain_root_stands_for_a_row_capability() {
        let _g = wguard();
        let (a, b) = (wtask(44), wtask(45));
        let plain = root(&a, CapPerms::RW_DELEGATE, 5);
        let badged: Cap<Port> = cap_store::grant_badged(a.tid, CapPerms::RW, 3, 9).unwrap();
        let masked: Cap<Port> = cap_store::grant_op_masked(a.tid, CapPerms::RW, 3, 0, 0b101).unwrap();
        let timed = root_with(&a, CapPerms::RW, 5, Warrant { expiry_ns: 1000, ..Warrant::ROOT });
        let derived = dup(&a, &b, plain).unwrap();
        let is_plain = |t: &Task, h: CapHandle| cap_store::with_table(t.tid, |tb| tb.plain_root(h)).unwrap().is_some();
        assert!(is_plain(&a, plain), "an unbadged root is plain");
        assert!(!is_plain(&a, badged.raw()), "a badge is not plain");
        assert!(!is_plain(&a, masked.raw()), "an op mask is not plain");
        assert!(!is_plain(&a, timed), "a deadline is not plain");
        assert!(!is_plain(&b, derived), "a derived copy is not plain");
        let gone = CapHandle::pack_checked(ty::PORT, 9, 60).expect("handle fields fit");
        assert!(!is_plain(&a, gone), "a handle that names nothing is not plain");
    }

    /// A directory a row granted is a plain root with its classes, and a fork's child gets it at the same handle with all of
    /// them: neither fewer nor those of whoever held the slot before.
    #[test]
    fn forked_directory_keeps_its_classes() {
        use azos_abi::cap::DirRights;
        use crate::cap::targets::File;
        let _g = wguard();
        host_needs!(crate::cap::SLOT_EXT, "CONFIG_CAP_SLOT_EXT=y");
        let (a, b) = (wtask(44), wtask(45));
        let rights = DirRights::LIST | DirRights::READ | DirRights::CREATE;
        let d = crate::file_cap::file_tree_grant_cap(a.tid, "/fat", rights).expect("granted").raw();
        let (perms, res) = cap_store::with_table(a.tid, |t| t.peek_raw(d).map(|(_, p, r)| (p, r))).flatten().unwrap();
        let ext = cap_store::with_table(a.tid, |t| t.plain_root(d)).flatten().expect("a row's directory is a plain root");
        let filled = cap_store::with_table(b.tid, |t| t.reserve_at(d, perms, res) && t.fill_reserved(d, perms, res, ext, &Warrant::ROOT));
        assert_eq!(filled, Some(true));
        assert_eq!(cap_store::with_table(b.tid, |t| t.dir_rights(d)).flatten(), Some(rights));

        let masked: Cap<File> = cap_store::grant_op_masked(a.tid, CapPerms::READ, res, 0, 0b101).unwrap();
        assert_eq!(cap_store::with_table(a.tid, |t| t.plain_root(masked.raw())).flatten(), None, "an op mask is not plain");
    }

    /// What a template keeps of a row's capability makes the same one again, or says that the minter has to: a mask, a badge, a
    /// deadline or a quota is never left out in silence.
    #[test]
    fn row_entry_drops_no_caveat() {
        use azos_abi::cap::DirRights;
        use crate::cap::{targets::File, CapExt, RowEntry};
        let _g = wguard();
        let (a, b) = (wtask(44), wtask(45));
        let entry = |h: CapHandle| cap_store::with_table(a.tid, |t| t.row_entry(h)).unwrap();
        let masked: Cap<Port> = cap_store::grant_op_masked(a.tid, CapPerms::RW, 3, 0, 0b101).unwrap();
        let timed = root_with(&a, CapPerms::RW, 5, Warrant { expiry_ns: 1000, ..Warrant::ROOT });
        for (what, h) in [("an op mask", masked.raw()), ("a deadline", timed)] {
            assert_eq!(entry(h), RowEntry::Unknown, "{what}");
        }
        let mut plain = vec![root(&a, CapPerms::RW_DELEGATE, 5)];
        if crate::cap::SLOT_EXT {
            let badged: Cap<Port> = cap_store::grant_badged(a.tid, CapPerms::RW, 3, 9).unwrap();
            assert_eq!(entry(badged.raw()), RowEntry::Unknown, "a badge");
            plain.push(crate::file_cap::file_tree_grant_cap(a.tid, "/fat", DirRights::WORK).expect("granted").raw());
        }
        let mut words = vec![RowEntry::Unknown.word(), RowEntry::Nothing.word()];
        for h in plain {
            let RowEntry::Plain { kind, perms, above, resource } = entry(h) else { panic!("{h:?} is plain") };
            words.push(entry(h).word());
            let ext = CapExt { rights_hi: above, ..CapExt::NONE };
            let again = cap_store::with_table(b.tid, |t| t.grant_warranted(kind, perms, resource, ext, Warrant::ROOT)).flatten().unwrap();
            let look = |tid: u32, h: CapHandle| cap_store::with_table(tid, |t| (t.peek_raw(h), t.ext_of(h), t.dir_rights(h))).unwrap();
            assert_eq!(look(a.tid, h), look(b.tid, again));
            let _ = Cap::<File>::from_raw(again);
        }
        let n = words.len();
        words.sort_unstable();
        words.dedup();
        assert_eq!(words.len(), n, "two entries share a word of the seal");
    }

    /// At most `WARRANT_DEPTH_MAX + 1` passes. A pass clears one level when each link sits in a lower table.
    #[test]
    fn the_sweep_is_bounded_by_the_depth() {
        let _g = wguard();
        let n = WARRANT_DEPTH_MAX + 1;
        assert!(WARRANT_SLOT0 + n <= azos_sched::task::MAX_TASKS, "the chain needs {n} table slots");

        let tasks: Vec<Task> = (0..n).map(|i| wtask(WARRANT_SLOT0 + n - 1 - i)).collect();
        let r = root(&tasks[0], CapPerms::RW_DELEGATE, 5);
        let mut cur = r;
        for i in 1..n {
            cur = dup(&tasks[i - 1], &tasks[i], cur).unwrap();
        }
        cap_store::revoke(tasks[0].tid, ch(r));
        let st = cap_store::last_sweep();
        assert_eq!(st.revoked as usize, WARRANT_DEPTH_MAX, "every link went");
        assert_eq!(st.passes as usize, WARRANT_DEPTH_MAX + 1, "one pass a level, and the pass that finds none");
        assert!(
            (st.examined as usize) <= st.passes as usize * azos_sched::task::MAX_TASKS * crate::cap::MAX_CAPS_PER_TASK,
            "the work is bounded by passes x tables x slots"
        );
        assert!(tasks.iter().skip(1).all(|t| cap_store::occupied(t.tid) == 0));

        let (a, b) = (wtask(44), wtask(45));
        let r = root(&a, CapPerms::RW_DELEGATE, 5);
        let width = crate::cap::MAX_CAPS_PER_TASK.min(100);
        for _ in 0..width {
            dup(&a, &b, r).unwrap();
        }
        cap_store::revoke(a.tid, ch(r));
        let st = cap_store::last_sweep();
        assert_eq!((st.revoked as usize, st.passes), (width, 2), "a wide tree is one pass and the confirming one");
        assert_eq!(cap_store::occupied(b.tid), 0);
    }


    #[test]
    fn derive_and_revoke_are_recorded_with_their_provenance() {
        use azos_decision::{ProvenanceRecord, Rule};
        let _g = wguard();
        let (a, b) = (wtask(44), wtask(45));
        let before = azos_decision::total();
        let r = root(&a, CapPerms::RW_DELEGATE, 5);
        let b1 = dup(&a, &b, r).unwrap();
        cap_store::revoke(a.tid, ch(r));
        let mut recs = Vec::new();
        azos_decision::for_each(|x| {
            if x.seq > before {
                recs.push(*x);
            }
        });
        let find = |rule: Rule, subject: u32| recs.iter().find(|x| x.rule == rule as u8 && x.subject == subject).copied();
        let d = find(Rule::CapDerive, key(&b)).expect("the derive left a record");
        assert_eq!((d.n[0], d.n[1]), (rref(&b, b1), rref(&a, r)), "the copy and the warrant it came from");
        let p = ProvenanceRecord::from_record(&d);
        assert_eq!((p.warrant, p.parent), (rref(&b, b1), rref(&a, r)));
        assert_ne!(p.present & azos_decision::PRESENT_AUTHORITY, 0, "the fill says it captured the authority");
        let direct = find(Rule::CapRevoke, key(&a)).expect("the revoke left a record");
        assert_eq!((direct.n[0], direct.n[1], direct.n[2]), (rref(&a, r), 0, 0), "a root, revoked directly");
        let desc = find(Rule::CapRevoke, key(&b)).expect("so did the descendant it took");
        assert_eq!((desc.n[0], desc.n[1], desc.n[2]), (rref(&b, b1), rref(&a, r), 1), "revoked as a descendant of the root");
    }

    // A weak warrant resolves read-only. A `shadow = true` table makes every grant into it weak.


    fn shadow_records(since: u64) -> Vec<azos_decision::Record> {
        let mut v = Vec::new();
        azos_decision::for_each(|x| {
            if x.seq > since && x.rule == azos_decision::Rule::ShadowRefusal as u8 {
                v.push(*x);
            }
        });
        v
    }

    /// `canary_weak_drops_mask`: the `WEAK` bit is left out of `hot_flags` and the write assertions go red.
    #[test]
    fn a_weak_root_resolves_read_only_and_a_refused_write_is_recorded() {
        let _g = wguard();
        let a = wtask(44);
        let weak = root_with(&a, CapPerms::RW_DELEGATE, 5, Warrant::WEAK_ROOT);
        let strong = root(&a, CapPerms::RW_DELEGATE, 6);
        assert!(warrant(&a, weak).is_weak() && !warrant(&a, strong).is_weak());
        assert_eq!(cap_store::get(a.tid, ch(weak), CapPerms::READ), Ok(5));
        assert_eq!(cap_store::get(a.tid, ch(strong), CapPerms::WRITE), Ok(6), "a strong slot is untouched");
        let held = cap_store::with_table(a.tid, |t| t.peek_raw(weak)).flatten().unwrap();
        assert_eq!(held.1, CapPerms::READ, "the table reports what the slot resolves with");

        let before = azos_decision::total();
        assert_eq!(cap_store::get(a.tid, ch(weak), CapPerms::WRITE), Err(CapError::MissingPerms));
        assert_eq!(cap_store::get(a.tid, ch(weak), CapPerms::DUP), Err(CapError::MissingPerms), "no DUP: not delegable");
        assert_eq!(cap_store::get(a.tid, ch(strong), CapPerms::WRITE), Ok(6));

        let recs = shadow_records(before);
        assert_eq!(recs.len(), 2, "{recs:?}");
        let w = recs[0].n[2];
        assert_eq!(recs[0].n[0], azos_decision::Rule::CapDenial as u64, "the rule that would have refused");
        assert_eq!((w & 0xff, (w >> 16) & 0xffff, w >> 32), (CapPerms::WRITE.bits() as u64, weak.slot() as u64, 1));
        assert_eq!(recs[1].n[2] >> 32, 2);
        // A loop adds one record, not one per refusal.
        for _ in 0..2 {
            let _ = cap_store::get(a.tid, ch(weak), CapPerms::WRITE);
        }
        assert_eq!(shadow_records(before).len(), 3);
    }


    #[test]
    fn a_weak_slot_that_never_had_write_records_nothing() {
        let _g = wguard();
        let a = wtask(44);
        let ro = root_with(&a, CapPerms::READ, 5, Warrant::WEAK_ROOT);
        let before = azos_decision::total();
        assert_eq!(cap_store::get(a.tid, ch(ro), CapPerms::WRITE), Err(CapError::MissingPerms));
        assert!(shadow_records(before).is_empty());
    }

    /// The weak bit left out of the published word. This one shows the canary is what does it.
    #[test]
    fn the_canary_that_drops_the_mask_lets_a_write_through() {
        let _g = wguard();
        let a = wtask(44);
        crate::cap::canary_weak_drops_mask(true);
        let weak = root_with(&a, CapPerms::RW, 5, Warrant::WEAK_ROOT);
        let leaked = cap_store::get(a.tid, ch(weak), CapPerms::WRITE);
        crate::cap::canary_weak_drops_mask(false);
        assert_eq!(leaked, Ok(5), "the canary did not discriminate");
        let weak = root_with(&a, CapPerms::RW, 6, Warrant::WEAK_ROOT);
        assert_eq!(cap_store::get(a.tid, ch(weak), CapPerms::WRITE), Err(CapError::MissingPerms));
    }


    #[test]
    fn a_derive_chain_from_a_weak_warrant_stays_weak() {
        use crate::cap::{caveat, derive_warrant, narrow_warrant, Caveat, Caveats, DeriveSpec};
        let mut w = Warrant::WEAK_ROOT;
        let mut perms = CapPerms::ALL;
        for (i, spec) in [
            DeriveSpec::SAME,
            DeriveSpec { rights: Some(CapPerms::RW), ..DeriveSpec::SAME },
            DeriveSpec { expiry_ns: 9_000, ..DeriveSpec::SAME },
            DeriveSpec { caveats: Caveats::NONE.with(Caveat::new(caveat::QUOTA, 4)).unwrap(), ..DeriveSpec::SAME },
        ]
        .into_iter()
        .enumerate()
        {
            let (p, d) = derive_warrant(0x1000 + i as u64, perms, &w, &spec).unwrap();
            assert!(d.is_weak(), "link {i} lost the bit");
            assert_eq!(d.depth as usize, i + 1);
            let (_, n) = narrow_warrant(p, &d, &DeriveSpec::SAME).unwrap();
            assert!(n.is_weak(), "a move lost the bit");
            (perms, w) = (p, d);
        }

        let _g = wguard();
        let a = wtask(44);
        let h = root_with(&a, perms, 7, w);
        assert!(warrant(&a, h).is_weak());
        assert_eq!(cap_store::get(a.tid, ch(h), CapPerms::READ), Ok(7));
        assert_eq!(cap_store::get(a.tid, ch(h), CapPerms::WRITE), Err(CapError::MissingPerms));

        let (src, weak) = (CapPerms::READ, Warrant::WEAK_ROOT);
        assert_eq!(derive_warrant(1, src, &weak, &DeriveSpec { rights: Some(CapPerms::WRITE), ..DeriveSpec::SAME }), Err(CapError::MissingPerms));
    }

    /// The table is marked before the row is seeded. The mark dies with the table.
    #[test]
    fn a_shadow_tasks_table_makes_every_grant_weak() {
        let _g = wguard();
        let (a, b) = (wtask(44), wtask(45));
        let early = root(&a, CapPerms::RW_DELEGATE, 1);
        assert!(!cap_store::mark_weak(a.tid), "a table that holds something is not marked");
        cap_store::revoke(a.tid, ch(early));
        assert!(cap_store::mark_weak(a.tid));
        let first = root(&a, CapPerms::RW_DELEGATE, 1);
        assert_eq!(cap_store::get(a.tid, ch(first), CapPerms::READ), Ok(1));
        let before = azos_decision::total();
        assert_eq!(cap_store::get(a.tid, ch(first), CapPerms::WRITE), Err(CapError::MissingPerms));

        let recs = shadow_records(before);
        assert_eq!(recs.iter().map(|r| (r.subject, r.verdict)).collect::<Vec<_>>(), vec![(a.tid, azos_decision::Verdict::Refuse as u8)]);
        let seeded = root(&a, CapPerms::RW_DELEGATE, 2);
        let badged: Cap<Port> = cap_store::grant_badged(a.tid, CapPerms::RW, 3, 9).unwrap();
        for (h, res) in [(seeded, 2), (badged.raw(), 3)] {
            assert!(warrant(&a, h).is_weak());
            assert_eq!(cap_store::get(a.tid, ch(h), CapPerms::READ), Ok(res));
            assert_eq!(cap_store::get(a.tid, ch(h), CapPerms::WRITE), Err(CapError::MissingPerms));
        }

        let theirs = root(&b, CapPerms::RW_DELEGATE, 4);
        let lent = dup(&b, &a, theirs).unwrap();
        assert!(warrant(&a, lent).is_weak());
        assert_eq!(cap_store::get(a.tid, ch(lent), CapPerms::WRITE), Err(CapError::MissingPerms));
        assert_eq!(cap_store::get(b.tid, ch(theirs), CapPerms::WRITE), Ok(4), "the lender keeps its own");

        assert_eq!(dup(&a, &b, seeded), Err(CapError::MissingPerms));

        cap_store::reset(a.tid);
        let c = wtask(44);
        let fresh = root(&c, CapPerms::RW, 8);
        assert!(!warrant(&c, fresh).is_weak());
        assert_eq!(cap_store::get(c.tid, ch(fresh), CapPerms::WRITE), Ok(8));
        assert!(!cap_store::mark_weak(0), "no task, no mark");
    }

    /// The weak bit travels with the warrant, not with the table: a kernel copy
    /// or move out of a shadow table lands weak in a strong one.
    #[test]
    fn a_shadow_tables_capability_stays_weak_in_a_strong_table() {
        let _g = wguard();
        let (a, b, c) = (wtask(44), wtask(45), wtask(46));
        assert!(cap_store::mark_weak(a.tid), "an empty shadow table is always marked");
        let held = root(&a, CapPerms::ALL, 5);
        assert_eq!(cap_store::get(a.tid, ch(held), CapPerms::READ), Ok(5));
        assert_eq!(cap_store::get(a.tid, ch(held), CapPerms::WRITE), Err(CapError::MissingPerms));
        assert_eq!(dup(&a, &b, held), Err(CapError::MissingPerms), "a weak slot has no TRANSFER");

        let kmove = |from: &Task, to: &Task, x: CapXfer| {
            let mut out = [azos_abi::cap::CAP_NULL; 1];
            cap_store::move_kernel(from.tid, to.tid, &[x], &mut out).map(|_| out[0])
        };
        let regain = CapXfer { rights: Some(CapPerms::RW), ..CapXfer::new(held, true) };
        assert_eq!(kmove(&a, &b, regain), Err(CapError::MissingPerms), "a copy cannot ask for WRITE back");
        let read_only = |t: &Task, h: CapHandle| {
            assert!(warrant(t, h).is_weak(), "tid {} holds a strong copy", t.tid);
            assert_eq!(cap_store::get(t.tid, ch(h), CapPerms::READ), Ok(5));
            assert_eq!(cap_store::get(t.tid, ch(h), CapPerms::WRITE), Err(CapError::MissingPerms));
        };
        let copy = kmove(&a, &b, CapXfer::new(held, true)).unwrap();
        read_only(&b, copy);
        let mine = root(&b, CapPerms::RW, 6);
        assert_eq!(cap_store::get(b.tid, ch(mine), CapPerms::WRITE), Ok(6), "the strong table's own slot is untouched");
        let moved = kmove(&b, &c, CapXfer::new(copy, false)).unwrap();
        read_only(&c, moved);
    }

    /// The revoke event carries the permissions as granted. `peek_raw` carries the masked ones.
    #[test]
    fn a_weak_slot_is_released_as_the_right_it_was_granted() {
        use std::sync::Mutex as M;
        static EVENTS: M<Vec<cap_store::CapEvent>> = M::new(Vec::new());
        fn hook(e: cap_store::CapEvent) {
            EVENTS.lock().unwrap().push(e);
        }
        let _g = wguard();
        let a = wtask(44);
        assert!(cap_store::mark_weak(a.tid));
        let grant = |perms, res| {
            cap_store::with_table(a.tid, |t| t.grant_warranted(ty::SOCKET, perms, res, CapExt::NONE, Warrant::ROOT))
                .flatten()
                .unwrap()
        };
        let (wend, wr_only) = (grant(CapPerms::WRITE, 9), grant(CapPerms::RW, 11));
        let (masked, stored) = cap_store::with_table(a.tid, |t| (t.peek_raw(wend), t.peek_stored(wend))).unwrap();
        assert_eq!(masked.unwrap().1, CapPerms::NONE, "authority: a weak write end holds nothing");
        assert_eq!(stored.unwrap().1, CapPerms::WRITE, "bookkeeping: it is still a write end");


        cap_store::set_cap_event_hook(hook);
        EVENTS.lock().unwrap().clear();
        assert!(cap_store::delete_moved(a.tid, wr_only));
        cap_store::set_cap_event_hook(|_| {});
        let ev = EVENTS.lock().unwrap().clone();
        assert_eq!(
            ev.iter().filter_map(|e| match e {
                cap_store::CapEvent::Revoked { kind, perms, resource, .. } => Some((*kind, *perms, *resource)),
                _ => None,
            }).collect::<Vec<_>>(),
            vec![(ty::SOCKET, CapPerms::RW, 11)]
        );
    }

    /// A weak slot's word grants nothing, so the send cache never holds it.
    #[test]
    fn a_send_the_cached_word_declines_is_recorded_by_the_full_resolve() {
        use crate::cap::targets::Endpoint;
        let _g = wguard();
        let (a, b) = (wtask(44), wtask(45));
        assert!(cap_store::mark_weak(a.tid));
        let weak: Cap<Endpoint> = cap_store::grant(a.tid, CapPerms::RW, 3).unwrap();
        let strong: Cap<Endpoint> = cap_store::grant(b.tid, CapPerms::RW, 3).unwrap();
        let word = |t: &Task, c: Cap<Endpoint>| cap_store::slot_word(cap_store::table_of(t.tid).unwrap(), c.raw());
        let grants = |t: &Task, c: Cap<Endpoint>| crate::cap::CapTable::word_grants(word(t, c), c.raw(), ty::ENDPOINT, CapPerms::WRITE);
        assert_eq!(grants(&b, strong), Some(3), "a strong slot's word grants the send");
        assert_eq!(grants(&a, weak), None, "a weak slot's word does not");
        let before = azos_decision::total();
        assert_eq!(cap_store::get(a.tid, weak, CapPerms::WRITE), Err(CapError::MissingPerms));
        let recs = shadow_records(before);
        assert_eq!(recs.len(), 1, "the fall-through recorded it: {recs:?}");
        assert_eq!(recs[0].subject, a.tid);
        let w = recs[0].n[2];
        assert_eq!((w & 0xff) as u8, CapPerms::WRITE.bits());
        assert_eq!(((w >> 8) & 0xff) as u8, ty::ENDPOINT.raw());
        assert_eq!(cap_store::get(b.tid, strong, CapPerms::WRITE), Ok(3));
        assert_eq!(shadow_records(before).len(), 1, "a strong holder is not a shadow refusal");
    }

    /// A query the slot would have failed anyway records nothing.
    #[test]
    fn a_presence_query_a_weak_slot_fails_is_recorded() {
        let _g = wguard();
        let (a, b) = (wtask(44), wtask(45));
        assert!(cap_store::mark_weak(a.tid));
        let grant = |t: &Task, kind, perms, res| {
            cap_store::with_table(t.tid, |tb| tb.grant_warranted(kind, perms, res, CapExt::NONE, Warrant::ROOT)).flatten().unwrap()
        };
        let _w = grant(&a, ty::FILE, CapPerms::RW, 6);
        let _ro = grant(&a, ty::SOCKET, CapPerms::READ, 7);
        let _s = grant(&b, ty::FILE, CapPerms::READ, 6);
        let before = azos_decision::total();
        let holds = |t: &Task, f: &dyn Fn(&crate::cap::CapTable) -> bool| cap_store::with_table(t.tid, |tb| f(tb)).unwrap();

        assert!(holds(&a, &|t| t.holds_kind_with(ty::FILE, CapPerms::READ)), "READ survives the mask");
        assert!(shadow_records(before).is_empty(), "a granted query records nothing");
        assert!(!holds(&a, &|t| t.holds_kind_with(ty::FILE, CapPerms::WRITE)));
        assert_eq!(shadow_records(before).len(), 1, "holds_kind_with (count 1)");
        assert!(!holds(&a, &|t| t.holds_kind_resource_with(ty::FILE, 6, CapPerms::WRITE)));
        assert_eq!(shadow_records(before).len(), 2, "holds_kind_resource_with (count 2)");
        assert!(!holds(&a, &|t| t.holds_kind_resource_uncontained(ty::FILE, 6, CapPerms::WRITE)));
        assert_eq!(shadow_records(before).len(), 2, "holds_kind_resource_uncontained (count 3 is not a record)");
        assert!(!holds(&a, &|t| t.holds_kind_where(ty::FILE, CapPerms::WRITE, |r| r == 6)));
        assert_eq!(shadow_records(before).len(), 3, "holds_kind_where (count 4)");

        let n = shadow_records(before).len();
        for _ in 0..4 {
            assert!(!holds(&a, &|t| t.holds_kind_with(ty::SOCKET, CapPerms::WRITE)));
        }
        assert_eq!(shadow_records(before).len(), n);

        assert!(!holds(&b, &|t| t.holds_kind_with(ty::FILE, CapPerms::WRITE)));
        assert_eq!(shadow_records(before).len(), n);
        for r in shadow_records(before) {
            assert_eq!(r.subject, a.tid);
        }
    }

}

/// aarch64 runs `cmp`/`sbc`/`csdb`. The masked index is the index in bounds and 0 past it.
/// `sbc {m}, xzr, xzr` replaced by `mov {m}, #-1` fails `mask_zero_out_of_bounds`.
#[cfg(test)]
mod nospec_tests {
    use azos_limits::nospec::{array_index_nospec, get, mask, ENABLED};

    #[test]
    fn the_mask_is_all_ones_in_bounds() {
        for size in [1usize, 2, 7, 64, 256, 611] {
            for index in 0..size {
                assert_eq!(mask(index, size), usize::MAX, "{index} < {size}");
                assert_eq!(array_index_nospec(index, size), index);
            }
        }
    }

    #[test]
    fn mask_zero_out_of_bounds() {
        for size in [1usize, 2, 7, 64, 256, 611] {
            for index in [size, size + 1, 511, usize::MAX / 2, usize::MAX] {
                if index < size { continue; }
                assert_eq!(mask(index, size), 0, "{index} >= {size}");
                if ENABLED {
                    assert_eq!(array_index_nospec(index, size), 0, "{index} >= {size}");
                }
            }
        }
    }

    #[test]
    fn get_matches_slice_get() {
        let t = [10u32, 11, 12];
        for i in (0..8).chain([usize::MAX / 2, usize::MAX]) {
            assert_eq!(get(&t, i), t.get(i), "{i}");
        }
    }

    #[test]
    fn outside_table_slot_is_stale() {
        use crate::cap::{targets::Socket, Cap, CapError, CapTable, MAX_CAPS_PER_TASK};
        use azos_abi::cap::{CapHandle, CapPerms, ty};
        // The 9-bit field reaches 511: a 512-slot table leaves no slot past its end.
        host_needs!(MAX_CAPS_PER_TASK < 512, "CONFIG_MAX_CAPS_PER_TASK=256");
        let t = CapTable::empty();
        let h = t.grant_raw(ty::SOCKET, CapPerms::READ, 7).unwrap();
        let past = CapHandle::pack_checked(ty::SOCKET, h.generation(), MAX_CAPS_PER_TASK as u32).expect("handle fields fit");
        let cap: Cap<Socket> = Cap::from_raw(past);
        assert_eq!(t.get(cap, CapPerms::READ), Err(CapError::Stale));
        assert!(t.peek_raw(past).is_none());
        assert!(!t.revoke_raw(past));
        assert_eq!(t.get(Cap::<Socket>::from_raw(h), CapPerms::READ), Ok(7));
    }
}
