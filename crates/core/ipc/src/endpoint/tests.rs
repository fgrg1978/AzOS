// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use super::*;

const SERVER: u32 = 1;
const CLIENT: u32 = 2;
const THIRD: u32 = 3;
const HEIR: u32 = 4;

/// Minting and a generation sweep walk every cap table. The host suites share them.
fn setup() -> std::sync::MutexGuard<'static, ()> {
    let g = crate::harness::serial();
    // topology-tests resolves only bound TIDs. ipc-tests is identity-mapped and `shim_bind` only checks the slot.
    for tid in [SERVER, CLIENT, THIRD, HEIR] {
        azos_sched::shim_bind(tid, tid as usize);
    }
    __endpoint_reset_for_tests();
    crate::cap_store::reset(SERVER);
    crate::cap_store::reset(CLIENT);
    crate::cap_store::reset(THIRD);
    crate::cap_store::reset(HEIR);
    for tid in [SERVER, CLIENT, THIRD, HEIR] {
        resolve_cache::clear(tid as usize);
    }
    glue::refuse_rebind(None);
    glue::GRACE.store(0, Ordering::SeqCst);
    g
}

/// Every slot of a fresh pool holds an endpoint nobody serves.
fn full_pool() -> Vec<u32> {
    (0..MAX_ENDPOINTS).map(|i| create_core(UNCLAIMED, Some(format!("full{i}").as_bytes()), false).expect("a fresh pool has room").0).collect()
}

/// Every slot waits out a grace period of `looks` looks.
fn pool_in_grace(looks: u64) {
    glue::GRACE.store(looks, Ordering::SeqCst);
    for r in full_pool() {
        destroy_ref(r).expect("live");
    }
    assert!((0..MAX_ENDPOINTS).all(slot_held));
}

/// **A create that finds only slots in their grace period waits for one.** Servers that come and go faster than a grace
/// period are not told the pool is full, whoever they are.
#[test]
fn create_awaits_returning_slot() {
    let _g = setup();
    pool_in_grace(3);
    let made = endpoint_create(SERVER);
    glue::GRACE.store(0, Ordering::SeqCst);
    assert!(made.is_some(), "refused with every endpoint destroyed");
}

/// A grace period that does not end, or a pool of live endpoints, still refuses.
#[test]
fn create_awaits_no_live_slot() {
    let _g = setup();
    pool_in_grace(u64::MAX);
    assert!(endpoint_create(SERVER).is_none(), "a slot in its grace period was handed out");
    __endpoint_reset_for_tests();
    glue::GRACE.store(1, Ordering::SeqCst);
    full_pool();
    let full = endpoint_create(SERVER);
    glue::GRACE.store(0, Ordering::SeqCst);
    assert!(full.is_none(), "a pool of live endpoints");
}

/// Canaries: skip the walk in `CapTable::clear_all` and the count stays 2 after `reset(THIRD)`. Count `RW` as a sender and the first count reads 1.
#[test]
fn send_capabilities_are_counted_exactly_through_every_table_change() {
    use crate::cap::targets::Endpoint as Ep;
    let _g = setup();
    crate::cap::senders::set_hooks(sender_delta, flush_notices);
    let r = endpoint_create(SERVER).unwrap();
    let srv = objref::grant_packed::<Ep>(SERVER, CapPerms::RW_DELEGATE, r).unwrap();
    assert_eq!(senders_of(r), Some(0), "the server's RW is its receive right, not a sender");
    let c = objref::grant_packed::<Ep>(CLIENT, CapPerms::WRITE.union(CapPerms::TRANSFER), r).unwrap();
    assert_eq!(senders_of(r), Some(1));
    let moved = crate::cap_store::move_cap(CLIENT, THIRD, c.raw(), None).unwrap();
    assert_eq!(senders_of(r), Some(1), "a move is not a new sender");
    crate::cap_store::move_cap(SERVER, CLIENT, srv.raw(), Some(CapPerms::WRITE)).unwrap();
    assert_eq!(senders_of(r), Some(2));
    let h = crate::cap_store::with_table(THIRD, |t| t.grant_raw(ty::ENDPOINT, CapPerms::WRITE, r))
        .flatten()
        .unwrap();
    assert_eq!(senders_of(r), Some(3));
    crate::cap_store::with_table(THIRD, |t| t.clear_slot(h.slot() as usize));
    assert_eq!(senders_of(r), Some(2));
    let _ = moved;
    crate::cap_store::reset(THIRD);
    assert_eq!(senders_of(r), Some(1), "the table wipe did not count its send capability out");
    assert_eq!(NOTICE[0].load(Ordering::Relaxed), 0, "no notice with a sender left");
    assert_eq!(endpoint_inherit_at_fork(SERVER, THIRD), 1);
    assert_eq!(senders_of(r), Some(2), "the inherited grant is a sender");
    crate::cap_store::reset(THIRD);
    assert_eq!(senders_of(r), Some(1));
    crate::cap_store::reset(CLIENT);
    assert_eq!(senders_of(r), Some(0));
    let stale = objref::grant_packed::<Ep>(CLIENT, CapPerms::WRITE, r).unwrap();
    destroy_ref(r).unwrap();
    crate::cap_store::revoke(CLIENT, stale);
    assert_eq!(senders_of(r), None);
}

/// Canaries: a new endpoint per grant makes the two references unequal. Let `host_key` accept `UNCLAIMED` and the sentinel line fails.
#[test]
fn a_kernel_hosted_endpoint_is_one_object_per_interface_owned_by_the_kernel() {
    use crate::cap::targets::Endpoint as Ep;
    let _g = setup();
    assert_eq!(host_key(kernel_host(7)), Some(7));
    assert_eq!(host_key(UNCLAIMED), None, "the unclaimed sentinel is not a kernel host");
    assert_eq!(host_key(SWAP_OPEN), None);
    assert_eq!(host_key(SERVER), None, "a task is not a kernel host");
    assert_eq!(host_key(KERNEL_HOST_BASE), None, "key 0 names nothing");
    let a = kernel_endpoint_cap(CLIENT, CapPerms::READ, 3, 0).expect("first grant creates");
    let b = kernel_endpoint_cap(THIRD, CapPerms::READ, 3, 9).expect("second grant reuses");
    let c = kernel_endpoint_cap(CLIENT, CapPerms::READ, 4, 0).expect("another interface");
    let r_of = |tid, cap: crate::cap::Cap<Ep>| crate::cap_store::with_table(tid, |t| t.peek_raw(cap.raw()).map(|x| x.2)).flatten();
    assert_eq!(r_of(CLIENT, a), r_of(THIRD, b), "one endpoint per interface");
    assert_ne!(r_of(CLIENT, a), r_of(CLIENT, c));
    assert_eq!(endpoint_live_count(), 2);
    assert_eq!(host_key_of_ref(r_of(CLIENT, a).unwrap()), Some(3));
    assert_eq!(host_key_of_ref(r_of(CLIENT, c).unwrap()), Some(4));
    // Badge 0 is the unbadged resource. A non-zero badge is stamped in the slot.
    assert_eq!(crate::cap_store::with_table(THIRD, |t| t.ext_of(b.raw()).map(|e| e.badge)).flatten(), Some(9));
    assert_eq!(crate::cap_store::with_table(CLIENT, |t| t.ext_of(a.raw()).map(|e| e.badge)).flatten(), Some(0));
    assert!(kernel_endpoint_cap(CLIENT, CapPerms::READ, 0, 0).is_none());
    assert!(kernel_endpoint_cap(CLIENT, CapPerms::READ, KERNEL_HOST_KEYS, 0).is_none());
}

#[test]
fn racing_grants_make_one_endpoint() {
    let _g = setup();
    let tids = [SERVER, CLIENT, THIRD, HEIR];
    for round in 0..300u32 {
        __endpoint_reset_for_tests();
        for t in tids {
            crate::cap_store::reset(t);
        }
        let go = std::sync::Barrier::new(tids.len());
        let refs: Vec<Option<u32>> = std::thread::scope(|s| {
            let handles: Vec<_> = tids
                .iter()
                .map(|&t| {
                    let go = &go;
                    s.spawn(move || {
                        go.wait();
                        let cap = kernel_endpoint_cap(t, CapPerms::READ, 5, 0).expect("grant");
                        crate::cap_store::with_table(t, |tb| tb.peek_raw(cap.raw()).map(|x| x.2)).flatten()
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        assert_eq!(endpoint_live_count(), 1, "round {round}: a duplicate endpoint");
        assert!(refs.iter().all(|r| r.is_some() && *r == refs[0]), "round {round}: {refs:?}");
    }
}

/// Canaries: drop the fallback in `endpoint_resolve` and the `READ`-only and contained rows fail. Let the fallback accept a task-hosted endpoint and the last assertion fails.
#[test]
fn any_right_calls_a_kernel_hosted_endpoint_and_a_task_hosted_one_needs_write() {
    let _g = setup();
    crate::cap::degraded_set(false);
    let host = kernel_endpoint_cap(CLIENT, CapPerms::READ, 3, 5).unwrap();
    let d = endpoint_resolve(CLIENT, host.raw().to_word()).expect("READ alone calls it");
    assert_eq!(host_key(d.owner), Some(3));
    let ex = kernel_endpoint_cap(CLIENT, CapPerms::EXEC, 3, 6).unwrap();
    assert!(endpoint_resolve(CLIENT, ex.raw().to_word()).is_ok(), "EXEC alone calls it");
    let none = kernel_endpoint_cap(CLIENT, CapPerms::NONE, 3, 7).unwrap();
    assert!(endpoint_resolve(CLIENT, none.raw().to_word()).is_err(), "no right, no call");

    let rw = kernel_endpoint_cap(CLIENT, CapPerms::RW, 3, 8).unwrap();
    crate::cap::degraded_set(true);
    let contained = endpoint_resolve(CLIENT, rw.raw().to_word());
    crate::cap::degraded_set(false);
    assert_eq!(host_key(contained.expect("containment does not stop the call").owner), Some(3));

    let r = endpoint_create(SERVER).unwrap();
    let ro = objref::grant_packed::<crate::cap::targets::Endpoint>(CLIENT, CapPerms::READ, r).unwrap();
    assert_eq!(
        endpoint_resolve(CLIENT, ro.raw().to_word()),
        Err(EndpointCapError::Cap(CapError::MissingPerms)),
    );
}

/// Canary: ignore the badge in the predicate and the wrong-badge row finds the capability.
#[test]
fn lookup_by_interface_and_badge_finds_the_right_capability() {
    let _g = setup();
    let a = kernel_endpoint_cap(CLIENT, CapPerms::READ, 3, 5).unwrap();
    let b = kernel_endpoint_cap(CLIENT, CapPerms::READ, 3, 6).unwrap();
    let other = kernel_endpoint_cap(CLIENT, CapPerms::READ, 4, 5).unwrap();
    let find = |key: u16, badge: u32| {
        crate::cap_store::with_table(CLIENT, |t| {
            t.lookup_where(ty::ENDPOINT, |r, bd, _| bd == badge && host_key_of_ref(r) == Some(key))
        })
        .flatten()
    };
    assert_eq!(find(3, 5), Some(a.raw()));
    assert_eq!(find(3, 6), Some(b.raw()));
    assert_eq!(find(4, 5), Some(other.raw()));
    assert_eq!(find(3, 7), None, "no capability carries badge 7");
    assert_eq!(find(5, 5), None, "no capability to interface 5");
}

/// Canaries: drop the `host_key_of_ref` test in `mint_badged` and the first assertion fails (the mint succeeds). Refuse every mint and the task-served row fails.
#[test]
fn a_badge_cannot_be_minted_on_a_kernel_hosted_endpoint() {
    let _g = setup();
    host_needs!(crate::cap::SLOT_EXT, "CONFIG_CAP_SLOT_EXT=y");
    let gpio = kernel_endpoint_cap(CLIENT, CapPerms::RW_DELEGATE, 3, 0).unwrap();
    assert_eq!(
        mint_badged(CLIENT, gpio.raw(), 17, CapPerms::READ),
        Err(CapError::MissingPerms),
        "badge 17 would be pin 17"
    );
    assert_eq!(crate::cap_store::occupied(CLIENT), 1, "a refused mint leaves nothing behind");
    let r = endpoint_create(SERVER).unwrap();
    let own = objref::grant_packed::<crate::cap::targets::Endpoint>(CLIENT, CapPerms::RW_DELEGATE, r).unwrap();
    let b = mint_badged(CLIENT, own.raw(), 17, CapPerms::READ).expect("a task-served endpoint mints");
    assert_eq!(crate::cap_store::with_table(CLIENT, |t| t.ext_of(b).map(|e| e.badge)).flatten(), Some(17));
}

/// Canary: drop the principal test in `mint_badged_issued` and the agent row mints, red.
#[test]
fn only_a_user_principal_issues_a_declassify_warrant() {
    use crate::cap::{caveat, Caveats, Stamp};
    use azos_abi::ipc_msg::{LABEL_AGENT, LABEL_SERVICE, LABEL_USER};
    let _g = setup();
    host_needs!(crate::cap::SLOT_EXT, "CONFIG_CAP_SLOT_EXT=y");
    let r = endpoint_create(SERVER).unwrap();
    let own = objref::grant_packed::<crate::cap::targets::Endpoint>(CLIENT, CapPerms::RW_DELEGATE, r).unwrap();
    let none = Caveats::NONE;
    let ask = |who: u32| mint_badged_issued(who, own.raw(), 9, CapPerms::READ, 0, &none, Stamp { declassify: LABEL_AGENT, ..Stamp::NONE });
    let held = |h: azos_abi::cap::CapHandle| {
        crate::cap_store::with_table(CLIENT, |t| t.warrant_of(h).map(|w| w.caveats.as_slice().to_vec())).flatten()
    };

    assert_eq!(ask(CLIENT), Err(CapError::MissingPerms), "no principal");
    for kind in [SERVICE_KIND, AGENT_KIND] {
        assert!(label::set_principal(CLIENT, kind));
        assert_eq!(ask(CLIENT), Err(CapError::MissingPerms), "kind {kind} issued a warrant");
    }
    assert_eq!(crate::cap_store::occupied(CLIENT), 1, "a refusal minted nothing");

    assert!(label::set_principal(CLIENT, USER_KIND));
    assert_eq!(
        mint_badged_issued(CLIENT, own.raw(), 9, CapPerms::READ, 0, &none, Stamp { declassify: 1 << 5, ..Stamp::NONE }),
        Err(CapError::MissingPerms),
        "a bit that is no kind"
    );
    let w = ask(CLIENT).expect("a user principal issues");
    let list = held(w).unwrap();
    assert_eq!(list.last().map(|c| (c.kind, c.arg)), Some((caveat::DECLASSIFY, LABEL_AGENT as u64)));
    let plain = mint_badged_issued(CLIENT, own.raw(), 10, CapPerms::READ, 0, &none, Stamp::NONE).unwrap();
    assert!(held(plain).unwrap().iter().all(|c| c.kind != caveat::DECLASSIFY));

    let t = crate::cap_store::with_table(CLIENT, |t| {
        (t.take_declassify(w, LABEL_SERVICE), t.take_declassify(w, LABEL_AGENT | LABEL_USER), t.take_declassify(w, LABEL_AGENT))
    })
    .unwrap();
    assert_eq!(t, (None, Some(LABEL_AGENT), None), "none to lose, spent by the first, spent");

}

/// Canaries: drop the `kmem_charge` in `create_core` and "charged at create" fails. Drop `release_kmem` in `unpublish` and "given back" fails.
#[test]
fn an_endpoint_is_charged_to_its_owners_domain_and_given_back_when_destroyed() {
    use crate::cap_store::{kmem_fake, KMEM_EP_QUEUE};
    let _g = setup();
    kmem_fake::install();
    let key = crate::cap_store::domain_key_of(SERVER);
    kmem_fake::forget(key);
    let r = endpoint_create(SERVER).unwrap();
    assert_eq!(kmem_fake::used(key, KMEM_EP_QUEUE), EP_KMEM_BYTES, "charged at create");
    let r2 = endpoint_create(SERVER).unwrap();
    assert_eq!(kmem_fake::used(key, KMEM_EP_QUEUE), 2 * EP_KMEM_BYTES);
    destroy_ref(r).expect("the owner destroys it");
    assert_eq!(kmem_fake::used(key, KMEM_EP_QUEUE), EP_KMEM_BYTES, "given back");
    destroy_ref(r2).unwrap();
    assert_eq!(kmem_fake::used(key, KMEM_EP_QUEUE), 0);
    kmem_fake::forget(key);
}

#[test]
fn an_endpoint_past_the_owners_kernel_memory_limit_is_refused_and_takes_no_slot() {
    use crate::cap_store::{kmem_fake, KMEM_EP_QUEUE};
    let _g = setup();
    kmem_fake::install();
    let key = crate::cap_store::domain_key_of(SERVER);
    kmem_fake::forget(key);
    kmem_fake::set_limit(key, EP_KMEM_BYTES);
    let live = endpoint_live_count();
    let first = endpoint_create(SERVER).expect("one fits");
    assert!(endpoint_create(SERVER).is_none(), "the second passes the limit");
    assert_eq!(endpoint_live_count(), live + 1, "a refusal takes no slot");
    assert_eq!(kmem_fake::used(key, KMEM_EP_QUEUE), EP_KMEM_BYTES, "and charges nothing");
    destroy_ref(first).unwrap();
    assert!(endpoint_create(SERVER).is_some(), "the freed bytes fit the next one");
    kmem_fake::forget(key);
}

/// Canary: drop the `kmem_charge` in the claim of `named_cap_core` and "the first server pays" fails.
#[test]
fn a_named_endpoint_is_charged_to_the_domain_that_claims_it() {
    use crate::cap_store::{kmem_fake, KMEM_EP_QUEUE};
    let _g = setup();
    kmem_fake::install();
    let (ks, kc) = (crate::cap_store::domain_key_of(SERVER), crate::cap_store::domain_key_of(CLIENT));
    kmem_fake::forget(ks);
    kmem_fake::forget(kc);
    endpoint_named_cap(CLIENT, CapPerms::WRITE, b"kmem-named").expect("client grant");
    assert_eq!((kmem_fake::used(ks, KMEM_EP_QUEUE), kmem_fake::used(kc, KMEM_EP_QUEUE)), (0, 0), "nobody's");
    endpoint_named_cap(SERVER, CapPerms::READ, b"kmem-named").expect("server grant");
    assert_eq!(kmem_fake::used(ks, KMEM_EP_QUEUE), EP_KMEM_BYTES, "the first server pays for it");
    assert_eq!(kmem_fake::used(kc, KMEM_EP_QUEUE), 0, "and the client does not");
    kmem_fake::forget(ks);
    kmem_fake::forget(kc);
}

#[test]
fn an_endpoints_reference_names_the_task_that_serves_it() {
    let _g = setup();
    assert!(endpoint_create_cap(SERVER, CapPerms::RW).is_some(), "a fresh pool has room");
    let packed = endpoint_create(SERVER).expect("still room");
    assert_eq!(endpoint_owner_ref(packed), Ok(SERVER));
}

#[test]
fn a_destroyed_endpoints_reference_goes_stale_and_does_not_follow_the_slot() {
    let _g = setup();
    let first = endpoint_create(SERVER).unwrap();
    assert_eq!(endpoint_owner_ref(first), Ok(SERVER));
    destroy_ref(first).expect("the owner's own reference destroys it");
    assert_eq!(
        endpoint_owner_ref(first),
        Err(EndpointCapError::Cap(CapError::Stale)),
        "a destroyed endpoint still answered",
    );

    let second = endpoint_create(CLIENT).unwrap();
    assert_eq!(
        LAYOUT.idx(second),
        LAYOUT.idx(first),
        "the test's premise is gone: the second endpoint did not reuse the slot",
    );
    assert_ne!(LAYOUT.gen(second), LAYOUT.gen(first), "the generation did not move");
    assert_eq!(endpoint_owner_ref(second), Ok(CLIENT));
    assert_eq!(
        endpoint_owner_ref(first),
        Err(EndpointCapError::Cap(CapError::Stale)),
        "the OLD reference resolved to the NEW endpoint's owner — the ABA this closes",
    );
}

#[test]
fn a_bare_index_with_no_generation_resolves_to_nothing() {
    let _g = setup();
    let _live = endpoint_create(SERVER).unwrap();
    for idx in 0..MAX_ENDPOINTS as u32 {
        assert_eq!(
            endpoint_owner_ref(idx),
            Err(EndpointCapError::Cap(CapError::Stale)),
            "bare index {idx} resolved",
        );
    }
}

#[test]
fn a_holder_that_is_not_the_owner_cannot_destroy_the_endpoint() {
    let _g = setup();
    let r = endpoint_create(SERVER).unwrap();
    assert_eq!(destroy_ref_as(r, CLIENT), Err(EndpointCapError::NotOwner));
    assert_eq!(endpoint_owner_ref(r), Ok(SERVER), "the refused destroy still took it down");
    assert_eq!(destroy_ref_as(r, SERVER), Ok(()));
    assert_eq!(endpoint_owner_ref(r), Err(EndpointCapError::Cap(CapError::Stale)));
}

#[test]
fn the_per_task_quota_refuses_the_next_one_and_leaves_room_for_another_task() {
    let _g = setup();
    for i in 0..MAX_ENDPOINTS_PER_TASK {
        assert!(endpoint_create(SERVER).is_some(), "own slot {i}");
    }
    assert!(
        endpoint_create(SERVER).is_none(),
        "the quota did not refuse the {}th",
        MAX_ENDPOINTS_PER_TASK + 1,
    );
    assert!(
        endpoint_create(CLIENT).is_some(),
        "the quota refused a different task as well — that is a full pool, not a quota",
    );
}

#[test]
fn threads_share_endpoint_quota() {
    let _g = setup();
    azos_sched::shim_join_domain(THIRD, SERVER);
    let granted = (0..MAX_ENDPOINTS_PER_TASK).all(|i| endpoint_create(if i % 2 == 0 { SERVER } else { THIRD }).is_some());
    let refused = [SERVER, THIRD].map(|tid| endpoint_create(tid).is_none());
    let other = endpoint_create(CLIENT).is_some();
    endpoint_release_all(THIRD);
    let returned = endpoint_create(SERVER).is_some();
    azos_sched::shim_join_domain(THIRD, 0);
    assert!(granted, "the Domain's own slots");
    assert_eq!(refused, [true, true], "a second thread brings no quota of its own");
    assert!(other, "another Domain keeps its own");
    assert!(returned, "a dead thread's endpoints leave the Domain's count");
}

#[test]
fn release_all_frees_only_the_dying_tasks_endpoints() {
    let _g = setup();
    let mine = endpoint_create(SERVER).unwrap();
    let theirs = endpoint_create(CLIENT).unwrap();
    assert_eq!(endpoint_live_count(), 2);

    endpoint_release_all(SERVER);

    assert_eq!(endpoint_owner_ref(mine), Err(EndpointCapError::Cap(CapError::Stale)));
    assert_eq!(endpoint_owner_ref(theirs), Ok(CLIENT), "the other task's endpoint was swept too");
    assert_eq!(endpoint_live_count(), 1);
}

#[test]
fn two_tasks_seeded_with_one_name_reach_the_same_endpoint() {
    let _g = setup();
    let server = endpoint_named_cap(SERVER, CapPerms::READ, b"chat").expect("server grant");
    let client = endpoint_named_cap(CLIENT, CapPerms::WRITE, b"chat").expect("client grant");
    let r = endpoint_ref_by_name(b"chat").expect("the name is registered");
    assert_eq!(endpoint_live_count(), 1, "the second grant created a second endpoint");
    assert_eq!(endpoint_owner_ref(r), Ok(SERVER), "READ did not claim the endpoint");
    let _ = (server, client);
}

#[test]
fn a_second_server_on_the_same_name_is_refused() {
    let _g = setup();
    assert!(endpoint_named_cap(SERVER, CapPerms::READ, b"chat").is_some());
    assert!(
        endpoint_named_cap(CLIENT, CapPerms::READ, b"chat").is_none(),
        "two tasks both serve `chat`",
    );
    let r = endpoint_ref_by_name(b"chat").unwrap();
    assert_eq!(endpoint_owner_ref(r), Ok(SERVER));
    assert!(endpoint_named_cap(CLIENT, CapPerms::WRITE, b"chat").is_some());
}

#[test]
fn a_client_seeded_first_leaves_the_endpoint_unclaimed_for_its_server() {
    let _g = setup();
    assert!(endpoint_named_cap(CLIENT, CapPerms::WRITE, b"chat").is_some());
    let r = endpoint_ref_by_name(b"chat").unwrap();
    assert_eq!(endpoint_owner_ref(r), Ok(UNCLAIMED), "a WRITE grant claimed the endpoint");
    assert!(endpoint_named_cap(SERVER, CapPerms::READ, b"chat").is_some());
    assert_eq!(endpoint_owner_ref(r), Ok(SERVER), "the server's grant did not claim it");
}

#[test]
fn names_are_compared_whole_and_an_overlong_one_is_refused() {
    let _g = setup();
    assert!(endpoint_named_cap(SERVER, CapPerms::READ, b"chat").is_some());
    assert!(endpoint_named_cap(SERVER, CapPerms::READ, b"chat2").is_some());
    assert_eq!(endpoint_live_count(), 2, "two names collapsed onto one endpoint");

    let too_long = [b'x'; ENDPOINT_NAME_MAX + 1];
    assert!(endpoint_named_cap(CLIENT, CapPerms::WRITE, &too_long).is_none());
    assert!(endpoint_named_cap(CLIENT, CapPerms::WRITE, b"").is_none());
    assert_eq!(endpoint_live_count(), 2, "a refused name still created something");
}

#[test]
fn releasing_the_unclaimed_sentinel_frees_no_endpoint() {
    let _g = setup();
    assert!(endpoint_named_cap(CLIENT, CapPerms::WRITE, b"chat").is_some());
    assert_eq!(endpoint_live_count(), 1);
    endpoint_release_all(UNCLAIMED);
    assert_eq!(
        endpoint_live_count(), 1,
        "a release of the sentinel swept every unclaimed endpoint",
    );
}

#[test]
fn a_holder_reaches_the_server_and_a_task_with_no_capability_reaches_nothing() {
    let _g = setup();
    let server_ep = endpoint_named_cap(SERVER, CapPerms::READ, b"chat").unwrap();
    let client_ep = endpoint_named_cap(CLIENT, CapPerms::WRITE, b"chat").unwrap();

    assert_eq!(
        endpoint_dest_for(CLIENT, client_ep.raw().to_word()),
        Ok(SERVER),
        "a WRITE holder could not reach the server",
    );
    crate::cap_store::reset(THIRD);
    assert_eq!(
        endpoint_dest_for(THIRD, client_ep.raw().to_word()),
        Err(EndpointCapError::Cap(CapError::Stale)),
        "a task holding nothing reached the server by reusing a handle value",
    );
    let _ = server_ep;
}

#[test]
fn read_alone_does_not_authorise_a_call() {
    let _g = setup();
    let ep = endpoint_named_cap(SERVER, CapPerms::READ, b"chat").unwrap();
    assert_eq!(
        endpoint_dest_for(SERVER, ep.raw().to_word()),
        Err(EndpointCapError::Cap(CapError::MissingPerms)),
        "a READ-only capability authorised a call",
    );
}

#[test]
fn a_call_to_an_unserved_endpoint_reaches_nobody() {
    let _g = setup();
    let ep = endpoint_named_cap(CLIENT, CapPerms::WRITE, b"chat").unwrap();
    assert_eq!(
        endpoint_dest_for(CLIENT, ep.raw().to_word()),
        Err(EndpointCapError::Unserved),
        "unserved endpoint answered",
    );
    assert!(endpoint_named_cap(SERVER, CapPerms::READ, b"chat").is_some());
    assert_eq!(endpoint_dest_for(CLIENT, ep.raw().to_word()), Ok(SERVER));
}

#[test]
fn a_clients_capability_stops_resolving_when_its_server_exits() {
    let _g = setup();
    assert!(endpoint_named_cap(SERVER, CapPerms::READ, b"chat").is_some());
    let ep = endpoint_named_cap(CLIENT, CapPerms::WRITE, b"chat").unwrap();
    assert_eq!(endpoint_dest_for(CLIENT, ep.raw().to_word()), Ok(SERVER));

    endpoint_release_all(SERVER);

    assert_eq!(
        endpoint_dest_for(CLIENT, ep.raw().to_word()),
        Err(EndpointCapError::Cap(CapError::Stale)),
        "the capability still resolved after its server died",
    );
    assert!(endpoint_named_cap(THIRD, CapPerms::READ, b"other").is_some());
    assert_eq!(
        endpoint_dest_for(CLIENT, ep.raw().to_word()),
        Err(EndpointCapError::Cap(CapError::Stale)),
        "the dead capability followed its slot to the next service",
    );
}

/// Canary: make `endpoint_orphan_all` free named endpoints too and the client's capability answers `Stale` instead of `Unserved`.
#[test]
fn a_supervised_servers_named_endpoint_survives_it_for_the_successor() {
    let _g = setup();
    assert!(endpoint_named_cap(SERVER, CapPerms::READ, b"svc").is_some());
    let ep = endpoint_named_cap(CLIENT, CapPerms::WRITE, b"svc").unwrap();
    let anon = endpoint_create(SERVER).unwrap();
    assert_eq!(endpoint_dest_for(CLIENT, ep.raw().to_word()), Ok(SERVER));

    assert_eq!(endpoint_orphan_all(SERVER), 1, "the named endpoint was not kept");

    assert_eq!(
        endpoint_dest_for(CLIENT, ep.raw().to_word()),
        Err(EndpointCapError::Unserved),
        "the client's capability did not survive its server",
    );
    assert_eq!(endpoint_owner_ref(anon), Err(EndpointCapError::Cap(CapError::Stale)),
        "an anonymous endpoint outlived its server");
    assert!(endpoint_named_cap(HEIR, CapPerms::READ, b"svc").is_some());
    assert_eq!(endpoint_dest_for(CLIENT, ep.raw().to_word()), Ok(HEIR));
    assert!(endpoint_named_cap(THIRD, CapPerms::READ, b"svc").is_none(), "a second server");
    crate::cap_store::reset(HEIR);
}

/// Canary: take a generation before the quota check in `create_core` and `after`'s generation jumps by more than 1 over `before`'s.
#[test]
fn a_refused_create_consumes_no_generation() {
    let _g = setup();
    for _ in 0..MAX_ENDPOINTS_PER_TASK {
        endpoint_create(SERVER).unwrap();
    }
    let before = endpoint_create(CLIENT).unwrap();
    let idx = LAYOUT.idx(before);
    // Free it so the next create lands on the same index.
    destroy_ref(before).unwrap();
    for _ in 0..8 {
        assert!(endpoint_create(SERVER).is_none(), "quota");
    }
    let after = endpoint_create(CLIENT).unwrap();
    assert_eq!(LAYOUT.idx(after), idx, "precondition: the refusals took no slot");
    assert_eq!(
        LAYOUT.gen(after),
        LAYOUT.gen(before) + 1,
        "eight refused creates moved the generation by more than the one grant between them",
    );
}

#[test]
fn closed_handle_refuses_badge_lookup() {
    let _g = setup();
    host_needs!(crate::cap::SLOT_EXT, "CONFIG_CAP_SLOT_EXT=y");
    endpoint_named_cap(SERVER, CapPerms::READ, b"svc").unwrap();
    let cap = endpoint_named_cap_badged(CLIENT, CapPerms::WRITE, b"svc", 7).unwrap();
    assert_eq!(endpoint_resolve(CLIENT, cap.raw().to_word()).unwrap().owner, SERVER);
    assert_eq!(label::call_metadata(CLIENT, cap.raw(), 0), Some((7, 0)));
    crate::cap_store::revoke(CLIENT, cap);
    endpoint_named_cap(CLIENT, CapPerms::WRITE, b"svc").unwrap();
    assert_eq!(label::call_metadata(CLIENT, cap.raw(), 0), None);
}

/// What a call through `h` gets with its caller's table locked by somebody else; `None` if it waits for the lock.
fn beside_the_lock(h: azos_abi::cap::CapHandle, label: u32) -> Option<Option<(u32, u32)>> {
    let (tx, rx) = std::sync::mpsc::channel();
    crate::cap_store::with_table(CLIENT, |_| {
        std::thread::spawn(move || tx.send(label::call_metadata(CLIENT, h, label)));
        rx.recv_timeout(std::time::Duration::from_secs(2)).ok()
    })
    .expect("a table")
}

/// A call takes its caller's table lock for a label that meets a warrant to lower it, and for nothing else.
#[test]
fn call_locks_for_a_warrant() {
    let _g = setup();
    endpoint_named_cap(SERVER, CapPerms::READ, b"svc").unwrap();
    let cap = endpoint_named_cap(CLIENT, CapPerms::WRITE, b"svc").unwrap().raw();
    let agent = azos_abi::ipc_msg::LABEL_AGENT;
    assert_eq!(beside_the_lock(cap, 0), Some(Some((0, 0))));
    assert_eq!(beside_the_lock(cap, agent), Some(Some((0, agent))), "a label that nothing lowers");
    let w = crate::cap::Warrant {
        caveats: crate::cap::Caveats::NONE.with(crate::cap::Caveat::new(crate::cap::caveat::DECLASSIFY, agent.into())).unwrap(),
        ..crate::cap::Warrant::ROOT
    };
    let (kind, perms, r) = crate::cap_store::with_table(CLIENT, |t| t.peek_raw(cap)).flatten().unwrap();
    let lowers = crate::cap_store::with_table(CLIENT, |t| t.grant_warranted(kind, perms, r, crate::cap::CapExt::NONE, w)).flatten().unwrap();
    assert_eq!(beside_the_lock(lowers, 0), Some(Some((0, 0))), "nothing to lower");
    assert_eq!(label::call_metadata(CLIENT, lowers, agent), Some((0, 0)), "lowered");
    assert_eq!(label::call_metadata(CLIENT, lowers, agent), Some((0, agent)), "once");
}

/// A destination carries the badge of the capability it was resolved through: what the
/// register-form call refuses (`fastcall::call`), and what the cache never keeps.
///
/// **Canary.** Resolve with `badge: 0`: the badged capability reads unbadged and the
/// first assertion goes red. Let `fill` keep a badged destination: a later hit reads 0.
#[test]
fn resolved_dest_carries_badge() {
    let _g = setup();
    host_needs!(crate::cap::SLOT_EXT, "CONFIG_CAP_SLOT_EXT=y");
    endpoint_named_cap(SERVER, CapPerms::READ, b"svc").unwrap();
    let badged = endpoint_named_cap_badged(CLIENT, CapPerms::WRITE, b"svc", 7).unwrap().raw().to_word();
    let plain = endpoint_named_cap(THIRD, CapPerms::WRITE, b"svc").unwrap().raw().to_word();
    assert_eq!(endpoint_resolve(CLIENT, badged).map(|d| d.badge), Ok(7));
    assert_eq!(endpoint_resolve(THIRD, plain).map(|d| d.badge), Ok(0));
    host_needs!(resolve_cache::ENABLED, "CONFIG_IPC_RESOLVE_CACHE=y");
    let full = endpoint_resolve(CLIENT, badged).unwrap();
    resolve_cache::fill(CLIENT as usize, CLIENT, badged, full);
    assert_eq!(resolve_cache::hit(CLIENT as usize, CLIENT, badged), None, "a badged destination was kept");
    let full = endpoint_resolve(THIRD, plain).unwrap();
    resolve_cache::fill(THIRD as usize, THIRD, plain, full);
    assert_eq!(resolve_cache::hit(THIRD as usize, THIRD, plain), Some(full), "an unbadged one is");
}

/// Canary (`quota-charge-at-resolve-canary`): the resolve takes the use, and the refund assertion goes red.
#[test]
fn a_calls_quota_is_taken_by_the_caller_after_the_resolve() {
    use crate::cap::{caveat, Caveat, Caveats, CapExt, Warrant};
    let _g = setup();
    assert!(endpoint_named_cap(SERVER, CapPerms::READ, b"svc").is_some());
    let plain = endpoint_named_cap(CLIENT, CapPerms::WRITE, b"svc").unwrap().raw();
    let res = crate::cap_store::with_table(CLIENT, |t| t.peek_raw(plain).unwrap().2).unwrap();
    let caveats = Caveats::NONE.with(Caveat::new(caveat::QUOTA, 2)).unwrap();
    let raw = crate::cap_store::with_table(CLIENT, |t| {
        t.grant_warranted(crate::cap::ty::ENDPOINT, CapPerms::WRITE, res, CapExt::NONE, Warrant { caveats, ..Warrant::ROOT })
    })
    .unwrap()
    .unwrap()
    .to_word();
    for _ in 0..5 {
        assert_eq!(endpoint_resolve(CLIENT, raw).map(|d| d.charge), Ok(raw), "the call owes its use");
    }
    let d = endpoint_resolve(CLIENT, raw).unwrap();
    for _ in 0..4 {
        assert_eq!(charge_dest(CLIENT, &d), Ok(()));
        refund_dest(CLIENT, &d);
    }
    assert_eq!(charge_dest(CLIENT, &d), Ok(()));
    assert_eq!(charge_dest(CLIENT, &d), Ok(()));
    assert_eq!(charge_dest(CLIENT, &d), Err(crate::cap::CapError::Revoked), "two uses were all there was");
    assert_eq!(endpoint_resolve(CLIENT, plain.to_word()).map(|d| d.charge), Ok(0), "no quota, nothing owed");
}

fn quota_dest(uses: u64) -> Dest {
    use crate::cap::{caveat, CapExt, Caveat, Caveats, Warrant};
    assert!(endpoint_named_cap(SERVER, CapPerms::READ, b"svc").is_some());
    let plain = endpoint_named_cap(CLIENT, CapPerms::WRITE, b"svc").unwrap().raw();
    let res = crate::cap_store::with_table(CLIENT, |t| t.peek_raw(plain).unwrap().2).unwrap();
    let caveats = Caveats::NONE.with(Caveat::new(caveat::QUOTA, uses)).unwrap();
    let raw = crate::cap_store::with_table(CLIENT, |t| {
        t.grant_warranted(crate::cap::ty::ENDPOINT, CapPerms::WRITE, res, CapExt::NONE, Warrant { caveats, ..Warrant::ROOT })
    })
    .unwrap()
    .unwrap()
    .to_word();
    endpoint_resolve(CLIENT, raw).unwrap()
}

/// The refund every call entry (`fastcall::call`, `call_v2_msg`) goes through. Canaries: no refund and the second charge of the loop fails; a second refund and the third charge after it succeeds.
#[test]
fn refused_call_returns_quota_once() {
    let _g = setup();
    let d = quota_dest(2);
    for _ in 0..4 {
        assert_eq!(charge_dest(CLIENT, &d), Ok(()));
        assert_eq!(refund_if_refused::<(), ()>(CLIENT, &d, Err(())), Err(()));
    }
    assert_eq!(charge_dest(CLIENT, &d), Ok(()));
    assert_eq!(charge_dest(CLIENT, &d), Ok(()));
    assert_eq!(charge_dest(CLIENT, &d), Err(crate::cap::CapError::Revoked), "the refunds gave back more than the uses taken");
}

#[test]
fn made_call_keeps_quota_charge() {
    let _g = setup();
    let d = quota_dest(2);
    assert_eq!(charge_dest(CLIENT, &d), Ok(()));
    assert_eq!(refund_if_refused::<u64, ()>(CLIENT, &d, Ok(7)), Ok(7));
    assert_eq!(charge_dest(CLIENT, &d), Ok(()));
    assert_eq!(charge_dest(CLIENT, &d), Err(crate::cap::CapError::Revoked), "an accepted call was refunded");
}

// `azos_syscall` is not compiled here. Hit, else the full resolution and a fill. Slot is the TID, as `setup` binds them.
fn resolve(tid: u32, raw: azos_abi::cap::HandleWord) -> Result<Dest, EndpointCapError> {
    if let Some(d) = resolve_cache::hit(tid as usize, tid, raw) {
        return Ok(d);
    }
    let d = endpoint_resolve(tid, raw)?;
    resolve_cache::fill(tid as usize, tid, raw, d);
    Ok(d)
}

fn cached_client() -> azos_abi::cap::HandleWord {
    assert!(endpoint_named_cap(SERVER, CapPerms::READ, b"svc").is_some());
    let raw = endpoint_named_cap(CLIENT, CapPerms::WRITE, b"svc").unwrap().raw().to_word();
    assert_eq!(resolve(CLIENT, raw).map(|d| d.owner), Ok(SERVER));
    raw
}

/// Canary: `hit` always `None` and the hit assertion fails.
#[test]
fn a_resolved_endpoint_is_kept_and_the_next_call_hits() {
    host_needs!(resolve_cache::ENABLED, "CONFIG_IPC_RESOLVE_CACHE=y");
    let _g = setup();
    let raw = cached_client();
    assert_eq!(resolve_cache::cached(CLIENT as usize), Some((CLIENT, raw)));
    let full = endpoint_resolve(CLIENT, raw).unwrap();
    assert_eq!(resolve_cache::hit(CLIENT as usize, CLIENT, raw), Some(full), "no hit");
    // An old handle of the slot differs in its generation alone, whichever of its bits.
    for bit in 0..16 {
        let old = azos_abi::cap::CapHandle::from_word(raw).unwrap();
        let old = azos_abi::cap::CapHandle::pack_checked(ty::ENDPOINT, (old.generation() ^ 1 << bit) as u32, old.slot()).unwrap().to_word();
        assert_eq!(resolve_cache::hit(CLIENT as usize, CLIENT, old), None, "generation bit {bit}");
    }
    assert_eq!(resolve_cache::hit(CLIENT as usize, THIRD, raw), None, "another TID in the slot hit");
    assert_eq!(resolve_cache::hit(CLIENT as usize, CLIENT, raw ^ 1), None, "another handle hit");
}

/// Canary `revoke-chain-canary` (the window never opens): the derived capability hits with its ancestor gone.
#[test]
fn a_descendant_of_a_revoked_capability_misses_before_the_sweep() {
    host_needs!(resolve_cache::ENABLED, "CONFIG_IPC_RESOLVE_CACHE=y");
    let _g = setup();
    assert!(endpoint_named_cap(SERVER, CapPerms::READ, b"svc").is_some());
    let root = endpoint_named_cap(CLIENT, CapPerms::WRITE.union(CapPerms::DELEGATE), b"svc").unwrap().raw();
    let x = crate::cap_store::CapXfer::new(root, true);
    let mut out = [azos_abi::cap::CAP_NULL; 1];
    crate::cap_store::move_caps(CLIENT, THIRD, &[x], true, &mut out).expect("derive");
    let child = out[0].to_word();
    assert_eq!(resolve(THIRD, child).map(|d| d.owner), Ok(SERVER));
    assert!(resolve_cache::hit(THIRD as usize, THIRD, child).is_some(), "precondition: a hit");

    crate::cap_store::with_table(CLIENT, |t| {
        assert!(t.revoke_raw(root));
        assert!(crate::cap::sweep_take(), "the sweep waits");
    })
    .unwrap();
    assert_eq!(resolve_cache::hit(THIRD as usize, THIRD, child), None, "a revoked descendant hit");
    assert_eq!(endpoint_resolve(THIRD, child), Err(EndpointCapError::Cap(CapError::Revoked)));

    crate::cap::sweep_owed();
    crate::cap_store::sweep();
    assert_eq!(resolve_cache::hit(THIRD as usize, THIRD, child), None, "the swept slot hit");
}

// Sweep and confirm whatever earlier tests left in flight.
fn derived_and_settled() -> (azos_abi::cap::CapHandle, azos_abi::cap::HandleWord) {
    assert!(endpoint_named_cap(SERVER, CapPerms::READ, b"svc").is_some());
    let root = endpoint_named_cap(CLIENT, CapPerms::WRITE.union(CapPerms::DELEGATE), b"svc").unwrap().raw();
    let x = crate::cap_store::CapXfer::new(root, true);
    let mut out = [azos_abi::cap::CAP_NULL; 1];
    crate::cap_store::move_caps(CLIENT, THIRD, &[x], true, &mut out).expect("derive");
    let child = out[0].to_word();
    assert_eq!(resolve(THIRD, child).map(|d| d.owner), Ok(SERVER));
    crate::cap::sweep_owed();
    crate::cap_store::sweep();
    assert!(!crate::cap::revocation_in_flight(), "precondition: no revocation in flight");
    (root, child)
}

fn revoke_and_sweep_between_the_loads(root: azos_abi::cap::CapHandle) {
    crate::cap::between_loads::set(move || {
        crate::cap_store::with_table(CLIENT, |t| assert!(t.revoke_raw(root))).unwrap();
        crate::cap::sweep_owed();
        crate::cap_store::sweep();
        assert!(!crate::cap::revocation_in_flight(), "precondition: the sweep confirmed");
    });
}

/// Canary (by hand): load the slot word before the revocation test in `hit_at`, the probe between the two, and the freed descendant hits.
#[test]
fn a_revocation_swept_between_the_test_and_the_word_load_misses() {
    host_needs!(resolve_cache::ENABLED, "CONFIG_IPC_RESOLVE_CACHE=y");
    let _g = setup();
    let (root, child) = derived_and_settled();
    revoke_and_sweep_between_the_loads(root);
    assert_eq!(resolve_cache::hit(THIRD as usize, THIRD, child), None, "a word the sweep freed hit");
    assert!(crate::cap::between_loads::ran(), "the probe did not run");
}

/// Canary (by hand): load the slot word before the revocation test in `CapTable::resolve`, the probe between the two, and the freed descendant resolves.
#[test]
fn a_lock_free_resolve_refuses_a_slot_swept_between_its_test_and_its_word_load() {
    host_needs!(azos_limits::RCU_QSBR, "CONFIG_RCU_QSBR=y");
    let _g = setup();
    let (root, child) = derived_and_settled();
    let cap: crate::cap::Cap<crate::cap::targets::Endpoint> =
        crate::cap::Cap::from_raw(azos_abi::cap::CapHandle::from_word(child).unwrap_or(azos_abi::cap::CAP_NULL));
    assert!(crate::cap_store::read_table(THIRD, |t| t.get(cap, CapPerms::WRITE)).unwrap().is_ok(), "precondition");
    revoke_and_sweep_between_the_loads(root);
    let got = crate::cap_store::read_table(THIRD, |t| t.get(cap, CapPerms::WRITE)).unwrap();
    assert!(crate::cap::between_loads::ran(), "the probe did not run");
    assert!(got.is_err(), "a slot the sweep freed resolved: {got:?}");
}

/// Canary: skip the slot word compare in `hit` and the revoked handle hits.
#[test]
fn a_revoked_capability_misses_after_a_hit() {
    host_needs!(resolve_cache::ENABLED, "CONFIG_IPC_RESOLVE_CACHE=y");
    let _g = setup();
    let raw = cached_client();
    let cap: crate::cap::Cap<crate::cap::targets::Endpoint> =
        crate::cap::Cap::from_raw(azos_abi::cap::CapHandle::from_word(raw).unwrap_or(azos_abi::cap::CAP_NULL));
    crate::cap_store::revoke(CLIENT, cap);
    assert_eq!(resolve_cache::hit(CLIENT as usize, CLIENT, raw), None, "a revoked capability hit");
    assert_eq!(resolve(CLIENT, raw), Err(EndpointCapError::Cap(CapError::Stale)));
    let again = endpoint_named_cap(CLIENT, CapPerms::WRITE, b"svc").unwrap().raw().to_word();
    assert_ne!(again, raw, "precondition: a new generation");
    assert_eq!(resolve_cache::hit(CLIENT as usize, CLIENT, raw), None, "the old handle hit after a re-grant");
    assert_eq!(resolve(CLIENT, again).map(|d| d.owner), Ok(SERVER));
}

/// Canary: skip the `LOOKUP` compare in `hit` and the re-owned endpoint still answers `SERVER`.
#[test]
fn an_endpoint_re_owned_or_destroyed_misses() {
    host_needs!(resolve_cache::ENABLED, "CONFIG_IPC_RESOLVE_CACHE=y");
    let _g = setup();
    let raw = cached_client();
    assert_eq!(endpoint_orphan_all(SERVER), 1);
    assert_eq!(resolve_cache::hit(CLIENT as usize, CLIENT, raw), None, "an orphaned endpoint hit");
    assert_eq!(resolve(CLIENT, raw), Err(EndpointCapError::Unserved));
    assert!(endpoint_named_cap(HEIR, CapPerms::READ, b"svc").is_some());
    assert_eq!(resolve(CLIENT, raw).map(|d| d.owner), Ok(HEIR), "the call did not reach the new owner");
    assert_eq!(resolve_cache::hit(CLIENT as usize, CLIENT, raw).map(|d| d.owner), Some(HEIR));
    let r = endpoint_ref_by_name(b"svc").unwrap();
    destroy_ref(r).unwrap();
    assert_eq!(resolve_cache::hit(CLIENT as usize, CLIENT, raw), None, "a destroyed endpoint hit");
    assert_eq!(resolve(CLIENT, raw), Err(EndpointCapError::Cap(CapError::Stale)));
    crate::cap_store::reset(HEIR);
}

/// Canaries: make the successor's grant claim the endpoint and `owner` is HEIR before the rebind. Skip `publish` in the rebind and the client still resolves SERVER (and the cache hits it). Bump the generation in the rebind and the client's capability answers `Stale`.
#[test]
fn a_rebind_changes_the_owner_and_keeps_the_endpoint() {
    let _g = setup();
    assert!(endpoint_named_cap(SERVER, CapPerms::READ, b"svc").is_some());
    let ep = endpoint_named_cap(CLIENT, CapPerms::WRITE, b"svc").unwrap();
    let raw = ep.raw().to_word();
    let r = endpoint_ref_by_name(b"svc").unwrap();
    let anon = endpoint_create(SERVER).unwrap();
    assert!(endpoint_named_cap(THIRD, CapPerms::READ, b"svc").is_none());
    assert_eq!(endpoint_swap_open(SERVER), 1, "the named endpoint only");
    assert!(endpoint_named_cap(HEIR, CapPerms::READ, b"svc").is_some(), "the successor's grant");
    assert_eq!(endpoint_owner_ref(r), Ok(SERVER), "a grant claims nothing during a swap");
    assert!(endpoint_named_cap(THIRD, CapPerms::READ, b"svc").is_none(), "one successor only");
    assert_eq!(endpoint_handover_begin_all(SERVER, HEIR), Ok(2), "named and anonymous");
    assert_eq!(endpoint_handover_begin_all(SERVER, HEIR), Err(HandoverError::Busy));
    assert_eq!(endpoint_dest_for(CLIENT, raw), Ok(SERVER), "callers still resolve the old server");
    let before = LOOKUP[LAYOUT.idx(r) as usize].load(Ordering::Relaxed);
    let cached = if resolve_cache::ENABLED {
        let d = resolve(CLIENT, raw).unwrap();
        assert_eq!(d.owner, SERVER);
        assert!(resolve_cache::hit(CLIENT as usize, CLIENT, raw).is_some(), "precondition: a hit");
        true
    } else {
        false
    };

    assert_eq!(endpoint_rebind_all(SERVER, HEIR), Ok(2));

    let after = LOOKUP[LAYOUT.idx(r) as usize].load(Ordering::Relaxed);
    assert_eq!(after >> 32, before >> 32, "same generation");
    assert_eq!(after as u32, HEIR);
    assert_eq!(endpoint_owner_ref(r), Ok(HEIR));
    assert_eq!(endpoint_owner_ref(anon), Ok(HEIR), "the anonymous one moved with it");
    if cached {
        assert_eq!(resolve_cache::hit(CLIENT as usize, CLIENT, raw), None, "the old owner still hit");
    }
    assert_eq!(resolve(CLIENT, raw).map(|d| d.owner), Ok(HEIR), "the client's capability is still good");
    assert_eq!(endpoint_rebind_all(SERVER, HEIR), Ok(0), "nothing left to move");
    crate::cap_store::reset(HEIR);
}

/// Canary: drop the `rebind_check` pass in `endpoint_rebind_all` (flip as it goes) and the earlier endpoint is left with the successor.
#[test]
fn a_rebind_refused_on_one_endpoint_flips_none() {
    let _g = setup();
    assert!(endpoint_named_cap(SERVER, CapPerms::READ, b"svc").is_some());
    let named = endpoint_ref_by_name(b"svc").unwrap();
    let anon = endpoint_create(SERVER).unwrap();
    assert_eq!(endpoint_swap_open(SERVER), 1);
    assert!(endpoint_named_cap(HEIR, CapPerms::READ, b"svc").is_some());
    assert_eq!(endpoint_handover_begin_all(SERVER, HEIR), Ok(2));
    let (a, b) = (LAYOUT.idx(named) as usize, LAYOUT.idx(anon) as usize);
    let words = |i: usize| LOOKUP[i].load(Ordering::Relaxed);
    let (wa, wb) = (words(a), words(b));

    glue::refuse_rebind(Some((a.max(b), HandoverError::Stale)));
    assert_eq!(endpoint_rebind_all(SERVER, HEIR), Err(HandoverError::Stale));
    assert_eq!(endpoint_owner_ref(named), Ok(SERVER), "the named endpoint flipped alone");
    assert_eq!(endpoint_owner_ref(anon), Ok(SERVER), "the anonymous endpoint flipped alone");
    assert_eq!((words(a), words(b)), (wa, wb), "an identity word changed");
    assert_eq!(endpoint_handover_begin_all(SERVER, HEIR), Err(HandoverError::Busy), "the handover is still open");

    glue::refuse_rebind(None);
    assert_eq!(endpoint_rebind_all(SERVER, HEIR), Ok(2), "the retry moves both");
    assert_eq!(endpoint_owner_ref(named), Ok(HEIR));
    assert_eq!(endpoint_owner_ref(anon), Ok(HEIR));
    crate::cap_store::reset(HEIR);
}

/// Canaries: skip the precharge in `endpoint_rebind_all` and the refusal row fails. Skip `kmem.take()` there and the successor is never billed.
#[test]
fn a_live_update_moves_the_endpoints_charge_to_the_successor_or_refuses_it_whole() {
    use crate::cap_store::{kmem_fake, KMEM_EP_QUEUE};
    let _g = setup();
    kmem_fake::install();
    let (ks, kh) = (crate::cap_store::domain_key_of(SERVER), crate::cap_store::domain_key_of(HEIR));
    kmem_fake::forget(ks);
    kmem_fake::forget(kh);
    assert!(endpoint_named_cap(SERVER, CapPerms::READ, b"kmem-svc").is_some());
    let anon = endpoint_create(SERVER).unwrap();
    assert_eq!(kmem_fake::used(ks, KMEM_EP_QUEUE), 2 * EP_KMEM_BYTES);
    assert_eq!(endpoint_swap_open(SERVER), 1);
    assert!(endpoint_named_cap(HEIR, CapPerms::READ, b"kmem-svc").is_some());
    assert_eq!(endpoint_handover_begin_all(SERVER, HEIR), Ok(2));

    kmem_fake::set_limit(kh, kmem_fake::total(kh) + EP_KMEM_BYTES);
    assert_eq!(endpoint_rebind_all(SERVER, HEIR), Err(HandoverError::Busy));
    assert_eq!(endpoint_owner_ref(anon), Ok(SERVER), "nothing flipped");
    assert_eq!(kmem_fake::used(ks, KMEM_EP_QUEUE), 2 * EP_KMEM_BYTES, "the old server keeps the charge");
    assert_eq!(kmem_fake::used(kh, KMEM_EP_QUEUE), 0, "and the refusal left none behind");

    kmem_fake::set_limit(kh, 0);
    assert_eq!(endpoint_rebind_all(SERVER, HEIR), Ok(2));
    assert_eq!(kmem_fake::used(ks, KMEM_EP_QUEUE), 0, "the old server is given it back");
    assert_eq!(kmem_fake::used(kh, KMEM_EP_QUEUE), 2 * EP_KMEM_BYTES, "the successor holds both");
    // The charge is booked to the endpoint, so the successor's destroy gives it back.
    destroy_ref(anon).expect("the successor owns it now");
    destroy_ref(endpoint_ref_by_name(b"kmem-svc").unwrap()).expect("and the named one");
    assert_eq!(kmem_fake::used(kh, KMEM_EP_QUEUE), 0);
    crate::cap_store::reset(HEIR);
    kmem_fake::forget(ks);
    kmem_fake::forget(kh);
}

/// Canaries: skip `orphan_finish` in `endpoint_orphan_ref` and no drain is logged. Drop the owner test and the client's `false` becomes `true`.
#[test]
fn a_server_giving_up_one_endpoint_ends_its_calls_peer_died() {
    let _g = setup();
    let _ = glue::drained();
    assert!(endpoint_named_cap(SERVER, CapPerms::READ, b"give").is_some());
    let named = endpoint_ref_by_name(b"give").unwrap();
    let client = endpoint_named_cap(CLIENT, CapPerms::WRITE, b"give").unwrap();
    let anon = endpoint_create(SERVER).unwrap();
    let other = endpoint_create(SERVER).unwrap();

    assert!(!endpoint_orphan_ref(named, CLIENT), "a client gave up a server's endpoint");
    let stale = LAYOUT.pack(LAYOUT.idx(named), LAYOUT.gen(named) + 1);
    assert!(!endpoint_orphan_ref(stale, SERVER), "a stale reference was orphaned");
    assert_eq!(glue::drained(), vec![], "a refused give-up drained calls");
    assert_eq!(endpoint_owner_ref(named), Ok(SERVER));

    assert!(endpoint_orphan_ref(named, SERVER));
    let slot = LAYOUT.idx(named) as usize;
    assert_eq!(glue::drained(), vec![(slot, PEER_DIED, SERVER)]);
    assert_eq!(endpoint_owner_ref(named), Ok(UNCLAIMED));
    assert_eq!(endpoint_dest_for(CLIENT, client.raw().to_word()), Err(EndpointCapError::Unserved));
    assert_eq!(endpoint_owner_ref(anon), Ok(SERVER));
    assert_eq!(endpoint_owner_ref(other), Ok(SERVER));
    assert!(!endpoint_orphan_ref(named, SERVER), "it no longer serves it");
    assert!(endpoint_named_cap(HEIR, CapPerms::READ, b"give").is_some());
    assert_eq!(endpoint_dest_for(CLIENT, client.raw().to_word()), Ok(HEIR));

    assert!(endpoint_orphan_ref(anon, SERVER));
    assert_eq!(glue::drained(), vec![(LAYOUT.idx(anon) as usize, PEER_DIED, SERVER)]);
    assert_eq!(endpoint_owner_ref(anon), Err(EndpointCapError::Cap(CapError::Stale)));
    assert!(!endpoint_orphan_ref(anon, SERVER), "a freed endpoint was orphaned twice");
    crate::cap_store::reset(HEIR);
}

#[test]
fn an_orphaned_named_endpoint_gives_its_charge_back_and_the_next_server_pays() {
    use crate::cap_store::{kmem_fake, KMEM_EP_QUEUE};
    let _g = setup();
    kmem_fake::install();
    let (ks, kh) = (crate::cap_store::domain_key_of(SERVER), crate::cap_store::domain_key_of(HEIR));
    kmem_fake::forget(ks);
    kmem_fake::forget(kh);
    assert!(endpoint_named_cap(SERVER, CapPerms::READ, b"kmem-orphan").is_some());
    assert_eq!(kmem_fake::used(ks, KMEM_EP_QUEUE), EP_KMEM_BYTES);
    assert_eq!(endpoint_orphan_all(SERVER), 1);
    assert_eq!(kmem_fake::used(ks, KMEM_EP_QUEUE), 0, "kept for a successor: nobody's");
    assert!(endpoint_named_cap(HEIR, CapPerms::READ, b"kmem-orphan").is_some());
    assert_eq!(kmem_fake::used(kh, KMEM_EP_QUEUE), EP_KMEM_BYTES, "the next server pays");
    crate::cap_store::reset(HEIR);
    kmem_fake::forget(ks);
    kmem_fake::forget(kh);
}

/// Canary: leave `successor` set in `endpoint_orphan_all` and the last `endpoint_swap_open` finds no endpoint.
#[test]
fn a_death_during_a_swap_ends_it() {
    let _g = setup();
    assert!(endpoint_named_cap(SERVER, CapPerms::READ, b"svc").is_some());
    assert_eq!(endpoint_swap_open(SERVER), 1);
    assert!(endpoint_named_cap(HEIR, CapPerms::READ, b"svc").is_some());
    assert_eq!(endpoint_handover_begin_all(SERVER, HEIR), Ok(1));
    assert_eq!(endpoint_orphan_all(SERVER), 1);
    assert!(endpoint_named_cap(THIRD, CapPerms::READ, b"svc").is_some(), "the restart claims it");
    assert_eq!(endpoint_swap_open(THIRD), 1, "and a swap of it can be opened");
    crate::cap_store::reset(HEIR);
    crate::cap_store::reset(THIRD);
}

/// The rebind came after the dead successor's exit hook. Mutants `swap-lost-keeps-dead-server`, `swap-lost-names-freed`.
#[test]
fn lost_flip_answers_waiting_calls() {
    for restarts in [true, false] {
        let _g = setup();
        assert!(endpoint_named_cap(SERVER, CapPerms::READ, b"svc").is_some());
        let named = endpoint_ref_by_name(b"svc").unwrap();
        let client = endpoint_named_cap(CLIENT, CapPerms::WRITE, b"svc").unwrap().raw().to_word();
        let anon = endpoint_create(SERVER).unwrap();
        assert_eq!(endpoint_swap_open(SERVER), 1);
        assert!(endpoint_named_cap(HEIR, CapPerms::READ, b"svc").is_some());
        assert_eq!(endpoint_handover_begin_all(SERVER, HEIR), Ok(2));
        endpoint_orphan_all(HEIR);
        assert_eq!(endpoint_rebind_all(SERVER, HEIR), Ok(2));
        assert_eq!(endpoint_dest_for(CLIENT, client), Ok(HEIR), "precondition: a dead server");
        let _ = glue::drained();

        endpoint_swap_lost(SERVER, HEIR, restarts);

        let mut ended = glue::drained();
        ended.sort_unstable();
        let mut want = [named, anon].map(|r| (LAYOUT.idx(r) as usize, PEER_DIED, HEIR));
        want.sort_unstable();
        assert_eq!(ended, want, "restarts: {restarts}");
        let told = if restarts { EndpointCapError::Unserved } else { EndpointCapError::Cap(CapError::Stale) };
        assert_eq!(endpoint_dest_for(CLIENT, client), Err(told));
        assert_eq!(endpoint_owner_ref(anon), Err(EndpointCapError::Cap(CapError::Stale)));
    }
}

/// Canary: skip the count-out in `CapTable::clear_all` (the `ipc-no-senders-wipe` feature) and the count stays 3 after the wipe.
#[test]
fn a_successor_joining_the_domain_counts_its_replaced_senders_out_once() {
    use crate::cap::targets::Endpoint as Ep;
    let _g = setup();
    crate::cap::senders::set_hooks(sender_delta, flush_notices);
    let r = endpoint_create(THIRD).unwrap();
    let w = CapPerms::WRITE.union(CapPerms::DUP);
    let _a = objref::grant_packed::<Ep>(SERVER, w, r).unwrap();
    let _b = objref::grant_packed::<Ep>(SERVER, w, r).unwrap();
    let _c = objref::grant_packed::<Ep>(HEIR, w, r).unwrap();
    assert_eq!(senders_of(r), Some(3));
    crate::cap_store::reset(HEIR);
    assert_eq!(senders_of(r), Some(2), "the successor's own went, the old server's two stayed");
    crate::cap_store::reset(SERVER);
    assert_eq!(senders_of(r), Some(0), "counted once, not twice");
}

#[test]
fn a_cancelled_swap_leaves_the_server_in_place() {
    let _g = setup();
    assert!(endpoint_named_cap(SERVER, CapPerms::READ, b"svc").is_some());
    let ep = endpoint_named_cap(CLIENT, CapPerms::WRITE, b"svc").unwrap();
    assert_eq!(endpoint_swap_open(SERVER), 1);
    assert!(endpoint_named_cap(HEIR, CapPerms::READ, b"svc").is_some());
    assert_eq!(endpoint_handover_begin_all(SERVER, HEIR), Ok(1));
    let _ = azos_sched::shim_take_server_wakes();
    assert_eq!(endpoint_swap_cancel(SERVER), 1);
    assert_eq!(azos_sched::shim_take_server_wakes(), [SERVER], "calls queued in the handover are its again: it is told");
    assert_eq!(endpoint_dest_for(CLIENT, ep.raw().to_word()), Ok(SERVER));
    assert_eq!(endpoint_rebind_all(SERVER, HEIR), Ok(0), "cancelled: nothing to rebind");
    assert!(endpoint_named_cap(THIRD, CapPerms::READ, b"svc").is_none());
    crate::cap_store::reset(HEIR);
}

/// Canaries: `clear` a no-op and the cleared entry hits. Skip the containment test in `hit` and the contained call hits.
#[test]
fn a_cleared_slot_and_a_contained_task_miss() {
    host_needs!(resolve_cache::ENABLED, "CONFIG_IPC_RESOLVE_CACHE=y");
    let _g = setup();
    let raw = cached_client();
    crate::cap::degraded_set(true);
    let contained = resolve_cache::hit(CLIENT as usize, CLIENT, raw);
    let full = endpoint_resolve(CLIENT, raw);
    crate::cap::degraded_set(false);
    assert_eq!(contained, None, "a contained task hit");
    assert_eq!(full, Err(EndpointCapError::Cap(CapError::Contained)));
    assert!(resolve_cache::hit(CLIENT as usize, CLIENT, raw).is_some(), "precondition: a hit");
    resolve_cache::clear(CLIENT as usize);
    assert_eq!(resolve_cache::cached(CLIENT as usize), None);
    assert_eq!(resolve_cache::hit(CLIENT as usize, CLIENT, raw), None, "a cleared slot hit");
}

/// Canary: skip `word_grants` in `fill` and the revoked handle is kept.
#[test]
fn a_fill_after_a_change_keeps_nothing() {
    host_needs!(resolve_cache::ENABLED, "CONFIG_IPC_RESOLVE_CACHE=y");
    let _g = setup();
    assert!(endpoint_named_cap(SERVER, CapPerms::READ, b"svc").is_some());
    let raw = endpoint_named_cap(CLIENT, CapPerms::WRITE, b"svc").unwrap().raw().to_word();
    let d = endpoint_resolve(CLIENT, raw).unwrap();
    let cap: crate::cap::Cap<crate::cap::targets::Endpoint> =
        crate::cap::Cap::from_raw(azos_abi::cap::CapHandle::from_word(raw).unwrap_or(azos_abi::cap::CAP_NULL));
    crate::cap_store::revoke(CLIENT, cap);
    resolve_cache::fill(CLIENT as usize, CLIENT, raw, d);
    assert_eq!(resolve_cache::cached(CLIENT as usize), None, "a stale resolution was kept");
}

use azos_abi::ipc_msg::{LABEL_AGENT, LABEL_REMOTE, LABEL_SERVICE, LABEL_SYSTEM, LABEL_USER};

/// Kinds as the topology numbers them.
const SYSTEM_KIND: u8 = 0;
const SERVICE_KIND: u8 = 1;
const USER_KIND: u8 = 2;
const AGENT_KIND: u8 = 3;

/// Canary: make `outgoing` ignore the scope and the actuator reads only the planner's service bit, red.
#[test]
fn a_label_crosses_two_hops_without_the_planner_copying_it() {
    let _g = setup();
    let (companion, planner, actuator) = (CLIENT, SERVER, THIRD);
    assert!(label::set_principal(companion, AGENT_KIND));
    assert!(label::set_principal(planner, SERVICE_KIND));
    assert!(label::set_principal(actuator, SERVICE_KIND));

    let hop1 = label::outgoing(companion, 0);
    assert_eq!(hop1, LABEL_AGENT);
    label::enter(planner, hop1);
    let hop2 = label::outgoing(planner, 0);
    assert_eq!(hop2, LABEL_AGENT | LABEL_SERVICE, "the agent survives a hop that wrote nothing");
    label::enter(actuator, hop2);
    assert_eq!(label::effective(actuator), LABEL_AGENT | LABEL_SERVICE);

    label::enter(planner, 0);
    assert_eq!(label::effective(planner), LABEL_SERVICE);
    assert_eq!(label::outgoing(planner, LABEL_USER), LABEL_SERVICE | LABEL_USER);
}

#[test]
fn a_caller_that_reads_an_answer_works_on_its_data() {
    let _g = setup();
    assert!(label::set_principal(SERVER, SERVICE_KIND));
    assert_eq!(label::effective(SERVER), LABEL_SERVICE);
    label::absorb(SERVER, LABEL_AGENT);
    assert_eq!(label::effective(SERVER), LABEL_SERVICE | LABEL_AGENT);
    label::absorb(SERVER, LABEL_AGENT);
    assert_eq!(label::provenance_of(SERVER).0, LABEL_SERVICE | LABEL_AGENT, "absorbing twice is once");
    // The scope of a kernel-hosted call is held for the call only.
    label::enter(SERVER, 0);
    assert_eq!(label::effective(SERVER), LABEL_SERVICE | LABEL_AGENT, "an accept dropped the answer read");
    {
        let _s = label::scope(SERVER, LABEL_USER);
        assert_eq!(label::effective(SERVER), LABEL_SERVICE | LABEL_USER);
    }
    assert_eq!(label::effective(SERVER), LABEL_SERVICE | LABEL_AGENT, "the guard put the scope back");
}

/// A row that keeps its socket requests apart starts again from each one, but never inside an IPC request or a call
/// guard: what an IPC accept set stays until the reply.
#[test]
fn socket_request_never_lowers_label() {
    let _g = setup();
    let i = azos_sched::idx_for_tid(SERVER).unwrap();
    assert!(label::set_principal(SERVER, SERVICE_KIND));
    label::set_apart(SERVER, true);
    assert!(label::apart(SERVER));
    label::request(SERVER, LABEL_AGENT);
    assert_eq!(label::effective(SERVER), LABEL_SERVICE | LABEL_AGENT);
    label::request(SERVER, 0);
    assert_eq!(label::effective(SERVER), LABEL_SERVICE, "a row that keeps requests apart carried one into the next");

    label::enter(SERVER, LABEL_AGENT);
    label::request(SERVER, 0);
    assert_eq!(label::effective(SERVER), LABEL_SERVICE | LABEL_AGENT, "a socket request lowered an IPC request's scope");
    label::request(SERVER, LABEL_REMOTE);
    assert_eq!(label::effective(SERVER), LABEL_SERVICE | LABEL_AGENT | LABEL_REMOTE);
    label::leave(SERVER);
    assert_eq!(label::effective(SERVER), LABEL_SERVICE, "the reply left the request");
    label::request(SERVER, LABEL_USER);
    assert_eq!(label::effective(SERVER), LABEL_SERVICE | LABEL_USER);

    label::enter_slot(i, LABEL_AGENT);
    label::request(SERVER, 0);
    assert_eq!(label::effective(SERVER), LABEL_SERVICE | LABEL_AGENT, "the fast path's accept was lowered");
    label::leave_slot(i);
    label::absorb(SERVER, LABEL_AGENT);
    label::request(SERVER, 0);
    assert_eq!(label::effective(SERVER), LABEL_SERVICE, "the fast path's reply left the request held");
    {
        let _s = label::scope(SERVER, LABEL_AGENT);
        label::request(SERVER, 0);
        assert_eq!(label::effective(SERVER), LABEL_SERVICE | LABEL_AGENT, "a call guard's scope was lowered");
    }
    assert_eq!(label::effective(SERVER), LABEL_SERVICE);

    label::carry(i, i);
    assert!(!label::apart(SERVER), "an exec'd image kept the old row's opt-in");
    label::set_apart(SERVER, true);
    label::forget(SERVER);
    assert!(!label::apart(SERVER), "a restarted task kept the row of the one before");
}

/// Without the opt-in, what a task read off a socket stays in its scope: no later read, accept, reply, call guard or fork
/// takes it out.
#[test]
fn socket_label_stays_with_reader() {
    let _g = setup();
    let i = azos_sched::idx_for_tid(SERVER).unwrap();
    label::request(SERVER, LABEL_AGENT);
    label::request(SERVER, 0);
    assert_eq!(label::effective(SERVER), LABEL_AGENT, "a clean request lowered the scope");
    label::enter(SERVER, LABEL_USER);
    assert_eq!(label::effective(SERVER), LABEL_AGENT | LABEL_USER, "an IPC accept dropped it");
    label::leave(SERVER);
    assert_eq!(label::effective(SERVER), LABEL_AGENT, "a reply dropped it, or kept the request's own label");
    label::enter_slot(i, 0);
    assert_eq!(label::effective(SERVER), LABEL_AGENT, "the fast path's accept dropped it");
    label::leave_slot(i);
    assert_eq!(label::effective(SERVER), LABEL_AGENT, "the fast path's reply dropped it");
    {
        let _s = label::scope(SERVER, 0);
        label::read(SERVER, LABEL_REMOTE);
        label::leave(SERVER);
    }
    assert_eq!(label::effective(SERVER), LABEL_AGENT | LABEL_REMOTE, "a call guard dropped it");
    endpoint_inherit_at_fork(SERVER, HEIR);
    assert_eq!(label::effective(HEIR), LABEL_AGENT | LABEL_REMOTE, "the copied process holds the same bytes");
    label::set_apart(SERVER, true);
    label::request(SERVER, 0);
    assert_eq!(label::effective(SERVER), LABEL_AGENT | LABEL_REMOTE, "a late opt-in dropped it");
    label::forget(SERVER);
    assert_eq!(label::effective(SERVER), 0, "a restarted task kept the labels of the one before");
}

/// Canary: make `Scope::drop` store `prev` unconditionally and the first two assertions go red.
#[test]
fn a_scope_guard_does_not_overwrite_what_the_op_did_to_the_scope() {
    let _g = setup();
    assert!(label::set_principal(SERVER, SERVICE_KIND));
    label::enter(SERVER, LABEL_USER);
    {
        let _s = label::scope(SERVER, LABEL_AGENT);
        label::enter(SERVER, LABEL_SYSTEM);
    }
    assert_eq!(label::effective(SERVER), LABEL_SERVICE | LABEL_SYSTEM, "the accept inside the guard was undone");
    label::enter(SERVER, LABEL_USER);
    {
        let _s = label::scope(SERVER, LABEL_AGENT);
        label::enter(SERVER, 0);
    }
    assert_eq!(label::effective(SERVER), LABEL_SERVICE, "the reply inside the guard was undone");
    {
        let _s = label::scope(SERVER, LABEL_AGENT);
        label::absorb(SERVER, LABEL_USER);
    }
    assert_eq!(label::effective(SERVER), LABEL_SERVICE | LABEL_USER, "an answer read inside was lost, or the call's label outlived it");
    label::enter(SERVER, LABEL_USER);
    drop(label::scope(SERVER, LABEL_AGENT));
    assert_eq!(label::effective(SERVER), LABEL_SERVICE | LABEL_USER);
}

/// A call guard holds a lowered scope for one call: its drop gives back every label of the request it interrupted,
/// keeps what a ring pass on another hart read meanwhile, and never brings back or invents `SERVING`.
#[test]
fn call_guard_restores_interrupted_request() {
    let _g = setup();
    label::enter(SERVER, LABEL_AGENT);
    drop(label::scope(SERVER, 0));
    assert_eq!(label::effective(SERVER), LABEL_AGENT, "the plain drop lost the request");
    {
        let _s = label::scope(SERVER, 0);
        label::read(SERVER, LABEL_REMOTE);
    }
    assert_eq!(label::effective(SERVER), LABEL_AGENT | LABEL_REMOTE, "the raced drop lost the request");
    label::set_apart(SERVER, true);
    {
        let _s = label::scope(SERVER, 0);
        label::read(SERVER, LABEL_USER);
    }
    assert_eq!(label::effective(SERVER), LABEL_AGENT | LABEL_REMOTE | LABEL_USER, "the raced drop lost what was read");
    label::request(SERVER, 0);
    assert_eq!(label::effective(SERVER), LABEL_AGENT | LABEL_REMOTE | LABEL_USER, "the raced drop lost SERVING");
    label::leave(SERVER);
    assert_eq!(label::effective(SERVER), LABEL_REMOTE);
    label::enter(SERVER, LABEL_AGENT);
    {
        let _s = label::scope(SERVER, LABEL_SYSTEM);
        label::leave(SERVER);
    }
    label::request(SERVER, LABEL_USER);
    label::request(SERVER, 0);
    assert_eq!(label::effective(SERVER), LABEL_REMOTE, "a reply inside the call came back as the request");
}

/// A fork child's memory is a copy of its parent's: it holds every label the parent does, kept or held by the request
/// it serves, and no reply of the child's takes one out.
#[test]
fn fork_child_holds_parent_labels() {
    let _g = setup();
    label::set_apart(SERVER, true);
    label::enter(SERVER, LABEL_AGENT);
    label::request(SERVER, LABEL_REMOTE);
    label::absorb(SERVER, LABEL_USER);
    endpoint_inherit_at_fork(SERVER, HEIR);
    let all = LABEL_AGENT | LABEL_REMOTE | LABEL_USER;
    assert_eq!(label::effective(HEIR), all, "the child lost what the request held");
    assert!(label::apart(HEIR));
    label::leave(HEIR);
    assert_eq!(label::effective(HEIR), all, "the child's reply dropped them, or it started inside the request");
    label::request(HEIR, 0);
    assert_eq!(label::effective(HEIR), all, "the child's next request dropped them");
    label::leave(SERVER);
    assert_eq!(label::effective(SERVER), 0, "the parent's request outlived its reply");
}

/// Canary: make `accepted` read only the caller's principal and the second hop loses the agent, red. Make `answering` a no-op and the companion reads the planner's answer without its label, red.
#[test]
fn the_register_path_derives_the_label_from_the_tasks() {
    let _g = setup();
    let (companion, planner, actuator) = (CLIENT, SERVER, THIRD);
    assert!(label::set_principal(companion, AGENT_KIND));
    assert!(label::set_principal(planner, SERVICE_KIND));
    assert!(label::set_principal(actuator, SERVICE_KIND));

    label::accepted(planner, companion);
    assert_eq!(label::effective(planner), LABEL_AGENT | LABEL_SERVICE);
    label::accepted(actuator, planner);
    assert_eq!(label::effective(actuator), LABEL_AGENT | LABEL_SERVICE, "the second hop kept the companion");

    label::answering(actuator, planner);
    label::enter(actuator, 0);
    assert_eq!(label::effective(actuator), LABEL_SERVICE, "the actuator left the request");
    assert_eq!(label::effective(planner), LABEL_AGENT | LABEL_SERVICE);
    label::answering(planner, companion);
    label::enter(planner, 0);
    assert_eq!(label::effective(planner), LABEL_AGENT | LABEL_SERVICE, "the planner dropped the answer it read");
    assert_eq!(label::effective(companion), LABEL_AGENT | LABEL_SERVICE, "the companion read the planner's answer");

    // By slot, as the fast path does under the endpoint lock.
    let i = azos_sched::idx_for_tid(companion).unwrap();
    label::enter_slot(i, 0);
    label::absorb_slot(i, LABEL_USER);
    assert_eq!(label::effective(companion), LABEL_AGENT | LABEL_SERVICE | LABEL_USER);
}

/// An IPC answer is data like a socket read: without `requests_apart` its label stays with the reader past its next
/// accept and reply; with it, the label stays with the request. Alike on the call path (`absorb`), the register path
/// (`answering`) and the fast path (`absorb_slot`), and a call guard does not hide the opt-in.
#[test]
fn ipc_answer_held_like_read() {
    let _g = setup();
    let i = azos_sched::idx_for_tid(SERVER).unwrap();
    label::enter(SERVER, 0);
    label::absorb(SERVER, LABEL_REMOTE);
    label::leave(SERVER);
    assert_eq!(label::effective(SERVER), LABEL_REMOTE, "the call path's answer left with the reply");
    label::enter_slot(i, 0);
    label::absorb_slot(i, LABEL_USER);
    label::leave_slot(i);
    assert_eq!(label::effective(SERVER), LABEL_REMOTE | LABEL_USER, "the fast path's answer left with the reply");
    assert!(label::set_principal(THIRD, AGENT_KIND));
    label::answering(THIRD, SERVER);
    label::enter(SERVER, 0);
    label::leave(SERVER);
    assert_eq!(label::effective(SERVER), LABEL_REMOTE | LABEL_USER | LABEL_AGENT, "the register path's answer left");

    label::forget(SERVER);
    label::set_apart(SERVER, true);
    {
        let _s = label::scope(SERVER, 0);
        assert!(label::apart(SERVER), "a call guard hid the row's opt-in");
    }
    assert!(label::apart(SERVER), "a call guard dropped the row's opt-in");
    label::enter_slot(i, 0);
    assert!(label::apart(SERVER), "an accept dropped the row's opt-in");
    label::absorb(SERVER, LABEL_REMOTE);
    label::absorb_slot(i, LABEL_USER);
    label::answering(THIRD, SERVER);
    assert_eq!(label::effective(SERVER), LABEL_REMOTE | LABEL_USER | LABEL_AGENT);
    label::leave_slot(i);
    assert_eq!(label::effective(SERVER), 0, "a row that keeps requests apart kept an answer past its request");
    assert!(label::apart(SERVER), "a reply dropped the row's opt-in");
}

/// Canary: make `set_envelope` store instead of `fetch_max` and the second declaration of the agent loosens it, red.
#[test]
fn the_meet_is_the_most_restrictive_envelope_of_the_kinds_in_the_label() {
    let _g = setup();
    label::set_envelope(SYSTEM_KIND, 0);
    label::set_envelope(SERVICE_KIND, 0);
    label::set_envelope(AGENT_KIND, 2);
    // Looser than 2. The tightest stays.
    label::set_envelope(AGENT_KIND, 1);
    assert_eq!(label::envelope_of(0), 0);
    assert_eq!(label::envelope_of(LABEL_SERVICE), 0);
    assert_eq!(label::envelope_of(LABEL_AGENT), 2);
    assert_eq!(label::envelope_of(LABEL_SERVICE | LABEL_AGENT), 2, "the planner is held to the companion's envelope");
    assert_eq!(label::envelope_of(LABEL_SYSTEM | LABEL_SERVICE), 0);
    label::set_envelope(AGENT_KIND, 200);
    assert_eq!(label::envelope_of(LABEL_AGENT), label::LEVEL_MAX);
    label::set_envelope(9, 3);
    assert_eq!(label::envelope_of(LABEL_SYSTEM), 0);

    label::__reset_for_tests();
    assert!(label::set_principal(CLIENT, AGENT_KIND));
    label::set_envelope(AGENT_KIND, 2);
    label::absorb(CLIENT, LABEL_SERVICE);
    assert_eq!(label::provenance_of(CLIENT), (LABEL_AGENT | LABEL_SERVICE, 2), "what the effect gate asks");
}

/// Canary `exec-principal-lost-canary`.
#[test]
fn principal_survives_thread_exec() {
    let _g = setup();
    let slot = |tid| azos_sched::idx_for_tid(tid).unwrap();
    assert!(label::set_principal(SERVER, AGENT_KIND));
    assert!(label::set_principal(CLIENT, SERVICE_KIND));
    label::absorb(SERVER, LABEL_USER);
    label::carry(slot(SERVER), slot(CLIENT));
    assert_eq!(label::principal_of(CLIENT), LABEL_AGENT | LABEL_SERVICE, "an agent's thread shed the agent by an exec");
    assert_eq!(label::effective(CLIENT) & LABEL_USER, LABEL_USER, "what the thread had read is not on what the image sends");
    label::carry(slot(THIRD), slot(CLIENT));
    assert_eq!(label::principal_of(CLIENT), LABEL_AGENT | LABEL_SERVICE);
}

#[test]
fn a_principal_follows_the_task_through_fork_and_exit() {
    let _g = setup();
    assert!(!label::set_principal(SERVER, 4));
    assert!(!label::set_principal(0, SERVICE_KIND), "tid 0 is no task");
    assert_eq!(label::principal_of(SERVER), 0);
    assert!(label::set_principal(SERVER, AGENT_KIND));
    label::absorb(SERVER, LABEL_USER);
    endpoint_inherit_at_fork(SERVER, HEIR);
    assert_eq!(label::principal_of(HEIR), LABEL_AGENT, "the child is the parent's principal");
    assert_eq!(label::effective(HEIR), LABEL_AGENT | LABEL_USER, "and holds what the parent had read");
    endpoint_release_all(SERVER);
    assert_eq!(label::effective(SERVER), 0, "the task's principal and scope go with it");
    assert_eq!(label::principal_of(HEIR), LABEL_AGENT);
}

/// A spawned program keeps what its starter works on, whatever its own row names it: the request being served, what was
/// read before, and an agent as the starter. No accept or reply of its own takes them out, and it is in no request.
/// Mutants `spawn-label-dropped`, `spawn-keeps-only-kept`, `spawn-label-in-request`, `spawn-agent-lost`, `spawn-system-carried`.
#[test]
fn spawned_program_keeps_its_starters_data() {
    let _g = setup();
    let told = |child| {
        label::enter(child, 0);
        label::leave(child);
        label::effective(child)
    };
    label::absorb(SERVER, LABEL_USER);
    label::enter(SERVER, LABEL_AGENT | LABEL_SYSTEM);
    label::descend(SERVER, HEIR);
    label::leave(SERVER);
    assert!(label::set_principal(HEIR, SERVICE_KIND), "its row names it");
    assert_eq!(told(HEIR), LABEL_AGENT | LABEL_USER | LABEL_SERVICE, "the program shed what it was started on");

    label::forget(HEIR);
    assert!(label::set_principal(CLIENT, AGENT_KIND));
    label::descend(CLIENT, HEIR);
    assert!(label::set_principal(HEIR, USER_KIND));
    assert_eq!(told(HEIR), LABEL_AGENT | LABEL_USER, "an agent took another name by starting a program");

    label::forget(HEIR);
    label::descend(THIRD, HEIR);
    assert_eq!(told(HEIR), 0, "a starter with no labels gives none");
    label::enter(HEIR, LABEL_AGENT);
    label::leave(HEIR);
    assert_eq!(label::effective(HEIR), 0, "what it serves itself is still a request");
}

/// A program the kernel starts gets a slot whose last task may have been told of a label after its end.
/// Mutants `started-on-dead-labels`, `started-on-dead-principal`.
#[test]
fn started_program_begins_clean() {
    let _g = setup();
    assert!(label::set_principal(SERVER, USER_KIND));
    label::set_apart(SERVER, true);
    label::forget(SERVER);
    label::absorb(SERVER, LABEL_AGENT);
    assert!(label::set_principal(SERVER, SERVICE_KIND));
    label::begin(SERVER);
    assert_eq!(label::effective(SERVER), 0, "a new program works on a dead one's data");
}

/// The session a login starts is the person's: nothing the login service was working on stays with it, and its row still says
/// who it is. Mutant `session-keeps-labels`.
#[test]
fn login_session_starts_clean() {
    let _g = setup();
    label::absorb(SERVER, LABEL_AGENT);
    label::descend(SERVER, HEIR);
    label::set_apart(HEIR, true);
    assert!(label::set_principal(HEIR, USER_KIND));
    assert_eq!(label::effective(HEIR), LABEL_AGENT | LABEL_USER);
    label::begin_session(HEIR);
    assert_eq!(label::effective(HEIR), LABEL_USER);
    assert!(label::apart(HEIR), "the session lost what its row says");
    assert_eq!(label::effective(SERVER), LABEL_AGENT, "the login service sheds nothing");
}

/// **A refused grant's rollback destroys the endpoint it created and no other.** The creator's
/// reference is `(slot 0, last generation)`. Before the grant resolves, that endpoint goes, the
/// slot wraps, and another task draws the same packed reference under the next epoch: the
/// rollback must leave that endpoint alone.
///
/// **Canary** `create-rollback-epochless-canary`: the rollback compares the generation alone and
/// destroys the other task's endpoint.
#[test]
fn grant_rollback_spares_wrapped_endpoint() {
    let _g = setup();
    __endpoint_set_next_gen_for_tests(0, LAYOUT.gen_max());
    let mut theirs = 0;
    let made = create_granted(SERVER, |r| {
        assert_eq!((LAYOUT.idx(r), LAYOUT.gen(r)), (0, LAYOUT.gen_max()), "precondition: the last generation of slot 0");
        assert!(destroy_ref(r).is_ok());
        let wrapped = endpoint_create(CLIENT).expect("the slot wraps and is reused");
        assert_eq!(LAYOUT.gen(wrapped), 1);
        assert!(destroy_ref(wrapped).is_ok());
        __endpoint_set_next_gen_for_tests(0, LAYOUT.gen_max());
        theirs = endpoint_create(CLIENT).expect("create");
        assert_eq!(theirs, r, "precondition: the same packed reference again");
        None
    });
    assert!(made.is_none());
    assert_eq!(endpoint_owner_ref(theirs), Ok(CLIENT), "the other task's endpoint survived the rollback");
}

/// The rollback still frees the endpoint when nothing intervened.
#[test]
fn refused_grant_destroys_its_endpoint() {
    let _g = setup();
    let mut made_ref = 0;
    let made = create_granted(SERVER, |r| {
        made_ref = r;
        None
    });
    assert!(made.is_none());
    assert_eq!(endpoint_owner_ref(made_ref), Err(EndpointCapError::Cap(CapError::Stale)));
    assert_eq!(endpoint_live_count(), 0);
}

/// **A device bump between the generation the grant reads and the capability's birth makes the
/// capability stale**, as a bump just after the grant would. The generation is read before the
/// grant, so the capability carries no newer one than the bump has seen.
///
/// **Canary** `endpoint-device-gen-after-grant-canary`: the generation is read after the grant
/// and stamped, so the bump no longer revokes the capability.
#[test]
fn device_bump_leaves_grant_stale() {
    use azos_common::devgen;
    let _g = setup();
    host_needs!(crate::cap::SLOT_EXT, "CONFIG_CAP_SLOT_EXT=y");
    let (key, badge) = (devgen::KEY_MOTOR, 0x5e17);
    let (r, _, _) = create_or_find(kernel_host(key), None, false, true).expect("endpoint");
    let gen_of = |cap: crate::cap::Cap<crate::cap::targets::Endpoint>| {
        crate::cap_store::with_table(CLIENT, |t| t.ext_of(cap.raw()).map(|e| e.gen)).flatten()
    };
    let raced = grant_device_cap(CLIENT, CapPerms::READ, key, badge, 0, r, || {
        devgen::bump(key, badge).unwrap();
    })
    .expect("grant");
    let now = devgen::current(key, badge);
    assert_ne!(now, 0);
    assert_ne!(gen_of(raced), Some(now), "a capability born across a bump is stale");
    let after = grant_device_cap(CLIENT, CapPerms::READ, key, badge, 0, r, || {}).expect("grant");
    assert_eq!(gen_of(after), Some(now), "one granted after the bump is current");
}

/// **A capability for a named endpoint found by name is not granted once the endpoint is gone**, even
/// when its slot drew the same packed reference again after a wrap. The endpoint is found, then
/// destroyed and the slot wraps and is reused (the wrap sweep finds no capability yet); the late
/// grant must not land a capability on the other task's endpoint.
///
/// **Canary** `named-grant-unguarded-canary`: the grant does not look at the endpoint under the
/// table lock, so the capability lands.
#[test]
fn named_grant_across_wrap_refused() {
    let _g = setup();
    __endpoint_set_next_gen_for_tests(0, LAYOUT.gen_max());
    let (found, _) = create_core(UNCLAIMED, Some(b"wrapnamed"), false).expect("named endpoint");
    assert_eq!((LAYOUT.idx(found), LAYOUT.gen(found)), (0, LAYOUT.gen_max()), "precondition: the last generation of slot 0");
    let mut theirs = 0;
    let granted = named_cap_in(CLIENT, CapPerms::WRITE, b"wrapnamed", 0, false, || {
        assert!(destroy_ref(found).is_ok());
        let wrapped = endpoint_create(THIRD).expect("the slot wraps and is reused");
        assert_eq!(LAYOUT.gen(wrapped), 1);
        assert!(destroy_ref(wrapped).is_ok());
        __endpoint_set_next_gen_for_tests(0, LAYOUT.gen_max());
        theirs = endpoint_create(THIRD).expect("create");
        assert_eq!(theirs, found, "precondition: the same packed reference again");
    });
    assert!(granted.is_none(), "no capability lands on the endpoint that took the slot");
    assert_eq!(endpoint_owner_ref(theirs), Ok(THIRD));
}

/// The claim of a refused server grant is given back only on the incarnation it was made on. A
/// server that claimed an endpoint found by name, whose endpoint was destroyed and whose slot was
/// taken again by that same task after a wrap, must not lose the new endpoint to the rollback.
///
/// **Canary** `serves-rollback-epochless-canary`: the rollback finds the endpoint by generation
/// alone and clears the owner of the other incarnation.
#[test]
fn server_rollback_spares_wrapped_endpoint() {
    let _g = setup();
    __endpoint_set_next_gen_for_tests(0, LAYOUT.gen_max());
    let (found, _) = create_core(UNCLAIMED, Some(b"wrapserve"), false).expect("named endpoint");
    let mut theirs = 0;
    let granted = named_cap_in(SERVER, CapPerms::RW, b"wrapserve", 0, false, || {
        assert!(destroy_ref(found).is_ok());
        let wrapped = endpoint_create(CLIENT).expect("the slot wraps and is reused");
        assert!(destroy_ref(wrapped).is_ok());
        __endpoint_set_next_gen_for_tests(0, LAYOUT.gen_max());
        theirs = endpoint_create(SERVER).expect("create");
        assert_eq!(theirs, found, "precondition: the same packed reference again");
    });
    assert!(granted.is_none());
    assert_eq!(endpoint_owner_ref(theirs), Ok(SERVER), "the owner of the new endpoint is untouched");
}

fn fill_table(tid: u32) {
    while crate::cap_store::grant::<crate::cap::targets::Port>(tid, CapPerms::READ, 1).is_some() {}
}

/// **A successor whose grant is refused leaves the swap open for another.** Its table fills while the endpoint is being given to it.
/// The supervisor then finds the endpoint not granted, and a later successor takes it.
#[test]
fn refused_successor_reopens_swap() {
    let _g = setup();
    let served = endpoint_named_cap(SERVER, CapPerms::READ, b"svc").expect("server grant");
    let r = endpoint_ref_by_name(b"svc").unwrap();
    assert_eq!(endpoint_swap_open(SERVER), 1);
    assert!(named_cap_in(HEIR, CapPerms::READ, b"svc", 0, false, || fill_table(HEIR)).is_none(), "precondition: refused");
    assert_eq!(endpoint_handover_begin_all(SERVER, HEIR), Err(HandoverError::NotGranted), "no capability landed");
    assert_eq!(endpoint_owner_ref(r), Ok(SERVER));
    assert!(endpoint_named_cap(THIRD, CapPerms::READ, b"svc").is_some(), "another task takes the endpoint");
    assert!(crate::cap_store::get(SERVER, served, CapPerms::READ).is_ok(), "the old server's capability stays");
    // A successor that holds the endpoint and is refused a second capability to it is still the successor.
    assert!(named_cap_in(THIRD, CapPerms::READ, b"svc", 0, false, || fill_table(THIRD)).is_none());
    assert_eq!(endpoint_handover_begin_all(SERVER, THIRD), Ok(1));
    crate::cap_store::reset(HEIR);
    crate::cap_store::reset(THIRD);
}

/// **A refusal takes back only what the call gave.** A server refused a second capability to its endpoint still serves it; one refused
/// the first gives the claim back, and the calls made meanwhile end as at its death.
#[test]
fn refused_server_undoes_own_claim() {
    let _g = setup();
    assert!(endpoint_named_cap(SERVER, CapPerms::READ, b"svc").is_some());
    let r = endpoint_ref_by_name(b"svc").unwrap();
    let _ = glue::drained();
    assert!(named_cap_in(SERVER, CapPerms::READ, b"svc", 0, false, || fill_table(SERVER)).is_none(), "precondition: refused");
    assert_eq!(endpoint_owner_ref(r), Ok(SERVER), "it serves on");
    assert!(glue::drained().is_empty());

    assert!(endpoint_named_cap(CLIENT, CapPerms::WRITE, b"late").is_some());
    let late = endpoint_ref_by_name(b"late").unwrap();
    assert!(named_cap_in(HEIR, CapPerms::READ, b"late", 0, false, || fill_table(HEIR)).is_none(), "precondition: refused");
    assert_eq!(glue::drained(), vec![(LAYOUT.idx(late) as usize, PEER_DIED, HEIR)], "a call made since the claim is answered");
    assert!(endpoint_named_cap(THIRD, CapPerms::READ, b"late").is_some(), "the name is free");
    for tid in [SERVER, HEIR, THIRD] {
        crate::cap_store::reset(tid);
    }
}

/// **A handover that cannot begin on every endpoint changes none.** One endpoint was granted to the successor and one was not: once
/// the missing grant is made, the same successor begins.
#[test]
fn refused_handover_keeps_the_grants() {
    let _g = setup();
    assert!(endpoint_named_cap(SERVER, CapPerms::READ, b"one").is_some());
    assert!(endpoint_named_cap(SERVER, CapPerms::READ, b"two").is_some());
    assert_eq!(endpoint_swap_open(SERVER), 2);
    assert!(endpoint_named_cap(HEIR, CapPerms::READ, b"one").is_some());
    assert_eq!(endpoint_handover_begin_all(SERVER, HEIR), Err(HandoverError::NotGranted));
    assert!(endpoint_named_cap(THIRD, CapPerms::READ, b"one").is_none(), "one successor only");
    assert!(endpoint_named_cap(HEIR, CapPerms::READ, b"two").is_some());
    assert_eq!(endpoint_handover_begin_all(SERVER, HEIR), Ok(2));
    crate::cap_store::reset(HEIR);
}

/// `orphan_finish` has not run yet: the exiting server was taken off its CPU with the table's lock just released.
fn orphaned_undrained(r: u32) -> Orphaned {
    let mut eps = ENDPOINTS.lock_irqsave();
    let o = orphan_locked(&mut eps, LAYOUT.idx(r) as usize);
    drop(eps);
    assert_eq!(glue::drained(), vec![], "precondition: nothing drained yet");
    o
}

/// **A server that takes a name over ends its predecessor's calls before it serves**, so the predecessor's own late drain has only the
/// new server's left to find, and leaves those alone (`late_drain_spares_new_queue`).
#[test]
fn claim_ends_left_calls_first() {
    let _g = setup();
    let _ = glue::drained();
    assert!(endpoint_named_cap(SERVER, CapPerms::READ, b"svc").is_some());
    let r = endpoint_ref_by_name(b"svc").unwrap();
    let i = LAYOUT.idx(r) as usize;
    let late = orphaned_undrained(r);
    assert!(endpoint_named_cap(HEIR, CapPerms::READ, b"svc").is_some(), "the name is free at once");
    assert_eq!(glue::drained(), vec![(i, PEER_DIED, SERVER)], "the old server's calls, from its table");
    assert_eq!(glue::DRAINED_OWNER.load(Ordering::SeqCst), UNCLAIMED, "ended while nobody served it");
    orphan_finish(late, SERVER);
    assert_eq!(endpoint_owner_ref(r), Ok(HEIR));
    let _ = glue::drained();
    assert!(endpoint_named_cap(HEIR, CapPerms::READ, b"svc").is_some());
    assert_eq!(glue::drained(), vec![], "once for each server that left");
    crate::cap_store::reset(HEIR);
}

/// **A name destroyed while its last server's calls wait for their end** ends them from that server's table, where the capabilities
/// they moved are. One somebody serves is not destroyed as nobody's.
#[test]
fn destroy_ends_left_calls() {
    let _g = setup();
    let _ = glue::drained();
    assert!(endpoint_named_cap(SERVER, CapPerms::READ, b"svc").is_some());
    let r = endpoint_ref_by_name(b"svc").unwrap();
    assert_eq!(destroy_ref_as(r, UNCLAIMED), Err(EndpointCapError::NotOwner), "it is served");
    let _late = orphaned_undrained(r);
    assert_eq!(destroy_ref_as(r, UNCLAIMED), Ok(()));
    assert_eq!(glue::drained(), vec![(LAYOUT.idx(r) as usize, REVOKED, SERVER)]);
}

/// **A server that leaves, is granted the name again and leaves again** has calls of its second turn to end: the end of its first late
/// drain does not count for them, nor does its first turn's for a slot another endpoint has taken.
#[test]
fn left_is_settled_by_turn() {
    let _g = setup();
    let _ = glue::drained();
    assert!(endpoint_named_cap(SERVER, CapPerms::READ, b"svc").is_some());
    let r = endpoint_ref_by_name(b"svc").unwrap();
    let i = LAYOUT.idx(r) as usize;
    let first = orphaned_undrained(r);
    assert!(endpoint_named_cap(SERVER, CapPerms::READ, b"svc").is_some());
    let _ = glue::drained();
    let second = orphaned_undrained(r);
    orphan_finish(first, SERVER);
    let _ = glue::drained();
    assert!(endpoint_named_cap(HEIR, CapPerms::READ, b"svc").is_some());
    assert_eq!(glue::drained(), vec![(i, PEER_DIED, SERVER)], "the second turn's calls are ended before the claim");
    let turn = ENDPOINTS.lock_irqsave()[i].turn;
    assert_ne!(turn, second.turn);
    destroy_ref(r).unwrap();
    assert_eq!(LAYOUT.idx(endpoint_create(THIRD).unwrap()) as usize, i, "precondition: the slot is reused");
    assert_eq!(ENDPOINTS.lock_irqsave()[i].turn, turn.wrapping_add(1), "and counts on");
    crate::cap_store::reset(HEIR);
}
