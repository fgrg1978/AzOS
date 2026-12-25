// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// A client that takes its object back does not end the server that maps it.

use azos_abi::syscall_nr::SHM_MAP_LOAN;
use azos_mm::vmm::{handle_user_fault, Access, UserFault};

const LOAN_PAGES: usize = 2;

/// Client `a`, server `b`, and the hooks a revoke unmaps through.
struct Lend {
    a: u32,
    b: u32,
    pt_a: usize,
    pt_b: usize,
}

impl Lend {
    fn new() -> (Lend, Scene, SweptHook, MoveHooks) {
        let (a, b) = (fresh_tid(), fresh_tid());
        let scene = Scene::new(&[a, b]);
        let (pt_a, pt_b) = (ring3(a, SLOT_A), ring3(b, SLOT_B));
        let hooks = MoveHooks::install();
        azos_caps::cap_store::set_swept_hook(azos_ipc::memobj::memobj_warrant_swept_keeping);
        (Lend { a, b, pt_a, pt_b }, scene, SweptHook, hooks)
    }

    fn object(&self) -> u64 {
        become_task(self.a, self.pt_a);
        handle(sys_shm_create_typed(LOAN_PAGES as u64, 1, 0))
    }

    /// A DUP of `cap` in the server's table, as a call lends it.
    fn lend(&self, cap: u64, rights: Option<CapPerms>) -> u64 {
        self.lend_until(cap, rights, 0)
    }

    fn lend_until(&self, cap: u64, rights: Option<CapPerms>, expiry_ns: u64) -> u64 {
        let x = azos_caps::cap_store::CapXfer { rights, expiry_ns, ..azos_caps::cap_store::CapXfer::new(table_handle(self.a, cap), true) };
        let mut out = [azos_abi::cap::CAP_NULL; 1];
        azos_caps::cap_store::move_caps(self.a, self.b, &[x], true, &mut out).expect("lent");
        out[0].user_word(self.b)
    }

    /// The client takes back every copy; its own handle, renewed.
    fn revoke(&self, cap: u64) -> u64 {
        azos_caps::cap_store::revoke_derived(self.a, table_handle(self.a, cap)).expect("the client revokes").user_word(self.a)
    }

    fn serve(&self) {
        become_task(self.b, self.pt_b);
    }

    fn maps(&self, r: u32) -> bool {
        azos_ipc::memobj::memobj_has_mapping_ref(self.b, r).expect("a live object")
    }

    fn fault(&self, va: usize, access: Access) -> UserFault {
        handle_user_fault(azos_sched::shim_space(self.pt_b), va, access)
    }
}

struct SweptHook;
impl Drop for SweptHook {
    fn drop(&mut self) {
        azos_caps::cap_store::__clear_swept_hook_for_tests();
    }
}

/// What the server reads at `at`.
fn take16(at: usize) -> [u8; 16] {
    let mut b = [0u8; 16];
    assert!(azos_sched::UserSlice::<u8>::new(at as u64, b.len()).read_into(&mut b).is_ok(), "take at {at:#x}");
    b
}

fn unmap_loan(va: usize) -> i64 {
    sys_munmap(va as u64, (LOAN_PAGES * azos_arch::PAGE_SIZE) as u64)
}

/// A mapped window or arena whose client revokes it: every page reads as zeros, a store stays with the
/// server, and the mapping ends when the server says so. A plain mapping still ends the task.
/// **Canary** `loan-lost-kills-canary`: the first fault is the server's death.
#[test]
fn lost_loan_reads_zeros() {
    let _g = serial();
    let (l, _s, _h, _m) = Lend::new();
    let cycle = || {
        let cap = l.object();
        let r = resource_of::<Shm>(l.a, cap);
        let lent = l.lend(cap, None);
        l.serve();
        let va = sys_shm_map_typed(lent, SHM_MAP_LOAN) as usize;
        put(va, b"from the server!");
        let cap = l.revoke(cap);
        let second = va + azos_arch::PAGE_SIZE;
        assert_eq!(l.fault(va, Access::Read), UserFault::Resolved, "a revoked loan is not a bad address");
        assert_eq!(take16(va), [0; 16], "nothing of the object is left to read");
        assert_eq!(l.fault(second, Access::Write), UserFault::Resolved);
        put(second, b"after the revoke");
        assert_eq!(azos_ipc::memobj::memobj_with_word_ref(r, 0, |w| w.load(Ordering::Relaxed)),
            Ok(Some(u32::from_le_bytes(*b"from"))), "and the client sees no store made after it");
        assert_eq!(unmap_loan(va), 0);
        assert_eq!(l.fault(va, Access::Read), UserFault::No, "an ended loan is gone");
        become_task(l.a, l.pt_a);
        assert_eq!(sys_shm_release_typed(cap), 0);
        azos_mm::shim_pages_in_use()
    };
    let settled = cycle();
    assert_eq!(cycle(), settled, "every page of a lost loan goes back");

    let cap = l.object();
    let lent = l.lend(cap, None);
    l.serve();
    let va = sys_shm_map_typed(lent, 0) as usize;
    let _ = l.revoke(cap);
    assert_eq!(l.fault(va, Access::Read), UserFault::No, "a mapping that is no loan");
}

/// The server maps the next client's object after the first one's was taken back: the lost address stays
/// the first one's.
/// **Canary** `loan-record-reaped-canary`: the record goes with the next map and the address is a stranger's.
#[test]
fn lost_loan_keeps_its_address() {
    let _g = serial();
    let (l, _s, _h, _m) = Lend::new();
    let first = l.object();
    let lent = l.lend(first, None);
    l.serve();
    let lost = sys_shm_map_typed(lent, SHM_MAP_LOAN) as usize;
    let _ = l.revoke(first);
    let next = l.object();
    let lent = l.lend(next, None);
    l.serve();
    let live = sys_shm_map_typed(lent, SHM_MAP_LOAN) as usize;
    assert_ne!(live, lost, "two clients never share an address");
    assert_eq!(l.fault(lost, Access::Write), UserFault::Resolved);
    put(live, b"the second's own");
    assert_eq!(take16(lost), [0; 16]);
    assert_eq!(unmap_loan(lost), 0);
    assert_eq!(take16(live), *b"the second's own", "ending the lost one leaves the live one");
    assert_eq!(unmap_loan(live), 0);
}

/// The same object taken back, lent again and mapped again: the lost address keeps its own zeroed page, never a leaf to a
/// frame the new mapping gives back without it.
/// **Canary** `loan-lost-aliases-canary`: the lost address reads the object.
#[test]
fn lost_loan_is_no_alias() {
    let _g = serial();
    let (l, _s, _h, _m) = Lend::new();
    let cap = l.object();
    let lent = l.lend(cap, None);
    l.serve();
    let lost = sys_shm_map_typed(lent, SHM_MAP_LOAN) as usize;
    let cap = l.revoke(cap);
    let lent = l.lend(cap, None);
    l.serve();
    let live = sys_shm_map_typed(lent, SHM_MAP_LOAN) as usize;
    assert_ne!(live, lost);
    put(live, b"lent once again!");
    assert_eq!(l.fault(lost, Access::Read), UserFault::Resolved);
    assert_eq!(take16(lost), [0; 16], "the lost address reaches the object");
    assert_eq!(unmap_loan(live), 0);
    assert_eq!(unmap_loan(lost), 0);
}

/// The same object lent twice: the second map is `Busy`, and closing its handle leaves the first mapping,
/// of a loan or not. The access ends with the last handle.
/// **Canary** `shm-close-unmaps-canary`: the refused handle takes the first mapping with it.
#[test]
fn closed_copy_keeps_the_map() {
    let _g = serial();
    let (l, _s, _h, _m) = Lend::new();
    for op in [SHM_MAP_LOAN, 0] {
        let cap = l.object();
        let (one, two) = (l.lend(cap, None), l.lend(cap, None));
        l.serve();
        let va = sys_shm_map_typed(one, op) as usize;
        put(va, b"still being read");
        assert_eq!(sys_shm_map_typed(two, SHM_MAP_LOAN), errno(Status::Busy));
        assert_eq!(crate::caps::sys_cap_close(two), 0);
        assert_eq!(l.fault(va, Access::Read), UserFault::Spurious, "still mapped");
        assert_eq!(take16(va), *b"still being read");
        assert_eq!(crate::caps::sys_cap_close(one), 0);
        if op == SHM_MAP_LOAN {
            assert_eq!(l.fault(va, Access::Read), UserFault::Resolved, "the address stays until it is unmapped");
            assert_eq!(take16(va), [0; 16]);
            assert_eq!(unmap_loan(va), 0);
        }
        assert_eq!(l.fault(va, Access::Read), UserFault::No);
        assert!(!l.maps(resource_of::<Shm>(l.a, cap)));
    }
}

/// The same object lent twice and asked for at two addresses: after the client's revoke neither is readable. A holder records one
/// address and the revoke unmaps that one, so the second map must be refused.
/// Mutant `shm-second-address`: every check that refuses it is gone, and the first address outlives the revoke.
#[test]
fn revoke_ends_every_address() {
    let _g = serial();
    let (l, _s, _h, _m) = Lend::new();
    let cap = l.object();
    let (one, two) = (l.lend(cap, None), l.lend(cap, None));
    l.serve();
    let maps = [sys_shm_map_typed(one, 0), sys_shm_map_typed(two, 0)];
    assert!(maps[0] > 0, "the first map: {}", maps[0]);
    assert_eq!(l.fault(maps[0] as usize, Access::Read), UserFault::Spurious, "mapped before the revoke");
    l.revoke(cap);
    for va in maps.into_iter().filter(|&va| va > 0) {
        assert_eq!(l.fault(va as usize, Access::Read), UserFault::No, "an address outlives the revoke");
    }
    assert_eq!(maps[1], errno(Status::Busy));
}

/// A server maps what a client lent and closes the handle, then the client revokes: the revoke finds no handle, and
/// there is no access left for it to miss.
/// **Canary** `cap-close-mapping-kept-canary`: the server still reads the client's memory after the revoke returned.
#[test]
fn closed_handle_leaves_no_access() {
    let _g = serial();
    let (l, _s, _h, _m) = Lend::new();
    for op in [SHM_MAP_LOAN, 0] {
        let cap = l.object();
        let r = resource_of::<Shm>(l.a, cap);
        let lent = l.lend(cap, None);
        l.serve();
        let va = sys_shm_map_typed(lent, op) as usize;
        put(va, b"while it was lent");
        assert_eq!(crate::caps::sys_cap_close(lent), 0);
        let renewed = l.revoke(cap);
        assert!(!l.maps(r), "a mapping with no handle outlived the revoke");
        become_task(l.a, l.pt_a);
        let client_va = sys_shm_map_typed(renewed, 0);
        assert!(client_va > 0);
        put(client_va as usize, &0x5ec7_e700u32.to_le_bytes());
        l.serve();
        if op == SHM_MAP_LOAN {
            assert_eq!(l.fault(va, Access::Read), UserFault::Resolved);
            assert_eq!(take16(va), [0; 16], "the client's memory after its revoke");
            assert_eq!(unmap_loan(va), 0);
        } else {
            assert_eq!(l.fault(va, Access::Read), UserFault::No);
        }
    }
}

static NOW_NS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

/// The handle a mapping was made through has expired: closing it takes the mapping along, and a revoke that comes
/// first finds the expired handle.
/// **Canary** `cap-close-mapping-kept-canary`: the closed one leaves its mapping.
#[test]
fn expired_handle_hides_no_mapping() {
    let _g = serial();
    let (l, _s, _h, _m) = Lend::new();
    azos_caps::cap::set_clock(|| NOW_NS.load(Ordering::SeqCst));
    for closed in [true, false] {
        for op in [0, SHM_MAP_LOAN] {
            NOW_NS.store(1, Ordering::SeqCst);
            let cap = l.object();
            let r = resource_of::<Shm>(l.a, cap);
            let lent = l.lend_until(cap, None, 100);
            l.serve();
            let va = sys_shm_map_typed(lent, op) as usize;
            put(va, b"before the deadline");
            NOW_NS.store(200, Ordering::SeqCst);
            assert_eq!(sys_shm_map_typed(lent, op), errno(Status::CapStale), "expired");
            if closed {
                assert_eq!(crate::caps::sys_cap_close(lent), 0, "an expired handle closes");
                assert!(!l.maps(r), "its mapping stayed");
            }
            let _ = l.revoke(cap);
            assert!(!l.maps(r), "the revoke missed the mapping (closed first: {closed})");
            if op == SHM_MAP_LOAN {
                l.serve();
                assert_eq!(unmap_loan(va), 0);
            }
        }
    }
    NOW_NS.store(1, Ordering::SeqCst);
}

static CLIENT: AtomicU32 = AtomicU32::new(0);
static SERVER: AtomicU32 = AtomicU32::new(0);
static SERVER_PT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static LENT_CAP: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static LIVE_VA: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
/// 0: the hook has not run, 1: the revoke was not confirmed under it, 2: it was.
static CONFIRMED: AtomicU32 = AtomicU32::new(0);

impl Lend {
    /// What the hooks below act on, from inside a call of the server's.
    fn publish(&self, cap: u64) {
        CLIENT.store(self.a, Ordering::SeqCst);
        SERVER.store(self.b, Ordering::SeqCst);
        SERVER_PT.store(self.pt_b, Ordering::SeqCst);
        LENT_CAP.store(cap, Ordering::SeqCst);
        CONFIRMED.store(0, Ordering::SeqCst);
    }
}

fn client_revokes() {
    let a = CLIENT.load(Ordering::SeqCst);
    let new = azos_caps::cap_store::revoke_derived(a, table_handle(a, LENT_CAP.load(Ordering::SeqCst))).expect("the client revokes");
    LENT_CAP.store(new.user_word(a), Ordering::SeqCst);
}

/// The client revokes on another hart when the server's close has deleted the handle and not yet unmapped.
fn revoke_under_the_close(r: u32, owner: u32, kept: CapPerms) {
    if CONFIRMED.load(Ordering::SeqCst) == 0 {
        CONFIRMED.store(1, Ordering::SeqCst);
        client_revokes();
        azos_caps::cap_store::sweep();
        if azos_caps::cap::swept_epoch() >= azos_caps::cap::sweep_epoch() {
            CONFIRMED.store(2, Ordering::SeqCst);
        }
    }
    azos_ipc::memobj::memobj_warrant_swept_keeping(r, owner, kept);
}

/// A revoke that runs between the handle's end and the unmap the close owes is not confirmed until that unmap is done.
/// **Canary** `cap-close-mapping-kept-canary`: the close owes nothing and the mapping is left.
#[test]
fn revoke_waits_for_a_close() {
    let _g = serial();
    let (l, _s, _h, _m) = Lend::new();
    let cap = l.object();
    let r = resource_of::<Shm>(l.a, cap);
    let lent = l.lend(cap, None);
    l.publish(cap);
    l.serve();
    let va = sys_shm_map_typed(lent, SHM_MAP_LOAN) as usize;
    azos_caps::cap_store::set_swept_hook(revoke_under_the_close);
    assert_eq!(crate::caps::sys_cap_close(lent), 0);
    assert_eq!(CONFIRMED.load(Ordering::SeqCst), 1, "a revoke was confirmed with the unmap still owed");
    azos_caps::cap_store::sweep();
    assert!(azos_caps::cap::swept_epoch() >= azos_caps::cap::sweep_epoch(), "and is confirmed after it");
    assert!(!l.maps(r));
    assert_eq!(unmap_loan(va), 0);
}

/// The client takes the object back, and in one of the two cases lends it again and the server maps it at a second
/// address, all between a fault's look at the first address and its leaf.
fn taken_at_the_install() {
    client_revokes();
}

fn lent_again_at_the_install() {
    client_revokes();
    let (a, b) = (CLIENT.load(Ordering::SeqCst), SERVER.load(Ordering::SeqCst));
    let x = azos_caps::cap_store::CapXfer::new(table_handle(a, LENT_CAP.load(Ordering::SeqCst)), true);
    let mut out = [azos_abi::cap::CAP_NULL; 1];
    azos_caps::cap_store::move_caps(a, b, &[x], true, &mut out).expect("lent again");
    become_task(b, SERVER_PT.load(Ordering::SeqCst));
    LIVE_VA.store(sys_shm_map_typed(out[0].user_word(b), SHM_MAP_LOAN) as usize, Ordering::SeqCst);
}

/// The leaf a fault publishes is checked against the address it is for, not only the space and the page: the first
/// address reads zeros, and nothing of the object is reachable there for a later revoke to miss.
/// **Canaries** `loan-publish-any-address-canary`: the first address gets the object's frame back.
/// `loan-taken-at-install-kills-canary`: the fault that lost the race ends the server.
#[test]
fn late_leaf_reaches_no_object() {
    use azos_mm::vmm::translate;
    let _g = serial();
    let (l, _s, _h, _m) = Lend::new();
    for (again, hook) in [(false, taken_at_the_install as fn()), (true, lent_again_at_the_install as fn())] {
        let cap = l.object();
        let r = resource_of::<Shm>(l.a, cap);
        let lent = l.lend(cap, None);
        l.publish(cap);
        l.serve();
        let lost = sys_shm_map_typed(lent, SHM_MAP_LOAN) as usize;
        put(lost, b"the object's page");
        let frame = azos_ipc::memobj::memobj_page_phys_ref(r, 0).expect("live").expect("resident");
        azos_mm::vmm::unmap_user_range_keep(l.pt_b, lost, lost + azos_arch::PAGE_SIZE);
        azos_mm::pager::shim_set_install_hook(Some(hook));
        let got = l.fault(lost, Access::Read);
        azos_mm::pager::shim_set_install_hook(None);
        assert_eq!(got, UserFault::Resolved, "a loan taken back during a fault is not the server's death");
        assert_ne!(translate(l.pt_b, lost), Some(frame), "the lost address maps the object");
        assert_eq!(take16(lost), [0; 16]);
        if again {
            let live = LIVE_VA.load(Ordering::SeqCst);
            assert_eq!(translate(l.pt_b, live), Some(frame), "the second loan is the object's");
            client_revokes();
            assert_ne!(translate(l.pt_b, live), Some(frame));
            assert_ne!(translate(l.pt_b, lost), Some(frame));
            assert_eq!(unmap_loan(live), 0);
        }
        assert_eq!(unmap_loan(lost), 0);
    }
}

/// `azos_bytepipe`'s header: the magic word, the writers and the readers.
const PIPE_MAGIC: (usize, u32) = (4, u32::from_le_bytes(*b"BPIP"));
const PIPE_WRITERS: usize = 12;
const PIPE_READERS: usize = 16;

/// The write end a server got with a pipe goes back when its loan ends or its last handle closes: the reader sees end
/// of file.
/// **Canaries** `loan-end-keeps-pipe-canary` (the unmap) and `cap-close-mapping-kept-canary` (the close): the end stays
/// counted and nobody is left to give it up.
#[test]
fn ended_loan_returns_pipe_end() {
    use azos_ipc::memobj::{memobj_pipe_drop, memobj_pipe_hold, memobj_with_word_ref, PIPE_END_WRITE};
    let _g = serial();
    let (l, _s, _h, _m) = Lend::new();
    for by_close in [false, true] {
        let cap = l.object();
        let r = resource_of::<Shm>(l.a, cap);
        let word = |at: usize| memobj_with_word_ref(r, at, |w| w.load(Ordering::SeqCst)).expect("live").expect("a word");
        let client_va = sys_shm_map_typed(cap, 0);
        assert!(client_va > 0);
        for (at, v) in [(PIPE_WRITERS, 1), (PIPE_READERS, 1), PIPE_MAGIC] {
            put(client_va as usize + at, &v.to_le_bytes());
        }
        let lent = l.lend(cap, None);
        l.serve();
        let va = sys_shm_map_typed(lent, SHM_MAP_LOAN) as usize;
        memobj_pipe_hold(l.b, r, PIPE_END_WRITE).expect("the server gets the write end");
        memobj_pipe_drop(l.a, r, PIPE_END_WRITE).expect("the client keeps the read end alone");
        assert_eq!(word(PIPE_WRITERS), 1, "the server is the writer");
        if by_close {
            assert_eq!(crate::caps::sys_cap_close(lent), 0);
        } else {
            assert_eq!(unmap_loan(va), 0);
        }
        assert_eq!(word(PIPE_WRITERS), 0, "the reader waits for a writer that is gone");
        assert_eq!(word(PIPE_READERS), 1);
        if by_close {
            assert_eq!(unmap_loan(va), 0);
        } else {
            assert_eq!(crate::caps::sys_cap_close(lent), 0);
        }
        assert_eq!(word(PIPE_WRITERS), 0, "given back once");
    }
}

/// A handle the server can do nothing with still closes, so a client cannot fill its table.
#[test]
fn a_handle_without_read_closes() {
    let _g = serial();
    let (l, _s, _h, _m) = Lend::new();
    let cap = l.object();
    let blind = l.lend(cap, Some(CapPerms::MAP));
    l.serve();
    assert_eq!(sys_shm_map_typed(blind, SHM_MAP_LOAN), errno(Status::CapPerms));
    assert_eq!(crate::caps::sys_cap_close(blind), 0);
    assert_eq!(crate::caps::sys_cap_close(blind), errno(Status::CapStale));
}

/// **MOVE through the IPC transfer, end to end.** A task that maps an object
/// and sends its capability by a MOVE entry loses the mapping (the real PTE,
/// through the unmap hook), the receiver holds the references and the ownership,
/// and the charge follows. The window addresses the MOVE freed are the sender's
/// to take back.
///
/// **Canary** `memobj-move-keeps-map-canary`: the sender's mapping survives.
#[test]
fn a_moved_capability_takes_the_senders_mapping_with_it() {
    use azos_mm::vmm::translate_user;
    let _g = serial();
    let (a, b) = (fresh_tid(), fresh_tid());
    let _s = Scene::new(&[a, b]);
    let pt_a = ring3(a, SLOT_A);
    let _pt_b = ring3(b, SLOT_B);
    fn unmap(root: usize, va: usize, pages: usize) {
        let end = va + pages * azos_arch::PAGE_SIZE;
        azos_mm::vmm::unmap_user_range_keep(root, va, end);
    }
    azos_ipc::memobj::set_unmap_hook(unmap);
    azos_caps::cap_store::set_move_hook(azos_ipc::memobj::memobj_moved);
    struct Unhook;
    impl Drop for Unhook {
        fn drop(&mut self) {
            azos_ipc::memobj::__clear_hooks_for_tests();
            azos_caps::cap_store::__clear_move_hook_for_tests();
        }
    }
    let _u = Unhook;

    become_task(a, pt_a);
    let cap = handle(sys_shm_create_typed(1, 1, 0));
    let va = sys_shm_map_typed(cap, 0) as usize;
    assert!(translate_user(pt_a, va, false).is_some(), "mapped");
    let r = resource_of::<Shm>(a, cap);
    let x = azos_caps::cap_store::CapXfer::new(table_handle(a, cap as u64), false);
    let mut out = [azos_abi::cap::CAP_NULL; 1];
    azos_caps::cap_store::move_caps(a, b, &[x], false, &mut out).expect("MOVE");
    assert!(translate_user(pt_a, va, false).is_none(), "MOVE left the sender's mapping");
    let owner = || azos_ipc::memobj::memobj_owner(azos_caps::cap::objref::SHM.idx(r));
    assert_eq!(owner(), Some(azos_caps::cap_store::domain_key_of(a)), "the receiver did not choose it yet");
    azos_ipc::memobj::memobj_acquire_ref(b, r).expect("taken");
    assert_eq!(owner(), Some(azos_caps::cap_store::domain_key_of(b)), "the receiver's Domain owns it");
    assert!(azos_ipc::memobj::memobj_has_mapping_ref(a, r) == Ok(false));
    // The sender's record is stale; its next shm call, `mmap` or `munmap` drops it.
    become_task(a, pt_a);
    let space = azos_sched::shim_space(pt_a);
    assert_eq!(azos_mm::pager::shim_mappings(space), 1, "the sender's record outlives the MOVE until it looks");
    assert!(azos_mm::pager::stale_pending(space));
    crate::ipc_handlers::reap_stale_mappings();
    assert_eq!(azos_mm::pager::shim_mappings(space), 0, "the sender dropped it");
    assert!(!azos_mm::pager::stale_pending(space), "and has looked");
}

/// **A region is described before it is chosen**: its size, its access and what using it adds to the caller's account, with
/// no reference taken. It adds nothing for who made it.
/// Mutant `memobj-describe-takes-ref`.
#[test]
fn describe_takes_no_reference() {
    let _g = serial();
    let (a, b) = (fresh_tid(), fresh_tid());
    let _s = Scene::new(&[a, b]);
    let pt_a = ring3(a, SLOT_A);
    let pt_b = ring3(b, SLOT_B);
    become_task(a, pt_a);
    let cap = handle(sys_shm_create_typed(3, 1, 0));
    let r = resource_of::<Shm>(a, cap);
    let refs = || azos_ipc::memobj::memobj_info(azos_caps::cap::objref::SHM.idx(r)).map(|(_, refs, _)| refs);
    assert_eq!(shm_describe(cap), Ok([3, 1, 0]), "its maker pays for it already");
    let shared = held::<Shm>(b, CapPerms::READ, r);
    become_task(b, pt_b);
    let [pages, writable, adds] = shm_describe(shared).expect("READ describes");
    assert_eq!((pages, writable), (3, 1));
    assert!(adds > 3, "its pages and its metadata: {adds}");
    assert_eq!(refs(), Some(1), "nobody else holds it");
    let blind = held::<Shm>(b, CapPerms::MAP, r);
    assert!(shm_describe(blind).is_err(), "MAP alone reads nothing");
}

/// A spawn whose region the child's row may not borrow says so, and leaves the region as it was.
/// Mutant `spawn-region-quota-hidden`.
#[test]
fn spawn_names_a_full_account() {
    use crate::spawn_handoff::region_to_child;
    let _g = serial();
    let (a, b) = (fresh_tid(), fresh_tid());
    let _s = Scene::new(&[a, b]);
    let (pt_a, _pt_b) = (ring3(a, SLOT_A), ring3(b, SLOT_B));
    become_task(a, pt_a);
    let r = resource_of::<Shm>(a, handle(sys_shm_create_typed(1, 1, 0)));
    let refs = || azos_ipc::memobj::memobj_info(azos_caps::cap::objref::SHM.idx(r)).map(|(_, refs, _)| refs);
    ipc_sched_shim::domain::shim_borrow_full(true);
    let refused = region_to_child(b, r, 0);
    ipc_sched_shim::domain::shim_borrow_full(false);
    assert_eq!((refused, refs()), (Err(Status::Quota), Some(1)));
    assert_eq!((region_to_child(b, r, 0), refs()), (Ok(()), Some(2)));
}
