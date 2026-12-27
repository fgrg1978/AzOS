// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// `SYS_SPAWN_EX`'s endpoint entries (`MOVE_KIND_ENDPOINT`,
// `crates/core/syscall/src/spawn_handoff.rs`, pulled in with `#[path]`), over
// the real capability tables, endpoint registry and topology slot.
//
// The scene is the terminal's: a server serves `endpoint.ho_term` and mints a
// badged call right from its own, lends it to a "shell" (a DUP, call right and
// `TRANSFER`), and the shell hands it to a "job" whose row (`HOJOB.ELF` in
// `subtree_policy`'s topology) receives `ho_term`. What the kernel checks of
// the caller's capability is `check_held` on what the table holds; what it
// asks of the child's row is `row_receives`; the move is `hand`.

use super::harness::{serial, UserHandle};
use crate::spawn_handoff::{
    check_held, drop_handed, holds_client_right, plan, row_decision, row_receives, Moving, HANDED_RIGHTS,
};
use azos_abi::cap::{ty, CapHandle, CapPerms, CapType};
use azos_abi::error::Status;
use azos_abi::ushell::{Move, Role, RoleEntry, ROLE_NONE};
use azos_caps::cap::{derive_warrant, CapError, DeriveSpec, Warrant};
use azos_caps::cap_store::{self, CapXfer};
use azos_ipc::endpoint::{endpoint_named_cap, endpoint_release_all};

/// Cap-store pool slots and TIDs no other file binds.
const SLOT_SERVER: usize = 34;
const SLOT_SHELL: usize = 35;
const SLOT_CHILD: usize = 36;
const SERVER: u32 = 6701;
const SHELL: u32 = 6702;
const CHILD: u32 = 6703;
/// The job id the server stamps.
const BADGE: u32 = 7;

#[test]
fn a_plan_carries_no_move_list_on_the_spawn_s_stack() {
    let p = plan(SHELL, &[]).ok().expect("an empty list plans");
    assert!(core::mem::size_of_val(&p) <= 128, "a plan is {} bytes on the syscall frame", core::mem::size_of_val(&p));
    assert_eq!(p.moving.len(), azos_limits::SPAWN_MOVES_MAX, "room for every move");
}

fn hand(from: u32, to: u32, h: CapHandle) -> Result<CapHandle, Status> {
    let p = plan(from, &[entry(from, h, false)])?;
    p.moving[0].transfer(from, to).map_err(|_| Status::CapPerms)
}

/// What a table holds under a handle: kind, rights, resource, badge.
fn held(tid: u32, h: CapHandle) -> Option<(CapType, CapPerms, u32, u32)> {
    cap_store::read_table(tid, |t| t.peek_raw(h).zip(t.ext_of(h)).map(|((k, p, r), e)| (k, p, r, e.badge))).flatten()
}

/// The row index of `name` in the installed topology.
fn row(name: &[u8]) -> Option<usize> {
    let t = azos_topology::get()?;
    t.tasks().iter().position(|r| r.name.as_bytes() == name)
}

struct Scene {
    /// The server's own unbadged right (`READ`, `WRITE`, `DUP`, `TRANSFER`).
    root: CapHandle,
    /// The server's badged copy: the job's revocation root.
    badged: CapHandle,
    /// The shell's lent copy.
    lent: CapHandle,
    /// The endpoint's packed reference.
    resource: u32,
}

/// Three empty tables, the server serving `ho_term` with a badged copy lent
/// to the shell with `lent_rights`.
fn scene(lent_rights: CapPerms) -> Scene {
    scene_until(lent_rights, 0)
}

fn scene_until(lent_rights: CapPerms, expiry_ns: u64) -> Scene {
    super::subtree_policy::topology();
    for (tid, slot) in [(SERVER, SLOT_SERVER), (SHELL, SLOT_SHELL), (CHILD, SLOT_CHILD)] {
        ipc_task_pool::shim_bind(tid, slot);
        cap_store::reset(tid);
    }
    azos_caps::cap::senders::set_hooks(azos_ipc::endpoint::sender_delta, azos_ipc::endpoint::flush_notices);
    let root = endpoint_named_cap(SERVER, CapPerms::RW_DELEGATE, b"ho_term").expect("the server's grant").raw();
    let resource = held(SERVER, root).unwrap().2;
    let badged = cap_store::mint_badged(SERVER, root, BADGE, CapPerms::WRITE.union(CapPerms::DELEGATE)).unwrap();
    let mut x = CapXfer::new(badged, true);
    x.rights = Some(lent_rights);
    x.expiry_ns = expiry_ns;
    let mut out = [azos_abi::cap::CAP_NULL; 1];
    cap_store::move_caps(SERVER, SHELL, &[x], true, &mut out).expect("the lend");
    Scene { root, badged, lent: out[0], resource }
}

fn teardown() {
    endpoint_release_all(SERVER);
    for tid in [SERVER, SHELL, CHILD] {
        cap_store::reset(tid);
    }
}

/// **A badged call right is lent with the call right alone and its badge.**
/// The shell keeps its own, whose child the child's is: the same endpoint, the
/// same badge, and nothing to pass on.
///
/// **Canaries.** Give `hand` no rights (`x.rights = None`): the child keeps
/// `TRANSFER` and the rights assertion goes red. Make `hand` grant a fresh
/// unbadged copy (`grant::<Endpoint>(child, WRITE, resource)`): the badge
/// assertion goes red.
#[test]
fn a_badged_call_right_moves_with_the_call_right_alone_and_its_badge() {
    let _g = serial();
    let s = scene(CapPerms::WRITE.union(CapPerms::TRANSFER));
    let (kind, perms, _, badge) = held(SHELL, s.lent).unwrap();
    assert_eq!(check_held(kind, perms, badge, false), Ok(()));
    let c = hand(SHELL, CHILD, s.lent).expect("the hand-off");
    assert!(held(SHELL, s.lent).is_some(), "the shell gave its own away");
    let (kind, perms, resource, badge) = held(CHILD, c).expect("the child's copy");
    assert_eq!(kind, ty::ENDPOINT);
    assert_eq!(perms, HANDED_RIGHTS, "the child can pass it on");
    assert_eq!(perms, CapPerms::WRITE);
    assert_eq!(resource, s.resource);
    assert_eq!(badge, BADGE, "the server would not see who calls");
    teardown();
}

/// **Revoking the badge at its server reaches the child**: the loan hangs
/// under the shell's right, and that one under the server's badged copy.
///
/// **Canary.** Make `hand` grant a fresh copy instead of lending it
/// (`grant_badged::<Endpoint>(child, WRITE, resource, badge)`): the revoke
/// leaves the child's copy live and this goes red.
#[test]
fn revoking_the_badge_at_its_server_reaches_the_child() {
    let _g = serial();
    let s = scene(CapPerms::WRITE.union(CapPerms::TRANSFER));
    let c = hand(SHELL, CHILD, s.lent).unwrap();
    assert!(held(CHILD, c).is_some());
    let renewed = cap_store::revoke_derived(SERVER, s.badged).expect("the server revokes its badge");
    assert_eq!(held(CHILD, c), None, "the child still holds the revoked badge");
    assert!(held(SERVER, renewed).is_some(), "the server keeps its own");
    assert!(held(SERVER, s.root).is_some(), "the server's root is untouched");
    teardown();
}

/// **No transfer right, no hand-off**: a lent copy without `TRANSFER` is
/// refused by the check (`CapPerms`) and by the move itself, which leaves it
/// where it was.
///
/// **Canary.** Drop the `TRANSFER` test from `check_held`: the first
/// assertion goes red.
#[test]
fn a_call_right_without_transfer_is_refused_and_stays() {
    let _g = serial();
    let s = scene(CapPerms::WRITE);
    let (kind, perms, _, badge) = held(SHELL, s.lent).unwrap();
    assert_eq!(check_held(kind, perms, badge, false), Err(Status::CapPerms));
    assert!(hand(SHELL, CHILD, s.lent).is_err());
    assert!(held(SHELL, s.lent).is_some(), "a refused move consumed the shell's copy");
    teardown();
}

/// **Only an endpoint call right, badged, without `READ`.** Any other kind is
/// `CapKind`; the server's own right (`READ`) and an unbadged one are
/// `CapPerms`, read from what the tables hold.
///
/// **Canaries.** Drop the kind test from `check_held`: the `FILE` and `SHM`
/// assertions go red. Drop the badge test: the unbadged assertion goes red.
/// Drop the `READ` test: the server's-right assertion goes red.
#[test]
fn only_a_badged_call_right_without_read_may_be_handed() {
    let _g = serial();
    let s = scene(CapPerms::WRITE.union(CapPerms::TRANSFER));
    let call = CapPerms::WRITE.union(CapPerms::TRANSFER);
    assert_eq!(check_held(ty::FILE, call, BADGE, false), Err(Status::CapKind));
    assert_eq!(check_held(ty::SHM, call, BADGE, false), Err(Status::CapKind));
    let (kind, perms, _, badge) = held(SERVER, s.root).unwrap();
    assert_eq!(badge, 0);
    assert_eq!(check_held(kind, perms, BADGE, false), Err(Status::CapPerms), "the server's own right left its server");
    assert_eq!(check_held(kind, call, badge, false), Err(Status::CapPerms), "an unbadged right is the spawner to its server");
    assert_eq!(check_held(kind, CapPerms::TRANSFER, BADGE, false), Err(Status::CapPerms), "no call right");
    teardown();
}

/// **The child's row must name the endpoint.** `HOJOB.ELF` receives
/// `ho_term`; `PLAIN.ELF` receives nothing; no row receives `ho_other`; no
/// row at all is no. A row that does not receive it refuses a required entry
/// (`Denied`) and skips an offered one.
///
/// **Canary.** Make `row_receives` answer `true` once a topology exists: the
/// `PLAIN.ELF` and `ho_other` assertions go red.
#[test]
fn a_row_that_does_not_receive_the_endpoint_refuses_it() {
    let _g = serial();
    let s = scene(CapPerms::WRITE.union(CapPerms::TRANSFER));
    let other = endpoint_named_cap(SERVER, CapPerms::READ, b"ho_other").unwrap().raw();
    let other_ref = held(SERVER, other).unwrap().2;
    let (job, plain) = (row(b"HOJOB.ELF"), row(b"PLAIN.ELF"));
    assert!(job.is_some() && plain.is_some());
    assert!(row_receives(job, s.resource));
    assert!(!row_receives(plain, s.resource), "a row that names nothing received it");
    assert!(!row_receives(job, other_ref), "a row received an endpoint it does not name");
    assert!(!row_receives(None, s.resource), "no row received it");
    assert_eq!(row_decision(true, false), Ok(true));
    assert_eq!(row_decision(true, true), Ok(true));
    assert_eq!(row_decision(false, true), Ok(false), "an offered entry is skipped");
    assert_eq!(row_decision(false, false), Err(Status::Denied));
    teardown();
}

/// **A spawn that does not go ahead destroys the right it handed**: the
/// child's copy is gone and the shell has the one it had, under its handle.
///
/// **Canary.** Make `drop_handed` do nothing: the child's copy stays and the
/// first assertion goes red.
#[test]
fn undone_loan_leaves_nothing() {
    let _g = serial();
    let s = scene(CapPerms::WRITE.union(CapPerms::TRANSFER));
    let c = hand(SHELL, CHILD, s.lent).unwrap();
    drop_handed(CHILD, c);
    assert_eq!(held(CHILD, c), None, "the child kept the right of a spawn that failed");
    assert_eq!(cap_store::occupied(CHILD), 0);
    assert!(held(SHELL, s.lent).is_some() && cap_store::occupied(SHELL) == 1, "the shell has its own and no other");
    teardown();
}

/// An endpoint entry lent as `In`.
fn entry(from: u32, handle: CapHandle, offered: bool) -> Move {
    Move::endpoint(Role::In, handle.user_word(from), offered)
}

/// **A badge the kernel stamped at seeding is never handed on**, nor any copy
/// of it: the grant carries `Warrant::STAMPED`, every derive and move keeps
/// it, and its server may read authority into the badge. A DUP of one through a
/// message is refused outright (`MissingPerms`); a copy derived in the
/// holder's own table has a parent and keeps the stamp, so "a root" would not
/// have caught it. Only a badge a server minted from an unbadged source goes.
///
/// **Canaries.** Drop the `stamped` test from `check_held`: the seeded grant
/// and its derived copy are planned. Key `stamped` on `parent == 0` instead
/// of `Warrant::STAMPED`: the derived copy is planned. Seed `grant_badged`
/// without `STAMPED`: both are planned. `stamped-move-canary`: the DUP goes.
#[test]
fn a_kernel_stamped_badge_and_its_copies_are_refused() {
    let _g = serial();
    let s = scene(CapPerms::WRITE.union(CapPerms::TRANSFER));
    let rights = CapPerms::WRITE.union(CapPerms::DELEGATE);
    let seeded = cap_store::grant_badged::<azos_caps::cap::targets::Endpoint>(SHELL, rights, s.resource, 5)
        .expect("a seeded badged grant")
        .raw();
    assert_eq!(plan(SHELL, &[entry(SHELL, seeded, false)]).err(), Some(Status::CapPerms), "a seeded badge was handed on");
    let copy = derived_in_place(SHELL, seeded);
    let w = cap_store::read_table(SHELL, |t| t.warrant_of(copy)).flatten().unwrap();
    assert_ne!(w.parent, 0, "the derived copy has a parent: a root test would let it through");
    assert_ne!(w.flags & Warrant::STAMPED, 0, "a derive dropped the stamp");
    assert_eq!(plan(SHELL, &[entry(SHELL, copy, false)]).err(), Some(Status::CapPerms), "a stamped badge's copy was handed on");
    // The same stamp, DUPed to the shell by a peer through a message.
    let peer_seeded = cap_store::grant_badged::<azos_caps::cap::targets::Endpoint>(CHILD, rights, s.resource, 6).unwrap().raw();
    let mut x = CapXfer::new(peer_seeded, true);
    x.rights = Some(CapPerms::WRITE.union(CapPerms::TRANSFER));
    let mut out = [azos_abi::cap::CAP_NULL; 1];
    assert_eq!(
        cap_store::move_caps(CHILD, SHELL, &[x], true, &mut out).err(),
        Some(CapError::MissingPerms),
        "a stamped badge was DUPed through a message"
    );
    assert!(plan(SHELL, &[entry(SHELL, s.lent, false)]).is_ok(), "the server's derived badge is refused");
    teardown();
}

/// A copy of `src` derived in `tid`'s own table, as every derive makes one: a
/// child of `src` with its rights, badge and warrant flags. No syscall derives
/// a stamped badge in place, so the test makes the copy the table would hold.
fn derived_in_place(tid: u32, src: CapHandle) -> CapHandle {
    let key = cap_store::domain_key_of(tid);
    cap_store::with_table(tid, |t| {
        let (kind, perms, resource) = t.peek_raw(src)?;
        let ext = t.ext_of(src)?;
        let src_ref = azos_decision::warrant_ref(key, u16::try_from(src.slot()).expect("receipt slot fits"), u16::try_from(src.generation()).expect("receipt generation fits"));
        let (perms, w) = derive_warrant(src_ref, perms, &t.warrant_of(src)?, &DeriveSpec::SAME).ok()?;
        let h = t.grant_warranted(kind, perms, resource, ext, w)?;
        t.note_child(src);
        Some(h)
    })
    .flatten()
    .expect("a derived copy")
}

/// **`sys_spawn_ex`'s plan of a lend list**, as it runs it: the caller's
/// table checked entry by entry (`check_held` on an endpoint entry, the kind
/// a handle entry may carry), the rows asked once the child's is known, a
/// skipped entry out of the moves and its role left empty, a moved one under
/// its role.
///
/// **Canaries.** Take the `check_held` call out of `plan`: the unbadged entry
/// is planned. Let `decide_rows` keep going past a refusal (`.unwrap_or(true)`):
/// the required entry is not refused. Let `order` keep a skipped entry: it is
/// in the moves.
#[test]
fn the_spawn_plan_checks_entries_asks_the_row_and_leaves_a_skipped_role_empty() {
    let _g = serial();
    let s = scene(CapPerms::WRITE.union(CapPerms::TRANSFER));
    let (job, plainr) = (row(b"HOJOB.ELF"), row(b"PLAIN.ELF"));
    // An endpoint given as a handle entry, and a stale handle.
    let as_handle = Move::handle(Role::In, s.lent.user_word(SHELL));
    assert_eq!(plan(SHELL, &[as_handle]).err(), Some(Status::CapKind));
    assert_eq!(plan(SHELL, &[entry(SHELL, CapHandle::from_wire((0x7777) as u64).unwrap_or(azos_abi::cap::CAP_NULL), false)]).err(), Some(Status::CapStale));
    // An unbadged call right (the shell's own) is refused by the plan itself.
    let own = azos_ipc::endpoint::endpoint_named_cap(SHELL, CapPerms::WRITE.union(CapPerms::DELEGATE), b"ho_term").unwrap().raw();
    assert_eq!(plan(SHELL, &[entry(SHELL, own, false)]).err(), Some(Status::CapPerms), "an unbadged right was planned");
    // Required, into a row that does not receive it: refused.
    let mut p = plan(SHELL, &[entry(SHELL, s.lent, false)]).unwrap();
    assert_eq!(p.decide_rows(plainr), Err(Status::Denied));
    // Offered, into that row: skipped, out of the moves, no `In`; the
    // console lent beside it is there.
    let mut p = plan(SHELL, &[entry(SHELL, s.lent, true), Move::console()]).unwrap();
    assert_eq!(p.decide_rows(plainr), Ok(()));
    assert_eq!(p.order().1, 0, "a skipped entry is moved");
    let mut roles = [RoleEntry::default(); azos_limits::SPAWN_MOVES_MAX];
    p.startup_roles(&mut roles);
    assert_eq!(roles[0], RoleEntry::new(Role::Console, 0));
    assert!(roles[1..].iter().all(|r| r.role == ROLE_NONE), "a skipped role was laid out");
    // Into the row that receives it: moved, under its role.
    let mut p = plan(SHELL, &[entry(SHELL, s.lent, true)]).unwrap();
    assert_eq!(p.decide_rows(job), Ok(()));
    let (o, n) = p.order();
    assert_eq!(n, 1);
    let c = hand(SHELL, CHILD, p.moving[o[0]].handle).unwrap();
    p.moving[o[0]].moved = c;
    let mut roles = [RoleEntry::default(); azos_limits::SPAWN_MOVES_MAX];
    p.startup_roles(&mut roles);
    assert_eq!(roles[0], RoleEntry::new(Role::In, c.to_wire()));
    teardown();
}

/// **Endpoints move last**: whatever the list's order, every other entry moves
/// first, so nothing after a handed endpoint can fail but another endpoint.
///
/// **Canary.** Make `order` one pass in list order: the endpoint comes first
/// and this goes red.
#[test]
fn the_endpoints_move_after_every_other_entry() {
    let _g = serial();
    let mut p = plan(SHELL, &[]).unwrap();
    let one = |kind: CapType| Moving { handle: CapHandle::from_wire(1).unwrap(), kind, rights: CapPerms::WRITE, dir: azos_abi::cap::DirRights::NONE, resource: 0, expiry_ns: 0, at: 0, moved: azos_abi::cap::CAP_NULL, back: azos_abi::cap::CAP_NULL, ends: 0, offered: false, skipped: false, tree: false };
    p.moving[0] = one(ty::ENDPOINT);
    p.moving[1] = one(ty::FILE);
    p.moving[2] = one(ty::SHM);
    p.n = 3;
    let (o, n) = p.order();
    assert_eq!(&o[..n], &[1, 2, 0]);
}

/// **Console input is lent on behalf of the owner's own client only**: the
/// shell's unbadged call right on the terminal makes it one, a job's badged
/// copy does not, and a right on another server's endpoint does not.
///
/// **Canary.** Drop the `badge == 0` test of `holds_client_right`: the job is
/// a client and this goes red.
#[test]
fn only_an_unbadged_call_right_makes_a_client_of_the_console_owner() {
    let _g = serial();
    let s = scene(CapPerms::WRITE.union(CapPerms::TRANSFER));
    let c = hand(SHELL, CHILD, s.lent).unwrap();
    assert!(held(CHILD, c).is_some());
    assert!(!holds_client_right(CHILD, SERVER), "a job's badged copy made it the owner's client");
    let _own = azos_ipc::endpoint::endpoint_named_cap(SHELL, CapPerms::WRITE, b"ho_term").unwrap();
    assert!(holds_client_right(SHELL, SERVER));
    assert!(!holds_client_right(SHELL, CHILD), "a right on one server is a client of another");
    teardown();
}

/// **The row's name is the endpoint's, in the generation it had**: an
/// endpoint destroyed and made again under the same name is another, and a
/// capability on the old one is not received.
///
/// **Canary.** Drop the generation test of `ref_is_named`: the old reference
/// is still received and this goes red.
#[test]
fn an_endpoint_made_again_under_the_name_is_another() {
    let _g = serial();
    let s = scene(CapPerms::WRITE.union(CapPerms::TRANSFER));
    let job = row(b"HOJOB.ELF");
    assert!(row_receives(job, s.resource));
    azos_ipc::endpoint::destroy_ref(s.resource).expect("the endpoint goes");
    cap_store::reset(SERVER);
    let again = endpoint_named_cap(SERVER, CapPerms::RW_DELEGATE, b"ho_term").expect("made again").raw();
    let fresh = held(SERVER, again).unwrap().2;
    assert_ne!(fresh, s.resource);
    assert!(row_receives(job, fresh));
    assert!(!row_receives(job, s.resource), "a capability on the old endpoint was received");
    teardown();
}

/// The owner moves the file hook makes (`FileOps::restamp`, `FileOps::give_back`): `(fd, from, to)`.
static OWNERS: std::sync::Mutex<Vec<(i32, u32, u32)>> = std::sync::Mutex::new(Vec::new());

struct Owners;

impl crate::file_ops::FileOps for Owners {
    fn open_at(&self, _: &[u8], _: &[u8], _: azos_abi::fs::OpenFlags) -> i64 { -1 }
    fn close(&self, _: i32) -> i64 { 0 }
    fn read(&self, _: i32, _: azos_abi::fs::Place, _: &mut [u8]) -> i64 { -1 }
    fn write(&self, _: i32, _: azos_abi::fs::Place, _: &[u8]) -> i64 { -1 }
    fn dup(&self, _: i32) -> i64 { -1 }
    fn mkdir(&self, _: &[u8], _: &[u8]) -> i64 { -1 }
    fn unlink(&self, _: &[u8], _: &[u8]) -> i64 { -1 }
    fn release_all(&self, _: u32) -> usize { 0 }
    fn read_whole(&self, _: &[u8], _: &mut [u8]) -> usize { 0 }
    fn open_mode(&self, fd: i32) -> Option<(u64, bool)> { Some((1 << 16 | fd as u64, false)) }
    fn restamp(&self, fd: i32, from: u32, to: u32) -> Result<(), azos_caps::cap::CapError> {
        OWNERS.lock().unwrap().push((fd, from, to));
        Ok(())
    }
    fn give_back(&self, fd: i32, holder: u32, owner: u32) -> bool {
        OWNERS.lock().unwrap().push((fd, holder, owner));
        true
    }
}

static OWNERS_OPS: Owners = Owners;

/// A file descriptor the shell holds (a non-tree `Cap<File>`, `TRANSFER`).
const FD: u32 = 33;

/// **`sys_spawn_ex`'s undo at each point a spawn can fail after moving**: a
/// file goes back with its owner (the hook moves both), a pipe's shared copy and
/// a lent endpoint are dropped in the child (the shell kept its own), an entry that did not move is left, and a second undo does nothing.
///
/// **Canaries.** `file-move-claim-no-undo-canary` or `file-move-no-restamp-canary`:
/// the owner assertions go red. Keep `moved` after the undo: the second undo
/// moves the owner again. Skip the pipe copy's delete or the endpoint's
/// `drop_handed`: the child still holds a capability.
#[test]
fn the_undo_puts_back_what_moved_at_each_failure_point() {
    use azos_caps::cap::targets::{File, Shm};
    let _g = serial();
    let s = scene(CapPerms::WRITE.union(CapPerms::TRANSFER));
    crate::file_ops::set_file_ops(&OWNERS_OPS);
    cap_store::set_move_claim_hook(crate::handlers::move_claim);
    OWNERS.lock().unwrap().clear();
    let file = cap_store::grant::<File>(SHELL, CapPerms::RW.union(CapPerms::TRANSFER), FD).unwrap().raw();
    let shm = cap_store::grant::<Shm>(SHELL, CapPerms::RW.union(CapPerms::DELEGATE), 44).unwrap().raw();
    let moves = [entry(SHELL, s.lent, false), Move::handle(Role::Out, file.user_word(SHELL)), Move::handle(Role::Log, shm.user_word(SHELL))];
    let mut p = plan(SHELL, &moves).unwrap();
    assert_eq!(p.decide_rows(row(b"HOJOB.ELF")), Ok(()));
    let (o, n) = p.order();
    assert_eq!(n, 3);
    // Every entry moved, the way `sys_spawn_ex` moves them: the file with its
    // owner, the pipe's region shared (its reference was refused: not landed),
    // the endpoint handed.
    for &i in &o[..n] {
        let m = p.moving[i];
        p.moving[i].moved = m.transfer(SHELL, CHILD).unwrap();
    }
    assert_eq!(cap_store::occupied(CHILD), 3);
    p.undo(SHELL, CHILD);
    assert_eq!(cap_store::occupied(CHILD), 0, "the child kept a capability of a spawn that failed");
    assert_eq!(
        *OWNERS.lock().unwrap(),
        [(FD as i32, SHELL, CHILD), (FD as i32, CHILD, SHELL)],
        "the file's owner moved with the capability, and came back with it"
    );
    let back = cap_store::read_table(SHELL, |t| t.lookup(ty::FILE, FD)).flatten();
    let back = back.expect("the file did not come back to the shell");
    // Mutant `spawn-undo-unnamed`: the shell is told nothing.
    let mut written = Vec::new();
    assert!(p.tell_back(SHELL, &moves, |i, word| { written.push((i, word)); true }));
    assert_eq!(written, [(1, back.user_word(SHELL))], "the file's entry, and only it, names where it is now");
    assert!(held(SHELL, shm).is_some(), "the shell lost its own pipe region");
    assert!(held(SHELL, s.lent).is_some(), "the shell lost the endpoint it lent");
    p.undo(SHELL, CHILD);
    assert_eq!(OWNERS.lock().unwrap().len(), 2, "a second undo moved the owner again");
    // Mutant `spawn-untold-kept`: a request that cannot be written leaves the file in the table with no name.
    azos_sched::set_current_task_tid(SHELL);
    assert!(!p.tell_back(SHELL, &moves, |_, _| false), "an unwritten request passed as told");
    assert!(held(SHELL, back).is_none(), "a file nobody can name stayed in the table");

    // An entry that did not move: left.
    let file = cap_store::grant::<File>(SHELL, CapPerms::RW.union(CapPerms::TRANSFER), FD).unwrap().raw();
    let mut p = plan(SHELL, &[Move::handle(Role::Out, file.user_word(SHELL))]).unwrap();
    p.undo(SHELL, CHILD);
    assert!(held(SHELL, file).is_some(), "an entry that never moved was touched");
    cap_store::__clear_move_claim_hook_for_tests();
    crate::file_ops::__file_ops_clear_for_tests();
    teardown();
}

/// **A spawn that does not go ahead gives back the uses its loan took.**
///
/// **Canary (mutant `undone-loan-keeps-quota`).** The spawner keeps its capability with no use left.
#[test]
fn undone_loan_returns_its_uses() {
    use azos_caps::cap::{caveat, quota, CapExt, Caveat, Caveats};
    let _g = serial();
    let _s = scene(CapPerms::WRITE.union(CapPerms::TRANSFER));
    let uses = Caveats::NONE.with(Caveat::new(caveat::QUOTA, quota::count(3).unwrap())).unwrap();
    let w = Warrant { caveats: uses, ..Warrant::ROOT };
    let rights = CapPerms::RW.union(CapPerms::DELEGATE);
    let shm = cap_store::with_table(SHELL, |t| t.grant_warranted(ty::SHM, rights, 45, CapExt::NONE, w)).flatten().unwrap();
    let left = || cap_store::with_table(SHELL, |t| t.warrant_of(shm)).flatten().unwrap().caveats.as_slice()[0].arg;
    let mut p = plan(SHELL, &[Move::handle(Role::Log, shm.user_word(SHELL))]).unwrap();
    p.moving[0].moved = p.moving[0].transfer(SHELL, CHILD).unwrap();
    assert_eq!(left(), 0, "the loan has them");
    p.undo(SHELL, CHILD);
    assert_eq!((left(), cap_store::occupied(CHILD)), (3, 0));
    teardown();
}

/// The place a Linux child shares is put at the start offset before the file changes hands; a native child reads the word.
/// Canary `role-offset-dropped-canary`: the child begins at 0.
#[test]
fn start_offset_moves_the_file() {
    let _g = serial();
    let _s = scene(CapPerms::WRITE.union(CapPerms::TRANSFER));
    crate::file_ops::set_file_ops(&OWNERS_OPS);
    let stood = || crate::linux_place::seek(FD, 0, 1);
    assert_eq!(crate::linux_place::seek(FD, 0, 0), 0);
    let file = cap_store::grant::<azos_caps::cap::targets::File>(SHELL, CapPerms::RW.union(CapPerms::TRANSFER), FD).unwrap().raw();
    let lend = |role, at| Move::handle(role, file.user_word(SHELL)).starting_at(at);
    let mut p = plan(SHELL, &[lend(Role::Out, 4096), lend(Role::Log, 4096)]).unwrap();
    assert_eq!(p.place_files(), Ok(()));
    assert_eq!(stood(), 4096, "one open file, one place");
    p.moving[0].moved = file;
    let mut roles = [RoleEntry::default(); azos_limits::SPAWN_MOVES_MAX];
    p.startup_roles(&mut roles);
    assert_eq!([roles[0].at, roles[1].at], [4096, 4096]);

    assert_eq!(plan(SHELL, &[lend(Role::Out, 1), lend(Role::Log, 2)]).err(), Some(Status::Invalid), "one file in two places");
    assert_eq!(plan(SHELL, &[lend(Role::In, 0)]).unwrap().place_files(), Ok(()));
    assert_eq!(stood(), 4096, "0 leaves the shared place where it stands");
    crate::file_ops::__file_ops_clear_for_tests();
    teardown();
}

/// The roles a plan hands over hold kernel words. `ChildStartup::write` seals each one once, for the child's Domain.
#[test]
fn roles_are_sealed_per_child() {
    let handle = CapHandle::pack_checked(ty::SHM, 3, 5).unwrap();
    let raw = crate::caps::raw_role_word(handle);
    let roles = [RoleEntry::new(Role::Out, raw)];
    let base = 0x10000;
    let size = azos_abi::ushell::startup_size(1, 0, 0).unwrap();
    let mut out = vec![0; size];
    let startup = crate::spawn_handoff::ChildStartup {
        argv: &[], argc: 0, pers: &[], flags: 0, roles: &roles, vdso: azos_abi::vdso::VDSO_USER_BASE as u64,
    };
    assert_eq!(startup.write(CHILD, base, &mut out), Some(size));
    let entry = RoleEntry::from_bytes(&out[azos_abi::ushell::STARTUP_BLOCK_SIZE..]).unwrap();
    assert_eq!(entry.handle, crate::caps::seal_handle(CHILD, handle));
    assert_eq!(entry.role, Role::Out.word());
    assert_eq!(crate::caps::seal_role_word(CHILD, raw), Some(entry.handle));
    assert_eq!(crate::caps::raw_role_handle(raw), Some(handle));
}

/// The block the child gets, written and read back whole, with two roles that begin at different bytes.
#[test]
fn child_block_reads_back_whole() {
    let file = |slot| crate::caps::raw_role_word(CapHandle::pack_checked(ty::FILE, slot, 5).unwrap());
    let roles = [
        RoleEntry { at: 4096, ..RoleEntry::new(Role::In, file(3)) },
        RoleEntry { at: 9, ..RoleEntry::new(Role::Out, file(4)) },
        RoleEntry::new(Role::Console, 0),
    ];
    let (base, argv, pers) = (0x10000, b"cat\0-\0", b"/fat");
    let mut out = vec![0xAA; azos_abi::ushell::startup_size(roles.len(), argv.len(), pers.len()).unwrap()];
    let startup = crate::spawn_handoff::ChildStartup {
        argv, argc: 2, pers, flags: 0, roles: &roles, vdso: azos_abi::vdso::VDSO_USER_BASE as u64,
    };
    assert_eq!(startup.write(CHILD, base, &mut out), Some(out.len()));
    let mut got = [RoleEntry::EMPTY; azos_abi::ushell::STARTUP_ROLES];
    let b = azos_abi::ushell::StartupBlock::read(&out, base, &mut got).expect("the child reads its block");
    for (g, r) in got.iter().zip(&roles) {
        assert_eq!((g.role, g.at), (r.role, r.at));
        assert_eq!(g.handle, crate::caps::seal_role_word(CHILD, r.handle).unwrap());
    }
    assert_eq!((b.nroles, b.argc), (3, 2));
    assert_eq!(azos_abi::ushell::StartupBlock::tail(&out, base, b.argv, b.argv_bytes as usize), Some(&argv[..]));
    assert_eq!(azos_abi::ushell::StartupBlock::tail(&out, base, b.pers, b.pers_bytes as usize), Some(&pers[..]));
}

#[test]
fn spawn_copy_stops_at_size() {
    let _g = serial();
    use azos_abi::ushell::{SpawnReq, SPAWN_REQ_VERSION};
    use crate::spawn_handoff::{copy_request, decode_request};
    let mut argv = vec![b'x'; 100 * 1024];
    for i in 1..300 { argv[i * 300] = 0; }
    *argv.last_mut().unwrap() = 0;
    let pers = [0xff, 0, 0x80, 1].repeat(25 * 1024);
    let mut req = SpawnReq { version: SPAWN_REQ_VERSION, argc: 300, argv_bytes: argv.len() as u32,
        pers_bytes: pers.len() as u32, ..SpawnReq::default() };
    req.version.size += req.argv_bytes + req.pers_bytes;
    let bytes = [req.to_bytes().as_slice(), &argv, &pers].concat();
    let mut reads = Vec::new();
    let copy = copy_request(|dst| {
        reads.push(dst.len());
        dst.copy_from_slice(bytes.get(..dst.len()).ok_or(Status::Fault)?);
        Ok(())
    }).unwrap();
    assert_eq!(reads, [8, bytes.len()]);
    let mut moves = [Move::default(); azos_limits::SPAWN_MOVES_MAX];
    let (_, args, opaque) = decode_request(&copy, &mut moves).unwrap();
    assert_eq!((args, opaque), (argv.as_slice(), pers.as_slice()));
    let base = 0x10000;
    let size = azos_abi::ushell::startup_size(0, args.len(), opaque.len()).unwrap();
    let mut out = vec![0; size];
    // A moved vDSO: the block names the child's base, not the fixed one.
    let moved = azos_abi::vdso::window_slot_base(9) as u64;
    let startup = crate::spawn_handoff::ChildStartup { argv: args, argc: 300, pers: opaque, flags: 0, roles: &[], vdso: moved };
    assert_eq!(startup.write(CHILD, base, &mut out), Some(size));
    let block = azos_abi::ushell::StartupBlock::from_bytes(&out).unwrap();
    assert!(block.validate(base, &[], azos_limits::SPAWN_MOVES_MAX));
    assert_eq!(block.vdso_base, moved);
    assert_eq!(&out[(block.argv - base) as usize..(block.pers - base) as usize], &argv);
    assert_eq!(&out[(block.pers - base) as usize..], &pers);
    assert_eq!(decode_request(&copy[..copy.len() - 1], &mut moves).err(), Some(Status::Invalid));
    req.argv_bytes = azos_limits::SPAWN_ARGS_MAX as u32 + 1;
    req.version.size = azos_abi::ushell::SPAWN_REQ_SIZE as u32 + req.argv_bytes + req.pers_bytes;
    let mut reads = 0;
    assert_eq!(copy_request(|dst| {
        reads += 1;
        dst.copy_from_slice(&req.to_bytes()[..dst.len()]);
        Ok(())
    }).err(), Some(Status::Invalid));
    assert_eq!(reads, 1);
    assert_eq!(decode_request(&req.to_bytes(), &mut moves).err(), Some(Status::Invalid));
}

mod a_move_cannot_widen_rights_or_outlive_its_parent {
    use super::*;

    #[test]
    fn child_warrant() {
        let _g = serial();
        azos_caps::cap::set_clock(|| 1);
        for (request, expected) in [(0, 100), (50, 50), (150, 100)] {
            let s = scene_until(CapPerms::WRITE.union(CapPerms::TRANSFER), 100);
            let mv = Move { expiry_ns: request, ..entry(SHELL, s.lent, false) };
            let p = plan(SHELL, &[mv]).unwrap();
            let child = p.moving[0].transfer(SHELL, CHILD).unwrap();
            let w = cap_store::read_table(CHILD, |t| t.warrant_of(child)).flatten().unwrap();
            assert_eq!(w.expiry_ns, expected);
            assert_eq!(held(CHILD, child).unwrap().1, CapPerms::WRITE);
            teardown();
        }
        azos_caps::cap::set_clock(|| u64::MAX);
    }
}

#[test]
fn startup_pages_charge_child() {
    use azos_arch_api::{PagePerms, PAGE_SIZE};
    use azos_mm::{pmm, vmm};
    use azos_sched::{process::USER_STACK_TOP, startup_stack};

    let _g = serial();
    let root = pmm::alloc_page().unwrap().as_usize();
    azos_sched::shim_forget_space(root);
    let top = USER_STACK_TOP;
    let last = pmm::alloc_page().unwrap();
    vmm::map(root, top - PAGE_SIZE, last.as_usize(), PagePerms::USER_RW).unwrap();
    let data: Vec<_> = (0..100 * 1024).map(|i| (i % 251) as u8).collect();
    let base = top - data.len() - 64;
    let mut allocated = 0;
    azos_sched::shim_set_other_task(CHILD, root, 24);
    assert!(!startup_stack::make_stack_room(CHILD, root, USER_STACK_TOP, PAGE_SIZE, &mut allocated, base as u64));
    assert_eq!(azos_sched::shim_other_pages(), 0);
    azos_sched::shim_set_other_task(CHILD, root, 25);
    assert!(startup_stack::make_stack_room(CHILD, root, USER_STACK_TOP, PAGE_SIZE, &mut allocated, base as u64));
    assert_eq!(azos_sched::shim_other_pages(), 25);
    assert!(startup_stack::make_stack_room(CHILD, root, USER_STACK_TOP, PAGE_SIZE, &mut allocated, base as u64));
    assert_eq!(azos_sched::shim_other_pages(), 25);
    assert!(vmm::translate_user_writable_nofault(root, top - 27 * PAGE_SIZE).is_none());
    assert_eq!(azos_mm::uaccess::copy_to_unpublished(root, base, &data), Some(()));
    let mut copied = vec![0; data.len()];
    assert!(azos_mm::uaccess::copy_in(root, &mut copied, base).is_ok());
    assert_eq!(copied, data);
    azos_sched::shim_forget_space(root);
}

#[test]
fn spawn_request_bills_its_caller() {
    use azos_abi::ushell::{SpawnReq, SPAWN_REQ_VERSION};
    use azos_sched::domain::{self, KmemClass};
    use crate::spawn_handoff::{copy_request, decode_request};

    let _g = serial();
    let owner = domain::create().unwrap();
    azos_sched::shim_bind_domain(SHELL, owner);
    azos_sched::set_current_task_tid(SHELL);
    domain::set_kmem_limit_kib(owner, 1);
    let used = || domain::kmem_used_limit(owner, KmemClass::Bounce).2;
    let mut req = SpawnReq { version: SPAWN_REQ_VERSION, ..SpawnReq::default() };
    let copy = copy_request(|dst| {
        if dst.len() > 8 { assert_eq!(used(), dst.len() as u64); }
        dst.copy_from_slice(&req.to_bytes()[..dst.len()]);
        Ok(())
    }).unwrap();
    assert_eq!(used(), copy.len() as u64);
    drop(copy);
    assert_eq!(used(), 0);

    let fault = copy_request(|dst| {
        if dst.len() > 8 { return Err(Status::Fault); }
        dst.copy_from_slice(&req.to_bytes()[..8]);
        Ok(())
    });
    assert_eq!(fault.err(), Some(Status::Fault));
    assert_eq!(used(), 0);

    req.version.size = 1025;
    let refused = copy_request(|dst| {
        assert_eq!(dst.len(), 8);
        dst.copy_from_slice(&req.to_bytes()[..8]);
        Ok(())
    });
    assert_eq!(refused.err(), Some(Status::NoMemory));
    assert_eq!(used(), 0);
    assert!(domain::leave(owner));

    let mut moves = [Move::default(); azos_limits::SPAWN_MOVES_MAX];
    let limit = azos_limits::SPAWN_ARGS_MAX / 8;
    for argc in [limit, limit + 1] {
        req.argc = argc as u32;
        req.argv_bytes = req.argc;
        req.version.size = SPAWN_REQ_VERSION.size + req.argv_bytes;
        let mut bytes = req.to_bytes().to_vec();
        bytes.resize(req.version.size as usize, 0);
        assert_eq!(decode_request(&bytes, &mut moves).is_ok(), argc == limit);
    }
}

#[test]
fn failed_stack_growth_refunds_leaves() {
    use azos_arch_api::PAGE_SIZE;
    use azos_sched::{process::USER_STACK_TOP, startup_stack};

    let _g = serial();
    let root = azos_mm::pmm::alloc_page().unwrap().as_usize();
    azos_sched::shim_set_other_task(CHILD, root, 3);
    assert!(azos_sched::mm_charge_request_tid(CHILD, 1, false));
    let sp = (USER_STACK_TOP - 2 * PAGE_SIZE) as u64;
    let mut allocated = 0;
    assert!(!startup_stack::make_stack_room(CHILD, root, USER_STACK_TOP, USER_STACK_TOP, &mut allocated, sp));
    assert_eq!(allocated, 0);
    assert_eq!(azos_sched::shim_other_pages(), 1);
    assert!(startup_stack::make_stack_room(CHILD, root, USER_STACK_TOP, PAGE_SIZE, &mut allocated, sp));
    assert_eq!(azos_sched::shim_other_pages(), 3);
}

/// The argument pages of a moved stack are counted and mapped from its own top.
///
/// **Mutation.** `extend_stack` takes the fixed top: the pages land under it and the first translation fails.
#[test]
fn moved_stack_grows_down() {
    use azos_arch_api::PAGE_SIZE;
    use azos_mm::{pmm, vmm};
    use azos_sched::{process::USER_STACK_TOP, startup_stack};

    let _g = serial();
    let root = pmm::alloc_page().unwrap().as_usize();
    azos_sched::shim_forget_space(root);
    azos_sched::shim_set_other_task(CHILD, root, 64);
    let top = USER_STACK_TOP - 7 * PAGE_SIZE;
    let mut allocated = 0;
    assert!(startup_stack::make_stack_room(CHILD, root, top, PAGE_SIZE, &mut allocated, (top - 2 * PAGE_SIZE) as u64));
    assert_eq!(allocated, 2);
    for page in [2, 3] {
        assert!(vmm::translate_user_writable_nofault(root, top - page * PAGE_SIZE).is_some(), "page {page} below the moved top");
    }
    assert!(vmm::translate_user_writable_nofault(root, top - 4 * PAGE_SIZE).is_none());
    azos_sched::shim_forget_space(root);
}

#[test]
fn stale_entry_refuses_whole_transfer() {
    let _g = serial();
    let s = scene(CapPerms::WRITE.union(CapPerms::TRANSFER));
    let live = CapXfer::new(s.lent, false);
    let stale = CapXfer::new(azos_abi::cap::CAP_NULL, false);
    let mut out = [azos_abi::cap::CAP_NULL; 2];
    assert_eq!(cap_store::move_caps(SHELL, CHILD, &[live, stale], true, &mut out), Err(CapError::Stale));
    assert!(held(SHELL, s.lent).is_some());
    assert_eq!(cap_store::occupied(CHILD), 0);
    assert!(out.iter().all(|h| h.is_null()));
    teardown();
}

#[test]
fn file_handoff_keeps_requested_rights() {
    use azos_caps::cap::targets::File;

    let _g = serial();
    scene(CapPerms::WRITE.union(CapPerms::TRANSFER));
    let held_rights = CapPerms::READ.union(CapPerms::TRANSFER);
    for rights in [None, Some(CapPerms::READ)] {
        let h = cap_store::grant::<File>(SHELL, held_rights, FD).unwrap().raw();
        let mv = Move::handle(Role::In, h.user_word(SHELL));
        let mv = rights.map_or(mv, |r| mv.with_perms(r));
        let p = plan(SHELL, &[mv]).unwrap();
        let child = p.moving[0].transfer(SHELL, CHILD).unwrap();
        assert_eq!(held(CHILD, child).unwrap().1, rights.unwrap_or(held_rights));
        assert!(held(SHELL, h).is_none());
        assert!(cap_store::delete_moved(CHILD, child));
    }
    teardown();
}

#[test]
fn kernel_move_count_boundary() {
    use azos_abi::ushell::{SpawnReq, SPAWN_REQ_VERSION};
    use crate::spawn_handoff::decode_request;

    let mut moves = [Move::default(); azos_limits::SPAWN_MOVES_MAX];
    for count in [moves.len(), moves.len() + 1] {
        let mut req = SpawnReq { version: SPAWN_REQ_VERSION, nmoves: count as u32, ..SpawnReq::default() };
        req.version.size += (count * core::mem::size_of::<Move>()) as u32;
        let mut bytes = req.to_bytes().to_vec();
        bytes.extend_from_slice(&Move::console().to_bytes());
        for i in 1..count {
            bytes.extend_from_slice(&Move::handle(Role::Grant((i - 1) as u8), i as u64).to_bytes());
        }
        assert_eq!(decode_request(&bytes, &mut moves).is_ok(), count == azos_limits::SPAWN_MOVES_MAX);
    }
}

#[test]
fn native_entry_gets_vdso_first() {
    let source = include_str!("../../../../crates/core/syscall/src/spawn.rs");
    let hook = source.split_once("pub fn spawn_path_hooked(").unwrap().1.split_once("\n}").unwrap().0;
    let code: String = hook.lines().map(|l| l.split("//").next().unwrap()).collect::<String>().split_whitespace().collect();
    assert!(code.contains("if!child.is_linux()&&!crate::ushell::write_startup(child,&[],0,&[],0,&[RoleEntry::new(Role::Console,0)]){returnfalse;}before_release(child.tid());"));
    let writer = include_str!("../../../../crates/core/syscall/src/ushell.rs");
    assert!(writer.split_once("pub(crate) fn write_startup(").unwrap().1.split_once("\n}").unwrap().0.contains("vdso: child.vdso_base()"));
}
