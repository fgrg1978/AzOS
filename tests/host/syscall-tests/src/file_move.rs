// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// The file hook moves a descriptor's owner label with its capability. The descriptor table's rules live in `tests/host/fs-tests`.

use super::harness::serial;
use azos_caps::cap::targets::File;
use azos_caps::cap::{CapError, CapPerms};
use azos_caps::cap_store::{self, CapXfer};
use std::sync::Mutex;

const A: u32 = 6541;
const B: u32 = 6542;
const C: u32 = 6543;

/// What the descriptor table keeps of each file: whether it is open and whose it is.
static FILES: Mutex<Vec<(i32, bool, u32)>> = Mutex::new(Vec::new());
const QUOTA: usize = 3;

fn files() -> std::sync::MutexGuard<'static, Vec<(i32, bool, u32)>> {
    FILES.lock().unwrap_or_else(|e| e.into_inner())
}

fn owner(file: i32) -> Option<u32> {
    files().iter().find(|f| f.0 == file && f.1).map(|f| f.2)
}

fn open(file: i32, owner: u32) {
    files().push((file, true, owner));
}

fn exit_of(tid: u32) {
    for f in files().iter_mut().filter(|f| f.2 == tid) {
        f.1 = false;
    }
}

struct Table;

impl crate::file_ops::FileOps for Table {
    fn open_at(&self, _: &[u8], _: &[u8], _: azos_abi::fs::OpenFlags) -> i64 { -1 }
    fn close(&self, file: i32) -> i64 {
        files().iter_mut().filter(|f| f.0 == file).for_each(|f| f.1 = false);
        0
    }
    fn read(&self, _: i32, _: azos_abi::fs::Place, _: &mut [u8]) -> i64 { -1 }
    fn write(&self, _: i32, _: azos_abi::fs::Place, _: &[u8]) -> i64 { -1 }
    fn dup(&self, _: i32) -> i64 { -1 }
    fn mkdir(&self, _: &[u8], _: &[u8]) -> i64 { -1 }
    fn unlink(&self, _: &[u8], _: &[u8]) -> i64 { -1 }
    fn release_all(&self, _: u32) -> usize { 0 }
    fn read_whole(&self, _: &[u8], _: &mut [u8]) -> usize { 0 }
    fn restamp(&self, file: i32, from: u32, to: u32) -> Result<(), CapError> {
        let mut t = files();
        let held = t.iter().filter(|f| f.1 && f.2 == to).count();
        let Some(f) = t.iter_mut().find(|f| f.0 == file && f.1) else { return Err(CapError::Stale) };
        if f.2 != from {
            return Err(CapError::MissingPerms);
        }
        if held >= QUOTA {
            return Err(CapError::NoSpace);
        }
        f.2 = to;
        Ok(())
    }
    fn give_back(&self, file: i32, holder: u32, owner: u32) -> bool {
        let mut t = files();
        let Some(f) = t.iter_mut().find(|f| f.0 == file && f.1 && f.2 == holder) else { return false };
        f.1 = !crate::ending::owner_ended(owner);
        if f.1 {
            f.2 = owner;
        }
        f.1
    }
}

static TABLE: Table = Table;

struct Scene;

impl Drop for Scene {
    fn drop(&mut self) {
        cap_store::__clear_move_claim_hook_for_tests();
        cap_store::__clear_end_hook_for_tests();
        crate::file_ops::__file_ops_clear_for_tests();
        files().clear();
        for tid in [A, B, C] {
            cap_store::reset(tid);
            azos_sched::shim_set_exiting(tid, false);
        }
    }
}

fn scene() -> Scene {
    for (tid, slot) in [(A, 52), (B, 53), (C, 54)] {
        ipc_task_pool::shim_bind(tid, slot);
        cap_store::reset(tid);
    }
    files().clear();
    crate::file_ops::set_file_ops(&TABLE);
    cap_store::set_move_claim_hook(super::move_claim);
    cap_store::set_end_hook(&crate::ending::END);
    Scene
}

/// The handle `tid` holds on `file`.
fn grant(tid: u32, file: i32) -> azos_abi::cap::CapHandle {
    cap_store::grant::<File>(tid, CapPerms::RW_DELEGATE, file as u32).expect("cap table full").raw()
}

fn held(tid: u32, h: azos_abi::cap::CapHandle) -> bool {
    let cap = azos_caps::cap::Cap::<File>::from_raw(h);
    cap_store::with_table(tid, |t| t.get(cap, CapPerms::NONE).is_ok()).unwrap_or(false)
}

/// Send `h` from `from` to `to` as a message does, to a receiver that took files.
fn send(from: u32, to: u32, h: azos_abi::cap::CapHandle, dup: bool) -> Result<(), CapError> {
    let x = [CapXfer::new(h, dup)];
    cap_store::check_message_caps(from, &x, true)?;
    let mut out = [azos_abi::cap::CAP_NULL];
    cap_store::move_caps(from, to, &x, false, &mut out).map(|_| ())
}

/// **Canary** `file-move-no-restamp-canary`: the label stays A's, and A's exit closes B's file.
#[test]
fn moved_file_outlives_its_sender() {
    let _g = serial();
    let _s = scene();
    open(5, A);
    let h = grant(A, 5);
    assert_eq!(send(A, B, h, false), Ok(()));
    assert_eq!(owner(5), Some(B), "the label did not follow the capability");
    assert!(!held(A, h), "the sender kept the handle");
    exit_of(A);
    assert_eq!(owner(5), Some(B), "the sender's exit closed the receiver's file");
}

#[test]
fn file_not_the_senders_stays() {
    let _g = serial();
    let _s = scene();
    open(6, C);
    let h = grant(A, 6);
    assert_eq!(send(A, B, h, false), Err(CapError::MissingPerms), "a file of another task was given");
    assert_eq!(owner(6), Some(C));
    assert!(held(A, h), "the refusal consumed the sender's handle");
    assert_eq!(cap_store::occupied(B), 0);
}

#[test]
fn closed_file_is_stale() {
    let _g = serial();
    let _s = scene();
    open(7, A);
    let h = grant(A, 7);
    exit_of(A);
    assert_eq!(send(A, B, h, false), Err(CapError::Stale));
    assert_eq!(cap_store::occupied(B), 0);
}

/// The quota is the descriptor table's: a full receiver takes nothing and the sender keeps both.
#[test]
fn full_receiver_refuses_the_file() {
    let _g = serial();
    let _s = scene();
    open(8, A);
    for n in 0..QUOTA as i32 {
        open(100 + n, B);
    }
    let h = grant(A, 8);
    assert_eq!(send(A, B, h, false), Err(CapError::NoSpace));
    assert_eq!(owner(8), Some(A));
    assert!(held(A, h), "the sender lost its handle");
    assert_eq!(cap_store::occupied(B), 0, "a handle reached the receiver");
}

/// **Canary** `file-move-claim-no-liveness-canary`: the exiting B takes it.
#[test]
fn exiting_receiver_refuses_the_file() {
    let _g = serial();
    let _s = scene();
    open(9, A);
    let h = grant(A, 9);
    azos_sched::shim_set_exiting(B, true);
    assert_eq!(send(A, B, h, false), Err(CapError::Stale), "an exiting receiver took the file");
    assert_eq!(owner(9), Some(A));
    assert!(held(A, h));
}

/// **Canary** `file-move-claim-no-undo-canary`: the label stays B's.
#[test]
fn exiting_receiver_returns_file() {
    let _g = serial();
    let _s = scene();
    open(10, A);
    let h = grant(A, 10);
    azos_sched::shim_exit_after_looks(B, 1);
    assert_eq!(send(A, B, h, false), Err(CapError::Stale), "a receiver that began exiting took the file");
    assert_eq!(owner(10), Some(A), "the label stayed with the exiting receiver");
    assert!(held(A, h));
}

fn fill(tid: u32) {
    let free = cap_store::with_table(tid, |t| t.free_slots()).unwrap();
    for i in 0..free {
        cap_store::grant::<File>(tid, CapPerms::RW, 5000 + i as u32).unwrap();
    }
}

/// `file` goes from A to B in a message that goes nowhere, and `between` happens before it is undone: how many were lost.
fn undone(file: i32, between: impl FnOnce()) -> usize {
    open(file, A);
    let x = [CapXfer::new(grant(A, file), false)];
    let mut got = [azos_abi::cap::CAP_NULL];
    assert_eq!(cap_store::move_caps(A, B, &x, false, &mut got), Ok(1));
    assert_eq!(owner(file), Some(B));
    between();
    let lost = cap_store::undo_move_caps(A, B, &x, &got, &mut [azos_abi::cap::CAP_NULL]);
    assert_eq!(cap_store::occupied(B), 0, "the receiver kept a capability of a message it never got");
    lost
}

/// The sender ends before or after its file comes back: closed either way, never open for the next task with its number.
///
/// **Mutant** `file-back-to-the-ended`: the file is A's again, and nothing closes it.
#[test]
fn ended_sender_gets_no_file() {
    let _g = serial();
    let _s = scene();
    let lost = undone(20, || {
        azos_sched::shim_set_exiting(A, true);
        exit_of(A);
    });
    assert_eq!((lost, owner(20)), (1, None), "the exit came first");
    azos_sched::shim_set_exiting(A, false);
    assert_eq!((undone(21, || {}), owner(21)), (0, Some(A)));
    exit_of(A);
    assert_eq!(owner(21), None, "the exit came last");
}

/// A sender at its descriptor quota gets back what was its own.
///
/// **Mutant** `file-back-within-quota`: the quota refuses it.
#[test]
fn full_sender_gets_its_file_back() {
    let _g = serial();
    let _s = scene();
    let lost = undone(22, || (0..QUOTA as i32).for_each(|n| open(100 + n, A)));
    assert_eq!((lost, owner(22)), (0, Some(A)));
}

/// A sender whose capability table is full cannot take it back: the file is closed, and counted among the lost.
///
/// **Mutant** `lost-file-stays-open`: B holds it open with no name for it.
#[test]
fn lost_file_is_closed() {
    let _g = serial();
    let _s = scene();
    let lost = undone(23, || fill(A));
    assert_eq!((lost, owner(23)), (1, None));
}

/// **Canary** `file-move-claim-no-undo-canary`: a move that fails after the label moved leaves it with B.
#[test]
fn failed_move_returns_label() {
    let _g = serial();
    let _s = scene();
    open(11, A);
    let h = grant(A, 11);
    fill(B);
    assert_eq!(send(A, B, h, false), Err(CapError::NoSpace));
    assert_eq!(owner(11), Some(A), "the label stayed with the receiver whose table was full");
    assert!(held(A, h));
}

/// The kernel's own undo moves the label back with the capability.
#[test]
fn undone_move_returns_the_file() {
    let _g = serial();
    let _s = scene();
    open(12, A);
    let h = grant(A, 12);
    let x = [CapXfer::new(h, false)];
    let mut got = [azos_abi::cap::CAP_NULL];
    assert_eq!(cap_store::move_caps(A, B, &x, false, &mut got), Ok(1));
    assert_eq!(owner(12), Some(B));
    assert_eq!(cap_store::undo_move_caps(A, B, &x, &got, &mut [azos_abi::cap::CAP_NULL]), 0, "the sender lost it");
    assert_eq!(owner(12), Some(A), "the label did not come back");
    assert_eq!(cap_store::occupied(B), 0);
}

/// A message of two entries that both name `h` of `tid`: the first is the one the test moves.
fn message(tid: u32, h: azos_abi::cap::CapHandle) -> azos_abi::ipc_msg::MsgDesc {
    use azos_abi::ipc_msg::{CapDesc, MsgDesc, MSG_VERSION};
    let mut d = MsgDesc { version: MSG_VERSION, n_words: 1, n_caps: 2, ..MsgDesc::default() };
    d.words[0] = 7;
    d.caps[..2].fill(CapDesc { handle: crate::caps::seal_handle(tid, h), ..CapDesc::default() });
    d
}

/// The descriptor of a message that went nowhere names what came back by the handle it has now, and only that: the entry
/// of a copy, or of a capability that did not return, keeps the word it was sent with. Mutant `call-undone-unnamed`.
#[test]
fn failed_call_names_what_came_back() {
    let _g = serial();
    let _s = scene();
    open(13, A);
    let h = grant(A, 13);
    let d = message(A, h);
    let x = [CapXfer::new(h, false)];
    let mut got = [azos_abi::cap::CAP_NULL];
    assert_eq!(cap_store::move_caps(A, B, &x, false, &mut got), Ok(1));
    let told = crate::ipc_handlers::take_back(B, A, &x, &got, &d).expect("one came back");
    let named = crate::caps::open_handle(A, told.caps[0].handle).expect("a handle word");
    assert!(held(A, named), "the sender is not told where its capability is");
    assert!(!held(A, h), "the word it was sent with is live again");
    assert_eq!((told.caps[1], told.words[0], told.n_caps), (d.caps[1], 7, 2), "the rest is as the sender wrote it");
}

/// A client that gives up ten thousand times between the move of a reply and its answer: the server's table and files are
/// what they were, and its capability is live under the word each refused reply left. Mutants `undo-move-unnamed`,
/// `call-undone-unnamed`.
#[test]
fn late_clients_cost_the_server_nothing() {
    let _g = serial();
    let _s = scene();
    let (server, client) = (A, B);
    open(14, server);
    let mut d = message(server, grant(server, 14));
    let table = (cap_store::occupied(server), cap_store::occupied(client));
    for round in 0..10_000 {
        let h = crate::caps::open_handle(server, d.caps[0].handle).expect("a handle word");
        assert!(held(server, h), "round {round}: the server cannot use what came back");
        let x = [CapXfer::new(h, false)];
        let mut got = [azos_abi::cap::CAP_NULL];
        assert_eq!(cap_store::move_caps(server, client, &x, false, &mut got), Ok(1), "round {round}");
        let told = crate::ipc_handlers::take_back(client, server, &x, &got, &d).expect("it came back");
        let mut written = None;
        assert!(crate::ipc_handlers::tell(&d.caps, &told, |m| { written = Some(*m); true }));
        d = written.expect("written");
        assert_eq!((cap_store::occupied(server), cap_store::occupied(client)), table, "round {round}");
        assert_eq!(owner(14), Some(server));
    }
}

/// A descriptor that cannot be written leaves no capability behind that only it names; the ones the task has a word for
/// stay. Mutant `untold-cap-kept`.
#[test]
fn untold_capability_is_closed() {
    let _g = serial();
    let _s = scene();
    azos_sched::set_current_task_tid(A);
    open(15, A);
    open(16, A);
    let (known, new) = (grant(A, 15), grant(A, 16));
    let d = message(A, known);
    let mut told = d;
    told.caps[0].handle = crate::caps::seal_handle(A, new);
    assert!(!crate::ipc_handlers::tell(&d.caps, &told, |_| false), "an unwritten descriptor passed as told");
    assert!(!held(A, new), "a capability nobody can name stayed in the table");
    assert!(held(A, known), "one the task has a word for was closed");
    assert!(!crate::ipc_handlers::tell(&[], &d, |_| false));
    assert!(!held(A, known), "an answer that was not delivered left its capability");
}

/// A file is never copied, and goes only where files are taken.
#[test]
fn file_copy_and_unsolicited_refused() {
    let _g = serial();
    let _s = scene();
    open(13, A);
    let h = grant(A, 13);
    assert_eq!(send(A, B, h, true), Err(CapError::MissingPerms), "a file was copied");
    assert_eq!(cap_store::check_message_caps(A, &[CapXfer::new(h, false)], false), Err(CapError::MissingPerms));
    assert_eq!(owner(13), Some(A));
    assert_eq!(cap_store::occupied(B), 0);
}
