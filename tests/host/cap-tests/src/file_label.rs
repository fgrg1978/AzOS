// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// A `Cap<File>` descriptor's label is reserved before any table is locked and comes back when the move does not land.

use super::*;
use crate::cap::targets::File;
use crate::cap_store::{CapXfer, MoveClaim};

static LOG: Mutex<Vec<(u32, MoveClaim)>> = Mutex::new(Vec::new());
static REFUSE: AtomicU32 = AtomicU32::new(0);

fn hook(
    _kind: crate::cap::CapType,
    resource: u32,
    _from: u32,
    _to: u32,
    c: MoveClaim,
) -> Result<bool, CapError> {
    LOG.lock().unwrap_or_else(|e| e.into_inner()).push((resource, c));
    match c {
        MoveClaim::Reserve | MoveClaim::ReserveKernel if REFUSE.load(Ordering::SeqCst) == resource => Err(CapError::NoSpace),
        MoveClaim::Reserve | MoveClaim::ReserveKernel => Ok(true),
        _ => Ok(false),
    }
}

struct Scene;

impl Drop for Scene {
    fn drop(&mut self) {
        cap_store::__clear_move_claim_hook_for_tests();
        REFUSE.store(0, Ordering::SeqCst);
    }
}

fn scene() -> Scene {
    LOG.lock().unwrap_or_else(|e| e.into_inner()).clear();
    cap_store::set_move_claim_hook(hook);
    Scene
}

fn log() -> Vec<(u32, MoveClaim)> {
    LOG.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

fn fill(tid: u32) {
    let free = cap_store::with_table(tid, |t| t.free_slots()).unwrap();
    for i in 0..free {
        let _: Cap<Port> = cap_store::grant(tid, CapPerms::RW, 3000 + i as u32).unwrap();
    }
}

/// Canary `file-move-no-reserve-canary`: the file's label is claimed under the tables' locks, by the task claim.
#[test]
fn file_label_reserved_first() {
    let _g = wguard();
    let _s = scene();
    let (a, b) = (wtask(44), wtask(45));
    let file: Cap<File> = cap_store::grant(a.tid, CapPerms::RW_DELEGATE, 11).unwrap();
    let mut out = [azos_abi::cap::CAP_NULL];
    assert_eq!(cap_store::move_caps(a.tid, b.tid, &[CapXfer::new(file.raw(), false)], false, &mut out), Ok(1));
    assert_eq!(log(), vec![(11, MoveClaim::Reserve)], "the label moves once, outside the locks, and stays");
    assert_eq!(cap_store::occupied(b.tid), 1);
}

#[test]
fn kernel_move_reserves_too() {
    let _g = wguard();
    let _s = scene();
    let (a, b) = (wtask(44), wtask(45));
    let file: Cap<File> = cap_store::grant(a.tid, CapPerms::RW, 12).unwrap();
    let mut out = [azos_abi::cap::CAP_NULL];
    assert_eq!(cap_store::move_kernel(a.tid, b.tid, &[CapXfer::new(file.raw(), false)], &mut out), Ok(1));
    assert_eq!(log(), vec![(12, MoveClaim::ReserveKernel)]);
}

/// Canary `file-move-no-release-canary`: a refused move leaves the label with the receiver.
#[test]
fn refused_move_returns_the_label() {
    let _g = wguard();
    let _s = scene();
    let (a, b) = (wtask(44), wtask(45));
    let file: Cap<File> = cap_store::grant(a.tid, CapPerms::RW_DELEGATE, 13).unwrap();
    fill(b.tid);
    let mut out = [azos_abi::cap::CAP_NULL];
    assert_eq!(cap_store::move_caps(a.tid, b.tid, &[CapXfer::new(file.raw(), false)], false, &mut out), Err(CapError::NoSpace));
    assert_eq!(log(), vec![(13, MoveClaim::Reserve), (13, MoveClaim::Release)]);
    assert_eq!(cap_store::get(a.tid, file, CapPerms::READ), Ok(13), "a receiver's refusal consumed the file");
}

#[test]
fn refused_reserve_moves_nothing() {
    let _g = wguard();
    let _s = scene();
    let (a, b) = (wtask(44), wtask(45));
    let file: Cap<File> = cap_store::grant(a.tid, CapPerms::RW_DELEGATE, 14).unwrap();
    let port: Cap<Port> = cap_store::grant(a.tid, CapPerms::RW_DELEGATE, 15).unwrap();
    REFUSE.store(14, Ordering::SeqCst);
    let xs = [CapXfer::new(port.raw(), false), CapXfer::new(file.raw(), false)];
    let mut out = [azos_abi::cap::CAP_NULL; 2];
    assert_eq!(cap_store::move_caps(a.tid, b.tid, &xs, false, &mut out), Err(CapError::NoSpace));
    assert_eq!(cap_store::occupied(a.tid), 2, "the sender lost a capability to a refusal of the receiver's");
    assert_eq!(cap_store::occupied(b.tid), 0);
    assert_eq!(log(), vec![(14, MoveClaim::Reserve)], "nothing was reserved to give back");
}

#[test]
fn two_files_refused_together() {
    let _g = wguard();
    let _s = scene();
    let (a, b) = (wtask(44), wtask(45));
    let one: Cap<File> = cap_store::grant(a.tid, CapPerms::RW_DELEGATE, 16).unwrap();
    let two: Cap<File> = cap_store::grant(a.tid, CapPerms::RW_DELEGATE, 17).unwrap();
    REFUSE.store(17, Ordering::SeqCst);
    let xs = [CapXfer::new(one.raw(), false), CapXfer::new(two.raw(), false)];
    let mut out = [azos_abi::cap::CAP_NULL; 2];
    assert_eq!(cap_store::move_caps(a.tid, b.tid, &xs, false, &mut out), Err(CapError::NoSpace));
    assert_eq!(log(), vec![(16, MoveClaim::Reserve), (17, MoveClaim::Reserve), (16, MoveClaim::Release)]);
    assert_eq!(cap_store::occupied(a.tid), 2);
}

/// A copy would leave two capabilities on a descriptor one task's exit closes.
#[test]
fn file_copy_refused_at_move() {
    let _g = wguard();
    let _s = scene();
    let (a, b) = (wtask(44), wtask(45));
    let file: Cap<File> = cap_store::grant(a.tid, CapPerms::RW_DELEGATE, 18).unwrap();
    let mut out = [azos_abi::cap::CAP_NULL];
    assert_eq!(cap_store::move_caps(a.tid, b.tid, &[CapXfer::new(file.raw(), true)], true, &mut out), Err(CapError::MissingPerms));
    assert_eq!(cap_store::occupied(b.tid), 0);
    assert!(log().is_empty(), "a copy reserved a label: {:?}", log());
}

/// A directory tree names no descriptor: nothing to reserve, neither for the kernel's move at a spawn, which carries one, nor
/// for a message's, which never does.
#[test]
fn tree_move_reserves_nothing() {
    let _g = wguard();
    let _s = scene();
    let (a, b) = (wtask(44), wtask(45));
    let tree: Cap<File> = cap_store::grant(a.tid, CapPerms::RW_DELEGATE, crate::file_cap::TREE_RESOURCE_BASE).unwrap();
    let mut out = [azos_abi::cap::CAP_NULL];
    let xs = [CapXfer::new(tree.raw(), false)];
    assert_eq!(cap_store::move_caps(a.tid, b.tid, &xs, true, &mut out), Err(CapError::MissingPerms), "a message carried a directory");
    assert_eq!((cap_store::occupied(a.tid), cap_store::occupied(b.tid)), (1, 0));
    assert_eq!(cap_store::move_kernel(a.tid, b.tid, &xs, &mut out), Ok(1));
    assert!(log().iter().all(|(_, c)| !matches!(c, MoveClaim::Reserve | MoveClaim::ReserveKernel)), "{:?}", log());
}

/// A call carries a file only through a capability its server stamped: `TRANSFER` is the holder's right to lend it and
/// says nothing of files. Canary `file-push-unsolicited-canary`: every endpoint capability takes them; and a `TRANSFER`
/// capability does too if `endpoint_takes_files` reads that right again, red on the first assertion.
#[test]
fn file_push_requires_server_consent() {
    use crate::cap::targets::Endpoint;
    use crate::cap::{Caveats, Stamp};
    let _g = wguard();
    host_needs!(crate::cap::SLOT_EXT, "CONFIG_CAP_SLOT_EXT=y");
    let a = wtask(44);
    let serving: Cap<Endpoint> = cap_store::grant(a.tid, CapPerms::RW_DELEGATE, 22).unwrap();
    let lend = CapPerms::WRITE.union(CapPerms::TRANSFER);
    let mint = |badge: u32, files: bool| {
        cap_store::mint_badged_issued(a.tid, serving.raw(), badge, lend, 0, &Caveats::NONE, Stamp { files, ..Stamp::NONE }).unwrap()
    };
    let (plain, taking) = (mint(5, false), mint(6, true));
    let port: Cap<Port> = cap_store::grant(a.tid, CapPerms::RW_DELEGATE, 23).unwrap();
    assert!(!cap_store::endpoint_takes_files(a.tid, plain), "TRANSFER read as the server's word");
    assert!(cap_store::endpoint_takes_files(a.tid, taking));
    assert!(!cap_store::endpoint_takes_files(a.tid, serving.raw()), "the server's own capability took files");
    assert!(!cap_store::endpoint_takes_files(a.tid, port.raw()), "a capability that is no endpoint took files");
}

/// The server's word goes with the capability to whoever receives it (a MOVE, or a DUP entry that keeps the rights it
/// needs), and no holder adds it: a copy of a badged source that lacks it is `MissingPerms`. Canary
/// `files-right-widened-canary`: a badged source may add it, so the sticky row is red.
#[test]
fn files_word_is_the_servers() {
    use crate::cap::targets::Endpoint;
    use crate::cap::{Caveats, Stamp};
    let _g = wguard();
    host_needs!(crate::cap::SLOT_EXT, "CONFIG_CAP_SLOT_EXT=y");
    let (a, b) = (wtask(44), wtask(45));
    let serving: Cap<Endpoint> = cap_store::grant(a.tid, CapPerms::RW_DELEGATE, 24).unwrap();
    let files = Stamp { files: true, ..Stamp::NONE };
    let taking = cap_store::mint_badged_issued(a.tid, serving.raw(), 7, CapPerms::WRITE.union(CapPerms::DELEGATE), 0, &Caveats::NONE, files).unwrap();
    let mut out = [azos_abi::cap::CAP_NULL; 2];
    assert_eq!(cap_store::move_caps(a.tid, b.tid, &[CapXfer::new(taking, true)], false, &mut out), Ok(1));
    assert!(cap_store::endpoint_takes_files(b.tid, out[0]), "a copy sent to another task lost the word");
    assert!(cap_store::endpoint_takes_files(a.tid, taking), "the sender's own capability lost it");
    assert_eq!(cap_store::move_caps(a.tid, b.tid, &[CapXfer::new(taking, false)], false, &mut out), Ok(1));
    assert!(cap_store::endpoint_takes_files(b.tid, out[0]), "a moved capability lost the word");

    let sticky: Cap<Endpoint> = cap_store::grant_badged_sticky(a.tid, CapPerms::WRITE.union(CapPerms::DUP), 25, 9).unwrap();
    assert_eq!(
        cap_store::mint_badged_issued(a.tid, sticky.raw(), 1 << 20, CapPerms::WRITE, 0, &Caveats::NONE, files),
        Err(CapError::MissingPerms),
        "a badged source added the server's word"
    );
    let kept = cap_store::mint_badged_issued(a.tid, sticky.raw(), 1 << 20, CapPerms::WRITE, 0, &Caveats::NONE, Stamp::NONE).unwrap();
    assert!(!cap_store::endpoint_takes_files(a.tid, kept));
}

/// A reply carries files only inside the count its caller declared, and lands under the caller's room: the server keeps
/// everything it sent when the count or the room is short. Canary `reply-count-unchecked-canary`: any count fits.
#[test]
fn reply_file_fits_declared_count() {
    let _g = wguard();
    let _s = scene();
    let (server, caller) = (wtask(46), wtask(47));
    let one: Cap<File> = cap_store::grant(server.tid, CapPerms::RW_DELEGATE, 31).unwrap();
    let two: Cap<File> = cap_store::grant(server.tid, CapPerms::RW_DELEGATE, 32).unwrap();
    let xs = [CapXfer::new(one.raw(), false), CapXfer::new(two.raw(), false)];
    assert_eq!(cap_store::check_message_caps(server.tid, &xs, true), Ok(()), "a reply's files are allowed to travel");
    assert!(!cap_store::reply_fits(0, 1), "a caller that declared none took a file");
    assert!(!cap_store::reply_fits(1, 2), "a caller that declared one took two");
    assert!(cap_store::reply_fits(1, 1) && cap_store::reply_fits(2, 2) && cap_store::reply_fits(0, 0));
    assert!(log().is_empty(), "a refused reply reserved a label: {:?}", log());
    assert_eq!(cap_store::occupied(server.tid), 2);

    let mut out = [azos_abi::cap::CAP_NULL];
    assert_eq!(cap_store::move_caps(server.tid, caller.tid, &xs[..1], false, &mut out), Ok(1));
    assert_eq!(log(), vec![(31, MoveClaim::Reserve)], "the label went to the caller");
    assert_eq!((cap_store::occupied(server.tid), cap_store::occupied(caller.tid)), (1, 1));
}

#[test]
fn full_caller_refuses_reply_file() {
    let _g = wguard();
    let _s = scene();
    let (server, caller) = (wtask(46), wtask(47));
    let file: Cap<File> = cap_store::grant(server.tid, CapPerms::RW_DELEGATE, 33).unwrap();
    REFUSE.store(33, Ordering::SeqCst);
    let mut out = [azos_abi::cap::CAP_NULL];
    assert_eq!(cap_store::move_caps(server.tid, caller.tid, &[CapXfer::new(file.raw(), false)], false, &mut out), Err(CapError::NoSpace));
    assert_eq!(cap_store::get(server.tid, file, CapPerms::READ), Ok(33), "a refusal for the caller's quota consumed the file");
    assert_eq!(cap_store::occupied(caller.tid), 0);
}
