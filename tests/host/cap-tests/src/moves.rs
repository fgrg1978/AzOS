// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

// One capability moved between two tables: rights, room, transfer and the same task.

use super::*;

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
