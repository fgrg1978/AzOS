// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Exec from a thread: the leader's slot and the thread's slot trade TIDs. Canary `tid-exchange-canary` (nothing moves): `exec_exchanges_the_two_tids` goes red.

use crate::task::Task;

fn task(tid: u32) -> Box<Task> {
    // SAFETY: an all-zero `Task` is the empty slot the scheduler starts from.
    let t: Box<Task> = Box::new(unsafe { core::mem::zeroed() });
    t.set_tid(tid);
    t
}

#[test]
fn exec_exchanges_the_two_tids() {
    let (leader, thread) = (task(10), task(11));
    leader.exchange_tid(&thread);
    assert_eq!((leader.tid(), thread.tid()), (11, 10));
    thread.exchange_tid(&leader);
    assert_eq!((leader.tid(), thread.tid()), (10, 11), "an exchange is its own inverse");
}
