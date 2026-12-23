// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! An exec by thread `BY`, against a kill at every step: the image is entered once or given back once, never both.

use crate::exec_turn::ExecTurn;

const BY: u32 = 11;
const OTHER: u32 = 12;

#[test]
fn image_has_one_owner() {
    // The thread is told to stop before step `kill`: 0 before it offers the image, 1 before the leader claims it, 2 before
    // it is let go, 3 once it is, 4 never.
    for kill in 0..=4 {
        let mut t = ExecTurn::NONE;
        assert!(t.begin(BY));
        let mut own = Some("image");
        let mut entered = None;
        for step in 0..4 {
            if step == kill {
                match t.abandon(BY) {
                    Some(back) => {
                        assert!(kill < 2, "the leader has the image and the thread took it back");
                        assert_eq!(back.or(own.take()), Some("image"), "kill {kill}: the image is lost");
                        assert!(t.idle() && !t.holds_image());
                        break;
                    }
                    None => assert!(kill >= 2, "kill {kill}: the thread waits for a leader that claimed nothing"),
                }
            }
            match step {
                0 => {
                    assert_eq!(t.offer(BY, own.take().expect("still the thread's")), Ok(()));
                    assert_eq!(t.claim(3), None, "another thread still runs on the old image");
                }
                1 => assert_eq!(t.claim(2), Some(BY)),
                2 => {
                    assert_eq!(t.take(), None, "the leader enters the image while it reads the thread's slot");
                    assert!(!t.released(BY));
                    t.release();
                    assert!(t.released(BY) && !t.released(OTHER));
                }
                _ => {
                    assert!(t.holds_image(), "the group would end with the thread");
                    entered = t.take();
                }
            }
        }
        assert_eq!(entered.is_some(), kill >= 2, "kill {kill}");
        assert_eq!(t.take(), None, "kill {kill}: entered twice");
        assert!(t.idle());
    }
}

#[test]
fn one_exec_at_a_time() {
    let mut t = ExecTurn::NONE;
    assert!(t.begin(BY));
    assert!(!t.begin(OTHER));
    assert_eq!(t.offer(OTHER, 1), Err(1), "a thread with no exec under way");
    assert_eq!(t.abandon(OTHER), Some(None));
    assert!(!t.idle(), "a thread ended another's exec");
    assert_eq!(t.offer(BY, 2), Ok(()));
    assert_eq!(t.offer(BY, 3), Err(3), "one image an exec");
    // The leader's own exec offers nothing and leaves nothing to claim.
    let mut own = ExecTurn::<u8>::NONE;
    assert!(own.begin(10));
    assert_eq!((own.claim(2), own.take(), own.holds_image()), (None, None, false));
}

/// Each thread that ends wakes the one that execs, which sleeps with no deadline, and never itself.
/// Mutants `exec-waiter-unwoken`, `exec-waiter-wakes-itself`.
#[test]
fn every_end_wakes_the_execer() {
    let mut t = ExecTurn::NONE;
    assert_eq!(t.waiter(OTHER), None, "no exec");
    assert!(t.begin(BY));
    assert_eq!((t.waiter(OTHER), t.waiter(0)), (Some(BY), Some(BY)));
    assert_eq!(t.offer(BY, "image"), Ok(()));
    assert_eq!(t.claim(2), Some(BY));
    t.release();
    assert_eq!(t.waiter(BY), None, "the thread's own end would stamp a wake on the slot's next task");
}
