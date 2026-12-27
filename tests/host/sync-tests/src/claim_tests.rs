// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

//! Rule F1: a claim keeps a resource across a device wait without holding a
//! `Mutex` (host: no scheduler, so a contender spins instead of sleeping; the
//! exchange, the count and the exclusion are the kernel's own code).

use super::{claim, held};
use claim::Claim;

/// The boot identity both tables key the host's only "task" by.
const ME: u32 = u32::MAX;

#[test]
fn owner_counts_for_panic_and_not_as_a_held_mutex() {
    let _held = crate::held_table_lock();
    static C: Claim<u32> = Claim::new(0);
    assert_eq!(claim::held_by(ME), 0);
    let mut g = C.acquire();
    *g += 1;
    assert_eq!(claim::held_by(ME), 1, "the owner is counted for the panic path");
    assert_eq!(held::held_by(ME), 0, "F1: the owner holds no Mutex across its work");
    drop(g);
    assert_eq!(claim::held_by(ME), 0, "a release balances the acquisition");
    assert_eq!(*C.acquire(), 1);
    claim::held_forget(ME);
}

#[test]
fn exchange_mutex_is_free_while_the_claim_is_owned() {
    let _held = crate::held_table_lock();
    static C: Claim<u32> = Claim::new(0);
    let g = C.acquire();
    // The claim's address is its exchange mutex's: free, so a canary
    // that holds it is visible as a `Mutex` held.
    // SAFETY: `repr(C)`, the mutex is the first field.
    let m = unsafe { &*(&C as *const Claim<u32> as *const super::kmutex::Mutex<()>) };
    assert!(!m.is_locked(), "the exchange mutex stayed held by the owner");
    drop(g);
    claim::held_forget(ME);
}

#[test]
fn exclusion_across_threads() {
    let _held = crate::held_table_lock();
    static C: Claim<u64> = Claim::new(0);
    const ROUNDS: u64 = 2_000;
    let ts: Vec<_> = (0..4)
        .map(|_| std::thread::spawn(|| {
            for _ in 0..ROUNDS {
                let mut g = C.acquire();
                // A read-modify-write with a yield in the middle: lost
                // updates show if two threads own the claim at once.
                let v = *g;
                std::thread::yield_now();
                *g = v + 1;
            }
        }))
        .collect();
    for t in ts { t.join().unwrap(); }
    assert_eq!(*C.acquire(), 4 * ROUNDS, "two owners at once lost an update");
    claim::held_forget(ME);
}

/// `try_acquire` refuses an owned claim at once, without waiting, and
/// takes a free one as `acquire` does (counted for the panic path).
#[test]
fn try_acquire_refuses_an_owned_claim_and_takes_a_free_one() {
    let _held = crate::held_table_lock();
    static C: Claim<u32> = Claim::new(0);
    let g = C.acquire();
    let t = std::thread::spawn(|| C.try_acquire().is_none());
    assert!(t.join().unwrap(), "try_acquire took a claim that was owned");
    drop(g);
    let mut g = C.try_acquire().expect("try_acquire refused a free claim");
    *g += 1;
    assert_eq!(claim::held_by(ME), 1, "a try_acquire owner is counted for the panic path");
    assert!(C.try_acquire().is_none(), "a second owner while the first holds it");
    drop(g);
    assert_eq!(claim::held_by(ME), 0);
    assert_eq!(*C.acquire(), 1);
    claim::held_forget(ME);
}

#[test]
fn contender_gets_the_claim_after_the_owner_gives_it_back() {
    use core::sync::atomic::{AtomicBool, Ordering};
    let _held = crate::held_table_lock();
    static C: Claim<()> = Claim::new(());
    static GOT: AtomicBool = AtomicBool::new(false);
    let g = C.acquire();
    let t = std::thread::spawn(|| {
        let _g = C.acquire();
        GOT.store(true, Ordering::SeqCst);
    });
    std::thread::sleep(std::time::Duration::from_millis(50));
    assert!(!GOT.load(Ordering::SeqCst), "a contender took a claim that was owned");
    drop(g);
    t.join().unwrap();
    assert!(GOT.load(Ordering::SeqCst));
    claim::held_forget(ME);
}

/// An owner that exits leaves the table (the exit
/// path's `claim::held_forget`), only its own entries; `0` is no task.
#[test]
fn held_forget_drops_a_dead_owner() {
    let _held = crate::held_table_lock();
    static C: Claim<()> = Claim::new(());
    core::mem::forget(C.acquire());
    assert_eq!(claim::held_by(ME), 1);
    claim::held_forget(0);
    assert_eq!(claim::held_by(ME), 1, "tid 0 forgot a real entry");
    claim::held_forget(ME);
    assert_eq!(claim::held_by(ME), 0, "a dead owner is still counted in the claim table");
}
