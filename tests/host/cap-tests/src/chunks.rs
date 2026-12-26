// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// A table grows by chunks of slots and gives them back. With one chunk to a table (CAP_CHUNK_SLOTS at its maximum, or no RCU_QSBR)
// the tests of the far chunks have nothing to look at.

#[macro_use]
#[path = "../../host_skip.rs"]
mod host_skip;

use super::*;
use crate::cap::chunk::{freed_for_tests, linked_for_tests, room_for_tests, void_is_empty_for_tests, FAR, FAR_BYTES, SLOTS};
use crate::cap::{between_loads, caveat, Caveat, CapHandle, Caveats, Warrant, MAX_CAPS_PER_TASK};
use crate::cap_store::{kmem_fake, KMEM_CAP_TABLE};

/// One capability in each of the first `n` slots of `t`, resource `res + slot`.
fn fill(t: &Task, n: usize, res: u32) -> Vec<CapHandle> {
    (0..n as u32).map(|i| root(t, CapPerms::RW_DELEGATE, res + i)).collect()
}

fn far(t: &Task) -> usize {
    cap_store::with_table(t.tid, |tb| tb.far_chunks()).unwrap()
}

/// A task that kept to one chunk has one. The slots of three chunks each answer their own resource, the free ones are used again
/// before the table grows, and each chunk is charged to the Domain and given back with it: the directory names none of them then.
/// Mutants `cap-chunk-no-charge`, `cap-chunk-no-uncharge`, `cap-chunk-still-linked`.
#[test]
fn table_grows_and_shrinks() {
    let _g = wguard();
    host_needs!(FAR >= 2, "CONFIG_CAP_CHUNK_SLOTS=64");
    kmem_fake::install();
    let t = wtask(44);
    let k = key(&t);
    let charged = || kmem_fake::used(k, KMEM_CAP_TABLE) - kmem_fake::TABLE_BYTES;
    let mut held = fill(&t, SLOTS, 100);
    assert_eq!((far(&t), charged()), (0, 0));
    held.extend((SLOTS..2 * SLOTS + 1).map(|i| root(&t, CapPerms::RW_DELEGATE, 100 + i as u32)));
    assert_eq!((far(&t), charged()), (2, 2 * FAR_BYTES));
    for (i, h) in held.iter().enumerate() {
        assert_eq!((h.slot() as usize, cap_store::get(t.tid, ch(*h), CapPerms::READ)), (i, Ok(100 + i as u32)));
    }
    for round in 0..4 {
        held.drain(..).for_each(|h| assert!(cap_store::with_table(t.tid, |tb| tb.delete_raw(h)).unwrap()));
        held = fill(&t, 2 * SLOTS, round);
        assert_eq!(far(&t), 2, "a free slot is granted before the table grows");
    }
    let (freed, _) = freed_for_tests();
    let linked = || cap_store::with_table(t.tid, linked_for_tests);
    assert_eq!(linked(), Some(2));
    cap_store::reset(t.tid);
    assert_eq!(charged(), 0, "the ledger of a Domain that lives on");
    assert_eq!(freed_for_tests(), (freed + 2, 0));
    assert_eq!(linked(), Some(0));
    kmem_fake::forget(k);
    assert!(void_is_empty_for_tests());
}

/// The ledger or the memory manager refusing a chunk is a full table: no handle, and what the table holds stays. The next owner of
/// the index starts with one chunk and an empty ledger. Mutant `cap-chunk-refusal-ignored`.
#[test]
fn refused_chunk_fills_the_table() {
    let _g = wguard();
    host_needs!(FAR >= 2, "CONFIG_CAP_CHUNK_SLOTS=64");
    kmem_fake::install();
    let t = wtask(44);
    let k = key(&t);
    let held = fill(&t, SLOTS, 1);
    let more = || cap_store::grant::<Port>(t.tid, CapPerms::RW, 9);
    kmem_fake::set_limit(k, kmem_fake::TABLE_BYTES + FAR_BYTES - 1);
    assert!(more().is_none(), "the ledger has no room");
    kmem_fake::set_limit(k, 0);
    room_for_tests(0);
    assert!(more().is_none(), "no memory");
    assert_eq!((far(&t), kmem_fake::used(k, KMEM_CAP_TABLE)), (0, kmem_fake::TABLE_BYTES), "a refused chunk is not charged");
    room_for_tests(usize::MAX);
    assert_eq!(held.iter().filter(|h| live(&t, **h)).count(), SLOTS);
    assert_eq!(more().map(|h| h.raw().slot() as usize), Some(SLOTS));
    kmem_fake::forget(k);

    shim_kill(t.tid);
    let heir = wtask(44);
    let first = root(&heir, CapPerms::RW, 7);
    assert_eq!((first.slot(), far(&heir)), (0, 0));
    assert_eq!(kmem_fake::used(key(&heir), KMEM_CAP_TABLE), kmem_fake::TABLE_BYTES);
    assert!(void_is_empty_for_tests());
}

/// A revoke reaches copies in every chunk of a table.
#[test]
fn revoke_reaches_every_chunk() {
    let _g = wguard();
    let (a, b) = (wtask(44), wtask(45));
    let r = root(&a, CapPerms::RW_DELEGATE, 5);
    let n = (2 * SLOTS + 1).min(MAX_CAPS_PER_TASK - 1);
    let own = root(&b, CapPerms::RW, 6);
    (0..n).for_each(|_| assert!(dup(&a, &b, r).is_ok()));
    assert_eq!(cap_store::occupied(b.tid), n + 1);
    cap_store::revoke(a.tid, ch(r));
    assert_eq!(cap_store::last_sweep().revoked as usize, n);
    assert_eq!((cap_store::occupied(b.tid), live(&b, own)), (1, true));
}

/// Caveats live in the chunk of their slot: a table whose first chunk has no block left gives such a capability a slot of the next,
/// and a transfer of several finds one for each.
#[test]
fn caveats_stay_in_their_chunk() {
    let _g = wguard();
    let (a, b) = (wtask(44), wtask(45));
    let asked = |i: u64| Caveats::NONE.with(Caveat::new(caveat::QUOTA, i)).unwrap();
    let of = |t: &Task, i: u64| root_with(t, CapPerms::RW_DELEGATE, i as u32, Warrant { caveats: asked(i), ..Warrant::ROOT });
    let blocks = cap_store::with_table(b.tid, |t| t.free_caveat_blocks()).unwrap() / (FAR + 1);
    let held: Vec<_> = (1..blocks as u64).map(|i| of(&b, i)).collect();
    if FAR != 0 {
        let sent = [of(&a, 1000), of(&a, 1001), of(&a, 1002)];
        let mut got = [azos_abi::cap::CAP_NULL; 3];
        let xs = sent.map(|h| CapXfer::new(h, false));
        cap_store::move_caps(a.tid, b.tid, &xs, true, &mut got).unwrap();
        assert_eq!(got.map(|h| h.slot() as usize / SLOTS), [0, 1, 1], "one block was left in the first chunk");
        assert_eq!(got.map(|h| warrant(&b, h).caveats), [1000, 1001, 1002].map(asked));
    }
    for (i, h) in held.iter().enumerate() {
        assert_eq!(warrant(&b, *h).caveats, asked(i as u64 + 1), "another capability's caveats");
    }
}

/// A reader of another Domain's table that ends meanwhile: the chunk it is in is freed when it has left, and it finds its slot free.
/// The same for a walk up a chain of warrants. Mutants `cap-chunk-no-read-section`, `cap-chunk-walk-no-section`,
/// `cap-chunk-no-grace`.
#[test]
fn chunk_waits_for_its_reader() {
    let _g = wguard();
    host_needs!(FAR > 0, "CONFIG_CAP_CHUNK_SLOTS=64");
    let ends = |tid: u32| {
        move || {
            let before = freed_for_tests().0;
            cap_store::reset(tid);
            assert_eq!(freed_for_tests(), (before, 1), "freed under its reader");
        }
    };
    let t = wtask(44);
    let last = *fill(&t, SLOTS + 1, 1).last().unwrap();
    let freed = freed_for_tests().0;
    between_loads::set(ends(t.tid));
    assert_eq!(cap_store::get(t.tid, ch(last), CapPerms::READ), Err(CapError::Stale));
    assert!(between_loads::ran());
    assert_eq!(freed_for_tests(), (freed + 1, 0));

    let (a, b, c) = (wtask(45), wtask(46), wtask(47));
    let top = root(&c, CapPerms::RW_DELEGATE, 3);
    fill(&a, SLOTS, 1);
    let mid = dup(&c, &a, top).unwrap();
    assert_eq!(mid.slot() as usize, SLOTS);
    let leaf = dup(&a, &b, mid).unwrap();
    crate::cap::forward_refused();
    between_loads::set_step(ends(a.tid));
    let _ = cap_store::get(b.tid, ch(leaf), CapPerms::READ);
    assert!(between_loads::ran_step());
    assert_eq!(freed_for_tests(), (freed + 2, 0));
    sweep_now();
}

/// Domains come and go at an index while another task reads it: an answer is the one of the Domain that was asked, and no word of a
/// freed chunk is ever one.
#[test]
fn late_readers_find_no_heir() {
    let _g = wguard();
    host_needs!(FAR > 0, "CONFIG_CAP_CHUNK_SLOTS=64");
    let slot = wtask(44).slot;
    let stop = std::sync::atomic::AtomicBool::new(false);
    // The Domain at the index now, and its handle.
    let seen = std::sync::Mutex::new(None::<(u32, CapHandle)>);
    std::thread::scope(|s| {
        for _ in 0..3 {
            s.spawn(|| {
                while !stop.load(Ordering::Relaxed) {
                    let Some((tid, h)) = *seen.lock().unwrap() else { continue };
                    for _ in 0..8 {
                        let r = cap_store::get(tid, ch(h), CapPerms::READ);
                        assert!(matches!(r, Ok(got) if got == tid) || r.is_err(), "{r:?} of task {tid}");
                    }
                }
            });
        }
        for _ in 0..300 {
            let t = Task { tid: WTID.fetch_add(1, Ordering::SeqCst), slot };
            shim_bind(t.tid, t.slot);
            fill(&t, SLOTS, 0);
            *seen.lock().unwrap() = Some((t.tid, root(&t, CapPerms::RW, t.tid)));
            std::thread::yield_now();
            cap_store::reset(t.tid);
            shim_kill(t.tid);
        }
        stop.store(true, Ordering::Relaxed);
    });
    assert!(void_is_empty_for_tests());
}

/// The index of the directory is a user's: it is masked before the pointer it selects is followed.
#[test]
fn directory_index_is_masked() {
    let src = include_str!("../../../../crates/core/caps/src/cap_chunk.rs");
    let body = src.split("fn chunk(&self, n: usize)").nth(1).and_then(|s| s.split("\n    }\n").next()).expect("the one reader of the directory");
    assert!(body.contains("azos_limits::nospec::get(&self.far, far)?.get()"));
    assert_eq!(src.matches(".load(Ordering::Acquire)").count() - src.matches("used.load(Ordering::Acquire)").count(), 1, "a second load of a link");
    assert_eq!(src.matches("self.far").count() - src.matches("self.far_made").count(), 3, "the directory is read here, grown and dropped");
}
