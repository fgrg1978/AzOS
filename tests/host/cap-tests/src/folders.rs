// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The pool of minted folders: what a change of names waits for, what waits for it, and how it grows.

use std::sync::atomic::{AtomicBool, AtomicU32, Ordering::SeqCst};
use std::time::Duration;

use crate::file_cap::{count_for_tests, hold_names, volume_gone, mint_tree, pin, reset_for_tests, tree_delta, wait, with_root, Found, Pin, Refused, MINT_SLOTS};

fn alone() -> std::sync::MutexGuard<'static, ()> {
    let g = crate::cap_store_tests::guard();
    reset_for_tests();
    g
}

fn path(r: u32) -> Option<String> {
    with_root(r, |p| String::from_utf8_lossy(p).into_owned())
}

/// A folder with one handle on it.
fn handle(p: &str) -> u32 {
    let (r, held) = mint_tree(p.as_bytes(), 0).unwrap_or_else(|e| panic!("{p}: {e:?}"));
    tree_delta(r, 1);
    drop(held);
    r
}

fn here(r: u32) -> Pin {
    match pin(r) {
        Found::Here(p) => p,
        _ => panic!("not here"),
    }
}

/// **A rename waits for the calls beneath the folder, and they never see half of it.** While a call holds the folder the names are
/// closed: nobody new gets in, there or at the new name, and the rename has not reached the file system. When it ends, the rename
/// goes on, and the next call has the new path.
///
/// **Canary.** `folder-change-unwaited-canary`: the file system is asked with the call still there.
#[test]
fn rename_waits_for_calls() {
    let _g = alone();
    host_needs!(MINT_SLOTS != 0, "CONFIG_FS_SUBDIR_CAPS=y");
    let (a, inner) = (handle("/v/a"), handle("/v/a/in"));
    let call = here(inner);
    let asked = AtomicBool::new(false);
    std::thread::scope(|s| {
        let t = s.spawn(|| {
            let folders = hold_names(b"/v/a", b"/v/b", None).expect("nobody else renames");
            asked.store(true, SeqCst);
            folders.renamed(false);
        });
        while !matches!(pin(a), Found::Moving(_)) {
            std::thread::yield_now();
        }
        std::thread::sleep(Duration::from_millis(20));
        assert!(!asked.load(SeqCst), "the file system was asked under a call");
        assert_eq!(call.with_path(|p| p.to_vec()).as_deref(), Some(&b"/v/a/in"[..]));
        for closed in ["/v/a/new", "/v/b", "/v/b/x"] {
            assert!(matches!(mint_tree(closed.as_bytes(), 0), Err(Refused::Moving(_))), "{closed}");
        }
        assert!(mint_tree(b"/v/ab", 0).is_ok(), "a name beside it is open");
        drop(call);
        t.join().unwrap();
    });
    assert_eq!((path(a).as_deref(), path(inner).as_deref()), (Some("/v/b"), Some("/v/b/in")));
    drop(here(a));
}

/// **Two changes that meet go one after the other, and one tells the other to let go**: the second has to give up its own folder,
/// which the first may be waiting for. Changes that do not meet go at once.
#[test]
fn changes_that_meet_take_turns() {
    let _g = alone();
    host_needs!(MINT_SLOTS != 0, "CONFIG_FS_SUBDIR_CAPS=y");
    let inner = handle("/v/a/in");
    let first = hold_names(b"/v/a", b"/v/b", None).unwrap();
    for (from, to) in [("/v/a/in/x", "/v/a/in/y"), ("/v", ""), ("/v/c", "/v/b/z"), ("/v/a", "")] {
        assert!(matches!(hold_names(from.as_bytes(), to.as_bytes(), None), Err(Refused::Moving(_))), "{from} {to}");
    }
    assert!(matches!(hold_names(b"/v/A/x", b"/v/q", Some(2)), Err(Refused::Moving(_))), "where case is one name");
    drop(hold_names(b"/v/A", b"/v/B", None).expect("another name here"));
    first.renamed(false);
    hold_names(b"/v/b/in", b"/v/b/on", None).expect("after it").renamed(false);
    assert_eq!(path(inner).as_deref(), Some("/v/b/on"));
}

/// Renames of the parent, of the folder and calls beneath it from several threads: no thread stops for good, and the folder is
/// where the last rename of each left it.
#[test]
fn storm_of_renames_ends() {
    let _g = alone();
    host_needs!(MINT_SLOTS != 0, "CONFIG_FS_SUBDIR_CAPS=y");
    let (outer, inner) = (handle("/v/p0"), handle("/v/p0/c0"));
    let turns = AtomicU32::new(0);
    let shift = |r: u32, stem: &str, under: Option<u32>| {
        for n in 0..200u32 {
            loop {
                let own = under.map(pin);
                let held = match own {
                    Some(Found::Moving(seen)) => {
                        wait(seen);
                        continue;
                    }
                    Some(Found::Gone) => panic!("gone"),
                    Some(Found::Here(p)) => Some(p),
                    None => None,
                };
                let from = path(r).unwrap();
                let to = format!("{}/{stem}{n}", &from[..from.rfind('/').unwrap()]);
                match hold_names(from.as_bytes(), to.as_bytes(), None) {
                    Ok(folders) => {
                        folders.renamed(false);
                        drop(held);
                        break;
                    }
                    Err(Refused::Moving(seen)) => {
                        drop(held);
                        wait(seen);
                    }
                    Err(e) => panic!("{e:?}"),
                }
            }
        }
    };
    std::thread::scope(|s| {
        s.spawn(|| shift(outer, "p", None));
        s.spawn(|| shift(inner, "c", Some(outer)));
        for _ in 0..2 {
            s.spawn(|| {
                while turns.fetch_add(1, SeqCst) < 4000 {
                    match pin(inner) {
                        Found::Here(p) => {
                            let once = p.with_path(|p| p.to_vec());
                            assert_eq!(p.with_path(|p| p.to_vec()), once, "it moved under a call");
                        }
                        Found::Moving(seen) => wait(seen),
                        Found::Gone => panic!("gone"),
                    }
                }
            });
        }
    });
    assert_eq!(path(inner).as_deref(), Some("/v/p199/c199"));
    assert_eq!(count_for_tests(), (2, 0));
}

/// **As many folders as the pool says, all of them moved by one rename**, and every entry back when the handles are gone. One more
/// is refused, and one too long for a path ends instead.
#[test]
fn pool_grows_moves_and_empties() {
    let _g = alone();
    let all: Vec<u32> = (0..MINT_SLOTS).map(|i| handle(&format!("/v/d/{i}"))).collect();
    assert_eq!(count_for_tests(), (MINT_SLOTS, 0));
    assert_eq!(mint_tree(b"/v/one/more", 0).err(), Some(Refused::Full));
    host_needs!(MINT_SLOTS != 0, "CONFIG_FS_SUBDIR_CAPS=y");
    hold_names(b"/v/d", b"/v/elsewhere", None).unwrap().renamed(false);
    assert!(all.iter().enumerate().all(|(i, &r)| path(r) == Some(format!("/v/elsewhere/{i}"))));
    let long = format!("/v/{}", "n".repeat(azos_common::path::MAX_PATH - 4));
    hold_names(b"/v/elsewhere", long.as_bytes(), None).unwrap().renamed(false);
    assert!(all.iter().all(|&r| path(r).is_none()) && matches!(pin(all[0]), Found::Gone));
    all.iter().for_each(|&r| tree_delta(r, -1));
    assert_eq!(count_for_tests(), (0, 0));
    assert_eq!(path(handle("/v/again")).as_deref(), Some("/v/again"));
}

/// An entry outlives its last handle while a call is beneath it, and not longer.
#[test]
fn call_keeps_the_entry() {
    let _g = alone();
    host_needs!(MINT_SLOTS != 0, "CONFIG_FS_SUBDIR_CAPS=y");
    let r = handle("/v/a");
    let call = here(r);
    tree_delta(r, -1);
    assert_eq!((count_for_tests(), call.with_path(|p| p.len())), ((1, 1), Some(4)));
    drop(call);
    assert_eq!(count_for_tests(), (0, 0));
}

/// **At power-off a volume goes in a bounded time**: with every place for a change taken elsewhere, and with a call that never ends
/// beneath one of its folders. Its handles end all the same, and those of the other volumes stay.
#[test]
fn volume_goes_in_time() {
    let _g = alone();
    host_needs!(MINT_SLOTS != 0, "CONFIG_FS_SUBDIR_CAPS=y");
    static TICKS: AtomicU32 = AtomicU32::new(0);
    fn clock() -> u64 { u64::from(TICKS.fetch_add(1, SeqCst)) * 1_000_000 }
    crate::cap::set_clock(clock);
    let (stick, kept) = (handle("/usb/d"), handle("/v/d"));
    let mut others = Vec::new();
    while let Ok(change) = hold_names(format!("/v/x{}", others.len()).as_bytes(), b"", None) {
        others.push(change);
    }
    volume_gone(b"/usb", true);
    assert!(matches!(pin(stick), Found::Gone));
    assert!(TICKS.load(SeqCst) < 10, "it waited for a place");
    drop(others);

    let stuck = handle("/usb/e");
    let call = here(stuck);
    volume_gone(b"/usb", true);
    assert!(matches!(pin(stuck), Found::Gone));
    drop(call);
    assert!(matches!(pin(kept), Found::Here(_)));
}

/// **An unplug waits for every call beneath the volume**, however long: one that went on later would be in the folder of the same name
/// of the next stick.
///
/// **Canary (mutant `unplug-waits-as-power-off`).** It is over while the call is still there.
#[test]
fn unplug_waits_for_its_calls() {
    let _g = alone();
    host_needs!(MINT_SLOTS != 0, "CONFIG_FS_SUBDIR_CAPS=y");
    static NOW: AtomicU32 = AtomicU32::new(0);
    fn clock() -> u64 { u64::from(NOW.fetch_add(1, SeqCst)) * 1_000_000_000 }
    crate::cap::set_clock(clock);
    let stick = handle("/usb/d");
    let call = here(stick);
    let over = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|s| {
        s.spawn(|| {
            volume_gone(b"/usb", false);
            over.store(true, SeqCst);
        });
        while !matches!(pin(stick), Found::Moving(_)) {
            std::thread::yield_now();
        }
        for _ in 0..100 {
            std::thread::yield_now();
        }
        assert!(!over.load(SeqCst), "it did not wait");
        drop(call);
    });
    assert!(matches!(pin(stick), Found::Gone));
}
