// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `azos_crypto::seeded_word`: a boot word drawn unseeded is replaced once, and readers of its copies never see
//! a half-done rewrite.

use azos_crypto::seeded_word::SeededWord;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

const OLD: u64 = 0x1111_2222_3333_4444;
const NEW: u64 = 0x5555_6666_7777_8888;

#[test]
fn unseeded_word_is_replaced_once() {
    let w = SeededWord::new(1);
    w.set(OLD, false);
    assert!(w.provisional());
    let mut seen = None;
    assert!(w.replace(NEW, |old, new| seen = Some((old, new))));
    assert_eq!(seen, Some((OLD, NEW)));
    assert_eq!(w.get(), NEW);
    assert!(!w.provisional());
    assert!(!w.replace(OLD, |_, _| panic!("a second replacement ran")));
    assert_eq!(w.get(), NEW);
}

#[test]
fn seeded_word_is_never_replaced() {
    let w = SeededWord::new(1);
    w.set(OLD, true);
    assert!(!w.provisional());
    assert!(!w.replace(NEW, |_, _| panic!("a seeded word was rewritten")));
    assert_eq!(w.get(), OLD);
}

#[test]
fn zero_keeps_the_word_open() {
    let w = SeededWord::new(1);
    w.set(OLD, false);
    assert!(!w.replace(0, |_, _| panic!("zero was installed")));
    assert!(w.provisional());
    assert_eq!(w.get(), OLD);
}

/// **Canary** (`seeded-word-canary-torn-read`): the rewrite pauses half way; a reader that does not wait sees copies
/// that disagree with the word.
#[test]
fn readers_never_see_torn_rewrites() {
    let w = Arc::new(SeededWord::new(1));
    w.set(OLD, false);
    let copies: Arc<Vec<AtomicU64>> = Arc::new((0..64).map(|_| AtomicU64::new(OLD)).collect());
    let done = Arc::new(AtomicBool::new(false));
    let (torn, reads) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let reader = {
        let (w, copies, done, torn, reads) = (w.clone(), copies.clone(), done.clone(), torn.clone(), reads.clone());
        std::thread::spawn(move || {
            while !done.load(Ordering::Acquire) {
                if w.read(|c| copies.iter().any(|s| s.load(Ordering::Relaxed) != c)) {
                    torn.fetch_add(1, Ordering::Relaxed);
                }
                reads.fetch_add(1, Ordering::Relaxed);
            }
        })
    };
    while reads.load(Ordering::Relaxed) == 0 {
        std::thread::yield_now();
    }
    assert!(w.replace(NEW, |old, new| {
        for (i, s) in copies.iter().enumerate() {
            if s.load(Ordering::Relaxed) == old {
                s.store(new, Ordering::Relaxed);
            }
            if i == copies.len() / 2 {
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    }));
    let after = reads.load(Ordering::Relaxed);
    while reads.load(Ordering::Relaxed) < after + 2 {
        std::thread::yield_now();
    }
    done.store(true, Ordering::Release);
    reader.join().unwrap();
    assert_eq!(torn.load(Ordering::Relaxed), 0, "a reader saw old copies under the new word");
    assert!(copies.iter().all(|s| s.load(Ordering::Relaxed) == NEW));
}
