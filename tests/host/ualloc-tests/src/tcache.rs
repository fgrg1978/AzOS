// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The per-thread cache in front of the heap: the lock-free path keeps every check of the locked one.

use super::{all_eq, fill, is, poke};
use crate::model::*;
use azos_ualloc::engine::{Config, Fault, Stats, HDR};
use azos_ualloc::tcache::{Shared, TCache, CACHE_SLOT_MAX};
use std::cell::RefCell;
use std::sync::Mutex;

const CEILING: usize = 16 * 1024;

struct One(RefCell<H>);

impl Shared<Model, 64, 16> for One {
    fn locked<R>(&self, f: impl FnOnce(&mut H) -> R) -> R {
        f(&mut self.0.borrow_mut())
    }
}

fn one(cfg: Config) -> One {
    One(RefCell::new(heap(cfg, Some(7))))
}

fn stats(o: &One) -> Stats {
    o.0.borrow().stats()
}

fn poisoned() -> Config {
    Config { poison: true, ..plain() }
}

#[test]
fn cache_roundtrip_sizes() {
    for cfg in [plain(), hardened()] {
        let o = one(cfg);
        let mut tc = TCache::new(CEILING);
        for round in 0..3 {
            let mut live = vec![];
            for size in (0..=CACHE_SLOT_MAX - HDR).step_by(13).chain([2000, 40000]) {
                let p = tc.alloc(&o, size, 8);
                assert!(!p.is_null(), "size {size}");
                assert_eq!(p as usize % HDR, 0);
                fill(p, size, (size % 251) as u8 ^ round);
                live.push((p, size));
            }
            for &(p, size) in &live {
                assert!(all_eq(p, size, (size % 251) as u8 ^ round), "size {size} was overwritten");
            }
            for (p, size) in live {
                tc.free(&o, p, Some(size));
            }
        }
        tc.flush(&o);
        assert_eq!(tc.held(), 0);
        assert_eq!(stats(&o).allocs, stats(&o).frees);
    }
}

#[test]
fn cache_double_free_faults() {
    let o = one(plain());
    let (mut a, mut b) = (TCache::new(CEILING), TCache::new(CEILING));
    let p = a.alloc(&o, 40, 8);
    let before = a.held();
    a.free(&o, p, Some(40));
    assert_eq!(a.held(), before + 64, "the first free is served by the cache");
    assert!(is(fault_of(|| a.free(&o, p, Some(40))), Fault::DoubleFree));
    let q = b.alloc(&o, 40, 8);
    b.free(&o, q, Some(40));
    assert!(is(fault_of(|| a.free(&o, q, Some(40))), Fault::DoubleFree), "a free from another thread's cache");
}

#[test]
fn cache_header_fault() {
    let o = one(plain());
    let mut tc = TCache::new(CEILING);
    let a = tc.alloc(&o, 8, 8) as usize;
    let next = a - 32;
    poke(next - HDR + 3, 0x5a);
    assert!(is(fault_of(|| tc.alloc(&o, 8, 8)), Fault::HeaderCorrupt));
}

#[test]
fn cache_poison_fault() {
    let o = one(poisoned());
    let mut tc = TCache::new(CEILING);
    let a = tc.alloc(&o, 8, 8) as usize;
    poke(a - 32 + 8, 0x77);
    assert!(is(fault_of(|| tc.alloc(&o, 8, 8)), Fault::UseAfterFree));
}

#[test]
fn cache_stale_write_faults() {
    let o = one(poisoned());
    let mut tc = TCache::new(CEILING);
    let p = tc.alloc(&o, 100, 8);
    let before = tc.held();
    tc.free(&o, p, Some(100));
    assert_eq!(tc.held(), before + 128);
    poke(p as usize + 24, 0x11);
    assert!(is(fault_of(|| tc.flush(&o)), Fault::UseAfterFree));
}

#[test]
fn cache_free_size_checked() {
    let o = one(plain());
    let mut tc = TCache::new(CEILING);
    let p = tc.alloc(&o, 40, 8);
    assert!(is(fault_of(|| tc.free(&o, p, Some(41))), Fault::SizeMismatch));
}

#[test]
fn cache_exit_returns_chunks() {
    let o = one(plain());
    let mut tc = TCache::new(CEILING);
    let live: Vec<_> = (0..20).map(|_| tc.alloc(&o, 24, 8)).collect();
    for &p in &live[..12] {
        tc.free(&o, p, Some(24));
    }
    assert!(tc.held() > 0);
    tc.flush(&o);
    assert_eq!(tc.held(), 0);
    let s = stats(&o);
    assert_eq!(s.allocs - s.frees, 8, "only the chunks still in use are out");
    let got: Vec<*mut u8> = (0..16).map(|_| o.0.borrow_mut().alloc(24, 8)).collect();
    assert!(live[..12].iter().all(|p| got.contains(p)), "returned chunks are served again before fresh ones");
}

#[test]
fn quarantine_delays_cache_reuse() {
    let o = one(Config { quarantine_bytes: 4096, ..plain() });
    let mut tc = TCache::new(CEILING);
    let p = tc.alloc(&o, 40, 8);
    tc.free(&o, p, Some(40));
    tc.flush(&o);
    assert!(stats(&o).quarantined >= 1, "a flushed free passes the quarantine");
    let mut tc = TCache::new(CEILING);
    for _ in 0..12 {
        assert_ne!(tc.alloc(&o, 40, 8), p, "reuse before the quarantine let it go");
    }
}

#[test]
fn cache_off_uses_the_lock() {
    let o = one(plain());
    let mut tc = TCache::new(0);
    let p = tc.alloc(&o, 40, 8);
    assert_eq!(stats(&o).allocs, 1);
    tc.free(&o, p, Some(40));
    assert_eq!((tc.held(), stats(&o).frees), (0, 1));
}

#[test]
fn cache_ceiling_holds() {
    let ceiling = 4096;
    let o = one(plain());
    let mut tc = TCache::new(ceiling);
    let mut live = vec![];
    for _ in 0..200 {
        live.push(tc.alloc(&o, 100, 8));
        assert!(tc.held() <= ceiling);
    }
    for p in live {
        tc.free(&o, p, Some(100));
        assert!(tc.held() <= ceiling);
    }
    assert!(tc.held() > 0);
}

#[test]
fn cache_learns_blocks() {
    let o = one(plain());
    let mut tc = TCache::new(CEILING);
    let _ = tc.alloc(&o, 8, 8);
    let q = o.0.borrow_mut().alloc(8, 8);
    let before = tc.held();
    tc.free(&o, q, Some(8));
    assert_eq!(tc.held(), before + 32, "a chunk of a known block");
    let x = o.0.borrow_mut().alloc(40, 8);
    let y = o.0.borrow_mut().alloc(40, 8);
    let before = tc.held();
    tc.free(&o, x, Some(40));
    assert_eq!(tc.held(), before, "an unknown block takes the lock once");
    tc.free(&o, y, Some(40));
    assert_eq!(tc.held(), before + 64, "and is known after it");
}

#[test]
fn cache_bypass_is_the_lock() {
    let o = one(plain());
    let mut tc = TCache::new(CEILING);
    let big = tc.alloc(&o, CACHE_SLOT_MAX, 8);
    let aligned = tc.alloc(&o, 8, 64);
    assert_eq!(aligned as usize % 64, 0);
    assert_eq!(tc.held(), 0);
    tc.free(&o, big, Some(CACHE_SLOT_MAX));
    tc.free(&o, aligned, Some(8));
    assert_eq!(stats(&o).allocs, stats(&o).frees);
}

struct Locked(Mutex<H>);

impl Shared<Model, 64, 16> for Locked {
    fn locked<R>(&self, f: impl FnOnce(&mut H) -> R) -> R {
        f(&mut self.0.lock().unwrap())
    }
}

#[test]
fn cache_threads_share_heap() {
    let shared = Locked(Mutex::new(heap(plain(), Some(3))));
    std::thread::scope(|s| {
        for id in 0..4u8 {
            let shared = &shared;
            s.spawn(move || {
                let mut tc = TCache::new(CEILING);
                for round in 0..300usize {
                    let mut live = vec![];
                    for k in 0..40usize {
                        let size = 8 + (k * 17 + round) % 200;
                        let p = tc.alloc(shared, size, 8);
                        assert!(!p.is_null());
                        fill(p, size, id + 1);
                        live.push((p, size));
                    }
                    for (p, size) in live {
                        assert!(all_eq(p, size, id + 1), "a chunk was handed to two threads");
                        tc.free(shared, p, Some(size));
                    }
                }
                tc.flush(shared);
                assert_eq!(tc.held(), 0);
            });
        }
    });
    let s = shared.0.lock().unwrap().stats();
    assert_eq!(s.allocs, s.frees);
}
