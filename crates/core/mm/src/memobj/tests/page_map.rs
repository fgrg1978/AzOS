// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The page map against a plain model of it.

use super::*;
use super::super::page_map::{self as page_map_core, Spare};

const MARKS: [Mark; 6] = [Mark::Cow, Mark::Out, Mark::Transit, Mark::Dirty, Mark::Flushing, Mark::Scanning];

#[derive(Clone, Copy, Default)]
struct Page {
    frame: Option<usize>,
    marks: [bool; MARKS.len()],
    installs: u32,
}

/// The same answers from every method, page by page and over ranges.
fn agree(map: &PageMap, model: &[Page]) {
    for (i, p) in model.iter().enumerate() {
        assert_eq!((map.frame(i), map.has(Mark::Resident, i), map.installs(i)), (p.frame, p.frame.is_some(), p.installs), "page {i}");
        for (m, &on) in MARKS.iter().zip(&p.marks) {
            assert_eq!(map.has(*m, i), on, "page {i} {m:?}");
        }
    }
    assert_eq!(map.count(Mark::Resident) as usize, model.iter().filter(|p| p.frame.is_some()).count());
    assert_eq!(map.installing(), model.iter().any(|p| p.installs != 0));
    let n = model.len();
    for (k, m) in MARKS.iter().enumerate() {
        assert_eq!(map.count(*m) as usize, model.iter().filter(|p| p.marks[k]).count(), "{m:?}");
        for (from, to) in [(0, n), (n / 3, n / 2), (n / 2, n / 2), (n - 1, n), (0, 1)] {
            let of = &model[from..to];
            assert_eq!(map.any_in(*m, from, to), of.iter().any(|p| p.marks[k]), "{m:?} {from}..{to}");
            assert_eq!(map.all_in(*m, from, to), of.iter().all(|p| p.marks[k]), "{m:?} {from}..{to}");
        }
    }
}

/// Random steps over `n` pages.
fn steps(map: &mut PageMap, n: usize, rounds: usize) {
    let mut model = vec![Page::default(); n];
    let mut x = 0x9e37_79b9_7f4a_7c15u64;
    let mut draw = |below: usize| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        (x % below as u64) as usize
    };
    for round in 0..rounds {
        let i = draw(n);
        match draw(5) {
            0 => {
                let pa = (draw(1 << 20) + 1) << 16;
                assert!(map.set_frame(i, pa));
                model[i].frame = Some(pa);
            }
            1 => assert_eq!(map.take_frame(i), model[i].frame.take()),
            2 => {
                let (k, on) = (draw(MARKS.len()), draw(2) == 0);
                map.put(MARKS[k], i, on);
                model[i].marks[k] = on;
            }
            3 => {
                map.install_begin(i);
                model[i].installs += 1;
            }
            _ => {
                map.install_end(i);
                model[i].installs = model[i].installs.saturating_sub(1);
            }
        }
        if round % 97 == 0 {
            agree(map, &model);
        }
    }
    map.clear_all(Mark::Dirty);
    model.iter_mut().for_each(|p| p.marks[3] = false);
    agree(map, &model);
}

/// **Canary** `page-map-out-bit-lost-canary`: a page that leaves is not marked out.
#[test]
fn page_map_matches_its_model() {
    steps(&mut PageMap::new(RUN), RUN, 4000);
}

/// **Canary** `page-map-inline-only-canary`: there is no second run.
#[test]
fn large_map_matches_its_model() {
    let _g = setup();
    let pages = 5 * RUN + 7;
    steps(&mut PageMap::full(pages).expect("memory for the map"), pages, 4000);
}

/// A map cleared in place is the new map of its size: no frame, no place past the first run, as many levels.
#[test]
fn a_map_cleared_in_place_is_a_new_one() {
    let _g = setup();
    let pages = 70 * RUN;
    let mut map = PageMap::full(pages).expect("memory for the map");
    assert!(map.set_frame(65 * RUN, 1 << 16));
    let mut swapped = PageMap::new(0);
    core::mem::swap(&mut map, &mut swapped);
    map.clear_for(pages);
    let fresh = PageMap::new(pages);
    for i in [0, RUN, 64 * RUN, 65 * RUN, pages - 1] {
        assert_eq!((map.frame(i), map.missing(i)), (fresh.frame(i), fresh.missing(i)), "page {i}");
    }
    assert_eq!(swapped.frame(65 * RUN), Some(1 << 16), "the frames went with the swap");
}

/// A map of a GiB of pages holds what is put in it, and takes memory for that only.
#[test]
fn sparse_map_spans_a_gib() {
    let _g = setup();
    let pages = (1usize << 30) / azos_arch::PAGE_SIZE;
    let mut map = PageMap::new(pages);
    let put = [0, RUN - 1, RUN, 64 * RUN - 1, 64 * RUN, pages - 1];
    for (n, &i) in put.iter().enumerate() {
        if i >= RUN {
            let missing = map.missing(i);
            assert_eq!(missing == 0, put[..n].iter().any(|&p| p / RUN == i / RUN), "page {i}");
            assert!(missing == 0 || !map.link(i, &mut Spare::NONE), "a place made of nothing");
            assert!(missing == 0 || !map.set_frame(i, 1 << 16), "a frame with no place");
            assert!(map.link(i, &mut Spare::take(missing).expect("memory")));
            assert_eq!(map.missing(i), 0);
        }
        assert!(map.set_frame(i, (i + 1) << 16));
    }
    let mut seen = Vec::new();
    map.each_frame(&mut |g| seen.push((g.pa >> 16) - 1));
    assert_eq!(seen, put, "every frame once, in order");
    assert!(!map.link(pages * 64, &mut Spare::take(1).expect("memory")), "a page past the map");
}

/// The payers of a large file change a few runs a hold, and every one of them in the end, the holes passed over.
/// Mutants `cache-sweep-in-one-hold`, `cache-sweep-first-runs-only`.
#[test]
fn payers_change_in_steps() {
    let _g = setup();
    let pages = 70 * RUN;
    let runs = [0, 1, 2, 5, 9, 63, 64, 66, 69];
    let mut map = PageMap::new(pages);
    for i in runs.map(|k| k * RUN + k % 7) {
        assert!(map.link(i, &mut Spare::take(map.missing(i)).expect("memory")));
        map.set_payer(i, 7);
    }
    let (mut from, mut holds) = (Some(0), Vec::new());
    while let Some(k) = from {
        let mut looked = 0;
        from = map.repay(k, |row| {
            looked += 1;
            if row == 7 { 8 } else { row }
        });
        holds.push(looked / RUN);
    }
    assert_eq!(holds, [page_map_core::REPAY_RUNS, page_map_core::REPAY_RUNS, 1], "runs looked at in each hold");
    assert!(runs.iter().all(|&k| map.payer(k * RUN + k % 7) == 8), "every payer");
}

/// The walks over marked pages, and a cut, against the pages themselves.
#[test]
fn walks_and_cuts_agree() {
    let _g = setup();
    let pages = 70 * RUN;
    let put = [0, 5, RUN + 1, 3 * RUN, 3 * RUN + 9, 66 * RUN, pages - 1];
    let whole = || {
        let mut map = PageMap::new(pages);
        for &i in &put {
            assert!(map.link(i, &mut Spare::take(map.missing(i)).expect("memory")));
            map.set_frame(i, (i + 1) << 16);
            map.put(Mark::Dirty, i, true);
        }
        map
    };
    let walk = |map: &PageMap| {
        let (mut seen, mut from) = (Vec::new(), 0);
        while let Some(i) = map.next(Mark::Dirty, from) {
            seen.push(i);
            from = i + 1;
        }
        seen
    };
    let map = whole();
    assert_eq!(walk(&map), put);
    assert_eq!((map.last(Mark::Dirty), map.next(Mark::Out, 0), map.last(Mark::Out)), (Some(pages - 1), None, None));
    for from in [0, 1, RUN, 3 * RUN + 4, 66 * RUN, pages - 1] {
        let (mut map, mut tail) = (whole(), page_map_core::Tail::room().expect("memory"));
        map.cut(from, &mut tail);
        let end = (from / RUN + 1) * RUN;
        let (kept, gone): (Vec<usize>, Vec<usize>) = put.iter().partition(|&&i| i < end);
        assert_eq!((walk(&map), map.count(Mark::Dirty) as usize), (kept.clone(), kept.len()), "cut at {from}");
        let mut seen = Vec::new();
        tail.each_frame(&mut |g| seen.push((g.pa >> 16) - 1));
        assert_eq!(seen, gone, "cut at {from}");
    }
}

/// A create that finds no memory for a node, or for a frame once the map is whole, gives everything back.
#[test]
fn failed_node_gives_everything_back() {
    let _g = setup();
    let _h = Hooks::install();
    azos_sched::shim_set_current(A, 0x1000);
    let pages = azos_mm::SHIM_PAGES + 1;
    for spares in [0, 1, usize::MAX] {
        page_map_core::SPARES.store(spares, Ordering::SeqCst);
        let r = memobj_create_spec(A, pages, &MemSpec::anon(MemPerms::ReadWrite));
        page_map_core::SPARES.store(usize::MAX, Ordering::SeqCst);
        assert_eq!(r, Err(MemObjError::NoMem), "{spares} spares");
        assert_eq!((azos_sched::shim_charged(A), azos_mm::shim_pages_in_use()), (0, 0), "{spares} spares");
    }
    assert!(memobj_create_ref(A, 1, MemPerms::ReadWrite).is_some(), "the table slot was not consumed");
}

/// The Domain pays the page map: a budget one byte short of it refuses, one that holds it goes on to the frames.
#[test]
fn page_map_is_the_domains() {
    use crate::cap_store::kmem_fake;
    let _g = setup();
    let _h = Hooks::install();
    kmem_fake::install();
    let ka = cap_store::domain_key_of(A);
    kmem_fake::forget(ka);
    azos_sched::shim_set_current(A, 0x1000);
    let pages = azos_mm::SHIM_PAGES + 1;
    assert!(meta_bytes(pages) > meta_bytes(RUN), "a second run costs nothing");
    for (limit, answer) in [(meta_bytes(pages) - 1, MemObjError::Quota), (meta_bytes(pages), MemObjError::NoMem)] {
        kmem_fake::set_limit(ka, limit);
        assert_eq!(memobj_create_spec(A, pages, &MemSpec::anon(MemPerms::ReadWrite)), Err(answer));
        assert_eq!(kmem_fake::total(ka), 0);
    }
    kmem_fake::forget(ka);
}

#[test]
fn runs_cover_the_range_once() {
    for (from, to) in [(0, 0), (5, 5), (9, 3), (0, 64), (63, 65), (1, 200), (64, 128), (130, 131)] {
        let pages: Vec<usize> = runs(from, to).flat_map(|(k, m)| (0..RUN).filter(move |b| m >> b & 1 != 0).map(move |b| k * RUN + b)).collect();
        assert_eq!(pages, (from..to).collect::<Vec<_>>());
    }
}
