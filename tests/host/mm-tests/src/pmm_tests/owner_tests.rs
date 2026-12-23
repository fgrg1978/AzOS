// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Kconfig `PMM_PAGE_OWNER`: the allocating site and Domain, named by a refused free; a free frame keeps its last owner.
#![cfg(feature = "page-owner")]

use core::panic::Location;
use core::sync::atomic::{AtomicU32, Ordering};

use super::{init, panic_of, refused, serial, PAGE_SIZE};
use crate::frame::F_PINNED;
use crate::{addr::PhysAddr, page_owner::{self, Owner}, pmm};

static DOMAIN: AtomicU32 = AtomicU32::new(0);

fn domain() -> u32 { DOMAIN.load(Ordering::Relaxed) }

fn as_domain(d: u32) {
    DOMAIN.store(d, Ordering::Relaxed);
    page_owner::set_owner_hook(domain);
}

#[track_caller]
fn alloc_here() -> (PhysAddr, &'static Location<'static>) {
    (pmm::alloc_page().unwrap(), Location::caller())
}

#[test]
fn refused_free_names_its_owner() {
    let _g = serial();
    init(4);
    as_domain(0x42);
    let (p, at) = alloc_here();
    let owner = Owner { site: page_owner::site_id(at), domain: 0x42, live: true };
    assert_eq!(pmm::frame_owner(p.as_usize()), Some(owner));

    assert!(pmm::set_frame_modifier(p.as_usize(), F_PINNED, true));
    let bad = pmm::bad_frees().0;
    let msg = panic_of(|| pmm::free_page(p));
    assert_eq!(pmm::bad_frees(), (bad + 1, p.as_usize()));
    assert_eq!(pmm::frame_owner(p.as_usize()), Some(owner), "a refused free keeps the owner");
    if let Some(m) = msg {
        assert!(m.contains(&format!("{}:{}", at.file(), at.line())) && m.contains("domain 0x42"), "{m}");
    }
    assert_eq!(
        pmm::bad_free_record(7, 2, u64::MAX, Some(owner)),
        (0x42, [7, u64::from(owner.site) << 32 | 2, u64::MAX]),
    );
    let last = Owner { live: false, ..owner };
    assert_eq!(
        pmm::bad_free_record(7, 2, u64::MAX, Some(last)),
        (0x42, [7, u64::from(owner.site) << 32 | pmm::LAST_OWNER | 2, u64::MAX]),
    );
    assert_eq!(pmm::bad_free_record(1, 0, u64::MAX, None), (0, [1, 0, u64::MAX]));
    assert!(pmm::set_frame_modifier(p.as_usize(), F_PINNED, false));
    pmm::free_page(p);
}

#[test]
fn free_keeps_last_owner() {
    let _g = serial();
    init(4);
    as_domain(9);
    let (p, at) = alloc_here();
    let owner = Owner { site: page_owner::site_id(at), domain: 9, live: true };
    pmm::free_page(p);
    let last = Owner { live: false, ..owner };
    assert_eq!(pmm::frame_owner(p.as_usize()), Some(last));
    let msg = panic_of(|| pmm::free_page(p));
    if let Some(m) = msg {
        assert!(m.contains("last allocated at") && m.contains("domain 0x9"), "{m}");
    }
    assert_eq!(pmm::frame_owner(p.as_usize()), Some(last), "a refused free leaves it");
    as_domain(5);
    let run = pmm::alloc_contiguous(3).unwrap();
    for i in 0..3 {
        let o = pmm::frame_owner(run.as_usize() + i * PAGE_SIZE).unwrap();
        assert!(o.live && o.domain == 5, "frame {i}");
    }
    pmm::free_run(run, 3);
    for i in 0..3 {
        let o = pmm::frame_owner(run.as_usize() + i * PAGE_SIZE).unwrap();
        assert!(!o.live && o.domain == 5, "frame {i}");
    }
}

#[test]
fn sites_resolve_and_differ() {
    let _g = serial();
    init(4);
    as_domain(1);
    let (a, la) = alloc_here();
    let (b, lb) = alloc_here();
    let (sa, sb) = (pmm::frame_owner(a.as_usize()).unwrap().site, pmm::frame_owner(b.as_usize()).unwrap().site);
    assert_ne!(sa, sb);
    assert_eq!(page_owner::resolve(sa).map(|l| (l.file(), l.line())), Some((la.file(), la.line())));
    assert_eq!(page_owner::resolve(sb).map(|l| l.line()), Some(lb.line()));
    pmm::free_page(a);
    pmm::free_page(b);
}
