// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Host tests for `domain::narrow` (`DOMAIN_NARROW`, Kconfig DOMAIN_CAP): a
//! parent lowers a child Domain's creation limits and frame page limit, one
//! way. The creation limits live in the child's `floor` word, so a new row (an
//! exec's `set_policy`) does not lift them and every Domain beneath the child
//! is held to them; the page limit is a cap on what a row's limit may be.
//!
//! **Canaries.** `narrow-widens-canary`: a widening is accepted, and
//! `a_widening_is_refused_and_changes_nothing` goes red.
//! `narrow-cap-not-inherited-canary`: a Domain created beneath a narrowed one
//! starts without its page limit, and
//! `the_page_limit_binds_each_domain_created_beneath` goes red.

use crate::domain::{self, Create, Key, Limits, Narrow, NarrowError};
use crate::domain_tests::serial;

const NONE_NARROWED: Narrow = Narrow { no_endpoints: false, no_ports: false, memobj_max_pages: 0, pages: 0 };

fn refused(k: Key, what: Create) -> bool {
    domain::refusal(k, what).is_some()
}

#[test]
fn a_narrowing_binds_the_child_its_next_exec_and_the_domains_beneath_it() {
    let _s = serial();
    let parent = domain::create().unwrap();
    let child = domain::create_child(parent).unwrap();
    assert!(!refused(child, Create::Port));
    let n = Narrow { no_ports: true, memobj_max_pages: 64, ..NONE_NARROWED };
    assert_eq!(domain::narrow(child, n), Ok(()));
    assert!(refused(child, Create::Port), "no ports");
    assert!(!refused(child, Create::Endpoint), "endpoints were not forbidden");
    assert!(refused(child, Create::MemObj(65)), "past the ceiling");
    assert!(!refused(child, Create::MemObj(64)), "the ceiling itself");
    // The child execs an image whose row grants everything: still narrowed.
    domain::set_policy(child, Limits::NONE, Limits::NONE);
    assert!(refused(child, Create::Port), "an exec's rows do not lift it");
    // A Domain beneath the child is held to it.
    let grandchild = domain::create_child(child).unwrap();
    assert!(refused(grandchild, Create::Port));
    assert!(refused(grandchild, Create::MemObj(65)));
    // A narrower ceiling replaces a wider one, a wider one is refused.
    assert_eq!(domain::narrow(child, Narrow { memobj_max_pages: 8, ..NONE_NARROWED }), Ok(()));
    assert!(refused(child, Create::MemObj(9)));
    // The sibling next to it is untouched.
    let sibling = domain::create_child(parent).unwrap();
    assert!(!refused(sibling, Create::Port));
    for k in [grandchild, sibling, child, parent] {
        domain::leave(k);
    }
}

#[test]
fn a_widening_is_refused_and_changes_nothing() {
    let _s = serial();
    let k = domain::create().unwrap();
    domain::set_limit(k, 100);
    assert_eq!(domain::narrow(k, Narrow { memobj_max_pages: 32, pages: 40, ..NONE_NARROWED }), Ok(()));
    assert_eq!(domain::base(k), 40);
    assert_eq!(
        domain::narrow(k, Narrow { memobj_max_pages: 64, ..NONE_NARROWED }),
        Err(NarrowError::Widen),
        "a ceiling above the one in force"
    );
    assert_eq!(
        domain::narrow(k, Narrow { no_ports: true, pages: 60, ..NONE_NARROWED }),
        Err(NarrowError::Widen),
        "a page limit above the one in force"
    );
    assert!(!refused(k, Create::Port), "a refused request narrows nothing at all");
    assert_eq!(domain::base(k), 40);
    assert!(refused(k, Create::MemObj(33)) && !refused(k, Create::MemObj(32)), "the ceiling is still 32");
    domain::leave(k);
}

#[test]
fn the_page_limit_survives_a_row_that_declares_a_higher_one() {
    let _s = serial();
    let k = domain::create().unwrap();
    // No limit at all: any limit narrows.
    assert_eq!(domain::narrow(k, Narrow { pages: 40, ..NONE_NARROWED }), Ok(()));
    assert_eq!(domain::used_limit(k).1, 40);
    // An exec declares its row's limit and ceiling: held to the cap.
    domain::set_limit(k, 100);
    domain::set_ceiling(k, 500);
    assert_eq!(domain::base(k), 40, "the row's limit is held to the cap");
    assert!(domain::ceiling(k) <= 40, "and so is what a request may grow it to");
    domain::set_limit(k, 10);
    assert_eq!(domain::base(k), 10, "a lower one is the row's");
    domain::set_limit(k, 0);
    assert_eq!(domain::base(k), 40, "no limit is the cap");
    // A row that declared a limit and no growth keeps declaring no growth.
    domain::set_limit(k, 3);
    domain::set_ceiling(k, 0);
    assert_eq!(domain::ceiling(k), 0, "the cap does not make a row that never grows grow");
    domain::leave(k);
}

#[test]
fn a_domain_that_ended_cannot_be_narrowed_and_its_slots_next_occupant_starts_free() {
    let _s = serial();
    let k = domain::create().unwrap();
    assert_eq!(domain::narrow(k, Narrow { no_ports: true, pages: 5, ..NONE_NARROWED }), Ok(()));
    domain::leave(k);
    assert_eq!(domain::narrow(k, NONE_NARROWED), Err(NarrowError::NoDomain));
    let next = domain::create().unwrap();
    assert_eq!(domain::index(next), domain::index(k));
    assert!(!refused(next, Create::Port), "a narrowing is the Domain's, not the slot's");
    domain::set_limit(next, 100);
    assert_eq!(domain::base(next), 100);
    domain::leave(next);
}

/// **The page limit binds each Domain created beneath.** A child narrowed to
/// 40 pages spawns a grandchild whose row declares 100: the grandchild is held
/// to 40 (its own, not a share of the child's), and so is the Domain beneath
/// it. A sibling of the child is untouched.
#[test]
fn the_page_limit_binds_each_domain_created_beneath() {
    let _s = serial();
    let parent = domain::create().unwrap();
    let child = domain::create_child(parent).unwrap();
    assert_eq!(domain::narrow(child, Narrow { pages: 40, ..NONE_NARROWED }), Ok(()));
    let grandchild = domain::create_child(child).unwrap();
    domain::set_limit(grandchild, 100);
    assert_eq!(domain::base(grandchild), 40, "the grandchild's row is held to the cap");
    let below = domain::create_child(grandchild).unwrap();
    domain::set_limit(below, 0);
    assert_eq!(domain::base(below), 40, "and so is every Domain beneath");
    let sibling = domain::create_child(parent).unwrap();
    domain::set_limit(sibling, 100);
    assert_eq!(domain::base(sibling), 100, "the sibling is not beneath it");
    for k in [below, grandchild, sibling, child, parent] {
        domain::leave(k);
    }
}

/// **A narrow between the declared limit and a grown one narrows.** A Domain
/// declared at 8 pages that grew to 12 is narrowed to 10: that lowers the limit
/// in force, so it is accepted, and 14 is a widening.
#[test]
fn a_narrow_below_a_grown_limit_is_a_narrow() {
    let _s = serial();
    let k = domain::create().unwrap();
    domain::set_limit(k, 8);
    domain::set_ceiling(k, 16);
    azos_mm::budget::set_growth_pool(4);
    assert!(matches!(domain::charge_request(k, 12, true), Some(Ok((azos_mm::budget::Granted::Grew(4), 12)))));
    assert_eq!(domain::used_limit(k).1, 12, "grown past its base");
    assert_eq!(domain::narrow(k, Narrow { pages: 14, ..NONE_NARROWED }), Err(NarrowError::Widen));
    assert_eq!(domain::narrow(k, Narrow { pages: 10, ..NONE_NARROWED }), Ok(()), "it lowers the limit in force");
    assert_eq!(domain::used_limit(k).1, 10);
    domain::discharge(k, 12);
    domain::leave(k);
    azos_mm::budget::set_growth_pool(0);
}
