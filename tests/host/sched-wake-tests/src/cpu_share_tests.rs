// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Which CPU share a Domain runs in: its own, its parent's or none, and when the slot is free again.

use crate::domain::{self, cpu_share, create, create_child, leave, narrow_share, set_cpu_weight, share_of, Key};
use std::sync::MutexGuard;

/// The share table is one, and so is the Domain table under it: a test that fills them must be alone with both.
fn alone() -> MutexGuard<'static, ()> {
    super::domain_tests::serial()
}

#[test]
fn children_share_their_parent() {
    host_needs!(cpu_share::SLOTS != 0, "CONFIG_SCHED_DOMAIN_SHARE=y");
    let _g = alone();
    let top = create().unwrap();
    assert_eq!(share_of(top), None);
    assert!(set_cpu_weight(top, 250));
    let slot = share_of(top).expect("a declared share has a slot");
    assert_eq!(cpu_share::weigh(slot).0, 2560);
    let kid = create_child(top).unwrap();
    assert_eq!(share_of(kid), Some(slot));
    let own = create_child(top).unwrap();
    assert!(set_cpu_weight(own, 50));
    let other = share_of(own).unwrap();
    assert_ne!(other, slot, "a child that declares a weight leaves its parent's share");
    assert!(set_cpu_weight(own, 0));
    assert_eq!(share_of(own), Some(slot), "the next image declares none");
    assert_eq!(cpu_share::holders(other), 0);
    assert_eq!(cpu_share::holders(slot), 3);
    // The share outlives the Domain that declared it while one beneath it runs.
    assert!(leave(top));
    assert_eq!(share_of(kid), Some(slot));
    assert!(leave(kid) && leave(own));
    assert_eq!(cpu_share::holders(slot), 0);
}

#[test]
fn full_share_table_refuses() {
    host_needs!(cpu_share::SLOTS != 0, "CONFIG_SCHED_DOMAIN_SHARE=y");
    let _g = alone();
    let all: Vec<_> = (0..cpu_share::SLOTS).map(|_| create().unwrap()).collect();
    for &d in &all {
        assert!(set_cpu_weight(d, 100));
    }
    let late = create().unwrap();
    assert!(!set_cpu_weight(late, 100));
    assert_eq!(share_of(late), None);
    let slot = share_of(all[0]).unwrap();
    let holder = cpu_share::weigh(slot).1;
    assert!(leave(all[0]));
    assert!(set_cpu_weight(late, 100));
    assert_eq!(share_of(late), Some(slot));
    assert_ne!(cpu_share::weigh(slot).1, holder, "the numbers a CPU kept for the last holder would be the new one's");
    for &d in all[1..].iter().chain([&late]) {
        assert!(leave(d));
    }
    assert!(cpu_share::none_held());
}

#[test]
fn no_domain_has_no_share() {
    host_needs!(cpu_share::SLOTS != 0, "CONFIG_SCHED_DOMAIN_SHARE=y");
    let _g = alone();
    let d = create().unwrap();
    assert!(set_cpu_weight(d, 100));
    assert_eq!(share_of(domain::NONE), None);
    assert!(leave(d));
    assert!(!set_cpu_weight(d, 100), "a dead Domain takes no slot");
}

#[test]
fn ceiling_goes_with_the_share() {
    host_needs!(cpu_share::SLOTS != 0, "CONFIG_SCHED_DOMAIN_SHARE=y");
    let _g = alone();
    let top = create().unwrap();
    assert!(!domain::set_cpu_max(top, 25_000, 100_000), "a ceiling needs a share of its own");
    assert!(set_cpu_weight(top, 100) && domain::set_cpu_max(top, 25_000, 100_000));
    let kid = create_child(top).unwrap();
    assert!(domain::cpu_capped(kid), "a child runs under its parent's ceiling");
    let own = create_child(top).unwrap();
    assert!(set_cpu_weight(own, 100));
    assert!(!domain::cpu_capped(own), "a row of its own has the ceiling it declares");
    assert!(leave(top) && domain::cpu_capped(kid));
    let slot = share_of(kid).unwrap();
    assert!(leave(kid) && leave(own));
    assert!(!cpu_share::any_capped() && !cpu_share::pool(slot).capped(), "the slot's next holder starts with none");
}

/// `(weight, budget over period in percent)` of the share `d` runs in, 0 percent for no ceiling.
fn runs_in(d: Key) -> Option<(u32, u64)> {
    share_of(d).map(|s| {
        let (budget, period) = cpu_share::pool(s).rate();
        (cpu_share::weight_of(s), if budget == 0 { 0 } else { (budget * 100).div_ceil(period) })
    })
}

/// A change of program never gives a Domain more CPU than it had. Mutants `exec-sheds-ceiling`, `exec-raises-weight`,
/// `exec-raises-ceiling`.
#[test]
fn exec_never_gains_cpu() {
    host_needs!(cpu_share::SLOTS != 0, "CONFIG_SCHED_DOMAIN_SHARE=y");
    let _g = alone();
    let d = create().unwrap();
    assert!(set_cpu_weight(d, 100) && domain::set_cpu_max(d, 10_000, 100_000));
    let slot = share_of(d);
    for (weight, max_us, period_us) in [(0, 0, 0), (100, 0, 0), (5_000, 0, 0), (0, 50_000, 100_000), (400, 20_000, 100_000)] {
        assert!(narrow_share(d, weight, max_us, period_us));
        assert_eq!(runs_in(d), Some((100, 10)), "a row of {weight}, {max_us}/{period_us}");
    }
    assert!(narrow_share(d, 40, 5_000, 100_000));
    assert_eq!(runs_in(d), Some((40, 5)), "a row that asks for less gets less");
    assert!(narrow_share(d, 100, 10_000, 100_000));
    assert_eq!(runs_in(d), Some((40, 5)), "and the program before it does not bring it back");
    assert_eq!(share_of(d), slot);
    assert!(leave(d) && cpu_share::none_held());
}

/// A child leaves the share it inherited for a lower ceiling only: with one of its own at the same rate, each fork that execs would add
/// a ceiling to its parent's. Mutants `exec-leaves-shared-ceiling`, `exec-lower-ceiling-lost`.
#[test]
fn exec_stays_in_shared_ceiling() {
    host_needs!(cpu_share::SLOTS != 0, "CONFIG_SCHED_DOMAIN_SHARE=y");
    let _g = alone();
    let top = create().unwrap();
    assert!(set_cpu_weight(top, 200) && domain::set_cpu_max(top, 25_001, 100_003));
    let kid = create_child(top).unwrap();
    for (weight, max_us, period_us) in [(0, 0, 0), (50, 0, 0), (900, 0, 0), (0, 25_001, 100_003), (0, 90_000, 100_000)] {
        assert!(narrow_share(kid, weight, max_us, period_us));
        assert_eq!(share_of(kid), share_of(top), "a row of {weight}, {max_us}/{period_us}");
    }
    assert!(narrow_share(kid, 900, 10_000, 100_000));
    assert_ne!(share_of(kid), share_of(top));
    assert_eq!(runs_in(kid), Some((200, 10)));
    assert_eq!(runs_in(top).map(|r| r.0), Some(200), "the parent's is as it was");
    assert!(leave(kid) && leave(top) && cpu_share::none_held());
}

/// Out of any share a task weighs as one of the default priority, and that is what an exec starts from.
#[test]
fn unshared_exec_takes_less() {
    host_needs!(cpu_share::SLOTS != 0, "CONFIG_SCHED_DOMAIN_SHARE=y");
    let _g = alone();
    let d = create().unwrap();
    assert!(narrow_share(d, 0, 0, 0) && narrow_share(d, 100, 0, 0) && narrow_share(d, 700, 0, 0));
    assert_eq!(runs_in(d), None, "no more than it had");
    let all: Vec<_> = (0..cpu_share::SLOTS).map(|_| create().unwrap()).collect();
    assert!(all.iter().all(|&o| set_cpu_weight(o, 100)));
    assert!(!narrow_share(d, 50, 0, 0), "every slot is held");
    assert_eq!(runs_in(d), None);
    assert!(leave(all[0]) && narrow_share(d, 50, 0, 0));
    assert_eq!(runs_in(d), Some((50, 0)));
    assert!(all[1..].iter().chain([&d]).all(|&o| leave(o)) && cpu_share::none_held());
    assert!(!narrow_share(d, 50, 0, 0), "a dead Domain");
}

/// The tick lands while a ceiling is written, and draws from the pool of the Domain it interrupts: with interrupts on it would wait for
/// ever for the lock under it, the Domain table locked. Mutant `ceiling-set-under-tick`.
#[test]
fn tick_never_meets_held_pool() {
    use azos_sync::irq_model;
    use domain::domain_cbs::{Pool, Slice};
    let tick = |slot: usize| irq_model::arm(move || {
        let _ = Slice::new().fund(cpu_share::pool(slot), cpu_share::weigh(slot).1, 1, 1_000);
    });
    // The model tells: the same write with interrupts on.
    static BARE: Pool = Pool::new();
    irq_model::arm(|| {
        let _ = Slice::new().fund(&BARE, 1, 1, 1_000);
    });
    BARE.set(10, 100);
    assert!(!irq_model::landed_well(), "the tick met no held pool: the test proves nothing");

    host_needs!(cpu_share::SLOTS != 0, "CONFIG_SCHED_DOMAIN_SHARE=y");
    let _g = alone();
    let d = create().unwrap();
    assert!(set_cpu_weight(d, 100));
    let slot = share_of(d).unwrap();
    tick(slot);
    assert!(domain::set_cpu_max(d, 50_000, 100_000) && irq_model::landed_well(), "the autorun loader's own Domain");
    tick(slot);
    assert!(narrow_share(d, 0, 10_000, 100_000) && irq_model::landed_well(), "an exec's");
    tick(slot);
    assert!(leave(d) && irq_model::landed_well(), "an exit gives the slot back");
}
