// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Host tests of the message-identity allocator behind every MSI domain.

use crate::tests::setup;
use azos_irq::desc::{self, DescTable, Handler, Spec, DESCS};
use azos_irq::lease::Lease;
use azos_irq::msi_domain::{IdPool, PoolDomain};
use azos_irq::{MsiDomain, MsiRange};
use std::sync::atomic::{AtomicBool, Ordering};

fn yes(_: u32) -> bool {
    true
}

fn at(cpu: u32) -> Option<u64> {
    (cpu < 4).then_some(0x1000 + cpu as u64 * 0x1000)
}

/// Blocks never overlap, run out cleanly, and a block of 0 or of more than the pool holds is refused.
///
/// Mutation: leave the `used` bits unset in `IdPool::alloc` (canary `msi-domain-double-alloc-canary`): the second block is the first.
#[test]
fn blocks_do_not_overlap() {
    let p = IdPool::<2>::new();
    p.open(100, 100);
    assert_eq!(p.alloc(4, yes), Some(100));
    assert_eq!(p.alloc(4, yes), Some(104));
    assert_eq!(p.alloc(1, yes), Some(108));
    assert_eq!(p.alloc(0, yes), None);
    assert_eq!(p.alloc(101, yes), None);
    assert_eq!(p.alloc(91, yes), Some(109));
    assert_eq!(p.alloc(1, yes), None, "the pool is spent");
    assert!(p.held(100) && p.held(199) && !p.held(200) && !p.held(99));
}

/// Only a block exactly as it was handed out is taken back.
///
/// Mutation: skip the `head` test in `IdPool::free`: a part of a block, or an identity never handed out, is accepted. Drop the test for
/// a head inside the range: two blocks return as one.
#[test]
fn free_takes_whole_blocks_only() {
    let p = IdPool::<2>::new();
    p.open(100, 100);
    assert_eq!(p.alloc(4, yes), Some(100));
    assert_eq!(p.alloc(4, yes), Some(104));
    assert!(!p.free(104, 2), "the head of a longer block");
    assert!(!p.free(105, 3), "the tail of a block");
    assert!(!p.free(100, 5), "past the block into the next");
    assert!(!p.free(100, 8), "two blocks are not one");
    assert!(!p.free(108, 2), "never handed out");
    assert!(!p.free(99, 1) && !p.free(300, 2) && !p.free(100, 0));
    assert!(p.free(100, 4));
    assert!(!p.free(100, 4), "returned twice");
    assert!(!p.held(100), "a returned block is not held");
    assert_eq!(p.alloc(4, yes), Some(100), "first fit finds the returned block");
}

/// A block whose neighbour is being returned is returned too: the neighbour's retiring bits are not a longer block.
///
/// Mutation: drop `&& !bit(&s.retiring, end)` in `whole_block`: the second return is refused and its block is lost.
#[test]
fn return_beside_a_retiring_block() {
    let p = IdPool::<2>::new();
    p.open(100, 100);
    assert_eq!(p.alloc(4, yes), Some(100));
    assert_eq!(p.alloc(4, yes), Some(104));
    let mut beside = false;
    assert!(p.free_with(104, 4, |id| {
        if id == 104 {
            beside = p.free(100, 4);
        }
    }));
    assert!(beside, "the lower block, returned while the upper one retires");
    assert_eq!(p.held_count(), 0);
}

/// A block is retired before its identities are switched off and is not reissued until the last is: a wrong range, or a second return,
/// switches off nothing, and a block reissued meanwhile is never disabled by its previous holder.
///
/// Mutation: leave `closing` unset in `IdPool::free_with` (canary `msi-domain-early-reissue-canary`): the allocation inside the
/// switch-off gets the block back. Switch off before the block check: the wrong range reaches `off`.
#[test]
fn free_retires_before_it_disables() {
    let p = IdPool::<2>::new();
    p.open(100, 8);
    assert_eq!(p.alloc(4, yes), Some(100));
    assert_eq!(p.alloc(4, yes), Some(104));
    let mut off = Vec::new();
    assert!(!p.free_with(102, 2, |id| off.push(id)), "the tail of a block");
    assert!(!p.free_with(100, 8, |id| off.push(id)), "two blocks");
    assert!(!p.free_with(108, 1, |id| off.push(id)), "never handed out");
    assert!(off.is_empty(), "a wrong range switches nothing off");
    let mut meanwhile = Some(0);
    assert!(p.free_with(100, 4, |id| {
        meanwhile = p.alloc(4, yes);
        off.push(id);
    }));
    assert_eq!(meanwhile, None, "not reissued while its identities are being switched off");
    assert_eq!(off, [100, 101, 102, 103]);
    assert!(!p.free_with(100, 4, |id| off.push(id)), "returned twice");
    assert_eq!(off.len(), 4, "the second return switched off nothing");
    assert_eq!(p.held_count(), 4);
    assert_eq!(p.alloc(4, yes), Some(100), "after the switch-off the block is free");
}

/// A returned block is not reissued while any identity of it is not quiet, and an identity that is quiet comes back alone.
///
/// Mutation: ignore `quiet` in `IdPool::alloc`: the block is reissued at once.
#[test]
fn returned_block_waits_quiet() {
    let p = IdPool::<2>::new();
    p.open(100, 8);
    assert_eq!(p.alloc(4, yes), Some(100));
    assert_eq!(p.alloc(4, yes), Some(104));
    assert!(p.free(100, 4));
    assert_eq!(p.alloc(4, |_| false), None, "the device may still write the old message");
    assert_eq!(p.alloc(2, |id| id != 102), Some(100), "100 and 101 are quiet, 102 is not");
    assert_eq!(p.alloc(4, |id| id != 102), None, "102 still holds the rest of the block");
    assert_eq!(p.alloc(1, yes), Some(102));
}

/// The domain contract over a pool: blocks, the CPU's message address, and a refusal for a block it did not give.
///
/// Mutation: return `Some` from `PoolDomain::target` for every CPU: CPU 9 reads a message address.
#[test]
fn domain_blocks_and_targets() {
    let d = PoolDomain::<1>::new(0, at, yes);
    d.pool.open(32, 16);
    let a = d.alloc(3, 7).expect("a block");
    assert_eq!(a, MsiRange { first: 32, count: 3 });
    assert_eq!(d.target(2), Some(0x3000));
    assert_eq!(d.target(9), None);
    assert!(!d.free(MsiRange { first: 33, count: 2 }));
    assert!(d.free(a));
    assert!(!d.free(a));
}

/// Every identity a pool hands out from a range inside the table has a descriptor to bind.
///
/// No host mutation: the cut to `IRQ_DESC_MAX` is in `irqchip::select_aia`, which builds on riscv64 only.
#[test]
fn ids_index_descriptors() {
    let table = DescTable::<16>::new();
    let p = IdPool::<1>::new();
    p.open(8, 8);
    let first = p.alloc(8, yes).expect("the whole range");
    for id in first..first + 8 {
        let spec = Spec { owner: id, port: 0, epoch: 0, key: 0, cpu: 0, budgeted: false, edge: true };
        assert_eq!(table.bind(id, spec, |_| true), Ok(()), "identity {id} has no descriptor");
    }
}

/// A route a driver prepared goes back when the driver never ran, but not before its source is quiet, and never while it runs.
///
/// Mutation: release a lease that is only held (canary `lease-release-unquiet-canary`): the unquiet drop returns the block.
#[test]
fn lease_returns_only_when_quiet() {
    fn give_back(n: &mut u32, _: &dyn Fn(u32)) {
        *n += 1;
    }
    let mut gave = 0u32;
    drop(Lease::new(&mut gave, give_back));
    assert_eq!(gave, 0, "dropped with its source not known quiet");
    let mut lease = Lease::new(&mut gave, give_back);
    lease.running();
    assert!(lease.is_running());
    drop(lease);
    assert_eq!(gave, 0, "the driver runs");
    let mut lease = Lease::new(&mut gave, give_back);
    lease.quiet();
    drop(lease);
    assert_eq!(gave, 1, "quiet, never running");
    let mut lease = Lease::new(&mut gave, give_back);
    lease.running();
    lease.quiet();
    assert!(!lease.is_running(), "a driver that fails afterwards is not running");
    drop(lease);
    assert_eq!(gave, 2, "a failure after the driver said it ran");
}

static CLOCK: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
static DISARMED_AT: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
static RELEASED_AT: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

fn disarm(id: u32) {
    use core::sync::atomic::Ordering::SeqCst;
    assert_eq!(id, 7, "an identity that is not this route's");
    DISARMED_AT.store(CLOCK.fetch_add(1, SeqCst) + 1, SeqCst);
}

fn release(id: &mut u32, disarm: &dyn Fn(u32)) {
    use core::sync::atomic::Ordering::SeqCst;
    disarm(*id);
    RELEASED_AT.store(CLOCK.fetch_add(1, SeqCst) + 1, SeqCst);
}

/// A route that goes back tells the driver which identity to stop answering for, and a route that stays tells nothing.
///
/// Mutation: hand the release a disarm that does nothing in `Lease::drop` (canary `lease-release-armed-canary`): the driver is never
/// disarmed.
#[test]
fn lease_disarms_before_release() {
    use core::sync::atomic::Ordering::SeqCst;
    let mut r = 7u32;
    let mut lease = Lease::new(&mut r, release).disarmed_by(&disarm);
    lease.running();
    drop(lease);
    assert_eq!((DISARMED_AT.load(SeqCst), RELEASED_AT.load(SeqCst)), (0, 0), "a running driver keeps its route armed");
    let mut lease = Lease::new(&mut r, release).disarmed_by(&disarm);
    lease.quiet();
    drop(lease);
    let (d, g) = (DISARMED_AT.load(SeqCst), RELEASED_AT.load(SeqCst));
    assert!(d != 0, "the failed driver was disarmed");
    assert!(g > d, "and before its identities went back");
}

static ENTERED: AtomicBool = AtomicBool::new(false);
static LEAVE: AtomicBool = AtomicBool::new(false);

/// Runs until the test lets it go, as a handler another CPU is slow in.
fn slow(_: u32) -> Option<bool> {
    ENTERED.store(true, Ordering::SeqCst);
    while !LEAVE.load(Ordering::SeqCst) {
        std::thread::yield_now();
    }
    Some(true)
}

/// Lets [`slow`] go when the test ends, a failed one included.
struct LetGo;

impl Drop for LetGo {
    fn drop(&mut self) {
        LEAVE.store(true, Ordering::SeqCst);
    }
}

/// A number whose handler is still running on another CPU when the release stops waiting is in quarantine: its block goes back, the other
/// numbers are handed out again, and it is not until the call leaves. The wait ends with the call inside.
///
/// Mutants `busy-vector-reissued`, `busy-vector-reads-settled`, `busy-retire-unsaid`, `quarantine-uncounted`.
#[test]
fn busy_vector_is_not_reissued() {
    const FIRST: u32 = 40;
    let _g = setup();
    let d = PoolDomain::<1>::new(FIRST, at, yes);
    d.pool.open(0, 4);
    let block = d.alloc(2, 1).expect("a block");
    let busy = FIRST + block.first + 1;
    DESCS.register(busy, Handler { func: slow, token: 7, flags: 0 }, |_| true).expect("registered");
    std::thread::scope(|s| {
        let let_go = LetGo;
        let call = s.spawn(move || DESCS.dispatch(busy));
        while !ENTERED.load(Ordering::SeqCst) {
            std::thread::yield_now();
        }
        let mut turns = 0;
        let left = desc::retire(busy, || {
            turns += 1;
            turns > 64
        });
        assert!(!left, "a call is inside and the release says none is");
        assert!(desc::retire(FIRST + block.first, || true), "a number with no handler has nothing to wait for");
        assert_eq!(DESCS.quarantined(), 1);
        assert!(d.free(block));
        assert_eq!(d.alloc(2, 2), Some(MsiRange { first: 2, count: 2 }), "the next owner's block avoids the busy number");
        assert_eq!(d.alloc(1, 2), Some(MsiRange { first: 0, count: 1 }), "the quiet half of the block is back");
        assert_eq!(d.alloc(1, 2), None, "the number was handed out under a running call");
        drop(let_go);
        assert_eq!(call.join().expect("the handler returns"), desc::Dispatch::Ran(Some(true)));
        assert!(desc::settled(busy));
        assert_eq!(DESCS.quarantined(), 0);
        assert_eq!(d.alloc(1, 2), Some(MsiRange { first: 1, count: 1 }), "the call left and the number did not come back");
    });
}
