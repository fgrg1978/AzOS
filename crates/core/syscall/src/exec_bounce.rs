// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The buffers an exec image is read into: `EXEC_BOUNCE_SLOTS` of `EXEC_BOUNCE_KB`, one owner each at a time.
//! A cold exec takes a free slot and sleeps only when every slot is taken. The bytes read are on the kernel-memory ledger of the Domain that execs, for as long as it holds the slot, and outside its limit: the pool is allocated either way, and the same spawn must not depend on whether its image is kept. The slot is zeroed before it is free again.
//! A slot is a [`Claim`], not a lock: its owner waits for the disk with no mutex held, and the file read that fills it may sleep. Real-time tasks never read a file, so no waiter needs a boost.
//! A Domain that holds a slot leaves the last free one to the others: however many of its threads exec, they wait for a slot of their own.

use core::sync::atomic::{AtomicU32, Ordering};

use crate::handlers::{BounceBuf, EXEC_MAX_BYTES};
use azos_sched::domain::{self, PoolLoan};
use azos_sync::claim::{Claim, ClaimGuard};
use azos_sync::spinlock::SpinLock;
use azos_sync::waitqueue::WaitQueue;
use azos_sync::waitstat::Site;

const SLOTS: usize = azos_limits::EXEC_BOUNCE_SLOTS;

/// Taken in index order, so a lone exec always uses slot 0.
pub(crate) static EXEC_BOUNCE: [Claim<BounceBuf>; SLOTS] =
    [const { Claim::new(BounceBuf::empty()) }; SLOTS];

/// Who holds each slot, from before its [`Claim`] is taken until after it is given back.
struct Pool {
    holders: [Option<domain::Key>; SLOTS],
    /// The slots that were held when an exec was turned away: it may sleep until one of them is free.
    awaited: u64,
}

static POOL: SpinLock<Pool> = SpinLock::new(Pool { holders: [None; SLOTS], awaited: 0 });

impl Pool {
    /// Slot `index` for `owner`, if it is free and `owner` may have it.
    fn claim(&mut self, index: usize, owner: domain::Key) -> bool {
        if self.holders[index].is_some() || !may_take(&self.holders, owner) {
            for (i, _) in self.holders.iter().enumerate().filter(|(_, h)| h.is_some()) {
                self.awaited |= 1 << i;
            }
            return false;
        }
        self.holders[index] = Some(owner);
        true
    }

    /// Nobody holds slot `index` now. Was an exec turned away while somebody did?
    fn release(&mut self, index: usize) -> bool {
        self.holders[index] = None;
        let awaited = self.awaited >> index & 1 != 0;
        self.awaited &= !(1 << index);
        awaited
    }
}

/// May `owner` take a free slot? The kernel's own execs always may.
fn may_take(holders: &[Option<domain::Key>; SLOTS], owner: domain::Key) -> bool {
    owner == domain::NONE || !holders.contains(&Some(owner)) || holders.iter().filter(|h| h.is_none()).count() > 1
}

/// Bumped after a slot is free; a task that found every slot taken sleeps while it is the value it saw first.
static FREED: AtomicU32 = AtomicU32::new(0);
static FREE_Q: WaitQueue = WaitQueue::new();

/// Execs that found every slot taken.
#[cfg(test)]
pub(crate) static WAITS: AtomicU32 = AtomicU32::new(0);

#[cfg(test)]
fn count_wait(counted: &mut bool) {
    if !core::mem::replace(counted, true) {
        WAITS.fetch_add(1, Ordering::SeqCst);
    }
}

#[cfg(not(test))]
fn count_wait(_: &mut bool) {}

fn note_free() {
    FREED.fetch_add(1, Ordering::SeqCst);
    FREE_Q.wake_all();
}

/// Slot `.0` is this exec's. Dropped, nobody holds it and the sleepers are woken: once the slot and its loan are gone, so it is the last field of [`ExecBuf`].
struct Holding(usize);

impl Holding {
    /// Give back a slot that was only looked at. The sleepers are told only if one was turned away meanwhile: a look that told itself would never let its own exec sleep.
    fn pass_over(self) {
        let awaited = POOL.lock().release(self.0);
        core::mem::forget(self);
        if awaited {
            note_free();
        }
    }
}

impl Drop for Holding {
    fn drop(&mut self) {
        POOL.lock().release(self.0);
        note_free();
    }
}

/// One slot, owned; dropping it zeroes the buffer and gives the slot back.
pub(crate) struct ExecBuf {
    slot: ClaimGuard<'static, BounceBuf>,
    owner: domain::Key,
    _loan: Option<PoolLoan>,
    _holding: Holding,
}

impl ExecBuf {
    /// Bill `bytes` of the buffer to the Domain that execs, instead of what was billed before.
    pub(crate) fn bill(&mut self, bytes: usize) {
        self._loan = None;
        self._loan = Some(PoolLoan::new(self.owner, bytes));
    }
}

impl core::ops::Deref for ExecBuf {
    type Target = [u8; EXEC_MAX_BYTES];
    fn deref(&self) -> &Self::Target { &self.slot }
}

impl core::ops::DerefMut for ExecBuf {
    fn deref_mut(&mut self) -> &mut Self::Target { &mut self.slot }
}

impl Drop for ExecBuf {
    fn drop(&mut self) {
        if !cfg!(feature = "exec-bounce-no-scrub-canary") {
            let bytes: &mut [u8; EXEC_MAX_BYTES] = &mut self.slot;
            bytes.fill(0);
        }
    }
}

enum Take {
    Got(ExecBuf),
    Busy,
    NoMemory,
}

/// Slots whose buffer the test says cannot be had.
#[cfg(test)]
pub(crate) static NO_BUFFER: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Run once while a slot is looked at.
#[cfg(test)]
pub(crate) static LOOKING: SpinLock<Option<fn()>> = SpinLock::new(None);

/// How often the sleepers were told.
#[cfg(test)]
pub(crate) fn times_freed() -> u32 {
    FREED.load(Ordering::SeqCst)
}

fn has_buffer(index: usize, slot: &mut BounceBuf) -> bool {
    #[cfg(test)]
    {
        let h = LOOKING.lock().take();
        if let Some(h) = h {
            h();
        }
    }
    #[cfg(test)]
    if NO_BUFFER.load(Ordering::SeqCst) >> index & 1 != 0 {
        return false;
    }
    let _ = index;
    slot.ensure()
}

/// The first slot that is free and has a buffer. A free slot with no buffer to be had is passed over, and only when no slot is taken and none has one is memory the answer: a taken slot will be free again.
fn take() -> Take {
    let usable = if cfg!(feature = "exec-bounce-single-canary") { 1 } else { SLOTS };
    let owner = azos_sched::scheduler::current_domain().unwrap_or(domain::NONE);
    let (mut taken, mut starved) = (false, false);
    for (index, claim) in EXEC_BOUNCE[..usable].iter().enumerate() {
        if !POOL.lock().claim(index, owner) {
            taken = true;
            continue;
        }
        let holding = Holding(index);
        let Some(mut slot) = claim.try_acquire() else {
            holding.pass_over();
            taken = true;
            continue;
        };
        if !has_buffer(index, &mut slot) {
            drop(slot);
            holding.pass_over();
            // Gate canary `exec-bounce-first-nomem-canary`: the first slot without a buffer ends the search.
            if cfg!(feature = "exec-bounce-first-nomem-canary") {
                return Take::NoMemory;
            }
            starved = true;
            continue;
        }
        return Take::Got(ExecBuf { slot, owner, _loan: None, _holding: holding });
    }
    if starved && !taken { Take::NoMemory } else { Take::Busy }
}

/// What [`take`] found, with the slot given back at once.
#[cfg(test)]
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Probe {
    Got,
    Busy,
    NoMemory,
}

#[cfg(test)]
pub(crate) fn exec_bounce_probe() -> Probe {
    match take() {
        Take::Got(_) => Probe::Got,
        Take::Busy => Probe::Busy,
        Take::NoMemory => Probe::NoMemory,
    }
}

/// A free slot, or `None` when every slot is taken.
#[cfg(test)]
pub(crate) fn exec_bounce_try() -> Option<ExecBuf> {
    match take() {
        Take::Got(b) => Some(b),
        Take::Busy | Take::NoMemory => None,
    }
}

/// A slot, sleeping with nothing held until one is free for the caller's Domain; `None` when the memory for its buffer cannot be had.
pub(crate) fn exec_bounce() -> Option<ExecBuf> {
    let mut counted = false;
    loop {
        let seen = FREED.load(Ordering::SeqCst);
        match take() {
            Take::Got(b) => return Some(b),
            Take::NoMemory => return None,
            Take::Busy => {}
        }
        count_wait(&mut counted);
        FREE_Q.wait_if_for(Site::Claim, || FREED.load(Ordering::SeqCst) == seen);
        // The queue holds a fixed number of sleepers and returns at once when it is full, and a slice that ran out returns too: with nothing freed, give the CPU up instead of asking again at once. Gate canary `exec-bounce-spin-canary`: it asks again at once.
        if FREED.load(Ordering::SeqCst) == seen && !cfg!(feature = "exec-bounce-spin-canary") {
            azos_sched::task_yield();
        }
    }
}

/// Where slot 0 lives (diagnostics: the `lat-fat` smoke's F1 report names the lock by its address).
pub fn exec_bounce_addr() -> usize {
    &EXEC_BOUNCE[0] as *const _ as usize
}
