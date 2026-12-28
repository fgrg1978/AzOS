// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The end of an open file or a socket whose capability a sweep took, or that moved and reached nobody. A close can wait for a device, so the sweep only leaves it here:
//! the sweeping task ends it, or the sweep's caller in a kernel without one. It takes every file from its holder before it closes any,
//! and leaves one with a step under way for later. Until then it is listed as something that acts ([`super::below`]).

use core::sync::atomic::{AtomicU32, Ordering};

use azos_limits::{MAX_FDS, MAX_SOCKETS};
use azos_sync::spinlock::SpinLock;
use azos_sync::waitqueue::WaitQueue;

use super::below::{self, What};
use super::sweeper::wake_sweeper;
use crate::cap::{objref, ty, CapType};

/// How the kernel ends an open file ([`ty::FILE`]) or a socket ([`ty::SOCKET`]). Task context, no lock held; neither waits for a step of
/// a transfer.
pub struct EndHook {
    /// Is the socket `resource` the Domain `key`'s? A handle can name one that went to another. Under the table's lock.
    pub owns: fn(resource: u32, key: u32) -> bool,
    /// Take `resource` from whoever holds it: no step begins from here on. `false` when nothing is left to do, or it was closed before.
    pub take: fn(kind: CapType, resource: u32) -> bool,
    /// Close what was taken at the index `at` of its kind's table, unless a step is under way: `false`.
    pub close: fn(kind: CapType, at: u32) -> bool,
}

azos_common::ro_hook! {
    static END_HOOK: &'static EndHook;
}

/// Register the [`EndHook`]. Boot, once. Without one a sweep leaves no file here.
pub fn set_end_hook(h: &'static EndHook) {
    END_HOOK.set(h);
}

/// Forget the registered [`EndHook`]: host-test hygiene, the hook is process-wide.
#[cfg(not(target_os = "none"))]
pub fn __clear_end_hook_for_tests() {
    END_HOOK.clear_for_tests();
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Stage {
    Free,
    /// Taken, and to be closed when its step is over.
    Taken,
    /// In the hands of who takes or closes it.
    Busy,
}

/// The files or sockets of one number. The close of one can still wait when its number is given again, so there are two.
#[derive(Clone, Copy)]
struct Place {
    /// Being ended, plus one; 0 none.
    this: u32,
    stage: Stage,
    /// To be taken after it, plus one; 0 none.
    then: u32,
    /// The record of the list each is counted in, plus one; 0 none.
    rest: [u16; 2],
}

const OBJECTS: usize = MAX_FDS + MAX_SOCKETS;

static PLACES: SpinLock<[Place; OBJECTS]> =
    SpinLock::new([const { Place { this: 0, stage: Stage::Free, then: 0, rest: [0; 2] } }; OBJECTS]);
/// Places with something to take, and those with a step under way.
static FRESH: AtomicU32 = AtomicU32::new(0);
static STUCK: AtomicU32 = AtomicU32::new(0);

/// Whoever waits for something to end.
static ENDED: WaitQueue = WaitQueue::new();
/// How often something ended: a waiter that read it before it looked sleeps only while it is the same.
static OVERS: AtomicU32 = AtomicU32::new(0);

fn tell_over() {
    OVERS.fetch_add(1, Ordering::SeqCst);
    ENDED.wake_all();
}

fn place(kind: CapType, resource: u32) -> Option<usize> {
    let i = objref::idx(kind, resource) as usize;
    match kind {
        ty::FILE => (i < MAX_FDS).then_some(i),
        _ => (i < MAX_SOCKETS).then_some(MAX_FDS + i),
    }
}

/// What is to be left here when the capability of `resource` goes from the table of the Domain `key`, if anything.
pub(crate) fn ends(kind: CapType, resource: u32, key: u32) -> Option<(CapType, u32)> {
    let hook = END_HOOK.get()?;
    let one = if kind == ty::FILE { ty::FILE } else { ty::SOCKET };
    let its = one == ty::FILE || (hook.owns)(resource, key);
    (crate::cap::made::is_opened(kind, resource) && place(kind, resource).is_some() && its).then_some((one, resource))
}

/// `resource` lost the capability it was held by: end it. Under the lock of the list, which its end waits for.
pub(super) fn leave(kind: CapType, resource: u32) {
    let Some(i) = place(kind, resource) else { return };
    let mut places = PLACES.lock();
    let p = &mut places[i];
    let word = resource.wrapping_add(1);
    if p.this != word && p.then != word {
        // Never a third: a number is given again only after its close, and `then` still has it.
        p.then = word;
        FRESH.fetch_add(1, Ordering::AcqRel);
    }
}

/// What `f` makes of the record `resource` is counted in, plus one. Under the lock of the list.
fn rest<R>(kind: CapType, resource: u32, f: impl FnOnce(&mut u16) -> R) -> Option<R> {
    let i = place(kind, resource)?;
    let mut places = PLACES.lock();
    let p = &mut places[i];
    let word = resource.wrapping_add(1);
    let which = [p.this, p.then].iter().position(|&w| w == word)?;
    Some(f(&mut p.rest[which]))
}

pub(super) fn rest_of(kind: CapType, resource: u32) -> Option<usize> {
    rest(kind, resource, |r| *r).and_then(|r| r.checked_sub(1)).map(usize::from)
}

pub(super) fn set_rest(kind: CapType, resource: u32, to: usize) {
    rest(kind, resource, |r| *r = to as u16 + 1);
}

/// Is there a file or a socket to take?
pub(super) fn fresh() -> bool {
    FRESH.load(Ordering::Acquire) != 0
}

/// Is there a file to close as soon as its step is over?
pub fn withdrawn_waits() -> bool {
    STUCK.load(Ordering::Acquire) != 0
}

/// Something that acted is over: whoever waits looks again, and a file it had a step in can be closed now.
pub(super) fn one_over() {
    tell_over();
    if withdrawn_waits() {
        wake_sweeper();
    }
}

/// The kind and the resource of the one at place `i`, taken out for `from`.
fn claim(i: usize, from: Stage) -> Option<(CapType, u32)> {
    let mut places = PLACES.lock();
    let p = &mut places[i];
    if p.stage != from || from == Stage::Free && p.then == 0 {
        return None;
    }
    if from == Stage::Free {
        *p = Place { this: p.then, stage: Stage::Busy, then: 0, rest: [p.rest[1], 0] };
        FRESH.fetch_sub(1, Ordering::AcqRel);
    } else {
        p.stage = Stage::Busy;
        STUCK.fetch_sub(1, Ordering::AcqRel);
    }
    Some((if i < MAX_FDS { ty::FILE } else { ty::SOCKET }, p.this - 1))
}

fn put_back(i: usize) {
    PLACES.lock()[i].stage = Stage::Taken;
    STUCK.fetch_add(1, Ordering::AcqRel);
}

fn done(i: usize, kind: CapType, resource: u32) {
    below::over(What::Object(kind, resource), || {
        let mut places = PLACES.lock();
        let p = &mut places[i];
        let r = p.rest[0];
        *p = Place { this: 0, stage: Stage::Free, then: p.then, rest: [0, p.rest[1]] };
        r.checked_sub(1).map(usize::from)
    });
    tell_over();
}

/// Take what the sweeps left, then close what has no step under way. The sweeping task, no lock held.
pub fn end_withdrawn() {
    let Some(hook) = END_HOOK.get() else { return };
    loop {
        let mut any = false;
        for i in (0..OBJECTS).filter(|_| fresh()) {
            let Some((kind, resource)) = claim(i, Stage::Free) else { continue };
            any = true;
            if (hook.take)(kind, resource) { put_back(i) } else { done(i, kind, resource) }
        }
        if !any {
            break;
        }
    }
    for i in (0..OBJECTS).filter(|_| withdrawn_waits()) {
        let Some((kind, resource)) = claim(i, Stage::Taken) else { continue };
        let at = if i < MAX_FDS { i } else { i - MAX_FDS };
        if (hook.close)(kind, at as u32) { done(i, kind, resource) } else { put_back(i) }
    }
}

/// What to read before looking at what acts, for [`wait_past`].
pub(super) fn overs() -> u32 {
    OVERS.load(Ordering::SeqCst)
}

/// Sleep until something ends after [`overs`] said `seen`, `ns` at most. Not a task: back at once.
pub(super) fn wait_past(seen: u32, ns: u64) {
    ENDED.wait_if_up_to(ns, || overs() == seen);
}

pub(super) fn wake() {
    tell_over();
}
