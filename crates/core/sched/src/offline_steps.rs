// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What each area does before a CPU stops, in an order fixed at build.
//!
//! A step runs on the leaving CPU with interrupts off, after its tasks and
//! timers have left, and may refuse: the CPU then stays, and the steps that
//! already ran are undone in reverse order. On the way back the steps run in
//! reverse order as well. The order is the [`Rank`] list, not the order of
//! registration, so it reads in one place.

use azos_common::cell::SetOnce;

use super::hart_set::HotplugReason as Why;

/// The slots, in the order they run on the way down.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Rank {
    /// The interrupt lines and queue vectors routed to the CPU.
    Interrupts = 0,
    /// The CPU's cached free frames (last: nothing allocates once it ran).
    FrameCache = 1,
}

pub const RANKS: usize = 2;

/// Why a step's `back` runs.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Back {
    /// On the leaving CPU, interrupts off: a later step or the firmware refused.
    Undone,
    /// On the CPU that came back, interrupts off, before anything runs there.
    Resumed,
    /// On the requester, once the CPU is in the online prefix again.
    Online,
}

pub struct Step {
    pub name: &'static str,
    /// `cpu` leaves, `to` takes over. `Err` keeps `cpu` online.
    pub leave: fn(cpu: usize, to: usize) -> Result<(), Why>,
    pub back: fn(cpu: usize, how: Back),
}

pub type Table<'a> = [Option<&'a Step>; RANKS];

static STEPS: [SetOnce<&'static Step>; RANKS] = [const { SetOnce::new() }; RANKS];

/// Give `rank` its step. Boot only, once per rank: a second step for a rank
/// panics, since two areas would then each believe they hold it.
pub fn register(rank: Rank, step: &'static Step) {
    STEPS[rank as usize].put(step);
}

/// The registered steps.
pub fn table() -> Table<'static> {
    core::array::from_fn(|i| STEPS[i].get())
}

/// Run every step's `leave` in rank order. On a refusal the steps that left
/// are undone (`Back::Undone`, reverse order) and the refusal is returned with
/// the refusing step's name.
pub fn leave_all(t: &Table, cpu: usize, to: usize) -> Result<(), (&'static str, Why)> {
    for (i, s) in t.iter().enumerate() {
        let Some(s) = s else { continue };
        if let Err(why) = (s.leave)(cpu, to) {
            back_from(t, i, cpu, Back::Undone);
            return Err((s.name, why));
        }
    }
    Ok(())
}

/// Run every step's `back` in reverse rank order.
pub fn back_all(t: &Table, cpu: usize, how: Back) {
    back_from(t, RANKS, cpu, how);
}

fn back_from(t: &Table, end: usize, cpu: usize, how: Back) {
    for s in t[..end].iter().rev().flatten() {
        (s.back)(cpu, how);
    }
}
