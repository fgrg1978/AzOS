// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Placement, frequency and idle, dispatched by enum (no `dyn`): the set is closed, so a `match` folds. [`PLACEMENT`], [`GOVERNOR`] and [`IDLE_GOVERNOR`] are [`Seams::TODAY`], the build without `ENERGY`. [`Seams::select`] opts into the deadline-floor governor and TEO only with a model whose mode is not `performance`.

use crate::governor::{self, Decision};
use crate::model::{EnergyMode, EnergyModel, PerfDomain};

/// Where a woken task is enqueued (`select_cpu(task, waker) -> cpu`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Placement {
    /// Pinned hart, else `find_best_cpu` (IPC co-location under `sched-ipc-affinity`).
    Legacy,
}

/// Which OPP a performance domain should run at (`target_opp(domain)`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Governor {
    /// No request. The domain keeps the frequency it booted at.
    Fixed,
    /// `max(schedutil, safety floor)`. Reads no reservation, so it cannot honour I1; [`Seams::select`] never chooses it.
    Schedutil,
    /// `max(schedutil, deadline floor, safety floor)` (I1, I6).
    DeadlineFloor,
}

impl Governor {
    /// The OPP to run at, or `None` to leave the clock. `util` (on [`crate::SCALE`]) is the busiest CPU's busy fraction at OPP `cur`; `admitted_ppm` is the real-time density on its most loaded hart.
    #[inline(always)]
    pub fn target_opp(
        &self,
        domain: &PerfDomain,
        util: u32,
        cur: usize,
        admitted_ppm: u32,
        headroom_pct: u32,
    ) -> Option<Decision> {
        match self {
            Self::Fixed => {
                let _ = (domain, util, cur, admitted_ppm, headroom_pct);
                None
            }
            Self::Schedutil => Some(governor::combine(
                governor::schedutil_opp(domain, util, cur, headroom_pct),
                None,
                governor::safety_floor_opp(domain),
            )),
            Self::DeadlineFloor => Some(governor::combine(
                governor::schedutil_opp(domain, util, cur, headroom_pct),
                Some(governor::deadline_floor_opp(domain, admitted_ppm)),
                governor::safety_floor_opp(domain),
            )),
        }
    }
}

/// What an idle CPU does next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdleChoice {
    /// Wait for an interrupt (`wfi` / `hlt`): depth 0.
    Shallow,
    /// Idle state `index` (1 and up; 0 is [`IdleChoice::Shallow`]), via `Cpu::cpu_idle`. An ISA that cannot enter it takes the deepest state it can below it. A state that loses context is never chosen for a CPU with real-time state ([`crate::idle::allowed`]).
    Deep(u8),
}

impl IdleChoice {
    /// The depth to hand `Cpu::cpu_idle`: 0 for `Shallow`, the state index for `Deep`.
    #[inline(always)]
    pub const fn depth(self) -> u8 {
        match self {
            Self::Shallow => 0,
            Self::Deep(d) => d,
        }
    }
}

/// How deep an idle CPU sleeps (`select_state(cpu, next_timer) -> state`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdleGovernor {
    /// Always the shallow wait.
    ShallowOnly,
    /// TEO ([`crate::idle`]). Needs per-CPU history the kernel keeps; this stateless [`IdleGovernor::select_state`] answers `Shallow`.
    Teo,
}

impl IdleGovernor {
    /// The state to enter. `cpu` and `next_timer` are asked only by a governor that needs them, so `ShallowOnly` does not read either. `next_timer` is the next deadline in ticks, `None` if none is armed.
    #[inline(always)]
    pub fn select_state<C, N>(&self, cpu: C, next_timer: N) -> IdleChoice
    where
        C: FnOnce() -> usize,
        N: FnOnce() -> Option<u64>,
    {
        let _ = (cpu, next_timer);
        match self {
            Self::ShallowOnly | Self::Teo => IdleChoice::Shallow,
        }
    }
}

/// One choice per seam.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Seams {
    /// Wake-up placement.
    pub placement: Placement,
    /// Frequency.
    pub governor: Governor,
    /// Idle depth.
    pub idle: IdleGovernor,
}

impl Seams {
    /// What a build without `ENERGY` runs, and `performance` mode with a model.
    pub const TODAY: Self = Self {
        placement: Placement::Legacy,
        governor: Governor::Fixed,
        idle: IdleGovernor::ShallowOnly,
    };

    /// I4: no model, or `performance`, is [`Seams::TODAY`]. `balanced` and `endurance` (the signed topology alone, I5) take the deadline-floor governor and TEO. Placement stays `Legacy`. The two modes do not differ yet.
    pub fn select(model: &EnergyModel, mode: EnergyMode) -> Self {
        if !model.is_present() {
            return Self::TODAY;
        }
        match mode {
            EnergyMode::Performance => Self::TODAY,
            EnergyMode::Balanced | EnergyMode::Endurance => Self {
                placement: Placement::Legacy,
                governor: Governor::DeadlineFloor,
                idle: IdleGovernor::Teo,
            },
        }
    }
}

/// The placement every wake-up goes through (`azos_sched`'s `wake_target_cpu`).
pub const PLACEMENT: Placement = Seams::TODAY.placement;
/// The governor in use.
pub const GOVERNOR: Governor = Seams::TODAY.governor;
/// The idle governor both idle tasks go through.
pub const IDLE_GOVERNOR: IdleGovernor = Seams::TODAY.idle;
