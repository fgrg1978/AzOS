// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Where a task runs, how fast a CPU runs, and how deeply it sleeps. Pure data and integer arithmetic, so the host suite links the same code.
//! Thermal caps stay above the deadline floor (I1) and the WCET floor (I6). [`assertion`] blocks system suspend.

#![cfg_attr(any(target_os = "none", target_os = "azos"), no_std)]
#![deny(missing_docs)]
#![forbid(unsafe_code)]

pub mod assertion;
pub mod dt;
#[cfg(feature = "fan")]
pub mod fan;
pub mod governor;
pub mod idle;
pub mod model;
pub mod opp;
pub mod policy;
pub mod seams;
pub mod thermal;
pub mod util;

pub use model::{
    resolve, EnergyMode, EnergyModel, EnergySpec, IdleState, ModelFault, ModelSource, Opp,
    PerfDomain, Resolution,
};
pub use policy::{Policy, Refusal};
pub use seams::{Governor, IdleChoice, IdleGovernor, Placement, Seams};
pub use util::{UtilState, UtilTracker, SCALE};
