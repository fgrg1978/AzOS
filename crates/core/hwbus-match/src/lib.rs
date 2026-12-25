// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#![no_std]
#![forbid(unsafe_code)]
//! Device identity patterns and their selector text (see [`pattern`]).

/// Version of this crate's contract (tools/lint/api_surface.py): a signed row spells a selector, so its text is part of it.
pub const API_LEVEL: u16 = 4;

pub mod pattern;
pub use pattern::*;
