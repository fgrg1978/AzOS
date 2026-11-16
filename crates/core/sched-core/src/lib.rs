// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The scheduling core shared by the main kernel and AzOS-micro: one source,
//! compiled for 64-bit words in one and 32-bit in the other. Pure: no
//! locks and no task pool.

#![no_std]
#![forbid(unsafe_code)]

pub const API_LEVEL: u16 = 1;

/// The scheduling context and the dispatch classes.
pub mod sc;
/// EDF + CBS and the real-time band arithmetic.
pub mod rt_core;
/// The order of scheduling attributes (the wait graph's, and the ceiling's).
pub mod pi_attr;
