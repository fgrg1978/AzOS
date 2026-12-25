// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Scheduling core for the main kernel and AzOS-micro. No locks and no task pool.

#![no_std]
#![forbid(unsafe_code)]

pub const API_LEVEL: u16 = 5;

pub mod irq_time;
pub mod sc;
pub mod rt_core;
pub mod pi_attr;
