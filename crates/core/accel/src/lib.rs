// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#![no_std]

//! The accelerator contract, the same for every device and every backend.
//!
//! A Domain holds a `Cap<Accel>` for one device. The only calls are the ones
//! that change authority (reserve device memory and a share of its time, give
//! the reservation back) and the sleep on a completion; jobs and completions
//! travel over a pair of shared-memory rings, so a job costs no system call.
//!
//! * [`class`]: what kind of device it is, and the reserved room for others.
//! * [`job`]: the slots of the two rings and the op set every backend runs,
//!   with the bounds check that keeps a job inside its Domain's arena.
//! * [`ledger`]: admission. A reservation fits the device and the Domain's own
//!   cap or it is refused, and the refusal is a decision record.
//! * [`backend`]: the trait a device implements, dispatched statically.

pub mod backend;
pub mod class;
pub mod job;
pub mod ledger;

use azos_abi::cap::CapPerms;

/// The right to submit jobs and reserve against the device: held by clients.
pub const SUBMIT: CapPerms = CapPerms::WRITE;
/// The right to take jobs and post completions: held by the device's driver.
pub const SERVE: CapPerms = CapPerms::READ;

/// Words of one slot of either ring: one cache line.
pub const SLOT_WORDS: usize = 8;
pub mod exec;
pub mod serve;
