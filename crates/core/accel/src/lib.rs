// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#![no_std]

//! The accelerator contract, the same for every device and every backend.
//!
//! A Domain reaches a device through a badged endpoint. The calls change
//! authority (reserve, release) or sleep; jobs and completions travel over a
//! pair of shared-memory rings, so a job costs no system call. `serve` is the
//! driver's loop, `ledger` admission, `job` the slots and ops, `backend` the
//! device trait. Documentation/accelerators.md has the design.

pub mod backend;
pub mod class;
pub mod job;
pub mod ledger;

use azos_abi::cap::CapPerms;

pub const SUBMIT: CapPerms = CapPerms::WRITE;
pub const SERVE: CapPerms = CapPerms::READ;

pub const SLOT_WORDS: usize = 8;
pub mod exec;
pub mod serve;
