// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#![no_std]
//! The accelerator contract. Reserve and release change authority and a job costs no system call: jobs and completions travel over shared-memory rings.
//! Documentation/accelerators.md has the design.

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
