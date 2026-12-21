// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#![no_std]
//! Inference broker, kept apart from the program that hosts it. Decisions live
//! here and issue no system call, so `tests/host/infsrv-tests` can drive them
//! on the host with real bundles and signatures. `main.rs` only supplies a
//! clock, memory objects, and a file system.
//! Admission is rule `accel-admission`. Every refusal gets a receipt.

pub mod broker;
pub mod config;
pub mod exec;
pub mod load;
pub mod policy;
pub mod service;
pub mod verdict;
