// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#![cfg(test)]
//! Expected values come from specification field positions, not the code under test.

mod ats;
mod common;
mod cover;
mod domain;
mod fail_closed;
mod fleet;
mod free_paths;
mod group_logic;
mod groups;
mod idmap;
mod intr_remap;
mod intr_amd;
mod invalidation;
mod iova;
mod kconfig;
mod msi_window;
mod pgtable;
mod remote;
mod ring3_dma;
mod teardown;
mod units;
mod vectors;
mod virtio;
