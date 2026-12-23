// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
pub const MODELS: usize = azos_limits::INFSRV_MODELS;
pub const BLOB_BYTES: usize = azos_limits::INFSRV_BLOB_KIB * 1024;
pub const WORK_BYTES: u32 = (azos_limits::INFSRV_WORK_KIB * 1024) as u32;
pub const CONTEXTS: usize = azos_limits::INFSRV_CONTEXTS;
pub const ENERGY_QUOTA_UJ: u64 = azos_limits::INFSRV_ENERGY_QUOTA_UJ as u64;
pub const ENERGY_WINDOW_NS: u64 = azos_limits::INFSRV_ENERGY_WINDOW_MS * 1_000_000;
pub const CONTEXT_IDLE_NS: u64 = azos_limits::INFSRV_CONTEXT_IDLE_MS * 1_000_000;
pub const JOURNAL_ENTRIES: usize = azos_limits::DECISION_JOURNAL_ENTRIES;

const _: () = assert!(MODELS >= 1 && CONTEXTS >= 1);
