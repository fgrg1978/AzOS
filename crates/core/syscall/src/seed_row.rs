// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Name lookup sits here. The slot record is `azos_sched::seed_row`, under the capability layer and the effect gate.

pub use azos_sched::seed_row::{hand_over, record_row, row_of};

/// [`record_row`] by the row's name, for the autorun loader.
pub fn record_row_named(tid: u32, key: &[u8]) {
    if let Some(row) = row_index(key) {
        record_row(tid, row);
    }
}

/// The index of the installed topology's row named `key`.
pub fn row_index(key: &[u8]) -> Option<usize> {
    let topo = azos_topology::get()?;
    let name = azos_topology::MaybeStr::from_bytes(key);
    topo.tasks().iter().position(|t| t.name == name)
}
