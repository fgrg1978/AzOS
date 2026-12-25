// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The edges of the counted lines, each with its instant: what a pulse per second or an encoder needs and a count loses.
//! The interrupt handler is each log's one writer. A reader keeps its own place, waits for nothing and is told how many edges
//! it was too slow for.

use azos_rings::{Log, Writer};
use azos_sync::SpinLock;

use crate::gpio::COUNTED_PINS;

/// Edges kept for a line.
pub const DEPTH: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Edge {
    /// Ticks at which the handler was entered.
    pub at: u64,
    /// The line's level when the handler looked: a pulse shorter than that shows as two edges of one level.
    pub high: bool,
}

pub type Reader = azos_rings::Reader<'static, Edge, DEPTH>;

const NO_EDGE: Edge = Edge { at: 0, high: false };
static LOGS: [Log<Edge, DEPTH>; COUNTED_PINS] = [const { Log::new(NO_EDGE) }; COUNTED_PINS];
static WRITERS: [SpinLock<Option<Writer<'static, Edge, DEPTH>>>; COUNTED_PINS] = [const { SpinLock::new(None) }; COUNTED_PINS];

pub(crate) fn note(slot: usize, edge: Edge) {
    let mut writer = WRITERS[slot].lock_irqsave();
    if writer.is_none() {
        *writer = LOGS[slot].writer();
    }
    if let Some(w) = writer.as_mut() {
        w.publish(edge);
    }
}

/// The edges of `slot` from here on.
pub(crate) fn reader(slot: usize) -> Reader {
    LOGS[slot].reader()
}
