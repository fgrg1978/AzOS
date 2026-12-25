// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A byte queue with one lock on each end. The UART interrupt and a keyboard push from different harts; a push never
//! waits for a reader.

use azos_rings::{Consumer, Full, Producer, Push, Queue};
use azos_sync::SpinLock;

/// A full queue drops the newest byte.
pub(crate) struct RxQueue<const N: usize> {
    queue: Queue<u8, N>,
    /// Taken on first use, then kept.
    producer: SpinLock<Option<Producer<'static, u8, N>>>,
    consumer: SpinLock<Option<Consumer<'static, u8, N>>>,
}

impl<const N: usize> RxQueue<N> {
    pub const fn new() -> Self {
        RxQueue { queue: Queue::new(Full::DropNewest), producer: SpinLock::new(None), consumer: SpinLock::new(None) }
    }

    /// Whether the byte was kept.
    pub fn push(&'static self, c: u8) -> bool {
        let mut end = self.producer.lock_irqsave();
        let p = end.get_or_insert_with(|| self.queue.producer().expect("UART RX: second producer"));
        matches!(p.push(c), Push::Pushed)
    }

    /// `None`: empty, or another reader is taking a byte.
    pub fn pop(&'static self) -> Option<u8> {
        self.consumer
            .try_lock_irqsave()?
            .get_or_insert_with(|| self.queue.consumer().expect("UART RX: second consumer"))
            .pop()
    }

    pub fn len(&self) -> usize {
        self.queue.len()
    }
}
