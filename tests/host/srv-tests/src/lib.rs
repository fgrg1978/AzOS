// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Empty-queue calls hand back the port link. Poll accept and `MSG_MORE` are answered. The port alternates queued events and table sources.
//! A wait with no deadline returns and counts. A test's bounded turns are its timeout.

#[path = "../../../../crates/core/ipc/src/ep_queue.rs"]
pub mod ep_queue;

#[path = "../../../../crates/core/ipc/src/port_link.rs"]
pub mod port_link;
