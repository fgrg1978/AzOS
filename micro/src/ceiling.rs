// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! No wait graph. A server runs at the most urgent attribute among itself and every `WRITE` holder.
//! Computed once, when the topology is read.
//! A deadline client has no level to inherit. That endpoint's ceiling is real-time level 0: ahead of every fixed-priority task, behind the deadline class.

use crate::pi_attr::PiAttr;

use crate::sc::Class;

pub fn base_attr(class: Class, prio: u8) -> PiAttr {
    match class {
        Class::Stop => PiAttr::Stop,
        // Deadlines move. Ceiling code never compares two of them
        // (`client_ceiling` maps one onto a fixed level), so this number is only a placeholder.
        Class::Dl => PiAttr::Dl { deadline_ns: 0 },
        Class::Rt => PiAttr::Rt { prio },
        Class::Fair => PiAttr::Fair { prio },
        Class::Idle => PiAttr::Idle,
    }
}

fn client_ceiling(a: PiAttr) -> PiAttr {
    match a {
        PiAttr::Dl { .. } | PiAttr::Stop => PiAttr::Rt { prio: 0 },
        other => other,
    }
}

/// Ceiling of an endpoint: the server's attribute, raised by each client.
pub fn endpoint_ceiling(server: PiAttr, clients: impl IntoIterator<Item = PiAttr>) -> PiAttr {
    clients.into_iter().fold(client_ceiling(server), |c, a| c.max_urgent(client_ceiling(a)))
}

/// Level a task of attribute `base` runs at while serving under `ceiling`.
/// `None` means it is not serving. Otherwise the more urgent of the two wins.
/// A deadline task keeps its reservation. It stays ordered by deadline, ahead of every level, whatever the ceiling says.
pub fn effective(base: PiAttr, ceiling: Option<PiAttr>) -> PiAttr {
    match (base, ceiling) {
        (PiAttr::Dl { .. }, _) | (_, None) => base,
        (b, Some(c)) => b.max_urgent(c),
    }
}
