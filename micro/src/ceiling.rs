// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! No wait graph. A server runs at the most urgent attribute among itself and every `WRITE` holder. Fixed when the topology is read.
//! A deadline client has no level to inherit, so that endpoint's ceiling is real-time level 0: ahead of every fixed-priority task, behind the deadline class.

use crate::pi_attr::PiAttr;

use crate::sc::Class;

pub fn base_attr(class: Class, prio: u8) -> PiAttr {
    match class {
        Class::Stop => PiAttr::Stop,
        // The deadline is dynamic; the ceiling code never compares two
        // deadlines (see `client_ceiling`), so a placeholder orders it.
        Class::Dl => PiAttr::Dl { deadline_ns: 0 },
        Class::Rt => PiAttr::Rt { prio },
        Class::Fair => PiAttr::Fair { prio },
        Class::Idle => PiAttr::Idle,
    }
}

/// What a client of attribute `a` contributes to the ceiling.
fn client_ceiling(a: PiAttr) -> PiAttr {
    match a {
        PiAttr::Dl { .. } | PiAttr::Stop => PiAttr::Rt { prio: 0 },
        other => other,
    }
}

/// The ceiling of an endpoint: the server's attribute raised by every
/// client's.
pub fn endpoint_ceiling(server: PiAttr, clients: impl IntoIterator<Item = PiAttr>) -> PiAttr {
    clients.into_iter().fold(client_ceiling(server), |c, a| c.max_urgent(client_ceiling(a)))
}

/// The level a task of attribute `base` runs at while it serves under
/// `ceiling` (`None` when it is not serving): the more urgent of the two.
/// A task in the deadline class keeps its reservation: it is ordered by
/// deadline, ahead of every level, whatever a ceiling says.
pub fn effective(base: PiAttr, ceiling: Option<PiAttr>) -> PiAttr {
    match (base, ceiling) {
        (PiAttr::Dl { .. }, _) | (_, None) => base,
        (b, Some(c)) => b.max_urgent(c),
    }
}
