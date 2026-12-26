// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Which I2C and SPI devices the topology marks as actuators (`class = "actuator"`), and the kernel's own look at who
//! moves a marked output: only an actuation row may, whatever a capability says. The rule
//! `bus-actuator-outside-actuation-row` refuses the grant when the topology is read; this refuses the write
//! when a row holds the capability anyway (a capability moved or derived at run time).
//! The record names the row, the device and the op, never the bytes written.

use azos_decision::{Rule, Verdict};

fn is_device(grant: &azos_topology::CapSpec<'_>, iface: u16, badge: u32) -> bool {
    azos_devif::parse_target(grant.target.as_str()).is_some_and(|(i, b)| i.key == iface && b == badge)
}

/// Does the topology mark device `badge` of the bus interface with host key `iface` as an actuator?
pub fn marked(iface: u16, badge: u32) -> bool {
    position(iface, badge).is_some()
}

/// Which of the marked bus devices it is, by the first grant that marks it. Below `MAX_CAPS_TOTAL`.
pub fn position(iface: u16, badge: u32) -> Option<usize> {
    position_in(azos_topology::get()?, iface, badge)
}

/// [`position`] over `topo`.
pub fn position_in(topo: &azos_topology::Topology<'_>, iface: u16, badge: u32) -> Option<usize> {
    topo.actuator_devices().position(|c| is_device(c, iface, badge))
}

/// May task `tid` move marked output `badge` of `iface` by op `op`? Its row must be an actuation row, and a task with no
/// row has none. A refusal is recorded.
pub fn row_admitted(tid: u32, iface: u16, badge: u32, op: u32) -> bool {
    if cfg!(feature = "i2c-actuator-gate-off-canary") {
        return true;
    }
    let row = azos_sched::seed_row::row_of(tid);
    let spec = row.and_then(|r| azos_topology::get()?.tasks().get(r));
    if spec.is_some_and(azos_topology::neverallow::is_actuation_row) {
        return true;
    }
    azos_decision::record_keyed(
        Rule::Neverallow,
        Verdict::Refuse,
        tid,
        crate::denial::durable_bucket(tid),
        [row.map_or(u64::MAX, |r| r as u64), u64::from(iface) << 32 | u64::from(badge), u64::from(op)],
    );
    false
}
