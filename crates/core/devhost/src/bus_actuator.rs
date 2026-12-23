// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The kernel's own look at a write to an I2C or SPI device the topology marks as an actuator
//! (`class = "actuator"`): only an actuation row may write it, whatever a capability says. The rule
//! `bus-actuator-outside-actuation-row` refuses the grant when the topology is read; this refuses the write
//! when a row holds the capability anyway (a capability moved or derived at run time).
//! The record names the row, the device and the op, never the bytes written. An admitted write is also the row's
//! proof of life for [`crate::bus_stale`].

use azos_decision::{Rule, Verdict};

fn is_device(grant: &azos_topology::CapSpec<'_>, iface: u16, badge: u32) -> bool {
    azos_devif::parse_target(grant.target.as_str()).is_some_and(|(i, b)| i.key == iface && b == badge)
}

/// May task `tid` write device `badge` of the interface with host key `iface` by op `op`? A device nobody marks
/// is open to the capability alone; a marked one needs the caller's row to be an actuation row, and a caller
/// with no row has none. A refusal is recorded.
pub fn write_admitted(tid: u32, iface: u16, badge: u32, op: u32) -> bool {
    if cfg!(feature = "i2c-actuator-gate-off-canary") {
        return true;
    }
    let Some(topo) = azos_topology::get() else { return true };
    if !topo.actuator_devices().any(|c| is_device(c, iface, badge)) {
        return true;
    }
    let row = azos_sched::seed_row::row_of(tid);
    if row.and_then(|r| topo.tasks().get(r)).is_some_and(azos_topology::neverallow::is_actuation_row) {
        if let Some(r) = row {
            crate::bus_stale::note_write(r);
        }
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
