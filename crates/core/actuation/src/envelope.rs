// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Deletes, a Domain's first off-node packet, config writes, update steps, and real-time reservations are held to the Domain's `[envelope.NAME]` row. No topology row, no class row, or the kernel's own work is held to nothing. A task that has ended is refused every kind.

use azos_common::envelope::{DeleteOp, DestClass};
use azos_topology::EffectKind;

use azos_common::envelope::Ask;

use crate::effect_gate::{
    self, Class, Effect, Standing, ENVELOPE_FULL, KIND_CONFIG_WRITE, KIND_MACHINE_POWER, KIND_NET_EGRESS, KIND_OTA_APPLY,
    KIND_RT_TIME, KIND_STORAGE_DELETE,
};
use crate::standing::{self, Tasks};

// The ceiling words are the topology's own: `Envelope::Full` to `Contained`.
const _: () = {
    assert!(azos_topology::Envelope::Full as u8 == ENVELOPE_FULL);
    assert!(azos_topology::Envelope::Contained as u8 == azos_common::envelope::LEVELS - 1);
};

struct Live;

impl Tasks for Live {
    fn slot(&self, tid: u32) -> Option<usize> {
        azos_sched::idx_for_tid(tid)
    }
    fn leader(&self, slot: usize, tid: u32) -> u32 {
        azos_sched::group::proc_of(slot, tid)
    }
    fn row(&self, leader: u32) -> Option<usize> {
        azos_sched::seed_row::row_of(leader)
    }
    fn ending(&self, slot: usize) -> bool {
        azos_sched::scheduler::slot_is_exiting(slot)
    }
    fn caller(&self) -> u32 {
        azos_sched::current_task_tid()
    }
    fn still(&self, slot: usize, tid: u32) -> bool {
        // What the slot's next task wrote over any answer above was written after the slot changed hands, so it shows here.
        core::sync::atomic::fence(core::sync::atomic::Ordering::Acquire);
        azos_sched::scheduler::slot_holds(slot, tid)
    }
}

fn standing_of(tid: u32, kind: u8) -> Standing {
    // The boot writes and deletes before there is a topology: the kernel's own effects, held to no row.
    let Some(topo) = azos_topology::peek() else { return Standing::NoRow };
    standing::standing(&Live, tid, |row| {
        let effect = match kind {
            KIND_STORAGE_DELETE => EffectKind::Delete,
            KIND_NET_EGRESS => EffectKind::Egress,
            KIND_CONFIG_WRITE => EffectKind::Config,
            KIND_OTA_APPLY => EffectKind::Ota,
            KIND_RT_TIME => EffectKind::RtTime,
            _ => return None,
        };
        Some(topo.effect_ceiling(topo.tasks().get(row)?.class_name.as_bytes(), effect) as u8)
    })
}

/// The caller's delete. The kernel installs it after [`install`] has armed the probe.
pub fn delete_gate(op: DeleteOp, volume: u64) -> bool {
    let e = Effect {
        kind: KIND_STORAGE_DELETE,
        class: effect_gate::class_of(KIND_STORAGE_DELETE, op as u16),
        subject: op as u16,
        tid: azos_sched::current_task_tid(),
        a0: volume as u32,
        a1: 0,
    };
    effect_gate::record(&e).is_ok()
}

fn egress_gate(owner: u32, class: DestClass, dest: u32, port: u16) -> bool {
    let e = Effect {
        kind: KIND_NET_EGRESS,
        class: Class::Reversible,
        subject: port,
        tid: owner,
        a0: dest,
        a1: class as u32,
    };
    let ok = effect_gate::record(&e).is_ok();
    if ok && azos_records::SECURITY {
        // Rate-cap share is the owner's root Domain. A gone task is `NONE`.
        let domain = azos_sched::domain::root_of(azos_sched::domain_of_tid(owner));
        azos_decision::record_keyed(
            azos_decision::Rule::EnvelopeEgress,
            azos_decision::Verdict::Admit,
            owner,
            domain,
            [dest as u64, class as u64, 0],
        );
    }
    ok
}

/// A config write or an update step is the caller's. A reservation names the task it admits.
fn ask_gate(ask: Ask) -> bool {
    let e = match ask {
        Ask::Config { op, key } => Effect {
            kind: KIND_CONFIG_WRITE,
            class: Class::Reversible,
            subject: op as u16,
            tid: azos_sched::current_task_tid(),
            a0: key as u32,
            a1: (key >> 32) as u32,
        },
        Ask::Ota { op, slot } => Effect {
            kind: KIND_OTA_APPLY,
            class: effect_gate::class_of(KIND_OTA_APPLY, op as u16),
            subject: op as u16,
            tid: azos_sched::current_task_tid(),
            a0: slot as u32,
            a1: 0,
        },
        Ask::RtTime { tid, density_ppm } | Ask::RtTimeDry { tid, density_ppm } => {
            Effect { kind: KIND_RT_TIME, class: Class::Reversible, subject: 0, tid, a0: density_ppm, a1: 0 }
        }
        Ask::Power { op, tid } => Effect { kind: KIND_MACHINE_POWER, class: Class::Reversible, subject: op as u16, tid, a0: 0, a1: 0 },
    };
    if matches!(ask, Ask::RtTimeDry { .. }) {
        return effect_gate::dry_run(&e, &effect_gate::Timing::NONE).why.is_none();
    }
    effect_gate::record(&e).is_ok()
}

fn egress_level(owner: u32) -> u8 {
    effect_gate::level_of(owner, KIND_NET_EGRESS)
}

/// Install the probe and the egress and ask gates. The delete gate is the kernel's to install.
/// `link_send_exempt` keeps the companion link out of the re-check: a rising level must not cut the operator's clear.
pub(crate) fn install(link_send_exempt: fn(fd: i32) -> bool) {
    effect_gate::set_envelope_probe(standing_of);
    azos_net::socket::set_egress_gate(egress_gate);
    azos_net::socket::set_egress_level_probe(egress_level);
    azos_net::socket::set_egress_exempt_probe(link_send_exempt);
    azos_common::envelope::set_ask_gate(ask_gate);
}
