// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Envelope wiring (Kconfig `EFFECT_WRITE_AHEAD`): deletes, a Domain's first
//! off-node packet, config writes, update steps, and real-time reservations
//! are held to the Domain's `[envelope.NAME]` row. Callers below this crate
//! ask through hooks installed here. No topology row, no class row, or the
//! kernel's own work answers `full`.

use azos_common::envelope::{DeleteOp, DestClass};
use azos_topology::EffectKind;

use azos_common::envelope::Ask;

use crate::effect_gate::{
    self, Class, Effect, ENVELOPE_FULL, KIND_CONFIG_WRITE, KIND_NET_EGRESS, KIND_OTA_APPLY, KIND_RT_TIME,
    KIND_STORAGE_DELETE,
};

// The ceiling words are the topology's own: `Envelope::Full` to `Contained`.
const _: () = {
    assert!(azos_topology::Envelope::Full as u8 == ENVELOPE_FULL);
    assert!(azos_topology::Envelope::Contained as u8 == azos_common::envelope::LEVELS - 1);
};

/// The level of the row that holds effects of `kind` for the Domain `tid`
/// runs in; `full` when nothing does.
fn level(tid: u32, kind: u8) -> u8 {
    let Some(topo) = azos_topology::get() else { return ENVELOPE_FULL };
    let Some(row) = azos_sched::seed_row::row_of(azos_sched::group::proc_tid(tid)) else {
        return ENVELOPE_FULL;
    };
    let Some(task) = topo.tasks().get(row) else { return ENVELOPE_FULL };
    let effect = match kind {
        KIND_STORAGE_DELETE => EffectKind::Delete,
        KIND_NET_EGRESS => EffectKind::Egress,
        KIND_CONFIG_WRITE => EffectKind::Config,
        KIND_OTA_APPLY => EffectKind::Ota,
        KIND_RT_TIME => EffectKind::RtTime,
        _ => return ENVELOPE_FULL,
    };
    topo.effect_ceiling(task.class_name.as_bytes(), effect) as u8
}

/// `azos_fs`'s delete gate: the change runs in the caller's context. The
/// kernel installs it (`boot::seams`), after [`install`] has armed the probe.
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

/// `azos_net`'s egress gate: the socket's owner is the Domain's task. A
/// destination let out is a security record too (Kconfig `SEC_LOG`), each
/// time a socket starts talking to it, whatever the Domain's row: the
/// refusal is the gate's own record.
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
        let domain = azos_sched::idx_for_tid(owner)
            .map_or(azos_sched::domain::NONE, |i| azos_sched::domain::root_of(azos_sched::task_domain(i)));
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

/// The ask gate: a configuration write or an update step is the calling
/// task's own (the config and OTA calls run in the caller's context), a
/// reservation names the task it admits.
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
        Ask::RtTime { tid, density_ppm } => {
            Effect { kind: KIND_RT_TIME, class: Class::Reversible, subject: 0, tid, a0: density_ppm, a1: 0 }
        }
    };
    effect_gate::record(&e).is_ok()
}

/// The level the gate holds `owner`'s packets to.
fn egress_level(owner: u32) -> u8 {
    effect_gate::level_of(owner, KIND_NET_EGRESS)
}

/// Install the probe and the egress and ask gates (boot, once, from
/// `gate::install`); the delete gate is the kernel's to install.
/// `link_send_exempt` keeps the companion link's sends out of the envelope
/// re-check: a level that rises mid-stream must not cut the link that carries
/// the operator's clear.
pub(crate) fn install(link_send_exempt: fn(fd: i32) -> bool) {
    effect_gate::set_envelope_probe(level);
    azos_net::socket::set_egress_gate(egress_gate);
    azos_net::socket::set_egress_level_probe(egress_level);
    azos_net::socket::set_egress_exempt_probe(link_send_exempt);
    azos_common::envelope::set_ask_gate(ask_gate);
}
