// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Ring-3 port I/O: one [`PortGrant`] per task slot, loaded on every switch. A new slot starts with no port. Only the native ABI opens a range, so an in-place `execve` never carries one.
//! A capability leaving its table closes the range in threads of that table. Sets take new keys, this CPU reloads at once, and other CPUs reload from an IPI, so no thread runs a revoked port past the next instruction after the interrupt. Where [`PORTS`] is 0 the table is empty and [`enable`] refuses.

use azos_arch_api::ioport::{PortGrant, PORTS};
use azos_arch_api::{Interrupts, IoPorts};

use crate::task::MAX_TASKS;

/// Slots with a set: every task slot where the ISA has ports, none elsewhere.
const SLOTS: usize = if PORTS == 0 { 0 } else { MAX_TASKS };

static GRANTS: [PortGrant; SLOTS] = [const { PortGrant::new() }; SLOTS];

/// The set of a slot past [`SLOTS`] (the idle tasks): no port.
static NONE: PortGrant = PortGrant::new();

/// Why [`enable`] refused.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum EnableError {
    /// The ISA has no port space, or the range runs past [`PORTS`].
    NoPorts,
    /// The thread already holds Kconfig `X86_IOPORT_RANGES` ranges.
    Full,
}

/// CPU `cpu` is about to run slot `next`. Interrupts are off.
#[inline(always)]
pub fn switch(cpu: usize, next: usize) {
    if SLOTS == 0 {
        return;
    }
    azos_arch::ARCH.io_ports_load(cpu, GRANTS.get(next).unwrap_or(&NONE));
}

/// Open `first..=last` for the calling thread and load it before the return to ring 3. The caller holds `table`'s lock, which [`revoke`] also holds, so the capability cannot disappear between the check and the open.
pub fn enable(first: u16, last: u16, table: u32) -> Result<(), EnableError> {
    if SLOTS == 0 || last as u32 >= PORTS || first > last {
        return Err(EnableError::NoPorts);
    }
    let irq = azos_arch::ARCH.disable_all();
    let r = match crate::scheduler::current_slot().and_then(|me| GRANTS.get(me)) {
        Some(g) => match g.add(first, last, table) {
            Ok(_) => {
                azos_arch::ARCH.io_ports_load(crate::smp::current_cpu_id(), g);
                Ok(())
            }
            Err(_) => Err(EnableError::Full),
        },
        None => Err(EnableError::NoPorts),
    };
    azos_arch::ARCH.restore(irq);
    r
}

/// Close `first..=last` in every thread of `table` that opened it. Sets take new keys. This CPU reloads now. Other online CPUs get an IPI ([`refresh`]). Holds the table lock, so an [`enable`] on the same table is wholly before or after. Returns how many threads lost a range.
pub fn revoke(table: u32, first: u16, last: u16) -> usize {
    if SLOTS == 0 {
        return 0;
    }
    let irq = azos_arch::ARCH.disable_all();
    let closed = GRANTS.iter().filter(|g| g.remove_within(table, first, last)).count();
    if closed != 0 {
        let me = crate::smp::current_cpu_id();
        load_current(me);
        // The new keys are visible before the IPI. On x86_64 an xAPIC ICR write is a store after them, and an x2APIC write is fenced by `apic::send_raw`.
        for cpu in (0..azos_percpu::nr_cpu_ids()).filter(|&c| c != me && azos_percpu::cpu_online(c)) {
            azos_arch::ARCH.send_ipi(cpu);
        }
    }
    azos_arch::ARCH.restore(irq);
    closed
}

/// [`revoke`] on another CPU may have changed the running thread's set. Load it again. An IPI's work.
#[inline]
pub fn refresh() {
    if SLOTS == 0 {
        return;
    }
    let irq = azos_arch::ARCH.disable_all();
    load_current(crate::smp::current_cpu_id());
    azos_arch::ARCH.restore(irq);
}

/// Load the set of the thread running on `cpu`. The caller's own CPU, interrupts off.
fn load_current(cpu: usize) {
    if let Some(me) = crate::scheduler::current_slot() {
        switch(cpu, me);
    }
}

/// Slot `idx` is new: no port open. A CPU still holding the old bitmap never shows it again, because the next set takes a new key.
pub fn reset(idx: usize) {
    if let Some(g) = GRANTS.get(idx) {
        g.clear();
    }
}
