// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What a guest asks of KVM per CPU (`azos_arch::ext::pv`).

/// This CPU, before it takes shootdowns: its record goes to the host (Kconfig `X86_PV_TLB_FLUSH`).
pub(crate) fn start_this_cpu(cpu: usize) {
    if azos_limits::X86_PV_TLB_FLUSH && azos_arch::ext::pv::start_steal(cpu) && cpu == 0 {
        azos_records::kprintln!("[TLB] KVM flushes a CPU that is off its processor: a shootdown does not wait for it");
    }
}
