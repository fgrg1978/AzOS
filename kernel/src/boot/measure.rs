// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Measured boot with or without a TPM. Each stage (kernel, DMA posture, configuration, topology) appends an event to a fixed log (Kconfig `MEASURE_LOG_MAX`) and, with a TPM, extends its PCR (`tpm.rs`). The log replays into the DICE chain ([`chain_cdi`]) that attestation and sealing derive from, so another kernel, configuration or topology is another chain. The node's pinned link identity does not derive from it (`azos_crypto::dice::LinkIdentity`): the topology stage hashes the file that holds the pins. `azos_syscall::link_key` serves a node key only while the chain is complete: a stage the log cannot hold leaves no chain and no node key this boot.
//! [`finish`] seals the log and records the event count and the first eight bytes of the public log digest in a stage 0 `Rule::MeasuredBoot` decision.

use azos_crypto::dice::{kernel_measurement, Cdi, MeasureEvent};
use azos_crypto::measure::{digest_prefix, CHAIN_RECORD, LOG_FULL, LOG_SEALED, STAGE_CONFIG, STAGE_KERNEL, STAGE_TOPOLOGY};
use azos_crypto::measure_log::Log;
use azos_decision::{Rule, Verdict};
use azos_records::{kerr, kprintln};
use azos_sync::SpinLock;

use super::isa;

pub(super) const KERNEL: u8 = STAGE_KERNEL;
pub(super) const CONFIG: u8 = STAGE_CONFIG;
pub(super) const TOPOLOGY: u8 = STAGE_TOPOLOGY;

const _: () = assert!(azos_limits::MEASURE_LOG_MAX >= 4);

static LOG: SpinLock<Log<{ azos_limits::MEASURE_LOG_MAX as usize }>> = SpinLock::new(Log::new());

fn stage(number: u8, digest: [u8; 32], how: u64) {
    let refused = {
        let mut log = LOG.lock();
        (!log.push(MeasureEvent { stage: number, digest, how })).then(|| log.sealed())
    };
    match refused {
        Some(true) => {
            azos_decision::record(Rule::MeasuredBoot, Verdict::Refuse, 0, [u64::from(number), digest_prefix(&digest), LOG_SEALED]);
            kerr!("[MEASURE] stage {} came after the chain was final: not in the chain, no node key this boot", number);
        }
        Some(false) => {
            azos_decision::record(Rule::MeasuredBoot, Verdict::Refuse, 0, [u64::from(number), digest_prefix(&digest), LOG_FULL]);
            kerr!("[MEASURE] stage {} does not fit the log (MEASURE_LOG_MAX {}): no node key this boot",
                  number, azos_limits::MEASURE_LOG_MAX);
        }
        None => {}
    }
    #[cfg(feature = "tpm")]
    super::tpm::extend_stage(number, digest, how);
}

/// The kernel image, once, after the TPM probe and before the configuration is read. The line tells two kernels apart on the console.
pub(crate) fn kernel() {
    let (digest, how) = kernel_measurement(isa::image_id(), isa::build_id, isa::text_hash);
    kprintln!("[MEASURE] kernel image {:016x}", digest_prefix(&digest));
    stage(KERNEL, digest, how);
}

/// Snapshot after device discovery, including on machines without PCI.
pub(super) fn dma(counts: azos_crypto::measure::DmaCounts) {
    let event = counts.measurement(azos_limits::DEVICE_FAIL_CLOSED, azos_limits::IOMMU_BYPASS, azos_limits::DMA_RING3_WITHOUT_IOMMU);
    stage(event.stage, event.digest, event.how);
    let verdict = if counts.incomplete { Verdict::Refuse } else { Verdict::Admit };
    azos_decision::record(Rule::MeasuredBoot, verdict, event.how as u32, counts.record());
    kprintln!("[MEASURE] DMA posture {}: {} blocked, {} pass-through, {} without IOMMU, complete={}",
              event.how, counts.blocked, counts.passed, counts.without_iommu, !counts.incomplete);
}

/// Configuration the boot loaded. `Some`: CONFIG.INI bytes whose signature verified. `None`: factory defaults.
pub(crate) fn config(ini: Option<&[u8]>) {
    match ini {
        Some(b) => stage(CONFIG, azos_crypto::sha256::sha256(b), 0),
        None => stage(CONFIG, azos_crypto::sha256::sha256(b"azos:config:factory-defaults"), 1),
    }
}

/// Topology the boot installed. `Some`: CAPS.TOM of the signed set (it binds SCHED.TOM's hash). `None`: the built-in topology.
pub(crate) fn topology(caps: Option<&[u8]>) {
    match caps {
        Some(b) => stage(TOPOLOGY, azos_crypto::sha256::sha256(b), 0),
        None => stage(TOPOLOGY, azos_crypto::sha256::sha256(b"azos:topology:builtin"), 1),
    }
}

/// The measured chain's final CDI from the raw board seed; `None` when a stage was lost.
pub(crate) fn chain_cdi(seed: &[u8; 32]) -> Option<Cdi> {
    LOG.lock().cdi(seed)
}

/// The boot's stages are all in: seal the log, close their PCRs and record the chain's digest. Once, at the end of boot, after the keystore root was read under them.
pub(crate) fn finish() {
    let (digest, events, complete) = {
        let mut log = LOG.lock();
        log.seal();
        (log.digest(), log.events().len(), log.complete())
    };
    #[cfg(feature = "tpm")]
    super::tpm::close_stages();
    let verdict = if complete { Verdict::Admit } else { Verdict::Refuse };
    azos_decision::record(Rule::MeasuredBoot, verdict, 0, [CHAIN_RECORD, digest_prefix(&digest), events as u64]);
    kprintln!("[MEASURE] chain of {} stages, digest {:016x}", events, digest_prefix(&digest));
}
