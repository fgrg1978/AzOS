// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_crypto::dice::{chain_replay, Cdi, ChainRole, MeasureEvent};
use azos_crypto::measure::{DmaCounts, STAGE_DMA};
use azos_crypto::measure_log::Log;

const SEED: [u8; 32] = [0x11; 32];
const IMAGE: [u8; 32] = [0xd0; 32];

fn attestation(cdi: &Cdi) -> Option<[u8; 32]> {
    cdi.key_for(ChainRole::Attestation, &IMAGE)
}

const BOOT_ORDER: [(u8, u8); 3] = [(1, 0xa0), (2, 0xb0), (3, 0xc1)];

fn event((stage, byte): (u8, u8)) -> MeasureEvent {
    MeasureEvent { stage, digest: [byte; 32], how: u64::from(byte & 1) }
}

fn booted<const N: usize>(stages: &[(u8, u8)]) -> Log<N> {
    let mut log = Log::new();
    for s in stages {
        assert!(log.push(event(*s)));
    }
    log
}

#[test]
fn log_equals_stage_replay() {
    let log = booted::<8>(&BOOT_ORDER);
    let events = BOOT_ORDER.map(event);
    assert_eq!(log.events(), events);
    // Independent SHA-256 vector over the log label and each stage, digest and little-endian method.
    assert_eq!(log.digest(), [
        0xd8, 0xb8, 0x75, 0x84, 0xea, 0xce, 0x5b, 0xa9, 0x11, 0x6b, 0x2b, 0x81, 0x91, 0x5f, 0x86, 0x11,
        0x1a, 0xb6, 0x2d, 0x80, 0x6d, 0x9f, 0xac, 0xd8, 0x85, 0x4a, 0xa2, 0xfb, 0x31, 0x05, 0x80, 0x81,
    ]);
    let cdi = log.cdi(&SEED).unwrap();
    assert_eq!(cdi.as_bytes(), chain_replay(&events, &SEED).unwrap().as_bytes());
}

#[test]
fn empty_log_is_chain_root() {
    let log = Log::<8>::new();
    assert_eq!(log.cdi(&SEED).unwrap().as_bytes(), Cdi::chain_root(&SEED).unwrap().as_bytes());
}

#[test]
fn skipped_stage_changes_chain() {
    let full = attestation(&booted::<8>(&BOOT_ORDER).cdi(&SEED).unwrap());
    for skip in 0..BOOT_ORDER.len() {
        let mut stages = BOOT_ORDER.to_vec();
        stages.remove(skip);
        let short = attestation(&booted::<8>(&stages).cdi(&SEED).unwrap());
        assert_ne!(short, full, "dropping stage index {skip} must change the attestation key");
    }
}

#[test]
fn stage_order_changes_chain() {
    let a = booted::<8>(&BOOT_ORDER);
    let b = booted::<8>(&[BOOT_ORDER[0], BOOT_ORDER[2], BOOT_ORDER[1]]);
    assert_ne!(attestation(&a.cdi(&SEED).unwrap()), attestation(&b.cdi(&SEED).unwrap()));
    assert_ne!(a.digest(), b.digest());
}

#[test]
fn measurement_changes_chain() {
    let a = booted::<8>(&BOOT_ORDER);
    let b = booted::<8>(&[BOOT_ORDER[0], (2, 0xb2), BOOT_ORDER[2]]);
    assert_ne!(attestation(&a.cdi(&SEED).unwrap()), attestation(&b.cdi(&SEED).unwrap()));
    assert_ne!(a.digest(), b.digest());
}

fn dma_boot(word: u8, counts: DmaCounts) -> Log<4> {
    let mut log = booted(&BOOT_ORDER[..1]);
    let dma = counts.measurement(word & 1 != 0, word & 2 != 0, word & 4 != 0);
    assert_eq!((dma.stage, dma.how), (STAGE_DMA, u64::from(word)));
    assert!(log.push(dma));
    for stage in &BOOT_ORDER[1..] {
        assert!(log.push(event(*stage)));
    }
    log.seal();
    log
}

#[test]
fn dma_posture_changes_cdi() {
    let old = booted::<4>(&BOOT_ORDER).cdi(&SEED).unwrap();
    let mut seen: Vec<Cdi> = Vec::new();
    for word in 0..8 {
        let log = dma_boot(word, DmaCounts::default());
        let cdi = log.cdi(&SEED).unwrap();
        assert!(cdi.as_bytes() != old.as_bytes(), "DMA stage omitted");
        assert!(seen.iter().all(|other| other.as_bytes() != cdi.as_bytes()), "posture bit lost");
        assert_eq!(log.events()[1].digest, azos_crypto::sha256::sha256(&[word]));
        seen.push(cdi);
    }
}

#[test]
fn counts_preserve_sealing() {
    let counts = DmaCounts { blocked: 2, passed: 3, without_iommu: 5, incomplete: false };
    assert_eq!(counts.record(), [0x100, (3 << 32) | 2, 5]);
    let a = dma_boot(1, counts);
    let b = dma_boot(1, DmaCounts::default());
    assert_eq!(a.events().len(), 4);
    let (a, b) = (a.cdi(&SEED).unwrap(), b.cdi(&SEED).unwrap());
    assert!(a.as_bytes() == b.as_bytes(), "inventory changed the sealing CDI");
    assert!(a.key_for(ChainRole::Sealing, &IMAGE).unwrap() == b.key_for(ChainRole::Sealing, &IMAGE).unwrap());
}

#[test]
fn full_log_stays_complete() {
    let log = booted::<3>(&BOOT_ORDER);
    assert!(log.complete());
    assert_eq!(log.events().len(), 3);
    assert!(log.cdi(&SEED).is_some());
}

#[test]
fn overflow_fails_closed() {
    let mut log = booted::<3>(&BOOT_ORDER);
    let before = log.events().to_vec();
    let digest = log.digest();
    assert!(!log.push(event((4, 0xd0))), "the fourth stage does not fit");
    assert!(!log.complete());
    assert!(log.cdi(&SEED).is_none(), "an incomplete chain gives no CDI");
    assert_eq!(log.events(), before, "the first events are not overwritten");
    assert_eq!(log.digest(), digest);
    assert!(!log.push(event((5, 0xe0))), "once lost, no later stage is accepted");
    assert!(log.cdi(&SEED).is_none());
}

#[test]
fn sealed_log_refuses_stages() {
    let mut log = booted::<8>(&BOOT_ORDER[..2]);
    assert!(!log.sealed());
    log.seal();
    assert!(log.sealed());
    let digest = log.digest();
    assert!(!log.push(event(BOOT_ORDER[2])), "a stage after the end of boot");
    assert_eq!(log.events().len(), 2);
    assert!(!log.complete(), "a late stage left out of the chain must not leave the chain complete");
    assert!(log.cdi(&SEED).is_none(), "a chain that omits a stage keys nothing");
    assert_eq!(log.digest(), digest);
}

#[test]
fn call_sites_feed_the_log() {
    const ENTROPY: &str = include_str!("../../../../kernel/src/boot/entropy.rs");
    const CONFIG: &str = include_str!("../../../../kernel/src/boot/config_auth.rs");
    const TOPOLOGY: &str = include_str!("../../../../kernel/src/boot/topology.rs");
    const KEYS: &str = include_str!("../../../../kernel/src/boot/keys.rs");
    const MEASURE: &str = include_str!("../../../../kernel/src/boot/measure.rs");
    assert!(MEASURE.contains("azos_decision::record(Rule::MeasuredBoot, verdict, event.how as u32, counts.record())"));
    assert_eq!(ENTROPY.matches("measure::kernel()").count(), 1);
    assert_eq!(CONFIG.matches("measure::config(").count(), 1);
    assert_eq!(TOPOLOGY.matches("measure::topology(").count(), 2, "built-in and signed paths");
    assert_eq!(KEYS.matches("set_measured_chain(super::measure::chain_cdi)").count(), 1);
    assert_eq!(KEYS.matches("measure::finish()").count(), 1);
    for (stage, call) in [("KERNEL", "stage(KERNEL,"), ("CONFIG", "stage(CONFIG,"), ("TOPOLOGY", "stage(TOPOLOGY,")] {
        assert!(MEASURE.contains(call), "{stage} reaches the log");
    }
    assert!(MEASURE.contains("super::tpm::extend_stage(number, digest, how)"), "a TPM gets the same stage");
    assert_eq!(MEASURE.matches("log.seal()").count(), 1, "finish seals the log");
    assert_eq!(MEASURE.matches("kernel_measurement(isa::image_id(), isa::build_id, isa::text_hash)").count(), 1);
}

#[test]
fn chain_finishes_after_stages() {
    const SCHED_INIT: &str = include_str!("../../../../kernel/src/boot/sched_init.rs");
    let topology = SCHED_INIT.find("    let installed = install_topology(num_cpus, dtb_ptr);").expect("topology installed here");
    let keys = SCHED_INIT.find("boot::keys::install_keystore_roots()").expect("keys installed here");
    assert!(topology < keys);
}
