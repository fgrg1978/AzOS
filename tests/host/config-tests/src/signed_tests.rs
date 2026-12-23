// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Shares `crate::tests::TEST_LOCK`. Every test touches `azos_config`'s one entry table.

use std::sync::atomic::Ordering;

use azos_config::{
    cfg_apply, cfg_get, cfg_get_u32, cfg_load_verified, ConfigTrust,
    ESTOP_GPIO_PIN_FAIL_CLOSED, CFG_BENCH_BOOT, CFG_ESTOP_GPIO_PIN,
    CFG_OTA_AUTO_RECV_PORT,
};

/// `crate::tests::fresh` returns a guard whose lifetime is that module's. This one is local.
fn fresh() -> std::sync::MutexGuard<'static, ()> {
    let g = crate::tests::TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    azos_config::cfg_load(b"").unwrap();
    g
}

/// `sig_ok = false` must not let the file's keys through.
#[test]
fn fail_closed_disarms_every_dangerous_key() {
    let _g = fresh();
    // `5`, not `255`: `ESTOP_GPIO_PIN_FAIL_CLOSED` is 255, so a hostile 255 would pass whether or not the check ran.
    let hostile: &[u8] = b"estop_gpio_pin=5\n\
                            bench_boot=1\n\
                            ota_auto_recv_port=4444\n\
                            autorun=/fat/HIJACK.ELF\n\
                            behavior_server_ip=6.6.6.6\n\
                            behavior_server_port=6666\n";
    let companion_before = (azos_config::BEHAVIOR_SERVER_PORT.load(Ordering::Relaxed), azos_config::behavior_server_ip_bytes());

    let outcome = cfg_load_verified(hostile, false);
    assert_eq!(outcome, ConfigTrust::FailClosed);
    cfg_apply();

    assert_eq!(
        CFG_ESTOP_GPIO_PIN.load(Ordering::Relaxed),
        ESTOP_GPIO_PIN_FAIL_CLOSED,
        "kill switch state must not follow the untrusted file's requested pin"
    );
    assert!(
        !CFG_BENCH_BOOT.load(Ordering::Relaxed),
        "bench_boot must not arm — the board must still boot, not halt"
    );
    assert_eq!(
        CFG_OTA_AUTO_RECV_PORT.load(Ordering::Relaxed),
        0,
        "no OTA listener may spawn from an unverified file"
    );
    assert_eq!(
        cfg_get(b"autorun").as_deref(),
        None,
        "autorun must be refused — the drivetrain goes to nobody, not to HIJACK.ELF"
    );
    assert_eq!(
        (azos_config::BEHAVIOR_SERVER_PORT.load(Ordering::Relaxed), azos_config::behavior_server_ip_bytes()),
        companion_before,
        "the companion's address is the one peer containment lets a socket reach: an unverified file must not re-point it"
    );
}

#[test]
fn verified_ini_loads_normally() {
    let _g = fresh();
    let ini = b"estop_gpio_pin=12\nsched_hz=50\n";
    let outcome = cfg_load_verified(ini, true);
    assert_eq!(outcome, ConfigTrust::Verified);
    assert_eq!(CFG_ESTOP_GPIO_PIN.load(Ordering::Relaxed), 12);
    assert_eq!(cfg_get_u32(b"sched_hz", 0), 50);
}

/// An empty file still falls back to defaults. `config_auth.rs` used to special-case `n > 0`.
#[test]
fn verified_but_empty_falls_back_to_defaults() {
    let _g = fresh();
    let outcome = cfg_load_verified(b"", true);
    assert_eq!(outcome, ConfigTrust::FailClosed);
    assert_eq!(
        CFG_ESTOP_GPIO_PIN.load(Ordering::Relaxed),
        ESTOP_GPIO_PIN_FAIL_CLOSED
    );
}

/// Sidecar is `DSIG`: "DSIG", algorithm id 1 (Ed25519), length 64, then the signature. Seed is 32 bytes of 0x42.
#[test]
fn topology_key_verifies_a_python_signed_config_ini() {
    const INI_FIXTURE: &[u8] = b"sched_hz=42\nautorun=/fat/GPIODRV.ELF\n";
    // python3 tools/sign/gen_config_sig.py over INI_FIXTURE, priv 32 bytes of 0x42.
    const SIDECAR_HEX: &str =
        "44534947010040009dea6d19f7df00cb36abeeab6f087971af94a3aa96b15210\
         5066ad87a9c8f0979295244b958bafe3683efb7309a8e97968fc51126e1a02c1\
         3e76a447db58f20e";

    const FIXTURE_PUBKEY: [u8; 32] = [
        0x21, 0x52, 0xf8, 0xd1, 0x9b, 0x79, 0x1d, 0x24, 0x45, 0x32, 0x42, 0xe1, 0x5f, 0x2e, 0xab, 0x6c,
        0xb7, 0xcf, 0xfa, 0x7b, 0x6a, 0x5e, 0xd3, 0x00, 0x97, 0x96, 0x0e, 0x06, 0x98, 0x81, 0xdb, 0x12,
    ];

    let sig_bytes = decode_hex(SIDECAR_HEX);
    assert_eq!(sig_bytes.len(), 8 + 64, "a DSIG header and an Ed25519 signature");
    assert_eq!(&sig_bytes[..8], b"DSIG\x01\x00\x40\x00");

    let result = azos_topology::verify_signature(
        INI_FIXTURE,
        &sig_bytes,
        &FIXTURE_PUBKEY,
    );
    assert!(
        result.is_ok(),
        "a signature `gen_config_sig.py` produced over these exact bytes \
         with the fixture seed must verify against its public key — if this \
         fails, the fixture bytes drifted from what was signed or the \
         DSIG wire format changed"
    );

    // One flipped bit must not verify. A verifier that accepts anything would still pass the assert above.
    let mut corrupted = sig_bytes.clone();
    corrupted[8] ^= 0x01; // the first byte of the signature
    assert!(azos_topology::verify_signature(
        INI_FIXTURE,
        &corrupted,
        &FIXTURE_PUBKEY,
    )
    .is_err());

    // The signature covers these exact bytes.
    let mut tampered_ini = INI_FIXTURE.to_vec();
    tampered_ini[0] ^= 0x01;
    assert!(azos_topology::verify_signature(
        &tampered_ini,
        &sig_bytes,
        &FIXTURE_PUBKEY,
    )
    .is_err());
}

fn decode_hex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("valid hex"))
        .collect()
}

/// A repeated key is not loaded. `autorun` stays absent and the pin stays 255.
#[test]
fn verified_but_ambiguous_fails_closed() {
    let _g = fresh();
    let ini: &[u8] = b"estop_gpio_pin=5\nautorun=/fat/A.ELF\nestop_gpio_pin=6\n";
    let outcome = cfg_load_verified(ini, true);
    match outcome {
        ConfigTrust::Rejected(e) => assert_eq!(e.key(), b"estop_gpio_pin"),
        other => panic!("expected Rejected, got {:?}", other),
    }
    cfg_apply();
    assert_eq!(
        CFG_ESTOP_GPIO_PIN.load(Ordering::Relaxed),
        ESTOP_GPIO_PIN_FAIL_CLOSED
    );
    assert_eq!(cfg_get(b"autorun").as_deref(), None, "no line of an ambiguous file runs");
}

/// A file refused whole takes its protections with it, whichever key is the repeated one. One that names none lost none.
///
/// Mutant `rejected-file-lost-nothing`.
#[test]
fn rejected_file_names_lost_protections() {
    use azos_config::{cfg_protection_names, cfg_protections_refused};
    let _g = fresh();
    let lost = |ini: &[u8]| {
        assert!(matches!(cfg_load_verified(ini, true), ConfigTrust::Rejected(_)));
        cfg_protection_names(cfg_protections_refused()).collect::<Vec<_>>()
    };
    assert_eq!(lost(b"watchdog_ms=200\nestop_gpio_pin=5\npid_kp=1\npid_kp=2\n"), ["estop_gpio_pin", "watchdog_ms"]);
    assert!(lost(b"pid_kp=1\npid_kp=2\n").is_empty());
    assert_eq!(cfg_load_verified(b"estop_gpio_pin=x\n", true), ConfigTrust::Verified);
    assert_eq!(cfg_protection_names(cfg_protections_refused()).collect::<Vec<_>>(), ["estop_gpio_pin"]);
    assert_eq!(cfg_load_verified(b"estop_gpio_pin=x\n", false), ConfigTrust::FailClosed);
    assert_eq!(cfg_protections_refused(), 0, "an untrusted file says nothing");
}

// `config_authority_decision` is the whole policy. The kernel only gathers its two inputs.
mod authority {
    use azos_config::{
        config_after_rejected, config_authority_decision, AuthorityLoss as L, ConfigDecision as D,
        ConfigSigCheck as C, DeviceFloor as F,
    };

    const NOT_VALID: [C; 9] =
        [C::NoIni, C::NoSig, C::NoDeviceId, C::V1, C::BadFormat, C::WrongDevice, C::BadSignature, C::TooLarge, C::Unreadable];

    /// No id to bind a signature to, and no record that a signed file was ever accepted.
    #[test]
    fn an_unprovisioned_device_takes_defaults_and_never_latches() {
        for c in NOT_VALID.iter().copied().chain([C::Valid(5)]) {
            assert!(matches!(config_authority_decision(F::Unprovisioned, c), D::Defaults(_)), "{c:?}");
        }
        assert_eq!(config_authority_decision(F::Unprovisioned, C::NoSig), D::Defaults(L::NoSig));
        assert_eq!(config_after_rejected(F::Unprovisioned), None);
    }

    /// Floor 0: a valid sidecar loads and raises the floor. Anything else is defaults.
    #[test]
    fn a_fresh_device_loads_a_valid_file_and_raises_the_floor() {
        assert_eq!(config_authority_decision(F::Provisioned(0), C::Valid(1)), D::Load { counter: 1, raise_floor: true });
        for c in NOT_VALID {
            assert!(matches!(config_authority_decision(F::Provisioned(0), c), D::Defaults(_)), "{c:?}");
        }
        assert_eq!(config_after_rejected(F::Provisioned(0)), None);
    }

    /// Floor 5: counter 5 loads, 6 loads and raises, 4 latches as a replay.
    #[test]
    fn an_older_counter_is_a_replay_and_latches() {
        assert_eq!(config_authority_decision(F::Provisioned(5), C::Valid(5)), D::Load { counter: 5, raise_floor: false });
        assert_eq!(config_authority_decision(F::Provisioned(5), C::Valid(6)), D::Load { counter: 6, raise_floor: true });
        assert_eq!(config_authority_decision(F::Provisioned(5), C::Valid(4)), D::LatchEstop(L::Replay));
    }

    /// Floor >= 1 latches on every way of losing the file, and on a repeated key.
    #[test]
    fn a_lost_signature_on_a_provisioned_device_latches() {
        assert_eq!(config_authority_decision(F::Provisioned(1), C::NoSig), D::LatchEstop(L::NoSig), "NoSig did not latch");
        assert_eq!(config_authority_decision(F::Provisioned(1), C::NoIni), D::LatchEstop(L::NoIni));
        for c in NOT_VALID {
            assert!(matches!(config_authority_decision(F::Provisioned(9), c), D::LatchEstop(_)), "{c:?}");
        }
        assert_eq!(config_after_rejected(F::Provisioned(1)), Some(L::Ambiguous));
    }

    /// `TooLarge` is code 10. Existing codes keep their numbers, so a truncated read does not look like a bad signature.
    #[test]
    fn an_oversized_file_latches_as_too_large_not_as_tampering() {
        assert_eq!(config_authority_decision(F::Provisioned(1), C::TooLarge), D::LatchEstop(L::TooLarge));
        assert_eq!(config_authority_decision(F::Provisioned(0), C::TooLarge), D::Defaults(L::TooLarge));
        assert_eq!(L::TooLarge.code(), 10);
        assert_eq!(L::BadSignature.code(), 7);
    }

    /// A disk error is not an absent file: on an unprovisioned device too, where only `NoIni` lets the boot write defaults.
    #[test]
    fn unreadable_file_own_loss() {
        assert_eq!(config_authority_decision(F::Provisioned(1), C::Unreadable), D::LatchEstop(L::Unreadable));
        assert_eq!(config_authority_decision(F::Provisioned(0), C::Unreadable), D::Defaults(L::Unreadable));
        assert_eq!(config_authority_decision(F::Unprovisioned, C::Unreadable), D::Defaults(L::Unreadable));
        assert_eq!(L::Unreadable.code(), 11);
    }

    #[test]
    fn every_loss_has_its_own_nonzero_code() {
        let all = [L::NoIni, L::NoSig, L::Unprovisioned, L::V1, L::BadFormat, L::WrongDevice,
                   L::BadSignature, L::Replay, L::Ambiguous, L::TooLarge, L::Unreadable];
        let mut codes: Vec<u32> = all.iter().map(|l| l.code()).collect();
        codes.sort();
        codes.dedup();
        assert_eq!(codes.len(), all.len());
        assert!(!codes.contains(&0));
    }
}
