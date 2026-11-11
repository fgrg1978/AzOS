// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Host-side tests for `azos_config::signed::cfg_load_verified` —
//! W2-B5.
//!
//! Shares `crate::tests::TEST_LOCK` (see that module's doc) instead of a
//! lock of its own: every test here, like every test in `crate::tests`,
//! touches `azos_config`'s one `static mut` entry table, so two
//! independent locks would let a test from each file run concurrently and
//! corrupt each other's view of that table.

use std::sync::atomic::Ordering;

use azos_config::{
    cfg_apply, cfg_get, cfg_get_u32, cfg_load_verified, ConfigTrust,
    ESTOP_GPIO_PIN_FAIL_CLOSED, CFG_BENCH_BOOT, CFG_ESTOP_GPIO_PIN,
    CFG_OTA_AUTO_RECV_PORT,
};

/// Acquire the shared lock and reset the table, same contract as
/// `crate::tests::fresh()` (not reused directly: it returns a guard typed
/// to that module's own lifetime elision, and re-deriving it here is one
/// line versus changing that function's signature).
fn fresh() -> std::sync::MutexGuard<'static, ()> {
    let g = crate::tests::TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    azos_config::cfg_load(b"").unwrap();
    g
}

/// RED before `cfg_load_verified` existed: `kernel/src/boot/config_auth.rs` called
/// `azos_config::cfg_load(&buf[..n])` on whatever bytes it read back
/// from `/fat/CONFIG.INI`, unconditionally — this exact "hostile" INI
/// would have armed every one of the four keys below. GREEN now: with
/// `sig_ok = false`, none of the untrusted bytes ever reach `cfg_load`,
/// and every dangerous key reads back at its safe value.
#[test]
fn fail_closed_disarms_every_dangerous_key() {
    let _g = fresh();
    // `estop_gpio_pin=5`, not `255`: this crate's `ESTOP_GPIO_PIN_FAIL_CLOSED`
    // constant IS `255` today (no board in this tree wires a real switch —
    // see that constant's doc), so a hostile value of `255` would pass this
    // assertion whether or not the authority check ran at all. `5` proves
    // the untrusted file's request is IGNORED, not merely that it happens
    // to coincide with the safe value.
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
        cfg_get(b"autorun"),
        None,
        "autorun must be refused — the drivetrain goes to nobody, not to HIJACK.ELF"
    );
    assert_eq!(
        (azos_config::BEHAVIOR_SERVER_PORT.load(Ordering::Relaxed), azos_config::behavior_server_ip_bytes()),
        companion_before,
        "the companion's address is the one peer containment lets a socket reach: an unverified file must not re-point it"
    );
}

/// A verified INI is loaded and applied exactly as `cfg_load`+`cfg_apply`
/// always have — the signature check must not change ordinary behaviour
/// for a signature that DOES verify.
#[test]
fn verified_ini_loads_normally() {
    let _g = fresh();
    let ini = b"estop_gpio_pin=12\nsched_hz=50\n";
    let outcome = cfg_load_verified(ini, true);
    assert_eq!(outcome, ConfigTrust::Verified);
    assert_eq!(CFG_ESTOP_GPIO_PIN.load(Ordering::Relaxed), 12);
    assert_eq!(cfg_get_u32(b"sched_hz", 0), 50);
}

/// `sig_ok = true` with an empty file (nothing was meaningfully signed
/// either way) still falls back to defaults rather than clearing the
/// store to nothing — matches the pre-existing "empty CONFIG.INI ⇒
/// generate defaults" boot behaviour verbatim (`kernel/src/boot/config_auth.rs`'s
/// `n > 0` check), now inside `cfg_load_verified` instead of duplicated
/// at the call site.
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

/// End-to-end proof that the SIGNING half (`tools/sign/gen_config_sig.py`) and
/// the VERIFYING half (`azos_topology::verify_signature`, which
/// `kernel/src/boot/config_auth.rs` calls before ever calling
/// `cfg_load_verified`) actually agree.
///
/// Fixture: `python3 tools/sign/gen_config_sig.py` was run once, by hand, over
/// the exact 37 bytes below, with a fixed fixture seed (32 bytes of 0x42; not
/// `tools/keys/test_priv.bin`, which is generated per clone). The resulting
/// signature is pasted as a hex literal so this test has no runtime
/// dependency on Python or the key files being present —
/// it proves the WIRE FORMAT the two tools agree on, not that the tool
/// still runs today. If this test ever needs regenerating: change
/// `INI_FIXTURE`, re-run the command in the comment below, and paste the
/// new hex. The sidecar is a `DSIG` (`azos_crypto::sig`): "DSIG", the
/// algorithm id (1, Ed25519), the signature length (64), the signature.
///
/// `azos_config` itself takes no dependency on
/// `azos_topology`/`azos_crypto` (see `signed.rs`'s module doc) —
/// this crate (`config-tests`) already depends on neither, so this test
/// pulls `azos_topology` in directly rather than asking the crate
/// under test to.
#[test]
fn topology_key_verifies_a_python_signed_config_ini() {
    const INI_FIXTURE: &[u8] = b"sched_hz=42\nautorun=/fat/GPIODRV.ELF\n";
    // Generated by:
    //   python3 tools/sign/gen_config_sig.py <fixture written to INI_FIXTURE's
    //   exact bytes> --priv <file holding 32 bytes of 0x42>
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

    // And the fail-closed direction: one flipped bit must NOT verify —
    // otherwise this test would pass for a verifier that accepts anything.
    let mut corrupted = sig_bytes.clone();
    corrupted[8] ^= 0x01; // the first byte of the signature
    assert!(azos_topology::verify_signature(
        INI_FIXTURE,
        &corrupted,
        &FIXTURE_PUBKEY,
    )
    .is_err());

    // And a byte-flip in the PAYLOAD must not verify either — the
    // signature covers the exact bytes, not a hash the parser could be
    // fooled about.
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

/// A signed file that repeats a key is ambiguous: it is NOT loaded, the store
/// holds the factory defaults, and the kill switch is forced to its
/// fail-closed pin, exactly as for an unverified file (HERM).
/// Anchored on values only the refusal can produce: `autorun` absent although
/// the first (and second) line set it, and the pin 255 although both lines
/// asked for 5 or 6.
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
    assert_eq!(cfg_get(b"autorun"), None, "no line of an ambiguous file runs");
}

// ── Replay protection and a fail-closed that latches ─────────────
//
// `config_authority_decision` is the whole policy (hardware root of trust: the config authority is one decision); the
// kernel only gathers its two inputs. These pin every cell of the table.

mod authority {
    use azos_config::{
        config_after_rejected, config_authority_decision, AuthorityLoss as L, ConfigDecision as D,
        ConfigSigCheck as C, DeviceFloor as F,
    };

    const NOT_VALID: [C; 8] =
        [C::NoIni, C::NoSig, C::NoDeviceId, C::V1, C::BadFormat, C::WrongDevice, C::BadSignature, C::TooLarge];

    /// No device record: nothing can be loaded (there is no id to bind a
    /// signature to) and nothing latches (no record says a signed file was
    /// ever accepted) — the earlier defaults.
    #[test]
    fn an_unprovisioned_device_takes_defaults_and_never_latches() {
        for c in NOT_VALID.iter().copied().chain([C::Valid(5)]) {
            assert!(matches!(config_authority_decision(F::Unprovisioned, c), D::Defaults(_)), "{c:?}");
        }
        assert_eq!(config_authority_decision(F::Unprovisioned, C::NoSig), D::Defaults(L::NoSig));
        assert_eq!(config_after_rejected(F::Unprovisioned), None);
    }

    /// Floor 0 (provisioned, nothing accepted yet): a valid sidecar loads and
    /// raises the floor to its counter; anything else is defaults, no latch.
    #[test]
    fn a_fresh_device_loads_a_valid_file_and_raises_the_floor() {
        assert_eq!(config_authority_decision(F::Provisioned(0), C::Valid(1)), D::Load { counter: 1, raise_floor: true });
        for c in NOT_VALID {
            assert!(matches!(config_authority_decision(F::Provisioned(0), c), D::Defaults(_)), "{c:?}");
        }
        assert_eq!(config_after_rejected(F::Provisioned(0)), None);
    }

    /// **The replay.** Floor 5: counter 5 loads without raising, 6 loads and
    /// raises, 4 — an older, validly signed file — latches as a replay.
    ///
    /// **Canary (by hand).** Change the `c >= f` guard to `true`:
    /// red on the counter-4 assertion (it loads).
    #[test]
    fn an_older_counter_is_a_replay_and_latches() {
        assert_eq!(config_authority_decision(F::Provisioned(5), C::Valid(5)), D::Load { counter: 5, raise_floor: false });
        assert_eq!(config_authority_decision(F::Provisioned(5), C::Valid(6)), D::Load { counter: 6, raise_floor: true });
        assert_eq!(config_authority_decision(F::Provisioned(5), C::Valid(4)), D::LatchEstop(L::Replay));
    }

    /// **The deletion.** A device that accepted a signed file before (floor
    /// >= 1) latches on every way of losing it — CONFIG.SIG deleted,
    /// CONFIG.INI deleted, tampered, v1, malformed, another device's — and on
    /// a signed file that repeats a key.
    ///
    /// **Canary (by hand).** Make the `_ if f == 0` arm `_ =>`
    /// (always defaults): red on "NoSig did not latch".
    #[test]
    fn a_lost_signature_on_a_provisioned_device_latches() {
        assert_eq!(config_authority_decision(F::Provisioned(1), C::NoSig), D::LatchEstop(L::NoSig), "NoSig did not latch");
        assert_eq!(config_authority_decision(F::Provisioned(1), C::NoIni), D::LatchEstop(L::NoIni));
        for c in NOT_VALID {
            assert!(matches!(config_authority_decision(F::Provisioned(9), c), D::LatchEstop(_)), "{c:?}");
        }
        assert_eq!(config_after_rejected(F::Provisioned(1)), Some(L::Ambiguous));
    }

    /// **The oversized file**. A CONFIG.INI larger than the
    /// boot reads was not verified at all: on a provisioned device it still
    /// latches (the authority is gone), but the durable record and the log
    /// say `TooLarge`, not a signature that failed, so it does not read as
    /// tampering. The code is new (10): existing codes keep their numbers.
    ///
    /// **Canary.** Map `ConfigSigCheck::TooLarge` to
    /// `AuthorityLoss::BadSignature` in `loss_of` (what a truncated read
    /// used to produce): red on the first assertion.
    #[test]
    fn an_oversized_file_latches_as_too_large_not_as_tampering() {
        assert_eq!(config_authority_decision(F::Provisioned(1), C::TooLarge), D::LatchEstop(L::TooLarge));
        assert_eq!(config_authority_decision(F::Provisioned(0), C::TooLarge), D::Defaults(L::TooLarge));
        assert_eq!(L::TooLarge.code(), 10);
        assert_eq!(L::BadSignature.code(), 7);
    }

    /// The durable record's `detail` codes are distinct and never 0.
    #[test]
    fn every_loss_has_its_own_nonzero_code() {
        let all = [L::NoIni, L::NoSig, L::Unprovisioned, L::V1, L::BadFormat, L::WrongDevice,
                   L::BadSignature, L::Replay, L::Ambiguous, L::TooLarge];
        let mut codes: Vec<u32> = all.iter().map(|l| l.code()).collect();
        codes.sort();
        codes.dedup();
        assert_eq!(codes.len(), all.len());
        assert!(!codes.contains(&0));
    }
}
