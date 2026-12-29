// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Host-side unit tests for the pure OTA logic.
//! Pulls in `crates/core/ota/src/pure.rs` directly via `#[path]` so the tests run the kernel's source, without the driver crates (they do not build for the host). The store's VFS comes from fs-tests.

#[cfg(test)]
#[macro_use]
#[path = "../../host_tool.rs"]
mod host_tool;

#[path = "../../../../crates/core/ota/src/pure.rs"]
pub mod pure;

// The whole-system update: the manifest, the stager and the switch. It reaches `pure` as `crate::pure`, so it must sit beside it.
#[path = "../../../../crates/core/ota/src/update.rs"]
pub mod update;

#[cfg(test)]
mod signed_set;
#[cfg(test)]
pub(crate) mod update_tests;

// The repair of a machine's disk from the medium that started it.
#[path = "../../../../crates/core/ota/src/repair.rs"]
pub mod repair;
#[cfg(test)]
mod repair_tests;

// The kernel-only receive's stream: the signature that travels with the image.
#[cfg(test)]
mod stream_tests;

#[cfg(test)]
use pure::Crc32State;
#[cfg(test)]
#[path = "../../../../crates/core/recovery/src/ota/receive.rs"]
mod receive;
#[cfg(test)]
mod receive_tests;

// The update's files through the VFS, synced on the volume that holds them (`vfs_store.rs`), over a tmpfs mount.
#[cfg(test)]
extern crate azos_fs_tests as azos_fs;
#[cfg(test)]
#[path = "../../../../crates/core/ota/src/vfs_store.rs"]
mod vfs_store;
#[cfg(test)]
mod vfs_store_tests;

#[path = "../../../../crates/core/ota/src/boot_trust.rs"]
pub mod boot_trust;
#[cfg(test)]
mod boot_trust_tests;

// The release-key policy of the build scripts (`crates/core/ota/release_key.rs`).
#[path = "../../../../crates/core/ota/release_key.rs"]
pub mod release_key;

#[cfg(test)]
mod release_key_tests;

// The update key set's pure side (Kconfig KEY_ROTATION): on and off.
#[path = "../../../../crates/core/ota/src/trust.rs"]
pub mod trust;

#[cfg(test)]
mod trust_tests;

#[cfg(test)]
mod kept_lines_tests;
#[cfg(test)]
mod mod_floors_tests;

// The hardware floor backend (Kconfig OTA_FLOOR_TPM_NV): pure, same pattern.
#[path = "../../../../crates/core/ota/src/floor.rs"]
pub mod floor;
#[path = "../../../../crates/core/ota/src/key_floor.rs"]
pub mod key_floor;
#[path = "../../../../crates/core/ota/src/floor_anchor.rs"]
pub mod floor_anchor;
#[cfg(test)]
mod floor_anchor_tests;

#[cfg(test)]
mod wire;

// Recovery-mode entry. Same `#[path]` pattern.
#[path = "../../../../crates/core/ota/src/recovery.rs"]
pub mod recovery;

#[cfg(test)]
mod tests {
    use super::pure::*;

    /// Acceptance ceiling used by these tests. The real ceiling is `azos_ota::OTA_MAX_IMAGE_SIZE`, from Kconfig (`OTA_MAX_IMAGE_SIZE_MB`). It does not live in `pure`, because this crate `#[path]`-includes `pure.rs` and that file must stay dependency-free, so `ota_validate_header` takes the ceiling as a parameter.
    /// These tests exercise the boundary with a fixed value of their own. They test the comparison, not the configured number.
    const TEST_MAX_IMAGE_SIZE: usize = 2 * 1024 * 1024;

    /// Build a header that should validate against the QEMU platform.
    fn good_header() -> OtaHeader {
        OtaHeader {
            header_version: OTA_HEADER_VERSION,
            image_size:     1024,
            image_crc32:    0xDEADBEEF,
            fw_version:     0x00_01_02_03,
            platform_id:    OTA_PLATFORM_QEMU,
            flags:          0,
        }
    }

    fn encode(h: &OtaHeader) -> [u8; OTA_HEADER_SIZE] {
        let mut buf = [0u8; OTA_HEADER_SIZE];
        ota_encode_header(h, &mut buf);
        buf
    }

    /// A staged image whose signature is present and wrong is refused in every build. One with no usable signature is refused only where a signature is required (`secure-boot-enforced`, Kconfig `OTA_SIG_MANDATORY`). A verified one never.
    /// **Canary:** ignoring `sig_required` fails the second row.
    #[test]
    fn an_unsigned_install_is_refused_where_a_signature_is_required() {
        assert!(ota_install_refused_pure(false, true, false), "present and wrong");
        assert!(ota_install_refused_pure(false, false, true), "absent, required");
        assert!(!ota_install_refused_pure(false, false, false), "absent, not required");
        assert!(!ota_install_refused_pure(true, false, true), "verified");
    }

    #[test]
    fn header_roundtrip_preserves_all_fields() {
        let h = good_header();
        let buf = encode(&h);
        let decoded = ota_parse_header(&buf).expect("valid header must parse");
        assert_eq!(h, decoded);
    }

    #[test]
    fn header_decode_rejects_buffer_smaller_than_header_size() {
        let buf = [0u8; OTA_HEADER_SIZE - 1];
        assert!(ota_parse_header(&buf).is_none());
    }

    #[test]
    fn header_magic_is_rota_ascii() {
        assert_eq!(&OTA_MAGIC, b"ROTA");
    }

    #[test]
    fn crc32_known_vectors() {
        // CRC-32/ISO-HDLC (== IEEE 802.3). Source: https://reveng.sourceforge.io/crc-catalogue/all.htm
        assert_eq!(crc32(b""),               0x0000_0000);
        assert_eq!(crc32(b"a"),              0xE8B7_BE43);
        assert_eq!(crc32(b"123456789"),      0xCBF4_3926);
        assert_eq!(crc32(b"The quick brown fox jumps over the lazy dog"),
                   0x414F_A339);
    }

    #[test]
    fn crc32_streaming_matches_oneshot() {
        let data = b"The quick brown fox jumps over the lazy dog";
        let oneshot = crc32(data);

        let mut state = Crc32State::new();
        state.update(&data[0..10]);
        state.update(&data[10..20]);
        state.update(&data[20..30]);
        state.update(&data[30..]);
        assert_eq!(state.finalize(), oneshot);
    }

    #[test]
    fn crc32_state_empty_matches_oneshot_empty() {
        let state = Crc32State::new();
        assert_eq!(state.finalize(), crc32(b""));
    }

    #[test]
    fn header_with_wrong_magic_is_rejected() {
        let mut buf = encode(&good_header());
        buf[0] = b'X';
        assert!(ota_parse_header(&buf).is_none());
    }

    #[test]
    fn header_with_wrong_version_is_rejected() {
        let h = OtaHeader { header_version: 99, ..good_header() };
        let buf = encode(&h);
        assert!(ota_parse_header(&buf).is_none());
    }

    #[test]
    fn validate_rejects_platform_mismatch() {
        let h = OtaHeader { platform_id: OTA_PLATFORM_VF2, ..good_header() };
        assert!(!ota_validate_header(&h, OTA_PLATFORM_QEMU, TEST_MAX_IMAGE_SIZE));
        assert!(ota_validate_header(&h, OTA_PLATFORM_VF2, TEST_MAX_IMAGE_SIZE));
    }

    #[test]
    fn validate_accepts_matching_platform() {
        let h = good_header();
        assert!(ota_validate_header(&h, OTA_PLATFORM_QEMU, TEST_MAX_IMAGE_SIZE));
    }

    #[test]
    fn validate_rejects_oversize_image() {
        let h = OtaHeader {
            image_size: (TEST_MAX_IMAGE_SIZE + 1) as u32,
            ..good_header()
        };
        assert!(!ota_validate_header(&h, OTA_PLATFORM_QEMU, TEST_MAX_IMAGE_SIZE));
    }

    #[test]
    fn validate_accepts_image_at_exact_max_size() {
        let h = OtaHeader {
            image_size: TEST_MAX_IMAGE_SIZE as u32,
            ..good_header()
        };
        assert!(ota_validate_header(&h, OTA_PLATFORM_QEMU, TEST_MAX_IMAGE_SIZE));
    }

    #[test]
    fn validate_rejects_zero_size_image() {
        let h = OtaHeader {
            image_size: 0,
            ..good_header()
        };
        assert!(!ota_validate_header(&h, OTA_PLATFORM_QEMU, TEST_MAX_IMAGE_SIZE));
    }

    #[test]
    fn validate_rejects_compressed_flag_until_supported() {
        let h = OtaHeader { flags: OTA_FLAG_COMPRESSED, ..good_header() };
        assert!(!ota_validate_header(&h, OTA_PLATFORM_QEMU, TEST_MAX_IMAGE_SIZE));
    }

    /// A header whose proof slot is empty (no `OTA_FLAG_PROOF`) parses and validates, signed or not.
    #[test]
    fn ota_header_empty_proof_accepted() {
        for flags in [0, OTA_FLAG_SIGNED] {
            let h = OtaHeader { flags, ..good_header() };
            assert_eq!(ota_parse_header(&encode(&h)), Some(h));
            assert!(ota_validate_header(&h, OTA_PLATFORM_QEMU, TEST_MAX_IMAGE_SIZE));
        }
    }

    /// A malformed header is refused at parse: a proof without a signature, a flag bit the version does not define, a reserved byte that is not zero.
    /// **Canary:** `update-canary-header-malformed`.
    #[test]
    fn ota_header_malformed_proof_refused() {
        let proof_unsigned = encode(&OtaHeader { flags: OTA_FLAG_PROOF, ..good_header() });
        assert!(ota_parse_header(&proof_unsigned).is_none(), "a proof of an unsigned image");
        let undefined = encode(&OtaHeader { flags: OTA_FLAG_SIGNED | 0x10, ..good_header() });
        assert!(ota_parse_header(&undefined).is_none(), "a flag bit this version lacks");
        for at in [22, 23] {
            let mut reserved = encode(&OtaHeader { flags: OTA_FLAG_SIGNED, ..good_header() });
            reserved[at] = 1;
            assert!(ota_parse_header(&reserved).is_none(), "reserved byte {at}");
        }
    }

    /// The proof trailer's head names its length only in its own layout: magic, version, a zero word. No device requires a proof yet, and the header's flag never makes one required.
    /// **Canary:** `update-canary-proof-head`.
    #[test]
    fn ota_proof_trailer_head_parses() {
        let mut head = [0u8; OTA_PROOF_HEAD_LEN];
        head[..4].copy_from_slice(&OTA_PROOF_MAGIC);
        head[4..6].copy_from_slice(&OTA_PROOF_VERSION.to_le_bytes());
        head[8..12].copy_from_slice(&300u32.to_le_bytes());
        assert_eq!(ota_parse_proof_head(&head), Some(300));
        for (at, v) in [(0, b'X'), (4, 2), (6, 1)] {
            let mut bad = head;
            bad[at] = v;
            assert_eq!(ota_parse_proof_head(&bad), None, "byte {at}");
        }
        assert_eq!(ota_parse_proof_head(&head[..OTA_PROOF_HEAD_LEN - 1]), None);
        const { assert!(!OTA_PROOF_REQUIRED) };
        assert!(ota_validate_header(&good_header(), OTA_PLATFORM_QEMU, TEST_MAX_IMAGE_SIZE));
    }

    /// A signed stream that carries a proof parses, and is refused: this build reads no proof, so it takes no byte of the stream.
    /// **Canary:** `update-canary-proof-accepted`.
    #[test]
    fn ota_header_with_proof_refused() {
        let h = OtaHeader { flags: OTA_FLAG_SIGNED | OTA_FLAG_PROOF, ..good_header() };
        assert_eq!(ota_parse_header(&encode(&h)), Some(h));
        assert!(!ota_validate_header(&h, OTA_PLATFORM_QEMU, TEST_MAX_IMAGE_SIZE));
    }

    /// A set comes with no other flag, and its manifest says how large its kernel is, so the kernel's ceiling is not the set's. The
    /// platform still is. Mutants `set-header-mixed`, `set-header-kernel-ceiling`.
    #[test]
    fn set_header_stands_alone() {
        let set = OtaHeader { flags: OTA_FLAG_SET, image_size: TEST_MAX_IMAGE_SIZE as u32 + 1, ..good_header() };
        assert_eq!(ota_parse_header(&encode(&set)), Some(set));
        assert!(ota_validate_header(&set, OTA_PLATFORM_QEMU, TEST_MAX_IMAGE_SIZE));
        assert!(!ota_validate_header(&set, OTA_PLATFORM_VF2, TEST_MAX_IMAGE_SIZE));
        for other in [OTA_FLAG_COMPRESSED, OTA_FLAG_SIGNED, OTA_FLAG_SIGNED | OTA_FLAG_PROOF] {
            assert!(ota_parse_header(&encode(&OtaHeader { flags: OTA_FLAG_SET | other, ..good_header() })).is_none(), "{other:#x}");
        }
    }

    #[test]
    fn boot_count_increments_on_each_boot() {
        let mut meta = BootMeta {
            active_slot: SLOT_B, last_good: SLOT_A, boot_count: 0,
            ..BootMeta::default()
        };
        let outcome = ota_boot_validate_pure(&mut meta, 3);
        assert_eq!(outcome, BootValidateOutcome::Normal);
        assert_eq!(meta.boot_count, 1);
        assert_eq!(meta.active_slot, SLOT_B);
    }

    /// `boot_count` at `u32::MAX` must saturate, not overflow. `parse_u32_simple` saturates rather than rejecting, so `boot_count=4294967295` in BOOTMETA survives parsing and arrives here as a real value.
    /// The kernel builds with `overflow-checks = true` and `panic = "abort"`, and `ota_boot_validate()` runs unconditionally at boot, so a wrapping increment is a reset on every boot. BOOTMETA is writable over USB mass storage.
    #[test]
    fn boot_count_at_u32_max_saturates_instead_of_overflowing() {
        let mut meta = BootMeta {
            active_slot: SLOT_B, last_good: SLOT_A, boot_count: u32::MAX,
            ..BootMeta::default()
        };
        let outcome = ota_boot_validate_pure(&mut meta, 3);
        // `u32::MAX` is past `max_attempts`, so the response is the rollback branch: return to last_good and restart the count at this attempt.
        assert_eq!(outcome, BootValidateOutcome::RolledBack);
        assert_eq!(meta.active_slot, SLOT_A);
        assert_eq!(meta.boot_count, 1);
    }

    /// Saturation holds one below the ceiling too: a plain `+= 1` still fits, and the next one does not.
    #[test]
    fn boot_count_near_u32_max_rolls_back_without_wrapping() {
        let mut meta = BootMeta {
            active_slot: SLOT_B, last_good: SLOT_A, boot_count: u32::MAX - 1,
            ..BootMeta::default()
        };
        let outcome = ota_boot_validate_pure(&mut meta, 3);
        assert_eq!(outcome, BootValidateOutcome::RolledBack);
        assert_eq!(meta.boot_count, 1);
    }

    /// An out-of-range `boot_count` round-trips through the parser as `u32::MAX` (saturated) rather than wrapping. That is how the value can reach `ota_boot_validate_pure`.
    #[test]
    fn parser_saturates_absurd_boot_count_rather_than_wrapping() {
        let text = b"active_slot=b\nboot_count=99999999999999999999\nlast_good=a\n";
        let meta = parse_boot_meta(text);
        assert_eq!(meta.boot_count, u32::MAX);
    }

    #[test]
    fn boot_count_at_max_does_not_yet_rollback() {
        let mut meta = BootMeta {
            active_slot: SLOT_B, last_good: SLOT_A, boot_count: 2,
            ..BootMeta::default()
        };
        let outcome = ota_boot_validate_pure(&mut meta, 3);
        assert_eq!(outcome, BootValidateOutcome::Normal);
        assert_eq!(meta.boot_count, 3);
        assert_eq!(meta.active_slot, SLOT_B);
    }

    #[test]
    fn boot_count_exceeding_max_triggers_rollback() {
        let mut meta = BootMeta {
            active_slot: SLOT_B, last_good: SLOT_A, boot_count: 3,
            ..BootMeta::default()
        };
        let outcome = ota_boot_validate_pure(&mut meta, 3);
        assert_eq!(outcome, BootValidateOutcome::RolledBack);
        assert_eq!(meta.active_slot, SLOT_A);
        assert_eq!(meta.boot_count, 1);
    }

    /// Already on last_good with the attempts spent: there is nothing to roll back to. The count is kept (and keeps climbing) and the outcome is `Exhausted`, which the kernel answers with safe mode.
    /// **Canary**: remove the `last_good == active_slot` arm in `ota_boot_validate_pure`: RolledBack, count 1.
    #[test]
    fn exhausted_when_already_on_last_good_keeps_the_count() {
        let mut meta = BootMeta {
            active_slot: SLOT_A, last_good: SLOT_A, boot_count: 5,
            ..BootMeta::default()
        };
        let outcome = ota_boot_validate_pure(&mut meta, 3);
        assert_eq!(outcome, BootValidateOutcome::Exhausted);
        assert_eq!(meta.active_slot, SLOT_A);
        assert_eq!(meta.boot_count, 6);
        assert!(ota_boot_exhausted(&meta, 3));
    }

    #[test]
    fn boot_loop_simulation_4_panics_rolls_back() {
        let mut meta = BootMeta {
            active_slot: SLOT_B, last_good: SLOT_A, boot_count: 0,
            ..BootMeta::default()
        };
        for expected_count in 1u32..=3 {
            let o = ota_boot_validate_pure(&mut meta, 3);
            assert_eq!(o, BootValidateOutcome::Normal);
            assert_eq!(meta.boot_count, expected_count);
            assert_eq!(meta.active_slot, SLOT_B);
        }
        let o = ota_boot_validate_pure(&mut meta, 3);
        assert_eq!(o, BootValidateOutcome::RolledBack);
        assert_eq!(meta.active_slot, SLOT_A);
        assert_eq!(meta.boot_count, 1);
    }

    #[test]
    fn mark_boot_good_resets_count_to_zero() {
        let mut meta = BootMeta {
            active_slot: SLOT_B, last_good: SLOT_A, boot_count: 2,
            ..BootMeta::default()
        };
        ota_mark_boot_good_pure(&mut meta);
        assert_eq!(meta.boot_count, 0);
        assert_eq!(meta.last_good, SLOT_B);
        assert_eq!(meta.active_slot, SLOT_B);
    }

    #[test]
    fn mark_boot_good_then_validate_starts_fresh_at_one() {
        let mut meta = BootMeta {
            active_slot: SLOT_B, last_good: SLOT_A, boot_count: 2,
            ..BootMeta::default()
        };
        ota_mark_boot_good_pure(&mut meta);
        let outcome = ota_boot_validate_pure(&mut meta, 3);
        assert_eq!(outcome, BootValidateOutcome::Normal);
        assert_eq!(meta.boot_count, 1);
        assert_eq!(meta.last_good, SLOT_B);
    }

    #[test]
    fn bootmeta_serialize_parse_roundtrip() {
        let original = BootMeta {
            active_slot:  SLOT_B,
            boot_count:   42,
            good: 17,
            packages: 3,
            pkg_log: 11,
            pkg_out: true,
            undone: Some(Undone::Seed),
            last_good:    SLOT_A,
            fw_version_a: 0x0100_0001,
            fw_version_b: 0x0100_0002,
            fw_version_r: 0x0100_0000,
            image_size_a: 524288,
            image_size_b: 524300,
            image_size_r: 524288,
            image_crc_a:  0xCAFE_BABE,
            image_crc_b:  0xDEAD_F00D,
            image_crc_r:  0x1234_5678,
            min_fw_version: 0x0100_0001,
            authenticated_fw_version_a: 0x0100_0001,
            authenticated_fw_version_b: 0,
            sec_epoch_a: 7,
            sec_epoch_b: 0,
            min_sec_epoch: 6,
            min_key_epoch: 3,
            min_key_seq: 2,
            min_mod_key_epoch: 4,
            min_issued: 1_800_000_000,
            mod_floors: [crate::pure::ModFloor::FREE; crate::pure::MOD_FLOORS_MAX],
            bad_slots:    1 << SLOT_R,
            refused: false,
        };

        let mut buf = [0u8; 512];
        let n = serialize_boot_meta(&original, b"", &mut buf);
        assert!(n > 0 && n <= buf.len());

        let parsed = parse_boot_meta(&buf[..n]);
        assert_eq!(original, parsed);
    }

    #[test]
    fn bootmeta_parse_handles_unknown_keys_and_comments() {
        let text = b"# this is a comment\n\
                     active_slot=b\n\
                     unknown_key=hello\n\
                     boot_count=5\n\
                     last_good=a\n\
                     fw_version_a=1\n\
                     fw_version_b=2\n\
                     image_size_a=100\n\
                     image_size_b=200\n\
                     image_crc_a=300\n\
                     image_crc_b=400\n";
        let meta = parse_boot_meta(text);
        assert_eq!(meta.active_slot,  SLOT_B);
        assert_eq!(meta.boot_count,   5);
        assert_eq!(meta.last_good,    SLOT_A);
        assert_eq!(meta.fw_version_a, 1);
        assert_eq!(meta.fw_version_b, 2);
        assert_eq!(meta.image_size_a, 100);
        assert_eq!(meta.image_size_b, 200);
        assert_eq!(meta.image_crc_a,  300);
        assert_eq!(meta.image_crc_b,  400);
        // Absent `_r` keys read back as 0, not panic or garbage.
        assert_eq!(meta.fw_version_r, 0);
        assert_eq!(meta.image_size_r, 0);
        assert_eq!(meta.image_crc_r,  0);
    }

    #[test]
    fn bootmeta_parse_empty_returns_default() {
        let meta = parse_boot_meta(b"");
        assert_eq!(meta, BootMeta::default());
    }

    #[test]
    fn bootmeta_parse_garbage_does_not_panic() {
        let garbage = b"\x00\xFF\xAB\x12==\nlolwut\n";
        let _ = parse_boot_meta(garbage);
    }

    #[test]
    fn inactive_slot_is_b_when_active_is_a() {
        assert_eq!(ota_inactive_slot_pure(SLOT_A), SLOT_B);
    }

    #[test]
    fn inactive_slot_is_a_when_active_is_b() {
        assert_eq!(ota_inactive_slot_pure(SLOT_B), SLOT_A);
    }

    #[test]
    fn slot_helpers_on_bootmeta_pick_correct_field() {
        let meta = BootMeta {
            fw_version_a: 1, fw_version_b: 2, fw_version_r: 3,
            image_size_a: 10, image_size_b: 20, image_size_r: 30,
            image_crc_a: 100, image_crc_b: 200, image_crc_r: 300,
            ..BootMeta::default()
        };
        assert_eq!(meta.slot_version(SLOT_A), 1);
        assert_eq!(meta.slot_version(SLOT_B), 2);
        assert_eq!(meta.slot_version(SLOT_R), 3);
        assert_eq!(meta.slot_size(SLOT_A),    10);
        assert_eq!(meta.slot_size(SLOT_B),    20);
        assert_eq!(meta.slot_size(SLOT_R),    30);
        assert_eq!(meta.slot_crc(SLOT_A),     100);
        assert_eq!(meta.slot_crc(SLOT_B),     200);
        assert_eq!(meta.slot_crc(SLOT_R),     300);
    }

    fn record(seq: u32, active: u8, last_good: u8, count: u32) -> BootMetaRecord {
        BootMetaRecord {
            meta: BootMeta {
                active_slot: active,
                last_good,
                boot_count: count,
                ..BootMeta::default()
            },
            seq,
        }
    }

    fn serialize(rec: &BootMetaRecord) -> ([u8; 512], usize) {
        let mut buf = [0u8; 512];
        let n = serialize_boot_meta_record(rec, b"", &mut buf);
        (buf, n)
    }

    #[test]
    fn record_roundtrip_preserves_meta_and_seq() {
        let rec = BootMetaRecord {
            meta: BootMeta {
                active_slot: SLOT_B,
                boot_count: 5,
                good: 12,
                packages: 2,
                pkg_log: 9,
                pkg_out: true,
                undone: Some(Undone::Floor),
                last_good: SLOT_A,
                fw_version_a: 1, fw_version_b: 2, fw_version_r: 3,
                image_size_a: 100, image_size_b: 200, image_size_r: 300,
                image_crc_a: 0xCAFE_BABE,
                image_crc_b: 0xDEAD_F00D,
                image_crc_r: 0xABCD_1234,
                min_fw_version: 1,
                authenticated_fw_version_a: 1,
                authenticated_fw_version_b: 0,
                sec_epoch_a: 8, sec_epoch_b: 9, min_sec_epoch: 8, min_key_epoch: 0, min_key_seq: 0, min_issued: 0, min_mod_key_epoch: 0,
                mod_floors: [crate::pure::ModFloor::FREE; crate::pure::MOD_FLOORS_MAX],
                bad_slots: 1 << SLOT_B,
                refused: false,
            },
            seq: 42,
        };

        let (buf, n) = serialize(&rec);
        let bytes = &buf[..n];
        let parsed = parse_boot_meta_record(bytes).expect("valid record must parse");
        assert_eq!(parsed, rec);
    }

    #[test]
    fn record_with_corrupted_payload_is_rejected() {
        let rec = record(7, SLOT_A, SLOT_A, 0);
        let (mut buf, n) = serialize(&rec);
        buf[10] ^= 0x01;
        assert!(parse_boot_meta_record(&buf[..n]).is_none());
    }

    #[test]
    fn record_with_wrong_crc_line_is_rejected() {
        let rec = record(7, SLOT_A, SLOT_A, 0);
        let (buf, n) = serialize(&rec);
        let text = core::str::from_utf8(&buf[..n]).unwrap();
        let mut bad = [0u8; 1024];
        let mut len = 0usize;
        for &b in text.as_bytes() {
            bad[len] = b;
            len += 1;
        }
        let needle = b"crc=0x";
        let mut i = 0;
        while i + needle.len() <= len && &bad[i..i + needle.len()] != needle {
            i += 1;
        }
        if i + needle.len() <= len {
            for j in 0..8 {
                bad[i + needle.len() + j] = b'F';
            }
        }
        assert!(parse_boot_meta_record(&bad[..len]).is_none());
    }

    #[test]
    fn record_missing_crc_line_is_rejected() {
        let m = BootMeta { active_slot: SLOT_B, ..BootMeta::default() };
        let mut buf = [0u8; 512];
        let n = serialize_boot_meta(&m, b"", &mut buf);
        assert!(parse_boot_meta_record(&buf[..n]).is_none());
    }

    #[test]
    fn record_truncated_is_rejected() {
        let rec = record(3, SLOT_A, SLOT_A, 0);
        let (buf, n) = serialize(&rec);
        let truncated_len = n / 2;
        assert!(parse_boot_meta_record(&buf[..truncated_len]).is_none());
    }

    #[test]
    fn record_seq_zero_default_is_valid() {
        let rec = BootMetaRecord::default();
        assert_eq!(rec.seq, 0);
        assert_eq!(rec.meta, BootMeta::default());
        let (buf, n) = serialize(&rec);
        let parsed = parse_boot_meta_record(&buf[..n]).unwrap();
        assert_eq!(parsed, rec);
    }

    #[test]
    fn record_high_seq_roundtrips() {
        let rec = record(u32::MAX, SLOT_B, SLOT_B, 1);
        let (buf, n) = serialize(&rec);
        let parsed = parse_boot_meta_record(&buf[..n]).unwrap();
        assert_eq!(parsed.seq, u32::MAX);
    }

    /// `text` with its `crc=` line: a record whose CRC holds.
    fn sealed(text: &str) -> Vec<u8> {
        let mut v = text.as_bytes().to_vec();
        v.extend_from_slice(format!("crc=0x{:08x}\n", crc32(text.as_bytes())).as_bytes());
        v
    }

    /// The record and the plain file open with `format=1`. A record of another format, or of a `format=` not in canonical decimal, or without the line, is refused, its CRC good though it is.
    /// **Canary:** `update-canary-bootmeta-format`.
    #[test]
    fn bootmeta_unknown_format_refused() {
        let rec = record(4, SLOT_B, SLOT_A, 1);
        let (buf, n) = serialize(&rec);
        let text = core::str::from_utf8(&buf[..n]).unwrap();
        assert!(text.starts_with("format=1\nseq=4\n"), "{text}");
        let mut plain = [0u8; 512];
        let m = serialize_boot_meta(&rec.meta, b"", &mut plain);
        assert!(plain[..m].starts_with(b"format=1\n"));
        let body = &text[..text.find("crc=").unwrap()];
        assert_eq!(parse_boot_meta_record(&sealed(body)), Some(rec));
        for later in ["format=2\n", "format=0\n", "format=1x\n", "format=01\n", "format=\n", ""] {
            let other = body.replacen("format=1\n", later, 1);
            assert_eq!(read_boot_meta_file(&sealed(&other)), MetaFile::Refused, "{later:?}");
            assert!(!boot_meta_format_ok(other.as_bytes(), false));
        }
    }

    /// A refused file fails closed: whatever the other file holds, the state is refused, nothing is written over either, and the state's floors are the highest, so no slot, update or key record clears them. A torn file is not refused: the next write replaces it.
    /// **Canary:** `update-canary-meta-refused-open`.
    #[test]
    fn refused_bootmeta_fails_closed() {
        let good = MetaFile::Record(record(5, SLOT_A, SLOT_A, 0));
        let (buf, n) = serialize(&record(9, SLOT_B, SLOT_B, 0));
        let text = core::str::from_utf8(&buf[..n]).unwrap();
        let newer = read_boot_meta_file(&sealed(&text[..text.find("crc=").unwrap()].replacen("format=1\n", "format=2\n", 1)));
        assert_eq!(newer, MetaFile::Refused);
        for (a, b) in [(newer, good), (good, newer), (newer, MetaFile::Unusable)] {
            assert_eq!(ota_boot_meta_state(a, b), MetaState::Refused);
            assert_eq!(ota_meta_write_target(a, b), None, "a refused file is never overwritten");
        }
        assert_eq!(ota_meta_write_target(MetaFile::Unusable, good), Some(SLOT_A), "a torn file is replaced");
        let closed = BootMeta::refused();
        assert!(closed.refused && closed.min_fw_version == u32::MAX && closed.min_sec_epoch == u32::MAX);
        assert_eq!((closed.min_key_epoch, closed.min_key_seq, closed.min_mod_key_epoch), (u32::MAX, u32::MAX, u32::MAX));
        assert_eq!(closed.mod_floor(b"INADRV"), Some(u32::MAX));
        assert!(!ota_check_rollback_pure(u32::MAX - 1, closed.min_fw_version));
    }

    /// A file that failed to read is neither missing nor torn; the other record is used if it holds.
    #[test]
    fn unreadable_record_is_not_absent() {
        let good = MetaFile::Record(record(5, SLOT_A, SLOT_A, 0));
        for other in [MetaFile::Absent, MetaFile::Unusable, MetaFile::Unreadable] {
            assert_eq!(ota_boot_meta_state(MetaFile::Unreadable, other), MetaState::Unreadable);
            assert_eq!(ota_boot_meta_state(other, good), ota_boot_meta_state(good, other));
            assert!(matches!(ota_boot_meta_state(good, other), MetaState::Record(_)));
            let asked = ota_stored_meta_pure(MetaFile::Unreadable, other, || panic!("no new volume fails to read"));
            assert_eq!(asked, Err(MetaLoss::Unreadable));
        }
        assert_eq!(ota_boot_meta_state(MetaFile::Unreadable, MetaFile::Refused), MetaState::Refused);
        assert_eq!(ota_stored_meta_pure(MetaFile::Absent, MetaFile::Unusable, || None), Err(MetaLoss::Gone));
        assert_eq!(ota_stored_meta_pure(MetaFile::Absent, MetaFile::Absent, || Some(BootMeta::default())), Ok(BootMeta::default()));
    }

    /// **Canary:** `update-canary-prefix-read`.
    #[test]
    fn read_error_is_no_prefix() {
        let read = |steps: &[Result<usize, ()>], len: usize| {
            let mut steps = steps.iter();
            read_whole(&mut vec![0u8; len], |_| *steps.next().unwrap())
        };
        assert_eq!(read(&[Ok(4), Ok(3), Ok(0)], 10), FileRead::Read(7));
        assert_eq!(read(&[Ok(4), Ok(6)], 10), FileRead::Read(10), "a full buffer asks no more");
        assert_eq!(read(&[Ok(0)], 10), FileRead::Read(0), "an empty file");
        assert_eq!(read(&[Ok(4), Err(())], 10), FileRead::Unreadable);
        assert_eq!(read(&[Err(())], 10), FileRead::Unreadable);
    }

    /// **Canary:** `update-canary-factory-mark`.
    #[test]
    fn factory_mark_makes_new_volume() {
        let new = |text: &[u8], dev| ota_new_volume_pure(FileRead::Read(text.len()), text, dev).is_some();
        let mut plain = [0u8; META_RECORD_MAX_BYTES];
        let n = serialize_boot_meta(&BootMeta::default(), b"", &mut plain);
        for dev in [false, true] {
            assert!(new(b"format=1\nfactory=1\nactive_slot=a\n", dev));
            for other in [&plain[..n], b"", b"format=1\nfactory=0\n", b"format=2\nfactory=1\n", b"factory=1\n", b"\0\0\0"] {
                assert!(!new(other, dev), "{:?}", String::from_utf8_lossy(other));
            }
            assert!(ota_new_volume_pure(FileRead::Unreadable, b"", dev).is_none());
            assert_eq!(ota_new_volume_pure(FileRead::Absent, b"", dev).is_some(), dev);
        }
    }

    /// With BOOTMETA refused an A/B slot clears no boot floor. **Canary:** `update-canary-refused-floors`.
    #[test]
    fn refused_normal_slot_refused() {
        let m = BootMeta::refused();
        for slot in [SLOT_A, SLOT_B] {
            assert!(ota_boot_floor_pure(slot, u32::MAX - 1, 7, m.min_fw_version, m.min_sec_epoch).is_err(), "slot {slot}");
        }
    }

    /// With BOOTMETA refused the signed recovery image still boots: the state names it, and the boot floor exempts it.
    /// **Canary:** `update-canary-refused-slot`.
    #[test]
    fn refused_recovery_still_boots() {
        let m = BootMeta::refused();
        assert_eq!((m.active_slot, m.last_good), (SLOT_R, SLOT_R));
        assert_eq!(ota_boot_floor_pure(SLOT_R, 1, 0, m.min_fw_version, m.min_sec_epoch), Ok(()));
    }

    /// The repair is made only from the refused state, only on the recovery slot, and lowers no floor the boot can still read.
    /// **Canary:** `update-canary-repair-floor`.
    #[test]
    fn recovery_cannot_lower_a_floor() {
        let known = KnownFloors { fw_version: 9, sec_epoch: 4, key_epoch: 2, key_seq: 6, mod_key_epoch: 1 };
        let meta = ota_repair_meta_pure(&known);
        assert_eq!(ota_repair_allowed_pure(true, Some(SLOT_R), &meta, &known), Ok(()));
        assert_eq!((meta.active_slot, meta.min_key_seq, meta.refused), (SLOT_R, 6, false));
        assert_eq!(ota_repair_allowed_pure(false, Some(SLOT_R), &meta, &known), Err(RepairRefusal::NotRefused));
        for running in [Some(SLOT_A), Some(SLOT_B), None] {
            assert_eq!(ota_repair_allowed_pure(true, running, &meta, &known), Err(RepairRefusal::NotRecovery));
        }
        let lowered: [fn(&mut BootMeta); 5] = [
            |m| m.min_fw_version -= 1, |m| m.min_sec_epoch -= 1, |m| m.min_key_epoch -= 1,
            |m| m.min_key_seq -= 1, |m| m.min_mod_key_epoch -= 1,
        ];
        for (i, lower) in lowered.iter().enumerate() {
            let mut m = meta;
            lower(&mut m);
            assert_eq!(ota_repair_allowed_pure(true, Some(SLOT_R), &m, &known), Err(RepairRefusal::FloorLowered), "floor {i}");
        }
    }

    /// With BOOTMETA refused, recovery admits no update: no system set clears the epoch floor and no image the firmware floor.
    /// **Canary:** `update-canary-refused-floors`.
    #[test]
    fn recovery_cannot_apply_an_update() {
        let m = BootMeta::refused();
        assert!(ota_update_allowed_pure(&m, u32::MAX - 1, u32::MAX - 1).is_err());
        assert!(!ota_check_rollback_pure(u32::MAX - 1, m.min_fw_version));
    }

    /// A key this build does not know is skipped: a later minor's record reads as the fields it has.
    /// **Canary:** `update-canary-bootmeta-unknown-key`.
    #[test]
    fn bootmeta_unknown_key_skipped() {
        let rec = record(9, SLOT_A, SLOT_A, 2);
        let (buf, n) = serialize(&rec);
        let text = core::str::from_utf8(&buf[..n]).unwrap();
        let body = format!("{}later_key=7\n", &text[..text.find("crc=").unwrap()]);
        assert_eq!(parse_boot_meta_record(&sealed(&body)), Some(rec));
    }

    /// A new system that does not open the package volume goes back to the one that did. A system confirmed before stays up and says it:
    /// held, it would spend its attempts and end in safe mode, with no slot that has the disk.
    #[test]
    fn packages_gone_hold_only_a_trial() {
        use crate::pure::{ota_packages_gone_pure, PackagesGone};
        let gone = |packages, pkg_out, on_trial| ota_packages_gone_pure(&BootMeta { packages, pkg_out, ..BootMeta::default() }, on_trial);
        assert_eq!(gone(0, false, true), PackagesGone::No, "a disk that never had any");
        assert_eq!(gone(0, false, false), PackagesGone::No);
        assert_eq!(gone(2, false, false), PackagesGone::Said);
        assert_eq!(gone(2, false, true), PackagesGone::Held);
    }

    /// A volume that is lost for good does not stop the updates: the first new system is held and goes back, the old one is confirmed without
    /// the packages, and from then on a new one is judged as the old one was. Packages that come back arm the hold again.
    #[test]
    fn volume_lost_for_good_lets_updates_through() {
        use crate::pure::{ota_packages_gone_pure, ota_record_packages_pure, PackagesGone, PackagesRun};
        let mut meta = BootMeta::default();
        ota_record_packages_pure(&mut meta, PackagesRun::Whole { count: 2, log: 5 });
        assert_eq!(ota_packages_gone_pure(&meta, true), PackagesGone::Held);
        ota_record_packages_pure(&mut meta, PackagesRun::Lacking { any: false });
        assert_eq!((meta.packages, meta.pkg_log), (2, 5), "still missed");
        assert_eq!(ota_packages_gone_pure(&meta, true), PackagesGone::Said);
        ota_record_packages_pure(&mut meta, PackagesRun::Unasked);
        assert_eq!(ota_packages_gone_pure(&meta, true), PackagesGone::Said);
        ota_record_packages_pure(&mut meta, PackagesRun::Whole { count: 2, log: 5 });
        assert_eq!(ota_packages_gone_pure(&meta, true), PackagesGone::Held);
        ota_record_packages_pure(&mut meta, PackagesRun::Lacking { any: true });
        assert_eq!(ota_packages_gone_pure(&meta, true), PackagesGone::Held, "one of them ran");
    }

    /// The longest record is the length the buffer's const assert is taken over, and round-trips.
    #[test]
    fn bootmeta_worst_length_holds() {
        let mut meta = BootMeta {
            active_slot: SLOT_R, last_good: SLOT_R, boot_count: u32::MAX, good: u32::MAX, packages: u32::MAX, pkg_log: u32::MAX, pkg_out: true, undone: Some(Undone::Seed),
            fw_version_a: u32::MAX, fw_version_b: u32::MAX, fw_version_r: u32::MAX,
            image_size_a: u32::MAX, image_size_b: u32::MAX, image_size_r: u32::MAX,
            image_crc_a: u32::MAX, image_crc_b: u32::MAX, image_crc_r: u32::MAX,
            min_fw_version: u32::MAX, authenticated_fw_version_a: u32::MAX, authenticated_fw_version_b: u32::MAX,
            sec_epoch_a: u32::MAX, sec_epoch_b: u32::MAX, min_sec_epoch: u32::MAX,
            min_key_epoch: u32::MAX, min_key_seq: u32::MAX, min_issued: u32::MAX, min_mod_key_epoch: u32::MAX,
            bad_slots: (1 << SLOT_A) | (1 << SLOT_B) | (1 << SLOT_R),
            ..BootMeta::default()
        };
        for i in 0..MOD_FLOORS_MAX {
            let name = [b'A' + i as u8; MOD_FLOOR_NAME_MAX];
            assert_eq!(meta.raise_mod_floor(&name, u32::MAX), Ok(true));
        }
        let rec = BootMetaRecord { meta, seq: u32::MAX };
        let kept = sealed(&format!("k={}\n", "7".repeat(META_KEPT_MAX - "k=\n".len())));
        let mut buf = [0u8; META_RECORD_MAX_BYTES];
        let n = serialize_boot_meta_record(&rec, &kept, &mut buf);
        assert_eq!(n, META_RECORD_WORST_LEN);
        assert_eq!(parse_boot_meta_record(&buf[..n]), Some(rec));
    }

    #[test]
    fn picker_returns_higher_seq_when_both_valid() {
        let r1 = record(10, SLOT_A, SLOT_A, 0);
        let r2 = record(11, SLOT_B, SLOT_A, 0);
        let picked = ota_pick_boot_meta_record(Some(r1), Some(r2)).unwrap();
        assert_eq!(picked.seq, 11);
        assert_eq!(picked.meta.active_slot, SLOT_B);
    }

    #[test]
    fn picker_returns_a_on_seq_tie() {
        let r1 = record(5, SLOT_A, SLOT_A, 0);
        let r2 = record(5, SLOT_B, SLOT_A, 0);
        let picked = ota_pick_boot_meta_record(Some(r1), Some(r2)).unwrap();
        assert_eq!(picked.meta.active_slot, SLOT_A);
    }

    #[test]
    fn picker_returns_only_valid_when_other_is_corrupt() {
        let r = record(7, SLOT_B, SLOT_A, 0);
        assert_eq!(ota_pick_boot_meta_record(Some(r), None).unwrap().seq, 7);
        assert_eq!(ota_pick_boot_meta_record(None, Some(r)).unwrap().seq, 7);
    }

    #[test]
    fn picker_returns_none_when_both_invalid() {
        assert!(ota_pick_boot_meta_record(None, None).is_none());
    }

    #[test]
    fn write_slot_targets_a_when_a_missing() {
        let r = record(5, SLOT_B, SLOT_A, 0);
        assert_eq!(ota_pick_meta_write_slot(None, Some(r)), SLOT_A);
    }

    #[test]
    fn write_slot_targets_b_when_b_missing() {
        let r = record(5, SLOT_A, SLOT_A, 0);
        assert_eq!(ota_pick_meta_write_slot(Some(r), None), SLOT_B);
    }

    #[test]
    fn write_slot_targets_a_when_both_empty() {
        assert_eq!(ota_pick_meta_write_slot(None, None), SLOT_A);
    }

    #[test]
    fn write_slot_targets_lower_seq_when_both_valid() {
        let r_a = record(11, SLOT_A, SLOT_A, 0);
        let r_b = record(10, SLOT_B, SLOT_A, 0);
        assert_eq!(ota_pick_meta_write_slot(Some(r_a), Some(r_b)), SLOT_B);
    }

    #[test]
    fn write_slot_targets_a_on_tie() {
        let r_a = record(5, SLOT_A, SLOT_A, 0);
        let r_b = record(5, SLOT_B, SLOT_A, 0);
        // On a tie the choice is A: the write bumps seq, and B is the older file next time.
        assert_eq!(ota_pick_meta_write_slot(Some(r_a), Some(r_b)), SLOT_A);
    }

    #[test]
    fn next_seq_starts_at_one_when_no_record() {
        assert_eq!(ota_next_seq(None), 1);
    }

    #[test]
    fn next_seq_increments_existing() {
        let r = record(42, SLOT_A, SLOT_A, 0);
        assert_eq!(ota_next_seq(Some(r)), 43);
    }

    #[test]
    fn a_write_across_sequence_wrap_wins_in_either_file() {
        for newest in 0..2 {
            let mut pair = [Some(record(u32::MAX - 1, SLOT_A, SLOT_A, 0)); 2];
            pair[newest].as_mut().unwrap().seq = u32::MAX;
            for seq in [0, 1] {
                let best = ota_pick_boot_meta_record(pair[0], pair[1]);
                let target = ota_pick_meta_write_slot(pair[0], pair[1]) as usize;
                assert_eq!(target, if seq == 0 { 1 - newest } else { newest });
                assert_eq!(ota_next_seq(best), seq);
                pair[target] = Some(record(seq, SLOT_B, SLOT_A, 0));
                assert_eq!(ota_pick_boot_meta_record(pair[0], pair[1]), pair[target]);
            }
        }
    }

    #[test]
    fn power_loss_during_write_simulated_as_truncation() {
        // A torn write at every byte boundary, while the CRC is not fully on disk, must not parse.
        // Dropping only the trailing newline is not a torn write: the value was fully written, and the parser may accept it. That length is left out of the loop.
        let rec = record(99, SLOT_B, SLOT_A, 1);
        let (buf, n) = serialize(&rec);
        let upper = n.saturating_sub(1);

        for truncated_len in 0..upper {
            let result = parse_boot_meta_record(&buf[..truncated_len]);
            assert!(
                result.is_none(),
                "truncated record at len={truncated_len} unexpectedly parsed; partial torn write must be detectable"
            );
        }
        assert_eq!(parse_boot_meta_record(&buf[..n]), Some(rec));
    }

    #[test]
    fn power_loss_keeps_other_file_valid() {
        let a = record(10, SLOT_A, SLOT_A, 0);
        let b_corrupt: Option<BootMetaRecord> = None;

        let picked = ota_pick_boot_meta_record(Some(a), b_corrupt).unwrap();
        assert_eq!(picked.seq, 10);
        assert_eq!(picked.meta.active_slot, SLOT_A);
    }

    #[test]
    fn rollback_check_accepts_newer_version() {
        assert!(ota_check_rollback_pure(10, 5));
        assert!(ota_check_rollback_pure(0xFFFF_FFFF, 0));
    }

    #[test]
    fn rollback_check_accepts_equal_version() {
        // Same version is allowed: recovery and re-install are valid.
        assert!(ota_check_rollback_pure(7, 7));
    }

    // REQ-006
    #[test]
    fn rollback_check_rejects_older_version() {
        assert!(!ota_check_rollback_pure(4, 5));
        assert!(!ota_check_rollback_pure(0, 1));
    }

    /// The floor must advance from the authenticated version, never the sender-reported `fw_version_a/b` (unsigned wire-header value on an unenforced install). `fw_version_b` being large does nothing. `authenticated_fw_version_b` is what moves the floor.
    #[test]
    fn mark_boot_good_advances_min_fw_version_from_the_authenticated_field() {
        let mut meta = BootMeta {
            active_slot: SLOT_B,
            fw_version_a: 1,
            fw_version_b: 0xFFFF_FFFF, // attacker-claimed, unsigned, must NOT be used
            authenticated_fw_version_a: 1,
            authenticated_fw_version_b: 7, // the value a verified .SIG actually bound
            min_fw_version: 1,
            ..BootMeta::default()
        };
        ota_mark_boot_good_pure(&mut meta);
        assert_eq!(meta.min_fw_version, 7,
            "the floor must advance to the AUTHENTICATED version (7), not the \
             unsigned wire claim (0xFFFFFFFF) — that claim pinning the floor \
             is exactly U11-4");
    }

    // REQ-014
    /// An install that was never signature-verified (`authenticated_fw_version_*` stays 0, e.g. a dev/unenforced build) must not advance the floor, no matter what it claims on the wire.
    #[test]
    fn mark_boot_good_does_not_advance_floor_for_an_unauthenticated_install() {
        let mut meta = BootMeta {
            active_slot: SLOT_A,
            fw_version_a: 0xFFFF_FFFF, // unsigned claim
            authenticated_fw_version_a: 0, // never verified
            min_fw_version: 3,
            ..BootMeta::default()
        };
        ota_mark_boot_good_pure(&mut meta);
        assert_eq!(meta.min_fw_version, 3, "an unverified install must not move the floor");
    }

    // REQ-014
    #[test]
    fn mark_boot_good_does_not_lower_floor() {
        // The active slot's authenticated version is older than the floor. The floor stays where it is.
        let mut meta = BootMeta {
            active_slot: SLOT_A,
            authenticated_fw_version_a: 3,
            min_fw_version: 9,
            ..BootMeta::default()
        };
        ota_mark_boot_good_pure(&mut meta);
        assert_eq!(meta.min_fw_version, 9);
    }

    #[test]
    fn slot_r_constant_is_distinct_from_a_and_b() {
        assert_ne!(SLOT_R, SLOT_A);
        assert_ne!(SLOT_R, SLOT_B);
        assert_eq!(SLOT_R, 2);
    }

    #[test]
    fn ota_inactive_slot_never_returns_r_when_active_is_a_or_b() {
        assert_eq!(ota_inactive_slot_pure(SLOT_A), SLOT_B);
        assert_eq!(ota_inactive_slot_pure(SLOT_B), SLOT_A);
    }

    #[test]
    fn ota_inactive_slot_when_unexpectedly_r_falls_back_to_a_or_b() {
        // If BOOTMETA names SLOT_R active, the inactive slot is still a writable A or B, not R.
        let inactive = ota_inactive_slot_pure(SLOT_R);
        assert!(inactive == SLOT_A || inactive == SLOT_B);
    }

    #[test]
    fn active_slot_r_serializes_as_lowercase_r() {
        let meta = BootMeta { active_slot: SLOT_R, ..BootMeta::default() };
        let mut buf = [0u8; 512];
        let n = serialize_boot_meta(&meta, b"", &mut buf);
        let text = core::str::from_utf8(&buf[..n]).unwrap();
        assert!(text.contains("active_slot=r\n"),
            "expected 'active_slot=r' line, got: {text}");
    }

    #[test]
    fn last_good_r_serializes_as_lowercase_r() {
        let meta = BootMeta { last_good: SLOT_R, ..BootMeta::default() };
        let mut buf = [0u8; 512];
        let n = serialize_boot_meta(&meta, b"", &mut buf);
        let text = core::str::from_utf8(&buf[..n]).unwrap();
        assert!(text.contains("last_good=r\n"),
            "expected 'last_good=r' line, got: {text}");
    }

    // A rollback must not select a slot marked bad. An inactive slot plus `max_attempts` failed boots would otherwise boot that image. The boot gate records verification failures. These tests cover the branch that consults them.

    #[test]
    fn rollback_selects_last_good_when_it_is_not_marked_bad() {
        // The control. Without this, a `RollbackRefused` that fired always would look identical to a working refusal.
        let mut meta = BootMeta {
            active_slot: SLOT_B, last_good: SLOT_A, boot_count: 3,
            ..BootMeta::default()
        };
        let outcome = ota_boot_validate_pure(&mut meta, 3);
        assert_eq!(outcome, BootValidateOutcome::RolledBack);
        assert_eq!(meta.active_slot, SLOT_A);
    }

    // REQ-006
    #[test]
    fn rollback_refuses_a_last_good_that_failed_secure_boot() {
        let mut meta = BootMeta {
            active_slot: SLOT_B, last_good: SLOT_A, boot_count: 3,
            ..BootMeta::default()
        };
        meta.mark_slot_bad(SLOT_A);
        let outcome = ota_boot_validate_pure(&mut meta, 3);
        assert_eq!(outcome, BootValidateOutcome::RollbackRefused);
        // The active slot stays. Selecting the bad slot is the attack, and rolling back onto itself would read as success.
        assert_eq!(meta.active_slot, SLOT_B);
        // The count stays visible. A taken rollback resets it to 1.
        assert_eq!(meta.boot_count, 4);
    }

    #[test]
    fn a_bad_slot_survives_a_bootmeta_round_trip() {
        // The verdict is written by one boot and read by the next. It has to still be there.
        let mut original = BootMeta { active_slot: SLOT_A, ..BootMeta::default() };
        original.mark_slot_bad(SLOT_B);
        original.mark_slot_bad(SLOT_R);
        let mut buf = [0u8; 512];
        let n = serialize_boot_meta(&original, b"", &mut buf);
        let parsed = parse_boot_meta(&buf[..n]);
        assert_eq!(parsed, original);
        assert!(parsed.slot_is_bad(SLOT_B));
        assert!(parsed.slot_is_bad(SLOT_R));
        assert!(!parsed.slot_is_bad(SLOT_A));
    }

    #[test]
    fn a_bootmeta_without_the_field_reads_as_no_bad_slots() {
        // An absent `bad_slots=` line means nothing condemned, not garbage. A wrong default would brick a fleet on upgrade.
        let meta = parse_boot_meta(b"active_slot=a\nboot_count=0\nlast_good=a\n");
        assert_eq!(meta.bad_slots, 0);
        assert!(!meta.slot_is_bad(SLOT_A));
        assert!(!meta.slot_is_bad(SLOT_B));
        assert!(!meta.slot_is_bad(SLOT_R));
    }

    #[test]
    fn a_hand_edited_bad_slots_cannot_set_undefined_bits() {
        // The file is attacker-writable. Bits outside the three defined slots cannot be produced by `mark_slot_bad` or cleared by `clear_slot_bad`, so they must not survive the parse.
        let meta = parse_boot_meta(b"bad_slots=255\n");
        assert_eq!(meta.bad_slots, 0b111);
    }

    #[test]
    fn an_install_clears_the_slots_previous_verdict() {
        // The verdict was about bytes an install has just overwritten. Left set, a one-time failure would make the slot permanently unselectable.
        let mut meta = BootMeta::default();
        meta.mark_slot_bad(SLOT_B);
        assert!(meta.slot_is_bad(SLOT_B));
        meta.clear_slot_bad(SLOT_B);
        assert!(!meta.slot_is_bad(SLOT_B));
        // Clearing one slot must not clear the others.
        meta.mark_slot_bad(SLOT_A);
        meta.mark_slot_bad(SLOT_B);
        meta.clear_slot_bad(SLOT_A);
        assert!(!meta.slot_is_bad(SLOT_A));
        assert!(meta.slot_is_bad(SLOT_B));
    }

    // `secure_boot_steer_to_recovery` makes `active_slot == SLOT_R` a real boot state. A canary that restored the A/B ternary printed "Slot B signature: verified" for a boot verifying KERN_R.BIN.

    #[test]
    fn slot_char_names_all_three_slots() {
        assert_eq!(ota_slot_char(SLOT_A), 'A');
        assert_eq!(ota_slot_char(SLOT_B), 'B');
        assert_eq!(ota_slot_char(SLOT_R), 'R');
    }

    #[test]
    fn slot_char_refuses_to_guess_an_unknown_code() {
        // An unrecognised code must not fall back to a real slot letter.
        for code in [3u8, 4, 127, 255] {
            let c = ota_slot_char(code);
            assert_eq!(c, '?', "slot code {code} must not be labelled as a real slot");
            assert!(c != 'A' && c != 'B' && c != 'R');
        }
    }

    #[test]
    fn slot_char_labels_what_bootmeta_actually_round_trips() {
        // The label follows the on-disk byte. The steer writes `active_slot=r`, the next boot parses it, and the console line is rendered from what was parsed.
        let steered = BootMeta { active_slot: SLOT_R, ..BootMeta::default() };
        let mut buf = [0u8; 512];
        let n = serialize_boot_meta(&steered, b"", &mut buf);
        let parsed = parse_boot_meta(&buf[..n]);
        assert_eq!(ota_slot_char(parsed.active_slot), 'R');
    }

    #[test]
    fn parse_accepts_lowercase_and_uppercase_r() {
        let lower = parse_boot_meta(b"active_slot=r\n");
        let upper = parse_boot_meta(b"active_slot=R\n");
        assert_eq!(lower.active_slot, SLOT_R);
        assert_eq!(upper.active_slot, SLOT_R);
    }

    #[test]
    fn parse_accepts_r_for_last_good_too() {
        let meta = parse_boot_meta(b"last_good=r\n");
        assert_eq!(meta.last_good, SLOT_R);
    }

    #[test]
    fn bootmeta_r_serialize_parse_roundtrip() {
        let original = BootMeta {
            active_slot: SLOT_R,
            last_good:   SLOT_R,
            boot_count:  0,
            fw_version_r: 0x0200_0000,
            image_size_r: 1_048_576,
            image_crc_r:  0x0BAD_F00D,
            ..BootMeta::default()
        };
        let mut buf = [0u8; 512];
        let n = serialize_boot_meta(&original, b"", &mut buf);
        let parsed = parse_boot_meta(&buf[..n]);
        assert_eq!(original, parsed);
        assert_eq!(parsed.slot_version(SLOT_R), 0x0200_0000);
        assert_eq!(parsed.slot_size(SLOT_R),    1_048_576);
        assert_eq!(parsed.slot_crc(SLOT_R),     0x0BAD_F00D);
    }

    #[test]
    fn old_bootmeta_text_without_r_fields_parses_as_zero_and_stays_unselectable() {
        // A BOOTMETA with no `_r` keys parses them as 0. `image_size_r == 0` is what keeps `ota_verify_slot(SLOT_R)` (guarded by `expected_size == 0` in `crates/core/ota/src/lib.rs`) from treating R as verified.
        let legacy_text = b"active_slot=b\n\
                             boot_count=1\n\
                             last_good=a\n\
                             fw_version_a=1\n\
                             fw_version_b=2\n\
                             image_size_a=100\n\
                             image_size_b=200\n\
                             image_crc_a=10\n\
                             image_crc_b=20\n";
        let meta = parse_boot_meta(legacy_text);
        assert_eq!(meta.fw_version_r, 0);
        assert_eq!(meta.image_size_r, 0);
        assert_eq!(meta.image_crc_r,  0);
        assert_eq!(meta.slot_size(SLOT_R), 0);
    }

    #[test]
    fn active_slot_r_read_by_pre_ot04_style_parser_would_be_a() {
        // `active_slot=r` is the byte a parser that only treats `b` as B (and everything else as A) would misread as slot A.
        let meta = BootMeta { active_slot: SLOT_R, ..BootMeta::default() };
        let mut buf = [0u8; 512];
        let n = serialize_boot_meta(&meta, b"", &mut buf);
        let text = core::str::from_utf8(&buf[..n]).unwrap();
        let line = text.lines().find(|l| l.starts_with("active_slot=")).unwrap();
        assert_eq!(line, "active_slot=r");
        // An old `if val == b"b" {SLOT_B} else {SLOT_A}` parser reading "r" takes the else branch: SLOT_A.
    }

    #[test]
    fn min_fw_version_persists_through_serialize() {
        let original = BootMeta {
            min_fw_version: 0xCAFEBABE,
            ..BootMeta::default()
        };
        let mut buf = [0u8; 512];
        let n = serialize_boot_meta(&original, b"", &mut buf);
        let parsed = parse_boot_meta(&buf[..n]);
        assert_eq!(parsed.min_fw_version, 0xCAFEBABE);
    }

    /// The recovery input the kernel computes (`boot_count_loaded`): the running slot's unconfirmed boots before this one, after validation.
    fn recovery_armed(meta: &BootMeta) -> bool {
        use super::recovery::{recovery_mode_should_enter, RecoveryInputs};
        recovery_mode_should_enter(RecoveryInputs {
            crash_count: meta.boot_count.saturating_sub(1),
            recovery_button_held: None,
        })
        .should_enter()
    }

    /// The whole sequence of `pure.rs`'s table, boot by boot, with a crash on every boot: B crashes 3 times, boot 4 rolls back to A and does not arm, A crashes twice more, boot 7 is exhausted and arms, and every boot after it stays exhausted and armed (the count keeps climbing).
    /// **Canary**: the kernel's old input (`crash_count` = count as READ, i.e. `prior_unconfirmed`) arms on boot 4, the rollback boot; asserted below as the difference that matters.
    #[test]
    fn the_boot_sequence_rolls_back_once_then_safe_mode_and_stays() {
        let mut meta = BootMeta {
            active_slot: SLOT_B, last_good: SLOT_A, boot_count: 0,
            ..BootMeta::default()
        };
        let expect = [
            // (outcome, active after, count after, armed)
            (BootValidateOutcome::Normal, SLOT_B, 1, false),
            (BootValidateOutcome::Normal, SLOT_B, 2, false),
            (BootValidateOutcome::Normal, SLOT_B, 3, false),
            (BootValidateOutcome::RolledBack, SLOT_A, 1, false),
            (BootValidateOutcome::Normal, SLOT_A, 2, false),
            (BootValidateOutcome::Normal, SLOT_A, 3, false),
            (BootValidateOutcome::Exhausted, SLOT_A, 4, true),
            (BootValidateOutcome::Exhausted, SLOT_A, 5, true),
            (BootValidateOutcome::Exhausted, SLOT_A, 6, true),
        ];
        for (boot, (o, slot, count, armed)) in expect.iter().enumerate() {
            let prior = meta.boot_count;
            let got = ota_boot_validate_pure(&mut meta, OTA_DEFAULT_MAX_BOOT_ATTEMPTS);
            assert_eq!((got, meta.active_slot, meta.boot_count), (*o, *slot, *count),
                       "boot {}", boot + 1);
            assert_eq!(recovery_armed(&meta), *armed, "boot {} armed", boot + 1);
            assert_eq!(ota_boot_exhausted(&meta, OTA_DEFAULT_MAX_BOOT_ATTEMPTS), *armed,
                       "boot {}: FSM and recovery disagree", boot + 1);
            if boot == 3 {
                // The rollback boot read 3, which is at the recovery threshold.
                assert_eq!(prior, 3);
                assert!(prior >= super::recovery::RECOVERY_BOOT_LOOP_THRESHOLD);
            }
        }
    }

    /// One slot only (a fresh device, `last_good == active`): three crashes, and the fourth boot is safe mode, not a reset onto itself.
    #[test]
    fn a_single_image_device_reaches_safe_mode_on_the_fourth_boot() {
        let mut meta = BootMeta::default();
        for n in 1..=3u32 {
            assert_eq!(ota_boot_validate_pure(&mut meta, 3), BootValidateOutcome::Normal);
            assert_eq!(meta.boot_count, n);
            assert!(!recovery_armed(&meta));
        }
        assert_eq!(ota_boot_validate_pure(&mut meta, 3), BootValidateOutcome::Exhausted);
        assert_eq!((meta.active_slot, meta.boot_count), (SLOT_A, 4));
        assert!(recovery_armed(&meta));
    }

    /// For every starting count and slot arrangement, "recovery armed" (the kernel's safe-mode decision) and "attempts exhausted" (the FSM's verdict) are the same fact: they share one threshold.
    #[test]
    fn recovery_arms_exactly_when_the_fsm_is_exhausted() {
        assert_eq!(super::recovery::RECOVERY_BOOT_LOOP_THRESHOLD, OTA_DEFAULT_MAX_BOOT_ATTEMPTS);
        for start in [0u32, 1, 2, 3, 4, 5, 40, u32::MAX - 1, u32::MAX] {
            for (active, last_good, bad) in [
                (SLOT_B, SLOT_A, false), (SLOT_A, SLOT_A, false), (SLOT_B, SLOT_A, true),
            ] {
                let mut meta = BootMeta { active_slot: active, last_good, boot_count: start,
                                          ..BootMeta::default() };
                if bad { meta.mark_slot_bad(last_good); }
                let o = ota_boot_validate_pure(&mut meta, OTA_DEFAULT_MAX_BOOT_ATTEMPTS);
                let spent = matches!(o, BootValidateOutcome::Exhausted
                                      | BootValidateOutcome::RollbackRefused);
                assert_eq!(recovery_armed(&meta), spent, "start {start} {o:?}");
                assert_eq!(ota_boot_exhausted(&meta, OTA_DEFAULT_MAX_BOOT_ATTEMPTS), spent);
            }
        }
    }

    /// An orderly shutdown takes back exactly this boot's +1, and only when the record still says what this boot wrote.
    /// **Canary**: void without the compare (always decrement): the OTA-install case below writes `boot_count` 0 -> ... and the assertion on it fails.
    #[test]
    fn an_orderly_shutdown_voids_only_its_own_mark() {
        // Boot 2 of slot A wrote 2; an orderly reboot takes it back to 1.
        let mut meta = BootMeta { active_slot: SLOT_A, last_good: SLOT_A, boot_count: 2,
                                  ..BootMeta::default() };
        assert!(ota_void_boot_pure(&mut meta, SLOT_A, 2));
        assert_eq!(meta.boot_count, 1);
        // The next boot then counts 2 again, not 3: the shutdown did not count.
        assert_eq!(ota_boot_validate_pure(&mut meta, 3), BootValidateOutcome::Normal);
        assert_eq!(meta.boot_count, 2);

        // An OTA install during the boot switched the slot and reset the count.
        let mut meta = BootMeta { active_slot: SLOT_B, last_good: SLOT_A, boot_count: 0,
                                  ..BootMeta::default() };
        assert!(!ota_void_boot_pure(&mut meta, SLOT_A, 4));
        assert_eq!((meta.active_slot, meta.boot_count), (SLOT_B, 0));
        // Marked good in the meantime (count 0 on the same slot).
        let mut meta = BootMeta { active_slot: SLOT_A, boot_count: 0, ..BootMeta::default() };
        assert!(!ota_void_boot_pure(&mut meta, SLOT_A, 3));
        assert_eq!(meta.boot_count, 0);
        // Nothing recorded this boot.
        let mut meta = BootMeta { active_slot: SLOT_A, boot_count: 0, ..BootMeta::default() };
        assert!(!ota_void_boot_pure(&mut meta, SLOT_A, 0));
    }

    /// In safe mode an orderly reboot voids its own mark too, and the next boot is safe mode again: 4 -> void -> 3 -> validate -> 4, exhausted.
    #[test]
    fn an_orderly_reboot_out_of_safe_mode_lands_in_safe_mode() {
        let mut meta = BootMeta { active_slot: SLOT_A, last_good: SLOT_A, boot_count: 3,
                                  ..BootMeta::default() };
        assert_eq!(ota_boot_validate_pure(&mut meta, 3), BootValidateOutcome::Exhausted);
        assert!(ota_void_boot_pure(&mut meta, SLOT_A, 4));
        assert_eq!(ota_boot_validate_pure(&mut meta, 3), BootValidateOutcome::Exhausted);
        assert!(recovery_armed(&meta));
    }

    /// A BOOTMETA replacement whose flush failed is not written: the record may still be only in the cache. The earlier step is named first.
    #[test]
    fn a_meta_write_the_volume_did_not_flush_is_refused() {
        assert_eq!(ota_replace_verdict_pure(64, 64, 0, true), Ok(()));
        assert_eq!(ota_replace_verdict_pure(64, 64, 0, false), Err("sync (the flush to the medium)"));
        assert_eq!(ota_replace_verdict_pure(-1, 64, 0, false), Err("write"));
        assert_eq!(ota_replace_verdict_pure(63, 64, 0, true), Err("write"));
        assert_eq!(ota_replace_verdict_pure(64, 64, -5, false), Err("close (the write to the volume)"));
    }

    /// After a rollback the slot running is still the one that looped (the bootloader loaded it), while the record names the NEXT boot's: the boot gate must check the first.
    /// **Canary.** Take `running` after the FSM: it is `last_good`, red.
    #[test]
    fn after_a_rollback_the_running_slot_is_the_one_that_looped() {
        let mut meta = BootMeta { active_slot: SLOT_B, last_good: SLOT_A, boot_count: 3, ..BootMeta::default() };
        let t = ota_boot_tick_pure(&mut meta, 3);
        assert_eq!(t.outcome, BootValidateOutcome::RolledBack);
        assert_eq!(meta.active_slot, SLOT_A, "the next boot loads last_good");
        assert_eq!(t.running, SLOT_B, "this boot runs the slot that looped");
        let mut meta = BootMeta { active_slot: SLOT_B, last_good: SLOT_A, boot_count: 0, ..BootMeta::default() };
        let t = ota_boot_tick_pure(&mut meta, 3);
        assert_eq!((t.outcome, t.running, meta.active_slot), (BootValidateOutcome::Normal, SLOT_B, SLOT_B));
    }
}
