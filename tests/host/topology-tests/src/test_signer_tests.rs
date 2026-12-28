// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use crate::test_signer_rule::trusts_test_signer;
use azos_crypto::sig::{key_id, SigAlg};
use azos_topology::test_signer::{allowed, key_id_of_test, voice, Voice, NAME, TRUSTED};
use azos_topology::{default_minimal, AdmissionError, MaybeStr, Topology, VolumeFormat, VolumeSpec, MAX_VOLUMES};

const OTHER: [u8; 32] = [0xA5; 32];

/// **Canary** `test-signer-anyone-canary`: a build that does not trust the TEST key takes it as any other signer.
#[test]
fn untrusting_build_refuses_test_key() {
    let test = [0x3C; 32];
    assert!(!allowed(&test, Some(test), false), "an untrusting build took the TEST key");
    assert!(allowed(&test, Some(test), true));
    assert!(allowed(&OTHER, Some(test), false), "another key was refused");
}

/// **Mutant** `test-signer-unknown-admits-all`.
#[test]
fn missing_test_key_admits_none() {
    assert!(!allowed(&OTHER, None, false), "this build cannot tell the TEST key from another");
}

/// A development build trusts the TEST key as a signer only if its topology key is the TEST key too, whichever way it was named.
///
/// **Mutants** `test-signer-under-fleet-key`, `test-signer-release-without-key`.
#[test]
fn fleet_key_drops_test_signer() {
    let (test, fleet) = ([1u8; 32], [2u8; 32]);
    assert_eq!(trusts_test_signer(true, false, &test, &test), Ok(true));
    assert_eq!(trusts_test_signer(true, false, &fleet, &test), Ok(false), "a development build with the fleet's key");
    assert_eq!(trusts_test_signer(false, false, &test, &test), Ok(false), "no `dev-key`");
    assert_eq!(trusts_test_signer(true, false, &[], &[]), Ok(false), "no key at all");
    assert_eq!(trusts_test_signer(true, true, &test, &test), Ok(false), "a release build");
    assert!(trusts_test_signer(false, true, &fleet, &[]).is_err(), "a release build with no TEST key to refuse");
    let build = include_str!("../../../../crates/core/topology/build.rs");
    assert!(build.contains("trusts_test_signer(dev_key, release_config(), &bytes, &test_key).unwrap_or_else(|why| fail(why))"),
            "the build script does not ask the rule");
}

/// A small package (one ordinary program, 32 pages, one endpoint of its signer) fits the built-in topology of this configuration:
/// the tables have a row left, its class takes one more and the memory admission holds. `tools/gate/topology_preset_walk.py` asks
/// every configuration; one that declares no package volume installs none.
#[test]
fn small_package_fits() {
    let mut t = Box::new(default_minimal());
    host_needs!(voice(&t, true, None) != Voice::NoVolume, "CONFIG_PKG_VOLUME=y");
    let before = t.tasks_len();
    t.push_signer(MaybeStr::from_bytes(b"small"), OTHER, false, 64, &[MaybeStr::from_bytes(b"endpoint:endpoint.small")]).expect("room for a signer");
    let row = b"format = 1\n[task.SMALL.ELF]\nclass = \"best_effort\"\npriority = 20\nmem_pages = 32\n\
                caps = [ { kind = \"endpoint\", target = \"endpoint.small\", perm = \"rw\" } ]\n";
    azos_topology::parse_caps(row, &mut t).expect("room for its row");
    assert_eq!(t.tasks_len(), before + 1);
    let signer = t.signers().len() - 1;
    t.mark_package_row(before, signer);
    t.bind_package_row(before).expect("a trust class is left for its signer");
    t.admission_check().expect("the device with the package is admitted");
}

/// The id is the one `azpkg.py keyid tools/keys/test_pub.bin` prints for a `[signer.NAME]`.
#[test]
fn test_signer_id_is_keys() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../tools/keys/test_pub.bin");
    match std::fs::read(path) {
        Ok(key) => assert_eq!(key_id_of_test(), Some(key_id(SigAlg::Ed25519.id(), &key))),
        Err(_) => assert_eq!(key_id_of_test(), None),
    }
}

/// A topology naming the TEST key is admitted only by a build that trusts it, whatever the signer is called.
#[test]
fn named_test_key_follows_build() {
    let Some(test) = key_id_of_test() else { host_lacks_tool!("tools/keys/test_pub.bin") };
    let mut t = Box::new(Topology::empty());
    let r = t.push_signer(MaybeStr::from_bytes(b"fleet"), test, false, 8, &[]);
    assert_eq!(r, if TRUSTED { Ok(()) } else { Err(AdmissionError::BadSigner) });
    let code: String = include_str!("../../../../crates/core/topology/src/types.rs")
        .split("pub fn push_signer(").nth(1).unwrap_or_default()
        .split("Ok(())").next().unwrap_or_default()
        .chars().filter(|c| !c.is_whitespace()).collect();
    assert!(code.contains("!crate::test_signer::allowed(&key_id,crate::test_signer::key_id_of_test(),crate::test_signer::TRUSTED)"),
            "push_signer does not ask whether the TEST key is allowed");
}

/// A development build's built-in topology names the TEST key once, with no warrant and no real time, beside the
/// package volume; any other build names no signer.
#[test]
fn built_in_names_test_signer() {
    let topo = default_minimal();
    let want = azos_limits::PKG_VOLUME && azos_topology::builder::PKGD_ROW && TRUSTED && key_id_of_test().is_some();
    let test: Vec<_> = topo.signers().iter().filter(|s| s.name.as_bytes() == NAME).collect();
    assert_eq!(test.len(), usize::from(want));
    for s in test {
        assert_eq!(Some(s.key_id), key_id_of_test());
        assert!(!s.rt && s.mem_pages_max > 0 && topo.warrants_of(s).is_empty());
    }
    let built_in = voice(&topo, false, key_id_of_test());
    assert_eq!(built_in, if azos_limits::PKG_VOLUME { Voice::BuiltIn } else { Voice::NoVolume });
}

/// What the boot says for each set of signers of a signed topology with the package volume.
#[test]
fn boot_says_whose_packages() {
    host_needs!(MAX_VOLUMES != 0, "CONFIG_TOPOLOGY_MAX_VOLUMES=4");
    let test = [0x3C; 32];
    let mut t = Box::new(Topology::empty());
    assert_eq!(voice(&t, true, Some(test)), Voice::NoVolume);
    t.push_volume(VolumeSpec {
        name: MaybeStr::from_bytes(b"pkg"),
        partition: [7; 16],
        mount: MaybeStr::from_bytes(azos_topology::builder::PKG_MOUNT),
        read_only: false,
        aead: false,
        verity_root: None,
        format: VolumeFormat::Azvol,
    })
    .unwrap();
    assert_eq!(voice(&t, false, Some(test)), Voice::BuiltIn);
    assert_eq!(voice(&t, true, Some(test)), Voice::NoSigner);
    t.push_signer(MaybeStr::from_bytes(b"acme"), OTHER, false, 8, &[]).unwrap();
    assert_eq!(voice(&t, true, Some(test)), Voice::Named(1));
    assert_eq!(voice(&t, true, Some(OTHER)), Voice::WithTest(1));
}
