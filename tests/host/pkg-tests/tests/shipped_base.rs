// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_pkg::{admit, verify, Device};
use azos_topology::{parse_caps, parse_sched, Topology};
use ed25519_dalek::SigningKey;

#[expect(dead_code, reason = "this test builds a package and no index")]
#[path = "../src/build.rs"]
mod build;

fn install(mut caps: String, sched: &[u8]) {
    let signer = SigningKey::from_bytes(&[0xa1; 32]);
    let id = azos_pkg::container::key_id(1, signer.verifying_key().as_bytes());
    caps.push_str(&format!("\n[signer.acme]\nkey_id = \"{}\"\nmem_pages_max = 64\nwarrants = [\"endpoint:endpoint.acme\"]\n", build::hex(&id)));
    let mut topo = Box::new(Topology::empty());
    parse_sched(sched, &mut topo).expect("SCHED.TOM");
    parse_caps(caps.as_bytes(), &mut topo).expect("CAPS.TOM");
    let mut spec = build::Spec::acme();
    spec.hardware = vec!["embedded", "sbc", "desktop", "server"];
    let bytes = build::build(&spec, &signer);
    let api = azos_pkg::api::device_api();
    let dev = Device::this(&api);
    let v = verify(&bytes, &topo).unwrap();
    let added = admit(&v, v.pkg.rows, &mut topo, &dev).expect("package admission");
    assert_eq!(added.rows, 1);
}

#[test]
#[ignore = "requires the emitted CAPS.TOM and SCHED.TOM for this configuration"]
fn shipped_base_admits_package() {
    let dir = std::path::PathBuf::from(std::env::var_os("AZOS_TEST_TOPOLOGY").expect("emitted topology directory"));
    install(std::fs::read_to_string(dir.join("CAPS.TOM")).unwrap(), &std::fs::read(dir.join("SCHED.TOM")).unwrap());
}

#[cfg(feature = "cap-refusal-canary")]
#[test]
fn demo_base_admits_package() {
    let caps = build::row("autorun", "best_effort", 20, "{ kind = \"endpoint\", target = \"pwm.0\", perm = \"rw\" }");
    install(caps, b"[class.best_effort]\npriority_range = [16, 31]\n");
}
