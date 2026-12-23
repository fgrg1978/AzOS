// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Per deployment profile: what an unseeded pool blocks and what it leaves open. The posture of each preset is read
//! from the Kconfig resolver, not restated here.

use azos_crypto::seed_policy::{verdict, Posture, Use, Verdict};

const KEYS_ONLY: [(Use, Verdict); 5] = [
    (Use::Key, Verdict::NotYet),
    (Use::Transport, Verdict::NotYet),
    (Use::BootNetwork, Verdict::Allowed),
    (Use::ForeignStart, Verdict::Allowed),
    (Use::Plain, Verdict::Allowed),
];

const CLOSED: [(Use, Verdict); 5] = [
    (Use::Key, Verdict::NotYet),
    (Use::Transport, Verdict::NotYet),
    (Use::BootNetwork, Verdict::Off),
    (Use::ForeignStart, Verdict::NotYet),
    (Use::Plain, Verdict::Allowed),
];

fn postures() -> Vec<(String, Posture)> {
    let out = std::process::Command::new("python3")
        .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../../.."))
        .args(["-c", r#"
import kconfiglib

k = kconfiglib.Kconfig()
seen = {}
for arch in ("riscv64", "aarch64", "x86_64"):
    for preset in k.syms["PRESET_ROBOT"].choice.syms:
        k.load_config("config/fragments/arch/" + arch + ".frag")
        name = preset.name.removeprefix("PRESET_").lower()
        k.load_config(f"config/fragments/presets/{name}.frag", replace=False)
        value = k.syms["ENTROPY_UNSEEDED_FAIL_CLOSED"].str_value
        assert seen.setdefault(name, value) == value, (name, arch)
for name, value in sorted(seen.items()):
    print(name, value)
"#])
        .output()
        .expect("run the Kconfig resolver");
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout)
        .expect("utf-8")
        .lines()
        .map(|l| {
            let (name, value) = l.split_once(' ').expect("name and value");
            (name.to_string(), Posture::from_fail_closed(value == "y"))
        })
        .collect()
}

fn posture_of(name: &str) -> Posture {
    postures().into_iter().find(|(n, _)| n == name).unwrap_or_else(|| panic!("no preset {name}")).1
}

fn table(posture: Posture, seeded: bool) -> Vec<(Use, Verdict)> {
    Use::ALL.iter().map(|&u| (u, verdict(posture, seeded, u))).collect()
}

fn blocks_only(name: &str, expected: &[(Use, Verdict); 5]) {
    let posture = posture_of(name);
    assert_eq!(table(posture, false), expected, "{name} unseeded");
    assert!(table(posture, true).iter().all(|&(_, v)| v == Verdict::Allowed), "{name} seeded");
}

#[test]
fn server_blocks_keys_only() {
    assert_eq!(posture_of("server"), Posture::KeysOnly);
    blocks_only("server", &KEYS_ONLY);
}

#[test]
fn desktop_blocks_keys_only() {
    assert_eq!(posture_of("desktop"), Posture::KeysOnly);
    blocks_only("desktop", &KEYS_ONLY);
}

#[test]
fn generic_blocks_keys_only() {
    blocks_only("generic", &KEYS_ONLY);
}

#[test]
fn robot_fails_closed() {
    assert_eq!(posture_of("robot"), Posture::Closed);
    blocks_only("robot", &CLOSED);
}

#[test]
fn industrial_fails_closed() {
    blocks_only("industrial", &CLOSED);
}

#[test]
fn automotive_fails_closed() {
    blocks_only("automotive", &CLOSED);
}

#[test]
fn other_presets_block_keys_only() {
    for (name, posture) in postures() {
        if !["robot", "industrial", "automotive"].contains(&name.as_str()) {
            blocks_only(&name, &KEYS_ONLY);
            assert_eq!(posture, Posture::KeysOnly, "{name}");
        }
    }
}

#[test]
fn unseeded_keygen_stays_refused() {
    for posture in [Posture::Closed, Posture::KeysOnly] {
        assert_eq!(verdict(posture, false, Use::Key), Verdict::NotYet, "{posture:?}");
        assert_eq!(verdict(posture, false, Use::Transport), Verdict::NotYet, "{posture:?}");
    }
}
