// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

#[test]
fn entropy_policy_defaults() {
    let status = std::process::Command::new("python3")
        .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../../.."))
        .args(["-c", r#"
import kconfiglib

k = kconfiglib.Kconfig()
for arch in ("riscv64", "aarch64", "x86_64"):
    for preset in k.syms["PRESET_ROBOT"].choice.syms:
        k.load_config("config/fragments/arch/" + arch + ".frag")
        name = preset.name.removeprefix("PRESET_").lower()
        k.load_config(f"config/fragments/presets/{name}.frag", replace=False)
        assert preset.str_value == "y", (arch, name)
        expected = "y" if name in ("robot", "industrial", "automotive") else "n"
        actual = k.syms["ENTROPY_UNSEEDED_FAIL_CLOSED"].str_value
        assert actual == expected, (arch, name, actual, expected)
"#])
        .status()
        .expect("run the Kconfig resolver");
    assert!(status.success());
}
