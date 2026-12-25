// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

fn resolver(script: &str) {
    let status = std::process::Command::new("python3")
        .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../../.."))
        .args(["-c", script])
        .status()
        .expect("run the Kconfig resolver");
    assert!(status.success());
}

#[test]
fn entropy_policy_defaults() {
    resolver(r#"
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
"#);
}

/// Sets `k` up for one level; no ISA has the monitor Confidential needs, so it is forced. `assume` adds to the level.
const LEVELS: &str = r#"
import kconfiglib, os, tempfile

k = kconfiglib.Kconfig()
k.syms["ARCH_HAS_HYP_MONITOR"].defaults = [(k.y, k.y)]
OUTSIDE = ("ENTROPY_SEED_SOURCE_CREDIT", "ENTROPY_DT_SEED_CREDIT", "ENTROPY_EFI_SEED_CREDIT", "ENTROPY_TPM_SOURCE_CREDIT",
           "ENTROPY_RING3_FEED_CREDIT")

def load(arch, level, *assume):
    with tempfile.NamedTemporaryFile("w", suffix=".config", delete=False) as f:
        f.write("".join(f"CONFIG_{a}=y\n" for a in (f"ARCH_{arch}", f"SECURITY_{level}", *assume)))
    k.load_config(f.name)
    os.unlink(f.name)
    assert k.syms[f"SECURITY_{level}"].str_value == "y", (arch, level)

def on(name):
    return k.syms[name].str_value == "y"

ARCHES = ("RISCV64", "AARCH64", "X86_64")
LEVELS = ("GENERAL", "HARDENED", "SEPARATION_STATIC", "CONFIDENTIAL")
"#;

/// A machine with a CPU source and nothing else seeds at every level, and what comes from outside counts below
/// Confidential only, asked for by hand or not.
/// **Mutants** `entropy-outside-every-level`, `entropy-outside-tree-by-hand`, `entropy-cpu-uncredited`: red.
#[test]
fn credit_follows_the_level() {
    resolver(&(LEVELS.to_owned() + r#"
for arch in ARCHES:
    for level in LEVELS:
        load(arch, level)
        assert on("ENTROPY_CPU_SOURCE_CREDIT") and on("ENTROPY_CREDITED"), (arch, level)
        outside = level != "CONFIDENTIAL"
        assert on("ENTROPY_OUTSIDE_CREDIT") == outside, (arch, level)
        assert on("ENTROPY_SEED_SOURCE_CREDIT") == on("ENTROPY_TPM_SOURCE_CREDIT") == outside, (arch, level)
    for name in OUTSIDE:
        load(arch, "CONFIDENTIAL", name)
        assert not on(name), (arch, name)
"#));
}

/// The kernel refuses to build on `ENTROPY_UNSEEDED_FAIL_CLOSED` without `ENTROPY_CREDITED`.
/// **Mutant** `entropy-credited-always`: the hidden symbol is on whatever the sources are, red.
#[test]
fn no_credited_source_is_seen() {
    resolver(&(LEVELS.to_owned() + r#"
for arch in ARCHES:
    load(arch, "CONFIDENTIAL", "ENTROPY_CPU_SOURCE_MIX")
    assert on("ENTROPY_UNSEEDED_FAIL_CLOSED") and not on("ENTROPY_CREDITED"), arch
    load(arch, "GENERAL", "ENTROPY_CPU_SOURCE_MIX")
    assert on("ENTROPY_CREDITED"), arch
"#));
}
