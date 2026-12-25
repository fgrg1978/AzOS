// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A package built and signed by `tools/image/azpkg.py`, verified by this crate: the
//! two implementations of the container, the signed message and the metadata
//! agree byte for byte. Skipped (and says so) where `python3` or its
//! `cryptography` package is not there.

use super::*;
use std::path::{Path, PathBuf};
use std::process::Command;

fn azpkg() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../tools/image/azpkg.py")
}

/// The interpreter that can run the tool: `$PYTHON` (as the Makefile has it),
/// then the versioned ones on `PATH`, then `python3`; the first that has `tomllib`
/// and `cryptography`.
fn python() -> Option<String> {
    let mut candidates: Vec<String> = std::env::var("PYTHON").ok().into_iter().collect();
    candidates.extend(
        ["python3.14", "python3.13", "python3.12", "python3.11", "python3"].map(String::from),
    );
    candidates.into_iter().find(|p| {
        Command::new(p)
            .args(["-c", "import tomllib, cryptography"])
            .output()
            .is_ok_and(|o| o.status.success())
    })
}

/// `azpkg.py args...` in `dir`; `None` when no interpreter can run the tool.
fn run(dir: &Path, args: &[&str]) -> Option<(bool, String)> {
    let out = Command::new(python()?).arg(azpkg()).args(args).current_dir(dir).output().ok()?;
    let text = String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr);
    Some((out.status.success(), text))
}

fn scratch(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("azos-pkg-tests-{tag}"));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

const PACKAGE_TOML: &str = r#"
[package]
name = "pyvision"
version = "0.3.1"
hardware = ["sbc"]
licence = "Apache-2.0"
rows = "rows.toml"

[api]
Names = 1

[image."PYVIS.ELF"]
path = "vis.elf"
licence = "Apache-2.0 OR MIT"

[[component]]
name = "libfoo"
version = "1.0"
licence = "MIT"
"#;

const ROWS: &str = "format = 1\n[task.PYVIS.ELF]\nclass = \"best_effort\"\npriority = 20\nmem_pages = 32\n\
caps = [\n    { kind = \"endpoint\", target = \"endpoint.acme\", perm = \"rw\" },\n]\n";

/// The package the tool built, signed by a key it generated; `None` to skip.
fn built(tag: &str) -> Option<(PathBuf, String, Vec<u8>)> {
    let d = scratch(tag);
    std::fs::write(d.join("package.toml"), PACKAGE_TOML).unwrap();
    std::fs::write(d.join("rows.toml"), ROWS).unwrap();
    std::fs::write(d.join("vis.elf"), (0..777u32).map(|i| (i * 13) as u8).collect::<Vec<_>>()).unwrap();
    let (ok, out) = run(&d, &["keygen", "author"])?;
    assert!(ok, "{out}");
    let kid = out.split('"').nth(1).expect("key_id = \"..\"").to_string();
    let (ok, out) = run(&d, &["build", "package.toml", "-o", "p.azpkg"])?;
    assert!(ok, "{out}");
    let (ok, out) = run(&d, &["sign", "p.azpkg", "--key", "author.priv"])?;
    assert!(ok, "{out}");
    let sbom = std::fs::read(d.join("p.spdx.json")).unwrap();
    Some((d, kid, sbom))
}

fn device_for(kid: &str) -> Device0 {
    Device0::with_signers(&format!(
        "[signer.pyauthor]\nkey_id = \"{kid}\"\nmem_pages_max = 64\nwarrants = [\"endpoint:endpoint.acme\"]\n"))
}

#[test]
fn a_package_built_and_signed_by_the_tool_installs() {
    let Some((d, kid, sbom)) = built("ok") else { eprintln!("skipped: python3 + cryptography not available"); return };
    let bytes = std::fs::read(d.join("p.azpkg")).unwrap();
    let dev0 = device_for(&kid);
    let mut topo = dev0.topology();
    let v = verify(&bytes, &topo).expect("the tool's package verifies");
    assert_eq!((v.meta.name, v.meta.version), ("pyvision", "0.3.1"));
    // The SBOM that travels beside the package is the one the manifest names.
    assert_eq!(v.meta.sbom_sha256, azos_crypto::sha256::sha256(&sbom));
    let a = admit(&v, v.pkg.rows, &mut topo, &device()).expect("and is admitted");
    assert_eq!(a.rows, 1);
    // The tool's own verdict agrees.
    let (ok, out) = run(&d, &["verify", "p.azpkg", "--signer", &kid, "--sbom", "p.spdx.json"]).unwrap();
    assert!(ok, "{out}");
    // And on what the package is called: the id both sides compute.
    assert!(out.contains(&format!("id {}", hex(&v.id))), "{out}");
    // The key id the tool prints is the one the Rust side computes.
    assert_eq!(kid, hex(&v.pkg.key_id()));
}

/// A driver package: the tool writes format 1.3 and this crate reads the devices it names.
#[test]
fn tool_writes_the_driver_section() {
    let Some((d, kid, _)) = built("driver") else { eprintln!("skipped: python3 + cryptography not available"); return };
    let toml = PACKAGE_TOML.replace("[api]", "[driver]\nplace = \"ring3\"\nmatch = [\"virtio:4\", \"dt:sifive,test1\"]\n\n[api]");
    std::fs::write(d.join("package.toml"), toml).unwrap();
    for args in [&["build", "package.toml", "-o", "v.azpkg"][..], &["sign", "v.azpkg", "--key", "author.priv"]] {
        let (ok, out) = run(&d, args).unwrap();
        assert!(ok, "{out}");
    }
    let bytes = std::fs::read(d.join("v.azpkg")).unwrap();
    let dev0 = device_for(&kid);
    let topo = dev0.topology();
    let v = verify(&bytes, &topo).expect("the tool's package verifies");
    let named: Vec<_> = v.meta.driver().expect("a driver").matches().collect();
    assert_eq!(format!("{named:?}"), "[Virtio(4), Dt(\"sifive,test1\")]");
    let (ok, out) = run(&d, &["verify", "v.azpkg", "--signer", &kid]).unwrap();
    assert!(ok, "{out}");
}

/// The unsigned package `build` writes is refused by both sides.
///
/// **Canary** `pkg-verify-skip-canary` / `pkg-signer-canary`: the device side
/// of this assertion goes red.
#[test]
fn what_the_tool_builds_before_signing_is_refused() {
    let Some((d, kid, _)) = built("unsigned") else { eprintln!("skipped"); return };
    let (ok, _) = run(&d, &["build", "package.toml", "-o", "u.azpkg"]).unwrap();
    assert!(ok);
    let bytes = std::fs::read(d.join("u.azpkg")).unwrap();
    assert_eq!(install(&bytes, &device_for(&kid)), Err(Refusal::Algorithm(0)));
    let (ok, out) = run(&d, &["verify", "u.azpkg", "--any-signer"]).unwrap();
    assert!(!ok && out.contains("unsigned"), "{out}");
}

/// A byte changed anywhere after signing is refused by both implementations.
#[test]
fn a_tampered_package_is_refused_by_both() {
    let Some((d, kid, _)) = built("tamper") else { eprintln!("skipped"); return };
    let good = std::fs::read(d.join("p.azpkg")).unwrap();
    let dev0 = device_for(&kid);
    // Every region: key, signature, metadata, rows, images. (The key bytes
    // change the signer; the rest the signature or an image hash.)
    for at in [HEADER_LEN + 3, HEADER_LEN + 40, HEADER_LEN + 96 + 10, good.len() - 800 - 20, good.len() - 5] {
        let mut b = good.clone();
        b[at] ^= 0x04;
        std::fs::write(d.join("t.azpkg"), &b).unwrap();
        assert!(install(&b, &dev0).is_err(), "device accepted a change at {at}");
        let (ok, out) = run(&d, &["verify", "t.azpkg", "--signer", &kid]).unwrap();
        assert!(!ok, "the tool accepted a change at {at}: {out}");
    }
}

#[test]
fn the_tool_refuses_a_licence_off_the_allowlist_and_a_foreign_section() {
    let Some((d, _, _)) = built("lint") else { eprintln!("skipped"); return };
    std::fs::write(d.join("package.toml"), PACKAGE_TOML.replace("\"Apache-2.0 OR MIT\"", "\"GPL-3.0-only\"")).unwrap();
    let (ok, out) = run(&d, &["build", "package.toml", "-o", "g.azpkg"]).unwrap();
    assert!(!ok && out.contains("GPL-3.0-only"), "{out}");
    let (ok, out) = run(&d, &["lint", "package.toml"]).unwrap();
    assert!(!ok, "{out}");
    let (ok, out) = run(&d, &["lint", "package.toml", "--allow", "GPL-3.0-only"]).unwrap();
    assert!(ok, "{out}");
    // A component the SBOM carries is linted too.
    std::fs::write(d.join("package.toml"), PACKAGE_TOML.replace("licence = \"MIT\"", "licence = \"LicenseRef-vendor\"")).unwrap();
    let (ok, out) = run(&d, &["build", "package.toml", "-o", "g.azpkg"]).unwrap();
    assert!(!ok && out.contains("LicenseRef-vendor"), "{out}");
    // Rows that carry policy are refused before anything is built.
    std::fs::write(d.join("package.toml"), PACKAGE_TOML).unwrap();
    std::fs::write(d.join("rows.toml"), format!("{ROWS}[operator]\npubkey = \"00\"\n")).unwrap();
    let (ok, out) = run(&d, &["build", "package.toml", "-o", "g.azpkg"]).unwrap();
    assert!(!ok && out.contains("[operator]"), "{out}");
}

/// A set the tool built: the crate admits it with one row, and an image without a mark needs a row of its own.
#[test]
fn tool_builds_a_set() {
    let Some((d, kid, _)) = built("set") else { eprintln!("skipped"); return };
    let spec = format!("{PACKAGE_TOML}\n[image.\"HELPER.ELF\"]\npath = \"helper.elf\"\nlicence = \"MIT\"\n");
    std::fs::write(d.join("helper.elf"), b"a second program").unwrap();
    std::fs::write(d.join("package.toml"), &spec).unwrap();
    let (ok, out) = run(&d, &["build", "package.toml", "-o", "s.azpkg"]).unwrap();
    assert!(!ok && out.contains("not one to one"), "{out}");
    let set = format!("{spec}row = \"PYVIS.ELF\"\n");
    std::fs::write(d.join("package.toml"), set.replace("helper.elf", "vis.elf") + "ops = []\n").unwrap();
    let (ok, out) = run(&d, &["build", "package.toml", "-o", "s.azpkg"]).unwrap();
    assert!(!ok && out.contains("another image's bytes"), "{out}");
    std::fs::write(d.join("package.toml"), set).unwrap();
    for step in [&["build", "package.toml", "-o", "s.azpkg"][..], &["sign", "s.azpkg", "--key", "author.priv"], &["verify", "s.azpkg", "--signer", kid.as_str()]] {
        let (ok, out) = run(&d, step).unwrap();
        assert!(ok, "{out}");
    }
    let bytes = std::fs::read(d.join("s.azpkg")).unwrap();
    let dev0 = device_for(&kid);
    let mut topo = dev0.topology();
    let v = verify(&bytes, &topo).expect("the tool's package verifies");
    assert_eq!(v.meta.images().iter().map(|i| i.row_name()).collect::<Vec<_>>(), ["PYVIS.ELF"; 2]);
    assert_eq!(admit(&v, v.pkg.rows, &mut topo, &device()).expect("and is admitted").rows, 1);
}

#[test]
fn the_tools_own_selftest_passes() {
    let d = scratch("selftest");
    let Some((ok, out)) = run(&d, &["selftest"]) else { eprintln!("skipped"); return };
    assert!(ok, "{out}");
}

#[test]
fn the_sbom_is_spdx_and_deterministic() {
    let Some((d, _, sbom)) = built("sbom") else { eprintln!("skipped"); return };
    let text = String::from_utf8(sbom.clone()).unwrap();
    for needle in ["\"spdxVersion\": \"SPDX-2.3\"", "\"dataLicense\": \"CC0-1.0\"", "\"SHA256\"", "\"libfoo\"",
                   "\"relationshipType\": \"DESCRIBES\"", "\"./PYVIS.ELF\""] {
        assert!(text.contains(needle), "{needle}\n{text}");
    }
    let (ok, _) = run(&d, &["build", "package.toml", "-o", "again.azpkg", "--sbom-out", "again.json"]).unwrap();
    assert!(ok);
    assert_eq!(std::fs::read(d.join("again.json")).unwrap(), sbom, "two builds, one SBOM");
    // The unsigned build is the signed one without its 32-byte key and 64-byte signature.
    assert_eq!(std::fs::read(d.join("again.azpkg")).unwrap().len() + 96, std::fs::read(d.join("p.azpkg")).unwrap().len());
}

/// The index `azpkg.py index` writes is the one the crate verifies: the same
/// container, signed message and body, byte for byte, and the id it pins is the
/// package id the crate computes. A byte changed after signing is refused by the
/// crate; the tool refuses floors and versions the device cannot order.
///
/// **Canary** `pkg-verify-skip-canary`: the tampered index verifies.
#[test]
fn an_index_built_and_signed_by_the_tool_is_the_one_the_crate_verifies() {
    let Some((d, kid, _)) = built("index") else { eprintln!("skipped: python3 + cryptography not available"); return };
    let (ok, out) = run(&d, &["index", "p.azpkg", "--key", "author.priv", "--serial", "9", "--floor", "pyvision=0.3.0", "-o", "INDEX.AZX"]).unwrap();
    assert!(ok, "{out}");
    let bytes = std::fs::read(d.join("INDEX.AZX")).unwrap();
    let pkg = std::fs::read(d.join("p.azpkg")).unwrap();
    let dev0 = device_for(&kid);
    let topo = dev0.topology();
    let ix = azos_pkg::index::verify(&bytes, &topo).expect("the tool's index verifies");
    assert_eq!((ix.serial, ix.entries), (9, 1));
    let e = ix.find("pyvision").unwrap();
    assert_eq!((e.version, e.sec_floor, e.file), (azos_pkg::index::Version([0, 3, 1, 0]), Some(azos_pkg::index::Version([0, 3, 0, 0])), "p.azpkg"));
    assert_eq!(e.id, azos_pkg::Package::parse(&pkg).unwrap().id());

    let mut tampered = bytes.clone();
    let at = tampered.len() - 4;
    tampered[at] ^= 1;
    assert_eq!(azos_pkg::index::verify(&tampered, &topo).unwrap_err(), azos_pkg::index::IndexWhy::Signature);

    for (what, args) in [
        ("a floor with no order", &["--floor", "pyvision=1.0-rc1"][..]),
        ("a floor for a package not listed", &["--floor", "elsewhere=1.0"]),
    ] {
        let mut a = vec!["index", "p.azpkg", "--key", "author.priv", "--serial", "1", "-o", "X.AZX"];
        a.extend_from_slice(args);
        let (ok, out) = run(&d, &a).unwrap();
        assert!(!ok, "{what}: {out}");
    }
}
