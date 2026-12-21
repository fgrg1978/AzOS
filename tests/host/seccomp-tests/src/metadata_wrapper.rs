// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The rustc wrapper every userspace ELF is built through
//! (`userspace/rustc_stable_metadata.py`), run for real with `/bin/echo` standing
//! in for rustc: what the wrapper would hand rustc comes back on stdout.
//!
//! The kernel binds each seccomp image profile to the SHA-256 of the ELF the
//! build ships, and gate 40 refused a companion_client rebuilt in another directory.
//! So the metadata rustc sees must name the unit and never the checkout, must
//! still tell two versions of one crate apart, and must never silently fall back
//! to cargo's path-derived value.

use std::process::Command;

const WRAPPER: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../userspace/rustc_stable_metadata.py");

/// A lib unit as cargo compiles it. The source path and cargo's metadata are
/// what vary with the checkout; nothing else does.
fn unit<'a>(source: &'a str, cargo_metadata: &'a str) -> Vec<&'a str> {
    vec![
        "--crate-name", "azos_libsys", "--edition=2021", source,
        "--crate-type", "lib", "--target", "riscv64imac-unknown-none-elf",
        "--cfg", "feature=\"default\"",
        "-C", cargo_metadata, "-C", "extra-filename=-0123456789abcdef",
    ]
}

/// `(exit code, stdout, stderr)` of the wrapper run in `cwd`.
fn run(args: &[&str], cwd: &str, version: Option<&str>) -> (i32, String, String) {
    let mut c = Command::new("python3");
    c.arg(WRAPPER).arg("/bin/echo").args(args).current_dir(cwd).env_remove("CARGO_PKG_VERSION");
    c.env_remove("AZOS_RUSTC_CACHE");
    if let Some(v) = version {
        c.env("CARGO_PKG_VERSION", v);
    }
    let out = c.output().expect("python3 must run the wrapper");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn metadata(stdout: &str) -> &str {
    stdout
        .split_whitespace()
        .find(|a| a.starts_with("metadata="))
        .unwrap_or_else(|| panic!("no metadata argument in {stdout:?}"))
}

/// **The cache chain.** With AZOS_RUSTC_CACHE set the rewritten command
/// runs as `<cache> <rustc> <args>` (sccache keys on the stable metadata);
/// without it rustc runs directly.
///
/// **Canary.** Ignore AZOS_RUSTC_CACHE in the wrapper's `run`: the cached
/// call reaches rustc without the cache in front.
#[test]
fn cache_wraps_the_rewritten_call() {
    let a = unit("/src/lib.rs", "metadata=1111111111111111");
    let mut c = Command::new("python3");
    c.arg(WRAPPER).arg("/bin/echo").args(&a).env("CARGO_PKG_VERSION", "0.1.0");
    let cached = c.env("AZOS_RUSTC_CACHE", "/bin/echo").output().expect("python3 must run the wrapper");
    let (rc, direct, err) = run(&a, "/", Some("0.1.0"));
    assert!(cached.status.success() && rc == 0, "{err}");
    let cached = String::from_utf8_lossy(&cached.stdout);
    assert!(cached.starts_with("/bin/echo --crate-name azos_libsys "), "the cache is not in front: {cached}");
    assert!(direct.starts_with("--crate-name azos_libsys "), "rustc does not run directly: {direct}");
    assert_eq!(metadata(&cached), metadata(&direct), "the cache changed the arguments");
}

/// **Path-independent.** One unit compiled from two checkouts, each with the
/// metadata cargo derives from its own path, reaches rustc with ONE value,
/// and every other argument passes unchanged.
///
/// **Canary.** Pass cargo's value through (`out += ["-C", args[i + 1]]`): the
/// two checkouts differ.
#[test]
fn the_metadata_rustc_sees_does_not_depend_on_the_checkout() {
    let tmp = std::env::temp_dir();
    let a = unit("/home/one/azos/crates/core/libsys/src/lib.rs", "metadata=1111111111111111");
    let b = unit("/tmp/two/os/crates/core/libsys/src/lib.rs", "metadata=2222222222222222");
    let (rc_a, out_a, err_a) = run(&a, "/", Some("0.1.0"));
    let (rc_b, out_b, err_b) = run(&b, tmp.to_str().unwrap(), Some("0.1.0"));
    assert_eq!((rc_a, rc_b), (0, 0), "{err_a}{err_b}");
    assert_eq!(
        metadata(&out_a),
        metadata(&out_b),
        "two checkouts of one unit reach rustc with different metadata",
    );
    assert!(!out_a.contains("metadata=1111111111111111"), "cargo's path-derived metadata reached rustc: {out_a}");
    assert!(
        out_a.contains("extra-filename=-0123456789abcdef")
            && out_a.contains("/home/one/azos/crates/core/libsys/src/lib.rs"),
        "an argument other than -C metadata changed: {out_a}",
    );
}

/// **A custom target by name.** The x86_64 user target and the SDK's are
/// JSON files cargo passes by path: two checkouts reach rustc with one
/// value, and a different target file is a different unit.
///
/// **Canary.** Key on the whole `--target` argument (drop the basename
/// step in `unit_facts`): the two checkouts differ.
#[test]
fn a_json_target_is_keyed_by_its_name_not_its_directory() {
    let with = |target: &'static str| {
        let mut u = unit("/src/lib.rs", "metadata=1111111111111111");
        let at = u.iter().position(|a| *a == "--target").unwrap() + 1;
        u[at] = target;
        let (rc, out, err) = run(&u, "/", Some("0.1.0"));
        assert_eq!(rc, 0, "{err}");
        metadata(&out).to_string()
    };
    let a = with("/home/one/azos/sdk/targets/riscv64imac-unknown-azos.json");
    let b = with("/tmp/two/os/sdk/targets/riscv64imac-unknown-azos.json");
    let c = with("/tmp/two/os/sdk/targets/aarch64-unknown-azos.json");
    assert_eq!(a, b, "two checkouts of one target reach rustc with different metadata");
    assert_ne!(a, c, "two targets share their metadata");
}

/// **Versions apart.** Two versions of one crate in a build get different
/// metadata, or they would collide at link time. An unset version still works.
///
/// **Canary.** Drop `version` from the key: 0.1.0 and 0.2.0 get one value.
#[test]
fn two_versions_of_one_crate_get_different_metadata() {
    let u = unit("/src/crates/core/libsys/src/lib.rs", "metadata=1111111111111111");
    let (_, v1, _) = run(&u, "/", Some("0.1.0"));
    let (_, v2, _) = run(&u, "/", Some("0.2.0"));
    assert_ne!(metadata(&v1), metadata(&v2), "two versions of azos_libsys would share -C metadata");
    let (rc, unset, err) = run(&u, "/", None);
    assert_eq!(rc, 0, "{err}");
    assert_ne!(metadata(&unset), metadata(&v1));
}

/// **Never a silent fallback.** A compilation that carries no `-C metadata`,
/// or carries it twice, is refused before rustc runs, and the message names
/// the crate. Cargo's probes (`rustc -vV`, a `--print` target-info run with
/// `--crate-name ___`) still pass through.
///
/// **Canary.** Disable either refusal: that half reaches rustc.
#[test]
fn a_compilation_without_exactly_one_metadata_is_refused_by_name() {
    let none = ["--crate-name", "azos_libsys", "--crate-type", "lib", "/src/lib.rs"];
    let (rc, out, err) = run(&none, "/", Some("0.1.0"));
    assert_ne!(rc, 0, "a compilation without -C metadata was run: {out}");
    assert!(out.is_empty(), "rustc ran: {out}");
    assert!(err.contains("azos_libsys") && err.contains("without -C metadata"), "{err}");

    let mut twice = unit("/src/lib.rs", "metadata=1111111111111111");
    twice.extend(["-C", "metadata=2222222222222222"]);
    let (rc, out, err) = run(&twice, "/", Some("0.1.0"));
    assert_ne!(rc, 0, "a compilation with two -C metadata was run: {out}");
    assert!(out.is_empty(), "rustc ran: {out}");
    assert!(err.contains("azos_libsys") && err.contains("2 times"), "{err}");

    let (rc, out, err) = run(&["-vV"], "/", None);
    assert_eq!((rc, out.trim()), (0, "-vV"), "{err}");
    let probe = ["-", "--crate-name", "___", "--print=file-names", "--crate-type", "bin"];
    let (rc, out, err) = run(&probe, "/", None);
    assert_eq!(rc, 0, "cargo's target-info probe was refused: {err}");
    assert!(out.contains("--print=file-names"), "{out}");
}
