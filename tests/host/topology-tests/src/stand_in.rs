// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! An emitter or bare-metal build fails on a missing image; a type check stands in for it and cannot be built.
//! A host test build stands in for an absent program.

use std::path::PathBuf;
use std::process::{Command, Output};

const NEW_TABLE: &str = "pub const IMAGE_SHA256: &[(&str, [u8; 32])] = &[];\n\
    pub const fn image_layout(_: &[u8]) -> Option<((u64, u64, u64), u64)> { None }\n\
    pub const RUNTIME_LAYOUT: Option<(u64, u64, u64)> = None;\n\
    pub const SHARED_LAYOUT: Option<(u64, u64, u64)> = None;\n";
const OLD_TABLE: &str = "pub const IMAGE_SHA256: &[(&str, [u8; 32])] = &[];\n";
const REFUSED: &str = "azos_stand_in_images_are_not_an_image";

/// `cargo <sub>` of the topology crate over a table that lists no image; `emit` builds it as a host emitter does.
fn run(name: &str, sub: &str, table: &str, typecheck: bool, emit: bool) -> Output {
    let dir = std::env::temp_dir().join(format!("azos-stand-in-{}-{name}", std::process::id()));
    let build = dir.join("out/build");
    std::fs::create_dir_all(&build).unwrap();
    for file in ["image_hashes", "image_hashes_aarch64", "image_hashes_aarch64_16k", "image_hashes_aarch64_64k", "image_hashes_x86_64"] {
        std::fs::write(build.join(format!("{file}.rs")), table).unwrap();
    }
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../crates/core/topology/Cargo.toml");
    let features = match name {
        "verdict" => "builtin-images,dev-key,emit-target-riscv64,verdict-only",
        _ if emit => "builtin-images,dev-key,emit-target-riscv64",
        _ => "builtin-images,dev-key",
    };
    let mut cmd = Command::new(std::env::var_os("CARGO").expect("run through cargo"));
    cmd.args([sub, "--locked", "--manifest-path"]).arg(manifest).args(["--features", features])
        .env("AZOS_OUT", dir.join("out"))
        .env("CARGO_TARGET_DIR", dir.join("target"))
        .env_remove("AZOS_TYPECHECK");
    if typecheck {
        cmd.env("AZOS_TYPECHECK", "1");
    }
    let out = cmd.output().expect("cargo runs");
    let _ = std::fs::remove_dir_all(&dir);
    out
}

fn refused(out: &Output, text: &str) -> bool {
    !out.status.success() && String::from_utf8_lossy(&out.stderr).contains(text)
}

fn err(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[test]
fn emitter_missing_image_fails() {
    let out = run("missing", "check", NEW_TABLE, false, true);
    assert!(refused(&out, "missing built image"), "{}", err(&out));
}

#[test]
fn host_missing_image_checks() {
    let out = run("host", "build", NEW_TABLE, false, false);
    assert!(out.status.success(), "{}", err(&out));
}

/// The admission check of a tree with no image built.
#[test]
fn verdict_missing_image_builds() {
    let out = run("verdict", "build", NEW_TABLE, false, true);
    assert!(out.status.success(), "{}", err(&out));
}

#[test]
fn stand_in_checks() {
    let out = run("checks", "check", NEW_TABLE, true, true);
    assert!(out.status.success(), "{}", err(&out));
}

#[test]
fn stand_in_cannot_build() {
    let out = run("builds", "build", NEW_TABLE, true, true);
    assert!(refused(&out, REFUSED), "{}", err(&out));
}

#[test]
fn old_table_checks_not_builds() {
    let out = run("old-check", "check", OLD_TABLE, false, true);
    assert!(out.status.success(), "{}", err(&out));
    let out = run("old-build", "build", OLD_TABLE, false, true);
    assert!(refused(&out, REFUSED), "{}", err(&out));
}
