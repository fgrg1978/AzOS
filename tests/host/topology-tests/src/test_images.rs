// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The images the gate starts from the shell, read from `tools/lint/test_images.tsv`:
//! in a build with an image's gate feature the built-in topology carries its row
//! and the shell's grant to start it, and every image the shell may start is
//! one of its own tools or a line of the table. The gate runs this module once
//! per feature (`tools/gate/rows/topology.sh`).

use azos_abi::cap::{CapKind, CapPerms};
use azos_abi::personality::PersonalityId;
use azos_topology::builder::{default_minimal, SH_LAUNCHES, TASK_SH_IMAGE};
use azos_topology::Topology;

const TABLE: &str = include_str!("../../../../tools/lint/test_images.tsv");

struct Line {
    image: &'static str,
    feature: &'static str,
    abi: PersonalityId,
}

fn lines() -> Vec<Line> {
    TABLE
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
        .map(|l| {
            let f: Vec<&str> = l.split('\t').collect();
            assert_eq!(f.len(), 4, "test_images.tsv: {l:?} is not image, feature, abi, constant");
            let abi = match f[2] {
                "native" => PersonalityId::NATIVE,
                "linux" => PersonalityId::LINUX,
                other => panic!("test_images.tsv: {}: abi {other:?}", f[0]),
            };
            Line { image: f[0], feature: f[1], abi }
        })
        .collect()
}

/// `None`: the row follows the configuration, not a gate feature.
fn feature_on(feature: &str) -> Option<bool> {
    match feature {
        "-" => None,
        "linux-abi-test" => Some(cfg!(feature = "linux-abi-test")),
        "linux-busybox-test" => Some(cfg!(feature = "linux-busybox-test")),
        "linux-threads-test" => Some(cfg!(feature = "linux-threads-test")),
        "relibc-hello-test" => Some(cfg!(feature = "relibc-hello-test")),
        other => panic!("test_images.tsv: {other} is not a feature of topology-tests"),
    }
}

fn sh_launches(topo: &Topology<'static>) -> Vec<&'static [u8]> {
    let Some(sh) = topo.tasks().iter().find(|t| t.name.as_bytes() == TASK_SH_IMAGE) else {
        return vec![];
    };
    topo.caps_of(sh)
        .iter()
        .filter(|c| c.kind == CapKind::Node && c.perms.contains(CapPerms::EXEC))
        .map(|c| c.target.as_bytes())
        .collect()
}

/// **Each line's row and the shell's grant are there exactly with its gate
/// feature**, under the line's personality; a `-` line has its row wherever
/// the shell may start it.
///
/// **Canaries.** `if false` on `LXTHR.ELF`'s `push_task` (feature
/// `linux-threads-test`), or the shell's `SH_CAPS_UNLOCKED` replaced by
/// `SH_CAPS_ROWS` (feature `relibc-hello-test`): red.
#[test]
fn test_images_have_row_grant() {
    let topo = default_minimal();
    let launches = sh_launches(&topo);
    let shell_starts = azos_limits::USERSPACE_SH && !azos_limits::CONSOLE_LOCKDOWN;
    for l in lines() {
        let row = topo.tasks().iter().find(|t| t.name.as_bytes() == l.image.as_bytes());
        let granted = launches.contains(&l.image.as_bytes());
        let Some(on) = feature_on(l.feature) else {
            assert!(!granted || row.is_some(), "{}: the shell may start it but it has no row", l.image);
            continue;
        };
        let want = on && (l.abi == PersonalityId::NATIVE || azos_limits::PERSONALITY_LINUX);
        assert_eq!(row.is_some(), want, "{}: the row with {} {}", l.image, l.feature, if on { "on" } else { "off" });
        assert_eq!(granted, want && shell_starts, "{}: the shell's launch grant", l.image);
        if let Some(r) = row {
            assert_eq!(r.abi, l.abi, "{}: the row's personality", l.image);
            assert!(!r.start, "{}: started at boot, not from the shell", l.image);
        }
    }
}

/// **Every image the shell may start is one of its own tools or a line of the
/// table**, so a test image the shell starts cannot be left out of it.
///
/// **Canary.** Drop the `BUSYBOX.ELF` line from the table: the
/// `linux-busybox-test` build goes red.
#[test]
fn shell_launch_tool_or_listed() {
    let topo = default_minimal();
    let listed: Vec<&str> = lines().iter().map(|l| l.image).collect();
    for image in sh_launches(&topo) {
        let tool = SH_LAUNCHES.iter().any(|(t, _)| *t == image);
        let name = core::str::from_utf8(image).unwrap_or("?");
        assert!(tool || listed.contains(&name), "{name}: the shell may start it but it has no line in test_images.tsv");
    }
}
