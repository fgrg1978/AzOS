// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The table of the rows only test and bench kernels carry (`azos_topology::builder::test_rows`):
//! every entry is well formed in every build, and a build's topology holds exactly the entries it enables.

use azos_abi::cap::CapKind;
use azos_abi::personality::PersonalityId;
use azos_topology::builder::test_rows::{Sched, TEST_ROWS};
use azos_topology::{default_minimal, CapSpec, MaybeStr};

const VARS: &str = include_str!("../../../../mk/vars.mk");
const IMAGES: &str = include_str!("../../../../mk/images.mk");

/// The names the Makefile's `IMAGE_ELFS` builds, and the ones a disk recipe copies (`::NAME.ELF`).
fn image_elfs() -> Vec<&'static str> {
    let mut names = Vec::new();
    let mut on = false;
    for line in VARS.lines() {
        on |= line.starts_with("IMAGE_ELFS :=");
        if on {
            names.extend(line.trim_end_matches('\\').split_whitespace().filter_map(|t| t.split_once('=').map(|(n, _)| n)));
            if !line.ends_with('\\') {
                break;
            }
        }
    }
    assert!(on, "mk/vars.mk has no IMAGE_ELFS");
    for word in IMAGES.split_whitespace() {
        if let Some(name) = word.strip_prefix("::").filter(|n| n.ends_with(".ELF")) {
            names.push(name);
        }
    }
    names
}

fn same(a: &CapSpec<'_>, b: &CapSpec<'_>) -> bool {
    a.kind == b.kind && a.perms == b.perms && a.target.as_bytes() == b.target.as_bytes() && a.transfer == b.transfer && a.ops == b.ops
}

/// **Every row names an image a build produces.**
///
/// **Mutation.** An entry whose image is not in `IMAGE_ELFS`: red.
#[test]
fn test_rows_name_built_images() {
    let built = image_elfs();
    for row in TEST_ROWS {
        let name = std::str::from_utf8(row.image).expect("an image name is text");
        assert!(built.contains(&name), "{name}: no IMAGE_ELFS entry or disk recipe has it");
    }
}

/// **Every grant is a real one, an image has one entry, and a budget is not zero.**
///
/// **Mutation.** A `Null` grant, a repeated image, or `instances: Some(0)` in an entry: red.
#[test]
fn test_rows_hold_valid_caps() {
    for (i, row) in TEST_ROWS.iter().enumerate() {
        let name = String::from_utf8_lossy(row.image);
        assert!(row.image.ends_with(b".ELF"), "{name}: not an image name");
        assert!(TEST_ROWS[i + 1..].iter().all(|o| o.image != row.image), "{name}: two entries");
        for c in row.caps.iter().chain(row.gated.iter().map(|g| &g.cap)) {
            assert!(c.kind != CapKind::Null, "{name}: a Null grant");
            assert!(!c.target.as_bytes().is_empty(), "{name}: a grant with no target");
        }
        assert!(row.instances != Some(0), "{name}: no instance");
        assert!(row.mem_pages != Some(0), "{name}: no memory");
    }
}

/// **A build's topology holds the entries it enables, as the table says, and no other.** Class and
/// priority, the grants in order (the gated ones that apply last), the budget.
///
/// **Mutation.** `enabled` ignored, a gated grant not added, a budget not applied, or a slot no
/// `fill_default_minimal` call declares: red.
#[test]
fn enabled_rows_in_topology() {
    let topo = default_minimal();
    let autorun = topo.find_task(&MaybeStr::from_bytes(b"autorun")).expect("the autorun row");
    for row in TEST_ROWS {
        let name = String::from_utf8_lossy(row.image).into_owned();
        let found = topo.find_task(&MaybeStr::from_bytes(row.image));
        if !row.enabled {
            assert!(found.is_none(), "{name}: a row with its condition off");
            continue;
        }
        let task = found.unwrap_or_else(|| panic!("{name}: enabled and absent"));
        match row.sched {
            Sched::Fixed(class, priority) => {
                assert!(task.class_name.as_bytes() == class && task.priority == priority, "{name}: class and priority");
            }
            Sched::OfAutorun => {
                assert!(task.class_name == autorun.class_name && task.priority == autorun.priority, "{name}: autorun's class and priority");
            }
        }
        let want: Vec<&CapSpec<'_>> = row.caps.iter().chain(row.gated.iter().filter(|g| g.when).map(|g| &g.cap)).collect();
        let got = topo.caps_of(task);
        assert!(got.len() == want.len() && got.iter().zip(&want).all(|(a, b)| same(a, b)), "{name}: grants");
        if let Some(pages) = row.mem_pages {
            assert!(task.mem_pages == pages, "{name}: memory");
        }
        if let Some(n) = row.instances {
            assert!(task.instance_count() == n, "{name}: instances");
        }
        assert!(task.receives_dir == row.receives_dir, "{name}: receives_dir");
        assert!(task.abi == row.abi.unwrap_or(PersonalityId::NATIVE), "{name}: personality");
    }
}

/// **`tools/lint/test_images.tsv` lists the images the table says the shell starts**, with the
/// feature and personality of their entries, and no other image besides the configuration's (`-`).
/// A Linux entry is compiled only with its gate feature: any other build holds neither the row nor its strings.
///
/// **Mutation.** `shell_grant: false` on an entry, a changed `abi` or `feature`, or the `cfg` of a Linux entry
/// dropped: red.
#[test]
fn images_listing_matches_table() {
    const LISTING: &str = include_str!("../../../../tools/lint/test_images.tsv");
    let lines: Vec<Vec<&str>> = LISTING
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
        .map(|l| l.split('\t').collect())
        .collect();
    for row in TEST_ROWS.iter().filter(|r| r.shell_grant) {
        let name = std::str::from_utf8(row.image).expect("an image name is text");
        let abi = if row.abi == Some(PersonalityId::LINUX) { "linux" } else { "native" };
        assert!(
            lines.iter().any(|f| f[0] == name && f[1] == row.feature && f[2] == abi),
            "{name}: no line with feature {} and personality {abi}", row.feature
        );
    }
    for f in lines.iter().filter(|f| f[1] != "-") {
        let compiled = f[2] != "linux" || crate::test_images::feature_on(f[1]) == Some(true);
        assert_eq!(
            TEST_ROWS.iter().any(|r| r.shell_grant && r.image == f[0].as_bytes()), compiled,
            "{}: an entry the shell may start, against the listing and the feature {}", f[0], f[1]
        );
    }
}
