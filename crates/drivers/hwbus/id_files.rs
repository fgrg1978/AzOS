// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The `hwbus.ids` files of `crates/drivers/hwbus/ID_FILES`, for the build
//! scripts of azos_hwbus and azos_safety_list (`#[path]`-included by both).

use std::fs;
use std::path::{Path, PathBuf};

/// The listed id files, sorted, each one and the list watched. Fails when a
/// listed file is missing or a `crates/drivers/*/hwbus.ids` is not listed: the
/// directory is read but not watched, so a new file alone does not rerun this.
pub fn id_files(root: &Path) -> Result<Vec<PathBuf>, String> {
    let list = root.join("crates/drivers/hwbus/ID_FILES");
    println!("cargo:rerun-if-changed={}", list.display());
    let text = fs::read_to_string(&list).map_err(|e| format!("{} cannot be read ({e})", list.display()))?;
    let drivers = root.join("crates/drivers");
    let mut files: Vec<PathBuf> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|d| drivers.join(d).join("hwbus.ids"))
        .collect();
    files.sort();
    let on_disk: Vec<PathBuf> = fs::read_dir(&drivers)
        .map_err(|e| format!("{} cannot be read ({e})", drivers.display()))?
        .filter_map(|e| e.ok().map(|e| e.path().join("hwbus.ids")))
        .filter(|p| p.is_file())
        .collect();
    if let Some(f) = on_disk.iter().find(|f| !files.contains(f)) {
        return Err(format!("{} is not listed in {}", f.display(), list.display()));
    }
    if let Some(f) = files.iter().find(|f| !f.is_file()) {
        return Err(format!("{} lists {}, which does not exist", list.display(), f.display()));
    }
    for f in &files {
        println!("cargo:rerun-if-changed={}", f.display());
    }
    Ok(files)
}
