// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
use std::fs::{File, metadata};
use std::path::Path;

pub(crate) fn check(file: &File, path: &Path) -> Result<(), &'static str> {
    let held = file.metadata().map_err(|_| "stat by handle")?;
    let named = metadata(path).map_err(|_| "stat by name")?;
    if !held.is_file() || held.len() == 0 || held.len() != named.len() {
        return Err("image metadata differs");
    }
    Ok(())
}
