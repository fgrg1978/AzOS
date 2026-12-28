// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

#[path = "../../crates/core/caps/src/seeded_trees.rs"]
mod seeded_trees;

pub fn check(topo: &azos_topology::Topology<'_>) -> Result<(), String> {
    use seeded_trees::{TreeError, TreePath, Trees, MAX_TREES};
    let mut trees = Trees::with_root();
    for row in topo.tasks() {
        for grant in topo.caps_of(row).iter().filter(|g| g.is_folder()) {
            let path = grant.target.as_str();
            TreePath::parse(path.as_bytes()).and_then(|p| trees.intern(p)).map_err(|why| {
                let reason = match why {
                    TreeError::Full => format!("more than {MAX_TREES} distinct directory roots"),
                    TreeError::Invalid => "invalid directory root".to_owned(),
                };
                format!("{}: {path}: {reason}", row.name.as_str())
            })?;
        }
    }
    Ok(())
}
