# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""The rows of the foreign driver environments, as the build tools and lints
read them: each `pub const <NAME>: ForeignDriverEnv = ForeignDriverEnv { ... };`
of crates/core/personality/src/driver_env.rs, its string fields and its
enum fields, and the table's entries with their features.

    row(repo, "lx")["host_abi"] is the lx host ABI list, repo-relative.
"""

import os
import re

ROWS = "crates/core/personality/src/driver_env.rs"

ROW = re.compile(r"pub const (\w+): ForeignDriverEnv = ForeignDriverEnv \{(.*?)\n\};", re.S)
STR = re.compile(r"^\s*(\w+): \"([^\"]*)\",", re.M)
ENUM = re.compile(r"^\s*(\w+): (?:ModuleFormat|Licence)::(\w+),", re.M)
TABLE = re.compile(r"pub const FOREIGN_DRIVER_ENVS: &\[&ForeignDriverEnv\] = &\[(.*?)\];", re.S)
ENTRY = re.compile(r"#\[cfg\(feature = \"([\w-]+)\"\)\]\s*&(\w+),")


def parse(text):
    """{const name: {field: value}} for every row, plus `const` and, for a
    row the table lists, `feature`."""
    rows = {}
    for const, body in ROW.findall(text):
        r = dict(STR.findall(body))
        r.update(ENUM.findall(body))
        r["const"] = const
        rows[const] = r
    t = TABLE.search(text)
    for feature, const in ENTRY.findall(t.group(1) if t else ""):
        if const in rows:
            rows[const]["feature"] = feature
    return {r["name"]: r for r in rows.values() if "name" in r}


def rows(repo, text=None):
    if text is None:
        with open(os.path.join(repo, ROWS), encoding="utf-8") as f:
            text = f.read()
    return parse(text)


def row(repo, name):
    r = rows(repo).get(name)
    if r is None:
        raise SystemExit(f"{ROWS}: no foreign driver environment named {name!r}")
    return r
