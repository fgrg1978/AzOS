#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""A build script finds its checkout at run time.

Cargo reuses a build-script binary that another checkout compiled into a
shared target dir: its fingerprint names the script's sources relative to the
package, so a second worktree whose `build.rs` is older takes the first one's
binary. `env!("CARGO_MANIFEST_DIR")` in a build script bakes the first
checkout's path into that binary, and the second checkout's build then reads
the first one's files (crates/core/limits/build.rs read another worktree's
Kconfig tree, and a cell's const went missing). `std::env::var("CARGO_MANIFEST_DIR")`,
which cargo sets for every run of the script, does not.

    python3 tools/lint/build_script_paths_lint.py              lint every build.rs (exit 1 on a finding)
    python3 tools/lint/build_script_paths_lint.py --self-test  the canary: a planted env! must turn it red
"""

import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402

ROOT = os.path.realpath(azos_tools.ROOT)
SKIP = {"target", ".git", "third_party", "__pycache__", "node_modules"}
BAKED_RE = re.compile(r"\benv!\s*\(\s*\"CARGO_MANIFEST_DIR\"\s*\)")
COMMENT_RE = re.compile(r"^\s*//")


def build_scripts(root):
    for d, subs, names in os.walk(root):
        subs[:] = [s for s in subs if s not in SKIP]
        if "build.rs" in names:
            yield os.path.relpath(os.path.join(d, "build.rs"), root)


def lint(root):
    out = []
    for rel in build_scripts(root):
        try:
            lines = open(os.path.join(root, rel), encoding="utf-8").read().splitlines()
        except (OSError, UnicodeDecodeError):
            continue
        for n, ln in enumerate(lines, 1):
            if BAKED_RE.search(ln) and not COMMENT_RE.match(ln):
                out.append(f"{rel}:{n}: env!(\"CARGO_MANIFEST_DIR\") bakes this checkout's path into the build script; "
                           "read std::env::var_os(\"CARGO_MANIFEST_DIR\") at run time")
    return out


def self_test():
    import tempfile
    fails = []
    with tempfile.TemporaryDirectory() as d:
        def put(rel, text):
            p = os.path.join(d, rel)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            open(p, "w", encoding="utf-8").write(text)
        put("crates/a/build.rs", "// env!(\"CARGO_MANIFEST_DIR\") would bake the path\n"
                                 "let dir = std::env::var_os(\"CARGO_MANIFEST_DIR\").unwrap();\n")
        put("crates/a/src/lib.rs", "const D: &str = env!(\"CARGO_MANIFEST_DIR\");\n")
        if lint(d):
            fails.append(f"a clean tree is reported: {lint(d)}")
        put("crates/b/build.rs", "fn main() {\n    let d = PathBuf::from(env!( \"CARGO_MANIFEST_DIR\" ));\n}\n")
        if not any("crates/b/build.rs:2" in f for f in lint(d)):
            fails.append(f"a baked manifest dir is not reported: {lint(d)}")
        put("crates/b/target/x/build.rs", "let d = env!(\"CARGO_MANIFEST_DIR\");\n")
        if any("target" in f for f in lint(d)):
            fails.append("a build output dir is scanned")
    if fails:
        print("build_script_paths_lint self-test FAILED:\n  " + "\n  ".join(fails))
        return 1
    print("build_script_paths_lint self-test ok")
    return 0


def main():
    if sys.argv[1:] == ["--self-test"]:
        return self_test()
    found = lint(ROOT)
    for f in found:
        print(f)
    print("build_script_paths_lint: " + (f"{len(found)} finding(s)" if found else "ok"))
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
