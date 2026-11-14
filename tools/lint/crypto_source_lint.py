#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Lint: the RustCrypto and dalek crates are named only by crates/core/crypto.

`azos_crypto` is the one source of every primitive: its block-function
choice, self-tests, key scrubbing and review cover what goes through it and
nothing else. A crate that names `sha2`, `hmac`, `ed25519_dalek` ... itself,
or compiles azos_crypto's files into itself with `#[path]`, has a second copy
of the primitive outside all of that.

Sites, outside crates/core/crypto:
  dep   a Cargo.toml dependency table (`[dependencies]`, `[build-dependencies]`,
        `[target.*.dependencies]`, `[workspace.dependencies]`) declaring one of
        CRATES, by its name or as the `package` of a renamed one;
  path  a .rs file of such a crate (the nearest Cargo.toml above it) naming
        the crate as a path root: `sha2::..`, `use hkdf::..`, `extern crate`;
        a module that only shares the name (`azos_crypto::hkdf` imported as
        `hkdf`) is not one, since its crate declares no such dependency;
  copy  a `#[path]` include of a file under crates/core/crypto/src.

Not looked at: tests/, a crate's own tests/ and benches/, `[dev-dependencies]`
(a test's oracle must not be the code under test: the host suites sign their
fixtures with ed25519-dalek and hash with sha2), third_party/ (the vendored
crates and the patched rustls-rustcrypto provider are that code) and rfcs/.

Ratchet. tools/lint/crypto_source_lint.baseline lists today's sites, one
`kind<TAB>file<TAB>crate` a line. A site that is not listed fails. A listed
site that is gone fails too, until it is removed (`--update-baseline` only
removes lines): the baseline may only fall.

  python3 tools/lint/crypto_source_lint.py               check (the gate row)
  python3 tools/lint/crypto_source_lint.py --list        every site
  python3 tools/lint/crypto_source_lint.py --self-test   the lint's own canaries
"""
import os
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402
from task_place_lint import strip  # noqa: E402

ROOT = azos_tools.ROOT
CRYPTO = "crates/core/crypto"
BASELINE = "tools/lint/crypto_source_lint.baseline"
# RustCrypto's hashes, MACs, KDFs, ciphers, AEADs, curves and their traits;
# the dalek curves; the rustls provider built on them. Cargo names.
CRATES = (
    "aead", "aes", "aes-gcm", "aes-gcm-siv", "aes-siv", "argon2", "blake2", "blake3", "ccm", "chacha20",
    "chacha20poly1305", "cipher", "cmac", "crypto-bigint", "crypto-common", "ctr", "curve25519-dalek",
    "digest", "ecdsa", "ed25519", "ed25519-dalek", "elliptic-curve", "ghash", "hkdf", "hmac", "md-5", "md5",
    "p256", "p384", "p521", "pbkdf2", "poly1305", "polyval", "rsa", "rustls-rustcrypto", "sha1", "sha2",
    "sha3", "signature", "universal-hash", "x25519-dalek",
)
SKIP_TOP = ("tests/", "third_party/", "rfcs/", CRYPTO + "/")
# A crate's own test and bench directories (beside its Cargo.toml).
TEST_DIRS = ("tests", "benches")

SECTION_RE = re.compile(r"^\s*\[([^\]]+)\]\s*$")
KEY_RE = re.compile(r'^\s*("?)([A-Za-z0-9_-]+)\1\s*=\s*(.*)$')
PACKAGE_RE = re.compile(r'\bpackage\s*=\s*"([^"]+)"')
PATH_ATTR_RE = re.compile(r'#\[\s*path\s*=\s*"([^"]+)"\s*\]')


def files(root):
    """Tracked files when `root` is a git tree, else every file under it."""
    try:
        out = subprocess.run(["git", "-C", root, "ls-files"], capture_output=True, text=True, check=True).stdout
        if out:
            return out.split("\n")[:-1]
    except (OSError, subprocess.CalledProcessError):
        pass
    found = []
    for d, subdirs, names in os.walk(root):
        subdirs[:] = [s for s in subdirs if not s.startswith(".") and s != "target"]
        found += [os.path.relpath(os.path.join(d, n), root) for n in names]
    return found


def in_scope(rel, manifests):
    if rel.startswith(SKIP_TOP):
        return False
    parts = rel.split("/")[:-1]
    return not any(p in TEST_DIRS and "/".join(parts[:i]) in manifests for i, p in enumerate(parts))


def dep_section(name):
    """A dependency table a build links (the dev ones are tests')."""
    if name.startswith("patch") or "dev-dependencies" in name:
        return None
    parts = name.split(".")
    tables = ("dependencies", "build-dependencies")
    if parts[-1] in tables:
        return ""
    # `[dependencies.sha2]`: the table names the dependency.
    if len(parts) >= 2 and parts[-2] in tables:
        return parts[-1].strip('"')
    return None


def manifest_idents(text):
    """{ident the sources name: Cargo name} for the CRATES a manifest declares."""
    out, section = {}, None
    for line in text.split("\n"):
        line = line.split("#", 1)[0]
        m = SECTION_RE.match(line)
        if m:
            section = dep_section(m.group(1).strip())
            if section:
                out[section.replace("-", "_")] = section
            continue
        if section != "":
            if section and PACKAGE_RE.search(line):
                out[section.replace("-", "_")] = PACKAGE_RE.search(line).group(1)
            continue
        m = KEY_RE.match(line)
        if m:
            pkg = PACKAGE_RE.search(m.group(3))
            out[m.group(2).replace("-", "_")] = pkg.group(1) if pkg else m.group(2)
    return {i: c for i, c in out.items() if c in CRATES}


def owner(rel, manifests):
    """The crate directory of a source file: the nearest one with a Cargo.toml."""
    d = os.path.dirname(rel)
    while d:
        if d in manifests:
            return d
        d = os.path.dirname(d)
    return "" if "" in manifests else None


def collect(root):
    """-> set of (kind, file, crate)."""
    all_files = files(root)
    manifests = {}
    for rel in all_files:
        if rel == "Cargo.toml" or rel.endswith("/Cargo.toml"):
            manifests[os.path.dirname(rel)] = rel
    sites, idents = set(), {}
    for d, rel in manifests.items():
        if not in_scope(rel, manifests):
            continue
        with open(os.path.join(root, rel), encoding="utf-8", errors="replace") as f:
            text = f.read()
        idents[d] = manifest_idents(text)
        sites |= {("dep", rel, c) for c in idents[d].values()}
    crypto_src = os.path.join(root, CRYPTO, "src")
    for rel in all_files:
        if not rel.endswith(".rs") or not in_scope(rel, manifests):
            continue
        with open(os.path.join(root, rel), encoding="utf-8", errors="replace") as f:
            raw = f.read()
        names = idents.get(owner(rel, manifests), {})
        code = None
        if names:
            code = strip(raw)
            for ident, cargo in names.items():
                if re.search(r"(?<![\w:.$])(?:::)?" + ident + r"\s*::|\bextern\s+crate\s+" + ident + r"\b"
                             r"|\buse\s+(?:::)?" + ident + r"\s*[;{]", code):
                    sites.add(("path", rel, cargo))
        if "crypto/src" not in raw:
            continue
        code = code if code is not None else strip(raw)
        for raw_ln, code_ln in zip(raw.split("\n"), code.split("\n")):
            m = PATH_ATTR_RE.search(raw_ln)
            if not m or not re.search(r'#\[\s*path\s*=\s*""', code_ln):
                continue
            target = os.path.normpath(os.path.join(root, os.path.dirname(rel), m.group(1)))
            if target.startswith(crypto_src + os.sep):
                sites.add(("copy", rel, os.path.relpath(target, root)))
    return sites


def load_baseline(root):
    base = set()
    p = os.path.join(root, BASELINE)
    if not os.path.exists(p):
        return base
    with open(p, encoding="utf-8") as f:
        for ln in f:
            ln = ln.strip()
            if ln and not ln.startswith("#"):
                base.add(tuple(ln.split("\t")))
    return base


def check(root):
    found, base = collect(root), load_baseline(root)
    errors = [f"{f}: {k} site `{c}` outside {CRYPTO}: go through azos_crypto" for k, f, c in sorted(found - base)]
    errors += [f"{f}: {k} site `{c}` is gone: remove it from {BASELINE} (--update-baseline)"
               for k, f, c in sorted(base - found)]
    return errors, found, base


def write_baseline(root, sites):
    with open(os.path.join(root, BASELINE), "w", encoding="utf-8") as f:
        f.write("# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only\n"
                "# SPDX-FileCopyrightText: 2026 Fernando Rodriguez\n"
                "# tools/lint/crypto_source_lint.py ratchet: the RustCrypto/dalek sites outside\n"
                "# crates/core/crypto, kind<TAB>file<TAB>crate. Lines may only be removed\n"
                "# (--update-baseline removes the ones that are gone).\n")
        for s in sorted(sites):
            f.write("\t".join(s) + "\n")


def self_test():
    """Canaries: each must give the stated verdict on a synthetic tree."""
    def tree(entries, baseline=""):
        d = tempfile.mkdtemp()
        for rel, body in list(entries.items()) + [(BASELINE, baseline)]:
            p = os.path.join(d, rel)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w", encoding="utf-8") as f:
                f.write(body)
        return d
    crypto = {CRYPTO + "/Cargo.toml": '[dependencies]\nsha2 = "0.10"\n',
              CRYPTO + "/src/lib.rs": "pub fn h() { sha2::compress256(); }\n",
              CRYPTO + "/src/hkdf.rs": "use hmac::Mac;\n"}
    user = "crates/x/Cargo.toml"
    sha_user = {user: '[dependencies]\nsha2 = { version = "0.10" }\n', "crates/x/src/lib.rs": "use sha2::Sha256;\n"}
    alias = {user: '[dependencies]\nazos_crypto = { path = "../core/crypto" }\n',
             "crates/x/src/lib.rs": "use azos_crypto::{aes, hkdf};\nfn f() { hkdf::hkdf(); aes::Aes128::new(); }\n"}
    both = "dep\tcrates/x/Cargo.toml\tsha2\npath\tcrates/x/src/lib.rs\tsha2\n"
    cases = [
        ("crypto names its own crates", tree(crypto), True),
        ("a dependency and a path outside", tree({**crypto, **sha_user}), False),
        ("the same, in the baseline", tree({**crypto, **sha_user}, both), True),
        ("a baseline line that is gone (ratchet)", tree(crypto, both), False),
        ("half of it gone", tree({**crypto, user: '[dependencies]\nsha2 = "0.10"\n',
                                  "crates/x/src/lib.rs": "fn f() {}\n"}, both), False),
        ("azos_crypto's modules under their own names", tree({**crypto, **alias}), True),
        ("a renamed dependency", tree({user: '[dependencies]\nh = { package = "sha2", version = "0.10" }\n',
                                       "crates/x/src/lib.rs": "fn f() { h::compress256(); }\n"}), False),
        ("a dependency table by name", tree({user: '[dependencies.ed25519-dalek]\nversion = "2"\n'}), False),
        ("a target build dependency", tree({user: "[target.'cfg(unix)'.build-dependencies]\nhmac = \"0.12\"\n"}),
         False),
        ("a dev dependency is a test's", tree({user: '[dev-dependencies]\nsha2 = "0.10"\n'}), True),
        ("a patch is not a dependency", tree({user: '[patch.crates-io]\nsha2 = { path = "x" }\n'}), True),
        ("a host test suite", tree({"tests/host/t/Cargo.toml": '[dependencies]\nsha2 = "0.10"\n',
                                    "tests/host/t/src/lib.rs": "use sha2::Sha256;\n"}), True),
        ("a crate's own tests", tree({**alias, "crates/x/tests/t.rs": "use sha2::Sha256;\n"}), True),
        ("a ring-3 test program is not a test suite",
         tree({"userspace/tests/t/Cargo.toml": '[dependencies]\nsha2 = "0.10"\n'}), False),
        ("vendored code", tree({"third_party/v/Cargo.toml": '[dependencies]\nsha2 = "0.10"\n'}), True),
        ("a path in a comment", tree({user: '[dependencies]\nsha2 = "0.10"\n',
                                      "crates/x/src/lib.rs": "// sha2::compress256\nfn f() {}\n"}),
         False),  # the dependency itself is still a site
        ("a file of azos_crypto by #[path]",
         tree({**crypto, "crates/x/src/lib.rs": '#[path = "../../core/crypto/src/hkdf.rs"]\nmod hkdf;\n'}), False),
        ("a #[path] elsewhere", tree({"crates/x/src/lib.rs": '#[path = "../../core/ct/src/ct.rs"]\nmod ct;\n'}), True),
        ("a #[path] in a comment",
         tree({"crates/x/src/lib.rs": '// #[path = "../../core/crypto/src/hkdf.rs"]\nfn f() {}\n'}), True),
        ("a #[path] in the baseline",
         tree({"crates/x/src/lib.rs": '#[path = "../../core/crypto/src/ct.rs"]\nmod ct;\n'},
              "copy\tcrates/x/src/lib.rs\tcrates/core/crypto/src/ct.rs\n"), True),
    ]
    ok = True
    for name, d, want in cases:
        errs, _, _ = check(d)
        if (not errs) != want:
            ok = False
            print(f"self-test FAILED: {name}: expected {'pass' if want else 'fail'}, got "
                  f"{'fail' if errs else 'pass'} {errs[:3]}")
    # The comment case must fail on the dependency alone, not on the comment.
    errs, found, _ = check(tree({user: '[dependencies]\nsha2 = "0.10"\n',
                                 "crates/x/src/lib.rs": "// sha2::compress256\nfn f() {}\n"}))
    if found != {("dep", user, "sha2")}:
        ok = False
        print(f"self-test FAILED: a path in a comment is a site: {sorted(found)}")
    print("crypto_source_lint self-test: " + ("ok" if ok else "FAILED"))
    return ok


def main(argv):
    if "--self-test" in argv:
        return 0 if self_test() else 1
    if "--list" in argv:
        for k, f, c in sorted(collect(ROOT)):
            print(f"{k}\t{f}\t{c}")
        return 0
    errors, found, base = check(ROOT)
    if "--update-baseline" in argv:
        write_baseline(ROOT, base & found)
        errors, found, base = check(ROOT)
    for e in errors:
        print(e)
    if errors:
        return 1
    print(f"crypto_source_lint: ok ({len(found)} sites outside {CRYPTO}, at baseline)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
