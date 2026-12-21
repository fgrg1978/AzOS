#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Every tracked Cargo.lock (vendored upstream crates excepted) matches its manifest and resolves offline.

Runs `cargo metadata --offline --locked --filter-platform HOST` beside each lock: a lock that would be
rewritten (stale) or a crate the host build needs and the local cache lacks fails. Crates only another
target pulls in (wasm, windows) are not fetched, so a cache that holds the host's crates is enough.

  lock_fresh.py              check every lock
  lock_fresh.py --self-test  a stale lock and a fresh one, in a scratch crate
"""
import concurrent.futures, os, subprocess, sys, tempfile

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "../.."))
SKIP = ("third_party/vendor/",)


def host_triple():
    out = subprocess.check_output(["rustc", "-vV"], text=True)
    return next(l.split(": ", 1)[1] for l in out.splitlines() if l.startswith("host: "))


def command(directory):
    return ["cargo", "metadata", "--offline", "--locked", "--format-version", "1",
            "--filter-platform", host_triple(), "--manifest-path", os.path.join(directory, "Cargo.toml")]


def resolve(directory):
    p = subprocess.run(command(directory), stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    return None if p.returncode == 0 else (p.stderr.strip().splitlines() or ["cargo metadata failed"])[-1]


def check(dirs):
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(8, os.cpu_count() or 2)) as ex:
        results = list(ex.map(resolve, dirs))
    return ["%s: %s" % (d, r) for d, r in zip(dirs, results) if r]


def tracked_lock_dirs():
    files = subprocess.check_output(["git", "ls-files", "*Cargo.lock"], cwd=ROOT, text=True).split()
    return [os.path.join(ROOT, os.path.dirname(f)) for f in files if not f.startswith(SKIP)]


def self_test():
    d = tempfile.mkdtemp()
    open(os.path.join(d, "Cargo.toml"), "w").write('[package]\nname = "lockprobe"\nversion = "0.1.0"\nedition = "2021"\n')
    os.makedirs(os.path.join(d, "src"))
    open(os.path.join(d, "src/lib.rs"), "w").write("")
    assert check([d]) != [], "a directory without a lock must be refused (--locked)"
    subprocess.run(["cargo", "generate-lockfile", "--offline", "--manifest-path", os.path.join(d, "Cargo.toml")], check=True,
                   stderr=subprocess.DEVNULL)
    assert check([d]) == [], "a fresh lock must pass"
    open(os.path.join(d, "Cargo.toml"), "a").write('[dependencies]\nlockprobe-missing = { path = "nowhere" }\n')
    assert check([d]) != [], "a manifest the lock does not cover must be refused"
    assert "--filter-platform" in command(d), "only the host's crates are fetched"
    foreign = '[target.\'cfg(target_os = "no-such-os")\'.dependencies]\nfoldhash = "=0.1.5"\n'
    head = open(os.path.join(d, "Cargo.toml")).read().split("[dependencies]")[0]
    open(os.path.join(d, "Cargo.toml"), "w").write(head + foreign)
    open(os.path.join(d, "Cargo.lock"), "w").write('version = 4\n\n[[package]]\nname = "foldhash"\nversion = "0.1.5"\n'
        'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
        'checksum = "d9c4f5dac5e15c24eb999c26181a6ca40b39fe946cbe4c263c7209467bc83af2"\n\n'
        '[[package]]\nname = "lockprobe"\nversion = "0.1.0"\ndependencies = [\n "foldhash",\n]\n')
    assert check([d]) == [], "a crate only another target needs must not have to be cached"
    print("lock_fresh self-test: ok")


def main():
    if "--self-test" in sys.argv[1:]:
        return self_test()
    dirs = tracked_lock_dirs()
    errors = check(dirs)
    for e in errors: print("FAIL " + os.path.relpath(e.split(": ", 1)[0], ROOT) + ": " + e.split(": ", 1)[1])
    if errors: sys.exit(1)
    print("lock freshness: %d lockfiles resolve offline with --locked" % len(dirs))


if __name__ == "__main__":
    main()
