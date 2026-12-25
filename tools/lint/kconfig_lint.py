#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""kconfig_lint.py — Kconfig is the only source of truth for the build.

Checks (exit 1 on any ERROR; REPORT lines never fail):

  tags      every `# cargo-feature:` tag names a cargo feature of
            kernel/Cargo.toml, sits inside a `config` block of a symbol that
            exists, and each feature is owned by exactly one symbol and each
            symbol owns at most one feature.
  select    no `select` of a visible symbol (one with a prompt): a select
            forces the value past `depends on` and the user's choice, and the
            visible symbol then lies in `make menuconfig`.
  default    kernel/Cargo.toml has no `default` features: Kconfig is the
            only source of the feature set.
  reader    every symbol has a reader: its name (or CONFIG_<name>, or the
            <name>_BYTES constant azos_limits emits) outside a comment in
            code or a build file (READER_DIRS), a Kconfig expression of
            another symbol (depends, default, select, imply, range), or, for
            a `# cargo-feature:` symbol, its feature quoted in a cfg or a
            Cargo.toml, or an `if=` / `dma=` option of a hwbus.ids line.
            A choice member is read when any member of its choice
            is (the others are the choice's implicit else). The symbols of
            the generated config/Kconfig.userspace are exempt (read through
            images.mk by pattern). Only code and the build count: a mention
            in tests/ or in a lint, gate, dev or bench tool, or in a test_*
            file, is not a reader.
  choice    a choice has at most one member nothing reads (the implicit else):
            two unread members select the same build. A member that selects
            or implies another symbol is read by that effect.
  known     the reader and choice findings that stand are listed with their
            reason in KNOWN_FILE; a listed symbol that now has a reader (or
            is gone) must leave the list.
  tautology no symbol or choice has two or more defaults that all give the
            same value with one of them unconditional: the conditions decide
            nothing.
  module-ns a symbol whose name has a MODULE or KMOD word is AZ_* (native .az
            modules) or LX_* (Linux-driver modules), a DRV_<name>_PLACEMENT_*
            choice member, or listed in SHARED_MODULE_SYMBOLS with its reason.
  cost      a help `Cost` figure is computed (tools/lint/kconfig_cost.py) or
            listed in its known file (the follow-ups per owner).
  tiers     a desktop or server never gets the SBC's capacity numbers
            (tools/lint/kconfig_tiers.py).
  posture   the options whose default follows SECURITY_* have the value of
            tools/lint/kconfig_posture.tsv under each posture and preset.
  undef     no expression names a symbol no Kconfig file defines (a typo'd
            condition silently turns a default off; kconfiglib's KCONFIG_WARN_UNDEF).
  fit       an aggregate ceiling fits the memory it is taken from, per class and
            ISA (tools/lint/kconfig_fit.py: tmpfs data in the kernel heap).
  once      no symbol is defined in two places (kconfiglib merges them
            silently).
  inert     no visible symbol's help has a line that opens "Not implemented": an option
            declared ahead of its code does nothing (or only fails the build),
            so it is added in the change that lands the code.
  source    every kernel cargo feature is a Kconfig symbol's (its tag) or a
            test hook by name (kconfig_to_cargo.TEST_HOOK_RE): a build selection
            (`kconfig_to_cargo.py --select`) refuses any other, so no build
            names a policy feature by hand.
  report    (never fails) features a board feature enables that are not the board itself
            (policy that belongs to Kconfig, not to the board).

Usage: python3 tools/lint/kconfig_lint.py [--self-test]
"""

import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402,F401
import area_tables  # noqa: E402
import kconfig_to_cargo as k2c  # noqa: E402
import kconfig_cost  # noqa: E402
import kconfig_posture  # noqa: E402
import kconfig_tiers  # noqa: E402
import kconfig_fit  # noqa: E402

_CONFIG_RE = re.compile(r"^\s*(?:menu)?config\s+(\w+)\s*$")
_PROMPT_RE = re.compile(r'^\s*(?:(?:bool|tristate|int|hex|string)\s+"|prompt\s+")')
_SELECT_RE = re.compile(r"^\s*select\s+(\w+)")
_NOT_IMPLEMENTED_RE = re.compile(r"^\s*not implemented\b", re.IGNORECASE | re.MULTILINE)
_KEYWORD_RE = re.compile(r"^\s*(?:choice|endchoice|menu|endmenu|if|endif|comment|source|mainmenu)\b")


_MODULE_WORD_RE = re.compile(r"(?:^|_)(?:MODULES?|KMODS?|KMODULES?)(?:_|$)")
_MODULE_NS_RE = re.compile(r"^(?:SECURITY_WEAKER_)?(?:AZ_|LX_|DRV_\w+_PLACEMENT_)")
SHARED_MODULE_SYMBOLS = {
    "MODULE_TOKENS": "one token table shared by the native .az hosts and the Linux-driver environments",
    "KASLR_MODULE": "one of the KASLR_* places: where the pool the native .az modules load into lies",
}


def module_namespace_errors(defined):
    return [f"module-ns: {s} names a module but is neither AZ_* (native .az) nor LX_* (Linux driver); "
            f"rename it, or list it in SHARED_MODULE_SYMBOLS with the reason it serves both"
            for s in sorted(defined)
            if _MODULE_WORD_RE.search(s) and not _MODULE_NS_RE.match(s) and s not in SHARED_MODULE_SYMBOLS]


def parse_symbols(files, root):
    """`(visible, selects)`: the symbols with a prompt, and the
    `(symbol, selected, file:line)` triples."""
    visible, selects = set(), []
    defined = set()
    for path in files:
        cur = None
        rel = os.path.relpath(path, root)
        with open(path, encoding="utf-8") as fh:
            for no, line in enumerate(fh, 1):
                m = _CONFIG_RE.match(line)
                if m:
                    cur = m.group(1)
                    defined.add(cur)
                    continue
                if _KEYWORD_RE.match(line):
                    cur = None
                    continue
                if cur is None:
                    continue
                if _PROMPT_RE.match(line):
                    visible.add(cur)
                m = _SELECT_RE.match(line)
                if m:
                    selects.append((cur, m.group(1), f"{rel}:{no}"))
    return defined, visible, selects


# Where a symbol's reader may live (the code, the build, the tools and the tests).
READER_DIRS = ("kernel", "arch", "crates", "micro", "userspace", "sdk", "boot",
               "formal", "mk", "tools")
READER_SKIP_DIRS = {"target", ".git", "__pycache__", "node_modules"}
# Not readers: what checks the build is not the build.
READER_SKIP_TREES = ("tools/lint", "tools/gate", "tools/dev", "tools/bench")
KNOWN_FILE = "tools/lint/kconfig_reader_known.tsv"
_SLASH_COMMENT = (".rs", ".c", ".h", ".S", ".s", ".ld", ".x", ".zig", ".cpp")
_HASH_COMMENT = (".py", ".sh", ".mk", ".toml", ".cfg", ".conf", ".txt", ".yaml", ".yml",
                 ".json", ".tla")
_TOKEN_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_QUOTED_RE = re.compile(r'"([A-Za-z0-9_/-]+)"')
GENERATED_KCONFIG = "Kconfig.userspace"


def reader_index(root):
    """(tokens, quoted): every identifier outside a line comment, and every
    double-quoted word, in the files under READER_DIRS and the Makefile; of a
    hwbus.ids file, only the symbols its `if=` and `dma=` options name."""
    tokens, quoted = set(), set()
    paths = [os.path.join(root, "Makefile")]
    for d in READER_DIRS:
        for dirpath, dirs, files in os.walk(os.path.join(root, d)):
            dirs[:] = [x for x in dirs if x not in READER_SKIP_DIRS
                       and os.path.relpath(os.path.join(dirpath, x), root) not in READER_SKIP_TREES]
            paths += [os.path.join(dirpath, f) for f in files if not f.startswith("test_")]
    for path in paths:
        base = os.path.basename(path)
        if path.endswith(_SLASH_COMMENT):
            style = "//"
        elif path.endswith(_HASH_COMMENT) or base == "Makefile":
            style = "#"
        elif path.endswith(".ids"):
            style = "ids"
        else:
            continue
        try:
            text = open(path, encoding="utf-8", errors="replace").read()
        except OSError:
            continue
        if style == "ids":
            tokens.update(ids_symbols(text))
            continue
        for line in text.splitlines():
            if style == "//":
                line = line.split("//", 1)[0]
            else:
                if line.lstrip().startswith("#") and not line.startswith("#!"):
                    continue
                line = re.sub(r"\s#\s.*$", "", line)
            tokens.update(_TOKEN_RE.findall(line))
            quoted.update(q.rsplit("/", 1)[-1] for q in _QUOTED_RE.findall(line))
    return tokens, quoted


def ids_symbols(text):
    """The Kconfig symbols of the `if=SYM[|SYM]` and `dma=SYM[|SYM]` options of
    a hwbus.ids text, read the way crates/drivers/hwbus/native_ids.rs reads them."""
    return {s for line in text.splitlines() for opt in line.split("#", 1)[0].split()
            for p in ("if=", "dma=") if opt.startswith(p) for s in opt[len(p):].split("|") if s}


# Kconfig files that sit beside their code are looked for under these trees only
# (the checkouts of third_party are other projects' files).
NEAR_CODE_SKIP = READER_SKIP_DIRS | {"config", "rfcs", "out"}
NEAR_CODE_THIRD_PARTY = "third_party/ports"


def near_code_kconfigs(root):
    """The files named Kconfig* outside config/ (the root Kconfig apart), as paths relative to root."""
    out = []
    for dirpath, dirs, files in os.walk(root):
        rel = os.path.relpath(dirpath, root)
        dirs[:] = sorted(x for x in dirs if x not in NEAR_CODE_SKIP
                         and not (rel == "third_party" and x != os.path.basename(NEAR_CODE_THIRD_PARTY)))
        out += [os.path.normpath(os.path.join(rel, f)) for f in files
                if f.startswith("Kconfig") and rel != "."]
    return sorted(out)


def names_under(root, rel_dir):
    """The identifiers of the text files under rel_dir, the Kconfig files apart."""
    found = set()
    for dirpath, dirs, files in os.walk(os.path.join(root, rel_dir)):
        dirs[:] = [x for x in dirs if x not in READER_SKIP_DIRS]
        for f in files:
            if f.startswith("Kconfig"):
                continue
            try:
                found.update(_TOKEN_RE.findall(open(os.path.join(dirpath, f), encoding="utf-8").read()))
            except (OSError, UnicodeDecodeError):
                continue
    return found


GENERATED_READ_DIRS = ("mk", "tools/build")


def generated_names(root):
    """The identifiers read through what the build generates from the configuration: the
    azos_limits constants (a crate that depends on azos_limits names them) and the build's
    own readers of `.config`."""
    found = set()
    for top in ("kernel", "arch", "crates", "userspace", "micro", "sdk", "boot"):
        for dirpath, dirs, files in os.walk(os.path.join(root, top)):
            dirs[:] = [x for x in dirs if x not in READER_SKIP_DIRS]
            if "Cargo.toml" in files and "azos_limits" in open(os.path.join(dirpath, "Cargo.toml"), encoding="utf-8").read():
                found |= names_under(root, os.path.relpath(dirpath, root))
                dirs[:] = []
    for d in GENERATED_READ_DIRS:
        found |= names_under(root, d)
    return found


def placement_errors(root, kconf, tags, tokens):
    """`orphan`: a Kconfig beside code that config/Kconfig does not source. `place`: a symbol declared in
    one that code outside its directory reads: it lives with its code, unless that code reads it through
    what the build generates (azos_limits constants, its cargo feature, `.config` in mk/ and tools/build)
    or no code reads it (a choice member is placed when a member of its choice is)."""
    errors = []
    loaded = {os.path.normpath(f) for f in kconf.kconfig_filenames}
    for rel in near_code_kconfigs(root):
        if rel not in loaded:
            errors.append(f"orphan: {rel} is a Kconfig file no `source` line of config/Kconfig loads")
    if os.path.exists(os.path.join(root, "Makefile")):
        try:
            run = subprocess.run(["make", "-s", "--no-print-directory", "-C", root, "print-KCONFIG_FILES"],
                                 capture_output=True, text=True)
        except OSError as e:
            errors.append(f"make: cannot run make to read KCONFIG_FILES (mk/vars.mk): {e}")
            run = None
        if run is not None and run.returncode != 0:
            errors.append("make: `make print-KCONFIG_FILES` failed: " + (run.stderr.strip().splitlines() or ["no output"])[-1])
        elif run is not None:
            out = run.stdout.split()
            errors += [f"make: KCONFIG_FILES (mk/vars.mk) lacks {f}: an edit of it would not rebuild the configuration"
                       for f in sorted(loaded - {os.path.normpath(o) for o in out})]
    names, generated = {}, None
    for sym in kconf.unique_defined_syms:
        for n in sym.nodes:
            rel = os.path.normpath(n.filename)
            if rel.startswith("config" + os.sep) or rel == "Kconfig":
                continue
            d = os.path.dirname(rel)
            if d not in names:
                names[d] = names_under(root, d)
            if generated is None:
                generated = generated_names(root) | set(tags)
            if not any(m.name in names[d] or m.name in generated or m.name not in tokens
                       for m in (sym.choice.syms if sym.choice is not None else [sym])):
                errors.append(f"place: {rel}:{n.linenr}: {sym.name} is named by no file under {d}/ "
                              "(a symbol lives with its code: name it there, or declare it under config/)")
    return errors


def kconfig_checks(root, tags):
    """The `reader`, `tautology`, `once` and `inert` checks over the loaded tree."""
    from kconfiglib import Kconfig, Choice, Symbol, expr_items, expr_str

    errors = []
    here = os.getcwd()
    os.chdir(root)
    os.environ["KCONFIG_WARN_UNDEF"] = "y"
    try:
        kconf = Kconfig("Kconfig", warn_to_stderr=False)
    finally:
        os.chdir(here)

    # undef
    for w in kconf.warnings:
        m = re.match(r"warning: undefined symbol (\w+):.*?Referenced at ([^:]+:\d+)", w, re.S)
        if m:
            errors.append(f"undef: {m.group(2)}: {m.group(1)} is referenced and no Kconfig file defines it")

    # once
    for sym in kconf.unique_defined_syms:
        if len(sym.nodes) > 1:
            where = ", ".join(f"{os.path.relpath(n.filename, root) if os.path.isabs(n.filename) else n.filename}:{n.linenr}"
                              for n in sym.nodes)
            errors.append(f"once: {sym.name} is defined {len(sym.nodes)} times: {where}")

    # place
    tokens, quoted = reader_index(root)
    errors += placement_errors(root, kconf, tags, tokens)

    # inert
    for sym in kconf.unique_defined_syms:
        for n in sym.nodes:
            if n.prompt and n.help and _NOT_IMPLEMENTED_RE.search(n.help):
                errors.append(f"inert: {n.filename}:{n.linenr}: {sym.name} is visible and its help says "
                              "'not implemented': add the option in the change that lands its code")
                break

    # tautology (the defaults as written: `orig_defaults` leave out the
    # propagated `depends on`)
    for item in list(kconf.unique_defined_syms) + list(kconf.unique_choices):
        defs = [d for n in item.nodes for d in n.orig_defaults]
        if len(defs) >= 2 and len({expr_str(v) for v, _ in defs}) == 1 \
                and any(c is kconf.y for _, c in defs):
            n = item.nodes[0]
            name = item.name or f'choice "{n.prompt[0] if n.prompt else "?"}"'
            errors.append(f"tautology: {n.filename}:{n.linenr}: {name} has {len(defs)} defaults, "
                          f"all {expr_str(defs[0][0])}: keep the unconditional one")

    # reader
    kref = set()

    def add(expr):
        kref.update(i.name for i in expr_items(expr) if isinstance(i, Symbol))

    for node in kconf.node_iter():
        add(node.dep)
        own_choice = isinstance(node.item, Choice)
        for value, cond in getattr(node, "orig_defaults", []):
            add(cond)
            if not own_choice:  # a choice's own `default MEMBER` is not a reader
                add(value)
        for attr in ("orig_selects", "orig_implies", "orig_ranges"):
            for entry in getattr(node, attr, []):
                for e in entry:
                    add(e)

    def read(name):
        return (name in tokens or "CONFIG_" + name in tokens or name + "_BYTES" in tokens
                or name in kref or (name in tags and tags[name] in quoted))

    def acts(sym):
        return any(getattr(n, a, []) for n in sym.nodes for a in ("orig_selects", "orig_implies"))

    for sym in kconf.unique_defined_syms:
        if all(n.filename.endswith(GENERATED_KCONFIG) for n in sym.nodes):
            continue
        group = sym.choice.syms if sym.choice is not None else [sym]
        if not any(read(m.name) or acts(m) for m in group):
            n = sym.nodes[0]
            errors.append(f"reader: {n.filename}:{n.linenr}: {sym.name} has no reader "
                          "(no code, build file, Kconfig expression or cargo feature names it)")

    # choice
    for ch in kconf.unique_choices:
        unread = [m for m in ch.syms
                  if not (read(m.name) or acts(m)) and not all(n.filename.endswith(GENERATED_KCONFIG) for n in m.nodes)]
        if len(unread) >= 2 and len(unread) < len(ch.syms):
            n = unread[0].nodes[0]
            errors.append(f"choice: {n.filename}:{n.linenr}: {', '.join(m.name for m in unread)} have no "
                          "reader of their own: they select the same build as the implicit else")
    return errors


def read_known(path):
    """symbol -> why from KNOWN_FILE; {} when there is no such file."""
    out = {}
    if os.path.exists(path):
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                if line.strip() and not line.startswith("#"):
                    parts = line.rstrip("\n").split("\t")
                    out[parts[0]] = parts[1] if len(parts) > 1 else ""
    return out


def apply_known(errors, root):
    """Drop the reader and choice findings KNOWN_FILE lists; a listed symbol
    that no finding names any more is itself an error."""
    known = read_known(os.path.join(root, KNOWN_FILE))
    kept, used = [], set()
    for e in errors:
        names = []
        if e.startswith("reader: "):
            names = [e.split(": ", 2)[2].split(" ", 1)[0]]
        elif e.startswith("choice: "):
            names = [x.strip() for x in e.split(": ", 2)[2].split(" have no ", 1)[0].split(",")]
        if names and all(n in known for n in names):
            used.update(names)
            continue
        kept.append(e)
    for sym in sorted(set(known) - used):
        kept.append(f"known: {KNOWN_FILE} lists {sym}, which no reader or choice finding names any more "
                    "(delete the line)")
    return kept


def gen_userspace(root):
    """config/Kconfig.userspace is generated (not committed): make it current."""
    import subprocess
    subprocess.run([sys.executable, os.path.join(root, "tools/build/gen_userspace_kconfig.py")],
                   cwd=root, check=True)


# The compile-time test hooks the kernel still has (F6 moves them to the
# runtime `canary=` names): `feature<TAB>class<TAB>why`. The classes that keep
# a hook compile-time: `hot` (a site on a path where a runtime check costs),
# `const` (it changes a constant an asm block or a const item takes, which no
# runtime value can reach), `secure-boot` (its kernel is a secure-boot
# enforced one, where the runtime canaries are compiled out by design),
# `host-shared` (a host-test crate compiles the same source with the same
# feature). `pending`: not moved yet.
HOOKS_FILE = "tools/lint/compile_time_hooks.tsv"
HOOK_CLASSES = ("hot", "const", "secure-boot", "host-shared", "pending")


def read_hooks(path):
    """feature -> (class, why) from HOOKS_FILE; None when there is no such file."""
    if not area_tables.exists(path):
        return None
    out = {}
    for line in area_tables.lines(path):
        if not line.strip() or line.startswith("#"):
            continue
        parts = line.rstrip("\n").split("\t")
        out[parts[0]] = (parts[1] if len(parts) > 1 else "", parts[2] if len(parts) > 2 else "")
    return out


_DEV_ONLY_RE = re.compile(r"DEV_ONLY_FEATURES:\s*&\[&str\]\s*=\s*&\[(.*?)\]", re.S)


def dev_only_features(root):
    """The features kernel/build.rs refuses outside BUILD_TYPE_DEV without a canary name."""
    path = os.path.join(root, "kernel", "build.rs")
    if not os.path.exists(path):
        return set()
    with open(path, encoding="utf-8") as fh:
        m = _DEV_ONLY_RE.search(fh.read())
    return set(re.findall(r'"([^"]+)"', m.group(1))) if m else set()


def unrefused_canaries(feats, refused):
    """`(feature, entry)` for a kernel feature that turns on a dependency's test entry (a `-canary`, a
    TEST key, a simulated sensor: `k2c.is_test_entry`) and that kernel/build.rs does not refuse outside
    BUILD_TYPE_DEV, directly or through a feature it does."""
    out = []
    for f in sorted(feats):
        if f in refused or f.endswith("-canary"):
            continue
        seen, todo = set(), [f]
        while todo:
            cur = todo.pop()
            if cur in seen:
                continue
            seen.add(cur)
            for e in feats.get(cur, []):
                if e.startswith("dep:") or e in refused or e.endswith("-canary") and "/" not in e:
                    continue
                if k2c.is_test_entry(e):
                    out.append((f, e))
                elif "/" not in e:
                    todo.append(e)
    return out


def lint(root=k2c.REPO_ROOT, cargo_toml=k2c.KERNEL_CARGO_TOML, generate=True, kconfig=True):
    errors, report = [], []
    if generate:
        gen_userspace(root)
    files = k2c.kconfig_files(root)
    tags, orphans = k2c.parse_cargo_feature_tags(root)
    defined, visible, selects = parse_symbols(files, root)
    feats = k2c.cargo_features(cargo_toml)
    errors += module_namespace_errors(defined)

    for o in orphans:
        errors.append(f"tags: {o}: `# cargo-feature:` outside a config block")
    by_feat, by_sym = {}, {}
    for sym, feat, where in tags:
        by_feat.setdefault(feat, []).append(sym)
        by_sym.setdefault(sym, []).append(feat)
        if feat not in feats:
            errors.append(f"tags: {where}: {sym} names `{feat}`, which is not a feature of {os.path.relpath(cargo_toml, root)}")
    for feat, syms in by_feat.items():
        if len(syms) > 1:
            errors.append(f"tags: feature `{feat}` is owned by {len(syms)} symbols: {', '.join(syms)}")
    for sym, fs in by_sym.items():
        if len(fs) > 1:
            errors.append(f"tags: {sym} owns {len(fs)} features: {', '.join(fs)}")

    for sym, target, where in selects:
        if target in visible:
            errors.append(f"select: {where}: {sym} selects the visible symbol {target}")

    if kconfig:
        errors += kconfig_cost.lint(root)
        errors += kconfig_tiers.lint(root, report)
        errors += kconfig_posture.lint(root, report)
        errors += kconfig_fit.lint(root)
        errors += apply_known(kconfig_checks(root, {sym: feat for sym, feat, _ in tags}), root)

    # The feature set comes from Kconfig alone: no cargo `default`.
    if feats.get("default"):
        errors.append("default: kernel/Cargo.toml `default` is not empty: "
                      + ", ".join(feats["default"]))

    # --- report only ---
    board_feats = {f for f in by_feat if any(s.startswith("BOARD_") for s in by_feat[f])}
    for b in sorted(board_feats):
        extra = [e for e in feats.get(b, [])
                 if not e.startswith("dep:") and e.split("/", 1)[-1].rstrip("?") != b
                 and not e.endswith("/" + b) and not e.endswith("?/" + b)]
        if extra:
            report.append(f"board feature `{b}` also enables (policy?): {', '.join(extra)}")
    untagged = sorted(f for f in feats if f != "default" and f not in by_feat
                      and not k2c.TEST_HOOK_RE.search(f))
    for f in untagged:
        errors.append(f"source: kernel feature `{f}` is neither a Kconfig symbol's (no "
                      f"`# cargo-feature: {f}` tag) nor a test hook by name: a build could only name it by hand")

    # --- a feature that grants what no product holds is refused outside DEV ---
    listed_hooks = read_hooks(os.path.join(root, HOOKS_FILE)) or {}
    refused = dev_only_features(root) | set(listed_hooks)
    for f, e in unrefused_canaries(feats, refused):
        errors.append(f"demo: kernel feature `{f}` turns on `{e}` and kernel/build.rs does not refuse it outside "
                      f"BUILD_TYPE_DEV: name it `*-canary`, list it as a test hook, or add it to DEV_ONLY_FEATURES")
    for e in sorted(k2c.test_entries(["qemu"], feats, k2c.TEST_ENTRY_LEAVES | k2c.SCENARIO_LEAVES)):
        errors.append(f"demo: the board feature `qemu` turns on `{e}`: a release QEMU image would carry it; "
                      f"put it behind a BUILD_TYPE_DEV symbol (QEMU_DEV_KEYS, QEMU_DEV_SCENARIOS, QEMU_DEMO_GRANTS)")

    # --- the compile-time test hooks, one reviewed list (F6) ---
    hooks = sorted(f for f in feats if f != "default" and f not in by_feat and k2c.TEST_HOOK_RE.search(f))
    listed = read_hooks(os.path.join(root, HOOKS_FILE))
    if listed is None and os.path.isdir(os.path.join(root, area_tables.AREAS)):
        listed = {}
    if listed is not None:
        for f in hooks:
            if f not in listed:
                errors.append(f"hooks: compile-time test hook `{f}` is not in {HOOKS_FILE}: a new canary or "
                              f"smoke is a runtime name (canary=, kernel/src/canary_rt.rs) unless its site is "
                              f"on a hot path; list it as `hot` with the path and what a check there costs")
        for f in sorted(set(listed) - set(hooks)):
            errors.append(f"hooks: {HOOKS_FILE} lists `{f}`, which is not a compile-time test hook of "
                          f"{os.path.relpath(cargo_toml, root)} (delete the line)")
        for f, (cls, _) in sorted(listed.items()):
            if cls not in HOOK_CLASSES:
                errors.append(f"hooks: {HOOKS_FILE}: `{f}` has class `{cls}`, not one of {', '.join(HOOK_CLASSES)}")
        n = {c: sum(1 for v in listed.values() if v[0] == c) for c in HOOK_CLASSES}
        kept = ", ".join(f"{n[c]} {c}" for c in HOOK_CLASSES if c != "pending")
        report.append(f"{len(hooks)} compile-time test hooks: {kept}, {n['pending']} pending "
                      f"(F6: the pending ones become runtime canary= names; target about 40 in all)")
    # A test hook that turns on a Kconfig symbol's feature: a build selection
    # sets the symbol for it, or refuses (kconfig_to_cargo.select, `hook_symbols`).
    sym_of = {f: syms[0] for f, syms in by_feat.items()}
    n = sum(1 for f in hooks if k2c.hook_symbols(f, feats, sym_of))
    report.append(f"{n} test hooks turn on Kconfig-owned features: a selection sets their symbols")
    return errors, report


def self_test():
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        os.makedirs(os.path.join(d, "config"))
        open(os.path.join(d, "Kconfig"), "w").write('source "config/Kconfig.a"\n')
        open(os.path.join(d, "config", "Kconfig.a"), "w").write(
            'config A\n\t# cargo-feature: fa\n\tbool "a"\n'
            'config B\n\t# cargo-feature: fa\n\tbool\n\tselect A\n'
            'config C\n\t# cargo-feature: nosuch\n\tbool\n'
            'endmenu\n# cargo-feature: fa\nconfig D\n\tbool\n\tselect HIDDEN\n'
            'config HIDDEN\n\tbool\n'
            'config PLAIN_MODULE\n\tbool\nconfig AZ_MODULES\n\tbool\nconfig LX_MODULE_X\n\tbool\n'
            'config MODULE_TOKENS\n\tint\nconfig DRV_X_PLACEMENT_MODULE\n\tbool\nconfig MODULATION\n\tbool\n')
        ct = os.path.join(d, "Cargo.toml")
        open(ct, "w").write('[features]\ndefault = ["fa"]\nfa = []\npolicy-x = []\nx-canary = []\n'
                            'y-smoke = []\nleak = ["dep_a/g-canary"]\nvia-leak = ["leak"]\n'
                            'grants = ["dep_a/h-canary"]\nvia-grants = ["grants"]\n'
                            'qemu = ["dep_a/dev-key", "dep_b/profile-actuation"]\n[dependencies]\n')
        os.makedirs(os.path.join(d, "kernel"))
        open(os.path.join(d, "kernel", "build.rs"), "w").write('const DEV_ONLY_FEATURES: &[&str] = &["grants"];\n')
        os.makedirs(os.path.dirname(os.path.join(d, HOOKS_FILE)))
        open(os.path.join(d, HOOKS_FILE), "w").write("x-canary\tpending\t\ngone-canary\thot\tx\n")
        errors, _ = lint(d, ct, generate=False, kconfig=False)
        want = ["module-ns: PLAIN_MODULE ", "owned by 2 symbols", "not a feature", "outside a config block",
                "selects the visible symbol A", "is not empty", "feature `policy-x` is neither",
                "hook `y-smoke` is not in", "lists `gone-canary`",
                "demo: kernel feature `leak` turns on `dep_a/g-canary`", "demo: kernel feature `via-leak`",
                "demo: kernel feature `qemu` turns on `dep_a/dev-key`", "demo: the board feature `qemu` turns on `dep_b/profile-actuation`"]
        miss = [w for w in want if not any(w in e for e in errors)]
        if miss or any(w in e for e in errors for w in ("HIDDEN", "x-canary", "AZ_MODULES", "LX_MODULE_X",
                                                      "MODULE_TOKENS", "DRV_X_", "MODULATION",
                                                      "demo: kernel feature `grants`", "demo: kernel feature `via-grants`")):
            print("kconfig_lint self-test FAILED:", miss, errors)
            return 1
    # The reader / tautology / once checks, on a tree kconfiglib parses. Each
    # `bad` symbol must be flagged and no `good` one.
    with tempfile.TemporaryDirectory() as d:
        os.makedirs(os.path.join(d, "config"))
        os.makedirs(os.path.join(d, "kernel", "src"))
        open(os.path.join(d, "Kconfig"), "w").write('source "config/Kconfig.a"\nsource "kernel/src/Kconfig"\n')
        open(os.path.join(d, "kernel", "src", "Kconfig"), "w").write(
            'config NEAR_NAMED\n\tbool "named beside its Kconfig"\nconfig NEAR_LOST\n\tbool "read by code elsewhere"\n'
            'config NEAR_LIMITS\n\tbool "read through azos_limits"\n'
            'config NEAR_BUILD\n\tbool "read by the build"\n'
            'config NEAR_FEAT\n\t# cargo-feature: feat-n\n\tbool "read through its feature"\n'
            'config NEAR_UNREAD\n\tbool "no code reads it"\n\tdepends on NEAR_NAMED\n'
            'choice\n\tprompt "a placed choice"\n\tdefault NEAR_CH_A\nconfig NEAR_CH_A\n\tbool "named beside"\n'
            'config NEAR_CH_B\n\tbool "its sibling is"\nendchoice\n')
        open(os.path.join(d, "kernel", "src", "README.txt"), "w").write("NEAR_NAMED NEAR_CH_A\n")
        for crate, text, toml in (("w", "NEAR_LOST NEAR_CH_B NEAR_FEAT\n", ""), ("v", "azos_limits::NEAR_LIMITS\n", "azos_limits = 1\n")):
            os.makedirs(os.path.join(d, "crates", crate, "src"))
            open(os.path.join(d, "crates", crate, "src", "lib.rs"), "w").write(text)
            open(os.path.join(d, "crates", crate, "Cargo.toml"), "w").write(toml)
        os.makedirs(os.path.join(d, "mk"))
        open(os.path.join(d, "mk", "x.mk"), "w").write("X = $(shell grep CONFIG_NEAR_BUILD .config)\nNEAR_BUILD\n")
        open(os.path.join(d, "Makefile"), "w").write(
            "KCONFIG_FILES := Kconfig config/Kconfig.a\nprint-%:\n\t@echo '$($*)'\n")
        os.makedirs(os.path.join(d, "crates", "y"))
        open(os.path.join(d, "crates", "y", "Kconfig"), "w").write('config UNLOADED\n\tbool\n')
        open(os.path.join(d, "config", "Kconfig.a"), "w").write(
            'config DEAD\n\tbool "no reader"\n'
            'config IN_COMMENT\n\tbool "named only in a comment"\n'
            'config BY_CODE\n\tint "read by the code"\n\tdefault 3 if BY_KCONFIG\n\tdefault 3\n'
            'config BY_KCONFIG\n\tbool "read by a Kconfig expression"\n'
            'config BY_FEATURE\n\t# cargo-feature: feat-x\n\tbool "read through its feature"\n'
            'config INERT\n\tbool "declared ahead of its code"\n\thelp\n\t  Not implemented: stage L9.\n'
            'config INERT_PROSE\n\tbool "mentions it mid-sentence"\n\thelp\n\t  See the "not\n\t  implemented" lines of another file.\n'
            'config INERT_HIDDEN\n\tbool\n\thelp\n\t  Not implemented, and not visible.\n'
            'config TWICE\n\tbool "defined twice"\n'
            'config TWICE\n\tbool\n'
            'config NOT_TAUT\n\tint "two values"\n\tdefault 1 if BY_KCONFIG\n\tdefault 2\n'
            'choice\n\tprompt "a choice"\n\tdefault CH_A\n'
            'config CH_A\n\tbool "read"\nconfig CH_B\n\tbool "implicit else"\nendchoice\n'
            'choice\n\tprompt "a dead choice"\n\tdefault DC_A if BY_KCONFIG\n\tdefault DC_A\n'
            'config DC_A\n\tbool "a"\nconfig DC_B\n\tbool "b"\nendchoice\n'
            'config ONLY_TEST\n\tbool "named only by a test"\n'
            'choice\n\tprompt "two unread"\n\tdefault TU_A\n'
            'config TU_A\n\tbool "read"\nconfig TU_B\n\tbool "unread"\nconfig TU_C\n\tbool "unread"\n'
            'config TU_D\n\tbool "acts"\n\timply BY_KCONFIG\nendchoice\n'
            'config BY_IDS_DMA\n\tbool "an ids dma="\nconfig BY_IDS_IF\n\tbool "an ids if="\n'
            'config IDS_COMMENT\n\tbool "an ids comment"\nconfig IDS_PLAIN\n\tbool "an ids word"\n'
            'config TYPO\n\tint "reads a symbol nobody defines"\n\tdefault 4 if NO_SUCH_SYMBOL\n\tdefault 8\n')
        os.makedirs(os.path.join(d, "crates", "x"))
        open(os.path.join(d, "crates", "x", "hwbus.ids"), "w").write(
            "# dma=IDS_COMMENT\nd pci:1:2 IDS_PLAIN dma=BY_IDS_DMA if=TU_A|BY_IDS_IF # if=IDS_COMMENT\n")
        open(os.path.join(d, "kernel", "src", "lib.rs"), "w").write(
            "// IN_COMMENT TWICE NOT_TAUT\n"
            "const X: u32 = azos_limits::BY_CODE + azos_limits::TWICE as u32 + azos_limits::NOT_TAUT;\n"
            "#[cfg(feature = \"feat-x\")] fn f() {}\nconst Y: bool = azos_limits::CH_A + azos_limits::TU_A;\n")
        os.makedirs(os.path.join(d, "tests"))
        open(os.path.join(d, "tests", "t.rs"), "w").write("const Z: bool = azos_limits::ONLY_TEST;\n")
        ct = os.path.join(d, "Cargo.toml")
        open(ct, "w").write('[features]\nfeat-x = []\nfeat-n = []\n[dependencies]\n')
        errors, _ = lint(d, ct, generate=False)
        bad = ["reader: config/Kconfig.a:1: DEAD ", "IN_COMMENT has no reader", "DC_A has no reader",
               "INERT is visible and its help says",
               "DC_B has no reader", "tautology: config/Kconfig.a:5: BY_CODE ", "once: TWICE ",
               'choice "a dead choice" has 2 defaults', "ONLY_TEST has no reader",
               "choice: config/Kconfig.a:", "TU_B, TU_C have no reader",
               "IDS_COMMENT has no reader", "IDS_PLAIN has no reader",
               "undef: config/Kconfig.a:", "NO_SUCH_SYMBOL is referenced and no Kconfig file defines it",
               "place: kernel/src/Kconfig:3: NEAR_LOST is named by no file under kernel/src/",
               "orphan: crates/y/Kconfig is a Kconfig file",
               "make: KCONFIG_FILES (mk/vars.mk) lacks kernel/src/Kconfig"]
        good = ["place: kernel/src/Kconfig:1", "NEAR_NAMED is named", "NEAR_LIMITS is named", "NEAR_BUILD is named", "NEAR_FEAT is named",
                "NEAR_UNREAD is named", "NEAR_CH_A is named", "NEAR_CH_B is named", "BY_KCONFIG ", "BY_FEATURE ", "CH_A ", "CH_B ", "NOT_TAUT ", "INERT_HIDDEN is visible",
                "INERT_PROSE is visible", "TU_D", "TU_A", "BY_IDS_DMA ", "BY_IDS_IF "]
        miss = [b for b in bad if not any(b in e for e in errors)]
        wrong = [g for g in good if any(g in e for e in errors)]
        if miss or wrong:
            print("kconfig_lint self-test FAILED (reader/tautology/once): missed", miss,
                  "flagged", wrong, errors)
            return 1
    _, report = lint(generate=False)
    want = ["posture: confidential "]
    if not os.path.exists(os.path.join(k2c.REPO_ROOT, kconfig_tiers.MARKS_FILE)):
        want.append(f"{kconfig_tiers.MARKS_FILE} is absent")
    silent = [w for w in want if not any(w in r for r in report)]
    if silent:
        print("kconfig_lint self-test FAILED (a lint skip is not reported): missed", silent)
        return 1
    print("kconfig_lint self-test ok")
    return kconfig_cost.self_test() or kconfig_tiers.self_test() or kconfig_posture.self_test() or kconfig_fit.self_test()


def main():
    if "--self-test" in sys.argv:
        return self_test()
    errors, report = lint()
    for r in report:
        print("REPORT", r)
    for e in errors:
        print("ERROR", e)
    if errors:
        print(f"kconfig_lint: {len(errors)} error(s)")
        return 1
    print("kconfig_lint: ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
