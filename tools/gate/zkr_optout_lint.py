#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""The one way a riscv64 gate boot leaves the Zkr hart is `--no-zkr`, and each place has its reason.

tools/gate/qemu_rv.py gives every riscv64 boot the hart that slides the image and seeds the pool, as
the other ISAs get. A row on the stock hart says `--no-zkr` and is listed, with its count and why, in
tools/gate/zkr_optout.tsv; `zkr=off` or another spelling of the same is refused.

  zkr_optout_lint.py            the gate's sources against the list
  zkr_optout_lint.py --self-test
"""
import re
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).absolute().parent.parent / "lib"))
import azos_tools  # noqa: E402

LIST = "tools/gate/zkr_optout.tsv"
OPT_OUT = re.compile(r"(?<![\w-])--no-zkr\b")
OTHER_WAY = re.compile(r"\bzkr=(?:off|false|0)\b|\bQEMU_RISCV64_UNSLID\b")
NOT_SOURCES = {"tools/gate/qemu_rv.py", "tools/gate/zkr_optout_lint.py"}


def code_lines(text):
    return [(n, l) for n, l in enumerate(text.splitlines(), 1) if not l.lstrip().startswith("#")]


def scan(text):
    """(`--no-zkr` count, line numbers of any other way out) of one source."""
    lines = code_lines(text)
    return (sum(len(OPT_OUT.findall(l)) for _, l in lines), [n for n, l in lines if OTHER_WAY.search(l)])


def listed(text):
    out = {}
    for n, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.startswith("#"):
            continue
        f = line.split("\t")
        if len(f) != 3 or not f[1].isdigit() or not f[2].strip():
            yield n, None, None
            continue
        out[f[0]] = (int(f[1]), n)
    yield 0, out, None


def problems(sources, list_text):
    errs, allowed = [], {}
    for n, entry, _ in listed(list_text):
        if entry is None:
            errs.append(f"{LIST}:{n}: not `file<TAB>count<TAB>why`")
        elif n == 0:
            allowed = entry
    seen = Counter()
    for path, text in sources.items():
        count, other = scan(text)
        seen[path] = count
        errs += [f"{path}:{n}: a riscv64 boot leaves the Zkr hart only with `--no-zkr`" for n in other]
        if count != allowed.get(path, (0, 0))[0]:
            errs.append(f"{path}: {count} `--no-zkr` boot(s), {LIST} lists {allowed.get(path, (0, 0))[0]}")
    errs += [f"{LIST}:{n}: {path} is not a gate source" for path, (_, n) in allowed.items() if path not in sources]
    return errs


def sources(root):
    paths = [azos_tools.GATE_TEMPLATE, *azos_tools.gate_pieces(root), *(p for p in azos_tools.gate_sources(root)
                                                                         if p != azos_tools.GATE_MAIN)]
    extra = sorted(str(p.relative_to(root)) for p in Path(root, "tools/gate").glob("*.sh"))
    paths += [p for p in extra if p not in paths and p != azos_tools.GATE_MAIN and not p.endswith("gate_tier.sh")]
    paths += sorted(str(p.relative_to(root)) for p in Path(root, "tools/gate/ci").glob("*.sh"))
    return {p: Path(root, p).read_text() for p in dict.fromkeys(paths) if p not in NOT_SOURCES}


def self_test():
    listing = "# c\nx.sh\t1\twhy\n"
    cases = [({"x.sh": 'q --no-zkr -m'}, []),
             ({"x.sh": 'q -m'}, ["x.sh: 0 `--no-zkr` boot(s), " + LIST + " lists 1"]),
             ({"x.sh": 'q --no-zkr; q --no-zkr'}, ["x.sh: 2 `--no-zkr` boot(s), " + LIST + " lists 1"]),
             ({"x.sh": '# --no-zkr\nq --no-zkr'}, []),
             ({"x.sh": 'q --no-zkr', "y.sh": 'q --no-zkr'}, ["y.sh: 1 `--no-zkr` boot(s), " + LIST + " lists 0"]),
             ({"x.sh": 'q --no-zkr -cpu rv64,zkr=off'},
              ["x.sh:1: a riscv64 boot leaves the Zkr hart only with `--no-zkr`"]),
             ({"x.sh": 'q --no-zkr\nQEMU_RISCV64_UNSLID=1'},
              ["x.sh:2: a riscv64 boot leaves the Zkr hart only with `--no-zkr`"]),
             ({}, [f"{LIST}:2: x.sh is not a gate source"])]
    errs = [f"{src}: got {got}" for src, want in cases if (got := problems(src, listing)) != want]
    if problems({"x.sh": "q --no-zkr"}, "x.sh\t1\t\n") == []:
        errs.append("an entry with no reason is accepted")
    return errs


def main(argv):
    if argv == ["--self-test"]:
        errs = self_test()
        print("\n".join(errs) if errs else "zkr_optout_lint self-test ok")
        return 1 if errs else 0
    root = azos_tools.ROOT
    errs = problems(sources(root), Path(root, LIST).read_text())
    print("\n".join(errs))
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
