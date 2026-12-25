#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""A gate row reaches what other rows also build only through the helpers that own it.

The volumes $AZOS_OUT/build/disk*.img and the kernels of $AZOS_OUT/target/<triple>/release are written by whichever
row builds next. A row takes its own copy of a volume with `row_disk` (tools/gate/ci/disk.sh), makes one with
`make_disk` or `try_disk`, and boots $KERNEL, $A64_IMG or a copy of them. Refused in the gate's rows:

  delete   rm of a shared volume (the helpers put a written one back; a new make decides what is old)
  copy     cp or ci_clone of a shared volume, or any mention of its .pristine
  make     make of a shared volume outside the helpers
  boot     a QEMU drive on a shared volume, unless qemu_run starts it (it boots the job's own copy)
  kernel   a shared kernel copied or booted by its path under target/
  late     a helper that makes or copies a shared volume after par_ready, when another row may be making it
  cell     an x86_64 cell of the gate read from config/defconfigs: $GATE_CELLS/<name>.config also has what the gate adds
           to every cell (GATE_KCONFIG_EXTRA), or the row boots programs its kernel refuses. CELL_TWINS may

A variable a function sets to a shared volume is followed in that function. Another output root (`$sub/build/...`)
is the row's own, and so is the board volume, whose row is serial and names its keys.

  gate_shared_lint.py              exit 1 with every finding
  gate_shared_lint.py --self-test"""
import glob
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402

ROOT = azos_tools.ROOT
GLOBS = ("tools/gate/rows/**/*.sh", "tools/gate/ci/area/*.sh", "tools/gate/ci/ci_check.sh.in")
VOLUME = r"\$\{?AZOS_OUT(?::\?)?\}?/build/disk(?!-board)[^\s\"';|&)=]*\.img"
KERNEL = r"\$\{?AZOS_OUT(?::\?)?\}?/target/(?:riscv64imac|aarch64|x86_64)-unknown[^/\s]*/release/"
FUNCTION = re.compile(r"^\s*([A-Za-z0-9_]+)\(\) *[({]")
COMMAND = re.compile(r"(?:^|[;|&({!]|\b(?:then|else|do|if|elif|while|logged)\b)\s*((?:[A-Za-z_]\w*=(?:\"[^\"]*\"|[^\s;|&]*)\s+)*)"
                     r"(rm|cp|ci_clone|make|mv)\s+([^;|&]*)")
HELPER = re.compile(r"(?:^|[ ;(!&|])(row_disk|make_disk|try_disk|fresh_disk)\s")
BRANCH = re.compile(r"\s*(?:else\b|elif\b|;;|\}|[\w|*]+\)(?:\s|$))")
# A volume the row itself writes under build/, by a name of its own.
OWN = {("tools/gate/rows/net-stack.sh", "$AZOS_OUT/build/disk-${tag}.img"),
       ("tools/gate/ci/ci_check.sh.in", "$AZOS_OUT/build/disk-${tag}.img")}

CELL = re.compile(r"config/defconfigs/\"?(?:\$\{?GATE_\w*DEFC_X86|\$\(gate_defc x86)")
# ktest kernels without a volume, made from the defconfig itself as their riscv64 and aarch64 twins are.
CELL_TWINS = {"x86_ktest_row_cfgline", "x86_ktest_row_hotplug", "x86_ktest_rtc_row", "x86_ktest_hold_row", "x86_ktest_row_nodur"}


def logical_lines(text):
    """(line number, text) with continuations joined, comments and echoed text dropped."""
    at, joined = 0, ""
    for n, line in enumerate(text.splitlines(), 1):
        if not joined:
            at = n
            if line.lstrip().startswith("#"):
                continue
        if line.endswith("\\"):
            joined += line[:-1] + " "
            continue
        yield at, re.sub(r"\becho \"[^\"]*\"", "echo", joined + line)
        joined = ""


def findings(name, text):
    out, held, ready, function = [], {}, None, ""

    def shared(words):
        for word in words.split():
            word = word.strip("\"'")
            if (name, word) in OWN:
                continue
            if re.fullmatch(VOLUME, word):
                return word
            var = re.fullmatch(r"\$\{?(\w+)\}?", word)
            if var and var[1] in held:
                return word
        return None

    for n, line in logical_lines(text):
        if not line.strip():
            continue
        if FUNCTION.match(line):
            function = FUNCTION.match(line)[1]
            if not line.startswith("        "):
                held = {}
        if CELL.search(line) and function not in CELL_TWINS:
            out.append((n, "cell", CELL.search(line)[0]))
        indent = len(line) - len(line.lstrip())
        if FUNCTION.match(line) or ready is not None and indent < ready and BRANCH.match(line):
            ready = None
        elif re.search(r"\bpar_ready\b", line):
            ready = indent if ready is None else min(ready, indent)
        elif ready is not None and HELPER.search(line):
            out.append((n, "late", HELPER.search(line)[1]))
        for var in re.finditer(r"\b(\w+)=\"?(\S+?)\"?(?=[\s;]|$)", line):
            if re.fullmatch(VOLUME, var[2]) and (name, var[2]) not in OWN:
                held[var[1]] = var[2]
            elif var[1] in held and not var[2].startswith("$" + var[1]):
                del held[var[1]]
        for cmd in COMMAND.finditer(line):
            what = {"rm": "delete", "make": "make", "mv": "delete"}.get(cmd[2], "copy")
            words = cmd[3] if what != "copy" else " ".join(cmd[3].split()[:-1])
            if "AZOS_OUT=" in cmd[1]:
                continue
            hit = shared(words)
            if hit:
                out.append((n, what, hit))
            if what == "copy" and re.search(KERNEL, words):
                out.append((n, "kernel", words.strip()))
        if re.search(r"disk[^\s\"']*\.img\.pristine|\$\{?\w+\}?\.pristine", line):
            out.append((n, "copy", "a .pristine"))
        if re.search(r"-kernel \"?" + KERNEL, line):
            out.append((n, "kernel", "-kernel under target/"))
        if not re.search(r"\b(qemu_run|kq)\b", line):
            for drive in re.finditer(r"\bfile=\"?([^\s,\"]+)", line):
                if shared(drive[1]):
                    out.append((n, "boot", drive[1]))
    return out


def scan(root):
    files = sorted({p for g in GLOBS for p in glob.glob(os.path.join(root, g), recursive=True)})
    bad = []
    for path in files:
        name = os.path.relpath(path, root)
        with open(path, encoding="utf-8") as f:
            bad += ["%s:%d: %s: %s" % ((name,) + hit) for hit in findings(name, f.read())]
    return files, bad


def self_test():
    good = """row() {
    # cp $AZOS_OUT/build/disk.img x
    make_disk $AZOS_OUT/build/disk.img; row_disk "$AZOS_OUT/build/disk.img" "$own"
    echo "      make $AZOS_OUT/build/disk.img failed"
    AZOS_OUT="$sub" logged make "$sub/build/disk-drv.img"
    cp "$own" "$other"; make $AZOS_OUT/build/disk-board.img
    cp "$GATE_CELLS/$GATE_DEFC_X86.config" "$def"; cp "config/defconfigs/$GATE_DEFC_RV.config" "$def"
    if a; then
        par_ready
    else
        row_disk $AZOS_OUT/build/disk.img "$own"; par_ready
    fi
    qemu_run "a" "b" 3 \\
        -drive file=$AZOS_OUT/build/disk.img,if=none
}
"""
    bad = {
        "delete": ['rm -f $AZOS_OUT/build/disk.img', 'rm -f "$log" "${AZOS_OUT:?}/build/disk-sh.img"',
                   'dsrc=$AZOS_OUT/build/disk.img\n    rm -f "$log" "$dsrc"'],
        "copy": ['cp $AZOS_OUT/build/disk-aarch64-sh.img "$own"', 'cp -p "$AZOS_OUT/build/disk.img" "$own"',
                 'local src="$AZOS_OUT/build/disk.img"\n    if ! ci_clone "$src" "$own"; then', 'x "$src.pristine"'],
        "make": ['if ! logged make $AZOS_OUT/build/disk.img; then', 'K=1 make A=2 "$AZOS_OUT/build/disk-sh.img" >"$log"'],
        "boot": ['"$QEMU_RV" -machine virt \\\n        -drive file=$AZOS_OUT/build/disk.img,if=none'],
        "late": ['par_ready\n    while a; do\n        row_disk $AZOS_OUT/build/disk.img "$own"\n    done'],
        "cell": ['cp "config/defconfigs/$(gate_defc x86 \'\').config" "$def"',
                 '{ cat "$REPO_ROOT/config/defconfigs/${GATE_LX_DEFC_X86}.config"; echo A=y; } >"$def"'],
        "kernel": ['cp "$AZOS_OUT/target/aarch64-unknown-none-softfloat/release/kernel.img" "$own"',
                   '"$QEMU_A64" -kernel $AZOS_OUT/target/aarch64-unknown-none-softfloat/release/kernel.img'],
    }
    wrong = ["clean text refused: %s" % (hit,) for hit in findings("good.sh", good)]
    for rule, texts in bad.items():
        for text in texts:
            if [hit[1] for hit in findings("bad.sh", "row() {\n    %s\n}\n" % text)] != [rule]:
                wrong.append("not one '%s' finding for: %s" % (rule, text))
    return wrong


def main(argv):
    if argv == ["--self-test"]:
        wrong = self_test()
        print("\n".join(wrong) if wrong else "gate_shared_lint self-test: ok")
        return 1 if wrong else 0
    files, bad = scan(ROOT)
    if len(files) < 30:
        print("gate_shared_lint: only %d files of the gate found" % len(files))
        return 1
    for line in bad:
        print(line)
    if bad:
        print("gate_shared_lint: %d use(s) of a shared build output past its helper: row_disk, make_disk, try_disk "
              "(tools/gate/ci/disk.sh), x86_cell (tools/gate/ci/area/gate-core.sh)" % len(bad))
        return 1
    print("gate_shared_lint: ok (%d files)" % len(files))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
