# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# Sourced by ci_check.sh: function definitions only.

# ci_preflight: refuse (status 2) before the first build when a host tool the
# selected rows need is missing, naming each tool, the tools/build/fetch.py
# inventory item that provides it and the install line. The riscv64 table is
# made whenever a riscv64, host or ISA-less row runs (see the table setup);
# disks and QEMU only for the ISAs whose rows run. The console tap's
# qemu-system-* links are left out of PATH: they would hide a missing QEMU.
ci_preflight() {
    local need=""
    ci_isa_wanted 'rv|host|any' && need="riscv64-unknown-elf-as"
    ci_isa_wanted 'rv|arm|x86' && need="$need mkfs.fat mcopy"
    ci_isa_wanted rv && need="$need $QEMU"
    ci_isa_wanted arm && need="$need qemu-system-aarch64"
    ci_isa_wanted x86 && need="$need qemu-system-x86_64"
    ci_wants_re '^(riscv64|aarch64): entropy firmware (alone seeds the pool|removed canary)$' && need="$need fdtput"
    local sign=""
    ci_isa_wanted 'rv|arm|x86' && sign=1
    [ -n "$need" ] || [ -n "$sign" ] || return 0
    # shellcheck disable=SC2086
    CI_PREFLIGHT_SIGN="$sign" PATH="${PATH#"${CI_QTAP_DIR:-}:"}" python3 - "$REPO_ROOT" $need <<'PREFLIGHT'
import os, shutil, sys
sys.path.insert(0, os.path.join(sys.argv[1], "tools/build"))
import fetch
missing = [c for c in sys.argv[2:] if not shutil.which(c)]
no_sign = False
if os.environ.get("CI_PREFLIGHT_SIGN"):
    try:
        import cryptography  # noqa: F401
    except ImportError:
        no_sign = True
if not missing and not no_sign:
    sys.exit(0)
if no_sign:
    print("ci_check: the disk images are signed by tools/sign (Ed25519): %s has no 'cryptography' package" % sys.executable)
    print("  fetch.py item python-build: pip install --require-hashes -r tools/build/requirements-build.txt, or python3 tools/build/fetch.py fetch")
if missing:
    print("ci_check: the selected rows need host tools that are not on PATH:")
items = []
for c in missing:
    it = next((i for i in fetch.INVENTORY if os.path.basename(c) in i["provides"]), None)
    print("  %-28s %s" % (c, "fetch.py item " + it["id"] if it else "no fetch.py item provides it"))
    if it and "pkg" in it and it not in items:
        items.append(it)
if items:
    taps, argv = fetch.pkg_manager_line(items)
    if argv[0] == "brew":
        print("".join("  brew tap %s\n" % t for t in taps), end="")
    print("  " + " ".join(argv))
print("  (python3 tools/build/fetch.py check lists the whole inventory)")
sys.exit(2)
PREFLIGHT
}
