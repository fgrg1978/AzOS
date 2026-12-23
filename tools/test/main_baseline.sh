#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#
# The host-suite reds of a commit, so a front tells its own failures from those already there.
#
#   tools/test/main_baseline.sh [REV]               baseline of REV (default main); prints its reds.txt
#   tools/test/main_baseline.sh --diff OTHER [REV]  new and gone reds of OTHER against REV; exit 1 on a new one
#   --cell tier                                     KCONFIG_CONFIG of gate_tier.sh (check0, check-compile)
#
# Every suite under tests/host with default features, plus every feature set the gate runs whole
# (test_host_features, host_features_row in tools/gate/ci_check.sh), `cargo test --release --no-fail-fast`
# in a scratch worktree of REV, under the gate's robot cell KCONFIG_CONFIG (or gate_tier.sh's seed).
# Output: $BASELINE_ROOT/baseline-<sha>[-tier]/{results.tsv,reds.txt,logs/}; an existing results.tsv is reused.
# BASELINE_ROOT defaults to the parent of tools/lib/out_dir.py's per-checkout roots.
set -u
export CARGO_NET_OFFLINE=true
self="$(cd "$(dirname "$0")" && pwd)/$(basename "$0")" || exit 2
repo="$(git rev-parse --show-toplevel)" || exit 2
cd "$repo" || exit 2
. tools/lib/kconfiglib.sh
usage() { sed -n 7,9p "$self" | sed 's/^# *//'; exit 2; }
rev=main other="" cell=gate
while [ $# -gt 0 ]; do
    case "$1" in
        --diff) [ $# -ge 2 ] || usage; other="$2"; shift 2 ;;
        --cell) case "${2:-}" in gate|tier) cell="$2"; shift 2 ;; *) usage ;; esac ;;
        -h|--help) usage ;;
        -*) usage ;;
        *) rev="$1"; shift ;;
    esac
done
root="${BASELINE_ROOT:-$(python3 -c 'import os,sys; sys.path.insert(0, "tools/lib"); import out_dir; print(os.path.realpath(os.path.dirname(out_dir.default_root())))')}" || exit 2
mkdir -p "$root" || exit 2
keys="$(cd "$(git rev-parse --git-common-dir)/.." && pwd)/tools/keys"

run_baseline() { # <sha> <dir>; the cell is --cell's
    local sha="$1" dir="$2" tree="$root/baseline-tree" work="$root/baseline-out" lock="$root/baseline.lock"
    local free kc defc extra s feats tag rc tgt skc fl done
    free="$(df -k "$root" | awk 'NR == 2 { print int($4 / 1048576) }')"
    [ "${free:-0}" -ge 25 ] || { echo "baseline: ${free:-?} GB free under $root, 25 needed" >&2; return 1; }
    mkdir "$lock" 2>/dev/null || { echo "baseline: another run holds $lock" >&2; return 1; }
    done="cd '$repo'; git worktree remove --force '$tree' 2>/dev/null; rmdir '$lock'; trap - RETURN INT TERM"
    trap "$done" RETURN
    trap "$done; exit 130" INT TERM
    git worktree remove --force "$tree" 2>/dev/null
    git worktree add -q --detach "$tree" "$sha" || return 1
    rm -rf "${dir:?}.tmp"
    mkdir -p "$tree/tools/keys" "$work/build" "$dir.tmp/logs" || return 1
    cp "$keys"/test_*.bin "$tree/tools/keys/" || return 1
    cd "$tree" || return 1
    export AZOS_OUT="$work" TOPOLOGY_PUBKEY_PATH="$tree/tools/keys/test_pub.bin"
    kc="$work/build/baseline-$cell.config"
    if [ "$cell" = gate ]; then
        # ci_check.sh gate_config of the robot cell, with REV's own GATE_KCONFIG_EXTRA.
        defc="$(for v in GATE_LX_ROBOT_DEFC_RV GATE_ROBOT_DEFC_RV; do sed -n "s/^$v=//p" tools/gate/ci_check.sh; done | sed -n 1p)"
        extra="$(sed -n '/^GATE_KCONFIG_EXTRA="/,/"$/p' tools/gate/ci_check.sh)"
        [ -n "$extra" ] || { echo "baseline: no GATE_KCONFIG_EXTRA in $sha's ci_check.sh" >&2; return 1; }
        local REPO_ROOT="$tree" GATE_KCONFIG_EXTRA=""
        eval "$extra" || return 1
        { cat "config/defconfigs/$defc.config" && echo "$GATE_KCONFIG_EXTRA"; } >"$kc.new" || return 1
    else
        defc="$(sed -n 's|^ *seed_config config/defconfigs/\(.*\)\.config "$KCONFIG_CONFIG".*|\1|p' tools/gate/gate_tier.sh)"
        cat "config/defconfigs/$defc.config" >"$kc.new" || return 1
    fi
    KCONFIG_CONFIG="$kc.new" python3 -m olddefconfig >/dev/null 2>&1 && rm -f "${kc:?}.new.old" \
        || { echo "baseline: olddefconfig failed on $defc" >&2; return 1; }
    [ "$cell" != gate ] || grep -q '^CONFIG_USE_ROBOT=y$' "$kc.new" \
        || { echo "baseline: $sha's robot cell ($defc + GATE_KCONFIG_EXTRA) does not set CONFIG_USE_ROBOT=y" >&2; return 1; }
    cmp -s "$kc.new" "$kc" && rm -f "${kc:?}.new" || mv -f "$kc.new" "$kc"
    PYTHONPATH="$repo/tools/lib" python3 - "$tree" >"$dir.tmp/suites.tsv" <<'PY' || return 1
import re, subprocess, sys
import azos_tools
tree = sys.argv[1]
ls = subprocess.run(["git", "-C", tree, "ls-files", "tests/host/*/Cargo.toml"], capture_output=True, text=True, check=True)
rows = [(p.split("/")[2], "-") for p in sorted(ls.stdout.split()) if p.count("/") == 3]
src = azos_tools.gate_text(tree).replace("\\\n", " ")
rows += re.findall(r'^\s*test_host_features\s+"[^"]*"\s+"\$\{REPO_ROOT\}/tests/host/([\w-]+)"\s+"([^"]+)"', src, re.M)
rows += re.findall(r'^\s*host_job host_features_row\s+"[^"]*"\s+([\w-]+)\s+(\S+)\s*$', src, re.M)
for r in dict.fromkeys(rows):
    print("\t".join(r))
PY
    for p in micro-config "host-image-table PROGRAMS_CHECK=0" lx-modules "az MOD=ina219"; do
        make $p </dev/null >"$dir.tmp/logs/prereq-${p%% *}.log" 2>&1 || echo "prereq make $p failed" >>"$dir.tmp/prereq-failed"
    done
    while IFS="$(printf '\t')" read -r s feats; do
        tag="$s"; [ "$feats" = - ] || tag="$s+${feats//,/+}"
        echo "baseline: $tag" >&2
        tgt="$work/tgt/tests/host/shared" skc="$kc" fl="" rc=0
        [ "$feats" = - ] || fl="--features $feats"
        [ "$s" = micro-tests ] && { tgt="$work/tgt/tests/host/micro-tests"; skc="$work/build/micro.config"; }
        (cd "tests/host/$s" && env CARGO_TARGET_DIR="$tgt" KCONFIG_CONFIG="$skc" \
            python3 "$tree/tools/gate/step_timeout.py" --name "host-$s" -- \
            cargo test --release --no-fail-fast $fl \
            </dev/null >"$dir.tmp/logs/$tag.log" 2>&1) || rc=$?
        echo "baseline-rc=$rc" >>"$dir.tmp/logs/$tag.log"
    done <"$dir.tmp/suites.tsv"
    python3 - "$dir.tmp" <<'PY' || return 1
import os, re, sys
d = sys.argv[1]
# cargo's Running lines (stderr) and libtest's output (stdout) reach the log unordered: pair them by index.
RUN = re.compile(r"^\s*(?:Running (?:unittests )?(\S+) \(|Doc-tests )")
COUNT = re.compile(r"^running (\d+) tests?$")
DONE = re.compile(r"^test (.+?) \.\.\. (ok|FAILED|ignored)")
STATUS = {"ok": "pass", "FAILED": "fail", "ignored": "ignored"}
out = ["suite\tfeatures\ttest\tstatus"]
for line in open(os.path.join(d, "suites.tsv")):
    suite, feats = line.rstrip("\n").split("\t")
    tag = suite if feats == "-" else suite + "+" + feats.replace(",", "+")
    log = [l.rstrip("\n") for l in open(os.path.join(d, "logs", tag + ".log"), errors="replace")]
    names = []
    for l in log:
        m = RUN.match(l)
        if m:
            stem = os.path.splitext(os.path.basename(m.group(1)))[0] if m.group(1) else "doc"
            names.append("" if stem == "lib" else stem + ":")
    rows, blocks, rc, open_block = [], 0, 0, None
    def close():
        if open_block and open_block[2] < open_block[1]:
            rows.append((open_block[0] + "(aborted)", "fail"))
    for l in log:
        m = COUNT.match(l)
        if m:
            close()
            open_block = [names[blocks] if blocks < len(names) else "bin%d:" % blocks, int(m.group(1)), 0]
            blocks += 1
        elif DONE.match(l):
            name, st = DONE.match(l).groups()
            prefix = open_block[0] if open_block else ""
            rows.append((prefix + name, STATUS[st]))
            if open_block:
                open_block[2] += 1
        elif l.startswith("test result:"):
            open_block = None
        elif l.startswith("GATE TIMEOUT"):
            rows.append(("(timeout)", "fail"))
        elif re.match(r"^warning: .* generated \d+ warnings?", l) and ("(warnings)", "fail") not in rows:
            rows.append(("(warnings)", "fail"))
        elif l.startswith("baseline-rc="):
            rc = int(l.split("=")[1])
    close()
    if blocks == 0 and rc != 0:
        rows.append(("-", "did-not-build"))
    elif rc != 0 and not any(st == "fail" for _, st in rows):
        rows.append(("(exit %d)" % rc, "fail"))
    out += ["\t".join((suite, feats, t, st)) for t, st in rows]
open(os.path.join(d, "results.tsv.new"), "w").write("\n".join(out) + "\n")
PY
    {
        printf 'baseline %s, cell %s, KCONFIG_CONFIG from %s\n' "$sha" "$cell" "$defc"
        [ -f "$dir.tmp/prereq-failed" ] && cat "$dir.tmp/prereq-failed"
        awk -F'\t' 'NR > 1 { n[$4]++ } END { printf "pass %d  fail %d  ignored %d  did-not-build %d\n", n["pass"], n["fail"], n["ignored"], n["did-not-build"] }' "$dir.tmp/results.tsv.new"
        awk -F'\t' 'NR > 1 && ($4 == "fail" || $4 == "did-not-build") { print $1 }' "$dir.tmp/results.tsv.new" | sort -u | while read -r s; do
            printf '%s\t%s\n' "$(python3 tools/lint/maintainers_lint.py --owner "tests/host/$s/Cargo.toml")" "$s"
        done | sort | while IFS="$(printf '\t')" read -r area s; do
            echo "[$area] $s"
            awk -F'\t' -v s="$s" '$1 == s && ($4 == "fail" || $4 == "did-not-build") { printf "  %s  %s  %s\n", ($2 == "-" ? "default" : $2), $3, $4 }' "$dir.tmp/results.tsv.new"
        done
    } >"$dir.tmp/reds.txt"
    cd "$repo" || return 1
    mv "$dir.tmp/results.tsv.new" "$dir.tmp/results.tsv" && rm -rf "${dir:?}" && mv "$dir.tmp" "$dir"
}

baseline() { # <rev>: the baseline directory of rev, made if missing
    local sha dir
    sha="$(git rev-parse --short=9 "$1^{commit}")" || return 2
    dir="$root/baseline-$sha"; [ "$cell" = gate ] || dir="$dir-$cell"
    [ -f "$dir/results.tsv" ] || run_baseline "$sha" "$dir" >&2 || { echo "baseline of $sha failed" >&2; return 1; }
    echo "$dir"
}

base="$(baseline "$rev")" || exit 1
if [ -z "$other" ]; then
    echo "$base/reds.txt"
    exit 0
fi
reds() { awk -F'\t' 'NR > 1 && ($4 == "fail" || $4 == "did-not-build") { print $1 "\t" $2 "\t" $3 "\t" $4 }' "$1/results.tsv" | sort; }
# Read before OTHER's code runs: it could rewrite REV's cached results.
base_reds="$(reds "$base")" || exit 1
cmp_dir="$(baseline "$other")" || exit 1
new="$(comm -13 <(printf '%s\n' "$base_reds") <(reds "$cmp_dir") | grep -v '^$')"
gone="$(comm -23 <(printf '%s\n' "$base_reds") <(reds "$cmp_dir") | grep -v '^$')"
echo "new reds in ${cmp_dir##*/baseline-} against ${base##*/baseline-}:"; printf '%s\n' "${new:-  none}"
echo "gone:"; printf '%s\n' "${gone:-  none}"
[ -z "$new" ]
