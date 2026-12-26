# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# shellcheck shell=bash disable=SC2034,SC2317
# What the gate's row functions see when tools/gate/kernel_variants.py reads their kernel builds: every external
# command succeeds and says nothing, every file test holds, and a kernel build writes one record and succeeds.
# PATH is empty and every directory a row writes to is inside $T, so nothing starts and nothing else is touched.
PATH=/nonexistent
hash -r
CARGO=cargo REPO_ROOT="$T" CI_LOG_DIR="$T" CI_LOG_ABS="$T" ROW_DIR="$T" AZOS_OUT="$T" TMPDIR="$T" PAR_JOB=row CI_TIER=full HYP_MON_ROWS=1
PRIMARY_DIR="$T" AARCH64_DIR="$T"

# record <isa> <selection> <configuration file>: one line for each kernel the row asks for: the line of the call, ISA,
# selection, what the configuration was copied from (`base`, below) and the Kconfig lines the row wrote into it.
record() {
    local from="" own="" line at=1
    while case "${FUNCNAME[at + 1]:-}" in logged | env | "") builtin [ "$at" -lt $((${#FUNCNAME[@]} - 1)) ] ;; *) builtin false ;; esac; do at=$((at + 1)); done
    if builtin [ -n "$3" ] && builtin [ -f "$3" ]; then
        while IFS= read -r line; do
            case "$line" in
            "# base "*) from="${line#\# base }"; own="" ;;
            CONFIG_*=?*) own="$own $line" ;;
            "# CONFIG_"*" is not set") line="${line#\# }"; own="$own ${line%% *}=n" ;;
            esac
        done <"$3"
    fi
    builtin printf '%s\t%s\t%s\t%s\t%s\n' "${BASH_LINENO[at]}" "$1" "$2" "$from" "$own" >&9
}
kbuild() { record riscv64 "$1" "${KCONFIG_CONFIG:-}"; }
a64_kbuild() { record aarch64 "$1" "${AARCH64_CONFIG:-}"; }
a64_kbuild_out() { record aarch64 "$1" "${AARCH64_CONFIG:-}"; }
x86_kbuild() {
    local w def=""
    for w in ${X86_KBUILD_ARGS:-}; do case "$w" in X86_64_DEFCONFIG=*) def="${w#*=}" ;; esac; done
    record x86_64 "$1" "$def"
}
cargo() {
    local verb="$1" isa=riscv64 sel="" pkg=azos_kernel; shift
    case "$verb" in build | check) ;; *) return 0 ;; esac
    while builtin [ $# -gt 0 ]; do
        case "$1" in
        --select) sel="$2"; shift ;;
        --target) case "$2" in aarch64* | *aarch64-unknown*) isa=aarch64 ;; x86_64*) isa=x86_64 ;; esac; shift ;;
        -p) pkg="$2"; shift ;;
        --manifest-path) pkg=other; shift ;;
        esac
        shift
    done
    if builtin [ "$pkg" = azos_kernel ]; then record "$isa" "$sel" "${KCONFIG_CONFIG:-}"; fi
}
make() {
    local w kernel="" isa=riscv64 sel="" def=""
    for w; do
        case "$w" in
        x86_64) kernel=1; isa=x86_64 ;;
        ARCH=*) isa="${w#*=}" ;;
        CHECK_SELECT=?*) kernel=1; sel="${w#*=}" ;;
        X86_64_SELECT=*) sel="${w#*=}" ;;
        X86_64_DEFCONFIG=*) def="${w#*=}" ;;
        esac
    done
    if builtin [ -n "$kernel" ]; then record "$isa" "$sel" "$def"; fi
}
env() {
    while builtin [ $# -gt 0 ]; do
        case "$1" in
        -u) shift ;;
        -*) ;;
        *=*) local "$1" ;;
        *) break ;;
        esac
        shift
    done
    "$@"
}
logged() { "$@"; }
printf() { builtin printf "$@"; }
python3() { case "$*" in *gen_defconfigs.py*--print*) builtin printf '# base preset:%s\n' "${!#}" ;; esac; }

# Files: a row writes its configuration with echo and printf, then copies it.
[() {
    local no=""
    if builtin [ "$1" = "!" ]; then no=1; shift; fi
    case "$1" in
    -[efsrxdL]) builtin [ -z "$no" ]; return ;;
    esac
    if builtin [ -n "$no" ]; then builtin [ ! "$@"; else builtin [ "$@"; fi
}
cat() { local f; for f; do case "$f" in "$T"/*) if builtin [ -f "$f" ]; then builtin printf '%s\n' "$(<"$f")"; fi ;; esac; done; }
cp() { if builtin [ $# = 2 ] && builtin [ -f "$1" ]; then case "$2" in "$T"/*) cat "$1" >"$2" ;; esac; fi; }
mv() { cp "$@"; }
# A filter that drops lines keeps the ones the row wrote.
grep() { case "$1" in -v*) cat "${!#}" ;; esac; }
sed() { local l; case "$1" in -n*) return ;; esac; if builtin [ -f "${!#}" ]; then cat "${!#}"; else while IFS= read -r l; do builtin printf '%s\n' "$l"; done; fi; }
# `tr -c SET -`: how a row makes a file name of its label.
tr() { local l; while IFS= read -r l || builtin [ -n "$l" ]; do builtin printf '%s' "${l//[^A-Za-z0-9]/-}"; done; }
cmp() { builtin false; }
mktemp() { local d="$T/tmp.$RANDOM"; mkdir "$d"; builtin printf '%s\n' "$d"; }
mkdir() { local d; for d; do case "$d" in "$T"/*) /bin/mkdir -p "$d" ;; esac; done; }
for v in $(compgen -A variable); do case "$v" in *_DIR) mkdir "${!v}" ;; esac; done
mkdir "$T/build/aarch64" "$T/build/x86_64" "$T/target"
# The configurations a row starts from, each holding its name: the gate's cells here, the defconfigs beside it.
base() { mkdir "${1%/*}"; builtin printf '# base cell:%s\n' "$2" >"$1"; }
for v in "" ROBOT_ LX_ LX_ROBOT_; do
    for k in "PRIMARY RV" "AARCH64 A64"; do w="$v${k% *}_CONFIG" d="GATE_$v""DEFC_${k#* }"; if builtin [ -n "${!w:-}" ]; then base "${!w}" "${!d}"; fi; done
    d="GATE_$v""DEFC_X86"; base "${GATE_CELLS:-$T}/${!d:-}.config" "${!d:-}"
done
KCONFIG_CONFIG="${PRIMARY_CONFIG:-}"
# What a row asks of the host before it builds: the tool is there, the device tree names some memory.
command() { if builtin [ "$1" = -v ]; then return 0; fi; "$@"; }
fdtget() { builtin printf '0 1048576\n'; }

# Time: a poll loop of a boot that never starts ends after a few turns.
naps=0
sleep() { naps=$((naps + 1)); if builtin [ "$naps" -gt 40 ]; then exit 0; fi; }
kill() { return 1; }
wait() { :; }
ok() { :; }
bad() { :; }
skip_row() { :; }
companion_peer_required() { :; }
ci_tier_skips() { return 1; }
# row_builds <key number> <function> <argument>...: its records, each after a line that names the row. The rows are
# shared out among $SHARES shells, this one $SHARE.
row_builds() {
    builtin [ $(($1 % SHARES)) = "$SHARE" ] || return 0
    builtin printf '= %s\n' "$1" >&9; shift
    ( "$@" ) >/dev/null 2>&1 </dev/null
}
