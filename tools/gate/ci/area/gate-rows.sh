# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# Function definitions only: gen_driver.py puts each where the driver has its `#@fn` line.

# host_cargo <var> <dir> <cargo args...>: run cargo in <dir> in a process
# group of its own (`gate_pgroup_run`); its output into the variable <var>,
# its exit status returned.
host_cargo() {
    local __var="$1" __dir="$2" __f __rc
    shift 2
    # The host suites read the robot cell's constants, as before the gate's
    # kernels moved to the generic image, with the Linux personality: the suites of
    # the personality and of the topology rows it adds read its constants. A suite
    # given its own KCONFIG_CONFIG (micro-tests) keeps it.
    [ "${KCONFIG_CONFIG:-}" = "$PRIMARY_CONFIG" ] && local -x KCONFIG_CONFIG="$LX_ROBOT_PRIMARY_CONFIG"
    __f="$(mktemp "${GATE_PGROUP_DIR}/../host-cargo.XXXXXX")" || return 1
    gate_pgroup_run "$__f" "$__dir" "$CARGO" "$@"
    __rc=$?
    printf -v "$__var" '%s' "$(cat "$__f")"
    rm -f "$__f"
    return "$__rc"
}

# host_group_cargo <var> <group> <dir> <test filters...>: `cargo test --release -- <filters>` for the rows of one
# group of options (the caller's KCONFIG_CONFIG and CARGO_TARGET_DIR), without a cargo start per row: the first row
# of the group in this run builds the test binaries once (`--no-run`), every row then runs them with its own
# filters. A build that failed gives every row of the group its output and status. Doc tests are not run.
host_group_cargo() {
    local __var="$1" __g="$2" __d="$PAR_DIR/host-groups/$2" __dir="$3" __f __b __rc=0 __out="" __bins __t=0
    shift 3
    mkdir -p "$PAR_DIR/host-groups"
    if mkdir "$__d" 2>/dev/null; then
        host_cargo __out "$__dir" test --release --no-run
        __rc=$?
        printf '%s\n' "$__out" >"$__d/build.log"
        printf '%s\n' "$__out" | sed -n 's/^ *Executable .*(\(.*\))$/\1/p' >"$__d/bins"
        [ "$__rc" != 0 ] || [ -s "$__d/bins" ] || { echo "host_group_cargo: no test binary in cargo's output" >>"$__d/build.log"; __rc=1; }
        echo "$__rc" >"$__d/rc.new" && mv "$__d/rc.new" "$__d/rc"
    fi
    while [ ! -f "$__d/rc" ]; do
        [ "$__t" -lt "${HOST_GROUP_WAIT:-7200}" ] || { printf -v "$__var" '%s' "host_group_cargo: the $__g build never ended"; return 1; }
        sleep 1; __t=$((__t + 1))
    done
    __rc="$(cat "$__d/rc")"
    if [ "$__rc" != 0 ]; then printf -v "$__var" '%s' "$(cat "$__d/build.log")"; return "$__rc"; fi
    __bins="$(cat "$__d/bins")"
    __f="$(mktemp "${GATE_PGROUP_DIR}/../host-group.XXXXXX")" || return 1
    while IFS= read -r __b; do
        case "$__b" in /*) ;; *) __b="$__dir/$__b" ;; esac
        gate_pgroup_run "$__f" "$__dir" "$__b" "$@" || __rc=$?
        __out="$__out$(cat "$__f")"$'\n'
    done <<<"$__bins"
    rm -f "$__f"
    printf -v "$__var" '%s' "$__out"
    return "$__rc"
}

# log_lines <console log> <ERE>: the lines that match, `^` and `$` at the ends of what the guest printed. The console ends
# a line with `\n\r`, so in the raw log every line starts with a carriage return and `^` meets no text.
log_lines() { LC_ALL=C tr -d '\r' <"$1" | LC_ALL=C qgrep -aE -- "$2"; }

# Run one host test crate.
#
# --release on purpose. `cargo test` defaults to the dev profile, which for
# this workspace is opt-level 1 and roughly 30x slower — enough that the
# wall-clock ceilings in regression-tests/src/host_microbench.rs (crc8 under
# 5 us, parse_packet under 5 us) fail on a machine that has no problem
# meeting them. The release profile keeps `overflow-checks = true`, so
# nothing is given up by running the tests optimised.
#
# The old body piped cargo into grep and tested GREP's status, which threw
# away cargo's exit code: a crate that died without printing a matching line
# was reported as a pass.
# Warnings are a failure HERE too, not only in the build matrix.
#
# The build loop above has always treated a warning as a failure; this function
# checked only for `test result: FAILED`. So the 35 host suites -- the majority
# of the code the gate compiles -- could carry warnings indefinitely, and four
# of them did, one since the crate was created. A warning gate that skips most
# of the tree is not a warning gate.
#
# `touch`ing the crate root first is not optional: rustc emits warnings only
# when it actually compiles, so on a warm cache a warning-carrying crate prints
# nothing and passes. That failure mode is silent and it is why this was worth
# writing down rather than just adding a grep.
#
# Cargo runs through `gate_pgroup_run` (tools/gate/gate_pgroup.sh), in a
# process group of its own that an interrupted gate kills whole.
# ci_debug_dump <name> <text>: with GATE_DEBUG_DIR set, keep a failed row's whole cargo output.
ci_debug_dump() { [ -n "${GATE_DEBUG_DIR:-}" ] && printf '%s\n' "$2" >"$GATE_DEBUG_DIR/$1.log"; return 0; }

# ktest_tap_failed <log>: the names of the log's `not ok` tests, sorted, one a line.
ktest_tap_failed() { sed -n 's/^not ok [0-9][0-9]* - \([A-Za-z0-9_]*\)\( #.*\)\{0,1\}$/\1/p' "$1" | grep . | sort; }

# ktest_tap_extras <log> <expected not-ok names>: what a passing `+` row let pass, the red tests its list does not
# name, said on one line whether there are any or none.
ktest_tap_extras() {
    local name extra=""
    for name in $(ktest_tap_failed "$1" | uniq); do
        case " $2 " in *" $name "*) ;; *) extra="$extra $name" ;; esac
    done
    echo "      red besides the + list:${extra:- none}"
}

# ktest_tap_why <log> <plan> <atleast: 1 or empty> <expected not-ok names>: why a ktest log whose plan is right fails,
# or nothing. With atleast, the names must fail and others may; the run is still checked whole: no bail-out
# but a named canary's panic, each test 1..plan reported once, and the summary line counting what failed.
ktest_tap_why() {
    local log="$1" plan="$2" atleast="$3" want got name k
    got="$(ktest_tap_failed "$log" | tr '\n' ' ')"
    want="$(printf '%s\n' $4 | grep . | sort | tr '\n' ' ')"
    if [ -n "$atleast" ]; then
        for name in $want; do
            case " $got " in *" $name "*) ;; *) echo "not ok: [${got% }], expected at least [${want% }]"; return ;; esac
        done
    elif [ "$got" != "$want" ]; then echo "not ok: [${got% }], expected [${want% }]"; return
    fi
    if grep -aq '^Bail out!' "$log"; then
        # Only a canary that panics may stop the run, and only in its test.
        for name in $want; do grep -aq "^Bail out! ktest: $name panicked" "$log" && return; done
        echo "the run bailed out: $(grep -a '^Bail out!' "$log")"; return
    fi
    k=1
    while [ "$k" -le "$plan" ]; do
        [ "$(grep -acE "^(not )?ok $k - " "$log")" = 1 ] || { echo "test $k reported $(grep -acE "^(not )?ok $k - " "$log") times"; return; }
        k=$((k + 1))
    done
    grep -aqE "^# ktest: $plan tests, $((plan - $(printf '%s\n' $got | grep -c .))) passed" "$log" || echo "no matching summary line"
}

# host_skips <cargo output>: the `HOST SKIP <test>: needs <lines>` lines of tests/host/host_skip.rs, one per test.
host_skips() { printf '%s\n' "$1" | grep -oE 'HOST SKIP [^ ]+: needs [^ ]+' | sort -u; }
# host_skips_unmet <cargo output> <CONFIG_X=val[+...]>: the skips of a row that sets those lines, less the tests that
# need one of its symbols at another value (the row with the other value runs them).
host_skips_unmet() {
    local line need one other
    host_skips "$1" | while IFS= read -r line; do
        other=""
        need="${line##*: needs }"
        for one in ${need//+/ }; do
            case "+$2+" in *"+${one}+"*) ;; *"+${one%%=*}="*) other=1 ;; esac
        done
        [ -n "$other" ] || printf '%s\n' "$line"
    done
}
# host_skips_told <cargo output>: a passing suite says how many tests returned early and what they need.
host_skips_told() {
    local s n
    s="$(host_skips "$1")"
    [ -n "$s" ] || return 0
    n=$(printf '%s\n' "$s" | grep -c .)
    echo "      $n tests did not run here (their option rows run them):"
    printf '%s\n' "$s" | sed -n '1,8s/^HOST SKIP /        /p'
}

# host_tool_skips <cargo output>: the `HOST SKIP <test>: lacks tool <tool>` lines of tests/host/host_tool.rs, one per test.
host_tool_skips() { printf '%s\n' "$1" | grep -oE 'HOST SKIP [^ ]+: lacks tool [^ ]+' | sort -u; }

# host_tool_told <label> <cargo output>: the row says which of its tests did not run for a missing host tool, and
# records each in CI_TOOL_SKIP_LOG (row, test, tool) for the summary (ci_tool_skips_report).
host_tool_told() {
    local s
    s="$(host_tool_skips "$2")"
    [ -n "$s" ] || return 0
    echo "      $(printf '%s\n' "$s" | grep -c .) tests did not run here, a host tool is missing:"
    printf '%s\n' "$s" | sed -n '1,8s/^HOST SKIP /        /p'
    [ -n "${CI_TOOL_SKIP_LOG:-}" ] || return 0
    printf '%s\n' "$s" | awk -v row="$1" '{ sub(/^HOST SKIP /, ""); i = index($0, ": lacks tool ")
        print row "\t" substr($0, 1, i - 1) "\t" substr($0, i + 13) }' >>"$CI_TOOL_SKIP_LOG"
}

# ci_tool_skips_report: the summary line of the host tests that did not run for a missing tool, by tool.
ci_tool_skips_report() {
    [ -s "${CI_TOOL_SKIP_LOG:-}" ] || return 0
    echo "Host tests not run, a tool missing: $(grep -c . "$CI_TOOL_SKIP_LOG") ($(cut -f3 "$CI_TOOL_SKIP_LOG" | sort | uniq -c \
        | awk '{ printf "%s%s %d", (NR > 1 ? ", " : ""), $2, $1 }'); rows: $CI_TOOL_SKIP_LOG)"
}

test_host() {
    local label="$1" crate="$2" out rc=0
    shift 2
    ci_tier_skips "$label" && return 0
    printf "  %-26s" "${label}..."
    touch "${crate}/src/lib.rs" 2>/dev/null || true
    # micro-tests read the micro kernel's Kconfig, not the gate's (build/micro.config).
    # A prefix assignment, never an `export` here: this function is called as
    # `KCONFIG_CONFIG=$FLEET_CONFIG test_host ...` (net-tests, fleet ring), and
    # under bash 3.2 an `export` of that variable inside the function keeps the
    # prefix's value for the rest of the gate -- every host row after it was
    # built with the fleet config (MAX_TASKS 4096: topology-tests overflowed
    # their test threads' stacks, and a canary row reported "got: none").
    if [ "${crate##*/}" = micro-tests ]; then
        KCONFIG_CONFIG="$AZOS_OUT/build/micro.config" host_cargo out "${crate}" test --release "$@" || rc=$?
    else
        host_cargo out "${crate}" test --release "$@" || rc=$?
    fi
    if [ "$rc" = 0 ] \
       && ! echo "$out" | qgrep -q "test result: FAILED" \
       && echo "$out" | qgrep -qE "test result: ok\. [1-9][0-9]* passed" \
       && ! echo "$out" | qgrep -qE "^warning: .*generated"; then
        ok
        host_skips_told "$out"
        host_tool_told "$label" "$out"
    else
        bad
        # Every failed test by name (libtest's `---- <name> stdout ----`
        # header: a panic in a thread the test spawned names '<unnamed>', and
        # -m4 below kept only the first few lines), then the panic messages.
        echo "$out" | sed -n 's/^---- \(.*\) stdout ----$/      failed test: \1/p'
        echo "$out" | grep -m6 -E "^GATE TIMEOUT|^error|^warning: [a-z]|test result: FAILED" \
            | sed 's/^/      /'
        echo "$out" | grep -m8 -A1 "panicked at" | grep -v '^--$' | sed 's/^/      /'
        ci_debug_dump "host-${label}" "$out"
    fi
}

# (h) The device timeout policy on a device whose timeout is real
# (azos_drv_api::recovery; Kconfig CHAOS injects it, crates/core/chaos): with
# `chaos=<point>:1:1` one command after boot init runs out of its budget
# (NVMe `nvme-completion-drop`: its completion is lost; virtio-net
# `virtio-net-tx-wedge`: the transmit ring wedges; xHCI `xhci-command-drop`:
# a command is never answered). The driver must reset the device once,
# record it (`[<TAG>] <device> timed out after N ms: device reset, back in
# service`), and the device must serve after the reset line (`served`: what
# the row knows only a working device prints). The command that timed out
# fails typed and is not retried, so the row never expects it to succeed.
# With `chaos=<point>:1` every command after boot init does: exactly one
# reset, then the next timeout latches the device dead (`timed out again
# ... latched dead`). Each mode is the other's canary: DEVICE_TIMEOUT_RESETS=0
# (latch at the first timeout) fails `once`, a reset forever fails `twice`,
# and a point that fires nowhere fails both.
# dev_reset_verdict <once|twice> <log> <tag> <device> <reset-line-bre> <served-ere>
dev_reset_verdict() {
    local mode="$1" log="$2" tag="$3" dev="$4" reset_re="$5" served_re="$6" resets lines
    resets=$(grep -ac "$reset_re" "$log" 2>/dev/null); resets=${resets:-0}
    lines="$(grep -aE "\[$tag\] $dev|CHAOS\]" "$log" | tr -d '\r' | sed -n '1,10p' | sed 's/^/        /')"
    if grep -aqE "!!! KERNEL PANIC !!!|AARCH64-TRAP\] unhandled|\[FATAL\]|EXCEPTION\]" "$log" 2>/dev/null; then
        bad; echo "      the kernel panicked or trapped:"
        grep -aE -m3 "PANIC|AARCH64-TRAP|FATAL|EXCEPTION" "$log" | tr -d '\r' | sed 's/^/        /'
        echo "      log kept: $log"; return
    fi
    if ! grep -aqF "[CHAOS] live: " "$log" 2>/dev/null; then
        bad; echo "      no injection point went live (a kernel without Kconfig CHAOS, or no chaos= on its command line)"
        echo "      log kept: $log"; return
    fi
    if [ "$mode" = once ]; then
        if [ "$resets" -ne 1 ] || grep -aqE "\[$tag\] $dev( timed out again|: the reset)" "$log"; then
            bad; echo "      one timeout must reset the device once and leave it alive ($resets reset(s)):"
            echo "$lines"; echo "      log kept: $log"; return
        fi
        if ! grep -aqE "\[$tag\] $dev timed out after [0-9]+ ms: device reset, back in service" "$log" \
            || ! sed -n "/$reset_re/,\$p" "$log" | grep -aqE "$served_re"; then
            bad; echo "      the reset left no record, or the device did not serve after it:"
            echo "$lines"; echo "      log kept: $log"; return
        fi
        ok; echo "      one timeout: the device was reset, recorded, and served after it"; rm -f "$log"; return
    fi
    if [ "$resets" -ne 1 ] \
        || ! sed -n "/$reset_re/,\$p" "$log" | grep -aqE "\[$tag\] $dev timed out again after [0-9]+ ms with its resets spent: latched dead"; then
        bad; echo "      a second timeout must latch the device after exactly one reset ($resets reset(s)):"
        echo "$lines"; echo "      log kept: $log"; return
    fi
    ok; echo "      one reset, then the next timeout latched the device dead and said so"; rm -f "$log"
}

# row_table_load <prefix> <keys>: a table of row keys read once, for lookups that start no process and never expand
# the whole list (bash 3.2 has no associative array): <prefix><n> holds the keys of n characters, one a line, each
# with a newline before and after it.
row_table_load() {
    local p="$1" k v vars="${1}VARS" nl=$'\n'
    for v in ${!vars:-}; do unset "$v"; done
    printf -v "$vars" '%s' ""
    while IFS= read -r k; do
        [ -n "$k" ] || continue
        v="$p${#k}"
        [ -n "${!v+set}" ] || printf -v "$vars" '%s %s' "${!vars}" "$v"
        printf -v "$v" '%s%s\n' "${!v:-$nl}" "$k"
    done <<<"$2"
}

row_table_has() { # row_table_has <prefix> <key>
    local bucket="$1${#2}"
    case "$2" in ''|*$'\n'*) return 1 ;; esac
    case "${!bucket:-}" in *$'\n'"$2"$'\n'*) return 0 ;; esac
    return 1
}

# fast_keeps <key>: is the key a line of the tier's list? Asked for each of the gate's rows (about 8000): the list is
# read once per tier (row_table_load); a list changed after that is reported by fast_unseen.
fast_keeps() {
    [ "${FAST_KEEPS_TIER:-}" = "$CI_TIER" ] || fast_keeps_load
    row_table_has FAST_KEEPS_L "$1"
}

fast_keeps_list() { if [ "$CI_TIER" = rows ]; then printf '%s' "${CI_ROWS:-}"; else printf '%s' "${FAST_ROWS:-}"; fi; }

fast_keeps_load() {
    FAST_KEEPS_FROM="$(fast_keeps_list)"
    row_table_load FAST_KEEPS_L "$FAST_KEEPS_FROM"
    FAST_KEEPS_TIER="$CI_TIER"
}

# ci_tier_skips <key>: under CI_TIER=rows, an unlisted build/host row prints
# its skip line and the caller returns; elsewhere it never skips.
ci_tier_skips() {
    [ "${CI_TIER:-full}" = rows ] || return 1
    PAR_SEEN+="${1}
"
    fast_keeps "$1" && return 1
    SKIP=$((SKIP + 1))
    builtin printf "  %-26s%s\n" "${1}..." "skipped (CI_TIER=rows)"
    return 0
}

# companion_peer_required: a row that boots against a companion peer needs the companion
# repo's crypto (tools/lib/companion_dir.sh). Absent, it prints its skip line and
# the caller returns; nothing else about the gate depends on that repo.
companion_peer_required() {
    [ "$COMPANION_STATE" = found ] && return 0
    SKIP=$((SKIP + 1))
    builtin printf "  %-26s%s\n" "${PAR_KEY}..." "skipped ($(companion_skip_reason))"
    return 1
}

fast_unseen() { # FAST_ROWS keys no `par` call used: a renamed row the list missed
    local list
    list="$(fast_keeps_list)"
    if [ "${FAST_KEEPS_TIER:-}" = "$CI_TIER" ] && [ "$list" != "$FAST_KEEPS_FROM" ]; then
        echo "(the $CI_TIER list changed after fast_keeps read it: which rows ran is not the list's)"
    fi
    awk 'NR == FNR { seen[$0] = 1; next } $0 != "" && !($0 in seen)' <(printf '%s\n' "$PAR_SEEN") - <<<"$list"
}

# ── CI_TIER=rows: rows outside `par`, and kernels built only when read ──────
#
# ci_wants <key>...: does this run keep any of these rows? Always, outside
# CI_TIER=rows. For the setup a group of rows shares (disks, a kernel), so a
# run that keeps none of them does not make it.
ci_wants() {
    [ "${CI_TIER:-full}" = rows ] || return 0
    local k
    for k; do fast_keeps "$k" && return 0; done
    return 1
}

# ci_isa_wanted <isa regex>: does a kept row run on one of these ISAs
# (gate_rows.py --isa: rv, arm, x86, host or any)? Always, outside CI_TIER=rows.
ci_isa_wanted() {
    [ "${CI_TIER:-full}" = rows ] || return 0
    printf '%s\n' "${CI_ROWS_ISA:-}" | qgrep -qE "^($1)	"
}

# ci_table_wanted rv|arm|x86: does a kept row need this ISA's image table
# (gate_rows.py --tables)? Always, outside CI_TIER=rows.
ci_table_wanted() {
    [ "${CI_TIER:-full}" = rows ] || return 0
    case " ${CI_ROWS_TABLES:-} " in *" $1 "*) return 0 ;; esac
    return 1
}

ci_key_isa() { # ci_key_isa <key>: CI_KEY_ISA, the key's ISA in CI_ROWS_ISA (read once), or empty
    local isa
    CI_KEY_ISA=""
    case "$1" in *$'\t'*) return 0 ;; esac
    [ "${CI_KEY_ISA_READ:-}" = 1 ] || ci_key_isa_load
    for isa in $CI_KEY_ISAS; do
        if row_table_has "CI_KEY_ISA_${isa}_L" "$1"; then CI_KEY_ISA="$isa"; return 0; fi
    done
}

# ci_key_isa_load: one key table per ISA of CI_ROWS_ISA (`isa<TAB>key` lines), in the order the ISAs first appear.
# An ISA that is not a plain word gets no table: its keys get no ISA, and par then flushes both kernels for them.
ci_key_isa_load() {
    local isa
    CI_KEY_ISAS=""
    for isa in $(cut -f1 <<<"${CI_ROWS_ISA:-}" | awk '!seen[$0]++'); do
        case "$isa" in *[!a-z0-9_]*) continue ;; esac
        CI_KEY_ISAS="$CI_KEY_ISAS $isa"
        row_table_load "CI_KEY_ISA_${isa}_L" "$(awk -F'\t' -v i="$isa" '$1 == i && NF == 2 { print $2 }' <<<"$CI_ROWS_ISA")"
    done
    CI_KEY_ISA_READ=1
}

# ci_has_line <list> <key>: is the key a line of the list?
ci_has_line() { case $'\n'"$1"$'\n' in *$'\n'"$2"$'\n'*) return 0 ;; esac; return 1; }

ci_table_dropped() { # ci_table_dropped <table>: not made by this rows run
    if ci_fast; then return 0; fi
    rm -f "${1:?}"
    echo "Seccomp image table $1: not made, no listed row needs it (removed: a build that reads it fails)"
}

ci_wants_re() { # ci_wants_re <ERE>: does this run keep a row whose key matches?
    [ "${CI_TIER:-full}" = rows ] || return 0
    printf '%s\n' "$CI_ROWS" | qgrep -qE -- "$1"
}

# ci_skip_rows <key>...: print each one's skip line (none is kept).
ci_skip_rows() { local k; for k; do ci_tier_skips "$k"; done; return 0; }

# ci_row <key> <command> [args...]: a row the gate runs outside `par` and
# `build` (a lint, a disassembly, a build canary, an image check). Under
# CI_TIER=rows an unlisted one prints its skip line instead; elsewhere, and
# when kept, it runs as before. The inline form, for a row written in place:
#   if ci_row_begin <key>; then ...; fi; ci_row_end
ci_row() {
    local key="$1"; shift
    ci_tier_skips "$key" && return 0
    ci_row_open; "$@"; ci_row_end
}

ci_row_begin() { ci_tier_skips "$1" && return 1; ci_row_open; return 0; }

ci_row_open() {
    ci_kflush
    [ -n "${CI_IN_ROW:-}" ] && return 0
    CI_IN_ROW=1; CI_ROW_OPENED=1
}

ci_row_end() { if [ "${CI_ROW_OPENED:-0}" = 1 ]; then CI_IN_ROW=""; CI_ROW_OPENED=0; fi; return 0; }

# par_row [-s] <row-function> <label> [args...]: `par` keyed by the row's label.
par_row() {
    local mode=""
    case "$1" in -s|-w) mode="$1"; shift ;; esac
    par $mode "$2" "$@"
}

# host_job <command> [args...]: a host-only row (a host suite, a fuzz target)
# as a job; kept in every tier. Its key is the row's label, its second word.
host_job() {
    local key="$2"
    par -a -h "$key" host_job_run "$@"
}

# A QEMU whose amd-iommu lists no `dma-remap` property cannot remap DMA: the row that asks for it is a
# recorded skip (0). A QEMU that lists no amd-iommu at all is no skip: the row runs, and fails.
amd_vi_missing() { # amd_vi_missing <label> <the row's QEMU IOMMU device, or "">
    local props
    case "$2" in amd-iommu*dma-remap=on*) ;; *) return 1 ;; esac
    props="$(qemu-system-x86_64 -device amd-iommu,help 2>/dev/null)"
    case "$props" in *dma-remap=*) return 1 ;; *"amd-iommu options"*) ;; *) return 1 ;; esac
    skip_row "$1..."
    printf "  %-26s%s\n" "$1..." "SKIP (this QEMU's amd-iommu has no dma-remap property)"
}

# PCID and INVPCID exist under KVM only: a row that needs them is a recorded skip (0) on any other host.
kvm_missing() { # kvm_missing <label>
    [ "$AZOS_KVM_OK" = 1 ] && return 1
    skip_row "$1..."
    printf "  %-26s%s\n" "$1..." "SKIP (needs KVM: QEMU's emulation has no PCID)"
}

# A QEMU monitor of this run alone: its socket is in a directory made for it, short enough for a
# socket path (103 bytes). QEMU gets QEMU_MON_ARGS; after it ended, `rm -rf "${QEMU_MON_DIR:?}"`.
qemu_mon_open() {
    QEMU_MON_DIR="$(mktemp -d "${TMPDIR:-/tmp}/azmon.XXXXXX")" || return 1
    QEMU_MON_ARGS=(-qmp "unix:$QEMU_MON_DIR/qmp,server=on,wait=off")
}

first_user_answers() { # first_user_answers <wait fn> <type fn> <device code>: after the secure-attention key
    "$1" 'device code: ' 30 && "$2" "$3" && "$1" 'new user: ' 30 && "$2" gate \
        && "$1" 'passphrase: ' 30 && "$2" 'the gate row' && "$1" 'passphrase again: ' 30 && "$2" 'the gate row'
}

user_login_answers() { # user_login_answers <wait fn> <type fn>: the user first_user_answers made, at a later boot
    "$1" 'login: ' 30 && "$2" gate && "$1" 'passphrase: ' 30 && "$2" 'the gate row'
}

# preset_gated <preset> <riscv64|aarch64|x86_64>: 0 when the gate boots this preset (green in
# tools/gate/preset_boot_green.tsv, or PRESET_BOOT_ALL=1); otherwise the row is skipped, or red when the
# menu refuses the pair.
preset_gated() {
    local status
    if ! status="$(python3 "$REPO_ROOT/tools/build/defconfig_menu.py" --status "$1" "$2" 2>&1)"; then
        bad; echo "      $status"; return 1
    fi
    { [ "$status" = green ] || [ "${PRESET_BOOT_ALL:-0}" = 1 ]; } && return 0
    skip_row; echo "skipped (experimental in tools/gate/preset_boot_green.tsv; PRESET_BOOT_ALL=1 runs it)"; return 1
}

# preset_cell_config <preset> <isa> <config> <make log>: the preset's configuration as `make defconfig
# ARCH= PRESET=` expands it; PRESET_WHY says why not. A desktop, a laptop, a server or an ia machine is the native
# shell without the Linux personality.
preset_cell_config() {
    local preset="$1" isa="$2" cfg="$3" mlog="$4"
    PRESET_WHY=""
    mkdir -p "$AZOS_OUT/build"
    if ! env AZOS_OUT="$AZOS_OUT" KCONFIG_CONFIG="$cfg" make -C "$REPO_ROOT" defconfig ARCH="$isa" PRESET="$preset" \
         </dev/null >"$mlog" 2>&1; then
        PRESET_WHY="make defconfig ARCH=$isa PRESET=$preset failed: $(grep -a -m3 -iE 'error|refus' "$mlog" | tr '\n' ' ')(log kept: $mlog)"
        return 1
    fi
    grep -qx "CONFIG_PRESET_$(printf '%s' "$preset" | tr a-z A-Z)=y" "$cfg" \
        || { PRESET_WHY="the expanded config does not select the preset $preset"; return 1; }
    # A development image that asks for the release's TPM approval gets the TEST key, which its build signs with.
    if grep -qx 'CONFIG_BUILD_TYPE_DEV=y' "$cfg" && grep -qx 'CONFIG_KEYSTORE_TPM_POLICY_KEY=""' "$cfg"; then
        local key
        key="$(python3 tools/sign/tpm_approval.py pubkey --test)" && [ ${#key} = 128 ] \
            && sed "s/^CONFIG_KEYSTORE_TPM_POLICY_KEY=\"\"\$/CONFIG_KEYSTORE_TPM_POLICY_KEY=\"$key\"/" "$cfg" >"$cfg.key" \
            && mv "$cfg.key" "$cfg" || { PRESET_WHY="no TEST key for the TPM approval"; return 1; }
    fi
    # USH_PRESET_SET=<CONFIG_X=n>: one option turned off by hand on the preset.
    if [ -n "${USH_PRESET_SET:-}" ]; then
        echo "$USH_PRESET_SET" >>"$cfg"
        (cd "$REPO_ROOT" && KCONFIG_CONFIG="$cfg" python3 -m olddefconfig >/dev/null 2>&1) && ! grep -q "^${USH_PRESET_SET%%=*}=" "$cfg" \
            || { PRESET_WHY="$USH_PRESET_SET did not survive in $cfg"; return 1; }
    fi
    case "$preset" in
        desktop|server|ia|laptop)
            if ! grep -qx 'CONFIG_USERLAND_NATIVE=y' "$cfg" || ! grep -qx 'CONFIG_CONSOLE_PROGRAM_SH=y' "$cfg" ||
               grep -qx 'CONFIG_PERSONALITY_LINUX=y' "$cfg"; then
                PRESET_WHY="$preset must select the native shell without the Linux personality"; return 1
            fi ;;
    esac
}

# preset_cell_build <preset> <isa> <config> <make log>: that configuration, and `make build` of it.
preset_cell_build() {
    preset_cell_config "$@" || return 1
    env AZOS_OUT="$AZOS_OUT" KCONFIG_CONFIG="$3" make -C "$REPO_ROOT" build </dev/null >"$4" 2>&1 && return 0
    PRESET_WHY="make build failed: $(grep -a -m5 -E '^error|error\[|\*\*\*' "$4" | tr '\n' ' ')(log kept: $4)"
    return 1
}

# release_two_boots <label> <preset> <rv|arm|x86> <PASS|FAIL> <kept|fresh> <script 1> <marker 1> <script 2> <marker>...
# The preset's own machine (`ushell_row`, USH_PRESET) boots twice, two verdicts. `<label>, boot 1` runs
# script 1 on a fresh copy of the preset's volume and must print marker 1. `<label>` runs script 2 on the
# volume boot 1 left (kept) or on a fresh copy (fresh: a canary's, what boot 1 wrote is not there), and is
# judged on the expectation and the markers given.
release_two_boots() {
    local label="$1" preset="$2" isa="$3" expect="$4" disk="$5" s1="$6" m1="$7" s2="$8" img
    shift 8
    img="$CI_LOG_DIR/release-$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-').img"
    rm -f "$img"
    USH_PRESET="$preset" USH_IMG="$img" ushell_row "$label, boot 1" "$isa" - PASS "$s1" 300 "$m1"
    [ "$disk" = kept ] || rm -f "$img"
    USH_PRESET="$preset" USH_IMG="$img" ushell_row "$label" "$isa" - "$expect" "$s2" 300 "$@"
    rm -f "$img"
}

qemu_mon() { # qemu_mon <qemu_monitor.py's arguments after the socket>
    python3 tools/gate/qemu_monitor.py "$QEMU_MON_DIR/qmp" "$@"
}

# Two NICs and one driver: the second function's driver gives up, and it must
# end blocked while the first translates. The canary leaves it as the boot
# placed it, in pass-through.
iommu_bail_verdict() { # iommu_bail_verdict <log> <flavour> <PASS|CANARY> <trap ERE>
    local log="$1" flavour="$2" expect="$3" why=""
    if grep -aqE "$4" "$log" 2>/dev/null; then
        bad; echo "      the kernel took an exception — log kept: $log"; return
    fi
    grep -aqF "[IOMMU] $flavour at " "$log" || why="no '[IOMMU] $flavour at' line: the unit was not found or not brought up"
    [ -z "$why" ] && ! grep -aqE 'not used: AlreadyUp' "$log" && why="the second NIC's driver did not give up"
    [ -z "$why" ] && ! grep -aqE 'IOMMU\] [0-9a-f:.]+ virtio-net-pci: translating' "$log" \
        && why="the first NIC does not translate"
    if [ -z "$why" ] && [ "$expect" = CANARY ]; then
        # Every function the canary counts bound and whose driver enabled its domain
        # translates (q35's AHCI without a disk too), so the summary is not judged here.
        grep -aqE 'IOMMU\] [0-9a-f:.]+ virtio-net-pci: its driver did not enable its domain: DMA NOT translated \(pass-through\)' "$log" \
            || why="canary did not bite: the NIC whose driver gave up was not left in pass-through"
        [ -z "$why" ] && grep -aqF 'its driver did not bind' "$log" && why="canary did not bite: the function was blocked anyway"
    elif [ -z "$why" ]; then
        grep -aqE 'IOMMU\] 1 function\(s\) translating' "$log" \
            || why="the summary counts a function that does not translate: $(grep -aF 'function(s) translating' "$log" | sed -n 1p)"
        [ -z "$why" ] && ! grep -aqE 'IOMMU\] [0-9a-f:.]+: DMA blocked \(its driver did not bind\)' "$log" \
            && why="the function whose driver gave up was not blocked"
        [ -z "$why" ] && ! grep -aqF '[DHCPSMOKE] PASS' "$log" && why="no DHCP lease through the first NIC"
    fi
    if [ -z "$why" ]; then ok; rm -f "$log"; return; fi
    bad; echo "      $why — log kept: $log"
}

hyp_mon_blob() { # hyp_mon_blob <variant-feature|""> [extra-feature]  -> builds the matching blob
    local feat="$1" extra="${2:-}" name=hyp-mon out
    case "$feat" in
        hyp-mmu-off-canary)           name=hyp-mon-mmu-off ;;
        hyp-no-secondary-init-canary) name=hyp-mon-no-secondary-init ;;
        hyp-hole-mapped-canary)       name=hyp-mon-hole-mapped ;;
        hyp-tsc-off-canary)           name=hyp-mon-tsc-off ;;
        hyp-text-rw-canary)           name=hyp-mon-text-rw ;;
        hyp-text-site-skip-canary)    name=hyp-mon-text-site-skip ;;
        hyp-guard-skip-canary)        name=hyp-mon-guard-skip ;;
        hyp-pin-off-canary)           name=hyp-mon-pin-off ;;
        hyp-kdf-salt-canary)          name=hyp-mon-kdf-salt ;;
        hyp-smmu-window-canary)       name=hyp-mon-smmu-window ;;
        hyp-its-window-canary)        name=hyp-mon-its-window ;;
        hyp-rd-open-canary)           name=hyp-mon-rd-open ;;
        hyp-its-skip-mapti-canary)    name=hyp-mon-its-skip-mapti ;;
        hyp-pt-pool-open-canary)      name=hyp-mon-pt-pool-open ;;
        hyp-pt-check-skip-canary)     name=hyp-mon-pt-check-skip ;;
        hyp-secondary-s2-canary)      name=hyp-mon-secondary-s2 ;;
        hyp-cpu-on-leak-canary)       name=hyp-mon-cpu-on-leak ;;
    esac
    if [ -n "$extra" ]; then name="$name-$extra"; feat="${feat:+$feat,}$extra"; fi
    out="$AZOS_OUT/build/aarch64/$name.bin"
    AZOS_OUT="$AZOS_OUT" logged bash "$REPO_ROOT/tools/build/hyp_mon.sh" aarch64 "$out" "$feat"
}

# volume_vm <riscv64|aarch64|x86_64> <kernel> <disk>: VOLUME_VM, the command that boots the volume. -no-reboot: a crash ends QEMU.
volume_vm() {
    case "$1" in
        riscv64) VOLUME_VM=("$QEMU_RV" -machine virt -bios default -smp 4 -global virtio-mmio.force-legacy=false) ;;
        aarch64) VOLUME_VM=("$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 4 -global virtio-mmio.force-legacy=false) ;;
        *) VOLUME_VM=("$QEMU_X86" -M microvm -cpu max -m 256M -smp 2 -device isa-debug-exit,iobase=0xf4,iosize=0x04) ;;
    esac
    VOLUME_VM+=(-nographic -no-reboot -kernel "$2" -drive "file=$3,if=none,format=raw,id=hd0" -device virtio-blk-device,drive=hd0)
}

# otae2e_qemu <riscv64|aarch64|x86_64> <kernel> <disk> <log> [net]: one boot of the
# volume in the background (OTAE2E_PID). `net` gives it a NIC with the guest's
# 8080 forwarded to a free host port (OTAE2E_PORT); a port taken between the
# probe and QEMU's bind ends QEMU at once, and the boot is started again on
# another. -no-reboot: a panic ends QEMU, which is how a crashed boot reads.
otae2e_qemu() {
    local isa="$1" kernel="$2" disk="$3" log="$4" net="${5:-}" try netargs
    for try in 1 2 3; do
        netargs=()
        if [ -n "$net" ]; then
            OTAE2E_PORT="$(free_tcp_port)"
            netargs=(-netdev "user,id=net0,hostfwd=tcp:127.0.0.1:${OTAE2E_PORT}-:8080" -device virtio-net-device,netdev=net0 -device virtio-rng-device)
        fi
        volume_vm "$isa" "$kernel" "$disk"
        "${VOLUME_VM[@]}" ${OTAE2E_APPEND:+-append "$OTAE2E_APPEND"} ${netargs[@]+"${netargs[@]}"} </dev/null >"$log" 2>&1 &
        OTAE2E_PID=$!
        sleep 1
        kill -0 "$OTAE2E_PID" 2>/dev/null && return 0
        wait "$OTAE2E_PID" 2>/dev/null
        # Gone already: for want of the port, start again; for any other
        # reason (a guest that died in its first second) the boot did start,
        # and the row's own checks say what its log holds.
        grep -aq "host forwarding" "$log" 2>/dev/null || return 0
    done
    return 1
}

# otae2e_wait <log> <ERE> <seconds>: 0 once the ERE is in the log; 1 when it is
# not and QEMU is gone or the time is out.
otae2e_wait() {
    local i=0 max=$(( $3 * 2 ))
    while [ "$i" -lt "$max" ]; do
        grep -aqE "$2" "$1" 2>/dev/null && return 0
        kill -0 "$OTAE2E_PID" 2>/dev/null || { grep -aqE "$2" "$1" 2>/dev/null; return; }
        i=$((i + 1)); sleep 0.5
    done
    return 1
}

# The marker the row waited for is printed AFTER the write it speaks of; the
# second is for the lines printed right behind it.
otae2e_stop() { sleep 1; kill -9 "$OTAE2E_PID" 2>/dev/null; wait "$OTAE2E_PID" 2>/dev/null; OTAE2E_PID=""; }

# otae2e_field <disk> <key>: a field of the plain BOOTMETA the volume holds
# (the mirror of the dual record, read from the host: the guest is stopped).
otae2e_field() { mtype -i "$1" ::BOOTMETA 2>/dev/null | tr -d '\r' | sed -n "s/^$2=//p" | sed -n 1p; }

# otae2e_listen <disk>: the OTA listener on, no companion link (host port 9000
# belongs to the network rows), CONFIG.SIG signed again for this disk.
# `cfg_get` answers the FIRST line with a key, so the listener's key goes first.
otae2e_listen() {
    local disk="$1" ini="$1.cfg.ini" rc=0
    mcopy -n -i "$disk" ::CONFIG.INI "$ini.in" 2>/dev/null \
      && { printf 'ota_auto_recv_port=8080\nbehavior_server_port=0\n'; grep -v '^behavior_server_port=' "$ini.in"; } >"$ini" \
      && mcopy -o -i "$disk" "$ini" ::CONFIG.INI 2>/dev/null \
      && python3 tools/sign/gen_config_sig.py "$ini" --config-sidecar --counter 1 --image "$disk" --out "$ini.sig" >/dev/null 2>&1 \
      && mcopy -o -i "$disk" "$ini.sig" ::CONFIG.SIG 2>/dev/null || rc=1
    rm -f "$ini" "$ini.in" "$ini.sig"
    return $rc
}

# otae2e_trap <log>...: a panic or an exception in a log that is not a crash
# the row asked for.
otae2e_trap() { grep -aqE '!!! KERNEL PANIC !!!|AARCH64-TRAP\] unhandled|\[X86-TRAP\]|\[FATAL\]' "$@" 2>/dev/null; }

# ── An update whose slot cannot confirm: the attempts run out, A boots again ──
#
# `<isa>: OTA bad update rolls back`. The same transfer, unsigned (the dev
# path: "INSTALLING AN UNAUTHENTICATED IMAGE", the way the safe-mode row
# installs), and slot B's kernel is one that crashes before it can confirm:
# `safe-mode-smoke` panics right after `ota_boot_validate` wrote the boot's
# unconfirmed mark, in every boot that is not safe mode. The row is the loader,
# so slot A boots the plain kernel and slot B the smoke one; that is the whole
# difference between the slots, and what BOOTMETA says picks which.
#
#   1. A (plain kernel) takes the update: `active_slot=b`.
#   2-4. B (smoke kernel) boots: `count=1/3`, `2/3`, `3/3`, each ends in the
#      deliberate panic, none is confirmed.
#   5. B's fourth boot finds `boot_count` above the 3 attempts: "Boot loop
#      detected ... rolling back to slot A", `count=1/3 last_good=A` (the
#      count restarts for A) and `3 unconfirmed boot(s) before this one`. The
#      kernel that runs this boot is still B's, and it dies of the same panic
#      (a rollback does not reboot into A; it records A for the next boot).
#   6. The loader reads `active_slot=a`: A (plain kernel) boots, `count=2/3`
#      (the rolled-back boot's own mark is still unconfirmed), is confirmed after
#      30 s, and the volume ends `active_slot=a last_good=a boot_count=0`.
# The record of why is on the volume, not only in the logs: BOOTMETA still holds
# slot B's image (fw=2) beside `last_good=a`, and `/fat/CRASH.LOG` holds the
# panics of boots 2-5.
#
# Canaries (20-10, by hand, reverted), bucket (a): boots 2-5 given the PLAIN
# kernel (B as good as A) -> boot 2 confirms itself and the row is red at
# "slot B boot 1 did not count itself 1 and crash before confirming"; the
# `ota_write_boot_meta` of `ota_mark_boot_good` removed -> red at the last
# check (`boot_count=2`, A never zeroes it), both ISAs.
# ── The record substrate, read back from logd's files ────────────────────────
#
# The kernel log and the decision records are rings of one region
# (azos_records), and logd reads them with one reader that hands them out
# oldest first (azos_rings::region::record::Merge) into KLOGn.TXT. Booted with
# the volume, the row stops QEMU once logd says two periods are on the volume
# (`[logd] two periods on the volume`, after its second fsync'd write) and
# reads the files back with mtools: a kernel log line, a `@decision` line and
# a `@telemetry` line (an actuation event, written once after the handover by
# `canary=record-telemetry-event`) are there (logd writes refusals and denials only, LOGD_DECISIONS_ALL off, so
# the row boots the captest kernel and volume: captest's ungranted ADC channel
# and forged motor handle are capability denials every boot makes), each source's sequence numbers only grow, and where the
# lines change source the timestamp does not go back (one reader, in time
# order). Flake mode, accepted: a producer stamps its time a few instructions
# before it claims its slot, so a line can come late by that much, across a
# period, under TCG with interrupts in that window. `stale` boots with
# `canary=record-stale` (the first kernel log line after the handover is
# written under a stale sequence): logd must drop it and say so, one
# `records dropped (stale sequence): 1` line.
# OTAE2E_APPEND carries the command line (otae2e_qemu).
records_files_check() { # records_files_check <disk> <pass|stale> <boot log>: 0 and quiet when the files hold what the row wants
    local disk="$1" mode="$2" log="$3" files="$1.klog.txt" n
    : >"$files"
    for n in 0 1 2 3 4 5 6 7 8 9 A B C D E F; do mtype -i "$disk" "::LOG/KLOG$n.TXT" >>"$files" 2>/dev/null; done
    tr -d '\r' <"$files" >"$files.lf"
    if ! grep -aqE '^[0-9]+ [0-9]+ [0-9]+ [EWID?]\+? [^ @]+ \[KLOG\] record region' "$files.lf" \
       || ! grep -aqE '^[0-9]+ [0-9]+ [0-9]+ I @decision id=[0-9]+ rule=[0-9]+ verdict=[0-9]+ ' "$files.lf" \
       || ! grep -aqE '^[0-9]+ [0-9]+ [0-9]+ I @telemetry kind=4 flags=0 payload=0001' "$files.lf" \
       || ! awk '$5 == "logd" || $2 !~ /^[0-9]+$/ { next }
                 { src = ($5 ~ /^@/) ? $5 : "klog"
                   if (src in seq && $1 + 0 <= seq[src]) bad = 1
                   seq[src] = $1 + 0
                   if (src != prev && $2 + 0 < last) bad = 1
                   last = $2 + 0; prev = src }
                 END { exit bad }' "$files.lf"; then
        echo "      the files do not hold a kernel log line, a decision record and a telemetry event in time order:"
        grep -aE '\[KLOG\]|@decision|@telemetry|logd' "$files.lf" | sed -n '1,8p' | sed 's/^/        /'
        echo "      log kept: $log (volume: $disk)"; return 1
    fi
    if [ "$mode" = stale ] && [ "$(grep -acF 'records dropped (stale sequence): 1' "$files.lf")" != 1 ]; then
        echo "      logd did not drop and count the stale record exactly once:"
        grep -a 'records dropped\|records lost' "$files.lf" | sed -n '1,4p' | sed 's/^/        /'
        echo "      log kept: $log (volume: $disk)"; return 1
    fi
    if [ "$mode" = pass ] && grep -aqF 'records dropped (stale sequence)' "$files.lf"; then
        echo "      a stale-sequence drop without the canary"; echo "      log kept: $log (volume: $disk)"; return 1
    fi
    return 0
}

# otabun_type <text>: the line typed into the guest's shell on fd 9, a byte at a
# time (the aarch64 PL011 loses a burst), then Enter.
otabun_type() { local i; for ((i = 0; i < ${#1}; i++)); do printf '%s' "${1:i:1}" >&9; sleep 0.05; done; printf '\r' >&9; }

# otabun_cmd <line> <ERE> <seconds>: type the line, then wait for one more match
# of ERE in the log than it held before.
otabun_cmd() {
    local before i=0 max=$(( $3 * 2 ))
    before="$(grep -acE "$2" "$OTABUN_LOG" 2>/dev/null)"
    otabun_type "$1" 2>/dev/null
    while [ "$i" -lt "$max" ]; do
        [ "$(grep -acE "$2" "$OTABUN_LOG" 2>/dev/null)" -gt "${before:-0}" ] && return 0
        kill -0 "$OTAE2E_PID" 2>/dev/null || return 1
        i=$((i + 1)); sleep 0.5
    done
    return 1
}

# otabun_qemu <isa> <kernel> <disk> <log> <stdin> <tftp dir>: one boot in the
# background (OTAE2E_PID) with a NIC and QEMU's TFTP server serving <tftp dir>
# at 10.0.2.2. <stdin> is a fifo the row holds open on fd 9. virtio-rng seeds
# the entropy pool: pkgd (and sshd) read it at start and refuse to run unseeded.
otabun_qemu() {
    local isa="$1" kernel="$2" disk="$3" log="$4" in="$5" tftp="$6"
    volume_vm "$isa" "$kernel" "$disk"
    "${VOLUME_VM[@]}" -netdev "user,id=net0,tftp=$tftp" -device virtio-net-device,netdev=net0 -device virtio-rng-device <"$in" >"$log" 2>&1 &
    OTAE2E_PID=$!
    sleep 1
    kill -0 "$OTAE2E_PID" 2>/dev/null
}

# The SDK's own test (`userspace/tests/sdktest`), a std program built with
# `make sdk` for the ISA, booted as the autorun program of
# `disk-<isa>-sdktest.img` (rv, arm and x86 rows below). The program prints TAP
# on the console and exits with the number of tests that failed; the verdict is
# read back from the log, not counted here: the summary line `# N tests, 0
# failed`, N `ok` lines, no `not ok`. The kernel for the PASS row is the base
# row's; the CANARY row is the same boot with `mem-quota-canary` (the autorun
# budget drops to 64 pages): the program cannot get the memory its tests need,
# and no summary may come, with the autorun task started on the program (its
# `[AUTORUN]` line names it) so the red is the canary's and not a boot that never
# got there.
# The PROCESS row is a kernel whose autorun row may start ABICHILD.ELF: there the log must say that `std::process` started one.
sdktest_judge() { # sdktest_judge <log> <PASS|CANARY|PROCESS> <trap ERE>
    local log="$1" expect="$2" trap_re="$3" why="" n ok_lines
    # Under the canary the program dies of the memory it is refused (a user
    # fault on x86_64): only a kernel panic is a boot that proves nothing.
    [ "$expect" = CANARY ] && trap_re='KERNEL PANIC'
    if grep -aqE "KERNEL PANIC|$trap_re" "$log" 2>/dev/null; then
        why="$(grep -aE "KERNEL PANIC|$trap_re" "$log" | tr -d '\r' | sed -n 1p)"
    fi
    if [ "$expect" = CANARY ]; then
        if [ -n "$why" ]; then bad; echo "      $why: the canary proves nothing"; echo "      log kept: $log"; return; fi
        if ! grep -aE "\[AUTORUN\]" "$log" | qgrep -qF "SDKTEST.ELF"; then
            bad; echo "      the autorun task never named SDKTEST.ELF: the canary proves nothing"; echo "      log kept: $log"; return
        fi
        if grep -aqE "^# [0-9]+ tests, 0 failed" "$log"; then
            bad; echo "      sdktest passed with a 64-page budget: the row does not discriminate"; echo "      log kept: $log"; return
        fi
        ok; echo "      canary failed as it must: no summary with 0 failed under a 64-page budget"; rm -f "$log"; return
    fi
    if [ -z "$why" ] && ! grep -aqF "[sdktest] std on AzOS" "$log"; then
        why="sdktest never started: $(grep -aE '\[AUTORUN\]' "$log" | tr -d '\r' | sed -n 1,2p | tr '\n' ';')"
    fi
    if [ -z "$why" ]; then
        n="$(sed -n -E 's/^# ([0-9]+) tests, 0 failed.*/\1/p' "$log" | sed -n 1p)"
        ok_lines="$(grep -acE '^ok ' "$log")"
        if [ -z "$n" ]; then why="no '# N tests, 0 failed' summary: $(grep -aE '^(not ok|# )' "$log" | tr -d '\r' | sed -n 1,3p | tr '\n' ';')"
        elif [ "$n" -eq 0 ]; then why="the summary counts no test"
        elif [ "$ok_lines" -ne "$n" ]; then why="the summary counts $n tests and the log has $ok_lines 'ok' lines"
        elif ! grep -aqE '^ok [0-9]+ - std_random_draws_are_fresh$' "$log"; then why="missing SDK random draw"
        elif grep -aq '^not ok' "$log"; then why="a 'not ok' line: $(grep -a '^not ok' "$log" | tr -d '\r' | sed -n 1p)"
        elif [ "$expect" = PROCESS ] && ! grep -aqF "[sdktest] lent directory visible" "$log"; then why="std child did not see its lent directory"
        elif [ "$expect" = PROCESS ] && ! grep -aqF "[sdktest] process: spawn, pipe, wait, kill" "$log"; then why="no child was started: $(grep -aF '[sdktest] process:' "$log" | sed -n 1p)"
        fi
    fi
    if [ -z "$why" ]; then ok; rm -f "$log"; return; fi
    bad; echo "      $why"; echo "      log kept: $log"
}

# ── A crashed ring-3 driver is restarted by the component manager ───────────
#
# `sup-smoke` (`drv_supervisor::smoke`) on the drv disk: the ring-3 INA219 host
# (`INADRV.ELF`, `endpoint.powermon`), a `start = true` row of the component
# manager, is stopped by force SUP_RESTART_BURST + 1 times. Each of
# the first SUP_RESTART_BURST deaths must be served again by a new task within
# 20 s, and a capability the smoke took before the first kill must reach every
# successor (the kernel holds a dead child's named endpoint, slot and
# generation, for it); the kill after them must stay down for 3 s (no server,
# every read refused). Then the manager itself is stopped: the kernel's
# supervisor restarts it (`[SUP] restart 1/` of COMPMGR.ELF) and its successor
# serves the endpoint again. The row also reads the manager's own account:
# `[compmgr] restart INADRV.ELF ... attempt=1..N` and `[compmgr] give-up
# INADRV.ELF`. Its restart limit is the manager's, from the same Kconfig
# symbols (`tests/host/compmgr-tests`: `the_intensity_limit_gives_up_with_
# exactly_one_record`, `a_second_restart_waits_out_the_cooldown`).
# Canaries: `supall-canary` (the manager is shown every row as `restart = no`)
# fails on `[SUP] FAIL not restarted after kill 1`; runtime `manager-hold-skip`
# (the exit hook frees the endpoints of a child the manager restarts) fails on
# `[SUP] FAIL kill 1: the capability taken before the kills is refused`.
#
# The manager's children die with it (`SPAWN_F_DIE_WITH_PARENT`), so its
# restart starts BUZZDRV.ELF and INADRV.ELF afresh. `SUP_SMP=1`: one hart, the
# order in which the dead manager's slot is always freed before its children's
# exit hooks run; each child keeps its endpoints on its own mark
# (`scheduler::set_managed`), and the manager's successor waits for every
# child's hook (`SupTable::children_stopping`).
#
# `window` (riscv64): kernel and COMPMGR.ELF built with SUP_RESTART_INTERVAL_S
# = 5 (`SUP_ROW_CONFIG`): kill, wait the interval out, kill again; both served,
# and the manager must count the second as attempt 1 of a fresh window (no
# `attempt=2` line). Canary by hand: COMPMGR.ELF left at the primary config's
# 300 s -> `attempt=2`; the forgetting itself is host-tested
# (`restarts_older_than_the_interval_do_not_count`), as the clean exit under
# `on-failure` is (`on_failure_leaves_a_clean_exit_alone`).
#
# Alone (`-s`): the limit and the window are judged against the clock.
#
# The kernel admits the manager by the digest in the image table it includes,
# so both come from one config; the manager's rule does not depend on the
# config, hence the removal.
sup_table() { # sup_table <config>
    rm -f $AZOS_OUT/build/compmgr.elf $AZOS_OUT/build/image_hashes.rs
    KCONFIG_CONFIG="$1" logged make $AZOS_OUT/build/compmgr.elf $AZOS_OUT/build/image_hashes.rs
}

# The canary of a captest log row: the same boot with a runtime canary armed. Its log must not hold <gone> and must
# hold every <marker>, the failing check first; <note> says what the canary broke. <log> is that boot's.
captest_canary_verdict() { # captest_canary_verdict <label> <log> <gone> <note> <marker>...
    local label="$1" log="$2" gone="$3" note="$4" m; shift 4
    printf "  %-26s" "${label}..."
    if grep -aqF "$gone" "$log"; then bad; echo "      the canary kernel still printed: $gone (the row does not discriminate)"; echo "      log kept: $log"; return; fi
    for m in "$@"; do grep -aqF "$m" "$log" || { bad; echo "      the canary boot never printed: $m"; echo "      log kept: $log"; return; }; done
    ok; echo "      canary failed as it must: $note"; rm -f "$log"
}

# IRQ5, both ISAs: captest binds a line the capability range admits
# and QEMU `virt`'s controller does not implement (riscv64 source 100: PLIC
# 1..=95, APLIC 1..=96; aarch64 SPI 1000: past GICD_TYPER.ITLinesNumber) with
# 510 and with 575. Both must answer -ENODEV. A line the controller refuses to
# hold is refused before a binding is stored; one refused at routing is undone, and
# the kernel then says how many bindings are left: 0. Before, both answered
# 0 and kept a binding no interrupt could reach. Prints the reason and
# returns 1 when the evidence is missing. Canary (hand-run): drop the
# `irq_unbind` in `handlers::route_stored_binding_with` -> "bindings left on
# the line: 1" and this check fails on it.
irq_refusal_evidence() { # irq_refusal_evidence <log> <line>
    local log="$1" line="$2"
    if ! grep -aqF "[CAPTEST]   ok   irq: irq_bind(absent line) -> -ENODEV" "$log"; then
        echo "      captest did not see the bind of the absent line $line refused with -ENODEV:"
        grep -a "absent line" "$log" | tr -d '\r' | sed 's|^|        |'
        return 1
    fi
    if grep -a "\[IRQ\] ring-3 line $line refused by the interrupt controller" "$log" | tr -d '\r' | grep -qv "bindings left on the line: 0$"; then
        echo "      a refused bind left a binding of line $line behind:"
        grep -a "ring-3 line $line refused" "$log" | tr -d '\r' | sed 's|^|        |'
        return 1
    fi
    return 0
}

# The `absent` row's disk: RTCDRV.ELF taken off the volume (SBC configurations always carry it), and checked gone.
rtc3_without_driver() { # rtc3_without_driver <disk image>
    local listing
    mdel -i "$1" ::RTCDRV.ELF && listing="$(mdir -a -b -i "$1" ::)" || return 1
    grep -iqxF '::/RTCDRV.ELF' <<<"$listing" && return 1
    [ "$?" -eq 1 ] # No match. A grep error cannot establish absence.
}

rtc3_manager_saw_absence() {
    grep -aqF '[compmgr] unstartable RTCDRV.ELF ' "$1"
}

# sysabi_canary_judge <log>: the canary's verdict, shared with x86_64's row.
sysabi_canary_judge() {
    local log="$1" why="" w fails oks
    if grep -aqiE 'panic|\[FATAL\]|AARCH64-TRAP\] unhandled|KERNEL PANIC' "$log" 2>/dev/null; then
        why="the kernel faulted: $(grep -aiE -m1 'panic|\[FATAL\]|AARCH64-TRAP\] unhandled' "$log" | tr -d '\r')"
    elif ! grep -aqF "sysabi: clobbered registers come back" "$log"; then
        why="abitest never finished its sysabi checks"
    else
        fails="$(grep -a '\[ABITEST\]  FAIL  sysabi: ' "$log" | tr -d '\r')"
        oks="$(grep -a '\[ABITEST\]   ok   sysabi: ' "$log" | tr -d '\r')"
        for w in "survive cap_info"; do
            printf '%s\n' "$fails" | qgrep -qF "$w" || { why="the canary did not turn red: $w"; break; }
        done
        if [ -z "$why" ]; then
            for w in "survive getpid" "survive yield" "clobbered registers come back zero or as passed"; do
                printf '%s\n' "$oks" | qgrep -qF "$w" || { why="not the canary's failure alone: $w did not pass"; break; }
            done
        fi
    fi
    if [ -z "$why" ]; then ok; rm -f "$log"; return; fi
    bad; echo "      $why"
    grep -a 'sysabi: ' "$log" | tr -d '\r' | sed -n '1,8s|^|        |p'
    echo "      log kept: $log"
}

# foreign_canary_judge <log>: the canary's verdict, shared with x86_64's row.
foreign_canary_judge() {
    local log="$1" why="" fails
    if grep -aqiE 'panic|\[FATAL\]|AARCH64-TRAP\] unhandled|KERNEL PANIC' "$log" 2>/dev/null; then
        why="the kernel faulted: $(grep -aiE -m1 'panic|\[FATAL\]|AARCH64-TRAP\] unhandled' "$log" | tr -d '\r')"
    elif ! grep -aqE "ABITEST\] [0-9]+ check\(s\) run" "$log"; then
        why="abitest never printed its own summary line"
    else
        # Narrowed to the family's own checks, as `sysabi_canary_judge` is to
        # `sysabi: `: abitest has failures of its own on some ISAs (aarch64's
        # vDSO flag, x86_64's endpoint lookup) that are not this canary's.
        fails="$(grep -a '\[ABITEST\]  FAIL  foreign: ' "$log" | tr -d '\r')"
        oks="$(grep -a '\[ABITEST\]   ok   foreign: ' "$log" | tr -d '\r')"
        if ! printf '%s\n' "$fails" | qgrep -qF "three traps reflected, answered and resumed"; then
            why="the canary did not turn the foreign check red"
        elif [ "$(printf '%s\n' "$fails" | grep -c .)" != 1 ]; then
            why="not the canary's failure alone: $(printf '%s\n' "$fails" | sed -n 1,4p | tr '\n' ';')"
        else
            for w in "spawn the probe child" "the probe child is reaped"; do
                printf '%s\n' "$oks" | qgrep -qF "$w" || { why="not the canary's failure alone: foreign: $w did not pass"; break; }
            done
        fi
    fi
    if [ -z "$why" ]; then ok; rm -f "$log"; return; fi
    bad; echo "      $why"
    echo "      log kept: $log"
}

# udp_empty_canary_judge <log>: the canary's verdict, shared with x86_64's row.
udp_empty_canary_judge() {
    local log="$1" why="" fails oks
    if grep -aqiE 'panic|\[FATAL\]|AARCH64-TRAP\] unhandled|KERNEL PANIC' "$log" 2>/dev/null; then
        why="the kernel faulted: $(grep -aiE -m1 'panic|\[FATAL\]|AARCH64-TRAP\] unhandled' "$log" | tr -d '\r')"
    elif ! grep -aqE "ABITEST\] [0-9]+ check\(s\) run" "$log"; then
        why="abitest never printed its own summary line"
    else
        fails="$(grep -a '\[ABITEST\]  FAIL  udp empty: ' "$log" | tr -d '\r')"
        oks="$(grep -a '\[ABITEST\]   ok   udp empty: ' "$log" | tr -d '\r')"
        if ! printf '%s\n' "$fails" | qgrep -qF "an empty queue answers Again"; then
            why="the canary did not turn the empty-queue check red"
        else
            for w in "an empty datagram is sent" "a non-empty datagram is sent behind it"; do
                printf '%s\n' "$oks" | qgrep -qF "$w" || { why="not the canary's failure alone: udp empty: $w did not pass"; break; }
            done
        fi
    fi
    if [ -z "$why" ]; then ok; rm -f "$log"; return; fi
    bad; echo "      $why"
    echo "      log kept: $log"
}

selftests_off_check() { # selftests_off_check <boot log> <elf>; prints why, or nothing
    local log="$1" elf="$2" n m found=""
    if ! "$selftests_off_nm" "$elf" 2>/dev/null | qgrep -qE '(^|[0-9])idle_task'; then
        echo "llvm-nm found no idle_task in $elf: the check is blind"; return
    fi
    n="$("$selftests_off_nm" "$elf" 2>/dev/null | grep -cE "$SELFTESTS_OFF_SYMS")"
    if [ "${n:-0}" -ne 0 ]; then
        echo "FAIL: ${n} self-test symbols linked:"
        "$selftests_off_nm" "$elf" | grep -E "$SELFTESTS_OFF_SYMS" | sed -n '1,5p' | sed 's/^/        /'; return
    fi
    if ! grep -aqF "Starting scheduler on boot CPU" "$log"; then
        echo "the boot never reached the scheduler"; return
    fi
    local IFS='|'
    for m in $SELFTESTS_OFF_MARKS; do
        grep -aqF -- "$m" "$log" && found="$found|$m"
    done
    unset IFS
    [ -n "$found" ] && echo "FAIL: a self-test ran: ${found#|}"
}

host_canary_row() { # <label> <suite: tests/host/<suite>, or a repo path> <feature> <test fn> [extra cargo test flag]
    local label="$1" suite="$2" feat="$3" test="$4" out dir
    ci_tier_skips "$label" && return 0
    printf "  %-26s" "${label}..."
    case "$suite" in */*) dir="${REPO_ROOT}/${suite}" ;; *) dir="${REPO_ROOT}/tests/host/${suite}" ;; esac
    CARGO_TARGET_DIR="${HOST_ROW_TARGET:-$AZOS_OUT/target/host-canary/$(printf '%s' "$suite" | tr '/' '-')}" \
        host_cargo out "$dir" test --release ${5:+"$5"} --features "$feat" -- "$test"
    if echo "$out" | qgrep -qE "(test |::)${test} \.\.\. FAILED" \
       && echo "$out" | qgrep -qE "test result: FAILED\. 0 passed; 1 failed"; then
        ok; echo "$out" | grep -m1 -A1 "panicked at" | sed -n 2p | cut -c1-200 | sed 's/^/      canary caught: /'
    else
        bad; echo "      $suite --features $feat: $test did not fail alone"
        echo "$out" | grep -m6 -E "^GATE TIMEOUT|^error|test result|panicked at" | sed 's/^/      /'
    fi
}

# System suspend's freezer and wake sets (Kconfig SUSPEND_FREEZER): a generic
# QEMU cell of <isa> with suspend to idle on, or as the defconfig has it (off).
suspend_host_cfg() { # suspend_host_cfg <file> <y|n> [isa: riscv64|aarch64|x86_64]
    cp "${REPO_ROOT}/config/defconfigs/generic-sbc-${3:-riscv64}-dev+qemu+linux+gui.config" "$1"
    [ "$2" = y ] && printf 'CONFIG_ENERGY=y\nCONFIG_SYSTEM_SUSPEND=y\nCONFIG_SUSPEND_FREEZER=y\nCONFIG_SUSPEND_TO_IDLE=y\n' >>"$1"
    (cd "$REPO_ROOT" && KCONFIG_CONFIG="$1" python3 -m olddefconfig >/dev/null 2>&1) \
        && if [ "$2" = y ]; then grep -qxF 'CONFIG_SUSPEND_FREEZER=y' "$1"; else ! grep -qxF 'CONFIG_SUSPEND_FREEZER=y' "$1"; fi
}

# The suite's thp_vmm tests pass without testing anything on a cell with MM_THP_RESV off,
# which the host suites' robot cell is: these rows run them with it on.
thp_host_cfg() { # thp_host_cfg <file>
    cp "${REPO_ROOT}/config/defconfigs/${GATE_LX_ROBOT_DEFC_RV}.config" "$1"
    echo 'CONFIG_MM_THP_RESV=y' >>"$1"
    (cd "$REPO_ROOT" && KCONFIG_CONFIG="$1" python3 -m olddefconfig >/dev/null 2>&1) && grep -q '^CONFIG_MM_THP_RESV=y$' "$1"
}

# A reclaimer store that outlives its space leaves the next space's pool entry
# alone (its key carries the generation). Needs the compressed pool, so the
# rows run under the robot preset with MM_RECLAIM_COMPRESS on.
# as-key-no-gen-canary: the key is the object alone and the page is lost.
zpool_host_cfg() { # zpool_host_cfg <file>
    cp "${REPO_ROOT}/config/defconfigs/${GATE_LX_ROBOT_DEFC_RV}.config" "$1"
    printf 'CONFIG_MM_RECLAIM_COMPRESS=y\n# CONFIG_MM_RECLAIM_OFF is not set\n' >>"$1"
    (cd "$REPO_ROOT" && KCONFIG_CONFIG="$1" python3 -m olddefconfig >/dev/null 2>&1) && grep -q '^CONFIG_MM_RECLAIM_COMPRESS=y$' "$1"
}

# The monitor's worst case: a hypervisor host's address space has the records
# its Kconfig derives (MM_REGIONS_PER_SPACE, 140 under HV), the rows run under
# that configuration. release-one-pass-canary: a range over more records than
# one pass of release_range holds overruns it; mm-rmap-missing-canary: the
# space's end frees the objects' frames.
hv_host_cfg() { # hv_host_cfg <file>
    cp "${REPO_ROOT}/config/defconfigs/robot-sbc-riscv64-dev+qemu+linux+hv-host+hv-example-guest.config" "$1"
    (cd "$REPO_ROOT" && KCONFIG_CONFIG="$1" python3 -m olddefconfig >/dev/null 2>&1) && grep -q '^CONFIG_MM_REGIONS_PER_SPACE=140$' "$1"
}

# CAP_SLOT_EXT off (the default of most configs): no capability carries a device
# stamp, so a wheel wired again must not stale them. The plain row and its canary.
noext_host_cfg() { # noext_host_cfg <file>
    cp "${REPO_ROOT}/config/defconfigs/${GATE_LX_ROBOT_DEFC_RV}.config" "$1"
    echo '# CONFIG_CAP_SLOT_EXT is not set' >>"$1"
    (cd "$REPO_ROOT" && KCONFIG_CONFIG="$1" python3 -m olddefconfig >/dev/null 2>&1) && grep -q '^# CONFIG_CAP_SLOT_EXT is not set$' "$1"
}

# aead-link-tests asserts the LINK_PROVISIONING_ENFORCED const in BOTH
# feature states, and the enforced arm only compiles under the feature —
# without this second run, the exact assertions written to prevent the
# secure-boot-style silently-absent-policy failure never execute. The plain
# run above covers the OFF state; this covers ON.
test_host_features() { # test_host_features <label> <crate-dir> <features>
    local label="$1" crate="$2" feats="$3" out
    ci_tier_skips "$label" && return 0
    printf "  %-26s" "${label}..."
    if host_cargo out "${crate}" test --release --features "$feats" \
       && ! echo "$out" | qgrep -q "test result: FAILED"; then
        ok
    else
        bad
        echo "$out" | sed -n 's/^---- \(.*\) stdout ----$/      failed test: \1/p'
        echo "$out" | grep -m6 -E "^GATE TIMEOUT|^error|test result: FAILED|panicked at" \
            | sed 's/^/      /'
        [ -n "${GATE_DEBUG_DIR:-}" ] && echo "$out" >"$GATE_DEBUG_DIR/hf-${label//[^A-Za-z0-9]/_}.log"
    fi
}

# ── Preset boot rows ────────────────────────────────────────────────────────
#
# One row per cell of `make defconfig` (11 presets x 3 ISAs): the commands the
# owner types, `make defconfig ARCH=<isa> PRESET=<preset>`, `make build`,
# `make qemu`, and the console they end in. The cell passes when the
# console program its configuration selects owns the console (the native shell
# answers a command; with no console program the recovery console answers
# `help`) and the console is clean (ok() judges it like every QEMU row's).
#
# Only the cells tools/gate/preset_boot_green.tsv marks green run; the rest
# print a skip line (`make defconfig` marks them experimental), and
# PRESET_BOOT_ALL=1 runs every cell, which is how a cell earns its green.
# The cell builds in the gate's own output directory, where the owner's `make
# build` would, from a config of its own ($AZOS_OUT/build/preset-<cell>.config),
# so the rows are serial and come last. PRESET_BOOT_LIMIT is the seconds a cell
# has to reach its prompt (default 240).
hvf_host() { [ "$AZOS_HVF_OK" = 1 ]; }

thread_object_verdict() {
    local want=9 oks
    [ "$2" = x86_64 ] && want=10
    oks="$(grep -acE '\[ABITEST\]   ok   (proc objects|thread handle|tls|args): ' "$1")"
    if [ "$oks" != "$want" ]; then echo "want $want successful thread object checks, read $oks"; fi
}

# What is wrong with an abitest boot, or nothing: on aarch64 exactly as many checks ran as `want` says, and every one passed.
# A check added, removed or no longer reached changes the number: the row goes red and names both, and `want` changes in the
# same commit as the check. The Generic riscv64 boot requires a nonzero count of its own.
abitest_verdict() { # abitest_verdict <log> [arm|rv]
    local log="$1" isa="${2:-arm}" want=345 ran fails
    ran="$(grep -aoE '\[ABITEST\] [0-9]+ check\(s\) run' "$log" 2>/dev/null | sed -n '1s/[^0-9]*\([0-9]*\).*/\1/p')"
    if [ -z "$ran" ]; then echo "abitest never printed its own summary line"; return; fi
    # A seeded pool serves five entropy checks where an unseeded one is refused in one.
    grep -aqF '[ABITEST] entropy pool: seeded on this boot' "$log" && want=$((want + 4))
    if [ "$ran" -eq 0 ]; then echo "abitest ran no check"; return; fi
    fails="$(grep -a '\[ABITEST\]  FAIL  ' "$log" | tr -d '\r' | sed 's/^\[ABITEST\]  FAIL  //')"
    if [ -n "$fails" ]; then echo "abitest reported failures: $(printf '%s' "$fails" | tr '\n' ';')"; return; fi
    if [ "$isa" != rv ] && [ "$ran" != "$want" ]; then echo "abitest ran $ran checks, this row states $want: a check is new, gone or no longer reached"; return; fi
    if ! grep -aqF '[ABITEST] ALL PASSED' "$log"; then echo "no '[ABITEST] ALL PASSED' after the summary"; fi
}

# floor_isa <rv|arm|x86|long name>: the long name.
floor_isa() { case "$1" in rv) echo riscv64 ;; arm) echo aarch64 ;; x86) echo x86_64 ;; *) echo "$1" ;; esac; }

# floor_kernel <isa> <selection past `qemu`, comma-led, or empty> <out kernel>: the gate's kernel of that ISA, copied out.
floor_kernel() {
    case "$(floor_isa "$1")" in
        riscv64) logged kbuild "qemu$2" && cp "$KERNEL" "$3" ;;
        aarch64) a64_kbuild "qemu$2" && cp "$A64_IMG" "$3" ;;
        x86_64) x86_kbuild "${2#,}" "$3" ;;
        *) return 1 ;;
    esac
}

# floor_set <isa> <image> [topo-volume make vars...]: a signed topology bound to the image, in place.
floor_set() {
    local isa; isa="$(floor_isa "$1")"; local img="$2" cell=""; shift 2
    [ "$isa" = x86_64 ] && cell="$(x86_cell "")"
    par_shared "make topo-volume" || return 1
    # shellcheck disable=SC2086
    logged make topo-volume TOPO_IMAGE="$img" TOPO_ISA="$isa" TOPO_KCONFIG_RISCV64="$PRIMARY_CONFIG" \
        TOPO_KCONFIG_AARCH64="$AARCH64_CONFIG" $cell "$@"
}

# floor_volume <isa> <out image> [signed | topo-volume make vars...]: a copy of the shell's volume as built, which holds every
# program a confirmed boot waits for (COMPMGR.ELF and the rows that say `required = true`; the plain disks of riscv64 and
# aarch64 have not all of them, and a boot from one is never confirmed). `signed`: with the slot A image and its signature by
# the TEST key. With make vars, a signed topology bound to the copy.
floor_volume() {
    local isa="$1" out="$2"; shift 2
    case "$(floor_isa "$isa")" in
        riscv64) row_disk "$AZOS_OUT/build/disk-sh.img" "$out" ;;
        aarch64) row_disk "$AZOS_OUT/build/disk-aarch64-sh.img" "$out" ;;
        x86_64) row_disk "$AZOS_OUT/build/disk-x86_64.img" "$out" ;;
        *) false ;;
    esac || return 1
    [ $# -eq 0 ] && return 0
    if [ "$1" = signed ]; then
        logged make "$AZOS_OUT/build/KERN_A.BIN" "$AZOS_OUT/build/KERN_A.SIG" \
            && mcopy -o -i "$out" "$AZOS_OUT/build/KERN_A.BIN" ::KERN_A.BIN && mcopy -o -i "$out" "$AZOS_OUT/build/KERN_A.SIG" ::KERN_A.SIG
        return
    fi
    floor_set "$isa" "$out" "$@"
}

# floor_rose <log> <the line of the raised floor>: why the log does not show the floor rising at the boot's confirmation; nothing when it does.
floor_rose() {
    local good up
    good="$(grep -anF "[OTA] Boot marked good" "$1" | sed -n '1s/:.*//p')"
    up="$(grep -anF "$2" "$1" | sed -n '1s/:.*//p')"
    if [ -z "$good" ]; then echo "the boot was never confirmed ($(grep -aF "[OTA] Boot not confirmed yet" "$1" | tr -d '\r' | sed -n '$p'))"
    elif [ -z "$up" ]; then echo "the boot was confirmed and the floor was not raised"
    elif [ "$up" -lt "$good" ]; then echo "the floor rose before the boot was confirmed"
    fi
}

# ── Updates and advisories on the device (QEMU rows, written, NOT RUN) ───────
#
#   <isa>: azpkg outdated and upgrade   `azpkg outdated` reports an installed package
#                          behind and below its security floor, `azpkg upgrade`
#                          installs the fixed build through the signed path, the
#                          next boot applies it (the old build stays staged until
#                          the boot confirms) and starts it, and the report says
#                          current
#   <isa>: package below its floor refused  the same device with the old build
#                          left installed and the kernel built with
#                          PKG_SEC_FLOOR_ENFORCE=y: the boot applies it, notes
#                          that it is below its floor, and the component manager's
#                          start of its program is refused (`spawn-refused`, the
#                          `[SPAWN] REFUSED ... security floor` line and the
#                          `exec-grant` record's basis 8)
#   <isa>: below-floor control        the same boot with PKG_SEC_FLOOR_ENFORCE
#                          off: the program is started (`[compmgr] start`), so the
#                          refusal above is the option's and not the fixture's
#
# The package is the smallest real one: the tree's hello program (an ELF the
# build makes), with a distinct trailer per version so the two builds differ and
# the bytes are not a shipped image's (a shipped digest keeps its shipped binding
# and is never marked), one row `PKGHELLO.ELF` with `start = true`, signed by a
# fresh author key that is a `[signer.acme]` of the device's signed topology
# (appended to CAPS.TOM and signed again with the TEST key, as tests/host/pkg-tests
# `Device0::with_signers` does). The repository is QEMU's TFTP gateway: SOURCE.CFG
# names `ACMEV1.PKG`, and `INDEX.AZX` (`azpkg.py index`, build 2.0.0 offered, floor
# 1.5.0) and `ACMEV2.PKG` sit beside it.
#
# The kernel's configuration and the topology have the package volume (Kconfig PKG_VOLUME, off in the gate's cells): the
# signed topology names its partition and gives the installer to write it, as the built-in one does. The disk is the one
# `make build` makes for such a system: the boot volume, and an azvol volume on the partition the topology names. The
# installer's files under /fat/PKG are at that volume's root, SOURCE.CFG among them.
#
# UNVERIFIED, written without a run: that the package row's program is admitted under its signer's ceiling,
# and the exact console text of the apply lines the rows grep. Every decision they observe is covered by host
# rows (`pkg: outdated, upgrade and security floors` and its canaries).
pkgup_volume() { # <isa> <disk> <work>
    local isa="$1" disk="$2" work="$3" k="$3/tftp" tisa=riscv64 v elf="$AZOS_OUT/build/hello.elf"
    local -a xcell=()
    [ "$isa" = riscv64 ] || { tisa="$isa"; elf="$AZOS_OUT/build/$isa/hello.elf"; }
    # The cell x86_kbuild builds from: another one would make the images again after the kernel took their digests.
    [ "$isa" = x86_64 ] && xcell=("X86_64_DEFCONFIG=$GATE_CELLS/$GATE_DEFC_X86.config" "X86_64_KCONFIG=$AZOS_OUT/build/x86_64-$GATE_DEFC_X86.config"
        "TOPO_KCONFIG_X86_64=$AZOS_OUT/build/x86_64-$GATE_DEFC_X86.config")
    [ -f "$elf" ] || { echo "missing $elf"; return 1; }
    par_shared "make topo-volume" || return 1
    make topo-volume TOPO_IMAGE="$disk" TOPO_ISA="$tisa" TOPO_KCONFIG_RISCV64="$PRIMARY_CONFIG" \
        TOPO_KCONFIG_AARCH64="$AARCH64_CONFIG" ${xcell[@]+"${xcell[@]}"} TOPO_SELECT="$PKGUP_SELECT" >"$work/topo.log" 2>&1 || { tail -5 "$work/topo.log"; return 1; }
    pkgup_tool tools/image/azpkg.py keygen "$work/author" >"$work/author.id" || return 1
    local kid; kid="$(sed -n 's/.*"\([0-9a-f]\{64\}\)".*/\1/p' "$work/author.id" | sed -n 1p)"
    [ -n "$kid" ] || { echo "azpkg keygen returned no author id"; return 1; }
    mcopy -n -i "$disk" ::CAPS.TOM "$work/CAPS.TOM" || return 1
    local part; part="$(awk '/^\[/ { v = ($0 == "[volume.pkg]") } v && sub(/^partition = "gpt:/, "") { sub(/"$/, ""); print }' "$work/CAPS.TOM")"
    [ -n "$part" ] || { echo "the topology declares no package volume"; return 1; }
    printf '\n[signer.acme]\nkey_id = "%s"\nmem_pages_max = 64\nwarrants = ["endpoint:endpoint.acme"]\n' "$kid" >>"$work/CAPS.TOM"
    pkgup_tool tools/sign/gen_config_sig.py "$work/CAPS.TOM" --priv "$OTAE2E_PRIV" --out "$work/CAPS.SIG" || return 1
    mcopy -o -i "$disk" "$work/CAPS.TOM" ::CAPS.TOM && mcopy -o -i "$disk" "$work/CAPS.SIG" ::CAPS.SIG || return 1
    for v in 1.0.0 2.0.0; do
        mkdir -p "$work/p$v"
        { cat "$elf"; printf 'pkg-hello %s' "$v"; } >"$work/p$v/pkghello.elf"
        printf 'format = 1\n[task.PKGHELLO.ELF]\nclass = "best_effort"\npriority = 20\nmem_pages = 32\nstart = true\ncaps = [\n    { kind = "endpoint", target = "endpoint.acme", perm = "rw" },\n]\n' >"$work/p$v/rows.toml"
        printf '[package]\nname = "pkg-hello"\nversion = "%s"\nhardware = ["sbc"]\nlicence = "Apache-2.0"\nrows = "rows.toml"\n[image."PKGHELLO.ELF"]\npath = "pkghello.elf"\nlicence = "Apache-2.0"\n' "$v" >"$work/p$v/package.toml"
        pkgup_tool tools/image/azpkg.py build "$work/p$v/package.toml" -o "$work/p$v/p.azpkg" \
          && pkgup_tool tools/image/azpkg.py sign "$work/p$v/p.azpkg" --key "$work/author.priv" || return 1
    done
    cp "$work/p1.0.0/p.azpkg" "$k/ACMEV1.PKG" && cp "$work/p2.0.0/p.azpkg" "$k/ACMEV2.PKG" || return 1
    pkgup_tool tools/image/azpkg.py index "$k/ACMEV2.PKG" --key "$work/author.priv" --serial 1 --floor pkg-hello=1.5.0 -o "$k/INDEX.AZX" || return 1
    printf 'tftp=10.0.2.2\nfile=ACMEV1.PKG\n' >"$work/SOURCE.CFG"
    mkdir -p "$work/stage" && cp "$work/SOURCE.CFG" "$work/stage/" && mv "$disk" "$ROW_DIR/fat.img" || return 1
    pkgup_tool tools/image/mkazvol.py create "$work/pkg.azvol" --size 16M --root "$work/stage" \
      && pkgup_tool tools/image/make_parted_disk.py --gpt --packages "$part" "$work/pkg.azvol" "$ROW_DIR/fat.img" "$disk" || return 1
    rm -f "${ROW_DIR:?}/fat.img" "${work:?}/pkg.azvol"
}

# The gate's one TPM state, made once a run: swtpm's first start gives a state its seeds, and every TPM row starts from a
# copy of this one, so no row has another's leftovers or keys of its own. 1 = none, the reason in TPM_WHY. TPM_EK_NAME is
# the SHA-256 of its endorsement key's public area (KEYSTORE_TPM_EK_NAME).
tpm_state_new() { # tpm_state_new <state dir>: a fresh copy there, over whatever it held
    local dir="$1" base="$CI_LOG_ABS/par/tpm-state" pid i=0
    if mkdir "$base" 2>/dev/null; then
        mkdir "$base/state"
        swtpm socket --tpm2 --tpmstate dir="$base/state" --server type=unixio,path="$base/data" --flags not-need-init >"$base/swtpm.log" 2>&1 &
        pid=$!
        while [ ! -S "$base/data" ] && [ "$i" -lt 20 ] && kill -0 "$pid" 2>/dev/null; do i=$((i + 1)); sleep 0.5; done
        python3 "$REPO_ROOT/tests/host/tpm-tests/swtpm_ek_name.py" "$base/data" >"$base/ek" 2>"$base/why"
        kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
        : >"$base/done"
    fi
    i=0
    while [ ! -e "$base/done" ] && [ "$i" -lt 60 ]; do i=$((i + 1)); sleep 0.5; done
    TPM_EK_NAME="$(cat "$base/ek" 2>/dev/null)"
    if [ "${#TPM_EK_NAME}" != 64 ] || [ ! -s "$base/state/tpm2-00.permall" ]; then
        TPM_WHY="the gate has no saved TPM state: $(sed -n '$p' "$base/why" 2>/dev/null)"; return 1
    fi
    rm -rf "${dir:?}"
    mkdir -p "$dir" && cp "$base/state/tpm2-00.permall" "$dir/" || { TPM_WHY="no copy of the gate's TPM state in $dir"; return 1; }
}

# swtpm behind a QEMU TPM row, its I/O logged at level 20 for the bus tap. Sets TPM_SWTPM_PID; 1 = not up, the reason in TPM_WHY.
tpm_swtpm_start() { # tpm_swtpm_start <state dir of tpm_state_new> <bus log>
    local dir="$1" bus="$2" i=0
    [ -s "$dir/tpm2-00.permall" ] || { TPM_WHY="$dir holds no TPM state"; return 1; }
    rm -f "${bus:?}" "${dir:?}/sock"
    swtpm socket --tpm2 --tpmstate dir="$dir" --ctrl type=unixio,path="$dir/sock" --terminate \
        --log file="$bus",level=20 >"$dir/swtpm.log" 2>&1 &
    TPM_SWTPM_PID=$!
    while [ ! -S "$dir/sock" ] && [ "$i" -lt 20 ] && kill -0 "$TPM_SWTPM_PID" 2>/dev/null; do i=$((i + 1)); sleep 0.5; done
    [ -S "$dir/sock" ] && return 0
    tpm_swtpm_down
    TPM_WHY="swtpm did not open its socket: $(sed -n 1p "$dir/swtpm.log")"; return 1
}

# tpm_swtpm_start, its failure counted against the row.
tpm_swtpm_up() {
    tpm_swtpm_start "$@" && return 0
    bad; echo "      $TPM_WHY"; return 1
}
tpm_swtpm_down() { kill "$TPM_SWTPM_PID" 2>/dev/null; wait "$TPM_SWTPM_PID" 2>/dev/null; }

# The bus tap (tests/host/tpm-tests/swtpm_bus.py): every root transfer that crossed between QEMU and swtpm went under
# a salted, encrypting session. `read`: at least one such root read too. `idle`: a boot that may send no command at all.
# Prints why not; nothing when clean.
tpm_bus_verdict() { # tpm_bus_verdict <bus log> [read|idle]
    local out
    local -a flags=(--no-root-read)
    case "${2:-}" in read) flags=() ;; idle) flags+=(--idle-ok) ;; esac
    out="$(python3 "$REPO_ROOT/tests/host/tpm-tests/swtpm_bus.py" "$1" ${flags[@]+"${flags[@]}"} 2>&1)" && return 0
    echo "bus tap: $out (bus log kept: $1)"
}
