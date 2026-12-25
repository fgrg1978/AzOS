# shellcheck shell=bash
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#
# The `nicq` pass of vsbench_compare.sh (riscv64) and vsbench_aarch64.sh, which source this file: `nicq-tx-pps` and `nicq-rx-pps`,
# 64-byte frames through a NIC queue the program holds, `Cap<NicQueue>` on AzOS and `AF_XDP` in copy mode on Linux.
#
# It runs only when VSBENCH_LANES names `nicq`. Both kernels boot with two e1000e: the first, on user networking, is eth0 and stays the
# stack's; the other end of the second, eth1, is tools/bench/vsbench_l2_source.py. Two of one model on one bus are numbered in slot
# order by both kernels; AzOS numbers a virtio-net after every PCI NIC, and never hands eth0 over. Under the TCP pass's `-icount` line. The AzOS kernel is
# the product kernel plus the e1000e and the grant by interface name, built apart, so the other passes' kernels do not change.
# The source runs beside the guest: the numbers are not bit-exact. It has to send faster than the guest takes: with nothing lost the
# lane measured the source, and gives no number.
#
# Uses REPO_ROOT and WORK. The caller boots and hands over the logs; nicq_source_start sets NICQ_PORTS.

NICQ_FEATURES="vsbench-row,pci,e1000e"
NICQ_KCONFIG="CONFIG_NET_NIC_QUEUES=y CONFIG_NET_NICQ_ETH_NAMES=y"
NICQ_LANES="nicq-tx-pps nicq-rx-pps"
NICQ_SOURCE_PID=""

nicq_wanted() { printf ',%s,' "$VSBENCH_LANES" | grep -q ',nicq,'; }

# The configuration <in> with what the grant needs, in <out>.
nicq_config() { # nicq_config <in> <out>
    local w
    { grep -v 'CONFIG_NET_NIC_QUEUES\|CONFIG_NET_NICQ_ETH_NAMES' "$1"; printf '%s\n' $NICQ_KCONFIG; } >"$2" \
        && ( cd "$REPO_ROOT" && KCONFIG_CONFIG="$2" python3 -m olddefconfig >/dev/null 2>&1 ) || return 1
    for w in $NICQ_KCONFIG; do grep -qx "$w" "$2" || return 1; done
}

nicq_source_start() { # nicq_source_start <tag>
    rm -f "${WORK:?}/nicq-${1:?}.port"
    python3 "$REPO_ROOT/tools/bench/vsbench_l2_source.py" --port-file "$WORK/nicq-$1.port" --log "$WORK/nicq-$1.source.log" \
        2>"$WORK/nicq-$1.source.err" &
    NICQ_SOURCE_PID=$!
    for _ in $(seq 1 100); do [ -s "$WORK/nicq-$1.port" ] && break; sleep 0.1; done
    NICQ_PORTS="$(cat "$WORK/nicq-$1.port" 2>/dev/null)"
}
nicq_source_stop() {
    [ -n "$NICQ_SOURCE_PID" ] && { kill "$NICQ_SOURCE_PID" 2>/dev/null; wait "$NICQ_SOURCE_PID" 2>/dev/null; }
    NICQ_SOURCE_PID=""
}

nicq_net_args() {
    # The second MAC is bench_core.rs's NICQ_MAC, which vsbench_l2_source.py --self-test compares.
    printf '%s' "-netdev user,id=nq0 -device e1000e,netdev=nq0,mac=52:54:00:12:34:56" \
        " -netdev dgram,id=nq1,local.type=inet,local.host=127.0.0.1,local.port=${NICQ_PORTS#* },remote.type=inet,remote.host=127.0.0.1,remote.port=${NICQ_PORTS% *}" \
        " -device e1000e,netdev=nq1,mac=52:54:00:12:34:57"
}

nicq_value() { # nicq_value <log> <side> <lane>
    tr -d '\r' <"$1" 2>/dev/null | sed -nE "s/.*\[VSBENCH\] $2 +$3 += *([0-9]+) ns.*/\1/p" | sed -n 1p
}

# The pass's table and verdict: both sides have to give both numbers. A Linux image built before the lanes (`make fetch`) has no
# AF_XDP and says so here.
nicq_report() { # nicq_report <azos log> <linux log, or empty>
    local lane a l bad=0 linux="${2:-/dev/null}"
    echo "  vsbench NIC queue lanes, 64-byte frames, ns/op is guest ns per frame (azos = Cap<NicQueue>, linux = AF_XDP copy mode):"
    for lane in $NICQ_LANES; do
        a="$(nicq_value "$1" azos "$lane")"; l="$(nicq_value "$linux" linux "$lane")"
        printf '    %-14s azos %8s   linux %8s\n' "$lane" "${a:--}" "${l:--}"
        [ -n "$a" ] || { echo "vsbench: no azos number for $lane ($1)" >&2; bad=1; }
        [ -z "$2" ] || [ -n "$l" ] || { echo "vsbench: no linux number for $lane ($2)" >&2; bad=1; }
    done
    for lane in "azos $1" "linux $linux"; do
        tr -d '\r' <"${lane#* }" 2>/dev/null | grep -aE '\[VSBENCH\] nicq(-[tr]x-pps)?: |nicq-[tr]x-pps.*FAIL' | sed "s/^/      ${lane%% *}: /"
    done
    return "$bad"
}
