#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# QEMU's own device tree with CPUs that differ: the first half are the small
# ones, with a shared clock per cluster. On riscv64 the last CPU also lacks Zbb.
# asym_dtb.sh <rv|arm> <cpus> <out> [--patch-existing]
set -e
isa="$1" n="$2" out="$3"
if [ "${4:-}" != --patch-existing ]; then
    if [ "$isa" = rv ]; then
        qemu-system-riscv64 -machine virt,dumpdtb="$out" -nographic -bios default -smp "$n" >/dev/null 2>&1
    else
        "$(dirname "$0")/qemu_a64.py" --tcg -M virt,gic-version=3,dumpdtb="$out" -cpu max,pauth=on -smp "$n" -nographic >/dev/null 2>&1
    fi
fi

map=/cpus/cpu-map
if fdtget -l "$out" "$map" >/dev/null 2>&1; then
    fdtput -r "$out" "$map"
fi
fdtput -c "$out" "$map"
for cluster in 1 0; do
    fdtput -c "$out" "$map/cluster$cluster" "/opp-table-$cluster"
    fdtput -t s "$out" "/opp-table-$cluster" compatible operating-points-v2
    fdtput "$out" "/opp-table-$cluster" opp-shared
    # Keep the synthetic table phandles away from QEMU's CPU and device phandles.
    fdtput -t x "$out" "/opp-table-$cluster" phandle "7000000$cluster"
done

add_opp() {
    local node="/opp-table-$1/opp-$2"
    fdtput -c "$out" "$node"
    fdtput -t u "$out" "$node" opp-hz 0 "$2"
    fdtput -t u "$out" "$node" opp-microvolt "$3"
    fdtput -t u "$out" "$node" opp-microwatt "$4"
}
# Equal top frequencies preserve the 512:1024 speed ratio in the energy model.
add_opp 0 1200000000 900000 400000
add_opp 0 800000000 800000 200000
add_opp 0 400000000 700000 100000
add_opp 1 1200000000 1050000 1600000
add_opp 1 1000000000 950000 1000000
add_opp 1 600000000 850000 500000

# fdtput prepends new nodes, so create cores in reverse order.
c="$n"
while [ "$c" -gt 0 ]; do
    c=$((c - 1))
    cluster=0 core="$c" cap=512
    if [ "$c" -ge $((n / 2)) ]; then
        cluster=1 core=$((c - n / 2)) cap=1024
    fi
    cpu="/cpus/cpu@$(printf '%x' "$c")"
    leaf="$map/cluster$cluster/core$core"
    phandle=$(fdtget -t x "$out" "$cpu" phandle)
    fdtput -c "$out" "$leaf"
    fdtput -t x "$out" "$leaf" cpu "$phandle"
    fdtput -t i "$out" "$cpu" capacity-dmips-mhz "$cap"
    fdtput -t x "$out" "$cpu" operating-points-v2 "7000000$cluster"
done
if [ "$isa" = rv ]; then
    last="/cpus/cpu@$(printf '%x' "$((n - 1))")"
    fdtput -t s "$out" "$last" riscv,isa "$(fdtget -t s "$out" "$last" riscv,isa | sed 's/_zbb_/_/')"
    set --
    for w in $(fdtget -t s "$out" "$last" riscv,isa-extensions); do
        [ "$w" = zbb ] || set -- "$@" "$w"
    done
    fdtput -t s "$out" "$last" riscv,isa-extensions "$@"
fi
