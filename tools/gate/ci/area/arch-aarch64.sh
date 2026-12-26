# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# Function definitions only: gen_driver.py puts each where the driver has its `#@fn` line.

# QEMU's usual 32-byte rng-seed is short of a full pool seed. Keep the
# machine's own tree and vary just this property in the firmware control.
entropy_firmware_dtb() { # <isa> <path> <firmware|missing>
    local isa="$1" dtb="$2" mode="$3"
    local -a machine nic=(-netdev user,id=n0 -device virtio-net-device,netdev=n0)
    if [ "$isa" = riscv64 ]; then
        machine=("$QEMU_RV" -machine "virt,dumpdtb=$dtb" -bios default)
    else
        machine=("$QEMU_A64" -M "virt,gic-version=3,dumpdtb=$dtb" -cpu max,pauth=on)
    fi
    python3 tools/gate/step_timeout.py --name "entropy $isa DTB" --build 30 -- "${machine[@]}" -smp 2 -nographic -global virtio-mmio.force-legacy=false "${nic[@]}" >/dev/null || return 1
    if [ "$mode" = missing ]; then
        fdtput -d "$dtb" /chosen rng-seed
    else
        # Public fixture bytes, for this disposable VM only.
        fdtput -t bx "$dtb" /chosen rng-seed $(printf 'a5 %.0s' {1..64})
    fi
}

entropy_boot_verdict() { # <log> <mode> <deadline ms>
    local log="$1" mode="$2" wait_ms="$3" elapsed
    local dt='[ENTROPY] device tree rng-seed:' jit='[ENTROPY] jitter batches:'
    grep -aqF '[SCHED] Starting scheduler on boot CPU' "$log" || { echo "incomplete boot"; return 1; }
    if grep -aqE 'KERNEL PANIC|\[FATAL\]|\[X86-TRAP\]|AARCH64-TRAP\] unhandled' "$log"; then
        echo "kernel fault"; return 1
    fi
    if grep -aqE '\[ENTROPY\] (pool seeded:|cpu source:|TPM source:|persisted seed: mixed)' "$log"; then
        echo "unexpected entropy source"; return 1
    fi
    if [ "$mode" = firmware ]; then
        grep -aqF "$dt 64 bytes mixed, credited 64" "$log" || { echo "missing firmware credit"; return 1; }
    elif grep -aqF "$dt" "$log"; then
        echo "unexpected DT input"; return 1
    fi
    case "$mode" in
        jitter)
            grep -aqE '\[ENTROPY\] jitter batches: [1-4], credited [1-9][0-9]*' "$log" ||
                { echo "no healthy jitter credit"; return 1; } ;;
        mix)
            grep -aqE '\[ENTROPY\] jitter batches: 1, credited 0[[:space:]]*$' "$log" ||
                { echo "missing mix-only jitter batch"; return 1; } ;;
        *)
            if grep -aqF "$jit" "$log"; then echo "unexpected jitter input"; return 1; fi ;;
    esac
    case "$mode" in
        firmware|jitter)
            grep -aqF '[SEC] Stack canary drawn from the entropy pool' "$log" &&
                ! grep -aqF '[ENTROPY] DEGRADED' "$log" || { echo "pool failed to seed"; return 1; } ;;
        *)
            grep -aqF '[SEC] Stack canary drawn from the UNSEEDED pool' "$log" ||
                { echo "missing unseeded draw"; return 1; }
            if [ "$mode" = open ]; then
                grep -aqE 'DEGRADED: pool unseeded after [0-9]+ ms; network services allowed' "$log" ||
                    { echo "missing General decision"; return 1; }
            else
                elapsed="$(sed -n 's/.*DEGRADED: pool unseeded after \([0-9][0-9]*\) ms; network services off.*/\1/p' "$log")"
                [ "${elapsed:-0}" -ge "$wait_ms" ] && [ "$elapsed" -lt 1500 ] ||
                    { echo "missed guest deadline ($elapsed ms)"; return 1; }
                grep -aqF '[NET] off: entropy pool unseeded' "$log" &&
                    ! grep -aqE '\[NET\] Stack ready|Created net-poll task|Auto-recv task created' "$log" ||
                    { echo "network suppression failed"; return 1; }
                return 0
            fi ;;
    esac
    grep -aqF '[NET] Stack ready' "$log" && grep -aqF 'Created net-poll task' "$log" ||
        { echo "NIC or poller did not start"; return 1; }
}

# F3: a split image halts, naming the reason, instead of letting a secondary
# bypass the monitor. QEMU `virt` has neither a spin table nor a missing
# conduit, so the runtime canary `hyp-fake-*` makes the input look so and the
# real halt runs. Canary: `hyp-halt-skip` as well, the boot goes on past it.
hyp_halt_row() { # hyp_halt_row <label> <fake> <want: pass|canary> <marker>
    local label="$1" fake="$2" want="$3" marker="$4" app="canary=$2"
    [ "$want" = canary ] && app="canary=$2,hyp-halt-skip"
    #@slot hyp_monitor_row_2
}
