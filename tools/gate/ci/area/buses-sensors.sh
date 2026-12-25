# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# Function definitions only: gen_driver.py puts each where the driver has its `#@fn` line.

# swtpm behind a QEMU TPM row, its I/O logged at level 20 for the bus tap. Sets TPM_SWTPM_PID; 1 = no socket (reported).
tpm_swtpm_up() { # tpm_swtpm_up <state dir> <bus log>
    local tdir="$1" bus="$2" i=0
    rm -f "$bus"
    swtpm socket --tpm2 --tpmstate dir="$tdir" --ctrl type=unixio,path="$tdir/sock" --terminate \
        --log file="$bus",level=20 >"$ROW_DIR/swtpm.log" 2>&1 &
    TPM_SWTPM_PID=$!
    while [ ! -S "$tdir/sock" ] && [ "$i" -lt 20 ] && kill -0 "$TPM_SWTPM_PID" 2>/dev/null; do i=$((i + 1)); sleep 0.5; done
    [ -S "$tdir/sock" ] && return 0
    tpm_swtpm_down
    bad; echo "      swtpm did not open its socket"; sed -n 1,3p "$ROW_DIR/swtpm.log" | sed 's/^/      /'; return 1
}
tpm_swtpm_down() { kill "$TPM_SWTPM_PID" 2>/dev/null; wait "$TPM_SWTPM_PID" 2>/dev/null; }

# The bus tap (tests/host/tpm-tests/swtpm_bus.py): every root transfer that crossed between QEMU and swtpm went under
# a salted, encrypting session. `read`: at least one such root read too. Prints why not; nothing when clean.
tpm_bus_verdict() { # tpm_bus_verdict <bus log> [read]
    local out flag=--no-root-read
    [ "${2:-}" = read ] && flag=
    out="$(python3 tests/host/tpm-tests/swtpm_bus.py "$1" $flag 2>&1)" && return 0
    echo "bus tap: $out (bus log kept: $1)"
}
