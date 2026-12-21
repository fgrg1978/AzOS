# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# Function definitions only: gen_driver.py puts each where the driver has its `#@fn` line.

# ── The board farm (tools/dev/farm/README.md): the board itself ─────────────────
#
# `board:vf2` builds the development test kernel (`make vf2-ktest`), serves it
# over TFTP, power-cycles the board and judges the ktest TAP on its console;
# `board:vf2 pstore boot counter` does the pstore smoke across the warm reboot
# (`make vf2-pstore`). No QEMU: the machine is a real board. A host with no
# [vf2] entry in tools/dev/farm/boards.ini (no board attached) SKIPs both with the
# reason: `farm.py check` exits 3. The kernel is built in target/farm, so the
# QEMU rows' `release/kernel` is not replaced.
# Canary (not runnable without a board): a ktest that returns Err on the board
# turns `board:vf2` red with `not ok: <name>`; tools/dev/test_farm.py holds the
# same verdicts against synthetic logs and a fake board.
farm_board_row() { # <label> <make target>
    local label="$1" target="$2" out rc=0 log
    out="$(python3 "${REPO_ROOT}/tools/dev/farm/farm.py" check 2>&1)" || rc=$?
    if [ "$rc" -eq 3 ]; then
        skip_row "$label"; printf "  %-26s%s\n" "${label}..." "SKIP (${out#\[farm\] })"; return 0
    fi
    printf "  %-26s" "${label}..."
    if [ "$rc" -ne 0 ]; then bad; printf '%s\n' "$out" | sed 's/^/      /'; return; fi
    mkdir -p "$CI_LOG_DIR"
    log="$CI_LOG_DIR/farm-${target}.log"
    if make -C "$REPO_ROOT" "$target" >"$log" 2>&1; then
        ok; rm -f "$log"
    else
        bad; grep -aE '^\[farm\]|^make: \*\*\*|^error' "$log" | sed -n '1,6p' | sed 's/^/      /'
        echo "      log kept: $log"
    fi
}
