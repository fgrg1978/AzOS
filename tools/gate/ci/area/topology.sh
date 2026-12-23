# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# Function definitions only: gen_driver.py puts each where the driver has its `#@fn` line.

# otae2e_send <log> <ERE> <payload> <version> [signature file]: send the payload to the guest's
# listener (OTAE2E_PORT) and wait for the guest to say <ERE> in <log>. A
# transfer the guest does not finish in 90 s (measured under a loaded host, 17 on
# 10 cores: the receive window stuck at 222 KB of 256) is dropped and sent
# again, three times. Kept: the cause is not TCP (`tcp_rx_stall` in
# tests/host/net-tests: the window reopens on the first read) but the OTA task
# stuck in the block layer under a host stall; see `net_rx_bulk_row`. The sender's own output is OTAE2E_SENT.
otae2e_send() {
    local log="$1" ere="$2" payload="$3" ver="$4" sig="${5:-}" try spid
    OTAE2E_SENT=""
    for try in 1 2 3; do
        python3 tools/dev/ota_send.py "$payload" 127.0.0.1 --port "$OTAE2E_PORT" --version "$ver" ${sig:+--sig "$sig"} >"$log.sender" 2>&1 &
        spid=$!
        otae2e_wait "$log" "$ere" 90
        local rc=$?
        kill "$spid" 2>/dev/null; wait "$spid" 2>/dev/null
        OTAE2E_SENT="$(cat "$log.sender" 2>/dev/null)"
        [ "$rc" -eq 0 ] && return 0
    done
    return 1
}

# Lazy start (Kconfig LAZY_START): a row that says start = "lazy" is read, refused and woken as the option says.
# On, a best-effort row that serves an endpoint is lazy, and a deadline row, a once-only
# interface, no endpoint, the manager or a kernel host is refused; a call to its endpoint wakes
# it only with a deadline. Off, the word is refused at parse. The tree's rows (a lazy row is
# dormant after load, starts on the first call, is dormant again after a clean end) do not
# depend on the option: the kernel plan never says lazy without it.
lazy_host_cfg() { # lazy_host_cfg <file> <y|n>
    cp "${REPO_ROOT}/config/defconfigs/${GATE_LX_ROBOT_DEFC_RV}.config" "$1"
    if [ "$2" = y ]; then echo 'CONFIG_LAZY_START=y' >>"$1"; else echo '# CONFIG_LAZY_START is not set' >>"$1"; fi
    (cd "$REPO_ROOT" && KCONFIG_CONFIG="$1" python3 -m olddefconfig >/dev/null 2>&1) \
        && if [ "$2" = y ]; then grep -qxF 'CONFIG_LAZY_START=y' "$1"; else grep -qxF '# CONFIG_LAZY_START is not set' "$1"; fi
}
