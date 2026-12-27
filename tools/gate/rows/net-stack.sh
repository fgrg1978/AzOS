# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez


# gate-slot: host_cfg_row 860
gate_rows_nicq_groups_mutants() {
# The multicast groups a ring-3 holder names on its NIC queue (QUEUE_NICQ_FILTER).
host_job mutant_row "nicq: groups outlive their holder canary" nicq-groups-outlive-holder
host_job mutant_row "nicq: named groups ignored canary" nicq-groups-ignored
} # gate rows

# gate-slot: host_cfg_row 860
gate_rows_mcp_json_mutants() {
host_job mutant_row "mcp: a relayed float written as an int canary" mcp-float-written-as-int
} # gate rows

# gate-slot: aarch64_net_probe_row 10
gate_rows_aarch64_net_probe_row() {
# ── aarch64 networking (aarch64 parity program, network bring-up task) ──────
#
# riscv64's `kernel_main` brings up `azos_drv_virtio::virtio::net`, applies
# the configured address, and runs a dedicated `net-poll` task; aarch64's own
# `kernel_main` never called any of it (its own comments said so directly —
# "no network bring-up on aarch64"). Both ISAs now go through the SAME shared
# functions (`install_net_config`/`install_net`, `net_poll_task` — see
# `kernel/src/boot/net.rs`'s own doc comments on each), called from each
# `kernel_main` rather than a second copy. These two rows are aarch64's
# twin of riscv64's `-netdev user,...` scenarios, over virtio-mmio (not
# PCI) — `-global virtio-mmio.force-legacy=false` matches the blk row above
# so the NIC negotiates the SAME (modern, v2) transport the driver has
# actually been run against on this ISA, not legacy v1.
#
# Diskless on purpose for the first row (riscv64's own DHCP row boots
# diskless too): device bring-up must not depend on a disk being present.
aarch64_net_probe_row() {
    local label="aarch64 network: NIC found + MAC"
    printf "  %-26s" "${label}..."
    local log="$CI_LOG_DIR/$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-').log"
    mkdir -p "$CI_LOG_DIR"; rm -f "$log"
    if [ ! -f "$A64_IMG" ]; then bad; echo "      not built: $A64_IMG"; return; fi
    local img_copy="$CI_LOG_DIR/kernel-aarch64-netprobe.img"
    cp "$A64_IMG" "$img_copy"
    par_ready
    "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 2 -nographic \
        -kernel "$img_copy" \
        -global virtio-mmio.force-legacy=false \
        -netdev user,id=net0 -device virtio-net-device,netdev=net0 \
        >"$log" 2>&1 &
    local pid=$! i=0
    # Wait for the LAST line this row asserts (net-poll actually running),
    # not for its creation: the row used to stop at "Created net-poll task"
    # and then assert "Phase U1 ... started", which is printed ~50 lines
    # later once the scheduler runs it. Added boot lines moved it past the
    # kill point (gate 187: "created but never actually ran" on a kernel that
    # runs it at boot line 233 when left alone).
    while [ "$i" -lt 60 ]; do
        grep -aqF "[NET-POLL] Phase U1: dedicated network polling task started" "$log" 2>/dev/null && break
        grep -aq "AARCH64-TRAP\] unhandled" "$log" 2>/dev/null && break
        grep -aq "FAILED:" "$log" 2>/dev/null && break
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 0.5
    done
    kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    if grep -aq "AARCH64-TRAP\] unhandled" "$log" 2>/dev/null; then
        bad; echo "      the kernel took an exception"
        grep -a "AARCH64-TRAP" "$log" | tr -d '\r' | sed 's|^|        |'
        echo "      log kept: $log"; return
    fi
    if grep -aq "FAILED:" "$log" 2>/dev/null; then
        bad; echo "      the boot log reported a failure:"
        grep -a "FAILED:" "$log" | tr -d '\r' | sed 's|^|        |'
        echo "      log kept: $log"; return
    fi
    # The MAC is read back off the device (2 aligned 32-bit config-space
    # words, unpacked) and asserted against the EXACT value QEMU's SLIRP NIC
    # gives this scenario's `-netdev user` on this command line
    # (52:54:00:12:34:56 — its fixed default, no `mac=` override above).
    #
    # A generic "six hex-pair octets" regex was tried first and does NOT
    # discriminate: hand-verified this task by reverting `net.rs`'s MAC read
    # to the historical per-byte low-byte-of-word bug that read-back
    # function's own doc comment describes (offsets 1/2/3 of the config
    # space are unaligned, so `mmio_read` rounds them down to offset 0 and
    # every one of those three bytes reads back as MAC[0]) — the generic
    # regex still matched the resulting `52:52:52:52:34:34`, a MAC this
    # guest does not own. The exact-string check below fails on that same
    # binary; reverting the bug makes it pass again.
    if ! grep -aqF "[NET] VirtIO net: MAC 52:54:00:12:34:56" "$log" 2>/dev/null; then
        bad; echo "      no MAC read back from the device (or the wrong one)"
        grep -a "VirtIO net: MAC" "$log" | tr -d '\r' | sed 's|^|        |'
        echo "      log kept: $log"; return
    fi
    if ! grep -aqF "[NET] VirtIO net OK" "$log" 2>/dev/null; then
        bad; echo "      NIC probe did not report OK"
        echo "      log kept: $log"; return
    fi
    # Address configuration: `install_net_config` ran and `net_init` brought
    # the stack up (both shared with riscv64 — see their own doc comments).
    if ! grep -aqE '\[CFG\] net: [0-9]+\.[0-9]+\.[0-9]+\.[0-9]+ gw [0-9]+\.[0-9]+\.[0-9]+\.[0-9]+' "$log" 2>/dev/null; then
        bad; echo "      no [CFG] net: address line"
        echo "      log kept: $log"; return
    fi
    if ! grep -aqF "[NET] Stack ready" "$log" 2>/dev/null; then
        bad; echo "      net_init() never reported the stack ready"
        echo "      log kept: $log"; return
    fi
    # net-poll: shared with riscv64, but pinned to the LAST ONLINE hart here
    # (this board's -smp varies across rows) rather than a literal 3 — see
    # `net_poll_task`'s own call site in `kernel_main` for why. -smp 2 above
    # means hart 1.
    if ! grep -aqF "[SCHED] Created net-poll task (IO-wait, <= sched_hz=100 Hz) [hart 1]" "$log" 2>/dev/null; then
        bad; echo "      net-poll task was not created on the expected hart"
        echo "      log kept: $log"; return
    fi
    if ! grep -aqF "[NET-POLL] Phase U1: dedicated network polling task started" "$log" 2>/dev/null; then
        bad; echo "      net-poll task was created but never actually ran"
        echo "      log kept: $log"; return
    fi
    ok; rm -f "$log"
}
par "aarch64 network: NIC found + MAC" aarch64_net_probe_row

# aarch64's twin of riscv64's `network: DHCP lease` row (`run_dhcp_smoke` —
# shared code, see its own doc comment). Needs its OWN build+image: the
# `dhcp-smoke` feature changes `kernel_main`'s boot sequence, so reusing
# `$A64_IMG` here would be exactly the stale-binary trap this project's own
# notes warn about (a build failure leaving the PREVIOUS image for this row
# to boot and report a verdict for). Deleted before rebuilding for the same
# reason `$A64_IMG` itself is.
aarch64_dhcp_row() {
    local label="aarch64 network: DHCP lease"
    printf "  %-26s" "${label}..."
    local log="$CI_LOG_DIR/$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-').log"
    mkdir -p "$CI_LOG_DIR"; rm -f "$log"
    local dhcp_kernel="$AZOS_OUT/target/aarch64-unknown-none-softfloat/release/kernel"
    local dhcp_img="$AZOS_OUT/target/aarch64-unknown-none-softfloat/release/kernel-dhcp-smoke.img"
    rm -f "$dhcp_kernel" "$dhcp_img"
    local build_out
    if ! build_out="$(env -u RUSTFLAGS -u CARGO_BUILD_RUSTFLAGS KCONFIG_CONFIG="$AARCH64_CONFIG" "$CARGO" build --release \
            --target aarch64-unknown-none-softfloat -p azos_kernel --select dhcp-smoke \
            --config 'build.rustflags=["-C","link-arg=-Tarch/aarch64/boot/linker-aarch64.ld"]' 2>&1)" \
       || printf '%s\n' "$build_out" | grep -E "^(error|warning)" | qgrep -vqE "$A64_KNOWN_NOISE" \
       || [ ! -f "$dhcp_kernel" ]; then
        bad; echo "      dhcp-smoke aarch64 kernel did NOT build:"
        printf '%s\n' "$build_out" | grep -E "^(error|warning)" | grep -vE "$A64_KNOWN_NOISE" | head -5
        return
    fi
    local a64_objcopy
    a64_objcopy="$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin/llvm-objcopy"
    if [ ! -x "$a64_objcopy" ] || ! "$a64_objcopy" -O binary "$dhcp_kernel" "$dhcp_img" \
       || [ ! -f "$dhcp_img" ]; then
        bad; echo "      llvm-objcopy not found or ELF -> .img failed"
        return
    fi
    local img_copy="$CI_LOG_DIR/kernel-aarch64-dhcp.img"
    cp "$dhcp_img" "$img_copy"
    par_ready
    "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 2 -nographic \
        -kernel "$img_copy" \
        -global virtio-mmio.force-legacy=false \
        -netdev user,id=net0 -device virtio-net-device,netdev=net0 \
        >"$log" 2>&1 &
    local pid=$! i=0
    while [ "$i" -lt 60 ]; do
        grep -aqE "\[DHCPSMOKE\] (PASS|FAIL)" "$log" 2>/dev/null && break
        grep -aq "AARCH64-TRAP\] unhandled" "$log" 2>/dev/null && break
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 0.5
    done
    kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    if grep -aq "AARCH64-TRAP\] unhandled" "$log" 2>/dev/null; then
        bad; echo "      the kernel took an exception"
        grep -a "AARCH64-TRAP" "$log" | tr -d '\r' | sed 's|^|        |'
        echo "      log kept: $log"; return
    fi
    if ! grep -aqF "[DHCPSMOKE] PASS" "$log" 2>/dev/null; then
        bad; echo "      DHCP smoke did not PASS:"
        grep -a "DHCPSMOKE\]" "$log" | tr -d '\r' | sed 's|^|        |'
        echo "      log kept: $log"; return
    fi
    ok; rm -f "$log" "$dhcp_kernel" "$dhcp_img"
}
par "aarch64 network: DHCP lease" aarch64_dhcp_row

# IO-QUEUES N1: virtio-net TX doorbell batching. The boot self-check
# (Kconfig NET_TX_BATCH_SELFCHECK, kernel/src/boot/net.rs) queues three frames
# inside one TX batch and counts doorbell decisions (rung, or skipped on the
# device's NO_NOTIFY): none inside the batch, one at its end. Decisions, not
# doorbells, so the device's timing cannot move the line. Canary row: the
# runtime canary `canary=net-kick-per-frame` (a doorbell per frame) must turn
# it to "in batch 3, at flush 0: FAIL". Defined here, used for arm below and
# for rv in the network block.
net_tx_batch_row() { # net_tx_batch_row <label> <rv|arm> <PASS|FAIL> [kernel command line]
    local label="$1" isa="$2" want="$3" app="${4:-}"
    printf "  %-26s" "${label}..."
    mkdir -p "$CI_LOG_DIR"
    local log img
    log="$CI_LOG_DIR/$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-').log"
    rm -f "$log"
    if [ "$isa" = rv ]; then
        kbuild "qemu" || { bad; echo "      riscv64 --features qemu did not build"; return; }
        img="$CI_LOG_DIR/kernel-txbatch-${want}-rv.elf"; cp "$KERNEL" "$img"
    else
        [ -f "$A64_IMG" ] || { bad; echo "      not built: $A64_IMG"; return; }
        img="$CI_LOG_DIR/kernel-txbatch-${want}-arm.img"; cp "$A64_IMG" "$img"
    fi
    par_ready
    if [ "$isa" = rv ]; then
        "$QEMU_RV" -machine virt -nographic -bios default -kernel "$img" ${app:+-append "$app"} \
            -netdev user,id=net0 -device virtio-net-device,netdev=net0 </dev/null >"$log" 2>&1 &
    else
        "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 2 -nographic \
            -kernel "$img" ${app:+-append "$app"} -global virtio-mmio.force-legacy=false \
            -netdev user,id=net0 -device virtio-net-device,netdev=net0 </dev/null >"$log" 2>&1 &
    fi
    local pid=$! i=0
    while [ "$i" -lt 120 ]; do
        grep -aqE "\[NET\] TX batch self-check: .*(PASS|FAIL)" "$log" 2>/dev/null && break
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 0.5
    done
    kill "$pid" 2>/dev/null; sleep 1; kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    rm -f "$img"
    local line
    line="$(tr -d '\r' < "$log" | grep -a '\[NET\] TX batch self-check:' | sed -n 1p)"
    if [ "$want" = PASS ] \
       && printf '%s\n' "$line" | grep -qE ': 3 frames, doorbell decisions in batch 0, at flush 1: PASS$'; then
        ok; rm -f "$log"
    elif [ "$want" = FAIL ] && grep -aqF "[CANARY] net-kick-per-frame: one doorbell per frame" "$log" \
       && printf '%s\n' "$line" | grep -qE ': 3 frames, doorbell decisions in batch 3, at flush 0: FAIL$'; then
        ok; rm -f "$log"
    else
        bad; echo "      expected the TX batch self-check to $want, got: ${line:-no self-check line}"
        echo "      log kept: $log"
    fi
}
par "aarch64 network: TX doorbell batching" net_tx_batch_row "aarch64 network: TX doorbell batching" arm PASS
par "aarch64 network: TX batch canary" net_tx_batch_row "aarch64 network: TX batch canary" arm FAIL "canary=net-kick-per-frame"
} # gate rows

# gate-slot: net_rx_bulk_row 10
gate_rows_net_rx_bulk_row() {
# ── TCP receive: a bulk transfer into a reader that is slower than the link ──
#
# `<isa>: TCP receive 1 MiB, slow reader`. The host sends 1 MiB (eight times the
# 128 KiB receive ring) through SLIRP into the OTA listener, the way
# `tools/dev/ota_send.py` sends an update, and the transfer must FINISH: the CRC is
# right, the 1 MiB is on the volume byte for byte, and nothing is resent (the
# `otae2e_send` retry is not used here).
#
# The reader is the OTA task writing 4 KiB at a time through the FAT32 volume to
# a virtio-blk disk: about 290 KB/s on a quiet host (3.6 s for the 1 MiB,
# measured by hand, riscv64), against a link that moves it in milliseconds. So
# the ring is full and the advertised window zero over and over; the window
# reopening each time the reader drains is what the row waits on. The unit of
# that rule is `tests/host/net-tests` (tcp_rx_stall: slow, paused and lost-update
# readers against a BSD-style sender).
#
# What this row does NOT cover, and why it exists anyway: a transfer into which
# the HOST inserts a stall (`kill -STOP` of the QEMU for 1-2 s, a few times
# during the 1 MiB; 20-10, riscv64) fails in about one run in three, and not in
# TCP. Two block-layer outcomes, read over the QEMU gdbstub:
#   * the virtio-blk request in flight when the guest's clock jumped has used up
#     its 500 ms budget (`BLK_TIMEOUT_US`) and the driver latches itself dead
#     ("[VIRTIO-BLK] Error: request timeout - device reset, block I/O disabled");
#     the install then fails;
#   * rarer (2 of ~20): the OTA task sits blocked for good with the ring full
#     and SLIRP sending 1-byte probes at a zero window. It is parked in
#     `ReqQueue::sleep`'s non-reaper arm (`crates/drivers/block/src/queue.rs`,
#     `self.done.wait_if`, called from a FAT directory-scan sector read under
#     `vfs_write`), state Blocked/WaitQueue, no wake stamp, while `GLOBAL.done`
#     holds no waiter (count 0: the pop happened), `reaper` is clear, no slot is
#     in flight, and `done_epoch` has moved 300 signals past the epoch the task
#     went to sleep on. A lost wake-up of a WaitQueue waiter, in
#     `wq_wake_by_tid` / `wake_transition` (`crates/core/sched`), with no
#     timeout behind it. The system is otherwise alive (NTP syncs, the ring-3
#     GPIO driver runs), which is the "zero window and AQ3 failing together" of
#     the 20-10 ota-e2e run.
# This row is the quiet-host baseline those stalls are measured against.
net_rx_bulk_row() { # net_rx_bulk_row <riscv64|aarch64>
    local isa="$1" label="$1: TCP receive 1 MiB, slow reader"
    printf "  %-26s" "${label}..."
    mkdir -p "$CI_LOG_DIR"
    local work="$CI_LOG_DIR/netrx-$isa" kimg disk payload got spid t0
    rm -rf "$work"; mkdir -p "$work"
    kimg="$work/kernel"; disk="$work/disk.img"; payload="$work/payload.bin"; got="$work/KERN_B.BIN"
    floor_kernel "$isa" "" "$kimg" || { bad; echo "      $isa kernel (qemu) did not build"; return; }
    floor_volume "$isa" "$disk" || { bad; echo "      the volume did not build"; return; }
    if ! python3 -c "import random; random.seed(0x52583150); open('$payload', 'wb').write(random.randbytes(1 << 20))" \
       || ! otae2e_listen "$disk"; then
        bad; echo "      could not prepare the payload and the volume $disk"; return
    fi
    par_ready

    if ! otae2e_qemu "$isa" "$kimg" "$disk" "$work/boot.log" net; then
        bad; echo "      QEMU did not start (log: $work/boot.log)"; return
    fi
    if ! otae2e_wait "$work/boot.log" '\[OTA\] Listening on port 8080' 150; then
        otae2e_stop; bad; echo "      the OTA listener never came up:"
        grep -a "OTA\]\|NET\]\|PANIC" "$work/boot.log" | tr -d '\r' | sed -n '1,12p' | sed 's/^/        /'
        echo "      log kept: $work/boot.log"; return
    fi
    # Not before the boot is confirmed: the receive refuses a push until then.
    if ! otae2e_wait "$work/boot.log" '\[OTA\] Boot marked good' 300; then
        otae2e_stop; bad; echo "      the boot never confirmed itself (log kept: $work/boot.log)"; return
    fi
    python3 tools/dev/ota_send.py "$payload" 127.0.0.1 --port "$OTAE2E_PORT" --version 2 >"$work/sender.log" 2>&1 &
    spid=$!
    t0=$SECONDS
    # Once, no resend: 600 s is far past a quiet host's seconds, and a loaded
    # one's tens of seconds (24 s measured at a load of 90 on 10 cores).
    otae2e_wait "$work/boot.log" '\[OTA\] (CRC OK|CRC MISMATCH|INCOMPLETE|Connection lost|Payload idle)' 600
    kill "$spid" 2>/dev/null; wait "$spid" 2>/dev/null
    otae2e_stop
    if ! grep -aqF "[OTA] CRC OK — 1048576 bytes written to slot B" "$work/boot.log" \
       || otae2e_trap "$work/boot.log" \
       || ! mcopy -n -i "$disk" ::KERN_B.BIN "$got" 2>/dev/null \
       || ! cmp -s "$payload" "$got"; then
        bad; echo "      the 1 MiB transfer did not finish intact ($((SECONDS - t0)) s after the send began):"
        sed 's/^/        sender: /' "$work/sender.log"
        grep -a "\[OTA\]" "$work/boot.log" | tr -d '\r' | grep -av '#####' | sed -n '1,14p' | sed 's/^/        /'
        grep -a "VIRTIO-BLK\] Error\|BLK\] device is dead" "$work/boot.log" | tr -d '\r' | sed -n '1,3p' | sed 's/^/        /'
        echo "      log kept: $work/boot.log"; return
    fi
    ok; rm -rf "$work"
}
} # gate rows

# gate-slot: udp_empty_canary_row 10
gate_rows_udp_empty_canary_row() {
# `udp-recv-zero-canary`: the stack answers 0 again for an empty queue. abitest's
# `udp empty:` checks send an empty datagram and a non-empty one and read both;
# the empty-queue check (`Again`) must be red, the sends must still pass.
udp_empty_canary_row() { # <label> <isa: rv|arm>
    local label="$1" isa="$2" feats="qemu,udp-recv-zero-canary"
    printf "  %-26s" "${label}..."
    mkdir -p "$CI_LOG_DIR"
    local slug log kcopy dcopy
    slug="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-' | sed 's/--*/-/g; s/^-//; s/-$//')"
    log="$CI_LOG_DIR/${slug}.log"; kcopy="$CI_LOG_DIR/${slug}-kernel"; dcopy="$CI_LOG_DIR/${slug}-disk.img"
    rm -f "$log" "$kcopy" "$dcopy"
    if [ "$isa" = rv ]; then
        if ! kbuild "$feats"; then bad; echo "      riscv64 kernel ($feats) did not build"; return; fi
        cp "$KERNEL" "$kcopy"; row_disk $AZOS_OUT/build/disk-abitest.img "$dcopy"
        par_ready
        "$QEMU_RV" -machine virt -nographic -bios default -kernel "$kcopy" -smp 4 \
            -global virtio-mmio.force-legacy=false \
            -drive file="$dcopy",if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
    else
        if ! a64_kbuild "$feats"; then bad; echo "      aarch64 kernel ($feats) did not build"; return; fi
        cp "$A64_IMG" "$kcopy"; row_disk $AZOS_OUT/build/disk-aarch64-abitest.img "$dcopy" || { bad; echo "      disk image build failed: make $AZOS_OUT/build/disk-aarch64-abitest.img"; return; }
        par_ready
        "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 2 -nographic \
            -kernel "$kcopy" -global virtio-mmio.force-legacy=false \
            -drive file="$dcopy",if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
    fi
    local pid=$! i=0 fault='panic|\[FATAL\]|AARCH64-TRAP\] unhandled'
    while [ "$i" -lt 180 ]; do
        grep -aqE "ABITEST\] [0-9]+ check\(s\) run" "$log" 2>/dev/null && break
        grep -aqiE "$fault" "$log" 2>/dev/null && break
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 1
    done
    sleep 1; kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    rm -f "$kcopy" "$dcopy"
    udp_empty_canary_judge "$log"
}
} # gate rows

# gate-slot: tcp_accept_ring_row 10
gate_rows_tcp_accept_ring_row() {
tcp_accept_ring_row() { # <label> <isa: rv|arm>
    local label="$1" isa="$2" feats="qemu"
    printf "  %-26s" "${label}..."
    mkdir -p "$CI_LOG_DIR"
    local slug log kcopy dcopy
    slug="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-' | sed 's/--*/-/g; s/^-//; s/-$//')"
    log="$CI_LOG_DIR/${slug}.log"; kcopy="$CI_LOG_DIR/${slug}-kernel"; dcopy="$CI_LOG_DIR/${slug}-disk.img"
    rm -f "$log" "$kcopy" "$dcopy"
    if [ "$isa" = rv ]; then
        if ! kbuild "$feats"; then bad; echo "      riscv64 kernel ($feats) did not build"; return; fi
        cp "$KERNEL" "$kcopy"; row_disk $AZOS_OUT/build/disk-abitest.img "$dcopy"
        tcp_ring_mark "$dcopy" || { bad; echo "      could not put the mode marker on the disk copy"; return; }
        par_ready
        "$QEMU_RV" -machine virt -nographic -bios default -kernel "$kcopy" -smp 4 \
            -global virtio-mmio.force-legacy=false \
            -drive file="$dcopy",if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
    else
        if ! a64_kbuild "$feats"; then bad; echo "      aarch64 kernel ($feats) did not build"; return; fi
        cp "$A64_IMG" "$kcopy"; row_disk $AZOS_OUT/build/disk-aarch64-abitest.img "$dcopy" || { bad; echo "      disk image build failed: make $AZOS_OUT/build/disk-aarch64-abitest.img"; return; }
        tcp_ring_mark "$dcopy" || { bad; echo "      could not put the mode marker on the disk copy"; return; }
        par_ready
        "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 2 -nographic \
            -kernel "$kcopy" -global virtio-mmio.force-legacy=false \
            -drive file="$dcopy",if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
    fi
    local pid=$! i=0 fault='panic|\[FATAL\]|AARCH64-TRAP\] unhandled'
    while [ "$i" -lt 180 ]; do
        grep -aqE "ABITEST\] [0-9]+ check\(s\) run" "$log" 2>/dev/null && break
        grep -aqiE "$fault" "$log" 2>/dev/null && break
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 1
    done
    sleep 1; kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    rm -f "$kcopy" "$dcopy"
    local why="" w
    if grep -aqiE "$fault" "$log" 2>/dev/null; then
        why="the kernel faulted: $(grep -aiE -m1 "$fault" "$log" | tr -d '\r')"
    elif ! grep -aqF "[ABITEST] mode: tcp accept via ring" "$log"; then
        why="abitest did not take the tcp accept via ring mode"
    elif grep -aq '\[ABITEST\]  FAIL  tcp: accept via ring: ' "$log"; then
        why="$(grep -a -m1 '\[ABITEST\]  FAIL  tcp: accept via ring: ' "$log" | tr -d '\r')"
    else
        for w in "the listener listens" "the entry queued" "the connect completed" \
                 "the client sends a byte" "the accept's completion carries a handle" "it arrives on the accepted handle"; do
            grep -aqF "[ABITEST]   ok   tcp: accept via ring: $w" "$log" || { why="tcp: accept via ring: $w did not print ok"; break; }
        done
    fi
    if [ -z "$why" ]; then ok; rm -f "$log"; return; fi
    bad; echo "      $why"
    echo "      log kept: $log"
}
par_row tcp_accept_ring_row "tcp: accept via ring (rv)"  rv
par_row tcp_accept_ring_row "tcp: accept via ring (arm)" arm
par_row udp_empty_canary_row "udp: canary, empty queue answers 0 (rv)"  rv
par_row udp_empty_canary_row "udp: canary, empty queue answers 0 (arm)" arm
} # gate rows

# gate-slot: panic_splice_row 10
gate_rows_panic_splice_row() {
panic_splice_row() { # panic_splice_row <label> <isa: rv|arm> <want: pass|stop|splice|fatal|fatalskip|fatalnorec|nested|rereport|hold> [kernel command line]
    local label="$1" isa="$2" want="$3" app="${4:-}" why="" try=1 tries=1 pid i v
    printf "  %-26s" "${label}..."
    local tag; tag="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-')"
    local log="$CI_LOG_DIR/${tag}.log" kimg=""
    mkdir -p "$CI_LOG_DIR"
    if [ "$isa" = rv ]; then
        kbuild "qemu,use-robot,panic-splice-smoke" || { bad; echo "      riscv64 kernel (qemu,use-robot,panic-splice-smoke) did not build"; return; }
        kimg="$CI_LOG_DIR/${tag}-kernel.elf"; cp "$KERNEL" "$kimg"
    else
        a64_kbuild "qemu,use-robot,panic-splice-smoke" || { bad; echo "      aarch64 kernel (qemu,use-robot,panic-splice-smoke) did not build"; return; }
        kimg="$CI_LOG_DIR/${tag}-kernel.img"; cp "$A64_IMG" "$kimg"
    fi
    par_ready
    case "$want" in pass|fatal|nested|rereport|hold) ;; *) tries=$PANIC_SPLICE_TRIES ;; esac
    local end='Crash counter = \|\[TRACE\] cpu0\|no second report; '
    [ "$want" = hold ] && end='Rebooting in \|no second report; '
    while [ "$try" -le "$tries" ]; do
        rm -f "$log"; : >"$log"
        if [ "$isa" = rv ]; then
            "$QEMU_RV" -machine virt -nographic -bios default -kernel "$kimg" -smp 3 \
                ${app:+-append "$app"} </dev/null >"$log" 2>&1 &
        else
            "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 3 -nographic \
                -kernel "$kimg" ${app:+-append "$app"} </dev/null >"$log" 2>&1 &
        fi
        pid=$!; i=0
        while [ "$i" -lt 120 ]; do
            grep -aq "$end" "$log" 2>/dev/null && { sleep 1; break; }
            kill -0 "$pid" 2>/dev/null || break
            i=$((i + 1)); sleep 0.5
        done
        kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
        tr -d '\r' <"$log" >"$log.t" && mv "$log.t" "$log"
        v="$(splice_judge_for "$want" "$log")"
        why="$(panic_splice_verdict "$want" "$v")"
        [ -z "$why" ] && break
        try=$((try + 1))
    done
    rm -f "$kimg"
    if [ -z "$why" ]; then
        ok; echo "      $v (boot $try)"; rm -f "$log"
    else
        bad; echo "      $why ($tries boot(s))"
        grep -a -m1 -B2 -A7 'KERNEL PA\|!!! K\|^\[FATAL\]' "$log" | sed 's/^/        /'
        echo "      log kept: $log"
    fi
}
par_row panic_splice_row "panic: report not spliced by a console flood (rv)"  rv  pass
par_row panic_splice_row "panic: report not spliced by a console flood (arm)" arm pass
par_row panic_splice_row "panic: other CPUs parked, stop canary (rv)"         rv  stop   "canary=panic-stop-skip"
par_row panic_splice_row "panic: other CPUs parked, stop canary (arm)"        arm stop   "canary=panic-stop-skip"
par_row panic_splice_row "panic: report spliced, quiesce canary (rv)"         rv  splice "canary=panic-quiesce-skip"
par_row panic_splice_row "panic: report spliced, quiesce canary (arm)"        arm splice "canary=panic-quiesce-skip"
par_row panic_splice_row "fatal: report not spliced by a console flood (rv)"  rv  fatal     "canary=panic-splice-fatal"
par_row panic_splice_row "fatal: report not spliced by a console flood (arm)" arm fatal     "canary=panic-splice-fatal"
par_row panic_splice_row "fatal: no quiesce, quiesce canary (rv)"             rv  fatalskip "canary=panic-splice-fatal,panic-quiesce-skip"
par_row panic_splice_row "fatal: no quiesce, quiesce canary (arm)"            arm fatalskip "canary=panic-splice-fatal,panic-quiesce-skip"
par_row panic_splice_row "fatal: no RAM record, record canary (rv)"           rv  fatalnorec "canary=panic-splice-fatal,halt-record-skip"
par_row panic_splice_row "fatal: no RAM record, record canary (arm)"          arm fatalnorec "canary=panic-splice-fatal,halt-record-skip"
par_row panic_splice_row "panic: a panic inside the handler prints one line (rv)"  rv  nested   "canary=panic-nested"
par_row panic_splice_row "panic: a panic inside the handler prints one line (arm)" arm nested   "canary=panic-nested"
par_row panic_splice_row "panic: nested, second report canary (rv)"               rv  rereport "canary=panic-nested,panic-nested-report"
par_row panic_splice_row "panic: nested, second report canary (arm)"              arm rereport "canary=panic-nested,panic-nested-report"
par_row panic_splice_row "panic: in a console hold, one CPU (rv)"             rv  hold "canary=panic-in-boot-hold"
par_row panic_splice_row "panic: in a console hold, one CPU (arm)"            arm hold "canary=panic-in-boot-hold"
par_row panic_splice_row "panic: in a console hold, shared lock (rv)"         rv  hold "canary=panic-in-hold"
par_row panic_splice_row "panic: in a console hold, shared lock (arm)"        arm hold "canary=panic-in-hold"
} # gate rows

# gate-slot: aarch64_ota_boot_good 20
gate_rows_aarch64_tcp_receive_1_mib_slow_reader() {
# The OTA scenarios (update, forged update, bad update) build kernels of their
# own (`secure-boot-enforced` against the test key, `safe-mode-smoke`); the
# plain one goes back after each, as `$A64_IMG` is read by the rows below.
par "aarch64: TCP receive 1 MiB, slow reader" net_rx_bulk_row aarch64   # OTA on a host port of its own
} # gate rows

# gate-slot: behavior_arp_sleep_row 10
gate_rows_behavior_arp_sleep_row() {
# BEHAVIOR'S NETWORK WAITS SLEEP.
#
# `behavior` (priority 14) resolved the companion's MAC by YIELD-polling the ARP
# cache for up to CONNECT_ARP_BUDGET_US (500 ms) per dial. A yield hands the
# hart only to tasks at priority 14 or above, so every lower task on its hart
# got nothing for the whole budget (`aarch64 preemption (qemu)`
# failed behind it). It now sleeps NET_WAIT_POLL_MS (1 ms) between polls,
# and so do its DHCP, encrypted-link handshake and companion-send waits. The
# dialer is now the ring-3 behaviour engine (COMPCLI.ELF, the image's
# autorun), whose connect waits in the kernel's stack the same way; not re-run
# since the move.
#
# Booted with NO network device, so no ARP reply ever comes and every dial
# spends the whole budget; `arp-timing` prints how many waits it took:
# `[ARPTIME] gave up after 500000 us (N spins)`. Sleeping, N cannot exceed
# 500 000 us / 1 ms = 500 (each wait lasts at least 1 ms of guest time).
# Yield-polling it was 73,483-503,780 per dial (both ISAs); the
# same boots with the sleep read 200-308. Only behavior dials on this disk
# (autorun does no networking), so every line is behavior's. Canary, by hand: the behavior dial's closure put back to
# `azos_sched::task_yield`: FAIL on both ISAs (152,378-503,780 polls).
#
# The wait no longer polls at all. `resolve_peer_mac` registers
# behavior in `azos_net::wait::ARP_WAITERS` and blocks until the reply's
# `arp::handle` wakes it or the budget ends, so a wait no reply ends is ONE
# block: measured 1 1 1 on both ISAs. The bound is now 3.
# Canary, by hand: the poller's `azos_net::wait::enable` call removed (seam
# off, every wait is the 1 ms sleep again): 300-313 (riscv64) and 278-304
# (aarch64) polls, FAIL.
behavior_arp_sleep_row() { # behavior_arp_sleep_row rv|a64
    local isa="$1" label log kern disk pid i
    if [ "$isa" = "a64" ]; then label="aarch64 behavior ARP sleeps"; else label="network: behavior ARP sleeps"; fi
    printf "  %-26s" "${label}..."
    mkdir -p "$CI_LOG_DIR"
    log="$CI_LOG_DIR/behavior-arp-sleep-$isa.log"
    disk="$CI_LOG_DIR/behavior-arp-sleep-$isa.img"
    rm -f "$log"
    if [ "$isa" = "a64" ]; then
        if ! a64_kbuild "qemu,use-robot,arp-timing"; then
            bad; echo "      aarch64 kernel (--features qemu,use-robot,arp-timing) did not build"; return
        fi
        make_disk $AZOS_OUT/build/disk-aarch64.img
        kern="$CI_LOG_DIR/behavior-arp-sleep-a64.kimg"
        cp "$A64_IMG" "$kern"; row_disk $AZOS_OUT/build/disk-aarch64.img "$disk"
        "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 4 -nographic \
            -kernel "$kern" \
            -global virtio-mmio.force-legacy=false \
            -drive file="$disk",if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
    else
        kbuild "qemu,use-robot,arp-timing" || return
        make_disk $AZOS_OUT/build/disk.img
        kern="$CI_LOG_DIR/behavior-arp-sleep-rv.elf"
        cp "$KERNEL" "$kern"; row_disk $AZOS_OUT/build/disk.img "$disk"
        "$QEMU_RV" -machine virt -nographic -bios default -smp 4 -kernel "$kern" \
            -global virtio-mmio.force-legacy=false \
            -drive file="$disk",if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
    fi
    pid=$!; i=0
    while [ "$i" -lt 60 ]; do
        [ "$(grep -ac "\[ARPTIME\] gave up after" "$log" 2>/dev/null)" -ge 3 ] && break
        grep -aqiE "panic|\[FATAL\]|AARCH64-TRAP\] unhandled" "$log" 2>/dev/null && break
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 1
    done
    kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    rm -f "$kern" "$disk"
    if [ "$isa" = "a64" ]; then a64_kbuild "qemu" || true; else kbuild "qemu"; fi
    if grep -aqiE "panic|\[FATAL\]|AARCH64-TRAP\] unhandled" "$log" 2>/dev/null; then
        bad; echo "      the kernel crashed — log kept: $log"; return
    fi
    local spins waits max
    spins="$(tr -d '\r' <"$log" | sed -n 's/.*\[ARPTIME\] gave up after 500000 us (\([0-9][0-9]*\) spins).*/\1/p')"
    waits="$(printf '%s\n' "$spins" | grep -c '[0-9]')"
    if [ "$waits" -lt 2 ]; then
        bad; echo "      behavior never gave up a 500 ms ARP wait ($waits lines) — log kept: $log"; return
    fi
    max="$(printf '%s\n' "$spins" | sort -n | sed -n '$p')"
    if [ "$max" -gt 3 ]; then
        bad; echo "      an ARP wait took $max polls in 500 ms: the wait polls instead of blocking until the reply (N7)"
        echo "      (per wait: $(printf '%s' "$spins" | tr '\n' ' ')) — log kept: $log"; return
    fi
    ok; echo "      $waits waits of 500 ms, at most $max polls each"
    rm -f "$log"
}
par -s "aarch64 behavior ARP sleeps" behavior_arp_sleep_row a64
} # gate rows

# gate-slot: crash_log_rotation_row 10
gate_rows_crash_log_rotation_row() {
# ── board: the data volume is DERIVED from the topology ─────────────────────
#
# An ELF goes on a board's volume iff the topology
# declares a service it provides. Until this row, no gate row ran
# `build/disk-board.img` at all, so the drift check in
# `tools/image/check_board_disk.py` (reads the BUILT image back with `mdir` and
# diffs it against `build/board_manifest.txt`) never executed anywhere.
#
# Underneath: no Makefile target had ever flashed a data volume — the 35
# `disk*.img` targets are all gate scenarios shipping the same 13 ELFs, so
# "the board ELF list" had never existed. This row is the first time the
# volume a board would carry is built and checked. Host-only, no QEMU.
#
# Positive assertions: `make` exits 0, the manifest names at least one ELF,
# and the image lists every manifest entry (read back via mdir, not assumed).
# ── crash log: /fat/CRASH.LOG records a real panic and survives a reboot ───
#
# The black box `kernel/src/panic.rs` writes on every panic — proved end to
# end, on real riscv64 QEMU, for the first time (`grep -c CRASH.LOG
# tools/gate/ci_check.sh` was 0 before this row). Boot 1 panics ON PURPOSE
# (nothing else in this gate provokes a genuine `panic!()` on riscv64 — see
# `crates/fs/src/lib.rs`'s `crash-log-smoke`-gated `vfs_mount` wrapper, the
# ONLY caller of that feature, and its doc for why the trigger lives there
# and not in `vfs.rs`/`fat32.rs`/`crash_log.rs`, all three of which
# `tests/host/fs-tests` pulls whole and which must therefore stay free of this
# cfg). The panic handler's own three-way outcome line proves the write
# landed; boot 2 — the SAME disk copy, a fresh QEMU process — reads the
# record back on a normal, non-panicking boot. Self-detecting, so one kernel
# image serves both halves: the wrapper panics only when `/fat/CRASH.LOG`
# does not exist yet.
#
# Hand-rolled for BOTH boots, not `qemu_run`: `qemu_run` treats ANY "panic"
# in the log as an automatic FAIL (its own doc, ~line 372), which is correct
# for every other row and wrong for boot 1 here specifically — a row that
# used it would fail itself the instant the thing it is trying to prove
# happens. Boot 2 must NOT panic, and that IS checked below (the "boot 2
# panicked" branch), just not through `qemu_run`.
#
# Helpers used (all defined above this point in tools/gate/ci_check.sh today):
# `kbuild`, `make_disk`, `ok`, `bad`, and the globals `$CI_LOG_DIR`, `$QEMU`,
# `$KERNEL`. No new helper is introduced; `crashlog_bg_boot` below is a
# private function local to this row, the same shape as `aarch64_boot_good_
# row`'s own `a64_bg_boot` (tools/gate/ci_check.sh ~line 1457) — one `printf`/`ok`/
# `bad` for the whole row, not one per boot.
#
# Splice this at the SAME indentation level as the function definitions in
# this file (top-level), after `qemu_run` is defined (uses `$KERNEL`, set at
# the top of the file) and after `kbuild`/`make_disk` (defined near the top).
# Call `crash_log_rotation_row` once, wherever the other riscv64 `kbuild
# "qemu"` scenarios run — it rebuilds its own kernel image (like every
# feature-gated row in this file) and does not depend on any prior row's
# build being left in place.
crash_log_rotation_row() {
    local label="crash log: records a real panic, survives reboot"
    printf "  %-26s" "${label}..."
    mkdir -p "$CI_LOG_DIR"
    local log1="$CI_LOG_DIR/crash-log-boot1.log"
    local log2="$CI_LOG_DIR/crash-log-boot2.log"
    rm -f "$log1" "$log2"

    if ! kbuild "qemu,use-robot,azos_fs/crash-log-smoke"; then
        bad; echo "      the crash-log-smoke kernel did not build"; return
    fi
    make_disk $AZOS_OUT/build/disk.img
    local disk_copy="$CI_LOG_DIR/disk-crash-log-run.img"
    # ONE disk copy, deliberately shared by both boots below — boot 2 reading
    # what boot 1 wrote IS the property, same reason `boot_good_row`
    # copies its own disk once and reuses it.
    row_disk $AZOS_OUT/build/disk.img "$disk_copy"

    # crashlog_bg_boot <log> <max-seconds>: boots the shared $disk_copy in
    # the background, polls for whichever of this row's own outcome markers
    # appears first (or the process exiting on its own), then kills it.
    # Prints nothing — the caller below decides ok/bad once, for the row as
    # a whole.
    crashlog_bg_boot() {
        local out="$1" secs="$2"
        par_ready
        "$QEMU_RV" -machine virt -nographic -bios default -kernel "$KERNEL" \
            -smp 4 -global virtio-mmio.force-legacy=false \
            -drive file="$disk_copy",if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0 >"$out" 2>&1 &
        local pid=$! i=0
        while [ "$i" -lt "$secs" ]; do
            grep -aqF "Crash log written to /fat/CRASH.LOG" "$out" 2>/dev/null && break
            grep -aqE "Crash log NOT written|Crash log FLUSH FAILED" "$out" 2>/dev/null && break
            grep -aqF "[CRASH-SMOKE]" "$out" 2>/dev/null && break
            kill -0 "$pid" 2>/dev/null || break
            i=$((i + 1)); sleep 0.5
        done
        kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    }

    # Boot 1: fresh disk, no /fat/CRASH.LOG yet — the wrapper panics on
    # purpose right after /fat mounts.
    crashlog_bg_boot "$log1" 60

    # Positive assertion 1: the boot actually panicked. (Absence of a
    # "did not panic" state is not checked anywhere in this row — every
    # check below asserts what IS in the log.)
    if ! grep -aqF "KERNEL PANIC" "$log1" 2>/dev/null; then
        bad; echo "      boot 1 never panicked — crash-log-smoke's own trigger did"
        echo "      not fire, so this row proves nothing about the black box:"
        tail -5 "$log1" | sed 's/^/      /'
        echo "      log kept: $log1"; return
    fi
    # Positive assertion 2: it panicked for THIS reason, not some other real
    # bug that happened to fire first.
    if ! grep -aqF "crash-log-smoke: deliberate panic" "$log1" 2>/dev/null; then
        bad; echo "      boot 1 panicked, but not for the reason this row expects"
        echo "      — a different, real panic came first:"
        grep -a -m3 "PANIC\|FATAL" "$log1" | sed 's/^/      /'
        echo "      log kept: $log1"; return
    fi
    # Positive assertion 3: the black box's own success line, not just "it
    # attempted to write" — this is the line `write_crash_log` prints only
    # when `vfs_close` returned 0.
    if ! grep -aqF "Crash log written to /fat/CRASH.LOG" "$log1" 2>/dev/null; then
        bad; echo "      the panic ran but the black box did not confirm the write:"
        grep -a "Crash log" "$log1" | sed 's/^/      /'
        echo "      log kept: $log1 (disk kept: $disk_copy)"; return
    fi

    # Boot 2: the SAME volume boot 1 just wrote to, a fresh QEMU process.
    crashlog_bg_boot "$log2" 60

    # Positive-framed even though it reads as a negative grep: this is the
    # one check in the row where finding the marker is the FAILURE, so it is
    # written as "assert boot 2 panicked" (checked true) rather than
    # inverted — matching qemu_run's own panic detection, which boot 2 does
    # not otherwise get for free since it is not run through qemu_run.
    # Keyed on the panic HANDLER's exact banner, not the bare word: boot 2's
    # own [CRASH-SMOKE] readback line quotes boot 1's entry, which contains
    # "deliberate panic". Gate 173 went red exactly here with the kernel
    # having done the right thing — the row was reading its own evidence as
    # the failure. `!!! KERNEL PANIC !!!` is printed by kernel/src/panic.rs
    # and nothing else.
    if grep -aqF "!!! KERNEL PANIC !!!" "$log2" 2>/dev/null; then
        bad; echo "      boot 2 panicked — reading back its own black-box record"
        echo "      must not crash the NEXT boot:"
        grep -aF -m3 "KERNEL PANIC" "$log2" | sed 's/^/      /'
        echo "      logs kept: $log1 $log2"; return
    fi
    # Positive assertion 4: boot 2 actually read /fat/CRASH.LOG back.
    if ! grep -aqF "[CRASH-SMOKE] /fat/CRASH.LOG holds" "$log2" 2>/dev/null; then
        bad; echo "      boot 2 did not read /fat/CRASH.LOG back — no [CRASH-SMOKE]"
        echo "      line, on a fresh boot of the SAME disk copy boot 1 wrote:"
        tail -5 "$log2" | sed 's/^/      /'
        echo "      logs kept: $log1 $log2"; return
    fi
    # Positive assertion 5, the one that matters most: what boot 2 read back
    # is boot 1's OWN entry, not an empty/garbage file that merely exists.
    if ! grep -aq "tail:.*crash-log-smoke: deliberate panic" "$log2" 2>/dev/null; then
        bad; echo "      boot 2 found /fat/CRASH.LOG but its content is not boot 1's"
        echo "      entry — the record did not survive the reboot intact:"
        grep -a "CRASH-SMOKE" "$log2" | sed 's/^/      /'
        echo "      logs kept: $log1 $log2"; return
    fi
    # Positive assertion 6: boot 2 continued past the check into a normal
    # boot, not just far enough to print one line and wedge.
    if ! grep -aqF "[FS] FAT32 mounted at /fat" "$log2" 2>/dev/null; then
        bad; echo "      boot 2 never got past mounting /fat — [CRASH-SMOKE] alone"
        echo "      does not prove the boot continued normally:"
        tail -5 "$log2" | sed 's/^/      /'
        echo "      logs kept: $log1 $log2"; return
    fi

    ok; rm -f "$log1" "$log2" "$disk_copy"
}
par "crash log: records a real panic, survives reboot" crash_log_rotation_row
} # gate rows

# gate-slot: riscv64_tcp_receive_1_mib_slow_reader 10
gate_rows_riscv64_tcp_receive_1_mib_slow_reader() {
par "riscv64: TCP receive 1 MiB, slow reader" net_rx_bulk_row riscv64   # OTA on a host port of its own
} # gate rows

# gate-slot: rt7_row 10
gate_rows_rt7_row() {
# ── rt7: panic policy by profile ──────────────────────
#
# Kconfig PANIC_POLICY: Reset (every panic: actuators safe, global flag,
# halt/reboot — the ground profile and the default) or Contain ("warn, don't
# kill": the Robot drone profile's default). `rt-panic-canary` boots an
# observer on hart 1 that arms the flight controller and measures rt-motor's
# heartbeat and flight-ctrl's ticks over 500 ms, then creates a culprit kernel
# task on hart 0 — the control hart — that panics (kernel/src/smokes/
# rt_panic_smoke.rs). Each row builds its own `.config` (the qemu defconfig
# plus the policy and the drone type, the only one that arms) in the shared target dir, so the order below flips the
# config twice per ISA, not four times. Modes:
#   contain — Contain, no lock held: the handler prints `verdict=contain`,
#             parks the culprit (exit note `Faulted(Kernel)`, isolation #1), and no panic
#             banner follows; flight-ctrl asks for a landing and takes it;
#             the observer prints `[RT7-SMOKE] PASS` (one
#             isolation, culprit slot gone, global flag clear, both loops
#             at >= half their pre-panic rate, heartbeat never still > 50 ms,
#             Land seen, the motors still on); /fat/CRASH.LOG holds exactly
#             the CONTAINED entry.
#   spin    — Contain, the culprit holds a SpinLock (`lock()`, interrupts
#             on): `verdict=reset reason=spinlock-held`, one banner, no
#             containment, the observer never prints a verdict.
#   reset   — Reset, the same panic as `contain` (the canary: containment
#             off): `verdict=reset reason=policy-reset`, one banner, nothing
#             contained.
#   safety  — Contain, and the panic is in rt-motor itself, a registered
#             safety task, holding no lock (`rt-panic-canary-safety`):
#             `verdict=reset reason=safety-task` on hart 0 in task
#             rt-motor, one banner, the crash counter raised, nothing
#             contained, and the latch kept — the observer (interrupts
#             masked, so its tick cannot park it) prints `latch:
#             panicked=true motor_set rc=-1 applied=none esc_armed=false`:
#             a motor command after the panic is refused and the ESC the
#             observer armed is disarmed.
rt7_row() { # rt7_row <isa: rv|arm> <mode: contain|spin|reset>
    local isa="$1" mode="$2"
    local label="rt7: panic ${mode} (${isa})"
    printf "  %-26s" "${label}..."
    mkdir -p "$CI_LOG_DIR"
    local defc src_disk="$AZOS_OUT/build/disk.img" policy=CONTAIN feats="qemu,rt-panic-canary"
    [ "$isa" = arm ] && src_disk="$AZOS_OUT/build/disk-aarch64.img"
    [ "$mode" = reset ] && policy=RESET
    [ "$mode" = spin ] && feats="qemu,rt-panic-canary-spin"
    [ "$mode" = safety ] && feats="qemu,rt-panic-canary-safety"
    defc="$(gate_defc "$([ "$isa" = arm ] && echo a64 || echo rv)" "$feats")"
    local cfg log disk kimg
    # Absolute: `azos_limits`' build script resolves KCONFIG_CONFIG from
    # its own crate directory.
    cfg="$(cd "$CI_LOG_DIR" && pwd)/rt7-${isa}-${policy}.config"
    log="$CI_LOG_DIR/rt7-${isa}-${mode}.log"
    disk="$CI_LOG_DIR/disk-rt7-${isa}-${mode}.img"
    kimg="$CI_LOG_DIR/kernel-rt7-${isa}-${mode}"
    rm -f "$log" "$disk" "$kimg"
    cp "${REPO_ROOT}/config/defconfigs/${defc}.config" "$cfg"
    printf '# CONFIG_PANIC_POLICY_RESET is not set\n# CONFIG_PANIC_POLICY_CONTAIN is not set\nCONFIG_PANIC_POLICY_%s=y\n' \
        "$policy" >>"$cfg"
    printf 'CONFIG_ROBOT_DRONE=y\nCONFIG_ESTOP_STALL_FLIGHT_MS=1000\n' >>"$cfg"
    (cd "$REPO_ROOT" && KCONFIG_CONFIG="$cfg" python3 -m olddefconfig >/dev/null 2>&1) \
        || { bad; echo "      olddefconfig failed on $cfg"; return; }
    if ! grep -q "^CONFIG_PANIC_POLICY_${policy}=y$" "$cfg"; then
        bad; echo "      $cfg does not carry CONFIG_PANIC_POLICY_${policy}=y"; return
    fi
    if [ "$isa" = rv ]; then
        if ! KCONFIG_CONFIG="$cfg" kbuild "$feats"; then
            echo "      riscv64 --features $feats ($policy) did not build"; return
        fi
        cp "$KERNEL" "$kimg"
    else
        if ! AARCH64_CONFIG="$cfg" a64_kbuild "$feats"; then
            bad; echo "      aarch64 --features $feats ($policy) did not build"; return
        fi
        cp "$A64_IMG" "$kimg"
    fi
    # A fresh image each row, as the pstore rows do: the contain row asserts
    # that CRASH.LOG holds exactly one entry.
    row_disk "$src_disk" "$disk" || { bad; echo "      make $src_disk failed"; return; }
    par_ready   # the wait below happens in the job, not in the gate
    qemu_wait
    if [ "$isa" = rv ]; then
        par_ready
        "$QEMU_RV" -machine virt -nographic -bios default -kernel "$kimg" -smp 2 \
            -icount shift=0,sleep=off -global virtio-mmio.force-legacy=false \
            -drive file="$disk",if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0 </dev/null >"$log" 2>&1 &
    else
        par_ready
        "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 2 -nographic \
            -icount shift=0,sleep=off \
            -kernel "$kimg" -global virtio-mmio.force-legacy=false \
            -drive file="$disk",if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0 </dev/null >"$log" 2>&1 &
    fi
    # Ceiling 600 s: a quiet host reaches the verdict in ~7 s under -icount
    # (one host thread runs both harts); a loaded one stretches that, and the
    # verdict does not depend on it (virtual time). 120 s was too short in the
    # Integration gate, where the eight rows run as parallel jobs next
    # to builds: `rt7: panic contain (rv)` was cut ~2.5 s of virtual time
    # before its verdict, with nothing wrong in what it had printed.
    local pid=$! i=0
    while [ "$i" -lt 1200 ]; do
        grep -aq "RT7-SMOKE\] \(PASS\|FAIL\)" "$log" 2>/dev/null && break
        if [ "$mode" = safety ]; then
            grep -aq "RT7-SMOKE\] latch: " "$log" 2>/dev/null && break
        else
            grep -aqF '!!! KERNEL PANIC !!!' "$log" 2>/dev/null && break
        fi
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 0.5
    done
    # After a banner, give a hart that did NOT halt time to say so.
    sleep 3
    kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    rm -f "$kimg"
    tr -d '\r' < "$log" > "$log.t" && mv "$log.t" "$log"

    local want n
    local pol_lc; pol_lc="$(printf '%s' "$policy" | tr 'A-Z' 'a-z')"
    local culprit_re="^\[RT7-SMOKE\] culprit tid=[0-9]* panicking"
    [ "$mode" = safety ] && culprit_re="^\[RT7-SMOKE\] culprit rt-motor panicking (a safety task)$"
    if ! grep -aqF "[RT7-SMOKE] observer created on hart 1; policy=${pol_lc}" "$log" \
       || ! grep -aqF "[RT7-SMOKE] flight controller armed: true" "$log" \
       || ! grep -aq "$culprit_re" "$log"; then
        bad; echo "      the smoke did not reach the panic (policy=${pol_lc}, armed):"
        grep -a "RT7\|PANIC" "$log" | sed -n '1,8p' | sed 's/^/        /'
        echo "      log kept: $log"; return
    fi
    n="$(grep -acF '!!! KERNEL PANIC !!!' "$log")"
    if [ "$mode" = contain ]; then
        for want in "[PANIC] policy=contain verdict=contain task=rt7-culprit tid=" \
                    "[PANIC]   rt-panic-canary: deliberate panic in a non-safety kernel task" \
                    "[PANIC] contained: crash log written to /fat/CRASH.LOG" \
                    "parked, exit status 0x20050000; isolation #1; control loop untouched" \
                    "[FLIGHT] contained kernel panic #1: landing asked for" \
                    "[FLIGHT] landing asked for: Land" \
                    "[RT7-SMOKE] PASS"; do
            if ! grep -aqF "$want" "$log"; then
                bad; echo "      did not print: $want"
                grep -a "RT7\|PANIC\|FLIGHT" "$log" | sed -n '1,14p' | sed 's/^/        /'
                echo "      log kept: $log"; return
            fi
        done
        if [ "$n" != 0 ] || grep -aqF "[PANIC] Crash counter" "$log"; then
            bad; echo "      a contained panic took the reset path ($n banners) or raised the crash counter"
            echo "      log kept: $log"; return
        fi
        # The landing after the containment.
        local lc ll
        lc="$(grep -anF "verdict=contain task=rt7-culprit" "$log" | sed -n '1s/:.*//p')"
        ll="$(grep -anF "[FLIGHT] contained kernel panic #1: landing asked for" "$log" | sed -n '1s/:.*//p')"
        if [ -z "$lc" ] || [ -z "$ll" ] || [ "$ll" -le "$lc" ]; then
            bad; echo "      out of order: contain line $lc, landing line $ll"
            echo "      log kept: $log"; return
        fi
        local crash
        crash="$(mtype -i "$disk" ::CRASH.LOG 2>/dev/null | tr -d '\r')"
        if ! printf '%s\n' "$crash" | qgrep -aq "^\[t=[0-9]*\] hart=0 task=rt7-culprit CONTAINED at .*rt-panic-canary: deliberate panic in a non-safety kernel task$" \
           || [ "$(printf '%s\n' "$crash" | grep -c .)" != 1 ]; then
            bad; echo "      /fat/CRASH.LOG does not hold exactly the CONTAINED entry:"
            printf '%s\n' "$crash" | sed -n '1,4p' | sed 's/^/        /'
            echo "      log kept: $log (disk: $disk)"; return
        fi
        local meas
        meas="$(grep -a "^\[RT7-SMOKE\] \(before\|after\|isolations\)" "$log")"
        ok; printf '%s\n' "$meas" | sed 's/^/      /'; rm -f "$log" "$disk"; return
    else
        local reason=spinlock-held
        [ "$mode" = reset ] && reason=policy-reset
        [ "$mode" = safety ] && reason=safety-task
        if [ "$n" != 1 ] \
           || ! grep -aqF "[PANIC] policy=${pol_lc} verdict=reset reason=${reason}" "$log"; then
            bad; echo "      want one banner and 'policy=${pol_lc} verdict=reset reason=${reason}' ($n banners):"
            grep -a "PANIC" "$log" | sed -n '1,6p' | sed 's/^/        /'
            echo "      log kept: $log"; return
        fi
        if grep -aqF "verdict=contain" "$log" || grep -aqF "[FLIGHT] contained kernel panic" "$log" \
           || grep -aq "^\[RT7-SMOKE\] \(isolations\|PASS\|FAIL\)" "$log"; then
            bad; echo "      the panic was contained, or the observer kept running after the reset path:"
            grep -a "RT7\|verdict\|contained" "$log" | sed -n '1,8p' | sed 's/^/        /'
            echo "      log kept: $log"; return
        fi
        if [ "$mode" = safety ]; then
            for want in "[SAFETY] rt-motor (tid " \
                        "  hart=0 task=rt-motor" \
                        "  rt-panic-canary: deliberate panic in rt-motor (a safety task)" \
                        "[PANIC] Crash counter = "; do
                if ! grep -aqF "$want" "$log"; then
                    bad; echo "      did not print: $want"
                    grep -a "RT7\|PANIC\|SAFETY\|hart=" "$log" | sed -n '1,10p' | sed 's/^/        /'
                    echo "      log kept: $log"; return
                fi
            done
            if ! grep -aqx "\[RT7-SMOKE\] latch: panicked=true motor_set rc=-1 applied=none esc_armed=false" "$log"; then
                bad; echo "      the latch was not kept after the panic:"
                grep -a "RT7-SMOKE\] latch\|no panic latch" "$log" | sed 's/^/        /'
                echo "      log kept: $log"; return
            fi
        fi
    fi
    ok; rm -f "$log" "$disk"
}
} # gate rows

# gate-slot: rt7_row 30
gate_rows_rt7_panic_contain_rv() {
# Virtual time (-icount shift=0,sleep=off), so in parallel. On wall time the
# smoke's rates and still times measured the host: the guest clock runs while
# the host deschedules a vCPU thread, and under -smp 2 behavior's one-shot
# `[BENCH-RES]` sweep is rebalanced from dead hart 2 onto hart 0, the control
# hart, keeping that vCPU CPU-bound across the after window. Serial, 1/10 read
# "rt-motor lost its period" (145 vs 290 heartbeats); with 12 host
# busy loops 4/7 runs failed and after < before in all 7. Under -icount, 20/20
# PASS at 493-499 heartbeats per 500 ms in both windows, 10 of them with the
# sweep spanning the after window. The sweep has since left
# behavior for its own `bench-boot` task (BOOT_BENCH_PRIORITY, default 28).
par "rt7: panic contain (rv)" rt7_row rv contain
par "rt7: panic spin (rv)" rt7_row rv spin
par "rt7: panic contain (arm)" rt7_row arm contain
par "rt7: panic spin (arm)" rt7_row arm spin
par "rt7: panic reset (rv)" rt7_row rv reset
par "rt7: panic reset (arm)" rt7_row arm reset
par "rt7: panic safety (rv)" rt7_row rv safety
par "rt7: panic safety (arm)" rt7_row arm safety
} # gate rows

# gate-slot: host_cfg_row 530
gate_rows_net_udp_listens_canary() {
host_job host_canary_row "net: UDP listens canary" net-tests udp-listens-canary kind_words_make_the_socket_they_name
host_job host_canary_row "net: bind at create skipped canary" net-tests bind-at-create-skipped-canary a_bind_at_create_is_one_call
host_job host_canary_row "net: connect deadline ignored canary" net-tests connect-deadline-ignored-canary an_own_deadline_ends_the_handshake_with_timed_out
# The UDP tap of the e-stop ingress is compiled only with CONFIG_ESTOP_INGRESS_UDP=y, which the suite's own cell lacks.
host_job opt_host_row "net: e-stop UDP ingress (host)" net-tests CONFIG_ESTOP_INGRESS=y+CONFIG_ESTOP_INGRESS_UDP=y estop_udp --features=estop-ingress-udp
host_job opt_host_row "net: delayed ACK at 40 ms (host)" net-tests CONFIG_TCP_DELACK_MS=40 a_held_ack_is_due_within_the_delack_delay
# Each rejection of the e-stop UDP ingress (net-tests estop_udp.rs) has a canary that puts it back; the named test must be the one that goes red.
# The feature list is the net-tests crate's own, not a kernel selection (the configuration is expanded and checked below), so it is not quoted.
estop_udp_canary_row() { # <label> <feature> <test fn>
    local cfg="$AZOS_OUT/build/estop-udp-$2.config" want feats=estop-ingress-udp,$2
    ci_tier_skips "$1" && return 0
    cp "${REPO_ROOT}/config/defconfigs/${GATE_ROBOT_DEFC_RV}.config" "$cfg"
    printf '%s\n' CONFIG_ESTOP_INGRESS=y CONFIG_ESTOP_INGRESS_UDP=y >>"$cfg"
    (cd "$REPO_ROOT" && KCONFIG_CONFIG="$cfg" python3 -m olddefconfig >/dev/null 2>&1) || { printf "  %-26s" "${1}..."; bad; echo "      $cfg did not expand"; return; }
    for want in CONFIG_ESTOP_INGRESS=y CONFIG_ESTOP_INGRESS_UDP=y; do
        grep -qxF "$want" "$cfg" || { printf "  %-26s" "${1}..."; bad; echo "      $cfg lost $want"; return; }
    done
    KCONFIG_CONFIG="$cfg" HOST_ROW_TARGET="$AZOS_OUT/target/host-canary/net-tests-$2" \
        host_canary_row "$1" net-tests "$feats" "$3"
}
host_job estop_udp_canary_row "net: e-stop UDP checksum canary" estop-udp-sum-canary bad_checksum_never_reaches_receiver
host_job estop_udp_canary_row "net: e-stop UDP length canary" estop-udp-length-canary lying_length_never_reaches_receiver
host_job estop_udp_canary_row "net: e-stop UDP fragment canary" estop-udp-fragment-canary ip_fragment_never_reaches_receiver
host_job estop_udp_canary_row "net: e-stop UDP filter canary" estop-udp-unfiltered-canary filter_drop_stops_and_counts
host_job estop_udp_canary_row "net: e-stop UDP bind canary" estop-udp-bind-canary no_socket_binds_ingress_port
host_job host_canary_row "net: martian source canary" net-tests martian-source-canary martian_source_reaches_nothing
host_job host_canary_row "net: forward L2 destination canary" net-tests forward-l2-dst-canary foreign_l2_not_routed
host_job host_canary_row "net: foreign unicast canary" net-tests l2-foreign-unicast-canary only_our_frames_are_taken
host_job host_canary_row "net: all-hosts filter canary" net-tests rx-filter-no-all-hosts-canary filter_always_has_host_groups
# A port bound to localhost is closed to the wire (ip.rs `hidden`), and the wire does not speak as us.
host_job host_canary_row "net: localhost bind canary" net-tests loopback-bind-open-canary loopback_listener_is_private
host_job host_canary_row "net: localhost canary" net-tests loopback-net-canary localhost_reaches_a_listener
host_job host_canary_row "net: localhost datagram canary" net-tests loopback-bind-open-canary loopback_datagrams_are_private
host_job host_canary_row "net: IPv6 localhost bind canary" net-tests loopback-bind-open-canary ipv6_loopback_bind_is_private
host_job host_canary_row "net: foreign bind canary" net-tests foreign-bind-canary foreign_address_is_not_bound
host_job host_canary_row "net: IPv6 own source canary" net-tests ipv6-loopback-src-canary wire_cannot_speak_as_us
host_job host_canary_row "net: martian link terms canary" net-tests martian-link-terms-canary broadcast_and_own_source_dropped
host_job host_canary_row "net: TCP to non-unicast canary" net-tests tcp-non-unicast-dst-canary syn_to_non_unicast_unanswered
host_job host_canary_row "net: IPv6 loopback source canary" net-tests ipv6-loopback-src-canary ipv6_loopback_source_dropped
host_job host_canary_row "net: IPv6 mapped source canary" net-tests ipv6-mapped-src-canary ipv6_martian_source_dropped
host_job host_canary_row "net: IP options local canary" net-tests ip-options-local-canary ip_options_refused_locally
} # gate rows

# gate-slot: host_cfg_row 970
gate_rows_envelope_egress_canary() {
host_job host_canary_row "envelope: egress canary" net-tests envelope-egress-canary a_sendto_past_the_rows_reach_is_refused_and_nothing_leaves
host_job host_canary_row "envelope: connect canary" net-tests envelope-egress-canary a_connect_asks_once_for_the_peer_and_a_refused_one_connects_nothing
# A NIC queue a ring-3 program took (crates/net/stack/src/nic_queue.rs): the
# canary makes the receive pass ignore the take, and the named test, alone,
# must go red (the stack would get the queue's frames).
host_job host_canary_row "nicq: foreign unicast canary" net-tests l2-foreign-unicast-canary queue_holder_sees_no_others
host_job host_canary_row "nicq: blind stack canary" net-tests nic-queue-blind-canary a_taken_queue_goes_to_the_sink_and_the_stack_sees_none_of_it
} # gate rows

# gate-slot: pid_max_dt_row 110
gate_rows_net_lane_selftest_row() {
# The vsbench network lanes' gate against the recorded baseline
# (tools/bench/net_lane_gate.py): the self-test feeds it made-up logs. And the frame
# source of the nicq lanes speaks the lanes' protocol.
net_lane_selftest_row() { # <label>
    ci_tier_skips "$1" && return 0
    printf "  %-26s" "${1}..."
    if python3 -I "${REPO_ROOT}/tools/bench/net_lane_gate_selftest.py" >/dev/null 2>&1 \
        && python3 -I "${REPO_ROOT}/tools/bench/vsbench_l2_source.py" --self-test; then ok; else bad; fi
}
host_job net_lane_selftest_row "net queue: lane gate self-test"
# NET_TX_BATCH_MAX's default fits the smallest TX ring of the NICs in the build
# on every preset and on each preset switched to the server class with the
# Intel NICs (tools/lint/net_batch_bound_check.py); the old class defaults fail it.
net_batch_bound_row() { # <label>
    ci_tier_skips "$1" && return 0
    printf "  %-26s" "${1}..."
    if out="$(python3 "${REPO_ROOT}/tools/lint/net_batch_bound_check.py" 2>&1)"; then ok; else bad; echo "$out" | sed -n '1,4p' | sed 's/^/      /'; fi
}
host_job net_batch_bound_row "net queue: batch bound fits every ring"
} # gate rows

# gate-slot: pid_max_dt_row 170
gate_rows_mcpd_proposal_ignores_the_effect_class_canary() {
host_job host_canary_row "mcpd: proposal ignores the effect class canary" mcpd-tests proposed-once-only-canary effect_class_decides_proposal
host_job host_canary_row "mcpd: undeclared effect safe canary" mcpd-tests undeclared-effect-safe-canary undeclared_effect_is_proposed
host_job mutant_row "rpc receipt: truncated identity canary" rpc-receipt-truncated
} # gate rows

# gate-slot: pid_max_dt_row 340
gate_rows_net_second_listener_canary_host() {
# SLAAC (crates/net/stack/src/ipv6.rs, RFC 4862): Duplicate Address Detection
# and the valid-lifetime rule of §5.5.3 (e); each canary takes one out.
# std's `TcpListener::bind` of a taken port is `AddrInUse` because `NODE_LISTEN`
# says so (found by the `<isa>: sdktest boots` rows, `net_edges_and_udp_timeouts`);
# `listen-dup-canary` takes the second listener, as the stack did.
host_job host_canary_row "net: second listener canary (host)" net-tests listen-dup-canary a_second_listener_on_a_taken_port_is_refused
# TCP segments a synchronised state must not take (crates/net/stack/src/tcp.rs, RFC 9293
# §3.10.7.4): data in a segment without the ACK bit, and text after the peer's FIN.
host_job host_canary_row "tcp: no-ACK data canary" net-tests tcp-no-ack-canary data_without_the_ack_bit_is_not_delivered
host_job host_canary_row "tcp: close-wait data canary" net-tests tcp-closewait-data-canary data_after_the_peers_fin_is_ignored
# IPv6 sources (ipv6.rs, RFC 4291 §2.5.2): `::` is not a source for TCP or UDP.
host_job host_canary_row "ipv6: unspecified TCP source canary" net-tests ipv6-unspecified-src-canary a_tcp_syn_from_the_unspecified_address_is_dropped
host_job host_canary_row "ipv6: unspecified UDP source canary" net-tests ipv6-unspecified-src-canary a_udp_datagram_from_the_unspecified_address_is_dropped
# A UDP port has one owner (udp.rs `bind`; std's `UdpSocket::bind` of a taken port is `AddrInUse`).
host_job host_canary_row "udp: duplicate bind canary" net-tests udp-dup-bind-canary a_taken_udp_port_is_refused_to_a_second_bind
# A datagram is never handed over cut short without saying so, and a zero IPv4 checksum is the posture's decision (udp.rs `pop`, `handle_ingress_with`).
host_job host_canary_row "udp: short buffer canary" net-tests udp-truncate-canary short_buffer_refused_and_counted
host_job host_canary_row "udp: zero checksum posture canary" net-tests udp-zero-csum-canary no_checksum_dropped_when_refused
host_job host_canary_row "udp: send checksum canary" net-tests udp-send-zero-csum-canary sent_datagram_carries_checksum
# NAT (nat.rs, behind NET_NAT): a SYN on a closing flow is new to the forward hook, and an
# adjusted checksum never stores 0x0000 where only 0xFFFF verifies or "none" would be said.
host_job host_canary_row "net: arp emit unsolicited canary" net-tests arp-emit-unsolicited-canary planted_binding_carries_nothing
host_job host_canary_row "net: dns name cap 63 canary" net-tests dns-name-cap-63-canary long_name_resolves
host_job host_canary_row "net: dns ttl ignored canary" net-tests dns-ttl-ignored-canary zero_ttl_not_cached
host_job host_canary_row "net: dns port in nat canary" net-tests dns-port-in-nat-canary ports_avoid_the_nat_range
host_job host_canary_row "net: ntp fixed timeout canary" net-tests ntp-fixed-timeout-canary ntp_timeout_follows_tick_rate
host_job host_canary_row "net: ipv6 echo short buffer canary" net-tests ipv6-echo-short-buffer-canary full_mtu_echo_is_answered
} # gate rows

# gate-slot: pid_max_dt_row 380
gate_rows_nat_local_port_canary() {
host_job host_canary_row "nat: local port canary" net-tests nat-local-port-canary nat_avoids_local_ports
host_job host_canary_row "nat: closing SYN canary" net-tests nat-closing-syn-canary a_syn_on_a_closing_flow_is_a_new_connection_to_the_forward_hook
host_job host_canary_row "nat: zero ICMP-quote checksum canary" net-tests nat-zero-checksum-canary an_icmp_error_never_quotes_a_udp_checksum_of_zero
host_job host_canary_row "nat: all-zero echo canary" net-tests nat-zero-checksum-canary an_all_zero_echo_reply_keeps_a_checksum_that_verifies
host_job host_canary_row "ipv6: no DAD canary" net-tests slaac-no-dad-canary the_advertisement_slirp_sends_forms_its_address_through_duplicate_address_detection
host_job host_canary_row "ipv6: claim ignored canary" net-tests slaac-no-dad-canary a_tentative_address_is_not_ours_and_an_advertisement_for_it_leaves_it_unassigned
host_job host_canary_row "dhcp: refused DISCOVER forgotten canary" net-tests link-refused-forgotten-canary refused_discover_is_sent_again
host_job host_canary_row "dhcp: no retry canary" net-tests dhcp-no-retry-canary unanswered_discover_is_retried
host_job host_canary_row "ipv6: refused solicitation forgotten canary" net-tests link-refused-forgotten-canary refused_solicitation_is_sent_again
host_job host_canary_row "ipv6: two hours canary" net-tests slaac-two-hours-canary a_refresh_over_two_hours_is_taken_as_it_is_even_when_it_lowers_what_remains
host_job host_canary_row "ipv6: EUI-64 address canary" net-tests slaac-eui64-canary no_address_carries_mac
host_job host_canary_row "ipv6: EUI-64 prefixes linked canary" net-tests slaac-eui64-canary two_prefixes_unrelated_iids
# The ISN/cookie secret (tcp.rs `isn_secret_ready`): drawn when the pool is seeded after init, and no
# SYN cookie is made or accepted while it is still the published default.
host_job host_canary_row "tcp: late-seeded ISN secret canary" net-tests tcp-isn-static-canary a_pool_seeded_after_init_rekeys_the_isn_and_enables_cookies
host_job host_canary_row "tcp: unseeded cookie canary" net-tests tcp-cookie-unseeded-canary an_unseeded_listener_reaps_instead_of_minting_a_cookie
host_job host_canary_row "tcp: key draw lock canary" net-tests tcp-isn-draw-under-lock-canary the_isn_key_is_drawn_before_connect_takes_the_table_lock
# The connection table is not for peers to fill (tcp.rs `accept_queue_full`, `has_inbound_slot`).
host_job host_canary_row "tcp: accept backlog canary" net-tests tcp-accept-backlog-canary a_listener_holds_its_backlog_and_no_more
host_job host_canary_row "tcp: asked backlog canary" net-tests tcp-backlog-global-canary listener_holds_the_asked_backlog
host_job host_canary_row "tcp: backlog ceiling canary" net-tests tcp-backlog-ceiling-canary backlog_is_lowered_to_ceiling
# A connection is accepted by the listener that received it (tcp.rs `accept_from`), and dies with it (`reset_unaccepted`).
host_job host_canary_row "tcp: accept by port canary" net-tests tcp-accept-by-port-canary accept_ignores_outbound_connection
host_job host_canary_row "tcp: accept without socket canary" net-tests tcp-accept-loses-canary full_share_keeps_connection_queued
host_job host_canary_row "tcp: orphan connections canary" net-tests tcp-orphan-children-canary closed_listener_resets_its_children
# A send on a cut stream says how it was cut (tcp/end.rs `mark`, socket.rs `cut_named`).
host_job host_canary_row "tcp: cut by reset unnamed canary" net-tests tcp-end-unmarked-canary a_send_after_the_peers_reset_answers_peer_reset
host_job host_canary_row "tcp: cut by silence unnamed canary" net-tests tcp-end-unmarked-canary a_send_after_the_retransmissions_ran_out_answers_peer_lost
# The ring-3 stream filler counts a send that takes the last bytes (userspace ntfiles `fill.rs`).
host_job host_canary_row "tcp: last send uncounted canary" net-tests fill-uncounted-canary a_send_that_takes_the_last_bytes_is_counted
# A socket holds one port, and a closed one holds nothing (udp.rs `UdpHandle`, socket.rs `udp_bind_socket`, `holds_connection`).
host_job host_canary_row "udp: stale handle canary" net-tests udp-handle-gen-canary closed_datagram_port_is_unreachable
host_job host_canary_row "udp: second bind leak canary" net-tests udp-rebind-leak-canary second_bind_keeps_the_first
host_job host_canary_row "tcp: second listen leak canary" net-tests tcp-relisten-leak-canary second_listen_keeps_the_first
# A socket number carries the generation of its socket, compared where the table is locked to act (socket.rs `SocketTable::index`).
host_job host_canary_row "net: closed number datagram canary" net-tests socket-gen-ignored-canary closed_number_reaches_no_datagrams
host_job host_canary_row "net: closed number listener canary" net-tests socket-gen-ignored-canary closed_number_reaches_no_listener
host_job host_canary_row "net: late listener canary" net-tests socket-gen-ignored-canary late_listener_lands_nowhere
host_job host_canary_row "net: index rotation canary" net-tests socket-lowest-index-canary indexes_are_used_in_turn
# A socket used by a holder that does not own it is held to both envelopes (socket.rs `egress_due`).
host_job host_canary_row "envelope: holder unasked canary" net-tests egress-guest-unasked-canary guest_needs_both_envelopes
host_job host_canary_row "envelope: thread unasked canary" net-tests egress-thread-unasked-canary thread_needs_its_own_envelope
host_job host_canary_row "envelope: query thread canary" net-tests egress-thread-unasked-canary query_holds_the_thread
host_job mutant_row "envelope: thread level canary" thread-level-kept
host_job mutant_row "envelope: thread clearance canary" thread-side-kept
host_job host_canary_row "envelope: group join canary" net-tests mcast-ungated-canary group_membership_asks_the_gate
host_job mutant_row "envelope: group leave canary" mcast-leave-ungated
host_job mutant_row "envelope: group join moved canary" mcast-join-moved-unchecked
host_job host_canary_row "envelope: one holder kept canary" net-tests egress-one-guest-canary holders_in_turns_record_once
host_job host_canary_row "envelope: holder peer canary" net-tests egress-guest-unasked-canary guest_asked_for_connected_peer
host_job host_canary_row "envelope: listener owner canary" net-tests egress-guest-unasked-canary accept_asks_the_listeners_owner
host_job host_canary_row "net: index wrap sweep canary" net-tests socket-wrap-no-sweep-canary last_generation_is_swept_first
host_job host_canary_row "tcp: outbound reserve canary" net-tests tcp-outbound-reserve-canary a_flood_of_inbound_handshakes_leaves_a_slot_for_a_dial
# The demux index (tcp/index.rs): a reopened slot's old entry must go, or the index drifts from the table.
host_job host_canary_row "tcp: demux index stale canary" net-tests tcp-index-stale-canary index_matches_linear_search
host_job host_canary_row "tcp: demux index unseeded key canary" net-tests tcp-index-unseeded-canary index_key_requires_seeded_pool
host_job host_canary_row "tcp: inbound drop record canary" net-tests tcp-inbound-drop-silent-canary inbound_resource_drops_are_counted_and_recorded
host_job host_canary_row "tcp: cookie budget canary" net-tests tcp-cookie-unbudgeted-canary cookie_work_is_budgeted_per_window
host_job host_canary_row "tcp: time-wait FIN canary" net-tests tcp-timewait-any-fin-canary a_fin_at_another_sequence_in_time_wait_draws_nothing_and_pins_nothing
host_job host_canary_row "tcp: time-wait data+FIN canary" net-tests tcp-timewait-raw-seq-canary a_retransmitted_data_and_fin_in_time_wait_is_acknowledged_again
# A UDP socket's peer and family (udp.rs `from_peer`, `bind6`): connected means that peer only, and an IPv6 datagram
# does not land on an IPv4 socket.
host_job host_canary_row "udp: connected peer canary" net-tests udp-any-source-canary a_connected_udp_socket_takes_datagrams_only_from_its_peer
host_job host_canary_row "udp: family canary" net-tests udp-any-source-canary an_ipv6_datagram_does_not_reach_an_ipv4_socket
host_job host_canary_row "udp: ipv6 socket canary" net-tests udp-any-source-canary an_ipv6_datagram_socket_binds_connects_and_filters_by_peer
host_job host_canary_row "ip: forwarded options canary" net-tests forward-ip-options-canary a_forwarded_packet_carries_no_source_route
# The egress gate is asked again when the owner's envelope level is tighter than when a destination was
# cleared, and for a connection a peer opened (socket.rs `egress_owner`, `socket_accept_owned`).
host_job host_canary_row "envelope: level change canary" net-tests egress-level-cache-canary a_tighter_envelope_level_asks_the_gate_again
host_job host_canary_row "envelope: stream sendto canary" net-tests sendto-stream-ungated-canary sendto_on_stream_asks_envelope
# A name query is a program's egress (net_host.rs, dns.rs `resolve_for`).
host_job mutant_row "net: query cache canary" query-cache-ungated
host_job mutant_row "net: query second look canary" query-asked-once
host_job mutant_row "net: query level canary" query-level-kept
host_job mutant_row "net: query other server canary" query-server-kept
host_job mutant_row "net: query one record canary" query-recorded-twice
host_job host_canary_row "envelope: accept canary" net-tests accept-ungated-canary an_accepted_connection_is_held_to_the_owners_envelope
# A task's number is given again after it ends (socket.rs `owner_ended`, nicq.rs `attached_by`).
host_job mutant_row "net: ended owner stamp canary" socket-stamped-after-exit
host_job mutant_row "net: ended task egress canary" egress-admits-ended-task
host_job mutant_row "net: ended task clearance canary" clearance-outlives-task
host_job mutant_row "net: socket outlives owner canary" socket-outlives-owner
host_job mutant_row "net: socket back to ended owner canary" socket-back-to-ended-owner
host_job mutant_row "net: orphan socket stays open canary" orphan-socket-stays-open
host_job mutant_row "net: socket moved to ended task canary" socket-moved-to-ended-task
host_job mutant_row "net: clearance kept by number canary" clearance-kept-by-number
host_job mutant_row "net: domain wrap clearance canary" clearance-forgets-domain-wrap
host_job mutant_row "nicq: reissued number canary" nicq-blames-reissued-number
# What a task reads off a socket adds to its scope and stays there. A row that keeps its requests apart starts again from
# each unconnected datagram or accepted connection, never inside an IPC request and never for a ring entry.
host_job mutant_row "label: request lowers canary" socket-request-lowers
host_job mutant_row "label: apart ignored canary" socket-apart-ignored
host_job mutant_row "label: request over ipc canary" socket-request-over-ipc
host_job mutant_row "label: apart outlives task canary" socket-apart-outlives
host_job mutant_row "label: apart outlives exec canary" socket-apart-execs
host_job mutant_row "label: accept drops canary" socket-label-accept-drops
host_job mutant_row "label: reply drops canary" socket-label-reply-drops
host_job mutant_row "label: call answer dropped canary" answer-dropped-call-path
host_job mutant_row "label: fast answer dropped canary" answer-dropped-fast-path
host_job mutant_row "label: fast answer apart canary" answer-apart-ignored-fast-path
host_job mutant_row "label: apart hidden by guard canary" apart-hidden-by-guard
host_job mutant_row "label: apart dropped by accept canary" apart-dropped-by-accept
host_job mutant_row "label: apart dropped by reply canary" apart-dropped-by-reply
host_job mutant_row "label: apart dropped by request canary" apart-dropped-by-request
host_job mutant_row "label: guard drops canary" socket-label-guard-drops
host_job mutant_row "label: guard drops request canary" call-guard-drops-request
host_job mutant_row "label: guard unmarked canary" call-guard-unmarked
host_job mutant_row "label: guard revives request canary" call-guard-revives-request
host_job mutant_row "label: fork drops canary" socket-label-fork-drops
host_job mutant_row "label: fork keeps only kept canary" fork-keeps-only-kept
host_job mutant_row "label: fork child serving canary" fork-child-serving
host_job mutant_row "label: datagram adds canary" socket-datagram-adds
host_job mutant_row "label: empty queue canary" socket-read-empty-request
host_job mutant_row "label: connected datagram canary" socket-connected-request
host_job mutant_row "label: ring datagram canary" ring-recv-request
host_job mutant_row "label: ring accept canary" ring-accept-request
host_job mutant_row "label: accept adds canary" socket-accept-adds
host_job mutant_row "label: row apart commit canary" row-apart-uncommitted
host_job mutant_row "label: row apart emit canary" row-apart-unemitted
# Data sent to an address of this node keeps what its sender had read of an agent or of a wire.
host_job mutant_row "label: localhost datagram canary" localhost-washes-datagram
host_job mutant_row "label: localhost stream canary" localhost-washes-stream
host_job mutant_row "label: reused four numbers canary" time-wait-kept-on-reuse
host_job mutant_row "label: sender gone canary" localhost-sender-gone-clean
host_job mutant_row "label: unlabelled send canary" socket-send-unlabelled
host_job mutant_row "label: unlabelled ring send canary" ring-send-unlabelled
host_job mutant_row "mcp: json nested without end canary" fuzz-mcp-array-depth-unbounded
host_job mutant_row "http: a body past its length canary" fuzz-http-body-past-length
} # gate rows

# gate-slot: pid_max_dt_row 400
gate_rows_envelope_ipv6_level_change_canary() {
host_job host_canary_row "envelope: ipv6 level change canary" net-tests egress-level-cache-canary a_tighter_level_asks_again_for_an_ipv6_peer_too
host_job host_canary_row "envelope: exempt link canary" net-tests egress-exempt-canary an_exempt_socket_keeps_sending_when_the_level_tightens
} # gate rows

# gate-slot: opt_s_canary_row 440
gate_rows_fuzz_tcp_replay_no_ack_canary() {
host_job host_canary_row "fuzz: tcp replay no-ACK canary" net-tests tcp-no-ack-canary \
    the_seeds_hold_what_the_state_machine_refuses_and_takes
host_job host_canary_row "fuzz: tcp replay CLOSE-WAIT canary" net-tests tcp-closewait-data-canary \
    the_seeds_hold_what_the_state_machine_refuses_and_takes
} # gate rows

# gate-slot: usb_limits_row 340
gate_rows_mcpd_operator_warrant_console_canary() {
# The MCP operator's warrant stays off the console outside the development profile.
host_job host_canary_row "mcpd: operator warrant console canary" mcpd-tests mcpd-console-canary \
    warrant_stays_off_console
host_job host_canary_row "mcpd: plaintext peer canary" mcpd-tests mcpd-plain-canary plaintext_peer_refused
} # gate rows

# gate-slot: domain_host_row 710
gate_rows_net_gate_unset_record_canary() {
host_job host_canary_row "net: gate unset record canary" net-tests egress-gate-unset-silent-canary \
    a_domain_sending_with_no_gate_leaves_one_record_that_nothing_was_asked
host_job host_canary_row "net: gate unset per socket canary" net-tests egress-gate-unset-global-canary \
    two_domains_sending_with_no_gate_each_leave_a_record
} # gate rows

# gate-slot: domain_host_row 1240
gate_rows_net_socket_move_any_owner_canary() {
host_job host_canary_row "net: socket move any owner canary" net-tests socket-move-any-owner-canary \
    only_owners_hand_sockets_over
host_job host_canary_row "net: socket move over quota canary" net-tests socket-move-over-quota-canary \
    full_receiver_takes_no_socket
host_job host_canary_row "net: socket move egress canary" net-tests socket-move-keeps-egress-canary \
    moved_socket_asks_new_owner
} # gate rows

# gate-slot: net_tests_fleet_ring 10
gate_rows_net_tests_fleet_ring() {
    KCONFIG_CONFIG="$FLEET_CONFIG" CARGO_TARGET_DIR="${FLEET_DIR}/host-net-tests" \
        test_host "net-tests (fleet ring)" "${REPO_ROOT}/tests/host/net-tests"
} # gate rows

# gate-slot: link_release_build_refuses_a_keyless_boot 10
gate_rows_link_release_build_refuses_a_keyless_boot() {
        KERNEL="$LINKREL_KERNEL" par_row qemu_run "link: release build refuses a keyless boot" \
            "SECCHAN] FATAL: companion link has no key .* refusing to boot (decision [1-9]" 120 -smp 4 \
            -global virtio-mmio.force-legacy=false -drive file=$AZOS_OUT/build/disk-linkrel-keyless.img,if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0
        KERNEL="$LINKREL_KERNEL" par_row qemu_run "link: release build boots with a key" \
            "Starting scheduler on boot CPU" 120 -smp 4 \
            -global virtio-mmio.force-legacy=false -drive file=$AZOS_OUT/build/disk-linkrel-keyed.img,if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0
} # gate rows

# gate-slot: network_dhcp_lease 10
gate_rows_network_dhcp_lease() {
    # DHCP against QEMU's built-in server. We had just hardened the XID and
    # server-id checks with no way to exercise them at all.
    par "network: DHCP lease" kq "qemu,dhcp-smoke" "network: DHCP lease" "DHCPSMOKE] PASS" 90 \
        -netdev user,id=net0 -device virtio-net-device,netdev=net0
    # IPv6 on the wire: Router Solicitation, the Router Advertisement slirp
    # answers with, the Duplicate Address Detection probe for the address the
    # guest forms from it, and that address as a source once the probe's wait
    # is over (the guest's unsolicited Neighbour Advertisement to the routers),
    # judged on a frame capture (tools/gate/ipv6_tcp_row.sh). The TCP leg needs an
    # IPv6 peer and a guest dialer and is off here (TCP6_PEER unset).
    ipv6_tcp_row() {
        local label="network: IPv6 SLAAC on the wire"
        printf "  %-26s" "${label}..."
        kbuild "qemu" || return
        ci_kernel_check || return
        mkdir -p "$CI_LOG_DIR"
        local out="$CI_LOG_DIR/ipv6-tcp.out" kimg="$CI_LOG_DIR/kernel-ipv6-tcp"
        cp "$KERNEL" "$kimg"
        par_ready
        if OUT="$CI_LOG_DIR/ipv6-tcp-row" bash "$REPO_ROOT/tools/gate/ipv6_tcp_row.sh" "$kimg" >"$out" 2>&1; then
            ok; rm -f "$out" "$kimg"
        else
            bad; sed 's/^/      /' "$out"
        fi
    }
    par "network: IPv6 SLAAC on the wire" ipv6_tcp_row
    # The packet filter on the IPv6 path (tools/gate/ipv6_fw_row.sh): a peer on a
    # `dgram` netdev advertises a prefix, solicits the SLAAC address, pings it
    # and sends a SYN to a closed port. Under FIREWALL_INBOUND_DROP=y the
    # advertisement and the solicitation pass (a Neighbour Advertisement comes
    # back) and the echo and the SYN draw nothing; the control boots the
    # default kernel (no firewall) with the same probes and must get the echo
    # reply and the RST, so the first row's silence is the filter's.
    ipv6_fw_row() { # ipv6_fw_row <label> refuse|answer
        local label="$1" expect="$2"
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        local out="$CI_LOG_DIR/ipv6-fw-$expect.out" kimg="$CI_LOG_DIR/kernel-ipv6-fw-$expect" cfg
        if [ "$expect" = refuse ]; then
            # Absolute: `azos_limits`' build script resolves KCONFIG_CONFIG
            # from its own crate directory.
            cfg="$(cd "$CI_LOG_DIR" && pwd)/ipv6-fw-drop.config"
            cp "$PRIMARY_CONFIG" "$cfg" && printf 'CONFIG_FIREWALL_INBOUND_DROP=y\n' >>"$cfg"
            (cd "$REPO_ROOT" && KCONFIG_CONFIG="$cfg" python3 -m olddefconfig >/dev/null 2>&1) \
                || { bad; echo "      olddefconfig failed on $cfg"; return; }
            grep -q '^CONFIG_FIREWALL_INBOUND_DROP=y$' "$cfg" \
                || { bad; echo "      $cfg does not carry CONFIG_FIREWALL_INBOUND_DROP=y"; return; }
            KCONFIG_CONFIG="$cfg" kbuild "qemu" || return
        else
            kbuild "qemu" || return
        fi
        ci_kernel_check || return
        cp "$KERNEL" "$kimg"
        par_ready
        if EXPECT="$expect" OUT="$CI_LOG_DIR/ipv6-fw-row" bash "$REPO_ROOT/tools/gate/ipv6_fw_row.sh" "$kimg" >"$out" 2>&1; then
            ok; rm -f "$out" "$kimg"
        else
            bad; sed 's/^/      /' "$out"
        fi
    }
    par "network: IPv6 firewall refuses" ipv6_fw_row "network: IPv6 firewall refuses" refuse
    par "network: IPv6 firewall control" ipv6_fw_row "network: IPv6 firewall control" answer
    # IO-QUEUES N1: TX doorbell batching and its runtime canary (the row is
    # defined with the aarch64 network rows).
    par "network: TX doorbell batching" net_tx_batch_row "network: TX doorbell batching" rv PASS
    par "network: TX batch canary" net_tx_batch_row "network: TX batch canary" rv FAIL "canary=net-kick-per-frame"
    # Kconfig ESTOP_INGRESS_UDP: no other row builds a kernel with it on. The option must survive olddefconfig and reach cargo.
    estop_udp_cfg() { # estop_udp_cfg <base config> <out>
        { cat "$1"; printf '%s\n' CONFIG_ESTOP_INGRESS=y CONFIG_ESTOP_INGRESS_UDP=y; } >"$2.tmp" \
            && (cd "$REPO_ROOT" && KCONFIG_CONFIG="$2.tmp" python3 -m olddefconfig >/dev/null 2>&1) \
            && grep -q '^CONFIG_ESTOP_INGRESS_UDP=y$' "$2.tmp" \
            && python3 "$REPO_ROOT/tools/build/kconfig_to_cargo.py" "$2.tmp" | tr ',' '\n' | grep -qx estop-ingress-udp \
            && mv "$2.tmp" "$2"
    }
    estop_udp_build_row() { # estop_udp_build_row <label> <rv|arm|x86>
        local label="$1" isa="$2" cfg
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        cfg="$(cd "$CI_LOG_DIR" && pwd)/estop-udp-${isa}.config"
        case "$isa" in
        rv)
            estop_udp_cfg "$ROBOT_PRIMARY_CONFIG" "$cfg" || { bad; echo "      no robot configuration keeps ESTOP_INGRESS_UDP=y"; return; }
            KCONFIG_CONFIG="$cfg" kbuild "qemu" || return ;;
        arm)
            estop_udp_cfg "$ROBOT_AARCH64_CONFIG" "$cfg" || { bad; echo "      no robot configuration keeps ESTOP_INGRESS_UDP=y"; return; }
            AARCH64_CONFIG="$cfg" a64_kbuild "qemu" || { bad; echo "      the aarch64 kernel with ESTOP_INGRESS_UDP=y did not build"; return; } ;;
        x86)
            par_shared "x86_64 kernel estop-udp" || return
            { cat "$GATE_CELLS/${GATE_ROBOT_DEFC_X86}.config"; printf '%s\n' CONFIG_ESTOP_INGRESS=y CONFIG_ESTOP_INGRESS_UDP=y; } >"$cfg"
            logged make x86_64 X86_64_SELECT="" X86_64_DEFCONFIG="$cfg" X86_64_KCONFIG="$AZOS_OUT/build/x86_64-estop-udp.config" \
                X86_64_TARGET_DIR="$AZOS_OUT/target/x86_64-estop-udp" X86_64_IMG="$AZOS_OUT/build/kernel-x86_64-estop-udp.elf" \
                || { bad; echo "      the x86_64 kernel with ESTOP_INGRESS_UDP=y did not build"; return; }
            grep -q '^CONFIG_ESTOP_INGRESS_UDP=y$' "$AZOS_OUT/build/x86_64-estop-udp.config" \
                || { bad; echo "      the x86_64 configuration lost ESTOP_INGRESS_UDP=y"; return; } ;;
        esac
        ok
    }
    par "net: e-stop UDP ingress builds (riscv64)" estop_udp_build_row "net: e-stop UDP ingress builds (riscv64)" rv
    par "net: e-stop UDP ingress builds (aarch64)" estop_udp_build_row "net: e-stop UDP ingress builds (aarch64)" arm
    par "net: e-stop UDP ingress builds (x86_64)" estop_udp_build_row "net: e-stop UDP ingress builds (x86_64)" x86
} # gate rows

# gate-slot: pci_net_dhcp_row_aarch64 10
gate_rows_pci_net_dhcp_row_aarch64() {
    pci_net_dhcp_row_aarch64() {
        local label="aarch64 network: DHCP (pci)"
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        a64_kbuild "qemu,pci,dhcp-smoke" || { bad; echo "      pci,dhcp-smoke aarch64 kernel did NOT build (row not run)"; return; }
        a64_kernel_check || return
        local log="$CI_LOG_DIR/pci-net-dhcp-aarch64.log"
        pci_net_dhcp_boot_aarch64 "$log"
        if grep -aq "AARCH64-TRAP\] unhandled" "$log" 2>/dev/null; then
            bad; echo "      the kernel took an exception — log kept: $log"; return
        fi
        # tx=0 or 1 before DHCP: with VIRTIO_F_EVENT_IDX QEMU signals the first used
        # entry of a queue unconditionally (signalled_used_valid), so the TX self-check's
        # first completion interrupts once; TX completions stay off after that.
        if grep -aqE "NET\] virtio-net-pci [0-9a-f:.]+ mode=irq msix=y " "$log" \
            && grep -aqF "[PCI] host bridge: ECAM 0x4010000000 (dtb), mem32 0x10000000+0x2eff0000 (dtb)" "$log" \
            && grep -aqE "NET\] msix counts \(before dhcp\): config=0 rx=[01] tx=[01]([^0-9]|$)" "$log" \
            && grep -aqF "[DHCPSMOKE] PASS" "$log" \
            && grep -aqE "PCI\] [1-9][0-9]* function\(s\) master the bus with no IOMMU to confine them: recorded" "$log" \
            && grep -aqE "NET\] msix counts \(after dhcp\): config=[0-9]+ rx=([2-9]|[1-9][0-9]+)" "$log"; then
            ok; rm -f "$log"
        else
            bad; echo "      expected mode=irq msix=y, DTB-sourced host bridge, rx<=1 before (the Router Advertisement), DHCPSMOKE PASS, the NIC recorded as an unconfined master, rx>1 after — log kept: $log"
        fi
    }
    par "aarch64 network: DHCP (pci)" pci_net_dhcp_row_aarch64
    pci_net_dhcp_canary_aarch64() {
        local label="aarch64 pci dhcp canary"
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        a64_kbuild "qemu,pci,dhcp-smoke,azos_pci/msix-enable-canary" \
            || { bad; echo "      canary aarch64 kernel did NOT build (row not run)"; return; }
        a64_kernel_check || return
        local log="$CI_LOG_DIR/pci-net-dhcp-canary-aarch64.log"
        pci_net_dhcp_boot_aarch64 "$log"
        if grep -aq "AARCH64-TRAP\] unhandled" "$log" 2>/dev/null; then
            bad; echo "      the kernel took an exception — log kept: $log"
        elif grep -aqE "NET\] virtio-net-pci [0-9a-f:.]+ mode=irq msix=n " "$log" \
            && grep -aqF "[DHCPSMOKE] FAIL" "$log" \
            && grep -aqF "NET] msix counts (after dhcp): config=0 rx=0 tx=0" "$log"; then
            ok; rm -f "$log"
        else
            bad; echo "      canary did not bite: expected mode=irq msix=n, DHCPSMOKE FAIL, rx=0 — log kept: $log"
        fi
    }
    par "aarch64 pci dhcp canary" pci_net_dhcp_canary_aarch64
} # gate rows

# gate-slot: x86_blk_idle_row 100
gate_rows_x86_64_sealed_security_log_tpm_link_canary() {
    par "x86_64: sealed security log TPM link canary" x86_seclog_tpm_row "x86_64: sealed security log TPM link canary" fresh
} # gate rows

# gate-slot: netboot_row 10
gate_rows_netboot_row() {
    netboot_row() { # netboot_row <label> <case> <image>
        local label="$1" case_="$2" img="$3" out rc
        printf "  %-26s" "${label}..."
        [ -n "$img" ] && [ -f "$img" ] || { bad; echo "      no image to boot (the build row above says why)"; return; }
        mkdir -p "$CI_LOG_DIR"
        par_ready
        out="$(cd "$REPO_ROOT" && bash tools/gate/netboot/row.sh "$case_" "$img" "$CI_LOG_DIR" 2>&1)"; rc=$?
        case "$rc" in
            0) ok ;;
            2) skip_row; echo "skipped ($out)" ;;
            *) bad; printf '%s\n' "$out" | sed 's/^/      /' ;;
        esac
    }
} # gate rows

# gate-slot: netboot_x86_64_uefi_pxe 10
gate_rows_netboot_x86_64_uefi_pxe() {
    par -h "netboot x86_64: UEFI PXE"                netboot_row "netboot x86_64: UEFI PXE"                x86-pxe             "$NETBOOT_IMG_X86_64"
    par -h "netboot x86_64: PXE missing file canary" netboot_row "netboot x86_64: PXE missing file canary" x86-pxe-nofile     "$NETBOOT_IMG_X86_64"
    par -h "netboot x86_64: PXE kernel hash canary"  netboot_row "netboot x86_64: PXE kernel hash canary"  x86-pxe-badkernel   "$NETBOOT_IMG_X86_64"
    par -h "netboot x86_64: PXE config hash canary"  netboot_row "netboot x86_64: PXE config hash canary"  x86-pxe-badconfig   "$NETBOOT_IMG_X86_64"
    par -h "netboot x86_64: UEFI HTTP Boot"          netboot_row "netboot x86_64: UEFI HTTP Boot"          x86-http            "$NETBOOT_IMG_X86_64"
    par -h "netboot x86_64: HTTP missing file canary" netboot_row "netboot x86_64: HTTP missing file canary" x86-http-nofile   "$NETBOOT_IMG_X86_64"
    par -h "netboot x86_64: HTTP kernel hash canary" netboot_row "netboot x86_64: HTTP kernel hash canary" x86-http-badkernel  "$NETBOOT_IMG_X86_64"
} # gate rows

# gate-slot: netboot_riscv64_u_boot_tftpboot 10
gate_rows_netboot_riscv64_u_boot_tftpboot() {
    par -h "netboot riscv64: U-Boot tftpboot"        netboot_row "netboot riscv64: U-Boot tftpboot"        riscv64-tftp          "$NETBOOT_IMG_RISCV64"
    par -h "netboot riscv64: missing file canary"    netboot_row "netboot riscv64: missing file canary"    riscv64-tftp-nofile   "$NETBOOT_IMG_RISCV64"
    par -h "netboot riscv64: kernel hash canary"     netboot_row "netboot riscv64: kernel hash canary"     riscv64-tftp-badkernel "$NETBOOT_IMG_RISCV64"
    par -h "netboot riscv64: foreign key canary"     netboot_row "netboot riscv64: foreign key canary"     riscv64-tftp-badkey   "$NETBOOT_IMG_RISCV64"
} # gate rows

# gate-slot: x86_user_shell_row 80
gate_rows_x86_64_abitest_udp_empty_canary() {
    par "x86_64 abitest udp empty canary" x86_autorun_row udpcanary
} # gate rows

# gate-slot: x86_panic_splice_row 10
gate_rows_x86_panic_splice_row() {
    # ── GR5: the panic report is not spliced (see the rv/arm rows,
    # `panic_splice_row`, for the property and the read). Same smoke and
    # canaries on x86_64, -smp 2; judged by `panic_splice_judge`.
    x86_panic_splice_row() { # x86_panic_splice_row <label> <want: pass|stop|splice|fatal|fatalskip|fatalnorec|nested|rereport|hold> [kernel command line]
        local label="$1" want="$2" app="${3:-}" why="" try=1 tries=1 v
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        local tag; tag="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-')"
        local log="$CI_LOG_DIR/x86-${tag}.log" kimg="$CI_LOG_DIR/kernel-x86-${tag}"
        x86_kbuild "use-robot,panic-splice-smoke" "$kimg" || { bad; echo "      make x86_64 (panic-splice-smoke) did not build"; return; }
        par_ready
        local -a ap=(); [ -n "$app" ] && ap=(-append "$app")
        case "$want" in pass|fatal|nested|rereport|hold) ;; *) tries=$PANIC_SPLICE_TRIES ;; esac
        local end='Crash counter = |\[TRACE\] cpu0|no second report; (halted|rebooting in [0-9]+ ms)'
        [ "$want" = hold ] && end='Rebooting in [0-9]+ ms\.\.\.|no second report; '
        while [ "$try" -le "$tries" ]; do
            x86_qemu "$kimg" "$log" 60 "$end" -smp 3 ${ap[@]+"${ap[@]}"} || { rm -f "$kimg" "$kimg.features"; return; }
            v="$(splice_judge_for "$want" "$log")"
            why="$(panic_splice_verdict "$want" "$v")"
            [ -z "$why" ] && break
            try=$((try + 1))
        done
        rm -f "$kimg" "$kimg.features"
        if [ -z "$why" ]; then
            ok; echo "      $v (boot $try)"; rm -f "$log"
        else
            bad; echo "      $why ($tries boot(s))"
            grep -a -m1 -B2 -A7 'KERNEL PA\|!!! K\|^\[FATAL\]' "$log" | sed 's/^/        /'
            echo "      log kept: $log"
        fi
    }
    par "panic: report not spliced by a console flood (x86)" x86_panic_splice_row \
        "panic: report not spliced by a console flood (x86)" pass
    par "panic: other CPUs parked, stop canary (x86)" x86_panic_splice_row \
        "panic: other CPUs parked, stop canary (x86)" stop "canary=panic-stop-skip"
    par "panic: report spliced, quiesce canary (x86)" x86_panic_splice_row \
        "panic: report spliced, quiesce canary (x86)" splice "canary=panic-quiesce-skip"
    par "fatal: report not spliced by a console flood (x86)" x86_panic_splice_row \
        "fatal: report not spliced by a console flood (x86)" fatal "canary=panic-splice-fatal"
    par "fatal: no quiesce, quiesce canary (x86)" x86_panic_splice_row \
        "fatal: no quiesce, quiesce canary (x86)" fatalskip "canary=panic-splice-fatal,panic-quiesce-skip"
    par "fatal: no RAM record, record canary (x86)" x86_panic_splice_row \
        "fatal: no RAM record, record canary (x86)" fatalnorec "canary=panic-splice-fatal,halt-record-skip"
    par "panic: a panic inside the handler prints one line (x86)" x86_panic_splice_row \
        "panic: a panic inside the handler prints one line (x86)" nested "canary=panic-nested"
    par "panic: nested, second report canary (x86)" x86_panic_splice_row \
        "panic: nested, second report canary (x86)" rereport "canary=panic-nested,panic-nested-report"
    par "panic: in a console hold, one CPU (x86)" x86_panic_splice_row \
        "panic: in a console hold, one CPU (x86)" hold "canary=panic-in-boot-hold"
    par "panic: in a console hold, shared lock (x86)" x86_panic_splice_row \
        "panic: in a console hold, shared lock (x86)" hold "canary=panic-in-hold"

    # The backtrace a panic prints (Kconfig PROFILER), symbolized, on every ISA:
    # the panic-splice smoke's culprit task panics in a kernel built with frame
    # pointers, and tools/dev/symbolize_bt.py must resolve every address of the
    # `[PANIC] backtrace:` line against the ELF's DWARF and reach the culprit's
    # function (`--expect`). It fails on a walk that stops early (x86_64 refused
    # the odd return addresses of byte-addressed code, `prof::walk`) and on an
    # ELF without DWARF (the aarch64 linker script discarded it).
    panic_backtrace_row() { # panic_backtrace_row <label> <rv|arm|x86>
        local label="$1" isa="$2" tag dir cfg base rf elf img="" kimg="" log why="" i pid objcopy
        printf "  %-26s" "${label}..."
        tag="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-')"
        mkdir -p "$CI_LOG_DIR"; log="$CI_LOG_DIR/${tag}.log"
        dir="$AZOS_OUT/target/backtrace-$isa"; mkdir -p "$dir"; cfg="$dir/backtrace.config"
        case "$isa" in
            rv) base="$ROBOT_PRIMARY_CONFIG" ;;
            arm) base="$ROBOT_AARCH64_CONFIG" ;;
            x86) base="$GATE_CELLS/${GATE_ROBOT_DEFC_X86}.config" ;;
        esac
        if [ "$isa" = x86 ]; then
            { cat "$base"; echo "CONFIG_PROFILER=y"; } >"$dir/backtrace.defconfig"
            local X86_KBUILD_OUT="$dir/kernel.elf" X86_KBUILD_ARGS
            X86_KBUILD_ARGS="X86_64_DEFCONFIG=$dir/backtrace.defconfig X86_64_KCONFIG=$cfg X86_64_TARGET_DIR=$dir/target X86_64_IMG=$X86_KBUILD_OUT"
            kimg="$dir/kernel-run.elf"
            x86_kbuild "use-robot,panic-splice-smoke" "$kimg" || { bad; echo "      the x86_64 PROFILER kernel did not build"; return; }
            elf="$kimg"
        else
            sed 's/^# CONFIG_PROFILER is not set$/CONFIG_PROFILER=y/' "$base" >"$cfg"
            (cd "$REPO_ROOT" && KCONFIG_CONFIG="$cfg" python3 -m olddefconfig >/dev/null 2>&1)
            grep -q '^CONFIG_PROFILER=y$' "$cfg" || { bad; echo "      the configuration lost PROFILER"; return; }
            if [ "$isa" = rv ]; then
                elf="$dir/riscv64imac-unknown-none-elf/release/kernel"; rm -f "$elf"
                rf="$(cd "$REPO_ROOT" && python3 tools/build/kconfig_to_cargo.py --rustflags --toml --skip-base "$cfg")"
                KCONFIG_CONFIG="$cfg" CARGO_TARGET_DIR="$dir" logged "$CARGO" build --release --select "qemu,use-robot,panic-splice-smoke" \
                    ${rf:+--config "target.riscv64imac-unknown-none-elf.rustflags=[$rf]"}
                img="$elf"
            else
                elf="$dir/aarch64-unknown-none-softfloat/release/kernel"; img="$dir/kernel.img"; rm -f "$elf" "$img"
                rf="$(cd "$REPO_ROOT" && python3 tools/build/kconfig_to_cargo.py --rustflags "$cfg")"
                logged env -u CARGO_BUILD_RUSTFLAGS KCONFIG_CONFIG="$cfg" CARGO_TARGET_DIR="$dir" \
                    RUSTFLAGS="-C link-arg=-Tarch/aarch64/boot/linker-aarch64.ld $rf" \
                    "$CARGO" build --release --target aarch64-unknown-none-softfloat -p azos_kernel --select "qemu,use-robot,panic-splice-smoke"
                objcopy="$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin/llvm-objcopy"
                [ -f "$elf" ] && "$objcopy" -O binary "$elf" "$img" 2>/dev/null
            fi
            [ -f "$elf" ] && [ -f "$img" ] || { bad; echo "      the $isa PROFILER kernel did not build"; return; }
        fi
        par_ready
        case "$isa" in
        rv)
            "$QEMU_RV" -machine virt -nographic -bios default -kernel "$img" -smp 3 </dev/null >"$log" 2>&1 &
            pid=$!; i=0
            while [ "$i" -lt 120 ]; do
                grep -aq 'Crash counter = \|\[TRACE\] cpu0' "$log" 2>/dev/null && { sleep 1; break; }
                kill -0 "$pid" 2>/dev/null || break
                i=$((i + 1)); sleep 0.5
            done
            kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null ;;
        arm)
            "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 3 -nographic -kernel "$img" </dev/null >"$log" 2>&1 &
            pid=$!; i=0
            while [ "$i" -lt 120 ]; do
                grep -aq 'Crash counter = \|\[TRACE\] cpu0' "$log" 2>/dev/null && { sleep 1; break; }
                kill -0 "$pid" 2>/dev/null || break
                i=$((i + 1)); sleep 0.5
            done
            kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null ;;
        x86)
            x86_qemu "$kimg" "$log" 60 'Crash counter = |\[TRACE\] cpu0' -smp 3 || { rm -f "$kimg" "$kimg.features"; return; } ;;
        esac
        tr -d '\r' <"$log" >"$log.t" && mv "$log.t" "$log"
        why="$(python3 tools/dev/symbolize_bt.py --expect culprit_task "$elf" "$log" 2>&1 >"$log.sym" | tr '\n' ' ')"
        [ "$isa" = x86 ] && rm -f "$kimg" "$kimg.features"
        if [ -z "$why" ] && grep -q 'culprit_task' "$log.sym"; then
            ok; grep -a '#[0-9]' "$log.sym" | sed -n '1,3p' | cut -c1-150 | sed 's/^/      /'; rm -f "$log" "$log.sym"
        else
            bad; echo "      ${why:-the symbolizer printed no culprit_task frame}"
            grep -a 'PANIC\] backtrace' "$log" | sed 's/^/        /'
            echo "      log kept: $log"
        fi
    }
    par "panic: backtrace symbolized (rv)" panic_backtrace_row "panic: backtrace symbolized (rv)" rv
    par "panic: backtrace symbolized (arm)" panic_backtrace_row "panic: backtrace symbolized (arm)" arm
    par "panic: backtrace symbolized (x86)" panic_backtrace_row "panic: backtrace symbolized (x86)" x86
} # gate rows

# gate-slot: contained_clear_scenario 10
gate_rows_contained_clear_scenario() {
    # A contained robot receives the operator's signed clear over the companion
    # link. Containment refuses every untyped write; the behaviour engine's
    # socket to the configured companion is the one that stays open. The
    # peer arms containment, keeps the link silent past the engine's next
    # cycles (a refused send would end the session there), then sends the
    # operator's signed clear.
    # Canary: with the exemption dropped (`link-exempt-canary` in
    # azos_syscall) the engine's next send is refused, its session ends and
    # the clear never arrives; the host row `containment: the companion link
    # exempt canary (syscall)` holds the same switch.
    contained_clear_scenario() {
        companion_peer_required || return 0
        local label="safety: contained, signed clear over the link lifts it"
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        local log="$CI_LOG_DIR/contained-clear.log"
        local blog="$CI_LOG_DIR/contained-clear-peer.log"
        local img="$AZOS_OUT/build/disk-companionlies.img"   # the lying row's image: COMPCLI autorun, the link key
        local keydir="$CI_LOG_DIR/contained-clear-keys"
        rm -f "$log" "$blog"
        kbuild "qemu,use-robot"
        make_disk "$img"
        operator_key_provision "$img" "$keydir"
        PEER_BOOT_DONE_RE='degraded mode cleared by verified operator authority' \
            run_companion_peer_boot "$log" "$blog" "$img" 20 \
            --contained-clear --operator-priv "$keydir/operator_priv.bin" --wait 90
        if grep -aq "FAIL no-robot" "$blog" 2>/dev/null; then
            bad; echo "      the robot never connected."
            echo "      logs kept: $log $blog"; return
        fi
        if grep -aqiE "panic|\[FATAL\]" "$log" 2>/dev/null; then
            bad; echo "      kernel panic or fatal exception:"; grep -aiE -m3 "panic|\[FATAL\]|\[PAGE FAULT\]" "$log" | sed "s|^|      |"
            echo "      logs kept: $log $blog"; return
        fi
        local armed_line cleared_line lost_line
        armed_line=$(grep -an "degraded mode armed — reason 1" "$log" | sed -n 1p | cut -d: -f1)
        cleared_line=$(grep -an "degraded mode cleared by verified operator authority" "$log" | sed -n 1p | cut -d: -f1)
        if [ -z "$armed_line" ]; then
            bad; echo "      the peer's DEGRADE frame never armed containment"
            echo "      peer said: $(tail -2 "$blog" 2>/dev/null | tr "\n" " ")"
            echo "      logs kept: $log $blog"; return
        fi
        if [ -z "$cleared_line" ] || [ "$cleared_line" -le "$armed_line" ]; then
            bad; echo "      the signed clear did not lift containment (armed line ${armed_line}, cleared ${cleared_line:-none})"
            grep -a "companion_client\] \(Send failed\|Disconnected\|Recv error\)" "$log" | sed -n 1,3p | sed "s|^|      |"
            echo "      logs kept: $log $blog"; return
        fi
        lost_line=$(grep -an "companion_client\] Send failed" "$log" | sed -n 1p | cut -d: -f1)
        if [ -n "$lost_line" ] && [ "$lost_line" -gt "$armed_line" ] && [ "$lost_line" -lt "$cleared_line" ]; then
            bad; echo "      the engine lost its session while contained"
            echo "      logs kept: $log $blog"; return
        fi
        ok; rm -f "$log" "$blog"; rm -rf "$keydir"
    }
    par -s "safety: contained, signed clear over the link lifts it" contained_clear_scenario   # the companion peer on a host port of its own

    # The record half of the same frame, which the scenario above states it
    # does not cover: `log_safety_violation` writes the flight recorder, not
    # the console, so the fourth frame's `SAFETY_UNKNOWN_PKT` was exercised on
    # every run and asserted on none.
    #
    # A SEPARATE build and scenario, not a second marker on the one above.
    # That one exists to prove a SCHEDULING property — that `net-poll` gets to
    # run on its hart — and its own comment explains why it forces a plain
    # kernel: adding a task changes the thing being measured. So the probe
    # lives behind its own feature and gets its own boot.
    #
    # `companion_lies_smoke_task` polls: flush, scan the log, block on the timer for
    # half a second, repeat, for 60 s. The peer is done in ~4 s, well before the
    # record is on disk, so the settle waits for the probe's own verdict line
    # and 70 s is only the ceiling.
    companion_lies_record_scenario() {
        companion_peer_required || return 0
        local label="userspace: unknown packet RECORDED"
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        local log="$CI_LOG_DIR/companion-record.log"
        local blog="$CI_LOG_DIR/companion-record-peer.log"
        rm -f "$log" "$blog"

        kbuild "qemu,companion-lies-smoke"
        # Fresh image: the probe reads LOG00000.BIN back, and a reused image
        # would let it pass on a previous run's record instead of this boot's.
        make_disk $AZOS_OUT/build/disk-companionrec.img

        PEER_BOOT_DONE_RE='COMPSMOKE\] (NOT )?RECORDED' \
            run_companion_peer_boot "$log" "$blog" $AZOS_OUT/build/disk-companionrec.img 70

        if grep -aq "FAIL no-robot" "$blog" 2>/dev/null; then
            bad; echo "      the robot never connected — no frame was ever sent,"
            echo "      so there was nothing to record. Check '[NET-POLL]'."
            echo "      logs kept: $log $blog"; return
        fi
        if grep -aqiE "panic|\[FATAL\]" "$log" 2>/dev/null; then
            bad; echo "      kernel panic or fatal exception:"; grep -aiE -m3 "panic|\[FATAL\]|\[PAGE FAULT\]" "$log" | sed "s|^|      |"
            echo "      logs kept: $log $blog"; return
        fi
        if grep -aq "COMPSMOKE] NOT RECORDED" "$log" 2>/dev/null; then
            bad; echo "      the frame arrived and the record did not reach the disk:"
            grep -a -m1 "COMPSMOKE] NOT RECORDED" "$log" | sed "s|^|      |"
            echo "      logs kept: $log $blog"; return
        fi
        if ! grep -aq "COMPSMOKE] RECORDED" "$log" 2>/dev/null; then
            bad; echo "      the probe never reached a verdict — it ran out of"
            echo "      attempts, or the task never started."
            echo "      peer said: $(tail -2 "$blog" 2>/dev/null | tr "\n" " ")"
            echo "      logs kept: $log $blog"; return
        fi
        ok; rm -f "$log" "$blog"
    }
    par -s "userspace: unknown packet RECORDED" companion_lies_record_scenario   # the companion peer on a host port of its own
} # gate rows

# gate-slot: ring3_encrypted_link_scenario 10
gate_rows_ring3_encrypted_link_scenario() {
    # RING 3's COMPANION LINK IS THE ENCRYPTED ONE.
    #
    # companion_client used to verify the HMAC envelope directly under the PSK,
    # with its replay floor only in RAM, per connection. It now runs the same
    # handshake and record layer as the kernel's own link, with its
    # ephemeral key from the kernel-hosted `entropy` endpoint. The rows above prove the
    # commands still arrive; this one proves the MODE, each claim anchored on
    # a line only the encrypted path prints:
    #   * `[companion_client] link: Noise_<pattern> session established` — printed after
    #     `handle_initiator_confirm` accepted the companion's PSK proof, nowhere else;
    #   * the peer OPENED a sealed SensorPacket from the client — its record
    #     layer and its envelope check both passed on bytes the client sealed;
    #   * the companion's REKEY was followed (`peer REKEY, rx generation 1`) and a
    #     ring-3 motor command landed AFTER it — so records under the ratcheted
    #     key opened;
    #   * the client's own wall-clock REKEY (`companion_client_rekey_secs=10` on
    #     this image) COMPLETED: `client REKEY #1 completed` is printed by the
    #     peer only when a SensorPacket sealed AFTER the client's REKEY record
    #     opened and its envelope verified — the REKEY record opening alone
    #     (`client REKEY #1 opened`) only announces the ratchet. The crate's
    #     own limits (2^20 records, 1 GiB) are far out of this boot's reach,
    #     so the rekey is the CONFIG.INI clock's; the key can only shorten
    #     the hour (`azos_crypto::secure_channel::rekey_interval_secs`, host-tested).
    #
    # Canary: `link::handshake` short-circuited to return
    # `true` without a handshake and `seal_frame` sending the bare frame
    # (the pre-wave HMAC-only client, since deleted). See the ENT report for what printed.
    # Canary: `companion_client_rekey_secs=10` dropped
    # from the image's CONFIG.INI (default hour): RED, "companion_client's own
    # REKEY did not complete", no REKEY line on either side.
    ring3_encrypted_link_scenario() {
        companion_peer_required || return 0
        local label="userspace: ring-3 link encrypted"
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        local log="$CI_LOG_DIR/ring3-enc.log"
        local blog="$CI_LOG_DIR/ring3-enc-peer.log"
        rm -f "$log" "$blog"

        kbuild "qemu,actuation-smoke"
        rm -f $AZOS_OUT/build/companion_client.elf
        make_disk $AZOS_OUT/build/disk-compcli-linkkey.img
        if ! python3 userspace/image_hashes.py --check $AZOS_OUT/build/image_hashes.rs \
                COMPCLI.ELF=$AZOS_OUT/build/companion_client.elf; then
            bad; echo "      the rebuilt COMPCLI.ELF is not the image this kernel was built for:"
            echo "      run make $AZOS_OUT/build/image_hashes.rs, then rebuild the kernel."; return
        fi

        # Ends at the companion completing the client's REKEY, with a 30 s
        # ceiling. On the PEER's line, not the client's `REKEY sent`: that
        # prints before the record reaches the host, and ending there killed
        # the peer first.
        PEER_BOOT_PEER_DONE_RE="client REKEY #1 completed" \
        run_companion_peer_boot "$log" "$blog" $AZOS_OUT/build/disk-compcli-linkkey.img 30 \
            --serve --duration 60 --robot-pin $AZOS_OUT/build/compcli_robotpin.txt
        sleep 1

        if grep -aqiE "panic|\[FATAL\]" "$log" 2>/dev/null; then
            bad; echo "      kernel panic or fatal exception:"; grep -aiE -m3 "panic|\[FATAL\]|\[PAGE FAULT\]" "$log" | sed "s|^|      |"
            echo "      logs kept: $log $blog"; return
        fi
        if ! grep -aq "\[companion_client\] link: Noise_.* session established" "$log" 2>/dev/null; then
            bad; echo "      companion_client never established an encrypted-link session:"
            grep -a -m4 "companion_client\]" "$log" | sed "s|^|      |"
            echo "      peer said: $(grep -a -m3 "encrypted\|FAIL\|refused" "$blog" | tr "\n" " ")"
            echo "      logs kept: $log $blog"; return
        fi
        if ! grep -aq "opened a sealed SensorPacket from the client" "$blog" 2>/dev/null; then
            bad; echo "      the companion never opened a sealed SensorPacket from companion_client"
            echo "      logs kept: $log $blog"; return
        fi
        local rk_line after
        rk_line=$(grep -an "\[companion_client\] link: peer REKEY, rx generation 1" "$log" 2>/dev/null \
                  | sed -n "1p" | cut -d: -f1)
        if [ -z "$rk_line" ]; then
            bad; echo "      companion_client never followed the companion's REKEY"
            echo "      logs kept: $log $blog"; return
        fi
        after=$(grep -an "ACTSMOKE] ring3 motor id=[01] " "$log" 2>/dev/null \
                | awk -F: -v n="$rk_line" '$1 > n' | grep -c .)
        if [ "$after" -lt 2 ]; then
            bad; echo "      no ring-3 motor command landed after the companion's REKEY ($after),"
            echo "      so records under the ratcheted key were not shown to open."
            echo "      logs kept: $log $blog"; return
        fi
        if ! grep -aq "\[companion_client\] link: REKEY sent, tx generation 1" "$log" 2>/dev/null \
           || ! grep -aq "client REKEY #1 completed" "$blog" 2>/dev/null; then
            bad; echo "      companion_client's own REKEY did not complete (sent, then a record"
            echo "      under the new key opened by the companion):"
            grep -a -m3 "REKEY" "$log" "$blog" | sed "s|^|      |"
            echo "      logs kept: $log $blog"; return
        fi
        ok; rm -f "$log" "$blog"
    }
    par -s "userspace: ring-3 link encrypted" ring3_encrypted_link_scenario   # the companion peer on a host port of its own
} # gate rows

# gate-slot: companion_estop_tcp_scenario 10
gate_rows_companion_estop_tcp_scenario() {
    # THE COMPANION'S E-STOP OVER TCP — the second of the four sources, and the
    # first scenario in this gate where the KERNEL's own actuation path moves a
    # wheel.
    #
    # A different image from the ring-3 one, and not for convenience:
    # `PKT_ESTOP` over TCP is handled in `behavior_task` on the kernel's own
    # link, whose peer here is the companion itself (the Noise session keyed from
    # the key this image carries), while the ring-3 image's autorun is
    # COMPCLI and its peer answers companion_client.
    #
    # WHAT IT TOOK TO MAKE THIS ASSERTABLE AT ALL. The first attempt found the
    # wheels at duty 0 for the whole run with the companion commanding 60%. The
    # command was arriving (`remote_action` held it); the arbiter was returning
    # L0 every tick with `violation=LowBattery`, because the sensor task
    # fabricated 3700 mV when there is no ADS1115 and every pack threshold in
    # `safety.rs` is 6500. The entire L1/L2/L3 stack was permanently overridden
    # in every scenario in this gate, and nothing here could tell.
    #
    # THE ASSERTION IS THE PAIR "drove, then did not", on the KERNEL's own
    # writes. `[ACTSMOKE] kernel motor` reports what `motor_set_reporting`
    # applied, from inside the write. A non-zero duty must appear BEFORE the
    # e-stop and none after it, while the peer keeps commanding 60% for the
    # rest of the run. Asserting on `[COMPANION] ESTOP received` would be a false
    # green: measured on the ring-3 path, a handler that skipped the latch
    # still printed "envelope latched" and the robot drove 20 more times.
    companion_estop_tcp_scenario() {
        companion_peer_required || return 0
        local label="safety: companion e-stop (tcp)"
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        local log="$CI_LOG_DIR/companion-estop-tcp.log"
        local blog="$CI_LOG_DIR/companion-estop-tcp-peer.log"
        rm -f "$log" "$blog"

        kbuild "qemu,actuation-smoke"
        make_disk $AZOS_OUT/build/disk-companionestop.img

        run_companion_peer_boot "$log" "$blog" $AZOS_OUT/build/disk-companionestop.img 4 \
            --kernel-estop --duration 45 --gap 0.25

        if grep -aq "FAIL no-robot" "$blog" 2>/dev/null; then
            bad; echo "      the kernel's companion link never connected — check"
            echo "      the link key in this image before suspecting the stack."
            echo "      logs kept: $log $blog"; return
        fi
        if grep -aqiE "panic|\[FATAL\]" "$log" 2>/dev/null; then
            bad; echo "      kernel panic or fatal exception:"; grep -aiE -m3 "panic|\[FATAL\]|\[PAGE FAULT\]" "$log" | sed "s|^|      |"
            echo "      logs kept: $log $blog"; return
        fi
        if ! grep -aq "phase 3 done" "$blog" 2>/dev/null; then
            bad; echo "      the peer never got to the post-e-stop phase, so the"
            echo "      latch was never actually tested:"
            tail -3 "$blog" | sed "s|^|      |"
            echo "      logs kept: $log $blog"; return
        fi

        local estop_line
        estop_line=$(grep -an "\[COMPANION\] ESTOP received" "$log" 2>/dev/null \
                     | sed -n "1p" | cut -d: -f1)
        if [ -z "$estop_line" ]; then
            bad; echo "      PKT_ESTOP never reached the TCP handler."
            echo "      logs kept: $log $blog"; return
        fi

        # It must have been DRIVING first, on both wheels, or "stopped" is
        # not a claim about anything.
        local drove_l drove_r
        drove_l=$(grep -an "ACTSMOKE] kernel motor id=0 duty=" "$log" 2>/dev/null \
                  | grep -v "duty=0$" | awk -F: -v n="$estop_line" '$1 < n' | grep -c .)
        drove_r=$(grep -an "ACTSMOKE] kernel motor id=1 duty=" "$log" 2>/dev/null \
                  | grep -v "duty=0$" | awk -F: -v n="$estop_line" '$1 < n' | grep -c .)
        if [ "$drove_l" -lt 1 ] || [ "$drove_r" -lt 1 ]; then
            bad; echo "      the kernel's control loop never drove the wheels before"
            echo "      the e-stop (left=$drove_l right=$drove_r), so a later duty=0"
            echo "      proves nothing. If this went red after a change to the"
            echo "      sensor bus, check that no absent sensor is being"
            echo "      fabricated into a safety violation."
            grep -a -m6 "ACTSMOKE] kernel motor" "$log" | sed "s|^|      |"
            echo "      logs kept: $log $blog"; return
        fi

        # THE ASSERTION IS THE FINAL STATE, NOT THE ABSENCE OF TRANSITIONS.
        # `[ACTSMOKE] kernel motor` prints only when the duty CHANGES, so
        # "no non-zero line after the e-stop" is also what a wheel that never
        # stopped looks like — it just keeps applying the same 80 and says
        # nothing. Measured on the kill-switch scenario below, where exactly
        # that produced a false green. What discriminates is the LAST value
        # each wheel was left at, plus where the last NON-ZERO one falls.
        #
        # **Why the reference point is the last non-zero duty and not the
        # console line.** This asked that the final `duty=0` come AFTER
        # "[COMPANION] ESTOP received", which assumes the wheels cannot stop before
        # the handler announces itself. They can, and they
        # started to: `estop_activate()` now installs the stop as the standing
        # action, so the control loop on another hart applies 0 inside the
        # window between the latch and the `kprintln` three statements later.
        # The scenario reported a FASTER stop as a failure. The property has
        # nothing to do with print interleaving — it is "drove, then went to
        # zero, and stayed there, and nothing drove after the latch" — so that
        # is what is asserted, and the non-zero bound is strictly stricter than
        # the console one it replaces.
        local last_l last_r
        last_l=$(grep -an "ACTSMOKE] kernel motor id=0 duty=" "$log" 2>/dev/null | sed -n '$p')
        last_r=$(grep -an "ACTSMOKE] kernel motor id=1 duty=" "$log" 2>/dev/null | sed -n '$p')
        local nz_l nz_r
        nz_l=$(grep -an "ACTSMOKE] kernel motor id=0 duty=" "$log" 2>/dev/null \
               | grep -v "duty=0$" | sed -n '$p' | cut -d: -f1)
        nz_r=$(grep -an "ACTSMOKE] kernel motor id=1 duty=" "$log" 2>/dev/null \
               | grep -v "duty=0$" | sed -n '$p' | cut -d: -f1)
        for w in "$last_l:$nz_l" "$last_r:$nz_r"; do
            local rec nz val
            rec=${w%:*}; nz=${w##*:}; val=${rec##*duty=}
            if [ -z "$rec" ] || [ "$val" != "0" ] || [ -z "$nz" ] \
               || [ "$nz" -gt "$estop_line" ]; then
                bad; echo "      THE E-STOP DID NOT HOLD. Each wheel's last applied duty"
                echo "      must be 0, and its last NON-ZERO duty must fall before the"
                echo "      latch; got:"
                echo "        left : ${last_l:-<none>}   (last non-zero at line ${nz_l:-<none>})"
                echo "        right: ${last_r:-<none>}   (last non-zero at line ${nz_r:-<none>})"
                echo "      e-stop at line $estop_line"
                echo "      logs kept: $log $blog"; return
            fi
        done
        ok; rm -f "$log" "$blog"
    }
    par -s "safety: companion e-stop (tcp)" companion_estop_tcp_scenario   # the companion peer on a host port of its own
} # gate rows

# gate-slot: estop_release_authority_enforced_link_boot 10
gate_rows_estop_release_authority_enforced_link_boot() {
    # ── Row 2: the enforced-link build, booted — the audit's named measurement ─
    #
    # `link-provisioning-enforced` is compile-time only: no runtime flag relaxes it.
    # It halts the boot without a link key, refuses a handshake without seeded
    # entropy and holds the UART bridge down; the companion link itself is the
    # same Noise session in every build. So this row is row 1 on that build:
    # it must BOOT (the image carries the key), bring the link up, and leave
    # the release authority exactly as row 1 proves it. Named in the owner's
    # brief as "never booted in the gate" — `build "vf2"` / `build "k1"` only
    # BUILD it.
    estop_release_authority_enforced_link_boot() {
        estop_release_authority_run "safety: e-stop authority under link-provisioning-enforced" \
            "qemu,actuation-smoke,link-provisioning-enforced" estop-authority-enforced
    }
    par -s "safety: e-stop authority under link-provisioning-enforced" estop_release_authority_enforced_link_boot   # the companion peer on a host port of its own
} # gate rows

# gate-slot: link_auth_rejects_missing_key 10
gate_rows_link_auth_rejects_missing_key() {
    # Companion-link key gate (`link-provisioning-enforced`), BOTH directions. build/disk.img
    # carries no link key, so the enforced kernel must refuse; build/disk-linkkey.img
    # carries one, so the same kernel must boot past the gate. Testing only the
    # refusal would pass just as happily on a gate wired to always refuse.
    par "link auth rejects missing key" kq "qemu,use-robot,link-provisioning-enforced" "link auth rejects missing key" "SECCHAN] FATAL" 120 \
        -smp 4 -global virtio-mmio.force-legacy=false \
        -drive file=$AZOS_OUT/build/disk.img,if=none,format=raw,id=hd0 \
        -device virtio-blk-device,drive=hd0
    # mcpd and zenohd built without a signed peer pin must refuse to start.
    service_pin_boot() {
        local label="$1" marker="$2" cfg
        cfg="$(gate_config_plus rv peer-pin CONFIG_MCP_BRIDGE=y CONFIG_ZENOH_GW=y)" || { bad; return; }
        local -x KCONFIG_CONFIG="$cfg" AZOS_OUT="$CI_LOG_DIR/peer-pin-build"
        local KERNEL="$AZOS_OUT/target/riscv64imac-unknown-none-elf/release/kernel"
        make RISCV64_SELECT=qemu kernel-riscv64 >"$ROW_DIR/build.log" 2>&1 || { bad; return; }
        printf '%s\n' qemu >"$KERNEL.features"
        row_disk "$AZOS_OUT/build/disk-sh.img" "$ROW_DIR/volume.img" || { bad; return; }
        qemu_run "$label" "$marker" 120 -smp 4 -global virtio-mmio.force-legacy=false \
            -drive file="$ROW_DIR/volume.img",if=none,format=raw,id=hd0 -device virtio-blk-device,drive=hd0
    }
    par "mcpd: missing peer pin" service_pin_boot "mcpd: missing peer pin" "mcpd] signed peer pin unavailable"
    par "zenohd: missing peer pin" service_pin_boot "zenohd: missing peer pin" "zenohd] signed peer pin unavailable"
} # gate rows

# gate-slot: link_auth_accepts_valid_key 10
gate_rows_link_auth_accepts_valid_key() {
    par_row qemu_run "link auth accepts valid key" "companion link authenticated" 120 \
        -smp 4 -global virtio-mmio.force-legacy=false \
        -drive file=$AZOS_OUT/build/disk-linkkey.img,if=none,format=raw,id=hd0 \
        -device virtio-blk-device,drive=hd0

    # THE ENCRYPTED COMPANION LINK, END TO END. The scenario above shows
    # the key loads; this one runs the link the key protects: a handshake,
    # sealed frames both ways, a REKEY in each direction, a tampered frame the
    # kernel closes on, and a second handshake. The peer is `tools/gate/link_peer.py`, which runs
    # AzOSRobotBrain's transport and Noise state under the v3 `Noise_IK` prologue
    # (`IkChannel`) and reads the robot pin out of the image this kernel boots. The
    # link has no other pattern: the image's signed topology pins the peer's static
    # key in a `[peer.companion]` row (`link_peer.py --print-pin`), added below.
    #
    # Two smoke features. `actuation-smoke`, because the PKT_ESTOP the peer
    # seals right after its REKEY is asserted the way `safety: companion e-stop
    # (tcp)` asserts it: on the wheels, never on the console line — see that
    # scenario for why a handler that prints and does not latch must read red.
    # `link-rekey-smoke`, because the kernel's own rekey interval is an hour;
    # under the feature it is 5 s, so its REKEY records reach the peer.
    #
    # Its own boot sequence, not `run_companion_peer_boot`, which starts
    # `tools/gate/fake_companion.py`. The race that helper documents is handled the same
    # way — wait on the peer's verdict, never on a kernel line — with one
    # addition: QEMU starts only once the peer says `listening`, because the
    # peer reads ROBOT.PIN out of the image with mtools and QEMU locks it.
    #
    # The engine also sends its camera frames on this connection (`PKT_CAMERA`,
    # paced by COMPANION_CAMERA_PERIOD_MS, from the frame class's reader); the peer
    # waits for one in phase 4 and this row asserts it.
    link_peer_scenario() {
        companion_peer_required || return 0
        local label="$1" tag="link-peer"
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        local log="$CI_LOG_DIR/${tag}.log"
        local blog="$CI_LOG_DIR/${tag}-peer.log"
        local img="$AZOS_OUT/build/disk-${tag}.img"
        rm -f "$log" "$blog"

        if ! python3 tools/gate/link_peer.py --selftest >"$blog" 2>&1; then
            bad; echo "      tools/gate/link_peer.py --selftest failed: AzOSRobotBrain's"
            echo "      secure_channel is not importable or no longer matches the peer"
            echo "      (or the v3 handshake no longer matches the Rust vectors),"
            echo "      so a boot would fail for the wrong reason:"
            grep -a "FAIL\|Error" "$blog" | sed -n "1,3p" | sed "s|^|      |"
            echo "      log kept: $blog"; return
        fi
        if ! logged kbuild "qemu,use-robot,actuation-smoke"; then
            bad; echo "      kernel build with actuation-smoke failed; not booting the"
            echo "      previous binary in its place."; return
        fi
        # Hermetic: a fresh LINK.KEY image, and a copy only this boot writes.
        rm -f "$img"
        row_disk $AZOS_OUT/build/disk-linkkey.img "$img"
        local cpk
        cpk=$(python3 tools/gate/link_peer.py --print-pin 2>>"$blog")
        if ! companion_pin_topology "$img" "$cpk" 2>>"$blog"; then
            bad; echo "      could not give $img a signed topology that pins the companion key"
            echo "      log kept: $blog"; return
        fi
        # Ports of its own, never 9000/9001: every other disk+NIC guest on the
        # host dials 9000, and a stranger reaching this peer is accepted as
        # session 2 at phase 5 (see `peer_port_image`). The peer binds free
        # ports (`--port 0`, `--camera-port -1`) and prints them; this copy's
        # CONFIG.INI is pointed at them once it says `listening`, which it
        # prints after reading ROBOT.PIN, so the rewrite never races that read.
        python3 tools/gate/link_peer.py --port 0 --image "$img" \
            >>"$blog" 2>&1 &
        local bpid=$!
        local i=0
        while [ "$i" -lt 30 ]; do
            grep -aq "\[link-peer\] listening\|\[link-peer\] FAIL" "$blog" 2>/dev/null && break
            kill -0 "$bpid" 2>/dev/null || break
            i=$((i + 1)); sleep 0.5
        done
        # The behaviour engine's wall-clock rekey, shortened so one boot sees
        # the client REKEY (`companion_client_rekey_secs` may only shorten it).
        local port extra="companion_client_rekey_secs=5"
        port=$(sed -n 's/^\[link-peer\] listening on [0-9.]*:\([0-9][0-9]*\) .*/\1/p' "$blog" | sed -n 1p)
        if [ -z "$port" ] || ! peer_port_image "$img" "$port" "$extra"; then
            kill "$bpid" 2>/dev/null; wait "$bpid" 2>/dev/null
            bad; echo "      could not point $img at the peer's port (${port:-none}):"
            grep -a "\[link-peer\] FAIL" "$blog" 2>/dev/null | sed -n "1,3p" | sed "s|^|      |"
            echo "      log kept: $blog"; return
        fi
        "$QEMU_RV" -machine virt -nographic -bios default -kernel "$KERNEL" \
            -smp 4 -global virtio-mmio.force-legacy=false \
            -drive file="$img",if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0 \
            -netdev user,id=net0 -device virtio-net-device,netdev=net0 \
            -device virtio-rng-device \
            >"$log" 2>&1 &
        local qpid=$!
        i=0
        while [ "$i" -lt 720 ]; do
            grep -aq "\[link-peer\] PASS\|\[link-peer\] FAIL" "$blog" 2>/dev/null && break
            grep -aqiE "panic|\[FATAL\]" "$log" 2>/dev/null && break
            kill -0 "$qpid" 2>/dev/null || break
            kill -0 "$bpid" 2>/dev/null || break
            i=$((i + 1)); sleep 0.5
        done
        # Settle: the kernel logs a dispatch after the peer has written it.
        sleep 2
        kill "$qpid" 2>/dev/null; wait "$qpid" 2>/dev/null
        kill "$bpid" 2>/dev/null; wait "$bpid" 2>/dev/null

        if grep -aq "FAIL no-robot" "$blog" 2>/dev/null; then
            bad; echo "      the behaviour engine's companion link never connected to the peer."
            echo "      logs kept: $log $blog"; return
        fi
        if grep -aqiE "panic|\[FATAL\]" "$log" 2>/dev/null; then
            bad; echo "      kernel panic or fatal exception:"; grep -aiE -m3 "panic|\[FATAL\]|\[PAGE FAULT\]" "$log" | sed "s|^|      |"
            echo "      logs kept: $log $blog"; return
        fi
        local sid1
        sid1=$(grep -a "\[link-peer\] session 1 established sid=" "$blog" 2>/dev/null \
               | sed -n '1s/.*sid=//p')
        if [ -z "$sid1" ]; then
            bad; echo "      no encrypted-link handshake completed between the engine and the peer:"
            grep -a "\[link-peer\] FAIL" "$blog" 2>/dev/null | sed "s|^|      |"
            grep -a "\[companion_client\] \(Connection failed\|link: \)" "$log" 2>/dev/null | sed -n "1,3p" | sed "s|^|      |"
            echo "      logs kept: $log $blog"; return
        fi
        # Phases 1-3: a SensorPacket opened, drive frames sealed, then the
        # companion's REKEY + PKT_ESTOP and more drive frames under the new keys.
        # A kernel that refuses records after a REKEY stops the peer here.
        if ! grep -aq "\[link-peer\] phase 3 done" "$blog" 2>/dev/null; then
            bad; echo "      the peer did not get through its REKEY + PKT_ESTOP phase:"
            grep -a "\[link-peer\] FAIL" "$blog" 2>/dev/null | sed "s|^|      |"
            grep -a "\[COMPANION\] link lost\|\[companion_client\] link: " "$log" 2>/dev/null | sed -n "1,2p" | sed "s|^|      |"
            echo "      logs kept: $log $blog"; return
        fi

        # The e-stop sealed after the companion's REKEY must have LATCHED. Same
        # evidence as `safety: companion e-stop (tcp)`: both wheels drove before
        # it, and each wheel's last applied duty is 0 with its last non-zero
        # duty before the latch, while the peer kept commanding 60 %.
        local estop_line
        estop_line=$(grep -an "\[COMPANION\] ESTOP received" "$log" 2>/dev/null \
                     | sed -n "1p" | cut -d: -f1)
        if [ -z "$estop_line" ]; then
            bad; echo "      THE E-STOP SEALED AFTER THE COMPANION'S REKEY NEVER REACHED THE"
            echo "      TCP HANDLER: the peer sent it and kept driving, and the kernel"
            echo "      neither latched nor refused the session."
            echo "      logs kept: $log $blog"; return
        fi
        local drove_l drove_r
        drove_l=$(grep -an "ACTSMOKE] kernel motor id=0 duty=" "$log" 2>/dev/null \
                  | grep -v "duty=0$" | awk -F: -v n="$estop_line" '$1 < n' | grep -c .)
        drove_r=$(grep -an "ACTSMOKE] kernel motor id=1 duty=" "$log" 2>/dev/null \
                  | grep -v "duty=0$" | awk -F: -v n="$estop_line" '$1 < n' | grep -c .)
        if [ "$drove_l" -lt 1 ] || [ "$drove_r" -lt 1 ]; then
            bad; echo "      the sealed drive frames never moved the wheels before the"
            echo "      e-stop (left=$drove_l right=$drove_r), so a later duty=0 proves"
            echo "      nothing about the latch."
            grep -a -m6 "ACTSMOKE] kernel motor" "$log" | sed "s|^|      |"
            echo "      logs kept: $log $blog"; return
        fi
        local last_l last_r nz_l nz_r w
        last_l=$(grep -an "ACTSMOKE] kernel motor id=0 duty=" "$log" 2>/dev/null | sed -n '$p')
        last_r=$(grep -an "ACTSMOKE] kernel motor id=1 duty=" "$log" 2>/dev/null | sed -n '$p')
        nz_l=$(grep -an "ACTSMOKE] kernel motor id=0 duty=" "$log" 2>/dev/null \
               | grep -v "duty=0$" | sed -n '$p' | cut -d: -f1)
        nz_r=$(grep -an "ACTSMOKE] kernel motor id=1 duty=" "$log" 2>/dev/null \
               | grep -v "duty=0$" | sed -n '$p' | cut -d: -f1)
        for w in "$last_l:$nz_l" "$last_r:$nz_r"; do
            local rec nz val
            rec=${w%:*}; nz=${w##*:}; val=${rec##*duty=}
            if [ -z "$rec" ] || [ "$val" != "0" ] || [ -z "$nz" ] \
               || [ "$nz" -gt "$estop_line" ]; then
                bad; echo "      THE E-STOP SEALED AFTER THE COMPANION'S REKEY DID NOT HOLD. Each"
                echo "      wheel's last applied duty must be 0, and its last NON-ZERO duty"
                echo "      must fall before the latch; got:"
                echo "        left : ${last_l:-<none>}   (last non-zero at line ${nz_l:-<none>})"
                echo "        right: ${last_r:-<none>}   (last non-zero at line ${nz_r:-<none>})"
                echo "      e-stop at line $estop_line"
                echo "      logs kept: $log $blog"; return
            fi
        done

        # Phase 4: kernel records kept opening after the companion's REKEY, and at
        # least one kernel REKEY record arrived with records opened after it.
        local p4 krekeys
        p4=$(grep -a "\[link-peer\] phase 4 done" "$blog" 2>/dev/null | sed -n '1p')
        krekeys=$(printf '%s\n' "$p4" | sed -n 's/.*kernel_rekeys=\([0-9]*\).*/\1/p')
        if [ -z "$krekeys" ] || [ "$krekeys" -lt 1 ]; then
            bad; echo "      no kernel REKEY record followed by an opened kernel record"
            echo "      reached the peer (kernel_rekeys=${krekeys:-<none>}):"
            grep -a "\[link-peer\] FAIL" "$blog" 2>/dev/null | sed "s|^|      |"
            echo "      logs kept: $log $blog"; return
        fi

        # The engine's camera frames travel on the control connection: the peer
        # opened at least one, and the engine said it sent the first.
        if ! grep -aq "\[link-peer\] camera frames on the control connection: [1-9]" "$blog" 2>/dev/null \
           || ! grep -aq "\[companion_client\] camera: first frame sent on the companion link" "$log" 2>/dev/null; then
            bad; echo "      no camera frame from the engine reached the peer on the control"
            echo "      connection (the frame class's reader, COMPANION_CAMERA_PERIOD_MS):"
            grep -a "\[link-peer\] FAIL" "$blog" 2>/dev/null | sed "s|^|      |"
            grep -a -m3 "companion_client\] camera" "$log" | sed "s|^|      |"
            echo "      logs kept: $log $blog"; return
        fi

        # Phase 5: a tampered frame ends the session with a close (there is no
        # REJECT frame), and the kernel's next dial completes a NEW session.
        local sid2 est
        sid2=$(grep -a "\[link-peer\] session 2 established sid=" "$blog" 2>/dev/null \
               | sed -n '1s/.*sid=//p')
        if ! grep -aq "\[link-peer\] phase 5 done" "$blog" 2>/dev/null \
           || [ -z "$sid2" ] || [ "$sid2" = "$sid1" ]; then
            bad; echo "      the tampered frame did not end in a close and"
            echo "      a second handshake with a new session id"
            echo "      (session 1: $sid1, session 2: ${sid2:-<none>}):"
            grep -a "\[link-peer\] FAIL" "$blog" 2>/dev/null | sed "s|^|      |"
            grep -a "\[COMPANION\] link lost\|\[companion_client\] link: " "$log" 2>/dev/null | sed -n "1,2p" | sed "s|^|      |"
            # The kernel closes first here and redials at once; a refused
            # connect or handshake reads as a TCP-layer fault, not a link one.
            grep -a "\[companion_client\] \(Connection failed\|Connected\)" "$log" 2>/dev/null \
                | sed -n "1,3p" | sed "s|^|      |"
            echo "      logs kept: $log $blog"; return
        fi
        est=$(grep -ac "\[companion_client\] link: Noise_. session established" "$log" 2>/dev/null)
        if [ "${est:-0}" -lt 2 ]; then
            bad; echo "      the peer saw two sessions but the engine logged ${est:-0}"
            echo "      established links, want >= 2."
            echo "      logs kept: $log $blog"; return
        fi
        if ! grep -aq "\[link-peer\] PASS" "$blog" 2>/dev/null; then
            bad; echo "      the peer did not finish its script:"
            grep -a "\[link-peer\] FAIL" "$blog" 2>/dev/null | sed "s|^|      |"
            echo "      logs kept: $log $blog"; return
        fi
        ok; mv -f "$log" "$log.green"; mv -f "$blog" "$blog.green"   # the last green pair, to diff a red one against
    }
    par_row -s link_peer_scenario "link: encrypted end to end"   # the peer on a host port of its own
} # gate rows

# gate-slot: netpoll_irq_idle_row 10
gate_rows_netpoll_irq_idle_row() {
    # ── net-poll in IRQ mode: zero idle iterations ────
    #
    # With a virtio-net-pci NIC in MSI-X mode, `net_poll_task` sleeps with no
    # timer while no TCP connection has a clock deadline (`tcp::tick_needed()`
    # false): only an RX MSI or a `tcp::set_timer_kick` wake gives it work,
    # plus a 60 s self-heal ceiling. Before that it woke 10 times a second
    # (300 in 30 s, measured); a 1 ms poll-mode timer is ~600/s.
    #
    # The numbers are read back like the tickless row's, via the ELF's symbol
    # table and a live GDB attach: `NET_POLL_ITERS` (one increment per loop
    # iteration), `NET_MSI_WAKES` (every RX MSI's wake, dispatched or stamped)
    # and `NET_TIMER_KICKS` (a TCP deadline armed elsewhere). The window
    # starts 2 s after the task's own first line and lasts 30 s, so it ends
    # before the 60 s ceiling can fire. An iteration an RX MSI or a kick
    # explains is work, not a timer: the boot's own SNTP client (Kconfig
    # NTP_CLIENT, the net-clients task) resolves its server and
    # asks it the time in the window, and slirp's two answers woke the poller
    # twice (main ac10a4be: 2 iterations, read as a timer by the old
    # `delta == 0`). The verdict is the rest — iterations minus MSI wakes
    # minus kicks — and it must be 0 or less (an MSI landing while the
    # poller runs is counted and folded into the iteration it is already
    # in). A wake neither explains is a timer, and none is tolerated: the
    # netdev runs with `ipv6=off`, so no RA reaches the guest and no SLAAC
    # address (nor its DAD timer, folded into `tcp::next_deadline`) is formed
    # in the window. Positive anchors first — IRQ mode's own NIC line and the task's
    # start — because a boot with NO NIC also reads 0 (the no-NIC mode has
    # no timer either) and must not pass this row.
    #
    # Canary (`netpoll-idle-timer-canary`): the IRQ mode keeps the poll
    # mode's period, the leftover re-arm this row is for; the row must read
    # hundreds of unexplained iterations and fail. Measured (load
    # 20-24): the row 4 iterations, 2 MSI wakes, 2 kicks, 0 on a timer; the
    # canary 14 790 iterations, 14 788 on a timer. Compile-error bucket: a
    # build failure is its own FAIL.
    netpoll_irq_idle_row() { # netpoll_irq_idle_row <features> <pass|canary>
        local feats="$1" want="$2" label="riscv64: net-poll idle (irq)"
        [ "$want" = canary ] && label="riscv64: net-poll idle canary"
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        if ! command -v riscv64-elf-gdb >/dev/null 2>&1; then
            bad; echo "      riscv64-elf-gdb not installed — the row cannot read NET_POLL_ITERS back"; return
        fi
        kbuild "$feats" || return
        local addr msi kick port="${NETPOLL_GDB_PORT:-1234}"
        netpoll_sym() { nm "$KERNEL" 2>/dev/null | grep "net_poll$1" | sed -n '1{s/ .*//p;}' | sed 's/^0*//'; }
        addr=$(netpoll_sym 14NET_POLL_ITERS); msi=$(netpoll_sym 13NET_MSI_WAKES); kick=$(netpoll_sym 15NET_TIMER_KICKS)
        if [ -z "$addr" ] || [ -z "$msi" ] || [ -z "$kick" ]; then
            bad; echo "      NET_POLL_ITERS / NET_MSI_WAKES / NET_TIMER_KICKS not all found in $KERNEL"; return
        fi
        local log="$CI_LOG_DIR/netpoll-irq-idle-$want.log"
        rm -f "$log"
        "$QEMU_RV" --no-zkr -machine virt,aia=aplic-imsic -nographic -bios default -kernel "$KERNEL" \
            -smp 1 -m 128M -gdb "tcp::${port}" \
            -device virtio-net-pci,netdev=n0,disable-legacy=on -netdev user,id=n0,ipv6=off >"$log" 2>&1 </dev/null &
        local qpid=$! i=0
        while [ "$i" -lt 120 ]; do
            grep -aqF "[NET-POLL] Phase U1: dedicated network polling task started" "$log" 2>/dev/null && break
            kill -0 "$qpid" 2>/dev/null || break
            i=$((i + 1)); sleep 0.5
        done
        if ! grep -aqF "[NET-POLL] Phase U1: dedicated network polling task started" "$log" 2>/dev/null; then
            kill "$qpid" 2>/dev/null; wait "$qpid" 2>/dev/null
            bad; echo "      net-poll never started within 60 s — log kept: $log"; return
        fi
        if ! grep -aq "\[NET\] virtio-net-pci .* mode=irq msix=y" "$log" 2>/dev/null \
           || grep -aqF "[NET-POLL] no NIC ready" "$log" 2>/dev/null; then
            kill "$qpid" 2>/dev/null; wait "$qpid" 2>/dev/null
            bad; echo "      the NIC is not in IRQ mode, so 0 iterations would prove nothing:"
            grep -a "\[NET\] virtio-net\|\[NET\] VirtIO\|NET-POLL\]" "$log" | tr -d '\r' | sed 's/^/        /'
            echo "      log kept: $log"; return
        fi
        sleep 2
        # One attach, the three counters: prints `iters msi_stamped
        # msi_dispatched kicks` (gdb's hex), or nothing when a read failed.
        read_counts() {
            riscv64-elf-gdb -q -batch -ex "target remote localhost:${port}" \
                -ex "x/1xg 0x${addr}" -ex "x/2xw 0x${msi}" -ex "x/1xw 0x${kick}" -ex "detach" 2>/dev/null \
                | tr '\t' ' ' | awk -v a="0x${addr}:" -v m="0x${msi}:" -v k="0x${kick}:" '
                    $1 == a { i = $2 } $1 == m { s = $2; d = $3 } $1 == k { c = $2 }
                    END { if (i != "" && s != "" && d != "" && c != "") print i, s, d, c }'
        }
        local c0 c1
        c0=$(read_counts)
        if [ -z "$c0" ]; then
            kill "$qpid" 2>/dev/null; wait "$qpid" 2>/dev/null
            bad; echo "      first GDB read of the net-poll counters came back empty — log kept: $log"; return
        fi
        sleep 30
        if ! kill -0 "$qpid" 2>/dev/null; then
            bad; echo "      qemu exited mid-window — log kept: $log"; return
        fi
        c1=$(read_counts)
        kill "$qpid" 2>/dev/null; wait "$qpid" 2>/dev/null
        if [ -z "$c1" ]; then
            bad; echo "      second GDB read of the net-poll counters came back empty — log kept: $log"; return
        fi
        local i0 s0 d0 k0 i1 s1 d1 k1
        read -r i0 s0 d0 k0 <<<"$c0"
        read -r i1 s1 d1 k1 <<<"$c1"
        # The task has run its first iteration (the counter is live).
        if [ $(( i0 )) -lt 1 ]; then
            bad; echo "      NET_POLL_ITERS read $(( i0 )) at the window start: the counter never moved — log kept: $log"; return
        fi
        local iters=$(( i1 - i0 )) msis=$(( s1 - s0 + d1 - d0 )) kicks=$(( k1 - k0 ))
        local timer=$(( iters - msis - kicks ))
        local line="net-poll in 30 s idle: $iters iteration(s), $msis RX MSI wake(s), $kicks kick(s): $timer on a timer"
        if [ "$want" = pass ] && [ "$timer" -le 0 ]; then
            ok; echo "      $line"; rm -f "$log"
        elif [ "$want" = canary ] && [ "$timer" -gt 0 ]; then
            ok; echo "      $line"; rm -f "$log"
        elif [ "$want" = pass ]; then
            bad; echo "      $line, expected 0:"
            echo "      the poller is waking on a timer in IRQ mode — log kept: $log"
        else
            bad; echo "      $line: the canary's poll-period timer did not show — log kept: $log"
        fi
    }
    par -s "riscv64: net-poll idle (irq)" netpoll_irq_idle_row qemu,pci pass   # gdb port, wall clock
    par -s "riscv64: net-poll idle canary" netpoll_irq_idle_row qemu,pci,netpoll-idle-timer-canary canary
} # gate rows

# gate-slot: pci_net_dhcp_row_riscv64 10
gate_rows_pci_net_dhcp_row_riscv64() {
    pci_net_dhcp_row_riscv64() {
        local label="network: DHCP lease (pci)"
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        kbuild "qemu,pci,dhcp-smoke" || return
        local log="$CI_LOG_DIR/pci-net-dhcp-riscv64.log"
        pci_net_dhcp_boot_riscv64 "$log"
        if grep -aqE "EXCEPTION\]|panic" "$log" 2>/dev/null; then
            bad; echo "      fault on the AIA machine — log kept: $log"; return
        fi
        # tx=0 or 1 before DHCP: with VIRTIO_F_EVENT_IDX QEMU signals the first used
        # entry of a queue unconditionally (signalled_used_valid), so the TX self-check's
        # first completion interrupts once; TX completions stay off after that.
        if grep -aqE "NET\] virtio-net-pci [0-9a-f:.]+ mode=irq msix=y " "$log" \
            && grep -aqF "[PCI] host bridge: ECAM 0x30000000 (dtb), mem32 0x40000000+0x40000000 (dtb)" "$log" \
            && grep -aqE "NET\] msix counts \(before dhcp\): config=0 rx=[01] tx=[01]([^0-9]|$)" "$log" \
            && grep -aqF "[DHCPSMOKE] PASS" "$log" \
            && grep -aqE "PCI\] [1-9][0-9]* function\(s\) master the bus with no IOMMU to confine them: recorded" "$log" \
            && grep -aqE "NET\] msix counts \(after dhcp\): config=[0-9]+ rx=([2-9]|[1-9][0-9]+)" "$log"; then
            ok; rm -f "$log"
        else
            bad; echo "      expected mode=irq msix=y, DTB-sourced host bridge, rx<=1 before (the Router Advertisement), DHCPSMOKE PASS, the NIC recorded as an unconfined master, rx>1 after — log kept: $log"
        fi
    }
    par "network: DHCP lease (pci)" pci_net_dhcp_row_riscv64
    pci_net_dhcp_canary_riscv64() {
        local label="network: pci dhcp canary"
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        kbuild "qemu,pci,dhcp-smoke,azos_pci/msix-enable-canary" || return
        local log="$CI_LOG_DIR/pci-net-dhcp-canary-riscv64.log"
        pci_net_dhcp_boot_riscv64 "$log"
        # Bites only when the PCI IRQ path ran (`mode=irq msix=n` is printed
        # by nothing else) AND the lease failed with the RX count still 0.
        if grep -aqE "EXCEPTION\]|panic" "$log" 2>/dev/null; then
            bad; echo "      fault on the AIA machine — log kept: $log"
        elif grep -aqE "NET\] virtio-net-pci [0-9a-f:.]+ mode=irq msix=n " "$log" \
            && grep -aqF "[DHCPSMOKE] FAIL" "$log" \
            && grep -aqF "NET] msix counts (after dhcp): config=0 rx=0 tx=0" "$log"; then
            ok; rm -f "$log"
        else
            bad; echo "      canary did not bite: expected mode=irq msix=n, DHCPSMOKE FAIL, rx=0 — log kept: $log"
        fi
    }
    par "network: pci dhcp canary" pci_net_dhcp_canary_riscv64
} # gate rows

# gate-slot: pci_net_rx_wake_riscv64 10
gate_rows_pci_net_rx_wake_riscv64() {
    # The runtime half, after the scheduler starts: a host datagram through a
    # UDP hostfwd reaches the NIC, and the ISR of its RX MSI must take
    # net-poll out of its timer sleep (`dispatched=[1-9]`). A missing wake
    # prints its own line ("no ISR wake dispatched"), so it reads red rather
    # than timing out.
    pci_net_rx_wake_riscv64() {
        local label="pci: rx msi wakes net-poll"
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        local port=47123
        if lsof -iUDP:"$port" >/dev/null 2>&1; then
            bad; echo "      host UDP port $port is in use; row not run"; return
        fi
        kbuild "qemu,pci" || return
        local log="$CI_LOG_DIR/pci-net-rxwake-riscv64.log"
        rm -f "$log"
        "$QEMU_RV" -machine virt,aia=aplic-imsic -nographic -bios default -kernel "$KERNEL" \
            -netdev user,id=net0,hostfwd=udp:127.0.0.1:"$port"-:7777 \
            -device virtio-net-pci,netdev=net0,disable-legacy=on \
            </dev/null >"$log" 2>&1 &
        local qpid=$! i=0
        while [ "$i" -lt 60 ]; do
            grep -aqF "NET-POLL] Phase U1" "$log" 2>/dev/null && break
            grep -aqE "EXCEPTION\]|panic" "$log" 2>/dev/null && break
            kill -0 "$qpid" 2>/dev/null || break
            i=$((i + 1)); sleep 1
        done
        sleep 3
        local n
        for n in 1 2 3; do printf 'rxwake-%s' "$n" | nc -u -w1 127.0.0.1 "$port" 2>/dev/null; done
        i=0
        while [ "$i" -lt 20 ]; do
            grep -aqE "NET-POLL\] RX MSI (woke|taken)" "$log" 2>/dev/null && break
            i=$((i + 1)); sleep 1
        done
        kill "$qpid" 2>/dev/null; wait "$qpid" 2>/dev/null
        if grep -aqE "EXCEPTION\]|panic" "$log" 2>/dev/null; then
            bad; echo "      fault on the AIA machine — log kept: $log"
        elif grep -aqE "NET-POLL\] RX MSI woke this task: rx [0-9]+ -> [0-9]+, dispatched=[1-9]" "$log"; then
            ok; rm -f "$log"
        else
            bad; echo "      no RX MSI wake of net-poll — log kept: $log"
            grep -a "NET-POLL\]" "$log" | tr -d '\r' | sed 's|^|        |'
        fi
        kbuild "qemu"
    }
    par -s "pci: rx msi wakes net-poll" pci_net_rx_wake_riscv64   # UDP host port 47123


    # riscv64 half of `behavior_arp_sleep_row` (defined with the aarch64 rows).
    par -s "network: behavior ARP sleeps" behavior_arp_sleep_row rv
} # gate rows

# gate-slot: net_lane_row 10
gate_rows_net_lane_row() {
    # The NIC queue pair's lanes (Kconfig NET_*, crates/drivers/net/src/net_queue.rs):
    # the vsbench lanes that reach a driver, `nic-egress` and the two TCP bulk lanes
    # (`udp-roundtrip` is loopback), measured in the pass that has a NIC and booted
    # under -icount (where ns/op is an instruction count), may not cost more than the
    # baseline in tools/bench/net_lane_baseline.tsv (`tools/bench/net_lane_gate.py`);
    # the Linux column prints beside them. A lane with no baseline is red: record it
    # (`net_lane_gate.py record`) from a run of the tree that is the reference. riscv64 runs the net and
    # tcp sections, and the nicq pass, through vsbench_compare.sh, aarch64 through vsbench_aarch64.sh;
    # x86_64's microvm line has no NIC, so it has no row (the x86 PC phase). The
    # canary row boots the NIC pass with `canary=net-no-end-ring` (a batch's end
    # rings no doorbell, so the TCP bulk lanes' ACKs and segments wait for the
    # bound or the next pass) and a lane check must then fail. `net-kick-per-frame` is not used here: the
    # doorbell is host time under -icount, and `nic-egress` rings once per frame
    # either way.
    net_lane_row() { # net_lane_row <rv|arm> <pass|canary>
        local isa="$1" want="$2" work="$AZOS_OUT/build/net-lane-$1-$2" rc=0 label="net queue: vsbench lanes ($1)"
        [ "$want" = canary ] && label="net queue: lane gate canary ($1)"
        printf "  %-26s" "$label..."
        rm -rf "$work"
        local app=""; [ "$want" = canary ] && app="canary=net-no-end-ring"
        if [ "$isa" = rv ]; then
            KCONFIG_CONFIG="$ROBOT_PRIMARY_CONFIG" QEMU="$QEMU" WAIT_SECS=90 VSBENCH_LANES=net,tcp,nicq VSBENCH_WORK="$work" \
                VSBENCH_TCP_AZOS_APPEND="$app" bash "${REPO_ROOT}/tools/bench/vsbench_compare.sh" >"$work.out" 2>&1 \
                || rc=1
            python3 -I "${REPO_ROOT}/tools/bench/net_lane_gate.py" check rv "$work"/*.log >>"$work.out" 2>&1 || rc=$((rc | 2))
        else
            QEMU="$QEMU" WAIT_SECS=90 VSBENCH_LANES=net,tcp,nicq VSBENCH_AARCH64_WORK="$work" VSBENCH_TCP_AZOS_APPEND="$app" \
                bash "${REPO_ROOT}/tools/bench/vsbench_aarch64.sh" >"$work.out" 2>&1 \
                || rc=1
            python3 -I "${REPO_ROOT}/tools/bench/net_lane_gate.py" check arm "$work/aarch64.log" "$work/azos-aarch64-product-tcp.log" "$work/azos-aarch64-product-nicq.log" >>"$work.out" 2>&1 || rc=$((rc | 2))
        fi
        if [ "$want" = pass ] && [ "$rc" -eq 0 ]; then
            ok; grep -a 'net_lane_gate:' "$work.out" | sed 's/^/      /'
        elif [ "$want" = canary ] && [ "$rc" -eq 2 ] && grep -aqE 'net_lane_gate: .* (tcp-bulk-tx|tcp-bulk-rx): .*over by' "$work.out"; then
            ok
        else
            bad; grep -a 'net_lane_gate:\|^vsbench' "$work.out" | sed -n '1,8p' | sed 's/^/      /'; echo "      logs in $work"
        fi
    }
    par -s "net queue: vsbench lanes (rv)" net_lane_row rv pass
    par -s "net queue: vsbench lanes (arm)" net_lane_row arm pass
    par -s "net queue: lane gate canary (rv)" net_lane_row rv canary
    par -s "net queue: lane gate canary (arm)" net_lane_row arm canary

    # Besides the round trip, the script requires both ends to report
    # `opts wscale=1/1 sack=1 ts=1 ecn=1`: this is the only boot where both SYNs come
    # from this stack, since slirp parses nothing but the MSS.
    net_pair_row() {
        printf "  %-26s" "network: two-node TCP..."
        kbuild "qemu,net-smoke"
        if QEMU="$QEMU" WAIT_SECS=90 bash "${REPO_ROOT}/tools/gate/net_pair_smoke.sh" >/dev/null 2>&1; then
            ok
        else
            bad; echo "      re-run 'make qemu-net-pair' to see the logs"
        fi
    }
    par -s -n 2 "network: two-node TCP" net_pair_row   # two QEMUs on one link

    # ── FIX1: a loopback delivery survives a preemption inside it ──
    #
    # The product column's `udp-roundtrip` (vsbench, -icount) lost a reply:
    # the loopback recursion guard in `ip::send_flags` was ONE global flag,
    # held across `handle` with preemption on (syscalls run with interrupts
    # enabled). A wake-up that preempted the vsbench client between
    # delivering its datagram and dropping the flag made the echo's reply
    # send return -1, and the client waited out its poll budget. The flag is
    # per hart now and the delivery runs with preemption off
    # (`ip::loopback_deliver`). `loopback-preempt-probe` asks for a
    # reschedule inside that window on EVERY delivery, as a tick landing there
    # would; the row boots the product kernel (`qemu`, full daemon set, and
    # `vsbench-row`: the udp peer is a fork child) with
    # the vsbench volume, `net` lanes only, `-smp 1 -icount`, and needs the
    # udp-roundtrip number. Canary: `loopback-guard-canary` puts the old
    # global flag back without the guard, and the lane must report the lost
    # round trip (only the failure prints `udp-rt: ...`). Compile-error
    # bucket: a build failure is its own FAIL. Both rv rows hung
    # in boot — the probe's reschedule inside the boot network self-test
    # (Kconfig BOOT_SELFTESTS, which the gate turns on) switched away from
    # `kernel_main`, so `arch_enter_scheduler` never set `sie.STIE`; the
    # deferred-preemption callback now waits for the scheduler's gate
    # (`boot::sched::preempt_deferred`). A red row says when the
    # "Starting scheduler" line is missing.
    loopback_preempt_row() { # loopback_preempt_row <rv|arm> <features> <pass|canary>
        local isa="$1" feats="$2" want="$3"
        local label="net: loopback preempted ($isa)"
        [ "$want" = canary ] && label="net: loopback canary ($isa)"
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        local log="$CI_LOG_DIR/loopback-$want-$isa.log" kimg="$CI_LOG_DIR/kernel-loopback-$want-$isa"
        local disk="$CI_LOG_DIR/loopback-$want-$isa.img" src
        rm -f "$log" "$kimg" "$disk" "$disk.lanes"
        make_disk $AZOS_OUT/build/disk-vsbench.img $AZOS_OUT/build/disk-aarch64-vsbench.img || { bad; return; }
        if [ "$isa" = rv ]; then
            kbuild "$feats" || { bad; echo "      riscv64 --features $feats did not build"; return; }
            cp "$KERNEL" "$kimg"; src="$AZOS_OUT/build/disk-vsbench.img"
        else
            a64_kbuild "$feats" || { bad; echo "      aarch64 --features $feats did not build"; return; }
            cp "$A64_IMG" "$kimg"; src="$AZOS_OUT/build/disk-aarch64-vsbench.img"
        fi
        row_disk "$src" "$disk" && printf 'net\n' >"$disk.lanes" \
            && mcopy -o -i "$disk" "$disk.lanes" ::VSBLANES.TXT \
            || { bad; echo "      could not prepare $disk"; return; }
        par_ready
        qemu_wait
        if [ "$isa" = rv ]; then
            "$QEMU_RV" -machine virt -nographic -bios default -smp 1 -icount shift=0,sleep=off \
                -kernel "$kimg" -global virtio-mmio.force-legacy=false \
                -drive "file=$disk,if=none,format=raw,id=hd0" \
                -device virtio-blk-device,drive=hd0 </dev/null >"$log" 2>&1 &
        else
            "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 1 \
                -icount shift=0,sleep=off -nographic \
                -kernel "$kimg" -global virtio-mmio.force-legacy=false \
                -drive "file=$disk,if=none,format=raw,id=hd0" \
                -device virtio-blk-device,drive=hd0 </dev/null >"$log" 2>&1 &
        fi
        local pid=$! i=0
        while [ "$i" -lt 360 ]; do
            grep -aq '\[VSBENCH\] side=azos done' "$log" 2>/dev/null && break
            grep -aqE '\[FATAL\]|KERNEL PANIC|AARCH64-TRAP\] unhandled' "$log" 2>/dev/null && break
            kill -0 "$pid" 2>/dev/null || break
            i=$((i + 1)); sleep 0.5
        done
        sleep 1
        kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
        rm -f "$kimg" "$disk" "$disk.lanes"
        tr -d '\r' <"$log" >"$log.t" && mv "$log.t" "$log"
        local measured=0 lost=0
        grep -aqE '^\[VSBENCH\] azos udp-roundtrip = [0-9]+ ns/op' "$log" && measured=1
        grep -aqE '^\[VSBENCH\] udp-rt: (a round trip never came back|the peer never answered)' "$log" && lost=1
        if [ "$want" = pass ] && [ "$measured" = 1 ] && [ "$lost" = 0 ]; then
            ok; grep -a 'udp-roundtrip =' "$log" | sed 's/^/      /'; rm -f "$log"; return
        fi
        if [ "$want" = canary ] && [ "$lost" = 1 ] && [ "$measured" = 0 ]; then
            ok; rm -f "$log"; return
        fi
        bad; grep -aE 'udp|VSBENCH\] side|PANIC|FATAL' "$log" | sed -n '1,6p' | sed 's/^/      /'
        grep -aqF '[SCHED] Starting scheduler' "$log" \
            || echo "      no \"[SCHED] Starting scheduler\": kernel_main was switched away from before its end"
        echo "      log kept: $log"
    }
    par -s "net: loopback preempted (rv)" loopback_preempt_row rv qemu,loopback-preempt-probe,vsbench-row pass
    par -s "net: loopback preempted (arm)" loopback_preempt_row arm qemu,loopback-preempt-probe,vsbench-row pass
    par -s "net: loopback canary (rv)" loopback_preempt_row rv qemu,loopback-preempt-probe,vsbench-row,loopback-guard-canary canary
    par -s "net: loopback canary (arm)" loopback_preempt_row arm qemu,loopback-preempt-probe,vsbench-row,loopback-guard-canary canary
} # gate rows

# gate-slot: iommu_net_row_riscv64 32
gate_rows_iommu_boot_row_riscv64() {
    # One NIC on a kernel that fails closed (`iommu_boot_verdict`); `master`
    # as on aarch64 (`iommu_boot_row_aarch64`).
    iommu_boot_row_riscv64() { # iommu_boot_row_riscv64 <label> <PASS|CANARY> [master]
        local label="$1" expect="$2" mode="${3:-}" feats="qemu,pci,dhcp-smoke" cfg
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        [ "$expect" = CANARY ] && [ -z "$mode" ] && feats="$feats,azos_iommu/translate-starts-open-canary"
        cfg="$(gate_config_plus rv iommu-boot-riscv64 CONFIG_DEVICE_FAIL_CLOSED=y)" \
            || { bad; echo "      no riscv64 Kconfig with DEVICE_FAIL_CLOSED=y (row not run)"; return; }
        local -x KCONFIG_CONFIG="$cfg"
        kbuild "$feats" || { bad; echo "      $feats riscv64 kernel ($cfg) did NOT build (row not run)"; return; }
        local log="$CI_LOG_DIR/iommu-boot-riscv64-$expect$mode.log" bdf
        local -a armed=(); [ -n "$mode" ] && [ "$expect" = CANARY ] && armed=(-append canary=iommu-fail-open)
        pci_net_dhcp_boot_riscv64 "$log" "" -device riscv-iommu-pci ${armed[@]+"${armed[@]}"}
        if [ -z "$mode" ]; then iommu_boot_verdict "$log" riscv-iommu "$expect" "EXCEPTION\]|panic"; return; fi
        bdf="$(grep -aE 'IOMMU\] [0-9a-f:.]+ virtio-net-pci: domain ready' "$log" | sed -n 's/.*IOMMU\] \([0-9a-f:.]*\) .*/\1/p' | sed -n 1p)"
        master_verdict "$log" "$bdf" "held by the IOMMU" "$expect" "EXCEPTION\]|panic"
    }
    par "iommu: riscv-iommu blocks the NIC from boot" iommu_boot_row_riscv64 "iommu: riscv-iommu blocks the NIC from boot" PASS
} # gate rows

# gate-slot: iommu_net_row_aarch64 32
gate_rows_iommu_boot_row_aarch64() {
    # One NIC on a kernel that fails closed (`iommu_boot_verdict`). `master`:
    # the same kernel's bus-master gate on the NIC, which the MSI-X boot
    # self-test left mastering (`master_verdict`; the canary is
    # `canary=iommu-fail-open`).
    iommu_boot_row_aarch64() { # iommu_boot_row_aarch64 <label> <PASS|CANARY> [master]
        local label="$1" expect="$2" mode="${3:-}" feats="qemu,pci,dhcp-smoke" cfg
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        [ "$expect" = CANARY ] && [ -z "$mode" ] && feats="$feats,azos_iommu/translate-starts-open-canary"
        cfg="$(gate_config_plus a64 iommu-boot-aarch64 CONFIG_DEVICE_FAIL_CLOSED=y)" \
            || { bad; echo "      no aarch64 Kconfig with DEVICE_FAIL_CLOSED=y (row not run)"; return; }
        local AARCH64_CONFIG="$cfg"
        a64_kbuild "$feats" || { bad; echo "      $feats aarch64 kernel ($cfg) did NOT build (row not run)"; return; }
        a64_kernel_check || return
        local log="$CI_LOG_DIR/iommu-boot-aarch64-$expect$mode.log" BOOT_CANARY="" bdf
        [ -n "$mode" ] && [ "$expect" = CANARY ] && BOOT_CANARY=iommu-fail-open
        pci_net_dhcp_boot_aarch64 "$log" iommu=smmuv3
        if [ -z "$mode" ]; then iommu_boot_verdict "$log" smmuv3 "$expect" "AARCH64-TRAP\] unhandled"; return; fi
        bdf="$(grep -aE 'IOMMU\] [0-9a-f:.]+ virtio-net-pci: domain ready' "$log" | sed -n 's/.*IOMMU\] \([0-9a-f:.]*\) .*/\1/p' | sed -n 1p)"
        master_verdict "$log" "$bdf" "held by the IOMMU" "$expect" "AARCH64-TRAP\] unhandled"
    }
    par "aarch64 iommu: smmuv3 blocks the NIC from boot" iommu_boot_row_aarch64 "aarch64 iommu: smmuv3 blocks the NIC from boot" PASS
} # gate rows

# gate-slot: x86_blk_idle_row 52
gate_rows_x86_64_iommu_amd_vi_blocks_the_nic_from_boot() {
    par "x86_64 iommu: amd-vi blocks the NIC from boot" x86_iommu_row "x86_64 iommu: amd-vi blocks the NIC from boot" \
        amd-iommu,dma-remap=on amd-vi PASS boot
} # gate rows

# gate-slot: iommu_net_row_riscv64 34
gate_rows_iommu_groups_row_riscv64() {
    # Two functions of one slot, no ACS: the boot puts them in one isolation group (`note_groups`).
    iommu_groups_row_riscv64() { # iommu_groups_row_riscv64 <label>
        printf "  %-26s" "${1}..."
        kbuild "qemu,pci,dhcp-smoke" || return
        local log="$ROW_DIR/iommu-groups-riscv64.log"
        pci_net_dhcp_boot_riscv64 "$log" "" -device riscv-iommu-pci \
            -device virtio-rng-pci,multifunction=on,addr=0x6.0 -device virtio-rng-pci,addr=0x6.1
        iommu_groups_verdict "$log" "EXCEPTION\]|panic"
    }
    par "iommu: functions of one slot share a group (riscv64)" iommu_groups_row_riscv64 "iommu: functions of one slot share a group (riscv64)"
} # gate rows

# gate-slot: iommu_net_row_aarch64 34
gate_rows_iommu_groups_row_aarch64() {
    iommu_groups_row_aarch64() { # iommu_groups_row_aarch64 <label>
        printf "  %-26s" "${1}..."
        a64_kbuild "qemu,pci,dhcp-smoke" || return
        a64_kernel_check || return
        local log="$ROW_DIR/iommu-groups-aarch64.log" GROUP_FUNCS=1
        pci_net_dhcp_boot_aarch64 "$log" iommu=smmuv3
        iommu_groups_verdict "$log" "AARCH64-TRAP\] unhandled"
    }
    par "aarch64 iommu: functions of one slot share a group" iommu_groups_row_aarch64 "aarch64 iommu: functions of one slot share a group"
} # gate rows

# gate-slot: network_dhcp_lease 20
gate_rows_tcp_table_ram() {
    # tcp_table_ram_row <rv|arm>: two boot sizes whose square-root curve stays below the RAM-share cap and MAX (riscv64
    # 64 and 512 MiB, 4 per root; aarch64 512 and 2048 MiB, 2 per root), then the smaller size with the table's
    # allocation refused (`canary=tcp-table-alloc-fail`), on one kernel.
    tcp_table_ram_row() {
        local isa="$1" label="kernel: TCP table sized from RAM" defc="$GATE_DEFC_RV" per=4 small=64 large=512
        [ "$isa" = arm ] && { label="$label (arm)"; defc="$GATE_DEFC_A64"; per=2; small=512; large=2048; }
        printf "  %-26s" "${label}..."
        mkdir -p "$ROW_DIR"
        local cfg="$ROW_DIR/tcp-table-$isa.config" kimg="$ROW_DIR/tcp-table-$isa.kernel"
        local ram log pid i marker mode
        { cat "$REPO_ROOT/config/defconfigs/${defc}.config"; printf '%s\n' \
            CONFIG_TCP_SIZING=y CONFIG_TCP_SIZING_PER_ISQRT=$per CONFIG_TCP_SIZING_RAM_SHARE=8 \
            CONFIG_TCP_MAX_CONNS=128 CONFIG_MAX_SOCKETS=132 CONFIG_TCP_BUF_SIZE=16384 \
            CONFIG_CANARY_RUNTIME=y; } >"$cfg"
        KCONFIG_CONFIG="$cfg" python3 -m olddefconfig >/dev/null 2>&1 || { bad; return; }
        grep -qx "CONFIG_TCP_SIZING_PER_ISQRT=$per" "$cfg" || { bad; echo "      $cfg did not keep TCP_SIZING_PER_ISQRT=$per"; return; }
        if [ "$isa" = arm ]; then
            AARCH64_CONFIG="$cfg" a64_kbuild "qemu" || { bad; echo "      aarch64 kernel ($cfg) did not build"; return; }
            cp "$A64_IMG" "$kimg" || { bad; return; }
        else
            KCONFIG_CONFIG="$cfg" kbuild "qemu" || return
            cp "$KERNEL" "$kimg" || { bad; return; }
        fi
        par_ready
        for mode in "$small" "$large" fail; do
            ram="$mode"; local -a extra=()
            marker='[MM] TCP table:'
            if [ "$mode" = fail ]; then
                ram="$small"; extra=(-append canary=tcp-table-alloc-fail)
                marker='[MM] FAILED: no memory for the TCP connection table'
            fi
            log="$ROW_DIR/tcp-table-$isa-$mode.log"
            if [ "$isa" = arm ]; then
                "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -nographic -kernel "$kimg" -m "$ram" \
                    -smp 2 ${extra[@]+"${extra[@]}"} </dev/null >"$log" 2>&1 &
            else
                "$QEMU_RV" -machine virt -nographic -bios default -kernel "$kimg" -m "$ram" \
                    -smp 2 ${extra[@]+"${extra[@]}"} </dev/null >"$log" 2>&1 &
            fi
            pid=$!
            for ((i=0; i<120; i++)); do
                grep -aqF "$marker" "$log" && break
                kill -0 "$pid" 2>/dev/null || break
                sleep 0.5
            done
            if [ "$mode" = fail ]; then sleep 2; fi
            kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
            if ! grep -aqF "$marker" "$log"; then
                bad; echo "      missing '$marker' in $log"; return
            fi
            if [ "$mode" = fail ] && grep -aqE 'TCP table:|Starting scheduler on boot CPU' "$log"; then
                bad; echo "      boot continued after refused TCP allocation: $log"; return
            fi
        done
        if python3 - "$per" "$small" "$large" "$ROW_DIR/tcp-table-$isa-$small.log" "$ROW_DIR/tcp-table-$isa-$large.log" <<'PY'
import math
import re
import sys

per, small, large = map(int, sys.argv[1:4])
counts = []
for path, ram in zip(sys.argv[4:], (small, large)):
    match = re.search(rb'\[MM\] TCP table: (\d+) of (\d+) connections \((\d+) MiB RAM\)', open(path, 'rb').read())
    if match is None:
        sys.exit(f'{path}: missing TCP table dimensions')
    n, maximum, mib = map(int, match.groups())
    if not (ram - 4 <= mib <= ram and maximum == 128 and n == per * math.isqrt(mib) < maximum):
        sys.exit(f'{path}: unexpected table dimensions {n}/{maximum} at {mib} MiB')
    counts.append(n)
if not counts[0] < counts[1] < (large // small) * counts[0]:
    sys.exit(f'not sublinear: {counts}')
PY
        then ok; rm -f "$kimg" "$cfg" "$ROW_DIR"/tcp-table-"$isa"-{"$small","$large",fail}.log
        else bad; echo "      TCP sizing logs kept in $ROW_DIR"; fi
    }
    par "kernel: TCP table sized from RAM" tcp_table_ram_row rv
} # gate rows

# gate-slot: iommu_net_row_aarch64 45
gate_rows_pci_enumeration_time() {
    # The boot says how long bus 0's enumeration took, on a clock that runs at its rate, for the functions it found:
    # one NIC, under ten seconds, and not zero functions.
    pci_time_row() { # pci_time_row <label> <rv|arm>
        local label="$1" isa="$2" log us why=""
        printf "  %-26s" "${label}..."
        mkdir -p "$ROW_DIR"; log="$ROW_DIR/pci-time-$isa.log"
        if [ "$isa" = arm ]; then
            a64_kbuild "qemu,pci,dhcp-smoke" || { bad; echo "      aarch64 kernel (qemu,pci,dhcp-smoke) did not build"; return; }
            a64_kernel_check || return
            pci_net_dhcp_boot_aarch64 "$log"
        else
            kbuild "qemu,pci,dhcp-smoke" || { bad; echo "      riscv64 kernel (qemu,pci,dhcp-smoke) did not build"; return; }
            pci_net_dhcp_boot_riscv64 "$log" ""
        fi
        us="$(sed -n 's/.*\[PCI\] bus 0 enumeration took \([0-9][0-9]*\) us.*/\1/p' "$log" | tr -d '\r' | sed -n 1p)"
        if [ -z "$us" ]; then why="no '[PCI] bus 0 enumeration took N us'"
        elif grep -aqF 'the clock is not calibrated yet' "$log"; then why="measured before the clock ran at its rate"
        elif [ "$us" -ge 10000000 ]; then why="enumeration took $us us"
        elif ! grep -aqE '\[PCI\] bus 0 enumeration: [1-9][0-9]* function\(s\) found' "$log"; then why="no function found"
        fi
        if [ -z "$why" ]; then ok; rm -f "$log"; return; fi
        bad; echo "      $why — log kept: $log"
    }
    par "pci: enumeration time reported (arm)" pci_time_row "pci: enumeration time reported (arm)" arm
} # gate rows

# gate-slot: iommu_net_row_riscv64 45
gate_rows_pci_enumeration_time_rv() {
    par "pci: enumeration time reported (rv)" pci_time_row "pci: enumeration time reported (rv)" rv
} # gate rows

# gate-slot: iommu_net_row_aarch64 40
gate_rows_tcp_table_ram_arm() {
    par "kernel: TCP table sized from RAM (arm)" tcp_table_ram_row arm
} # gate rows

# gate-slot: usb_mount_row 70
gate_rows_release_a_name_looked_up_desktop() {
# A person looks a name up on the desktop preset (tools/gate/preset_release.tsv), on the preset's own
# machine: its NIC is on a `-netdev dgram` link to tools/gate/dns_peer.py, the whole network (the lease,
# the router, the name server), and `host release.test` prints the address the peer gave. No other
# network is there, so the line can only come from the peer's answer. Canary: the peer says the name does
# not exist.
release_dns_row() { # release_dns_row <label> <rv|arm|x86> <PASS|FAIL>
    local label="$1" plog qport pport ppid nx=()
    plog="$ROW_DIR/dns.peer.log"
    if ! python3 tools/gate/dns_peer.py --self-test >"$plog" 2>&1; then
        printf "  %-26s" "${label}..."; bad; echo "      dns_peer.py --self-test failed: $plog"; return
    fi
    read -r qport pport <<<"$(python3 -c 'import socket
s = [socket.socket(socket.AF_INET, socket.SOCK_DGRAM) for _ in range(2)]
for x in s: x.bind(("127.0.0.1", 0))
print(*(x.getsockname()[1] for x in s))')"
    [ "$3" = PASS ] || nx=(--nxdomain)
    python3 tools/gate/dns_peer.py --listen "$pport" --qemu "$qport" --name release.test --address 192.0.2.7 \
        ${nx[@]+"${nx[@]}"} >"$plog" 2>&1 &
    ppid=$!
    USH_PRESET=desktop USH_FORBID="$RECOVERY_PROMPT_RE|PAGE FAULT|Killing user task" \
        USH_NIC="-netdev dgram,id=net0,local.type=inet,local.host=127.0.0.1,local.port=$qport,remote.type=inet,remote.host=127.0.0.1,remote.port=$pport -device virtio-net-device,netdev=net0" \
        ushell_row "$label" "$2" - "$3" "#wait \[DHCP\] Configuration complete
host release.test" 300 "[DHCP] Configuration complete" "re:^release\.test has address 192\.0\.2\.7"
    kill "$ppid" 2>/dev/null; wait "$ppid" 2>/dev/null
    rm -f "$plog"
}
par -s "release: a name looked up (desktop x86_64)" release_dns_row "release: a name looked up (desktop x86_64)" x86 PASS
par -s "release: a name looked up (desktop x86_64) canary" release_dns_row "release: a name looked up (desktop x86_64) canary" x86 FAIL
par -s "release: a name looked up (desktop aarch64)" release_dns_row "release: a name looked up (desktop aarch64)" arm PASS
par -s "release: a name looked up (desktop aarch64) canary" release_dns_row "release: a name looked up (desktop aarch64) canary" arm FAIL
} # gate rows
