# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# gate-slot: exit_storm_row 10
gate_rows_exit_storm_row() {
# ── exit: the parent's wait returns after the child's teardown, BOTH ISAs ───
#
# EXIT2. `task_exit_with_code` publishes the exit notice AFTER the
# exit hook and the address-space teardown (Linux's `exit_mm` before
# `exit_notify`), so a parent that reaps and forks again never races a
# half-torn-down child. abitest's `check_exit_storm` starts 64 children one at
# a time (`SYS_SPAWN_EX`), reaps each with `waitpid` (sleeping between looks),
# and prints the free pages missing after it and the kernel's exit-path counters
# (`metrics/exits` of the admin introspection region) around the storm on one line:
#
#   exit storm: spawns=64 reaped=64 exit_teardowns=+N reuse=0 early=0 short=0
#
# Every number is read back: N >= 64 (each child freed its own address space
# on its exit path), `reuse` 0 (no slot claim found a previous tenant's
# address space: the fallback), `early` 0 (no notice published while
# its task still held its address space), `short` 0 (no free page missing after
# the storm).
#
# Canaries, run by hand on both ISAs: `note_exit` moved back
# above the exit hook -> `early=64`; an early
# `return` in `release_address_space_at_exit` -> `exit_teardowns=+0 reuse=64`.
exit_storm_row() { # <label> <isa: rv|arm>
    local label="$1" isa="$2"
    printf "  %-26s" "${label}..."
    mkdir -p "$CI_LOG_DIR"
    local slug log kcopy dcopy
    slug="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-' | sed 's/--*/-/g; s/^-//; s/-$//')"
    log="$CI_LOG_DIR/${slug}.log"; kcopy="$CI_LOG_DIR/${slug}-kernel"; dcopy="$CI_LOG_DIR/${slug}-disk.img"
    rm -f "$log" "$kcopy" "$dcopy"
    if [ "$isa" = rv ]; then
        if ! kbuild "qemu"; then bad; echo "      riscv64 kernel (qemu) did not build"; return; fi
        cp "$KERNEL" "$kcopy"; row_disk $AZOS_OUT/build/disk-abitest.img "$dcopy"
        par_ready
        "$QEMU_RV" -machine virt -nographic -bios default -kernel "$kcopy" -smp 4 \
            -global virtio-mmio.force-legacy=false \
            -drive file="$dcopy",if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
    else
        if ! a64_kbuild "qemu"; then bad; echo "      aarch64 kernel (qemu) did not build"; return; fi
        cp "$A64_IMG" "$kcopy"; row_disk $AZOS_OUT/build/disk-aarch64-abitest.img "$dcopy" || { bad; echo "      disk image build failed: make $AZOS_OUT/build/disk-aarch64-abitest.img"; return; }
        par_ready
        "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 2 -nographic \
            -kernel "$kcopy" -global virtio-mmio.force-legacy=false \
            -drive file="$dcopy",if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
    fi
    local pid=$! i=0
    while [ "$i" -lt 180 ]; do
        grep -aqF "[ABITEST] exit storm: spawns=" "$log" 2>/dev/null && break
        grep -aqiE "panic|\[FATAL\]|AARCH64-TRAP\] unhandled" "$log" 2>/dev/null && break
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 1
    done
    kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    rm -f "$kcopy" "$dcopy"
    if grep -aqiE "panic|\[FATAL\]|AARCH64-TRAP\] unhandled" "$log" 2>/dev/null; then
        bad; echo "      the kernel faulted:"
        grep -aiE -m3 "panic|\[FATAL\]|AARCH64-TRAP" "$log" | tr -d '\r' | sed 's|^|        |'
        echo "      log kept: $log"; return
    fi
    if grep -aq "\[MM\] page-table root" "$log" 2>/dev/null; then
        bad; echo "      a teardown found its root still live:"
        grep -a -m3 "\[MM\] page-table root" "$log" | tr -d '\r' | sed 's|^|        |'
        echo "      log kept: $log"; return
    fi
    local line
    line="$(grep -a "\[ABITEST\] exit storm: spawns=" "$log" | tr -d '\r' | sed -n '1p')"
    if [ -z "$line" ]; then
        bad; echo "      abitest never printed its exit-storm line"
        echo "      log kept: $log"; return
    fi
    num() { printf '%s\n' "$line" | sed -n "s/.* $1=+\{0,1\}\([0-9][0-9]*\).*/\1/p"; }
    local spawns reaped exits reuse early short
    spawns="$(num spawns)"; reaped="$(num reaped)"; exits="$(num exit_teardowns)"
    reuse="$(num reuse)"; early="$(num early)"; short="$(num short)"
    if [ "${spawns:-x}" = 64 ] && [ "${reaped:-x}" = 64 ] && [ "${exits:-0}" -ge 64 ] 2>/dev/null \
        && [ "${reuse:-x}" = 0 ] && [ "${early:-x}" = 0 ] && [ "${short:-x}" = 0 ]; then
        ok; rm -f "$log"; return
    fi
    bad; echo "      want spawns=64 reaped=64 exit_teardowns>=+64 reuse=0 early=0 short=0, read:"
    echo "        $line"
    echo "      log kept: $log"
}
par "exit: notice after teardown" exit_storm_row "exit: notice after teardown" rv
par "aarch64 exit notice order" exit_storm_row "aarch64 exit notice order"  arm

# An unreaped child's exit notice is kept until its parent
# reaps it or exits, as Linux keeps a zombie. The notice table has one entry
# per task slot and a child with a parent is created only while the queued
# notices leave a slot for it (`exit_note::admits`), so no notice is dropped:
# a parent that never waits gets its next child refused. abitest's
# `check_unreaped_children_are_kept` starts children that exit at once, reaps
# none until a spawn is refused, then reaps each by name:
#
#   zombies: spawned=N refused=yes reaped=N drops=0 refusals=+K
#
# Read back: refused, reaped = spawned > 0, drops (`metrics/exits/notice_drops`) 0,
# refusals (`metrics/exits/notice_refusals`) >= 1. Canary, by hand on both ISAs
# `exit_note::admits` answering true -> refused=no, spawned=512,
# reaped < 512, drops > 0.
zombie_row() { # <label> <isa: rv|arm>
    local label="$1" isa="$2"
    printf "  %-26s" "${label}..."
    mkdir -p "$CI_LOG_DIR"
    local slug log kcopy dcopy
    slug="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-' | sed 's/--*/-/g; s/^-//; s/-$//')"
    log="$CI_LOG_DIR/${slug}.log"; kcopy="$CI_LOG_DIR/${slug}-kernel"; dcopy="$CI_LOG_DIR/${slug}-disk.img"
    rm -f "$log" "$kcopy" "$dcopy"
    if [ "$isa" = rv ]; then
        if ! kbuild "qemu"; then bad; echo "      riscv64 kernel (qemu) did not build"; return; fi
        cp "$KERNEL" "$kcopy"; row_disk $AZOS_OUT/build/disk-abitest.img "$dcopy"
        par_ready
        "$QEMU_RV" -machine virt -nographic -bios default -kernel "$kcopy" -smp 4 \
            -global virtio-mmio.force-legacy=false \
            -drive file="$dcopy",if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
    else
        if ! a64_kbuild "qemu"; then bad; echo "      aarch64 kernel (qemu) did not build"; return; fi
        cp "$A64_IMG" "$kcopy"; row_disk $AZOS_OUT/build/disk-aarch64-abitest.img "$dcopy" || { bad; echo "      disk image build failed: make $AZOS_OUT/build/disk-aarch64-abitest.img"; return; }
        par_ready
        "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 2 -nographic \
            -kernel "$kcopy" -global virtio-mmio.force-legacy=false \
            -drive file="$dcopy",if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
    fi
    local pid=$! i=0
    while [ "$i" -lt 240 ]; do
        grep -aqF "[ABITEST] zombies: spawned=" "$log" 2>/dev/null && break
        grep -aqiE "panic|\[FATAL\]|AARCH64-TRAP\] unhandled" "$log" 2>/dev/null && break
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 1
    done
    kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    rm -f "$kcopy" "$dcopy"
    if grep -aqiE "panic|\[FATAL\]|AARCH64-TRAP\] unhandled" "$log" 2>/dev/null; then
        bad; echo "      the kernel faulted:"
        grep -aiE -m3 "panic|\[FATAL\]|AARCH64-TRAP" "$log" | tr -d '\r' | sed 's|^|        |'
        echo "      log kept: $log"; return
    fi
    local line
    line="$(grep -a "\[ABITEST\] zombies: spawned=" "$log" | tr -d '\r' | sed -n '1p')"
    if [ -z "$line" ]; then
        bad; echo "      abitest never printed its zombies line"
        echo "      log kept: $log"; return
    fi
    znum() { printf '%s\n' "$line" | sed -n "s/.* $1=+\{0,1\}\([0-9][0-9]*\).*/\1/p"; }
    local spawned reaped drops refusals
    spawned="$(znum spawned)"; reaped="$(znum reaped)"; drops="$(znum drops)"; refusals="$(znum refusals)"
    if printf '%s\n' "$line" | qgrep -qF " refused=yes " \
        && [ "${spawned:-0}" -ge 1 ] 2>/dev/null && [ "${reaped:-x}" = "$spawned" ] \
        && [ "${drops:-x}" = 0 ] && [ "${refusals:-0}" -ge 1 ] 2>/dev/null; then
        ok; rm -f "$log"; return
    fi
    bad; echo "      want refused=yes reaped=spawned>0 drops=0 refusals>=+1, read:"
    echo "        $line"
    echo "      log kept: $log"
}
par_row zombie_row "exit: unreaped notices kept" rv
par_row zombie_row "aarch64 unreaped notices"    arm

# ── plan item 7: a killed client reaches its exit path, BOTH ISAs ───────────
#
# Every per-client release (ports, shm, fast-IPC slots, sockets, fds)
# runs from the exit hook, so a forced kill that leaves its target blocked
# releases nothing. ipctest's phase K starts children that block where nothing
# will wake them (a futex wait with no deadline, a port wait, an idle
# fast-IPC accept, a 30 s sleep), force-stops each (reason TEST), and reads
# the status it is reaped with within 3 s:
#
#   [IPCTEST] killed waits: notify=402653191 port=402653191 accept=402653191 sleep=402653191
#
# (402653191 is the exit note `Stopped { forced: true, reason: TEST }`.)
# -1 is a child the kill never ended. The row reads the line, not the run's
# verdict: phase A after it has a stall detector of its own (`userspace: IPC`).
#
# Canaries, run by hand (plan item 7 report; on riscv64 the unfixed kernel
# read -1 for all four, the same children run from abitest):
# `--features qemu,kill-wake-timer-only-canary` -> port=-1 accept=-1 (rv);
# `kill-reblock-canary` -> all four -1 (rv, arm).
dead_client_row() { # <label> <isa: rv|arm>
    local label="$1" isa="$2"
    printf "  %-26s" "${label}..."
    mkdir -p "$CI_LOG_DIR"
    local slug log kcopy dcopy
    slug="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-' | sed 's/--*/-/g; s/^-//; s/-$//')"
    log="$CI_LOG_DIR/${slug}.log"; kcopy="$CI_LOG_DIR/${slug}-kernel"; dcopy="$CI_LOG_DIR/${slug}-disk.img"
    rm -f "$log" "$kcopy" "$dcopy"
    if [ "$isa" = rv ]; then
        if ! kbuild "qemu"; then bad; echo "      riscv64 kernel (qemu) did not build"; return; fi
        cp "$KERNEL" "$kcopy"; row_disk $AZOS_OUT/build/disk-ipctest.img "$dcopy"
        par_ready
        "$QEMU_RV" -machine virt -nographic -bios default -kernel "$kcopy" -smp 4 \
            -global virtio-mmio.force-legacy=false \
            -drive file="$dcopy",if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
    else
        if ! a64_kbuild "qemu"; then bad; echo "      aarch64 kernel (qemu) did not build"; return; fi
        cp "$A64_IMG" "$kcopy"; row_disk $AZOS_OUT/build/disk-aarch64-ipctest.img "$dcopy" || { bad; echo "      disk image build failed: make $AZOS_OUT/build/disk-aarch64-ipctest.img"; return; }
        par_ready
        "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 2 -nographic \
            -kernel "$kcopy" -global virtio-mmio.force-legacy=false \
            -drive file="$dcopy",if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
    fi
    local pid=$! i=0
    while [ "$i" -lt 240 ]; do
        grep -aqF "[IPCTEST] killed waits: notify=" "$log" 2>/dev/null && break
        grep -aqiE "panic|\[FATAL\]|AARCH64-TRAP\] unhandled" "$log" 2>/dev/null && break
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 1
    done
    kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    rm -f "$kcopy" "$dcopy"
    if grep -aqiE "panic|\[FATAL\]|AARCH64-TRAP\] unhandled" "$log" 2>/dev/null; then
        bad; echo "      the kernel faulted:"
        grep -aiE -m3 "panic|\[FATAL\]|AARCH64-TRAP" "$log" | tr -d '\r' | sed 's|^|        |'
        echo "      log kept: $log"; return
    fi
    local line
    line="$(grep -a "\[IPCTEST\] killed waits: notify=" "$log" | tr -d '\r' | sed -n '1p')"
    if [ -z "$line" ]; then
        bad; echo "      ipctest never printed its killed-waits line"
        echo "      log kept: $log"; return
    fi
    num() { printf '%s\n' "$line" | sed -n "s/.* $1=\(-\{0,1\}[0-9][0-9]*\).*/\1/p"; }
    local w=402653191
    if [ "$(num notify)" = $w ] && [ "$(num port)" = $w ] && [ "$(num accept)" = $w ] \
        && [ "$(num sleep)" = $w ]; then
        ok; rm -f "$log"; return
    fi
    bad; echo "      want notify=$w port=$w accept=$w sleep=$w, read:"
    echo "        $line"
    echo "      log kept: $log"
}
par "kill: dead client released" dead_client_row "kill: dead client released" rv
par "aarch64 dead client"        dead_client_row "aarch64 dead client"        arm
} # gate rows

# gate-slot: orphan_row 10
gate_rows_orphan_row() {
# ── Orphans: re-parented to a subreaper or init, BOTH ISAs ────────
#
# When a user task exits, its children go to the nearest live ancestor marked
# a child subreaper (Linux `PR_SET_CHILD_SUBREAPER`: a native program has no such
# mark, `lxhello` checks it), else to init (the autorun image's task), with the
# notices of its children that exited unreaped. abitest's `check_orphans` (abitest is this image's
# init): a child starts a grandchild and exits; the grandchild sees the
# kernel's task list name init as its parent, init lists and reaps it with
# its code. Read back: the `init=` line with children=1 and an orphan TID, the
# `ok   orphans:` names equal to the `orphans:` check names of its source (as a
# multiset) and no `FAIL   orphans:` line. The canary row boots
# `orphan-reparent-canary` (the purge without the re-link) and must see the
# adoption check fail.
orphan_row() { # <label> <isa: rv|arm> <features> <adopted|canary>
    local label="$1" isa="$2" feats="$3" want="$4"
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
            -global virtio-mmio.force-legacy=false -device virtio-rng-device \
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
    while [ "$i" -lt 240 ]; do
        grep -aqF "[ABITEST] orphans: done" "$log" 2>/dev/null && break
        grep -aqiE "$fault" "$log" 2>/dev/null && break
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 1
    done
    kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    rm -f "$kcopy" "$dcopy"
    if grep -aqiE "$fault" "$log" 2>/dev/null; then
        bad; echo "      the kernel faulted:"
        grep -aiE -m3 "$fault" "$log" | tr -d '\r' | sed 's|^|        |'
        echo "      log kept: $log"; return
    fi
    local line fails names names_rc
    line="$(grep -a "\[ABITEST\] orphans: init=" "$log" | tr -d '\r' | sed -n '1p')"
    if [ -z "$line" ] || ! grep -aqF "[ABITEST] orphans: done" "$log"; then
        bad; echo "      abitest never finished its orphan check"
        echo "      log kept: $log"; return
    fi
    fails="$(grep -a "\[ABITEST\]  FAIL  orphans: " "$log" | tr -d '\r')"
    if [ "$want" = adopted ]; then
        names="$(python3 "$REPO_ROOT/tools/gate/abitest_names.py" "$REPO_ROOT/userspace/tests/abitest/src/process.rs" 'orphans: ' "$log" 9 2>&1)"
        names_rc=$?
        if printf '%s\n' "$line" | qgrep -qE " children=1 orphan=[1-9][0-9]*$" \
            && [ "$names_rc" = 0 ] && [ -z "$fails" ]; then
            ok; rm -f "$log"; return
        fi
        bad; echo "      want children=1, an orphan TID, one ok line per orphans: check and no FAIL orphan lines; read:"
        [ -n "$names" ] && printf '%s\n' "$names" | sed -n '1,8s|^|        |p'
    else
        if printf '%s\n' "$fails" | qgrep -qF "shows the orphan as init's child"; then
            ok; rm -f "$log"; return
        fi
        bad; echo "      the canary (re-parenting compiled out) still adopted the orphans; read:"
    fi
    echo "        $line"
    [ -n "$fails" ] && printf '%s\n' "$fails" | sed -n '1,6s|^|        |p'
    echo "      log kept: $log"
}
} # gate rows

# gate-slot: orphan_row 50
gate_rows_exit_orphans_adopted() {
par_row orphan_row "exit: orphans adopted"           rv  qemu adopted
par_row orphan_row "aarch64 orphans adopted"         arm qemu adopted
par_row orphan_row "exit: orphans canary"            rv  qemu,orphan-reparent-canary canary
par_row orphan_row "aarch64 orphans canary"          arm qemu,orphan-reparent-canary canary
# The adopter late: `orphan-late-adopter-canary` returns
# the reap of the exiting child 1.5 s late. The orphan waits for the
# adopter's byte on a pipe, not a second of sleep, so the row stays green;
# with the old sleep the init adoption fails every boot.
par_row orphan_row "exit: orphans late adopter"      rv  qemu,orphan-late-adopter-canary adopted
par_row orphan_row "aarch64 orphans late adopter"    arm qemu,orphan-late-adopter-canary adopted
} # gate rows
