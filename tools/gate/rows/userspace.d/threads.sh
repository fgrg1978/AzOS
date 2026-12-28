# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# gate-slot: tcp_accept_ring_row 40
gate_rows_sysabi_canary_callee_saved_bit_lost_rv() {
par_row sysabi_canary_row "sysabi: canary, callee-saved bit lost (rv)"  rv
par_row sysabi_canary_row "sysabi: canary, callee-saved bit lost (arm)" arm

# ── threads: native thread groups (THREADS) ──────────────────────
#
# abitest's `check_threads` prints seventeen `threads:` checks: two threads
# and the main thread contend on a futex lock over shared memory (the plain
# count exact), joins through the cleared clear-tid word, the futex answers
# (EAGAIN, ETIMEDOUT, a wake that wakes a parked waiter), a thread uses the
# creator's file handle and the creator the thread's (one capability table,
# one descriptor table), getpid is the process's, the kernel's task list
# shows the thread, a thread refused by a full capability table ends alone, and
# `exit` from one thread ends every thread. Canaries: `threads-private-table-canary` (a thread gets
# its own table: the handle checks fail), `futex-wake-noop-canary` (a wake
# wakes nobody: the wake check fails), `threads-no-cleartid-canary` (the word
# is never cleared: the joins fail). `threads-late-start-canary` starts every
# thread 100 ms late, as a loaded host does, and the row must stay green: no
# thread check may use a sleep as proof that a thread reached its wait. The
# wake check did (`sleep(50)`, then one wake) and failed 4 boots in 30 of the
# `vdso-write-window` row under gate load; with the old check this canary
# failed it 2/2.
#
# The thread storm (abitest's `check_thread_storm`, before these checks):
# child processes whose spinning threads their exit must
# stop, threads that exit at once, and children whose thread faults while
# they exit, 200 rounds. Before the fixes it faulted the kernel in about a
# second, 10/10 loaded boots on each ISA. `exit-stale-hart-canary` (the exit
# path's stale hart id) and `reap-window-canary` (a Zombie's stack freed
# before its hart left it) must fault or wedge the kernel (`kbroken`).
# (`cow-spurious-canary`, a COW fault on an entry another thread just broke
# kills the thread, needs a COW copy of a process: only a hosted fork makes
# one, and no gate row takes it over yet.)
threads_row() { # <label> <isa: rv|arm> <features> <ok|privtable|futexnoop|noclear|kbroken>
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
    local pid=$! i=0 fault='panic|\[FATAL\]|AARCH64-TRAP\] unhandled' last="threads: exit ends every thread"
    while [ "$i" -lt 240 ]; do
        grep -aqF "$last" "$log" 2>/dev/null && break
        grep -aqiE "$fault" "$log" 2>/dev/null && break
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 1
    done
    kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    rm -f "$kcopy" "$dcopy"
    # A kernel canary must break the kernel inside the cap: fault
    # it, or wedge it short of the thread checks (the aarch64 stale-hart
    # canary strands exits instead of faulting).
    if [ "$want" = kbroken ]; then
        if grep -aqiE "$fault" "$log" 2>/dev/null || ! grep -aqF "$last" "$log" 2>/dev/null; then
            # What broke it: the first fault line, or the wedge.
            ok; { grep -aiE -m1 -A3 "$fault" "$log" | grep -a '[^[:space:]]' | sed -n '1,4p'; grep -aqiE "$fault" "$log" || echo "wedged short of '$last'"; } | tr -d '\r' | cut -c1-160 | sed 's|^|      |'
            rm -f "$log"; return
        fi
        bad; echo "      the canary ($feats) left the kernel working"
        echo "      log kept: $log"; return
    fi
    if grep -aqiE "$fault" "$log" 2>/dev/null; then
        bad; echo "      the kernel faulted:"
        grep -aiE -m3 "$fault" "$log" | tr -d '\r' | sed 's|^|        |'
        echo "      log kept: $log"; return
    fi
    if ! grep -aqF "$last" "$log"; then
        bad; echo "      abitest never finished its thread checks"
        echo "      log kept: $log"; return
    fi
    local oks fails need
    oks="$(grep -a "\[ABITEST\]   ok   threads: " "$log" | wc -l | tr -d ' ')"
    fails="$(grep -a "\[ABITEST\]  FAIL  thread" "$log" | tr -d '\r')"
    case "$want" in
    ok)
        if [ "$oks" = 17 ] && [ -z "$fails" ]; then ok; rm -f "$log"; return; fi
        bad; echo "      want 17 ok and no FAIL threads lines; read $oks ok:" ;;
    privtable|futexnoop|noclear)
        case "$want" in
        privtable) need="the thread read through the creator's handle" ;;
        futexnoop) need="futex_wake wakes the waiting thread" ;;
        noclear)   need="both joined through their cleared word" ;;
        esac
        if printf '%s\n' "$fails" | qgrep -qF "$need"; then
            ok; rm -f "$log"; return
        fi
        bad; echo "      the canary ($want) still passed '$need'; read $oks ok:" ;;
    esac
    [ -n "$fails" ] && printf '%s\n' "$fails" | sed -n '1,6s|^|        |p'
    echo "      log kept: $log"
}
par_row threads_row "threads: native groups"                 rv  qemu ok
par_row threads_row "aarch64 threads: native groups"         arm qemu ok
par_row threads_row "threads: private table canary"          rv  qemu,threads-private-table-canary privtable
par_row threads_row "aarch64 threads: private table canary"  arm qemu,threads-private-table-canary privtable
par_row threads_row "threads: futex wake canary"             rv  qemu,futex-wake-noop-canary futexnoop
par_row threads_row "aarch64 threads: futex wake canary"     arm qemu,futex-wake-noop-canary futexnoop
par_row threads_row "threads: clear-tid canary"              rv  qemu,threads-no-cleartid-canary noclear
par_row threads_row "aarch64 threads: clear-tid canary"      arm qemu,threads-no-cleartid-canary noclear
par_row threads_row "threads: late start"                    rv  qemu,threads-late-start-canary ok
par_row threads_row "aarch64 threads: late start"            arm qemu,threads-late-start-canary ok
par_row threads_row "threads: stale exit hart canary"        rv  qemu,exit-stale-hart-canary kbroken
par_row threads_row "aarch64 threads: stale exit hart"       arm qemu,exit-stale-hart-canary kbroken
par_row threads_row "threads: reap window canary"            rv  qemu,reap-window-canary kbroken
par_row threads_row "aarch64 threads: reap window canary"    arm qemu,reap-window-canary kbroken

# ── what a thread creates (4a) ─────────────────────────────────────
#
# These rows count the port lifetime, four thread handle checks, two initial
# thread pointers, the thread pointer op, and the argument of a new thread. Canaries:
# `thread-objects-canary` (the port is booked to the thread), riscv64 only,
# `thread-tls-zero-canary` (tls = 0 keeps the creator's `tp`, the old riscv64
# rule; aarch64 and x86_64 always gave 0) and, aarch64 only,
# `thread-regs-canary` (a new thread starts with zeroed registers: its
# argument reads 0).
thread_objects_row() { # <label> <isa: rv|arm> <features> <ok|objects|regs|tls|bytid|closed|boot> [kernel command line]
    local label="$1" isa="$2" feats="$3" want="$4" app="${5:-}"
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
            -global virtio-mmio.force-legacy=false ${app:+-append "$app"} \
            -drive file="$dcopy",if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
    else
        if ! a64_kbuild "$feats"; then bad; echo "      aarch64 kernel ($feats) did not build"; return; fi
        cp "$A64_IMG" "$kcopy"; row_disk $AZOS_OUT/build/disk-aarch64-abitest.img "$dcopy" || { bad; echo "      disk image build failed: make $AZOS_OUT/build/disk-aarch64-abitest.img"; return; }
        par_ready
        "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 2 -nographic \
            -kernel "$kcopy" -global virtio-mmio.force-legacy=false ${app:+-append "$app"} \
            -drive file="$dcopy",if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
    fi
    local pid=$! i=0 fault='panic|\[FATAL\]|AARCH64-TRAP\] unhandled' last="args: a new thread receives its argument"
    while [ "$i" -lt 240 ]; do
        grep -aqF "$last" "$log" 2>/dev/null && break
        grep -aqiE "$fault" "$log" 2>/dev/null && break
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 1
    done
    kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    rm -f "$kcopy" "$dcopy"
    local count fails need
    count="$(thread_object_verdict "$log" "$isa")"
    fails="$(grep -aE '\[ABITEST\]  FAIL  (proc objects|thread handle|tls|args): ' "$log" | tr -d '\r')"
    case "$want" in
    # The boot alone: the caller reads the log (`native_pi_row`).
    boot) return ;;
    ok)
        if grep -aqiE "$fault" "$log" 2>/dev/null; then
            bad; echo "      the kernel faulted:"
            grep -aiE -m3 "$fault" "$log" | tr -d '\r' | sed 's|^|        |'
        elif [ -z "$count" ] && [ -z "$fails" ]; then
            ok; rm -f "$log"; return
        else
            bad; echo "      ${count:-a thread object check failed}"
        fi ;;
    objects|regs|tls|bytid|closed)
        case "$want" in
        objects) need="proc objects: a port a thread made outlives the thread" ;;
        regs)    need="args: a new thread receives its argument" ;;
        tls)     need="tls: a thread made with tls = 0 starts with 0" ;;
        bytid)   need="thread handle: the process id is no thread handle" ;;
        closed)  need="thread handle: a closed handle is refused" ;;
        esac
        if printf '%s\n' "$fails" | qgrep -qF "$need"; then
            ok; rm -f "$log"; return
        fi
        bad; echo "      the canary ($feats) still passed '$need' ${count}" ;;
    esac
    [ -n "$fails" ] && printf '%s\n' "$fails" | sed -n '1,6s|^|        |p'
    echo "      log kept: $log"
}
} # gate rows

# gate-slot: tcp_accept_ring_row 70
gate_rows_thread_objects_canary() {
par_row thread_objects_row "thread objects canary"               rv  qemu,thread-objects-canary objects
par_row thread_objects_row "aarch64 thread objects canary"       arm qemu,thread-objects-canary objects
par_row thread_objects_row "aarch64 thread args: regs canary"    arm qemu,thread-regs-canary regs
par_row thread_objects_row "threads: tls zero canary"            rv  qemu,thread-tls-zero-canary tls
} # gate rows
