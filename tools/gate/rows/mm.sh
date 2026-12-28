# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# gate-slot: pt_writes_lint 10
gate_rows_pt_writes_lint() {
# Page-table write lint (tools/lint/pt_writes_lint.py): a stage-1 word is written
# only through the mm funnel (pt_set, pt_store, pt_cas), so a monitor that
# protects the kernel half's tables has one place to take over. Also its
# canaries (`--self-test`).
if ci_row_begin "pt writes lint"; then
printf "  %-26s" "pt writes lint..."
if ptw_out="$(python3 "${REPO_ROOT}/tools/lint/pt_writes_lint.py" --self-test 2>&1)" \
   && ptw_out="$(python3 "${REPO_ROOT}/tools/lint/pt_writes_lint.py" 2>&1)"; then
    ok
else
    bad; printf '%s\n' "$ptw_out" | sed 's/^/      /'
fi
fi; ci_row_end
} # gate rows

# gate-slot: fork_refusal_probe_row 10
gate_rows_fork_refusal_probe_row() {
# ── fork refusals name themselves, on BOTH ISAs ────────────────────────────
#
# `sys_fork_impl` refuses from SIX distinct sites and every one of them
# returned a bare `-1`. That ambiguity cost a week: an
# aarch64 `fork+exit` `rc=-1` was mis-filed as a known gap because a `-1` in a
# log cannot say WHICH site fired (30 runs across 5 committed trees later
# produced no failure at all — it had been a measurement artefact).
#
# Each site now bumps its own counter and prints `[FORK] refusal site first
# hit: <name>` once, on the 0→1 transition, unconditionally and on both ISAs.
# **A counter no row observes is indistinguishable from one that is not
# wired**, and a FEATURE no scenario runs is the `rvv` trap all over again, so
# these two rows make site 1 fire and read the result back.
#
# The probe (`kernel/src/smokes/mod.rs`, `--features fork-refusal-probe`) calls fork
# from kernel context just before the scheduler starts, where
# `current_user_pt()` is 0 — site 1's exact test. It allocates nothing and
# cannot reach the five later sites; see the probe's own comment.
#
# Hand-rolled, not `qemu_run`: `-1` here is the PROPERTY, and `qemu_run`'s
# failure set is not the right judge of a boot whose point is a refusal.
#
# Helpers: `kbuild` / `a64_kbuild`, `ok`, `bad`, `$QEMU`, `$KERNEL`,
# `$A64_IMG`, `$CI_LOG_DIR`.
fork_refusal_probe_row() { # <label> <isa: rv|arm>
    local label="$1" isa="$2"
    printf "  %-26s" "${label}..."
    local log="$CI_LOG_DIR/$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-').log"
    mkdir -p "$CI_LOG_DIR"; rm -f "$log"
    local img_copy=""
    if [ "$isa" = "rv" ]; then
        if ! kbuild "qemu,fork-refusal-probe"; then
            bad; echo "      riscv64 kernel (qemu,fork-refusal-probe) did not build"; return
        fi
        par_ready
        "$QEMU_RV" -machine virt -nographic -bios default -kernel "$KERNEL" -smp 4 \
            >"$log" 2>&1 &
    else
        if ! a64_kbuild "qemu,fork-refusal-probe"; then
            bad; echo "      aarch64 kernel (qemu,fork-refusal-probe) did not build"; return
        fi
        img_copy="$CI_LOG_DIR/kernel-fork-probe.img"
        cp "$A64_IMG" "$img_copy"
        par_ready
        "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 2 -nographic \
            -kernel "$img_copy" >"$log" 2>&1 &
    fi
    local pid=$! i=0
    while [ "$i" -lt 60 ]; do
        grep -aqF "[FORK] refusal probe: rc=" "$log" 2>/dev/null && break
        grep -aqF "AARCH64-TRAP] unhandled" "$log" 2>/dev/null && break
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 0.5
    done
    kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null

    # 1. The probe ran at all.
    if ! grep -aqF "[FORK] refusal probe: calling fork from kernel context" "$log" 2>/dev/null; then
        bad; echo "      the probe never ran — the feature did not reach the boot:"
        grep -a "FORK" "$log" | tr -d '\r' | sed -n '1,4p' | sed 's|^|        |'
        echo "      log kept: $log"; return
    fi
    # 2. The diagnostic NAMED the site. This is the whole point of the change:
    #    before it, this boot would have produced a bare -1 and nothing else.
    #    The literal is the SITE NAME as `fork_refusal_site_name` prints it
    #    (`kernel-task`), not the enum variant — hand-running this row is what
    #    caught the difference before the gate did.
    if ! grep -aqF "[FORK] refusal site first hit: kernel-task" "$log" 2>/dev/null; then
        bad; echo "      fork refused but the diagnostic did not name the site:"
        grep -a "FORK" "$log" | tr -d '\r' | sed -n '1,6p' | sed 's|^|        |'
        echo "      log kept: $log"; return
    fi
    # 3. Read the RETURN VALUE back, not just the line. A probe that printed
    #    its banner and then returned 0 would satisfy 1 and 2 on a kernel that
    #    had stopped refusing.
    local rc
    rc="$(grep -a "\[FORK\] refusal probe: rc=" "$log" | tr -d '\r' \
          | sed -n '1s/.*rc=\(-\{0,1\}[0-9][0-9]*\).*/\1/p')"
    if [ "${rc:-unset}" != "-1" ]; then
        bad; echo "      fork from kernel context returned '${rc:-<no rc line>}', not -1"
        grep -a "FORK" "$log" | tr -d '\r' | sed -n '1,4p' | sed 's|^|        |'
        echo "      log kept: $log"; return
    fi
    ok; rm -f "$log"; [ -n "$img_copy" ] && rm -f "$img_copy"
    return 0
}
par "fork refusal names its site" fork_refusal_probe_row "fork refusal names its site" rv
par "aarch64 fork refusal site" fork_refusal_probe_row "aarch64 fork refusal site"  arm
} # gate rows

# gate-slot: fork_stale_canary_row 10
gate_rows_fork_stale_canary_row() {
# ── fork: a parent's runtime handles are stale in its child, BOTH ISAs ──────
#
# A fork child (`SYS_FOREIGN_FORK`, `crates/core/syscall/src/foreign_fork.rs`)
# inherits its parent's descriptors and is seeded from its own row; every
# other parent handle (a port, an unmapped region, an io_ring) is installed as
# a placeholder while the table is built and removed at the end, so it is
# stale in the child. abichild's `foreign-fork` mode copies itself and tries
# its parent's port and region in the copy, which must get `-ECAPSTALE` from
# each (the pass half is the abitest rows). Canary
# `native-fork-copy-canary` keeps the placeholders, as the reverted
# earlier copy kept the parent's table: the copy resolves them, and
# this row requires abitest's own failure lines for it. (The hosted runtime's
# lxhello cannot see this: its parent holds only its row and descriptors, so
# no placeholder is left to keep.)
fork_stale_canary_row() { # <label> <isa: rv|arm>
    local label="$1" isa="$2"
    printf "  %-26s" "${label}..."
    mkdir -p "$CI_LOG_DIR"
    local slug log kcopy dcopy
    slug="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-' | sed 's/--*/-/g; s/^-//; s/-$//')"
    log="$CI_LOG_DIR/${slug}.log"; kcopy="$CI_LOG_DIR/${slug}-kernel"; dcopy="$CI_LOG_DIR/${slug}-disk.img"
    rm -f "$log" "$kcopy" "$dcopy"
    if [ "$isa" = rv ]; then
        if ! kbuild "qemu,native-fork-copy-canary"; then bad; echo "      riscv64 kernel (native-fork-copy-canary) did not build"; return; fi
        cp "$KERNEL" "$kcopy"; row_disk $AZOS_OUT/build/disk-abitest.img "$dcopy" || { bad; echo "      the riscv64 volume did not build"; return; }
        par_ready
        "$QEMU_RV" -machine virt -nographic -bios default -kernel "$kcopy" -smp 4 \
            -global virtio-mmio.force-legacy=false \
            -drive file="$dcopy",if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
    else
        if ! a64_kbuild "qemu,native-fork-copy-canary"; then bad; echo "      aarch64 kernel (native-fork-copy-canary) did not build"; return; fi
        cp "$A64_IMG" "$kcopy"; row_disk $AZOS_OUT/build/disk-aarch64-abitest.img "$dcopy" || { bad; echo "      the aarch64 volume did not build"; return; }
        par_ready
        "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 2 -nographic \
            -kernel "$kcopy" -global virtio-mmio.force-legacy=false \
            -drive file="$dcopy",if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
    fi
    # The row stops at the probe's last line, which comes after the two it reads.
    local pid=$! i=0 port='[ABITEST]  FAIL  fork: a port of the parent is stale in its copy' \
        region='[ABITEST]  FAIL  fork: an unmapped region of the parent is stale in its copy'
    while [ "$i" -lt 300 ]; do
        grep -aqF "fork: the parent's port still answers" "$log" 2>/dev/null && break
        grep -aqE "ABITEST\] [0-9]+ check\(s\) run" "$log" 2>/dev/null && break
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
    if grep -aqF "$port" "$log" 2>/dev/null && grep -aqF "$region" "$log" 2>/dev/null; then
        ok; rm -f "$log"; return
    fi
    bad; echo "      the copy did not resolve both of its parent's handles: the row does not discriminate"
    grep -aF "] " "$log" | grep -aF " fork: " | tr -d '\r' | sed -n '1,3p' | sed 's|^|        |'
    echo "      log kept: $log"
}
par "fork: stale parent handles canary (rv)"  fork_stale_canary_row "fork: stale parent handles canary (rv)"  rv
par "fork: stale parent handles canary (arm)" fork_stale_canary_row "fork: stale parent handles canary (arm)" arm
} # gate rows

# gate-slot: wx_row 10
gate_rows_wx_row() {
# ── W^X: a process's code and read-only data are not writable ────
#
# A fork used to mark every user page copy-on-write, code and read-only data
# included: a child's store to its own code took the COW break and got a
# private WRITABLE copy that kept the execute bit (found by SIGNALS). Only
# writable pages are COW now; code and rodata are shared read-only. abitest's
# `check_code_is_read_only`: a child process's store to its code and to its
# rodata die with `Faulted(Access)` and a `read()` into its code is refused (three `wx:`
# checks). The copy-on-write path itself is the hosted fork's now (the Linux
# personality, `lxhello`), and `cow-ro-canary` (the old marking, and the COW
# break's execute-bit refusal off) is held by the host suite
# (`tests/host/syscall-tests/src/mmap_guards.rs`); this row holds the loader's
# own permissions.
wx_row() { # <label> <isa: rv|arm> <features> <ok>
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
    local pid=$! i=0 fault='panic|\[FATAL\]|AARCH64-TRAP\] unhandled' last="wx: a read() into a process's code is refused"
    while [ "$i" -lt 240 ]; do
        grep -aqF "$last" "$log" 2>/dev/null && break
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
    if ! grep -aqF "$last" "$log"; then
        bad; echo "      abitest never finished its W^X checks"
        echo "      log kept: $log"; return
    fi
    local oks fails need
    oks="$(grep -a "\[ABITEST\]   ok   wx: " "$log" | wc -l | tr -d ' ')"
    fails="$(grep -a "\[ABITEST\]  FAIL  wx: " "$log" | tr -d '\r')"
    case "$want" in
    ok)
        if [ "$oks" = 3 ] && [ -z "$fails" ]; then ok; rm -f "$log"; return; fi
        bad; echo "      want 3 ok and no FAIL wx lines; read $oks ok:" ;;
    esac
    [ -n "$fails" ] && printf '%s\n' "$fails" | sed -n '1,6s|^|        |p'
    echo "      log kept: $log"
}
par_row wx_row "wx: store to code faults"            rv  qemu ok
par_row wx_row "aarch64 wx: store to code faults"    arm qemu ok
} # gate rows

# gate-slot: mprot_row 10
gate_rows_mprot_row() {
# ── mmap: PROT_READ/PROT_WRITE are exact (security) ──────────────
#
# `mmap` mapped every page read-write whatever `prot` said, so a PROT_READ
# mapping took stores. abitest's `check_mmap_prot` (native): a store to a
# PROT_READ page and to a PROT_NONE reservation die with `Faulted(Access)`, a `read()`
# into PROT_READ memory is refused, PROT_READ|PROT_WRITE takes stores (seven
# `mprot:` checks). The Linux side (`mprotect` too) is in the LXHELLO rows.
# Canary `mmap-prot-canary`: read-write mappings and a no-op `mprotect`.
mprot_row() { # <label> <isa: rv|arm> <features> <ok|canary>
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
    local pid=$! i=0 fault='panic|\[FATAL\]|AARCH64-TRAP\] unhandled' last="mprot: a store to PROT_NONE memory faults"
    while [ "$i" -lt 240 ]; do
        grep -aqF "$last" "$log" 2>/dev/null && break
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
    if ! grep -aqF "$last" "$log"; then
        bad; echo "      abitest never finished its mmap prot checks"
        echo "      log kept: $log"; return
    fi
    local oks fails need
    oks="$(grep -a "\[ABITEST\]   ok   mprot: " "$log" | wc -l | tr -d ' ')"
    fails="$(grep -a "\[ABITEST\]  FAIL  mprot: " "$log" | tr -d '\r')"
    case "$want" in
    ok)
        if [ "$oks" = 7 ] && [ -z "$fails" ]; then ok; rm -f "$log"; return; fi
        bad; echo "      want 7 ok and no FAIL mprot lines; read $oks ok:" ;;
    canary)
        if printf '%s\n' "$fails" | qgrep -qF "store to PROT_READ memory faults" \
            && printf '%s\n' "$fails" | qgrep -qF "read() into PROT_READ memory is refused"; then
            ok; rm -f "$log"; return
        fi
        bad; echo "      the canary (read-write mappings) still faulted the store; read $oks ok:" ;;
    esac
    [ -n "$fails" ] && printf '%s\n' "$fails" | sed -n '1,6s|^|        |p'
    echo "      log kept: $log"
}
par_row mprot_row "mmap: PROT_READ is read-only"          rv  qemu ok
par_row mprot_row "aarch64 mmap: PROT_READ read-only"     arm qemu ok
par_row mprot_row "mmap: prot canary"                     rv  qemu,mmap-prot-canary canary
par_row mprot_row "aarch64 mmap: prot canary"             arm qemu,mmap-prot-canary canary
} # gate rows

# gate-slot: riscv64_guard_fault_row 10
gate_rows_riscv64_guard_fault_row() {
# ── riscv64: the guard pages really TRAP, not just read as unmapped ────────
#
# The aarch64 twin of this pair has existed since the parity program; riscv64
# — **the ISA this project measures on** — had no row for its kernel fault
# path at all. `[MM] Null pointer guard active` and
# `[MM] Stack guard pages active` prove a PTE is gone; neither proves an
# access TRAPS there rather than reading stale data through a TLB entry the
# unmap forgot to flush.
#
# Each feature makes early boot touch ONE guard and never return, dying in the
# same `[PAGE FAULT]` / `[FATAL] Kernel page fault` path a real kernel-mode
# overflow or null deref hits (`kernel/src/entry/riscv64/boot_hooks.rs`).
#
# **Hand-rolled, not `qemu_run`:** `qemu_run` fails any log containing
# `panic|[FATAL]` (its own doc), which is correct everywhere else and wrong
# here — the FATAL line IS the property. Same reason the crash-log row is
# hand-rolled.
#
# The ADDRESS is read back off both lines and compared. riscv64 prints the
# faulting address on the `[PAGE FAULT] ... at <stval>` line, NOT on its FATAL
# line (aarch64 is the other way round) — a row that matched only the lines
# would pass if the kernel faulted somewhere else entirely.
#
# Helpers: `kbuild`, `ok`, `bad`, globals `$CI_LOG_DIR`/`$QEMU`/`$KERNEL` —
# all defined near the top of this file, well above this row's call site.
riscv64_guard_fault_row() { # <label> <feature> [<extra-marker>]
    local label="$1" feat="$2" extra="$3"
    printf "  %-26s" "${label}..."
    local log="$CI_LOG_DIR/$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-').log"
    mkdir -p "$CI_LOG_DIR"; rm -f "$log"
    if ! kbuild "qemu,$feat"; then
        bad; echo "      riscv64 kernel (--features qemu,$feat) did not build"; return
    fi
    par_ready
    "$QEMU_RV" -machine virt -nographic -bios default -kernel "$KERNEL" -smp 4 \
        >"$log" 2>&1 &
    local pid=$! i=0
    while [ "$i" -lt 40 ]; do
        grep -aqF "[FATAL] Kernel page fault" "$log" 2>/dev/null && break
        grep -aqF "GUARD PROBE FAILED" "$log" 2>/dev/null && break
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 0.5
    done
    kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null

    # The one negative check, and it keys on a string ONLY the failure path
    # prints: the probe's own "did not fault" line, reached only when the
    # volatile write returned.
    if grep -aqF "GUARD PROBE FAILED" "$log" 2>/dev/null; then
        bad; echo "      the probe wrote to the guard page and it did NOT fault:"
        grep -a "GUARD PROBE" "$log" | tr -d '\r' | sed 's|^|        |'
        echo "      log kept: $log"; return
    fi
    local probe_addr fault_addr
    probe_addr="$(grep -a "\[MM\] GUARD PROBE: writing to" "$log" | tr -d '\r' \
                  | sed -n '1s/.*at \(0x[0-9a-f][0-9a-f]*\).*/\1/p')"
    fault_addr="$(grep -a "\[PAGE FAULT\] CPU .* at " "$log" | tr -d '\r' \
                  | sed -n '1s/.* at \(0x[0-9a-f][0-9a-f]*\).*/\1/p')"
    if [ -z "$probe_addr" ]; then
        bad; echo "      no [MM] GUARD PROBE line — the probe never ran"
        echo "      log kept: $log"; return
    fi
    if [ -z "$fault_addr" ]; then
        bad; echo "      no \"[PAGE FAULT] CPU n — ... at 0x...\" line: the boot did"
        echo "      not die the expected way"
        grep -a "PAGE FAULT\|FATAL" "$log" | tr -d '\r' | sed -n '1,4p' | sed 's|^|        |'
        echo "      log kept: $log"; return
    fi
    if [ "$probe_addr" != "$fault_addr" ]; then
        bad; echo "      probe touched $probe_addr but the fault names $fault_addr"
        echo "      log kept: $log"; return
    fi
    if ! grep -aqF "[FATAL] Kernel page fault" "$log" 2>/dev/null; then
        bad; echo "      the fault was reported but never escalated to FATAL —"
        echo "      a kernel-mode guard hit must not be treated as recoverable"
        echo "      log kept: $log"; return
    fi
    # Optional third assertion: the kernel IDENTIFIED the guard, rather than
    # merely faulting at that address. Only the null guard has such a note
    # (`page_fault_note_guard`), so the stack row passes "" here.
    if [ -n "$extra" ] && ! grep -aqF "$extra" "$log" 2>/dev/null; then
        bad; echo "      the fault did not carry its guard note ($extra):"
        grep -a "PAGE FAULT" -A 3 "$log" | tr -d '\r' | sed -n '1,6p' | sed 's|^|        |'
        echo "      log kept: $log"; return
    fi
    ok; rm -f "$log"
}
par_row riscv64_guard_fault_row "riscv64 guard: stack probe faults" "guard-fault-probe-stack" ""
par_row riscv64_guard_fault_row "riscv64 guard: null probe faults"  "guard-fault-probe-null" \
    "null guard: VA <"
} # gate rows

# gate-slot: aarch64_guard_fault_row 10
gate_rows_aarch64_guard_fault_row() {
aarch64_guard_fault_row() { # aarch64_guard_fault_row <label> <feature>
    local label="$1" feat="$2"
    printf "  %-26s" "${label}..."
    local log="$CI_LOG_DIR/$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-').log"
    mkdir -p "$CI_LOG_DIR"; rm -f "$log"
    if ! a64_kbuild "$feat"; then
        bad; echo "      aarch64 kernel (--features $feat) did not build"; return
    fi
    local img_copy="$CI_LOG_DIR/kernel-$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-').img"
    cp "$A64_IMG" "$img_copy"
    par_ready
    "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 2 -nographic \
        -kernel "$img_copy" >"$log" 2>&1 &
    local pid=$! i=0
    while [ "$i" -lt 20 ]; do
        grep -aqF "[FATAL] aarch64 kernel page fault" "$log" 2>/dev/null && break
        grep -aqF "GUARD PROBE FAILED" "$log" 2>/dev/null && break
        grep -aq "AARCH64-TRAP\] unhandled" "$log" 2>/dev/null && break
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 0.5
    done
    kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    if grep -aqF "GUARD PROBE FAILED" "$log" 2>/dev/null; then
        bad; echo "      the probe wrote to the guard page and it did NOT fault:"
        grep -a "GUARD PROBE" "$log" | tr -d '\r' | sed 's|^|        |'
        echo "      log kept: $log"; return
    fi
    local probe_addr fatal_addr
    probe_addr="$(grep -a "\[MM\] GUARD PROBE: writing to" "$log" | head -1 | sed -E 's/.*at (0x[0-9a-f]+).*/\1/')"
    fatal_addr="$(grep -a "\[FATAL\] aarch64 kernel page fault: write at" "$log" | head -1 | sed -E 's/.*write at (0x[0-9a-f]+).*/\1/')"
    if [ -z "$probe_addr" ]; then
        bad; echo "      no [MM] GUARD PROBE line — the probe never ran"
        echo "      log kept: $log"; return
    fi
    if [ -z "$fatal_addr" ]; then
        bad; echo "      no \"[FATAL] aarch64 kernel page fault: write ...\" line — \
the boot did not die the expected way"
        echo "      log kept: $log"; return
    fi
    if [ "$probe_addr" != "$fatal_addr" ]; then
        bad; echo "      probe touched $probe_addr but the FATAL fault names $fatal_addr"
        echo "      log kept: $log"; return
    fi
    ok; rm -f "$log"
}
par_row aarch64_guard_fault_row "aarch64 guard: stack probe faults" "guard-fault-probe-stack"
par_row aarch64_guard_fault_row "aarch64 guard: null probe faults"  "guard-fault-probe-null"
} # gate rows

# gate-slot: aarch64_granule_row 10
gate_rows_aarch64_granule_row() {
# ── aarch64: the translation granule is a Kconfig choice (PAGESIZE) ──
#
# config/arch/Kconfig.isa AARCH64_PAGE_16K / _64K, expanded from the same
# qemu-aarch64 defconfig the 4 KiB rows use. The features come from
# tools/build/kconfig_to_cargo.py (the row fails if `page-<N>k` is missing from its
# output); the user images, their digest table and the disk come from
# `make AARCH64_PAGE_SIZE=<bytes>`. One boot per granule must show:
#   - `[AARCH64-GRANULE] ok:` — TG0 and TG1 decoded from the LIVE TCR_EL1
#     name the granule the kernel was built for (the canary below is what
#     makes that line worth reading: run by hand, forcing TG0's 4 KiB
#     encoding under page-16k stops the boot at the MMU switch);
#   - the shell prompt;
#   - as many abitest checks as `abitest_verdict` states, none failed;
#   - `map granted N of N pages` with N = 1 MiB / page (64, 16): the budget,
#     converted from 4 KiB topology pages to frames, does not bind real work,
#     and abitest counted in this granule's pages (libsys::page_size);
#   - no page-table root still live at teardown, no unhandled trap.
# The 16 KiB row also proves the two routes agree: `cargo check` with the
# 16 KiB `.config` and NO `page-16k` feature must stop at the kernel's
# `page size mismatch` assertion (anchored on that message, which only the
# mismatch prints).
# With `ipctest` the same kernel runs the IPC program instead: message windows,
# registered buffers and rings at this granule.
ipctest_why() { # ipctest_why <log>: why this log is not a whole ipctest run without a failure
    local n
    if ! grep -aqF "[IPCTEST] all=1600 of 1600 OK" "$1"; then echo "phase A did not complete all 1600 calls"; return; fi
    n="$(grep -acF "[IPCTEST]  FAIL  " "$1")"
    if [ "$n" != 0 ]; then echo "$n check(s) failed: $(grep -aF "[IPCTEST]  FAIL  " "$1" | tr -d '\r' | sed -n 1p)"; return; fi
    grep -aqF "[IPCTEST] ALL PASSED" "$1" || echo "ipctest did not reach its summary"
}
aarch64_granule_row() { # aarch64_granule_row <label> <16|64> <abitest|ipctest>
    local label="$1" g="$2" prog="$3" bytes=$(( $2 * 1024 )) shift_want limit=120
    case "$g" in 16) shift_want=14 ;; 64) shift_want=16 ;; *) return ;; esac
    printf "  %-26s" "${label}..."
    local cfg="$AARCH64_DIR/qemu-aarch64-${g}k.config" log="$ROW_DIR/boot.log" own=""
    # The built-in topology has IPCTEST.ELF's rows and budget only where the program is on. Phase A's 1600 calls take
    # longer than abitest under TCG on a busy host.
    if [ "$prog" = ipctest ]; then
        cfg="$AARCH64_DIR/qemu-aarch64-${g}k-ipctest.config" own="CONFIG_USERSPACE_IPCTEST=y" limit=300
    fi
    local tdir="$AZOS_OUT/target/aarch64-${g}k" out feats
    rm -f "$log"
    cp "${REPO_ROOT}/config/defconfigs/${GATE_DEFC_A64}.config" "$cfg" \
        && printf '%s\n' "CONFIG_AARCH64_PAGE_${g}K=y" "$own" >>"$cfg" \
        && KCONFIG_CONFIG="$cfg" python3 -m olddefconfig >/dev/null 2>&1
    if ! grep -q "^CONFIG_PAGE_SHIFT=${shift_want}$" "$cfg" 2>/dev/null; then
        bad; echo "      $cfg does not carry CONFIG_PAGE_SHIFT=${shift_want}"; return
    fi
    if [ -n "$own" ] && ! grep -qx "$own" "$cfg"; then
        bad; echo "      $cfg does not carry $own"; return
    fi
    feats="$(python3 tools/build/kconfig_to_cargo.py "$cfg" | sed -n 's/.*--features \([^ ]*\).*/\1/p')"
    if ! printf '%s' ",$feats," | qgrep -q ",page-${g}k,"; then
        bad; echo "      tools/build/kconfig_to_cargo.py did not emit page-${g}k for $cfg (got: $feats)"; return
    fi
    if ! try_disk AARCH64_PAGE_SIZE="$bytes" "$AZOS_OUT/build/image_hashes_aarch64_${g}k.rs" \
            "$AZOS_OUT/build/disk-aarch64-${g}k-${prog}.img"; then
        bad; echo "      make AARCH64_PAGE_SIZE=$bytes failed"; return
    fi
    # No image of this granule maps read-only data executable or shares a
    # page between segments mapped differently, at the granule's own page
    # size (`lxhello` linked `--no-rosegment` did both checks' worth).
    if ! out="$(python3 tools/lint/elf_page_perms.py --page "$bytes" "$AZOS_OUT/build/aarch64-${g}k/"*.elf 2>&1)"; then
        bad; echo "      a ${g} KiB user image maps read-only data executable (tools/lint/elf_page_perms.py):"
        printf '%s\n' "$out" | sed -n 1,6p | sed 's|^|        |'; return
    fi
    local kelf="$tdir/aarch64-unknown-none-softfloat/release/kernel"
    rm -f "$kelf"
    if ! out="$(env -u RUSTFLAGS -u CARGO_BUILD_RUSTFLAGS KCONFIG_CONFIG="$cfg" CARGO_TARGET_DIR="$tdir" \
            "$CARGO" build --release --target aarch64-unknown-none-softfloat -p azos_kernel \
            --config 'build.rustflags=["-C","link-arg=-Tarch/aarch64/boot/linker-aarch64.ld"]' 2>&1)" \
       || printf '%s\n' "$out" | grep -E "^(error|warning)" | qgrep -vqE "$A64_KNOWN_NOISE"; then
        bad; printf '%s\n' "$out" | grep -E "^(error|warning)" | grep -vE "$A64_KNOWN_NOISE" | head -5; return
    fi
    local a64_objcopy img="$ROW_DIR/kernel.img" disk="$ROW_DIR/disk.img"
    a64_objcopy="$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin/llvm-objcopy"
    "$a64_objcopy" -O binary "$kelf" "$img" 2>/dev/null || { bad; echo "      objcopy failed"; return; }
    row_disk "$AZOS_OUT/build/disk-aarch64-${g}k-${prog}.img" "$disk" AARCH64_PAGE_SIZE="$bytes" || { bad; return; }
    par_ready
    "$QEMU_A64" --tcg -M virt,gic-version=3 -cpu max,pauth=on -smp 2 -nographic \
        -kernel "$img" -global virtio-mmio.force-legacy=false \
        -drive file="$disk",if=none,format=raw,id=hd0 -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
    local pid=$! i=0
    while [ "$i" -lt "$limit" ]; do
        grep -aqE "(ABI|IPC)TEST\] [0-9]+ check\(s\) run" "$log" 2>/dev/null && break
        grep -aq "AARCH64-TRAP\] unhandled" "$log" 2>/dev/null && break
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 1
    done
    sleep 1
    kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    rm -f "$img" "$disk"
    local pages=$(( 1048576 / bytes )) fails
    if grep -aq "AARCH64-TRAP\] unhandled" "$log"; then
        bad; echo "      the kernel took an exception — log kept: $log"; return
    fi
    if ! grep -aq "\[AARCH64-GRANULE\] ok: TG0=${g} KiB TG1=${g} KiB (built for ${g} KiB)" "$log"; then
        bad; echo "      no '[AARCH64-GRANULE] ok' for ${g} KiB:"
        grep -a "AARCH64-GRANULE" "$log" | tr -d '\r' | sed 's|^|        |'
        echo "      log kept: $log"; return
    fi
    if ! grep -aqE "$RECOVERY_PROMPT_RE" "$log"; then
        bad; echo "      the shell prompt never appeared — log kept: $log"; return
    fi
    if [ "$prog" = ipctest ]; then fails="$(ipctest_why "$log")"; else fails="$(abitest_verdict "$log")"; fi
    if [ -n "$fails" ]; then bad; echo "      $fails"; echo "      log kept: $log"; return; fi
    if grep -aq "\[MM\] page-table root" "$log"; then
        bad; echo "      a teardown found its root still live — log kept: $log"; return
    fi
    if [ "$prog" = ipctest ]; then
        ok; echo "      $(grep -aE "\[IPCTEST\] [0-9]+ check" "$log" | tr -d '\r' | sed -n 1p) at ${g} KiB"
        rm -f "${log:?}"; return
    fi
    if ! grep -aq "\[ABITEST\] map granted ${pages} of ${pages} pages" "$log"; then
        bad; echo "      expected 'map granted ${pages} of ${pages} pages':"
        grep -a "map granted" "$log" | tr -d '\r' | sed 's|^|        |'
        echo "      log kept: $log"; return
    fi
    # `aarch64 elf: .rodata not executable` at this granule: abitest's own
    # check ran and its `.rodata` call died (a skipped check prints no FAIL).
    if ! grep -aqF "[ABITEST]   ok   elfperm: a call into .rodata faults (fault segv)" "$log"; then
        bad; echo "      abitest's elfperm check did not pass at ${g} KiB — log kept: $log"; return
    fi
    if [ "$g" = 16 ]; then
        local mm nofeat
        nofeat="$(printf '%s' "$feats" | tr ',' '\n' | grep -v "^page-" | paste -sd, -)"
        mm="$(env -u RUSTFLAGS -u CARGO_BUILD_RUSTFLAGS KCONFIG_CONFIG="$cfg" CARGO_TARGET_DIR="$AZOS_OUT/target/aarch64-granule-mismatch" \
            "$CI_REAL_CARGO" check --release --target aarch64-unknown-none-softfloat -p azos_kernel \
            --features "$nofeat" 2>&1)"
        if ! printf '%s\n' "$mm" | qgrep -q "page size mismatch"; then
            bad; echo "      a 16 KiB .config built WITHOUT page-16k was not refused (no 'page size mismatch'):"
            printf '%s\n' "$mm" | grep -E "^error" | head -3 | sed 's|^|        |'
            return
        fi
    fi
    ok; echo "      $(grep -a "\[AARCH64-GRANULE\]" "$log" | tr -d '\r' | sed -n 1p | cut -c1-150)"
    echo "      $(grep -a "exec charged" "$log" | tr -d '\r' | sed -n 1p)"
    rm -f "$log"
}
par "aarch64 granule 16 KiB" aarch64_granule_row "aarch64 granule 16 KiB" 16 abitest
par "aarch64 granule 64 KiB" aarch64_granule_row "aarch64 granule 64 KiB" 64 abitest
par "ipctest, granule 16 KiB (arm)" aarch64_granule_row "ipctest, granule 16 KiB (arm)" 16 ipctest
par "ipctest, granule 64 KiB (arm)" aarch64_granule_row "ipctest, granule 64 KiB (arm)" 64 ipctest
    # The riscv64 `mem: locked row, zero faults` twin: `mem-locked-smoke` gives
    # UHELLO.ELF a locked row; it must exit having resolved no page fault.
    # `mem-locked-canary` maps the user stack lazily, so the same boot reports
    # faults of its own.
    mem_locked_arm_row() { # mem_locked_arm_row <label> <features> <marker ERE>
        local label="$1" feats="$2" marker="$3"
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        local tag; tag="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-')"
        local log="$CI_LOG_DIR/${tag}.log" img="$CI_LOG_DIR/${tag}-kernel.img" dimg="$CI_LOG_DIR/${tag}-disk.img"
        rm -f "${log:?}"
        a64_kbuild "$feats" || return
        a64_kernel_check || return
        cp "$A64_IMG" "$img"; row_disk "$AZOS_OUT/build/disk-aarch64-uhello.img" "$dimg"
        par_ready
        qemu_wait
        "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 4 -nographic \
            -kernel "$img" -global virtio-mmio.force-legacy=false \
            -drive file="$dimg",if=none,format=raw,id=hd0 -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
        local pid=$! i=0
        while [ "$i" -lt 240 ]; do
            grep -aqE "$marker|AARCH64-TRAP\] unhandled|KERNEL PANIC|exec REFUSED" "$log" 2>/dev/null && break
            kill -0 "$pid" 2>/dev/null || break
            i=$((i + 1)); sleep 0.5
        done
        kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
        tr -d '\r' <"$log" >"$log.t" && mv "$log.t" "$log"
        rm -f "${img:?}" "${dimg:?}"
        if grep -aqE "$marker" "$log"; then ok; rm -f "${log:?}"; return; fi
        bad; echo "      no line matching /$marker/; the locked task's last lines:"
        grep -aE "MEM\]|AARCH64-TRAP|KERNEL PANIC|exec REFUSED" "$log" | sed -n 1,5p | sed 's|^|        |'
        echo "      log kept: $log"
    }
    par "mem: locked row, zero faults (arm)" mem_locked_arm_row "mem: locked row, zero faults (arm)" qemu,mem-locked-smoke 'MEM\] locked task [0-9]* exits: faults=0 '
    par "mem: locked row canary (arm)" mem_locked_arm_row "mem: locked row canary (arm)" qemu,mem-locked-canary 'MEM\] locked task [0-9]* exits: faults=[1-9]'
} # gate rows

# gate-slot: host_cfg_row 35
gate_rows_host_group_row() {
# host_group_row is the pass row of a group of tests: every test whose path
# contains <filter> passes (at least one runs), with the suite's default features.
# Cargo must exit 0 and no test binary may report a failure.
host_group_row() { # <label> <suite> <filter>
    local label="$1" suite="$2" filter="$3" out rc
    ci_tier_skips "$label" && return 0
    printf "  %-26s" "${label}..."
    CARGO_TARGET_DIR="${HOST_ROW_TARGET:-$AZOS_OUT/target/host-canary/${suite}-group}" \
        host_cargo out "${REPO_ROOT}/tests/host/${suite}" test --release -- "$filter"
    rc=$?
    if [ "$rc" -eq 0 ] && echo "$out" | qgrep -qE "test result: ok\. [1-9][0-9]* passed; 0 failed" \
       && ! echo "$out" | qgrep -qE "\.\.\. FAILED|test result: FAILED"; then ok
    else
        bad; echo "      $suite: the tests named $filter did not all pass (cargo exit $rc)"
        echo "$out" | grep -m6 -E "^GATE TIMEOUT|^error|test result|FAILED|panicked at" | sed 's/^/      /'
    fi
}
host_job host_feature_row "mm: pool funnel (model)" mm-tests hyp-monitor words_in_the_armed_pool_go_to_the_monitor_and_nothing_else_does
host_job host_feature_row "mm: pool sizing (model)" mm-tests hyp-monitor the_pool_is_sized_from_the_ram_the_stack_window_and_the_margin
host_job host_group_row "mm: firmware RAM vet" mm-tests fw_ram_
host_job host_group_row "mm: ram sweep math" mm-tests ram_sweep_
host_job host_canary_row "mm: ram sweep riscv64 canary" mm-tests mem-ceiling-skip-canary ram_sweep_riscv64
host_job host_canary_row "mm: ram sweep aarch64 canary" mm-tests mem-ceiling-skip-canary ram_sweep_aarch64
host_job host_canary_row "mm: ram sweep x86_64 canary" mm-tests mem-ceiling-skip-canary ram_sweep_x86_64
host_job host_canary_row "mm: firmware RAM ceiling canary" mm-tests mem-ceiling-skip-canary fw_ram_claim_past_the_ceiling_is_cut_before_the_array_is_sized_from_it
host_job host_canary_row "mm: firmware RAM window canary" mm-tests mem-window-skip-canary fw_ram_device_window_inside_the_claim_is_cut_out_of_it
host_job host_canary_row "mm: firmware RAM image canary" mm-tests mem-image-skip-canary fw_ram_window_over_the_image_or_a_claim_without_it_is_refused
host_job host_canary_row "mm: free refuses reserved canary" mm-tests pmm-claim-reserved-canary free_refuses_a_reserved_frame
host_job host_feature_row "mm: buddy spin accounting" mm-tests pmm-counters buddy_spins_sum_waits
host_job host_feature_row "mm: PCP miss per batch" mm-tests pmm-counters pcp_miss_per_refill_batch
host_job host_feature_row "mm: stopped CPU cache" mm-tests pmm-counters stopped_cpu_keeps_no_frame
host_job host_feature_row "mm: cached frame retired" mm-tests pmm-counters cached_frame_retired_later
host_job opt_host_row "mm: random slab and buddy order" mm-tests CONFIG_ALLOC_RANDOM=y slab_harden::
host_job opt_host_row "mm: swap-in over a discarding slot" mm-tests CONFIG_BLK_DISCARD_OFF=n second_swapin_preserves_discarding_slot
host_job host_canary_row "mm: retire busy forgotten canary" mm-tests retire-busy-forgotten-canary cached_frame_retired_later
host_job host_canary_row "mm: stopped CPU cache kept canary" mm-tests cpu-cache-kept-canary stopped_cpu_keeps_no_frame
host_job host_canary_row "mm: PCP miss uncounted canary" mm-tests pcp-miss-uncounted-canary pcp_miss_per_refill_batch
host_job host_canary_row "mm: bad free counted canary" mm-tests pmm-bad-free-uncounted-canary a_refused_free_is_counted
host_job host_canary_row "mm: slab seed address canary" mm-tests slab-seed-address-canary slab_placement_follows_draw
host_job host_canary_row "mm: ualloc unkeyed header canary" ualloc-tests ualloc-csum-unkeyed-canary unkeyed_header_refused
host_job host_canary_row "mm: ualloc spin-only lock canary" ualloc-tests ualloc-spin-only-canary waiters_sleep_not_spin
host_job host_canary_row "mm: ualloc fixed maps canary" ualloc-tests ualloc-fixed-maps-canary maps_past_initial_tracked
host_job host_canary_row "mm: ualloc cache double free canary" ualloc-tests ualloc-tcache-no-check-canary cache_double_free_faults
host_job host_canary_row "mm: ualloc cache exit check canary" ualloc-tests ualloc-tcache-exit-canary cache_header_fault
host_job host_value_row "mm: bad free halts (PMM_BAD_FREE_HALT=y)" mm-tests PMM_BAD_FREE_HALT=y
host_job host_value_row "vmm: refused teardown free (PMM_BAD_FREE_HALT=y)" syscall-tests PMM_BAD_FREE_HALT=y
# The robot cell has the halt off: with PMM_BAD_FREE_END_DOMAIN alone the program at fault still ends.
host_job host_value_row "mm: bad free ends the Domain (PMM_BAD_FREE_END_DOMAIN=y)" mm-tests PMM_BAD_FREE_END_DOMAIN=y
# covers: CONFIG_PMM_BAD_FREE_END_DOMAIN red
host_job host_value_row "mm: bad free level ignored canary" mm-tests PMM_BAD_FREE_END_DOMAIN=y \
    bad-free-level-ignored-canary bad_free_level_ends_domain
host_job mutant_row "mm: refused free of a program halts canary" bad-free-program-halts
host_job mutant_row "vmm: refused teardown free names nobody canary" teardown-names-nobody
host_job mutant_row "vmm: refused munmap free names nobody canary" munmap-names-nobody
host_job mutant_row "vmm: refused module free names nobody canary" abort-names-nobody
host_job host_feature_row "mm: refused free names owner" mm-tests page-owner refused_free_names_its_owner
host_job host_value_row "mmap: freed addresses wait out a full space (MM_VA_EARLY_REUSE=n)" syscall-tests MM_VA_EARLY_REUSE=n
host_job mutant_row "mmap: early reuse against the level canary" va-early-ignores-level
host_job host_feature_row "mmap: warm rounds need no page table" syscall-tests "" warm_rounds_need_no_table
host_job mutant_row "mmap: a full quarantine loses ranges canary" va-full-list-loses-ranges
host_job mutant_row "shm: release keeps its address canary" shm-release-keeps-address
host_job host_feature_row "mm: free keeps last owner" mm-tests page-owner free_keeps_last_owner
host_job host_feature_row "mm: sites resolve" mm-tests page-owner sites_resolve_and_differ
host_job host_canary_row "mm: owner unrecorded canary" mm-tests page-owner-unrecorded-canary refused_free_names_its_owner
host_job host_canary_row "mm: owner live canary" mm-tests page-owner-live-canary free_keeps_last_owner
host_job host_canary_row "mm: kheap refused give canary" mm-tests kheap-refused-give-canary refused_kheap_free_keeps_budget
# A write-back of a Paged object writes the pages a store reached, reading the leaf's dirty state, clearing it, and shooting down before the copy.
host_job host_feature_row "mm: msync writes touched pages" ipc-tests "" msync_writes_touched_pages
host_job host_feature_row "mm: clean waits for shootdown" ipc-tests "" clean_waits_for_shootdown
host_job host_feature_row "mm: no dirty state writes all" ipc-tests "" no_dirty_state_writes_all
host_job host_feature_row "mm: installing page is dirty" ipc-tests "" installing_page_is_dirty
host_job host_feature_row "mm: store during copy is kept" ipc-tests "" store_during_copy_is_kept
host_job host_canary_row "mm: hw dirty ignored canary" ipc-tests hw-dirty-ignored-canary \
    msync_writes_touched_pages
host_job host_canary_row "mm: hw dirty ignored canary (store)" ipc-tests hw-dirty-ignored-canary \
    store_during_copy_is_kept
host_job host_canary_row "mm: clean without shootdown canary" ipc-tests clean-no-shootdown-canary \
    clean_waits_for_shootdown

# A frame taken out of service never returns to the allocator; retirements stop at the cap; the scrub reads each frame once and retires an immutable frame that changed.
host_job host_feature_row "mm: retired frame stays out" mm-tests "" retired_frame_stays_out
host_job host_feature_row "mm: retire names the holder" mm-tests page-owner retire_held_notifies_domain
host_job host_feature_row "mm: retires stop at cap" mm-tests "" retires_stop_at_cap
host_job host_feature_row "mm: patrol reads each frame once" mm-tests "" patrol_reads_each_frame_once
host_job host_feature_row "mm: immutable mismatch retires" mm-tests "" immutable_mismatch_retires
host_job host_canary_row "mm: retire ignored canary" mm-tests retire-ignored-canary retired_frame_stays_out
host_job host_canary_row "mm: deferred retire lost canary" mm-tests retire-defer-lost-canary deferred_report_retires_later
host_job host_canary_row "mm: merge held late store canary" mm-tests merge-held-late-store-canary merge_claims_before_it_frees
host_job host_canary_row "mm: retire no cap canary" mm-tests retire-no-cap-canary retires_stop_at_cap
host_job host_canary_row "mm: scrub skip canary" mm-tests scrub-skip-canary immutable_mismatch_retires
# The frames of a kept program image are watched while it is kept: one that changed drops the image, a dropped image is not watched, and the scrub holds the frame it reads.
host_job host_feature_row "mm: changed kept frame drops image" syscall-tests "" changed_kept_frame_drops_image
host_job mutant_row "mm: kept image unwatched canary" kept-image-unwatched
host_job mutant_row "mm: changed kept image served canary" kept-image-changed-served
host_job mutant_row "mm: dropped image still watched canary" kept-image-still-watched
host_job host_feature_row "mm: kept image names its window" syscall-tests sealed kept_image_names_its_window
host_job mutant_row "mm: kept image window lost canary" kept-image-window-lost
host_job host_feature_row "mm: sealed page refuses loader" syscall-tests sealed sealed_page_refuses_the_loader
host_job mutant_row "mm: loader store unasked canary" loader-store-unasked
host_job mutant_row "mm: segment fill shared canary" segment-fill-shared
host_job mutant_row "mm: scrub reads unheld canary" scrub-reads-unheld
host_job mutant_row "mm: new frames leak canary" new-frames-leak
host_job mutant_row "mm: new frames kept owned canary" new-frames-kept-owned
host_job mutant_row "mm: copy of any address canary" new-frames-copy-any
host_job mutant_row "mm: leaked bytes kept canary" leaked-bytes-kept
host_job mutant_row "mm: frame words any address canary" frame-words-any-address
host_job mutant_row "mm: peek past frame canary" peek-past-frame
host_job mutant_row "mm: cut frees twice canary" cut-frees-twice
host_job host_feature_row "mm: split object freed once" syscall-tests "" split_object_freed_once
host_job host_feature_row "mm: pinned chunk survives cut" syscall-tests "" pinned_chunk_survives_cut
host_job host_feature_row "mm: split child shares one twin" syscall-tests "" split_child_shares_one_twin
host_job host_feature_row "mm: wrapped object refused" syscall-tests "" wrapped_object_is_refused
host_job mutant_row "mm: object range clamped canary" anon-range-clamped
host_job mutant_row "mm: anonymous pin refused canary" anon-pin-refused
host_job mutant_row "mm: final object held canary" anon-final-ref-kept
host_job mutant_row "mm: pinned chunk detached canary" anon-pin-chunk-detached
host_job host_feature_row "mm: partial chunk keeps slots" syscall-tests "" partial_chunk_keeps_slots
host_job mutant_row "mm: covered chunk detached canary" anon-covered-chunk-detached
host_job mutant_row "mm: split twin lost canary" fork-split-twin-lost
host_job mutant_row "mm: fork twin kept canary" fork-twin-kept
host_job mutant_row "mm: object quota one over canary" memobj-quota-one-over
# Two write-backs at once: the second sees the page the first took from the leaf still in flight, until the first has written it.
host_job host_feature_row "mm: second msync sees page in flight" ipc-tests "" second_msync_not_early
host_job host_canary_row "mm: scan unmarked canary" ipc-tests scan-unmarked-canary second_msync_not_early
host_job host_canary_row "mm: scan early clear canary" ipc-tests scan-early-clear-canary second_msync_not_early
# A device or the kernel writes a page no leaf records: a futex word of a file page is marked in its object, and no pin or span hands out a file page.
host_job host_feature_row "mm: kernel word write marks page" ipc-tests "" kernel_word_write_is_written
host_job host_canary_row "mm: kernel word unmarked canary" ipc-tests kernel-word-unmarked-canary kernel_word_write_is_written
host_job host_feature_row "mm: kernel word write charged" ipc-tests "" kernel_word_write_is_charged
host_job host_canary_row "mm: kernel word uncharged canary" ipc-tests kernel-word-uncharged-canary kernel_word_write_is_charged
# A mapping that ends marks the pages its cleared leaves read as written (revoke, containment), all of them where nothing can be read, or while a leaf is in flight.
host_job host_feature_row "mm: revoke marks only touched" ipc-tests "" revoke_marks_only_touched
host_job host_feature_row "mm: contain marks only touched" ipc-tests "" contain_marks_only_touched
host_job host_feature_row "mm: no state marks whole window" ipc-tests "" no_state_marks_whole_window
host_job host_feature_row "mm: installing page survives revoke" ipc-tests "" installing_page_survives_revoke
host_job host_feature_row "mm: pending scan keeps its bits" ipc-tests "" pending_scan_keeps_its_bits
host_job host_canary_row "mm: unmap dirty ignored canary" ipc-tests unmap-dirty-ignored-canary revoke_marks_only_touched
host_job host_canary_row "mm: unmap dirty ignored canary (whole)" ipc-tests unmap-dirty-ignored-canary no_state_marks_whole_window
host_job host_canary_row "mm: unmap all dirty canary" ipc-tests unmap-all-dirty-canary revoke_marks_only_touched
host_job host_canary_row "mm: scan unmarked canary (end)" ipc-tests scan-unmarked-canary pending_scan_keeps_its_bits
host_job host_feature_row "mm: munmap marks only touched" ipc-tests "" munmap_marks_only_touched
host_job host_feature_row "mm: held window is all dirty" ipc-tests "" held_window_is_all_dirty
host_job host_feature_row "mm: kernel pins refuse file pages" ipc-tests "" kernel_pins_refuse_files
host_job host_canary_row "mm: span file page canary" ipc-tests span-file-page-canary kernel_pins_refuse_files
# A store of the kernel's own into a mapped page marks the leaf the write-back reads.
host_job host_feature_row "arch api: kernel store sets state" arch-api-tests "" kernel_store_sets_state
host_job host_feature_row "arch api: kernel store without state" arch-api-tests "" kernel_store_without_state
# A copy section never waits for a word another CPU parked: that CPU's shootdown waits for the section (parked-walk-waits-canary: the nofault walk waits as the fault walk does).
host_job host_canary_row "mm: parked run walk canary" syscall-tests parked-walk-waits-canary section_skips_parked_member
host_job host_canary_row "mm: parked copy waits outside canary" syscall-tests parked-walk-waits-canary copy_waits_outside_section
# Dirty state by fault where the CPU keeps none: a store to a leaf the write-back cleaned faults, the handler sets the state, the kernel's own store and the harvest follow the same flag.
host_job host_feature_row "arch api: fault sets dirty once" arch-api-tests "" fault_sets_dirty_once
host_job host_feature_row "arch api: fault skips cow leaf" arch-api-tests "" fault_skips_cow_leaf
host_job host_feature_row "arch api: fault skips kernel leaf" arch-api-tests "" fault_skips_kernel_leaf
host_job host_feature_row "arch api: fault races a clear" arch-api-tests "" fault_races_a_clear
host_job host_feature_row "arch api: fault off resolves nothing" arch-api-tests "" fault_off_resolves_nothing
host_job host_feature_row "arch api: kernel store marks by fault" arch-api-tests "" kernel_store_marks_by_fault
host_job host_canary_row "arch api: dirty fault ignored canary" arch-api-tests dirty-fault-ignored-canary fault_sets_dirty_once
host_job host_canary_row "arch api: dirty fault cow canary" arch-api-tests dirty-fault-cow-canary fault_skips_cow_leaf
host_job host_canary_row "arch api: store flag hw only canary" arch-api-tests store-flag-hw-only-canary kernel_store_marks_by_fault
host_job host_feature_row "trap: dirty fault asked for a write" trap-tests "" dirty_asked_on_write_only
# The per-page state of an object answers what a plain model of it answers.
host_job host_feature_row "mm: page map matches its model" ipc-tests "" page_map_matches_its_model
host_job host_canary_row "mm: page map out bit lost canary" ipc-tests page-map-out-bit-lost-canary page_map_matches_its_model
# An object of more than 64 pages: its page map is a tree, the Domain pays it, a failed node gives everything back, and the map and its leaves are whole.
host_job host_feature_row "mm: large map matches its model" ipc-tests "" large_map_matches_its_model
host_job host_canary_row "mm: page map inline only canary" ipc-tests page-map-inline-only-canary large_map_matches_its_model
host_job host_feature_row "mm: sparse map spans a GiB" ipc-tests "" sparse_map_spans_a_gib
host_job host_feature_row "mm: failed node gives everything back" ipc-tests "" failed_node_gives_everything_back
host_job host_feature_row "mm: page map is the Domains" ipc-tests "" page_map_is_the_domains
host_job host_feature_row "mm: object past one run maps whole" syscall-tests "" multi_run_object_maps_whole
host_job host_canary_row "mm: page map inline only canary (map)" syscall-tests page-map-inline-only-canary multi_run_object_maps_whole
# The object table grows a segment at a time, and an index keeps its generation through it.
host_job host_feature_row "mm: object table grows" ipc-tests "" object_table_grows
host_job host_canary_row "mm: memobj table fixed canary" ipc-tests memobj-table-fixed-canary object_table_grows
host_job host_feature_row "mm: old reference stays stale after growth" ipc-tests "" old_reference_stale_after_growth
# A file is one cache object, a process maps several ranges of it, and a Domain that streams one gives back its own pages.
host_job host_feature_row "mm: large file is one object" syscall-tests "" large_file_is_one_object
host_job host_canary_row "mm: cache window split canary" syscall-tests cache-window-split-canary large_file_is_one_object
host_job host_feature_row "mm: two ranges of a file" syscall-tests "" two_ranges_of_a_file
host_job host_feature_row "mm: stream keeps to its share" syscall-tests "" stream_keeps_to_its_share
host_job host_canary_row "mm: cache share ignored canary" syscall-tests cache-share-ignored-canary stream_keeps_to_its_share
host_job host_feature_row "mm: walks and cuts agree" ipc-tests "" walks_and_cuts_agree
host_job host_feature_row "mm: wide unmap marks its parts" ipc-tests "" wide_unmap_marks_its_parts
# Readahead: windows double for a reader in order, a random one reads a page at a time, waste shrinks them, and bytes read before a cut are not cached after it.
host_job host_feature_row "mm: windows double in order" ipc-tests "" windows_double_in_order
host_job host_canary_row "mm: readahead off canary" ipc-tests readahead-off-canary windows_double_in_order
host_job host_feature_row "mm: random reads take one page" ipc-tests "" random_reads_take_one_page
host_job host_feature_row "mm: waste shrinks the windows" ipc-tests "" waste_shrinks_the_windows
host_job host_canary_row "mm: readahead waste ignored canary" ipc-tests readahead-waste-ignored-canary waste_shrinks_the_windows
host_job host_feature_row "mm: no old bytes after a cut" ipc-tests "" cut_discards_old_bytes
host_job host_canary_row "mm: fill after cut canary" ipc-tests fill-after-cut-canary cut_discards_old_bytes
host_job host_feature_row "mm: readahead stays in the mapping" ipc-tests "" readahead_stays_in_the_mapping
} # gate rows

# gate-slot: host_cfg_row 760
gate_rows_mm_pt_window_model() {
host_job host_feature_row "mm: pt window (model)" mm-tests pt-protection the_store_is_made_inside_the_window_and_the_token_comes_back
host_job host_feature_row "mm: pt window lost race (model)" mm-tests pt-protection a_lost_race_closes_the_window_and_reports_the_word_found
host_job host_feature_row "mm: pt window nesting (model)" mm-tests pt-protection windows_nest_and_each_restores_what_it_found
host_job host_canary_row "mm: pt window store outside canary" mm-tests pt-protection,ptprot-store-outside-canary \
    the_store_is_made_inside_the_window_and_the_token_comes_back
host_job host_canary_row "mm: pt window wrong word canary" mm-tests pt-protection,ptprot-wrong-word-canary \
    the_store_is_made_inside_the_window_and_the_token_comes_back
host_job host_canary_row "mm: pool unrouted (model) canary" mm-tests hyp-monitor,ptpool-unrouted-canary \
    words_in_the_armed_pool_go_to_the_monitor_and_nothing_else_does
} # gate rows

# gate-slot: hv_host_row 20
gate_rows_hv_host_canary_row() {
hv_host_canary_row() { # <label> <feature> <test fn>
    local cfg="$AZOS_OUT/build/hv-host-canary.config"
    ci_tier_skips "$1" && return 0
    hv_host_cfg "$cfg" || { printf "  %-26s" "${1}..."; bad; echo "      $cfg lost MM_REGIONS_PER_SPACE=140"; return; }
    KCONFIG_CONFIG="$cfg" host_canary_row "$1" syscall-tests "$2" "$3"
}
} # gate rows

# gate-slot: hv_host_row 40
gate_rows_shm_monitor_worst_case_canary() {
host_job hv_host_canary_row "shm: monitor worst case canary" mm-rmap-missing-canary \
    a_space_maps_as_many_objects_as_it_has_records_and_ends_without_freeing_them
} # gate rows

# gate-slot: anon_run_host_row 10
gate_rows_anon_run_host_row() {
# The anon_runs tests return at once without Kconfig MM_ANON_RUNS, so they run on a cell that has it on (a riscv64 robot cell, which no Kconfig default turns it on in).
anon_run_host_cfg() { # anon_run_host_cfg <file>
    cp "${REPO_ROOT}/config/defconfigs/${GATE_LX_ROBOT_DEFC_RV}.config" "$1"
    echo 'CONFIG_MM_ANON_RUNS=y' >>"$1"
    (cd "$REPO_ROOT" && KCONFIG_CONFIG="$1" python3 -m olddefconfig >/dev/null 2>&1) && grep -q '^CONFIG_MM_ANON_RUNS=y$' "$1"
}
anon_run_host_row() { # <label>
    local out cfg="$AZOS_OUT/build/anon-run-host.config"
    ci_tier_skips "$1" && return 0
    printf "  %-26s" "${1}..."
    anon_run_host_cfg "$cfg" || { bad; echo "      $cfg lost MM_ANON_RUNS"; return; }
    KCONFIG_CONFIG="$cfg" CARGO_TARGET_DIR="$AZOS_OUT/target/host-canary/syscall-tests-anon-run" \
        host_cargo out "${REPO_ROOT}/tests/host/syscall-tests" test --release -- anon_runs
    if [ -n "$(host_skips "$out")" ]; then
        bad; echo "      MM_ANON_RUNS is set, yet tests returned early:"; host_skips "$out" | sed -n '1,6s/^/        /p'
    elif echo "$out" | qgrep -qE "test result: ok\. [1-9][0-9]* passed; 0 failed"; then ok
    else
        bad; echo "$out" | grep -m6 -E "^GATE TIMEOUT|^error|test result|panicked at" | sed 's/^/      /'
    fi
}
anon_run_host_canary_row() { # <label> <feature> <test fn>
    local cfg="$AZOS_OUT/build/anon-run-host-canary.config"
    ci_tier_skips "$1" && return 0
    anon_run_host_cfg "$cfg" || { printf "  %-26s" "${1}..."; bad; echo "      $cfg lost MM_ANON_RUNS"; return; }
    KCONFIG_CONFIG="$cfg" host_canary_row "$1" syscall-tests "$2" "$3"
}
} # gate rows

# gate-slot: anon_run_host_row 20
gate_rows_anon_run_host_suite() {
host_job anon_run_host_row "anon runs: host suite, runs on"
host_job anon_run_host_canary_row "anon runs: no run taken canary" anon-run-off-canary anon_fault_maps_whole_run
host_job anon_run_host_canary_row "anon runs: fork keeps a run canary" fork-run-kept-canary fork_splits_a_run
host_job anon_run_host_canary_row "anon runs: reclaim refused a run canary" reclaim-run-kept-canary reclaim_takes_run_members
host_job anon_run_host_canary_row "anon runs: teardown frees the base canary" teardown-run-base-canary teardown_frees_each_member
host_job anon_run_host_canary_row "anon runs: split before the lock canary" reclaim-split-early-canary reclaim_split_follows_checks
host_job anon_run_host_canary_row "anon runs: parked member read raw canary" contig-run-raw-read-canary change_waits_for_parked_member
host_job anon_run_host_canary_row "anon runs: refused split unshot canary" reclaim-refused-split-unshot-canary refused_take_shoots_split
host_job anon_run_host_canary_row "anon runs: parked return canary" contig-run-parked-return-canary change_ends_when_run_parked
} # gate rows

# gate-slot: domain_host_row 180
gate_rows_anon_slot_decides_model_canary() {
host_job host_canary_row "anon: slot decides (model) canary" mm-tests mm-pte-truth-canary \
    a_leaf_the_slot_does_not_name_is_not_believed
} # gate rows

# gate-slot: domain_host_row 210
gate_rows_anon_failed_store_leaf_after_slot_model_canary() {
host_job host_canary_row "anon: failed store, leaf after slot (model) canary" mm-tests keep-leaf-first-canary \
    a_failed_store_writes_no_leaf_for_a_slot_that_is_not_its_own
} # gate rows

# gate-slot: domain_host_row 240
gate_rows_anon_fork_hold_no_restore_canary() {
host_job zpool_host_canary_row "anon: fork hold, no restore canary" clone-hold-canary \
    a_page_compressed_at_the_fork_is_the_childs_though_a_sibling_restores_it
} # gate rows

# gate-slot: domain_host_row 280
gate_rows_budget_grow_up_to_the_ceiling_model_canary() {
host_job host_canary_row "budget: grow up to the ceiling (model) canary" mm-tests budget-ceiling-ignored-canary \
    a_request_grows_the_limit_by_itself_up_to_the_ceiling
# Every growth takes from the growth pool, what admission left after the
# bases (budget::set_growth_pool): no growth takes a frame an admitted base was
# promised. budget-pool-ignored-canary: the pool never refuses.
host_job host_canary_row "budget: growth pool (model) canary" mm-tests budget-pool-ignored-canary \
    a_domains_growth_never_takes_another_domains_base
} # gate rows

# gate-slot: domain_host_row 300
gate_rows_budget_keep_the_base_canary() {
# An exec that keeps its budget and a fork child start from the row's base
# (PageBudget::base). budget-keep-grown-canary: from the grown limit.
host_job host_canary_row "budget: keep the base canary" mm-tests budget-keep-grown-canary \
    the_base_is_the_declared_limit_not_the_grown_one
} # gate rows

# gate-slot: age_table_host_row 10
gate_rows_age_table_host_row() {
# The age table takes its records from the page allocator (syscall-tests age_table.rs). The test skips itself without MM_RECLAIM_COMPRESS and says so; the row runs it on a cell that has it and refuses a skip.
age_table_host_row() { # <label>
    local out cfg="$AZOS_OUT/build/age-table-host.config"
    ci_tier_skips "$1" && return 0
    printf "  %-26s" "${1}..."
    zpool_host_cfg "$cfg" || { bad; echo "      $cfg lost MM_RECLAIM_COMPRESS"; return; }
    KCONFIG_CONFIG="$cfg" CARGO_TARGET_DIR="$AZOS_OUT/target/host-canary/syscall-tests-age-table" \
        host_cargo out "${REPO_ROOT}/tests/host/syscall-tests" test --release -- age_table
    if [ -n "$(host_skips "$out")" ]; then
        bad; echo "      MM_RECLAIM_COMPRESS is set, yet tests returned early:"; host_skips "$out" | sed -n '1,6s/^/        /p'
    elif echo "$out" | qgrep -qE "test result: ok\. [1-9][0-9]* passed; 0 failed"; then ok
    else
        bad; echo "$out" | grep -m6 -E "^GATE TIMEOUT|^error|test result|panicked at" | sed 's/^/      /'
    fi
}
} # gate rows

# gate-slot: age_table_host_row 20
gate_rows_age_table_host_suite() {
host_job age_table_host_row "age table: host suite, compression on"
# A fault on a swapped page with no room for its segment (syscall-tests swap_no_room.rs), on a cell that swaps; a skip is refused.
swap_host_cfg() { # <file>
    zpool_host_cfg "$1" && printf 'CONFIG_MM_SWAP_BACKEND_PARTITION=y\n' >>"$1" &&
        (cd "$REPO_ROOT" && KCONFIG_CONFIG="$1" python3 -m olddefconfig >/dev/null 2>&1) && grep -q '^CONFIG_MM_SWAP_BACKEND=y$' "$1"
}
host_job opt_host_row "swap: page read with no room" syscall-tests \
    CONFIG_MM_RECLAIM_COMPRESS=y+CONFIG_MM_SWAP_BACKEND_PARTITION=y swap_no_room::
# swap-fault-dies-when-full-canary: the fault fails, which ends the program.
swap_fault_canary_row() { # <label> <feature> <test fn>
    local cfg="$AZOS_OUT/build/swap-fault-canary.config"
    ci_tier_skips "$1" && return 0
    swap_host_cfg "$cfg" || { printf "  %-26s" "${1}..."; bad; echo "      $cfg lost MM_SWAP_BACKEND"; return; }
    KCONFIG_CONFIG="$cfg" host_canary_row "$1" syscall-tests "$2" "$3"
}
host_job swap_fault_canary_row "swap: page read with no room canary" swap-fault-dies-when-full-canary \
    fault_reads_page_with_no_room
host_job mutant_row "swap: page lost with its area canary" swap-gone-area-loses-page
host_job mutant_row "swap: page lost with a closed area canary" swap-closed-area-loses-page
host_job mutant_row "swap: late read lost with its area canary" swap-late-read-loses-page
host_job mutant_row "swap: RT entry reads swap late canary" rt-entry-reads-swap-late
host_job mutant_row "swap: RT entry, private pages out canary" rt-entry-leaves-private-out
host_job mutant_row "swap: RT entry with a lost page canary" rt-entry-lost-page-admitted
host_job mutant_row "swap: begun storm takes RT pages canary" anon-take-ignores-pin
} # gate rows

# gate-slot: domain_host_row 305
gate_rows_age_table_fixed_canary() {
# The age table is sized from the RAM (aging::chunks_for). age-table-fixed-canary: the minimum, whatever the RAM.
host_job host_canary_row "age table: sized from the RAM canary" mm-tests age-table-fixed-canary \
    age_table_follows_the_ram
} # gate rows

# gate-slot: domain_host_row 330
gate_rows_brk_heap_page_restored_canary() {
host_job zpool_host_canary_row "brk: heap page restored canary" mm-pte-truth-canary \
    a_heap_page_the_reclaimer_stores_comes_back_through_its_slot
} # gate rows

# gate-slot: domain_host_row 390
gate_rows_swap_restored_bytes_canary() {
host_job zpool_host_canary_row "swap: restored bytes canary" restore-flip-canary \
    a_shared_page_leaves_every_mapper_and_comes_back_for_either
} # gate rows

# gate-slot: domain_host_row 430
gate_rows_swap_take_splits_a_run_canary() {
host_job zpool_host_canary_row "swap: take splits a run canary" contig-split-shoots-at-once-canary \
    run_member_take_splits_run
} # gate rows

# gate-slot: domain_host_row 570
gate_rows_swap_move_and_clone_canary() {
host_job zpool_host_canary_row "swap: MOVE and clone canary" swap-away-guards-canary \
    an_object_with_a_page_out_is_not_moved_or_cloned
} # gate rows

# gate-slot: domain_host_row 610
gate_rows_swap_fork_with_a_page_out_canary() {
host_job zpool_host_canary_row "swap: fork with a page out canary" swap-inherit-dense-canary \
    a_fork_inherits_a_mapping_whose_page_is_out
} # gate rows

# gate-slot: domain_host_row 850
gate_rows_swap_fork_prune_canary() {
host_job zpool_host_canary_row "swap: fork prune canary" fork-prunes-shared-canary \
    a_fork_keeps_the_blank_leaf_table_of_a_shared_mapping
} # gate rows

# gate-slot: domain_host_row 1000
gate_rows_swap_restore_op_canary() {
host_job zpool_host_canary_row "swap: restore op canary" memobj-restore-op-skip-canary \
    a_real_time_process_is_refused_a_map_with_a_page_out_until_it_restores_the_object
} # gate rows

# gate-slot: domain_host_row 1020
gate_rows_swap_restore_op_map_canary() {
host_job zpool_host_canary_row "swap: restore op MAP canary" memobj-restore-op-read-only-canary \
    a_restore_op_needs_the_map_right_and_a_caller_that_pins
host_job zpool_host_canary_row "swap: restore op pin canary" memobj-restore-op-unpinned-canary \
    a_restore_op_needs_the_map_right_and_a_caller_that_pins
} # gate rows

# gate-slot: domain_host_row 1170
gate_rows_anon_kernel_copy_waits_out_a_fork_canary() {
host_job zpool_host_canary_row "anon: kernel copy waits out a fork canary" fork-wait-counted-canary \
    a_kernel_copy_waits_out_a_fork_hold
} # gate rows

# gate-slot: domain_host_row 1220
gate_rows_fork_compressed_page_shared_canary() {
host_job zpool_host_canary_row "fork: compressed page shared canary" fork-marker-canary \
    a_compressed_page_is_shared_with_the_child_not_restored
host_job zpool_host_canary_row "anon: restore from the slot canary" mm-pte-truth-canary \
    a_compressed_page_comes_back_from_its_slot
} # gate rows

# gate-slot: noext_host_row 80
gate_rows_mm_swap_busy_spins_the_fault_canary() {
# The frame budget is atomic (D4/L6): charges from several harts, and across
# Domains, neither pass the limit nor lose an update. The canary tests the
# limit and stores in two steps again.
host_job host_canary_row "mm: swap Busy spins the fault canary" mm-tests swap-busy-rings-canary \
    a_restore_during_a_read_is_told_busy
} # gate rows

# gate-slot: noext_host_row 100
gate_rows_mm_storm_cut_short_stops_canary() {
host_job host_canary_row "mm: storm cut short stops canary" mm-tests storm-no-resume-canary \
    a_storm_cut_short_by_a_full_pool_goes_on_below_high
host_job host_canary_row "mm: reclaim dry ignored canary" mm-tests reclaim-dry-ignored-canary \
    dry_domain_waits_for_change
host_job host_canary_row "mm: reclaim kick ignored canary" mm-tests reclaim-kick-ignored-canary \
    low_free_raises_kick_once
host_job host_canary_row "mm: storm own limit only canary" mm-tests storm-own-limit-only-canary \
    global_storm_ignores_own_limit
host_job host_canary_row "mm: alloc no wait canary" mm-tests alloc-no-wait-canary \
    alloc_waits_before_enomem
host_job host_canary_row "mm: rt alloc waits canary" mm-tests rt-alloc-waits-canary \
    rt_alloc_never_waits
host_job host_canary_row "mm: reclaim stale pass canary" mm-tests reclaim-stale-pass-canary \
    waiter_needs_a_later_pass
host_job host_canary_row "mm: full wait queue spins canary" mm-tests alloc-full-queue-spins-canary \
    full_queue_waiter_naps
host_job host_canary_row "mm: numa node ignored canary" mm-tests numa-node-ignored-canary \
    node_request_served_there
host_job host_canary_row "mm: numa node unchecked canary" mm-tests numa-node-unchecked-canary \
    bad_firmware_node_is_zero
host_job host_canary_row "mm: numa merge across canary" mm-tests numa-merge-across-canary \
    no_block_spans_two_nodes
host_job host_canary_row "mm: numa domain sparse canary" mm-tests numa-domain-sparse-canary \
    sparse_domains_get_dense_nodes
host_job host_canary_row "mm: numa one lock canary" mm-tests numa-one-lock-canary \
    nodes_have_their_own_lock
host_job host_canary_row "mm: numa home ignored canary" mm-tests numa-home-ignored-canary \
    chains_start_at_home_node
host_job host_canary_row "mm: numa limit ignored canary" mm-tests numa-limit-ignored-canary \
    runs_below_a_limit
host_job host_canary_row "mm: numa freeze ignored canary" mm-tests numa-freeze-ignored-canary \
    total_holds_other_nodes_off
host_job host_canary_row "mm: numa cpu id ignored canary" mm-tests numa-cpu-id-ignored-canary \
    cpus_follow_firmware_ids
host_job host_canary_row "mm: reclaim level judged canary" mm-tests reclaim-level-judged-canary \
    crowded_pass_not_held_off
host_job host_canary_row "mm: compact moves pinned canary" mm-tests compact-moves-pinned-canary \
    pinned_frame_never_moved
host_job host_canary_row "mm: compact copy first canary" mm-tests compact-copy-first-canary \
    migration_shoots_before_copy
host_job host_canary_row "mm: swap writes another disk canary" mm-tests swap-other-disk-canary \
    extents_of_another_disk_refused
host_job host_canary_row "mm: swap path attach canary" mm-tests swap-path-attach-canary \
    swap_needs_the_capability
host_job host_canary_row "mm: swap extent unchecked canary" mm-tests swap-extent-unchecked-canary \
    extent_past_partition_refused
host_job host_canary_row "mm: swap key reuse canary" mm-tests swap-key-reuse-canary \
    attach_draws_fresh_key
host_job host_canary_row "mm: swap detach no drain canary" mm-tests swap-detach-no-drain-canary \
    detach_drains_before_unfreeze
host_job host_canary_row "mm: swap detach closes first canary" mm-tests swap-detach-closes-first-canary \
    detach_looks_before_it_stops
host_job host_canary_row "mm: swap detach waits forever canary" mm-tests swap-detach-waits-forever-canary \
    give_up_keeps_the_area
host_job host_canary_row "mm: swap detach stays closing canary" mm-tests swap-detach-stays-closing-canary \
    give_up_keeps_the_area
host_job host_canary_row "mm: swap detach keeps key canary" mm-tests swap-detach-keeps-key-canary \
    detach_wipes_the_cipher
host_job host_canary_row "mm: swap hold lets steps in canary" mm-tests swap-hold-lets-steps-in-canary \
    held_area_takes_no_step
host_job host_canary_row "mm: swap hold no drain canary" mm-tests swap-hold-no-drain-canary \
    hold_waits_for_the_medium
host_job host_canary_row "mm: placed run block only canary" mm-tests buddy-run-block-only-canary \
    placed_run_reaches_every_start
host_job host_canary_row "mm: compact give-up free canary" mm-tests compact-free-giveup-canary \
    refused_lift_restores_block
host_job host_canary_row "mm: stall not counted canary" mm-tests stall-not-counted-canary \
    some_counts_wall_time
host_job host_canary_row "mm: stall old seat canary" mm-tests stall-old-seat-canary \
    old_seat_spares_new_domain
host_job host_canary_row "mm: stall average stalls canary" mm-tests stall-average-stalls-canary \
    average_reaches_zero
host_job host_canary_row "mm: stall wait not counted canary" mm-tests stall-not-counted-canary \
    waiting_task_counts_as_stalled
host_job host_group_row "mm: heap memory tags (model)" mm-tests kheap_tags_tests
host_job host_canary_row "mm: heap retag off canary" mm-tests mte-retag-off-canary \
    free_retags_the_block
host_job host_canary_row "mm: heap neighbour tag canary" mm-tests mte-neighbour-canary \
    neighbours_never_share_a_tag
host_job host_group_row "mm: swap hold" mm-tests swap_hold_tests
host_job host_canary_row "mm: swap claim shared canary" mm-tests swap-claim-shared-canary \
    a_second_call_is_busy
host_job host_canary_row "mm: swap hold any row canary" mm-tests swap-hold-any-row-canary \
    a_foreign_row_keeps_out
host_job host_canary_row "mm: compact merge any canary" mm-tests compact-merge-any-canary \
    frame_freed_midway_stays_out
host_job host_canary_row "mm: restore loses its slot to a store canary" mm-tests swap-no-restore-slot-canary \
    a_store_does_not_take_the_slot_a_restore_made_room_in
host_job host_canary_row "mm: budget racy charge canary" mm-tests budget-racy-charge-canary \
    concurrent_charges_never_pass_the_limit_or_lose_an_update
# A frame's last holder is told it is the last (cow_table::page_decref): with the
# second-to-last told so, a frame is freed while another task still maps it.
host_job host_canary_row "mm: refcount second-to-last frees canary" mm-tests refcount-canary \
    a_fork_shaped_walk_counts_every_page
# The budget ledgers under stress (tests/host/mm-tests/src/budget_stress.rs,
# tests/host/syscall-tests/src/budget_sites.rs, sched-wake-tests domain_tests):
# a refusal changes nothing, the integer limits saturate, several harts end at
# the exact sum, the level does not flap at a watermark, locked and real-time
# Domains never reclaim and a promised restore is never refused, every charge
# site the host can drive has its discharge, and a dead Domain gives its growth
# back. Each canary puts one hole back and its row must go red.
host_job host_group_row "budget: a refusal changes nothing (model)" mm-tests budget_stress::all_or_nothing::
host_job host_group_row "budget: saturation and model check (model)" mm-tests budget_stress::saturating::
host_job host_group_row "budget: many harts close exactly (model)" mm-tests budget_stress::harts::
host_job host_group_row "budget: pressure hysteresis (model)" mm-tests budget_stress::hysteresis::
host_job host_group_row "budget: locked, RT and restore (model)" mm-tests budget_stress::locked_rt::
} # gate rows

# gate-slot: noext_host_row 130
gate_rows_budget_kmem_class_wraps_canary() {
host_job host_canary_row "budget: kmem class wraps canary" mm-tests kmem-class-wrap-canary \
    a_class_word_saturates_with_the_sum_instead_of_wrapping
host_job host_canary_row "budget: kmem racy charge canary" mm-tests kmem-racy-charge-canary \
    kmem_charges_and_discharges_from_many_harts_close_exactly
host_job host_canary_row "budget: pressure flaps canary" mm-tests pressure-flap-canary \
    an_oscillation_around_a_watermark_is_one_change
host_job host_canary_row "budget: restore refused canary" mm-tests budget-restore-refused-canary \
    a_promised_restore_is_charged_at_and_over_the_limit
host_job host_canary_row "last resort: kills while service alive canary" mm-tests kernel-kills-while-service-alive-canary \
    timely_service_keeps_kernel_out
host_job host_canary_row "last resort: frozen silence counts canary" mm-tests last-resort-hold-noop-canary \
    frozen_service_not_silent
host_job host_canary_row "last resort: sleep gap counts canary" mm-tests last-resort-gap-ignored-canary \
    sleep_between_looks_restarts_deadline
} # gate rows

# gate-slot: noext_host_row 220
gate_rows_zpool_a_fill_is_charged_model() {
# A same-filled page costs its header against its owner's pool quota
# (zpool::insert_fill). zpool-fill-free-canary: it is free again.
host_job host_feature_row "zpool: a fill is charged (model)" mm-tests "" same_page_charged_owner_limited
host_job host_canary_row "zpool: a fill is free canary" mm-tests zpool-fill-free-canary \
    same_page_charged_owner_limited
} # gate rows

# gate-slot: noext_host_row 240
gate_rows_budget_a_promised_kmem_charge_model() {
host_job host_group_row "budget: a promised kmem charge (model)" mm-tests budget_stress::promised_kmem::
} # gate rows

# gate-slot: huge_rows 10
gate_rows_huge_rows() {
        # The boot, and the row that reads its log: one job.
        huge_rows() {
        KERNEL=$AZOS_OUT/target/riscv-huge/riscv64imac-unknown-none-elf/release/kernel \
        QEMU_KEEP_LOG=1 \
        QEMU_FAIL_RE="$QEMU_FAIL_RE|exits: faults=[1-9]|exec REFUSED|HUGE\] .*, [1-9][0-9]* page-mapped|user walk MISMATCH" \
            qemu_run "mem: locked region, 0 faults" "MEM\] locked task [0-9]* exits: faults=0 " 120 \
            -smp 4 -global virtio-mmio.force-legacy=false \
            -drive file=$AZOS_OUT/build/disk-uhello.img,if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0
        # Read from the same boot (the walk line and the boot reservation
        # both precede the exit line that ended the row above).
        local huge_log="$CI_LOG_DIR/mem-locked-region-0-faults.log"
        printf "  %-26s" "mem: region in 2 MiB leaves..."
        if ! grep -aq "MM\] huge region: row [0-9]* (UHELLO.ELF) 4 MiB reserved at pa 0x[0-9a-f]*, mapped with 2 MiB leaves at exec" "$huge_log" 2>/dev/null; then
            bad; echo "      no boot-time reservation line — log kept: $huge_log"
        elif ! grep -aq "HUGE\] row [0-9]* region 0x[0-9a-f]*+4 MiB at pa 0x[0-9a-f]*: 2 of 2 2 MiB slots are level-1 leaves, 0 page-mapped, 0 unmapped; user walk ok" "$huge_log" 2>/dev/null; then
            bad; echo "      the exec-time walk did not find two level-1 leaves:"
            grep -a "HUGE\]" "$huge_log" | tr -d '\r' | sed 's|^|        |'
            echo "      log kept: $huge_log"
        else
            ok; rm -f "$huge_log"
        fi
        }
        par "mem: locked region, 0 faults" huge_rows
} # gate rows

# gate-slot: ktest_row_nodur 20
gate_rows_ktest_row_huge() {
    # A locked row's region is not written by an exec's admission (Kconfig
    # LOCKED_HUGE_LEAVES, riscv64): the ktest needs the option, so the kernel is
    # built from the primary ktest config with it on. Canary `arena-zero-early`:
    # the admission zeroes the region.
    ktest_row_huge() {
        local isa="$2" defc cfg
        defc="$(gate_defc rv "$KTEST_FEATS")"
        mkdir -p "$CI_LOG_DIR"
        cfg="$(cd "$CI_LOG_DIR" && pwd)/ktest-huge-${isa}.config"
        cp "${REPO_ROOT}/config/defconfigs/${defc}.config" "$cfg" \
            && echo "CONFIG_LOCKED_HUGE_LEAVES=y" >>"$cfg" \
            && (cd "$REPO_ROOT" && KCONFIG_CONFIG="$cfg" python3 -m olddefconfig >/dev/null 2>&1) \
            && grep -q "^CONFIG_LOCKED_HUGE_LEAVES=y" "$cfg" \
            || { printf "  %-26s" "$1..."; bad; echo "      could not make a Kconfig with LOCKED_HUGE_LEAVES on ($cfg)"; return; }
        KCONFIG_CONFIG="$cfg" ktest_row "$@"
    }
    par "ktest locked region admission (rv)" ktest_row_huge "ktest locked region admission (rv)" rv "" "" "" '^ok [0-9]+ - locked_region_is_not_zeroed_by_admission$'
    par "ktest locked region admission canary (rv)" ktest_row_huge "ktest locked region admission canary (rv)" rv "" "locked_region_is_not_zeroed_by_admission" "canary=arena-zero-early"
} # gate rows

# gate-slot: ktest_heap_guard_rv 25
gate_rows_ktest_row_objects() {
    # The desktop cells' object ceiling (MAX_MEMOBJS 512) on the gate's ktest cell: one Domain's 200 objects grow the
    # table past its boot segment, and a released object's reference never resolves again. The canary keeps the table at
    # its boot segment.
    KTEST_OBJECTS_RE='^ok [0-9]+ - two_hundred_objects_grow_the_table$'
    ktest_row_objects() { KCFG_TAG=objects KCFG_LINE="CONFIG_MAX_MEMOBJS=512" KCFG_GREP="CONFIG_MAX_MEMOBJS=512" ktest_row_cfgline "$@"; }
    par "ktest 200 objects (rv)" ktest_row_objects "ktest 200 objects (rv)" rv "" "" "" "$KTEST_OBJECTS_RE"
    par "ktest 200 objects (arm)" ktest_row_objects "ktest 200 objects (arm)" arm "" "" "" "$KTEST_OBJECTS_RE"
    par "ktest 200 objects, fixed table canary (arm)" ktest_row_objects "ktest 200 objects, fixed table canary (arm)" arm \
        ",memobj-table-fixed-canary" "+two_hundred_objects_grow_the_table"
} # gate rows

# gate-slot: x86_ktest_row_guardoff 45
gate_rows_ktest_objects_x86() {
    x86_ktest_row_objects() { KCFG_TAG=objects KCFG_LINE="CONFIG_MAX_MEMOBJS=512" x86_ktest_row_cfgline "$@"; }
    par "ktest 200 objects (x86)" x86_ktest_row_objects "ktest 200 objects (x86)" "" "" "" "" \
        '^ok [0-9]+ - two_hundred_objects_grow_the_table$'
} # gate rows

# gate-slot: ktest_heap_guard_rv 20
gate_rows_ktest_row_guardoff() {
    ktest_row_guardoff() { KCFG_TAG=guardoff KCFG_LINE="CONFIG_KHEAP_GUARD_N=y" KCFG_GREP="CONFIG_KHEAP_GUARD_N=y" ktest_row_cfgline "$@"; }
} # gate rows

# gate-slot: ktest_heap_guard_rv 40
gate_rows_ktest_heap_guard_off_canary_rv() {
    par "ktest heap guard off canary (rv)" ktest_row_guardoff "ktest heap guard off canary (rv)" rv "" "$KTEST_GUARD_OFF"
    par "ktest heap guard off canary (arm)" ktest_row_guardoff "ktest heap guard off canary (arm)" arm "" "$KTEST_GUARD_OFF"
} # gate rows

# gate-slot: ktest_row_bti 20
gate_rows_ktest_bti_guard_skipped_canary_arm_phase_arm() {
    par "ktest bti guard skipped canary (arm phase) (arm)" ktest_row_bti "ktest bti guard skipped canary (arm phase) (arm)" arm "" "cfi_kernel_text_is_branch_target_guarded cfi_branch_to_a_non_pad_raises_a_branch_target_exception" "canary=bti-guard-skip"
} # gate rows

# gate-slot: ktest_row_kasan 10
gate_rows_ktest_row_kasan() {
    # The shadow takes 1/8 of RAM (4096 of the 32768 pages at -m 128M), and memory admission needs the same
    # pages with it as without: at 128M the rv row had 0 pages to spare (need 15440, free 15440) and the arm
    # row 739. The plain rows spare 4375 (rv) pages; each 1 MiB of RAM adds about 223 free pages with the
    # shadow (256 * 7/8, less the frame descriptors), so 144M would leave 3568 and 160M leaves about 7100 (rv)
    # and 7900 (arm): the smallest 16 MiB step that clears what the plain rows spare. x86 runs on its own
    # larger default RAM and spares 29198 pages.
    ktest_row_kasan() { KCFG_TAG=kasan KCFG_LINE="CONFIG_KASAN=y" KCFG_GREP="CONFIG_KASAN=y" KTEST_QEMU_EXTRA="-m 160M" ktest_row_cfgline "$@"; }
    par "ktest kasan (arm)" ktest_row_kasan "ktest kasan (arm)" arm "" "" "" "$KTEST_KASAN_RE"
} # gate rows

# gate-slot: pi_heap_hold_row 50
gate_rows_tlb_ceiling_row() {
    # aarch64 without FEAT_TLBIRANGE, a ceiling of one page: the cross-CPU stale read of
    # `tlb_shootdown_cross_cpu` is answered by the whole-space broadcast; `tlb-local-only`
    # takes the broadcast away.
    tlb_ceiling_row() { # tlb_ceiling_row <label> <features> <expected not-ok names>
        local cfg
        mkdir -p "$CI_LOG_DIR"
        cfg="$(cd "$CI_LOG_DIR" && pwd)/$(printf '%s' "$1" | tr -c 'A-Za-z0-9' '-').config"
        cp "${REPO_ROOT}/config/defconfigs/$(gate_defc a64 "$KTEST_FEATS").config" "$cfg"
        printf 'CONFIG_TLB_FLUSH_CEILING_PAGES=1\nCONFIG_A64_TLBIRANGE_NEVER=y\n' >>"$cfg"
        if ! (cd "$REPO_ROOT" && KCONFIG_CONFIG="$cfg" python3 -m olddefconfig >/dev/null 2>&1) \
            || ! grep -q '^CONFIG_TLB_FLUSH_CEILING_PAGES=1$' "$cfg" || ! grep -q '^CONFIG_A64_TLBIRANGE_NEVER=y$' "$cfg"; then
            printf "  %-26s" "${1}..."; bad; echo "      $cfg: olddefconfig lost the row's options"; return
        fi
        KCONFIG_CONFIG="$cfg" AARCH64_CONFIG="$cfg" ktest_row "$1" arm "$2" "$3"
    }
    par "ktest tlb ceiling, whole-space broadcast (arm)" tlb_ceiling_row "ktest tlb ceiling, whole-space broadcast (arm)" "" ""
    par "ktest tlb ceiling, local-only canary (arm)" tlb_ceiling_row "ktest tlb ceiling, local-only canary (arm)" ",tlb-local-only" "tlb_shootdown_cross_cpu"
} # gate rows

# gate-slot: x86_ktest_row_guardoff 10
gate_rows_x86_ktest_row_guardoff() {
    x86_ktest_row_guardoff() { KCFG_TAG=guardoff KCFG_LINE="CONFIG_KHEAP_GUARD_N=y" x86_ktest_row_cfgline "$@"; }
} # gate rows

# gate-slot: x86_ktest_row_guardoff 40
gate_rows_ktest_heap_guard_off_canary_x86() {
    par "ktest heap guard off canary (x86)" x86_ktest_row_guardoff "ktest heap guard off canary (x86)" "" "$KTEST_GUARD_OFF"
} # gate rows

# gate-slot: x86_ktest_row_guardoff 60
gate_rows_x86_ktest_row_kasan_5g() {
    # The RAM ceiling over the 6 GiB a microvm of 5 GiB spans: the cell's own cuts them to one.
    x86_ktest_row_kasan_5g() {
        KTEST_QEMU_EXTRA="-m 5G" KCFG_TAG=kasan-6g KCFG_LINE=$'CONFIG_KASAN=y\nCONFIG_FW_MEM_CEILING_MIB=6144' x86_ktest_row_cfgline "$@"
    }
    par "ktest kasan above 4 GiB (x86)" x86_ktest_row_kasan_5g "ktest kasan above 4 GiB (x86)" "" "" "" "" \
        "$KTEST_KASAN_RE"$'\n^\\[MM\\] Boot direct map widened by 2 GiB to 0x180000000$'
} # gate rows

# gate-slot: x86_ktest_row_guardoff 80
gate_rows_x86_ktest_row_pks() {
    # Kconfig PT_PROTECTION (X86_PKS probe) on `-cpu max`, whose TCG offers PKS: the boot must
    # lock the pool ("write-protected", never the "not protected" line), the early ktest reads
    # CR4.PKS / IA32_PKRS and the page-table tags back, and the late one reads them on every CPU
    # (-smp 4: each secondary reports its own lock). A model without PKS fails the row on
    # purpose. The canary skips the lock: the early ktest fails.
    x86_ktest_row_pks() { X86_TCG="KVM offers a guest no supervisor protection keys" KCFG_TAG=pks KCFG_LINE="CONFIG_X86_PKS_PROBE=y" x86_ktest_row_cfgline "$@"; }
    par "ktest pt-protection (x86)" x86_ktest_row_pks "ktest pt-protection (x86)" "" "" "" "" \
        $'^\\[MM\\] page tables: kernel-root tables write-protected \\([0-9]+ pool pages\n^ok [0-9]+ - mm_pt_pool_is_write_protected$\n^ok [0-9]+ - mm_pt_pool_is_write_protected_on_every_cpu$\n^ok [0-9]+ - mm_pt_pool_refuses_a_store_outside_a_window$\n^ok [0-9]+ - mm_pt_protection_is_recorded$'
} # gate rows

# gate-slot: irq_order_row 20
gate_rows_irq_order_canary_refused_rv() {
    par -s "irq order: canary refused (rv)" irq_order_row rv qemu,irq-nomem-canary canary
    par -s "irq order: canary refused (arm)" irq_order_row arm qemu,irq-nomem-canary canary
} # gate rows

# gate-slot: irq_order_row 40
gate_rows_irq_order_canary_refused_x86() {
    par -s "irq order: canary refused (x86)" irq_order_row x86 irq-nomem-canary canary
    mem_locked_x86_row() { # mem_locked_x86_row <label> <features> <marker ERE>
        local label="$1" feats="$2" marker="$3" tag
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        tag="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-')"
        local log="$CI_LOG_DIR/x86-${tag}.log" kimg="$CI_LOG_DIR/kernel-x86-${tag}" disk="$CI_LOG_DIR/disk-x86-${tag}.img"
        x86_disk_prep "$AZOS_OUT/build/disk-x86_64-uhello.img" "$kimg" "$disk" "$feats" || return
        par_ready
        x86_qemu "$kimg" "$log" 120 "$marker|KERNEL PANIC|X86-TRAP\]|exec REFUSED" -smp 4 \
            -drive "file=$disk,if=none,format=raw,id=d0" -device virtio-blk-device,drive=d0 \
            || { rm -f "${kimg:?}" "${kimg:?}.features" "${disk:?}"; return; }
        rm -f "${kimg:?}" "${kimg:?}.features" "${disk:?}"
        if grep -aqE "$marker" "$log"; then ok; rm -f "${log:?}"; return; fi
        bad; echo "      no line matching /$marker/; the locked task's last lines:"
        grep -aE "MEM\]|X86-TRAP|KERNEL PANIC|exec REFUSED" "$log" | sed -n 1,5p | sed 's|^|        |'
        echo "      log kept: $log"
    }
    par "mem: locked row, zero faults (x86)" mem_locked_x86_row "mem: locked row, zero faults (x86)" mem-locked-smoke 'MEM\] locked task [0-9]* exits: faults=0 '
    par "mem: locked row canary (x86)" mem_locked_x86_row "mem: locked row canary (x86)" mem-locked-canary 'MEM\] locked task [0-9]* exits: faults=[1-9]'
} # gate rows

# gate-slot: dma_contig_row 10
gate_rows_dma_contig_row() {
    # ── topology: the DMA pool is reserved at admission, not estimated ──
    #
    # One `admit` (kernel/src/boot/topology.rs) serves the signed candidate
    # and the built-in topology, and RESERVES the DMA pool (a contiguous run,
    # `pmm::reserve_dma_pool`) instead of comparing it with the free total.
    # `dma-contig-canary` takes one free frame in every pool-length before the
    # boot's first admission reserves its pool, and gives them back when it
    # returns: the total still covers the pool and every row's budget, no free
    # run is as long as the pool.
    #   builtin — no signed set on the volume: the built-in topology's
    #             admission halts with "Memory admission REFUSED: DmaPool",
    #             its `free` at least its `need`;
    #   signed  — a bound signed set: the candidate is refused with
    #             Admission(Memory(DmaPool ..)) before it is published, one
    #             fallback-invalid record, and the built-in topology (the
    #             second admission, RAM whole again) installs with its pool.
    # Canary bucket: an admission that only compared the pool with the free
    # total (the old candidate estimate) admits both, so the built-in boot
    # prints the admitted line and the signed boot installs the signed files.
    dma_contig_row() { # <label> <isa: rv|arm> <mode: builtin|signed>
        local label="$1" isa="$2" mode="$3"
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        local slug kimg img why="" base ref need free rec floor installed crashed lastlog
        slug="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-' | sed 's/--*/-/g; s/^-//; s/-$//')"
        kimg="$CI_LOG_DIR/${slug}-kernel"; img="$CI_LOG_DIR/${slug}.img"
        topo_kernel "$isa" ",dma-contig-canary" "$kimg" || { bad; echo "      $isa kernel (qemu,dma-contig-canary) did not build"; return; }
        if [ "$mode" = signed ]; then
            if ! topo_prep "$isa" "$img"; then bad; echo "      make topo-volume failed"; rm -f "$kimg"; return; fi
        else
            base=$AZOS_OUT/build/disk.img; [ "$isa" = arm ] && base=$AZOS_OUT/build/disk-aarch64.img
            row_disk "$base" "$img"
        fi
        if [ "$mode" = signed ]; then
            topo_boot "$isa" "$kimg" "$img" "$CI_LOG_DIR/${slug}.log"
        else
            # Not `topo_boot`: it stops at "Topology installed", which the
            # built-in topology prints BEFORE its admission. Wait for the halt.
            log="$CI_LOG_DIR/${slug}.log"; rm -f "$log"; crashed=""
            par_ready
            if [ "$isa" = rv ]; then
                "$QEMU_RV" -machine virt -nographic -bios default -kernel "$kimg" -smp 2 \
                    -global virtio-mmio.force-legacy=false \
                    -drive file="$img",if=none,format=raw,id=hd0 \
                    -device virtio-blk-device,drive=hd0 </dev/null >"$log" 2>&1 &
            else
                "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 2 -nographic \
                    -kernel "$kimg" -global virtio-mmio.force-legacy=false \
                    -drive file="$img",if=none,format=raw,id=hd0 \
                    -device virtio-blk-device,drive=hd0 </dev/null >"$log" 2>&1 &
            fi
            local pid=$! i=0
            while [ "$i" -lt 120 ]; do
                grep -aqE "Memory admission REFUSED: .* — halting|TOPO\] Memory admission: [0-9]" "$log" 2>/dev/null && break
                grep -aqiE "panic|\[FATAL\]|AARCH64-TRAP\] unhandled" "$log" 2>/dev/null && break
                kill -0 "$pid" 2>/dev/null || break
                i=$((i + 1)); sleep 0.5
            done
            kill "$pid" 2>/dev/null; sleep 1; kill -0 "$pid" 2>/dev/null && kill -9 "$pid"; wait "$pid" 2>/dev/null
            grep -aqiE "panic|\[FATAL\]|AARCH64-TRAP\] unhandled" "$log" && crashed=1
        fi
        rm -f "$kimg" "$img"
        ref="$(grep -a "Memory admission REFUSED: DmaPool\|Admission(Memory(DmaPool" "$log" | sed -n '1s/.*DmaPool { need: \([0-9]*\), free: \([0-9]*\) }.*/\1 \2/p')"
        need="${ref% *}"; free="${ref#* }"
        if [ -n "$crashed" ]; then why="kernel crashed"
        elif ! grep -aq "\[CANARY\] dma-contig: [1-9][0-9]* of [0-9]* free frames taken" "$log"; then why="the canary did not fragment RAM"
        elif [ -z "$ref" ]; then why="no DmaPool refusal"
        elif [ "$free" -lt "$need" ]; then why="refused with free $free < need $need: not a contiguity refusal"
        elif [ "$mode" = builtin ]; then
            if ! grep -aqF "[TOPO] Memory admission REFUSED: DmaPool {" "$log"; then why="the built-in topology was not refused"
            elif grep -aq "TOPO\] Memory admission: [0-9]" "$log"; then why="the built-in topology was admitted"
            fi
        elif ! grep -aqF "[TOPO] REFUSED: the signed topology on the volume: Admission(Memory(DmaPool {" "$log"; then why="the candidate was not refused before it was published"
        elif ! grep -aqF "tasks, from the built-in topology in" "$log"; then why="the built-in topology was not installed"
        elif ! grep -aq "MM\] DMA pool: [0-9]* KiB reserved" "$log"; then why="the built-in topology has no DMA pool"
        elif [ "${rec% *}" != "1 2" ]; then why="SAFETY_TOPO_SOURCE records '$rec', not one fallback-invalid (2)"
        fi
        if [ -z "$why" ]; then
            ok; echo "      refused: need $need, free $free pages; $mode"; rm -f "$log"; return
        fi
        bad; echo "      $why"
        grep -a "\[TOPO\]\|\[CANARY\]" "$log" | tr -d '\r' | sed -n '1,6p' | sed 's/^/      /'
        echo "      log kept: $log"
    }
    par_row dma_contig_row "topology: DMA pool needs a run, built-in"         rv  builtin
    par_row dma_contig_row "topology: DMA pool needs a run, signed"           rv  signed
    par_row dma_contig_row "aarch64 topology: DMA pool needs a run, built-in" arm builtin
    par_row dma_contig_row "aarch64 topology: DMA pool needs a run, signed"   arm signed
} # gate rows

# gate-slot: trace_wx_row 10
gate_rows_trace_wx_row() {
    # The W^X canary. `trace-wx-canary` makes
    # the static-key patcher write a site through the EXECUTABLE text
    # mapping instead of its never-executable alias (azos_mm::text_poke).
    # W^X must refuse it: the boot dies on a kernel store fault, and the
    # fault names exactly the address the canary printed. A pass here is the
    # evidence that the read-execute mapping is not a writable path, so the
    # alias is the only one; the normal boot's `[TRACE] static keys: ...
    # text RX at N/N sites; alias ... mapped=false` line is its other half.
    trace_wx_row() { # trace_wx_row <label> <rv|arm>
        local label="$1" isa="$2"
        printf "  %-26s" "${label}..."
        local log="$CI_LOG_DIR/trace-wx-$isa.log" kimg="$CI_LOG_DIR/trace-wx-$isa.kernel" addr fault
        mkdir -p "$CI_LOG_DIR"; rm -f "$log" "$kimg"
        if [ "$isa" = rv ]; then
            kbuild "qemu,trace-wx-canary" || { bad; echo "      riscv64 canary kernel did not build"; return; }
            cp "$KERNEL" "$kimg"
            par_ready
            "$QEMU_RV" -machine virt -nographic -bios default -smp 4 -kernel "$kimg" </dev/null >"$log" 2>&1 &
        else
            a64_kbuild "qemu,trace-wx-canary" || { bad; echo "      aarch64 canary kernel did not build"; return; }
            cp "$A64_IMG" "$kimg"
            par_ready
            "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 4 -nographic -kernel "$kimg" </dev/null >"$log" 2>&1 &
        fi
        local pid=$! i=0
        while [ "$i" -lt 90 ] && ! grep -aq "FATAL" "$log" 2>/dev/null && kill -0 "$pid" 2>/dev/null; do
            i=$((i + 1)); sleep 1
        done
        sleep 1
        kill "$pid" 2>/dev/null; sleep 1; kill -0 "$pid" 2>/dev/null && kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
        rm -f "$kimg"
        addr="$(grep -a 'static-key W^X canary: writing ' "$log" | sed -n 's/.*writing \(0x[0-9a-f]*\) through the executable mapping.*/\1/p' | head -1 | tr -d '\r')"
        if [ "$isa" = rv ]; then
            fault="$(grep -a 'Store/AMO page fault at ' "$log" | sed -n 's/.*page fault at \(0x[0-9a-f]*\).*/\1/p' | head -1 | tr -d '\r')"
        else
            fault="$(grep -a 'aarch64 kernel page fault: write at ' "$log" | sed -n 's/.*write at \(0x[0-9a-f]*\).*/\1/p' | head -1 | tr -d '\r')"
        fi
        if [ -n "$addr" ] && [ "$addr" = "$fault" ] && grep -aq "FATAL" "$log" && ! grep -aq "\[TRACE\] static keys: " "$log"; then
            ok; echo "      the write through the executable mapping faulted at $addr"; rm -f "$log"
        else
            bad; echo "      canary write ${addr:-not printed}, store fault ${fault:-none}; log kept: $log"
        fi
    }
} # gate rows

# gate-slot: linux_hosted_fork_canary_nfc_ush_isa 10
gate_rows_linux_hosted_fork_canary_nfc_ush_isa() {
                    USH_KERNEL="$lx_rt_kn" USH_DISK=lxabi USH_FORBID="$RECOVERY_PROMPT_RE|lx: .* FAIL|SECCOMP" par_row ushell_row "linux: hosted fork canary $nfc ($ush_isa)" "$ush_isa" "$ush_feat,linux-abi-test,spawn-log,$nfc" PASS \
                        "$lx_rt_script" 150 "${lx_rt_markers[@]}" "capability template failed its seal: dropped, minted again"
} # gate rows

# gate-slot: linux_hosted_fork_canary_nfc_ush_isa_2 10
gate_rows_linux_hosted_fork_canary_nfc_ush_isa_2() {
                    # Red for its own reason: the template-seeded child's check.
                    USH_KERNEL="$lx_rt_kn" USH_DISK=lxabi USH_FORBID="$RECOVERY_PROMPT_RE|SECCOMP" par_row ushell_row "linux: hosted fork canary $nfc ($ush_isa)" "$ush_isa" "$ush_feat,linux-abi-test,spawn-log,$nfc" PASS \
                        "$lx_rt_script" 150 "hosted by the ring-3 runtime" "lx: fork shares the file offset ok" "lx: fork child holds only its row FAIL"
} # gate rows

# gate-slot: linux_hosted_fork_canary_nfc_ush_isa_3 10
gate_rows_linux_hosted_fork_canary_nfc_ush_isa_3() {
                    USH_KERNEL="$lx_rt_kn" USH_DISK=lxabi USH_FORBID="$RECOVERY_PROMPT_RE" par_row ushell_row "linux: hosted fork canary $nfc ($ush_isa)" "$ush_isa" "$ush_feat,linux-abi-test,spawn-log,$nfc" FAIL \
                        "$lx_rt_script" 150 "${lx_rt_markers[@]}"
} # gate rows

# gate-slot: linux_runtime_canary_in_kernel_personality_ush_isa 40
gate_rows_linux_fork_canary_child_beyond_its_row_ush_isa() {
        # Stage 3 canaries. `linux-abi-fork-canary` also grants a forked child
        # `/fat` read-write, which its row does not declare: the child's create
        # succeeds and the reseed marker is missing. `linux-abi-fp-canary`
        # stops a Linux task's per-task state following it: on riscv64 its FP
        # file, on aarch64 its TPIDR_EL0 (the FP file there is the kernel's
        # own lazy switch). With one hart the parent and its fork child, which
        # set different values, clobber each other's.
        USH_DISK=lxabi USH_FORBID="$RECOVERY_PROMPT_RE" par_row ushell_row "linux: fork canary, child beyond its row ($ush_isa)" "$ush_isa" "$ush_feat,linux-abi-fork-canary" FAIL \
            "lxhello
echo after-lx" 150 \
            "lx: fork child holds only its row ok"
} # gate rows

# gate-slot: linux_fork_child_mprotect_is_private_ush_isa 10
gate_rows_linux_fork_child_mprotect_is_private_ush_isa() {
        # A fork shares a read-only page with its child as
        # it is; the child's mprotect(RW) made the leaf writable in place and
        # its store landed in the parent's frame. LXHELLO forks after making a
        # page read-only; the child mprotects it read-write and stores, and
        # must read its own byte while the parent's stays. Canary
        # `mprotect-shared-canary` (the write bit set in place): the parent's
        # byte changes.
        USH_DISK=lxabi USH_FORBID="$RECOVERY_PROMPT_RE" par_row ushell_row "linux: fork child mprotect is private ($ush_isa)" "$ush_isa" "$ush_feat,linux-abi-test" PASS \
            "lxhello
echo after-lx" 150 \
            "lx: mprot: a fork child's mprotect(RW) write is its own ok" "lx: mprot: the parent's read-only page is unchanged ok"
        USH_DISK=lxabi USH_FORBID="$RECOVERY_PROMPT_RE" par_row ushell_row "linux: fork mprotect canary ($ush_isa)" "$ush_isa" "$ush_feat,linux-abi-test,mprotect-shared-canary" FAIL \
            "lxhello
echo after-lx" 150 \
            "lx: mprot: the parent's read-only page is unchanged ok"
} # gate rows

# gate-slot: linux_fork_child_mprotect_is_private_ush_isa 40
gate_rows_trace_static_key_w_x_canary_ush_isa() {
        par_row trace_wx_row "trace: static-key W^X canary ($ush_isa)" "$ush_isa"
} # gate rows

# gate-slot: boot_x86_64_desktop_reaches_the_shell 10
gate_rows_boot_x86_64_desktop_reaches_the_shell() {
    # The desktop is locked down (CONSOLE_LOCKDOWN): no kernel console task, so nobody prints "has the console", which only the
    # recovery task's watch says (kernel/src/console_mode.rs). The shell answering `desktop-ok` at the console is the proof.
    local locked="[CONSOLE] lockdown: no kernel console task"
    USH_X86_DEFCONFIG="$ush_desk_def" USH_QEMU_EXTRA="-m 1024M" USH_FORBID="$ush_desk_forbid" par_row ushell_row "boot: x86_64 desktop reaches the shell" x86 "" PASS \
        "$ush_desk_script" 150 "$locked" "desktop-ok"
    USH_X86_DEFCONFIG="$ush_desk_def" USH_QEMU_EXTRA="-m 1024M -append canary=storm-record-locked" USH_FORBID="$ush_desk_forbid" par_row ushell_row "boot: x86_64 desktop, durable refusal under a SpinLock" x86 "" PASS \
        "$ush_desk_script" 150 "$locked" "desktop-ok"
    USH_X86_DEFCONFIG="$ush_desk_def" USH_QEMU_EXTRA="-m 1024M -append canary=storm-record-locked,log-atomic-flush" USH_FORBID="$ush_desk_forbid" par_row ushell_row "boot: x86_64 desktop reaches the shell, canary" x86 "" FAIL \
        "$ush_desk_script" 150 "$locked" "desktop-ok"
} # gate rows

# gate-slot: mm_halt_row 10
gate_rows_mm_halt_row() {
    # A failed read-back of the page table stops the boot: the kernel text
    # left writable (`wx-skip`), RAM left executable (`nx-skip`) or the slid
    # image's data alias left mapped (`data-alias-keep`) halts after the
    # record. The canary `mm-fail-continue` lets the boot go on, so the row
    # that expects the halt must turn red.
    mm_halt_row() { # mm_halt_row <label> <rv|arm> <canaries> <PASS|FAIL> <read-back diagnostic>
        local label="$1" isa="$2" can="$3" expect="$4" diagnostic="$5" log kimg pid i=0
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        log="$CI_LOG_DIR/$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-').log"; kimg="$log.kernel"; rm -f "$log"
        case "$isa" in
        rv) kbuild "qemu" || { bad; echo "      riscv64 did not build"; return; }; cp "$KERNEL" "$kimg" ;;
        arm) a64_kbuild "qemu" || { bad; echo "      aarch64 did not build"; return; }; cp "$A64_IMG" "$kimg" ;;
        esac
        par_ready
        qemu_wait
        case "$isa" in
        rv) "$QEMU_RV" -machine virt -nographic -bios default -kernel "$kimg" -smp 4 -append "canary=$can" </dev/null >"$log" 2>&1 & ;;
        arm) "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 4 -nographic -kernel "$kimg" -append "canary=$can" </dev/null >"$log" 2>&1 & ;;
        esac
        pid=$!
        while [ "$i" -lt 120 ] && kill -0 "$pid" 2>/dev/null; do
            grep -aqE "halting the boot|Starting scheduler on boot CPU" "$log" 2>/dev/null && { sleep 3; break; }
            i=$((i + 1)); sleep 0.5
        done
        kill "$pid" 2>/dev/null; sleep 1; kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
        rm -f "$kimg"
        local halted=0 went_on=0
        grep -aq "page-table read-back failed" "$log" && halted=1
        grep -aq "Starting scheduler on boot CPU" "$log" && went_on=1
        if ! grep -aqF "$diagnostic" "$log"; then bad; echo "      missing '$diagnostic'; log kept: $log"
        elif [ "$expect" = PASS ] && [ "$halted" = 1 ] && [ "$went_on" = 0 ]; then ok; rm -f "$log"
        elif [ "$expect" = FAIL ] && [ "$halted" = 0 ] && [ "$went_on" = 1 ]; then ok; echo "      canary caught: the boot went on"; rm -f "$log"
        else bad; echo "      halted=$halted went_on=$went_on; log kept: $log"; fi
    }
} # gate rows

# gate-slot: mm_failed_w_x_read_back_halts_mm_isa 10
gate_rows_mm_failed_w_x_read_back_halts_mm_isa() {
        par_row mm_halt_row "mm: failed W^X read-back halts ($mm_isa)" "$mm_isa" "wx-skip" PASS '[MM] W^X FAILED:'
        par_row mm_halt_row "mm: failed NX read-back halts ($mm_isa)" "$mm_isa" "nx-skip" PASS '[MM] NX FAILED:'
        par_row mm_halt_row "mm: failed data-alias read-back halts ($mm_isa)" "$mm_isa" "data-alias-keep" PASS '[MM] FAILED: image data alias in the RAM map:'
        par_row mm_halt_row "mm: read-back halt canary ($mm_isa)" "$mm_isa" "wx-skip,mm-fail-continue" FAIL '[MM] W^X FAILED:'
} # gate rows

# gate-slot: perm_vdso_mprotect_refused_ush_isa 10
gate_rows_perm_vdso_mprotect_refused_ush_isa() {
        USH_DISK=lxabi USH_FORBID="$RECOVERY_PROMPT_RE" par_row ushell_row "perm: vdso mprotect refused ($ush_isa)" "$ush_isa" "qemu,linux-abi-test" PASS \
            "lxhello
echo after-lx" 150 \
            "lx: mprot: mprotect(RW) on the vDSO is refused ok" "lx: mprot: a store to the vDSO faults ok"
        USH_DISK=lxabi USH_FORBID="$RECOVERY_PROMPT_RE" par_row ushell_row "perm: vdso mprotect canary ($ush_isa)" "$ush_isa" "qemu,linux-abi-test,vdso-write-canary" FAIL \
            "lxhello
echo after-lx" 150 \
            "lx: mprot: mprotect(RW) on the vDSO is refused ok" "lx: mprot: a store to the vDSO faults ok"
} # gate rows

# gate-slot: rcfence_row 10
gate_rows_hwcap_word_row() {
# ── The vDSO hwcap word on riscv64 and aarch64 ─────────────
#
# x86_64's word is judged by its abitest row. Here: what the CPU model must
# publish is in the kernel's `[VDSO] hwcap=` line, abitest reads the same word
# in ring 3, and the kernel's SHA-256 took the path the word allows. A canary
# boots a CPU without the last feature asked for: only its absence may be red.
hwcap_word_row() { # hwcap_word_row <label> <isa: rv|arm> <cpu> <features> <sha256 path> [feature the canary must miss]
    local label="$1" isa="$2" cpu="$3" want="$4" sha="$5" miss="${6:-}"
    printf "  %-26s" "${label}..."
    mkdir -p "$CI_LOG_DIR"
    local slug log kcopy dcopy pid
    slug="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-' | sed 's/--*/-/g; s/^-//; s/-$//')"
    log="$ROW_DIR/${slug}.log"; kcopy="$ROW_DIR/kernel.img"; dcopy="$ROW_DIR/volume.img"
    if [ "$isa" = rv ]; then
        if ! kbuild "qemu"; then bad; echo "      riscv64 kernel (qemu) did not build"; return; fi
        cp "$KERNEL" "$kcopy"
        row_disk $AZOS_OUT/build/disk-abitest.img "$dcopy" || { bad; echo "      no abitest disk"; return; }
        par_ready
        "$QEMU_RV" -machine virt -cpu "$cpu" -nographic -bios default -kernel "$kcopy" -smp 4 \
            -global virtio-mmio.force-legacy=false \
            -drive file="$dcopy",if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
    else
        if ! a64_kbuild "qemu"; then bad; echo "      aarch64 kernel (qemu) did not build"; return; fi
        cp "$A64_IMG" "$kcopy"
        row_disk $AZOS_OUT/build/disk-aarch64-abitest.img "$dcopy" || { bad; echo "      no abitest disk"; return; }
        par_ready
        "$QEMU_A64" -M virt,gic-version=3 -cpu "$cpu" -smp 2 -nographic \
            -kernel "$kcopy" -global virtio-mmio.force-legacy=false \
            -drive file="$dcopy",if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
    fi
    pid=$!
    local i=0 fault='panic|\[FATAL\]|AARCH64-TRAP\] unhandled'
    while [ "$i" -lt 180 ]; do
        grep -aqE '\[ABITEST\] cpus=' "$log" 2>/dev/null && break
        grep -aqiE "$fault" "$log" 2>/dev/null && break
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 1
    done
    kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    rm -f "${kcopy:?}" "${dcopy:?}"
    local why="" kline kw uw n
    kline="$(grep -aoE '\[VDSO\] hwcap=[^[:cntrl:]]*' "$log" | sed -n 1p)"
    kw="$(printf '%s' "$kline" | sed -n 's/^\[VDSO\] hwcap=\(0x[0-9a-f]*\):.*/\1/p')"
    uw="$(grep -aoE '\[ABITEST\] hwcap=0x[0-9a-f]+' "$log" | sed -n '1s/.*=//p')"
    if grep -aqiE "$fault" "$log"; then why="the kernel faulted"
    elif [ -z "$kw" ]; then why="the kernel printed no [VDSO] hwcap= line"
    elif [ "$kw" != "$uw" ]; then why="ring 3 read hwcap ${uw:-nothing}, the kernel published $kw"
    else
        for n in $want; do
            printf ' %s \n' "${kline#*:}" | qgrep -qF " $n " || { why="hwcap lacks $n"; break; }
        done
        [ -n "$why" ] || grep -aqF "[CRYPTO] sha256 blocks: $sha" "$log" || why="the kernel's SHA-256 is not on '$sha'"
    fi
    if [ "$why" = "${miss:+hwcap lacks $miss}" ]; then ok; rm -f "${log:?}"; return; fi
    bad; echo "      ${why:-the canary CPU published $miss}${kline:+ ($kline)}"; echo "      log kept: $log"
}
par_row hwcap_word_row "hwcap: word and SHA-256 path (rv)"  rv  rv64            "zbb zbc" zbb
par_row hwcap_word_row "hwcap: Zknh SHA-256 path (rv)"      rv  rv64,zknh=true  "zbb zbc zknh" zknh
par_row hwcap_word_row "hwcap: no Zknh canary (rv)"         rv  rv64            "zbb zbc zknh" zknh zknh
par_row hwcap_word_row "hwcap: word and SHA-256 path (arm)" arm max,pauth=on    "crc32 aes pmull sha2 atomics" armv8-ce
par_row hwcap_word_row "hwcap: ARMv8.0 canary (arm)"        arm cortex-a72      "crc32 aes pmull sha2 atomics" armv8-ce atomics
} # gate rows

# gate-slot: reclaim_row 10
gate_rows_reclaim_row() {
# ── Reclaim under real pressure (config/fragments/overlays/reclaim.frag) ─────
#
# tools/gate/reclaim_row.py does `make defconfig-generic-sbc-<isa>-dev+qemu+reclaim`,
# `make build`, `make qemu`: MEMPRESS.ELF fills past the machine's RAM under a
# frame budget, so its pages go to the compressed pool and to the swap file, reads
# them back, round-trips a purgeable object and runs into its limit. The script
# holds the console and the swap file left on the volume to it: past RAM, contents,
# Rule::Compress and Rule::SwapOut verdicts, pressure told, no kill at the limit,
# nothing but ciphertext at rest; `kill-order` provokes the one memory kill (restores
# with no back-off, HVF) and its pressure must come first. Each canary must turn its own check red; the pinned rows
# make every Domain count as locked to the storm or to swap, and must be refused.
reclaim_row() { # reclaim_row <riscv64|aarch64|x86_64> <scenario> <label> [CONFIG_X=y the built cell must hold]
    local isa="$1" scenario="$2" label="$3" out
    printf "  %-26s" "${label}..."
    mkdir -p "$CI_LOG_DIR"
    out="$CI_LOG_DIR/reclaim-$isa-$scenario.out"
    par_ready
    if AZOS_OUT="$AZOS_OUT" CI_LOG_DIR="$CI_LOG_DIR" GATE_PGROUP_DIR="$GATE_PGROUP_DIR" \
        python3 "$REPO_ROOT/tools/gate/reclaim_row.py" "$isa" "$scenario" ${4:+"$4"} >"$out" 2>&1; then
        ok; rm -f "$out"
    else
        bad; sed 's/^/      /' "$out"
    fi
}
host_row_reclaim_judge() {
    local label="reclaim: the row's judge" out
    printf "  %-26s" "${label}..."
    if out="$(python3 "$REPO_ROOT/tools/gate/reclaim_row.py" --self-test 2>&1)"; then ok; else bad; printf '%s\n' "$out" | sed 's/^/      /'; fi
}
par "reclaim: the row's judge" host_row_reclaim_judge
par -s "reclaim: x86_64 RAM floor canary" reclaim_row x86_64 ram-floor-canary "reclaim: x86_64 RAM floor canary"
par -s "reclaim: aarch64 compaction clears a block" reclaim_row aarch64 compact "reclaim: aarch64 compaction clears a block"
par -s "reclaim: aarch64 compaction canary" reclaim_row aarch64 compact-canary "reclaim: aarch64 compaction canary"
} # gate rows

# gate-slot: reclaim_row 20
gate_rows_numa_boot_row() {
# ── Memory nodes from the device tree ──
#
# `numa_boot_row` boots the plain kernel on a QEMU machine of two `-numa` nodes, one CPU and half the RAM each: the
# boot says it read two nodes from the device tree, every CPU is placed, and it reaches the scheduler. `one`: the same
# kernel on a machine with no `-numa`, which says nothing of nodes (the row's control: a kernel that printed the line
# whatever the tree said would fail it).
numa_boot_row() { # numa_boot_row <label> <rv|arm> <two|one>
    local label="$1" isa="$2" mode="$3" kimg log pid i why="" mib=512 node
    printf "  %-26s" "${label}..."
    mkdir -p "$ROW_DIR"
    kimg="$ROW_DIR/numa-$isa-$mode.kernel"; log="$ROW_DIR/numa-$isa-$mode.log"
    if [ "$isa" = arm ]; then
        a64_kbuild "qemu" || { bad; echo "      aarch64 kernel (--features qemu) did not build"; return; }
        cp "$A64_IMG" "$kimg"; mib=1024
    else
        kbuild "qemu" || { bad; echo "      riscv64 kernel (--features qemu) did not build"; return; }
        cp "$KERNEL" "$kimg"
    fi
    node=$((mib / 2))
    local -a nodes=()
    [ "$mode" = two ] && nodes=(-object "memory-backend-ram,id=m0,size=${node}M" -object "memory-backend-ram,id=m1,size=${node}M"
        -numa node,nodeid=0,cpus=0,memdev=m0 -numa node,nodeid=1,cpus=1,memdev=m1)
    par_ready
    qemu_wait
    if [ "$isa" = arm ]; then
        "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 2 -m "${mib}M" -nographic -kernel "$kimg" \
            ${nodes[@]+"${nodes[@]}"} </dev/null >"$log" 2>&1 &
    else
        "$QEMU_RV" -machine virt -nographic -bios default -kernel "$kimg" -smp 2 -m "${mib}M" \
            ${nodes[@]+"${nodes[@]}"} </dev/null >"$log" 2>&1 &
    fi
    pid=$!
    for ((i = 0; i < 120; i++)); do
        grep -aqF 'Starting scheduler on boot CPU' "$log" 2>/dev/null && break
        grep -aqiE 'panic|\[FATAL\]|AARCH64-TRAP\] unhandled' "$log" 2>/dev/null && break
        kill -0 "$pid" 2>/dev/null || break
        sleep 0.5
    done
    sleep 1
    kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    rm -f "$kimg"
    grep -aqF 'Starting scheduler on boot CPU' "$log" || why="the boot did not reach the scheduler"
    grep -aqiE 'panic|\[FATAL\]|AARCH64-TRAP\] unhandled' "$log" && why="kernel panic or fatal exception"
    if [ "$mode" = two ]; then
        grep -aqF '[MM] NUMA: 2 node(s) from the device tree' "$log" || why="no '[MM] NUMA: 2 node(s) from the device tree'"
        grep -aqF 'some ranges had no room' "$log" && why="a node's memory range found no room"
        grep -aqF 'CPU(s) the firmware does not place' "$log" && why="a CPU the tree places was left on node 0"
    else
        grep -aqF '[MM] NUMA:' "$log" && why="a machine with no nodes said: $(grep -a -m1 -F '[MM] NUMA:' "$log" | tr -d '\r')"
    fi
    if [ -z "$why" ]; then ok; rm -f "$log"; return; fi
    bad; echo "      $why"; echo "      log kept: $log"
}
par "mm: two -numa nodes from the device tree (arm)" numa_boot_row "mm: two -numa nodes from the device tree (arm)" arm two
par "mm: no -numa, no nodes said (arm)" numa_boot_row "mm: no -numa, no nodes said (arm)" arm one
par "mm: two -numa nodes from the device tree (rv)" numa_boot_row "mm: two -numa nodes from the device tree (rv)" rv two
} # gate rows

# gate-slot: reclaim_rc_isa_past_ram_swap_purge_pressure 10
gate_rows_reclaim_rc_isa_past_ram_swap_purge_pressure() {
    par -s "reclaim: $rc_isa past RAM, swap, purge, pressure" reclaim_row "$rc_isa" pass "reclaim: $rc_isa past RAM, swap, purge, pressure"
    par -s "reclaim: $rc_isa pinned page never compressed" reclaim_row "$rc_isa" pinned-storm "reclaim: $rc_isa pinned page never compressed"
    par -s "reclaim: $rc_isa pinned page never swapped" reclaim_row "$rc_isa" pinned-swap "reclaim: $rc_isa pinned page never swapped"
} # gate rows

# gate-slot: reclaim_aarch64_rc_case 10
gate_rows_reclaim_aarch64_rc_case() {
    par -s "reclaim: aarch64 $rc_case" reclaim_row aarch64 "$rc_case" "reclaim: aarch64 $rc_case"
} # gate rows

# gate-slot: thp_host_row 110
gate_rows_compact_pass_canaries() {
    host_job mutant_row "mm: compaction pass moves a pinned space canary" compact-pass-ignores-pinned
    host_job mutant_row "mm: compaction pass moves a page without its bytes canary" compact-pass-no-copy
    host_job thp_host_canary_row "mm: parked block walk canary" parked-walk-waits-canary section_skips_parked_block
} # gate rows

# gate-slot: host_cfg_row 350
gate_rows_file_page_under_the_old_name_canary() {
host_job mutant_row "file: a page read under the old name is kept canary" memobj-fill-of-the-old-name
host_job mutant_row "pmm: shared run past its holder canary" shared-run-asks-one-page
host_job mutant_row "mm: unmap includes faults canary" charge-unmap-includes-fault
host_job mutant_row "mm: exit timed before lock canary" exit-timed-before-lock
host_job mutant_row "mm: exit holds summed canary" exit-holds-summed
host_job mutant_row "mm: exit counts partial window canary" exit-counts-partial-window
} # gate rows

# gate-slot: reclaim_topology_rows 10
gate_rows_reclaim_topology_rows() {
# The reclaim cell with rows added to its signed topology (tools/gate/reclaim_row.py TOPOLOGY_ROWS), one boot each.
# swap-volume: swap on the fixed extents of an azvol volume on a GPT partition of the boot disk; every check of the
# plain row but the file at rest; its canary flips what the medium gives back.
# Last resort: PRESSD parks and MEMPRESS holds critical pressure. Skipping the
# kernel's last resort leaves MEMPRESS alive. In both boots the shell answers.
par -s "reclaim: aarch64 swap on an azvol volume" reclaim_row aarch64 swap-volume "reclaim: aarch64 swap on an azvol volume"
par -s "reclaim: aarch64 swap on an azvol volume canary" reclaim_row aarch64 swap-volume-canary "reclaim: aarch64 swap on an azvol volume canary"
# covers: CONFIG_PRESSURE_FREEZE_TEST test
par -s "reclaim: aarch64 last resort ends the listed Domain" reclaim_row aarch64 last-resort "reclaim: aarch64 last resort ends the listed Domain" CONFIG_PRESSURE_FREEZE_TEST=y
par -s "reclaim: aarch64 last resort canary" reclaim_row aarch64 last-resort-canary "reclaim: aarch64 last resort canary"
} # gate rows

# gate-slot: host_cfg_row 351
gate_rows_decided_memory() {
    host_job mutant_row "mm: spawn census misses shared text canary" template-hit-invisible
    host_job mutant_row "mm: direct map ignores CPU leaf support canary" direct-map-ignores-leaf-support
    host_job mutant_row "mm: a zero run consumes cache frames canary" kept-image-keeps-zeros
    host_job mutant_row "mm: lease index loses its high bit canary" lease-index-bit-short
    host_job mutant_row "mm: device window covers a live stack canary" window-over-live-stack
    host_job mutant_row "mm: cached text misses the drawn address canary" template-misses-destination
    host_job mutant_row "mm: cached text skips private read-only data canary" template-skips-readonly
    host_job mutant_row "mm: cached text loses its content stamp canary" template-skips-verification
    host_job mutant_row "mm: image draw omits the upper band canary" image-omits-upper-band
    host_job mutant_row "mm: device window covers a moved image canary" window-over-moved-image
    host_job mutant_row "mm: large leaves cost an extra table canary" direct-pool-counts-extra-table
    host_job mutant_row "mm: direct map skips supported large leaves canary" direct-map-skips-gigapages
    host_job mutant_row "mm: partial hole drops its neighbours canary" direct-hole-drops-neighbours
    host_job mutant_row "mm: exhausted lease slot is reused canary" lease-reuses-exhausted-slot
} # gate rows
