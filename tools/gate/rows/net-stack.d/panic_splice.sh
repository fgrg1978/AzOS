# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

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
