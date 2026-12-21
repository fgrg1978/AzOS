# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# gate-slot: formal_tlc_mm 10
gate_rows_formal_tlc_mm() {
# TLC: the TLA+ memory-model spec (formal/tla/mm.tla) must pass its config, and every
# mm_mut_*.cfg (one injected defect each) must be rejected for the invariant named on its
# `expect:` line. The checker is `tlc` on PATH, or `java -jar $TLA2TOOLS_JAR` with a Java
# that runs (`java -version` exits 0). Neither: a SKIP line, counted neither way.
if ci_row_begin "formal: TLC mm"; then
printf "  %-26s" "formal: TLC mm..."
tlc_jar="${TLA2TOOLS_JAR:-}"
if command -v tlc >/dev/null 2>&1; then
    tlc_run() { tlc "$@"; }
elif [ -n "$tlc_jar" ] && [ -f "$tlc_jar" ] && command -v java >/dev/null 2>&1 \
     && java -version >/dev/null 2>&1; then
    tlc_run() { java -jar "$tlc_jar" "$@"; }
fi
if ! type tlc_run >/dev/null 2>&1; then
    skip_row; echo "skip: no TLC"
else
    tlc_meta="$(mktemp -d)"
    tlc_bad=""
    tlc_out="$(cd "${REPO_ROOT}/formal/tla" && tlc_run -workers auto -metadir "$tlc_meta/base" \
        -config mm.cfg mm.tla 2>&1)"
    printf '%s\n' "$tlc_out" | qgrep -qF "No error has been found" || tlc_bad="mm.cfg"
    for tlc_cfg in "${REPO_ROOT}"/formal/tla/mm_mut_*.cfg; do
        tlc_name="$(basename "$tlc_cfg")"
        tlc_want="$(sed -n 's/^\\\* expect: //p' "$tlc_cfg")"
        tlc_out="$(cd "${REPO_ROOT}/formal/tla" && tlc_run -workers auto -metadir "$tlc_meta/$tlc_name" \
            -config "$tlc_name" mm.tla 2>&1)"
        printf '%s\n' "$tlc_out" | qgrep -qF "Invariant ${tlc_want} is violated" \
            || tlc_bad="$tlc_bad $tlc_name"
    done
    rm -rf "$tlc_meta"
    if [ -z "$tlc_bad" ]; then
        ok
    else
        bad; echo "      TLC did not behave as expected for:$tlc_bad"
    fi
fi
fi; ci_row_end

# TLC: the TLA+ QSBR spec (formal/tla/qsbr.tla) must pass its config, and every
# qsbr_mut_*.cfg (one injected defect each) must be rejected for the invariant named on its
# `expect:` line. The checker is `tlc` on PATH, or `java -jar $TLA2TOOLS_JAR` with a Java
# that runs (`java -version` exits 0). Neither: a SKIP line, counted neither way.
if ci_row_begin "formal: TLC qsbr"; then
printf "  %-26s" "formal: TLC qsbr..."
tlc_jar="${TLA2TOOLS_JAR:-}"
if command -v tlc >/dev/null 2>&1; then
    tlc_run() { tlc "$@"; }
elif [ -n "$tlc_jar" ] && [ -f "$tlc_jar" ] && command -v java >/dev/null 2>&1 \
     && java -version >/dev/null 2>&1; then
    tlc_run() { java -jar "$tlc_jar" "$@"; }
fi
if ! type tlc_run >/dev/null 2>&1; then
    skip_row; echo "skip: no TLC"
else
    tlc_meta="$(mktemp -d)"
    tlc_bad=""
    tlc_out="$(cd "${REPO_ROOT}/formal/tla" && tlc_run -workers auto -metadir "$tlc_meta/base" \
        -config qsbr.cfg qsbr.tla 2>&1)"
    printf '%s\n' "$tlc_out" | qgrep -qF "No error has been found" || tlc_bad="qsbr.cfg"
    for tlc_cfg in "${REPO_ROOT}"/formal/tla/qsbr_mut_*.cfg; do
        tlc_name="$(basename "$tlc_cfg")"
        tlc_want="$(sed -n 's/^\\\* expect: //p' "$tlc_cfg")"
        tlc_out="$(cd "${REPO_ROOT}/formal/tla" && tlc_run -workers auto -metadir "$tlc_meta/$tlc_name" \
            -config "$tlc_name" qsbr.tla 2>&1)"
        printf '%s\n' "$tlc_out" | qgrep -qF "Invariant ${tlc_want} is violated" \
            || tlc_bad="$tlc_bad $tlc_name"
    done
    rm -rf "$tlc_meta"
    if [ -z "$tlc_bad" ]; then
        ok
    else
        bad; echo "      TLC did not behave as expected for:$tlc_bad"
    fi
fi
fi; ci_row_end

# TLC: the TLA+ class-dispatch spec (formal/tla/sched_dispatch.tla) must pass its config, and every
# sched_dispatch_mut_*.cfg (one injected defect each) must be rejected for the invariant named on its
# `expect:` line. The checker is `tlc` on PATH, or `java -jar $TLA2TOOLS_JAR` with a Java
# that runs (`java -version` exits 0). Neither: a SKIP line, counted neither way.
if ci_row_begin "formal: TLC sched_dispatch"; then
printf "  %-26s" "formal: TLC sched_dispatch..."
tlc_jar="${TLA2TOOLS_JAR:-}"
if command -v tlc >/dev/null 2>&1; then
    tlc_run() { tlc "$@"; }
elif [ -n "$tlc_jar" ] && [ -f "$tlc_jar" ] && command -v java >/dev/null 2>&1 \
     && java -version >/dev/null 2>&1; then
    tlc_run() { java -jar "$tlc_jar" "$@"; }
fi
if ! type tlc_run >/dev/null 2>&1; then
    skip_row; echo "skip: no TLC"
else
    tlc_meta="$(mktemp -d)"
    tlc_bad=""
    tlc_out="$(cd "${REPO_ROOT}/formal/tla" && tlc_run -workers auto -metadir "$tlc_meta/base" \
        -config sched_dispatch.cfg sched_dispatch.tla 2>&1)"
    printf '%s\n' "$tlc_out" | qgrep -qF "No error has been found" || tlc_bad="sched_dispatch.cfg"
    for tlc_cfg in "${REPO_ROOT}"/formal/tla/sched_dispatch_mut_*.cfg; do
        tlc_name="$(basename "$tlc_cfg")"
        tlc_want="$(sed -n 's/^\\\* expect: //p' "$tlc_cfg")"
        tlc_out="$(cd "${REPO_ROOT}/formal/tla" && tlc_run -workers auto -metadir "$tlc_meta/$tlc_name" \
            -config "$tlc_name" sched_dispatch.tla 2>&1)"
        printf '%s\n' "$tlc_out" | qgrep -qF "Invariant ${tlc_want} is violated" \
            || tlc_bad="$tlc_bad $tlc_name"
    done
    rm -rf "$tlc_meta"
    if [ -z "$tlc_bad" ]; then
        ok
    else
        bad; echo "      TLC did not behave as expected for:$tlc_bad"
    fi
fi
fi; ci_row_end

# TLC: the TLA+ priority-inheritance spec (formal/tla/pi_graph.tla) must pass its config, and every
# pi_graph_mut_*.cfg (one injected defect each) must be rejected for the invariant named on its
# `expect:` line. The checker is `tlc` on PATH, or `java -jar $TLA2TOOLS_JAR` with a Java
# that runs (`java -version` exits 0). Neither: a SKIP line, counted neither way.
if ci_row_begin "formal: TLC pi_graph"; then
printf "  %-26s" "formal: TLC pi_graph..."
tlc_jar="${TLA2TOOLS_JAR:-}"
if command -v tlc >/dev/null 2>&1; then
    tlc_run() { tlc "$@"; }
elif [ -n "$tlc_jar" ] && [ -f "$tlc_jar" ] && command -v java >/dev/null 2>&1 \
     && java -version >/dev/null 2>&1; then
    tlc_run() { java -jar "$tlc_jar" "$@"; }
fi
if ! type tlc_run >/dev/null 2>&1; then
    skip_row; echo "skip: no TLC"
else
    tlc_meta="$(mktemp -d)"
    tlc_bad=""
    tlc_out="$(cd "${REPO_ROOT}/formal/tla" && tlc_run -workers auto -metadir "$tlc_meta/base" \
        -config pi_graph.cfg pi_graph.tla 2>&1)"
    printf '%s\n' "$tlc_out" | qgrep -qF "No error has been found" || tlc_bad="pi_graph.cfg"
    for tlc_cfg in "${REPO_ROOT}"/formal/tla/pi_graph_mut_*.cfg; do
        tlc_name="$(basename "$tlc_cfg")"
        tlc_want="$(sed -n 's/^\\\* expect: //p' "$tlc_cfg")"
        tlc_out="$(cd "${REPO_ROOT}/formal/tla" && tlc_run -workers auto -metadir "$tlc_meta/$tlc_name" \
            -config "$tlc_name" pi_graph.tla 2>&1)"
        printf '%s\n' "$tlc_out" | qgrep -qF "Invariant ${tlc_want} is violated" \
            || tlc_bad="$tlc_bad $tlc_name"
    done
    rm -rf "$tlc_meta"
    if [ -z "$tlc_bad" ]; then
        ok
    else
        bad; echo "      TLC did not behave as expected for:$tlc_bad"
    fi
fi
fi; ci_row_end

# TLC: the TLA+ IPC call-record spec (formal/tla/ipc_call.tla) must pass its config, and every
# ipc_call_mut_*.cfg (one injected defect each) must be rejected for the invariant named on its
# `expect:` line. The checker is `tlc` on PATH, or `java -jar $TLA2TOOLS_JAR` with a Java
# that runs (`java -version` exits 0). Neither: a SKIP line, counted neither way.
if ci_row_begin "formal: TLC ipc_call"; then
printf "  %-26s" "formal: TLC ipc_call..."
tlc_jar="${TLA2TOOLS_JAR:-}"
if command -v tlc >/dev/null 2>&1; then
    tlc_run() { tlc "$@"; }
elif [ -n "$tlc_jar" ] && [ -f "$tlc_jar" ] && command -v java >/dev/null 2>&1 \
     && java -version >/dev/null 2>&1; then
    tlc_run() { java -jar "$tlc_jar" "$@"; }
fi
if ! type tlc_run >/dev/null 2>&1; then
    skip_row; echo "skip: no TLC"
else
    tlc_meta="$(mktemp -d)"
    tlc_bad=""
    tlc_out="$(cd "${REPO_ROOT}/formal/tla" && tlc_run -workers auto -metadir "$tlc_meta/base" \
        -config ipc_call.cfg ipc_call.tla 2>&1)"
    printf '%s\n' "$tlc_out" | qgrep -qF "No error has been found" || tlc_bad="ipc_call.cfg"
    for tlc_cfg in "${REPO_ROOT}"/formal/tla/ipc_call_mut_*.cfg; do
        tlc_name="$(basename "$tlc_cfg")"
        tlc_want="$(sed -n 's/^\\\* expect: //p' "$tlc_cfg")"
        tlc_out="$(cd "${REPO_ROOT}/formal/tla" && tlc_run -workers auto -metadir "$tlc_meta/$tlc_name" \
            -config "$tlc_name" ipc_call.tla 2>&1)"
        printf '%s\n' "$tlc_out" | qgrep -qF "Invariant ${tlc_want} is violated" \
            || tlc_bad="$tlc_bad $tlc_name"
    done
    rm -rf "$tlc_meta"
    if [ -z "$tlc_bad" ]; then
        ok
    else
        bad; echo "      TLC did not behave as expected for:$tlc_bad"
    fi
fi
fi; ci_row_end
} # gate rows

