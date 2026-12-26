# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# Function definitions only: gen_driver.py puts each where the driver has its `#@fn` line.

# `tcp: accept via ring:` (abitest): a listener bound at create, then one
# ring enter carries a connect to it and an accept on it; the accept's
# completion holds the new Cap<Socket> and a byte crosses. Every one of its
# checks must print and pass: a kernel with no network prints none of them.
# The check is abitest's own mode, taken when its disk carries TCPRING.ON:
# the general abitest rows never run it.
tcp_ring_mark() { # <disk image>
    local m="$CI_LOG_DIR/TCPRING.ON"
    printf 'tcp accept via ring\n' > "$m" && mcopy -o -i "$1" "$m" ::TCPRING.ON 2>/dev/null
}

panic_splice_judge() { # panic_splice_judge <log, \r stripped>: "<whole|spliced|nopanic> <parked n/m|none> <live|dead>"
    local log="$1" rep=whole pk n=0 fl=dead b nb w
    for w in '!!! KERNEL PANIC !!!' \
             '  panic-splice-smoke: deliberate panic while another CPU floods the console' \
             '  hart=0 task=splice-panic'; do
        grep -aqxF -- "$w" "$log" || rep=spliced
    done
    grep -aqxE '\[PANIC\] policy=(reset|contain) verdict=reset reason=[a-z0-9-]+' "$log" || rep=spliced
    grep -aqxE '  at kernel/src/smokes/panic_splice_smoke\.rs:[0-9]+' "$log" || rep=spliced
    # The report's first trace, whatever a splice left of it: any fragment
    # only the panic handler prints.
    local frag='!!! K\|KERNEL PA\|verdict=\|deliberate panic\|pstore record written\|Crash counter = '
    grep -aq "$frag" "$log" || rep=nopanic
    # `n/m`, then `:<ids>` of the CPUs that did not park.
    pk="$(grep -a '^\[PANIC\] other CPUs parked: ' "$log" | sed -n \
        -e '1s/^\[PANIC\] other CPUs parked: \([0-9]*\/[0-9]*\) (not parked: cpu \([0-9 ]*\);.*/\1:\2/p' \
        -e '1s/^\[PANIC\] other CPUs parked: \([0-9]*\/[0-9]*\)$/\1/p' | sed -n 1p)"
    [ -n "$pk" ] || pk=none
    n="$(grep -ac '^\[FLOOD\] [0-9]\{6\} ' "$log")"
    b="$(grep -an "$frag" "$log" | sed -n '1s/:.*//p')"
    if [ -n "$b" ] && [ "$n" -ge 150 ]; then
        nb="$(sed -n "1,$((b - 1))p" "$log" | grep -avc '^$')"
        sed -n "1,$((b - 1))p" "$log" | grep -av '^$' | sed -n "$((nb > 4 ? nb - 4 : 1)),\$p" \
            | qgrep -aq '\[FLOOD\]' && fl=live
    fi
    echo "$rep $pk $fl"
}

# panic_splice_verdict <label-free want: pass|stop|splice> <judge output>: empty = as wanted
panic_splice_verdict() {
    local want="$1" got="$2"
    case "$want" in
        pass)   [ "$got" = "whole 1/2:2 live" ] || echo "want whole 1/2:2 live, got: $got" ;;
        stop)   [ "$got" = "whole 0/2:1 2 live" ] || echo "want whole 0/2:1 2 live (canary), got: $got" ;;
        splice) case "$got" in "spliced "*" live") ;; *) echo "want spliced live (canary), got: $got" ;; esac ;;
        fatal)  [ "$got" = "whole 1/2:2 live rec" ] || echo "want whole 1/2:2 live rec, got: $got" ;;
        fatalskip) case "$got" in "whole none live rec"|"spliced none live rec") ;; *) echo "want none live rec (canary), got: $got" ;; esac ;;
        fatalnorec) [ "$got" = "whole 1/2:2 live norec" ] || echo "want whole 1/2:2 live norec (canary: no RAM record), got: $got" ;;
        nested) [ "$got" = "1 1 0" ] || echo "want 1 1 0 (one banner, the nested line, no crash counter), got: $got" ;;
        rereport) [ "$got" = "2 0 1" ] || echo "want 2 0 1 (canary: the report again), got: $got" ;;
        hold)   [ "$got" = "report line reboot" ] || echo "want report line reboot, got: $got" ;;
    esac
}

# The `[FATAL]` halt paths (a kernel page fault, an
# unhandled trap) take the panic path's quiesce too (`panic::halt_begin`, on
# every ISA): the same smoke in its `canary=panic-splice-fatal` mode, where
# the culprit reads an unmapped stack guard page instead of panicking. Read
# by `fatal_splice_judge`: the ISA's `[FATAL] ... kernel page fault` line
# whole, the `[PANIC] other CPUs parked: 1/2 (not parked: cpu 2; ...)` line
# only `halt_begin` prints, and the flood live up to the report.
#   want fatal      whole 1/2:2 live rec
#   want fatalskip  with canary panic-quiesce-skip: no parked line (`none`)
#   want fatalnorec with canary halt-record-skip: no line left in the RAM record for the next boot
fatal_splice_judge() { # fatal_splice_judge <log, \r stripped>: "<whole|spliced|nofatal> <parked n/m|none> <live|dead> <rec|norec>"
    local log="$1" rep=whole pk n=0 fl=dead b nb rec=norec
    grep -aq '^\[PANIC\] pstore record written: [0-9]* bytes' "$log" && rec=rec
    grep -aqxE '\[FATAL\] (Kernel page fault on CPU 0 .* initiating shutdown|(aarch64|x86_64) kernel page fault: read/exec at 0x[0-9a-f]+ \((elr|rip)=0x[0-9a-f]+[ ,].*\))' "$log" || rep=spliced
    local frag='\[FATAL\]\|\[PAGE FAULT\] CPU\|kernel page fault'
    grep -aq "$frag" "$log" || rep=nofatal
    pk="$(grep -a '^\[PANIC\] other CPUs parked: ' "$log" | sed -n \
        -e '1s/^\[PANIC\] other CPUs parked: \([0-9]*\/[0-9]*\) (not parked: cpu \([0-9 ]*\);.*/\1:\2/p' \
        -e '1s/^\[PANIC\] other CPUs parked: \([0-9]*\/[0-9]*\)$/\1/p' | sed -n 1p)"
    [ -n "$pk" ] || pk=none
    n="$(grep -ac '^\[FLOOD\] [0-9]\{6\} ' "$log")"
    b="$(grep -an "$frag" "$log" | sed -n '1s/:.*//p')"
    if [ -n "$b" ] && [ "$n" -ge 150 ]; then
        nb="$(sed -n "1,$((b - 1))p" "$log" | grep -avc '^$')"
        sed -n "1,$((b - 1))p" "$log" | grep -av '^$' | sed -n "$((nb > 6 ? nb - 6 : 1)),\$p" \
            | qgrep -aq '\[FLOOD\]\|\[PANIC-SPLICE\] culprit faulting' && fl=live
    fi
    echo "$rep $pk $fl $rec"
}

# A panic inside the panic handler prints one line
# and reboots or halts (kernel/src/panic.rs `nested`). It used to run the
# whole report again, each pass one handler deeper on the stack, with nothing
# to stop it. The same smoke in its `canary=panic-nested` mode panics once
# more inside the report, after the hart/task line. Read by `nested_judge`:
# "<banners> <nested lines> <crash counter lines>".
#   want nested    1 1 0: one report, cut where it panicked, then the line
#   want rereport  with canary panic-nested-report the report runs again to
#                  its end, as before: 2 0 1
nested_judge() { # nested_judge <log, \r stripped>
    echo "$(grep -acxF '!!! KERNEL PANIC !!!' "$1") $(grep -acxE '\[PANIC\] panic inside the panic handler at kernel/src/smokes/panic_splice_smoke\.rs:[0-9]+: no second report; (halted|rebooting in [0-9]+ ms)' "$1") $(grep -ac 'Crash counter = ' "$1")"
}

# splice_judge_for <want> <log>: the judge a want reads with. `hold` (a panic inside a UART hold) reads what came out whole, and
# `nested` if the handler panicked. The reboot may already be printing the next boot's report, so nothing is counted.
splice_judge_for() {
    case "$1" in
        fatal*) fatal_splice_judge "$2" ;;
        nested|rereport) nested_judge "$2" ;;
        hold)
            local got=""
            grep -aqxF '  panic-splice-smoke: a panic inside a console hold' "$2" && got="report"
            grep -aqxF '[PANIC-SPLICE] a kernel line after the claim' "$2" && got="$got line"
            grep -aqxF '[PANIC] Rebooting in 200 ms...' "$2" && got="$got reboot"
            grep -aqF 'panic inside the panic handler' "$2" && got="$got nested"
            echo "$got" ;;
        *)      panic_splice_judge "$2" ;;
    esac
}
