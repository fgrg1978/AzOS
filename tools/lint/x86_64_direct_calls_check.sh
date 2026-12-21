#!/bin/bash
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#
# A call whose target the linker knows is a direct call in the x86_64 kernel.
#
#   bash tools/lint/x86_64_direct_calls_check.sh <kernel ELF>
#   bash tools/lint/x86_64_direct_calls_check.sh --self-test
#
# The position-independent kernel (Kconfig KASLR, `kaslr_rustflags` in
# tools/build/kconfig_to_cargo.py) reaches a symbol of another crate through
# the GOT unless its flags make that symbol local. Under the retpoline thunks
# (X86_MIT_SPECTRE_V2 = probe) such a call is `lea f(%rip), %r11; call
# __x86_indirect_thunk_r11` once the linker has relaxed the GOT load: a direct
# call that pays the retpoline. Without the thunks it is `call *f@GOTPCREL`,
# which stays an indirect call where the linker could not relax it. Refused:
#   - a call or jmp to the thunk whose %r11 was last set, in the same
#     function, by a RIP-relative `lea` (the target is a link-time constant);
#   - `call`/`jmp *disp(%rip)` whose slot lies in `.got`, a call the linker
#     could not relax (a static holding a function pointer is not refused);
#   - a `.plt` section;
#   - an indirect call or jmp with the `notrack` prefix (3E, which
#     llvm-objdump does not print): the kernel builds without jump tables
#     and clears IA32_S_CET.NO_TRACK_EN, so none is emitted and none is honoured.
# A call through a function pointer or a vtable keeps the thunk. Not seen: a
# link-time target first put in another register and copied into %r11.
#
# Exit status: 0 clean, 1 a refused site, 2 cannot run.

set -u

OBJDUMP="${OBJDUMP:-$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin/llvm-objdump}"
[ -x "$OBJDUMP" ] || { echo "x86_64_direct_calls_check: llvm-objdump not found: $OBJDUMP" >&2; exit 2; }

check() { # check <ELF>: the verdict on stdout, the exit status as above
    local elf="$1" dis verdict
    dis="$("$OBJDUMP" -d --no-show-raw-insn --demangle "$elf" 2>/dev/null)"
    [ -n "$dis" ] || { echo "x86_64_direct_calls_check: empty disassembly of $elf" >&2; return 2; }
    if "$OBJDUMP" -h "$elf" 2>/dev/null | awk '$2 == ".plt" || $2 == ".plt.got" { f = 1 } END { exit !f }'; then
        echo "x86_64_direct_calls_check: $elf has a PLT"
        return 1
    fi
    local got
    got="$("$OBJDUMP" -h "$elf" 2>/dev/null | awk '$2 == ".got" { print $4, $3 }')"
    verdict="$(printf '%s\n' "$dis" | awk -v got="$got" '
        function hex16(h) { sub(/^0x/, "", h); h = tolower(h); while (length(h) < 16) h = "0" h; return h }
        BEGIN {
            # .got as [lo, hi) in fixed-width hex: string order is address order.
            if (split(got, g, " ") == 2) {
                lo = hex16(g[1]); n = length(lo); carry = 0; hi = ""; sz = hex16(g[2])
                for (i = n; i >= 1; i--) {
                    d = index("0123456789abcdef", substr(lo, i, 1)) + index("0123456789abcdef", substr(sz, i, 1)) - 2 + carry
                    carry = int(d / 16); hi = substr("0123456789abcdef", d % 16 + 1, 1) hi
                }
            }
        }
        /^[0-9a-f]+ <.*>:$/ { fn = substr($0, index($0, "<") + 1); sub(/>:$/, "", fn); r11 = ""; next }
        index($0, "\t") == 0 || index($0, ":") == 0 { next }
        {
            ins = substr($0, index($0, ":") + 1); gsub(/^[ \t]+/, "", ins)
            split(ins, w, /[ \t]+/); op = w[1]
            if ((op ~ /^(callq?|jmpq?)$/) && ins ~ /__x86_indirect_thunk/) {
                thunk++
                if (r11 ~ /^leaq?[ \t]+-?0x[0-9a-f]+\(%rip\), %r11/) {
                    bad++; t = r11; sub(/^[^<]*</, "", t); sub(/>.*$/, "", t)
                    if (shown < 8) { print "    " op " to the thunk with a link-time target in " substr(fn, 1, 120) ": " t; shown++ }
                }
            } else if ((op ~ /^(callq?|jmpq?)$/) && ins ~ /\*-?0x[0-9a-f]+\(%rip\)/ && lo != "") {
                a = ins; sub(/^.*# /, "", a); sub(/[ \t<].*$/, "", a); a = hex16(a)
                if (a >= lo && a < hi) {
                    bad++
                    if (shown < 8) { print "    " op " through a GOT slot in " substr(fn, 1, 120) ": " ins; shown++ }
                }
            }
            body = ins; sub(/[ \t]*[#<].*$/, "", body)
            # Only an instruction that writes %r11 (not test, cmp, bt, push).
            if (op !~ /^(test|cmp|bt|push)/ && (body ~ /,[ \t]*%r11d?$/ || body ~ /^popq?[ \t]+%r11$/)) r11 = ins
        }
        END { printf "summary %d %d\n", bad + 0, thunk + 0 }')"
    local notrack
    notrack="$("$OBJDUMP" -d "$elf" 2>/dev/null | grep -E '^ *[0-9a-f]+:[[:space:]]+3e( [0-9a-f]{2})+[[:space:]]+(callq?|jmpq?)[[:space:]]+\*')"
    if [ -n "$notrack" ]; then
        echo "x86_64_direct_calls_check: $elf: $(printf '%s\n' "$notrack" | grep -c .) notrack indirect branch(es):"
        printf '%s\n' "$notrack" | sed -n 1,8p | sed 's|^|    |'
        return 1
    fi
    local bad thunks
    bad="$(printf '%s\n' "$verdict" | sed -n 's/^summary \([0-9]*\) .*/\1/p')"
    thunks="$(printf '%s\n' "$verdict" | sed -n 's/^summary [0-9]* \([0-9]*\)$/\1/p')"
    if [ "${bad:-0}" -ne 0 ]; then
        echo "x86_64_direct_calls_check: $elf: $bad call site(s) with a link-time target go through the thunk or a slot:"
        printf '%s\n' "$verdict" | grep -v '^summary '
        return 1
    fi
    echo "x86_64_direct_calls_check: clean ($thunks thunk site(s), every one through a pointer loaded at run time)"
    return 0
}

if [ "${1:-}" = --self-test ]; then
    CC="${CC:-clang}"
    command -v "$CC" >/dev/null 2>&1 || { echo "x86_64_direct_calls_check: --self-test needs an assembler ($CC)" >&2; exit 2; }
    t="$(mktemp -d "${TMPDIR:-/tmp}/x86_64_direct_calls_check.XXXXXX")"; trap 'rm -rf "$t"' EXIT
    LLD="${LLD:-$(dirname "$OBJDUMP")/rust-lld}"
    [ -x "$LLD" ] || { echo "x86_64_direct_calls_check: --self-test needs a linker: $LLD" >&2; exit 2; }
    asm() { # asm <name> <body>: a linked x86_64 ELF at $t/<name>.o (slot addresses are final)
        printf '%s\n' "$2" >"$t/$1.s"
        "$CC" -target x86_64-unknown-none-elf -c "$t/$1.s" -o "$t/$1.obj" 2>"$t/$1.err" \
            && "$LLD" -flavor gnu -e caller -o "$t/$1.o" "$t/$1.obj" 2>>"$t/$1.err" \
            || { echo "x86_64_direct_calls_check: --self-test cannot build: $(cat "$t/$1.err")" >&2; exit 2; }
    }
    thunk='__x86_indirect_thunk_r11: jmp *%r11
callee: ret'
    asm clean "$thunk
caller: call callee
 movq 8(%rdi), %r11
 testq %r11, %r11
 call __x86_indirect_thunk_r11
 movq %rsi, %r11
 jmp __x86_indirect_thunk_r11
 call *hook(%rip)
.data
hook: .quad callee"
    asm lea "$thunk
caller: leaq callee(%rip), %r11
 movq %rdi, %rax
 testq %r11, %r11
 call __x86_indirect_thunk_r11"
    asm got "$thunk
caller: call *slot(%rip)
 ret
.section .got, \"aw\"
slot: .quad callee"
    asm notrack "$thunk
caller: notrack jmp *%rax"
    fail=0
    check "$t/clean.o" >/dev/null; [ $? -eq 0 ] || { echo "self-test: the clean object was refused"; fail=1; }
    check "$t/lea.o" >/dev/null; [ $? -eq 1 ] || { echo "self-test: a lea-loaded thunk call passed"; fail=1; }
    check "$t/got.o" >/dev/null; [ $? -eq 1 ] || { echo "self-test: a call through a GOT slot passed"; fail=1; }
    check "$t/notrack.o" >/dev/null; [ $? -eq 1 ] || { echo "self-test: a notrack jmp passed"; fail=1; }
    [ "$fail" -eq 0 ] && echo "x86_64_direct_calls_check: self-test ok (pointer calls pass; a lea-loaded thunk call, a GOT-slot call and a notrack jmp fail)"
    exit "$fail"
fi

ELF="${1:-}"
[ -n "$ELF" ] && [ -f "$ELF" ] || { echo "x86_64_direct_calls_check: no ELF: '$ELF'" >&2; exit 2; }
check "$ELF"
exit $?
