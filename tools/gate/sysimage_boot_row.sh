#!/bin/bash
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#
# Boot a system built with Kconfig SHARED_SYSIMAGE and judge the sealed system
# image from its console.
#
#   tools/gate/sysimage_boot_row.sh <riscv64|aarch64|x86_64> <kernel> <volume> <mode>
#
# shared:   the boot prints `[SYSIMG] /fat/SYSIMG.ELF sealed`, and the first two
#           clients report their window: each `client window <va> -> PA <pa>,
#           text <va> -> PA <pa>` read back from its own page table, the two
#           lines equal (two processes, the same physical frames). Both also say, again from their own tables, that the pages
#           the image calls them through are sealed; a kernel booted with `SYSIMG_APPEND=canary=sysimage-calls-writable`
#           fails there and nowhere else. No client is
#           refused, no program faults, and the boot reaches the user shell. On aarch64 the
#           CPU has BTI, so the text of the window reads back guarded.
# tampered: one byte of SYSIMG.ELF's text is flipped on a copy of the volume.
#           The boot must refuse the file by its digest, leave a decision record
#           of it (`refusal recorded (BootChain stage 7, receipt N)`), refuse a
#           client by name (`it names another system image`, or `maps none`),
#           and still start the component manager, which is always static. A
#           kernel built with `sysimage-boot-unverified-canary` keeps the file,
#           one booted with `SYSIMG_APPEND=canary=sysimage-unrecorded` records
#           nothing: both fail.
# std:      two programs on std run over STDIMG.ELF: the package installer, which
#           the component manager starts, and `why list`, typed at the shell. Each
#           reports its window, the two lines equal. SYSIMG_CLIENTS (the
#           `clients.tsv` of the build) gives the pages of each that no other
#           process shares, printed beside those of its static build and fewer.
# std-tampered: the flipped byte is STDIMG.ELF's. The boot refuses that file and
#           the installer by name; SYSIMG.ELF stays sealed and the shell runs.
# std-missing: STDIMG.ELF is deleted from a copy of the volume. The boot refuses it as missing and records that, SYSIMG.ELF
#           stays sealed, the component manager names the package installer it could not start, `why list` typed at the shell
#           is refused by name and the shell prompts again. With `SYSIMG_APPEND=canary=sysimage-unrecorded` nothing is recorded.
# places:   `shared`, booted twice. In each boot every client has its window where the
#           boot placed the image; between the boots each image moved, and the clients' own code did
#           not always move by one distance. A third boot settles a draw that came twice. A kernel booted with
#           `SYSIMG_APPEND=canary=sysimage-place-fixed` fails: the images stay.
# late-seed: a Hardened preset (`sysimage_system.sh <isa> <dir> <preset>`) with no virtio-rng, whose CPU source first answers
#           after the boot sources were asked. The boot waits for it, both images are sealed at a place drawn for them and
#           the package installer, a client, starts. With `SYSIMG_APPEND=canary=entropy-cpu-skip` it never answers: this fails.
# memory:   what the images give back. The free pages of the machine are read at the prompt, with one `cat` (a program on std)
#           waiting on a pipe and with four, here and on the same system with every program static (SYSIMG_STATIC, its kernel
#           and its volume). The four must cost fewer pages over the image, by half of what `clients.tsv` says one saves.
# cats:     one system of `memory`: prints its three readings.
#
# Exit status 0 = the judgement holds. SYSIMG_WAIT_S bounds the boot (default
# 120 s); the log is kept in $SYSIMG_LOG_DIR (default: a fresh directory under
# $TMPDIR). SYSIMG_RAM is the machine's RAM, the configuration's RAM_SIZE (default
# 256M). One QEMU at a time; needs no `timeout`.

set -u

isa="${1:-}"; kernel="${2:-}"; volume="${3:-}"; mode="${4:-}"
usage="usage: $0 <riscv64|aarch64|x86_64> <kernel> <volume> <shared|tampered|std|std-tampered|std-missing|places|late-seed|memory|cats>"
case "$isa" in riscv64|aarch64|x86_64) ;; *) echo "$usage" >&2; exit 2 ;; esac
case "$mode" in shared|tampered|std|std-tampered|std-missing|places|late-seed|memory|cats) ;; *) echo "$usage" >&2; exit 2 ;; esac
image=SYSIMG.ELF
which=0
[ "${mode#std}" = "$mode" ] || { image=STDIMG.ELF; which=1; }
[ -f "$kernel" ] && [ -f "$volume" ] || { echo "sysimage row ($isa): no kernel or volume" >&2; exit 2; }

logdir="${SYSIMG_LOG_DIR:-$(mktemp -d "${TMPDIR:-/tmp}/sysimg-$isa.XXXXXX")}"
mkdir -p "$logdir"

if [ "$mode" = places ]; then
    say() { echo "sysimage row ($isa, $mode): $*"; }
    # Where boot $1 placed the image $2, and the same for every client that logged its window.
    place() { tr -d '\r' <"$logdir/boot$1/$isa-shared.log" | sed -n "s|.*\[SYSIMG\] /fat/$2 placed at \(0x[0-9a-f]*\)\$|\1|p" | sed -n 1p; }
    moved() { cat "$logdir"/boot*/"$isa-shared.log" | tr -d '\r' | sed -n 's|.*\[SYSIMG\] client program moved \(0x[0-9a-f]*\),.*|\1|p' | sort -u; }
    stays() { # <image>
        local all; all="$(for b in $boots; do place "$b" "$1"; done)"
        [ "$(printf '%s\n' "$all" | sort -u | grep -c .)" -lt 2 ]
    }
    boots=""
    for b in 1 2 3; do
        SYSIMG_LOG_DIR="$logdir/boot$b" bash "$0" "$isa" "$kernel" "$volume" shared || exit 1
        boots="$boots $b"
        for f in SYSIMG.ELF:0 STDIMG.ELF:1; do
            at="$(place "$b" "${f%:*}")"
            [ -n "$at" ] || { say "boot $b does not say where ${f%:*} is"; exit 1; }
            others="$(tr -d '\r' <"$logdir/boot$b/$isa-shared.log" | grep "\[SYSIMG\] client window .*, image ${f#*:}\$" | grep -vF "client window $at ->")"
            [ -z "$others" ] || { say "a client of boot $b has ${f%:*} at another place than $at: $others"; exit 1; }
        done
        [ "$b" = 1 ] && continue
        stays SYSIMG.ELF || stays STDIMG.ELF || break
    done
    fail=0
    for f in SYSIMG.ELF STDIMG.ELF; do
        if stays "$f"; then say "$f is at the same place in every boot: $(place 1 "$f")"; fail=1
        else echo "$f:$(for b in $boots; do printf ' %s' "$(place "$b" "$f")"; done)"; fi
    done
    [ "$(moved | grep -c .)" -ge 2 ] || { say "the clients' own code always moved by the same distance: $(moved)"; fail=1; }
    [ "$fail" = 0 ] || echo "  logs: $logdir"
    exit "$fail"
fi

if [ "$mode" = memory ]; then
    fail=0
    say() { echo "sysimage row ($isa, $mode): $*"; fail=1; }
    saves="$(awk -F'\t' '$1 == "STDIMG.ELF" && $2 == "CAT.ELF" { print $4 - $3 }' "${SYSIMG_CLIENTS:?}")"
    [ "${saves:-0}" -gt 0 ] || { say "clients.tsv gives no page saved by CAT.ELF"; exit 1; }
    shared="$(SYSIMG_LOG_DIR="$logdir/shared" bash "$0" "$isa" "$kernel" "$volume" cats)" || { echo "$shared"; exit 1; }
    # Unquoted: a kernel and a volume here, three numbers of each system below.
    static="$(SYSIMG_LOG_DIR="$logdir/static" bash "$0" "$isa" ${SYSIMG_STATIC:?} cats)" || { echo "$static"; exit 1; }
    grep -aq '\[SYSIMG\] /fat/STDIMG.ELF sealed' "$logdir/shared/$isa-cats.log" || say "the first system has no image of std"
    grep -aq '\[SYSIMG\] /fat/' "$logdir/static/$isa-cats.log" && say "the second system has a shared image"
    set -- $shared $static
    echo "pages free at the prompt, with one cat, with four: $1 $2 $3 over the images, $4 $5 $6 static"
    echo "one cat takes $(($1 - $2)) pages over the image and $(($4 - $5)) static, four take $(($1 - $3)) and $(($4 - $6)); with four, the system on the images has $(($3 - $6)) more pages free"
    [ $((2 * ($4 - $6 - $1 + $3))) -ge "$saves" ] || say "four programs do not save half of the $saves pages one of them should"
    [ "$fail" = 0 ] || echo "  logs: $logdir"
    exit "$fail"
fi

disk="$logdir/disk.img"
cp "$volume" "$disk"
if [ "${mode%tampered}" != "$mode" ]; then
    mcopy -o -i "$disk" "::$image" "$logdir/$image" || { echo "sysimage row: the volume has no $image"; exit 1; }
    # Flip the last byte of the text, before the relocation table: the layout
    # and the table hold and only the digest tells.
    python3 - "$logdir/$image" <<'EOF'
import struct
import sys
p = sys.argv[1]
d = bytearray(open(p, "rb").read())
phoff, = struct.unpack_from("<Q", d, 32)
size, count = struct.unpack_from("<HH", d, 54)
text = next(h for h in (struct.unpack_from("<IIQQQQ", d, phoff + size * i) for i in range(count)) if h[:2] == (1, 5))
d[text[2] + text[5] - 1] ^= 0xff
open(p, "wb").write(d)
EOF
    mcopy -o -i "$disk" "$logdir/$image" "::$image"
fi
if [ "$mode" = std-missing ]; then
    mdel -i "$disk" "::$image" || { echo "sysimage row: the volume has no $image"; exit 1; }
fi

blk=(-drive "file=$disk,if=none,format=raw,id=hd0" -device virtio-blk-device,drive=hd0)
if [ "$mode" = late-seed ]; then : "${SYSIMG_APPEND:=canary=entropy-cpu-late}"; else blk+=(-device virtio-rng-device); fi
case "$isa" in
    riscv64) qemu="$(dirname "$0")/qemu_rv.py"; args=(-machine virt -nographic -bios default -m "${SYSIMG_RAM:-256M}" -smp 4 -global virtio-mmio.force-legacy=false "${blk[@]}" -kernel "$kernel") ;;
    aarch64) qemu="$(dirname "$0")/qemu_a64.py"; args=(-M virt,gic-version=3 -cpu max -smp 2 -m "${SYSIMG_RAM:-256M}" -nographic -global virtio-mmio.force-legacy=false "${blk[@]}" -kernel "$kernel") ;;
    x86_64) qemu="$(dirname "$0")/qemu_x86.py"; args=(--tcg -M microvm -cpu max -smp 2 -m "${SYSIMG_RAM:-256M}" -nographic -no-reboot -device isa-debug-exit,iobase=0xf4,iosize=0x04 "${blk[@]}" -kernel "$kernel") ;;
esac
# HVF gives an arm guest no entropy instruction.
[ "$mode-$isa" = late-seed-aarch64 ] && args=(--tcg "${args[@]}")

log="$logdir/$isa-$mode.log"
[ -n "${SYSIMG_APPEND:-}" ] && args+=(-append "$SYSIMG_APPEND")
keys=/dev/null
types() { [ "$mode" = std ] || [ "$mode" = std-missing ] || [ "$mode" = cats ]; }
if types; then
    keys="$(mktemp -d "$logdir/keys.XXXXXX")/fifo"
    mkfifo "$keys" || { echo "sysimage row: mkfifo failed"; exit 1; }
fi
"$qemu" "${args[@]}" <"$keys" >"$log" 2>&1 &
pid=$!
types && exec 9>"$keys"
type_line() {
    local i
    for ((i = 0; i < ${#1}; i++)); do printf '%s' "${1:i:1}" >&9; sleep 0.02; done
    printf '\r' >&9
}
# How many lines of the log match $1.
said() { tr -d '\r' <"$log" | grep -acE "$1"; }
# Type the line $1 and wait, a minute at most, until $3 lines of the log match $2.
ask() {
    local i
    type_line "$1"
    for ((i = 0; i < 120; i++)); do
        [ "$(said "$2")" -ge "$3" ] && return
        sleep 0.5
    done
    return 1
}
job_re='^\[[12]\]( [0-9]+)+$'
free_re='^memory/pages_free = [0-9]+$'
# The window lines of the image under test, as each client read them back.
windows() { grep -a '\[SYSIMG\] client window' "$log" | tr -d '\r' | grep ", image $which\$" | sed -n 1,2p; }
prompts() { grep -ao 'azos\$ ' "$log" 2>/dev/null | grep -c .; }
refused_re='names (a system image and this kernel maps none|another system image)'
typed=0
before=0
wait_s="${SYSIMG_WAIT_S:-120}"
i=0
while [ "$i" -lt $((wait_s * 2)) ]; do
    case "$mode" in
        shared) [ "$(prompts)" -ge 1 ] && break ;;
        tampered) grep -aqE "$refused_re" "$log" 2>/dev/null && break ;;
        late-seed) grep -aqE '\[compmgr\] settled |\[SYSIMG\] /fat/[A-Z]+\.ELF REFUSED' "$log" 2>/dev/null && break ;;
        std-tampered) [ "$(prompts)" -ge 1 ] && grep -aqE "$refused_re" "$log" && break ;;
        std)
            if [ "$typed" = 1 ]; then
                [ "$(prompts)" -ge 2 ] && [ "$(windows | grep -c .)" -ge 2 ] && break
            elif [ "$(prompts)" -ge 1 ] && grep -aq '\[pkgd\] AzOS package installer' "$log"; then
                before="$(windows | grep -c .)"
                type_line "why list"
                typed=1
            fi ;;
        cats) [ "$(prompts)" -ge 1 ] && grep -aq '\[compmgr\] settled ' "$log" && break ;;
        std-missing)
            if [ "$typed" = 1 ]; then
                [ "$(prompts)" -ge 2 ] && break
            elif [ "$(prompts)" -ge 1 ] && grep -aq '\[compmgr\] spawn-refused PKGD\.ELF ' "$log"; then
                type_line "why list"
                typed=1
            fi ;;
    esac
    grep -aqE 'EXCEPTION\]|\[FATAL\]|PANIC' "$log" 2>/dev/null && break
    sleep 0.5
    i=$((i + 1))
done
if [ "$mode" = cats ] && [ "$(prompts)" -ge 1 ]; then
    n=0
    for line in "" 'sleep 900 | cat &' 'sleep 900 | cat | cat | cat &'; do
        [ -z "$line" ] || ask "$line" "$job_re" "$n" || break
        n=$((n + 1))
        sleep "${SYSIMG_REST_S:-5}"
        ask 'inspect memory/pages_free' "$free_re" "$n" || break
    done
fi
sleep 2
kill "$pid" 2>/dev/null
wait "$pid" 2>/dev/null
types && exec 9>&-

fail=0
say() { echo "sysimage row ($isa, $mode): $*"; fail=1; }
if [ "$mode" = late-seed ]; then
    grep -aqE '\[ENTROPY\] pool seeded after [0-9]+ ms of waiting' "$log" || say "the boot did not wait for the seed"
    grep -aqE "$refused_re|\[SYSIMG\] /fat/[A-Z]+\.ELF REFUSED" "$log" && say "a client or an image was refused"
    for f in SYSIMG.ELF STDIMG.ELF; do
        grep -aq "\[SYSIMG\] /fat/$f sealed" "$log" || say "$f was not sealed at boot"
    done
    grep -aqE '\[compmgr\] start PKGD\.ELF tid=[1-9]' "$log" || say "the package installer did not start"
elif [ "$mode" = std-missing ]; then
    grep -aq "\[SYSIMG\] /fat/$image REFUSED: the file is missing or unreadable; its clients are refused" "$log" || say "the missing image was not refused as missing"
    grep -aqE 'refusal recorded \(BootChain stage [0-9]+, receipt [1-9]' "$log" || say "the refusal left no decision record"
    grep -aq '\[SYSIMG\] /fat/SYSIMG.ELF sealed' "$log" || say "the other image was not sealed"
    [ -z "$(windows)" ] || say "a client mapped the missing image"
    grep -aqE '\[compmgr\] spawn-refused PKGD\.ELF tid=0 code=-[1-9]' "$log" || say "the component manager did not name the package installer it could not start"
    grep -aq '\[pkgd\] AzOS package installer' "$log" && say "a client of the missing image ran"
    [ "$typed" = 1 ] || say "nothing was typed: no prompt, or the installer was not refused"
    grep -aqE 'sh: why: [a-z]' "$log" || say "the shell did not name the program it could not start"
    [ "$(prompts)" -ge 2 ] || say "the shell did not prompt again after the refusal"
    grep -aq 'Killing user task' "$log" && say "a program faulted: $(grep -a 'PAGE FAULT\] CPU' "$log" | sed -n 1p)"
elif [ "$mode" = cats ]; then
    [ "$(said "$job_re")" -eq 2 ] || say "the two pipelines did not start"
    [ "$(said "$free_re")" -eq 3 ] || say "the free pages were not read three times"
    grep -aq 'Killing user task' "$log" && say "a program faulted: $(grep -a 'PAGE FAULT\] CPU' "$log" | sed -n 1p)"
    [ "$fail" != 0 ] || tr -d '\r' <"$log" | grep -aE "$free_re" | sed 's/.* = //'
elif [ "$mode" = shared ] || [ "$mode" = std ]; then
    grep -aq "\[SYSIMG\] /fat/$image sealed" "$log" || say "the image was not sealed at boot"
    lines="$(windows)"
    [ "$(printf '%s\n' "$lines" | grep -c .)" -eq 2 ] || say "fewer than two clients mapped the window"
    [ "$(printf '%s\n' "$lines" | sort -u | grep -c .)" -eq 1 ] || say "two clients map different frames: $lines"
    [ "$isa" != aarch64 ] || [ "$(printf '%s\n' "$lines" | grep -c ", guarded, image $which\$")" -eq 2 ] || say "the image's text is not held to its landing pads: $lines"
    calls="$(grep -a '\[SYSIMG\] client calls' "$log" | tr -d '\r' | grep ", image $which\$" | sed -n 1,2p)"
    [ "$(printf '%s\n' "$calls" | grep -c " sealed, image $which\$")" -eq 2 ] || say "a client can write the addresses its image calls it at: ${calls:-no client reports them}"
    printf '%s\n' "$lines" | grep -q 'PA 0x0,' && say "a window page read back unmapped"
    grep -aqE "$refused_re|\[SYSIMG\] /fat/[A-Z]+\.ELF REFUSED" "$log" && say "a client or an image was refused"
    grep -aq 'azos\$ ' "$log" || say "the boot did not reach the user shell"
    grep -aq 'Killing user task' "$log" && say "a program faulted: $(grep -a 'PAGE FAULT\] CPU' "$log" | sed -n 1p)"
    if [ "$mode" = std ]; then
        [ "$typed" = 1 ] || say "the package installer or the shell did not start"
        [ "$before" = 1 ] || say "$before std clients before the second program was typed, not 1"
        [ "$(prompts)" -ge 2 ] || say "the second program did not return to the shell"
        for p in PKGD.ELF WHY.ELF; do
            read -r own alone <<EOF
$(awk -F'\t' -v p="$p" '$1 == "STDIMG.ELF" && $2 == p { print $3, $4 }' "${SYSIMG_CLIENTS:?}")
EOF
            if [ -n "$own" ] && [ "$own" -lt "$alone" ]; then echo "$p: $own pages of its own, $alone in its static build"
            else say "$p has ${own:-no} pages of its own, ${alone:-none} in its static build"; fi
        done
    fi
else
    grep -aq "\[SYSIMG\] /fat/$image REFUSED: the file is not the image this build sealed" "$log" || say "the tampered image was not refused by its digest"
    [ -z "$(windows)" ] || say "a client mapped the tampered image"
    grep -aqE "$refused_re" "$log" || say "no client was refused by name"
    if [ "$mode" = std-tampered ]; then
        grep -aq '\[pkgd\] AzOS package installer' "$log" && say "a client of the refused image ran"
        grep -aq '\[SYSIMG\] /fat/SYSIMG.ELF sealed' "$log" || say "the other image was not sealed"
        [ "$(prompts)" -ge 1 ] || say "the clients of the other image do not run"
    fi
    grep -aqE 'refusal recorded \(BootChain stage [0-9]+, receipt [1-9]' "$log" || say "the refusal left no decision record"
    grep -aq '\[compmgr\] AzOS component manager' "$log" || say "the component manager did not start"
fi
[ "$fail" = 0 ] || echo "  log: $log"
exit "$fail"
