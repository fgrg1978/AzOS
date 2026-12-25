# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# Function definitions only: gen_driver.py puts each where the driver has its `#@fn` line.

# QEMU's usual 32-byte rng-seed is short of a full pool seed. Keep the
# machine's own tree and vary just this property in the firmware control.
entropy_firmware_dtb() { # <isa> <path> <firmware|missing>
    local isa="$1" dtb="$2" mode="$3"
    local -a machine nic=(-netdev user,id=n0 -device virtio-net-device,netdev=n0)
    if [ "$isa" = riscv64 ]; then
        machine=("$QEMU_RV" -machine "virt,dumpdtb=$dtb" -bios default)
    else
        machine=("$QEMU_A64" -M "virt,gic-version=3,dumpdtb=$dtb" -cpu max,pauth=on)
    fi
    python3 tools/gate/step_timeout.py --name "entropy $isa DTB" --build 30 -- "${machine[@]}" -smp 2 -nographic -global virtio-mmio.force-legacy=false "${nic[@]}" >/dev/null || return 1
    if [ "$mode" = missing ]; then
        fdtput -d "$dtb" /chosen rng-seed
    else
        # Public fixture bytes, for this disposable VM only.
        fdtput -t bx "$dtb" /chosen rng-seed $(printf 'a5 %.0s' {1..64})
    fi
}

entropy_boot_verdict() { # <log> <mode> <deadline ms>
    local log="$1" mode="$2" wait_ms="$3" elapsed
    local dt='[ENTROPY] device tree rng-seed:' jit='[ENTROPY] jitter batches:'
    grep -aqF '[SCHED] Starting scheduler on boot CPU' "$log" || { echo "incomplete boot"; return 1; }
    if grep -aqE 'KERNEL PANIC|\[FATAL\]|\[X86-TRAP\]|AARCH64-TRAP\] unhandled' "$log"; then
        echo "kernel fault"; return 1
    fi
    if grep -aqE '\[ENTROPY\] (pool seeded:|cpu source:|TPM source:|persisted seed: mixed)' "$log"; then
        echo "unexpected entropy source"; return 1
    fi
    if [ "$mode" = firmware ]; then
        grep -aqF "$dt 64 bytes mixed, credited 64" "$log" || { echo "missing firmware credit"; return 1; }
    elif grep -aqF "$dt" "$log"; then
        echo "unexpected DT input"; return 1
    fi
    case "$mode" in
        jitter)
            grep -aqE '\[ENTROPY\] jitter batches: [1-4], credited [1-9][0-9]*' "$log" ||
                { echo "no healthy jitter credit"; return 1; } ;;
        mix)
            grep -aqE '\[ENTROPY\] jitter batches: 1, credited 0[[:space:]]*$' "$log" ||
                { echo "missing mix-only jitter batch"; return 1; } ;;
        *)
            if grep -aqF "$jit" "$log"; then echo "unexpected jitter input"; return 1; fi ;;
    esac
    case "$mode" in
        firmware|jitter)
            grep -aqF '[SEC] Stack canary drawn from the entropy pool' "$log" &&
                ! grep -aqF '[ENTROPY] DEGRADED' "$log" || { echo "pool failed to seed"; return 1; } ;;
        *)
            grep -aqF '[SEC] Stack canary drawn from the UNSEEDED pool' "$log" ||
                { echo "missing unseeded draw"; return 1; }
            if [ "$mode" = open ]; then
                grep -aqE 'DEGRADED: pool unseeded after [0-9]+ ms; network services allowed' "$log" ||
                    { echo "missing General decision"; return 1; }
            else
                elapsed="$(sed -n 's/.*DEGRADED: pool unseeded after \([0-9][0-9]*\) ms; network services off.*/\1/p' "$log")"
                [ "${elapsed:-0}" -ge "$wait_ms" ] && [ "$elapsed" -lt 1500 ] ||
                    { echo "missed guest deadline ($elapsed ms)"; return 1; }
                grep -aqF '[NET] off: entropy pool unseeded' "$log" &&
                    ! grep -aqE '\[NET\] Stack ready|Created net-poll task|Auto-recv task created' "$log" ||
                    { echo "network suppression failed"; return 1; }
                return 0
            fi ;;
    esac
    grep -aqF '[NET] Stack ready' "$log" && grep -aqF 'Created net-poll task' "$log" ||
        { echo "NIC or poller did not start"; return 1; }
}

# F3: a split image halts, naming the reason, instead of letting a secondary
# bypass the monitor. QEMU `virt` has neither a spin table nor a missing
# conduit, so the runtime canary `hyp-fake-*` makes the input look so and the
# real halt runs. Canary: `hyp-halt-skip` as well, the boot goes on past it.
hyp_halt_row() { # hyp_halt_row <label> <fake> <want: pass|canary> <marker>
    local label="$1" fake="$2" want="$3" marker="$4" app="canary=$2"
    [ "$want" = canary ] && app="canary=$2,hyp-halt-skip"
    #@slot hyp_monitor_row_2
}

# ── Updates and advisories on the device (QEMU rows, written, NOT RUN) ───────
#
#   <isa>: azpkg outdated and upgrade   `azpkg outdated` reports an installed package
#                          behind and below its security floor, `azpkg upgrade`
#                          installs the fixed build through the signed path, the
#                          next boot applies it (the old build stays staged until
#                          the boot confirms) and starts it, and the report says
#                          current
#   <isa>: package below its floor refused  the same device with the old build
#                          left installed and the kernel built with
#                          PKG_SEC_FLOOR_ENFORCE=y: the boot applies it, notes
#                          that it is below its floor, and the component manager's
#                          start of its program is refused (`spawn-refused`, the
#                          `[SPAWN] REFUSED ... security floor` line and the
#                          `exec-grant` record's basis 8)
#   <isa>: below-floor control        the same boot with PKG_SEC_FLOOR_ENFORCE
#                          off: the program is started (`[compmgr] start`), so the
#                          refusal above is the option's and not the fixture's
#
# The package is the smallest real one: the tree's hello program (an ELF the
# build makes), with a distinct trailer per version so the two builds differ and
# the bytes are not a shipped image's (a shipped digest keeps its shipped binding
# and is never marked), one row `PKGHELLO.ELF` with `start = true`, signed by a
# fresh author key that is a `[signer.acme]` of the device's signed topology
# (appended to CAPS.TOM and signed again with the TEST key, as tests/host/pkg-tests
# `Device0::with_signers` does). The repository is QEMU's TFTP gateway: SOURCE.CFG
# names `ACMEV1.PKG`, and `INDEX.AZX` (`azpkg.py index`, build 2.0.0 offered, floor
# 1.5.0) and `ACMEV2.PKG` sit beside it.
#
# The kernel's configuration and the topology have the package volume (Kconfig PKG_VOLUME, off in the gate's cells): the
# signed topology names its partition and gives the installer to write it, as the built-in one does. The disk is the one
# `make build` makes for such a system: the boot volume, and an azvol volume on the partition the topology names. The
# installer's files under /fat/PKG are at that volume's root, SOURCE.CFG among them.
#
# UNVERIFIED, written without a run: that the package row's program is admitted under its signer's ceiling,
# and the exact console text of the apply lines the rows grep. Every decision they observe is covered by host
# rows (`pkg: outdated, upgrade and security floors` and its canaries).
pkgup_volume() { # <isa> <disk> <work>
    local isa="$1" disk="$2" work="$3" k="$3/tftp" tisa=riscv64 v elf="$AZOS_OUT/build/hello.elf"
    local -a xcell=()
    [ "$isa" = riscv64 ] || { tisa="$isa"; elf="$AZOS_OUT/build/$isa/hello.elf"; }
    # The cell x86_kbuild builds from: another one would make the images again after the kernel took their digests.
    [ "$isa" = x86_64 ] && xcell=("X86_64_DEFCONFIG=$GATE_CELLS/$GATE_DEFC_X86.config" "X86_64_KCONFIG=$AZOS_OUT/build/x86_64-$GATE_DEFC_X86.config"
        "TOPO_KCONFIG_X86_64=$AZOS_OUT/build/x86_64-$GATE_DEFC_X86.config")
    [ -f "$elf" ] || { echo "missing $elf"; return 1; }
    par_shared "make topo-volume" || return 1
    make topo-volume TOPO_IMAGE="$disk" TOPO_ISA="$tisa" TOPO_KCONFIG_RISCV64="$PRIMARY_CONFIG" \
        TOPO_KCONFIG_AARCH64="$AARCH64_CONFIG" ${xcell[@]+"${xcell[@]}"} TOPO_SELECT="$PKGUP_SELECT" >"$work/topo.log" 2>&1 || { tail -5 "$work/topo.log"; return 1; }
    pkgup_tool tools/image/azpkg.py keygen "$work/author" >"$work/author.id" || return 1
    local kid; kid="$(sed -n 's/.*"\([0-9a-f]\{64\}\)".*/\1/p' "$work/author.id" | sed -n 1p)"
    [ -n "$kid" ] || { echo "azpkg keygen returned no author id"; return 1; }
    mcopy -n -i "$disk" ::CAPS.TOM "$work/CAPS.TOM" || return 1
    local part; part="$(awk '/^\[/ { v = ($0 == "[volume.pkg]") } v && sub(/^partition = "gpt:/, "") { sub(/"$/, ""); print }' "$work/CAPS.TOM")"
    [ -n "$part" ] || { echo "the topology declares no package volume"; return 1; }
    printf '\n[signer.acme]\nkey_id = "%s"\nmem_pages_max = 64\nwarrants = ["endpoint:endpoint.acme"]\n' "$kid" >>"$work/CAPS.TOM"
    pkgup_tool tools/sign/gen_config_sig.py "$work/CAPS.TOM" --priv "$OTAE2E_PRIV" --out "$work/CAPS.SIG" || return 1
    mcopy -o -i "$disk" "$work/CAPS.TOM" ::CAPS.TOM && mcopy -o -i "$disk" "$work/CAPS.SIG" ::CAPS.SIG || return 1
    for v in 1.0.0 2.0.0; do
        mkdir -p "$work/p$v"
        { cat "$elf"; printf 'pkg-hello %s' "$v"; } >"$work/p$v/pkghello.elf"
        printf 'format = 1\n[task.PKGHELLO.ELF]\nclass = "best_effort"\npriority = 20\nmem_pages = 32\nstart = true\ncaps = [\n    { kind = "endpoint", target = "endpoint.acme", perm = "rw" },\n]\n' >"$work/p$v/rows.toml"
        printf '[package]\nname = "pkg-hello"\nversion = "%s"\nhardware = ["sbc"]\nlicence = "Apache-2.0"\nrows = "rows.toml"\n[image."PKGHELLO.ELF"]\npath = "pkghello.elf"\nlicence = "Apache-2.0"\n' "$v" >"$work/p$v/package.toml"
        pkgup_tool tools/image/azpkg.py build "$work/p$v/package.toml" -o "$work/p$v/p.azpkg" \
          && pkgup_tool tools/image/azpkg.py sign "$work/p$v/p.azpkg" --key "$work/author.priv" || return 1
    done
    cp "$work/p1.0.0/p.azpkg" "$k/ACMEV1.PKG" && cp "$work/p2.0.0/p.azpkg" "$k/ACMEV2.PKG" || return 1
    pkgup_tool tools/image/azpkg.py index "$k/ACMEV2.PKG" --key "$work/author.priv" --serial 1 --floor pkg-hello=1.5.0 -o "$k/INDEX.AZX" || return 1
    printf 'tftp=10.0.2.2\nfile=ACMEV1.PKG\n' >"$work/SOURCE.CFG"
    mkdir -p "$work/stage" && cp "$work/SOURCE.CFG" "$work/stage/" && mv "$disk" "$ROW_DIR/fat.img" || return 1
    pkgup_tool tools/image/mkazvol.py create "$work/pkg.azvol" --size 16M --root "$work/stage" \
      && pkgup_tool tools/image/make_parted_disk.py --gpt --packages "$part" "$work/pkg.azvol" "$ROW_DIR/fat.img" "$disk" || return 1
    rm -f "${ROW_DIR:?}/fat.img" "${work:?}/pkg.azvol"
}
