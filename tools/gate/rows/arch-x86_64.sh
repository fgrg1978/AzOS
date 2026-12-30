# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# gate-slot: lazy_host_row 180
gate_rows_x86_region_page_rounding_canary() {
host_job host_canary_row "x86: preempted CPU unflushed canary" x86-platform-tests pv-tlb-skip-without-flag-canary preempted_cpu_flushed_on_entry
host_job host_canary_row "x86: unstable KVM clock canary" x86-platform-tests pvclock-unstable-trusted-canary kvm_scale_needs_stable_flag
# x86-region-round-canary: a DMAR/IVRS region whose page rounding overflows is kept.
host_job host_canary_row "x86: region page rounding canary" x86-platform-tests x86-region-round-canary \
    a_region_the_page_rounding_overflows_is_refused
# x86-srat-length-canary: a SRAT structure whose length runs past the table is believed.
host_job host_canary_row "x86: srat length canary" x86-platform-tests x86-srat-length-canary \
    srat_past_end_is_refused
# x86-srat-x2apic-canary: x2APIC affinity structures are skipped, so a CPU with an id past 255 has no node.
host_job host_canary_row "x86: srat x2apic canary" x86-platform-tests x86-srat-x2apic-canary \
    srat_places_cpus
# A q35 or pc FADT is no microvm: its virtio-mmio window is never probed.
host_job mutant_row "x86: a pc taken for a microvm canary" pc-virtio-window
} # gate rows

# gate-slot: lazy_host_row 190
gate_rows_x86_efi_host_rows() {
    x86_efi_payload_row() {
        printf '  %-26s' "$1..."
        local out
        if out="$(python3 -BI "$REPO_ROOT/tests/host/x86-platform-tests/test_efi_payload.py" 2>&1)"; then
            ok
        else
            bad; printf '%s\n' "$out" | sed 's/^/      /'
        fi
    }
    x86_efi_stub_row() {
        printf '  %-26s' "$1..."
        local out payload="$ROW_DIR/payload"
        # Only the target compiler and PE linker run here; the boot rows embed the real kernel.
        python3 -c 'import hashlib, struct, sys; p = struct.pack("<QQQ", 0x1000000, 0x1001000, 0x1000000) + b"\xc3"; open(sys.argv[1], "wb").write(p); open(sys.argv[1] + ".sha256", "wb").write(hashlib.sha256(p).digest())' "$payload" || { bad; return; }
        if out="$(cd "$REPO_ROOT" && env -u CARGO_BUILD_RUSTFLAGS RUSTFLAGS='-C debuginfo=0 -C link-arg=/fixed:no' \
            AZOS_EFI_PAYLOAD="$payload" CARGO_TARGET_DIR="$ROW_DIR/target" \
            "$CARGO" build --release -p azos_arch_x86_64 --bin azos-efi --features x86-efi-stub --target x86_64-unknown-uefi 2>&1)" \
            && test -s "$ROW_DIR/target/x86_64-unknown-uefi/release/azos-efi.efi"; then
            ok
        else
            bad; printf '%s\n' "$out" | tail -20 | sed 's/^/      /'
        fi
    }
    host_job host_canary_row "x86: EFI memory map overlap canary" x86-platform-tests x86-efi-overlap-canary overlapping_map_refused
    host_job host_canary_row "aml: region bounds canary" aml-tests aml-region-unbounded-canary region_bounds_hold
    host_job host_canary_row "aml: step budget canary" aml-tests aml-no-step-budget-canary endless_loop_runs_out
    host_job host_canary_row "acpid: region grants canary" acpid-tests acpid-region-unbounded-canary only_granted_memory_is_reached
    host_job x86_efi_payload_row "x86: EFI payload packer"
    host_job x86_efi_stub_row "x86: EFI stub links for UEFI target"
} # gate rows

# gate-slot: lazy_host_row 200
gate_rows_x86_bhb_syscall_entry_canary() {
host_job mutant_row "x86: bhb syscall entry canary" x86-bhb-lean-entry
host_job mutant_row "x86: IOMMU without remapping boots canary" x86-ir-noremap-boots
host_job mutant_row "x86: missing remapping unsaid canary" x86-ir-noremap-silent
host_job mutant_row "x86: required IOMMU absent boots canary" x86-ir-iommu-optional
host_job mutant_row "x86: absent IOMMU unsaid canary" x86-ir-no-iommu-unsaid
host_job mutant_row "x86: PCID erratum ignored canary" x86-pcid-erratum-ignored
host_job mutant_row "x86: PCID fixed microcode early canary" x86-pcid-erratum-gracemont
host_job mutant_row "x86: offer not taken boots canary" x86-ir-offer-lenient
host_job mutant_row "x86: DMAR offer not deferred canary" x86-ir-defer-lost
host_job mutant_row "tlb: leaving core takes no lock canary" tlb-leave-no-lock
host_job mutant_row "tlb: flush posted to a core that left canary" tlb-post-to-left
host_job mutant_row "x86: resume publishes its table early canary" x86-resume-publishes
host_job mutant_row "x86: refused stop keeps a stale entry canary" x86-refused-stop-stale
host_job mutant_row "x86: damaged TPM2 table is absence canary" acpi-tpm2-damage-is-absence
host_job mutant_row "x86: damaged TPM2 table kept over a sound one canary" acpi-tpm2-damaged-kept
host_job mutant_row "vmx: guest inherits supervisor keys canary" vmx-pks-inherited
host_job mutant_row "vmx: guest write of PKS passes canary" vmx-pks-write-passes
} # gate rows

# gate-slot: x86_boot_row 10
gate_rows_x86_boot_row() {
    x86_boot_row() { # x86_boot_row <label> <smp> <cpu model> <want lines, |-separated fixed strings> <stop ERE> [features] [boots] [canary]
        # `boots`: the model meets the baseline and must boot clean (default:
        # only `max` does; any other model is a below-baseline canary). `refuse`
        # checks neither: the row ends on a `require` refusal, printed after the
        # banner, that powers the machine off. `X86_QEMU_EXTRA`: an array of
        # further QEMU arguments the caller sets (a device).
        local label="$1" smp="$2" cpu="$3" want="$4" stop="$5" feats="${6:-}" boots="${7:-}" canary="${8:-}" why="" w app=()
        [ -n "$canary" ] && app=(-append "canary=$canary")
        [ -n "$boots" ] || { [ "$cpu" = max ] && boots=1 || boots=0; }
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        local tag; tag="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-')"
        local log="$CI_LOG_DIR/x86-${tag}.log" kimg="$CI_LOG_DIR/kernel-x86-${tag}"
        x86_kbuild "$feats" "$kimg" || { bad; echo "      make x86_64 X86_64_SELECT=$feats did not build"; return; }
        par_ready
        x86_qemu "$kimg" "$log" 60 "$stop" -smp "$smp" -cpu "$cpu" ${app[@]+"${app[@]}"} ${X86_QEMU_EXTRA[@]+"${X86_QEMU_EXTRA[@]}"} || { rm -f "$kimg" "$kimg.features"; return; }
        rm -f "$kimg" "$kimg.features"
        local IFS='|'
        for w in $want; do
            grep -aqF -- "$w" "$log" || { why="missing: $w"; break; }
        done
        unset IFS
        if [ -z "$why" ] && [ "$boots" = 1 ]; then
            grep -aqE 'KERNEL PANIC|FAILED|\[X86-TRAP\]' "$log" \
                && why="$(grep -aE 'KERNEL PANIC|FAILED|\[X86-TRAP\]' "$log" | sed -n 1p)"
        fi
        if [ -z "$why" ] && [ "$boots" = 0 ] && grep -aqF 'AzOS booted' "$log"; then
            why="reached Rust, which this row must stop before"
        fi
        if [ -z "$why" ]; then ok; rm -f "$log"; return; fi
        bad; echo "      $why"; echo "      log kept: $log"
    }
} # gate rows

# gate-slot: x86_64_boots_to_the_shell 10
gate_rows_x86_64_boots_to_the_shell() {
    # The trap and tick self-tests are boot self-tests (Kconfig BOOT_SELFTESTS),
    # which the x86_64 defconfig leaves off: the row asks for them.
    par "x86_64: boots to the shell" x86_boot_row "x86_64: boots to the shell" 1 max \
        "[TRAP] int3 self-test: PASS|[TRAP] NMI self-test: PASS|[TIMER] tick self-test: PASS|[MM] W^X ok|[MM] x86_64 SMEP=true SMAP=true UMIP=true|[UART] COM1 TX interrupt-driven|[SCHED] Starting scheduler on boot CPU|$X86_SHELL" \
        "AzOS shell|KERNEL PANIC" boot-selftests
    par "x86_64: smp 2" x86_boot_row "x86_64: smp 2" 2 max \
        "[SMP] CPU 1 online: APIC ID 1|[SMP] CPU 1 took|[IPI] sent by CPU 0, received by CPU 1|$X86_SHELL" \
        "AzOS shell|KERNEL PANIC"
    x86_boot_row_q35() { local X86_MACHINE=q35; x86_boot_row "$@"; }
    local cpus=8 xcr0_sse=0x3 xcr0_avx=0x7
    par "x86_64: smp 8 (q35)" x86_boot_row_q35 "x86_64: smp 8 (q35)" "$cpus" max \
        "[SMP] $cpus of $cpus CPU(s) running after|[SMP] CPU 7 online: APIC ID 7|[SMP] CPU 7 took|[IPI] sent by CPU 0, received by CPU 1|$X86_SHELL" \
        "AzOS shell|KERNEL PANIC"
    par "x86_64: AVX n leaves YMM off" x86_boot_row "x86_64: AVX n leaves YMM off" 2 max \
        "XCR0 $xcr0_sse,|[SMP] CPU 1 online: APIC ID 1|$X86_SHELL" "AzOS shell|KERNEL PANIC" CONFIG_X86_AVX_NEVER=y
    X86_TCG="the row wants XCR0 without AVX-512, which KVM passes on from the host" par "x86_64: AVX probe canary" x86_boot_row "x86_64: AVX probe canary" 2 max \
        "XCR0 $xcr0_avx,|[SMP] CPU 1 online: APIC ID 1|$X86_SHELL" "AzOS shell|KERNEL PANIC" CONFIG_X86_AVX_PROBE=y
    par "x86_64: thermal watch only" x86_boot_row "x86_64: thermal watch only" 2 max \
        "[THERMAL] watch PASS|[THERMAL] done" "\[THERMAL\] done|KERNEL PANIC" "qemu,thermal-watch-smoke,CONFIG_ENERGY=n"
    par "x86_64: thermal watch canary" x86_boot_row "x86_64: thermal watch canary" 2 max \
        "[THERMAL] watch FAIL|[THERMAL] done" "\[THERMAL\] done|KERNEL PANIC" "qemu,thermal-watch-smoke,CONFIG_ENERGY=n" "" thermal-class
    # The boot CPU passes for a Gracemont on old microcode, and every CPU follows it.
    par "x86_64: PCID off for the INVLPG erratum" x86_boot_row "x86_64: PCID off for the INVLPG erratum" 2 max \
        "[MM] PCID stays off: microcode |PCIDE=false|[SMP] CPU 1 online: APIC ID 1|$X86_SHELL" "AzOS shell|KERNEL PANIC" "" "" x86-pcid-erratum
    # The same boot without the canary= word has PCID on, where the CPU has it: KVM only.
    x86_pcid_on_row() { kvm_missing "$1" || x86_boot_row "$@"; }
    par "x86_64: PCID erratum canary" x86_pcid_on_row "x86_64: PCID erratum canary" 2 max \
        "PCIDE=true|[SMP] CPU 1 online: APIC ID 1|$X86_SHELL" "AzOS shell|KERNEL PANIC"
    par "x86_64: baseline canary (qemu64)" x86_boot_row "x86_64: baseline canary (qemu64)" 1 qemu64 \
        "[X86] CPU below the configured baseline" "below the configured baseline"
    par "x86_64: entropy assessed jitter alone seeds the pool" entropy_boot_row "x86_64: entropy assessed jitter alone seeds the pool" x86_64 jitter
    par "x86_64: entropy jitter credit removed canary" entropy_boot_row "x86_64: entropy jitter credit removed canary" x86_64 mix
    par "x86_64: entropy source-less boot reaches its deadline" entropy_boot_row "x86_64: entropy source-less boot reaches its deadline" x86_64 closed
    par "x86_64: entropy source-less network suppression control" entropy_boot_row "x86_64: entropy source-less network suppression control" x86_64 open
    # A trap before the kernel's IDT names its vector, error code and CR2 on
    # COM1 and parks the CPU. Canary: the first early-IDT load writes an
    # unmapped page (#PF, error code 2), exact strings so a wrong stub is red.
    par "x86_64: early trap canary" x86_boot_row "x86_64: early trap canary" 1 max \
        "[EARLY-TRAP] cause=0x000000020000000e pc=0x|addr=0x00007ffffffff000: trap before the kernel's vector, cpu parked" \
        "cpu parked|AzOS booted|KERNEL PANIC" x86-early-trap-canary 0
    # A machine check (#MC) no bank explains: the smoke raises the vector
    # with `int $18`. The handler stops the actuators before it records, names
    # the check, and halts. Canaries: CR4.MCE left clear (the smoke reads it),
    # the record skipped (`count=0`), the stop left to the fatal tail
    # (`motor_stop=false`).
    x86_mce_row() { # x86_mce_row <label> <canary features or ""> <want, |-separated>
        x86_boot_row "$1" 2 max "$3" "halting|KERNEL PANIC" "use-robot,mce-smoke$2"
    }
} # gate rows

# gate-slot: x86_64_machine_check_stops_records_halts 10
gate_rows_x86_64_machine_check_stops_records_halts() {
    par "x86_64: machine check stops, records, halts" x86_mce_row "x86_64: machine check stops, records, halts" "" \
        "$MCE_SMOKE|[MCE] machine check on cpu 0: |count=1 motor_stop=true; halting"
    par "x86_64: machine check, CR4.MCE canary" x86_mce_row "x86_64: machine check, CR4.MCE canary" ",mce-cr4-canary" \
        "CR4.MCE=0 on cpu 0"
    par "x86_64: machine check, record canary" x86_mce_row "x86_64: machine check, record canary" ",mce-record-canary" \
        "count=0 motor_stop=true; halting"
} # gate rows

# gate-slot: x86_64_machine_check_stops_records_halts 40
gate_rows_x86_ucode_row() {
    # CPU microcode at boot (Kconfig X86_UCODE_LOAD, arch/x86_64/src/
    # cpu/ucode.rs, kernel/src/entry/x86_64/ext/ucode.rs): the signed image
    # (`make ucode`, mk/firmware.mk, every Intel and AMD file under AZOS_DL) as
    # the PVH boot module, one kernel embedding the TEST key the image is
    # signed with, four boots. With the hypervisor bit off the loader runs as on
    # bare metal; QEMU's TCG reads IA32_PLATFORM_ID as 0 (platform flag 0x1) and
    # IA32_BIOS_SIGN_ID as revision 1, and ignores the MSR write:
    #   * Skylake-Server (0x50654): 06-55-04's update lists flag 0x1: chosen,
    #     checksummed, written, and the revision reads back unchanged;
    #   * Skylake-Client (0x506e3): 06-5e-03's signature matches, its flags
    #     (0x36) do not: refused, "no matching patch";
    #   * the image with one payload byte flipped: the signature refuses it;
    #   * EPYC-Rome with the hypervisor bit on (QEMU's default): nothing written.
    # Every boot reaches the shell, the mitigation probe after the [UCODE] line.
    # (Not a row: AMD with the bit off, because TCG answers `rdpmc` with #UD and
    # the PMU probe assumes AMD's legacy counters on bare metal; the loader's
    # line, "patch revision 0x830107c written, not taken", comes before it.)
    # SKIPPED, not failed, without the downloads.
    x86_ucode_row() { # x86_ucode_row <label>
        local label="$1" why="" tag; tag="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-')"
        printf "  %-26s" "${label}..."
        local dl="${AZOS_DL:-$HOME/azos-dl}"
        if [ ! -d "$dl/intel-ucode/intel-ucode" ] || [ ! -d "$dl/amd-fw/amd-ucode" ]; then
            skip_row; echo "skipped (no intel-ucode or amd-ucode under $dl)"; return
        fi
        mkdir -p "$CI_LOG_DIR"
        local kimg="$CI_LOG_DIR/kernel-x86-${tag}" full="$CI_LOG_DIR/${tag}-full.bin" bad_img="$CI_LOG_DIR/${tag}-corrupt.bin"
        PROD_PUBKEY_PATH="$REPO_ROOT/tools/keys/test_pub.bin" x86_kbuild "" "$kimg" \
            || { bad; echo "      make x86_64 (TEST key) did not build"; return; }
        logged make -s ucode UCODE_BIN="$full" ${X86_KBUILD_ARGS:-$(x86_cell "")} \
            || { bad; echo "      make ucode did not build the image"; rm -f "$kimg" "$kimg.features"; return; }
        # One byte of the payload (past the 112-byte RSIG) flipped.
        python3 -c 'import sys; b = bytearray(open(sys.argv[1], "rb").read()); b[4096] ^= 1; open(sys.argv[2], "wb").write(b)' "$full" "$bad_img"
        par_ready
        local case img cpu want log
        for case in match pf corrupt guest; do
            img="$full"
            case "$case" in
                match) cpu="Skylake-Server-v1,-hypervisor"
                    want="signature 0x50654 platform flags 0x1 revision 0x1|[UCODE] patch revision 0x2007006 written, not taken: revision 0x1 -> 0x1" ;;
                pf) cpu="Skylake-Client-v1,-hypervisor"
                    want="signature 0x506e3 platform flags 0x1 revision 0x1|[UCODE] no matching patch for this CPU: revision 0x1 stays" ;;
                corrupt) cpu="Skylake-Client-v1,-hypervisor"; img="$bad_img"
                    want="[UCODE] REFUSED: the image at|does not verify against the update key" ;;
                guest) cpu="EPYC-Rome-v1"
                    want="[UCODE] image verified (|under a hypervisor, which owns the microcode: nothing written" ;;
            esac
            log="$CI_LOG_DIR/x86-${tag}-${case}.log"
            X86_CPU="$cpu" x86_qemu "$kimg" "$log" 90 "$X86_SHELL|KERNEL PANIC|\[X86-TRAP\]" -smp 2 -initrd "$img" \
                || { why="$case: the kernel was refused"; break; }
            local w IFS='|'
            for w in $want "$X86_SHELL"; do
                grep -aqF -- "$w" "$log" || { why="$case: missing: $w"; break; }
            done
            unset IFS
            [ -n "$why" ] && break
            local u m
            u="$(grep -anF '[UCODE]' "$log" | sed -n 1p | cut -d: -f1)"
            m="$(grep -anF '[MITIGATE] cpu ' "$log" | sed -n 1p | cut -d: -f1)"
            if [ -z "$m" ] || [ "$u" -gt "$m" ]; then why="$case: the mitigation probe did not run after the update"; break; fi
            if grep -aqE 'KERNEL PANIC|\[X86-TRAP\]|FAILED' "$log"; then why="$case: $(grep -aE 'KERNEL PANIC|\[X86-TRAP\]|FAILED' "$log" | sed -n 1p)"; break; fi
            rm -f "$log"
        done
        rm -f "$kimg" "$kimg.features" "$full" "$bad_img"
        if [ -z "$why" ]; then ok; return; fi
        bad; echo "      $why"; echo "      log kept: $log"
    }
    par "x86_64: microcode loader" x86_ucode_row "x86_64: microcode loader"
    # An AMD model with the hypervisor bit hidden (`-cpu EPYC,-hypervisor`):
    # CPUID looks like bare metal, family 0x17 without PerfCtrExtCore. The
    # PMU probe must name no counter (`azos_arch_api::pmu::amd_decode`'s
    # family gate) and the liveness check reads counters through their MSRs,
    # never `rdpmc`, which TCG answers with #UD: the boot reaches the shell
    # with the TSC standing in for cycles. Canary (by hand): the
    # family gate dropped, the legacy four are assumed and, with `rdpmc` in
    # the liveness check, the boot traps right after the mitigation line.
    par "x86_64: PMU probe, EPYC without the hypervisor bit" x86_boot_row "x86_64: PMU probe, EPYC without the hypervisor bit" 1 "EPYC,-hypervisor" \
        "[PMU] x86_64 cycles=tsc/64 instret=none events=0 user=none sample=none|$X86_SHELL" "AzOS shell|KERNEL PANIC" "" 1
} # gate rows

# gate-slot: x86_64_machine_check_stops_records_halts 60
gate_rows_x86_direct_row() {
    # No direct call routed through the retpoline thunk or a GOT slot in the
    # gate's x86_64 kernel, a KASLR `pie` build with the thunks
    # (tools/lint/x86_64_direct_calls_check.sh, `kaslr_rustflags` in
    # tools/build/kconfig_to_cargo.py). Canary: the script's --self-test (a
    # lea-loaded thunk call, a call through a RIP-relative slot).
    x86_direct_row() { # x86_direct_row <label>
        local kimg="$CI_LOG_DIR/kernel-x86-direct" out
        mkdir -p "$CI_LOG_DIR"
        if ! x86_kbuild "" "$kimg"; then
            printf "  %-26s" "${1}..."; bad; echo "      make x86_64 did not build"; return
        fi
        par_ready
        printf "  %-26s" "${1}..."
        if out="$(bash tools/lint/x86_64_direct_calls_check.sh --self-test 2>&1 && bash tools/lint/x86_64_direct_calls_check.sh "$kimg" 2>&1)"; then
            ok
        else
            bad; printf '%s\n' "$out" | sed -n 1,8p | sed 's|^|      |'
        fi
        rm -f "$kimg" "$kimg.features"
    }
} # gate rows

# gate-slot: x86_64_machine_check_stops_records_halts 80
gate_rows_x86_64_kernel_direct_calls() {
    par "x86_64 kernel direct calls" x86_direct_row "x86_64 kernel direct calls"
} # gate rows

# gate-slot: x86_64_machine_check_stops_records_halts 110
gate_rows_x86_pci_row() {
    # PCI on x86_64 (Kconfig DRV_PCI + DRV_NVME, config/defconfigs/robot-sbc-x86_64-dev+qemu+linux+pci.config):
    # QEMU microvm has no PCI bus unless `pcie=on`, and then neither an MCFG nor
    # ports 0xCF8/0xCFC, so the ECAM comes from Kconfig X86_PCI_ECAM_BASE. The
    # FAT32 volume is an NVMe namespace: the controller enumerates, completes by
    # MSI-X straight to the local APIC (a vector from the MSI block), and the
    # volume mounts from it. The canary kernel names an ECAM base nothing
    # decodes: the bus must read as empty (no phantom 0000:0000 functions), so
    # no controller, no NVMe boot disk and no mount, with the host bridge line
    # printed to show the PCI code ran.
    x86_pci_row() { # x86_pci_row <label> <ecam base override or ""> <PASS|FAIL> [defconfig name, default the robot cell]
        local label="$1" ecam="$2" expect="$3" cell="${4:-robot-sbc-x86_64-dev+qemu+linux+pci}" why="" w
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        local tag; tag="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-')"
        local log="$CI_LOG_DIR/x86-${tag}.log" kimg="$CI_LOG_DIR/kernel-x86-${tag}" dimg="$CI_LOG_DIR/disk-x86-${tag}.img"
        local def="$CI_LOG_DIR/x86-${tag}.defconfig"
        local cfg="$AZOS_OUT/build/x86_64-pci-${tag}.config"
        rm -f "$kimg" "$kimg.features"
        python3 tools/build/gen_defconfigs.py --print "$cell" | sed "s/^CONFIG_X86_PCI_ECAM_BASE=.*/CONFIG_X86_PCI_ECAM_BASE=${ecam:-0xE0000000}/" >"$def"
        echo '# CONFIG_SECURE_BOOT_ENFORCED is not set' >>"$def"  # the row's volume has no signed slot
        grep -qx 'CONFIG_ARCH_X86_64=y' "$def" || { bad; echo "      no x86_64 defconfig $cell"; return; }
        logged make x86_64 X86_64_DEFCONFIG="$def" X86_64_KCONFIG="$cfg" \
            X86_64_TARGET_DIR="$AZOS_OUT/target/x86_64-pci-${tag}" X86_64_IMG="$kimg" \
            && builtin printf '\n' >"$kimg.features" \
            || { bad; echo "      make x86_64 (qemu-x86_64-pci.config) did not build"; return; }
        if ! ecam="$(kconf_val "$cfg" X86_PCI_ECAM_BASE)" || [ -z "$ecam" ] || ! ecam="$(printf '0x%x' "$ecam")"; then
            bad; echo "      missing or invalid CONFIG_X86_PCI_ECAM_BASE in $cfg"; return
        fi
        row_disk $AZOS_OUT/build/disk-x86_64.img "$dimg" \
            || { bad; echo "      $AZOS_OUT/build/disk-x86_64.img did not build"; return; }
        par_ready
        X86_MACHINE=microvm,pcie=on x86_qemu "$kimg" "$log" 60 'prp selftest|KERNEL PANIC' -smp 1 \
            -drive "file=$dimg,if=none,format=raw,id=pcinvme0" -device nvme,serial=deadbeef,drive=pcinvme0 \
            || { rm -f "$kimg" "$kimg.features" "$dimg"; return; }
        rm -f "$kimg" "$kimg.features" "$dimg"
        grep -aqF "[PCI] host bridge: ECAM $ecam (kconfig)" "$log" || why="missing PCI host bridge with Kconfig ECAM $ecam"
        if [ "$expect" = FAIL ]; then
            if [ -n "$why" ]; then
                bad; echo "      $why: the canary proves nothing"; echo "      log kept: $log"
            elif grep -aqE 'NVME\] controller .* ns1|0000:0000|FAT32 mounted' "$log"; then
                bad; echo "      the canary kernel (ECAM $ecam) found a bus: the row does not discriminate"; echo "      log kept: $log"
            elif ! grep -aqF '[PCI] bus 0 enumeration: 0 function(s) found' "$log"; then
                bad; echo "      the canary bus did not read as empty"; echo "      log kept: $log"
            else
                ok; echo "      canary failed as it must: ECAM $ecam read as an empty bus (no phantom functions)"; rm -f "$log"
            fi
            return
        fi
        if [ -z "$why" ]; then
            for w in '[PCI] bus 0 enumeration: 2 function(s) found' \
                     ' 1b36:0010 ' '[NVME] controller 00:01.0 ns1' "the boot disk's completions by interrupt" \
                     '[FS] Block device OK' '[FS] FAT32 mounted at /fat' '[NVME] prp selftest PASS'; do
                grep -aqF -- "$w" "$log" || { why="missing: $w"; break; }
            done
        fi
        [ -z "$why" ] && ! grep -aqE '\[NVME\] by interrupt: [1-9][0-9]* taken' "$log" && why="no NVMe completion arrived by interrupt"
        [ -z "$why" ] && grep -aqF '0000:0000' "$log" && why="a phantom function (vendor 0) was enumerated"
        grep -aqE 'KERNEL PANIC|\[X86-TRAP\]|FAILED' "$log" && why="$(grep -aE 'KERNEL PANIC|\[X86-TRAP\]|FAILED' "$log" | sed -n 1p)"
        if [ -z "$why" ]; then ok; rm -f "$log"; return; fi
        bad; echo "      $why"; echo "      log kept: $log"
    }
    # The record substrate read back from logd's files (records_files_check,
    # the riscv64/aarch64 rows' check): the gate's x86_64 cell with captest's
    # row and volume (its denials are the decision records the files must
    # hold), on virtio-blk. Four CPUs: captest's row names CPU 3, and a boot without it is refused.
    x86_records_row() { # x86_records_row <label> <pass|stale>
        local label="$1" mode="$2" why=""
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        local tag; tag="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-')"
        local log="$CI_LOG_DIR/x86-${tag}.log" kimg="$CI_LOG_DIR/kernel-x86-${tag}" dimg="$CI_LOG_DIR/disk-x86-${tag}.img"
        local -a app=(-append "canary=record-telemetry-event"); [ "$mode" = stale ] && app=(-append "canary=record-stale,record-telemetry-event")
        x86_kbuild "captest-row" "$kimg" || { bad; echo "      make x86_64 X86_64_SELECT=captest-row did not build"; return; }
        try_disk $AZOS_OUT/build/disk-x86_64-captest.img && row_disk $AZOS_OUT/build/disk-x86_64-captest.img "$dimg" \
            || { bad; echo "      $AZOS_OUT/build/disk-x86_64-captest.img did not build"; return; }
        par_ready
        x86_qemu "$kimg" "$log" 180 '\[logd\] two periods on the volume|KERNEL PANIC|\[X86-TRAP\]' -smp 4 ${app[@]+"${app[@]}"} \
            -drive "file=$dimg,if=none,format=raw,id=d0" -device virtio-blk-device,drive=d0 \
            || { rm -f "$kimg" "$kimg.features" "$dimg"; return; }
        rm -f "$kimg" "$kimg.features"
        if grep -aqE 'KERNEL PANIC|\[X86-TRAP\]' "$log"; then why="the boot trapped"
        elif ! grep -aqF '[logd] two periods on the volume' "$log"; then why="logd never wrote two periods to the volume"
        fi
        [ -z "$why" ] && { why="$(records_files_check "$dimg" "$mode" "$log")" && why=""; }
        if [ -z "$why" ]; then ok; rm -f "$log" "$dimg" "$dimg".klog.*; return; fi
        bad; echo "      $why"; echo "      log kept: $log (volume: $dimg)"
    }
    par "x86_64: records read back from logd" x86_records_row "x86_64: records read back from logd" pass
    par "x86_64: reference auditor's files verified" audref_row x86_64 pass
    par "x86_64: records logd drops a stale sequence" x86_records_row "x86_64: records logd drops a stale sequence" stale
    par "x86_64: PCI NVMe mounts FAT (microvm pcie)" x86_pci_row "x86_64: PCI NVMe mounts FAT (microvm pcie)" "" PASS
    par "x86_64: PCI wrong ECAM canary" x86_pci_row "x86_64: PCI wrong ECAM canary" "0xF0000000" FAIL
    par "x86_64: server PCI NVMe mounts FAT (microvm pcie)" x86_pci_row "x86_64: server PCI NVMe mounts FAT (microvm pcie)" "" PASS server-server-x86_64-dev+qemu+linux+pci
    par "x86_64: server PCI wrong ECAM canary" x86_pci_row "x86_64: server PCI wrong ECAM canary" "0xF0000000" FAIL server-server-x86_64-dev+qemu+linux+pci
    # A SATA disk behind an AHCI host (Kconfig DRV_AHCI, crates/drivers/block/src/ahci.rs)
    # on QEMU q35 (its MCFG names the ECAM window): the FAT32 volume is a disk on
    # an `ich9-ahci` the row adds next to q35's own (which has no drive). The
    # driver resets the HBA, finds the port with the disk, identifies it, takes
    # the HBA's MSI to the local APIC and becomes the block device: the volume
    # mounts from it, a read and a flush from task context are completions by
    # interrupt that woke a sleeping waiter. The canary kernel is the same image
    # without DRV_AHCI: the controller enumerates (8086:2922) and nothing drives
    # it, so there is no `[AHCI]` line and no mount (the disk is on no other bus).
    # First boot (ahci-ncq-fua-trim): the PASS, NCQ-off and no-TRIM
    # boots were run by hand with this function's QEMU line and their logs
    # replayed through its greps; the function itself has not run under `par`.
    #
    # The queue and the features (boot/ahci.rs `ahci_queue_selftest`): QEMU's
    # HBA and ide-hd queue (NCQ), so the disk gets more than one command slot
    # and a read of four commands' worth has two or more in it at once; ide-hd
    # advertises TRIM by default, so the scratch file FAT32 writes and removes
    # has its chain discarded as DATA SET MANAGEMENT (TRIMs > 0); FUA is what
    # IDENTIFY word 84 says, and the block layer's fsync commit must agree
    # (QEMU's ide-hd has no FUA: only the fallback is seen here; a FUA write
    # is proven by the host model, `ahci_tests.rs`).
    # Canaries: the same image built with AHCI_NCQ_DEPTH=1 must fail the queue
    # checks and pass the rest; the pass image on an ide-hd with
    # discard_granularity=0 must show trim=n and no TRIM, and still mount.
    # The queue evidence is a boot self-test (it writes and removes a scratch
    # file): every image of the row is built with Kconfig BOOT_SELFTESTS.
    # Why an AHCI canary boot behind AMD-Vi did not leave the disk HBA blocked
    # (nothing when it did): the unit refused its DMA (a fault from its
    # requester id), its IDENTIFY never completed and nothing mounted.
    ahci_blocked_why() { # ahci_blocked_why <log>
        local log="$1" b rid
        grep -aqE 'KERNEL PANIC|\[X86-TRAP\]' "$log" && { grep -aE 'KERNEL PANIC|\[X86-TRAP\]' "$log" | sed -n 1p; return; }
        b="$(grep -aE 'AHCI\] controller [0-9a-f:.]+ not used: Identify\(' "$log" | sed -n 's/.*controller \([0-9a-f:.]*\) .*/\1/p' | sed -n 1p)"
        [ -z "$b" ] && { echo "canary did not bite: no HBA lost its IDENTIFY"; return; }
        rid="$(printf '0x%04x' $(( (16#${b%%:*} << 8) | (16#$(printf '%s' "$b" | sed 's/^[^:]*:\([^.]*\)\..*/\1/') << 3) | ${b##*.} )))"
        grep -aqF "[IOMMU] fault: device $rid " "$log" || { echo "canary did not bite: no fault from the HBA $b ($rid)"; return; }
        grep -aqF '[FS] FAT32 mounted' "$log" && echo "canary did not bite: FAT32 mounted"
    }
    # IOMMU: the PASS boot behind AMD-Vi on a kernel that fails closed
    # (DEVICE_FAIL_CLOSED=y): the HBA's DMA goes through its own domain. Two
    # canaries, each of which must leave the disk HBA's DMA refused by the unit
    # (`ahci_blocked_why`): IOMMUCANARY builds `azos_iommu/declared-dma-ignored-canary`
    # (AHCI placed as a driver that hands physical addresses: Block, no domain),
    # LATE builds `azos_drv_block/ahci-late-enable-canary` (the domain is enabled
    # after IDENTIFY, so the HBA's first DMA meets the Block it started in).
    #
    # q35 has an AHCI controller of its own, with no disk here: the driver takes the added one and refuses the second, whose vector goes
    # back. LOST builds `azos_drv_base/one-vector-any-canary`, where that takes the first one's vector with it: the volume still mounts, no
    # interrupt is taken, and the driver must say so.
    x86_ahci_row() { # x86_ahci_row <label> <PASS|FAIL|NONCQ|NOTRIM|LOST|IOMMU|IOMMUCANARY|LATE>
        local label="$1" expect="$2" why="" qwhy="" w sel="" tdir amdvi=amd-iommu,dma-remap=on
        case "$expect" in IOMMU*|LATE) amd_vi_missing "$label" "$amdvi" && return ;; esac
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        local tag; tag="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-')"
        local log="$CI_LOG_DIR/x86-${tag}.log" kimg="$CI_LOG_DIR/kernel-x86-${tag}" dimg="$CI_LOG_DIR/disk-x86-${tag}.img"
        local base=config/defconfigs/robot-sbc-x86_64-dev+qemu+linux+pci.config def="$CI_LOG_DIR/x86-${tag}.defconfig"
        local hd="ide-hd,drive=sata0,bus=ahci.0" stop='AHCI\] queue:|KERNEL PANIC' kcfg="$AZOS_OUT/build/x86_64-ahci-${tag}.config"
        local -a unit=()
        tdir="$AZOS_OUT/target/x86_64-ahci-${tag}"
        rm -f "$kimg" "$kimg.features"
        case "$expect" in
            FAIL)
                { sed '/^CONFIG_DRV_AHCI=y/d' "$base"; echo "$GATE_KCONFIG_EXTRA"; } >"$def"
                stop='AHCI\] by interrupt|KERNEL PANIC' ;;
            NONCQ)
                { sed '/^CONFIG_AHCI_NCQ_DEPTH=/d' "$base"; echo CONFIG_AHCI_NCQ_DEPTH=1; echo "$GATE_KCONFIG_EXTRA"; } >"$def" ;;
            IOMMU|IOMMUCANARY|LATE)
                { cat "$base"; echo "$GATE_KCONFIG_EXTRA"; echo CONFIG_DEVICE_FAIL_CLOSED=y; } >"$def"
                unit=(-device "$amdvi") tdir="$AZOS_OUT/target/x86_64-ahci-iommu"
                local -x X86_TCG="unverified: the IOMMU model beside the interrupt chip of KVM"
                [ "$expect" = IOMMUCANARY ] && sel=azos_iommu/declared-dma-ignored-canary
                [ "$expect" = LATE ] && sel=azos_drv_block/ahci-late-enable-canary
                [ -n "$sel" ] && stop='IOMMU\] fault: |KERNEL PANIC' ;;
            *)
                { cat "$base"; echo "$GATE_KCONFIG_EXTRA"; } >"$def"
                # The driver's word comes `IrqWatch::LOST_S` after the first lost interrupt: the boot goes on past the self-test.
                [ "$expect" = LOST ] && sel=azos_drv_base/one-vector-any-canary && local X86_LINGER=15
                [ "$expect" = NOTRIM ] && hd="$hd,discard_granularity=0" ;;
        esac
        logged make x86_64 X86_64_DEFCONFIG="$def" X86_64_KCONFIG="$kcfg" \
            X86_64_TARGET_DIR="$tdir" X86_64_IMG="$kimg" X86_64_SELECT="$sel" \
            && builtin printf '%s\n' "$sel" >"$kimg.features" \
            || { bad; echo "      make x86_64 ($def${sel:+, $sel}) did not build"; return; }
        case "$expect" in IOMMU*|LATE)
            grep -qx 'CONFIG_DEVICE_FAIL_CLOSED=y' "$kcfg" || { bad; echo "      $kcfg lost DEVICE_FAIL_CLOSED=y"; return; } ;;
        esac
        row_disk $AZOS_OUT/build/disk-x86_64.img "$dimg" \
            || { bad; echo "      $AZOS_OUT/build/disk-x86_64.img did not build"; return; }
        par_ready
        local X86_MACHINE=q35
        x86_qemu "$kimg" "$log" 60 "$stop" -smp 1 ${unit[@]+"${unit[@]}"} \
            -drive "file=$dimg,if=none,format=raw,id=sata0" -device ich9-ahci,id=ahci -device "$hd" \
            || { rm -f "$kimg" "$kimg.features" "$dimg"; return; }
        rm -f "$kimg" "$kimg.features" "$dimg"
        grep -aqF '[PCI] host bridge: ECAM' "$log" || why="no PCI host bridge line: the PCI code did not run"
        [ -z "$why" ] && ! grep -aqF ' 8086:2922 ' "$log" && why="the ich9-ahci function was not enumerated"
        if [ "$expect" = PASS ] || [ "$expect" = LOST ]; then
            [ -z "$why" ] && ! grep -aqE '\[AHCI\] controller [0-9a-f:.]+ not used: Taken' "$log" \
                && why="no second AHCI controller was refused: the row does not try a vector that goes back"
        fi
        if [ "$expect" = LOST ]; then
            for w in '\[AHCI\] by interrupt: 0 taken, [1-9][0-9]* waits slept \(read ok, flush Ok\(\(\)\), sig 55aa\)' \
                '\[AHCI\] by interrupt, busy: 0 taken' '\[AHCI\] WARNING: the disk ends its commands and no interrupt comes'; do
                [ -z "$why" ] && ! grep -aqE -- "$w" "$log" && why="canary did not bite: no line '$w'"
            done
            if [ -z "$why" ]; then ok; rm -f "${log:?}"; return; fi
            bad; echo "      $why"; echo "      log kept: $log"; return
        fi
        if [ "$expect" = IOMMUCANARY ] || [ "$expect" = LATE ]; then
            [ -z "$why" ] && why="$(ahci_blocked_why "$log")"
            if [ -z "$why" ] && [ "$expect" = IOMMUCANARY ]; then
                ! grep -aqE 'IOMMU\] [0-9a-f:.]+ ahci: DMA blocked: its driver hands the device physical addresses' "$log" \
                    && why="canary did not bite: no AHCI function blocked as a driver that hands physical addresses"
                [ -z "$why" ] && ! grep -aqF '[AHCI] DMA mappings software-checked' "$log" \
                    && why="canary did not bite: the driver did not lose its translating domain"
                [ -z "$why" ] && grep -aqF '[AHCI] DMA translated by' "$log" && why="canary did not bite: the AHCI DMA is still translated"
            elif [ -z "$why" ]; then
                grep -aqF '[AHCI] DMA translated by amd-vi:' "$log" || why="the AHCI driver did not get a translating domain"
            fi
            if [ -z "$why" ]; then ok; rm -f "$log"; return; fi
            bad; echo "      $why"; echo "      log kept: $log"; return
        fi
        if [ "$expect" = IOMMU ]; then
            grep -aqF '[AHCI] DMA translated by amd-vi:' "$log" || why="the AHCI driver did not say its DMA is translated by amd-vi"
            [ -z "$why" ] && ! grep -aqE 'IOMMU\] [0-9a-f:.]+ ahci: domain ready, DMA blocked until its driver enables it' "$log" \
                && why="the HBA did not start blocked: $(grep -aE 'ahci: domain ready' "$log" | sed -n 1p)"
            [ -z "$why" ] && grep -aqE '\[IOMMU\] fault|ahci: DMA blocked' "$log" \
                && why="$(grep -aE '\[IOMMU\] fault|ahci: DMA blocked' "$log" | sed -n 1p)"
        fi
        if [ "$expect" = FAIL ]; then
            if [ -n "$why" ]; then
                bad; echo "      $why: the canary proves nothing"; echo "      log kept: $log"
            elif grep -aqE 'AHCI\]|FAT32 mounted' "$log"; then
                bad; echo "      the canary kernel (no DRV_AHCI) drove the disk: the row does not discriminate"; echo "      log kept: $log"
            else
                ok; echo "      canary failed as it must: without DRV_AHCI the SATA disk is not driven and nothing mounts"; rm -f "$log"
            fi
            return
        fi
        if [ -z "$why" ]; then
            for w in '[AHCI] completions by interrupt' '[FS] Block device OK' '[FS] FAT32 mounted at /fat'; do
                grep -aqF -- "$w" "$log" || { why="missing: $w"; break; }
            done
        fi
        [ -z "$why" ] && ! grep -aqE '\[AHCI\] port [0-9]+ .*: [0-9]+ sectors mode=irq' "$log" && why="no AHCI disk identified in interrupt mode"
        [ -z "$why" ] && ! grep -aqE '\[AHCI\] by interrupt: [1-9][0-9]* taken, [1-9][0-9]* waits slept \(read ok, flush Ok\(\(\)\), sig 55aa\)' "$log" \
            && why="no AHCI completion arrived by interrupt"
        [ -z "$why" ] && ! grep -aqE '\[AHCI\] by interrupt, busy: [1-9][0-9]* taken' "$log" && why="no interrupt was taken with the disk busy"
        [ -z "$why" ] && ! grep -aqE '\[AHCI\] queue: .*scratch file write ok remove ok$' "$log" && why="the FAT32 scratch file was not written and removed"
        # What IDENTIFY said (fua, trim: y/n), and what the driver counted.
        local id fua trim q
        id="$(grep -aE '\[AHCI\] port [0-9]+ .*: [0-9]+ sectors mode=' "$log" | sed -n 's/.* fua=\([yn]\) trim=\([yn]\) .*/\1 \2/p' | sed -n 1p)"
        fua="${id% *}" trim="${id#* }"
        q="$(grep -aE '\[AHCI\] queue: ' "$log" | sed -n 1p)"
        [ -z "$why" ] && [ -z "$id" ] && why="the identify line names no fua=/trim="
        [ -z "$why" ] && ! printf '%s\n' "$q" | qgrep -qF "fua commit $fua (" && why="the block layer's FUA commit does not follow IDENTIFY (fua=$fua): $q"
        if [ "$expect" = NOTRIM ]; then
            [ -z "$why" ] && [ "$trim" != n ] && why="a disk with discard_granularity=0 identified with TRIM"
            [ -z "$why" ] && ! printf '%s\n' "$q" | qgrep -qE '; 0 TRIMs;' && why="a TRIM went to a disk without it: $q"
        else
            [ -z "$why" ] && [ "$trim" != y ] && why="the disk did not identify with TRIM"
            [ -z "$why" ] && ! printf '%s\n' "$q" | qgrep -qE '; [1-9][0-9]* TRIMs;' && why="the removed file's chain was not TRIMmed: $q"
        fi
        grep -aqE '\[AHCI\] port [0-9]+: ([2-9]|[12][0-9]|3[0-2]) command slot\(s\), native command queuing' "$log" \
            || qwhy="the disk was not driven with NCQ"
        [ -z "$qwhy" ] && ! printf '%s\n' "$q" | qgrep -qE '^\[AHCI\] queue: [0-9]+ slot\(s\), ([2-9]|[1-9][0-9]+) in the disk at once \(read of [0-9]+ sectors ok\)' \
            && qwhy="never two commands in the disk at once: $q"
        grep -aqE 'KERNEL PANIC|\[X86-TRAP\]|FAILED' "$log" && why="$(grep -aE 'KERNEL PANIC|\[X86-TRAP\]|FAILED' "$log" | sed -n 1p)"
        if [ "$expect" = NONCQ ]; then
            if [ -n "$why" ]; then
                bad; echo "      $why: the canary proves nothing"; echo "      log kept: $log"
            elif [ -z "$qwhy" ]; then
                bad; echo "      the queue checks pass with AHCI_NCQ_DEPTH=1: they do not discriminate"; echo "      log kept: $log"
            else
                ok; echo "      canary failed as it must: $qwhy"; rm -f "$log"
            fi
            return
        fi
        [ -z "$why" ] && why="$qwhy"
        if [ -z "$why" ]; then ok; rm -f "$log"; return; fi
        bad; echo "      $why"; echo "      log kept: $log"
    }
    par "x86_64: PCI AHCI mounts FAT (q35)" x86_ahci_row "x86_64: PCI AHCI mounts FAT (q35)" PASS
    par "x86_64: PCI AHCI canary (no driver)" x86_ahci_row "x86_64: PCI AHCI canary (no driver)" FAIL
    par "x86_64: AHCI vector lost canary" x86_ahci_row "x86_64: AHCI vector lost canary" LOST
} # gate rows

# gate-slot: x86_blk_idle_row 40
gate_rows_x86_64_hung_safe_stop_action() {
    par "x86_64: hung: safe stop action" x86_hung_row "x86_64: hung: safe stop action" SAFE_STOP no
    par "x86_64: hung: safe stop action, canary" x86_hung_row "x86_64: hung: safe stop action, canary" SAFE_STOP yes
} # gate rows

# gate-slot: x86_blk_idle_row 70
gate_rows_x86_64_iommu_fail_open_canary() {
    par "x86_64 iommu: fail open canary" x86_iommu_row "x86_64 iommu: fail open canary" \
        amd-iommu,dma-remap=on amd-vi CANARY bail
} # gate rows

# gate-slot: x86_blk_idle_row 90
gate_rows_x86_seclog_tpm_row() {
    # The sealed security log on the TPM (kernel/src/boot/seclog.rs,
    # kernel/src/boot/tpm.rs `install_seclog`): a kernel with SEC_LOG and a seal
    # every second boots twice against one swtpm state on q35's tpm-crb. Boot 1
    # defines the anchor (extend) and counter indexes and seals to them; boot 2
    # must start from what boot 1 left: its anchor is boot 1's last seal's, its
    # counter boot 1's last counter, and its seals are tpm-nv, not advisory.
    # `fresh` (the canary) gives boot 2 a TPM state of its own: the anchor is
    # zero and the counter 0, and the row must go red on the link it checks.
    # This also holds, on swtpm, what the docs rely on: a counter's first
    # increment starts above the TPM's highest counter. Without swtpm the row
    # SKIPs (no download here). First boot: not run when this was written.
    x86_seclog_tpm_row() { # x86_seclog_tpm_row <label> <same|fresh>
        local label="$1" mode="$2" why="" tap="" bus
        if ! command -v swtpm >/dev/null 2>&1; then
            skip_row "$label"; printf "  %-26s%s\n" "${label}..." "SKIP (no swtpm on this host: QEMU's tpm-crb needs it)"; return 0
        fi
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        local tag; tag="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-')"
        local kimg="$CI_LOG_DIR/kernel-x86-${tag}" def="$CI_LOG_DIR/x86-${tag}.defconfig" t1="$ROW_DIR/tpm1" t2
        { cat config/defconfigs/robot-sbc-x86_64-dev+qemu+linux+pci.config; echo 'CONFIG_SEC_LOG=y'; echo 'CONFIG_SEC_LOG_SEAL_S=1'; } >"$def"
        logged make x86_64 X86_64_DEFCONFIG="$def" X86_64_KCONFIG="$AZOS_OUT/build/x86_64-seclog-${tag}.config" \
            X86_64_TARGET_DIR="$AZOS_OUT/target/x86_64-seclog" X86_64_IMG="$kimg" \
            && builtin printf '\n' >"$kimg.features" \
            || { bad; echo "      make x86_64 (+ SEC_LOG, a seal a second) did not build"; return; }
        grep -q '^CONFIG_SEC_LOG_SEAL_TPM_NV=y$' "$AZOS_OUT/build/x86_64-seclog-${tag}.config" \
            || { bad; echo "      the configuration does not seal to the TPM"; return; }
        t2="$t1"; [ "$mode" = fresh ] && t2="$ROW_DIR/tpm2"
        tpm_state_new "$t1" && { [ "$t2" = "$t1" ] || tpm_state_new "$t2"; } || { bad; echo "      $TPM_WHY"; return; }
        local n
        for n in 1 2; do
            local tdir="$t1"; [ "$n" = 2 ] && tdir="$t2"
            bus="$CI_LOG_DIR/x86-${tag}-$n.log.bus"
            tpm_swtpm_up "$tdir" "$bus" || return
            par_ready
            X86_MACHINE=q35 x86_qemu "$kimg" "$CI_LOG_DIR/x86-${tag}-$n.log" 90 'seclog: seal 3 through|KERNEL PANIC' -smp 1 \
                -chardev socket,id=chrtpm,path="$tdir/sock" -tpmdev emulator,id=tpm0,chardev=chrtpm -device tpm-crb,tpmdev=tpm0 \
                || { tpm_swtpm_down; return; }
            tpm_swtpm_down
            [ -n "$tap" ] || tap="$(tpm_bus_verdict "$bus")"
        done
        local l1="$CI_LOG_DIR/x86-${tag}-1.log" l2="$CI_LOG_DIR/x86-${tag}-2.log" last a2 c1 c2
        for f in "$l1" "$l2"; do
            grep -aqE 'KERNEL PANIC|\[X86-TRAP\]' "$f" && why="$f: $(grep -aE 'KERNEL PANIC|\[X86-TRAP\]' "$f" | sed -n 1p)"
            [ -z "$why" ] && ! grep -aqE '^seclog: seal [0-9]+ through [0-9]+ counter [1-9][0-9]* nonce [0-9a-f]{16} head [0-9a-f]{64} anchor [0-9a-f]{64} tpm-nv' "$f" \
                && why="$f: no seal the TPM took"
        done
        if [ -z "$why" ]; then
            last="$(tr -d '\r' <"$l1" | grep -aE '^seclog: seal ' | sed -n '$p')"
            a2="$(tr -d '\r' <"$l2" | grep -aoE '\[SECLOG\] sealing to tpm-nv every [0-9]+ s, boot [0-9a-f]{16}, anchor [0-9a-f]{64}, counter [0-9]+' | sed -n 1p)"
            c1="$(echo "$last" | awk '{print $7}')"; c2="$(echo "$a2" | awk '{print $NF}')"
            [ -n "$a2" ] || why="boot 2 did not seal to the TPM"
            [ -z "$why" ] && [ "$(echo "$a2" | awk '{print $(NF-2)}' | tr -d ,)" != "$(echo "$last" | awk '{print $13}')" ] \
                && why="boot 2's anchor is not boot 1's last seal"
            [ -z "$why" ] && [ "$c2" != "$c1" ] && why="boot 2's counter ($c2) is not boot 1's last ($c1)"
        fi
        rm -rf "$t1" "$t2" "$kimg" "$kimg.features"
        if [ -n "$tap" ]; then bad; echo "      $tap"; return; fi
        if [ "$mode" = fresh ]; then
            if [ -z "$why" ]; then bad; echo "      boot 2 on a TPM of its own linked to boot 1: the row does not discriminate"; return; fi
            ok; echo "      canary failed as it must: $why"; rm -f "${l1:?}" "${l2:?}" "${l1:?}.bus" "${l2:?}.bus"; return
        fi
        if [ -z "$why" ]; then ok; rm -f "${l1:?}" "${l2:?}" "${l1:?}.bus" "${l2:?}.bus"; return; fi
        bad; echo "      $why"; echo "      logs kept: $l1 $l2"
    }
    par "x86_64: sealed security log on the TPM" x86_seclog_tpm_row "x86_64: sealed security log on the TPM" same
} # gate rows

# gate-slot: x86_blk_idle_row 110
gate_rows_x86_tsc_watchdog_row() {
    # The TSC watchdog (Kconfig X86_TSC_WATCHDOG, arch/x86_64/src/
    # timer.rs `watch`, kernel/src/entry/x86_64/ext/tsc_watchdog.rs) on QEMU q35,
    # the machine with an HPET to watch the TSC against (microvm has none, so
    # its rows never start the task). QEMU's TSC is not invariant, so the
    # kernel is the PCI one with X86_TSC_CLOCK_ALWAYS: the TSC is the clock and
    # the watchdog checks it every X86_TSC_WATCHDOG_MS. Its bound is 2%
    # (X86_TSC_WATCHDOG_PPM=20000): QEMU's 20 ms boot calibration is already
    # 1000-1800 ppm off unloaded, more under the gate's load. The plain boot
    # runs 20 s, about 40 checks, and must not demote the TSC; the canary boot
    # arms `canary=x86-tsc-skew` (the TSC made to run four times the bound
    # fast) on the same kernel, and the watchdog must demote it to the HPET,
    # whose clock must then run one more interval. CPUs 0 and 1 belong to the
    # robot RT cluster; CPU 2 is left for the watchdog.
    x86_tsc_watchdog_row() { # x86_tsc_watchdog_row <label> <PASS|FAIL>
        local -x X86_TCG="unverified: the host's TSC against the HPET that QEMU emulates"
        local label="$1" expect="$2" why=""
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        local tag; tag="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-')"
        local log="$CI_LOG_DIR/x86-${tag}.log" kimg="$CI_LOG_DIR/kernel-x86-${tag}"
        local def="$CI_LOG_DIR/x86-${tag}.defconfig" append="" stop='KERNEL PANIC|TSC demoted' secs=20
        rm -f "$kimg" "$kimg.features"
        { cat config/defconfigs/robot-sbc-x86_64-dev+qemu+linux+pci.config; echo 'CONFIG_X86_TSC_CLOCK_ALWAYS=y'; echo 'CONFIG_X86_TSC_WATCHDOG_PPM=20000'; } >"$def"
        logged make x86_64 X86_64_DEFCONFIG="$def" X86_64_KCONFIG="$AZOS_OUT/build/x86_64-tscwd-${tag}.config" \
            X86_64_TARGET_DIR="$AZOS_OUT/target/x86_64-tscwd" X86_64_IMG="$kimg" \
            && builtin printf '\n' >"$kimg.features" \
            || { bad; echo "      make x86_64 (robot-sbc-x86_64-dev+qemu+linux+pci.config + X86_TSC_CLOCK_ALWAYS) did not build"; return; }
        if [ "$expect" = FAIL ]; then
            append="canary=x86-tsc-skew" stop='KERNEL PANIC|clock runs: '
            secs=60
        fi
        par_ready
        X86_MACHINE=q35 x86_qemu "$kimg" "$log" "$secs" "$stop" -smp 3 ${append:+-append "$append"} \
            || { rm -f "$kimg" "$kimg.features"; return; }
        rm -f "$kimg" "$kimg.features"
        grep -aqE '\[TIMER\] watchdog: TSC against the HPET every [0-9]+ ms, bound [0-9]+ ppm \(prio [0-9]+, CPU 2\)' "$log" \
            || why="missing watchdog line on CPU 2 outside the RT cluster"
        [ -z "$why" ] && ! grep -aqF '[SCHED] Starting scheduler on boot CPU' "$log" \
            && why="missing scheduler start"
        grep -aqE 'KERNEL PANIC|\[X86-TRAP\]' "$log" && why="$(grep -aE 'KERNEL PANIC|\[X86-TRAP\]' "$log" | sed -n 1p)"
        if [ -z "$why" ] && [ "$expect" = FAIL ]; then
            if ! grep -aqE '\[TIMER\] TSC demoted: it ran \+[0-9]+ ppm from the HPET \(bound [0-9]+ ppm\); the clock is the HPET from now on' "$log"; then
                why="the skewed TSC was not demoted: the watchdog does not discriminate"
            elif ! grep -aqE '\[TIMER\] the HPET clock runs: [1-9][0-9]* ms over one [0-9]+ ms interval' "$log"; then
                why="the HPET clock did not run an interval after the demotion"
            fi
        elif [ -z "$why" ]; then
            grep -aqF 'TSC demoted' "$log" && why="an agreeing TSC was demoted: $(grep -aF 'TSC demoted' "$log" | sed -n 1p)"
        fi
        if [ -z "$why" ]; then ok; rm -f "$log"; return; fi
        bad; echo "      $why"; echo "      log kept: $log"
    }
    par "x86_64: TSC watchdog keeps the TSC (q35)" x86_tsc_watchdog_row "x86_64: TSC watchdog keeps the TSC (q35)" PASS
    par "x86_64: TSC watchdog demotes a skewed TSC (q35)" x86_tsc_watchdog_row "x86_64: TSC watchdog demotes a skewed TSC (q35)" FAIL
    # The Intel I225/I226 driver (Kconfig DRV_IGC, crates/drivers/net/src/igc.rs, built
    # into qemu-x86_64-pci.config) on QEMU's `-device igb`: an 82576, the same advanced
    # descriptors, bound to the same driver by its id (hwbus.ids) but with the 82576's
    # interrupt registers (0xc0, not the I225's 0x1500) and PHY address (igc.rs `family`).
    # The controller is reset, its PHY's auto-negotiation restarted, it reads its station
    # address, starts both rings and reports the link up; microvm routes the MSI
    # (`mode=irq`), and a host datagram through a UDP hostfwd must then reach the ring and
    # raise an RX MSI whose cause the driver reads (net-poll's `RX MSI woke this task` or
    # `RX MSI taken but no ISR wake dispatched`: whether the wake found net-poll asleep is
    # the scheduler's business, not the NIC's). Interrupt registers at the wrong offsets
    # leave the mask clear and the cause unread, and neither line comes. Canary: the same
    # kernel with QEMU's
    # `-device e1000e` (an 82574L, the e1000e driver's id): igc must not bind it, and the
    # e1000e driver must (so the NIC was present and the PCI stage ran). With driver
    # `e1000e` the same PASS row runs the e1000e driver on its 82574L: its rings and
    # buffers carved from its storage through the driver kit's DMA reach, its MSI the
    # kit's `MsiIrq` (crates/drivers/net/src/pci_nic.rs).
    # With `two` a second NIC of the same model gets a ring pair, a vector and an interface of
    # its own (Kconfig NET_MAX_NICS).
    x86_igc_row() { # x86_igc_row <label> <QEMU NIC device> <PASS|FAIL> [driver: igc] [two]
        local label="$1" nic="$2" expect="$3" drv="${4:-igc}" two="${5:-}" why="" w port=47125 stop='\[NET\] (igc|e1000e): MAC|KERNEL PANIC' fwd=""
        # Its own host port: the igc and e1000e PASS rows run side by side.
        [ "$drv" = e1000e ] && port=47126
        [ -n "$two" ] && port=47127
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        local tag; tag="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-')"
        local log="$CI_LOG_DIR/x86-${tag}.log" kimg="$CI_LOG_DIR/kernel-x86-${tag}" dimg="$CI_LOG_DIR/disk-x86-${tag}.img"
        if [ "$expect" = PASS ]; then
            if lsof -iUDP:"$port" >/dev/null 2>&1; then
                bad; echo "      host UDP port $port is in use; row not run"; return
            fi
            stop='NET-POLL\] RX MSI (woke|taken)|KERNEL PANIC|\[X86-TRAP\]'
            fwd=",hostfwd=udp:127.0.0.1:${port}-:7777"
        fi
        rm -f "$kimg" "$kimg.features"
        logged make x86_64 X86_64_DEFCONFIG=config/defconfigs/robot-sbc-x86_64-dev+qemu+linux+pci.config \
            X86_64_KCONFIG="$AZOS_OUT/build/x86_64-igc-${tag}.config" \
            X86_64_TARGET_DIR="$AZOS_OUT/target/x86_64-igc-${tag}" X86_64_IMG="$kimg" \
            && builtin printf '\n' >"$kimg.features" \
            || { bad; echo "      make x86_64 (qemu-x86_64-pci.config) did not build"; return; }
        row_disk $AZOS_OUT/build/disk-x86_64.img "$dimg" \
            || { bad; echo "      $AZOS_OUT/build/disk-x86_64.img did not build"; return; }
        par_ready
        local poke=""
        if [ "$expect" = PASS ]; then
            # Once net-poll runs, three datagrams to the guest's port 7777. A log
            # kept by a failed run would say so at once: it goes first. The sender
            # waits up to 120 s, x86_qemu's 90 s plus a wait for a QEMU slot.
            rm -f "$log"
            ( i=0; while [ "$i" -lt 240 ]; do
                  grep -aqF 'NET-POLL] Phase U1' "$log" 2>/dev/null && break
                  i=$((i + 1)); sleep 0.5
              done
              sleep 3
              for n in 1 2 3; do printf 'igc-%s' "$n" | nc -u -w1 127.0.0.1 "$port" 2>/dev/null; done ) &
            poke=$!
        fi
        X86_MACHINE=microvm,pcie=on x86_qemu "$kimg" "$log" 90 "$stop" -smp 1 \
            -drive "file=$dimg,if=none,format=raw,id=pcinvme0" -device nvme,serial=deadbeef,drive=pcinvme0 \
            -netdev "user,id=igcn0$fwd" -device "$nic,netdev=igcn0" \
            ${two:+-netdev user,id=igcn1 -device "$nic,netdev=igcn1"} \
            || { [ -n "$poke" ] && { kill "$poke" 2>/dev/null; wait "$poke" 2>/dev/null; }; rm -f "$kimg" "$kimg.features" "$dimg"; return; }
        [ -n "$poke" ] && { kill "$poke" 2>/dev/null; wait "$poke" 2>/dev/null; }
        rm -f "$kimg" "$kimg.features" "$dimg"
        grep -aqF '[PCI] host bridge: ECAM' "$log" || why="no PCI host bridge line: the PCI code did not run"
        if [ "$expect" = FAIL ]; then
            if [ -n "$why" ]; then
                bad; echo "      $why: the canary proves nothing"; echo "      log kept: $log"
            elif ! grep -aqF '[NET] e1000e: MAC' "$log"; then
                bad; echo "      the e1000e driver did not bind its own NIC: the canary proves nothing"; echo "      log kept: $log"
            elif grep -aqE '\[NET\] igc ' "$log"; then
                bad; echo "      the igc driver bound a NIC that is not an igb: the row does not discriminate"; echo "      log kept: $log"
            else
                ok; echo "      canary failed as it must: igc left the e1000e NIC to the e1000e driver"; rm -f "$log"
            fi
            return
        fi
        if [ -z "$why" ]; then
            local words=(' 8086:10c9 ' '[NET] igc ' ' mode=irq ' ' model=Igb ' '[NET] igc link up ' '[NET] igc: MAC 52:54:00:12:34:56')
            [ "$drv" = e1000e ] && words=(' 8086:10d3 ' '[NET] e1000e ' ' mode=irq ' '[NET] e1000e link up ' '[NET] e1000e: MAC 52:54:00:12:34:56')
            [ -n "$two" ] && words+=("[NET] $drv: MAC 52:54:00:12:34:57" '[NET] 2 interfaces up')
            for w in "${words[@]}"; do
                grep -aqF -- "$w" "$log" || { why="missing: $w"; break; }
            done
        fi
        [ -z "$why" ] && ! grep -aqE '\[NET-POLL\] RX MSI (woke this task|taken but no ISR wake dispatched): rx [0-9]+ -> [0-9]+' "$log" \
            && why="no RX MSI from the datagrams: the receive cause was not read"
        [ -z "$why" ] && grep -aqE "\\[NET\\] $drv .* not used" "$log" && why="$(grep -aE "\\[NET\\] $drv .* not used" "$log" | sed -n 1p)"
        grep -aqE 'KERNEL PANIC|\[X86-TRAP\]|FAILED' "$log" && why="$(grep -aE 'KERNEL PANIC|\[X86-TRAP\]|FAILED' "$log" | sed -n 1p)"
        if [ -z "$why" ]; then
            ok; echo "      $(grep -aE "\\[NET\\] $drv .*mode=" "$log" | sed -n 1p)"
            echo "      $(grep -aE '\[NET-POLL\] RX MSI' "$log" | sed -n 1p)"; rm -f "$log"; return
        fi
        bad; echo "      $why"; echo "      log kept: $log"
    }
    par "x86_64: igc binds QEMU igb" x86_igc_row "x86_64: igc binds QEMU igb" igb PASS
    par "x86_64: igc leaves e1000e canary" x86_igc_row "x86_64: igc leaves e1000e canary" e1000e FAIL
    par "x86_64: e1000e takes an RX MSI" x86_igc_row "x86_64: e1000e takes an RX MSI" e1000e PASS e1000e
    par "x86_64: two e1000e, two interfaces" x86_igc_row "x86_64: two e1000e, two interfaces" e1000e PASS e1000e two
    # Four receive queues of an igb (Kconfig IGC_RX_QUEUES), a poller on each of four CPUs: TCP
    # connections from many host ports hash to different queues, and at least two queues past the
    # first must say that they take frames. Canary: the same connections with one queue.
    x86_igb_queues_row() { # x86_igb_queues_row <label> <PASS|FAIL>
        local label="$1" expect="$2" why="" port=47128 n=4 i=0 took poke
        [ "$expect" = FAIL ] && n=1 port=47129
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        local tag; tag="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-')"
        local log="$CI_LOG_DIR/x86-${tag}.log" kimg="$CI_LOG_DIR/kernel-x86-${tag}" def="$CI_LOG_DIR/x86-${tag}.defconfig"
        if lsof -iTCP:"$port" >/dev/null 2>&1; then
            bad; echo "      host TCP port $port is in use; row not run"; return
        fi
        { cat config/defconfigs/robot-sbc-x86_64-dev+qemu+linux+pci.config; echo "CONFIG_IGC_RX_QUEUES=$n"; } >"$def"
        rm -f "$kimg" "$kimg.features" "$log"
        logged make x86_64 X86_64_DEFCONFIG="$def" X86_64_KCONFIG="$AZOS_OUT/build/x86_64-igb-${tag}.config" \
            X86_64_TARGET_DIR="$AZOS_OUT/target/x86_64-igb-queues-$n" X86_64_IMG="$kimg" \
            && builtin printf '\n' >"$kimg.features" \
            || { bad; echo "      make x86_64 (IGC_RX_QUEUES=$n) did not build"; return; }
        grep -qx "CONFIG_IGC_RX_QUEUES=$n" "$AZOS_OUT/build/x86_64-igb-${tag}.config" \
            || { bad; echo "      the configuration lost IGC_RX_QUEUES=$n"; return; }
        par_ready
        ( while [ "$i" -lt 120 ]; do
              grep -aqF 'NET-POLL] Phase U1' "$log" 2>/dev/null && break
              i=$((i + 1)); sleep 0.5
          done
          sleep 3
          for i in $(seq 1 24); do nc -w1 127.0.0.1 "$port" </dev/null >/dev/null 2>&1; done ) &
        poke=$!
        X86_MACHINE=microvm,pcie=on x86_qemu "$kimg" "$log" 90 'KERNEL PANIC|\[X86-TRAP\]' -smp 4 \
            -netdev "user,id=igbq0,hostfwd=tcp:127.0.0.1:${port}-:7777" -device igb,netdev=igbq0
        kill "$poke" 2>/dev/null; wait "$poke" 2>/dev/null
        rm -f "$kimg" "$kimg.features" "$def"
        took="$(grep -aoE 'receive queue [123] takes frames on CPU [123]' "$log" | sort -u | grep -c .)"
        if grep -aqE 'KERNEL PANIC|\[X86-TRAP\]' "$log"; then why="$(grep -aE 'KERNEL PANIC|\[X86-TRAP\]' "$log" | sed -n 1p)"
        elif ! grep -aqF '[NET] igc: MAC 52:54:00:12:34:56' "$log"; then why="the igb did not come up"
        elif [ "$expect" = PASS ]; then
            grep -aqE '\[NET\] igc .* queues=4 ' "$log" || why="the controller did not get four queues"
            [ -z "$why" ] && [ "$took" -lt 2 ] && why="$took queue(s) past the first took frames"
        elif [ "$took" != 0 ]; then why="canary did not bite: a queue past the first took frames"
        fi
        if [ -z "$why" ]; then ok; rm -f "$log"; return; fi
        bad; echo "      $why"; echo "      log kept: $log"
    }
    par "x86_64: igb spreads flows over CPUs" x86_igb_queues_row "x86_64: igb spreads flows over CPUs" PASS
    par "x86_64: igb one queue canary" x86_igb_queues_row "x86_64: igb one queue canary" FAIL
    # The x86 PC on QEMU q35, under OVMF and Limine (Kconfig X86_BOOT_LIMINE,
    # `make run-x86-pc`), once per CPU model: the speculation mitigations
    # (Kconfig X86_MIT_*, arch/x86_64/src/mitigations.rs) are chosen
    # by probe, so each row asserts the choice for the CPUID the guest sees:
    # the identity the probe read, the verdicts and the ring-3 boundary line
    # (<want> lines must be in the log, <deny> lines, the other path, must
    # not). The models are pinned to `-v1`. TCG drops spec-ctrl,
    # arch-capabilities and auto-ibrs (QEMU's warning, in the log, is a
    # <want>), so every model boots the retpoline with no BHB loop; the
    # eIBRS, AutoIBRS, BHI_DIS_S and loop choices are the arch-tests and
    # x86-platform-tests rows and their canaries. Image: the same
    # `make x86_64-limine` kernel for every model, booted from a per-row ESP.
    # SKIPPED, not failed, without Limine or the UEFI firmware (Limine is the
    # gitlink third_party/limine, `tools/build/third_party_fetch.sh limine`, or
    # LIMINE_DIR; `make x86-pc-prereq` says what is missing).
    x86_pc_row() { # x86_pc_row <label> <qemu -cpu> <want, |-separated fixed strings> <deny, |-separated or "">
        local label="$1" cpu="$2" want="$3" deny="$4" why="" w i=0
        printf "  %-26s" "${label}..."
        if ! make -s x86-pc-prereq >/dev/null 2>&1; then
            skip_row; echo "skipped (no Limine or OVMF: tools/build/third_party_fetch.sh limine, see make x86-pc-prereq)"; return
        fi
        mkdir -p "$CI_LOG_DIR"
        local tag; tag="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-')"
        local log="$CI_LOG_DIR/x86pc-${tag}.log" esp="$CI_LOG_DIR/x86pc-${tag}-esp" vars="$CI_LOG_DIR/x86pc-${tag}-vars.fd"
        logged make x86-pc-esp X86_PC_ESP="$esp" X86_PC_VARS="$vars" \
            || { bad; echo "      make x86-pc-esp (x86_64-limine) did not build"; return; }
        local args; args="$(make -s x86-pc-qemu-args QEMU_X86_64_CPU="$cpu" X86_PC_ESP="$esp" X86_PC_VARS="$vars")" \
            || { bad; echo "      make x86-pc-qemu-args failed"; return; }
        par_ready
        qemu_wait
        : >"$log"
        # shellcheck disable=SC2086
        qemu-system-x86_64 $args </dev/null >"$log" 2>&1 &
        local pid=$!
        # The banner line the decision ends with, or the end of the road.
        while [ "$i" -lt 480 ] && kill -0 "$pid" 2>/dev/null; do
            tr -d '\r' <"$log" | qgrep -aqE '\[MITIGATE\] indirect branches:|KERNEL PANIC|\[LIMINE\] refusing|REFUSED|\[ISA\] FATAL' && break
            i=$((i + 1)); sleep 0.5
        done
        if kill -0 "$pid" 2>/dev/null; then kill "$pid" 2>/dev/null; sleep 2; kill -9 "$pid" 2>/dev/null; fi
        wait "$pid" 2>/dev/null
        tr -d '\r' <"$log" >"$log.t" && mv "$log.t" "$log"
        rm -rf "$esp" "$vars"
        grep -aqF '[LIMINE] image linked at' "$log" || why="Limine never started the kernel (no [LIMINE] image line)"
        if [ -z "$why" ]; then
            local IFS='|'
            for w in $want; do
                grep -aqF -- "$w" "$log" || { why="missing: $w"; break; }
            done
            if [ -z "$why" ] && [ -n "$deny" ]; then
                for w in $deny; do
                    grep -aqF -- "$w" "$log" && { why="took the wrong path: $w"; break; }
                done
            fi
            unset IFS
        fi
        [ -z "$why" ] && grep -aqE 'KERNEL PANIC|\[X86-TRAP\]' "$log" \
            && why="$(grep -aE 'KERNEL PANIC|\[X86-TRAP\]' "$log" | sed -n 1p)"
        if [ -z "$why" ]; then ok; rm -f "$log"; return; fi
        bad; echo "      $why"; echo "      log kept: $log"
    }
} # gate rows

# gate-slot: x86_pc_nehalem 10
gate_rows_x86_pc_nehalem() {
    # Nehalem predates SMEP, which the default requires: `+smep` keeps the
    # model's identity and mitigation verdicts. The next row is the same CPU
    # without it.
    par "x86_pc: Nehalem" x86_pc_row "x86_pc: Nehalem" Nehalem-v1,+smep \
        "[MITIGATE] cpu Intel family 6 model 0x1a stepping 3, no ARCH_CAPABILITIES|$X86_PC_RETPOLINE|$X86_PC_NO_LOOP" "$X86_PC_NOT_EIBRS"
} # gate rows

# gate-slot: x86_pc_nehalem 30
gate_rows_x86_pc_haswell() {
    par "x86_pc: Haswell" x86_pc_row "x86_pc: Haswell" Haswell-v1 \
        "[MITIGATE] cpu Intel family 6 model 0x3c stepping 4, no ARCH_CAPABILITIES|$X86_PC_RETPOLINE|$X86_PC_NO_LOOP" "$X86_PC_NOT_EIBRS"
    par "x86_pc: Skylake-Client" x86_pc_row "x86_pc: Skylake-Client" Skylake-Client-v1 \
        "[MITIGATE] cpu Intel family 6 model 0x5e stepping 3, no ARCH_CAPABILITIES|$X86_PC_RETPOLINE|retbleed=vulnerable|$X86_PC_NO_LOOP" "$X86_PC_NOT_EIBRS"
    # The eIBRS models, with the bits Ice Lake's -v1 predates named by hand.
    par "x86_pc: Icelake-Server" x86_pc_row "x86_pc: Icelake-Server" \
        "Icelake-Server-v1,+spec-ctrl,+arch-capabilities,+rdctl-no,+ibrs-all,+mds-no,+taa-no" \
        "$X86_PC_NO_ARCH_CAPS|[MITIGATE] cpu Intel family 6 model 0x86 stepping 0, no ARCH_CAPABILITIES|$X86_PC_RETPOLINE|$X86_PC_NO_LOOP" "$X86_PC_NOT_EIBRS"
    par "x86_pc: SapphireRapids" x86_pc_row "x86_pc: SapphireRapids" SapphireRapids-v1 \
        "$X86_PC_NO_ARCH_CAPS|[MITIGATE] cpu Intel family 6 model 0x8f stepping 4, no ARCH_CAPABILITIES|$X86_PC_RETPOLINE|$X86_PC_NO_LOOP" "$X86_PC_NOT_EIBRS"
    # AMD: Zen 2 needs Zenbleed's DE_CFG bit; Zen 3 is not Retbleed- or
    # Zenbleed-affected; Zen 4's AutoIBRS is dropped by TCG.
    par "x86_pc: EPYC-Rome" x86_pc_row "x86_pc: EPYC-Rome" EPYC-Rome-v1 \
        "[MITIGATE] cpu AMD family 23 model 0x31 stepping 0, no ARCH_CAPABILITIES|spectre_v2=retpoline bhi=not-affected|meltdown=not-affected|zenbleed=de-cfg|$X86_PC_NO_LOOP" "$X86_PC_NOT_EIBRS"
    par "x86_pc: EPYC-Milan" x86_pc_row "x86_pc: EPYC-Milan" EPYC-Milan-v1 \
        "[MITIGATE] cpu AMD family 25 model 0x1 stepping 1, no ARCH_CAPABILITIES|spectre_v2=retpoline bhi=not-affected|zenbleed=not-affected|retbleed=not-affected|$X86_PC_NO_LOOP" "$X86_PC_NOT_EIBRS"
    par "x86_pc: EPYC-Genoa" x86_pc_row "x86_pc: EPYC-Genoa" EPYC-Genoa-v1 \
        "${X86_PC_TCG_DROP}[eax=80000021h].EAX.auto-ibrs [bit 8]|[MITIGATE] cpu AMD family 25 model 0x11 stepping 0, no ARCH_CAPABILITIES|spectre_v2=retpoline bhi=not-affected|retbleed=not-affected|$X86_PC_NO_LOOP" "$X86_PC_NOT_EIBRS"

    # Keep the direct and explicit EFI cells independent of the menu's default
    # boot protocol so that this comparison continues to run after it changes.
    x86_efi_preset_row() { # x86_efi_preset_row <label> <preset> [corrupt-map|silent-function] [nvme|virtio|usb]
        local label="$1" preset="$2" canary="${3:-}" disk="${4:-nvme}" name cfg="$ROW_DIR/preset.config"
        # The storage controller the firmware boots from, and the line of its driver.
        local ctrl='[NVME] controller' nvme='nvme,serial=azos-efi,drive=efi-nvme'
        local code vars mode cell volume copy esp args log fifo pid started elapsed
        local limit="${PRESET_EFI_BOOT_LIMIT:-240}" verdict shut
        local mk=(env KCONFIG_CONFIG="$cfg" make -C "$REPO_ROOT" --no-print-directory)
        local argv=() modes=(pvh efi)
        [ -z "$canary" ] && [ "$disk" = nvme ] || modes=(efi)
        [ "$disk" = nvme ] || ctrl='[VIRTIO-BLK] Found block device'
        # A USB disk is never asked for the boot partition: the start has no volume, and has to say what to do.
        local usb_says='[SAFETY] ESTOP restored: no system volume. It started from a USB stick,'
        # The driver does not say which PCI function its disk is behind.
        [ "$canary" != silent-function ] || mk+=(X86_64_SELECT=boot-part-silent-function-canary)
        printf '  %-26s' "$label..."
        code="$("${mk[@]}" -s print-OVMF_CODE)" && vars="$("${mk[@]}" -s print-OVMF_VARS)" \
            || { bad; echo '      could not locate OVMF firmware'; return; }
        if [ ! -f "$code" ] || [ ! -f "$vars" ]; then
            local missing=""
            [ -f "$code" ] || missing="OVMF_CODE"
            [ -f "$vars" ] || missing="${missing:+$missing, }OVMF_VARS"
            bad; echo "      missing required firmware: $missing"; return
        fi
        name="$(python3 "$REPO_ROOT/tools/build/defconfig_menu.py" --arch x86_64 --preset "$preset" </dev/null)" \
            || { bad; echo '      could not select the preset'; return; }
        name="${name//+efi/}"; name="${name//+pci/}"
        for mode in "${modes[@]}"; do
            cell="$name"; [ "$mode" = pvh ] || cell="$name+efi+pci"
            log="$ROW_DIR/$mode.log"; fifo="$ROW_DIR/$mode.fifo"
            if ! "${mk[@]}" "defconfig-$cell" >"$log.make" 2>&1 ||
                ! grep -qx "CONFIG_X86_BOOT_$(printf '%s' "$mode" | tr a-z A-Z)=y" "$cfg" ||
                ! grep -qx 'CONFIG_CONSOLE_PROGRAM_SH=y' "$cfg"; then
                bad; echo "      $cell did not select its boot protocol and native shell: $log.make"; return
            fi
            if [ "$canary" = corrupt-map ]; then
                sed '/^# CONFIG_X86_EFI_CORRUPT_MAP_CANARY is not set$/d' "$cfg" > "$cfg.canary" &&
                    printf '\nCONFIG_X86_EFI_CORRUPT_MAP_CANARY=y\n' >> "$cfg.canary" && mv "$cfg.canary" "$cfg" || { bad; return; }
                if ! "${mk[@]}" olddefconfig >>"$log.make" 2>&1 || ! grep -qx 'CONFIG_X86_EFI_CORRUPT_MAP_CANARY=y' "$cfg"; then
                    bad; echo "      EFI corrupt-map canary not selected: $log.make"; return
                fi
            fi
            if ! "${mk[@]}" build >>"$log.make" 2>&1; then
                bad; echo "      $cell build failed: $log.make"; return
            fi
            copy="$ROW_DIR/$mode.img"
            volume="$("${mk[@]}" -s print-QEMU_MEDIUM)" && cp "$volume" "$copy" \
                || { bad; echo "      $cell system volume missing: $log.make"; return; }
            if [ "$mode" = efi ]; then
                esp="$("${mk[@]}" -s print-X86_EFI_ESP)" && test -s "$esp/EFI/BOOT/BOOTX64.EFI" &&
                    cp "$vars" "$ROW_DIR/OVMF_VARS.fd" || { bad; echo '      EFI ESP or vars copy missing'; return; }
                args="$("${mk[@]}" -s print-X86_EFI_QEMU_ARGS QEMU_SSH_PORT="$(free_tcp_port)" QEMU_VOLUME="$copy" \
                    OVMF_CODE="$code" X86_EFI_VARS="$ROW_DIR/OVMF_VARS.fd")" \
                    || { bad; echo '      could not expand EFI arguments'; return; }
                if [ "$disk" != nvme ]; then
                    local instead='virtio-blk-pci,disable-legacy=on,iommu_platform=on,drive=efi-nvme'
                    [ "$disk" = virtio ] || instead='qemu-xhci,id=efi-xhci -device usb-storage,bus=efi-xhci.0,drive=efi-nvme'
                    case "$args" in *"$nvme"*) ;; *) bad; echo "      no '$nvme' to replace in the EFI arguments"; return ;; esac
                    args="${args/"$nvme"/$instead}"
                fi
                read -r -a argv <<< "qemu-system-x86_64 $args -device intel-iommu,intremap=on,eim=on"
            else
                args="$("${mk[@]}" -s print-QEMU_SYSTEM_x86_64 QEMU_SSH_PORT="$(free_tcp_port)" QEMU_VOLUME="$copy")" \
                    || { bad; echo '      could not expand PVH arguments'; return; }
                read -r -a argv <<< "$args"
            fi
            echo "      command: ${argv[*]} -accel tcg" >>"$log.make"
            mkfifo "$fifo" || { bad; echo "      could not create $fifo"; return; }
            qemu_wait
            started=$SECONDS
            "${argv[@]}" -accel tcg <"$fifo" >"$log" 2>&1 &
            pid=$!
            exec 8>"$fifo"
            shut="$(grep -x 'CONFIG_CONSOLE_LOGIN=y' "$cfg")"
            verdict=timeout
            while [ $((SECONDS - started)) -lt "$limit" ] && kill -0 "$pid" 2>/dev/null; do
                if grep -aqE 'KERNEL PANIC|\[FATAL\]|\[IR\] FATAL|\[X86-TRAP\]|\[EFI\] refusing' "$log"; then
                    verdict=refused; break
                fi
                if [ "$disk" = usb ]; then
                    if grep -aqF "$usb_says" "$log"; then verdict='said why'; break; fi
                elif grep -aqE '\[DISK\] boot partition .* is on no disk' "$log"; then verdict='no boot disk'; break; fi
                # A console with no user is shut: its first one is the preset boot rows' work. Here the start has to be confirmed.
                if [ -n "$shut" ] && grep -aqF 'press Ctrl+Alt+Del' "$log" && grep -aqF '[MM] Confirmed start:' "$log"; then
                    elapsed=$((SECONDS - started)); verdict=pass
                    if grep -aqF 'azos$ ' "$log"; then verdict='the shell ran before there was a user'; fi
                    break
                fi
                if [ -z "$shut" ] && grep -aqF 'azos$ ' "$log"; then
                    elapsed=$((SECONDS - started))
                    verdict='shell did not answer'
                    local cmd='echo efi-preset-ok' c answer_started=$SECONDS
                    sleep 1
                    for ((c = 0; c < ${#cmd}; c++)); do builtin printf '%s' "${cmd:c:1}" >&8; sleep 0.03; done
                    builtin printf '\r' >&8
                    while [ $((SECONDS - answer_started)) -lt 30 ] && kill -0 "$pid" 2>/dev/null; do
                        if tr -d '\r\0' <"$log" | qgrep -axqF 'efi-preset-ok'; then verdict=pass; break; fi
                        sleep 0.5
                    done
                    break
                fi
                sleep 0.5
            done
            if kill -0 "$pid" 2>/dev/null; then
                kill "$pid" 2>/dev/null; sleep 1; kill -9 "$pid" 2>/dev/null
            fi
            wait "$pid" 2>/dev/null
            exec 8>&-; rm -f "$fifo" "$copy"
            if [ "$canary" = silent-function ]; then
                if [ "$verdict" = 'no boot disk' ] && grep -aqF "$ctrl" "$log" && ! grep -aqF '[FS] FAT32 mounted at /fat' "$log"; then
                    ok
                else
                    bad; echo "      the unnamed function was taken for the boot disk, or never came up: $verdict ($log)"
                fi
                return
            fi
            if [ "$disk" = usb ]; then
                if [ "$verdict" = 'said why' ] && ! grep -aqF '[FS] FAT32 mounted at /fat' "$log"; then
                    ok
                else
                    bad; echo "      a start from a USB stick did not say so: $verdict ($log)"
                fi
                return
            fi
            if [ "$canary" = corrupt-map ]; then
                if [ "$verdict" = refused ] && grep -aqF '[EFI] refusing to boot: invalid memory map' "$log" &&
                    ! grep -aqE '\[BOOT\] EFI start_info:|press Ctrl\+Alt\+Del|azos\$ ' "$log"; then
                    ok
                else
                    bad; echo "      corrupt EFI map did not refuse before kernel entry: $log"
                fi
                return
            fi
            # The disk of a build that swaps to a partition has one, and the built-in row names it.
            if [ "$verdict" = pass ] && [ "$mode" = efi ] && grep -qx 'CONFIG_MM_SWAP_BACKEND_PARTITION=y' "$cfg" &&
                ! grep -aqE '\[SWAP\] main: partition .*: [1-9][0-9]* segment slots, encrypted' "$log"; then
                verdict='no swap'
            fi
            if [ "$verdict" != pass ] || grep -aqE 'KERNEL PANIC|\[FATAL\]|\[IR\] FATAL|\[X86-TRAP\]|\[EFI\] refusing' "$log"; then
                bad; echo "      $cell boot verdict: $verdict ($log)"
                tr -d '\r' <"$log" | tail -5 | sed 's/^/        /'; return
            fi
            printf '%s: %ss to shell\n' "$mode" "$elapsed" >>"$ROW_DIR/boot-times.txt"
            if [ "$mode" = efi ]; then
                local marker
                for marker in '[BOOT] EFI start_info:' 'via UEFI configuration table:' "$ctrl" \
                    "the loader's disk is behind" ': named by the loader' '[FS] FAT32 mounted at /fat'; do
                    if ! grep -aqF "$marker" "$log"; then
                        bad; echo "      missing '$marker': $log"; return
                    fi
                done
                if ! grep -aqE '\[EFI\] Secure Boot: (enabled|disabled|unknown)' "$log"; then
                    bad; echo "      missing Secure Boot state: $log"; return
                fi
                if ! grep -aqE '\[IOMMU\] vt-d at .* page tables,' "$log"; then
                    bad; echo "      no active VT-d unit: $log"; return
                fi
            elif ! grep -aqF '[BOOT] PVH start_info:' "$log"; then
                bad; echo "      direct boot did not enter via PVH: $log"; return
            fi
        done
        ok
        sed 's/^/      /' "$ROW_DIR/boot-times.txt"
    }
    par -s "x86_64: desktop cell boots on q35 under OVMF (own EFI)" x86_efi_preset_row "x86_64: desktop cell boots on q35 under OVMF (own EFI)" desktop
    par -s "x86_64: server cell boots on q35 under OVMF (own EFI)" x86_efi_preset_row "x86_64: server cell boots on q35 under OVMF (own EFI)" server
    par -s "x86_64: EFI corrupt memory map canary" x86_efi_preset_row "x86_64: EFI corrupt memory map canary" desktop corrupt-map
    par -s "x86_64: EFI boots from virtio-blk-pci" x86_efi_preset_row "x86_64: EFI boots from virtio-blk-pci" server "" virtio
    par -s "x86_64: EFI loader on a USB stick says why it is stopped" x86_efi_preset_row "x86_64: EFI loader on a USB stick says why it is stopped" server "" usb
    par -s "x86_64: EFI unnamed boot function canary" x86_efi_preset_row "x86_64: EFI unnamed boot function canary" server silent-function virtio
} # gate rows

# gate-slot: ktest_x86 20
gate_rows_x86_ktest_row_svm() {
    # EPYC-Rome has no PKU; `pku=on` lets the CR4.PKE ktest run.
    x86_ktest_row_svm() {
        local X86_CPU="EPYC-Rome,svm=on,pku=on"
        x86_ktest_row "$@"
    }
    par "ktest hv enter (x86 svm)" x86_ktest_row_svm "ktest hv enter (x86 svm)" "" "" "" "" "$x86_hv_ok_lines"
} # gate rows

# gate-slot: asym_x86_row 10
gate_rows_asym_x86_row() {
    asym_x86_row() { # asym_x86_row <label> <y|n> <expected not-ok> <canaries> [patterns] [features, default energy]
        local extra=",${6-energy}"; extra="${extra%,}"
        [ "$2" = y ] && extra="$extra,CONFIG_SCHED_ASYM_CPUS=y"
        local can="x86-hybrid-synth,asym-weak-last-cpu,$4" want="$3"
        # Canary rows judge only their named test failures: reservation pinning
        # and direct IPC can fail under host load. The clean rows require all tests to pass.
        [ -z "$want" ] || want="+$want"
        KTEST_SMP=6 x86_ktest_row "$1" "$extra" "$want" "canary=${can%,}" "" "${5:-}"
    }
    par "asym y (x86)" asym_x86_row "asym y (x86)" y "" "" "$ASYM_X86_RUN_Y"
} # gate rows

# gate-slot: asym_y_without_energy_x86 30
gate_rows_asym_n_warns_and_records_x86() {
    par "asym n warns and records (x86)" asym_x86_row "asym n warns and records (x86)" n "" "" "$ASYM_RUN_N"
    par "asym admission canary (x86)" asym_x86_row "asym admission canary (x86)" y "asym_admission_within_one_class" "asym-admit-skip"
} # gate rows

# gate-slot: asym_y_without_energy_x86 50
gate_rows_asym_misfit_canary_x86() {
    par "asym misfit canary (x86)" asym_x86_row "asym misfit canary (x86)" y "asym_misfit_leaves_the_small_cpu" "asym-misfit-off"
    par "asym hwcap canary (x86)" asym_x86_row "asym hwcap canary (x86)" y "asym_hwcap_is_the_weakest_cpus" "asym-hwcap-boot-only"
    par "asym n silent canary (x86)" asym_x86_row "asym n silent canary (x86)" n "asym_off_warns_records_and_counts_cpus_equal" "asym-n-silent"
} # gate rows

# gate-slot: asym_y_without_energy_x86 70
gate_rows_asym_misfit_real_time_canary_x86() {
    par "asym misfit real-time canary (x86)" asym_x86_row "asym misfit real-time canary (x86)" y "asym_misfit_leaves_real_time_and_pinned_alone" "asym-misfit-rt"
    par "asym misfit pinned canary (x86)" asym_x86_row "asym misfit pinned canary (x86)" y "asym_misfit_leaves_real_time_and_pinned_alone" "asym-misfit-pinned"
} # gate rows

# gate-slot: asym_y_without_energy_x86 90
gate_rows_asym_built_in_row_canary_x86() {
    par "asym built-in row canary (x86)" asym_x86_row "asym built-in row canary (x86)" y "asym_builtin_rows_on_the_biggest_class" "asym-row-any-class"
    par "asym cpu refused (x86)" asym_refuse_row "asym cpu refused (x86)" x86 PASS "asym-cpu-mismatch-last"
    par "smp: a missing CPU is seen (x86)" cpus_seen_row "smp: a missing CPU is seen (x86)" x86
    par "asym cpu refused canary (x86)" asym_refuse_row "asym cpu refused canary (x86)" x86 FAIL "asym-cpu-mismatch-last,asym-cpu-refusal-off"
    par "cpu lacks a feature refused (x86)" asym_refuse_row "cpu lacks a feature refused (x86)" x86 PASS "asym-cpu-feature-last"
    par "cpu lacks a feature canary (x86)" asym_refuse_row "cpu lacks a feature canary (x86)" x86 FAIL "asym-cpu-feature-last,asym-cpu-refusal-off"
} # gate rows

# gate-slot: asym_y_without_energy_x86 110
gate_rows_asym_build_y_against_n_x86() {
    par "asym build y against n (x86)" asym_build_row "asym build y against n (x86)" x86 n
    par "asym build canary (x86)" asym_build_row "asym build canary (x86)" x86 y
} # gate rows

# gate-slot: asym_y_without_energy_x86 130
gate_rows_x86_ktest_17cpu_row() {
    x86_ktest_17cpu_row() { KTEST_SMP=17 x86_ktest_row "$@"; }
    par "ktest 17 cpus (x86)" x86_ktest_17cpu_row "ktest 17 cpus (x86)" "" ""
} # gate rows

# gate-slot: asym_y_without_energy_x86 150
gate_rows_x86_ktest_5g_row() {
    # RAM past the 32-bit MMIO hole: microvm splits 5 GiB into 0..3 GiB and
    # 4..6 GiB. The boot tables map the first BOOT_MAP_GIB GiB only, and
    # `vmm::init` writes its page-table pages into whatever frame the PMM hands
    # out; `pmm_floor` widens them over the rest. The canary leaves them narrow:
    # the boot must fault in the direct map above 4 GiB, with no ktest plan.
    # Both on the ktest cell with the RAM ceiling over those 6 GiB: the cell's own is the RAM `make qemu` gives.
    x86_ram_6g_cell() { # sets the caller's X86_KBUILD_ARGS and X86_KBUILD_OUT
        local def="$CI_LOG_DIR/x86-ram-6g.defconfig"
        mkdir -p "$CI_LOG_DIR"
        { cat "$GATE_CELLS/$(gate_defc x86 use-robot).config" && printf 'CONFIG_FW_MEM_CEILING_MIB=%s\n' 6144; } >"$def" || return 1
        X86_KBUILD_OUT="$AZOS_OUT/build/kernel-x86_64-ram-6g.elf"
        X86_KBUILD_ARGS="X86_64_DEFCONFIG=$def X86_64_KCONFIG=$AZOS_OUT/build/x86_64-ram-6g.config X86_64_TARGET_DIR=$AZOS_OUT/target/x86_64-ram-6g X86_64_IMG=$X86_KBUILD_OUT"
    }
    x86_ktest_5g_row() {
        local X86_KBUILD_ARGS="" X86_KBUILD_OUT=""
        x86_ram_6g_cell || { printf "  %-26s" "${1}..."; bad; echo "      could not write the cell with the raised RAM ceiling"; return; }
        KTEST_QEMU_EXTRA="-m 5G" x86_ktest_row "$@"
    }
    par "ktest above 4 GiB (x86)" x86_ktest_5g_row "ktest above 4 GiB (x86)" "" "" "" "" \
        '^\[MM\] RAM detected via the firmware memory map: 0x0 - 0x180000000 \(6144 MiB\)$
^\[MM\] Boot direct map widened by 2 GiB to 0x180000000$'
    x86_above_4g_canary_row() { # x86_above_4g_canary_row <label>
        local label="$1" why="" tag log kimg X86_KBUILD_ARGS="" X86_KBUILD_OUT=""
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        tag="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-')"
        log="$CI_LOG_DIR/ktest-${tag}.log"; kimg="$CI_LOG_DIR/kernel-ktest-${tag}"
        x86_ram_6g_cell || { bad; echo "      could not write the cell with the raised RAM ceiling"; return; }
        x86_kbuild "use-robot,ktest,chaos,decisions" "$kimg" || { bad; echo "      the ktest kernel did not build"; return; }
        par_ready
        x86_qemu "$kimg" "$log" 120 'FATAL|KERNEL PANIC' -smp 1 -m 5G -append "canary=x86-boot-map-narrow" || { rm -f "$kimg" "$kimg.features"; return; }
        rm -f "$kimg" "$kimg.features"
        if grep -aq '^1\.\.[0-9]' "$log"; then why="the ktest plan ran: the narrow boot map did not break the boot"
        elif ! grep -aqE '^\[MM\] RAM detected via the firmware memory map: 0x0 - 0x180000000 \(6144 MiB\)$' "$log"; then why="the guest did not see 6144 MiB of RAM"
        elif grep -aq '^\[MM\] Boot direct map widened' "$log"; then why="the canary did not keep the boot map narrow"
        elif ! grep -aqE '^\[FATAL\] x86_64 kernel page fault: write at 0xffff8881[0-9a-f]{8} ' "$log"; then why="no kernel page fault in the direct map above 4 GiB"
        fi
        if [ -z "$why" ]; then ok; rm -f "$log"; return; fi
        bad; echo "      $why"
        grep -aE '^\[(FATAL|MM)\]|KERNEL PANIC' "$log" | sed -n '1,8p' | sed 's/^/      /'
        echo "      log kept: $log"
    }
    par "ktest above 4 GiB canary (x86)" x86_above_4g_canary_row "ktest above 4 GiB canary (x86)"
} # gate rows

# gate-slot: x86_ktest_row_guardoff 50
gate_rows_x86_ktest_row_kasan() {
    x86_ktest_row_kasan() { KCFG_TAG=kasan KCFG_LINE="CONFIG_KASAN=y" x86_ktest_row_cfgline "$@"; }
    par "ktest kasan (x86)" x86_ktest_row_kasan "ktest kasan (x86)" "" "" "" "" "$KTEST_KASAN_RE"
} # gate rows

# gate-slot: x86_ktest_row_guardoff 90
gate_rows_ktest_pt_protection_lock_skipped_canary_x86() {
    par "ktest pt-protection lock skipped canary (x86)" x86_ktest_row_pks "ktest pt-protection lock skipped canary (x86)" "" \
        "+mm_pt_pool_is_write_protected mm_pt_pool_refuses_a_store_outside_a_window mm_pt_protection_is_recorded" "canary=pt-lock-skip"
    # PT_PROTECTION_SOFT on x86_64 with the key off (X86_PKS n): the same software window.
    x86_ktest_row_ptsoft() { KCFG_TAG=ptsoft KCFG_LINE=$'CONFIG_PT_PROTECTION_SOFT=y\nCONFIG_X86_PKS_NEVER=y' x86_ktest_row_cfgline "$@"; }
    par "ktest pt-protection soft (x86)" x86_ktest_row_ptsoft "ktest pt-protection soft (x86)" "" "" "" "" "$KTEST_PTSOFT_RE"
    par "ktest pt-protection soft leak canary (x86)" x86_ktest_row_ptsoft "ktest pt-protection soft leak canary (x86)" "" "+mm_pt_pool_stays_read_only_between_writes mm_pt_pool_refuses_a_store_outside_a_window" "canary=pt-soft-leak"
    x86_ktest_row_coreoff() { KCFG_TAG=coreoff KCFG_LINE="CONFIG_CRASHDUMP_CORE_N=y" x86_ktest_row_cfgline "$@"; }
} # gate rows

# gate-slot: x86_ktest_row_guardoff 110
gate_rows_ktest_core_file_off_canary_x86() {
    par "ktest core file off canary (x86)" x86_ktest_row_coreoff "ktest core file off canary (x86)" "" "$KTEST_CORE_OFF"
} # gate rows

# gate-slot: x86_ktest_row_guardoff 140
gate_rows_core_file_a_fault_x86() {
    par "core file: a fault (x86)" core_fault_row "core file: a fault (x86)" x86 whole
    par "core file: a fault, cut at the budget (x86)" core_fault_row "core file: a fault, cut at the budget (x86)" x86 cut
    par "core file: a fault, core off canary (x86)" core_fault_row "core file: a fault, core off canary (x86)" x86 off
} # gate rows

# gate-slot: ktest_leak_note_rv 30
gate_rows_x86_ktest_row_hotplug() {
    x86_ktest_row_hotplug() {
        local def="$CI_LOG_DIR/x86-hotplug.defconfig" X86_KBUILD_OUT=$AZOS_OUT/build/kernel-x86_64-hotplug.elf X86_KBUILD_ARGS
        mkdir -p "$CI_LOG_DIR"
        { grep -v -E '^(# )?CONFIG_CPU_HOTPLUG[= ]' config/defconfigs/${GATE_ROBOT_DEFC_X86}.config; echo "CONFIG_CPU_HOTPLUG=y"; } >"$def"
        X86_KBUILD_ARGS="X86_64_DEFCONFIG=$def X86_64_KCONFIG=$AZOS_OUT/build/x86_64-hotplug.config X86_64_TARGET_DIR=$AZOS_OUT/target/x86_64-hotplug X86_64_IMG=$X86_KBUILD_OUT"
        x86_ktest_row "$@"
    }
    par "ktest hotplug (x86)" x86_ktest_row_hotplug "ktest hotplug (x86)" "" "" "" "" '\[HOTPLUG\] cpu [0-9]+ offline'
    par "ktest hotplug grace period canary (x86)" x86_ktest_row_hotplug "ktest hotplug grace period canary (x86)" "" "hotplug_stop_ends_a_grace_period" "canary=rcu-stop-holds-gp"
    par "ktest hotplug coming back canary (x86)" x86_ktest_row_hotplug "ktest hotplug coming back canary (x86)" "" "hotplug_cpu_coming_back_is_waited_for" "canary=rcu-back-unseen"
    par "ktest hotplug stop window wake canary (x86)" x86_ktest_row_hotplug "ktest hotplug stop window wake canary (x86)" "" "hotplug_deferred_wake_in_the_stop_window_runs" "canary=hotplug-wake-list-skip"
    par "ktest hotplug second stop watcher canary (x86)" x86_ktest_row_hotplug "ktest hotplug second stop watcher canary (x86)" "" "hotplug_second_stop_watcher_comes_back" "canary=stop-peer-blind"
    par "ktest cpu gap record canary (x86)" x86_ktest_row_hardened "ktest cpu gap record canary (x86)" "" \
        "security_cpu_gaps_recorded_once" "canary=cpu-gap-record-skip"
    # covers: CONFIG_X86_ISOLATE_KERNEL_ALWAYS test
    par "ktest isolated kernel (x86)" x86_ktest_row_isolated "ktest isolated kernel (x86)" "" ""
} # gate rows

# gate-slot: ktest_hold_bound_icount_x86 20
gate_rows_x86_owner_scan_hold_row() {
    x86_owner_scan_hold_row() { KTEST_HOLD_FEAT=",owner-scan-one-hold-canary" x86_ktest_hold_row "$1" "irqoff_wait_graph_user_sized" "" "$KTEST_HOLD_PI_RE"; }
    par "ktest hold bound, lazy owner scan canary, -icount (x86)" x86_owner_scan_hold_row "ktest hold bound, lazy owner scan canary, -icount (x86)"
} # gate rows

# gate-slot: ktest_hold_bound_icount_x86 50
gate_rows_x86_ktest_rtc_row() {
    # C2-13: see `ktest rcu callbacks off the RT cpus (rv)`.
    x86_ktest_rtc_row() { # x86_ktest_rtc_row <label> <expected not-ok names> [kernel command line] [ERE]
        local label="$1" def X86_KBUILD_OUT X86_KBUILD_ARGS
        mkdir -p "$CI_LOG_DIR"
        def="$CI_LOG_DIR/x86-ktest-rtc.defconfig"
        { grep -v '^CONFIG_TASK_RT_CLUSTER_CPUS=' "config/defconfigs/${GATE_ROBOT_DEFC_X86}.config"
          echo 'CONFIG_TASK_RT_CLUSTER_CPUS=1'; echo 'CONFIG_RCU_NOCBS_FROM_CLUSTER=y'; } >"$def"
        X86_KBUILD_OUT=$AZOS_OUT/build/kernel-x86_64-rtc.elf
        X86_KBUILD_ARGS="X86_64_DEFCONFIG=$def X86_64_KCONFIG=$AZOS_OUT/build/x86_64-rtc.config X86_64_TARGET_DIR=$AZOS_OUT/target/x86_64-rtc X86_64_IMG=$X86_KBUILD_OUT"
        KTEST_SMP=4 x86_ktest_row "$label" "" "$2" "${3:-}" "" "${4:-}"
    }
    par "ktest rcu callbacks off the RT cpus (x86)" x86_ktest_rtc_row "ktest rcu callbacks off the RT cpus (x86)" "" "" "$KTEST_RTC_RE"
} # gate rows

# gate-slot: x86_user_shell_row 10
gate_rows_x86_user_shell_row() {
    x86_user_shell_row() {
        local label="x86_64: first user task" why="" w
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        local log="$CI_LOG_DIR/x86-first-user-task.log" kimg="$CI_LOG_DIR/kernel-x86-first-user-task"
        local disk="$CI_LOG_DIR/disk-x86-first-user-task.img"
        x86_disk_prep $AZOS_OUT/build/disk-x86_64.img "$kimg" "$disk" || return
        x86_kernel_check "$kimg" || { rm -f "$kimg" "$kimg.features" "$disk"; return; }
        par_ready
        qemu_wait
        : >"$log"; rm -f "$log.end"
        # The input waits for the shell to own the console (typed earlier it
        # would reach the kernel's console instead), and the feeder ends with
        # QEMU (`$log.end`), not on a timer of its own.
        ( i=0
          while [ "$i" -lt 120 ] && [ ! -e "$log.end" ] && ! grep -aqF 'has the console' "$log"; do sleep 0.5; i=$((i + 1)); done
          sleep 1; printf 'echo x86-ring3-echo\r'
          while [ "$i" -lt 160 ] && [ ! -e "$log.end" ]; do sleep 0.5; i=$((i + 1)); done ) |
        "$QEMU_X86" -M microvm -cpu max -m 256M -nographic -no-reboot \
            -device isa-debug-exit,iobase=0xf4,iosize=0x04 \
            -drive "file=$disk,if=none,format=raw,id=d0" -device virtio-blk-device,drive=d0 \
            -kernel "$kimg" >"$log" 2>&1 &
        local pid=$! i=0
        while [ "$i" -lt 160 ] && kill -0 "$pid" 2>/dev/null; do
            tr -d '\r' <"$log" | qgrep -aqx 'x86-ring3-echo' && break
            i=$((i + 1)); sleep 0.5
        done
        sleep 1
        kill "$pid" 2>/dev/null; sleep 2; kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
        : >"$log.end"; sleep 1; rm -f "$log.end"
        tr -d '\r' <"$log" >"$log.t" && mv "$log.t" "$log"
        rm -f "$kimg" "$kimg.features" "$disk"
        local IFS='|'
        # The prompt and the typed line are checked apart: kernel log lines
        # may land between the prompt and what the shell echoes back.
        for w in "[compmgr] start SH.ELF tid=" "[CONSOLE] user shell tid=" "azos\$ " "echo x86-ring3-echo"; do
            grep -aqF -- "$w" "$log" || { why="missing: $w"; break; }
        done
        unset IFS
        # The answer is a line of its own, not the typed command echoed back.
        [ -z "$why" ] && ! grep -aqx 'x86-ring3-echo' "$log" && why="the shell never printed its echo"
        if [ -z "$why" ] && grep -aqE 'KERNEL PANIC|\[X86-TRAP\]' "$log"; then
            why="$(grep -aE 'KERNEL PANIC|\[X86-TRAP\]' "$log" | sed -n 1p)"
        fi
        if [ -z "$why" ]; then ok; rm -f "$log"; return; fi
        bad; echo "      $why"; echo "      log kept: $log"
    }
    # covers: cmd:echo good
    par "x86_64: first user task" x86_user_shell_row
} # gate rows

# gate-slot: x86_user_shell_row 40
gate_rows_x86_lxrt_row() {
    # D6 on x86_64 (Kconfig PERSONALITY_LINUX_RUNTIME): the ring-3 runtime hosts a static
    # Linux x86-64 binary. `lxhello rt` (userspace/tests/lxhello/lxhello_x86_64.c)
    # issues the calls a static musl binary issues, in Linux's x86-64 numbers
    # and registers (`syscall`, `rdi rsi rdx r10 r8 r9`, the `open`, `stat`,
    # `pipe`, `dup2` and `fork` the asm-generic table dropped, the 144-byte
    # `struct stat`) and the runtime answers them through
    # `azos_linux_abi::x86_64`; `lxhello spawn` then reads the working
    # directory and the descriptors a spawn request hands over in `rsi`'s
    # startup block (a pipe, and a file in and out). The shell is fed a line at
    # a time, each after the previous job's last line (a typed line a Linux
    # job does not read would be lost). `[SPAWN] ... hosted by the ring-3
    # runtime` is printed only for a hosted child (`spawn-log`), so a kernel
    # that translated in-kernel (PERSONALITY_LINUX_RUNTIME off) cannot pass.
    # Canaries: the host tests of the x86-64 face (tests/host/linux-abi-tests,
    # linux-rt-tests: the argument registers, `struct stat`, `dup2` onto itself,
    # `sigaction`, `uname`); at boot, a runtime that read `rcx` for `r10` makes
    # `mmap` read its flags as 0 and fail `rt: mmap` and `rt: pipe`.
    x86_lxrt_row() {
        local label="x86_64 linux: hosted by the ring-3 runtime" why="" w
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        local log="$CI_LOG_DIR/x86-lxrt.log" kimg="$CI_LOG_DIR/kernel-x86-lxrt" disk="$CI_LOG_DIR/disk-x86-lxrt.img"
        local def="$CI_LOG_DIR/x86-lxrt.defconfig" X86_KBUILD_OUT=$AZOS_OUT/build/kernel-x86_64-lxrt.elf X86_KBUILD_ARGS
        { cat $GATE_CELLS/${GATE_LX_DEFC_X86}.config; echo "CONFIG_PERSONALITY_LINUX_RUNTIME=y"; } >"$def"
        X86_KBUILD_ARGS="X86_64_DEFCONFIG=$def X86_64_KCONFIG=$AZOS_OUT/build/x86_64-lxrt.config X86_64_TARGET_DIR=$AZOS_OUT/target/x86_64-lxrt X86_64_IMG=$X86_KBUILD_OUT"
        # The runtime is embedded in the kernel (`include_bytes!`): built first.
        logged make $X86_KBUILD_ARGS "$AZOS_OUT/build/x86_64/linux_rt.elf" \
            || { bad; echo "      make linux_rt.elf (x86_64) did not build"; return; }
        x86_disk_prep $AZOS_OUT/build/disk-x86_64.img "$kimg" "$disk" "linux-abi-test,spawn-log" || return
        x86_kernel_check "$kimg" || { rm -f "$kimg" "$kimg.features" "$disk"; return; }
        par_ready
        qemu_wait
        : >"$log"; rm -f "$log.end"
        ( i=0
          wf() { while [ "$i" -lt 300 ] && [ ! -e "$log.end" ] && ! grep -aqF -- "$1" "$log"; do sleep 0.5; i=$((i + 1)); done; }
          wf 'has the console'; sleep 1; printf 'lxhello rt\r'
          wf 'lx: rt done failures='; sleep 1; printf 'cd /fat\r'
          sleep 1; printf 'echo piped-ok | lxhello spawn\r'
          wf 'lx: spawn done'; sleep 1; printf 'echo from-a-file > /fat/RTIN.TXT\r'
          sleep 1; printf 'lxhello spawn < /fat/RTIN.TXT > /fat/RTOUT.TXT\r'
          sleep 6; printf 'cat RTOUT.TXT\r'
          while [ "$i" -lt 300 ] && [ ! -e "$log.end" ]; do sleep 0.5; i=$((i + 1)); done ) |
        qemu-system-x86_64 -M microvm -cpu max -m 256M -nographic -no-reboot \
            -device isa-debug-exit,iobase=0xf4,iosize=0x04 \
            -drive "file=$disk,if=none,format=raw,id=d0" -device virtio-blk-device,drive=d0 \
            -kernel "$kimg" >"$log" 2>&1 &
        local pid=$! i=0
        while [ "$i" -lt 300 ] && kill -0 "$pid" 2>/dev/null; do
            tr -d '\r' <"$log" | qgrep -aqF 'lx: spawn stdin=[from-a-file]' && break
            i=$((i + 1)); sleep 0.5
        done
        sleep 2
        kill "$pid" 2>/dev/null; sleep 2; kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
        : >"$log.end"; sleep 1; rm -f "$log.end"
        tr -d '\r' <"$log" >"$log.t" && mv "$log.t" "$log"
        rm -f "$kimg" "$kimg.features" "$disk"
        for w in "hosted by the ring-3 runtime" "lx: auxv ok" "lx: getrandom ok" "lx: vdso getrandom ok" "lx: stack aligned ok" "lx: rt: getpid ok" \
            "lx: rt: uname ok" "lx: rt: getcwd ok" "lx: rt: umask ok" "lx: rt: nanosleep ok" "lx: rt: brk ok" \
            "lx: rt: mmap ok" "lx: rt: ioctl tty ok" "lx: rt: signal state ok" "lx: rt: pipe ok" \
            "lx: rt: close twice ok" "lx: rt: dup2 onto itself, not open ok" "lx: rt: file ok" \
            "lx: rt: ioctl on a file ok" "lx: rt: stat ok" "lx: rt: lstat ok" "lx: rt: newfstatat ok" \
            "lx: rt: stat a directory ok" "lx: rt: missing file ok" "lx: rt: getdents64 ok" "lx: writev ok" \
            "lx: rt: wait4 ok" "lx: rt: fcntl ok" "lx: rt: create outside caps refused ok" \
            "lx: rt: lseek ok" "lx: rt: mprotect ok" "lx: rt: futex ok" "lx: rt: kill ok" \
            "lx: rt: threads ok" "lx: rt: thread exit ok" "lx: rt: execve ok" \
            "lx: rt: unanswered call ok" "lx: fork+wait4 ok" "lx: fork child ids ok" \
            "lx: fork child holds only its row ok" "lx: fork shares the file offset ok" \
            "lx: rt done failures=0" "lx: spawn cwd=/fat" "lx: spawn stdin kind=fifo" \
            "lx: spawn stdin=[piped-ok]" "lx: spawn stdin kind=file" "lx: spawn stdin=[from-a-file]" "lx: spawn done"; do
            grep -aqF -- "$w" "$log" || { why="missing: $w"; break; }
        done
        if [ -z "$why" ] && grep -aqE 'lx: .* FAIL|SECCOMP|KERNEL PANIC|\[X86-TRAP\]' "$log"; then
            why="$(grep -aE 'lx: .* FAIL|SECCOMP|KERNEL PANIC|\[X86-TRAP\]' "$log" | sed -n 1p)"
        fi
        if [ -z "$why" ]; then ok; rm -f "$log"; return; fi
        bad; echo "      $why"; echo "      log kept: $log"
    }
    par "x86_64 linux: hosted by the ring-3 runtime" x86_lxrt_row
    DMA_PAGE_CHECK="ioport: a DMA page register stays refused without an IOMMU"
    x86_autorun_row() { # x86_autorun_row <abitest|ipctest|canary>
        local which="$1" label tag disk_t stop
        case "$which" in
            abitest) label="x86_64 abitest"; disk_t=$AZOS_OUT/build/disk-x86_64-abitest.img
                     stop='ABITEST\] [0-9]+ check\(s\) run' ;;
            ipctest) label="x86_64 ipctest"; disk_t=$AZOS_OUT/build/disk-x86_64-ipctest.img
                     stop='IPCTEST\] [0-9]+ check\(s\) run' ;;
            canary)  label="x86_64 image digest canary"; disk_t=$AZOS_OUT/build/disk-x86_64-abitest.img
                     stop='matches no seccomp image profile' ;;
            hwcapcanary) label="x86_64 abitest hwcap canary, -sha-ni"; disk_t=$AZOS_OUT/build/disk-x86_64-abitest.img
                     stop='ABITEST\] [0-9]+ check\(s\) run' ;;
            sysabicanary) label="x86_64 abitest sysabi canary"; disk_t=$AZOS_OUT/build/disk-x86_64-abitest.img
                     stop='ABITEST\] [0-9]+ check\(s\) run' ;;
            foreigncanary|dmapagecanary) label="x86_64 abitest foreign regs canary"; disk_t=$AZOS_OUT/build/disk-x86_64-abitest.img
                     [ "$which" = dmapagecanary ] && label="x86_64 abitest DMA page port canary"
                     stop='ABITEST\] [0-9]+ check\(s\) run' ;;
            udpcanary) label="x86_64 abitest udp empty canary"; disk_t=$AZOS_OUT/build/disk-x86_64-abitest.img
                     stop='ABITEST\] [0-9]+ check\(s\) run' ;;
            # The riscv64 "userspace: syscall ABI" / "userspace: syscall
            # latency" / "userspace: capabilities" twins. captest runs on its
            # own hard-reservation row (`captest-row`, CPU 3: four CPUs), the
            # one the IRQ bind needs under IRQ_THREADED; its canary boots the
            # robot kernel without that row, whose autorun row has none, so the
            # bind of the absent line is refused -EPERM instead of -ENODEV.
            systest) label="x86_64 syscall ABI"; disk_t=$AZOS_OUT/build/disk-x86_64-systest.img
                     stop='SYSCALL_TEST\] (ALL PASSED|FAILED)' ;;
            latbench) label="x86_64 syscall latency"; disk_t=$AZOS_OUT/build/disk-x86_64-latbench.img
                     stop='LATBENCH\] (DONE|FATAL|PANIC)' ;;
            captest) label="x86_64 captest"; disk_t=$AZOS_OUT/build/disk-x86_64-captest.img
                     stop='CAPTEST\] (ALL PASSED|FAILED)' ;;
            captestcanary) label="x86_64 captest canary, no hard reservation"; disk_t=$AZOS_OUT/build/disk-x86_64-captest.img
                     stop='CAPTEST\] (ALL PASSED|FAILED)' ;;
            framecanary) label="x86_64 frame canary boot"; disk_t=$AZOS_OUT/build/disk-x86_64-captest.img
                     stop='CAPTEST\] (ALL PASSED|FAILED)' ;;
        esac
        if [ "${2:-}" = masked ]; then
            label="$label masked handles"
            local def="$CI_LOG_DIR/x86-$which-mask.defconfig" X86_KBUILD_ARGS X86_KBUILD_OUT
            local mask_features=""
            [ "$which" = captest ] && mask_features=captest-row
            cap_mask_cfg "$GATE_CELLS/$(gate_defc x86 "$mask_features").config" "$def" || { bad; return; }
            X86_KBUILD_OUT="$AZOS_OUT/build/kernel-x86_64-$which-mask.elf"
            X86_KBUILD_ARGS="X86_64_DEFCONFIG=$def X86_64_KCONFIG=$AZOS_OUT/build/x86_64-$which-mask.config X86_64_TARGET_DIR=$AZOS_OUT/target/x86_64-$which-mask X86_64_IMG=$X86_KBUILD_OUT"
        fi
        if [ "${2:-}" = groups ]; then
            label="$label server groups"
            local def="$CI_LOG_DIR/x86-$which-group.defconfig" X86_KBUILD_ARGS X86_KBUILD_OUT
            ipc_group_cfg "$GATE_CELLS/$(gate_defc x86 "").config" "$def" || { bad; return; }
            X86_KBUILD_OUT="$AZOS_OUT/build/kernel-x86_64-$which-group.elf"
            X86_KBUILD_ARGS="X86_64_DEFCONFIG=$def X86_64_KCONFIG=$AZOS_OUT/build/x86_64-$which-group.config X86_64_TARGET_DIR=$AZOS_OUT/target/x86_64-$which-group X86_64_IMG=$X86_KBUILD_OUT"
        fi
        local -a app=()
        # The later `-cpu` wins over x86_qemu's `-cpu max`: the same CPU
        # without SHA-NI, so the vDSO bit must follow CPUID, not a constant.
        [ "$which" = hwcapcanary ] && app=(-cpu max,-sha-ni)
        # The later `-smp` wins too: captest's row is pinned to CPU 3.
        case "$which" in captest|captestcanary) app=(-smp 4) ;; framecanary) app=(-smp 4 -append canary=frame-blank) ;; dmapagecanary) app=(-append canary=dma-ring3-window-anyway) ;; esac
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        tag="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-')"
        local log="$CI_LOG_DIR/x86-${tag}.log" kimg="$CI_LOG_DIR/kernel-x86-${tag}" disk="$CI_LOG_DIR/disk-x86-${tag}.img"
        local kfeat=""; [ "$which" = sysabicanary ] && kfeat=syscall-abi-canary
        [ "$which" = foreigncanary ] && kfeat=foreign-regs-canary
        [ "$which" = udpcanary ] && kfeat=udp-recv-zero-canary
        { [ "$which" = captest ] || [ "$which" = framecanary ]; } && kfeat=captest-row
        # The robot kernel without the row: the sensors and motors captest
        # reads are there, the hard reservation is not (the generic kernel
        # failed every robot check, and its bind passed as -ENODEV).
        # latbench times calls on the wheel and the IMU, which only a robot topology grants.
        case "$which" in captestcanary | latbench) kfeat=use-robot ;; esac
        x86_disk_prep "$disk_t" "$kimg" "$disk" "$kfeat" || return
        if [ "$which" = canary ]; then
            local elf="$CI_LOG_DIR/x86-${tag}-ABITEST.ELF"
            mcopy -n -i "$disk" ::ABITEST.ELF "$elf" && printf '\0' >>"$elf" && mcopy -o -i "$disk" "$elf" ::ABITEST.ELF \
                || { bad; echo "      could not alter ABITEST.ELF on the volume copy"; rm -f "$kimg" "$kimg.features" "$disk" "$elf"; return; }
            rm -f "$elf"
        fi
        par_ready
        x86_qemu "$kimg" "$log" 300 "$stop|KERNEL PANIC" -smp 2 ${app[@]+"${app[@]}"} \
            -drive "file=$disk,if=none,format=raw,id=d0" -device virtio-blk-device,drive=d0 \
            || { rm -f "$kimg" "$kimg.features" "$disk"; return; }
        # The `FAILED: N` line follows the summary; the FAIL lines precede it.
        rm -f "$kimg" "$kimg.features" "$disk"
        local why="" fails fail_lines
        if [ "$which" = sysabicanary ]; then sysabi_canary_judge "$log"; return; fi
        if [ "$which" = foreigncanary ]; then foreign_canary_judge "$log"; return; fi
        if [ "$which" = udpcanary ]; then udp_empty_canary_judge "$log"; return; fi
        if [ "$which" = framecanary ]; then ok; captest_canary_verdict "x86_64 frame reaches ring 3 canary" "$log" "${CAPTEST_FRAME_CANARY[@]}"; return; fi
        case "$which" in
            dmapagecanary)
                # The policy says yes: the child opens port 0x80, and that check alone fails.
                fail_lines="$(grep -a "\[ABITEST\]  FAIL  " "$log" | sed "s/^\[ABITEST\]  FAIL  //")"
                if ! grep -aqE "\[ABITEST\] [0-9]+ check\(s\) run" "$log"; then why="abitest never printed its own summary line"
                elif [ "$(printf '%s\n' "$fail_lines" | grep -c .)" -ne 1 ] || ! printf '%s\n' "$fail_lines" | qgrep -qF "$DMA_PAGE_CHECK"; then
                    why="not the refusal of port 0x80 alone: $(printf '%s\n' "$fail_lines" | sed -n 1,4p | tr '\n' ';')"
                fi ;;
            canary)
                if ! grep -aqF "[AUTORUN] REFUSED: /fat/ABITEST.ELF" "$log"; then why="autorun did not refuse the altered ABITEST.ELF"
                elif grep -aqF "[ABITEST]" "$log"; then why="the altered ABITEST.ELF ran"
                fi ;;
            systest)
                if ! grep -aqF "[SYSCALL_TEST] ALL PASSED!" "$log"; then why="syscall_test did not print ALL PASSED"
                elif grep -aqF "[SYSCALL_TEST] FAILED!" "$log"; then why="syscall_test printed FAILED"
                fi ;;
            latbench)
                if grep -aqE "LATBENCH\] (FATAL|PANIC)" "$log"; then why="$(grep -aE 'LATBENCH\] (FATAL|PANIC)' "$log" | sed -n 1p)"
                elif ! grep -aqF "[LATBENCH] DONE" "$log"; then why="latbench never printed DONE"
                fi ;;
            captest|captestcanary)
                fail_lines="$(grep -a "\[CAPTEST\]  FAIL  " "$log" | sed "s/^\[CAPTEST\]  FAIL  //")"
                fails="$(printf '%s\n' "$fail_lines" | grep -c .)"
                if [ "$which" = captestcanary ]; then
                    # The bind is refused for the missing reservation, and
                    # only that: the canary proves the row reads the IRQ case.
                    if ! printf '%s\n' "$fail_lines" | grep -qF "irq: irq_bind(absent line) -> -ENODEV rc=-1"; then
                        why="the absent line's bind was not refused -EPERM without the row's reservation: $(printf '%s\n' "$fail_lines" | sed -n 1,3p | tr '\n' ';')"
                    elif [ "$fails" -ne 1 ]; then why="captest failed $fails checks, the canary expects only the bind: $(printf '%s\n' "$fail_lines" | sed -n 1,4p | tr '\n' ';')"
                    else ok; echo "      canary failed as it must: [irq_bind(absent line) rc=-1]"; rm -f "$log"; return
                    fi
                elif [ "$fails" -gt 0 ]; then why="captest reported $fails failure(s): $(printf '%s\n' "$fail_lines" | sed -n 1,4p | tr '\n' ';')"
                elif ! grep -aqF "[CAPTEST] ALL PASSED" "$log"; then why="captest never printed ALL PASSED"
                elif ! grep -aqF "[CAPTEST] frame: a camera frame reached ring 3 in a buffer of its own, a JPEG acquired before the call, the next one later" "$log"; then
                    why="a frame did not reach ring 3 (no frame summary)"
                elif ! grep -aqF "[CAPTEST]   ok   filemap: the kernel reads the live mapping rc=" "$log" \
                     || ! grep -aqF "[CAPTEST]   ok   filemap: the revoked mapping is refused to the kernel rc=" "$log"; then
                    why="a shared file mapping did not end with the revoke of its file capability (no filemap ok line)"
                # Line 1000 is past the descriptor table: refused before a binding is stored, with no kernel line.
                elif ! grep -aqF "[CAPTEST]   ok   irq: the refused bind left no binding" "$log"; then
                    why="captest did not see the refused bind of the absent line 1000 leave no binding"
                else why="$(irq_refusal_evidence "$log" 1000)"
                fi ;;
            *)
                local tagw; tagw="$(printf '%s' "$which" | tr 'a-z' 'A-Z')"
                [ "$which" = hwcapcanary ] && tagw=ABITEST
                if ! grep -aqE "\[$tagw\] [0-9]+ check\(s\) run" "$log"; then why="$which never printed its own summary line"
                elif [ "$which" = ipctest ] && ! grep -aqF "[IPCTEST] all=1600 of 1600 OK" "$log"; then
                    why="phase A did not complete all 1600 calls: $(grep -a 'IPCTEST\] all=' "$log" | sed -n 1p)"
                elif [ "${2:-}" = groups ] && ! grep -aqF "$IPC_GROUP_LINE" "$log"; then why="no server group served"
                elif grep -aq "\[MM\] page-table root" "$log"; then why="a teardown found its root still live"
                else
                    fail_lines="$(grep -a "\[$tagw\]  FAIL  " "$log" | sed "s/^\[$tagw\]  FAIL  //")"
                    fails="$(printf '%s\n' "$fail_lines" | grep -c .)"
                    if [ "$fails" -gt 0 ]; then
                        why="$which reported $fails failure(s): $(printf '%s\n' "$fail_lines" | sed -n 1,4p | tr '\n' ';')"
                    fi
                fi ;;
        esac
        if [ "$which" = abitest ] && [ -z "$why" ]; then
            why="$(thread_object_verdict "$log" x86_64)"
            # Without the row's request the check would pass on a port nobody asked for.
            [ -n "$why" ] || { grep -aqF "[ABITEST]   ok   $DMA_PAGE_CHECK" "$log" \
                && grep -aqE '\[CAP-SEED\] REFUSED kind=Device target=ioport\.128\.1 ' "$log"; } \
                || why="the kernel did not refuse the row's request for port 0x80"
        fi
        # The vDSO hwcap word (x86_64 arm): what `-cpu max` must publish
        # (TCG, QEMU 11: AVX2, AES, SHA-NI, RDRAND, RDSEED among others;
        # FSGSBASE and PKU are in CPUID but stay clear, CR4 does not enable
        # them; CET stays clear, nothing writes IA32_U_CET), and the word
        # abitest read in ring 3 must be the kernel's.
        # The canary drops SHA-NI from the CPU: its bit must clear, the rest
        # stay, and abitest's own checks (above) still all pass.
        if [ -z "$why" ] && { [ "$which" = abitest ] || [ "$which" = hwcapcanary ]; }; then
            local kline kw uw n want="avx2 aes rdrand rdseed" gone="fsgsbase pku cet-ibt cet-shstk"
            if [ "$which" = abitest ]; then want="$want sha-ni"; else gone="$gone sha-ni"; fi
            kline="$(grep -a '^\[VDSO\] hwcap=' "$log" | sed -n 1p)"
            kw="$(printf '%s' "$kline" | sed -n 's/^\[VDSO\] hwcap=\(0x[0-9a-f]*\):.*/\1/p')"
            uw="$(grep -a '^\[ABITEST\] hwcap=' "$log" | sed -n 's/^\[ABITEST\] hwcap=\(0x[0-9a-f]*\).*/\1/p' | sed -n 1p)"
            if [ -z "$kw" ]; then why="the kernel printed no [VDSO] hwcap= line"
            elif [ "$kw" != "$uw" ]; then why="ring 3 read hwcap ${uw:-nothing}, the kernel published $kw"
            else
                for n in $want; do
                    printf ' %s \n' "${kline#*:}" | qgrep -qF " $n " || { why="hwcap lacks $n: $kline"; break; }
                done
                if [ -z "$why" ]; then
                    for n in $gone; do
                        printf ' %s \n' "${kline#*:}" | qgrep -qF " $n " && { why="hwcap has $n: $kline"; break; }
                    done
                fi
            fi
        fi
        [ -z "$why" ] && grep -aq "KERNEL PANIC" "$log" && why="$(grep -a 'KERNEL PANIC' "$log" | sed -n 1p)"
        if [ -z "$why" ]; then ok; rm -f "$log"; return; fi
        bad; echo "      $why"; echo "      log kept: $log"
    }
} # gate rows

# gate-slot: x86_user_shell_row 60
gate_rows_x86_64_abitest() {
    par "x86_64 abitest" x86_autorun_row abitest
    par "x86_64 ipctest" x86_autorun_row ipctest
} # gate rows

# gate-slot: x86_user_shell_row 62
gate_rows_x86_64_abitest_canaries() {
    par "x86_64 image digest canary" x86_autorun_row canary
    par "x86_64 abitest hwcap canary, -sha-ni" x86_autorun_row hwcapcanary
    par "x86_64 abitest sysabi canary" x86_autorun_row sysabicanary
    par "x86_64 abitest DMA page port canary" x86_autorun_row dmapagecanary
} # gate rows

# gate-slot: x86_user_shell_row 90
gate_rows_x86_sdktest_row() {
    # The SDK's own test on x86_64 (see `sdktest_judge`).
    x86_sdktest_row() { # x86_sdktest_row <label> <PASS|CANARY|PROCESS>
        local label="$1" expect="$2" feats=""
        [ "$expect" = CANARY ] && feats=mem-quota-canary
        [ "$expect" = PROCESS ] && feats=qemu-demo-grants
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        local tag; tag="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-')"
        local log="$CI_LOG_DIR/x86-${tag}.log" kimg="$CI_LOG_DIR/kernel-x86-${tag}" disk="$CI_LOG_DIR/disk-x86-${tag}.img"
        x86_disk_prep $AZOS_OUT/build/disk-x86_64-sdktest.img "$kimg" "$disk" "$feats" || return
        par_ready
        local stop='^# [0-9]+ tests, [0-9]+ failed|KERNEL PANIC|\[X86-TRAP\]'
        [ "$expect" = CANARY ] && stop='\[AUTORUN\].*REFUSED|KERNEL PANIC|\[X86-TRAP\]'
        x86_qemu "$kimg" "$log" 240 "$stop" -smp 2 -global virtio-mmio.force-legacy=false -device virtio-rng-device \
            -drive "file=$disk,if=none,format=raw,id=d0" -device virtio-blk-device,drive=d0 \
            || { rm -f "$kimg" "$kimg.features" "$disk"; return; }
        rm -f "$kimg" "$kimg.features" "$disk"
        sdktest_judge "$log" "$expect" '\[X86-TRAP\]'
    }
    par "x86_64: sdktest boots" x86_sdktest_row "x86_64: sdktest boots" PASS
    par "x86_64: sdktest canary (64-page budget)" x86_sdktest_row "x86_64: sdktest canary (64-page budget)" CANARY
    par "x86_64: sdktest starts a child" x86_sdktest_row "x86_64: sdktest starts a child" PROCESS
    par "x86_64 syscall ABI" x86_autorun_row systest
    par "x86_64 syscall latency" x86_autorun_row latbench
    par "x86_64 captest" x86_autorun_row captest
} # gate rows

# gate-slot: x86_user_shell_row 92
gate_rows_x86_64_captest_canaries() {
    par "x86_64 captest canary, no hard reservation" x86_autorun_row captestcanary
    par "x86_64 frame canary" x86_autorun_row framecanary
} # gate rows

# gate-slot: soak_row 20
gate_rows_soak_canary_x86() {
    par_row -s soak_row "soak canary (x86)" x86 canary=preempt-isr-leak power-cap-canary
} # gate rows

# gate-slot: soak_row 50
gate_rows_soak_x86() {
    par_row -s soak_row "soak (x86)" x86
} # gate rows

# gate-slot: stall_row 30
gate_rows_stall_attach_x86() {
    par_row stall_row "stall attach (x86)" x86
} # gate rows

# gate-slot: stall_row 60
gate_rows_stall_attach_broken_canary_x86() {
    par_row stall_row "stall attach broken canary (x86)" x86 broken
} # gate rows

# gate-slot: x86_blk_idle_row 51
gate_rows_x86_64_iommu_a_function_past_the_domain_pool_is_blocked() {
    par "x86_64 iommu: a function past the domain pool is blocked" x86_iommu_row "x86_64 iommu: a function past the domain pool is blocked" \
        amd-iommu,dma-remap=on amd-vi PASS pool
    par "x86_64 iommu: domain pool fail open canary" x86_iommu_row "x86_64 iommu: domain pool fail open canary" \
        amd-iommu,dma-remap=on amd-vi CANARY pool
    par "x86_64 iommu: amd-vi starts open canary" x86_iommu_row "x86_64 iommu: amd-vi starts open canary" \
        amd-iommu,dma-remap=on amd-vi CANARY boot
} # gate rows

# gate-slot: x86_64_machine_check_stops_records_halts 131
gate_rows_x86_64_iommu_ahci_translates_fail_closed() {
    par "x86_64 iommu: AHCI translates (fail closed)" x86_ahci_row "x86_64 iommu: AHCI translates (fail closed)" IOMMU
    par "x86_64 iommu: AHCI pass-through canary (fail closed)" x86_ahci_row "x86_64 iommu: AHCI pass-through canary (fail closed)" IOMMUCANARY
    par "x86_64 iommu: AHCI DMA before enable faults canary (fail closed)" x86_ahci_row "x86_64 iommu: AHCI DMA before enable faults canary (fail closed)" LATE
} # gate rows

# gate-slot: x86_blk_idle_row 72
gate_rows_x86_iommu_nvme2_row() {
    # Two NVMe controllers behind AMD-Vi (`iommu_nvme2_verdict`), on the
    # gate's pci kernel (General: DEVICE_FAIL_CLOSED=n): an unbound function is
    # blocked whether or not the kernel fails closed.
    x86_iommu_nvme2_row() { # x86_iommu_nvme2_row <label> <PASS|CANARY>
        local -x X86_TCG="unverified: the IOMMU model beside the interrupt chip of KVM"
        local label="$1" expect="$2" armed="" stop='FAT32 mounted at /fat|KERNEL PANIC|\[X86-TRAP\]' amdvi=amd-iommu,dma-remap=on
        amd_vi_missing "$label" "$amdvi" && return
        [ "$expect" = CANARY ] && armed=iommu-fail-open stop='function\(s\) translating|KERNEL PANIC|\[X86-TRAP\]'
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        local tag; tag="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-')"
        local log="$CI_LOG_DIR/x86-${tag}.log" kimg="$CI_LOG_DIR/kernel-x86-${tag}"
        local d1="$CI_LOG_DIR/disk-x86-${tag}.img" d2="$CI_LOG_DIR/disk2-x86-${tag}.img"
        rm -f "$kimg" "$kimg.features"
        logged make x86_64 X86_64_DEFCONFIG=config/defconfigs/robot-sbc-x86_64-dev+qemu+linux+pci.config X86_64_KCONFIG="$AZOS_OUT/build/x86_64-${tag}.config" \
            X86_64_TARGET_DIR="$AZOS_OUT/target/x86_64-iommu-nvme2" X86_64_IMG="$kimg" \
            && builtin printf '\n' >"$kimg.features" \
            || { bad; echo "      make x86_64 (qemu-x86_64-pci.config) did not build"; return; }
        row_disk $AZOS_OUT/build/disk-x86_64.img "$d1" \
            || { bad; echo "      $AZOS_OUT/build/disk-x86_64.img did not build"; return; }
        dd if=/dev/zero of="$d2" bs=1M count=8 2>/dev/null
        par_ready
        local X86_MACHINE=q35
        x86_qemu "$kimg" "$log" 90 "$stop" -smp 1 -nic none -device "$amdvi" \
            -drive "file=$d1,if=none,format=raw,id=nv0" -device nvme,serial=nv0,drive=nv0 \
            -drive "file=$d2,if=none,format=raw,id=nv1" -device nvme,serial=nv1,drive=nv1 \
            ${armed:+-append canary=$armed} \
            || { rm -f "$kimg" "$kimg.features" "$d1" "$d2"; return; }
        rm -f "$kimg" "$kimg.features" "$d1" "$d2"
        iommu_nvme2_verdict "$log" amd-vi "$expect" 'KERNEL PANIC|\[X86-TRAP\]'
    }
    par "x86_64 iommu: a second NVMe is blocked" x86_iommu_nvme2_row "x86_64 iommu: a second NVMe is blocked" PASS
    par "x86_64 iommu: second NVMe fail open canary" x86_iommu_nvme2_row "x86_64 iommu: second NVMe fail open canary" CANARY
} # gate rows

# gate-slot: x86_64_boots_to_the_shell 20
gate_rows_x86_user_guard_require() {
    # The Hardened posture defaults SMAP and UMIP to `require`: a kernel expanded
    # from the gate configuration with that posture refuses a CPU that hides one.
    # Each canary drops REQUIRE for PROBE and the same CPU boots on.
    x86_hardened_row() { # x86_hardened_row <label> <cpu> <want> <stop ERE> [select]
        local def="$CI_LOG_DIR/x86-hardened.defconfig" X86_KBUILD_OUT=$AZOS_OUT/build/kernel-x86_64-hardened.elf X86_KBUILD_ARGS
        mkdir -p "$CI_LOG_DIR"
        gate_hardened_defconfig "$GATE_DEFC_X86" "$def"
        X86_KBUILD_ARGS="X86_64_DEFCONFIG=$def X86_64_KCONFIG=$AZOS_OUT/build/x86_64-hardened.config X86_64_TARGET_DIR=$AZOS_OUT/target/x86_64-hardened X86_64_IMG=$X86_KBUILD_OUT"
        x86_boot_row "$1" 1 "$2" "$3" "$4" "${5:-}" refuse
    }
    local refuse='refusing to boot|KERNEL PANIC'
    par "x86_64: Hardened refuses without SMAP" x86_hardened_row "x86_64: Hardened refuses without SMAP" max,-smap \
        '[ISA] FATAL: smap is `require` (Kconfig X86_SMAP_REQUIRE)' "$refuse"
    par "x86_64: Hardened smap probe canary" x86_hardened_row "x86_64: Hardened smap probe canary" max,-smap \
        "smap=probed-absent" "smap=probed-absent|$refuse" CONFIG_X86_SMAP_PROBE=y
    par "x86_64: Hardened refuses without UMIP" x86_hardened_row "x86_64: Hardened refuses without UMIP" max,-umip \
        '[ISA] FATAL: umip is `require` (Kconfig X86_UMIP_REQUIRE)' "$refuse"
    par "x86_64: Hardened umip probe canary" x86_hardened_row "x86_64: Hardened umip probe canary" max,-umip \
        "umip=probed-absent" "umip=probed-absent|$refuse" CONFIG_X86_UMIP_PROBE=y
    # An AP whose CPUID lacks a required SMAP stays offline (the canary hides it on the last CPU).
    local cpus=4 require_refused=1 probe_refused=0
    local last_cpu=$((cpus - 1))
    par "x86_64: require SMAP offlines an AP without it" x86_boot_row "x86_64: require SMAP offlines an AP without it" "$cpus" max \
        "[SMP] CPU $last_cpu refused: a selected feature differs|[SMP] $require_refused CPU(s) refused for differing" "CPU\\(s\\) refused for differing|KERNEL PANIC" CONFIG_X86_SMAP_REQUIRE=y "" x86-ap-smap-absent
    par "x86_64: probe SMAP keeps an AP without it" x86_boot_row "x86_64: probe SMAP keeps an AP without it" "$cpus" max \
        "[SMP] CPU $last_cpu online: APIC ID|[SMP] $probe_refused CPU(s) refused for differing" "CPU\\(s\\) refused for differing|KERNEL PANIC" CONFIG_X86_SMAP_PROBE=y "" x86-ap-smap-absent
    # The last CPU reads back another SMEP. Required: offline. Optional, the canary: online, and said.
    # covers: CONFIG_X86_AP_PROTECTION_REQUIRED boot test
    par "x86_64: required protection offlines an AP" x86_boot_row "x86_64: required protection offlines an AP" "$cpus" max \
        "[SMP] CPU $last_cpu refused: a protection register differs|[SMP] $require_refused CPU(s) refused for differing" "CPU\\(s\\) refused for differing|KERNEL PANIC" CONFIG_X86_AP_PROTECTION_REQUIRED=y "" ap-protection-mismatch-last
    # covers: CONFIG_X86_AP_PROTECTION_REQUIRED red
    par "x86_64: optional protection keeps an AP canary" x86_boot_row "x86_64: optional protection keeps an AP canary" "$cpus" max \
        "[SMP] CPU $last_cpu online: APIC ID|[SMP] CPU $last_cpu runs on: a protection register differs|[SMP] $probe_refused CPU(s) refused for differing" "CPU\\(s\\) refused for differing|KERNEL PANIC" CONFIG_X86_AP_PROTECTION_REQUIRED=n "" ap-protection-mismatch-last
    X86_TCG="KVM offers a guest no supervisor protection keys" par "x86_64: an AP without the pool lock is offline" x86_boot_row "x86_64: an AP without the pool lock is offline" "$cpus" max \
        "[SMP] CPU $last_cpu refused: the page-table pool lock differs|[SMP] $require_refused CPU(s) refused for differing" "CPU\\(s\\) refused for differing|KERNEL PANIC" CONFIG_X86_PKS_PROBE=y "" ap-ptlock-fail-last
    # L1TF's PTE inversion needs frame 0 reserved: `require` stops a boot whose frame 0 is allocatable (an L1TF-affected
    # Intel model; the canary makes frame 0 read free). With `probe` the same boot only reports it.
    par "x86_64: L1TF require refuses a free frame 0" x86_boot_row "x86_64: L1TF require refuses a free frame 0" 1 Skylake-Client \
        "[MITIGATE] REFUSED: l1tf is vulnerable (frame 0 is allocatable); Kconfig X86_MIT_L1TF=require" "REFUSED: l1tf|KERNEL PANIC" \
        CONFIG_X86_MIT_L1TF_REQUIRE=y refuse l1tf-frame0-free
    par "x86_64: L1TF probe reports a free frame 0" x86_boot_row "x86_64: L1TF probe reports a free frame 0" 1 Skylake-Client \
        "[MITIGATE] FAILED: frame 0 is allocatable" "FAILED: frame 0|REFUSED: l1tf|KERNEL PANIC" \
        CONFIG_X86_MIT_L1TF_PROBE=y refuse l1tf-frame0-free
} # gate rows

# gate-slot: preset_boot_generic_aarch64_hvf_canary 40
gate_rows_ram_sweep_x86_64() {
    for ram_mib in min 128 512 1024 3072 4096 6144 16384 below-min; do
        par -s "ram sweep: x86_64 $ram_mib" preset_boot_row generic x86_64 tcg "" "$ram_mib"
    done
} # gate rows

# gate-slot: opt_s_canary_row 540
gate_rows_acpi_iommu_scope_canaries() {
# A PC with several units: a function behind one nobody drives is held by nothing.
host_job mutant_row "iommu: scope owner ignored canary" vtd-scope-owner-ignored
host_job mutant_row "iommu: unread scope dropped canary" vtd-scope-lost
host_job mutant_row "iommu: aliased requester held canary" ivhd-alias-held
host_job mutant_row "iommu: kept region writable canary" kept-region-writable
host_job mutant_row "iommu: lost scope silent canary" vtd-lost-scope-silent
host_job mutant_row "iommu: two catch-all units canary" vtd-two-catch-alls
host_job mutant_row "iommu: kept region for all canary" kept-region-for-all
host_job mutant_row "iommu: kept region in RAM canary" kept-region-in-ram
host_job mutant_row "iommu: backward IVHD range canary" ivhd-range-backwards
host_job mutant_row "iommu: DMAR hole believed canary" dmar-hole-believed
host_job mutant_row "irq: apic route tells nobody canary" apic-route-tells-nobody
host_job mutant_row "irq: x86 token is message data canary" apic-token-is-message-data
} # gate rows

# gate-slot: ntpd_boot_row 10
gate_rows_ntpd_boot_row() {
# NTPD.ELF on the gate's x86_64 cell (kernel SNTP client off), its NIC on a `-netdev dgram` link to
# tools/gate/ntp_peer.py, the whole network: the lease and time servers at 10.0.2.10 to .13, some of which lie by an
# hour. The daemon needs two servers that agree (NTPD_MIN_SOURCES=2) and offers the clock the measurement of one of
# them, which the clock takes (slewed or stepped). No other network is there, so the line comes from the peer's answers.
#   two:      .10 and .11 tell the truth
#   outvoted: .10 and .11 tell the truth, .12 lies: an honest server is the one followed
#   canaries: every server answers, but no two agree
ntpd_boot_row() { # ntpd_boot_row <label> <sync|split> <server spec>...
    local label="$1" mode="$2" plog def qport pport ppid spec list="" srv=()
    shift 2
    local want="^\[ntpd\] 2 servers agree; \[10, 0, 2, 1[01]\] offset -?[0-9]+ ns: (slewed|stepped) \($# of $# servers answered\)$"
    local forbid="$RECOVERY_PROMPT_RE|\[ntpd\] .*not running"
    if [ "$mode" = split ]; then
        want="^\[ntpd\] no measurement: $# of $# servers answered, too few agree$"
        forbid="$forbid|^\[ntpd\] [0-9]+ servers agree;"
    fi
    for spec in "$@"; do srv+=(--server "$spec"); list="${list:+$list,}${spec%%:*}"; done
    mkdir -p "$ROW_DIR"; plog="$ROW_DIR/ntp.peer.$mode.log"; def="$ROW_DIR/ush-x86-ntpd-$mode.config"
    if ! python3 tools/gate/ntp_peer.py --self-test >"$plog" 2>&1; then
        printf "  %-26s" "${label}..."; bad; echo "      ntp_peer.py --self-test failed: $plog"; return
    fi
    { cat "$GATE_CELLS/$GATE_DEFC_X86.config"
      # The RTC seed needs two reference samples. Poll again within the boot budget.
      printf '# CONFIG_NTP_CLIENT is not set\nCONFIG_NTPD=y\nCONFIG_NTPD_SERVERS="%s"\nCONFIG_NTPD_MIN_SOURCES=2\nCONFIG_NTPD_INTERVAL_S=64\n' "$list"; } >"$def"
    read -r qport pport <<<"$(python3 -c 'import socket
s = [socket.socket(socket.AF_INET, socket.SOCK_DGRAM) for _ in range(2)]
for x in s: x.bind(("127.0.0.1", 0))
print(*(x.getsockname()[1] for x in s))')"
    python3 tools/gate/ntp_peer.py --listen "$pport" --qemu "$qport" "${srv[@]}" >"$plog" 2>&1 &
    ppid=$!
    USH_X86_DEFCONFIG="$def" USH_FORBID="$forbid" \
        USH_QEMU_EXTRA="-netdev dgram,id=net0,local.type=inet,local.host=127.0.0.1,local.port=$qport,remote.type=inet,remote.host=127.0.0.1,remote.port=$pport -device virtio-net-device,netdev=net0" \
        ushell_row "$label" x86 "qemu" PASS "#wait $want
echo ntpd-round-done" 240 "[ntpd] AzOS NTP daemon" "re:$want"
    kill "$ppid" 2>/dev/null; wait "$ppid" 2>/dev/null
    rm -f "$plog" "$def"
}
par -s "time: ntpd syncs from two servers (x86)" ntpd_boot_row "time: ntpd syncs from two servers (x86)" sync 10.0.2.10 10.0.2.11
par -s "time: ntpd syncs from two servers (x86) canary" ntpd_boot_row "time: ntpd syncs from two servers (x86) canary" split 10.0.2.10 10.0.2.11:3600
par -s "time: ntpd outvotes a false server (x86)" ntpd_boot_row "time: ntpd outvotes a false server (x86)" sync 10.0.2.10 10.0.2.11 10.0.2.12:3600
par -s "time: ntpd outvotes a false server (x86) canary" ntpd_boot_row "time: ntpd outvotes a false server (x86) canary" split 10.0.2.10 10.0.2.12:3600 10.0.2.13:-3600
} # gate rows

# gate-slot: sshd_row 21
gate_rows_release_orders_over_ssh_x86_64() {
    # The administrator's orders over SSH on the server preset of x86_64, which the rows of sshd_row do not boot.
    par -s "release: an administrator turns the machine off over SSH (server x86_64)" release_ssh_row "release: an administrator turns the machine off over SSH (server x86_64)" x86_64 admin
    par -s "release: an update order over SSH with the passphrase (server x86_64)" release_ssh_row "release: an update order over SSH with the passphrase (server x86_64)" x86_64 order
} # gate rows
