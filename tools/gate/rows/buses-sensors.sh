# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# gate-slot: pid_max_dt_row 50
gate_rows_tpm_spi_gate_canary() {
# kernel/src/boot/tpm.rs: a SPI TPM is probed only behind a driven controller
# (SPI_CONTROLLER_DRIVEN), and the chip select is not looked at otherwise.
host_job host_canary_row "tpm: SPI gate canary" tpm-tests canary-spi-gate a_tpm_on_spi_is_probed_only_behind_a_driven_controller
} # gate rows

# gate-slot: pid_max_dt_row 295
gate_rows_i2c_detect_read_only_canary() {
# crates/drivers/bus/src/i2c_txn.rs PROBE_WR: the presence probe a READ right
# serves reads one byte and writes none.
host_job host_canary_row "i2c: detect is read-only canary" drivers-tests i2c-detect-write-canary the_presence_probe_writes_no_byte
} # gate rows

# gate-slot: pid_max_dt_row 296
gate_rows_i2c_no_simulated_devices() {
# crates/drivers/bus/src/i2c.rs: with Kconfig I2C_SIM off (drivers-tests
# --no-default-features) a build with no controller driver has no I2C device.
# can_off_row is caps-syscall.sh's drivers-tests --no-default-features runner.
host_job can_off_row "i2c: no simulated devices without I2C_SIM" no_simulated_device_without_i2c_sim
host_job host_canary_row "i2c: simulated devices always canary" drivers-tests i2c-sim-always-canary no_simulated_device_without_i2c_sim --no-default-features
} # gate rows

# gate-slot: pid_max_dt_row 297
gate_rows_gpio_pl061_mask_canary() {
# crates/drivers/gpio/src/pl061.rs: a line is driven through the GPIODATA
# word whose address masks that line alone.
host_job host_canary_row "gpio: PL061 mask canary" drivers-tests pl061-mask-canary line_drive_spares_its_neighbours
} # gate rows

# gate-slot: pid_max_dt_row 298
gate_rows_gpio_jh7110_stop_race_canary() {
# crates/drivers/gpio/src/gpio_jh7110_out.rs: a stop and a writer share a level
# word with no common lock; with the second look skipped, one undoes the other.
host_job host_canary_row "gpio: JH7110 stop race canary" drivers-tests jh7110-panic-rmw-canary stop_keeps_a_neighbours_write
} # gate rows

# gate-slot: pl011_rx_irq_row 20
gate_rows_gpio_pl061_row() {
# QEMU aarch64 virt's PL061 (0x09030000) is bound from the device tree, its
# PrimeCell id checked, and registered as a GPIO controller of eight lines.
# The row names Kconfig GPIO_PL061, on by default for QEMU's aarch64, then leaves
# $A64_IMG on an ordinary qemu build for the rows after it.
PL061_A64_IMG="$CI_LOG_DIR/kernel-pl061-a64.img"
rm -f "$PL061_A64_IMG"
if ci_wants "aarch64 PL061 GPIO controller" && a64_kbuild "qemu,gpio-pl061"; then
    mkdir -p "$CI_LOG_DIR"; ci_kflush; cp "$A64_IMG" "$PL061_A64_IMG"
fi
pl061_row() {
    local label="aarch64 PL061 GPIO controller" log="$CI_LOG_DIR/pl061.log" kcopy="$CI_LOG_DIR/pl061-kernel" qpid i=0 at=0x9030000
    printf "  %-26s" "${label}..."
    mkdir -p "$CI_LOG_DIR"
    rm -f "$log" "$kcopy"
    if [ ! -f "$PL061_A64_IMG" ]; then bad; echo "      the qemu,gpio-pl061 aarch64 kernel did not build"; return; fi
    cp "$PL061_A64_IMG" "$kcopy"
    par_ready
    "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 2 -nographic -kernel "$kcopy" </dev/null >"$log" 2>&1 &
    qpid=$!
    while [ "$i" -lt 90 ]; do
        grep -aqF 'Starting scheduler on boot CPU' "$log" 2>/dev/null && break
        grep -aqiE 'panic|\[FATAL\]|AARCH64-TRAP\] unhandled' "$log" 2>/dev/null && break
        kill -0 "$qpid" 2>/dev/null || break
        i=$((i + 1)); sleep 1
    done
    kill "$qpid" 2>/dev/null; wait "$qpid" 2>/dev/null
    rm -f "$kcopy"
    if grep -aqiE 'panic|\[FATAL\]|AARCH64-TRAP\] unhandled' "$log"; then
        bad; echo "      the kernel crashed; log kept: $log"; return
    fi
    if grep -aqE "\[GPIO\] pl061 $at: controller [1-9][0-9]*, 8 pins" "$log"; then
        ok; rm -f "$log"
    else
        bad; echo "      no PL061 controller line:"
        grep -a '\[GPIO\]\|\[HWBUS\]' "$log" | tr -d '\r' | sed -n '1,6p' | sed 's/^/      /'
        echo "      log kept: $log"
    fi
}
par "aarch64 PL061 GPIO controller" pl061_row
a64_kbuild "qemu" || true
} # gate rows

# gate-slot: opt_s_canary_row 400
gate_rows_tpm_crb_response_size_canary() {
# TPM (azos_tpm): each mutant puts one TIS, CRB, SPI or command bug back; canary-crb-start
# stays a feature for the QEMU TPM row.
host_job mutant_row "tpm: CRB response size canary" tpm-rspsize-crb
host_job mutant_row "tpm: TIS response size canary" tpm-rspsize-tis
host_job mutant_row "tpm: expect bit canary" tpm-expect
host_job mutant_row "tpm: burst count canary" tpm-burst
host_job mutant_row "tpm: burst without stsValid canary" tpm-burst-needs-valid
host_job mutant_row "tpm: device tree TIS compatible canary" tpm-dt-compatible
host_job mutant_row "tpm: device tree TIS window canary" tpm-dt-window-size
host_job mutant_row "tpm: CRB on-die credit canary" tpm-credit-crb-discrete
host_job mutant_row "tpm: credit any bus canary" tpm-credit-any-bus
host_job mutant_row "tpm: kernel credit ignores bus canary" tpm-credit-kernel-ignores-bus
host_job mutant_row "tpm: SPI wait state canary" tpm-spi-wait
host_job mutant_row "tpm: TIS locality release canary" tpm-release-tis
host_job mutant_row "tpm: CRB locality release canary" tpm-release-crb
host_job mutant_row "tpm: NV squat canary" tpm-nvsquat
host_job mutant_row "tpm: NV define race canary" tpm-nvsquat-plant
host_job mutant_row "tpm: policy length canary" tpm-policy-len
host_job mutant_row "tpm: release policy adoption canary" tpm-release-policy
host_job mutant_row "tpm: no retry canary" tpm-no-retry
host_job mutant_row "tpm: root password rights canary" tpm-root-password
host_job mutant_row "tpm: root local PCR canary" tpm-root-no-local-pcr
host_job mutant_row "tpm: root index size canary" tpm-root-adopt-size
host_job mutant_row "tpm: release floor boundary canary" tpm-root-floor-operand
host_job mutant_row "tpm: root strict gate canary" tpm-root-gate-strict
host_job mutant_row "tpm: root boot chain canary" tpm-root-gate-chain
host_job mutant_row "tpm: approval epoch limit canary" tpm-approval-epoch-cap
host_job mutant_row "tpm: root release authorization canary" tpm-root-no-authorize
host_job mutant_row "tpm: release policy reference canary" tpm-authorize-ref
host_job mutant_row "tpm: root read lock canary" tpm-root-lock-skipped
host_job mutant_row "tpm: mixed PCR reset canary" tpm-root-drtm-reset
host_job mutant_row "tpm: protected owner creation canary" tpm-owner-define-auth
host_job mutant_row "tpm: PCR event SHA-256 canary" tpm-event-sha256-unchecked
host_job mutant_row "tpm: command limit canary" tpm-cmd-over-limit
host_job mutant_row "tpm: NV transfer limit canary" tpm-nv-read-over-limit
host_job mutant_row "tpm: salted response authorization canary" tpm-session-response-auth
host_job mutant_row "tpm: consumed encryption session canary" tpm-session-consumed
host_job mutant_row "tpm: bus tap of an idle boot canary" tpm-tap-idle-blind
host_job mutant_row "tpm: NV unwritten read canary" tpm-nv-unwritten-read
host_job mutant_row "tpm: NV counter name canary" tpm-nv-increment-name
host_job mutant_row "tpm: x86 named TPM not found canary" tpm-acpi-name-unfound-x86
host_job mutant_row "tpm: ACPI-made tree TPM not found canary" tpm-acpi-name-unfound-dt
host_job mutant_row "tpm: ACPI-made tree not asked canary" tpm-acpi-name-unasked
host_job mutant_row "tpm: ACPI name over a tree node canary" tpm-acpi-name-before-node
host_job mutant_row "tpm: NV session selection canary" tpm-nv-session-flag
host_job mutant_row "tpm: NV response authorization canary" tpm-nv-response-auth
host_job mutant_row "tpm: NV claimed state canary" tpm-nv-claim-unproved
host_job mutant_row "tpm: NV definition binding canary" tpm-nv-definition-unbound
host_job mutant_row "tpm: NV install order canary" tpm-nv-install-early
host_job mutant_row "tpm: PCR session selection canary" tpm-pcr-password
host_job mutant_row "tpm: PCR response authorization canary" tpm-pcr-response-auth
host_job mutant_row "tpm: PCR image id value canary" tpm-pcr-image-id
host_job mutant_row "tpm: boot stages measured in the session canary" tpm-measure-plain
host_job mutant_row "tpm: stage PCR read-back canary" tpm-pcr-readback-silent
host_job mutant_row "tpm: kernel stage judge read-back canary" tpm-judge-read-back
host_job mutant_row "tpm: kernel stage judge slide canary" tpm-judge-slides
host_job mutant_row "tpm: kernel stage judge id canary" tpm-judge-id
host_job mutant_row "tpm: pinned EK comparison canary" tpm-ek-pin-ignored
host_job mutant_row "tpm: EK salt key hierarchy canary" tpm-ek-hierarchy-null
host_job mutant_row "tpm: configured EK pin canary" tpm-ek-kernel-unpinned
host_job mutant_row "tpm: pinned EK refuses the password fallback canary" tpm-ek-unseeded-plain
host_job mutant_row "tpm: malformed EK pin canary" tpm-ek-malformed-pin
host_job mutant_row "tpm: PCR_Extend empty parameters canary" tpm-pcr-extend-params
host_job mutant_row "tpm: response tag unread canary" tpm-salted-response
host_job mutant_row "tpm: salted write in the clear canary" tpm-salted-write
host_job mutant_row "tpm: startup keeps the pinned primary canary" tpm-salted-pin-reset
host_job mutant_row "tpm: other primary taken canary" tpm-salted-pin
host_job mutant_row "tpm: primary pinned before its point canary" tpm-salted-pin-order
host_job mutant_row "tpm: unwritten index binds its reads canary" tpm-nv-unwritten-read-adopted
host_job mutant_row "tpm: bound index takes the old attributes canary" tpm-bound-password-attrs
host_job mutant_row "tpm: policy names another command canary" tpm-bound-command
host_job mutant_row "tpm: policy without its PCRs canary" tpm-bound-no-pcr
host_job mutant_row "tpm: policy without its command canary" tpm-bound-no-command
host_job mutant_row "tpm: floor write not read back canary" tpm-floor-no-readback
host_job mutant_row "tpm: plain session on a bound index canary" tpm-bound-plain-session
host_job mutant_row "tpm: changed binding taken as ours canary" tpm-bound-rebound
host_job mutant_row "tpm: unmeasured floor admitted canary" tpm-floor-vacuous
host_job mutant_row "tpm: seclog rebinding unsaid canary" tpm-seclog-rebound-map
host_job mutant_row "tpm: seclog unmeasured read as a failure canary" tpm-seclog-unmeasured-map
host_job mutant_row "tpm: floor gate ignores the chain canary" tpm-floor-chain-ignored
host_job mutant_row "tpm: floor gate not strict canary" tpm-floor-not-strict
host_job mutant_row "tpm: dropped increment taken canary" tpm-counter-no-check
host_job mutant_row "tpm: seclog refusal misnamed canary" tpm-seclog-refused-subject
host_job mutant_row "tpm: signed loader anywhere in PCR 4 is enough canary" tpm-boot-code-signed-seen
host_job mutant_row "tpm: TPOL v1 approval taken canary" tpm-tpol-v1
host_job mutant_row "tpm: unknown boot code not refused canary" tpm-boot-code-strict
host_job mutant_row "tpm: loader list signature unchecked canary" tpm-boot-code-unsigned
host_job mutant_row "tpm: replayed log not kept canary" tpm-boot-code-kernel-unkept
swtpm_root_row() {
    local label="$1" suite="${REPO_ROOT}/tests/host/tpm-tests" out
    if command -v swtpm >/dev/null 2>&1; then
        AZOS_SWTPM_SKIP_OK=0 test_host "$label" "$suite" --test swtpm
        return
    fi
    ci_tier_skips "$label" && return 0
    printf "  %-26s" "${label}..."
    if host_cargo out "$suite" test --release --test swtpm --no-run && ! echo "$out" | qgrep -qE "^warning: .*generated"; then
        skip_row "$label"; echo "SKIP (swtpm unavailable)"
    else
        bad; echo "$out" | tail -12
    fi
}
host_job swtpm_root_row "tpm: keystore root on swtpm"
} # gate rows

# gate-slot: x86_blk_idle_row 80
gate_rows_x86_tpm_crb_row() {
    # The TPM 2.0 over the Command Response Buffer (crates/drivers/tpm/src/crb.rs,
    # kernel/src/boot/tpm.rs) on QEMU q35's `-device tpm-crb`: the ACPI TPM2 table
    # names start method 7 with the control area at 0xFED40040, the locality
    # registers below it and one buffer at 0xFED40080. The kernel probes the CRB,
    # runs Startup, reads the PCR banks (GetCapability) and extends the kernel
    # image into PCR TPM_PCR_BASE. The TPM behind the device is swtpm (QEMU's
    # `-tpmdev emulator`); without swtpm on the host the row SKIPs, with the
    # reason (no download here). The canary kernel is built with azos_tpm's
    # canary-crb-start (CTRL_START never written): the probe still answers, the
    # Startup times out on `Start` and the TPM is not used, which also proves
    # the row reached the CRB path.
    # First boot: not run when this was written (no swtpm on the build host).
    x86_swtpm_boot() { # x86_swtpm_boot <kimg> <log> <stop ERE> [qemu args]: q35 tpm-crb over swtpm in $ROW_DIR, bus in <log>.bus; 1 = nothing to judge
        local kimg="$1" log="$2" stop="$3" tdir="$ROW_DIR/swtpm.state"; shift 3
        tpm_state_new "$tdir" || { bad; echo "      $TPM_WHY"; return 1; }
        tpm_swtpm_up "$tdir" "$log.bus" || return 1
        par_ready
        X86_MACHINE=q35 x86_qemu "$kimg" "$log" 60 "$stop" -smp 1 \
            -chardev socket,id=chrtpm,path="$tdir/sock" -tpmdev emulator,id=tpm0,chardev=chrtpm -device tpm-crb,tpmdev=tpm0 "$@" \
            || { tpm_swtpm_down; return 1; }
        tpm_swtpm_down
        return 0
    }
    x86_tpm_crb_row() { # x86_tpm_crb_row <label> <PASS|FAIL>
        local label="$1" expect="$2" why="" feats="" stop='\[TPM\] PCR[0-9]+ <- kernel|TPM not used|KERNEL PANIC'
        if ! command -v swtpm >/dev/null 2>&1; then
            skip_row "$label"; printf "  %-26s%s\n" "${label}..." "SKIP (no swtpm on this host: QEMU's tpm-crb needs it)"; return 0
        fi
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        local tag; tag="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-')"
        local log="$CI_LOG_DIR/x86-${tag}.log" kimg="$CI_LOG_DIR/kernel-x86-${tag}"
        [ "$expect" = FAIL ] && feats=tpm-crb-canary
        local -a app=()
        [ "$expect" = TAP ] && app=(-append "canary=tpm-root-plain-write")
        if [ "$expect" = REFUSE ] || [ "$expect" = ADVISORY ] || [ "$expect" = UNCHAINED ] || [ "$expect" = TAP ]; then
            local def="$CI_LOG_DIR/$tag.defconfig"
            if [ "$expect" = ADVISORY ] || [ "$expect" = TAP ]; then cp "$GATE_CELLS/$(gate_defc x86 '').config" "$def" || { bad; return; }
            else gate_hardened_defconfig "$(gate_defc x86 "")" "$def" || { bad; return; }; fi
            printf 'CONFIG_KEYSTORE_TPM_NV_PCRS=0x100\n' >> "$def"
            [ "$expect" = REFUSE ] && printf 'CONFIG_KEYSTORE_TPM_CHAIN=y\n' >> "$def"
            local X86_KBUILD_ARGS="X86_64_DEFCONFIG=$def X86_64_KCONFIG=$CI_LOG_DIR/$tag.config"
            stop='\[KEYS\] roots:|KERNEL PANIC'
        fi
        x86_kbuild "$feats" "$kimg" || { bad; echo "      make x86_64 (${feats:-plain}) did not build"; return; }
        x86_swtpm_boot "$kimg" "$log" "$stop" ${app[@]+"${app[@]}"} || { rm -f "$kimg" "$kimg.features"; return; }
        rm -f "$kimg" "$kimg.features"
        if [ "$expect" = TAP ]; then
            if ! grep -aqF '[KEYS] canary tpm-root-plain-write' "$log"; then
                bad; echo "      the canary never wrote the root index (CANARY_RUNTIME off, or no root read): it proves nothing"
            elif ! tpm_bus_verdict "$log.bus" | grep -qF 'root transfer without salted parameter encryption'; then
                bad; echo "      a plain write of the root index crossed the bus and the tap did not name it: the tap does not discriminate"
            else
                ok; echo "      canary failed as it must: the bus tap saw the plain root write"; rm -f "$log" "$log.bus"; return
            fi
            echo "      logs kept: $log $log.bus"; return
        fi
        if [ "$expect" = FAIL ]; then
            if grep -aqF '[TPM] TPM 2.0 vendor' "$log"; then
                bad; echo "      the canary kernel (CTRL_START never written) started the TPM: the row does not discriminate"
                echo "      log kept: $log"
            # QEMU's tpm-crb never sets CTRL_START itself, so the wait for it
            # to clear returns at once and the driver reads its own command
            # back from the shared buffer as the reply: Startup's command
            # code (0x144) as the response code. A real CRB that latched a
            # stale START would time out instead; both prove the CRB path.
            elif ! grep -aqE 'acpi TPM2, CRB: Startup failed \((Timeout\(Start\)|Tpm\(324\))\)' "$log"; then
                bad; echo "      no CRB Startup failure: the canary did not reach the CRB path, it proves nothing"
                echo "      log kept: $log"
            elif why="$(tpm_bus_verdict "$log.bus" idle)"; [ -n "$why" ]; then
                bad; echo "      $why"
            else
                ok; echo "      canary failed as it must: without CTRL_START the CRB runs no command"; rm -f "$log" "$log.bus"
            fi
            return
        fi
        # QEMU's CRB says IBM (0x1014) in INTF_ID; the device id is not pinned.
        grep -aqE '\[TPM\] TPM 2\.0 vendor 0x1014 device 0x[0-9a-f]{4} rev [0-9]+ via acpi TPM2, CRB$' "$log" \
            || why="no TPM 2.0 line from the CRB (vendor 0x1014)"
        [ -z "$why" ] && ! grep -aqE '\[TPM\] PCR banks:.* sha256' "$log" && why="no sha256 PCR bank listed"
        [ -z "$why" ] && ! grep -aqE '\[TPM\] PCR[0-9]+ <- kernel [0-9a-f]{64}' "$log" && why="the kernel image was not extended"
        # An on-die TPM keeps its credit (the TIS rows check the other side).
        [ -z "$why" ] && [ "$expect" = PASS ] \
            && ! grep -aqE '\[ENTROPY\] (pool seeded: [0-9]+ bytes from the TPM \(credited\)|TPM source: [0-9]+ bytes mixed, credited)' "$log" \
            && why="the CRB's random bytes were not credited"
        grep -aqE 'KERNEL PANIC|\[X86-TRAP\]|FAILED' "$log" && why="$(grep -aE 'KERNEL PANIC|\[X86-TRAP\]|FAILED' "$log" | sed -n 1p)"
        if [ "$expect" = REFUSE ]; then
            grep -aqE 'no external measurement \(refuse=true\), receipt [1-9][0-9]*' "$log" && grep -aqE '\[KEYS\] roots: .*tpm_nv no,' "$log" || why="vacuous binding accepted or unreported"
        elif [ "$expect" = UNCHAINED ]; then
            grep -aqE 'no declared measured boot chain \(KEYSTORE_TPM_CHAIN\) \(refuse=true\), receipt [1-9][0-9]*' "$log" && grep -aqE '\[KEYS\] roots: .*tpm_nv no,' "$log" || why="undeclared boot chain accepted or unreported"
        elif [ "$expect" = ADVISORY ]; then
            grep -aqE 'no external measurement \(refuse=false\), receipt [1-9][0-9]*' "$log" && grep -aqF 'the tpm_nv backend has its root (index locked until the next TPM reset)' "$log" || why="advisory binding missing"
        fi
        [ -z "$why" ] && why="$(tpm_bus_verdict "$log.bus" "$([ "$expect" = ADVISORY ] && echo read)")"
        if [ -z "$why" ]; then ok; rm -f "$log" "$log.bus"; return; fi
        bad; echo "      $why"; echo "      log kept: $log"
    }
    # One kernel booted twice, each time over a new copy of the saved TPM state: the image id the kernel
    # measures is image_id.py of the ELF whatever the slide, the PCR holds
    # SHA-256(0^32 || id), and the two boots slid to different bases
    # (tests/host/tpm-tests/judge_kernel_stage.py). The kernel prints the PCR
    # read-back because QEMU shuts swtpm down with the guest, so the host
    # cannot read the PCR afterwards. The canary kernel never slides: the
    # judge must then refuse for want of a slide.
    x86_tpm_kaslr_row() { # x86_tpm_kaslr_row <label> <slid|plain>
        local label="$1" mode="$2" why id n
        if ! command -v swtpm >/dev/null 2>&1; then
            skip_row "$label"; printf "  %-26s%s\n" "${label}..." "SKIP (no swtpm on this host: QEMU's tpm-crb needs it)"; return 0
        fi
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        local def="$ROW_DIR/kaslr.defconfig" kimg="$ROW_DIR/kernel"
        cp "$GATE_CELLS/$(gate_defc x86 '').config" "$def" || { bad; return; }
        printf 'CONFIG_KASLR_%s=y\n' "$([ "$mode" = slid ] && echo PROBE || echo NEVER)" >> "$def"
        local X86_KBUILD_ARGS="X86_64_DEFCONFIG=$def X86_64_KCONFIG=$ROW_DIR/kaslr.config"
        x86_kbuild "" "$kimg" || { bad; echo "      make x86_64 ($mode) did not build"; return; }
        id="$(python3 tools/sign/image_id.py "$kimg")" || { bad; echo "      image_id.py failed on the kernel ELF"; return; }
        for n in 1 2; do
            x86_swtpm_boot "$kimg" "$ROW_DIR/boot$n.log" '\[TPM\] PCR[0-9]+ read-back|TPM not used|KERNEL PANIC' \
                || { rm -f "$kimg" "$kimg.features"; return; }
        done
        rm -f "$kimg" "$kimg.features"
        for n in 1 2; do
            why="$(tpm_bus_verdict "$ROW_DIR/boot$n.log.bus")"
            [ -z "$why" ] || { bad; echo "      boot $n: $why"; return; }
        done
        why="$(python3 tests/host/tpm-tests/judge_kernel_stage.py "$id" "$ROW_DIR/boot1.log" "$ROW_DIR/boot2.log")"
        if [ "$mode" = plain ]; then
            case "$why" in
                *"no slide"*) ok; echo "      canary stopped at the slide check as it must" ;;
                *) bad; echo "      the canary kernel did not fail at the slide check: ${why:-it passed}" ;;
            esac
            return
        fi
        if [ -z "$why" ]; then ok; return; fi
        bad; echo "      $why"; echo "      logs kept in $ROW_DIR"
    }
    # The sessions of the kernel salted to a pinned endorsement key: the pin is
    # the name of the key in the saved TPM state that QEMU boots on. The canary
    # pins another key: the kernel stage must then fail closed, not be measured over a session it cannot trust.
    x86_tpm_ek_row() { # x86_tpm_ek_row <label> <PASS|FAIL>
        local label="$1" expect="$2" why="" pin
        local tdir="$ROW_DIR/swtpm.state" log="$ROW_DIR/boot.log" kimg="$ROW_DIR/kernel" def="$ROW_DIR/ek.defconfig"
        if ! command -v swtpm >/dev/null 2>&1; then
            skip_row "$label"; printf "  %-26s%s\n" "${label}..." "SKIP (no swtpm on this host: QEMU's tpm-crb needs it)"; return 0
        fi
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        tpm_state_new "$tdir" || { bad; echo "      $TPM_WHY"; return; }
        pin="$TPM_EK_NAME"
        [ "$expect" = FAIL ] && pin="$(printf '%064d' 0 | tr 0 1)"
        cp "$GATE_CELLS/$(gate_defc x86 '').config" "$def" || { bad; return; }
        printf 'CONFIG_KEYSTORE_TPM_EK_NAME="%s"\n' "$pin" >> "$def"
        local X86_KBUILD_ARGS="X86_64_DEFCONFIG=$def X86_64_KCONFIG=$ROW_DIR/ek.config"
        x86_kbuild "" "$kimg" || { bad; echo "      make x86_64 did not build"; return; }
        x86_swtpm_boot "$kimg" "$log" '\[TPM\] PCR[0-9]+ read-back|extend \(kernel\) FAILED|TPM not used|KERNEL PANIC' \
            || { rm -f "$kimg" "$kimg.features"; return; }
        rm -f "$kimg" "$kimg.features"
        grep -aqF '[TPM] sessions are salted to the pinned endorsement key' "$log" || why="the pin was not applied"
        if [ "$expect" = FAIL ]; then
            [ -z "$why" ] && grep -aqE 'PCR[0-9]+ extend \(kernel\) FAILED \(Integrity\)' "$log" && ! grep -aqE '\[TPM\] PCR[0-9]+ <- kernel' "$log" \
                || why="${why:-a wrong pin still measured the kernel}"
        else
            [ -z "$why" ] && ! grep -aqE '\[TPM\] PCR[0-9]+ <- kernel [0-9a-f]{64}' "$log" && why="the kernel was not measured under the pinned key"
            grep -aqF 'password authorization' "$log" && why="a password transcript ran"
        fi
        [ -z "$why" ] && why="$(tpm_bus_verdict "$log.bus")"
        if [ -z "$why" ]; then ok; return; fi
        bad; echo "      $why"; echo "      log kept in $ROW_DIR"
    }
    # A TPM2 table too short to use, from QEMU's -acpitable (which always gives it a right checksum; a wrong one takes the
    # same way from `AcpiInfo::tpm2` on, x86-platform-tests). The TPM counts as found and not working: the first user's
    # SSH key logs nobody in. The canary kernel passes the table over, as a machine with no TPM.
    x86_tpm2_unusable_row() { # x86_tpm2_unusable_row <label> <PASS|FAIL>
        local label="$1" expect="$2" why="" log="$ROW_DIR/boot.log" kimg="$ROW_DIR/kernel" def="$ROW_DIR/tpm2.defconfig"
        local -a app=()
        printf "  %-26s" "${label}..."
        cp "$GATE_CELLS/$(gate_defc x86 '').config" "$def" && printf 'xxxx' >"$ROW_DIR/tpm2.bin" || { bad; return; }
        printf 'CONFIG_CONSOLE_LOGIN=y\nCONFIG_USERSPACE_LOGIND=y\nCONFIG_CONSOLE_FIRST_USER=y\n' >>"$def"
        local X86_KBUILD_ARGS="X86_64_DEFCONFIG=$def X86_64_KCONFIG=$ROW_DIR/tpm2.config"
        x86_kbuild "" "$kimg" || { bad; echo "      make x86_64 did not build"; return; }
        grep -q '^CONFIG_CONSOLE_FIRST_USER=y' "$ROW_DIR/tpm2.config" || { bad; echo "      no x86_64 Kconfig with CONSOLE_FIRST_USER"; return; }
        [ "$expect" = FAIL ] && app=(-append "canary=tpm-acpi-name-skip")
        par_ready
        X86_MACHINE=q35 x86_qemu "$kimg" "$log" 60 'Starting scheduler on boot CPU|KERNEL PANIC' -smp 1 \
            -acpitable "sig=TPM2,rev=4,data=$ROW_DIR/tpm2.bin" ${app[@]+"${app[@]}"} || return
        grep -aqF 'Starting scheduler on boot CPU' "$log" || why="the boot did not reach the scheduler"
        if [ "$expect" = FAIL ]; then
            [ -z "$why" ] && ! grep -aqE '^\[CANARY\] armed: .*tpm-acpi-name-skip' "$log" && why="the canary was not armed (CANARY_RUNTIME off?): it proves nothing"
            [ -z "$why" ] && grep -aqF '[TPM] SSH key: the TPM does not say' "$log" && why="the key is refused with the table passed over: the row does not discriminate"
            if [ -z "$why" ]; then ok; echo "      canary failed as it must: a machine with no TPM"; return; fi
        else
            grep -aqF '[TPM] the ACPI TPM2 table is unusable (Short): TPM not used' "$log" || why="${why:-the kernel did not refuse the table}"
            grep -aqF '[TPM] SSH key: the TPM does not say which key is the last' "$log" || why="${why:-the TPM was taken for none: the SSH key still counts}"
            if [ -z "$why" ]; then ok; return; fi
        fi
        bad; echo "      $why"; echo "      log kept: $log"
    }
    par "x86_64: unusable TPM2 table is a TPM found" x86_tpm2_unusable_row "x86_64: unusable TPM2 table is a TPM found" PASS
    par "x86_64: unusable TPM2 table canary" x86_tpm2_unusable_row "x86_64: unusable TPM2 table canary" FAIL
    par "x86_64: TPM root rejects vacuous binding" x86_tpm_crb_row "x86_64: TPM root rejects vacuous binding" REFUSE
    par "x86_64: TPM root records vacuous binding" x86_tpm_crb_row "x86_64: TPM root records vacuous binding" ADVISORY
    par "x86_64: TPM bus tap canary (plain root write)" x86_tpm_crb_row "x86_64: TPM bus tap canary (plain root write)" TAP
    par "x86_64: TPM root refuses an undeclared boot chain" x86_tpm_crb_row "x86_64: TPM root refuses an undeclared boot chain" UNCHAINED
    par "x86_64: TPM over CRB (q35 tpm-crb)" x86_tpm_crb_row "x86_64: TPM over CRB (q35 tpm-crb)" PASS
    par "x86_64: TPM over CRB canary (no START)" x86_tpm_crb_row "x86_64: TPM over CRB canary (no START)" FAIL
    par "x86_64: TPM kernel stage is slide-independent" x86_tpm_kaslr_row "x86_64: TPM kernel stage is slide-independent" slid
    par "x86_64: TPM kernel stage canary (no slide)" x86_tpm_kaslr_row "x86_64: TPM kernel stage canary (no slide)" plain
    par "x86_64: TPM sessions salted to the pinned EK" x86_tpm_ek_row "x86_64: TPM sessions salted to the pinned EK" PASS
    par "x86_64: TPM wrong EK pin canary" x86_tpm_ek_row "x86_64: TPM wrong EK pin canary" FAIL
} # gate rows

# gate-slot: x86_blk_idle_row 80
gate_rows_tpm_tis_rows() {
    # The TPM 2.0 over the TIS/FIFO window (crates/drivers/tpm/src/tis.rs, mmio.rs;
    # kernel/src/boot/tpm.rs) on every ISA: QEMU's tpm-tis-device on the riscv64 and
    # aarch64 virt machines, found by the device tree's `tcg,tpm-tis-mmio` node, and
    # q35's tpm-tis, found by the ACPI TPM2 table (start method 6). swtpm behind it;
    # without swtpm the row SKIPs. The kernel extends its image into PCR
    # TPM_PCR_BASE and prints the PCR read back, which judge_kernel_stage.py --self
    # checks against the measurement. The canary arms `tpm-tis-mmio-skip` on the
    # same kernel: the device tree probe passes the node over, so no TPM answers.
    tis_swtpm_boot() { # tis_swtpm_boot <rv|arm|x86> <kimg> <log> <stop ERE> [canary]: bus in <log>.bus; 1 = nothing to judge
        local isa="$1" kimg="$2" log="$3" stop="$4" can="${5:-}" tdir="$ROW_DIR/swtpm.state" qpid i=0
        tpm_state_new "$tdir" || { bad; echo "      $TPM_WHY"; return 1; }
        tpm_swtpm_up "$tdir" "$log.bus" || return 1
        local tpm=(-chardev "socket,id=chrtpm,path=$tdir/sock" -tpmdev emulator,id=tpm0,chardev=chrtpm)
        par_ready
        if [ "$isa" = x86 ]; then
            X86_MACHINE=q35 x86_qemu "$kimg" "$log" 60 "$stop" -smp 1 "${tpm[@]}" -device tpm-tis,tpmdev=tpm0 \
                || { tpm_swtpm_down; return 1; }
        else
            qemu_wait
            if [ "$isa" = rv ]; then
                "$QEMU_RV" -machine virt -nographic -bios default -kernel "$kimg" -smp 2 "${tpm[@]}" \
                    -device tpm-tis-device,tpmdev=tpm0 ${can:+-append "canary=$can"} </dev/null >"$log" 2>&1 &
            else
                "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 2 -nographic -kernel "$kimg" "${tpm[@]}" \
                    -device tpm-tis-device,tpmdev=tpm0 ${can:+-append "canary=$can"} </dev/null >"$log" 2>&1 &
            fi
            qpid=$!
            i=0
            while [ "$i" -lt 240 ] && kill -0 "$qpid" 2>/dev/null; do
                grep -aqE "$stop" "$log" 2>/dev/null && { sleep 3; break; }
                i=$((i + 1)); sleep 0.5
            done
            kill "$qpid" 2>/dev/null; sleep 1; kill -9 "$qpid" 2>/dev/null; wait "$qpid" 2>/dev/null
            tr -d '\r' <"$log" >"$log.t" && mv "$log.t" "$log"
        fi
        tpm_swtpm_down
        return 0
    }
    tpm_tis_row() { # tpm_tis_row <label> <rv|arm|x86> <PASS|FAIL|CREDIT>
        local label="$1" isa="$2" expect="$3" why="" can="" via
        local stop='\[TPM\] PCR[0-9]+ read-back|TPM not used|no TPM 2\.0 answers|KERNEL PANIC'
        if ! command -v swtpm >/dev/null 2>&1; then
            skip_row "$label"; printf "  %-26s%s\n" "${label}..." "SKIP (no swtpm on this host: QEMU's TIS device needs it)"; return 0
        fi
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        local tag; tag="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-')"
        local log="$CI_LOG_DIR/tis-${tag}.log" kimg="$CI_LOG_DIR/kernel-tis-${tag}"
        case "$isa" in
        rv) kbuild "qemu,CONFIG_TPM_TIS_MMIO_DT=y" || { bad; echo "      riscv64 did not build"; return; }; cp "$KERNEL" "$kimg"; via="device tree tcg,tpm-tis-mmio" ;;
        arm) a64_kbuild "qemu,CONFIG_TPM_TIS_MMIO_DT=y" || { bad; echo "      aarch64 did not build"; return; }; cp "$A64_IMG" "$kimg"; via="device tree tcg,tpm-tis-mmio" ;;
        x86) x86_kbuild "" "$kimg" || { bad; echo "      x86_64 did not build"; return; }; via="acpi TPM2, TIS" ;;
        esac
        local credited='\[ENTROPY\] (pool seeded: [0-9]+ bytes from the TPM \(credited\)|TPM source: [0-9]+ bytes mixed, credited)'
        if [ "$expect" = FAIL ]; then can=tpm-tis-mmio-skip; stop='canary tpm-tis-mmio-skip|KERNEL PANIC'; fi
        [ "$expect" = CREDIT ] && can=tpm-credit-any-bus
        tis_swtpm_boot "$isa" "$kimg" "$log" "$stop" "$can" || { rm -f "$kimg" "$kimg.features"; return; }
        rm -f "$kimg" "$kimg.features"
        if [ "$expect" = FAIL ]; then
            if ! grep -aqF '[TPM] canary tpm-tis-mmio-skip' "$log"; then
                bad; echo "      the canary never reached the device tree probe (CANARY_RUNTIME off?): it proves nothing"
            elif grep -aqE '\[TPM\] TPM 2\.0 vendor|\[TPM\] PCR[0-9]+ <- kernel' "$log"; then
                bad; echo "      a TPM answered with the device tree probe skipped: the row does not discriminate"
            elif why="$(tpm_bus_verdict "$log.bus" idle)"; [ -n "$why" ]; then
                bad; echo "      $why"
            else
                ok; echo "      canary failed as it must: no TIS node probed, no TPM"; rm -f "$log" "$log.bus"; return
            fi
            echo "      log kept: $log"; return
        fi
        # QEMU's TIS says IBM (0x1014) in DID_VID; the device id is not pinned.
        local ibm=0x1014
        grep -aqE "\[TPM\] TPM 2\.0 vendor $ibm device 0x[0-9a-f]{4} rev [0-9]+ via ${via}\$" "$log" \
            || why="no TPM 2.0 line via ${via} (vendor $ibm)"
        [ -z "$why" ] && ! grep -aqE '\[TPM\] PCR banks:.* sha256' "$log" && why="no sha256 PCR bank listed"
        if [ "$expect" = CREDIT ]; then
            # The canary credits a TPM on a bus: the line the pass row refuses must appear.
            [ -z "$why" ] && why="$(tpm_bus_verdict "$log.bus")"
            if [ -z "$why" ] && grep -aqE "$credited" "$log"; then ok; echo "      canary credited the TIS's bytes, as the pass row must refuse"; rm -f "$log" "$log.bus"; return; fi
            bad; echo "      ${why:-the canary did not credit the bytes of the TIS: the pass row proves nothing}"; echo "      log kept: $log"; return
        fi
        [ -z "$why" ] && ! grep -aqE '\[ENTROPY\] TPM source: [0-9]+ bytes mixed, not credited \(a TPM on a board bus' "$log" \
            && why="the TIS's random bytes were not mixed uncredited"
        [ -z "$why" ] && grep -aqE "$credited" "$log" && why="the TIS's random bytes were credited"
        [ -z "$why" ] && why="$(python3 tests/host/tpm-tests/judge_kernel_stage.py --self "$log")"
        # SeaBIOS measures into PCRs 0 to 7 and logs it where the TPM2 table says.
        [ -z "$why" ] && [ "$isa" = x86 ] && ! grep -aqE '\[TPM\] firmware log: [0-9]+ events replay to PCRs 0 to 7' "$log" \
            && why="SeaBIOS's event log did not replay to its PCRs"
        [ -z "$why" ] && why="$(tpm_bus_verdict "$log.bus")"
        grep -aqE 'KERNEL PANIC|FAILED' "$log" && why="$(grep -aE 'KERNEL PANIC|FAILED' "$log" | sed -n 1p)"
        if [ -z "$why" ]; then ok; rm -f "$log" "$log.bus"; return; fi
        bad; echo "      $why"; echo "      log kept: $log"
    }
    # covers: CONFIG_TPM_TIS_MMIO_DT boot test
    par "riscv64: TPM over TIS MMIO (virt tpm-tis-device)" tpm_tis_row "riscv64: TPM over TIS MMIO (virt tpm-tis-device)" rv PASS
    # covers: CONFIG_TPM_TIS_MMIO_DT red
    par "riscv64: TPM over TIS MMIO canary" tpm_tis_row "riscv64: TPM over TIS MMIO canary" rv FAIL
    par "aarch64: TPM over TIS MMIO (virt tpm-tis-device)" tpm_tis_row "aarch64: TPM over TIS MMIO (virt tpm-tis-device)" arm PASS
    par "aarch64: TPM over TIS MMIO canary" tpm_tis_row "aarch64: TPM over TIS MMIO canary" arm FAIL
    par "x86_64: TPM over TIS (q35 tpm-tis)" tpm_tis_row "x86_64: TPM over TIS (q35 tpm-tis)" x86 PASS
    par "aarch64: TPM on a bus not credited canary" tpm_tis_row "aarch64: TPM on a bus not credited canary" arm CREDIT
    par "riscv64: TPM on a bus not credited canary" tpm_tis_row "riscv64: TPM on a bus not credited canary" rv CREDIT
} # gate rows

# gate-slot: x86_blk_idle_row 81
gate_rows_smbus_rows() {
    # The SMBus of the q35's ICH9 (crates/drivers/bus/src/smbus_i801.rs, Kconfig SMBUS_I801):
    # QEMU puts eight blank memory-module EEPROMs behind it, and the boot must list all eight.
    # The canary sets every transaction up and never starts one, so none can answer.
    smbus_row() { # smbus_row <label> <PASS|FAIL>
        local label="$1" expect="$2" feats="pci,CONFIG_SMBUS_I801=y" why="" n
        [ "$expect" = FAIL ] && feats="$feats,smbus-no-start-canary"
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        local tag; tag="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-')"
        local log="$CI_LOG_DIR/smbus-${tag}.log" kimg="$CI_LOG_DIR/kernel-smbus-${tag}"
        x86_kbuild "$feats" "$kimg" || { bad; echo "      make x86_64 (${feats:-plain}) did not build"; return; }
        par_ready
        X86_MACHINE=q35 x86_qemu "$kimg" "$log" 60 '\[SMBUS\] [0-9]+ memory module|KERNEL PANIC' -smp 1 || return
        rm -f "${kimg:?}" "${kimg:?}.features"
        grep -aqE '\[SMBUS\] Intel controller .* is I2C bus 4$' "$log" || why="the q35's SMBus was not brought up"
        grep -aqF 'KERNEL PANIC' "$log" && why="$(grep -aF 'KERNEL PANIC' "$log" | sed -n 1p)"
        n="$(sed -nE 's/.*\[SMBUS\] ([0-9]+) memory module.*/\1/p' "$log" | sed -n 1p)"
        if [ -z "$why" ] && [ "$expect" = FAIL ]; then
            if [ "$n" = 0 ]; then ok; echo "      canary failed as it must: nothing started, nothing answered"; rm -f "${log:?}"; return; fi
            why="${n:-no} memory modules with no transaction started: the row does not discriminate"
        elif [ -z "$why" ] && [ "$n" != 8 ]; then
            why="${n:-no} memory modules listed, QEMU has 8"
        fi
        if [ -z "$why" ]; then ok; rm -f "${log:?}"; return; fi
        bad; echo "      $why"; echo "      log kept: $log"
    }
    # covers: CONFIG_SMBUS_I801 boot
    par "x86_64: SMBus lists the memory modules (q35)" smbus_row "x86_64: SMBus lists the memory modules (q35)" PASS
    # covers: CONFIG_SMBUS_I801 red
    par "x86_64: SMBus lists the memory modules canary" smbus_row "x86_64: SMBus lists the memory modules canary" FAIL
} # gate rows

# gate-slot: x86_pc_nehalem 41
gate_rows_x86_product_floors() {
    par -s "x86_64: server volume's floors rise when confirmed" x86_product_floors_row "x86_64: server volume's floors rise when confirmed" server PASS
    par -s "x86_64: desktop volume's floors rise when confirmed" x86_product_floors_row "x86_64: desktop volume's floors rise when confirmed" desktop PASS
    par -s "x86_64: volume's floors, not confirmed canary" x86_product_floors_row "x86_64: volume's floors, not confirmed canary" server FAIL
} # gate rows
