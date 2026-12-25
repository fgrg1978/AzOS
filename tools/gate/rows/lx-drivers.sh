# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez


# gate-slot: aarch64_kernel_boots_gicv2 10
gate_rows_aarch64_kernel_boots_gicv2_lx_drivers() {
# `encode::aarch64::adrp` of the module loader keeps an ADRP where Cortex-A53 erratum 843419 can bite.
host_job host_canary_row "modules: a53 843419 canary" lx-loader-tests adrp-843419-canary no_adrp_at_page_end
} # gate rows

# gate-slot: opt_s_canary_row 350
gate_rows_lx_post_relocation_digest_canary_host() {
# A Linux module loads only from the signed build-time digest table: the
# verdict refuses a name with no row (module_tokens::verdict). The canary
# admits such a name, as a second root of trust would, and the test must fail.
# MAP_X binds the relocated text (Kconfig LX_MODULE_POSTRELOC_DIGEST): the
# canary makes the compare say "match", so text with one flipped byte is
# admitted and the test must fail alone.
host_job host_canary_row "lx: post-relocation digest canary (host)" lx-loader-tests lx-postreloc-canary \
    a_flipped_byte_of_any_text_is_refused
# A digest mismatch ends the server task (the supervisor decides about a
# restart): the canary returns an error code instead and the test must fail alone.
host_job host_canary_row "lx: mismatch ends the server canary (host)" lx-loader-tests lx-postreloc-eperm-canary \
    a_digest_mismatch_ends_the_server_task
# The Linux driver server keeps its loaded modules in its data: as a stack local
# they overflowed its stack once a module past the test one loaded. The canary
# puts the local back into the source the check reads.
host_job host_canary_row "lx: server modules off the stack canary (host)" lx-loader-tests lxsrv-stack-mods-canary \
    the_servers_loaded_modules_are_not_a_stack_local
} # gate rows

# gate-slot: lx_device_table 10
gate_rows_lx_device_table() {
# The Linux half of the hardware bus's match tables (crates/drivers/lx/DEVICE_SOURCES ->
# MODULE_DEVICE_TABLE ids): the reader on fixture sources, an unresolvable id
# an error and not a dropped line.
if ci_row_begin "lx_device_table"; then
printf "  %-26s" "lx_device_table..."
if lx_out="$(python3 "${REPO_ROOT}/tools/build/lx_device_table.py" --self-test 2>&1)"; then ok
else bad; printf '%s\n' "$lx_out" | sed -n 1,6p | sed 's/^/      /'; fi
fi; ci_row_end

# The module map the kernel and the class servers share (`depends=` of each
# module and the class of each leaf): dependencies first, a cycle, an unknown
# dependency, a module with no digest row and a leaf in two classes refused.
# The table writer's slot rows: the fixed slots only with LX_MODULE_MAP_PER_ID, and
# the option read from the .config the build uses.
if ci_row_begin "module_hashes"; then
printf "  %-26s" "module_hashes..."
if mh_out="$(python3 "${REPO_ROOT}/tools/build/module_hashes.py" --self-test 2>&1)"; then ok
else bad; printf '%s\n' "$mh_out" | sed -n 1,6p | sed 's/^/      /'; fi
fi; ci_row_end

if ci_row_begin "lx_module_map"; then
printf "  %-26s" "lx_module_map..."
if lm_out="$(python3 "${REPO_ROOT}/tools/build/lx_module_map.py" --self-test 2>&1)"; then ok
else bad; printf '%s\n' "$lm_out" | sed -n 1,6p | sed 's/^/      /'; fi
fi; ci_row_end
# Its canary: a generator that does not read `depends=` must fail the same
# self-test (a module before what it needs, a cycle accepted).
if ci_row_begin "lx_module_map canary"; then
printf "  %-26s" "lx_module_map canary..."
if lm_out="$(python3 "${REPO_ROOT}/tools/build/lx_module_map.py" --self-test --ignore-depends 2>&1)"; then
    bad; echo "      the self-test passed with depends= ignored"
else ok; fi
fi; ci_row_end
# The caps: the generator refuses a map with more rows than the kernel's closure
# holds or a class whose whole list is longer than one server is handed (Kconfig
# LX_MODULES_PER_SERVER); with them ignored the self-test must fail.
if ci_row_begin "lx_module_map caps canary"; then
printf "  %-26s" "lx_module_map caps canary..."
if lm_out="$(python3 "${REPO_ROOT}/tools/build/lx_module_map.py" --self-test --ignore-caps 2>&1)"; then
    bad; echo "      the self-test passed with the caps ignored"
else ok; fi
fi; ci_row_end
# The offline CVE map (tools/build/lx_cve_map.py): a fix commit joined to the tree
# files each module compiles; its canary matches by version only and must fail.
if ci_row_begin "lx: cve map self-test"; then
printf "  %-26s" "lx: cve map self-test..."
if cm_out="$(python3 "${REPO_ROOT}/tools/build/lx_cve_map.py" --self-test 2>&1)"; then ok
else bad; printf '%s\n' "$cm_out" | sed -n 1,6p | sed 's/^/      /'; fi
fi; ci_row_end
if ci_row_begin "lx: cve map canary"; then
printf "  %-26s" "lx: cve map canary..."
if cm_out="$(python3 "${REPO_ROOT}/tools/build/lx_cve_map.py" --self-test --by-version 2>&1)"; then
    bad; echo "      the self-test passed with the files of each fix ignored"
else ok; fi
fi; ci_row_end
# Where each built module can run (tools/build/lx_placement.py): the lx
# environment, a guest, or a person's review; its canary does not look at DMA
# and must fail.
if ci_row_begin "lx: placement self-test"; then
printf "  %-26s" "lx: placement self-test..."
if pl_out="$(python3 "${REPO_ROOT}/tools/build/lx_placement.py" --self-test 2>&1)"; then ok
else bad; printf '%s\n' "$pl_out" | sed -n 1,6p | sed 's/^/      /'; fi
fi; ci_row_end
if ci_row_begin "lx: placement ignores DMA canary"; then
printf "  %-26s" "lx: placement ignores DMA canary..."
if pl_out="$(python3 "${REPO_ROOT}/tools/build/lx_placement.py" --self-test --ignore-dma 2>&1)"; then
    bad; echo "      the self-test passed with DMA ignored"
else ok; fi
fi; ci_row_end
# The licence manifest of a volume with modules (tools/build/lx_licences.py): made
# from the volume's files, so a module built but not shipped is absent; its canary
# reads the build tree instead and must fail.
if ci_row_begin "lx_licences"; then
printf "  %-26s" "lx_licences..."
if ll_out="$(python3 "${REPO_ROOT}/tools/build/lx_licences.py" --self-test 2>&1)"; then ok
else bad; printf '%s\n' "$ll_out" | sed -n 1,6p | sed 's/^/      /'; fi
fi; ci_row_end
if ci_row_begin "lx_licences canary"; then
printf "  %-26s" "lx_licences canary..."
if ll_out="$(python3 "${REPO_ROOT}/tools/build/lx_licences.py" --self-test --from-tree 2>&1)"; then
    bad; echo "      the self-test passed with the manifest read from the build tree"
else ok; fi
fi; ci_row_end
} # gate rows

# gate-slot: lx_module_row 900
gate_rows_lx_licence_manifest_volume() {
# Every built volume with Linux modules (the riscv64 and aarch64 lx disks; x86_64
# has none) carries LXLICENS.TXT equal to what its files give. SKIP, with the
# reason, when no such volume is built.
lx_licence_volume_row() {
    local label="lx: licence manifest matches the volume" img out n=0
    for img in "$AZOS_OUT/build/disk-lx.img" "$AZOS_OUT/build/disk-aarch64-lx.img"; do
        [ -f "$img" ] || continue
        n=$((n + 1))
        if ! out="$(python3 "${REPO_ROOT}/tools/build/lx_licences.py" --check "$img" 2>&1)"; then
            printf "  %-26s" "${label}..."; bad; printf '%s\n' "$out" | sed -n 1,4p | sed 's/^/      /'; return
        fi
    done
    if [ "$n" -eq 0 ]; then
        skip_row "$label"; printf "  %-26s%s\n" "${label}..." "no lx volume built"; return 0
    fi
    printf "  %-26s" "${label}..."; ok
}
ci_row "lx: licence manifest matches the volume" lx_licence_volume_row
} # gate rows

# gate-slot: lx_emul 10
gate_rows_lx_emul() {
# ── The Linux layer's host rows ─────────────
#
# * `lx-emul`: the base skeleton in crates/drivers/lx/ (Apache-2.0 OR GPL-2.0-only, never a workspace
#   member), its own host tests.
# * `lx-loader-tests`: the relocatable-module loader the server links, its
#   encoders against llvm-mc encodings and every relocation of the test module
#   (`make lx-modules`, every ISA) against an independent decoder; the suite
#   carries its own oracle canary.
# * licence lint (`tools/lint/lx_license_lint.py`): no GPL-only source outside crates/drivers/lx/
#   and third_party/, no crates/drivers/lx/ symbol in any built kernel, ELF or module, no
#   module with Linux's licence tag before stage L1. Its canary is
#   `--self-test`, which breaks each rule once in a throwaway tree and fails
#   unless every rule reports it.
# * `third_party: submodule == pin`: every third-party tree of .gitmodules
#   (Limine, Linux, relibc, U-Boot) is a shallow `update = none`
#   gitlink, and a checked-out tree is at it, carries its tag and zero
#   patches; relibc's MIT notice
#   travels (LICENSES/MIT.txt, NOTICE). A fresh clone fetches a tree with
#   `tools/build/third_party_fetch.sh <name>`: nothing fetches one by accident.
# * `Kconfig gates`: azos_limits refuses FOREIGN_DRIVERS_LX without
#   LX_SERVER_SKELETON, and builds with the pair. Its
#   own target dir: a different KCONFIG_CONFIG must not leave a stale
#   azos_limits in the shared one.
test_host "lx-emul" "${REPO_ROOT}/crates/drivers/lx/emul"
# The same crate must also build no_std for the server targets (lxsrv links it
# from stage L1): a host-only dependency on std would surface only then. x86_64
# too: the task switch is per ISA (crates/drivers/lx/emul/src/switch/).
lx_emul_nostd_row() {
    printf "  %-26s" "lx-emul no_std (rv, arm, x86)..."
    local t out
    for t in riscv64imac-unknown-none-elf aarch64-unknown-none x86_64-unknown-none; do
        if ! out="$( (cd "${REPO_ROOT}/crates/drivers/lx/emul" && CARGO_TARGET_DIR="$AZOS_OUT/tgt/lx/emul/cross" \
                "$CARGO" +"$(sh "$REPO_ROOT/tools/lib/rust_channel.sh")" build --release --target "$t" -Zbuild-std=core) 2>&1)" \
           || printf '%s\n' "$out" | qgrep -qE "^warning"; then
            bad; printf '%s\n' "$out" | grep -m3 -E "^(error|warning)" | sed 's/^/      /'; return
        fi
    done
    ok
}
ci_row "lx-emul no_std (rv, arm, x86)" lx_emul_nostd_row
} # gate rows

# gate-slot: lx_loader_tests 10
gate_rows_lx_loader_tests() {
    test_host "lx-loader-tests" "${REPO_ROOT}/tests/host/lx-loader-tests"
} # gate rows

# gate-slot: seccomp_tests_az_modules 50
gate_rows_lx_lint_row() {
lx_lint_row() { # <label> <args>
    local label="$1" args="$2" out
    printf "  %-26s" "${label}..."
    if out="$(python3 "${REPO_ROOT}/tools/lint/lx_license_lint.py" $args 2>&1)"; then ok
    else bad; printf '%s\n' "$out" | sed -n '1,6p' | sed 's/^/      /'; fi
}
ci_row "lx: licence lint" lx_lint_row "lx: licence lint" ""
ci_row "lx: licence lint canary" lx_lint_row "lx: licence lint canary" "--self-test"
ci_row "third_party: submodule == pin" lx_lint_row "third_party: submodule == pin" "--pin"
lx_limits_row() { # <label> <args>
    local label="$1" args="$2" out
    printf "  %-26s" "${label}..."
    if out="$(python3 "${REPO_ROOT}/tools/lint/lx_limits.py" $args 2>&1)"; then ok
    else bad; printf '%s\n' "$out" | sed -n '1,6p' | sed 's/^/      /'; fi
}
# Documentation/lx-limits.md: line and symbol ceilings of the leaf-driver layer; the canary lowers each once.
ci_row "lx: limits lint" lx_limits_row "lx: limits lint" ""
ci_row "lx: limits lint canary" lx_limits_row "lx: limits lint canary" "--self-test"
} # gate rows

# gate-slot: seccomp_tests_az_modules 100
gate_rows_lx_kbuild_row() {
# ── Linux modules built by Linux's Kbuild ────────
#
# `tools/build/lx_kbuild/run.sh` runs Kbuild for the three ISAs inside the pinned
# container (tools/build/lx_kbuild/Containerfile, recorded in tools/build/lx_kbuild/IMAGE;
# podman), --network=none, the Linux tree mounted
# read-only: lxbase.ko (crates/drivers/lx/glue, GPL-2.0-only, the base) and the upstream
# lib/xz/xz_dec.ko, plus the xz fixtures, into build/lx/kbuild/.
#
# * `modules`: the build, `tools/lint/lx_license_lint.py --ko` (GPL-compatible
#   tag, vermagic of the pin, every import = host ABI or an earlier module's
#   export, no image names a .ko symbol) and the loader host tests over the
#   fresh .ko (every relocation against the oracle, exports from __ksymtab
#   only); none of the three may report SKIP;
# * `reproducible`: a second clean build (fresh container, fresh O=) gives
#   byte-identical .ko and fixtures;
# * `lint canary`: the K rules each bite on a mutated copy of the real set.
#
# SKIP, with the reason, when podman is absent, its machine is down, the
# image is not built (`make lx-kbuild-image`, the one networked step) or no
# Linux tree at the pin is reachable: the iCloud checkout cannot hold one, so
# a gate run there sets LX_LINUX_SRC to a worktree's fetched tree.
lx_kbuild_row() { # <label> <mode: modules|repro|canary>
    local label="$1" mode="$2" out rc=0 dir="$AZOS_OUT/build/lx/kbuild"
    out="$(bash "${REPO_ROOT}/tools/build/lx_kbuild/run.sh" check 2>&1)" || rc=$?
    if [ "$rc" -eq 3 ]; then
        skip_row "$label"; printf "  %-26s%s\n" "${label}..." "${out}"; return 0
    fi
    printf "  %-26s" "${label}..."
    if [ "$rc" -ne 0 ]; then bad; printf '%s\n' "$out" | sed -n '1,4p' | sed 's/^/      /'; return; fi
    case "$mode" in
    modules)
        if ! out="$(bash "${REPO_ROOT}/tools/build/lx_kbuild/run.sh" build "$dir" 2>&1)"; then
            bad; printf '%s\n' "$out" | grep -v '^kbuild-in' | sed -n '1,8p' | sed 's/^/      /'; return
        fi
        if ! out="$(python3 "${REPO_ROOT}/tools/lint/lx_license_lint.py" --ko "$dir" 2>&1)"; then
            bad; printf '%s\n' "$out" | sed -n '1,6p' | sed 's/^/      /'; return
        fi
        out="$( (cd "${REPO_ROOT}/tests/host/lx-loader-tests" && "$CARGO" test --release kbuild_ 2>&1) )"
        if echo "$out" | qgrep -q "test result: ok. 3 passed" && ! echo "$out" | qgrep -qE "SKIP|FAILED|^warning: .*generated"; then
            ok
        else
            bad; echo "$out" | grep -m6 -E "^GATE TIMEOUT|^error|SKIP|test result|panicked at" | sed 's/^/      /'
        fi ;;
    repro)
        local two="$AZOS_OUT/build/lx/kbuild-repro"
        if [ ! -f "$dir/SHA256SUMS" ]; then bad; echo "      no first build ($dir/SHA256SUMS): the modules row did not run"; return; fi
        if ! out="$(bash "${REPO_ROOT}/tools/build/lx_kbuild/run.sh" build "$two" 2>&1)"; then
            bad; printf '%s\n' "$out" | sed -n '1,6p' | sed 's/^/      /'; return
        fi
        if out="$(diff "$dir/SHA256SUMS" "$two/SHA256SUMS" 2>&1)"; then ok; rm -rf "$two"
        else bad; printf '%s\n' "$out" | sed -n '1,6p' | sed 's/^/      /'; fi ;;
    canary)
        if out="$(python3 "${REPO_ROOT}/tools/lint/lx_license_lint.py" --ko "$dir" --self-test 2>&1)"; then ok
        else bad; printf '%s\n' "$out" | sed -n '1,6p' | sed 's/^/      /'; fi ;;
    fsset)
        # The filesystem set (<isa>/fs/*.ko, the modules row's
        # build) loads in order with every relocation checked, its unresolved
        # imports equal crates/drivers/lx/FS_EXT4_UNRESOLVED, and withholding one fails the load.
        # The modules row builds the set; running first is part of the contract,
        # so a missing module is a failure here, not a SKIP (LX_REQUIRE_FS).
        if [ ! -f "$dir/SHA256SUMS" ] || ! grep -q ' aarch64/fs/ext4.ko$' "$dir/SHA256SUMS" \
            || ! grep -q ' x86_64/fs/ext4.ko$' "$dir/SHA256SUMS"; then
            bad; echo "      no filesystem set in $dir: the modules row did not run before this one"; return
        fi
        # Nine tests name the set: the three above, lx-tpidr-insn's ring-3
        # rewrite checks (five) and the module window's relocation (one).
        out="$( (cd "${REPO_ROOT}/tests/host/lx-loader-tests" && LX_REQUIRE_FS=1 "$CARGO" test --release fs_ 2>&1) )"
        if echo "$out" | qgrep -q "test result: ok. 9 passed" && ! echo "$out" | qgrep -qE "SKIP|FAILED|^warning: .*generated"; then
            ok
        else
            bad; echo "$out" | grep -m6 -E "^GATE TIMEOUT|^error|SKIP|test result|panicked at" | sed 's/^/      /'
        fi ;;
    esac
}
ci_row "lx: Kbuild modules (container)" lx_kbuild_row "lx: Kbuild modules (container)" modules
ci_row "lx: Kbuild reproducible" lx_kbuild_row "lx: Kbuild reproducible" repro
ci_row "lx: Kbuild lint canary" lx_kbuild_row "lx: Kbuild lint canary" canary
ci_row "lx: ext4 module set loads" lx_kbuild_row "lx: ext4 module set loads" fsset
} # gate rows

# gate-slot: lx_module_row 20
gate_rows_lx_module_loads_and_runs() {
par_row lx_module_row "lx: module loads and runs"        rv  "qemu,CONFIG_FOREIGN_DRIVERS_LX=y,lx-server"        load   PASS
} # gate rows

# gate-slot: lx_module_row 50
gate_rows_lx_default_kernel_no_server() {
par_row lx_module_row "lx: default kernel, no server"    rv  "qemu"                  off    PASS
par_row lx_module_row "lx: default-off canary"           rv  "qemu,CONFIG_FOREIGN_DRIVERS_LX=y,lx-server"        off    FAIL
} # gate rows

# gate-slot: lx_module_row 70
gate_rows_aarch64_lx_module_loads_and_runs() {
par_row lx_module_row "aarch64 lx: module loads and runs"     arm "qemu,CONFIG_FOREIGN_DRIVERS_LX=y,lx-server"        load   PASS
} # gate rows

# gate-slot: lx_module_row 110
gate_rows_lx_kbuild_xz_dec_ko_runs_rv() {
par_row lx_module_row "lx: Kbuild xz_dec.ko runs (rv)"         rv  "qemu,CONFIG_FOREIGN_DRIVERS_LX=y,lx-server"        linux        PASS
} # gate rows

# gate-slot: lx_module_row 130
gate_rows_lx_kbuild_fixture_canary_rv() {
par_row lx_module_row "lx: Kbuild fixture canary (rv)"         rv  "qemu,CONFIG_FOREIGN_DRIVERS_LX=y,lx-server"        linux-other  FAIL
par_row lx_module_row "lx: Kbuild xz_dec.ko runs (arm)"        arm "qemu,CONFIG_FOREIGN_DRIVERS_LX=y,lx-server"        linux        PASS
} # gate rows

# gate-slot: lx_module_row 150
gate_rows_lx_kbuild_fixture_canary_arm() {
par_row lx_module_row "lx: Kbuild fixture canary (arm)"        arm "qemu,CONFIG_FOREIGN_DRIVERS_LX=y,lx-server"        linux-other  FAIL
# The vDSO hwcap word (ID registers / device tree), lxbase's CRC
# path chosen from it, the kernel SHA-256 path, and lxsrv's counter frequency
# equal to the kernel's. The canary clears the CRC32 bit: lxbase must fall
# back to its tables (and still decode correctly), so the row goes red.
par_row lx_module_row "lx: hwcap (rv)"                         rv  "qemu,CONFIG_FOREIGN_DRIVERS_LX=y,lx-server"        hwcap        PASS
par_row lx_module_row "lx: hwcap + zknh SHA-256 (rv)"          rv  "qemu,CONFIG_FOREIGN_DRIVERS_LX=y,lx-server"        zknh         PASS
par_row lx_module_row "lx: hwcap (arm)"                        arm "qemu,CONFIG_FOREIGN_DRIVERS_LX=y,lx-server"        hwcap        PASS
par_row lx_module_row "lx: hwcap canary, CRC32 bit cleared (arm)" arm "qemu,CONFIG_FOREIGN_DRIVERS_LX=y,lx-server,hwcap-clear-canary" hwcap-canary FAIL
par_row lx_module_row "lx: hwcap canary, Zbc bit cleared (rv)"    rv  "qemu,CONFIG_FOREIGN_DRIVERS_LX=y,lx-server,hwcap-clear-canary" hwcap-canary FAIL
} # gate rows

