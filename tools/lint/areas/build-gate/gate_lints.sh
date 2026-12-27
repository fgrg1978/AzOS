# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# gate-slot: api_surface_lint 10
# The public API of each contract crate against tools/lint/areas/<area>/<crate>.tsv: a removed or changed item needs an API_LEVEL bump.
{ lint "api surface lint" || [ "$tier" = contracts ]; } && { printf "  %-26s" "api surface lint..."; if out="$(python3 tools/lint/api_surface.py --self-test 2>&1 && python3 tools/lint/api_surface.py --base "$base" 2>&1)"; then echo ok; else echo FAIL; fail=1; printf '%s\n' "$out" | red_head; fi; }

# gate-slot: api_surface_lint 20
# No host's install paths in the tree (tools/lint/host_paths_lint.py): canary, then the tree.
if lint "host paths lint"; then
    printf "  %-26s" "host paths lint..."
    if out="$(python3 tools/build/test_portable_tools.py 2>&1)" \
       && out="$(python3 tools/build/test_python_ok.py 2>&1)" \
       && out="$(python3 tools/lint/host_paths_lint.py --self-test 2>&1)" \
       && out="$(python3 tools/lint/host_paths_lint.py 2>&1)"; then
        echo ok
    else
        echo FAIL; fail=1
        printf '%s\n' "$out" | red_head
    fi
fi

# gate-slot: api_surface_lint 30
# The WCET point index azos_wcet builds from is what the #[wcet(...)]
# annotations say (tools/build/wcet_points.py; `--write` after adding or removing one).
if lint "wcet point index"; then
    printf "  %-26s" "wcet point index..."
    if out="$(python3 tools/build/wcet_points.py --self-test 2>&1 && python3 tools/build/wcet_points.py --check 2>&1)"; then
        echo ok
    else
        echo FAIL; fail=1
        printf '%s\n' "$out" | red_head
    fi
fi

# gate-slot: api_surface_lint 40
# Every hwbus.ids is in the list azos_hwbus and azos_safety_list watch (tools/lint/hwbus_id_files.py).
if lint "hwbus id file list"; then
    printf "  %-26s" "hwbus id file list..."
    if out="$(python3 tools/lint/hwbus_id_files.py --self-test 2>&1 && python3 tools/lint/hwbus_id_files.py 2>&1)"; then
        echo ok
    else
        echo FAIL; fail=1
        printf '%s\n' "$out" | red_head
    fi
fi

# gate-slot: api_surface_lint 45
# Every hosted device interface names a driver the gate runs (tools/lint/driver_matrix.py).
if lint "driver matrix lint"; then
    printf "  %-26s" "driver matrix lint..."
    if out="$(python3 tools/lint/driver_matrix.py --self-test 2>&1 && python3 tools/lint/driver_matrix.py 2>&1)"; then
        echo ok
    else
        echo FAIL; fail=1
        printf '%s\n' "$out" | red_head
    fi
fi

# gate-slot: api_surface_lint 60
# Nothing writes into the checkout (tools/lint/out_dir_lint.py): its canary first,
# then the tree.
if lint "output dir lint"; then
    printf "  %-26s" "output dir lint..."
    if out="$(python3 tools/lint/out_dir_lint.py --self-test 2>&1)" \
       && out="$(python3 tools/lib/out_dir.py --self-test 2>&1)" \
       && out="$(python3 tools/build/prune_build.py --self-test 2>&1)" \
       && out="$(python3 tools/lint/out_dir_lint.py 2>&1)"; then
        echo ok
    else
        echo FAIL; fail=1
        printf '%s\n' "$out" | red_head
    fi
fi

# gate-slot: api_surface_lint 80
# Every azos_limits const the source reads is defined in every check cell, and in the group crate a
# crate takes it from (tools/lint/limits_presence_lint.py); the resolver and split of the groups
# (tools/build/limits_split.py).
lint "limits presence lint" && { printf "  %-26s" "limits presence lint..."; if out="$(python3 tools/build/limits_split.py --self-test 2>&1 && python3 tools/lint/limits_presence_lint.py --self-test 2>&1 && python3 tools/lint/limits_presence_lint.py 2>&1)"; then echo ok; else echo FAIL; fail=1; printf '%s\n' "$out" | red_head; fi; }
# gate-slot: api_surface_lint 85
# gate-slot: api_surface_lint 90
# A build script reads CARGO_MANIFEST_DIR at run time (tools/lint/build_script_paths_lint.py).
lint "build script paths lint" && { printf "  %-26s" "build script paths lint..."; if out="$(python3 tools/lint/build_script_paths_lint.py --self-test 2>&1 && python3 tools/lint/build_script_paths_lint.py 2>&1)"; then echo ok; else echo FAIL; fail=1; printf '%s\n' "$out" | red_head; fi; }
# gate-slot: api_surface_lint 180
# Native-not-Unix ratchets (tools/lint/native_not_unix.py): source, libsys and doc counts at their
# baseline (tools/lint/native_not_unix.tsv); the kernel symbol part runs when `make native-not-unix` left its ELFs.
if lint "native not unix"; then
    printf "  %-26s" "native not unix..."
    if out="$(python3 tools/lint/native_not_unix.py --self-test 2>&1)" \
       && out="$(python3 tools/lint/native_not_unix.py 2>&1)"; then
        echo ok
    else
        echo FAIL; fail=1
        printf '%s\n' "$out" | sed -n 1,8p | sed 's/^/      /'
    fi
fi

# gate-slot: facade_bypass 30
# A crate depends on its own layer or a lower one (tools/lint/dep_direction_lint.py, ranks in
# tools/lint/layers.tsv); the upward edges left are ratcheted in tools/lint/dep_direction.baseline.
if lint "dep direction lint"; then
    printf "  %-26s" "dep direction lint..."
    if out="$(python3 tools/lint/dep_direction_lint.py --self-test 2>&1)" \
       && out="$(python3 tools/lint/dep_direction_lint.py $strict 2>&1)"; then
        echo ok
    else
        echo FAIL; fail=1
        printf '%s\n' "$out" | sed -n 1,8p | sed 's/^/      /'
    fi
fi

# gate-slot: facade_bypass 60
# No native crate (relobj, azmod, the kit, the kernel with every feature, the .az host) reaches a crate
# of the Linux layer (tools/lint/native_lx_free_lint.py).
if lint "native lx-free lint"; then
    printf "  %-26s" "native lx-free lint..."
    if out="$(python3 tools/lint/native_lx_free_lint.py --self-test 2>&1)" \
       && out="$(python3 tools/lint/native_lx_free_lint.py 2>&1)"; then
        echo ok
    else
        echo FAIL; fail=1
        printf '%s\n' "$out" | sed -n 1,8p | sed 's/^/      /'
    fi
fi

# gate-slot: facade_bypass 70
# Every tracked file has exactly one owning subsystem (tools/lint/maintainers_lint.py, tables in MAINTAINERS.d/).
if lint "maintainers lint"; then
    printf "  %-26s" "maintainers lint..."
    if out="$(python3 tools/lint/maintainers_lint.py --self-test 2>&1)" \
       && out="$(python3 tools/lint/maintainers_lint.py $strict 2>&1)"; then
        echo ok
    else
        echo FAIL; fail=1
        printf '%s\n' "$out" | sed -n 1,8p | sed 's/^/      /'
    fi
fi

# gate-slot: facade_bypass 80
# Every runtime hook (set_*hook, set_*sink, install_*hooks, a ro_hook! static) is in tools/lint/areas/*/hooks.tsv with its
# installer files and kind (tools/lint/hooks_lint.py).
if lint "hooks lint"; then
    printf "  %-26s" "hooks lint..."
    if out="$(python3 tools/lint/hooks_lint.py --self-test 2>&1)" \
       && out="$(python3 tools/lint/hooks_lint.py $strict 2>&1)"; then
        echo ok
    else
        echo FAIL; fail=1
        printf '%s\n' "$out" | sed -n 1,8p | sed 's/^/      /'
    fi
fi

# gate-slot: facade_bypass 100
# No native program traps itself; every native call goes through its vDSO entry (tools/lint/vdso_entry_lint.py, Kconfig SYSCALL_VDSO_ONLY).
lint "vdso entry lint" && { printf "  %-26s" "vdso entry lint..."; if out="$(python3 tools/lint/vdso_entry_lint.py --self-test 2>&1 && python3 tools/lint/vdso_entry_lint.py 2>&1)"; then echo ok; else echo FAIL; fail=1; printf '%s\n' "$out" | red_head; fi; }

# gate-slot: facade_bypass 105
# The same rule on the bytes: no image the last build bound traps itself (tools/lint/vdso_image_trap_scan.py); exit 3 is a SKIP, never ok.
lint "vdso image trap scan" && { printf "  %-26s" "vdso image trap scan..."; if ! out="$(python3 tools/lint/vdso_image_trap_scan.py --self-test 2>&1)"; then echo FAIL; fail=1; printf '%s\n' "$out" | red_head; else out="$(python3 tools/lint/vdso_image_trap_scan.py 2>&1)"; case $? in 0) echo ok ;; 3) echo SKIP; printf '%s\n' "$out" | red_head ;; *) echo FAIL; fail=1; printf '%s\n' "$out" | red_head ;; esac; fi; }

# gate-slot: facade_bypass 120
# Every feature a host suite's #[path]-pulled files test is declared by that suite (tools/lint/host_cfg_features.py).
lint "host cfg features" && { printf "  %-26s" "host cfg features..."; if out="$(python3 tools/lint/host_cfg_features.py --self-test 2>&1 && python3 tools/lint/host_cfg_features.py 2>&1)"; then echo ok; else echo FAIL; fail=1; printf '%s\n' "$out" | red_head; fi; }
# gate-slot: facade_bypass 130
# No `allow(dead_code)` in kernel/ or crates/core/ without a `// reason:` (tools/lint/dead_code_lint.py).
lint "hardware rows pending" && { printf "  %-26s" "hardware rows pending..."; if out="$(python3 tools/lint/hw_rows_pending.py --self-test 2>&1 && python3 tools/lint/hw_rows_pending.py 2>&1)"; then echo ok; else echo FAIL; fail=1; printf '%s\n' "$out" | red_head; fi; }
# gate-slot: facade_bypass 140
lint "dead code lint" && { printf "  %-26s" "dead code lint..."; if out="$(python3 tools/lint/dead_code_lint.py --self-test 2>&1 && python3 tools/lint/dead_code_lint.py 2>&1)"; then echo ok; else echo FAIL; fail=1; printf '%s\n' "$out" | red_head; fi; }
# gate-slot: facade_bypass 160
# The ci_check.sh splitter cuts at function boundaries and proves what it cut (tools/gate/ci_split.py, its canaries); --check holds the layout of the pieces.
lint "ci split" && { printf "  %-26s" "ci split..."; if out="$(python3 -BI tests/host/gate-tools-tests/test_ci_split.py 2>&1 && python3 -B tools/gate/ci_split.py --check 2>&1)"; then echo ok; else echo FAIL; fail=1; printf '%s\n' "$out" | sed -n 1,8p | sed 's/^/      /'; fi; }
# gate-slot: facade_bypass 170
# A kernel with no personality (Kconfig PERSONALITY_LINUX off) depends on no Linux crate
# on any ISA (`cargo tree`, nothing built; the self-test sees it with the gate's cell).
# Every build selection the gate names is one `--select` accepts (tools/lint/gate_select_lint.py).
lint "gate selections" && { printf "  %-26s" "gate selections..."; if out="$(python3 tools/lint/gate_select_lint.py --self-test 2>&1 && python3 tools/lint/gate_select_lint.py 2>&1 && python3 -BI tests/host/gate-tools-tests/test_build_rows.py 2>&1)"; then echo ok; else echo FAIL; fail=1; printf '%s\n' "$out" | red_head; fi; }

# gate-slot: facade_bypass 205
lint "gate marker literals" && { printf "  %-26s" "gate marker literals..."; if out="$(python3 tools/lint/gate_literals_lint.py 2>&1)"; then echo ok; else echo FAIL; fail=1; printf '%s\n' "$out" | red_head; fi; }
# gate-slot: facade_bypass 180
lint "profile-cut lint" && { printf "  %-26s" "profile-cut lint..."; if out="$(python3 tools/lint/profile_cut_lint.py --self-test 2>&1 && python3 tools/lint/profile_cut_lint.py 2>&1)"; then echo ok; else echo FAIL; fail=1; printf '%s\n' "$out" | red_head; fi; }
# gate-slot: facade_bypass 190
# An extension is what its Kconfig symbol, its manifest and its install say, and the base names no extension crate outside a `use-robot` item.
lint "extension lint" && { printf "  %-26s" "extension lint..."; if out="$(python3 tools/lint/extension_lint.py --self-test 2>&1 && python3 tools/lint/extension_lint.py 2>&1)"; then echo ok; else echo FAIL; fail=1; printf '%s\n' "$out" | red_head; fi; }
# gate-slot: facade_bypass 210
lint "config colors" && { printf "  %-26s" "config colors..."; if out="$(python3 tools/build/test_config_colors.py 2>&1)"; then echo ok; else echo FAIL; fail=1; printf '%s\n' "$out" | red_head; fi; }
# gate-slot: facade_bypass 215
lint "vendor bump" && { printf "  %-26s" "vendor bump..."; if out="$(python3 tools/build/vendor.py --self-test 2>&1)"; then echo ok; else echo FAIL; fail=1; printf '%s\n' "$out" | red_head; fi; }
# gate-slot: facade_bypass 220
lint "zig repro" && { printf "  %-26s" "zig repro..."; if out="$(python3 tools/build/test_zig_repro.py 2>&1)"; then echo ok; else echo FAIL; fail=1; printf '%s\n' "$out" | red_head; fi; }
# gate-slot: facade_bypass 222
lint "qemu machine" && { printf "  %-26s" "qemu machine..."; if out="$(python3 tools/build/test_qemu_machine.py 2>&1)"; then echo ok; else echo FAIL; fail=1; printf '%s\n' "$out" | red_head; fi; }
# gate-slot: facade_bypass 223
lint "volume contents" && { printf "  %-26s" "volume contents..."; if out="$(python3 tools/lint/test_volume_contents.py 2>&1)"; then echo ok; else echo FAIL; fail=1; printf '%s\n' "$out" | red_head; fi; }
# gate-slot: facade_bypass 225
lint "host-test suite" && { printf "  %-26s" "host-test suite..."; if out="$(python3 tools/build/test_host_test_suite.py 2>&1)"; then echo ok; else echo FAIL; fail=1; printf '%s\n' "$out" | red_head; fi; }
# gate-slot: facade_bypass 230
# What every defconfig builds against tools/build/kconfig_to_cargo.golden (the full suite is a ci_check.sh row).
lint "kconfig_to_cargo golden" && { printf "  %-26s" "kconfig_to_cargo golden..."; if out="$(python3 tools/build/test_kconfig_to_cargo.py --golden 2>&1)"; then echo ok; else echo FAIL; fail=1; printf '%s\n' "$out" | red_head; fi; }
# gate-slot: facade_bypass 240
lint "doc lint" && { printf "  %-26s" "doc lint..."; if out="$(python3 tools/lint/doc_lint.py --self-test 2>&1 && python3 tools/lint/doc_lint.py 2>&1)"; then echo ok; else echo FAIL; fail=1; printf '%s\n' "$out" | red_head; fi; }
# gate-slot: facade_bypass 260
lint "public docs lint" && { printf "  %-26s" "public docs lint..."; if out="$(python3 tools/lint/public_docs_lint.py --self-test 2>&1 && python3 tools/lint/public_docs_lint.py 2>&1)"; then echo ok; else echo FAIL; fail=1; printf '%s\n' "$out" | red_head; fi; }
# gate-slot: facade_bypass 270
# A path, a::b item or upper-case constant in a code span of public markdown or Kconfig help names something in the tree.
lint "doc refs lint" && { printf "  %-26s" "doc refs lint..."; if out="$(python3 tools/lint/doc_refs.py --self-test 2>&1 && python3 tools/lint/doc_refs.py 2>&1)"; then echo ok; else echo FAIL; fail=1; printf '%s\n' "$out" | red_head; fi; }
# gate-slot: facade_bypass 281
# Every pipe table of public markdown has as many unescaped cells as its header and no raw <tag> in a cell.
lint "table shape lint" && { printf "  %-26s" "table shape lint..."; if out="$(python3 tools/lint/table_shape_lint.py --self-test 2>&1 && python3 tools/lint/table_shape_lint.py 2>&1)"; then echo ok; else echo FAIL; fail=1; printf '%s\n' "$out" | red_head; fi; }
# gate-slot: facade_bypass 280
# Each public "not supported" claim is a row of tools/lint/neg_claims.tsv naming the file that makes it true.
lint "negative claims lint" && { printf "  %-26s" "negative claims lint..."; if out="$(python3 tools/lint/neg_claims.py --self-test 2>&1 && python3 tools/lint/neg_claims.py 2>&1)"; then echo ok; else echo FAIL; fail=1; printf '%s\n' "$out" | red_head; fi; }
# gate-slot: facade_bypass 290
# Comments per crate may not rise above both their baseline and the 15 % target
# (tools/lint/comment_ratio.py, baseline tools/lint/comment_ratio.tsv).
lint "comment ratio" && { printf "  %-26s" "comment ratio..."; if out="$(python3 tools/lint/comment_ratio.py --self-test 2>&1 && python3 tools/lint/comment_ratio.py 2>&1)"; then echo ok; else echo FAIL; fail=1; printf '%s\n' "$out" | red_head; fi; }
# gate-slot: facade_bypass 295
# The comment remover's canaries on its fixtures (tools/lint/comment_strip.py).
lint "comment strip" && { printf "  %-26s" "comment strip..."; if out="$(python3 tools/lint/comment_strip.py --self-test 2>&1)"; then echo ok; else echo FAIL; fail=1; printf '%s\n' "$out" | red_head; fi; }
# gate-slot: facade_bypass 300
# A test name is at most 5 words and 40 characters; a file may not gain one over the
# limit (tools/lint/test_names.py, baseline tools/lint/areas/*/test_names.tsv). The renaming
# tool's own canaries run here too (tools/dev/rename_tests.py).
lint "test names" && { printf "  %-26s" "test names..."; if out="$(python3 tools/lint/test_names.py --self-test 2>&1 && python3 tools/dev/rename_tests.py --self-test 2>&1 && python3 tools/lint/test_names.py 2>&1)"; then echo ok; else echo FAIL; fail=1; printf '%s\n' "$out" | red_head; fi; }
# gate-slot: facade_bypass 310
# Every mutant still applies exactly once, names a suite and a test that exist, and is run by a gate row or by the
# nightly job (tools/test/mutate.py --check: no build).
lint "mutants apply" && { printf "  %-26s" "mutants apply..."; if out="$(python3 tools/test/mutate.py --self-test 2>&1 && python3 tools/test/mutate.py --check 2>&1)"; then echo ok; else echo FAIL; fail=1; printf '%s\n' "$out" | red_head; fi; }
# gate-slot: facade_bypass 320
lint "tools layout lint" && { printf "  %-26s" "tools layout lint..."; if out="$(python3 tools/lint/tools_layout.py --self-test 2>&1 && python3 tools/lint/tools_layout.py 2>&1)"; then echo ok; else echo FAIL; fail=1; printf '%s\n' "$out" | red_head; fi; }
# gate-slot: facade_bypass 330
# Each lint of this tier has its paths in tools/lint/areas/*/lint_paths.tsv, which `make lint-touched` selects by (tools/lint/lint_select.py).
lint "lint selection" && { printf "  %-26s" "lint selection..."; if out="$(python3 tools/lint/lint_select.py --self-test 2>&1 && python3 tools/lint/lint_select.py --check 2>&1)"; then echo ok; else echo FAIL; fail=1; printf '%s\n' "$out" | grep -v ' ok$' | red_head; fi; }
# gate-slot: facade_bypass 340
lint "area tables, ELF deps" && { printf "  %-26s" "area tables, ELF deps..."; if out="$(python3 tests/host/gate-tools-tests/test_area_tables.py 2>&1 && python3 tools/build/gen_elf_deps.py --check 2>&1)"; then echo ok; else echo FAIL; fail=1; printf '%s\n' "$out" | sed -n '1,10p' | sed 's/^/      /'; fi; }
# gate-slot: facade_bypass 360
# The build queue (tools/dev/buildq: slots, stale-slot reclaim, release on signal) and the fast check's planner.
lint "buildq, compile plan" && { printf "  %-26s" "buildq, compile plan..."; if out="$(bash tools/dev/buildq --self-test 2>&1 && python3 tools/gate/compile_plan.py --self-test 2>&1)"; then echo ok; else echo FAIL; fail=1; printf '%s\n' "$out" | red_head; fi; }
# gate-slot: facade_bypass 440
# The Kconfig option index (tools/build/gen_config_index.py --check: Documentation/config.md's table
# is what the Kconfig tree declares; regenerate with it when a symbol changes) and the absolute-claim scanner (tools/lint/claims_check.sh,
# a review aid: its self-test only, the scan of the tree is by hand).
lint "config index" && { printf "  %-26s" "config index..."; if out="$(python3 tools/build/gen_config_index.py --self-test 2>&1 && python3 tools/dev/config_doc_hint.py --self-test 2>&1 && python3 tools/build/gen_config_index.py --check 2>&1)"; then echo ok; else echo FAIL; fail=1; printf '%s\n' "$out" | red_head; fi; }
# gate-slot: facade_bypass 470
lint "claims scanner" && { printf "  %-26s" "claims scanner..."; if out="$(bash tools/lint/claims_check.sh --self-test 2>&1)"; then echo ok; else echo FAIL; fail=1; printf '%s\n' "$out" | red_head; fi; }
# gate-slot: facade_bypass 520
# Kconfig is the only source of truth (tools/lint/kconfig_lint.py): cargo-feature
# tags against kernel/Cargo.toml, no `select` of a visible symbol.
if lint "kconfig lint"; then
    printf "  %-26s" "kconfig lint..."
    if out="$(python3 tools/lint/kconfig_lint.py --self-test 2>&1 && python3 tests/host/gate-tools-tests/test_kconfig_level.py 2>&1)" \
       && out="$(python3 tools/lint/kconfig_lint.py 2>&1 | grep -v '^REPORT')" \
       && ! printf '%s\n' "$out" | grep -q '^ERROR'; then
        echo ok
    else
        echo FAIL; fail=1
        printf '%s\n' "$out" | red_head
    fi
fi

# gate-slot: unsafe_budget 30
# File size ratchet (tools/lint/file_size_lint.py): a source file may not grow past
# 2000 code lines, nor its ceiling in tools/lint/areas/*/file_size.tsv.
if lint "file size ratchet"; then
    printf "  %-26s" "file size ratchet..."
    if out="$(python3 tools/lint/file_size_lint.py --self-test 2>&1)" \
       && out="$(python3 tools/lint/file_size_lint.py 2>&1)"; then
        echo ok
    else
        echo FAIL; fail=1
        printf '%s\n' "$out" | red_head
    fi
fi

# gate-slot: unsafe_budget 40
# Lint attributes say why (tools/lint/allow_attr_lint.py): no new `allow`, no `expect` without a reason.
if lint "allow attributes"; then
    printf "  %-26s" "allow attributes..."
    if out="$(python3 tools/lint/allow_attr_lint.py --self-test 2>&1)" \
       && out="$(python3 tools/lint/allow_attr_lint.py 2>&1)"; then
        echo ok
    else
        echo FAIL; fail=1
        printf '%s\n' "$out" | red_head
    fi
fi

# gate-slot: unsafe_budget 50
# A crate with no unsafe forbids it (tools/lint/forbid_unsafe_lint.py): no new crate joins forbid_unsafe.tsv.
if lint "forbid unsafe"; then
    printf "  %-26s" "forbid unsafe..."
    if out="$(python3 tools/lint/forbid_unsafe_lint.py --self-test 2>&1)" \
       && out="$(python3 tools/lint/forbid_unsafe_lint.py 2>&1)"; then
        echo ok
    else
        echo FAIL; fail=1
        printf '%s\n' "$out" | red_head
    fi
fi

# gate-slot: unsafe_budget 60
# No new shared cache, interner or scratch static in a parser (tools/lint/parser_shared_state_lint.py):
# every flagged static has a row with its reason in tools/lint/areas/*/parser_shared_state.tsv.
if lint "parser shared state"; then
    printf "  %-26s" "parser shared state..."
    if out="$(python3 tools/lint/parser_shared_state_lint.py --self-test 2>&1)" \
       && out="$(python3 tools/lint/parser_shared_state_lint.py 2>&1)"; then
        echo ok
    else
        echo FAIL; fail=1
        printf '%s\n' "$out" | red_head
    fi
fi

# gate-slot: unsafe_budget 65
# Ring-0 parsers of untrusted input write arithmetic that refuses (tools/lint/overflow_policy_lint.py):
# the unchecked sites of each file only go down against tools/lint/areas/*/overflow_policy.tsv.
if lint "overflow policy"; then
    printf "  %-26s" "overflow policy..."
    if out="$(python3 tools/lint/overflow_policy_lint.py --self-test 2>&1)" \
       && out="$(python3 tools/lint/overflow_policy_lint.py 2>&1)"; then
        echo ok
    else
        echo FAIL; fail=1
        printf '%s\n' "$out" | red_head
    fi
fi

# gate-slot: unsafe_budget 70
# Duplicated code (tools/lint/duplication_lint.py): no cluster of copied code grows or appears
# against tools/lint/areas/*/duplication.tsv, and on a branch no copy lands in its added lines.
if lint "duplication lint"; then
    printf "  %-26s" "duplication lint..."
    if out="$(python3 tools/lint/duplication_lint.py --self-test 2>&1)" \
       && out="$(python3 tools/lint/duplication_lint.py 2>&1)"; then
        echo ok
    else
        echo FAIL; fail=1
        printf '%s\n' "$out" | red_head
    fi
fi

# gate-slot: unsafe_budget 90
# No merge leftovers: a tracked file (vendored third_party/ aside) holds no line
# that starts a conflict marker.
if lint "conflict markers"; then
    printf "  %-26s" "conflict markers..."
    if out="$(git grep -nE '^(<<<<<<<|>>>>>>>) ' -- . ':!third_party' 2>/dev/null)"; then
        echo FAIL; fail=1
        printf '%s\n' "$out" | sed -n 1,6p | sed 's/^/      /'
    else
        echo ok
    fi
fi

# gate-slot: unsafe_budget 110
# The committed OS feature matrix is what the Kconfig tree yields
# (tools/build/gen_feature_matrix.py; regenerate with it when a symbol or a defconfig changes).
if lint "feature matrix"; then
    printf "  %-26s" "feature matrix..."
    if out="$(python3 tools/build/gen_feature_matrix.py --self-test 2>&1 && python3 tools/build/gen_feature_matrix.py --check 2>&1)"; then
        echo ok
    else
        echo FAIL; fail=1
        printf '%s\n' "$out" | red_head
    fi
fi


# gate-slot: unsafe_budget 150
# `make help` must not name a target the Makefile lacks (tools/lint/check_make_help.sh).
if lint "make help targets"; then
    printf "  %-26s" "make help targets..."
    if out="$(bash tools/lint/check_make_help.sh 2>&1)"; then
        echo ok
    else
        echo FAIL; fail=1
        printf '%s\n' "$out" | red_head
    fi
fi

# gate-slot: unsafe_budget 155
# Every topology source must rebuild the signed topology (tools/lint/check_topology_deps.sh).
if lint "topology deps"; then
    printf "  %-26s" "topology deps..."
    if out="$(bash tools/lint/check_topology_deps.sh 2>&1)"; then
        echo ok
    else
        echo FAIL; fail=1
        printf '%s\n' "$out" | red_head
    fi
fi

# gate-slot: unsafe_budget 160
# Supply chain (deny.toml): licences, bans and sources of the registry crates
# the kernel links, offline (metadata from cargo; the advisories are the next row).
if lint "cargo deny"; then
    printf "  %-26s" "cargo deny..."
    mkdir -p "$AZOS_OUT/build"; dmd="$AZOS_OUT/build/deny-metadata.json"
    if out="$(cargo metadata --offline --locked --format-version 1 2>&1 >"$dmd")" \
       && out="$(cargo deny check --metadata-path "$dmd" --disable-fetch licenses bans sources 2>&1)"; then
        echo ok
    else
        echo FAIL; fail=1
        printf '%s\n' "$out" | grep -E '^(error|warning)' | red_head
    fi
fi

# gate-slot: unsafe_budget 170
# Third-party pins: third_party/MANIFEST.json against .gitmodules and the index, VENDOR_PIN well formed,
# every pin with a CVE check of 90 days or less and none below a fixed_in version of
# third_party/known_cves.tsv (tools/lint/third_party_versions.py).
# The vendored kconfiglib is the one every tool reads (tools/build/test_kconfiglib_vendored.py).
if lint "third_party versions"; then
    printf "  %-26s" "third_party versions..."
    if out="$(python3 tools/lint/third_party_versions.py --self-test 2>&1 && python3 tools/lint/third_party_versions.py --quiet 2>&1 && python3 tools/build/test_kconfiglib_vendored.py 2>&1)"; then
        echo ok
    else
        echo FAIL; fail=1
        printf '%s\n' "$out" | sed -n 1,6p | sed 's/^/      /'
    fi
fi

# gate-slot: unsafe_budget 180
# The external inventory of `make fetch` (tools/build/fetch.py): the config -> trees mapping, the pin rewrite on a
# temp copy, and a scan that holds every download and tool the scripts call to an inventory item. Offline.
if lint "fetch inventory"; then
    printf "  %-26s" "fetch inventory..."
    if out="$(python3 tools/build/fetch.py self-test 2>&1)"; then
        echo ok
    else
        echo FAIL; fail=1
        printf '%s\n' "$out" | sed -n 1,8p | sed 's/^/      /'
    fi
fi

# gate-slot: unsafe_budget 200
# Every RUSTSEC ignore in deny.toml still hits a locked crate and keeps its guard (tools/lint/deny_ignore_guards.tsv).
lint "deny ignores" && { printf "  %-26s" "deny ignores..."; if out="$(python3 tools/lint/deny_stale_ignore.py --self-test 2>&1 && python3 tools/lint/deny_stale_ignore.py 2>&1)"; then echo ok; else echo FAIL; fail=1; printf '%s\n' "$out" | red_head; fi; }
# gate-slot: unsafe_budget 205
# Certified-partition boundary (tools/lint/tcb_check.sh): core crates may not depend on scaffolding or profile crates (Cargo.toml inspection only).
lint "tcb crate boundary" && { printf "  %-26s" "tcb crate boundary..."; if out="$(bash tools/lint/tcb_check.sh 2>&1)"; then echo ok; else echo FAIL; fail=1; printf '%s\n' "$out" | red_head; fi; }
# gate-slot: unsafe_budget 210
# Every tracked Cargo.lock matches its manifest and resolves offline (tools/lint/lock_fresh.py).
lint "lock freshness" && { printf "  %-26s" "lock freshness..."; if out="$(python3 tools/lint/lock_fresh.py --self-test 2>&1 && python3 tools/lint/lock_fresh.py 2>&1)"; then echo ok; else echo FAIL; fail=1; printf '%s\n' "$out" | red_head; fi; }

# gate-slot: unsafe_budget 220
# Advisory lints: a failing self-test fails the tier, findings print WARN; a third argument `block` makes them fail it too.
advisory_lint() { # <label> <script> [block]
    printf "  %-26s" "$1..."
    if ! out="$(python3 "$2" --self-test 2>&1)"; then echo FAIL; fail=1; printf '%s\n' "$out" | red_head
    elif out="$(python3 "$2" 2>&1)"; then echo ok
    elif [ "${3:-}" = block ]; then echo FAIL; fail=1; printf '%s\n' "$out" | red_head
    else echo "WARN ($(printf '%s\n' "$out" | grep -c .))"; printf '%s\n' "$out" | red_head; fi
}
# A pub fn, const or static no non-test code names (tools/lint/pub_caller_lint.py; exceptions in tools/lint/pub_caller_allow.tsv).
lint "pub caller lint" && advisory_lint "pub caller lint" tools/lint/pub_caller_lint.py
# A Kconfig range against the defaults, fragments and hand copies of its value (tools/lint/kconfig_range_lint.py).
lint "kconfig range lint" && advisory_lint "kconfig range lint" tools/lint/kconfig_range_lint.py

# gate-slot: facade_bypass 495
# The Linux personality's vDSO, built for each ISA, has the shape of a vDSO (tests/host/linux-vdso-tests/test_elf.py): one read-execute segment, __vdso_getrandom under the ISA's version node, no relocation, no needed library. The self-test plants each defect in a copy and requires it reported.
if lint "linux vdso objects"; then
    printf "  %-26s" "linux vdso objects..."
    vdso_out="$AZOS_OUT/build"
    if out="$(make -s "$vdso_out/linux-vdso-riscv64.so" "$vdso_out/aarch64/linux-vdso-aarch64.so" "$vdso_out/x86_64/linux-vdso-x86_64.so" 2>&1 \
        && python3 tests/host/linux-vdso-tests/test_elf.py --self-test \
            riscv64="$vdso_out/linux-vdso-riscv64.so" aarch64="$vdso_out/aarch64/linux-vdso-aarch64.so" x86_64="$vdso_out/x86_64/linux-vdso-x86_64.so" 2>&1)"; then
        echo ok
    else
        echo FAIL; fail=1
        printf '%s\n' "$out" | red_head
    fi
fi
