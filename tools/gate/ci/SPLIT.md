# ci_check.sh split

`tools/gate/ci_check.sh` is generated (`tools/gate/gen_driver.py`) from `tools/gate/ci/ci_check.sh.in`, the
rows of `tools/gate/rows/<area>.sh` and the helper functions of the pieces sourced from `tools/gate/ci/`.
The template keeps the row sequence (the top-level code, in order) and becomes a thin driver: each helper
definition (a column-0 `name() {` with the comment block directly above it) is a line `#@fn NAME` in the
template and lives in one piece. `gen_driver.py` puts every definition back at its `#@fn` line, so the
generated driver is the same text as the hand-written script was, and the rows run in the same order.
`tools/gate/ci_split.py` does the move; nothing here is cut by hand.

## Rules of the move

- Only column-0 `name() {` definitions move. Indented definitions and every other top-level line stay in
  the driver, in their original order.
- A chunk is the comment lines directly above the definition (no blank line) plus the definition up to its
  closing `}`; `bash -n` must accept it alone.
- A helper that the rows of one area use, and nothing else does (no other area, no driver code, no helper
  of another piece), lives in `area/<area>.sh`, owned by that area in MAINTAINERS.d/. Every other helper is
  gate machinery and lives in one of the gate's own pieces, cut by role. `ci_split.py --check` refuses an
  area piece with a definition another area, the driver or a gate helper also uses.
- A function name defined twice is refused: a later definition changes what the rows between the two run,
  so the second is renamed first.
- `stay` names remain in the driver because they are bound to code around them (`printf` wraps the builtin
  from its definition on; `ci_snap_cleanup` is the trap installed before the snapshot is made).
- A function matching no earlier rule falls to the last rule, `area/gate-rows.sh`.
- `ci/disk.sh`, `ci/entropy.sh` and `ci/iommu.sh` are older pieces, sourced by the driver at their first use.
- On a tree whose template still holds the definitions, `ci_split.py --check` prints one `stays in the driver
  template` line per definition and exits 1: the data move (`--write`) is what clears it.

## Gate pieces

- `area/gate-core.sh`: building (kbuild, configs), disks, the parallel scheduler (`par*`), QEMU runs and
  kernel-log checks.
- `area/gate-ledger.sh`: the verdict counters, the ledger and a row's build log (`ok`, `bad`, `skip_row`, `ci_ledger`, `logged`).
- `area/gate-rows.sh`: row selection and running (`ci_row*`, `ci_wants*`, `host_job`, `test_host*`) and the
  judges more than one area's rows share.
- `area/gate-bench.sh`: the gate's own timing (`ci_phase*`, `ci_time_row`, `ci_slowest`, `ci_kcache_report`).
- `area/gate-console.sh`: the console-judge hooks (`ci_console_*`).

## Layout

The first rule that matches a function name decides its piece. The splitter reads this block; it is the
only copy of the layout.

```layout
area/actuation-domains.sh ^(subdir_host_cfg)$
area/arch-aarch64.sh ^(entropy_firmware_dtb|entropy_boot_verdict|hyp_halt_row|pkgup_volume)$
area/block.sh ^(blk_stall_qemu)$
area/build-gate.sh ^(farm_board_row)$
area/buses-sensors.sh ^(tpm_swtpm_up|tpm_swtpm_down|tpm_bus_verdict)$
area/caps-syscall.sh ^(pid_max_dt_cfg|domain_host_cfg|lent_revoke_verdict)$
area/crypto-ota.sh ^(at_opt_level)$
area/ipc.sh ^(rng3_config|rng3_verdict|rtc3_config|rtc3_verdict|drvaz_resign|drvaz_boot)$
area/net-stack.sh ^(tcp_ring_mark|panic_splice_judge|panic_splice_verdict|fatal_splice_judge|nested_judge|splice_judge_for)$
area/ota-pkg.sh ^(otabun_volume)$
area/pci-virtio.sh ^(iommu_net_verdict)$
area/records.sh ^(receipt_host_cfg)$
area/topology.sh ^(otae2e_send|lazy_host_cfg)$
area/usb.sh ^(usb_limits_cfg)$
area/userspace.sh ^(a64_hello_tid|a64_hello_reaped|aarch64_captest_row|sensor_ts_captest_row|captest_log_row|captest_log_rows|aarch64_ring3_irq_row)$
stay                     ^(ci_snap_cleanup|printf)$
area/gate-console.sh     ^ci_console_.*$
area/gate-bench.sh       ^(ci_time_row|ci_phase.*|ci_slowest|ci_kcache_report)$
area/gate-ledger.sh      ^(ci_ledger|ci_triage_report|ok|bad|skip_row|ci_fail_note|logged)$
area/gate-rows.sh        ^(par_row|ci_row.*|ci_wants.*|ci_isa_wanted|ci_key_isa|ci_skip_rows|ci_tier_skips|ci_table_dropped|fast_.*|companion_peer_required|host_job|host_cargo|test_host.*|host_canary_row)$
area/gate-core.sh        ^(qgrep|refuse_icloud_duplicates|gate_disk_free_gb|kconf_val|kbuild|build|board_isa|build_board|(fleet|embedded|board)_config.*|(gate|linkrel)_config|ci_robot_feats|ci_lx_feats|gate_defc|x86_cell|gate_hardened_defconfig|cap_mask_cfg|ipc_group_cfg|ci_kb_.*|ci_kflush|ci_kernel_gone|a64_kbuild.*|a64_first_diagnostic|par|par_.*|ci_clone|free_tcp_port|ci_marker|ci_kernel_check.*|a64_kernel_check|x86_kernel_check|qemu_run|kq|isa_guard)$
area/gate-rows.sh        .
```

## Steps

1. Land the generator on `main` before the data branch so a scratch check using `main`'s tools can expand
   the new template. `ci_split.py --plan` and `--verify` check the move in memory.
2. `ci_split.py --write` is the move; `gen_driver.py --check` then proves the generated driver is the
   text it was. Update the paths of moved markers in `tools/lint/gate_literals_lint.baseline` and run
   `tools/lint/gate_literals_lint.py` to verify them.
3. After the move a helper is added or edited in its piece, never in the template; `ci_split.py --check`
   holds the layout.
