// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Runtime gate canaries (Kconfig `CANARY_RUNTIME`).
//! A gate canary breaks one property on purpose so the row that checks it turns red.
//! A cargo-feature canary needs a kernel of its own.
//! A runtime canary is armed for one boot by the kernel command line, `canary=<name>[,<name>]` (`/chosen/bootargs`, QEMU `-append`), so the canary row boots its base row's kernel.
//! A `canary!` site costs a load and a bit test. Never on a hot path.
//! The syscall, IPC, context-switch and fault paths keep cargo-feature canaries, which compile to nothing.
//! Off (`CANARY_RUNTIME=n`, every deployment profile, and under `secure-boot-enforced`): `canary!` is a constant `false`, so the parser, the names and the broken branch of every site compile out.
//! A name used in the source must be listed in [`NAMES`]: `canary!("typo")` fails to compile.

use core::sync::atomic::{AtomicU64, Ordering};

/// Every runtime canary, by its command-line name. The bit of a name is its index. Add a name here, then use it at its site with `canary!`.
pub(crate) const NAMES: &[&str] = &[
    // `ClassSensors` reads a constant, not the zone's sensor (gate rows `thermal: ... class canary`).
    "thermal-class",
    // One bit of a native module's text is flipped before it is hashed, as a host writing after relocation would (gate row `drivers: .az text changed refused`).
    "module-text-tamper",
    // The module text is made executable before its digest is taken, as a one-phase flip would (gate row `drivers: .az text changed refused`).
    "module-text-commit-first",
    // The digest of the module text is not compared (gate row `drivers: .az text changed refused`).
    "module-text-skip",
    // `tach_pulses`: every fan's tachometer reads as spinning, whatever its line did (gate rows `thermal: ... fan canary`).
    "fan-spin",
    "stack-guard-skip",
    "x86-fork-fp-skip",
    // The fork test's parent waits on the low 32 bits of its own handle, as a `movl` load does (gate row `ktest fork wait handle canary (x86)`).
    "x86-clone-wait-handle-cut",
    // EXT4D.ELF starts with no ext4 partition to serve, and its grants are refused (gate row `ext4: no partition, the server is not needed`).
    "ext4-absent-starts",
    // ACPID.ELF starts on a machine with no DSDT, and its grant of the tables is refused (gate row `x86_64: no DSDT, the ACPI service is not needed`).
    "acpi-absent-starts",
    // The ACPI service is told of the first firmware event only; every later one is turned off and nobody hears of it (gate row `x86_64: two firmware events served in turn (q35)`).
    "acpi-event-told-once",
    // HIDDRV.ELF starts on a machine with no USB controller, and its hello is never answered (gate row `x86_64: no USB controller, the HID driver is not needed`).
    "usb-hid-absent-starts",
    // Every USB controller's slice of the HID driver's window is refused, as a controller that cannot reach it would (gate row `x86_64: no HID window, nothing to serve`).
    "usb-hid-window-refused",
    // Not breakage: the check of an unclean stick waits at its first pause for another disk to be plugged and served (gate rows `usb: second disk plugged while a stick is checked`).
    "usb-check-holds",
    // Other disks' notes wait for the end of a stick's check instead of being served between its requests (those rows' canary).
    "usb-check-deaf",
    "dma-ring3-refusal",
    // A writable window on a device that masters the bus is granted to ring 3 whatever the policy (the `ring-3 virtio-rng, refused` rows' canary).
    "dma-ring3-window-anyway",
    // A kernel task suspends the machine once RNGDRV.ELF serves its power interface (the `ring-3 virtio-rng, system suspend` rows).
    "suspend-notice-run",
    // The suspend sequence asks no ring-3 driver (those rows' canary).
    "suspend-notice-skip",
    // `iommu_settle`: a function whose driver gave up stays as the boot placed it; `fail_closed` reads DEVICE_FAIL_CLOSED as off (gate rows `... fail open canary`).
    "iommu-fail-open",
    // `pci_allow`: every function counts as named by a signed allowance (gate row `topology: signed device allowance canary (arm)`).
    "device-allow-any",
    "dma-unmap-frees",
    "chaos-inert",
    "chaos-leak",
    "decision-skip",
    "decision-view-stale",
    "record-stale",
    "record-telemetry-event",
    "refusal-limit-off",
    "x86-low-alias",
    // `pmm_floor`: the boot tables keep to the first BOOT_MAP_GIB GiB of RAM, so `vmm::init` writes a page-table page above them and the boot faults (gate row `ktest above 4 GiB canary (x86)`, x86_64 only).
    "x86-boot-map-narrow",
    "x86-tsc-skew",
    // The last CPU reports no SMAP, so a `require`d SMAP is refused on it (gate row `x86_64: Hardened refuses a CPU without SMAP`, x86_64 only).
    "x86-ap-smap-absent",
    // The last CPU reads back another SMEP than the boot CPU (gate rows `x86_64: required protection offlines an AP` and `x86_64: optional protection keeps an AP`), or cannot lock the page-table pool (`x86_64: an AP without the pool lock is offline`).
    "ap-protection-mismatch-last",
    "ap-ptlock-fail-last",
    // Not breakage: the boot CPU passes for a Gracemont on old microcode (gate row `x86_64: PCID off for the INVLPG erratum`).
    "x86-pcid-erratum",
    // Frame 0 reads as allocatable, so a `require`d L1TF stops the boot (gate row `x86_64: L1TF require refuses a free frame 0`, x86_64 only).
    "l1tf-frame0-free",
    // `pmm_floor`: the boot alias keeps to its first gigabyte of RAM, so `vmm::init` writes a page-table page above it and the boot faults (gate row `ktest above 4 GiB canary (arm)`, aarch64 only).
    "a64-boot-alias-narrow",
    "pan-patch-skip",
    // The pressure of every Domain goes untold (rows `reclaim: pressure canary`).
    "reclaim-pressure-skip",
    "reclaim-restore-no-wait",
    // Stage 0 of a pass purges nothing (`reclaim: purge canary`).
    "reclaim-purge-skip",
    "reclaim-pin-storm",
    "reclaim-pin-swap",
    // A task in a real-time class does not pin its Domain's memory (ktest `reclaim_spares_a_domain_with_a_real_time_task`).
    "reclaim-rt-pin-skip",
    "swap-read-flip",
    "blk-reap-unlocked",
    "unbind-leaves-irq",
    "unbind-ignores-openers",
    "suspend-leaves-disk-up",
    "wake-reason-first",
    "unswitched-block-stays",
    "save-gate-no-redraw",
    // Not breakage: `asym-weak-last-cpu`, `x86-hybrid-synth` and `energy-topology-model` build a machine QEMU cannot; `wake-ipi-virtual-time` marks an `-icount` boot.
    "asym-weak-last-cpu",
    "x86-hybrid-synth",
    "energy-topology-model",
    // `discover_cpus` leaves out the last CPU, as firmware that does not list it (gate rows `smp: a missing CPU is seen`).
    "smp-last-cpu-unlisted",
    "asym-weak-other-bit",
    "asym-cpu-mismatch-last",
    // The last CPU lacks one selected feature, the highest of its word.
    "asym-cpu-feature-last",
    "asym-cpu-refusal-off",
    "rv-last-hart-lacks-ext",
    "asym-capacity-flat",
    "asym-misfit-rt",
    "asym-misfit-pinned",
    "asym-place-small",
    "asym-row-any-class",
    "asym-late-check-rows",
    "asym-hwcap-boot-only",
    // riscv64: the hwcap word is built as if V were not usable yet (ktest `hwcap_hides_what_ring3_cannot_use`).
    "rv-hwcap-v-early",
    "asym-misfit-off",
    "asym-rt-place-flat",
    "asym-admit-skip",
    "asym-n-silent",
    "cap-gen-retire",
    "cap-full-silent",
    // `decide`: every image counts as granted (ktest `exec_without_a_grant_is_refused_with_a_record`).
    "exec-grant-skip",
    "timer-record-16",
    "tick-rate-fixed",
    "tlb-request-preemptible",
    "ttbr0-holders-self",
    "tlb-request-wait-masked",
    "tlb-shootdown-in-irq",
    "pi-boost-stale-bucket",
    // A band task that leaves its CPU stays counted there (ktest `bound_band_follows_pin_and_priority`).
    "bound-band-drift",
    // A task that restarts its stack keeps its frames (ktest `restarted_stack_starts_at_top`).
    "stack-restart-deep",
    // `slot_free` does not look at the remote-wake bit (ktest `slot_free_sees_wake_list`).
    "slot-free-on-wake-list",
    // The socket table is not told which tasks ended (ktest `ended_task_gets_no_socket`).
    "socket-owner-probe-unset",
    // The virtio-net driver rings a doorbell per frame and per RX re-post. Batches and NO_NOTIFY are ignored (QEMU trace `virtio_queue_notify` count == frames; gate rows `network: TX batch canary`).
    "net-kick-per-frame",
    // The end of a TX batch rings no doorbell, so frames wait for the bound or the next pass (gate row `net queue: lane gate canary`: the vsbench TCP bulk lanes move).
    "net-no-end-ring",
    // The Intel NICs' interrupt causes stay masked, so no MSI is raised (gate rows `nic: ... no MSI canary`).
    "nic-msi-off",
    "rt-console-own",
    "rt-console-own-user",
    "net-rx-two-consumers",
    "net-rx-copy",
    "net-event-idx-flags",
    // The boot sends no DISCOVER (gate rows `net: first lease at boot canary (riscv64|aarch64|x86_64)`).
    "dhcp-boot-unasked",
    // A NIC that comes with the machine running is asked no lease for (gate rows `net: lease over USB, card replaced canary (rv|arm)`).
    "dhcp-replug-unasked",
    "ioring-fsync-inline",
    // The file seam's `fsync` answers done and writes nothing (gate row `ntest: power cut canary (arm)`).
    "fsync-answers-first",
    // `sync_all`: no volume is synced, by `Power::sync` or by the orderly power-off (gate rows `sh: power-off keeps a written file` and its canary).
    "power-off-sync-skip",
    "power-off-unmount-skip",
    // Not breakage: the machine powers off as soon as its hardware watchdog is armed (gate rows `wdt: ... stopped by a power-off`).
    "power-off-once-armed",
    // An orderly power-off leaves the hardware watchdog running (their canary).
    "power-off-wdt-armed",
    "behave-smoke",
    // The kernel's L1 switch is off, so the engine must not turn (the canary row of `robot: ring-3 engine chooses`).
    "behave-switch",
    "camera-encode-per-consumer",
    // `camera_capture_once`: the capture task commits a frame of zeros, so a reader does not get what the camera produced (gate row `frame reaches ring 3` and its canary).
    "frame-blank",
    // `SensorServer::describe` leaves out a record's first value, so captest counts too few bytes (gate row `aarch64 frame canary`).
    "sensor-describe-short",
    // `Caller::allows` never reads the right of the endpoint, so a read-only one drives what the kernel hosts (gate row `aarch64 frame canary`).
    "host-right-unread",
    // The lease hook of a revoked file capability returns at once, so a shared file mapping outlives it (gate rows `file mapping: revoke ends it` and their canaries).
    "file-lease-revoke-skip",
    // The unmap of a revoked share of memory does nothing, so another process goes on reading it (gate rows `... lent memory revoke canary`).
    "shm-revoke-skip",
    // A revoke that takes a write mapping tells nobody and waits for nobody (ipctest phase W, gate rows `... write revoke notice canary`).
    "write-notice-skip",
    "ioring-rt-inline",
    // The end of a child tells no io_ring, so a parked wait for it stays (gate rows `stress: ... ring canary`).
    "ring-child-end-silent",
    "lockdep-abba",
    "lockdep-spin-blk",
    "ipc-handover-abort-no-wake",
    "futex-look-faults",
    "lockdep-scope-irq",
    "lockdep-scope-preempt",
    "lockdep-irq-inversion",
    "lockdep-hold",
    "lockdep-rt-pi",
    "irqsave-out-of-order",
    // A task yields inside a user-access window (ktest `lockdep_no_switch_in_a_user_window`).
    "uaccess-window-switch",
    "preempt-isr-leak",
    "spin-ext-claim",
    "entropy-cpu-skip",
    // Not breakage: the CPU source first answers while the boot waits for a seed (gate rows `sysimage: late seed ...`).
    "entropy-cpu-late",
    // The x86_64 probe passes over the `TPM2` table, as if nothing named a TPM (gate row `x86_64: unusable TPM2 table canary`).
    "tpm-acpi-name-skip",
    // The device tree probe passes over a `tcg,tpm-tis-mmio` node, so the TPM is not found (gate rows `... TPM over TIS MMIO canary`).
    "tpm-tis-mmio-skip",
    // `tpm::credit`: a TPM on a board bus is credited as if TPM_BUS_TRUSTED were set (gate rows `... TPM on a bus not credited canary`).
    "tpm-credit-any-bus",
    // After the root is read, a plain NV_Write of the root index crosses the bus (gate row `... TPM bus tap canary`).
    "tpm-root-plain-write",
    // Not breakage: the first answer to the SSH key's count is lost on the bus, every answer with `tpm-count-lost`
    // (gate rows `sshd: a TPM that fails once ...`, `sshd: a TPM that never answers ...`).
    "tpm-count-lost-once",
    "tpm-count-lost",
    "spin-patch-skip",
    "hyp-fake-spin-table",
    "hyp-fake-no-conduit",
    "hyp-fake-confidential",
    "hyp-fake-accept",
    // No halt is taken (the rows' canary).
    "hyp-halt-skip",
    "hyp-fake-ro-refused",
    "hyp-fake-allow-degraded",
    // `power_off`: the run's verdict is dropped, so a failed run powers off with a clean run's QEMU exit status (riscv64 0, aarch64 0, x86_64 1). The gate rows must fail on the status (rows `ktest exit status canary (rv|arm|x86)`).
    "ktest-exit-pass",
    "irq-storm",
    // `irq_thread::start`: the thread is never created and nothing says so (row `ktest irq-thread canary`).
    "irq-thread-skip",
    "hung-action-skip",
    // `endpoint_call`: the ring-3 INA219 host answers a voltage one mV off (rows `... INA219 wrong-value canary`).
    "ina219-wrong-value",
    "powermon-mint",
    "powermon-unbounded",
    "call-no-lend",
    // `ring3_idle_wakes_per_s`: the smoke calls the ring-3 INA219 host through its quiet window (rows `... INA219 idle wake-up canary`).
    "ina219-idle-busy",
    // On task exit, the named endpoints of a component-manager child it restarts are freed, not held (rows `userspace: a crashed ring-3 driver is restarted ... hold canary`).
    "manager-hold-skip",
    "hung-task-blind",
    "hung-cpu-blind",
    "rcu-idle-qs-skip",
    "rcu-free-no-grace",
    "rcu-nocbs-off",
    "lockdep-rcu-sleep",
    "rcu-stop-holds-gp",
    "rcu-back-unseen",
    "hotplug-wake-list-skip",
    "hotplug-stale-wake-stays",
    "hotplug-timers-stay",
    // The counter floor of CONFIG.SIG reads as 0, so an older signed file is loaded (gate rows `config: replay, floor skipped (canary)`).
    "cfg-floor-skip",
    // `watchdog::feed_from_timer_tick`: hart 1, back online, takes its ticks and looks at nothing (rows `ktest hotplug second stop watcher canary`).
    "stop-peer-blind",
    // The stall bounds of the image are taken back (row `rc: silence, stalled wheels, landing bound canary (arm)`).
    "stall-bounds-unset",
    // Not a canary: the `sup-smoke` task spends the component manager's restarts instead of its driver's.
    "sup-manager-spent",
    // Not a canary: the component manager is swapped and its successor stopped inside the flip (row `drivers: swap successor dies in the flip`).
    "swap-flip-kill",
    // With `swap-flip-kill`: the lost flip stops only the successor, and the old server lives on (rows `drivers: swap flip, old server kept canary`).
    "swap-flip-old-kept",
    "irq-move-skip",
    "panic-stop-skip",
    "panic-quiesce-skip",
    // `panic::halt_begin` leaves no RAM record (rows `fatal: no RAM record, record canary`).
    "halt-record-skip",
    // Not a canary: a mode of the `panic-splice-smoke` kernel, read before paging. The culprit takes a kernel page fault instead of panicking, so `[FATAL]` (`panic::halt_begin`) is judged. With `panic-quiesce-skip` that report must splice.
    "panic-splice-fatal",
    // Not a canary either: the handler panics once more inside its report (`panic_splice_smoke::panic_in_report`), so `panic::nested` is the path judged.
    "panic-nested",
    // `panic`: a panic inside the handler runs the whole report again, instead of `nested`'s one line (rows `panic: ... second report canary` must see a second banner).
    "panic-nested-report",
    // Not canaries: the culprit panics holding the UART lock (`panic_splice_smoke::panic_in_hold`), on the boot CPU before the lock is shared, or in a task after.
    "panic-in-boot-hold",
    "panic-in-hold",
    "ipc-no-peer-died",
    "ipc-force-slow",
    "ipc-typed-fast-skip-canary",
    "ipc-resume-off",
    "ipc-resume-stale",
    "ipc-direct-resv",
    "resv-out-of-balance",
    "rt-ended-owes-nothing",
    "rt-lend-off",
    "rt-lend-unpaid",
    "rt-lend-caller-queues",
    "fair-wake-preempt",
    "runnable-lost-leave",
    "psi-lost-unready",
    "slice-timer-off",
    "doorbell-every-wake",
    "idle-word-ignored",
    "wake-place-by-residents",
    "qos-hint-weighs",
    "domain-share-flat",
    "domain-cap-off",
    "domain-cap-bills-reservation",
    "domain-cap-holds-owner",
    "eas-place-ignores-model",
    "async-lend-unbounded",
    "async-lend-above-ceiling",
    "async-lend-into-rt-band",
    "sched-class-invert",
    "futex-requeue-wake-all",
    "asid-rollover-noflush",
    "asid-partner-absent",
    "tlb-space-mask-drop",
    "asid-per-thread",
    // An address space's first entry keeps the ASID of a generation gone by (gate row `stress: aarch64 handed-root-canary`).
    "entry-root-as-handed",
    "as-stale-root",
    "arena-zero-early",
    // Every image's zeroed pages are taken at launch (rows `memory: programs at rest canary`, ktest `untouched_buffer_takes_few_frames`).
    "image-zeros-eager",
    // A locked image's zeroed pages wait for their first touch (ktest `locked_image_is_taken_whole`).
    "image-zeros-lazy",
    // The pages an image was promised are not charged to its row (ktest `untouched_buffer_is_charged`).
    "image-zeros-uncharged",
    // Every stack is taken whole at launch (ktest `fair_stack_waits_for_touches`).
    "stack-whole",
    // Not a canary: a kernel task prints the frames the images of PKGD.ELF and COMPSRV.ELF hold at rest, and what
    // three services hold after 1,000 requests (rows `memory: programs at rest`).
    "image-rest-run",
    // A service is charged a page for each of those requests and never gives it back (rows `memory: a page kept per request canary`).
    "image-keeps-page",
    "ipc-no-senders-wipe",
    "port-no-vanish",
    "port-calls-none",
    "ipc-reply-twice",
    "ipc-desc-as-regs",
    "ipc-chain-canary",
    "ipc-late-canary",
    "ipc-hosted-chain-canary",
    "ipc-reg-reply-canary",
    // `hand_out`: a refusal's receipt is the record's id, a count over every Domain (gate row `receipts: a refused task's own receipt canary`, abitest `check_own_receipt`).
    "receipt-global-id",
    "ipc-cancel-notice-canary",
    "ipc-budget-canary",
    "kcall-contain-skip",
    "call-timeout-strands-caps",
    "ipc-v1-takes-v2",
    "pi-depth-1",
    "kmutex-io-held",
    "kmutex-steal-any",
    "kmutex-late-wake",
    "kmutex-park-aba",
    "exit-keeps-graph",
    "owner-died-silent",
    "held-keeps-dead",
    "claim-held-keeps-dead",
    "geofence-stale-read",
    "claim-no-exclude",
    "claim-release-silent",
    "claim-mutex-held",
    "futex-pi-no-edge",
    "futex-pi-exit-silent",
    "futex-requeue-pi-plain",
    "futex-requeue-pi-no-proxy",
    "futex-requeue-pi-tid-name",
    "console-drop",
    "rt-probe-skip",
    "sched-dl-in-level",
    "schedctl-no-warrant",
    "sig-exit-drop",
    "reserve-running-elsewhere",
    "sig-stale-slot",
    // What a stopped look-up of a ring's owner reads is taken without asking whose slot it was (ktest `ring_write_dies_with_owner`).
    "ring-read-unconfirmed",
    // What one thread of a process reads marks no other (ktest `read_marks_sibling_sends`).
    "label-read-one-thread",
    // The supervisor task ends and is not taken for the supervisor (ktest `supervisor_panic_restarts_driver`).
    "supervisor-end-unseen",
    "sigsuspend-shared",
    "pi-ring3-unclamped",
    "wake-no-ipi",
    "wake-ipi-virtual-time",
    "kbench-same-cpu",
    "pi-dl-top-level",
    // `canary_private_l1`: a root built after the boot gets a private copy of the first kernel-only slot's L1 instead of a link (ktest `kernel_half_shared_by_every_root`, riscv64 only).
    "kernel-l1-copy",
    "ipc-call-no-edge",
    "lockdep-early-abba",
    "lockdep-raw-shoot",
    "log-latch-defer",
    "log-queue-full-drops",
    "claim-no-donate",
    "wx-skip",
    "nx-skip",
    "data-alias-keep",
    "secondary-boot-root",
    // `mm_readback_failed`: a failed page-table read-back does not stop the boot (gate row `mm: failed read-back halts`; the ktest canary rows set it so their tests can read the broken mapping).
    "mm-fail-continue",
    "ro-seal-skip",
    // A frame with a hardware error goes and no port that watches its object is told (ktest `ras_report_retires_and_tells`, in the ktest canary rows).
    "ras-holder-untold",
    // `fp::start_image`: an image marked for landing pads runs unchecked (abitest `cfi:` on a CPU with CET, x86_64 only).
    "x86-user-ibt-off",
    // `ext::mca::check`: a task goes on with the bad data it was about to use (ktest `mca_consumed_error_ends_its_task`, x86_64 only).
    "mca-consumed-ignored",
    // `ext::mca::started`: every check starts on the same stack, and nobody sees two on it (ktest `mca_nested_check_spares_the_first`, x86_64 only).
    "mca-stack-not-switched",
    "pt-lock-skip",
    "bti-guard-skip",
    "s1pie-skip",
    "s1pie-gcs-rw",
    "pan-read-kernel-page",
    "pt-soft-leak",
    // The boot leaves no record of a trust policy weaker than its level (gate rows `ktest weaker than its level canary`).
    "weaker-record-skip",
    // The kernel heap's tag checks stay suspended after a trap, or stay on in a user-copy window (ktest `a64_mte_checks_on_and_off_in_user_windows`).
    "mte-entry-tco-kept",
    "mte-user-window-checked",
    // The device tree is read as naming the other GIC version (gate rows `aarch64: GIC named wrong canary`).
    "gic-named-wrong",
    "cpu-gap-record-skip",
    // Zicfiss and Zicfilp, which the kernel never turns on, are named as lacking at Hardened (gate row `ktest unused protection lacking canary (rv)`).
    "unused-protection-lacking",
    // The boot does not name them as never used (gate row `ktest unused protection untold canary (rv)`).
    "unused-protection-untold",
    "x86-isolate-leak",
    "x86-isolate-pcid",
    "x86-nmi-spoils-rbx",
    "zicboz-skip",
    "svadu-token-trust",
    // Only the boot hart takes misaligned accesses of ring 3 from the firmware (gate row `ktest misaligned kill canary (rv)`).
    "misaligned-boot-only",
    "rv-level-ignore",
    "copyout-raw-kernel-ctx",
    "commander-exit-late",
    "fdt-reserve-skip",
    // `dt_ram`: the boot neither reserves nor unmaps what the tree keeps (ktest `mm_fdt_ram_map`).
    "fdt-ram-map-skip",
    "x86-tlb-join-skip",
    "storm-record-locked",
    // `sync_all`: an orderly power-off leaves the logger's ring as it is (gate row `power-off: the log ring is drained`, canary).
    "orderly-drain-skip",
    // `atomic_caller`: a caller that may not block flushes itself (with `storm-record-locked`: gate row `boot: x86_64 desktop reaches the shell, canary`).
    "log-atomic-flush",
    "usb-refresh-tail-guard",
    "kheap-leak-kept",
    // `kasan_reports_*`: a kernel without the sanitizer runs the bad reads and fails the tests instead of skipping them (gate row `ktest kasan off canary (arm)`).
    "kasan-expected",
    "mmio-writeback",
    "clock-scale-skip",
    // A refused SYSIMG.ELF leaves no decision record (gate row `sysimage: unrecorded refusal canary`).
    "sysimage-unrecorded",
    // Each system image has the same place at every boot (gate rows `sysimage: fixed place canary`).
    "sysimage-place-fixed",
    // The pages an image calls its clients through stay writable (gate row `sysimage: writable calls canary`).
    "sysimage-calls-writable",
    // `create_contain_task`: the degrade edge hook is not registered, the worker is never woken (gate rows `ktest contain canary (rv|arm)`).
    "contain-hook-unset",
    // `mm_refused_free_halts`: a refused frame free must halt the kernel (gate rows `ktest hardened bad free halts` and `ktest hardened bad free canary, posture off`).
    "pmm-expect-halt",
    "tcp-table-alloc-fail",
    "compmgr-wake-sample",
    // The boot hart skips the satp mode probe and answers Sv39 (gate row `satp: mode probe canary (rv)`).
    "satp-mode-fixed",
    // riscv64 `imsic_files`: every hart's file at base + hart id * stride, the groups ignored (gate row `ktest IMSIC flat stride canary (rv)`).
    "imsic-flat-stride",
    // riscv64: the IMSIC takes no IPI, the firmware does (gate row `ktest IPI by firmware canary (rv)`).
    "ipi-firmware-forced",
    // riscv64 `keep_user_state`: the caller's F/D and V registers do not come back (gate row `ktest suspend registers canary (rv)`).
    "suspend-fp-dropped",
    // The store does not keep a native module's rollback floor, as a full or unwritable BOOTMETA (gate rows `aarch64: .az strict floor stops the module` and `aarch64: .az lenient floor runs on`).
    "az-floor-unkept",
    // What a program writes to the console is taken and not shown, the terminal server's prompt and echo apart (gate rows `sh: ... answers lost canary`).
    "console-answer-lost",
    // No breakage: contains the machine once it is up (gate rows `usb-hid: contained machine asks a late keyboard ...`).
    "usb-contained-run",
    // The USB core is not told that the machine is contained (gate row `usb-hid: contained machine asks a late keyboard canary (riscv64)`).
    "usb-contained-unsaid",
    // The kernel's last resort never ends a Domain of the pressure list (gate row `reclaim: aarch64 last resort canary`).
    "last-resort-skip",
    // `start_net_poll`: no net-poll task without a NIC, so a connection to the node's own address has no timers (gate rows `net: poller without a NIC canary`).
    "netpoll-needs-nic",
    "safe-plan-canary",
];
const _: () = assert!(NAMES.len() <= azos_limits::CANARY_RUNTIME_MAX as usize);

/// Armed-set words: Kconfig `CANARY_RUNTIME_MAX` bits, rounded up.
const WORDS: usize = (azos_limits::CANARY_RUNTIME_MAX as usize).div_ceil(64);

/// The one task `rt-console-own` applies to (ktest `console_rt_lines_only_append` stores its tid). `0`: none.
/// Only that task, so every other RT line keeps the fixed path and the canary fails one test, not the run.
pub(crate) static RT_CONSOLE_TID: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// The one task `console-drop` applies to (ktest `console_task_line_waits_never_drops` stores its tid). `0`: none.
pub(crate) static CONSOLE_DROP_TID: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// Built in, and not refused by a signed image or a release build (Kconfig already makes CANARY_RUNTIME depend on BUILD_TYPE_DEV).
pub(crate) const ON: bool = azos_limits::CANARY_RUNTIME
    && azos_limits::BUILD_TYPE_DEV
    && !cfg!(feature = "secure-boot-enforced");

/// One bit per [`NAMES`] index (bit `i % 64` of word `i / 64`). Written once on the boot hart before any other hart or task runs.
static ARMED: [AtomicU64; WORDS] = [const { AtomicU64::new(0) }; WORDS];

const fn str_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// Bit of `name`. A name not in [`NAMES`] fails const evaluation.
pub(crate) const fn index(name: &str) -> usize {
    let mut i = 0;
    while i < NAMES.len() {
        if str_eq(NAMES[i], name) {
            return i;
        }
        i += 1;
    }
    panic!("canary!: name not listed in kernel/src/canary_rt.rs NAMES");
}

/// Is the canary in word `word`, bit `mask` armed? `canary!` passes both as constants, so a site is one load and one bit test.
#[inline(always)]
pub(crate) fn armed(word: usize, mask: u64) -> bool {
    ON && ARMED[word].load(Ordering::Relaxed) & mask != 0
}

/// `canary!("name")`: is runtime canary `name` armed on this boot? A constant `false` when `CANARY_RUNTIME` is off. Not for a hot path.
macro_rules! canary {
    ($name:literal) => {{
        const BIT: usize = $crate::canary_rt::index($name);
        const WORD: usize = BIT / 64;
        const MASK: u64 = 1 << (BIT % 64);
        $crate::canary_rt::armed(WORD, MASK)
    }};
}

/// `aspace::destroy` with runtime canary `as-stale-root` on for this one call only, when the command line arms it.
#[cfg(feature = "ktest")]
pub(crate) fn destroy_stale_root(space: azos_mm::aspace::SpaceRef) -> azos_percpu::CpuMask {
    let stale = &azos_mm::aspace::CANARY_STALE_ROOT;
    stale.store(canary!("as-stale-root"), Ordering::Relaxed);
    let live = azos_mm::aspace::destroy(space);
    stale.store(false, Ordering::Relaxed);
    live
}

/// Arm the names on the command line. Once from `early_main`, on the boot hart, before paging.
/// `read` is `ArchEntry::kernel_cmdline` (device tree on riscv64/aarch64, PVH on x86_64).
pub(crate) fn arm_from_cmdline(read: impl FnOnce(&mut [u8]) -> Option<usize>) {
    if ON {
        arm(read);
        #[cfg(all(feature = "az-modules", feature = "canary-runtime"))]
        azos_syscall::module_ops::arm_text_canaries(
            canary!("module-text-tamper"),
            canary!("module-text-skip"),
            canary!("module-text-commit-first"),
        );
    }
}

#[inline(never)]
fn arm(read: impl FnOnce(&mut [u8]) -> Option<usize>) {
    let mut line = [0u8; azos_limits::KERNEL_CMDLINE_MAX as usize];
    let Some(n) = read(&mut line) else {
        return;
    };
    let n = n.min(line.len());
    let Some(list) = line[..n].split(|&b| b == b' ').find_map(|w| w.strip_prefix(b"canary=")) else {
        return;
    };
    let mut bits = [0u64; WORDS];
    for name in list.split(|&b| b == b',').filter(|w| !w.is_empty()) {
        match NAMES.iter().position(|k| k.as_bytes() == name) {
            Some(i) => bits[i / 64] |= 1 << (i % 64),
            None => azos_records::kwarn!(
                "[CANARY] canary={} ignored: not a runtime canary",
                core::str::from_utf8(name).unwrap_or("?")
            ),
        }
    }
    for (w, b) in ARMED.iter().zip(bits) {
        w.store(b, Ordering::Relaxed);
    }
    for (i, k) in NAMES.iter().enumerate() {
        if bits[i / 64] & (1 << (i % 64)) != 0 {
            azos_records::kwarn!("[CANARY] armed: {} (this boot breaks its property on purpose)", k);
        }
    }
}
