# Attack classes

This catalogue lists the known classes of attack on an operating system and,
for each, the mechanism in this tree that answers it, the test that holds it,
and what it costs on a hot path. It is a map into the documents that describe
the mechanisms; it states no guarantee of its own.

Related documents: [security.md](security.md) (isolation, signatures,
mitigations, entropy, the sealed log), [capabilities.md](capabilities.md)
(handles, warrants, revocation), [effects.md](effects.md) (the authority over
physical effects), [memory.md](memory.md), [network.md](network.md),
[virtualization.md](virtualization.md), [linux.md](linux.md),
[update.md](update.md).

Sources of the class list: the CWE and CAPEC catalogues, the classes of the
Linux kernel's CVE history, the threat models published for seL4, QNX and
Fuchsia, and the hardware side-channel literature.

## How to read a row

**Control.** The structural answer comes first: a property the design has by
construction (a type, a table, a placement, an absent mechanism). Checks,
mitigations and records follow.

**Test or canary.** Each entry names where the gate holds the control:

| Form | Meaning |
|------|---------|
| `gate: <row>` | A row of the full gate (`tools/gate/ci_check.sh`); a row whose name ends in `canary` turns the check off on purpose and must fail |
| `lint: <row>` | A row of the gate's lint tier (`tools/gate/gate_tier.sh`) |
| `host: <suite>::<test>` | A test function of a host suite under `tests/host`; the gate runs every suite |
| `ktest: <test>` | An in-kernel test, run by the gate's `ktest` boots |
| `kani: <harness>` | A Kani harness, run by the row `formal: Kani harnesses` |
| `fuzz: <target>` | A fuzz target under `tests/fuzz`, replayed and run by the gate's `fuzz:` rows (`tools/gate/fuzz.sh`) |

**Hot-path cost.** `zero` when the control adds no instruction to a hot path
(it is a property of the design, or it runs at boot, at admission or on a
refusal only); a measured or stated figure with its source when there is one;
`Kconfig per profile` when the control is a `make config` choice whose default
follows the security posture or the preset, so each profile pays for what it
turns on.

**Status.**

| Status | Meaning |
|--------|---------|
| controlled | The control is in the tree, has a user, and the named test runs in the gate |
| partial | A control is in the tree and tested; the class is not covered on every ISA, board or profile |
| planned | The class is on the plan |

## 1. Memory safety

| ID | Class | Control | Test or canary | Hot-path cost | Status |
|----|-------|---------|----------------|---------------|--------|
| AC-1.1 | Use-after-free of kernel objects (CWE-416) | The kernel is Rust; `unsafe` is counted per crate and may not grow without a baseline change. The security-sensitive kernel objects (task, capability table, endpoint, memory-object header) are fixed static tables, so a freed slot returns only as the same type, and every reference to one carries the slot's generation (INV-1, INV-18 in `formal/INVARIANTS.md`). The heap's free lists are obfuscated and checked on every pop and free (`SLAB_HARDENED`). | `ktest: kasan_reports_a_read_through_a_freed_pointer`, `ktest: kheap_guard_reports_a_use_after_free`, `lint: unsafe budget`, `gate: ktest slab canary (rv)` | `SLAB_HARDENED`: one xor, one range test and one remainder per slab pop and free (stated in its help); generations: zero | controlled |
| AC-1.2 | Freed page-table frame reused as data or by another address space | The kernel half's tables come from one pool and are never freed. A page-table frame of a process is tagged with its type zone at allocation and, once freed, returns only as a page-table frame (`PMM_TYPE_ZONES`, `crates/core/mm/src/zone.rs`). A process's tables are torn down only when no CPU still translates through its root. The pool's pages are write-protected outside a writer's window where the CPU has a protection key (`PT_PROTECTION`). | `ktest: mm_zone_no_cross_type_reuse`, `gate: ktest zone canary (rv)`, `ktest: mm_pt_pool_refuses_a_store_outside_a_window` | `PMM_TYPE_ZONES`: one load and compare per frame free, 80 B of data (measured, riscv64); `PT_PROTECTION`: Kconfig per profile | partial |
| AC-1.3 | Freed second-stage table reused (hypervisor) | Each VM owns its second-stage tables, built over frames the kernel lends and released with the VM. | `host: hv-tests::a_page_already_is_a_page_and_an_unmapped_address_is_refused`, `host: hv-tests::every_frame_of_the_object_is_mapped_where_the_guest_expects_it` | zero | partial |
| AC-1.4 | Out-of-bounds read or write (CWE-125, CWE-787) | Rust bounds checks. Parsers of untrusted input check every size against what is left before reading (ELF bounds in `crates/core/image/src/elf_bounds.rs`, the TPM wire, descriptors, topology). Each parser in the kernel's path has a fuzz target whose crash inputs are kept as regressions. | `fuzz: elf_load`, `fuzz: dtb_parse`, `fuzz: usb_desc`, `fuzz: sys_invoke`, `ktest: kasan_reports_a_read_past_the_end_of_a_block`, `ktest: kheap_guard_reports_a_buffer_overflow` | zero beyond the language's bounds checks | controlled |
| AC-1.5 | Double free (CWE-415) | The frame allocator refuses a second free of a frame and changes nothing; a zoned frame cannot be freed twice; the slab and buddy lists unlink safely and panic on a corrupt link. | `host: mm-tests::a_double_free_is_refused_and_changes_nothing`, `host: mm-tests::a_zoned_frame_cannot_be_freed_twice` | as AC-1.1 | controlled |
| AC-1.6 | Uninitialised memory (CWE-908) | Every frame handed out is zeroed, so a page reaches ring 3 or a memory object only with zeros or its owner's data. Rust rejects reads of uninitialised locals. The ring-3 allocator poisons freed chunks on every security posture but `general`. | `host: mm-tests::a_reallocated_page_is_zeroed_not_the_old_content` | one zero fill per frame allocated, off the syscall path | partial |
| AC-1.7 | Type confusion (CWE-843) | A capability resolves only against the kind it was granted for (INV-3), through `Cap<T>`, a compile-time-typed wrapper. Kernel-hosted interfaces are typed by the IDL. Freed frames keep their type zone (AC-1.2). | `kani: cap_forge_impossible_empty_slot`, `ktest: mm_zone_no_cross_type_reuse` | zero (the kind is part of the generation compare) | controlled |
| AC-1.8 | Integer overflow (CWE-190) | Every build, release included, compiles with overflow checks, so an overflow stops the kernel instead of wrapping into a wrong size; parsers use checked arithmetic and refuse a size that does not fit. | `host: sched-wake-tests::a_huge_request_does_not_wrap`, `host: linux-abi-tests::a_huge_size_does_not_overflow_stat`, `fuzz: tcp_segment` | one branch per checked arithmetic operation, in every build profile | partial |

## 2. Concurrency

| ID | Class | Control | Test or canary | Hot-path cost | Status |
|----|-------|---------|----------------|---------------|--------|
| AC-2.1 | Data race (CWE-362) | Rust's `Send`/`Sync` rules on all kernel code. A copy between the kernel and user memory runs inside a per-CPU section that keeps its frame from being freed or reissued until the last byte (`crates/core/mm/src/uaccess.rs`). | `host: syscall-tests::copy_from_user_keeps_its_frame_until_the_copy_ends`, `gate: uaccess: munmap under a copy canary` | a sequence-word store and a fence per page copied | partial |
| AC-2.2 | Time-of-check to time-of-use on executables (CWE-367) | The exec path hashes the bytes it read into its own buffer and loads that same buffer, so the digest checked is the image run; a streamed image whose bytes change is refused. | `gate: seccomp: replaced image is refused`, `gate: linux: streamed image changed, refused (rv)` | zero (exec only) | controlled |
| AC-2.3 | Double fetch from user or shared memory | The kernel never dereferences a user address: it resolves the page and copies through its own map. A ring entry or descriptor that ring 3 can still write is copied once and decided on the copy. | `host: syscall-tests::copy_to_user_keeps_its_frame_until_the_copy_ends`, `gate: fuzz: invoke replay unread fields canary` | zero beyond the copy | partial |
| AC-2.4 | Lock inversion and deadlock (CWE-833) | Lock classes and the held stack are checked at each acquisition, and an ABBA order is reported before the spin (`crates/core/sync/src/lockdep.rs`, `LOCKDEP`). IPC waits form a wait graph in which a cycle is refused and recorded (`crates/core/sync/src/waitgraph.rs`). | `gate: ktest lockdep canaries (rv)`, `gate: ktest lockdep canaries (arm)` | `LOCKDEP`: Kconfig per profile; the wait graph: zero outside a blocking call | partial |

## 3. Privilege and authority

| ID | Class | Control | Test or canary | Hot-path cost | Status |
|----|-------|---------|----------------|---------------|--------|
| AC-3.1 | Privilege escalation to a privileged identity (CWE-269) | The native ABI has no uid, no root and no setuid. A program starts with the grants of the signed topology row bound to the SHA-256 of its image, and taking over another program gains that program's grants and no more. | `gate: userspace: capabilities`, `gate: seccomp: renamed image keeps its profile` | zero | controlled |
| AC-3.2 | Ambient authority | A path, a device number, a pid or a socket address grants nothing; only a held handle does. Every typed call resolves the handle in the caller's own table and checks kind, generation and rights. | `gate: sh: family tools refused without their capability (rv)`, `kani: cap_perms_required` | the resolve, which every call makes anyway | controlled |
| AC-3.3 | Confused deputy (CWE-441) | A kernel-hosted interface acts on the capability the caller presents; the endpoint's badge names the resource, so no argument can name another. A holder narrows itself with an op mask, checked before the interface runs. | `gate: trace: refused without Cap<Trace> (rv)`, `gate: inspect: views need their grant` | zero (one mask test per call) | controlled |
| AC-3.4 | Path traversal (CWE-22) | A name is joined beneath the directory capability the caller holds; `..` cannot climb above it, and the native namespace has no symlinks. A volume served from ring 3 receives the caller's root as a floor, so a link never resolves above the granted directory (`crates/core/common/src/path.rs`). | `host: syscall-tests::a_name_cannot_climb_above_its_directory`, `gate: fs: a backend without the floor serves beneath it canary` | zero (a lexical join) | controlled |
| AC-3.5 | Setuid-like execution into wider authority | An exec into a row other than the caller's needs a `LAUNCH` grant on that image's digest or its signed package; every exec, admitted or refused, is an `exec-grant` record. | `host: topology-tests::any_other_launch_grant_is_refused`, `gate: seccomp: replaced image is refused` | zero (exec only) | controlled |
| AC-3.6 | Capability leak and widening (CWE-732) | Deriving never widens rights, deadline, quota or caveats (INV-16). Handing a capability on needs `TRANSFER`; actuator, MSI and device-register grants may not carry it (`neverallow`). A recycled Domain slot never inherits the old table. | `kani: cap_derive_never_widens`, `host: topology-tests::the_record_objects_go_to_their_designated_rows_only` | zero | controlled |
| AC-3.7 | Revocation gaps | Revoking a capability revokes every descendant; while a sweep is in flight a resolve walks the parent chain and refuses a revoked ancestor (INV-2). A slot's generation only grows within a cycle (INV-1). | `kani: cap_revoked_stale`, `host: cap-tests::revoking_a_capability_revokes_what_was_derived_from_it_and_keeps_it` | zero with no revocation in flight; a bounded chain walk during one | partial |
| AC-3.8 | A trusted program running attacker-supplied content | A script or model is data read through the program's own grants, not a signed image; it runs with that program's row. A row is granted narrowed directories rather than a whole volume. | `gate: sh: family tools refused without their capability (rv)`, `gate: ml data tampered` | zero | partial |

## 4. Information leaks

| ID | Class | Control | Test or canary | Hot-path cost | Status |
|----|-------|---------|----------------|---------------|--------|
| AC-4.1 | Kernel addresses and layout disclosure | The kernel image is linked position-independent and slid at boot on all three ISAs (`KASLR`, `require` on the hardened and certifiable postures). Only a development image prints the base. | `gate: kaslr: slid (x86_64)`, `gate: kaslr: slid (aarch64)`, `gate: kaslr: slid (riscv64)`, `gate: kaslr: plain (riscv64)` | zero (relocations are applied once at boot) | partial |
| AC-4.2 | Uninitialised bytes copied to ring 3 (CWE-200) | Frames and memory objects are zeroed when allocated (AC-1.6); replies to ring 3 are built from typed structures. | `host: mm-tests::a_reallocated_page_is_zeroed_not_the_old_content` | as AC-1.6 | partial |
| AC-4.3 | Timing and cache side channels between Domains | Core scheduling: the hardware threads of one core run one Domain at a time (`SCHED_CORE`, on for the server and desktop presets). Secret-dependent comparisons are constant time, and no crypto primitive indexes a table by a secret. | `host: sched-policy-tests::a_strong_task_waits_behind_a_strong_sibling_of_another_domain` | `SCHED_CORE`: a short lock per switch and idle siblings when Domains share a core (stated in its help); Kconfig per profile | partial |
| AC-4.4 | Shared counters observable across Domains | — | — | — | planned |
| AC-4.5 | Reading another program's records or logs | The record objects are granted to their designated rows only (the log sink, the decision server, the auditor role); an auditor maps the security ring read-only and cannot write, hide or claim a loss. | `host: topology-tests::the_record_objects_go_to_their_designated_rows_only`, `gate: inspect: views need their grant` | zero | controlled |

## 5. Speculative execution and hardware

| ID | Class | Control | Test or canary | Hot-path cost | Status |
|----|-------|---------|----------------|---------------|--------|
| AC-5.1 | Spectre v1, bounds-check bypass | The syscall table index, and every per-task table index a syscall takes from a user value, is masked branch-free after the bounds check on all three ISAs (`crates/core/limits/core/src/nospec.rs`); the gate disassembles the built kernel to find the mask. | `gate: spectre v1 mask (disasm)`, `gate: aarch64 spectre v1 mask (disasm)`, `host: cap-tests::the_mask_is_zero_out_of_bounds` | measured under `-icount`, aarch64/riscv64: +0/+0 instructions on the syscall floor, +5/+4 on a clock call, +9/+12 on an IPC round trip (`MITIGATION_SPECTRE_V1_INDEX` help) | partial |
| AC-5.2 | Spectre v2 and branch history injection, x86_64 | eIBRS, else AutoIBRS, else a retpoline thunk the boot patches to a plain jump where hardware protects indirect branches; `BHI_DIS_S`. A verdict is a pure function of what the CPU reports, and `require` refuses a CPU the tree does not cover. | `gate: x86_pc: Haswell`, `gate: x86_pc: Icelake-Server`, `gate: x86_pc: SapphireRapids` | eIBRS: a compare and a direct branch per indirect call (stated); Kconfig per profile | partial |
| AC-5.3 | Spectre v2, v4 and branch history, aarch64 | Decided per core from its own MIDR and ID registers: CSV2, the in-order core list or the firmware's answer for v2; `SSBS` cleared on each CPU for v4; ECBHB, CLRBHB or the firmware for branch history. `require` powers off a secondary core left uncovered. | `host: cfi-tests::the_bhb_loop_table_matches_the_linux_lists`, `host: cfi-tests::require_refuses_what_stays_vulnerable_and_names_the_symbol` | Kconfig per profile | partial |
| AC-5.4 | Return-stack attacks: SpectreRSB, Retbleed, Inception (SRSO) | Covered by eIBRS where present; the verdict per CPU model is printed at boot and `require` refuses a CPU the tree does not cover. | `gate: x86_pc: Skylake-Client`, `gate: x86_pc: EPYC-Rome`, `gate: x86_pc: EPYC-Genoa` | Kconfig per profile | partial |
| AC-5.5 | Meltdown (rogue data cache load) | The verdict per CPU comes from `RDCL_NO` and the model table; `require` refuses an affected CPU. | `gate: x86_pc: Nehalem`, `gate: x86_pc: Icelake-Server` | Kconfig per profile | partial |
| AC-5.6 | L1 terminal fault | PTE inversion by construction: a not-present entry the kernel writes names no frame, and frame 0 is never allocated. | `host: arch-api-tests::the_park_word_is_not_valid_and_not_empty` | zero | partial |
| AC-5.7 | MDS, TAA, RFDS (microarchitectural buffer sampling) | `verw` on every return to ring 3 where the microcode makes it clear the buffers. | `host: arch-tests::verw_needs_microcode_that_clears_the_buffers` | about 400 cycles per return to ring 3 on an affected CPU (stated in its help); none on an unaffected one; Kconfig per profile | controlled |
| AC-5.8 | Downfall (GDS) and Zenbleed | The microcode's GDS mitigation is kept enabled; the Zen 2 chicken bit is set unless the microcode is the fixed one. | `host: arch-tests::gds_needs_the_control_and_respects_a_firmware_lock`, `host: arch-tests::zenbleed_follows_the_microcode_revision_and_avx`, `gate: x86_pc: EPYC-Rome` | the microcode's own; Kconfig per profile | controlled |
| AC-5.9 | Speculative race conditions (GhostRace) | — | — | — | planned |
| AC-5.10 | Branch-predictor attacks on riscv64 cores | The Spectre v1 mask (AC-5.1). | `gate: spectre v1 mask (disasm)` | as AC-5.1 | partial |
| AC-5.11 | Rowhammer | — | — | — | planned |
| AC-5.12 | Cold boot and memory remanence | Keys live in the kernel's keystore and never reach ring 3; secrets are wiped with `secure_zero` after use; a volume row with `aead = true` is ciphertext on the medium. | `host: term-tests::a_reset_wipes_the_passphrase_from_memory` | zero | partial |
| AC-5.13 | Return- and jump-oriented programming | Forward and backward edges on the same model on every ISA: aarch64 BTI pads and per-process pointer-authentication keys (the kernel's key reloaded on every entry from EL0); x86_64 `endbr64` with IBT enforced in ring 0. With `SYSCALL_VDSO_ONLY` a native syscall must come from the vDSO page. | `gate: aarch64 pac: per-process keys`, `gate: ktest bti enforced (arm phase) (arm)`, `ktest: cfi_kernel_text_is_branch_target_guarded`, `gate: vdso-only: raw trap refused (rv)` | Kconfig per profile; vDSO origin check: a subtract, a shift and two compares per native syscall (stated) | partial |
| AC-5.14 | Kernel use of user memory (ret2usr) | SMEP, SMAP and UMIP on x86_64, PAN on aarch64 and `sstatus.SUM` clear on riscv64, set on every CPU; only an explicit `UserAccess` window opens them. | `ktest: mm_pan_refuses_an_el1_read_of_a_user_page` | zero outside the copy window | partial |
| AC-5.15 | Writable and executable memory | Kernel W^X by section with a read-back of the page table; execute removed from all RAM outside the image; a failed read-back (W^X, NX outside the image, the image's alias) writes a `BootChain` refusal record and halts the boot; ring-3 `PROT_EXEC` refused and writable segments never executable; kernel text written only through `text_poke`. | `gate: wx: store to code faults`, `gate: elf: .rodata not executable`, `gate: mm: failed W^X read-back halts (rv)`, `gate: mm: failed NX read-back halts (rv)`, `gate: mm: read-back halt canary (rv)`, `ktest: mm_wx_image`, `ktest: mm_nx_outside_image`, `host: mm-tests::only_a_valid_mapping_can_violate_wx` | zero (set at boot and exec) | partial |

## 6. DMA and devices

| ID | Class | Control | Test or canary | Hot-path cost | Status |
|----|-------|---------|----------------|---------------|--------|
| AC-6.1 | Malicious or compromised DMA master | Each function whose driver maps all its DMA gets a translating IOMMU domain of its own (RISC-V IOMMU, SMMUv3, AMD-Vi, VT-d); a function no driver binds, or whose driver gave up, is blocked, and a fresh table starts blocked. A ring-3 driver of a device that may master the bus needs an explicit, recorded topology choice. | `gate: iommu: riscv-iommu refuses unmapped`, `gate: aarch64 iommu: smmuv3 refuses unmapped`, `gate: x86_64 iommu: amd-vi refuses unmapped`, `gate: x86_64 iommu: a function whose driver gave up is blocked` | an IOTLB walk on the device's side; zero on the CPU's hot path | partial |
| AC-6.2 | Interrupt injection by a device (MSI) | A message-signalled vector is kept for the slot it was taken for and never handed to another slot; a slot's holders drive one device and cannot transfer it (`neverallow`); a ring-3 PCI function on a platform that does not confine its interrupts is refused an MSI grant unless the topology accepts it, recorded. | `host: syscall-tests::an_unconfined_device_is_refused_without_the_acceptance`, `gate: irq: msi drop unrecorded canary` | zero | partial |
| AC-6.3 | PCIe and Thunderbolt hot-plug | Devices are enumerated once at boot; there is no hot-plug path, and a function no driver binds is blocked at the IOMMU. | `gate: x86_64 iommu: a function whose driver gave up is blocked`, `gate: aarch64 iommu: a function whose driver gave up is blocked` | zero | controlled |
| AC-6.4 | Malicious USB devices (BadUSB, HID injection) | A device's description of itself is not trusted: every interface is admitted only by a signed topology `[usb.NAME]` row matching vendor, product, interface class and port; with no rows a release build refuses. A refused keyboard types nothing, a refused stick is never mounted. Enumeration failures are budgeted per port. | `gate: usb: a listed device is admitted, an unlisted one refused and recorded (rv)`, `gate: usb: stick refused by the topology rows (rv)`, `gate: usb: strike, window and ban limits from Kconfig` | zero after enumeration | controlled |
| AC-6.5 | Firmware of devices and CPUs | CPU microcode updates are signed artefacts (domain tag `azos-rsig-ucod-1`) verified before they are loaded. | `gate: x86_64: microcode loader` | zero | partial |
| AC-6.6 | Bus-master drivers from foreign code | A Linux leaf driver is never bound to a device that may master the bus, whatever a row says; such ids are refused as Linux leaf ids at build time. | `host: hwbus-tests::a_linux_driver_is_never_given_a_bus_master`, `host: hwbus-tests::a_dt_node_masters_the_bus_unless_it_is_a_known_peripheral` | zero | controlled |

## 7. Virtualisation

| ID | Class | Control | Test or canary | Hot-path cost | Status |
|----|-------|---------|----------------|---------------|--------|
| AC-7.1 | VM escape through the device model | Device models run in ring 3 (`VMMD.ELF`) behind a trap ring; only the interrupt controller is served in the kernel. A store to a backend the VM's envelope forbids is dropped and recorded before any model sees it; an exit nobody serves ends the vCPU. | `host: hv-tests::the_guest_programs_the_plic_takes_the_interrupt_and_claims_it`, `gate: hv: riscv64 guest enters (h=on)`, `gate: aarch64: blk: guest stop survives` | one ring round trip per emulated access | partial |
| AC-7.2 | Nested virtualisation | Not offered: the guest's CPUID hides VMX and SVM, `EFER.SVME` is hidden, and a VMX or SVM instruction in the guest is an undefined-instruction fault. | `host: hv-tests::cpuid_hides_what_the_guest_must_not_use`, `host: hv-tests::efer_hides_svm_and_never_lets_the_guest_clear_it_underneath`, `host: arch-stub-tests::vmx_instructions_in_the_guest_are_the_ud_of_a_cpu_without_vmx` | zero | controlled |
| AC-7.3 | Second-stage mapping misuse | A guest's RAM is memory-object frames budgeted by admission; the second stage maps them in 4 KiB units through one interface on every ISA, and an address outside them is refused. | `host: hv-tests::every_frame_of_the_object_is_mapped_where_the_guest_expects_it`, `host: hv-tests::a_page_already_is_a_page_and_an_unmapped_address_is_refused` | zero beyond the hardware walk | partial |
| AC-7.4 | Interrupt and event injection into a guest | Virtual interrupt controllers per ISA (PLIC, GICv3 list registers, local APIC and IOAPIC); a guest's firmware calls (SBI, PSCI, SMCCC) are served from the VM's own state and never forwarded to the host firmware. | `host: hv-tests::an_init_resets_the_ap_and_its_apic_and_sends_it_back_to_waiting`, `host: hv-tests::the_guest_programs_the_plic_takes_the_interrupt_and_claims_it` | zero | controlled |
| AC-7.5 | vCPU reset leaving stale MMU state | A vCPU's control block is rebuilt from zero at each start. | `host: hv-tests::an_init_resets_the_ap_and_its_apic_and_sends_it_back_to_waiting` | zero | partial |
| AC-7.6 | A guest starving real-time work | A vCPU never runs on a hart that holds a deadline reservation; admission applies the rule to every placement. | `host: hv-tests::a_vcpu_never_gets_a_hart_that_holds_a_deadline_reservation`, `host: hv-tests::harts_with_a_deadline_reservation_are_not_the_guests` | zero | controlled |

## 8. Boot and update

| ID | Class | Control | Test or canary | Hot-path cost | Status |
|----|-------|---------|----------------|---------------|--------|
| AC-8.1 | Unsigned or forged kernel image | With `SECURE_BOOT_ENFORCED` (every build type but development) the boot runs a slot only if its manifest signature verifies against the compiled-in key (INV-6); the policy is fixed at compile time. | `gate: secure boot rejects unsigned`, `gate: secure boot rejects bad sig`, `gate: aarch64 secboot unsigned` | zero (boot only) | controlled |
| AC-8.2 | Rollback and downgrade | The anti-rollback floor only rises, and only on a confirmed boot, from the slot's own signed version (INV-14); with a TPM the floor is also in an NV index that can only gain bits. Packages carry a security epoch. | `host: ota-tests::rollback_check_rejects_older_version`, `gate: riscv64: package below its floor refused`, `gate: pkg: outdated, upgrade and security floors` | zero | controlled |
| AC-8.3 | Time-of-check to time-of-use on update images | A whole-system update is verified at stage and again at switch; a staged kernel is verified against the signature that came with it before it replaces the slot. | `gate: riscv64: OTA tampered bundle refused`, `gate: riscv64: OTA forged update refused`, `gate: ota: chain file splice refused` | zero | controlled |
| AC-8.4 | Unsigned kernel code: modules and patches | A Linux module loads only if its exact bytes are in the digest table built into the signed kernel; anonymous memory becomes executable only through that path. Livepatches and `.az` driver modules are signed artefacts. | `gate: lx: module tamper refused`, `gate: lx: unlisted module refused (rv)`, `host: syscall-tests::a_ko_outside_the_table_is_refused`, `gate: drivers: tampered .az refused in ring 0` | zero | controlled |
| AC-8.5 | Tampered or replayed configuration and topology | Topology and configuration are signed, bound to the device's id and to a counter floor; a refused set is never published, and a provisioned machine whose signed configuration disappears latches the e-stop. | `gate: topology: signed set, tampered refused`, `gate: topology: replay refused`, `gate: topology: wrong device refused`, `gate: config: replay refused, lost sig latches` | zero | controlled |
| AC-8.6 | Evil maid and firmware-level tampering | Measured boot into SHA-256 PCRs of a TPM; the sealed security log anchors its chain in TPM NV indexes, so a removed boot or rewritten record is evidence. | `gate: x86_64: TPM over CRB (q35 tpm-crb)`, `gate: x86_64: sealed security log on the TPM`, `gate: riscv64: sealed security log verified` | zero on hot paths; one NV write per seal | partial |
| AC-8.7 | Test keys in a shipped image | A release or certifiable build fails if the key it would embed is the test key, compared by its bytes. | `host: ota-tests::a_renamed_copy_of_the_test_key_is_still_the_test_key`, `gate: link: release build refuses a keyless boot` | zero | controlled |
| AC-8.8 | Test-only weakening switches in a shipped image | A cargo `*-canary` feature is refused outside `BUILD_TYPE_DEV`: `kconfig_to_cargo.py --select` rejects the hook and `kernel/build.rs` stops a kernel built with one; the runtime `canary=` switch depends on `BUILD_TYPE_DEV` and not `SECURE_BOOT_ENFORCED` (`CANARY_RUNTIME`). | `gate: kernel: canary refused outside dev`, `gate: kconfig_to_cargo tests` (`test_a_canary_is_refused_outside_a_dev_build`) | zero | partial |
| AC-8.9 | Signing-key compromise | The update key set is a chain of records signed by the root key with a key epoch floor; a cut chain is refused. | `gate: key rotation: kernel check (riscv64)`, `gate: riscv64: key set chain, cut chain refused` | zero | controlled |

## 9. Supply chain

| ID | Class | Control | Test or canary | Hot-path cost | Status |
|----|-------|---------|----------------|---------------|--------|
| AC-9.1 | Vulnerable or malicious registry dependencies | Every lockfile is resolved offline against licence, ban and source rules (`deny.toml`) and against a dated RustSec snapshot in `third_party/advisory-db`; no third-party pin may sit below a fixed version in `third_party/known_cves.tsv`. | `lint: cargo deny`, `lint: advisories`, `lint: third_party versions` | zero | partial |
| AC-9.2 | Compromised or drifting toolchain | One dated compiler for every build (`rust-toolchain.toml`); the kernel and every ring-3 image are built twice, from two copies of the tree, and must be byte-identical. | `gate: supply chain: reproducible build` | zero | controlled |
| AC-9.3 | Tampered vendored code | The vendored tree must equal its pin; an SBOM is generated and checked; each crypto primitive has exactly one source crate. | `gate: vendor: tree == pin`, `gate: supply chain: SBOM`, `lint: crypto source lint` | zero | controlled |
| AC-9.4 | Foreign kernel code (the Linux driver slice) | Linux leaf drivers run in ring 3 under their own row and are never DMA masters; every module is admitted by its exact digest; symbol and licence rules hold every module to the pinned release. | `gate: lx: post-relocation tamper refused`, `gate: lx: unlisted module refused (rv)`, `host: hwbus-tests::a_linux_driver_is_never_given_a_bus_master` | zero | controlled |
| AC-9.5 | Growth of unchecked code | `unsafe` is counted per crate and may not grow without a baseline change; a crate that forbids it may not lose the attribute. | `lint: unsafe budget` | zero | controlled |

## 10. Parsers in privileged code

| ID | Class | Control | Test or canary | Hot-path cost | Status |
|----|-------|---------|----------------|---------------|--------|
| AC-10.1 | ELF images | The loader checks every header and segment against the file, refuses an executable segment that maps the ELF headers, and maps no segment writable and executable. | `fuzz: elf_load`, `gate: elf: .rodata not executable` | zero (exec only) | controlled |
| AC-10.2 | Device tree | Bounded parser over the blob the firmware hands over; the seeds it carries are erased after they are read. | `fuzz: dtb_parse`, `host: dtb-tests::rejects_struct_block_past_end_of_blob`, `host: dtb-tests::unterminated_node_name_aborts_walk_instead_of_scanning_past_blob` | zero (boot only) | controlled |
| AC-10.3 | ACPI tables and AML | Only static tables are parsed; there is no AML interpreter in the kernel. A malformed structure is counted and never trusted. | `host: x86-platform-tests::a_bad_dmar_structure_is_counted_and_never_trusted`, `host: x86-platform-tests::the_dmar_lists_units_and_reserved_regions` | zero (boot only) | partial |
| AC-10.4 | File systems | The FAT driver is fuzzed over whole images; ext4 is served read-only by a ring-3 server under its own row. | `fuzz: fat32_image`, `host: fs-tests::a_multi_cluster_cycle_does_not_loop_forever`, `host: fs-tests::alloc_cluster_never_hands_out_a_cluster_past_the_data_region`, `gate: ext4: a listed name not one component canary` | zero | controlled |
| AC-10.5 | Network packets | Ethernet, IP, TCP, DHCP and DNS parsing is fuzzed; TLS and QUIC run in ring 3. | `fuzz: eth_frame`, `fuzz: tcp_segment`, `fuzz: dhcp_dns`, `gate: fuzz: tcp replay no-ACK canary` | zero | partial |
| AC-10.6 | USB descriptors | Descriptors are parsed against their declared lengths; the replay corpus holds every input that once failed. | `fuzz: usb_desc`, `host: usb-tests::the_checked_in_usb_descriptors_replay_clean`, `gate: fuzz: usb descriptor replay canary` | zero | controlled |
| AC-10.7 | Signed formats: topology, configuration, packages, models | The signature is verified before any byte is interpreted; the parsers are fuzzed. | `fuzz: topology_toml`, `fuzz: config_ini`, `fuzz: azpkg`, `fuzz: gguf_parse`, `host: pkg-tests::the_seeds_are_what_their_names_say`, `host: topology-tests::zero_signature_rejected`, `gate: fuzz: azpkg replay bounds canary` | zero | controlled |
| AC-10.8 | System-call descriptors | `SYS_INVOKE` descriptors are fuzzed; a descriptor's unused fields are refused. | `fuzz: sys_invoke`, `host: syscall-tests::the_seeds_split_refused_descriptors_from_served_ones`, `gate: fuzz: invoke replay caps canary` | zero | controlled |

## 11. Network

| ID | Class | Control | Test or canary | Hot-path cost | Status |
|----|-------|---------|----------------|---------------|--------|
| AC-11.1 | ARP spoofing and cache poisoning | One cache per interface; an unsolicited binding only fills a free slot and never displaces one, a conflicting MAC is refused and the stack asks itself, and trusted lookups use solicited entries only (`crates/net/stack/src/arp.rs`). | `host: net-tests::an_unsolicited_reply_cannot_write_the_cache`, `host: net-tests::a_flood_of_unsolicited_requests_cannot_evict_a_binding_we_asked_for` | zero | partial |
| AC-11.2 | DNS spoofing | A response is accepted only for the query in flight, from the server and port it went to, with the transaction id, the echoed question byte for byte, the type and the owner name; id and source port come from the entropy pool. | `host: net-tests::dns_parser_refuses_malformed_names_and_records`, `fuzz: dhcp_dns` | zero | partial |
| AC-11.3 | TCP injection and blind reset | Initial sequence numbers from a keyed secret; a reset is accepted only at exactly `RCV.NXT`; out-of-window data is dropped. | `host: net-tests::a_blind_injection_via_the_ooo_queue_is_rejected` | zero | controlled |
| AC-11.4 | Handshake floods and amplification | A cap on half-open connections per listener, then SYN cookies (`TCP_SYNCOOKIES`). An RPC Hello is checked by one MAC before any key agreement, and under load a cookie bound to the source address is required. | `host: net-tests::a_forged_cookie_is_reset_and_opens_nothing`, `host: rpc-tests::a_cookie_from_another_address_is_refused` | zero below the load threshold | controlled |
| AC-11.5 | TLS downgrade and impersonation | The client trusts only pinned keys, with no CA store and no switch that adds one; the package source speaks TLS 1.3 only on every preset that installs packages; no clock means no handshake. | `host: tls-tests::a_client_limited_to_tls13_refuses_a_tls12_only_server`, `host: tls-tests::the_package_source_speaks_tls13_only_when_asked_to` | zero | controlled |
| AC-11.6 | Forged or replayed messages between nodes | Every link is a Noise session (IK or XX) keyed from provisioned or topology-pinned keys; a forged, repeated, reordered or dropped frame ends the session (INV-12); there is no plaintext or MAC-only mode. | `gate: link: encrypted end to end`, `host: aead-link-tests::a_replayed_a_reordered_and_a_dropped_frame_are_terminal` | one AEAD per frame | controlled |
| AC-11.7 | Unwanted egress | A packet filter and firewall; each new destination a Domain talks to is an `egress` record in the sealed log. | `gate: network: IPv6 firewall refuses`, `gate: network: IPv6 firewall control` | one filter pass per packet | controlled |

## 12. Denial of service and resource exhaustion

| ID | Class | Control | Test or canary | Hot-path cost | Status |
|----|-------|---------|----------------|---------------|--------|
| AC-12.1 | Memory exhaustion | Per-Domain ledgers for frames, compressed pages and kernel memory, set by the topology row; growth comes from a pool admission reserved, so no Domain's growth takes a frame promised to another. | `gate: mem quota refuses a runaway mapping`, `gate: mem quota lets real work through`, `host: mm-tests::a_domains_growth_never_takes_another_domains_base` | one charge per request | partial |
| AC-12.2 | Exhaustion of kernel object tables | Fixed tables with per-task and per-Domain bounds (endpoints, memory objects, MSI slots, key slots per owner); admission refuses a topology that cannot fit. | `gate: topology: memory overcommit refused`, `gate: mem: row instances refuse a spawn` | zero | partial |
| AC-12.3 | CPU exhaustion and real-time interference | Partitioned EDF admission of the real-time rows (INV-19), class budgets (INV-5), CBS servers and hart reservations. | `gate: topology: infeasible deadlines`, `host: topology-tests::two_60_percent_tasks_pinned_to_one_cpu_are_refused`, `host: topology-tests::budget_overflow_rejected_by_admission` | zero (admission) | controlled |
| AC-12.4 | Interrupt storms | A ring-3 line's handler runs inside its reservation; a line out of budget is masked at the controller and a message-signalled one is dropped and counted. | `host: irq-tests::a_throttle_masks_an_idle_line_on_the_chip`, `gate: irq: throttle masks an idle line canary` | zero until a line is over budget | controlled |
| AC-12.5 | Record and log flooding | Refusals reach the durable recorder through a token bucket per Domain and rule; the sealed log has shares per class and per application; what is held back is counted and declared. | `host: sched-policy-tests::a_flood_does_not_cost_another_domain_and_a_stopped_flood_is_reported`, `host: syscall-tests::refusals_are_receipts_within_a_budget` | zero on admitted calls | controlled |
| AC-12.6 | Credential guessing | Consecutive refused logins lock the account for a while; an unknown name costs the same work as a known one; there is no password method on SSH. | `host: syscall-tests::consecutive_refusals_lock_the_account_for_a_while`, `host: sshd-tests::a_password_request_is_refused_whatever_its_length`, `gate: login: console (serial, rv)` | zero | controlled |

## 13. Physical-effect safety

| ID | Class | Control | Test or canary | Hot-path cost | Status |
|----|-------|---------|----------------|---------------|--------|
| AC-13.1 | Forged or unauthorised actuation | Every motor, PWM, GPIO and buzzer write is an endpoint capability; only listed actuation rows may hold one, no actuator grant may carry `TRANSFER`, and each motor has one writer (`crates/core/topology/src/neverallow.rs`). Effects pass the effect gate and the envelope (`crates/core/actuation/src/effect_gate.rs`). | `gate: safety: envelope refuses`, `gate: effect gate: agent never bare (option on)`, `gate: effect gate: agent full queue refused` | one gate pass per effect | partial |
| AC-13.2 | Stale or late outputs | A reversible effect may carry a deadline and a safe op: a late effect drives its device to the safe state with one record; the drivetrain's command passes a motor-command watchdog. | `host: actuation-tests::a_stalled_kernel_hosted_driver_reaches_its_safe_state_with_one_record`, `host: actuation-tests::a_safe_op_runs_after_the_gate_fenced_its_record`, `gate: rt watchdog recorded` | a deadline compare per effect | partial |
| AC-13.3 | Emergency-stop defeat and forged release | Once armed, the latch forces every motor command to zero (INV-8, held by a Kani proof); only an operator-signed release with a fresh nonce clears it. | `gate: proof: e-stop latch`, `gate: safety: e-stop release requires operator authority`, `host: behavior-tests::estop_forces_zero_whatever_else_is_set` | zero | controlled |
| AC-13.4 | Watchdog defeat | The hardware watchdog is fed only while the enforcer runs; a stalled enforcer stops the feed and the board resets. On the recovery console `config set watchdog_ms` and `ota rollback` are checked against `WRITE` on `config` and `ota` on every build, as `reboot` is. | `host: actuation-tests::a_stalled_enforcer_stops_the_watchdog_feed`, `host: power-tests::a_kicked_watchdog_never_fires_and_a_forgotten_one_does`, `host: shell-tests::console_rows_need_grant_always`, `gate: console: authority rows canary`, `gate: aarch64: watchdog wired` | zero | partial |
| AC-13.5 | Irreversible effects without a record | An irreversible effect needs a write-ahead receipt; with no recorder it is refused. | `gate: irreversible: no recorder refuses (option on)`, `gate: safety: estop record is durable` | one durable record per irreversible effect | controlled |

## 14. Personality

| ID | Class | Control | Test or canary | Hot-path cost | Status |
|----|-------|---------|----------------|---------------|--------|
| AC-14.1 | Linux ABI attack surface | The personality is chosen by the signed row, never by the image; a Linux row may hold file and socket capabilities only; the filter runs after translation on the native call; with the personality off no Linux code is built. | `gate: linux off: no Linux code, no BusyBox (rv)`, `gate: personality: native arm, a disabled one compiled out`, `gate: trap: a refusal in the personality's words` | one trap per Linux call | controlled |
| AC-14.2 | Signals and frames | The native ABI has no signals. A foreign-mode trap is reflected to the ring-3 runtime with the frame on the thread's own stack, and only the user flag bits come back from a resumed frame, so a frame changes neither privilege level nor interrupt mask. | `gate: linux: robust list and signal retarget at a thread's exit (rv)` | one trap and one resume per Linux call (ring-3 runtime) | partial |
| AC-14.3 | Robust futex lists | The list is untrusted memory, walked to a bound (`LINUX_ROBUST_LIST_LIMIT`). | `gate: linux: robust list and signal retarget at a thread's exit (rv)`, `gate: linux: robust list and signal retarget at a thread's exit (arm)` | zero (thread exit only) | partial |
| AC-14.4 | Executable memory through the personality | `mmap` refuses `PROT_EXEC` and `mprotect` never adds execute; the vDSO cannot be remapped. | `gate: perm: vdso mprotect refused (rv)`, `gate: perm: vdso mprotect refused (arm)` | zero | controlled |

## 15. Automated, AI-driven exploitation

Fast automated discovery of flaws shortens the time between a defect and its
use, so the defaults have to hold on their own.

| ID | Class | Control | Test or canary | Hot-path cost | Status |
|----|-------|---------|----------------|---------------|--------|
| AC-15.1 | Exposed administration interfaces | SSH is off unless a profile asks for it; its row starts only in a topology with a `[login.NAME]` row (neverallow rule `ssh-row-needs-login`, an `always` rule) and the server leaves its port closed with none; it accepts public keys the signed topology lists and nothing else. The MCP bridge is off by default; every tool call needs an expiring warrant; the operator's warrant is not printed on the console outside the development profile; an irreversible op is only proposed until a human confirms it with a one-shot warrant. | `host: topology-tests::ssh_starts_only_with_login`, `host: sshd-tests::port_opens_only_with_login`, `host: mcpd-tests::warrant_stays_off_console`, `gate: sshd: row without login refused (rv)`, `gate: sshd: open row canary (rv)`, `host: sshd-tests::a_password_request_is_refused_whatever_its_length`, `host: mcpd-tests::commit_without_confirmation_is_refused`, `host: mcpd-tests::only_a_one_shot_human_warrant_bound_to_the_proposal_confirms` | zero | partial |
| AC-15.2 | Weak defaults in shipped images | Release builds enforce secure boot, refuse test keys, require a signed topology, refuse USB devices with no rows, require link provisioning on a robot, and start with the console lockdown and the console login on (where a ring-3 shell is the console), no SSH server unless asked, and no MCP warrant on the console. The development profile (`DEV_RELAXED_ACCESS`: `BUILD_TYPE_DEV` with the general posture, never Hardened or above) opens them and prints a `[SECURITY] DEVELOPMENT ACCESS` banner at every boot. | `host: kconfig_to_cargo: test_access_defaults_are_secure_and_dev_relaxes_them`, `gate: secdef: development banner`, `gate: topology: SIGNED_REQUIRED halts`, `gate: link: release build refuses a keyless boot`, `gate: secure boot rejects unsigned` | zero | partial |
| AC-15.3 | Regressions reintroduced by fixes | Every behaviour is tested with its option on and off and has a canary that must turn its test red; every fuzz input that once failed is kept as a regression. | `gate: ktest canaries (rv)`, `gate: fuzz: seclog replay chain canary` | zero | partial |
| AC-15.4 | Silent probing | Every refused typed call, exec, USB device, login and egress is a decision record; the security-relevant ones are copied into the sealed security log. | `gate: userspace: denial RECORDED`, `gate: riscv64: sealed security log verified` | one record per refusal | controlled |
