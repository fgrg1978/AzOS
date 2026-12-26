# Hardware abstraction layer

The kernel runs on riscv64, aarch64 and x86_64 from one source tree. Shared code asks for CPU, interrupt, MMU, boot and hypervisor services through a contract crate; each ISA has one crate that implements it; a thin facade picks the implementation at compile time. This page describes that structure, the model for optional CPU extensions, the generic trap layer, and the lints that keep the layout from drifting.

Related pages: [drivers.md](drivers.md) covers the device side (buses, DMA, interrupt routing); [linux.md](linux.md) covers the Linux integration paths, including the hypervisor guest path that sits on the `Hypervisor` trait described below.

## Layers

| Layer | Path | Role |
|---|---|---|
| Contract | `arch/api` (`azos_arch_api`) | Traits and ISA-neutral helpers. No hardware access except `core` atomics. |
| ISA crates | `arch/riscv`, `arch/aarch64`, `arch/x86_64` | One implementation of the contract per ISA, plus ISA-only modules under `ext/`. |
| Facade | `arch/facade` (`azos_arch`) | Re-exports the active ISA crate and names its singleton `ARCH` and its type `ArchImpl`. |
| Kernel entry | `kernel/src/entry/<isa>/` | Boot assembly, the trap stub, the register-frame decode and the `ArchEntry` hooks for that ISA. |
| Generic trap policy | `crates/core/syscall/src/trap/` | Syscall, fault and interrupt policy, written once. |

RISC-V and x86_64 refuse to bring a hart or CPU online when its index is at
or above `TLB_MAX_HARTS`, because it cannot join the per-CPU root tracking
table used to target shootdowns. AArch64 uses inner-shareable broadcast TLBI,
so it has no such root table and its TLB-online hook accepts any CPU index
admitted by the normal SMP bring-up bounds.

Source: `arch/api/src/lib.rs`, `arch/facade/src/lib.rs`.

## The `azos_arch_api` contract

`azos_arch_api` is `#![no_std]`. The traits fall into three groups: the original per-subsystem traits, the platform contract, and the optional services.

| Trait | Captures | Representative methods |
|---|---|---|
| `Cpu` | Identity, idle, clock, per-CPU base register, memory-request partition tag | `hart_id`, `wait_for_interrupt`, `cpu_idle(depth)`, `idle_watches(depth)`, `cpu_idle_on(depth, word, expected)`, `halt`, `now_ticks`, `percpu_base`, `set_percpu_base`, `qos_max_partition`, `set_qos_tag` |
| `Interrupts` | Local interrupt enable, timer deadline, IPI | `disable_all` / `restore` (with the `InterruptState` token), `enable_all`, `interrupts_enabled`, `set_timer_deadline`, `send_ipi` |
| `Mmu` | Page-table entry encoding for a level-aware radix tree; TLB maintenance | `levels`, `vpn`, `pte_make_table`, `pte_make_leaf`, `pte_perms`, `pte_share_cow`, `pte_break_cow`, `switch_pt`, `flush_tlb_*`, `tlb_shootdown` (returns the count of harts interrupted), `root_holders` (a `CpuMask`, `NR_CPUS` wide), `block_change_needs_bbm`, and the Accessed-bit seam `pte_accessed_bit`, `accessed_in_hardware`, `harvest_accessed`, `resolve_accessed_fault` |
| `Boot` | Machine lifecycle and secondary-hart start | `shutdown`, `reboot`, `hart_start` (returns `HartStartError`) |
| `Vector` | Optional SIMD kernels with a scalar fallback | `dot_f32` |
| `SpinWait` | Spin-wait hints and compare-and-swap | `cpu_relax`, `cas32`, `cas64`, `swap32`, `swap64`, `tas_acquire32`, `qlock_acquire32`, `wait_hint32`, `wait_hint64`, `wait_while32`, `wait_while64` |
| `Pmu` | The CPU's performance counters, one model on every ISA | `caps`, `cycles`, `instructions`, `event(sel)` |
| `Hypervisor` | Hardware virtualization: stage-2 tables, exit decode, guest entry | `kind`, `status`, `stage2_create`, `stage2_map`, `stage2_unmap`, `decode_exit`, `can_enter`, `enter`, `hypercall`; the caller supplies table memory through `StageTableMem` and vCPU control through `HypercallHost` |
| `IntrRemap` | The IOMMU interrupt-remapping seam of the interrupt controller; an ISA without it refuses (`SUPPORTED` false, install and `set_on` return false, `on` stays false; `impl_intr_remap_unsupported!`) | `intr_remap_install`, `intr_remap_set_on`, `intr_remap_on`, `intr_remap_wide_ids`, `intr_remap_sources_closed`; the router is a `RemapRoute` / `RemapUnroute` pair the IOMMU driver registers |
| `WiredLines` | What the interrupt controller is told about a wired line (PLIC source, GIC SPI, IOAPIC pin); who owns the line is `azos_irq`'s | `line_limit`, `line_complete`, `line_set_masked`, `line_route`, `line_release`, `line_move`, `line_loses_masked_edge`, `line_raise` |
| `ArchPlatform` | ISA primitives shared crates need | `dcache_clean`, `icache_sync_all`, `flush_tlb_page_all`, `zero_memory`, `cpu_seed`, `user_root_word`, `install_user_root_local`, `user_access`, `user_access_open` |
| `ArchEntry` | The kernel's boot sequence, per ISA | See [Boot hooks](#boot-hooks) |

Design points that the module documentation states and the code follows:

- **The MMU trait encodes entries; it does not walk tables.** `crates/core/mm` owns the walk (allocating tables, splitting superpages, copy-on-write and demand-paging policy). The trait deals in raw `u64` entry words plus a `level`, because a leaf test depends on level on aarch64 and not on riscv64. Trait level 0 is the leaf level on every ISA. The copy-on-write marker is a software bit in the entry (riscv64 RSW, aarch64 software bits, x86_64 available bits). A not-present user entry carries no state: what a page that is not resident is lives in its object's slot (`crates/core/mm/src/slot.rs`).
- **Page size is a build-time constant.** `PAGE_SHIFT` and `PAGE_SIZE` are free constants chosen by the cargo features `page-16k` and `page-64k`, which follow the aarch64-only Kconfig choice `AARCH64_PAGE_4K` / `_16K` / `_64K` (neither feature means 4 KiB; both is a `compile_error!`). `PageAlign` is a zero-sized type with that alignment, for statics that must sit on a page boundary.
- **`Interrupts::restore` restores the enable state only.** It must not write back other architectural state captured with it.
- **Kernel vector code owns the unit it uses.** On riscv64 the kernel never relies on `sstatus.VS` or `FS` being on. A trap from ring 3 turns FS Off once the frame holds it; VS stays, because a VS that is on says ring 3's vector state is in the registers, which the switch must save. A trap from the kernel keeps both. Every vector instruction is a method of `fp::VectorAccess`, which turns VS on for its lifetime, or takes `fp::VectorFpAccess`, which also turns FS on and zeroes `fcsr`. Either opens only for a task that has a vector area and only while VS is Off (ring 3's vector state is not in the registers) and no F/D state is live, and zeroes the vector registers when it closes. aarch64 and x86_64 run no vector code in the kernel, so `Vector::dot_f32` is scalar there.
- **Ring 3's vector state is lazy (riscv64).** A task starts with VS Off; its first vector instruction (OP-V, OP-VE, a vector load or store, a vector CSR) traps as an illegal instruction and takes a per-task area of `32 × vlenb` bytes plus the vector CSRs, with every register and CSR zero. The switch saves the area only when VS is Dirty, restores it when the task returns, and zeroes the registers for a task with nothing to restore. `HWCAP_RV_V` is published only when this holds for the hart's `vlenb`.
- **`Cpu::cpu_idle` is the single idle seam.** Depth 0 is `wait_for_interrupt`; deeper depths map to the platform's idle-state table where the ISA can enter one, and fall back to a shallower state otherwise. It returns the measured sleep in microseconds (`ticks_to_us` is the shared conversion).
- **`Cpu::now_ticks` is monotonic, not wall-clock.** Units are platform-defined; the same timebase as `Interrupts::set_timer_deadline`.
- **`Cpu::clock_calibrated`, `Cpu::timer_freq`, `Mmu::asid_bits_readable` and `Mmu::table_word` have no default.** Each port states its answer, so a port that forgets one does not compile instead of inheriting another ISA's layout (`table_word` is how the aging walk reads page tables, an address a wrong default would dereference).
- **`qos::Mapped` carries its window.** An access past the window the boot mapped for a controller panics; the window size comes from the device tree node and is recorded with each controller.
- **An image mapped apart has one writable address in the kernel page table.** Where `ArchPlatform::image_is_separate` holds (x86_64 always, riscv64 and aarch64 once KASLR slid the image), `early_main` leaves the RAM map's alias of the text and read-only data read-only and not executable, and unmaps the alias of the writable sections (`_rodata_end` to `_kernel_end`), then reads both back from the page table. `phys_to_virt` of a frame of the image's data is not mapped: a static is reached only through its image address, and a device is handed `virt_to_phys` of it. Where the image is not separate, its address is the RAM map's and it has no alias. On slid aarch64 a CPU that starts, resumes or is hot-plugged runs Rust on the boot identity tables (RAM, image included: the first `BOOT_WINDOW`, extended over all RAM when the boot tables fit; writable and executable at EL1 by physical address) until `aarch64_secondary_mmu_init` switches it to the kernel tables. On riscv64 a secondary loads the published kernel `satp` in `_secondary_start`, before its stack or any Rust.
- **x86_64: four exceptions have their own stack.** #DF, NMI, #MC and #DB enter on a per-CPU stack (`idt::ist_for`), because each can arrive while the CPU still holds ring 3's stack pointer or GS base. #MC has two and takes them in turn, so that one which comes as the handler of another returns is not written over its frame. A #DB or #MC from ring 3 moves to the task's kernel stack before any Rust runs, where it may end the task; a #DB taken in ring 0 is counted and returns. The debug registers are cleared on every CPU at bring-up, and `cpu::debug::plan` accepts ring-3 addresses only.
- **Hart count is not an ISA fact.** It comes from firmware discovery (device tree, ACPI), so it is deliberately not in `Cpu`.
- **Registers are not in the contract, lines are.** PLIC, GIC and IOAPIC register programming live in the ISA crate's `irq` module; the contract exposes interrupt enable, deadline, IPI and, through `WiredLines` (`arch/<isa>/src/lines.rs`), the operations on one wired line. Set-up, message interrupts and the AIA's sources stay with the controller's own module. Which controller a boot drives is `irqchip_probe`'s decision from the device tree: PLIC or AIA on riscv64, GICv3 or GICv2 (`arm,gic-400`, `arm,cortex-a15-gic`) on aarch64, each with its windows from the tree (a GICv3 with every redistributor region and its ITS; one the kernel cannot drive whole, or that lies over RAM, stops the boot); the callers of `azos_arch::irq::gic` do not know which.

Most `ArchPlatform` and `ArchEntry` methods are required, so a new ISA learns what it must provide from the compiler. A few have defaults:

| Item | Default |
|---|---|
| `ArchPlatform::user_root_asid`, `user_root_with_asid` | No ASID tagging (0 / word unchanged) |
| `ArchPlatform::publish_user_root`, `flush_tlb_all_contexts_local`, `order_root_walks_local` | No-op |
| `ArchPlatform::tlb_space_key`, `user_root_frame` | 0, and `tlb_space_key`, respectively |
| `ArchEntry::CONSOLE_MMIO` | `true` (the console UART is a memory-mapped window) |
| `ArchEntry::THREADS_KERNEL_LINES`, `kernel_line_bottom_half` | `false` and no-op: the kernel's own lines stay in the interrupt handler. All three ISAs set it: a controller that loses an edge arriving on a masked line says so with `IrqChip::loses_masked_edge`, and such a line stays open while its thread serves it |
| `ArchEntry::pmm_floor` | The end of the kernel image |
| `ArchEntry::reserve_firmware_table` | No-op (`early_main` reserves a device tree itself) |
| `Cpu::qos_max_partition`, `set_qos_tag` | 0 and `false`: no partition tagging |
| `Mmu::root_entries`, `pte_global_bit`, `asid_bits`, `contig_run_pages` and the contiguous-run helpers | Root table as large as `entries_per_table`, no global bit, no ASID bits, no contiguous runs |
| `Mmu::pte_accessed_bit`, `accessed_in_hardware` | No Accessed bit (aging does nothing), and the software model |
| `Hypervisor::can_enter`, `enter` | `false`, and `Exit::InvalidState` |

### Helper modules

| Module | Contents |
|---|---|
| `isa` | The extension policy model; see [Extension model](#extension-model). |
| `spin` | `SpinWait`, `CasOrder`, the boot-patch site keys, and the out-of-line slow paths `lock_slow32` and `tas_slow32`. |
| `tlb_req` | A remote fence by IPI, what x86_64 and riscv64 share: one request in flight, a CPU that leaves, how long to wait for an answer |
| `tlb_gen` | Per-hart TLB generation, so an address-space switch can skip a flush when no shootdown was missed (Kconfig `TLB_RETAIN`); the per-generation ASID table; the optional per-address-space `CpuSet` (`TLB_SPACE_MASK`), stored at the `NR_CPUS` ceiling and scanned up to the detected CPU bound. An unrepresentable hart invalidates the record until rollover. |
| `contig` | ISA-neutral arithmetic for runs of contiguous level-0 leaves (aarch64 contiguous hint, riscv64 Svnapot). x86_64 reports run length 0. |
| `entropy` | The CPU entropy instruction as a seed source: `CpuSeed`, `CpuCredit`. |
| `aging` | The one Accessed-bit walk behind `Mmu::harvest_accessed` and `resolve_accessed_fault` (page aging): user leaves only, atomic read-modify-write, a contiguous run or a block is one unit. |
| `pmu` | `Pmu`, `PmuCaps` and the wrap-safe `delta` of two counter reads. |
| `kaslr` | The shared half of virtual KASLR (Kconfig `KASLR`): the policy, the slide choice, the relocation walk and the device-tree seed, panic-free so the boot can run them before relocation. |
| `lat` | Masked-window tracer bookkeeping, compiled only with the `lat-trace` feature. |

Source: `arch/api/src/lib.rs`, `contract.rs`, `isa.rs`, `spin.rs`, `tlb_gen.rs`, `contig.rs`, `entropy.rs`, `aging.rs`, `pmu.rs`, `kaslr.rs`, `lat.rs`.

### Boot hooks

`ArchEntry` is implemented by the kernel (`kernel/src/entry/<isa>/arch_entry.rs`), not by the ISA crates, because the hooks drive kernel subsystems. The kernel instantiates it as the zero-sized constant `ARCH_ENTRY` in `kernel/src/main.rs`, so a call through it compiles to the hook body. The shared early boot (`kernel/src/boot/early.rs`) owns the step order and log lines and calls the hooks at the points where ISAs differ.

| Step group | Hooks |
|---|---|
| Before and around the console | `pre_console`, `trap_init`, `boot_banner` |
| Firmware table | `firmware_table`, `kernel_cmdline`, `boot_partition`, `firmware_memory`, `firmware_done`, `reserve_firmware_table`, `pmm_floor` |
| Interrupt controller and timer | `irqchip_probe`, `timer_probe`, `irq_trigger_controller`, `irq_triggers`, `irqchip_init`, `irq_enable_early`, `console_irq`, `msi_hooks`, `irq_routing_init`, `timer_init` |
| CPU features | `cpu_features` |
| Memory map | `kernel_mmio_windows`, `mmu_enabled`, `restrict_low_half`, `verify_guards`, `post_heap`, `map_late_mmio` |
| Patching and self-tests | `boot_patch`, `boot_selftests` |
| SMP | `smp_probe`, `wake_secondaries`, `enter_scheduler`, and the secondary-CPU hooks `secondary_tlb_online`, `secondary_irq_init`, `secondary_timer_init`, `secondary_publish_online` |
| vDSO clock | `timebase_hz`, `vdso_clock`, `vdso_counter_scale` |

`ArchPlatform::user_elf_flags` is what an ELF may say in `e_flags` and still run in ring 3: on riscv64 compressed code, double-float where every hart has F and D, TSO where every hart has Ztso; 0 on the other two, whose psABIs define no flag. The loader refuses an image with any other bit.

`ArchPlatform::user_half_end` is one past the last address ring 3 may be given above the board's user ceiling: on x86_64
the end of the lower half at the paging depth of the boot, 0 (nothing) on riscv64 and aarch64, whose lower half holds
device windows at their physical addresses.

A device window is mapped and dereferenced at its own physical number, so `ArchPlatform::DEVICE_REACH` bounds it (38 bits on riscv64, the `TTBR0_EL1` range of the granule on aarch64, 47 bits on x86_64). `vmm::map_mmio_region` refuses a window past that, or one with a page where the table already holds another frame or another memory type, and maps nothing of it; a PCI host bridge whose ECAM is refused is not enumerated. A framebuffer the firmware placed goes in the RAM map, so `ArchPlatform::RAM_MAP_REACH` bounds it: 38 bits on riscv64, the linear map of the granule on aarch64, 46 bits on x86_64.

A secondary CPU loads the boot CPU's translation root and controls and never writes a table another CPU walks; one whose committed facts differ from the boot CPU's is parked before it schedules (`refuse_if_it_differs`, `kernel/src/boot/smp.rs`). On x86_64 the facts include each of SMEP, SMAP and UMIP whose Kconfig policy is `require` (the Hardened, Separation and Confidential postures default SMAP and UMIP to it), so a CPU that lacks one stays offline. It then sets its own protection registers and reads them back: a CPU whose `EFER.NXE`, `CR4.PCIDE` or `CR4.SMAP` differs from the boot CPU's stays offline, and so does one that differs in any other protection under Kconfig `X86_AP_PROTECTION_REQUIRED`. On riscv64 each hart runs the probes of the extensions the boot selected (`arch/riscv/src/ext/commit.rs`) and the `satp` mode probe (each mode from Kconfig `RV_SATP_MAX_*` down is written and read back; one that does not keep the mode the kernel runs stays offline), and a hart whose device-tree ISA lacks the baseline level or a `require`d extension never becomes a CPU of the boot (`azos_dtb::dtb_drop_harts`); the boot hart in that case stops the boot with the `[ISA]` refusal. On aarch64 it walks the boot CPU's identity tables, writes `TCR_BOOT_VALUE` as it attaches the upper half, and halts if it lacks a translation control the boot CPU set (`kernel/src/entry/aarch64/mod.rs`); the facts are the pointer-authentication algorithm, which must be the same, and every extension the kernel patches in, runs on any CPU or uses as a protection (`features::shared`), each unless its Kconfig policy is `n`. An extension only ring 3 uses does not keep a CPU out: the shared hwcap word drops it. On riscv64 it installs the kernel root the boot CPU published at paging-on (`AZOS_RV64_KERNEL_SATP`) before its stack or any Rust, and parks if none was published; a slid image uses the boot root only for the jump to its slid address (`kernel/src/entry/riscv64/asm/boot.S`).

`MsiHooks` is the table of MSI vector ops (`supported`, `alloc`, `free`, `enable`, `message`) the kernel installs once into the ring-3 line table; `message` takes the requester id of the function that will write the message (`MSI_RID_NONE` when the caller cannot name it): riscv64 routes an identity through the function's MSI window behind an IOMMU and ignores it on a machine without one, aarch64 maps an event of that function in the ITS (so `MSI_RID_NONE` gets no message), x86_64 binds a remapping-table entry to it once interrupt remapping is on; the wired lines go through the `IrqChip` contract (`azos_irq`) instead, with one zero-sized implementer per ISA, chosen at build time (`azos_irq::CHIP`). `FirmwareMemory` is the RAM and CPU summary `firmware_memory` returns: one span, holes included, and who named it (`MemorySource`): the firmware; Kconfig `RAM_SIZE`, only with `BOOT_RAM_FALLBACK`, and always checked against the image and the device windows; or nobody, and the boot stops. x86_64 never assumes any: each of its boot protocols carries a memory map.

A device tree's RAM is read once into `azos_dtb::BootMemMap` (`crates/drivers/dtb/src/dt_memory.rs`): every enabled `/memory` bank, the header's memory reservation block and every enabled `/reserved-memory` child with a `reg`. `kernel/src/boot/dt_ram.rs` applies it before the first allocation:

- The span starts at the bank that holds the kernel image and ends at the highest bank whose frame descriptors fit in the image's bank; RAM left out is logged.
- The descriptors go past the image, clear of the device tree and of every reservation.
- Holes and reservations leave the page allocator. Holes and `no-map` ranges also leave the direct map; the boot reads the table back and stops if one is still there. `reusable` ranges stay reserved.
- aarch64's bootstrap maps take the whole gigabyte the image is in for RAM before the tree is read; as soon as it is, what is not RAM there becomes Device in the identity map and leaves the upper half, and the maps of the RAM past it skip the blocks no bank reaches. A Normal mapping of a device lets the CPU read ahead into its registers.
- The hardware bus refuses a ring-3 window over any bank or reservation, and the aarch64 EL2 monitor maps only the banks as RAM.
- A tree that is damaged, or has a reservation the boot cannot read or store, stops the boot: a dropped reservation would hand out memory the firmware uses.

On x86_64 the E820, Limine or UEFI map plays this part (`arch/x86_64/src/firmware/bootinfo.rs`).

Source: `arch/api/src/contract.rs`, `kernel/src/boot/early.rs`, `kernel/src/boot/smp.rs`, `kernel/src/main.rs`.

## The facade

`azos_arch` selects one ISA crate by `target_arch` and re-exports everything in it (`pub use azos_arch_<isa>::*`). It also gives the active implementation a uniform name:

- `azos_arch::ARCH` is the zero-sized singleton (`RISCV64`, `AARCH64` or `X86_64_ARCH` in the ISA crates).
- `azos_arch::ArchImpl` is its type, for associated items such as `<ArchImpl as Mmu>::PAGE_SIZE`.

```rust
use azos_arch::{Interrupts, ARCH};
let prev = ARCH.disable_all();
// critical section
ARCH.restore(prev);
```

Every method on the singletons is `#[inline]`, so a call through `ARCH` is static: no `dyn`, no table.

Selection rules:

- Each ISA is selected by `target_arch`. The aarch64 and x86_64 branches also require `target_os = "none"`, so a host `cargo test` on an aarch64 or x86_64 machine does not pull in the bare-metal port.
- The cargo feature `stub` selects `azos_arch_x86_64` on any target. Off x86_64 its contract methods are `todo!()`s naming the x86 mechanism, so a shared crate that reaches past the contract fails to check under `stub`.
- A bare-metal target with no port hits a `compile_error!` instead of getting an empty facade.

Callers can also reach ISA modules the facade re-exports (`cpu`, `mmu`, `irq`, `ext`, and so on) directly. The facade lint below tracks and ratchets those references.

Source: `arch/facade/src/lib.rs`, `arch/facade/Cargo.toml`.

## Extension model

Each ISA has a baseline level and a list of optional extensions. The baseline is the only thing code generation assumes; each extension is a three-way `make config` choice.

| Policy (`ExtPolicy`) | Kconfig member | Meaning |
|---|---|---|
| `Never` | `<EXT>_NEVER` | Never used, even if the CPU has it. The path is compiled out or never selected, and the vDSO hwcap word hides it. |
| `Probe` | `<EXT>_PROBE` (the usual default) | Compiled in; used only if the boot probe finds it, with a fallback otherwise. |
| `Require` | `<EXT>_REQUIRE` | Part of the baseline. Code may assume it; the boot refuses a CPU without it. |

The defaults follow the baseline and the board: an extension the selected baseline level includes defaults to `REQUIRE` (for example `X86_AVX2` at `x86-64-v3`, `A64_LSE` above `armv8.0`, `RV_V` at `rv64gcv`), a board that lacks one defaults it to `NEVER` (for example `A64_PAUTH` on `BOARD_RPI5`), and `RV_V` below `rv64gcv`, `X86_LA57`, and `RV_H` without a hypervisor default to `NEVER`. The default baselines are `rv64imac` (`rv64gc` on VisionFive 2, `rv64gcv` on K1), `armv8.0` (`armv8.2` on Raspberry Pi 5) and `x86-64-v2`.

At boot each policy is combined with the probe result into an `ExtState`: `Off`, `Present`, `Absent`, `Required` or `Missing`. `ExtPolicy::gate(present)` is the selection input a code path uses (the hardware's answer unless the policy is `Never`). The boot prints one line, `[ISA] baseline=<level> <name>=<state> ...`, with `n`, `probed-present`, `probed-absent`, `required` or `MISSING` per extension. A `Missing` extension, or a CPU below the baseline level, produces an `[ISA] FATAL:` refusal that names the Kconfig symbol to change.

The per-ISA tables live in `azos_arch_api::isa::{riscv64, aarch64, x86_64}` as `ExtPolicy` constants built from the generated `azos_limits` constants. Every ISA's table compiles on every build; an unselected ISA's choices read as `Probe` and nothing consumes them.

| ISA | Baseline levels | Extension policies (names in `isa.rs`) |
|---|---|---|
| riscv64 | `rv64imac`, `rv64gc`, `rv64gcv`, `rva22s64`, `rva23s64` | `ZICBOZ`, `ZICBOM`, `SSTC`, `SVPBMT`, `SVNAPOT`, `SVADU`, `SVINVAL`, `ZBA`, `ZBB`, `ZBS`, `V`, `AIA`, `ZAWRS`, `ZACAS`, `ZIHINTPAUSE`, `ZKR`, `H`, `SSQOSID`, `CBQRI`, `SENVCFG`, `PMU` |
| aarch64 | `armv8.0` to `armv8.5` | `LSE`, `PAN`, `CRC32`, `PAUTH`, `BTI`, `GCS`, `POE`, `S1PIE`, `MTE`, `SVE`, `AES`, `PMULL`, `SHA2`, `RNG`, `E0PD`, `WFXT`, `TLBIRANGE`, `HAFDBS`, `PMU`, `MPAM`, `SPECRES`, and the speculation mitigations `MIT_SPECTRE_V2`, `MIT_SSB`, `MIT_BHB`, `MIT_MELTDOWN` |
| x86_64 | `x86-64`, `x86-64-v2`, `x86-64-v3`, `x86-64-v4` | `SSE4_2`, `POPCNT`, `XSAVE`, `AVX`, `AVX2`, `BMI1`, `BMI2`, `FMA`, `MOVBE`, `AVX512F`, `AVX512BW`, `AVX512CD`, `AVX512DQ`, `AVX512VL`, `AES`, `PCLMULQDQ`, `SHA_NI`, `RDRAND`, `RDSEED`, `ADX`, `FSGSBASE`, `PCID`, `INVPCID`, `INVLPGB`, `SMEP`, `SMAP`, `UMIP`, `PKU`, `LA57`, `CET_IBT`, `CET_SHSTK`, `XSAVEOPT`, `XSAVES`, `X2APIC`, `TSC_DEADLINE`, `INVARIANT_TSC`, `GBPAGES`, `WAITPKG`, `SPLIT_LOCK`, `SVM`, `VMX`, `PMU`, `RDT`, `IBPB`, `L1D_FLUSH`, and the mitigations `MIT_MELTDOWN`, `MIT_L1TF`, `MIT_MDS_TAA`, `MIT_RFDS`, `MIT_GDS`, `MIT_SPECTRE_V2`, `MIT_BHI`, `MIT_RETBLEED`, `MIT_SRSO`, `MIT_ZENBLEED` |

On riscv64 the console is the UART the device tree names. Kconfig `RV_DBCN_*` adds the firmware's own (SBI 2.0 `DBCN`, one byte per call, output only): `fallback` when the tree names none this kernel drives, `always` for bring-up; the hardened levels leave it off. With `RV_MISALIGNED_KILL` each hart asks SBI 3.0 firmware (FWFT) to hand it ring 3's misaligned accesses, and they end the task with `Alignment`; a hart that does them in hardware never traps, and older firmware goes on emulating them.

On riscv64 an IPI and a remote fence are firmware calls (SBI `IPI`, `RFENCE`). Kconfig `RV_IPI_IMSIC` makes them stores to the target hart's IMSIC file (`arch/riscv/src/ext/ipi.rs`): one identity, the one after the APLIC's sources, says "look at your mailbox", and the mailbox says whether it is a wake or a fence. A fence waits in memory for every target's answer, through the request protocol x86_64 uses (`azos_arch_api::tlb_req`). The firmware fences a hart that has its interrupts off and the IMSIC does not, so a hart that waits for a lock with its interrupts off answers from the wait (`SpinWait::wait_service`), and `ArchPlatform::tlb_remote_flush_masked_ok` is false.

On riscv64 `SVADU` is not a plain device-tree probe. `svadu` alone means the hardware updates A and D from reset. `svade` on any hart beside it means the update is off, and each hart asks for it with SBI FWFT `PTE_AD_HW_UPDATING` (`mmu::svadu_select` on the boot hart, `mmu::svadu_hart_init` on the others and after a resume). One refusal leaves every hart on the software update.

### Probe sites that rewrite themselves

A `Probe` extension that replaces a hot-path instruction (compare-and-swap, a wait hint, a relax hint) is a boot-once patch site. `SpinWait` documents the table:

| ISA | `cas32` / `cas64` | `wait_hint*` | `cpu_relax` |
|---|---|---|---|
| riscv64 | Zacas `amocas` | Zawrs `lr` + `wrs.nto` | `pause` (Zihintpause) |
| aarch64 | LSE `CAS` | `sevl` / `wfe` / `ldaxr` / `wfe`, the last a `wfet` with a counter deadline under `A64_WFXT` | `isb` |
| x86_64 | `lock cmpxchg` | WAITPKG `umonitor` / `umwait` | `pause` |

The provided `SpinWait` bodies are the fallback every ISA has without the extension (`core::sync::atomic`, a relax loop); an ISA overrides what it has a better instruction for. Under `Never` only the fallback is compiled. Under `Require` the extension is inlined with no branch. Under `Probe` (riscv64, aarch64) each use is a site in the `.azos_keys` section, linked as the safe form and rewritten once on the boot CPU, before secondaries start, if the probe found the extension (`ArchEntry::boot_patch`, `kernel/src/boot/spin_patch.rs`, site keys `SITE_KEY_CAS`, `SITE_KEY_WAIT`, `SITE_KEY_RELAX`). After boot a probe site costs what a `Require` site costs. x86_64's WAITPKG (the contended wait only) tests a boot-set flag instead. The exchange (`swap32`, `swap64`) is `amoswap` on riscv64, `xchg` on x86_64, and an `ldaxr`/`stxr` loop on aarch64 (LSE `swp` under `A64_LSE`). Callers never name an ISA. Orderings are explicit (`CasOrder`: relaxed, acquire, release, acquire-release) and never sequentially consistent.

`SpinWait::order_device_writes` runs before the store that frees any kernel lock (`SpinLock`, `Mutex`, the PLIC and UART locks): register writes made under the lock reach the device before the next holder's. riscv64 needs it, because its fences and release stores leave device I/O out: the write accessors in `arch/api/src/mmio.rs` mark the CPU, and the release issues `fence o,w` only if the mark is set. The context switch publishes the outgoing task with `fence iorw,w`, so a mutex holder that changes CPU takes its device writes along. On aarch64 (`stlr`) and x86_64 the release store already orders them and the method is empty. Ring 3 has no such step: a driver there orders its own registers (`azos_dma::order`).

Source: `arch/api/src/isa.rs`, `arch/api/src/spin.rs`, `config/arch/Kconfig.isa`, `kernel/src/boot/spin_patch.rs`.

## Per-ISA layout

`tools/lint/arch_layout_lint.py` holds a required set of modules for four directories. A module outside that set must sit under `ext/` (ISA-only code goes there), except in `cpu`, where the rest is the core's own. Where an ISA does not have a required module, or keeps an extra module outside `ext/`, the lint lists the exception with its reason; the tables below give the required set and then those exceptions.

| Directory | Required modules |
|---|---|
| `arch/<isa>/src` | `api_impl`, `cache`, `cpu`, `ext`, `firmware`, `fork_regs`, `fp`, `irq`, `lat_hook`, `mmu`, `platform_impl`, `pmu`, `seed`, `smp`, `spin`, `timer`, `tlb`, `trap`, `user_fp` |
| `arch/<isa>/src/cpu` | `errata`, `features` |
| `kernel/src/entry/<isa>` | `arch_entry`, `asm`, `board_map`, `boot_hooks`, `ext`, `fp`, `irq`, `resume`, `smp`, `trap` |
| `kernel/src/entry/<isa>/asm` | `boot.S`, `context_switch.S`, `trap_entry.S` |

A module name is the stem of `foo.rs` or `foo.S`, or a directory `foo/`.

**Required modules an ISA lacks** (`ALLOW_MISSING`):

| ISA | Directory | Missing module | Reason |
|---|---|---|---|
| riscv64 | ISA crate | `fork_regs` | The fork snapshot is the trap frame's own `[u64; 32]` register file (`azos_sched::task::UserRegs`), handed over as it is (`ArchFrame::SNAPSHOT_REGS = false`) |
| riscv64 | ISA crate | `smp` | Secondary harts start from `kernel/src/entry/riscv64/smp.rs` (SBI HSM `hart_start`) |
| riscv64 | ISA crate | `timer` | The timer is the CLINT/ACLINT in `irq/clint.rs` |
| riscv64 | `cpu` | `features` | S-mode has no identification registers: `crates/drivers/dtb` reads the ISA string and the entry's `boot_hooks.rs` judges it |
| riscv64 | kernel entry | `fp` | FP state is saved by the ISA crate's `fp` and `context_switch.S`; no entry hook |
| aarch64 | kernel entry | `board_map` | The windows come from `arch/aarch64/src/ext/board_map.rs` (`azos_arch::ext::board_map`) |
| x86_64 | ISA crate | `cache` | x86 DMA is cache-coherent; no maintenance operations to host |
| x86_64 | kernel entry | `board_map` | The memory map comes from Limine (`entry/x86_64/ext/limine.rs`) and ACPI, not a board table |

**Extra modules outside `ext/`** (`ALLOW_EXTRA`):

| ISA | Module | Note in the lint |
|---|---|---|
| aarch64 | ISA crate `sysregs` | System register accessors, kept at the crate root: its uses span the kernel, mm, sched and the host suites |
| riscv64 | `asm/context_switch_rvv.S` | The RVV context-switch variant (`rvv` feature) |
| x86_64 | `asm/ap_entry.S` | The AP long-mode entry (SIPI start) |

ISA-only modules otherwise sit in each ISA's `ext/`:

| ISA | ISA crate `ext/` | Kernel entry `ext/` |
|---|---|---|
| riscv64 | `pmp`, `hv`, `napot`, `ssqosid`, `qos`, `senvcfg` | `hv`, `zicboz` |
| aarch64 | `hv`, `mitigations`, `qos`, `sha2_ce`, `tlbi_range`, `wfxt` | `hv_vectors`, `its_route` (feature `pci`), `pan_patch`, `rpi_mbox` (feature `thermal`), `selftests` |
| x86_64 | `hv`, `hybrid`, `mitigations`, `qos`, `retpoline`, `splitlock` | `cpu_init`, `hv`, `hybrid` (feature `energy`), `limine` (feature `x86-limine`), `thermal_hw` (feature `thermal`) |

Each ISA crate's `lib.rs` also re-exports the contract (`pub use azos_arch_api::{...}`), so a caller written against `azos_arch` sees the same names on every ISA. On x86_64 the hypervisor module is declared as `hv` at the crate root with `#[path = "ext/hv/mod.rs"]` and re-exported as `azos_arch::HvImpl`, because it builds on the crate's `mmu` module.

Source: `arch/*/src/lib.rs`, `arch/*/src/ext/mod.rs`, `kernel/src/entry/*/ext/mod.rs`, `tools/lint/arch_layout_lint.py`.

## Generic trap layer

What the kernel does when the hardware traps is written once in `crates/core/syscall/src/trap/` (`azos_syscall::trap`) and instantiated per ISA by generics. A build has one frame type and one services type, so there is one instantiation of each function and no virtual call on the syscall path. The same sources compile on the host against fake frames and services (`tests/host/trap-tests`). The services traits and the types they return are the syscall contract crate, `crates/core/syscall-api/src/services.rs`: `SyscallServices`, `FaultServices`, `IrqServices`, `EntryKind`, `Cow`, `Demand`, `Disposition`.

| File | Policy |
|---|---|
| `syscall.rs` | The syscall flow `enter` and its `prologue` (entry tracepoint, entry counted by foundational case in the running domain, and the domain's pledge mask) |
| `fault.rs` | Page-fault policy `page_fault`, exception policy `exception`, the fatal tail `fatal_note` |
| `irq.rs` | The interrupt bracket `arm`, the shared tick work `tick_work`, the reschedule point `resched_exit` and the per-CPU `Resched` flags |
| `kernel.rs` | `Kernel`, the one implementation of the services over scheduler, memory manager, tracer and console; `ArchFrame`; the static `RESCHED` |
| `crash.rs` | The ring-3 crash dump (cargo feature `crashdump`) |

`syscall.rs`, `fault.rs` and `irq.rs` are in the syscall crate (`crates/core/syscall/src/trap/`); `kernel.rs` and `crash.rs` are in `kernel/src/trap/`, which also holds the foreign-ABI return work.

`syscall.rs`, `fault.rs` and `irq.rs` name nothing outside `core`, `azos_abi`, `azos_limits`, `azos_arch_api` (`Frame` and `TrapClass`, the arch contract in `arch/api/src/frame.rs`) and `azos_syscall_api`; everything else they need is a method of a services trait, implemented once in `kernel.rs`.

**What an ISA supplies.** `Frame` (`azos_arch_api`, implemented by the ISA crate for a frame it owns, as `azos_arch_riscv64` does) is the decode: `class`, `came_from_user`, `fault_cause`, `fault_addr`, `fault_is_write`, `fault_is_fetch`, `pc`, `syscall_number`, `syscall_arg`, `set_syscall_return`, `skip_syscall`, `hw_error` (the hardware error an exception reports, `arch/api/src/ras.rs`), `user_kill_status` (the `FaultKind` a task ends with, `None` when the fault is not the task's). `ArchFrame` adds the parts that name kernel types: the register dump `print` and `print_kernel_fault` (reached through `FaultServices::print` and `print_kernel_fault`), how the IPC fast path reads the frame, how the argument list and the fork snapshot are built, how an `exec` frame is laid out, how signals are delivered. The assembly stub (`asm/trap_entry.S`, with its control-flow landing pads), the cause decode and the interrupt controller (`irq.rs`: claim, end-of-interrupt, the line ladder) stay in `kernel/src/entry/<isa>/`. ISA-specific cases come back through `FaultServices::arch_page_fault`, which returns whether it handled the fault, and `arch_exception`, which returns a `Disposition` (`Resume`, `Default`, `Fatal`, `Kill`).

**Rules the policy implements.**

- Syscall flow, in order: interrupts on; the seccomp filter verdict; the prologue, whose pledge mask can refuse the call (`Denied` for a native task); the call (a number-only shortcut, the IPC fast path, or the dispatch); result, exit tracepoint and the step over the trap instruction; at the return to user mode, an `exec`'s new frame and signal work. A Linux task's number is not in the native table, so its entry is counted in slot 0 with no case.
- Faults: a fault from user mode kills that task, never the kernel; a fault from the kernel is fatal. A page fault from user mode tries copy-on-write (for a write), then demand paging, then setting the Accessed bit on a CPU that does not set it in hardware (`FaultServices::accessed`); what none resolves ends the task with `SIGSEGV`. A fault that lost a race to another install (the leaf now allows the access, judged as a read, a write or an instruction fetch: `azos_abi::fault::Access`) is retried, not the task's; a fetch from a mapped page that is not executable is the task's fault.
- Hardware errors: the ISA decodes one into a severity, who was running and, when the report names it, the user address of the bad memory; `HwError::action` decides the same way everywhere. An error nothing consumed is recorded and passed over. One that user code was about to consume ends that task with `HardwareError`, its frame taken out of service first. A frame that a report from the kernel's own context names goes later, from the reclaim task, and a corrected one only once it wears out (`MM_RETIRE_CORRECTED`). A port that watches a memory object (`PORT_SRC_OBJECT`) hears when a frame of it goes. With `RAS_USER_COPY`, one the kernel's copy out of a user's frame meets ends that copy instead (`ArchPlatform::user_copy`, `user_copy_recovery`): the call answers as for a bad address and the frame goes. Any other in the kernel, or of unknown extent, halts as any fatal fault does. x86_64 makes one report for each machine-check bank that holds an error, from the #MC handler, from the corrected-error interrupt or from a sweep of the banks (`X86_MCA`); a check no bank explains halts.
- Interrupts: a handler runs on the hart's interrupt stack and may only raise the reschedule flag (`Resched::request`); `resched_exit` spends it from the entry assembly once `sp` is back on the interrupted task's own stack.

Source: `arch/api/src/frame.rs`, `crates/core/syscall/src/trap/{mod,syscall,fault,irq}.rs`, `kernel/src/trap/{mod,kernel,crash,foreign}.rs`; per-ISA `kernel/src/entry/<isa>/trap.rs` and `asm/trap_entry.S`.

## Lints

Four scripts under `tools/` keep the structure above from eroding. Each has a `--self-test` mode that builds synthetic violations and fails unless every rule turns the lint red. Each exits non-zero on a finding.

| Script | What it checks |
|---|---|
| `tools/lint/arch_cfg_lint.py` | Shared code must neither vanish on a new ISA nor reach past the facade. Two ratchets. |
| `tools/lint/arch_layout_lint.py` | The three ISAs expose the same module set (table above). |
| `tools/lint/trap_lint.py` | Dispatch logic stays in `crates/core/syscall/src/trap/`, out of `kernel/src/entry/<isa>/`. |
| `tools/lint/cpu_ceiling_lint.py` | The CPU ceiling lives in one symbol, `azos_limits::NR_CPUS` (the Kconfig `NR_CPUS`). |

### `arch_cfg_lint.py`

**Part 1: `cfg(target_arch)` branches that vanish.** A positive `target_arch` guard outside the arch crates (an outer `#[cfg]`, an inner `#![cfg]`, or an `if cfg!(..) { }` without `else`) is a violation unless it is covered by one of:

- a predicate that mentions `target_arch` under `not(...)` (it is the else branch);
- a chain of adjacent sibling items, each guarded by a `target_arch` cfg, where some member is an else branch or contains `compile_error!`;
- a file-level `compile_error!` guard for unknown ISAs;
- a `cfg!(..)` used as a value, or as an `if` condition with an `else`;
- a `// arch-only: <why>` comment directly above it, recording a reviewed decision that the code has no counterpart elsewhere.

A `riscv64` / `aarch64` pair is not a complement: it vanishes on x86_64. `cfg_attr` is exempt. Files that build for one ISA only (`kernel/src/entry/<isa>*`, `<isa>_*.rs`) are exempt.

**Part 2: facade bypass.** A facade reference is a path `azos_arch::<module>...` whose module is not present on all three ISA crates (`csr`, `sbi`, `rvv`, `sysregs`, `gic`, `mpidr`, `fp_state`, `fpu`, `hw`, `cbo` and so on), or `irq::<chip>` (`irq::plic`, `irq::gic`, `irq::apic`), or anything under `ext::`. The module sets are read by name from each arch crate's `lib.rs` and `irq/mod.rs`, so a rename inside an arch crate moves nothing. `use azos_arch::{..}` groups count one per leaf, and `use azos_arch::csr;` counts the import and each later use.

**Ratchet.** `tools/lint/arch_cfg_lint.baseline` lists per-file counts for each part (the `[facade]` section holds part 2). A file above its count, or a file not listed with any violation, fails. A file below its count passes and is reported. `--update-baseline` lowers the cfg counts and refuses to raise any; `--update` rewrites the facade section and may raise a count, as the explicit step after a rename.

| Invocation | Effect |
|---|---|
| `python3 tools/lint/arch_cfg_lint.py` | Both ratchets |
| `... --facade` | Facade ratchet only |
| `... --list [PATH]`, `--list-facade [PATH]` | Every violation or facade reference, with line |
| `... --update-baseline`, `--update` | Rewrite the cfg part (lower only) or the facade part |
| `... --self-test` | Canaries on built fixtures |

### `arch_layout_lint.py`

Compares the module sets of the directories in the [Per-ISA layout](#per-isa-layout) table. It fails when:

1. a required module is missing on an ISA and the gap is not in `ALLOW_MISSING`;
2. an `ALLOW_MISSING` row is stale (the module exists, is not required, or names an unknown ISA);
3. a module outside the required set sits at the top level of a directory instead of under `ext/`, and is not in `ALLOW_EXTRA` (`cpu` is not held to this);
4. an `ALLOW_EXTRA` row is stale (the module is gone, or is required now);
5. an arch or entry directory has no `ext/`.

Every allowlist row carries its reason, and the lint turns red when a row stops being true, so a gap that closes must be deleted from the list.

### `trap_lint.py`

Fails when:

1. a source in `kernel/src/entry/<isa>/` names a syscall number (`SYS_*`);
2. an entry source calls the fault policy (copy-on-write and demand-paging handlers, the kill and fatal-tail functions) or the syscall filter and dispatch entry points;
3. a syscall number in `crates/core/abi/src/syscall_nr.rs` has no foundational case row in `SYSCALL_CASE` (`CASE_AUTHORITY` or `CASE_BLOCK_WAKE`), or a row names a number that does not exist, or a row's case is not one of the two;
4. one of the host-testable files (`syscall.rs`, `fault.rs`, `irq.rs`, `foreign.rs`) names a kernel crate: they may name `core`, `azos_abi`, `azos_limits`, `azos_arch_api` and `azos_syscall_api` only.

Comments and string literals are not scanned. A line meant to break a rule anyway carries `trap-lint: ok` in a trailing comment.

### `cpu_ceiling_lint.py`

Every per-CPU table of an ISA crate (the aarch64 index-to-MPIDR map, its break-before-make survey and the hypervisor's redistributor cache, the x86_64 Limine CPU list) is sized by `azos_limits::NR_CPUS`, and a set of CPUs is an `azos_percpu::CpuMask` (`CpuSet<W, N>`; `AtomicCpuMask` for a set filled while CPUs come up), never a bare `u64`. A copy of the ceiling kept as a literal is a number someone raises in one place and not in the other. A CPU id at or past the ceiling is refused or ignored by the table, and a survey that waits for it stays in its safe state. The pure parts take their widths as const generics so host tests run them wider than the build.

Fails when code under `arch/`, `crates/` or `kernel/` declares `const <NAME>: usize = <numbers only>;` with a name ending in `CPUS`, `HARTS` or `NCPU` (or `CPUS_MAX`) and a value of 16 or more. Smaller values are board or test counts; a `#[cfg(test)]` module and `tests/` directories are not scanned. `tools/lint/cpu_ceiling.baseline` lists the copies that remain (path, name, count); a copy not listed, a count above the listed one and a listed copy that is gone all fail, so the list only shrinks.

Source: `tools/lint/arch_cfg_lint.py`, `tools/lint/arch_cfg_lint.baseline`, `tools/lint/arch_layout_lint.py`, `tools/lint/trap_lint.py`, `tools/lint/cpu_ceiling_lint.py`, `tools/lint/cpu_ceiling.baseline`, `tools/gate/ci_check.sh`.
