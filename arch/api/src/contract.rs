// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The rest of the arch contract: what both ISAs share beyond the five
//! original traits, as REQUIRED methods (no defaults), so a new ISA learns
//! what it must provide from the compiler, not from a grep.
//!
//! Two traits, split by who implements them:
//!
//! * [`ArchPlatform`] — ISA primitives the shared crates need (cache and TLB
//!   maintenance for code writes, user page-table roots, user-memory access
//!   windows, fast page zeroing). Implemented by each ISA crate, on the same
//!   zero-sized singleton as `Cpu`/`Mmu`/..., so every call through
//!   `azos_arch::ARCH` is `#[inline]` and static: no `dyn`, no table.
//! * [`ArchEntry`] — the kernel's boot sequence hooks. Implemented by the
//!   KERNEL (`kernel/src/entry/<isa>/`), not by the ISA crates, because the
//!   hooks drive kernel subsystems (allocator, device tree, scheduler). The
//!   kernel implements it on a kernel-local zero-sized type; `kernel_main`
//!   calls it through one `ARCH_ENTRY` constant chosen in exactly one `cfg`
//!   block with a `compile_error!` for any other ISA.

/// One native syscall entry of the vDSO code page, as this ISA encodes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VdsoSyscallEntry {
    /// The trap instruction and a return through the link register
    /// (riscv64 `ra`, aarch64 `x30`, x86_64 `r12`), padded with `fill`.
    pub code: [u8; 8],
    /// What fills the page outside the entries: a trap on this ISA.
    pub fill: u8,
    /// How far past the entry's first byte the trapping PC is when the
    /// trap is taken (`sepc`, `ELR_EL1`, `RCX`).
    pub trap_pc: u64,
}

/// ISA primitives shared crates call instead of reaching into an ISA module.
pub trait ArchPlatform: Send + Sync + crate::lazy_fp::UserFp {
    /// `true` when instruction fetch observes a data write only after the
    /// written D-cache lines are cleaned to the point of unification (aarch64);
    /// `false` when an instruction-fetch fence alone suffices (riscv64).
    /// A method returning a constant, not an associated const, for the
    /// reason `Mmu::levels` gives: callers reach the ISA through the `ARCH`
    /// value, never by naming its type. Both impls are `#[inline]`, so the
    /// clean loop a caller guards with it folds away.
    fn icache_needs_dcache_clean(&self) -> bool;

    /// Clean `[va, va + len)` of the data cache to the point of unification.
    /// A no-op where instruction fetch is coherent with data writes.
    ///
    /// # Safety
    /// `[va, va + len)` must be mapped in the current translation regime.
    unsafe fn dcache_clean(&self, va: usize, len: usize);

    /// Make every CPU's instruction fetch observe all data writes this CPU
    /// made before the call (local fence plus the remote broadcast).
    fn icache_sync_all(&self);

    /// The native syscall entry the vDSO code page repeats for every number
    /// (`azos_abi::vdso`, Kconfig SYSCALL_VDSO_ONLY).
    fn vdso_syscall_entry(&self) -> VdsoSyscallEntry;

    /// Invalidate the translation of the page holding `va` on EVERY CPU.
    fn flush_tlb_page_all(&self, va: usize);

    /// Can [`Self::flush_tlb_page_all`] run with interrupts masked, and does it
    /// reach every CPU? aarch64 (a broadcast TLBI) and riscv64 (an SBI remote
    /// fence, which waits in firmware) can; x86_64's shootdown is an IPI the
    /// other CPUs must take, so a caller with interrupts off must not wait for it.
    fn tlb_remote_flush_masked_ok(&self) -> bool { false }

    /// Zero `[va, va + len)` with the fastest primitive the CPU offers
    /// (cache-block zero where present, plain stores otherwise).
    ///
    /// # Safety
    /// `[va, va + len)` must be mapped writable and owned by the caller.
    unsafe fn zero_memory(&self, va: usize, len: usize);

    /// Fill `out` from the CPU's own entropy instruction, the one the boot
    /// selected for this ISA ([`crate::entropy`]: Zkr `seed`, FEAT_RNG
    /// `RNDRRS`, `RDSEED`/`RDRAND`). [`CpuSeed::NONE`](crate::entropy::CpuSeed::NONE)
    /// when none was selected (absent, Kconfig `n`, or not yet probed);
    /// otherwise the bytes filled, which may be short of `out.len()` when
    /// the source stops delivering within `ENTROPY_CPU_RETRIES`.
    fn cpu_seed(&self, out: &mut [u8]) -> crate::entropy::CpuSeed;

    /// The ISA's encoding of a user address-space root: what the user root
    /// register takes for table `root_phys` tagged `asid` (riscv64: a `satp`
    /// word; aarch64: the table PA, ASID applied at install).
    fn user_root_word(&self, root_phys: usize, asid: u16) -> usize;

    /// The ASID `word` (from [`Self::user_root_word`]) carries; 0 for the
    /// kernel's own root and on ISAs that do not tag.
    fn user_root_asid(&self, _word: usize) -> u16 { 0 }

    /// `word` with its ASID replaced by `asid` (same root).
    fn user_root_with_asid(&self, word: usize, _asid: u16) -> usize { word }

    /// Publish `word` as this CPU's user root for the shootdown scan, BEFORE
    /// the root register write (riscv64 `AZOS_HART_SATP`, x86_64
    /// `AZOS_HART_CR3`); a full fence follows. aarch64 shoots down by
    /// broadcast and publishes nothing.
    fn publish_user_root(&self, _word: usize) {}

    /// The key the per-address-space hart mask files `word` under: its root
    /// frame number (`root_phys >> 12`, the key a shootdown of `root_phys`
    /// looks up; `azos_arch_api::tlb_gen`, Kconfig `TLB_SPACE_MASK`). 0 on
    /// an ISA whose shootdown reaches every hart by itself (aarch64: TLBI
    /// ...IS) and needs no mask, and by default.
    fn tlb_space_key(&self, _word: usize) -> usize { 0 }

    /// The root frame number of `word` (`root_phys >> 12`): the key of the
    /// space's ASID record (`azos_arch_api::tlb_gen::SpaceTable::assign`,
    /// one ASID per address space), on every ISA that tags. Defaults to
    /// [`Self::tlb_space_key`]; aarch64, whose hart mask is off (key 0),
    /// overrides it.
    fn user_root_frame(&self, word: usize) -> usize { self.tlb_space_key(word) }

    /// Drop this CPU's entries of EVERY address-space tag, when the switch's
    /// own flush covers only the incoming one (x86_64: a CR3 write drops
    /// the incoming PCID only). A no-op where the switch flush is total.
    fn flush_tlb_all_contexts_local(&self) {}

    /// Install `word` (from [`Self::user_root_word`]) as this CPU's user
    /// root and flush this CPU's stale translations. A zero word leaves the
    /// current root in place on ISAs where zero is not a valid root.
    fn install_user_root_local(&self, word: usize);

    /// PT_PROTECTION: the leaf `word` tagged with the protection key the
    /// kernel-half pool carries (x86_64 PKS: key 1 in PTE bits 62:59). The
    /// word itself on an ISA with no supervisor key, and by default.
    fn pt_tag_leaf(&self, word: u64) -> u64 { word }

    /// Whether this CPU has the key hardware and the Kconfig policy lets the
    /// kernel use it. Pure: the answer is the same on every CPU of a system.
    fn pt_key_present(&self) -> bool { false }

    /// Program this CPU so a store to a tagged page faults (CR4.PKS and
    /// IA32_PKRS on x86_64). Per CPU: every CPU runs it, the boot CPU first.
    /// `false`: the CPU could not take it, and nothing was changed.
    fn pt_lock_this_cpu(&self) -> bool { false }

    /// Open the write window on tagged pages for this CPU: interrupts off,
    /// the key's write-deny lifted. Returns what [`Self::pt_window_close`]
    /// restores, so windows nest.
    fn pt_window_open(&self) -> u64 { 0 }

    /// Is this CPU denying writes to the pool now (the lock took and no window
    /// is open)? A readback, for the boot's checks and the ktests.
    fn pt_locked_this_cpu(&self) -> bool { false }

    /// Deny writes to the pool's key whatever a window below had opened, for
    /// the handlers that run on their own stack inside one (NMI, #MC). Returns
    /// the token for [`Self::pt_window_close`] on the way out; it never turns
    /// interrupts on.
    fn pt_window_shut(&self) -> u64 { 0 }

    /// Close a window [`Self::pt_window_open`] opened.
    fn pt_window_close(&self, _saved: u64) {}

    /// Where the kernel reaches RAM: `phys_to_virt(pa) == pa + this`. aarch64
    /// `KERNEL_VA_OFFSET` (TTBR1), x86_64 the direct map `DIRECT_MAP_BASE`,
    /// riscv64 0 (the identity). An associated const, unlike the methods:
    /// `phys_to_virt` is a `const fn`.
    const KERNEL_PHYS_TO_VIRT_OFFSET: usize;

    /// How far the image links above its load address: the RAM offset on
    /// aarch64 and riscv64 (one offset); on x86_64 the top 2 GiB
    /// (`KERNEL_VA_OFFSET`, -mcmodel=kernel), apart from the direct map.
    const KERNEL_IMAGE_OFFSET: usize;

    /// Does the kernel image run outside the RAM map, so that an image
    /// address is not `phys_to_virt` of its frames? Always on x86_64; on
    /// aarch64 and riscv64 once KASLR slid the image (decided at boot).
    fn image_is_separate(&self) -> bool;

    /// Is `va` in the image's own region (not the RAM map)? Every x86_64
    /// address at or above [`Self::KERNEL_IMAGE_OFFSET`]; on aarch64 and
    /// riscv64 an address in the KASLR image window.
    fn is_image_va(&self, va: usize) -> bool;

    /// The physical address of an image address ([`Self::is_image_va`]):
    /// x86_64 through the slide the boot recorded, aarch64 and riscv64
    /// through the KASLR image bias.
    fn image_to_phys(&self, va: usize) -> usize;

    /// Does `token` (an [`crate::InterruptState`] word, or the token of
    /// [`Self::irq_mask`]) say interrupts were enabled? riscv64 `sstatus.SIE`
    /// set, aarch64 `DAIF.I` clear, x86_64 `RFLAGS.IF` set.
    fn irq_token_enabled(&self, token: u64) -> bool;

    /// Mask interrupts with the fewest instructions the ISA has (riscv64
    /// `csrrci`, aarch64 `mrs` + `msr DAIFSet`, IRQ and FIQ), returning the
    /// previous word for [`Self::irq_unmask`]. The asm has no `nomem`, so the
    /// compiler keeps the caller's memory accesses inside the window. No
    /// latency-trace hook: a caller that needs one uses `disable_all`.
    fn irq_mask(&self) -> usize;

    /// Undo [`Self::irq_mask`], with interrupts still masked: put back the
    /// enable bit `token` had (riscv64 `csrs` of `SIE`, aarch64 the whole
    /// `DAIF`).
    fn irq_unmask(&self, token: usize);

    /// CPU `cpu` (logical) runs, or is about to be started to run, this
    /// kernel: the TLB shootdown's scan must cover it from now on (riscv64,
    /// x86_64). Nothing on aarch64, whose `TLBI ...IS` broadcast scans nobody.
    fn tlb_join(&self, cpu: usize);

    /// Take `cpu` out of the shootdown's scan (a stopped CPU never answers an
    /// IPI) and return the root word it had published, for [`Self::tlb_return`].
    fn tlb_leave(&self, cpu: usize) -> usize;

    /// Undo [`Self::tlb_leave`]: `cpu` publishes `word` again.
    fn tlb_return(&self, cpu: usize, word: usize);

    /// Can the firmware (riscv64 SBI HSM, aarch64 PSCI `CPU_OFF`) or the
    /// platform (x86_64: an APIC ID and the start trampoline) stop and start
    /// CPU `cpu` again?
    fn cpu_stop_available(&self, cpu: usize) -> bool;

    /// Stop the calling CPU keeping its context: [`Self::cpu_stop_resumed`] of
    /// the answer once it was started again, otherwise the refusal.
    ///
    /// # Safety
    /// Interrupts masked, the CPU's queues drained and its timers moved.
    unsafe fn cpu_stop_current(&self) -> isize;

    /// Is `r` (from [`Self::cpu_stop_current`]) "the CPU came back"?
    fn cpu_stop_resumed(&self, r: isize) -> bool;

    /// Does the firmware (or, on x86_64, the CPU's own parked flag followed by
    /// an INIT) say CPU `cpu` is stopped?
    fn cpu_confirm_stopped(&self, cpu: usize) -> bool;

    /// The ELF `e_machine` of the images this kernel runs: `EM_RISCV` (0xf3),
    /// `EM_AARCH64` (0xb7), `EM_X86_64` (0x3e).
    const ELF_MACHINE: u16;

    /// The user PC a syscall returns to, from the PC its trap recorded:
    /// riscv64 `sepc` is the `ecall` itself (+4); aarch64 `ELR_EL1` and
    /// x86_64 `RCX` are already past the instruction.
    fn syscall_resume_pc(&self, trap_pc: u64) -> u64;

    /// The kernel half lives in the user root's own top-level table (one
    /// root register), so kernel-only slots exist there: riscv64 Sv39. aarch64
    /// keeps the kernel in `TTBR1_EL1`; x86_64 merges below a four-level root.
    const KERNEL_HALF_IN_USER_ROOT: bool;

    /// The kernel's table is a root of its own that a task's root never
    /// reaches (aarch64 `TTBR1_EL1`): a task's root receives only the device
    /// windows, page by page, and no kernel entries are merged into it.
    const KERNEL_ROOT_SEPARATE: bool;

    /// Bytes below the aligned end of its stack slice that a kernel task
    /// enters: x86_64's SysV entry has `rsp` 8 mod 16, as after a `call`.
    const TASK_ENTRY_SP_BIAS: usize;

    /// Kernel memory can sit below the user ceiling: riscv64 with RAM at 0
    /// (K1), whose identity map owns the low addresses a user image would use.
    const KERNEL_BELOW_USER_CEILING: bool;

    /// The root word of a kernel task (`task_satp` with no user table), from
    /// the kernel's page table `kernel_pt` (0 before it exists). aarch64: 0,
    /// the sentinel the switch resolves ([`Self::KERNEL_ROOT_SEPARATE`]).
    fn kernel_task_root(&self, kernel_pt: usize) -> u64;

    /// The root boot publishes late for a CPU to leave a dying user table
    /// for (aarch64's device-only low-half root): `None` while unpublished,
    /// and the exit then leaves both tables to the reuse fallback. `Some(0)`
    /// where there is none to wait for.
    fn exit_root_published(&self) -> Option<usize> { Some(0) }

    /// Move this CPU off its user root before that table is torn down: onto
    /// `word`, the kernel task root, as [`Self::install_user_root_local`]
    /// does; aarch64 onto `published` ([`Self::exit_root_published`]) with no
    /// generation mark, and not at all while that is 0.
    fn leave_user_root_local(&self, word: usize, _published: usize) { self.install_user_root_local(word) }

    /// The root the CPU translates the kernel half through now (aarch64
    /// `TTBR1_EL1`); 0 where it is in the user roots.
    fn kernel_root_live(&self) -> usize { 0 }

    /// Before a task's first entry to user mode with root `word`: riscv64
    /// masks `sstatus.SIE` and publishes `word`, so the install the entry
    /// asm does next is one step with nothing between. A no-op elsewhere.
    fn user_entry_prepare(&self, _word: usize) {}

    /// The tag the riscv64 lean trap entry (Kconfig `SYSCALL_LEAN_ENTRY`)
    /// reads in the `regs[0]` slot of a user trap frame: "full save" for a
    /// task whose ABI preserves every register (`foreign`), else the lean
    /// path. 0 where there is none.
    fn user_frame_tag(&self, _foreign: bool) -> u64 { 0 }

    /// Where [`Self::user_frame_tag`]'s word goes, in bytes from the kernel
    /// stack pointer the first entry sets (riscv64 `sscratch`).
    const USER_FRAME_TAG_OFF: isize;

    /// The callee-saved integer registers a task's switch context keeps
    /// between its `sp` and `pc` words (`azos_sched::task::TaskContext`):
    /// riscv64 `s0..s11`, aarch64 `x19..x29`, x86_64 `rbx`, `rbp`,
    /// `r12..r15`. `#[repr(C)]` words: the kernel's `context_switch.S`
    /// takes every offset from `offset_of!` on it.
    type CalleeSaved: Default;

    /// A forked or spawned child's first user register file
    /// (`azos_sched::task::UserRegs`, one per task slot): riscv64 `x0..x31`,
    /// aarch64 and x86_64 their `fork_regs` records.
    type ForkRegs: Copy + Default;

    /// Zero, in `r`, the registers a native syscall clobbers and the lean
    /// trap entry (Kconfig `SYSCALL_LEAN_ENTRY`) never stores.
    fn fork_regs_clear_clobbers(&self, r: &mut Self::ForkRegs);

    /// A spawned image's start in `r`: its stack pointer and, in the second
    /// argument register, `arg1`.
    fn fork_regs_spawn_start(&self, r: &mut Self::ForkRegs, user_sp: u64, arg1: u64);

    /// A new thread's first user register file in `r`: its `stack`, the
    /// thread pointer `tls` when given (`None` keeps `r`'s), and `arg`, when
    /// given, in the third argument register. x86_64 enters a native thread
    /// as if called: with `arg`, `rsp` is `stack - 8` and `rsi` holds `stack`.
    fn fork_regs_thread_start(&self, r: &mut Self::ForkRegs, stack: u64, tls: Option<u64>, arg: Option<u64>);

    /// Where a task's user thread pointer lives, which decides how the
    /// scheduler keeps one per task (`azos_sched::fp`).
    const THREAD_POINTER: ThreadPointer;

    /// The user thread pointer register as user mode left it
    /// ([`ThreadPointer::UserWritten`]: aarch64 `TPIDR_EL0`).
    fn user_tp_read(&self) -> u64;

    /// Set the user thread pointer register (aarch64 `TPIDR_EL0`, x86_64 the
    /// FS base MSR). Interrupts off on x86_64, where it is per-CPU state the
    /// switch also writes.
    fn user_tp_write(&self, v: u64);

    /// Clear it, as an exec starts the new image: aarch64 `msr TPIDR_EL0,
    /// xzr`, a compiler barrier as well.
    fn user_tp_clear(&self);

    /// [`ThreadPointer::KernelWritten`]: what the switch writes, from the
    /// value the leaving task had to the one the next task needs, or `None`
    /// when the register holds it already. x86_64 skips only when both are 0
    /// (`cpu::fs_base_to_load`): 0 is the one value ring 3 can put there
    /// itself.
    fn user_tp_to_load(&self, have: u64, want: u64) -> Option<u64>;

    /// [`ThreadPointer::KernelWritten`]: drop what user mode loaded over the
    /// register (x86_64 non-null FS and GS selectors). Interrupts off.
    fn user_tp_forget_selectors(&self);

    /// RAII window during which the kernel may touch user memory (riscv64
    /// `sstatus.SUM`, aarch64 `PSTATE.PAN` clear, x86 `stac`/`clac`).
    type UserAccess;

    /// Open a user-memory access window; it closes when the value drops.
    fn user_access(&self) -> Self::UserAccess;
}

/// Where a task's user thread pointer lives ([`ArchPlatform::THREAD_POINTER`]).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ThreadPointer {
    /// A general register every trap frame saves (riscv64 `tp`): each task's
    /// own already, nothing to switch.
    InFrame,
    /// A register user mode writes without a trap (aarch64 `TPIDR_EL0`): the
    /// register is the value, read back as a task leaves the CPU.
    UserWritten,
    /// A register only the kernel sets, which user mode can at most zero
    /// (x86_64 FS base: a selector load clears it): the kernel's per-task
    /// copy is the value, written as a task arrives.
    KernelWritten,
}

/// What the firmware table says about RAM and CPUs, in the shape the generic
/// early boot (`boot::early_main`) consumes. Produced by
/// [`ArchEntry::firmware_memory`] from the ISA's own parsed table.
#[derive(Clone, Copy, Debug)]
pub struct FirmwareMemory {
    /// First byte of RAM (physical).
    pub mem_start: usize,
    /// Bytes of RAM from `mem_start`.
    pub mem_size: usize,
    /// `true` when `mem_start`/`mem_size` came from the table, `false` for
    /// the platform fallback (no table, or one without a usable memory node).
    pub from_firmware: bool,
    /// CPUs the table lists (0: none listed).
    pub cpu_count: usize,
    /// The logical CPU ids and the hardware ids they stand for: the boot CPU
    /// is logical 0 whatever its hardware id (riscv64 `mhartid`, aarch64
    /// MPIDR affinity, x86_64 APIC ID), the others follow in the table's
    /// order. Built by the hook from the table; installed by the generic boot
    /// (`boot::discover_cpus`).
    pub cpu_map: azos_percpu::CpuMap,
    /// Where `cpu_count` came from ("DTB", "none"), for the boot log.
    pub cpu_source: &'static str,
}

/// What the kernel does for a message-signalled slot a ring-3 driver binds
/// (`PORT_SRC_IRQ` on an `msi.<k>` slot): function pointers set once at boot
/// into the ring-3 line table (`azos_irq::lines::MsiOps`). The wired lines go
/// through `azos_irq::IrqChip` instead.
#[derive(Clone, Copy)]
pub struct MsiHooks {
    /// Does this platform deliver message-signalled interrupts to ring 3?
    pub supported: fn() -> bool,
    /// A vector (x86_64: a LAPIC vector; riscv64 with AIA: an IMSIC identity)
    /// for one binding.
    pub alloc: fn() -> Option<u32>,
    /// Give a vector back when its binding goes.
    pub free: fn(u32),
    /// Make vector `id` deliverable on CPU `cpu`; `false` when it cannot be
    /// (riscv64: an IMSIC file is enabled by its own hart only).
    pub enable: fn(u32, u32) -> bool,
    /// The address and data a device writes to raise `id` on `cpu`.
    pub message: fn(u32, u32) -> Option<(u64, u32)>,
}

/// The kernel boot sequence, per ISA (see the module doc for why the kernel,
/// not the ISA crate, implements it).
///
/// The generic early boot (`boot::early_main`, kernel/src/boot/early.rs)
/// owns the common steps, their order and their log lines, and calls the
/// early-boot hooks below at the points where the ISAs differ, in the order
/// they are declared here. Every hook is required (no default), so a new ISA
/// cannot leave a step out silently.
pub trait ArchEntry {
    /// The ISA's view of the firmware table, handed back to the probe hooks.
    type Firmware;

    /// The parsed device tree `early_main` hands `firmware_table` (the
    /// kernel's `azos_dtb::DtbInfo` on every ISA; `None` without one).
    type DeviceTree;

    /// The device-tree interrupt controller whose trigger types ring-3 lines
    /// take (`azos_dtb::IrqController`), and the triggers read for it
    /// (`azos_dtb::IrqTriggers`).
    type IrqController;
    /// See [`ArchEntry::IrqController`].
    type IrqTriggers;

    /// The page-table format, for the `[MM] Initializing VMM (...)` line.
    const PAGE_TABLES: &'static str;

    /// The console UART is a memory-mapped window at
    /// `azos_console::uart::mmio_base()` (`platform::hw::UART_BASE`, or on
    /// aarch64 the UART the device tree names), which `early_main` maps with
    /// the device windows. `false` where it is port I/O (x86_64's COM1 at 0x3F8): a
    /// "window" there would map physical page 0 and the RAM page after it
    /// into the low half.
    const CONSOLE_MMIO: bool = true;

    /// Before the console exists: state that must be read before the first
    /// lock is taken (aarch64: `SCTLR_EL1`, proof the MMU is on before the
    /// first atomic), and which device the console is where the firmware
    /// table says (aarch64: the device tree's `stdout-path`).
    fn pre_console(&self, fw_table: usize, dt: Option<&Self::DeviceTree>);

    /// The trap vector and the interrupt stacks it runs on. A trap taken
    /// before the kernel's vector is never left to firmware's vector: each
    /// ISA's entry assembly first installs one that prints one line and
    /// parks the CPU:
    ///
    /// `[EARLY-TRAP] cause=0x<16 hex> pc=0x<16 hex> addr=0x<16 hex>: trap before the kernel's vector, cpu parked`
    ///
    /// with `cause`/`pc`/`addr` read from `scause`/`sepc`/`stval` on
    /// riscv64, `ESR_EL1`/`ELR_EL1`/`FAR_EL1` on aarch64, and the vector
    /// number/`RIP`/`CR2` on x86_64. On riscv64 this writes `stvec` over it
    /// with the kernel's vector.
    fn trap_init(&self);

    /// The boot banner and the ISA's entry facts (CPU id, firmware pointer,
    /// exception level, self-checks that need only the console).
    fn boot_banner(&self, hart_id: usize, fw_table: usize);

    /// Report the firmware table at `fw_table` (`dt`: its device tree, as
    /// `early_main` parsed it) and keep what the probes need.
    fn firmware_table(&self, hart_id: usize, fw_table: usize, dt: Option<Self::DeviceTree>)
        -> Self::Firmware;

    /// The kernel command line the firmware handed over, copied into `out`
    /// (cut to its length); the byte count, or `None` without one. The
    /// device tree's `/chosen/bootargs` (riscv64, aarch64; QEMU `-append`),
    /// the PVH `start_info` command line (x86_64). Called by `early_main`
    /// before paging, with the firmware's physical pointer.
    fn kernel_cmdline(&self, fw_table: usize, out: &mut [u8]) -> Option<usize>;

    /// Choose the interrupt controller the table describes (riscv64: PLIC or
    /// AIA) and bind the table's devices.
    fn irqchip_probe(&self, fw: &Self::Firmware);

    /// Choose the timer the table describes and check its frequency.
    fn timer_probe(&self, fw: &Self::Firmware);

    /// The CPU extensions the table declares, each confirmed on this CPU
    /// before it is used (riscv64: Zicboz, the vDSO hwcaps).
    fn cpu_features(&self, fw: &Self::Firmware);

    /// RAM and CPUs from the table, or the platform fallback.
    fn firmware_memory(&self, fw: &Self::Firmware) -> FirmwareMemory;

    /// The interrupt controller whose ring-3 trigger types `early_main`
    /// reads from the device tree, or `None` when none takes a trigger.
    fn irq_trigger_controller(&self) -> Option<Self::IrqController>;

    /// Record and report the trigger types read for ring-3 lines (`None`:
    /// the device tree describes none).
    fn irq_triggers(&self, triggers: Option<Self::IrqTriggers>);

    /// The last use of the firmware table before the page allocator owns
    /// RAM: report the choices made from it (`num_cpus` is the discovered
    /// CPU count).
    fn firmware_done(&self, fw_table: usize, num_cpus: usize);

    /// Where the page allocator's frame descriptors go, and so what it never
    /// manages: every frame below the returned physical address stays
    /// reserved (`pmm::init`'s `kernel_end`). `mem_start`/`mem_size` are the
    /// span `firmware_memory` gave; the image is `[image_start_pa,
    /// image_end_pa)`. The default is the image's end: the image sits at the
    /// start of RAM (riscv64, aarch64) and the descriptors follow it. An ISA
    /// whose loader puts the image anywhere (x86_64) returns the lowest
    /// address with room for the descriptors instead and reserves the image
    /// as a range, so RAM below and above it is managed.
    fn pmm_floor(&self, mem_start: usize, mem_size: usize, image_start_pa: usize, image_end_pa: usize) -> usize {
        let _ = (mem_start, mem_size, image_start_pa);
        image_end_pa
    }

    /// Keep the firmware table's own pages out of the page allocator, where
    /// the loader put it inside managed RAM. A device tree is reserved by
    /// `early_main` itself, on every ISA that boots with one; the default is
    /// for those ISAs.
    fn reserve_firmware_table(&self, fw_table: usize) {
        let _ = fw_table;
    }

    /// The platform's device windows `(base, bytes)` beyond the console:
    /// interrupt controller, timer block, board devices. `early_main` maps
    /// them into the kernel table before it goes live.
    fn kernel_mmio_windows(&self) -> impl Iterator<Item = (usize, usize)>;

    /// Right after the kernel table went live (`vmm::enable_paging`): report
    /// it and publish what secondary CPUs attach.
    fn mmu_enabled(&self);

    /// After W^X/NX, before anything else runs from the image: the ISA's last
    /// word on the kernel text's mapping (aarch64: guarded pages for BTI).
    fn text_final(&self) {}

    /// After W^X/NX: take RAM out of the half of the address space user
    /// tables share (aarch64: TTBR0 keeps device windows only).
    fn restrict_low_half(&self);

    /// Read the null and stack guards back from the page table, and the
    /// ISA's opt-in access probes.
    fn verify_guards(&self);

    /// After the heap: the ISA's allocator self-checks and audit logs.
    fn post_heap(&self, heap_start: usize, kernel_end_aligned: usize);

    /// The timebase the vDSO page publishes, in Hz (riscv64: the fixed
    /// `TIMER_FREQ`; aarch64: `CNTFRQ_EL0`, read live).
    fn timebase_hz(&self) -> u64;

    /// The boot CPU's interrupt controller (PLIC/AIA, GIC), mapped and
    /// initialised; interrupts are still masked at the CPU.
    fn irqchip_init(&self, hart_id: usize, fw_table: usize);

    /// Unmask the interrupt classes the boot CPU takes before the console
    /// line is wired (riscv64: external + software; aarch64 waits for its
    /// timer).
    fn irq_enable_early(&self);

    /// Wire the console's receive/transmit interrupt.
    fn console_irq(&self, hart_id: usize, fw_table: usize);

    /// The MSI vector ops of ring-3 message-signalled slots.
    fn msi_hooks(&self) -> MsiHooks;

    /// Routing state for ring-3 lines and message-signalled interrupts
    /// (riscv64: the boot hart; aarch64: the ITS).
    fn irq_routing_init(&self, hart_id: usize);

    /// How secondary CPUs are started (aarch64: the PSCI conduit).
    fn smp_probe(&self, fw_table: usize);

    /// The boot CPU's timer: frequency check, the first tick where this ISA
    /// arms it during boot.
    fn timer_init(&self);

    /// Boot self-tests that need interrupts live.
    fn boot_selftests(&self);

    /// Map device windows the early map did not cover, once the heap exists.
    fn map_late_mmio(&self);

    /// Boot-once instruction rewrites of the kernel text `[text_start,
    /// text_end)`, on the boot CPU after the page tables and the trace
    /// patcher exist and BEFORE any secondary starts (a rewrite here may use
    /// an instruction the ISA does not allow to change under a running CPU).
    /// Every ISA: the `SpinWait` probe sites (`boot/spin_patch.rs`; x86_64
    /// links none yet). aarch64 also: the `A64_PAN=probe` user-access sites
    /// become `msr PAN` or `nop` from the boot probe; riscv64 (SUM is in
    /// every S-mode) and x86_64 (no probed user-access instruction yet) have
    /// no such sites.
    fn boot_patch(&self, text_start: usize, text_end: usize);

    /// What the kernel committed to from the boot CPU's reading and every CPU must
    /// give, read on the calling CPU with no lock and no atomic read-modify-write:
    /// `(must be equal, must all be present)`. See `boot::smp`.
    fn cpu_commitments(&self) -> (u64, u64);

    /// Start every secondary CPU up to `num_cpus` (SBI HSM, PSCI, INIT-SIPI).
    fn wake_secondaries(&self, num_cpus: usize);

    /// Hand the boot CPU to the scheduler. Never returns.
    fn enter_scheduler(&self, hart_id: usize) -> !;

    // ── Secondary-CPU bring-up, in the order the shared
    // `secondary_main` (kernel/src/boot/smp.rs) calls them, after it has set
    // the per-CPU base, parked a CPU outside the possible mask and brought
    // up the tracer; before it unmasks interrupts.

    /// Join whatever set a TLB shootdown scans (riscv64: the SBI remote-fence
    /// hart set; x86_64: the IPI targets, this CPU's live root published;
    /// nothing where invalidation is a hardware broadcast). Called after
    /// [`Self::secondary_irq_init`]: from here a shootdown may wait for this
    /// CPU's acknowledgement, which needs the controller to accept the IPI.
    fn secondary_tlb_online(&self, cpu: usize);

    /// This CPU's interrupt controller state and the sources it takes: the
    /// IPI, the timer, external lines (PLIC/AIA context, GIC redistributor,
    /// LAPIC).
    fn secondary_irq_init(&self, cpu: usize);

    /// Arm this CPU's first tick.
    fn secondary_timer_init(&self, cpu: usize);

    /// Publish this CPU as online for the boot CPU's readback, if the ISA's
    /// `wake_secondaries` waits for one. Called with interrupts still masked:
    /// a tick taken after `enable_all` may dispatch this CPU's idle task and
    /// never return here.
    fn secondary_publish_online(&self, cpu: usize);

    /// `(tick count, monotonic ms)` for the vDSO page the idle task refreshes
    /// on every wake, or `None` while the timebase is unknown or there is no
    /// vDSO.
    fn vdso_clock(&self) -> Option<(u64, u64)>;

    /// The conversion ring 3 applies to its counter to get the kernel
    /// clock's ticks, `(counter at base, ticks at base, 32.32 multiplier)`
    /// (`azos_abi::vdso::VDSO_COUNTER_*`), when that counter does not run at
    /// TIMER_FREQ and ring 3 may read it; `Some` also makes the vDSO say
    /// the counter is native. `None` where the counter is the clock or is
    /// not read from ring 3.
    fn vdso_counter_scale(&self) -> Option<(u64, u64, u64)>;
}
