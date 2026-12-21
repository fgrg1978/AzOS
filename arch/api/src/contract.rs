// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! ISA primitives ([`ArchPlatform`], each arch crate) and boot hooks ([`ArchEntry`], the kernel).

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VdsoSyscallEntry {
    pub code: [u8; 8],
    pub fill: u8,
    /// Bytes from the entry's first byte to the trapping PC (`sepc`, `ELR_EL1`, `RCX`).
    pub trap_pc: u64,
}

pub trait ArchPlatform: Send + Sync + crate::lazy_fp::UserFp {
    /// aarch64 must clean D-cache lines to the point of unification. riscv64 does not.
    fn icache_needs_dcache_clean(&self) -> bool;

    /// # Safety
    /// `[va, va + len)` must be mapped in the current translation regime.
    unsafe fn dcache_clean(&self, va: usize, len: usize);

    fn icache_sync_all(&self);

    fn vdso_syscall_entry(&self) -> VdsoSyscallEntry;

    fn flush_tlb_page_all(&self, va: usize);

    /// x86_64's shootdown is an IPI, so a caller with interrupts off must not wait. aarch64 and riscv64 can.
    fn tlb_remote_flush_masked_ok(&self) -> bool { false }

    /// # Safety
    /// `[va, va + len)` must be mapped writable and owned by the caller.
    unsafe fn zero_memory(&self, va: usize, len: usize);

    fn cpu_seed(&self, out: &mut [u8]) -> crate::entropy::CpuSeed;

    /// Seed bytes the boot loader handed over outside the device tree (x86_64: the EFI random-seed table). Taken once; 0 when there are none.
    fn boot_seed(&self, _out: &mut [u8]) -> usize { 0 }

    fn user_root_word(&self, root_phys: usize, asid: u16) -> usize;

    fn user_root_asid(&self, _word: usize) -> u16 { 0 }

    fn user_root_with_asid(&self, word: usize, _asid: u16) -> usize { word }

    /// Before the root-register write. aarch64 publishes nothing (broadcast TLBI).
    fn publish_user_root(&self, _word: usize) {}

    fn tlb_space_key(&self, _word: usize) -> usize { 0 }

    /// The root frame, key of the space's ASID record. Defaults to [`Self::tlb_space_key`]; aarch64 (key 0) overrides.
    fn user_root_frame(&self, word: usize) -> usize { self.tlb_space_key(word) }

    /// x86_64: a CR3 write drops only the incoming PCID.
    fn flush_tlb_all_contexts_local(&self) {}

    /// A zero word leaves the current root where zero is not a valid root.
    fn install_user_root_local(&self, word: usize);

    /// x86_64 PKS: key 1 in PTE bits 62:59. The word itself where there is no supervisor key.
    fn pt_tag_leaf(&self, word: u64) -> u64 { word }

    fn pt_key_present(&self) -> bool { false }

    fn pt_lock_this_cpu(&self) -> bool { false }

    /// Returns the token [`Self::pt_window_close`] restores, so windows nest. Interrupts stay off.
    fn pt_window_open(&self) -> u64 { 0 }

    fn pt_locked_this_cpu(&self) -> bool { false }

    /// For NMI and #MC, which run inside a window. Never turns interrupts on.
    fn pt_window_shut(&self) -> u64 { 0 }

    fn pt_window_close(&self, _saved: u64) {}

    const KERNEL_PHYS_TO_VIRT_OFFSET: usize;

    /// x86_64: the top 2 GiB (`-mcmodel=kernel`), not the direct map.
    const KERNEL_IMAGE_OFFSET: usize;

    fn image_is_separate(&self) -> bool;

    fn is_image_va(&self, va: usize) -> bool;

    fn image_to_phys(&self, va: usize) -> usize;

    /// riscv64 `sstatus.SIE` set, aarch64 `DAIF.I` clear, x86_64 `RFLAGS.IF` set.
    fn irq_token_enabled(&self, token: u64) -> bool;

    /// No `nomem`, so the caller's memory accesses stay inside the window. No latency-trace hook.
    fn irq_mask(&self) -> usize;

    fn irq_unmask(&self, token: usize);

    fn tlb_join(&self, cpu: usize);

    /// A stopped CPU never answers an IPI.
    fn tlb_leave(&self, cpu: usize) -> usize;

    fn tlb_return(&self, cpu: usize, word: usize);

    fn cpu_stop_available(&self, cpu: usize) -> bool;

    /// # Safety
    /// Interrupts masked, the CPU's queues drained and its timers moved.
    unsafe fn cpu_stop_current(&self) -> isize;

    fn cpu_stop_resumed(&self, r: isize) -> bool;

    /// x86_64: the CPU's parked flag, then an INIT.
    fn cpu_confirm_stopped(&self, cpu: usize) -> bool;

    const ELF_MACHINE: u16;

    fn syscall_resume_pc(&self, trap_pc: u64) -> u64;

    const KERNEL_HALF_IN_USER_ROOT: bool;

    const KERNEL_ROOT_SEPARATE: bool;

    /// x86_64 SysV: `rsp` is 8 mod 16, as after a `call`.
    const TASK_ENTRY_SP_BIAS: usize;

    /// riscv64 with RAM at 0: the identity map owns the low addresses a user image would use.
    const KERNEL_BELOW_USER_CEILING: bool;

    fn kernel_task_root(&self, kernel_pt: usize) -> u64;

    /// `None` while unpublished, and the exit then leaves both tables to the reuse fallback.
    fn exit_root_published(&self) -> Option<usize> { Some(0) }

    fn leave_user_root_local(&self, word: usize, _published: usize) { self.install_user_root_local(word) }

    fn kernel_root_live(&self) -> usize { 0 }

    /// riscv64 masks `sstatus.SIE` and publishes `word` so the entry asm's install has nothing between.
    fn user_entry_prepare(&self, _word: usize) {}

    fn user_frame_tag(&self, _foreign: bool) -> u64 { 0 }

    const USER_FRAME_TAG_OFF: isize;

    type CalleeSaved: Default;

    type ForkRegs: Copy + Default;

    fn fork_regs_clear_clobbers(&self, r: &mut Self::ForkRegs);

    /// Set SP and the startup and tagged seed arguments for a fresh image.
    fn fork_regs_spawn_start(&self, r: &mut Self::ForkRegs, user_sp: u64, startup: u64, seed_word: u64);

    /// x86_64 enters as if called: with `arg`, `rsp` is `stack - 8` and `rsi` holds `stack`.
    fn fork_regs_thread_start(&self, r: &mut Self::ForkRegs, stack: u64, tls: Option<u64>, arg: Option<u64>);

    const THREAD_POINTER: ThreadPointer;

    fn user_tp_read(&self) -> u64;

    /// Interrupts off on x86_64. The switch writes the same register.
    fn user_tp_write(&self, v: u64);

    /// aarch64 `msr TPIDR_EL0, xzr` is also a compiler barrier.
    fn user_tp_clear(&self);

    /// x86_64 returns `None` only when both are 0: that is the one value ring 3 can store itself.
    fn user_tp_to_load(&self, have: u64, want: u64) -> Option<u64>;

    fn user_tp_forget_selectors(&self);

    type UserAccess;

    fn user_access(&self) -> Self::UserAccess;
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ThreadPointer {
    InFrame,
    /// User mode writes it without a trap (aarch64 `TPIDR_EL0`). Read it back as the task leaves.
    UserWritten,
    /// Only the kernel sets it. User mode can at most zero it (x86_64 FS base).
    KernelWritten,
}

#[derive(Clone, Copy, Debug)]
pub struct FirmwareMemory {
    pub mem_start: usize,
    pub mem_size: usize,
    pub from_firmware: bool,
    pub cpu_count: usize,
    /// Boot CPU is logical 0 whatever its hardware id. The others follow the table.
    pub cpu_map: azos_percpu::CpuMap,
    pub cpu_source: &'static str,
}

#[derive(Clone, Copy)]
pub struct MsiHooks {
    pub supported: fn() -> bool,
    pub alloc: fn() -> Option<u32>,
    pub free: fn(u32),
    /// riscv64: an IMSIC file is enabled by its own hart only.
    pub enable: fn(u32, u32) -> bool,
    /// Address and data a function writes to raise `vector` on `cpu`. `rid` is its requester id; riscv64 and aarch64 ignore it,
    /// x86_64 binds a remapping-table entry to it and refuses [`MSI_RID_NONE`] once interrupt remapping is on.
    pub message: fn(vector: u32, cpu: u32, rid: u32) -> Option<(u64, u32)>,
}

/// No requester id: the caller cannot name the function that will write the message.
pub const MSI_RID_NONE: u32 = u32::MAX;

pub trait ArchEntry {
    type Firmware;

    type DeviceTree;

    type IrqController;
    type IrqTriggers;

    const PAGE_TABLES: &'static str;

    /// False on x86_64 COM1 (port 0x3F8). Mapping that "window" would map physical page 0.
    const CONSOLE_MMIO: bool = true;

    /// True where the interrupt chip latches an edge that arrives while its line is masked (riscv64 PLIC/APLIC, aarch64 GIC), so the kernel's own lines can be served by the irq thread. False where such an edge is lost (x86_64 IOAPIC): the lines stay in the interrupt handler.
    const THREADS_KERNEL_LINES: bool = false;

    /// The irq thread's body for one kernel line. Only called when `THREADS_KERNEL_LINES`.
    fn kernel_line_bottom_half(&self, _line: u32) {}

    /// aarch64 reads `SCTLR_EL1` here, before the first lock, as proof the MMU is on.
    fn pre_console(&self, fw_table: usize, dt: Option<&Self::DeviceTree>);

    fn trap_init(&self);

    fn boot_banner(&self, hart_id: usize, fw_table: usize);

    fn firmware_table(&self, hart_id: usize, fw_table: usize, dt: Option<Self::DeviceTree>)
        -> Self::Firmware;

    /// Byte count written, or `None`. Called before paging, with the firmware's physical pointer.
    fn kernel_cmdline(&self, fw_table: usize, out: &mut [u8]) -> Option<usize>;

    fn irqchip_probe(&self, fw: &Self::Firmware);

    fn timer_probe(&self, fw: &Self::Firmware);

    fn cpu_features(&self, fw: &Self::Firmware);

    fn firmware_memory(&self, fw: &Self::Firmware) -> FirmwareMemory;

    fn irq_trigger_controller(&self) -> Option<Self::IrqController>;

    fn irq_triggers(&self, triggers: Option<Self::IrqTriggers>);

    fn firmware_done(&self, fw_table: usize, num_cpus: usize);

    /// Frames below the result stay reserved. x86_64's image is not at the start of RAM, so the default (image end) is wrong there.
    fn pmm_floor(&self, mem_start: usize, mem_size: usize, image_start_pa: usize, image_end_pa: usize) -> usize {
        let _ = (mem_start, mem_size, image_start_pa);
        image_end_pa
    }

    fn reserve_firmware_table(&self, fw_table: usize) {
        let _ = fw_table;
    }

    fn kernel_mmio_windows(&self) -> impl Iterator<Item = (usize, usize)>;

    fn mmu_enabled(&self);

    /// aarch64: guarded pages for BTI, after W^X and before anything else runs from the image.
    fn text_final(&self) {}

    fn restrict_low_half(&self);

    fn verify_guards(&self);

    fn post_heap(&self, heap_start: usize, kernel_end_aligned: usize);

    fn timebase_hz(&self) -> u64;

    fn irqchip_init(&self, hart_id: usize, fw_table: usize);

    /// riscv64 unmasks external and software here. aarch64 waits for its timer.
    fn irq_enable_early(&self);

    fn console_irq(&self, hart_id: usize, fw_table: usize);

    fn msi_hooks(&self) -> MsiHooks;

    fn irq_routing_init(&self, hart_id: usize);

    fn smp_probe(&self, fw_table: usize);

    fn timer_init(&self);

    fn boot_selftests(&self);

    fn map_late_mmio(&self);

    /// Before any secondary starts. A rewrite may use an instruction that must not change under a running CPU. aarch64 `A64_PAN=probe` sites become `msr PAN` or `nop`.
    fn boot_patch(&self, text_start: usize, text_end: usize);

    /// `(must be equal, must all be present)`. No lock and no atomic read-modify-write.
    fn cpu_commitments(&self) -> (u64, u64);

    fn wake_secondaries(&self, num_cpus: usize);

    fn enter_scheduler(&self, hart_id: usize) -> !;

    /// After [`Self::secondary_irq_init`]: a shootdown may now wait for this CPU's ack.
    fn secondary_tlb_online(&self, cpu: usize);

    fn secondary_irq_init(&self, cpu: usize);

    fn secondary_timer_init(&self, cpu: usize);

    /// Interrupts still masked. A tick after `enable_all` may dispatch idle and never return here.
    fn secondary_publish_online(&self, cpu: usize);

    /// `(ticks, monotonic ms)`, or `None` while the timebase is unknown.
    fn vdso_clock(&self) -> Option<(u64, u64)>;

    /// `(counter at base, ticks at base, 32.32 multiplier)`. `Some` also marks the counter native.
    fn vdso_counter_scale(&self) -> Option<(u64, u64, u64)>;
}
