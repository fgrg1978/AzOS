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

    /// Before the root-register write: later walks of `word` on this CPU see every page-table store it already sees. riscv64 only: a `satp` write orders no walk.
    fn order_root_walks_local(&self, _word: usize) {}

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

    /// aarch64 FEAT_MTE2 with the kernel heap's tags on (Kconfig `KHEAP_MTE_*`): the linear map is Tagged Normal and this CPU checks tags. False on every other ISA, and on a CPU or a boot without them.
    fn mem_tags_on(&self) -> bool { false }

    /// The allocation tag of the 16-byte granule at `p`, granule-aligned in the linear map, with [`Self::mem_tags_on`]. Reads tag memory only.
    fn mem_tag_load(&self, _p: *const u8) -> u8 { 0 }

    /// Give `[p, p + len)` one random allocation tag that is none of those set in `avoid` (bit n: tag n), and return `p` carrying it in bits 59:56. Tags 0 and 15 are never picked. With [`Self::mem_tags_on`], and `p` and `len` granule multiples in the linear map. Writes tag memory only.
    fn mem_tag_set(&self, p: *mut u8, _len: usize, _avoid: u16) -> *mut u8 { p }

    /// An asynchronous tag-check fault was noted on this CPU since the last call; the call clears it.
    fn mem_tag_async_fault(&self) -> bool { false }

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

    /// A stopped CPU never answers an IPI: when this returns, no invalidation waits for `cpu` or will. Called on `cpu`, interrupts masked until it stops.
    fn tlb_leave(&self, cpu: usize) -> usize;

    /// Undo [`Self::tlb_leave`] on a CPU that did not stop, and drop every translation it holds: invalidations skipped it meanwhile. Same caller.
    fn tlb_return(&self, cpu: usize, word: usize);

    fn cpu_stop_available(&self, cpu: usize) -> bool;

    /// # Safety
    /// Interrupts masked, the CPU's queues drained and its timers moved.
    unsafe fn cpu_stop_current(&self) -> isize;

    fn cpu_stop_resumed(&self, r: isize) -> bool;

    /// x86_64: the CPU's parked flag, then an INIT.
    fn cpu_confirm_stopped(&self, cpu: usize) -> bool;

    const ELF_MACHINE: u16;

    /// The words, zeros after the last, of a user program that stores at `at` (page aligned), then at address 0.
    fn store_then_fault(at: u32) -> [u32; 6];

    /// The ELF `e_flags` bits an image may carry to run here: what it may be compiled for beyond the ISA's base. An image with any other bit is refused at load. 0 where the psABI defines none.
    fn user_elf_flags(&self) -> u32;

    fn syscall_resume_pc(&self, trap_pc: u64) -> u64;

    const KERNEL_HALF_IN_USER_ROOT: bool;

    const KERNEL_ROOT_SEPARATE: bool;

    /// First physical address with no identity mapping: a device window is dereferenced at its own number.
    const DEVICE_REACH: usize;
    /// The first physical address `KERNEL_PHYS_TO_VIRT_OFFSET` does not take to an address of the RAM map.
    const RAM_MAP_REACH: usize;

    /// One past the last user address, where the user half holds nothing of the kernel's above the board's user ceiling.
    /// 0 on riscv64 and aarch64: device windows (and on riscv64 RAM) sit there at their physical addresses.
    fn user_half_end(&self) -> usize {
        0
    }

    /// x86_64 SysV: `rsp` is 8 mod 16, as after a `call`.
    const TASK_ENTRY_SP_BIAS: usize;

    /// riscv64 with RAM mapped at its own address: from 0, it owns the low addresses a user image would use.
    const KERNEL_BELOW_USER_CEILING: bool;

    fn kernel_task_root(&self, kernel_pt: usize) -> u64;

    /// `None` while unpublished, and the exit then leaves both tables to the reuse fallback.
    fn exit_root_published(&self) -> Option<usize> { Some(0) }

    /// To the kernel root by [`crate::tlb_gen::leave_root`], interrupts off. `published`: [`Self::exit_root_published`].
    fn leave_user_root_local(&self, word: usize, published: usize);

    fn kernel_root_live(&self) -> usize { 0 }

    /// The running task leaves every frame of its kernel stack and goes on in `f` at `top`, as a new task enters its
    /// first function. On each ISA the stack pointer at a task's entry to user mode is the base every later trap builds
    /// its frame on, so what lies above an entry made from deep in the stack is lost for the task's life.
    /// # Safety
    /// `top` is the 16-aligned top of the stack the caller runs on. No frame on it owns a lock, a guard or memory, and
    /// nothing keeps a pointer into it.
    unsafe fn restart_stack(&self, top: usize, f: extern "C" fn() -> !) -> !;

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

    /// This CPU is inside a [`user_access`](Self::user_access) window. `false` where the hardware has no such gate, or the image leaves it off.
    fn user_access_open(&self) -> bool;

    /// `n` bytes out of a user's frame, given up at a memory error in it: `false`, and `dst` holds the start of them.
    ///
    /// # Safety
    /// `dst` and `src` are valid for `n` bytes and do not overlap.
    unsafe fn user_copy(&self, dst: *mut u8, src: *const u8, n: usize) -> bool;

    /// Where [`user_copy`](Self::user_copy) goes on from a memory error taken at `pc`. `None`: `pc` is not one of its loads.
    fn user_copy_recovery(&self, pc: usize) -> Option<usize>;
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ThreadPointer {
    InFrame,
    /// User mode writes it without a trap (aarch64 `TPIDR_EL0`). Read it back as the task leaves.
    UserWritten,
    /// Only the kernel sets it. User mode can at most zero it (x86_64 FS base).
    KernelWritten,
}

/// Who named the RAM the kernel boots on.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MemorySource {
    Firmware,
    /// Kconfig `RAM_SIZE`, at the base the board's RAM starts at.
    Kconfig,
    /// The boot stops: a guessed range could be the firmware's own memory, or no memory.
    Nobody,
}

impl MemorySource {
    /// `(start, size, source)` where the firmware names no RAM. `allowed` is Kconfig `BOOT_RAM_FALLBACK`.
    pub const fn without_firmware(allowed: bool, base: usize, mib: usize) -> (usize, usize, Self) {
        if allowed { (base, mib << 20, Self::Kconfig) } else { (0, 0, Self::Nobody) }
    }

    /// Whether the range is checked against the image and the devices. `asked` is Kconfig `FW_MEM_VET`, which speaks for the firmware's word only.
    pub const fn vetted(self, asked: bool) -> bool {
        asked || !matches!(self, Self::Firmware)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct FirmwareMemory {
    pub mem_start: usize,
    pub mem_size: usize,
    pub source: MemorySource,
    pub cpu_count: usize,
    /// Boot CPU is logical 0 whatever its hardware id. The others follow the table.
    pub cpu_map: azos_percpu::CpuMap,
    pub cpu_source: &'static str,
}

/// Where a firmware loaded the kernel from. The GUIDs are as on the medium.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BootPartition {
    /// `None`: a partition that has none, on an MBR disk, or a disk with no partition table.
    pub partition: Option<[u8; 16]>,
    /// It is on a USB disk.
    pub usb: bool,
    /// The disk's own GUID, where the boot protocol gives it.
    pub disk: Option<[u8; 16]>,
    /// The disk's controller as `(device, function)` from PCI bus 0 down, and how many of them count. 0: not said.
    pub path: [(u8, u8); 4],
    pub steps: usize,
    /// The disk's port on that controller, for a disk on a SATA HBA and not behind a port multiplier.
    pub sata_port: Option<u16>,
}

impl BootPartition {
    /// What a loader wrote of the disk it was read from. Empty: `None`, it was on none. Bytes in no form known here: a disk of which nothing more is known. An
    /// EFI application writes them, in `/chosen/azos,boot-disk` of the device tree where it hands one on: the GUID (zero: none), four `(device, function)`, how many of them count, 1 for a USB disk, and the SATA port plus one,
    /// big endian (0: none).
    pub fn handed(bytes: &[u8]) -> Option<Self> {
        if bytes.is_empty() {
            return None;
        }
        let unread = Self { partition: None, usb: false, disk: None, path: [(0, 0); 4], steps: 0, sata_port: None };
        let Ok(bytes) = <&[u8; 28]>::try_from(bytes) else { return Some(unread) };
        let steps = bytes[24] as usize;
        if steps > 4 || bytes[25] > 1 {
            return Some(unread);
        }
        Some(Self {
            partition: bytes.first_chunk::<16>().copied().filter(|guid| *guid != [0; 16]),
            usb: bytes[25] == 1,
            disk: None,
            path: core::array::from_fn(|i| (bytes[16 + 2 * i], bytes[17 + 2 * i])),
            steps,
            sata_port: u16::from_be_bytes([bytes[26], bytes[27]]).checked_sub(1),
        })
    }
}

#[derive(Clone, Copy)]
pub struct MsiHooks {
    pub supported: fn() -> bool,
    pub alloc: fn() -> Option<u32>,
    pub free: fn(u32),
    /// Retire the translation for this requester and identity; keep the identity reserved on failure.
    pub unroute: fn(rid: u32, id: u32) -> bool,
    /// riscv64: an IMSIC file is enabled by its own hart; another hart is asked by mailbox and IPI, so the identity is on a moment later.
    pub enable: fn(u32, u32) -> bool,
    /// Address and data a function writes to raise `vector` on `cpu`. `rid` is its requester id. riscv64 needs it behind an IOMMU,
    /// where the function writes to its MSI window; aarch64 maps an event of that function in the ITS and refuses [`MSI_RID_NONE`]; x86_64 binds a remapping-table entry to it and refuses
    /// [`MSI_RID_NONE`] once interrupt remapping is on. Asked again for a vector, the same message or the one for its new CPU.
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

    /// The entry hands the kernel's own lines to the irq thread. A chip that loses an edge arriving on a masked line says so per line (`IrqChip::loses_masked_edge`). False: the lines stay in the interrupt handler.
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

    /// The partition the firmware loaded this image from. After [`firmware_table`](Self::firmware_table). `None` where it was on no disk or the boot protocol does not say: the device tree may, in the form of [`BootPartition::handed`], or the command line.
    fn boot_partition(&self) -> Option<BootPartition> {
        None
    }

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

    /// The core defects the calling CPU is open to ([`crate::vuln::open_mask`], in an order that is the same on every CPU), and
    /// whether a `require`d choice is among them. Where one plan serves every CPU, what this one needs beyond it is open too. No lock.
    fn open_defects(&self) -> (u64, bool);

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

    /// `(counter at base, ticks at base, 32.32 multiplier)`, 2^32 where the counter is the clock. `None`: ring 3 asks the kernel.
    fn vdso_counter_scale(&self) -> Option<(u64, u64, u64)>;
}
