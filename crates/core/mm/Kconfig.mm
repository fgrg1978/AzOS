# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# crates/core/mm/Kconfig.mm — Memory management: TLB, kernel heap, reclaim, swap, page zones

config TLB_RETAIN
    bool "Keep TLB entries across user address-space switches (ASID/PCID tags)"
    default y
    help
      A switch between user address spaces installs the incoming root with
      its ASID (riscv64 satp.ASID, aarch64 TTBR0_EL1.ASID with nG user
      leaves, x86_64 PCID with the CR3 no-flush bit) and does NOT flush the
      TLB, so a task coming back finds its translations still cached.
      ASIDs carry a generation (crates/core/sched/src/asid.rs): when the
      ASID space runs out the generation advances and each hart flushes
      once before running a new-generation ASID; a space whose ASID was
      taken re-tags at its next switch-in, to the ASID the first of its
      threads to be switched in took: one ASID per address space per
      generation (the record lives in the TLB_SPACE_SLOTS_BITS table).
      A shootdown that cannot reach a
      hart that ran the space marks that hart stale, and its next switch
      flushes (arch/api/src/tlb_gen.rs).

      Boards whose MMU has no ASID bits (the boot probe reads 0) keep
      flush-on-switch whatever this says.

      Cost: RAM per ASID (2^ASID_BITS slots); per switch a few loads and one
      atomic swap, against a full TLB refill. Say n to get the old flush on
      every address-space switch (for comparison, or to rule the TLB out when
      chasing a stale-translation bug).

config ASID_BITS
    int "Address-space ID width the allocator uses (bits)"
    range 1 16
    default 8 if TLB_RETAIN && HWCLASS_EMBEDDED
    default 12 if TLB_RETAIN
    default 16
    help
      Width of the ASID space user address spaces draw from
      (crates/core/sched/src/asid.rs): ASIDs 1 to 2^ASID_BITS - 1, 0
      being the kernel's.  The cap on what the hardware offers: the boot
      probes what the MMU implements (riscv64: satp.ASID written all-ones
      and read back, the spec's ASIDLEN; aarch64: ID_AA64MMFR0_EL1.ASIDBits;
      x86_64: 12 with CR4.PCIDE) and uses the smaller of the two; a hart
      with no ASID bits gets 0 for every address space and flushes on
      every switch.  When the space runs out the generation advances (a
      rollover): every hart flushes once.

      With TLB_RETAIN the allocator keeps one 16-byte slot per ASID, so
      this sets RAM (8 bits: 4 KiB; 12: 64 KiB) against how often a
      rollover forces flushes (once per 2^ASID_BITS - 1 forks/execs).
      Without TLB_RETAIN every switch flushes and the width costs nothing.

      Change it only to test: 1 (one ASID) makes every new address space
      a rollover, which is what the stale-translation ktest runs under;
      2 (three ASIDs) is what the ASID gate row runs under.

config TLB_SPACE_MASK
    bool "Per-address-space hart mask: a shootdown marks stale only the harts that ran the space"
    depends on TLB_RETAIN
    default y
    help
      With TLB_RETAIN a hart that ran an address space and switched away
      keeps its entries under the space's ASID/PCID. The riscv64 and x86_64
      shootdowns reach only the harts running the space now, so without
      this every other hart is marked stale and flushes its whole TLB at
      its next user switch. With it, each switch-in records the hart in a
      table keyed by the space's root frame (arch/api/src/
      tlb_gen.rs, Linux's mm_cpumask), and a shootdown marks stale only
      the harts recorded for that space in the current ASID generation,
      plus any hart whose TLB is of an older generation. The table resets
      at each ASID rollover. aarch64 invalidates with broadcast TLBI and
      records nothing.

      Cost: RAM per slot, 2^TLB_SPACE_SLOTS_BITS slots; per user switch one
      hash, a few probes and one atomic OR; per shootdown the same lookup
      instead of nothing. Saves a full TLB flush on every hart that never ran
      the space. Say n to go back to marking every hart (to rule the table out
      when chasing a stale translation).

config TLB_ASID_SCOPED
    bool "ASID-scoped shootdowns: invalidate only the target address space's ASID"
    depends on TLB_RETAIN
    default y
    help
      With TLB_RETAIN each address space holds exactly one ASID per
      generation (crates/core/sched/src/asid.rs, the per-space record in
      arch/api/src/tlb_gen.rs). A shootdown of one space can
      then invalidate that ASID only, and leave every other space's
      retained entries in place.

      riscv64: `sfence.vma va, asid` / `sfence.vma zero, asid` locally and
      SBI REMOTE_SFENCE_VMA_ASID remotely, for every hart whose live ASID
      for the space is the recorded one; a hart still running the space
      under an older generation's ASID (it has not been switched since a
      rollover) gets the all-ASID form.

      aarch64: `TLBI ASIDE1IS` / `TLBI VAE1IS` on the recorded ASID instead
      of `VMALLE1IS` / `VAAE1IS`. The broadcast reaches every PE, including
      one still on an older generation that may hold the space under an
      older ASID, so it is scoped only when every PE's TLB generation is the
      record's (or the PE has not run a user space since boot);
      otherwise all-ASID. Extra cost: one load per
      NR_CPUS per shootdown. Global (kernel) entries in the low half, such as
      device mappings, are not reached by ASIDE1IS; user shootdowns never
      target them.

      x86_64: the IPIs already reach only the CPUs on the root, so the
      gain is the shooter's: with PCIDE and INVPCID (X86_INVPCID probe or
      require) it invalidates the space's PCID directly (INVPCID type 0 per
      page, type 1 past TLB_FLUSH_CEILING_PAGES) when its own TLB is of the
      record's generation, instead of `invlpg` on the live PCID plus a mark
      that flushes its whole TLB at its next user switch. Without INVPCID
      the symbol has no effect there.

      Cost: per shootdown one record lookup (a few loads; up to one per
      slot of the TLB_SPACE_SLOTS_BITS table when it is nearly full, so
      keep it at about half load) and at most one more SBI call than
      without; saves every other ASID's entries on
      every hart a shootdown reaches. Say n to go back to all-ASID
      invalidation (to rule it out when chasing a stale translation).

config TLB_SPACE_SLOTS_BITS
    int "Per-address-space hart mask: table size (log2 slots)"
    range 1 16
    default 9 if HWCLASS_EMBEDDED
    default 13
    help
      Slots in the TLB_SPACE_MASK table (2^n, 20 bytes each: 9 is 10 KiB,
      12 is 80 KiB, 13 is 160 KiB). The non-embedded default is 13, one bit
      above the default ASID_BITS (12), so the table stays at or below half
      load when every ASID is live: a lookup then ends within a few probes
      and a burst of new spaces runs the ASIDs out (a rollover) before it
      fills the table. At 12/12 a near-full table costs up to
      TLB_SPACE_PROBE loads per switch and shootdown and can force a
      rollover early; 13 costs 80 KiB more RAM than 12. Embedded keeps 9
      (10 KiB) over ASID_BITS 8. Each address space switched into during one ASID
      generation takes one slot, so a size of about twice the live address
      spaces keeps probes short. When a space finds no free slot within
      TLB_SPACE_PROBE probes the table is marked overflowed and every
      shootdown of an unrecorded space marks every hart stale (the
      behaviour without the table) until the next rollover. Raise it for
      systems with thousands of processes.

      The same table holds each address space's ASID for the current
      generation (one ASID per space), whenever TLB_RETAIN is on, mask or
      not. A space that finds the table full forces an ASID rollover, so
      keep 2^n above 2^ASID_BITS (one more bit keeps the load at or below
      half); at n = ASID_BITS a burst of new spaces can roll the
      generation over before the ASIDs run out. The ASID costs 4 more
      bytes per slot.

config TLB_SPACE_PROBE
    int "Per-address-space hart mask: probes before the table counts as full"
    range 1 64
    default 8 if HWCLASS_EMBEDDED
    default 16
    help
      Linear-probe bound of the TLB_SPACE_MASK table, on every user switch
      and every shootdown. Each probe is one or two loads. A larger bound
      tolerates a fuller table before it overflows (see
      TLB_SPACE_SLOTS_BITS), at more instructions in the worst case.

config TLB_FLUSH_CEILING_PAGES
    int "Pages above which a ranged TLB flush drops the whole address space"
    range 1 4096
    default 33
    help
      A shootdown or local flush of more than this many pages flushes the
      whole address space (x86_64: the PCID's non-global entries; the
      kernel's own range: everything) instead of one invalidation per
      page. Linux's tlb_single_page_flush_ceiling, also 33. Read by
      x86_64 (arch/x86_64/src/tlb.rs), by riscv64's local part
      (arch/riscv/src/tlb.rs, which runs masked), by aarch64 without
      FEAT_TLBIRANGE (arch/aarch64/src/api_impl.rs: TLBI ASIDE1IS or VMALLE1IS,
      one broadcast; with it a range is at most five operations for any
      length) and by munmap, which then flushes each of its batches whole
      (crates/core/mm/src/vmm.rs). This is the plan's TLB_FLUSH_THRESHOLD_PAGES (N12).

      Cost: below the ceiling one invlpg per page, on every CPU signalled;
      above it one full flush plus the re-walks it causes. Raise it for
      workloads that unmap mid-sized ranges of a big, hot working set; lower
      it on CPUs with a slow invlpg.

config MM_DEMAND_PAGING
    bool "Demand-paged anonymous mmap"
    default y if USE_BY_DEMAND
    help
      An anonymous mmap (native SYS_MO_MAP and the
      Linux personality's) reserves its range and commits each page on
      the first touch, from the region's pager (zero-filled anonymous
      memory; crates/core/mm/src/pager.rs).  The reservation is charged
      to the task's page budget when it is made, so a
      fault never refuses on quota.  A kernel copy into a reserved page
      (read() into fresh mmap memory) commits it as the fault would.
      The zeroed pages of a program's image (.bss) are such a
      reservation too, charged when the program starts.

      Pre-committed regardless: a mapping with MAP_POPULATE (0x8000) or
      MAP_LOCKED (0x2000), every mapping and the whole image of a
      mem = "locked" task (which must take no page fault), and with
      MM_PRECOMMIT_RT those of a real-time-class task.

      With this off every mmap commits every page at map time and every
      image is taken whole when it starts; the industrial and automotive
      domains start with it off (static memory, a fault never lands in a
      control loop).  Cost: no static RAM; each
      address space holds MM_REGIONS_PER_SPACE records.

config MM_PRECOMMIT_RT
    bool "Pre-commit mmap for real-time-class tasks"
    depends on MM_DEMAND_PAGING
    default y
    help
      A task of class SafetyCritical, HardRT or SoftRT gets every page
      of its image at launch and every mmap page at map time, as if it
      had passed MAP_POPULATE: a
      control loop never takes a demand fault, whose cost (a page zeroed
      in the fault path) would land inside its period.  Off: such tasks
      demand-fault like any other unless they ask for MAP_POPULATE.

config MM_STACK_ON_DEMAND
    bool "Demand-paged program stacks"
    depends on MM_DEMAND_PAGING
    default y if USE_BY_DEMAND
    help
      A program starts with the top page of its stack; the rest of the
      stack it asked for is reserved and each page is taken at its first
      touch. The whole stack is charged to the program's Domain when it
      starts, so a touch never refuses on quota; a touch that finds no
      frame ends the program (limit: pages), never the machine. The
      guard page below the stack stays unmapped.

      Taken whole regardless: the stack of a mem = "locked" program, of
      a program that starts in a real-time class, of a Linux exec that
      builds its own stack, and of a program that enters a real-time
      class later (SYS_SCHEDCTL takes the rest before the call returns;
      if a page cannot be had the class change is undone and refused).

      Off: every stack is taken whole when its program starts.

config KHEAP_SLAB_DEBUG
    bool "Poison freed objects and check red zones"
    default y if LOG_LEVEL_DEBUG && BUILD_TYPE_DEV
    help
      A freed small object is filled with 0x6b and checked on its next
      allocation (a write after free panics with the object's address); the
      bytes between the requested size and the class size are filled with
      0xbb and checked on free (an overrun panics). On by default only in
      a development build (BUILD_TYPE) at the debug log level, the QEMU
      development configurations, never in a release build by default.
      Cost: a fill and a scan of the object on every alloc and free (about
      size/8 to size instructions each), nothing in RAM.

choice
    prompt "Kernel heap guard: red zones, poison and quarantine"
    default KHEAP_GUARD_KTEST if BUILD_TYPE_DEV
    default KHEAP_GUARD_N
    help
      Wraps every allocation of the global allocator
      (crates/core/mm/src/kheap_guard.rs) in a red zone on each side and
      holds a freed block, filled with 0xdd, in a FIFO quarantine before the
      allocator can hand it out again. A free checks both red zones (a buffer
      overflow or underflow: the first changed offset and byte), a block
      leaving quarantine must still be all 0xdd (a write after free), and a
      second free of a held block is named. A finding panics with the block
      and offset, so the crash log carries it. A new body is filled with
      0xcd.

      Why not the compiler's kernel-address sanitizer: rustc accepts
      `-Zsanitizer=kernel-address` for all three targets and this tree already
      builds core and alloc from source, but the code it emits calls
      `__asan_load<N>`/`__asan_store<N>`/`__asan_memcpy` for every access in
      the kernel, which this kernel would have to supply over a shadow mapped
      before the first instrumented store (so set up in assembly, per ISA, at
      an address that fits each ISA's memory map), and there is no stable
      per-function opt-out for the early-boot, trap-entry and per-CPU paths
      that run before or without that shadow. This guard is the part that
      needs neither: it catches writes, at the free, not reads. The
      sanitizer is the way to the reads.

      Not caught: a read through a stale or out-of-bounds pointer; a write
      beyond the red zone or into another live object; a use after the block
      has left quarantine; memory that is not from the global allocator
      (frames, stacks, statics, DMA pools); the slab's own bookkeeping.
      Development builds only (BUILD_TYPE); the `kheap_guard_*` ktests commit
      each bug on purpose.

      Cost: two red zones and the alignment padding per allocation, the
      quarantine's memory (KHEAP_GUARD_QUARANTINE_KB, counted out of the
      heap's use), a fill of the whole block on alloc and on free and a scan
      on free. Nothing when off: the allocator is as it was.

config KHEAP_GUARD_N
    bool "Off"
    help
      Not compiled: the allocator is as it was.

config KHEAP_GUARD_KTEST
    bool "In ktest kernels"
    depends on BUILD_TYPE_DEV
    help
      On in kernels built with KTEST (the gate's `ktest` rows) only; every
      other kernel is as with Off. The default in development builds.

config KHEAP_GUARD_Y
    bool "In every development kernel"
    depends on BUILD_TYPE_DEV
    help
      Compiled into every kernel of this configuration, at the cost stated
      above.

endchoice

config KASAN
    # cargo-feature: kasan
    bool "Kernel address sanitizer: a shadow byte per 8 bytes of RAM, every load and store checked"
    depends on BUILD_TYPE_DEV
    depends on KHEAP_GUARD_KTEST || KHEAP_GUARD_Y
    default n
    help
      Builds the kernel with `-Zsanitizer=kernel-address` (call form: every
      load and store of the kernel's own code calls `__asan_load<N>` /
      `__asan_store<N>`, crates/core/mm/src/kasan.rs) and reserves an eighth
      of RAM at boot for the shadow of the linear map. The heap guard poisons
      its red zones while a block is live and the whole block while it sits
      in quarantine, so a read through a freed pointer or past the end of a
      block panics at the access, with the address, the size and the shadow
      byte. Stacks, globals and frames are not poisoned; the image, MMIO and
      user space are not in the map and not checked.

      Cost: an eighth of RAM, a call and a shadow read for every access of
      the kernel (the ktest run takes longer under QEMU TCG), and a larger
      .text. Nothing when off: no flag, no hook, no shadow.

config KHEAP_LEAKS
    bool "Kernel heap leak tracking: the live blocks, and where each was allocated"
    depends on KHEAP_GUARD_KTEST || KHEAP_GUARD_Y
    default y
    help
      With the heap guard on, every live block is on a list
      (crates/core/mm/src/kheap_leaks.rs) with its allocation number, the CPU
      and a call chain. `kheap_leaks::mark()` before a scenario and
      `kheap_leaks::since(mark, ..)` after it name the blocks allocated in
      between and still live. The ktest runner does it around every early
      test and prints what remains (`# leak:` lines, notes: a block a cache
      or a registry keeps on purpose is live too). The chain is a scan of the
      stack for return addresses into the kernel's text (the kernel keeps no
      frame pointers): approximate, symbolize it with
      tools/dev/symbolize_bt.py. A guard finding names the block's
      allocation the same way.

      Not found: a leak of memory that is not from the global allocator
      (frames, DMA pools), and a block still reachable that nothing will use
      again.

      Cost: KHEAP_LEAKS_FRAMES words and a header in front of every block, a
      global lock (interrupts masked) on each allocation and free, and a stack
      scan on each allocation. Nothing when off, or with the guard off.

choice
    prompt "Kernel heap memory tags (aarch64 MTE)"
    depends on ARCH_AARCH64
    default KHEAP_MTE_OFF if RT_HARD || RT_MIXED || A64_MTE_NEVER
    default KHEAP_MTE_SYNC if !SECURITY_GENERAL
    default KHEAP_MTE_ASYNC
    help
      Every block of the global allocator carries a 4-bit tag in bits 59:56
      of its pointer and in the allocation tag of its 16-byte granules
      (crates/core/mm/src/kheap_tags.rs). A new block takes a random tag
      that differs from its neighbours' and from the one the granules held;
      a freed block is given another one before the allocator may reuse it.
      A load or store through a stale pointer, or past the end into the next
      block, then fails the CPU's tag check. A free whose pointer tag is not
      the memory's tag is a double or invalid free and panics at once.

      The tag is no boundary: speculative gadgets can read it (TikTag, IEEE
      S&P 2025) and a guess hits one time in fourteen. It finds the bug that
      the heap guard (a write at free time) and the checksums of the
      allocator miss, on loads too, and nothing it finds is a substitute for
      a check that exists.

      The request is rounded up to 16 bytes in a build with either mode,
      tags or not (an image on a CPU without FEAT_MTE2 pays the rounding
      only). Tags are used when `A64_MTE` allows them and the CPU has FEAT_MTE2
      (ID_AA64PFR1_EL1.MTE >= 2, QEMU `-M virt,mte=on`); else the allocator
      is as it was. Tag 0 (untouched memory) and 15 (the kernel's own
      pointers, which TCR_EL1.TCMA1 leaves unchecked) are never handed out.
      A block from before the tags came on keeps its untagged pointer and is
      freed unchecked.

      off: nothing tagged, the request is not rounded. sync: SCTLR_EL1.TCF
      = synchronous, the access that fails traps on the instruction (the
      default of every posture but General). async: TCF = asynchronous, the
      fault is noted in TFSR_EL1 and the next heap free on that CPU or
      its next timer tick finds it (the General default). Real-time images
      default to off: a tag check costs a cycle or two on every access and a
      tagged store a few more.

      Cost: STG over the block on allocation and again on free; tag storage
      of 1/32 of RAM (the CPU's, not the kernel's); the rounding.

    config KHEAP_MTE_OFF
        bool "Off"
    config KHEAP_MTE_ASYNC
        bool "Asynchronous"
        depends on ARCH_AARCH64 && !A64_MTE_NEVER
    config KHEAP_MTE_SYNC
        bool "Synchronous"
        depends on ARCH_AARCH64 && !A64_MTE_NEVER

endchoice

config MM_THP_RESV
    bool "Superpage reservations: a 2 MiB run per aligned anonymous region, promoted when full"
    depends on MM_DEMAND_PAGING
    depends on !AARCH64_PAGE_16K && !AARCH64_PAGE_64K
    default y if USE_DESKTOP || USE_SERVER
    default n
    help
      FreeBSD-style reservations (crates/core/mm/src/resv.rs, pager.rs).
      The first fault in a 2 MiB-aligned part of an anonymous mmap region
      (one that lies wholly inside one region record, with nothing mapped
      in it yet) takes a physically contiguous, 2 MiB-aligned run from the
      page allocator; that fault and the following ones fill 4 KiB pages
      from the run, each zeroed when it is handed out. When all of the run
      is filled, with the same permissions and no copy-on-write mark, the
      level-0 table is replaced by one level-1 leaf: one TLB entry for
      2 MiB and a walk one level shorter. Whatever cuts the block first
      (munmap or mprotect of a part, a fork, the task's exit, an allocator
      that runs dry) breaks the reservation, and the frames not handed
      out yet go back to the allocator; a promoted leaf is split back into
      4 KiB pages before a part of it is unmapped or re-protected, or the
      space is forked (crates/core/mm/src/vmm.rs).

      Not affected: a mem = "locked" task and a real-time-class task
      (MM_PRECOMMIT_RT) commit at map time and never fault, so they never
      reserve; MAP_POPULATE and MAP_LOCKED mappings likewise. Only a 4 KiB
      base page offers it (the level-1 leaf of a 16 KiB or 64 KiB granule is
      32 MiB or 512 MiB, too coarse to hold a run for).

      aarch64: a CPU without FEAT_BBM level 2 (Cortex-A53, A72, A76: the
      Raspberry Pi 3 and 5) may answer a table-to-block change with a TLB
      conflict abort, so the promotion (and the split back) is done
      break-before-make there: the level-1 slot is made invalid, the block's
      translations are flushed on every CPU, then the leaf is stored, with
      interrupts off on the one CPU that does it (about 512 TLB
      invalidations, the length of the window). A thread of the space that
      touches the block meanwhile faults or waits, and continues on the
      leaf. The level is read from every CPU as it comes up and the weakest
      one counts. QEMU does not model the abort, so the sequence is checked
      on the host and by a boot of the real board, not by a QEMU run.

      Off by default outside the desktop and server presets: a reservation
      holds up to 2 MiB of frames no page uses yet (inside a region the
      task's quota has been charged for whole), and the fault that fills the
      last page pays for the promotion, a latency spike a control loop does
      not want.

      Cost: .bss per reservation slot, min(MAX_TASKS, 64) slots, both ISAs;
      off: none. On the fault path one lookup under a short IRQ-safe lock per
      fault inside a reserved block, and the first fault of a block allocates
      its run (no zeroing).

config MM_ANON_RUNS
    bool "64 KiB runs on a first touch of anonymous memory (contiguous hint, Svnapot)"
    depends on MM_DEMAND_PAGING
    depends on !AARCH64_PAGE_16K && !AARCH64_PAGE_64K
    depends on (ARCH_AARCH64 && A64_CONTIG_HINT) || (ARCH_RISCV64 && !RV_SVNAPOT_NEVER)
    default y if USE_DESKTOP || USE_SERVER
    default n
    help
      A first touch of an anonymous page whose 64 KiB-aligned run of sixteen
      pages lies wholly inside one region, with none of the sixteen touched
      yet, takes sixteen contiguous frames, zeroes them, and maps the run as
      one translation: the aarch64 contiguous hint, or a riscv64 Svnapot
      leaf (the CPU and the build must offer it; `Mmu::contig_run_pages`).
      The TLB then holds one entry for 64 KiB, which is the reach a block
      of 2 MiB (MM_THP_RESV) gives only where the allocator still has a
      2 MiB run. A fault that finds a superpage reservation takes its page
      from it as before; the run is for what a reservation does not cover:
      a region that is not a whole block, and a block the allocator could
      not supply.

      Any change to a single page of a run (munmap or mprotect of a part,
      the share a fork makes, a copy-on-write break) first splits the run
      back into sixteen 4 KiB leaves with the break-before-make the CPU
      needs, and the pages stay as they are. The reclaimer splits the run of
      a page it takes (the members of a run age together, so a cold page is
      a cold run) and then takes its members one by one: a run gives up its
      single translation when memory is short, not before.

      Not affected: a mem = "locked" task and a real-time-class task
      (MM_PRECOMMIT_RT) commit at map time and never fault, so they never
      take a run. x86_64 has no translation between 4 KiB and 2 MiB, so the
      option is not offered there (MM_THP_RESV is its only larger reach). A
      16 KiB or 64 KiB granule has runs of 2 MiB, too coarse to zero in one
      fault.

      Cost: the first touch of a run zeroes the whole run, sixteen pages'
      work once in place of sixteen faults, and a task that touches one
      page of a run holds all sixteen.
      Off by default outside the desktop and server presets: a control loop
      does not want a fault that takes longer for the same page.

choice
    prompt "Memory reclaim (what the kernel does with anonymous pages under pressure)"
    default MM_RECLAIM_COMPRESS if USE_WEARABLE || USE_IOT_HMI || USE_GATEWAY || USE_DESKTOP || USE_SERVER
    default MM_RECLAIM_OFF
    help
      The macOS/XNU model: compressor first. An explicit choice
      per profile, never an implicit default: robot, industrial, automotive, firmware and the generic image
      stay off (determinism, admission instead of overcommit, SD/eMMC wear);
      wearable, iot-hmi, gateway, desktop and server compress.

      Only the stages that have code are offered. Plain `reclaim` (page-cache
      drop, MGLRU, the scanner) is a later stage: it gains a member
      here when it gains an implementation. Segment swap is not a member of
      this choice: it is MM_SWAP_BACKEND, on top of the compressor.

    config MM_RECLAIM_OFF
        bool "off: no reclaim; admission instead of overcommit"
        help
          Nothing compresses; the compressed-page pool
          (crates/core/mm/src/zpool.rs) is compiled to zero-sized tables and
          the page-fault path's tests on it are constants that fold away.
          Cost: a little .bss: the pool's lock, counters and key slot.

    config MM_RECLAIM_COMPRESS
        # cargo-feature: mm-reclaim
        bool "reclaim+compress: anonymous pages are compressed before anything else"
        help
          Kernel feature `mm-reclaim`: the reclaim task (kernel/src/tasks/reclaim.rs)
          is compiled and created; without it, neither.

          A page the reclaimer picks is compressed (MM_COMPRESS_ALGO) into a
          segment of the compressed-page pool, encrypted under an ephemeral
          boot key, charged to the owning Domain's pool quota (H5), and its
          frame freed. The next touch decompresses it into a fresh frame
          (crates/core/mm/src/pager.rs). A zero or same-filled page is kept as
          one index entry and no bytes; a page that does not compress below
          MM_ZPOOL_MAX_RATIO_PCT is not stored and stays resident. Real-time
          and pinned memory is never offered to the pool (L7 admission).

          The page stays reachable through a marker the reclaimer leaves in
          its page-table slot (the slot is not present, the pager reads what
          it says: in transit, compressed, on swap), so a fault that races
          the store waits for it and a page nobody stored is zero-filled
          without a look at the pool.

          Cost: see MM_ZPOOL_ENTRIES, MM_ZPOOL_SEGMENTS and
          MM_ZPOOL_SEGMENT_PAGES for the tables and the segments; one pool
          lookup on the fault of a page that was stored, none on any other
          fault.
endchoice

choice
    prompt "Compression algorithm of the compressed-page pool"
    default MM_COMPRESS_ALGO_WKDM
    help
      Read only with MM_RECLAIM_COMPRESS. WKdm (Wilson-Kaplan-Smaragdakis,
      crates/core/crypto/src/wkdm.rs) is a word-based coder built for memory
      pages: one pass, no allocation, any of the three page sizes. LZ4 is the
      intended second option; it joins this choice when its coder exists in the
      tree.

    config MM_COMPRESS_ALGO_WKDM
        bool "wkdm"
endchoice

config MM_PRESSURE_TEST_PAGES
    int "Working memory of the memory pressure test program (4 KiB pages)"
    range 64 1048576
    default 4096
    help
      Read only when the image carries MEMPRESS.ELF (USERSPACE_MEMPRESS) and
      has reclaim on. The row adds the linked image and initial stack. The reclaim overlay
      (config/fragments/overlays/reclaim.frag) sets it against its RAM_SIZE:
      above what takes the system past MM_RECLAIM_HIGH_PCT with the program's
      pages resident (stage 0 and 1 of a pass need that), below what memory
      admission gives the row.

      Cost: none.

config MM_ZPOOL_MAX_RATIO_PCT
    int "Largest compressed size worth storing (% of a page)"
    range 10 95
    default 75
    help
      Read only with MM_RECLAIM_COMPRESS. A page whose compressed form is
      larger than this share of the page is not stored: it stays resident
      for the reclaimer to drop or (later) swap. Storing a 90% page saves a
      tenth of a frame and still costs a compression, a decryption on the
      way back and a slot of the index. Recorded threshold (plan: "the
      thresholds are recorded"); the host row measures the pool's saving at
      it.

config MM_RECLAIM_HIGH_PCT
    int "Domain reclaim high watermark (% of its frame limit)"
    range 2 99
    default 85
    help
      Read only with MM_RECLAIM_COMPRESS. A Domain whose frame budget
      (mem_pages) has this share of its limit charged is under pressure
      (level "warning") and starts a reclaim storm: its swappable, unlocked
      anonymous pages are compressed into the pool until the charge is back
      at MM_RECLAIM_LOW_PCT. The level is "critical" at the limit itself, and
      "normal" again once the charge is back at the low watermark. A Domain
      that binds a Port to its pressure (PORT_BIND with PORT_SRC_PRESSURE) is
      told each change of level with a PORT_EVENT_PRESSURE event, and its
      storm waits one poll after a first "warning" so the program can give
      memory back first (azos_ualloc drops its quarantine). A Domain without a
      frame limit has no watermark and never reclaims. A Domain on a "locked"
      memory row is never reclaimed, whatever its charge.

      Cost: two u32 words in each Domain's frame budget (watermarks derived
      when the limit is declared), one atomic load per charge; a byte for the
      last level told and a lock-guarded Port reference per Domain slot.

config MM_RECLAIM_LOW_PCT
    int "Domain reclaim low watermark (% of its frame limit)"
    range 1 98
    default 65
    help
      Read only with MM_RECLAIM_COMPRESS. Where a reclaim storm stops: the
      Domain's charge is back at this share of its limit. Must be below
      MM_RECLAIM_HIGH_PCT (the build refuses otherwise). The gap is the
      hysteresis: a Domain that just left a storm has room to grow before
      the next one starts.

config MM_RECLAIM_POLL_MS
    int "Reclaim task poll interval (ms)"
    range 10 60000
    default 100
    help
      Read only with MM_RECLAIM_COMPRESS. The reclaim task looks at the free
      frame count at this interval. The page allocator cannot wake a task (it
      runs under its callers' locks): its slow path only raises a flag when
      the buddy lists fall to the system high watermark, and the next timer
      tick wakes the reclaim task for an early pass. The poll is the bound
      when no allocation is slow: the longest memory can sit below the low
      watermark before a pass starts.

      Cost: one wake per interval while the system is otherwise idle; one
      relaxed load per refill of a CPU's frame cache.

config PRESSURE_SERVICE_DEADLINE_MS
    int "Kernel last resort: how long the pressure service may stay silent (ms)"
    range 500 600000
    default 2000
    help
      Read only with MM_RECLAIM_COMPRESS and a [pressure_service] row in the
      topology. While a Domain of the service's list is at its frame limit
      (critical), the service must ask a Domain to shrink or end one within
      this time. When it has done neither for this long (it is dead or
      stuck), the reclaim task force-stops the listed Domain with the largest
      stalled share, the most expendable on a tie, records `last-resort`,
      and waits this long again before it ends another. A Domain off the list
      is never ended. The time used is never shorter than the row's
      trim_wait_ms plus one MM_RECLAIM_POLL_MS: a live service is silent for
      its whole wait between asking and ending.

      Cost: one look per reclaim poll over at most PRESSURE_TERMINATES_MAX
      rows; one atomic store per trim or stop the service makes.

config MM_ALLOC_WAIT_MS
    int "Longest a first touch waits for reclaim before it fails (ms)"
    range 0 1000
    default 50
    help
      Read only with MM_RECLAIM_COMPRESS. A fault that finds no frame gives
      back clean page-cache frames, raises the reclaim kick and sleeps until
      the reclaim task ends a pass, for at most this long in all, then fails:
      a kernel copy answers an error, and a program sleeps one
      MM_RECLAIM_POLL_MS and touches the page again, for MM_OOM_WAIT_MS. A
      real-time task and a task asked to stop skip this wait. 0: nobody has
      it. The wait is bounded sleeps of WAIT_SLICE_US: a lost wake costs a
      slice.

      Cost: one word and a wait queue; nothing on a path that finds a frame.

config MM_OOM_WAIT_MS
    int "Longest a program waits for a frame before something is ended (ms)"
    range 500 60000
    default 2000
    help
      Read only with MM_RECLAIM_COMPRESS. A program whose access finds no
      frame sleeps and tries again. When one has done so for this long and
      the machine has no frame to give, the kernel ends one thing at a time:
      the Domain furthest past its declared base, then the first of the
      topology's [pressure_service] list that runs, then the program that has
      waited longest (its supervisor starts it again). While the machine has
      frames nobody else pays: the program that waits is the one that ends.
      Also the longest the kernel waits for a Domain told to end before it
      ends another. A real-time task has one more try and no wait. At least
      one MM_ALLOC_WAIT_MS and one MM_RECLAIM_POLL_MS are waited.

      Cost: a short record for each task slot (MAX_TASKS); one load per
      resolved fault.

config PMM_MAX_NODES
    int "Memory nodes the page allocator keeps free lists for"
    range 1 64
    default 8
    help
      The buddy allocator keeps one set of free lists per node, and an
      allocation that names a node takes from that node first, then from the
      nearest one that has frames (the distances the firmware gives). A
      node number the firmware names that is not below this is node 0, so
      a malformed table cannot reach a list that is not there. A machine
      with one node, or a build with this at 1, has the one set of lists
      and no lookup: every frame is node 0.

      Cost: per node and order a list head, a tail and a block count, and
      a table of ranges per node. With more than one node each release that
      merges looks a frame up in the ranges.

config MM_STALL_WINDOW_MS
    int "Window the memory stall share of a Domain is measured over (ms)"
    range 500 60000
    default 1000
    help
      Read only with MM_RECLAIM_COMPRESS. The reclaim task closes a window
      of at least this long once per poll and works out, for each Domain,
      the share of it that tasks waited for memory ("some": at least one
      task) and that every task did ("full"), in per mille. The share is
      the code of the Domain's PORT_EVENT_PRESSURE and
      PORT_EVENT_PRESSURE_FULL events. Not below 500: a shorter window
      only makes noise, and an event rate a task could provoke.

      Cost: two clock reads per Domain per window; a lock per wait edge.

config MM_STALL_AVG_MS
    int "Time the memory stall share is averaged over (ms)"
    range 1000 600000
    default 10000
    help
      Read only with MM_RECLAIM_COMPRESS. Each window moves the average by
      the part MM_STALL_WINDOW_MS is of this time, so a burst does not read
      as a stall that lasts.

config MM_STALL_STEP_PERMILLE
    int "Change of the memory stall share that is told (per mille)"
    range 1 1000
    default 50
    help
      Read only with MM_RECLAIM_COMPRESS. A Domain's stall event is queued
      when its averaged share moved by this much since the last one, or
      between zero and not zero. A port that cannot keep up misses the
      small moves and none of the large ones.

config MM_COMPACT_BUDGET_PAGES
    int "Pages one compaction pass of the reclaim task may copy (0 = never compact)"
    range 0 65536
    default 0
    help
      Read only with MM_RECLAIM_COMPRESS and MM_THP_RESV. When the allocator
      has the frames for 2 MiB blocks but too scattered to give one whole,
      the reclaim task (never a fault, never a real-time CPU, never a Domain
      whose memory is locked or that has a real-time task) picks the 2 MiB
      block with the fewest used frames, all of them anonymous pages that
      nothing shares, and moves those pages elsewhere: the page is taken out
      of its leaf and its slot marked in transit, every CPU is shot down,
      the contents are copied, and only then does the page's leaf name the
      new frame and the old frame go free. A block holding a frame that is
      pinned, reserved, a page table, device-visible or in a reservation is
      never touched. The same pass gathers a fully resident 2 MiB block of
      an anonymous region into one leaf: in place when its frames already
      are one aligned run, else copied into a new run. A pass copies at most
      this many pages in all; the one block it takes is not started when it
      would not fit.

      Off by default: a moved page is mapped by a task while its frame is
      handed back, so the order of the shootdown against the free, and the
      frames a block may give back as held, each need a test of their own on
      the three ISAs before a build turns this on.

      Cost: a scan of descriptors and a walk of the slots of unlocked
      Domains per pass, in the reclaim task, at most once per
      MM_COMPACT_INTERVAL_MS; nothing on any other path.

config MM_COMPACT_INTERVAL_MS
    int "Shortest time between two compaction passes (ms)"
    range 100 600000
    default 2000
    help
      Read only with MM_COMPACT_BUDGET_PAGES. The reclaim task looks at the
      free blocks every poll but starts a pass only when the last one began
      this long ago and the allocator has fewer than two whole 2 MiB blocks
      free while it holds the frames for three.

      Cost: one clock read per poll.

config MM_FILE_CACHE_PCT
    int "File cache: most of RAM it may hold (percent)"
    range 1 90
    default 50
    help
      crates/core/mm/src/memobj/cache_share.rs. The pages of files the
      kernel keeps in memory, of every Domain together. At this size a page
      comes in only after clean ones go. Memory pressure takes cache pages
      before that, whatever this says (MM_RECLAIM_LOW_PCT).

config MM_READAHEAD_KIB
    int "File readahead: largest window (KiB)"
    range 0 1024
    default 0   if HWCLASS_EMBEDDED
    default 128
    help
      crates/core/mm/src/memobj/ahead.rs. A read of a file that continues
      cached pages takes more than the page it needs, in one call to the
      file system: twice the pages behind it, up to this. While a reader
      uses a window the kernel task fs-ra reads the next one. Pages evicted
      unused halve the windows of their file. At most 64 pages, whatever
      this says. A real-time Domain, or one with locked memory, never waits
      for pages it did not ask for. 0: every miss reads one page and the
      task does not exist.

config MM_FILE_CACHE_DOMAIN_PCT
    int "File cache: most of it one Domain may fill (percent)"
    range 1 100
    default 50
    help
      crates/core/mm/src/memobj/cache_share.rs. A page counts in the share
      of the Domain whose access read it from the file, whoever uses it
      later. A Domain at its share gives back clean pages of its own before
      it brings another, so one that reads a large file from end to end does
      not push out what the others brought. Its pages that are mapped for
      writing or pinned cannot go and may pass the share. 100: no Domain has
      a share of its own, only the whole cache has a size.

config MM_AGING_INTERVAL_MS
    int "Page-age pass interval per Domain (ms)"
    range 100 600000
    default 1000
    help
      Read only with MM_RECLAIM_COMPRESS. A Domain with a frame limit and a
      charge above its low watermark has its pages aged at most this often:
      the pass clears the Accessed bit of each resident anonymous page and
      collects the bits set since the last pass, so one generation is one
      interval of not being used. A Domain below its low watermark is not aged
      (it cannot be asked to give memory back soon); one that crosses it is
      aged at the next reclaim poll. Recorded threshold: a page is oldest after
      three intervals idle (3 s at the default); shorter intervals separate hot
      from cold pages sooner and pay the pass more often.

      Cost: a walk of the Domain's resident pages per interval, on the reclaim
      task's CPU, with a short IRQ-off section per 64 pages. Where the CPU does
      not set the Accessed bit itself (Svade without Svadu on riscv64, aarch64
      without FEAT_HAFDBS) every page cleared costs one fault on its next use;
      the interval bounds that to one fault per page per interval.

choice
    prompt "Swap: where full compressed segments are written"
    depends on MM_RECLAIM_COMPRESS
    default MM_SWAP_BACKEND_PARTITION if USE_SERVER
    default MM_SWAP_BACKEND_EXTENTS if USE_DESKTOP || USE_IOT_HMI
    default MM_SWAP_BACKEND_OFF
    help
      The last stage of the reclaim order: when the compressed
      pool is full, whole segments of it (never single pages) are written to
      the medium and their frames freed. A fault on a page of a swapped
      segment reads the segment back, verifies it and carries on as for any
      compressed page.

      Encrypted always (MM_SWAP_ENCRYPT); the swap space is a quota on the
      Domain (MM_SWAP_DOMAIN_KIB); the I/O goes through the block layer's
      queue and is never made from a real-time hart; a Domain on a locked
      memory row never has a page in a swapped segment. One Rule::SwapOut
      decision record per eviction storm.

      Off on robot, industrial, automotive, firmware, wearable and gateway:
      determinism, admission instead of overcommit, SD/eMMC wear. Without
      swap every table below is zero-sized and the fault path has no swap
      test.

    config MM_SWAP_BACKEND_OFF
        bool "off: no swap"

    config MM_SWAP_BACKEND_PARTITION
        bool "partition: a swap partition (server)"
        help
          The GPT partition of the Linux swap type that a `[swap.NAME]` row
          of the topology names by its GUID, on any disk. Without a row
          there is no swap. It is the kernel's alone: once claimed at boot,
          no capability names it. Its size is fixed; a smaller partition than
          MM_SWAP_SEGMENTS segments holds fewer. The built-in topology has
          such a row (MM_SWAP_PARTITION). Cost: see MM_SWAP_SEGMENTS.

    config MM_SWAP_BACKEND_EXTENTS
        bool "extents: fixed extents of an azvol volume, by capability (desktop, iot-hmi)"
        help
          The extents an azvol mount hands over as an object, for a machine
          that has no partition to spare: blocks that are not copy-on-write,
          carry no checksum, and stay out of snapshots, scrub, defrag and free
          while they are swap. No path names them. The topology grants them: a
          [swap.NAME] row with `volume = "NAME"` of an azvol volume; without
          such a row swap stays off. Every extent is checked against the
          device and the volume's partition. The area is MM_SWAP_SEGMENTS
          segments long at most, in at most MM_SWAP_EXTENT_RUNS runs, fixed for
          the attach: it does not grow or shrink. Every attach draws its own
          key; the contents are ciphertext under a key that lives in RAM, so
          swap does not survive a reboot.

          Cost: .bss per run (MM_SWAP_EXTENT_RUNS) and the volume's space for
          the whole area, taken at boot.

    config MM_SWAP_BACKEND_FILE
        bool "file: a swap file on FAT32 or azvol, by path (board option)"
        depends on SECURITY_GENERAL
        help
          Ambient authority: whoever has the path's mount has the swap file,
          so only the General posture offers it. A file at MM_SWAP_FILE_PATH, on a FAT32 volume (below 4 GiB, never
          sparse) or an azvol one, for a machine that has no partition to
          spare. The file starts empty at every boot and grows by
          MM_SWAP_FILE_GROW_SEGMENTS whole segments when a storm finds no free
          slot, up to MM_SWAP_SEGMENTS; the reclaim task gives the free tail
          back after MM_SWAP_FILE_SHRINK_POLLS passes without swap traffic.
          The VFS pins it (nothing opens, truncates, renames or removes it) and
          the swap layer writes its blocks directly, cut along the sector runs
          the filesystem reports (MM_SWAP_FILE_RUNS), so a segment never goes
          through the filesystem; a file the filesystem scatters over more runs
          than that is not grown. The contents are ciphertext under a key that
          lives in RAM, so reading the file or the medium gives nothing, and
          swap does not survive a reboot.

          Cost: .bss per run (MM_SWAP_FILE_RUNS), one growth step of zeros
          written through the filesystem, and the flash wear of those writes
          and of the segments themselves (the reason a small card keeps swap
          off).
endchoice

config MM_SWAP_BACKEND
    def_bool !MM_SWAP_BACKEND_OFF && MM_RECLAIM_COMPRESS
    help
      Swap exists (either backend). The tables below are sized only then.

config MM_SWAP_ENCRYPT
    def_bool MM_SWAP_BACKEND
    help
      Not a knob. A segment leaves the kernel's RAM only as AES-128-CTR
      ciphertext under a fresh nonce and key made at boot, with an
      HMAC-SHA256 tag over (slot, nonce, ciphertext) that stays in RAM, so a
      block that was changed, swapped between slots or replayed from an
      earlier write is refused when it is read back. The key never leaves
      RAM: swap does not survive a reboot, by design.

config MM_SWAP_FULL_PCT
    int "Live share of a segment before it is written out (%)"
    range 50 100
    default 87
    help
      Read only with MM_SWAP_BACKEND. Only full segments are written: after
      the holes are slid out, the live blobs must fill at least this share of
      the segment. A sparser one is left for the compactor, which empties it
      into the others' tails for nothing instead of a write.

config MM_SWAP_PARTITION
    string "Swap partition (MM_SWAP_BACKEND_PARTITION): its GPT GUID"
    default "46f929c9-28c6-54c3-bc77-3af0febf27b9"
    help
      Read only with MM_SWAP_BACKEND_PARTITION. The `partition` of the
      built-in topology's `[swap.main]` row: the machine swaps to the
      partition of type swap with this GUID, on whichever disk it is. The
      default is the GUID that `tools/image/make_parted_disk.py --swap` gives
      its partition. `sgdisk --partition-guid` gives it to one that exists.
      No such partition, two of them, or one of another type: swap stays off
      and the boot says so. Text that is no GUID does not build. A signed
      topology file replaces the row.

config MM_SWAP_FILE_PATH
    string "Swap file path (MM_SWAP_BACKEND_FILE)"
    default "/fat/SWAP.AZS"
    help
      Read only with MM_SWAP_BACKEND_FILE. The file, with its mount point
      ("/fat/SWAP.AZS": the FAT32 volume's root directory, an 8.3 name; an
      azvol volume's mount point from its topology row, any path below it).
      It is created, or emptied, at every boot: its old contents were
      ciphertext under a key that is gone.

      Cost: none.

config MM_SWAP_DETACH_WAIT_MS
    int "Longest a swap off waits for steps on the medium (ms)"
    range 10 600000
    default 5000
    help
      Read only with MM_SWAP_BACKEND_EXTENTS. Taking the area away stops the
      steps that write and waits, one millisecond at a time, for the ones
      already on the medium to end, since the volume's blocks may not be given
      back under a write. A wait past this, or one whose caller is being ended,
      answers Again: swap stays attached and its writes are on again. This
      bounds how long the one control call holds its claim.

      Cost: none.

config MM_SWAP_EXTENT_RUNS
    int "Runs a swap extents object may be scattered in (1-128)"
    range 1 128
    default 16
    help
      Read only with MM_SWAP_BACKEND_EXTENTS. The azvol mount reports the
      object's blocks as runs of sectors, once per attach; the swap layer
      keeps them and cuts every request along them. An object in more runs than
      this is refused and swap stays off.

      Cost: a run record each, in .bss.

config MM_SWAP_FILE_SHRINK_POLLS
    int "Idle reclaim passes before the swap file shrinks"
    range 1 100000
    default 100
    help
      Read only with MM_SWAP_BACKEND_FILE. The reclaim task looks at the swap
      file once per MM_RECLAIM_POLL_MS when memory is not low; after this many
      looks in a row with no segment written or read, the free tail of the
      file (in whole growth steps, never below the highest segment in use) is
      given back to the volume. 100 looks are 10 s at the default poll.

      Cost: none.

config MM_PRELOAD_CACHES
    bool
    default y if RT_HARD || RT_MIXED || USE_INDUSTRIAL || USE_AUTOMOTIVE
    help
      Fill every boot cache (the TLB per-space record, the exec bounce buffer, the
      TCP connection table, the boot volume's sector cache) at boot and seal it:
      a sealed cache never asks the page allocator for more, so on a real-time
      preset no allocation on a task's path reaches the page allocator for these
      objects, and their RAM is committed up front. Derived from the real-time
      and industrial/automotive choices; without it the caches take their memory
      on first use.

config MM_PATH_RESERVE_UNITS
    int "Path spill units reserved per Domain"
    range 3 64
    default 3 if HWCLASS_EMBEDDED
    default 8
    help
      A path that does not fit the 256-byte object the system-call layer keeps
      on its stack is copied into 4 KiB spill units (crates/core/mm/src/path_reserve.rs).
      Each Domain has a reserve of this many units, made on its first spill
      (a Domain that never spills holds none) and charged to its kernel
      memory when made. A task that needs k units takes all k at once or
      sleeps in line for them (interruptibly), so a spill never fails for
      memory after the units exist. The floor of 3 is a rename of two long
      paths: one unit for the name being copied and one for each joined path.
      No unit is held while a file system works.
      A call that needs more than this many units is refused.

      Cost: one spill unit of the Domain's kernel memory for each unit made;
      a Domain makes as many as it has spills in flight at once, never more
      than this.

config UACCESS_HOLD_BYTES
    int "User memory copy: bytes copied with interrupts off at most"
    range 64 65536
    default 1024 if RT_HARD
    default 4096 if AARCH64_PAGE_16K
    default 16384 if AARCH64_PAGE_64K
    default 1024
    help
      crates/core/mm/src/uaccess.rs, HOLD. A copy between the kernel and a
      program keeps interrupts off from the page-table walk to the last byte
      it copies in that page, so that no other CPU frees the page under it.
      It lets them in again after this many bytes and walks the table again
      for the next ones. The value is rounded down to a power of two and
      never passes one page. The default is a quarter of a page, 1024 bytes
      whatever the page size under RT_HARD.

      Cost: one page-table walk for each step; a smaller value shortens the
      longest delay of an interrupt and slows a long copy.

config BOOT_MIN_RAM_MIB
    int "Minimum managed RAM to admit the boot (MiB, 0 = none)"
    range 0 RAM_SIZE
    default 128 if BOARD_QEMU && PRESET_GENERIC && HWCLASS_SBC && RAM_SIZE >= 128
    default 0
    help
      Refuse a boot whose vetted firmware memory span is smaller than this
      floor, before the page allocator writes frame descriptors. QEMU's
      generic SBC preset requires at least 128 MiB. Other presets retain
      their existing admission policy until their minimum is established.

      Cost: one comparison at boot.

config FW_MEM_CEILING_MIB
    int "Ceiling on the RAM the firmware may claim (MiB, 0 = none)"
    range 0 65536
    default RAM_SIZE if BOARD_QEMU || HWCLASS_EMBEDDED
    default 0
    help
      The boot describes the RAM the device tree (or the firmware memory map)
      claims with one 32-byte descriptor per 4 KiB frame, written just above
      the kernel image before anything checks the claim against the board. A
      claim larger than the RAM the board has puts that array past the end of
      RAM: a bus fault with nothing on the console. With a ceiling, a claim
      longer than this many MiB is cut to it, with a `[MM]` warning, before the
      array is sized from it.

      Defaults to RAM_SIZE where RAM_SIZE is exact: QEMU (`make qemu` passes
      -m RAM_SIZE) and the embedded class (boards with 16 or 64 MiB, RAM_SIZE
      their size). Elsewhere RAM_SIZE is only the RAM the board is expected to
      have and a machine may carry more, so 0 (no ceiling) is the default; a
      deployment that knows its RAM sets it.

      Cost: none at run time; one comparison at boot.

config FW_MEM_VET
    bool "Refuse firmware RAM that overlaps device windows or lacks the kernel image"
    default y if !SECURITY_GENERAL
    help
      A `/memory` range that overlaps a device window (the `reg` of a device
      node, a PCI ECAM or `ranges` window) would be handed out as page frames
      and let the allocator write over registers. With this on, the boot cuts
      the windows out of the range, on the side away from the kernel image,
      and says so (`[MM]` warning); a range that does not hold the kernel
      image, or a window over the image, halts with a message instead of
      booting on a map it cannot trust. Nodes that describe RAM
      (shared-dma-pool, simple-framebuffer, ramoops) are not windows. Only a
      device tree is read; the x86_64 memory map has no device nodes.

      On by default for every SECURITY posture but general: a device tree is
      the root of trust, and this is the only check on what its memory node
      may claim. A tree that places a device inside RAM on purpose has no
      reason to under this posture; SECURITY_GENERAL leaves the behaviour
      as it was.

      Cost: one walk of the device nodes at boot (the hwbus walks them
      again later), a fixed array of window slots on the boot stack.

config MM_VA_QUARANTINE_MIB
    int "Quarantine of the addresses a program gives back (MiB, 0: none)"
    range 0 256
    default 64 if SECURITY_CONFIDENTIAL
    default 32 if SECURITY_SEPARATION_STATIC
    default 16 if SECURITY_HARDENED
    default 4
    help
      A program that unmaps a range gets its addresses back for a later map,
      so one that maps and unmaps for ever never runs out of them, nor of
      page tables. They wait first: a range is handed out again only after
      this much was given back behind it, oldest first, and until then a
      stale pointer into it faults. The last range given back always waits
      for the next one, whatever its size. 0 hands a range out at once.

      An address the program names itself (a Linux program's hint or
      MAP_FIXED_NOREPLACE) is not held back. A map that finds no other room is
      the case of MM_VA_EARLY_REUSE.

      The pages are freed at the unmap. What stays is the page tables of the
      addresses that wait, charged to the program's Domain: one table for
      each 2 MiB of them with 4 KiB pages. A map or an unmap walks the lists
      of MM_VA_QUARANTINE_RANGES and MM_REGIONS_PER_SPACE entries
      (Documentation/memory.md has a table for each level).

config MM_VA_QUARANTINE_RANGES
    int "Quarantine of the addresses a program gives back: ranges"
    range 16 512
    default 256 if SECURITY_CONFIDENTIAL || SECURITY_SEPARATION_STATIC
    default 128 if SECURITY_HARDENED
    default 32
    help
      How many separate ranges can wait. Neighbours given back in a row share
      an entry, up to an eighth of MM_VA_QUARANTINE_MIB. A range given back
      when every entry is taken sends the oldest on, whatever the MiB say, so
      for a program that frees small scattered maps this is the bound that
      counts. Each entry is two 32-bit words in every address space.

config MM_WRITE_REVOKE_NOTICE_MS
    int "Time a program has to unmap a write mapping whose capability is revoked (ms)"
    range 0 1000
    default 0 if SECURITY_SEPARATION_STATIC || SECURITY_CONFIDENTIAL
    default 20
    help
      A revoke of a memory object capability with write access that will
      take a write mapping from another program first ends that program's
      watch of the object (PORT_SRC_OBJECT) with a source-gone event, code
      Revoked, and waits until the program has unmapped, the revoker is
      asked to stop, or this time passed. Then the revoke runs as before:
      its answer still means that no program it reached has access left.
      Only a program that watches the object is told and waited for. A
      real-time revoker never waits, nor does anybody while the writable
      shared mappings are contained. 0: nobody is told, the mappings go at
      once; the default from the Separation level on.

      Cost: one look at the object's holders per revoke of such a
      capability; the revoker sleeps at most this long.

config MM_VA_EARLY_REUSE
    bool "Addresses given back serve early when a program has no others left"
    depends on MM_VA_QUARANTINE_MIB != 0
    default n if SECURITY_SEPARATION_STATIC || SECURITY_CONFIDENTIAL
    default y
    help
      A map that finds no room but the addresses its program gave back, which
      still wait (MM_VA_QUARANTINE_MIB), gets them before their turn: the
      program goes on, and a stale pointer into them reaches the new mapping
      instead of a fault. Off, the map is refused and they wait on, so a
      program that has used its whole address space must give back more, or
      ask for less, to get any of them. Both leave an `address-reuse` record.

      Default n from the Separation level on, y below it.

config PMM_COUNTERS
    # cargo-feature: pmm-counters
    bool "Count PMM cache refills and buddy lock spins"
    depends on BUILD_TYPE_DEV
    default n
    help
      Count each empty per-CPU page cache refill attempt and each busy-wait
      iteration acquiring the buddy lock. Measuring uses a cache line per CPU.

      Every memory-info call of any task then prints the machine's totals on
      the console, so only a development build has the option.

config PMM_TYPE_ZONES
    bool "Type-isolated physical frames (page tables and io_ring pages)"
    default y if !SECURITY_GENERAL
    help
      Phase 5 item 5, the kalloc_type lesson (Apple XNU). A frame that held a
      page table or an io_ring page is never handed out as anything else
      after it is freed: it goes on a free list of its own zone
      (crates/core/mm/src/zone.rs) instead of the per-hart cache and the
      buddy lists, and only a zoned allocation of the same zone takes it
      back. A use-after-free of a freed page-table frame then cannot see
      that frame as a ring-3 data page, whose bytes the attacker controls.

      Zones: page-table pages (every level, `vmm::alloc_table`,
      `create_pagetable`, the megapage splits, the kernel-half copy) and
      io_ring pages (`io_ring::create_core`). The security-sensitive
      objects the plan names (task, capability table, endpoint, MemObj
      header) are fixed static tables, type-isolated by construction, so
      there is no kernel-heap zone: no object of those types is ever in
      the heap. A zoned run of contiguous frames (an io_ring over more than
      one page, `pmm::alloc_run_zone`) goes back to its zone, joins the
      free runs next to it, and only a run or a page of the same zone takes
      it back. A zone grows only when no pooled run holds the request.

      On by default for every SECURITY posture but general. A kernel built
      with the `ktest` cargo feature runs the zones whatever this says (as
      LOCKDEP_KTEST does for lockdep): `mm_zone_no_cross_type_reuse` needs
      them. Off, the zoned allocation is `pmm::alloc_page` and a free costs
      what it did.

      Cost: no growth in RAM per frame (the tag takes a word the descriptor
      was already padded with), .data for the two lists and their locks, one
      load and compare in `pmm::free` (nothing with this off). A zoned
      allocation takes its zone's lock on a hit and on a miss: there is no
      per-hart cache for zones, so page-table allocation under a fork storm
      serializes on one lock (a general allocation is untouched). Memory: a
      zone keeps its high-water mark, up to a share of the RAM
      (PMM_ZONE_PAGE_TABLE_PCT, PMM_ZONE_RING_PCT). Frames freed to a zone are counted by
      `pmm::free_pages()` (they are not leaked, as with a frame in another
      hart's cache) but a general allocation cannot take them; read how many
      with `pmm::zone_pages()`.

config PMM_BAD_FREE_RECORD_OFFSET
    bool "Include the managed RAM offset in refused-free decision records"
    depends on SECURITY_GENERAL && BUILD_TYPE_DEV && KASLR_NEVER
    default n
    help
      Include the byte offset of the refused address from the first managed
      frame. An unmanaged address or a withheld offset is encoded as u64::MAX.
      The crash entry names the offset of the last refused free only with
      this option. The public inspect counter carries only the total.

config PMM_PAGE_OWNER
    # cargo-feature: page-owner
    bool "Record the allocating call site and Domain of every frame"
    depends on !RT_HARD
    default y if KTEST || (SECURITY_HARDENED && BUILD_TYPE_DEV)
    default n
    help
      Every frame keeps the hash of the call site that allocated it
      (`#[track_caller]` on the page allocator's entry points, so the site is
      the code that asked for the page) and the key of the Domain the calling
      task belonged to. A refused free (`PMM_BAD_FREE_HALT`)
      then names both: the panic message gives the file and line, and the
      decision record `bad-free` carries the Domain as its subject and the
      site hash in the high half of its second number, so a record never
      holds an address. A free leaves the fields: a double free names the
      frame's last owner, marked as such (bit 31 of the record's low half).

      Cost: a few stores per frame allocated, one more argument on each
      allocator entry point, and a site word per frame after the
      descriptor array. The descriptor does not grow in any build. Off:
      nothing, and `pmm::frame_owner` is `None`. Off by default on a hard
      real-time image.

config MM_HW_DIRTY
    bool "Write back only the pages a store reached (hardware dirty state)"
    default y
    help
      A write-back of a Paged object (msync, the reclaim worker, close) used
      to write every page under a writable mapping, because a store left no
      record the cache could read. With this on, and a CPU that keeps one
      (`Mmu::dirty_in_hardware`: x86-64 always, riscv64 with Svadu, aarch64
      with TCR_EL1.HD and A64_HW_DIRTY; riscv64 without Svadu and aarch64
      without HD keep it by fault with RV_DIRTY_FAULT and A64_DIRTY_FAULT,
      `Mmu::dirty_by_fault`), the write-back reads the dirty state
      of the leaves (`Mmu::harvest_dirty`), clears it with an atomic update,
      shoots the range down and only then copies the page, so a store before
      the shootdown is in the copy and a store after it sets the state again.
      A pinned map, a leaf with no state (no DBM on aarch64) and a CPU
      without hardware state keep the old rule: every page under a writable
      mapping is written. n: that rule always.

      Cost: one table walk and one shootdown of the mapped window per
      write-back with a writable mapping, in place of a write of every page
      of it.

config MM_RETIRE_MAX
    int "Most frames memory errors may retire"
    range 0 1048576
    default 256
    help
      A frame taken out of service (`retire::retire`: a memory error reported
      for it, or an immutable frame that no longer matches its hash) never
      returns to the allocator. A storm of reports (a Rowhammer-style
      pattern, a failing DIMM) must not empty the RAM: past this many
      retirements the next is refused, the first refusal is recorded as an
      alarm (`frame-retired`, Deny) and the rest are counted.

      Cost: none until a frame is retired.

config MM_RETIRE_CORRECTED
    int "Corrected errors that wear a frame out"
    range 0 1000000
    default 10
    help
      A memory controller corrects a single flipped bit and says where. One
      now and then is a cosmic ray; the same frame again and again is a cell
      that is failing, and the next flip may be one it cannot correct. A
      frame that had this many within MM_RETIRE_CORRECTED_HOURS is taken out
      of service like one with an uncorrected error (`retire::note_corrected`),
      within MM_RETIRE_MAX. 0: a corrected error is only recorded.
      Acted on by the reclaim task (MM_RECLAIM_COMPRESS); without it, no
      report made from an interrupt retires a frame.

      Cost: a table of 16 frames; none until an error is reported.

config MM_RETIRE_CORRECTED_HOURS
    int "Hours within which they count"
    range 1 8760
    default 24
    help
      The window of MM_RETIRE_CORRECTED. It starts at the first error and
      starts again at the first one past its end.

      Cost: none.

config RAS_USER_COPY
    bool "A memory error in a user page the kernel copies from fails the call"
    default y if HWCLASS_SERVER
    default n
    help
      The kernel reads a task's memory for it: an argument, a string, a
      buffer to write. y: that read is a copy in assembly that the trap
      policy can end. An uncorrected error in the page is recorded, the frame
      is taken out of service and the call answers `Io`. n: the kernel halts,
      as for an error in its own memory.

      Covers an error the CPU reports on the load itself, with its address:
      a synchronous external abort on aarch64, the hardware error exception
      on riscv64. On x86_64 every machine check still halts. An error in the
      kernel's own memory, in a page it writes for a task and in a futex
      word halts with either value.

      Cost: the copy moves two registers a turn on aarch64 and one on
      riscv64, slower than the unrolled one for long copies; the same
      instruction on x86_64.

config MM_IMMUTABLE_MAX
    int "Frames that may be registered as immutable"
    range 0 65536
    default 256
    help
      The pages of a kept program image (EXEC_IMAGE_CACHE_KB) never change
      after the load that verified them. They are registered with a hash
      when the image is kept; the reclaim task hashes a few again each poll.
      A page that differs is retired and its image is dropped, so the next
      start of the program reads and verifies the file again. Pages past
      this many are kept without the check. Needs no ECC. 0: none.

      Cost: a table of this many rows, each a frame, its image and a hash,
      and one more hash of an image's pages when it is first kept.

config MM_SCRUB_FRAMES
    int "Frames the scrub reads each reclaim poll"
    range 0 4096
    default 16
    help
      The immutable check hashes, and the patrol reads, up to this many frames
      per poll of the reclaim task, which never runs on a real-time CPU. The
      patrol reads every managed frame once per period so an ECC controller
      reports what it finds, and only runs once an architecture's error
      source exists (`scrub::set_error_source`); the immutable check always
      runs. 0: neither.

      Cost: the frames read per poll, bounded by this value.

config PMM_BAD_FREE_HALT
    bool "Halt on a refused frame free (double free, pinned, reserved or unmanaged frame)"
    default y if !SECURITY_GENERAL
    help
      `pmm::free`, `free_page` and `free_run` take back frames the kernel
      allocated. A frame that is already free, pinned, reserved or outside the
      managed RAM is never put on a free list: the frame is left out, the
      count `pmm::bad_frees()` rises and the last address is kept (Linux
      `bad_page` does the same). With this on, a refused free of a program's
      page (its address space, a memory object its Domain owns) ends that
      Domain, and any other panics: a frame descriptor or the kernel's own
      book-keeping is corrupt, and the next allocation could hand the frame
      to two owners.

      On by default for every SECURITY posture but general (fail closed).
      Off, the frame is leaked and the boot goes on; the next crash entry
      carries `taint=pmm-bad-free:<count>@<last address>` and the inspect
      tree counts them in `memory/bad_frees` and `metrics/mm/bad_frees`.
      With decision recording enabled the first refusal and at most one per
      second thereafter carry the total and the intervening omitted count.

      Cost: none on a free that succeeds.

config PMM_BAD_FREE_END_DOMAIN
    bool "End the Domain whose page a refused frame free names, without halting"
    default y if !SECURITY_GENERAL
    help
      A refused free of a program's page (its address space, a memory object
      its Domain owns) ends that Domain even with PMM_BAD_FREE_HALT off. A
      refused free in the kernel's own books is recorded and counted, and
      halts only with PMM_BAD_FREE_HALT. Off, and PMM_BAD_FREE_HALT off, a
      refusal is only recorded and counted.

      On by default for every SECURITY posture but general: from Hardened a
      program whose books the allocator proves wrong does not keep running.

      Cost: none on a free that succeeds.
