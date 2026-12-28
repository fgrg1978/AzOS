# Where a native image is placed

A native image is a static PIE: `ET_DYN`, linked at `--image-base=0x200000`, with only relative
relocations. Kconfig `USER_ASLR` (n, page, 2mib) moves each spawn of one by a random distance
from its linked address. The kernel does the move; the program carries no relocation code.

## The distance

- Native PIE displacements are multiples of the policy step (the kernel page size or 2 MiB), raised
  to the largest segment alignment. The loader counts placements below 32 MiB and placements that fit
  entirely between 34 MiB and the lower of 64 MiB and the module window base, above the last recorded
  device block in that band. One uniform draw covers both sets (`elf_bounds::aslr_steps_above`). An image with no second place, a fixed-address image and a foreign image have
  none and stay where they were linked. A program that names a shared system image has the places clear of it
  (*Shared system images*).
- The distance of a spawn is `HMAC-SHA256(boot key, "azos-aslr-1" || spawn count)`, first 8 bytes, taken
  to a place with `elf_bounds::pick_delta` (a multiply-shift, so every place is as likely). The boot
  key is drawn from the kernel generator once it is seeded and stays in the loader.
- A boot with no seed does not draw from a weaker source: the image is loaded at its linked address,
  the `aslr-spawn` decision record is Deny, and `azos_sched::aslr_draw::unseeded_spawns` counts it.
  A placed spawn is an Admit record holding the distance (`displacement`), the places and the spawn
  count, never the key; it reaches the sealed log as security class `ImageLoad`.

## The stack and the mmap area

- A native image's stack ends, and its mmap area starts going down, up to 128 MiB below the fixed place
  (`azos_sched::aslr::area_slide`, `ASLR_STACK_SPAN`, `ASLR_MMAP_SPAN`), drawn with the same key under labels of
  their own (`"azos-stack-1"`, `"azos-mmap-1"`). An exec into a native image draws again; a fork keeps its parent's.
- The place is a 2 MiB block and a page in it. A stack stays inside one block with the largest startup block
  (`SPAWN_ARGS_MAX`) under it, and the mmap area keeps 1 MiB of its first block, so a moved area takes no page table a
  fixed one did not: a row's `mem_pages` holds in every place.
- Everything the area can reach is kept apart from it: `USER_STACK_FLOOR` counts the span and the largest stack, and
  the locked rows' regions end below it. The seed slot and the startup block lie just under the drawn top; a
  program finds them by the words it starts with, never by a constant.
- A place whose 2 MiB blocks a device window takes is drawn again, up to four times, and then the stack stays at its fixed
  top (`aslr-areas`, Deny, reason 2). A device window asked for later over the blocks of a live stack is refused
  (`map_mmio_region`), whether or not the stack's pages are in (`note_stack`): in that task it would lie under the stack, and the kernel would write the stack for the device.
- A foreign image, whose runtime places its own mappings, keeps the fixed top and ceiling. So does a native one on
  a boot with no seed.
- Each draw is an `aslr-areas` record: Admit with both addresses, Deny with the reason.

Places, with `USER_ASLR` = page (2mib in parentheses) and the default stack:

| Page size | Stack | mmap area | vDSO |
|---|---|---|---|
| 4 KiB | 24,320, 14 bits (64) | 16,448, 14 bits (64) | up to 128, 7 bits |
| 16 KiB | 6,080, 12 bits (64) | 4,160, 12 bits (64) | up to 128, 7 bits |
| 64 KiB | 1,472, 10 bits (64) | 1,088, 10 bits (64) | up to 128, 7 bits |

The build refuses a page policy that leaves either area under 9 bits (`aslr_draw.rs`; 6 bits where a default
stack and the largest startup block pass 1 MiB). The counts hold for the default stack: an image that asks for one near
2 MiB or more fills its block and has 64 places, 6 bits, in steps of a page too. The native address space is the RAM base wide (1 or 2 GiB), which is
what bounds these.

## Loading at a distance

The walk (`SegWalk`, `elf_bounds::load_slide`) takes the distance as `ImageParams::aslr_delta` and checks
it before the first segment is mapped: a multiple of the page size and of every segment alignment, the
lowest segment above the null guard, the end within the selected placement band. Every segment address, the entry, the
program-header address of the auxiliary vector and the break move with it. The stack, the mmap area and the
vDSO each move on a draw of their own (below; Documentation/abi.md, "The vDSO"), so the address of one says
nothing of the others.

The kernel then relocates the image (`elf_bounds::apply_relocs`), before the image is sealed and
before any task runs in it:

| Entry | Written word |
|-------|--------------|
| `Elf64_Rela`, `R_*_RELATIVE` | `addend + distance` |
| `DT_RELR` address entry or bitmap bit | the word's contents `+ distance` |

Both forms are accepted by `check_relocs` (a `DT_RELR` table needs `DT_RELRSZ`, and `DT_RELRENT` 8
when present). Every relocated word has to lie in a writable `PT_LOAD`, so no text byte is ever
written: an executable segment holds the same bytes at every distance. Another relocation type, a
library, a text relocation or a `DT_REL` table refuses the image.

With `USER_ASLR`, the verified-image cache keeps native executable frames in segment order. Each hit maps them
at that spawn's addresses. The loader reads the private segments again, relocates them and seals the new process's data. The optional spawn census counts these completed spawns in `text_hits`.

## Shared system images

`SYSIMG.ELF` and `STDIMG.ELF` (Kconfig `SHARED_SYSIMAGE`) hold library code that many programs run, one sealed
read-only copy in memory. With `USER_ASLR` the kernel picks the place of each once per boot, when it admits the file. All
programs of a boot see an image at the same address, or its frames could not be shared; the next boot draws again.

A program on an image is two blocks that move apart:

| Block | Holds | Moves |
|---|---|---|
| image group | the image's window, then the program's own copy of the image's writable data | to the image's place, once per boot |
| own group | the program's code, constants, data and break | by its own distance, at every launch |

- **The draw.** `HMAC-SHA256(boot key, "azos-sysimage-1" || image)`, first 8 bytes, over the multiples of the policy's step in
  `[2 MiB, 32 MiB)` that leave room for the group (`elf_bounds::image_place`). A program's own places leave out those that touch
  the group. The linker keeps the own group under 14 MiB and the image group under 2 MiB, so there is always room on one side.
- **The image's own addresses.** A table in the file (`DT_RELR` form) lists the read-only words that hold an address.
  The kernel checks the file's SHA-256, then the whole table, and then moves the words while it copies the image into its frames.
  Only after that are the frames mapped, read-only or read-execute, and nothing writes them again. An entry outside the
  read-only part, or a word that names an address outside the group, refuses the image. The text holds no address.
- **Calls from the program.** Each image function a program uses has one short jump in the program's text and one word in its
  read-only relocated data. The kernel fills the word at launch with the program's other relocations. A static of the image is
  reached through such a word too. Cost: a load and an indirect jump per call, 24 bytes per function used, no table built at
  launch and no page of the image copied.
- **Calls into the program.** The image calls a few functions of the program (its entry, `main`, the panic handler, the
  allocator's names, the hooks a program may define over the library's), each through one word at the start of the program's
  data for the image. The words have pages of their own, named by the program header `PT_SYSIMAGE_CALLS`. The kernel fills them with the other relocations and seals them as it seals
  RELRO (`image-relro.md`), before the program's first instruction, so no thread, no fork child and no `mprotect` can change them.
  They are never set later: a program that wants another function called keeps that choice in its own data. A program
  whose header is missing, or covers anything but whole pages of its file right behind the window, does not load
  (`SysImageRefusal::Calls`). The build fails if another word of that data holds an address of the program, or if one of these
  holds anything but an address of the program's code, or zero for an allocator function the program lacks (`check_calls`).
  The image's own word for the vDSO address lies in the same pages.
  Cost: one page per program and one page-table change per launch.
- **Which distance a word takes.** An address in the image group, its end included, takes the image's; every other takes the
  program's. The build links each program a second time with the blocks elsewhere, and fails if anything but the relocated words
  differs (`tools/build/sysimage_link.py`).
- **Which segments load.** A segment of a program is wholly in its data for the image, or clear of the whole image group, both
  at its linked and at its loaded addresses. The kernel stores a relocation only in a page the program may write, so never in a
  frame of an image (`uaccess::copy_to_unpublished`). The bytes of a segment also go into its text, but not into a frame
  that programs share (`uaccess::fill_segment`).
- **Landing pads.** The image's file and each program carry the GNU property note of their objects. Where the CPU checks
  landing pads (`Mmu::guards_user_text`), the image's text is mapped guarded, as a marked program's own text is. The build fails if
  a program loses the mark its static build has, or if a relocated word points to code without a pad
  (`tools/image/sysimage_pack.py`, `check_pads`). rustc gives `main` no pad on aarch64, so there the image reaches it through a
  pad and a direct branch in the program (`tools/build/sysimage_jump.py`, `LANDINGS`).
- **No seed, no room.** Kconfig `SYSIMAGE_PLACE_REQUIRE` decides, y in the Hardened and Confidential postures and in a
  certifiable build. y: a boot with no seed waits for one, `ENTROPY_UNSEEDED_WAIT_MS` at most; with none the image is refused
  (boot-chain record, reason 6), and so are the programs on it. n: it stays at its linked address, and a build above General
  says at boot that this value is weaker. Both ways the `sysimage-place` record is Deny with the reason. With `USER_ASLR` = n
  there is no draw and no record. The files do not change with the policy.
- **Records.** `sysimage-place` (Admit) holds the place, the number of places and the image, and is written once the image is
  sealed. The console says the place with Kconfig `KASLR_PRINT_SLIDE`, and with `DECISION_RECORDS_CONSOLE`, which prints every
  record.

Places of a 1 MiB group, the same on the three ISAs:

| Step | Places | Bits |
|---|---|---|
| 4 KiB | 7,425 | 12.9 |
| 16 KiB | 1,857 | 10.9 |
| 64 KiB | 465 | 8.9 |
| 2 MiB | 15 | 3.9 |

One leak of an image address tells where the image is in every program until the next boot. It does not tell where any
program's own code, stack or mappings are.

## Admission

`image_frames` already counts the vDSO path apart from the image and the stack, which share upper
tables in fact. That spare frame covers the one more last-level table a moved image can need
(`topology-tests`: `moved_image_costs_one_table`). A program on a system image is two moved blocks and is charged one table more
(`moved_client_fits_budget`).

## Tests

`tests/host/sched-wake-tests/src/aslr_tests.rs`: the walk at a distance, the refusals, the places, the
draw, the unseeded boot, both relocation forms, text identical across distances, and the places of the stack and the
mmap area. The canary
`aslr-fixed-seed-canary` makes `pick_delta` ignore its word. On a boot, the gate rows `aarch64 aslr: ...` start six
children for each of the image, the stack, the mmap area and the vDSO and count their places.

`tests/host/sched-wake-tests/src/sysimage_walk.rs`: the two blocks and the words of each, the places of both, and the refusals
of a bad table. Its canaries are `sysimage-place-taken-canary` (a program may land on the image) and
`sysimage-reloc-unchecked-canary` (a word may name any address). Mutants of `tools/test/mutants.tsv` load a segment that
reaches into the window and ignore `SYSIMAGE_PLACE_REQUIRE`. `sealed_page_refuses_the_loader` in `tests/host/syscall-tests`
tries both stores of the loader on a sealed page, and `client_calls_are_sealed` the program's calls on the pages the image calls
it through. The gate rows `sysimage: shared boot (...)` read those pages back from two programs' page tables; with the runtime
canary `sysimage-calls-writable` the kernel leaves them writable and the row fails. The gate rows
`sysimage: image moves each boot (...)` boot twice and compare; the runtime canary `sysimage-place-fixed` puts the images at one place every time.
