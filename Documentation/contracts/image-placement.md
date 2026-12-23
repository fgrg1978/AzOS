# Where a native image is placed

A native image is a static PIE: `ET_DYN`, linked at `--image-base=0x200000`, with only relative
relocations. Kconfig `USER_ASLR` (n, page, 2mib) moves each spawn of one by a random distance
from its linked address. The kernel does the move; the program carries no relocation code.

## The distance

- The places an image has are `k * step` for `k` in `0..count`, `step` being the policy's (the kernel
  page size, or 2 MiB) raised to the page size and to the largest `p_align` of the image, and `count`
  the steps that leave the image's end under the low area (`SegLimits::low_max`, 32 MiB), plus one:
  `elf_bounds::aslr_steps`. An image with no second place, a fixed-address image, a foreign image and an
  image that names a system image have none and stay where they were linked.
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

The walk (`SegWalk`, `elf_bounds::load_bias`) takes the distance as `ImageParams::aslr_delta` and checks
it before the first segment is mapped: a multiple of the page size and of every segment alignment, the
lowest segment above the null guard, the end under the low area. Every segment address, the entry, the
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

A verified image kept for faster spawns holds frames mapped at the linked address, so while `USER_ASLR`
is on the loader keeps none (`spawn::capture_image`).

## Admission

`image_frames` already counts the vDSO path apart from the image and the stack, which share upper
tables in fact. That spare frame covers the one more last-level table a moved image can need
(`topology-tests`: `moved_image_costs_one_table`).

## Tests

`tests/host/sched-wake-tests/src/aslr_tests.rs`: the walk at a distance, the refusals, the places, the
draw, the unseeded boot, both relocation forms, text identical across distances, and the places of the stack and the
mmap area. The canary
`aslr-fixed-seed-canary` makes `pick_delta` ignore its word. On a boot, the gate rows `aarch64 aslr: ...` start six
children for each of the image, the stack, the mmap area and the vDSO and count their places.
