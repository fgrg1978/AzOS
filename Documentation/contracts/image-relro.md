# Full RELRO of a native image

A native image is linked with `-z relro -z now` and a common page size equal to the kernel's
translation granule (`sdk/targets/*-unknown-azos.json`; on aarch64 the build passes the
granule it was configured for). Its `PT_GNU_RELRO` header names the part of the writable data
segment that is read-only once the loader has applied the image's relocations.

## What the loader checks

`crates/core/image/src/elf_bounds.rs`, for a native image:

- At most one `PT_GNU_RELRO`. A second one refuses the image (`RelocReject::Relro`).
- The range lies inside one writable `PT_LOAD` and does not wrap. Anything else refuses the image.
- `relro_range(elf, hdr, granule, native)` gives the range to seal: the first page may start with padding before the first loaded byte.
  A prefix containing loaded data or an unaligned end leaves RELRO bytes uncovered.
  The loader refuses a native image with any uncovered bytes.
- A foreign image is neither sealed nor refused for its RELRO: a program of another ABI
  relocates itself inside the range and seals it with its own `mprotect`.

The range comes from the headers the loader already validated, never from a later datum.

The build checks every native image it makes: `tools/lint/elf_page_perms.py` finds a `PT_GNU_RELRO`
that does not end on the page (at the granule's own size for the 16 and 64 KiB aarch64 images).
`userspace/image_hashes.py`, which writes the table of the images a kernel binds, checks the words for the vDSO's address: each
native program has at least one, and each is aligned and lies wholly inside `PT_GNU_RELRO`, or inside `PT_SYSIMAGE_CALLS` for the one of a
shared system image. Otherwise it writes no table, and the build stops with the program's name and the likely cause.

## What the kernel does with it

A native image is linked at its load address with its relocations already applied
(`--apply-dynamic-relocs`), so the loader writes the bytes of the segments and then seals the
range. The seal is made once the process's address space exists, whichever way the image came
(whole, streamed or from the image cache): the loader adds the image’s ASLR slide to both ends, the pages lose write, and the pager
records the range as sealed.

Before the seal the loader writes the address of the process's vDSO into the word of those pages that the program calls through
(`uaccess::hand_vdso_base`, [`../abi.md`](../abi.md), "The vDSO"). An image with the ABI note and no such word
is refused with `AbiVersion`.

A sealed range stays sealed for the life of the address space:

- `mprotect` and `munmap` that touch it are refused with `Denied` and a `sealed-range` decision
  record (subject: the calling task; fields: the call, the first page, the pages). `PROT_NONE` is
  refused too, as it would give the pages back and a later `PROT_READ | PROT_WRITE` would bring
  back zeroed pages the program can write.
- No mapping is placed over it, through any call that reserves address space (anonymous, file,
  object or physical); the pager answers `Sealed`.
- A fork's child holds the seal its parent holds. An `exec` builds a new address space: it holds
  the new image's seal, and the old one is gone with the old space.
- A foreign image is never sealed (see above).
- A program on a shared system image has a second range, the addresses that image calls it at (`PT_SYSIMAGE_CALLS`,
  `image-placement.md`), sealed in the same step and held the same way.
- Up to four ranges are sealed per address space; a second seal over the same pages is refused.
- A program whose range holds a page that is not mapped read-only after the seal does not start, nor does one whose zeroed
  pages reach a sealed range.

A store to a sealed page faults like a store to code (`Faulted(Access)`).

## Tests

`tests/host/sched-wake-tests/src/relro_tests.rs` covers the range, its rounding, the refusals and
the foreign case. The canary `relro-writable-canary` makes `relro_range` ignore the header; in a kernel it leaves
the image's own range unsealed.

`tests/host/syscall-tests/src/relro_seal.rs` runs the real pager and handlers over a sealed
image: the refusals above, the record, the fork and the end of the space. The canaries
`seal-ignored-canary` (nothing overlaps a seal) and `clone-seal-dropped-canary` (a child has no
seal) make them fail. `tests/host/mm-tests/src/seal_set.rs` covers the set itself.

The QEMU rows `loader: RELRO is read-only` run abitest's `check_relro_sealed`: its own RELRO page
refuses `mprotect`, `PROT_NONE` and `munmap`, and a child's store to it faults.
