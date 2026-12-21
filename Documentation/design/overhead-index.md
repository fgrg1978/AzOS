# Overhead index

> **Status:** draft
> **Supersedes:** none
> **Superseded by:** none

## Summary

The manufacturing "idiot index" divides the cost of a finished part by the cost
of its raw material: a high ratio points at waste in the process, not in the
material. Applied to an operating system, the overhead index of a piece of work
is what the system pays for it over the least that work needs: the cycles of a
system call over the cycles of the trap alone, the bytes of the image over the
bytes of the code it runs, the tokens of a crate over the tokens of what it
says once. This note evaluates the index as a measure of avoidable complexity,
resource use and abstraction overhead, and proposes to keep it as a set of
per-axis ratios, each computed by a tool already in the tree, never as one
composite number.

Source: `tools/lint/duplication_lint.py`, `tools/lint/size_budget.py`,
`tools/bench/vsbench_compare.sh`.

## Motivation

Cost an operating system pays for no reason grows in small steps that no single
change shows: a layer that copies a buffer the next layer copies again, a check
repeated on every call, a helper written twice, a feature built in where no
configuration uses it. The ratchets in the tree stop growth along one dimension
each, against their own baseline. None of them relates a cost to the work it
buys, so a baseline can be small and still far above what the work needs.

Source: `tools/lint/file_size_lint.py`, `tools/lint/comment_ratio.py`.

## Detailed design

Each axis has a numerator the tree measures and a floor: the least the work
needs, stated so that it can be measured or derived. The index of the axis is
numerator over floor; where the floor is zero the index is the count itself,
and its ratchet only falls. File size and image have no derived floor yet: their
column holds a budget, and their ratio is budget utilisation, not overhead. An
image at its baseline reads 1 whatever bytes it could still lose.

| Axis | Numerator | Floor | Tool |
|------|-----------|-------|------|
| Duplication | tokens in clones of 100 tokens or more | zero | `tools/lint/duplication_lint.py` |
| Text that is not code | comment lines per thousand lines in each crate | the per-mille target | `tools/lint/comment_ratio.py`; `tools/lint/comment_strip.py` removes the mechanical part |
| File size | nonblank code lines per file | none yet; the ceiling per file is a budget (utilisation) | `tools/lint/file_size_lint.py`, `tools/lint/areas/*/file_size.tsv` |
| Silenced warnings without a reason | attributes containing an `allow` or `expect` without a reason | zero | `tools/lint/allow_attr_lint.py`, `tools/lint/allow_attr.tsv` |
| `unsafe` | `unsafe` sites per crate | zero outside the authorised base crates | `tools/lint/unsafe_budget.py` |
| Image | `.text`, `.rodata`, `.data`, `.bss` | none yet; the committed baseline is a budget (utilisation) | `tools/lint/size_budget.py`, `tools/lint/size_budget.tsv` |
| Layering | dependency edges to a higher layer | zero | `tools/lint/dep_direction_lint.py` |
| Indirection on hot lanes | `dyn` and function-pointer calls reachable from trap, syscall, fault and IRQ entry | zero | `tools/lint/service_hot_lint.py` |
| Run time | cycles of a system call, an IPC round trip, a context switch, a page fault | proposed, not measured: the same entry and exit with no work, on the same core, per operation | `tools/bench/vsbench_compare.sh` |

Rules of reading:

- The floor of the run-time axis is meant to be the hardware, not another
  kernel: the difference between the measured operation and a trap that does
  nothing is the abstraction overhead. No lane times that empty trap yet. The
  null system call of `vsbench_compare.sh` includes the software entry work, so
  it is no hardware floor for IPC, a context switch or a fault, and a ratio over
  it understates the overhead. Each operation's floor stays proposed until a
  lane measures it. Linux on the same host stays the second reference, the one
  the project measures against.
- A cost the design requires is not overhead. The capability lookup on a call,
  the bounds check on a ring entry and the scrub of a stack on a domain switch
  are part of the floor of their operation, and each is named as such in the
  floor's definition.
- An axis reports per crate, per file or per operation, never as a sum over the
  tree: the place the ratio is high is the finding.

No new measuring tool is needed. Every axis above has its tool and baseline; the
index adds the floor column and the reading rules.

Source: the tools in the table, `Documentation/design/trap-and-switch-cost.md`.

## Drawbacks

- A ratio invites optimising the ratio: lowering a numerator by moving cost to
  an axis that is not measured, or raising a floor by redefining the work.
  Floors change only in a reviewed commit, as the baselines do.
- Some floors are estimates. The least memory a process needs, or the least
  energy an idle board draws, depends on hardware the tree does not model.
- Per-axis ratios do not rank one axis against another: a change that trades
  image bytes for cycles has no single score.

Source: `tools/lint/size_budget.tsv`, `tools/lint/areas/*/file_size.tsv`.

## Rationale and alternatives

- **One composite number** (a weighted sum of the axes). Not chosen: the units
  do not compare, the weights would be arbitrary, and a security check would
  score as waste.
- **A new tool that measures everything at once.** Not chosen: it would
  duplicate the existing lints and benches, and two tools measuring one thing
  drift apart.
- **Linux as the only denominator.** Not chosen: it measures how far the tree
  is from another kernel, not how far it is from the work, and it would copy
  Linux's own overhead into the floor.

Source: `tools/bench/vsbench_linux.conf`.

## Prior art

- N. Wirth, "A Plea for Lean Software", IEEE Computer 28(2), 1995: cost grows
  with features no user asked for; the remedy is a smaller system, not a
  faster machine.
- J. Liedtke, "On micro-kernel construction", SOSP 1995: a concept is tolerated
  in the kernel only if moving it outside would prevent the system's function;
  the floor of a kernel is what that test leaves.
- N. Mitchell and G. Sevitsky, "The causes of bloat, the limits of health",
  OOPSLA 2007: the cost of data structures measured against the bytes that
  carry information.
- L. McVoy and C. Staelin, "lmbench: Portable tools for performance analysis",
  USENIX 1996: operation costs measured against the cost of the hardware
  primitive under them.
- Linux `scripts/bloat-o-meter`: per-symbol size difference between two builds,
  a numerator without a floor.

Source: external references.

## Unresolved questions

- The floor of memory per process and of idle energy: whether to derive them
  from the hardware description or to measure them on a reference board.
- Whether the run-time floor is one empty trap per ISA or one per entry path
  (native system call, Linux personality, IPC fast path).

Source: `tools/bench/vsbench_compare.sh`.

## Future possibilities

- One report command that prints every axis per crate side by side, read from
  the existing baselines, with no threshold of its own.
- A floor column in the run-time lanes, measured in the same run as the
  operation, so that the ratio needs no second run.

Source: `tools/bench/vsbench_compare.sh`.
