# Capabilities

Authority in AzOS is held as capabilities. A task never names an object by a
global identifier and never acts because of who it is; it acts through a handle
in its Domain's capability table, and the kernel checks that handle on every
use. The profile bound to its image can only take an operation away. With
`NET_CAP_REQUIRED` disabled, the provisional socket interface also admits
`DOMAIN_SOCKET` through the profile's network class (see [security.md](security.md#authority-model)). This page describes the handle, the kinds and rights it carries, and the
warrant tree that records where every capability came from and lets the kernel
revoke it. For the use of capabilities to gate physical effects, see
[effects.md](effects.md).

## Handles and slots

A capability crosses the syscall boundary as a `HandleWord` (`usize`), 64 bits on the three 64-bit machines. What is promised is
the width, that bit 63 is 0, so a handle never reads as an error, and the place of the type; the rest is the kernel's. The kernel keeps
the capability itself in a per-Domain table of slots.

| Bits | Field | Width |
|---|---|---|
| 63 | always 0 | 1 |
| 62..57 | type | 6 |
| 56..40 | check | 17 |
| 39..24 | generation | 16 |
| 23..0 | slot | 24 |

The check and the 8 top bits of the slot are 0 in every handle. With
`CAP_HANDLE_MASK`, the kernel XORs all below the type with the Domain's mask when a handle crosses into user
space. User code treats the word as opaque, except for its type tag. Zero
remains `CAP_NULL`. The fixed `DOMAIN_SELF` invocation token retains its
encoding. A capability transferred over IPC is sealed for its
receiver. The table and generation authorise every use.

The mask detects accidental reuse of a handle across Domains: under another
Domain's mask the check comes out 0 once in 2^25 words. Observing a
handle can disclose its mask, so memory disclosure or possession of another
handle in the same Domain defeats its guessing resistance. RPC receipts use the
full warrant reference returned by `ENDPOINT_DERIVE` alongside the opaque handle.

| Event | Mask |
|---|---|
| spawn | the new Domain draws its own |
| fork, native or Linux | the child takes its parent's |
| exec | the Domain draws a new one; its table stays |
| the Domain ends | forgotten |
| a driver swap | the new server takes the old one's, with its table |

A fork child finds its parent's handle words in the memory it copied, and the
kernel cannot reseal words that ring 3 keeps. At that moment the child has read
all its parent knows, the mask included, so a mask of its own would hide
nothing from either. What a fork family gives up is the detection of a
word confused between its members; each still reaches only what its own table
holds. A process that must be told apart from its creator is spawned, or execs.

Each mask is an independent draw from the entropy generator, so one Domain's says
nothing about another's; with a fixed `CAP_HANDLE_MASK_SEED` it is the next of a
repeatable sequence. No boot falls back to unmasked words. While the pool is
unseeded a mask still refuses another Domain's words but can be guessed: the
first one is recorded as `hardening-fallback` subject 14 (`handle mask unseeded`), and
a Domain or an exec that starts after the seed draws a strong one. The option
is on by default where a boot source credits the entropy pool, and unavailable
in micro.

Source: `crates/core/abi/src/cap.rs` (`CapHandle`, `HandleMask`, `CAP_NULL`).

### The slot word

Inside the table each slot is two 64-bit words. The first is the word every
check reads (`slot_word` in `crates/core/abi/src/cap.rs`).

| Bits    | Field       | Meaning                                                       |
|---------|-------------|---------------------------------------------------------------|
| 0..8    | type        | `CapType` raw value; 0 means the slot is free                 |
| 8..14   | rights      | `CapPerms` bits as granted                                    |
| 14      | `EXPIRES`   | the slot's warrant has a deadline or at least one caveat      |
| 15      | `WEAK`      | the slot's warrant is weak (see [Weak warrants](#weak-warrants)) |
| 16..32  | generation  | survives a revoke and restarts after a confirmed sweep         |
| 32..64  | resource    | the type's own id, or a packed pool index and object generation |

The second word (`CapExt`, with Kconfig `CAP_SLOT_EXT`) holds the badge a
server sees on a call made through an endpoint capability, the generation of the
device that badge names, and eight more permission bits (`rights_hi`). What they
mean goes by the type. On an endpoint: `CapExt::STICKY` (a copy keeps the badge) and
`CapExt::FILES` (the endpoint server accepts open files). On a directory: the
classes `LIST`, `APPEND`, `CREATE` and `DELETE` of `DirRights`, whose other three are
bits of the first word. All other bits are 0
in every capability. A mint that sets a reserved bit is refused (`CapExt::known`), and a
copy, a move or a fork takes the word of its source, so a bit that gains a
meaning later is set on no capability minted before it. With `CAP_SLOT_EXT` off, slots are one
word, every capability is unbadged, and minting a badged copy or a directory with one of those four classes is refused.

For Port, Shm, IoRing, Endpoint, Domain and Socket capabilities the resource word
packs the object's pool index with the object's own generation (`objref` in
`crates/core/caps/src/objref.rs`), so a handle also goes stale when the object
it named is freed and its pool slot reused. Before a slot's generation wraps,
every capability at that index is revoked in every table (`objref::sweep_index`;
for a Domain, the scheduler calls it when a domain slot wraps, and for a Socket,
the socket table does). With no sweep installed, a domain or socket slot whose
generation would wrap is retired and never handed out again, so a wrap fails
closed. For every other type the resource is the
type's own id.

The resource word of the `Device` classes (`IRQ`, `MMIO`, `IOPORT`) is opaque to
a program: it may carry a generation of the line or the device beside its number,
and a program reads no number out of one. `CAP_INFO_LOOKUP` finds an `IRQ`
capability by its line number, whatever else the kernel keeps in the word.

A `File` capability to an open file is packed too: the descriptor and the count
of opens it has seen, compared under the file table's lock at every use. A
descriptor whose count runs out opens nothing until no other is free and its
index was swept. The capability is the authority. The task the file was opened
for decides only whose exit closes it and whose quota it counts in.

Source: `crates/core/abi/src/cap.rs` (`slot_word`, `CapHandle`),
`crates/core/caps/src/cap.rs` (`CapSlot`, `CapExt`, `CapTable`),
`crates/core/caps/src/objref.rs`, `config/limits/Kconfig.limits`.

### Objects and the thread that made them

The threads of a process share one table, so any of them may use a handle
another one was given. How long the object lives depends on its kind.

| Object | Ends with |
|---|---|
| Port, io_ring, socket | the process |
| Memory object | the last Domain that holds a reference |
| Endpoint | the serving thread, or the last serving member when an endpoint group is enabled |
| Binding of an interrupt line to a port, DMA binding | the thread that made it |

When the last serving thread of an endpoint exits, callers blocked on it answer
`PeerDied` and the handle is stale for the threads that stay. An endpoint group
can continue under a remaining owner ([ipc.md](ipc.md#endpoints)). When a thread
that bound a line or mapped memory for a device exits, the binding ends, and the
device is stopped first where no IOMMU confines it. A program that must keep one
of these past a worker creates it in a thread that lives as long as the process.

### The table

A Domain's table starts with `CAP_CHUNK_SLOTS` slots. A grant takes the free
slots of the table in turn, from the last one granted on; when none is free the
table grows by a chunk of as many slots, up to `MAX_CAPS_PER_TASK`, which the
slot field of a handle bounds at 65536. A slot never moves, so a handle outlives
the growth. The kernel's leases of file mappings ([Leases](#the-warrant-tree))
take none of those: a table has `FILE_LEASE_DOMAIN_GROUPS` slots more for them,
so a program that holds all it may still maps files, and its mappings leave it
every slot. A lease past that room is counted with the program's capabilities.

| Part | Where | When |
|---|---|---|
| slots, extension words, warrants, and one caveat block per eight slots | in the chunk of the slot | a chunk after the first: at the grant that needs it |
| re-parent rows of its own (see [the warrant tree](#the-warrant-tree)) | in the table | with the table |

The table and each chunk are charged to the Domain's kernel memory. A grant
that finds the table at its full size, the Domain's limit reached or no memory
left is refused, and nothing is granted. A capability with caveats needs a block
in the chunk of its slot. When the Domain ends its chunks go back, after a grace
period: a reader of another Domain's table without its lock runs in a read
section, and a task reading its own needs none, since its Domain lives. With
`CAP_CHUNK_SLOTS` at 1024, the default where the boot caches are filled at boot,
a table of up to as many slots is whole when it is made and no grant asks for
memory; so is any table without `RCU_QSBR`.

Authority is in the capability. No table, index or task id gives any: what a
call may do is what the slot its handle names says, and every kernel object a
capability can name is reached that way or not at all.

Source: `crates/core/caps/src/cap_chunk.rs`, `crates/core/caps/src/cap_store.rs` (`TableCell`), `config/limits/Kconfig.limits`.

### Generations

An ordinary grant scans from the slot after the previous successful grant,
wrapping at the end of the chunks the table has. Closing a slot and restarting a generation
both preserve that cursor. Each slot can receive at most one ordinary grant
per cursor pass. When all other slots are occupied, one pass yields one grant.

Generation zero is reserved. A freed slot keeps its generation. At 65,535 the
warrant sweep must confirm that no warrant still names the slot before
`CapTable::unpark` clears it and records `CapSlotRestart`. Its next grant
starts at one. Thus grants **1 and 65,536** of a single slot can have the
same handle, a distance of **65,535 successful grants of that slot**. A fixed
Domain mask preserves this equality. The table can continue granting across
restarts. When all slots are occupied or awaiting the sweep, allocation can
return `TableFull`.

The host test `ipc_slot_recurrence` exercises the IPC receiver install with
one slot free. It counts installs between equal handles and checks the
receiver's restart decision. In one release-mode host run, 255 of 256 slots
stayed occupied. The remaining slot took 65,535 transfers in 52.782 ms,
with one recorded restart (1.24 million installs/s and 18.95 restarts/s
over that interval). This measures the capability transfer and close path.

With all 512 slots available for round-robin reuse, 65,535 full passes
require 33,553,920 installs, or about 33.55 s at one million installs/s.
With one free slot, the same number of passes requires only 65,535 installs,
or about 65.5 ms at that rate.

Tables are indexed by Domain slot, not by task id. The table records which
Domain key (slot plus generation) owns it, and every accessor wipes a table it
finds owned by a different key, so a new Domain cannot inherit the previous
one's capabilities. A table is also wiped when its Domain's last member exits,
and closed: a capability sent to that Domain afterwards is refused `Stale` and
stays with its sender, because the exit gives back what it held only once.
The server a live update replaced is not the last: its exit closes the handles
that are its own and leaves the rest to its successor
([update.md](update.md#service-update-by-endpoint-handover)).

An object generation of a packed kind wraps per pool slot. The wrap sweep
(`cap_store::revoke_index_in_every_table`) takes one table lock at a time, so
while it runs the index is marked and every move, IPC message move or
duplicate, and fork copy (`cap_store::fork_copy`) of a capability at that
index is refused (a move answers `CapError::Stale`, a fork copy `None`): no copy can land in a table the
sweep has already passed. Capabilities at other indexes and of other kinds move
as before. The check is a table read and, for a packed kind, one relaxed load of
a word only sweeps write; it adds no lock and no atomic write to a move. A fork
copy reads its source and installs the copy under separate locks, so a whole
sweep can run in between: for a packed kind it takes the source table lock once
more after the install and deletes the copy if the source is gone.

A native fork gives the child the parent's handle values, so it reserves the
parent's slot numbers in the child's table before the child's row is seeded
(`CapTable::reserve_at`). A reserved slot is free at the top generation and
carries the parent's generation: no grant takes it, no handle resolves through
it, it counts as no sender, and a restart of parked slots passes it by. The
slots of the row capabilities the child keeps are filled with them at the
parent's handle (`CapTable::fill_reserved`); when seeding ends every other
reservation is freed with the parent's generation
(`CapTable::release_reserved_all`), so the parent's handle stays stale in the
child and the next grant there takes the generation after it.

Source: `crates/core/caps/src/cap.rs` (`CapSlot::generation`,
`CapTable::grant_warranted`, `CapTable::unpark`),
`crates/core/caps/src/cap_store.rs`.

### Resolving a handle

`CapTable::get` (and its variants) resolve a typed handle and a required set of
rights. The checks run in this order and the first failure is returned:

1. The handle is not `CAP_NULL`, and its slot index is inside the table. The
   index is masked so a mispredicted bounds check cannot read another task's
   table (`azos_limits::nospec`).
2. The slot is occupied and its generation equals the handle's.
3. The slot's type equals the type the caller asked for.
4. The slot's rights, after the weak mask, contain every required right.
5. If a revocation is in flight, no ancestor of the slot has been revoked
   (see [Lazy revocation](#lazy-revocation)).
6. If the required rights include `WRITE` and the system is in the contained
   degrade level, the use is refused. `get_uncontained` skips this step; it is
   used for releasing an object a task holds and for commanding a wheel.
7. If the `EXPIRES` flag is set, the warrant's deadline and every caveat hold
   (see [Caveats](#caveats)).

`get_op` is `get` for a use that names the operation it performs, which is what
discharges an `OP_MASK` caveat. Every resolve of the syscall layer is a
`get_op`: a typed handler passes the op it is, a numbered syscall the class-only
op of its class (`azos_syscall::invoke::class_op`).  `get` is what is left for
a resolve that has no op; it refuses a capability that carries an op mask.

| `CapError`    | Raised when                                              | `errno_cap` answer |
|---------------|----------------------------------------------------------|--------------------|
| `Stale`       | null handle, free slot, or generation mismatch           | `CapStale`         |
| `Revoked`     | warrant expired, quota spent, or an ancestor was revoked | `CapStale`         |
| `WrongKind`   | the slot holds another type                              | `CapKind`          |
| `MissingPerms`| rights or caveats do not allow the use                   | `CapPerms`         |
| `Contained`   | contained degrade level and the use needs `WRITE`        | `Contained`        |
| `Spent`       | a window quota has no use left in this window            | `Quota`            |
| `NoSpace`     | the receiving table or caveat pool is full               | `TableFull`        |
| `TooDeep`     | the chain has as many links as it may (Kconfig `WARRANT_DEPTH_MAX`) | `TooDeep` |
| `OverQuota`   | the receiving Domain has its share of the object's kind, or no page budget for it | `Quota` |

`CapError::code` gives each a stable number for the flight recorder. Every
error except `Contained`, `Spent`, `OverQuota` and `TooDeep` is a capability denial; `Contained` is the
safety system working, and `Spent` has its own `cap-quota` record.

Source: `crates/core/caps/src/cap.rs` (`CapTable::resolve`, `get`,
`get_uncontained`, `get_op`, `CapError`), `crates/core/syscall/src/invoke.rs`
(`errno_cap`).

## Kinds and classes

A capability's type is a kind and a class within it. Hardware and services are
not kinds: a pin, a wheel, a sensor or a partition is the badge of an
`Endpoint` capability, and its rights are the op classes of the interface behind
it (`azos_devif`).

| `CapKind` | Value | Type constants (class)                                                                 |
|-----------|-------|----------------------------------------------------------------------------------------|
| `Null`    | 0     | none; marks a free slot                                                                |
| `Endpoint`| 1     | `ty::ENDPOINT` (0): the right to send a request to a task-hosted or kernel-hosted endpoint |
| `MemObj`  | 2     | `ty::SHM` (0): a shared-memory region; `ty::FILE_MAP` (1): the kernel's lease of a shared file mapping, never granted by a topology row; the kernel mints it into the caller's own table, so `CAP_INFO_LOOKUP` and `CAP_INFO_QUERY` can show its handle, and revoke, derive, dup and send refuse it |
| `Queue`   | 3     | `ty::IORING` (0): an io_ring; `ty::NIC_QUEUE` (1): a queue of a NIC the kernel drives, to run from ring 3 (`nicq.<nic>.<queue>`) |
| `Port`    | 4     | `ty::PORT` (0): an event port                                                          |
| `Domain`  | 5     | `ty::TASK` (0): the right to see every task (resource 0, `READ`); `ty::DOMAIN` (2): a child Domain the holder created, by key; `DOMAIN_INFO` of a child and `DOMAIN_NARROW` need Kconfig `DOMAIN_CAP` |
| `Node`    | 6     | `ty::FILE` (0): a file or directory tree; `ty::LAUNCH` (1): the right to start one image, or every image of one signed package; `ty::SOCKET` (2): a socket (provisional) |
| `Device`  | 7     | `ty::IRQ` (0): an interrupt line; `ty::MMIO` (1): a device's register window; `ty::IOPORT` (3): a range of I/O ports (x86_64) |
| `Log`     | 8     | `ty::TRACE` (0): the kernel tracer; `ty::CONSOLE` (1): the console                     |
| `Thread`  | 9     | a thread of the holder's own process, minted by `SYS_THREAD_CREATE`; the authority to hand it work (a call's reply warrant) |
| `Net`     | 11    | `ty::NET` (0): the network authority of a topology row; `ty::NET_LISTENER` (1), `ty::NET_STREAM` (2), `ty::NET_DATAGRAM` (3): the objects it makes, one role each |

Kind tags 10 and 12 to 15 are not kinds: `CapKind::from_raw` returns `None` for
them, so a corrupt or unknown tag fails closed instead of aliasing a real kind.
`reserved_kind::ACCEL` (12), `reserved_kind::NODE` (13) and `reserved_kind::ESCAPE` (15) are named
constants, not variants; the allocation table is in [abi.md](abi.md#allocation-table). `CapKind` is
`#[non_exhaustive]`. A kind's discriminant is also
the code a denial is recorded under (`CapKind::denial_code`).

Two classes are set aside the same way: class 3 of `Domain`
(`reserved_class::DOMAIN_SPARE`) and class 2 of `MemObj`
(`reserved_class::SEALED`, type 34). They decode, `CapType::is_reserved`
is true for them, and no table grants or installs one.

Source: `crates/core/abi/src/cap.rs` (`CapKind`, `CapType`, `ty`,
`reserved_kind`), `crates/core/caps/src/cap.rs` (`Cap<T>`, `CapTarget`,
`targets`).

## Rights

| Right      | Bit      | Meaning                                                                                      |
|------------|----------|----------------------------------------------------------------------------------------------|
| `READ`     | `0b000001` | read access                                                                                |
| `WRITE`    | `0b000010` | write access                                                                               |
| `EXEC`     | `0b000100` | execute, or map as executable (MMIO regions)                                               |
| `DUP`      | `0b001000` | make a copy: derive an attenuated child, mint a badged copy, or send a DUP entry          |
| `TRANSFER` | `0b010000` | move the capability to another Domain over IPC, or send a copy there (a copy also needs `DUP`) |
| `MAP`      | `0b100000` | map a memory object into an address space (`SYS_MO_MAP`)                                   |

`DUP` and `TRANSFER` are separate on purpose: a holder can derive a copy for
itself without being able to give authority away, and a capability meant to
travel need not be copyable. `MAP` is separate from `READ`: reading a region
through the kernel does not give it a window in ring 3. Composite constants:
`NONE`, `RW`, `DELEGATE` (`DUP | TRANSFER`), `RW_DELEGATE` and `ALL`. Bits
outside the six are discarded (`CapPerms::from_bits_truncate`).

Source: `crates/core/abi/src/cap.rs` (`CapPerms`).

## Per-kind op classes

Classes 0..9 of an op (`CLASS_READ` to `CLASS_DRIVER`) mean the same on every kind. Classes
10..14 belong to one kind: the same number can name another class on another kind, and a capability
reaches one only through an `OP_MASK` caveat that names it. Class 15 is the escape to a wider op
space on every kind that defines it, and it is opt-in the same way. Without `OP_MASK`, the admitted
classes are 0..9. A named op of classes 10..15 must belong to the capability's
kind and have an assignment in its class table. A right specific to a kind is represented by an op class.
Each `(kind, class)` has one name, in `registry::op_class` of `crates/core/abi/src/registry.rs`;
no op lives in a class until it is added there.

| Kind | Class | Name | Meaning |
|------|-------|------|---------|
| `Device` | 10 | `PM` | power management of the device; its driver holds it |
| `Device` | 11 | `RESET` | reset of the device |
| `Device` | 12 | `WAKE` | wake, on an interrupt line and on the register window of a PCI function (power management event) |
| `Device` | 13 | `PCI_CFG` | configuration space and taking MSI vectors of a PCI function through the function's `Cap<Mmio>` |
| `Device` | 14 | `IOSPACE` | I/O space; reserved, only by a grant of the topology |
| `Device` | 15 | `ESCAPE` | escape to a wider op space; reserved |
| `Queue` | 10 | `FILTER_STEER` | filter and steer the frames of the queue |
| `Queue` | 11 | `PROMISC` | promiscuous receive; reserved |
| `Queue` | 12..14 | | unassigned |
| `Queue` | 15 | `ESCAPE` | escape to a wider op space; reserved |
| `Endpoint` | 10 | `URGENT_IO` | urgent I/O of a block interface |
| `Endpoint` | 11 | `SERVE` | be one of the tasks that serve the endpoint (`ENDPOINT_JOIN`, `ENDPOINT_LEAVE`); the rest of the class is reserved and answers `Unsupported` |
| `Domain` | 10 | `DEBUG` | the debug class (`invoke::reserved_op`), on the Domain the held handle names; who holds one is the topology's decision; refused by every kernel |
| `Node` | 10 | `WATCH` | watch a file or a tree for changes; reserved |
| `Node` | 11 | `GROUP` | change several files as one step; reserved |
| `Node` | 12 | `VOLUME` | act on the volume (snapshot, scrub, send in the clear); reserved |
| `Node` | 13 | `SEND_SEALED` | send the volume's sealed blocks, for a copy its holder cannot read; apart from `VOLUME`, so it is lent without the rest; reserved |
| `Node` | 14 | `UNDO` | undo what one program did in the tree; reserved |
| `Net` | 10 | `CONNECT` | create a stream by connecting |
| `Net` | 11 | `LISTEN` | create a listener |
| `Net` | 12 | `DGRAM` | create a datagram socket |
| `Net` (reserved) | 13 | `RAW` | create a raw socket |
| `Net` (reserved) | 14 | `SERVE` | attach as the task that serves the stack; only by a grant of the topology |
| `Net` (reserved) | 15 | `ESCAPE` | escape to a wider op space |

The other kinds have no per-kind class. Pledge class bits for classes 10..15 cover their respective
class numbers across every kind. `OP_MASK` and the topology row's filter provide the
fine-grained restrictions. The device host uses the existing `Device` classes; urgent
block I/O belongs to `Endpoint` class 10.

MSI vector allocation requires `PCI_CFG` on the PCI function's `Cap<Mmio>` and is
bounded by that function's vector ceiling in its topology row. A read-only holder
cannot take vectors. A topology `msi.<k>` device grant is refused at admission and
a bind of such a slot is `Unsupported`, so no program learns a vector's address and data;
the former `IRQ_MSI_LINE` resource bit (31) is retired. A port source for
MSI, when there is one, uses the PCI function's capability. The MMIO grant without an explicit op mask
has no PM, RESET, WAKE, PCI_CFG or IOSPACE authority.

`SHM_USB_CLASS` (`0x5354_0012`) names this row's USB class window (`MemObj usb.<class>`).
`SHM_ACPI_TABLES` (`0x5354_0019`) names the machine's AML tables (`MemObj acpi.tables`, `READ|MAP`).
`SHM_ACPI_ANSWERS` (`0x5354_001D`) names the page where the ACPI service says what the firmware
answered the kernel (`MemObj acpi.answers`, `READ|WRITE|MAP`). A holder decides whose the PCI Express
errors are, as the firmware would; what it writes is a yes or a no, never an address.

**Waiting.** The authority to wait on an object is op class 2 (`CLASS_WAIT`), not a right:
`DOMAIN_WAIT`, the port source that tells a Domain's end (`PORT_SRC_DOMAIN`), `SYS_PORT_WAIT` and
`LOG_CONSOLE_WAIT` need `READ` and that class. A handle with no `OP_MASK` has it, the one a spawn
returns included; a mask without bit 2 leaves a handle that can be read and not waited on, and it is
refused with `CapPerms`. A mask enters with the grant of a row or with a derive: a parent lends its
child's Domain without the wait by naming the other classes in `a4` of `SYS_CAP_DERIVE`. The handle a
spawn gives is lent only if the spawn asked (`SPAWN_F_DOMAIN_LEND`).

## Handle operations

| Syscall          | Effect                                                                                      |
|------------------|---------------------------------------------------------------------------------------------|
| `SYS_CAP_INFO`   | reads what the caller holds without using it. Queries: `CAP_INFO_LOOKUP` (find a handle by type and resource), `CAP_INFO_QUERY` (type, rights, badge, expiry of a handle), `CAP_INFO_ENDPOINT` (the handle on the endpoint of a given name, or on the kernel-hosted interface of that name, with the rights asked for; `NotFound` when the caller's row grants none, `CapStale` when it grants one the caller does not hold). Needs no right and is not subject to containment. |
| `SYS_CAP_CLOSE`  | deletes a handle and releases the object it names by type (io_ring, port, memory object, file, socket or endpoint); copies derived from it stay alive. A memory object goes with the caller's last handle to it, mapping included; a loan (`SHM_MAP_LOAN`) then reads as zeros until its own unmap. The close of a memory object asks no right, mask or deadline of the handle. Closing the last `READ` (serving) capability of an endpoint the caller serves ends its role as a server's death does: queued calls end `PEER_DIED`, a named endpoint stays unclaimed, an anonymous one is freed |
| `SYS_CAP_DERIVE` | mints a narrower copy of an endpoint, Domain, memory object, socket or open file capability that holds `DUP`, with fewer rights, an expiry, a mask of op classes and, for an endpoint, a badge; the copy is a child of the source in the warrant tree and keeps its caveats and its extension word. A copy of an open file has its own descriptor on the same open file: it counts in the quota, closes and moves by itself. A socket ends with the last handle its Domain closes or loses (one past its deadline keeps nothing open, and still closes), and a handle on a socket or a memory object does not move (`CapPerms`) while the sender has another on it, past its deadline or not. `SYS_MO_UNMAP` of one of several handles on a region ends that handle; the mapping stays while the others cover it. A kernel-hosted endpoint refuses it, because its badge is the resource. An expiry already past is refused with `Deadline` before anything is minted (`Rule::DeadlineExpired`). |
| `SYS_CAP_REVOKE` | revokes every capability derived from a handle and keeps the handle; returns the replacement handle, and the old value is stale. When the second result (`a1`) is 0 the access has ended: shares and file mappings are unmapped on every hart, the files opened and the sockets made through the copies are closed, and no call that had passed its check is still acting. `CAP_REVOKE_PENDING` says that some of it has not ended yet: no new use passes, and the caller asks again before it relies on the rest. It never says that memory was given back. A Domain that still holds the region by another capability keeps a mapping only if the rights it still holds cover it: `MAP`, and `WRITE` for a writable mapping or a kernel write into a pinned buffer; any other mapping goes with the revoke. A read-only mapping that stays loses the write access `DOMAIN_MPROTECT` could have raised it to. A map or a restore that resolved its capability before the revoke rechecks it once it holds its reference, and gives the reference back when the capability is gone. Shared mappings are never executable, so execute is no right a mapping can outrun |

Capabilities also move between Domains in an IPC message. Each capability entry
of a message descriptor (`CapDesc`) is a MOVE (the sender's handle goes stale)
or a DUP (the receiver gets a copy and the sender keeps its own). A MOVE needs
`TRANSFER` on the capability; a DUP needs `TRANSFER` and `DUP`. The entry may
lower the receiver's rights to a nonzero subset of the held ones, or set the
mode bit `CAP_MODE_SAME_RIGHTS` (with `rights` 0) to keep them all. It may also
set a deadline; the kernel takes the earlier
of that deadline and the sender's. A message carries at most
`IPC_MSG_MAX_CAPS` entries, which the ABI ceiling `MSG_CAPS_MAX` (8) bounds. The whole transfer is checked under both tables'
locks before the sender loses anything, and either every entry lands or none
does.

A `File` capability moves with its descriptor's label (whose exit closes the
file, whose descriptor quota it counts in). The descriptor table sits under a
lock that sleeps, so the label moves first, with no capability table locked:
the receiver must be live, have room in its quota, and the file must be the
sender's. If the transfer then does not land, the label goes back. A refusal of
that step is the receiver's or the file's and consumes nothing of the sender's.
No message copies a file: its holder derives a copy first, with a descriptor of its own, and moves that. A call carries one only through an endpoint capability
its server stamped as taking files: a copy minted with `ENDPOINT_DERIVE_FILES`
by the holder of the endpoint's own unbadged capability, or a topology grant
with `files = true`. The stamp lives in the slot's extension word
(`CapExt::FILES`), so a transfer keeps it and no holder adds it; `TRANSFER` only
lets the holder lend the capability. Without Kconfig `CAP_SLOT_EXT` no server
takes files. A reply carries one inside the count its caller declared in `reply_caps`
(`cap_store::reply_fits`): the label is restamped to the caller under the
caller's descriptor quota, and a caller with no room answers `TableFull` with the
server's handle and descriptor untouched. A server that opens a file for its
caller (a portal, `openat` through a server) answers with the file.

`ENDPOINT_DERIVE` (an `invoke` op on an endpoint capability) is the derive that
can also append caveats, up to `ENDPOINT_DERIVE_CAVEATS_MAX` (4). It applies the
same expiry rule as `SYS_CAP_DERIVE`.

Source: `crates/core/abi/src/syscall_nr.rs` (`SYS_CAP_INFO`, `SYS_CAP_CLOSE`,
`SYS_CAP_DERIVE`, `SYS_CAP_REVOKE`, `CAP_INFO_LOOKUP`,
`CAP_INFO_QUERY`, `CAP_INFO_ENDPOINT`), `crates/core/syscall/src/caps.rs`, `crates/core/syscall/src/named_cap.rs`,
`crates/core/abi/src/ipc_msg.rs` (`CapDesc`, `CAP_MODE_MOVE`, `CAP_MODE_DUP`, `CAP_MODE_SAME_RIGHTS`),
`crates/core/abi/src/invoke.rs` (`ENDPOINT_DERIVE`, `EndpointDerive`),
`crates/core/caps/src/cap_store.rs` (`move_caps`, `CapXfer`).

## The warrant tree

Every slot has a warrant that records where the capability came from. A slot
minted from nothing (a topology grant at admission, a kernel object's
capability, a fork copy) is a root. A slot made by a DUP transfer or a badged
mint is a child of the slot it was copied from, in whichever Domain that slot
lives, and revoking the parent revokes the child.

| Field       | Meaning                                                                                  |
|-------------|------------------------------------------------------------------------------------------|
| `parent`    | `domain_key << 32 \| slot << 16 \| generation` of the source slot (`warrant_ref`); 0 for a root |
| `depth`     | links between this slot and its root                                                     |
| `expiry_ns` | monotonic deadline in nanoseconds; 0 for none                                            |
| `quota`     | a count, or a number of bytes, up to 48 bits, narrowed on derive |
| `flags`     | `Warrant::WEAK`                                                                          |
| `caveats`   | an append-only list of conditions on a use                                               |

The parent is a reference, not a pointer, and it is checked rather than
trusted. A parent is alive only if its Domain still owns its table and the
slot still holds the generation the reference names. The warrant sweep removes or reparents old
references before a slot restarts its generation.

**Attenuation only.** A derive (`derive_warrant`) produces a copy that is never
more than its source:

- Rights are the source's or a subset. Asking for a right the source lacks is
  `MissingPerms`; the kernel does not mask the request, so a caller asking for
  authority it cannot give sees the error.
- The deadline is the earlier of the source's and the one asked.
- A quota is a `QUOTA` caveat (below), so a copy can only add one: it is never
  given more than its source, whose caveats it keeps.
- The caveats are the source's, followed by the ones asked.
- The chain depth may not exceed `WARRANT_DEPTH_MAX` (Kconfig, 1 to 15, default
  12, or 4 on the embedded profile). A derive past it is `NoSpace`.

A MOVE keeps the capability's place in the tree and can still narrow it
(`narrow_warrant`); a DUP adds a link. Moving a capability out of a slot that
other slots were derived from takes those slots along: they hang under the
capability's new slot.

A spawn follows the same attenuation rule across Domains. A non-tree file
move with `MOVE_F_SAME_RIGHTS` keeps exactly the sender's rights. An explicit
mask can drop `DUP` or `TRANSFER`, and the child can delegate onward only
with the rights that reached it. The parent-child relationship grants no
additional delegation rights.

**Delete is not revoke.** Closing a capability, or exiting, frees the task's own
slots and nothing derived from them: a copy a task lent (a DUP over IPC, a
spawn's share) stays alive in its holder's table and keeps what it maps. The
copies of a deleted slot hang under that slot's own parent (a root's copies
become roots) and keep their rights, deadline, quota and caveats. Only an
explicit revoke takes copies back. What the closer itself mapped through the
slot goes: a memory object's mapping needs a live capability of its own Domain
that covers it (`cap_store::close` and `sweep` run one hook,
`memobj_warrant_swept_keeping`), so a revoke never finds a mapping whose handle
was closed first.

**What is made through a capability is its child.** A file opened with `NODE_OPENAT`
hangs under the directory handle the open named, a socket under the network
authority, and an accepted connection under its listener, one link deeper. The
child keeps the deadline of its maker and every caveat but the four that speak
of the call that made it (`caveat::inherited`). So a revoke of a directory takes
back the files opened through it, in whatever table they are by then, and the
mappings of those files (**Leases**, below). A close takes nothing back: what
hangs under the closed handle hangs where that one did.
`OpenFlags::DETACHED` opens a file beside the directory handle and not under
it: it stays when that handle is revoked and falls with what the handle was made
from. It asks `LEND` of every directory that judged the open, and is recorded
(`Rule::CapDerive`: the file, what it hangs under and its deadline). The object
gets no capability, and is closed again, when its maker went while it was being
made (`CapStale`) or when the chain is at its depth limit (`TooDeep`).

The end of a Domain is a close of all it held, so what it lent outlives it. A stop
with `STOP_WITHDRAW` makes it a revoke (`cap_store::withdraw_at_end`): what the
Domain derived, and what it opened and gave away, ends with it, and so for each
Domain beneath it and each one they start after the order
(`domain::order_withdrawal`). The order stays with them when their parent ends
first: the stop answers 0 when none it reached is left, and a second stop with the
same handle reaches those that are. A capability a Domain moved is not a loan and
stays.

Closing a handle first is no way out of the order. What hangs under a closed
handle that hung under no other of the same table goes to an anchor of the table
(`cap_anchor.rs`), which hangs where the closed one did and falls with the table.
An anchor is no capability and takes no slot. A table has 8, one for each lender
it had such a handle from; past them the loan goes back under its lender, and the
stop answers `STOP_LOANS_LEFT` instead of 0.

**What still acts.** Some calls ask a capability first and act later: a change of
a file system by a name, an open that empties the file, a transfer, a truncate, a
send. Each says which capabilities it uses before it asks them
(`cap_store::Call`, `calls.rs`) and is over when it has its answer. A revoke that takes one
of them, or what one closed or moved meanwhile hung under, answers 0 only when the
call is over; so does a stop for the ring pass of a program that ended. A receive,
an accept and the like end when their socket is closed and are not waited for.
What a stream had already taken is still delivered, and so is a datagram the stack
holds until it knows the peer's link address.

The sweep only notes an open file or a socket it took, since a close can wait
for a device; the kernel's sweeping task takes each from its holder first and then
closes those with no step of a read or write under way (`cap_store::end_withdrawn`).
One whose step does not end stays for later and keeps no other open.

What acts yet is listed with the grants it was below (`below.rs`): the nearest link
above it that is still there, and those that went. When the nearest goes too, it joins
them and the next one up takes its place, so a revoke higher up waits for what one
lower down left ending. What never ends holds up the revokes of the grants it was
below, and no other. The list has a fixed number of places, of which a Domain takes an
eighth at most. What it has past that is counted in a record of its own (`rest.rs`),
with the links above any of it and the names of those that went: a revoke waits while a
Domain that had something below that grant has any of it left. A lender waits for the
loan and not for its other grants, and whoever had a write past the list itself hears 0
when that write is over. A record that is full goes on in another while half of them are
free; past that it names a whole Domain in place of its links, and the revokes of that
Domain wait together. A name that finds no place at all is kept by its Domain, and only
the records it was pushed out of wait for that Domain's revokes. With no record free, each
place of a table keeps one record for its items and one for its lost links, so a Domain
never shares a record with another while that one is live. Only a Domain started at the
place of one whose items still end shares the common record, and a revoke whose name it
holds waits while any of its items acts. Either way one revoke waits 20 ms of its clock at
most, asleep while what it waits for is another's to end, and as much for the one before
it that its Domain still owes: past that it answers
`Unconfirmed` with the new handle, and the grant is already gone. A step moves 4 KiB at most
and the authority is asked before each, so a transfer that is cut answers the
bytes it moved. What was written stays.

**Leases.** A shared file mapping holds a `ty::FILE_MAP` slot, a child of the `Cap<File>` it was made from, with no rights or caveats. `cap_store::derive_lease` mints it into the caller's own table; the sweep that frees it runs the lease hook, which unmaps the mapping. Closing the file capability re-parents its leases to its own parent first, so a mapping outlives `close(fd)` and a revoke of an ancestor still reaches it: the directory the file was opened through, and what that was made from. A shared mapping inherits the earliest of its file warrant deadline and its `EXPIRY` caveats. A fault checks that deadline before reading the cache and again before installing the page. The sweeping task wakes for the deadline and removes resident translations when it runs, even if the descriptor has closed. A deadline still refuses a private mapping. A `QUOTA` or `RECEIPT` caveat refuses either mapping. A `Cap<File>` with a lease does not move. The lease is not a typed capability: revoke, derive, dup and send refuse it. `NODE_MMAP` mints the lease before it books or reserves any page: one lease per `Cap<File>` and Domain stands for every cache window mapped through it, shared or private, and a revoke that lands while the call runs fails the call with the capability error and leaves nothing mapped. The last `munmap` of those windows or the Domain's exit returns the slot. A private mapping copies a page from the cache at its first touch only while the lease lives: after the revoke an untouched page faults with a typed error, and the pages already copied stay, as the bytes of a `read()` do. A forked child's private mappings stay in the parent's group, one hold per mapping record, and the fork mints the child a lease of its own for each group they name (`cap_store::copy_lease`): a sibling of the file capability, hanging under that capability's parent, so it outlives the owner's table. One revoke of an ancestor ends the untouched pages of every process of the group, after the owner has exited as before it, and an unmap or exit of one process leaves the group of the others alone. A fork whose child cannot take the lease is refused. A lease inherited this way stays in the child's table until its exit or a revoke; a file with no ancestor above its holder has no revoker but the holder's own. Groups are counted per Domain, not per process: a Domain owns at most a quarter of its table's slots in groups, and past a small share of its own it is served only while a reserve of the pool is untouched, so one Domain cannot leave the others without a group. A leased mapping with no lease hook installed reads nothing. Lock order: the group table is a leaf, taken under a space's lock by the fault's install check and under the group's `mm_lock`, never above either; the capability table is locked only after it is released.

**Revoking a subtree.** An explicit revoke (`SYS_CAP_REVOKE`) of a slot that has
descendants revokes all of them, across Domains. `cap_store::sweep` finds them:
one pass over the tables frees every slot whose parent was revoked (and hangs
those whose parent was deleted under its parent), and passes repeat until one
changes nothing, which is at most `WARRANT_DEPTH_MAX + 1` passes. Each freed
slot is recorded (`Rule::CapRevoke`) and its holder is told by a pending
notice, which turns into the `Revoked` answer to the next refused use of a dead
handle. Every derive is recorded as `Rule::CapDerive`.

A slot knows only its parent, so there is no child list: the sweep finds
descendants by scanning, and it skips a table with no derived slot. A delete of
a slot with copies keeps a re-parent row until the sweep has hung them under
their new parent. Each table has a few rows of its own and the tables share
`2 x MAX_CAPS_PER_TASK` more; a delete that finds neither revokes its copies. A
Domain that takes every shared row therefore turns no other Domain's close into
a revoke.

A revoke that reaches shared memory (`ty::SHM`), a file lease (`ty::FILE_MAP`),
an open file, a socket or a call that uses one is not reported done until every
unmap, close and call it took is over, on any hart:
`cap_store::revoke_confirmed` runs and helps the sweep until a pass that frees
nothing finds no hook in flight, and answers `Unconfirmed` (`CAP_REVOKE_PENDING`)
when one outlives its wait. A second revoke asks again and waits for the
same ones. A map that races the revoke resolves under the holder's table lock
and so sees the revoked chain; a Domain that exits owes its own unmaps, since
its table is gone before any sweep reaches it. A fork shares no `ty::SHM`
mapping with its child; a private file mapping's child gets a lease of its own.

An address space maps a shared-memory object at one address. A second map answers
`Busy`, through the same handle or another handle to the object: the record is
the object's and the Domain's, not the handle's. The refusal keeps the record
complete: a holder has one address, and a revoke ends that one. Lifting it needs
a record per address first. A window of a file may be mapped at several addresses
with different access; each is a record of its own, and a revoke ends all of them.

Source: `crates/core/caps/src/cap.rs` (`Warrant`, `DeriveSpec`,
`derive_warrant`, `narrow_warrant`, `WARRANT_DEPTH_MAX`, `CapTable::sweep_dead`),
`crates/core/caps/src/cap_store.rs` (`sweep`, `revoke_derived`, `move_caps`,
`mint_badged`), `crates/core/decision/src/prov.rs` (`warrant_ref`),
`config/limits/Kconfig.limits`.

### Lazy revocation

The sweep runs after a revoke, one chunk of a table under its lock at a time, so
there is a window in which a descendant still has a live slot word. A use does
not wait for the sweep, and a move or a copy of such a descendant is refused.

| What was freed | Who sweeps |
|---|---|
| a capability, by an explicit revoke | the caller that revoked, up to `CAP_SWEEP_BUDGET` slots; `capsweep` the rest |
| a slot at its last generation | the task that freed it, which wants it back |
| anything else: a close, an exit, a table wiped | the kernel task `capsweep`, outside the real-time CPUs |

The budget is for a revoke whose copies have nothing but their slots. When a copy
may have a mapping, a file lease, an open file or socket, open I/O ports or a port
bound to its object,
the caller finishes: `SYS_CAP_REVOKE` does not return while one of those is in
force (or says so, `CAP_REVOKE_PENDING`). A Domain whose last revoke left a rest
pays for it before it starts another, so revoking in a loop costs the one who
does it and not every task whose capabilities have a chain to walk.

No other call pays for a sweep. A sweep can stop after any chunk and go on where
it was. A pass confirms the revocations that were complete before its first
table, never one that came while it ran. A kernel without `capsweep` sweeps where
the debt is found. On a machine of one CPU, or one whose every CPU is real-time,
the task runs in what the real-time tasks leave.

Two counters (`cleared`, incremented when a revocation of a slot with
descendants completes, and `swept`, the highest count a sweep confirmed with a
pass that freed nothing) differ exactly while that window is open.
`revocation_in_flight` is true exactly while they differ. While it is true, a
resolve walks the parent chain of the slot it is about to trust
(`CapTable::chain_alive`, one `cap_store::warrant_step` per link, at most
`WARRANT_DEPTH_MAX` links) and answers `Revoked` if any ancestor is gone. A walk
that has not reached a root within the bound is a corrupt chain and fails
closed. The same walk guards the presence scans (`holds_*`, `is_void`) and the
admission of a call to a kernel-hosted endpoint (`CapTable::hosted_view`),
which answers `Revoked` too. While the window is open the resolve cache
(`CapTable::word_grants`) grants nothing, so the full resolve decides. With no
revocation in flight a
resolve is unchanged.

Source: `crates/core/caps/src/cap.rs` (`revocation_in_flight`,
`CapTable::chain_alive`, `CapTable::word_grants`, `sweep_epoch`,
`sweep_confirmed`), `crates/core/caps/src/cap_store.rs` (`warrant_step`),
`crates/core/caps/src/cap_sweep.rs`, `kernel/src/tasks/capsweep.rs`.

### The generation of a device

A capability to a device the kernel hosts (a wheel) is an endpoint capability
whose badge names the device. The endpoint's own
generation says the interface is still the one that was granted, not that the
device behind the badge is. `azos_common::devgen` keeps a generation per
device, a `(host key, badge)` pair, 0 until it is first bumped. The kernel stamps the current generation into bits
32..48 of the extension word of every device capability it grants
(`CapExt::gen`, `kernel_endpoint_cap_ops`); a copy or a derive keeps it. The
generation is read before the grant, so a bump that lands between the read and
the grant leaves the new capability stale, as a bump after it would.
`khost::admit` refuses a call whose stamp is not the device's current
generation: `Stale`, answered `CapStale`, with the typed `cap-denial` record,
except the ops of `Motor` that can be a stop (`estop`, `speed`, `drive`,
`direction`, `command`): those pass (a `cap-denial` record with verdict `Admit`)
and the effect gate's caller refuses what is not toward rest. A build without
CAP_SLOT_EXT has no stamp and compares nothing.

The producer that bumps is `motor_init`: a wheel wired again (its second
initialisation; the first bumps nothing, so capabilities granted before the
boot's init stay valid) makes every capability of the old wheel stale, and a
full table refuses the re-initialisation. The generation is 16 bits and skips 0
on wrap; a capability from 65,535 re-initialisations of the same wheel ago
matches again. Not covered: a GPIO controller withdrawn and registered again
(a topology-granted capability cannot be granted again, so the policy for a
hot-plugged expander is the owner's to choose), a PWM channel, and the
`ty::MMIO` and `ty::IRQ` capabilities (their resource is a bus slot or a line,
not a badge).

### A device mapping and its capability

`DEVICE_MMIO_MAP` maps a window for the holder of a `ty::MMIO` capability, and
nothing unmaps it before the domain ends. That is sound only because the
capability cannot leave the table first: it is minted with `READ` and `WRITE`
alone (no `DUP`, no `TRANSFER`), `SYS_CAP_CLOSE` has no arm for the kind, and
no kernel path revokes one. A path that revokes or moves a live `ty::MMIO`
capability (device reassignment, power revocation) owes the unmap of the
window in the holder's address space, with its shootdown, and the return of
the bus claim, before it reports the revoke done.

### Weak warrants

A weak warrant, and every warrant derived from it, resolves with its rights
masked to `READ` and `MAP` (`slot_word::WEAK_KEEPS`). `MAP` is kept because
mapping is how a region is read; a weak holder's mapping is read-only.
`WRITE`, `EXEC`, `DUP` and `TRANSFER` are masked, so a weak slot cannot be
delegated away. A derive and a move carry the bit, and nothing in a
`DeriveSpec` can clear it.

A topology task row with `shadow = true` spawns with a weak table:
`CapTable::mark_weak` marks it before the row is seeded, and every slot granted
into it by any minter is weak. Each use the mask refuses returns
`MissingPerms` and is counted per table; the count is recorded as
`Rule::ShadowRefusal` (verdict `Refuse`, with the rights asked and the type of
the slot) when it reaches a power of two, so a loop refused a million times
leaves a bounded number of records. The mask is in every build. Only an empty
table is marked, so a Linux `execve` neither enters a `shadow` row nor leaves
one. A program the autorun loader starts has a weak table when its own row or
the `autorun` row is `shadow`.

Source: `crates/core/abi/src/cap.rs` (`slot_word::WEAK`,
`slot_word::WEAK_KEEPS`, `slot_word::perms`), `crates/core/caps/src/cap.rs`
(`Warrant::WEAK`, `CapTable::mark_weak`, `CapTable::shadow_refusal`),
`crates/core/topology/src/types.rs` (`shadow`).

## Per-root revocation epoch (a considered alternative)

Considered and left as a design: a monotonic epoch per authority root, bumped
by a cascade revoke, so that a resolve refuses a warrant stamped with an older
epoch in one compare instead of walking its parent chain.

What fits the freeze (no new kind, no new syscall number): the warrant's meta
word has 48 free bits since the quota left it (bits 0..48), enough for a
stamp of the root's domain table index (16) and the epoch it had when the
warrant was derived (32), and a counter per domain key would live beside
`OWNER` in `cap_store`.

Why the bounded chain walk is kept instead:

- The chain walk it would replace is already bounded by `WARRANT_DEPTH_MAX`
  (8, 4 on embedded) and runs only while a revocation is in flight, so the gain
  is a constant factor on a cold path. Making the stamp apply outside that
  window needs the gate flag on every derived capability, which takes every
  one of them off the lock-free resolve and the endpoint resolve cache: a cost
  on the hot path of every call, paid to refuse what the sweep frees anyway.
- A delete is not a revoke: the exit of a Domain re-parents its children, so
  the epoch must not move on a wipe, only on an explicit revoke of the root
  slot, and a subtree revoke (not a root's) still needs the walk.
- An epoch bump is a cascade with no per-descendant record. It must write one
  `cap-revoke` record naming the root and the epoch, or the silence the
  forward-row-table fix removed comes back.

A caller that wants this builds on the stamp above, restricts the epoch check
to `revocation_in_flight`, and measures the walk it removes before it pays for
the stamp.

## Caveats

A caveat is a condition on the use of a capability: a kind and a 64-bit
argument. A warrant carries up to `CAVEATS_MAX` (8) of them, as an append-only
list (`Caveats`). Appending is the only operation: `Caveats::with` and
`Caveats::append` add entries, and nothing removes or replaces one. A derive or
a move copies the source's list and may only append to it, so a copy is never
less restricted than its source, and anyone who holds a capability may add a
caveat to a copy of it. Every caveat must hold for a use.

| Caveat       | Value | `arg`                                                              | Evaluated by the resolve |
|--------------|-------|--------------------------------------------------------------------|--------------------------|
| `EXPIRY`     | 1     | monotonic deadline in ns; a use at or after it is `Revoked`        | yes                      |
| `QUOTA`      | 2     | what is left: uses (bit 63 clear) or the effects of the current window (bit 63 set: `left` 16, `limit` 16, window length `2^shift` ms, window index); each use takes one and at 0 the use is `Revoked` with a `cap-quota` record | yes, at the gate (see below) |
| `NODE`       | 3     | the node the capability is valid on                                | reserved: carried and derived, but a use is refused (`MissingPerms`) |
| `OP_MASK`    | 4     | mask of op classes (`op_class`, bit n is class n) the capability may be invoked with; on a kernel-hosted endpoint, of the interface's IDL ops (bit n is op n) | yes, by `get_op`; `get` refuses it and leaves a receipt; a call to a kernel-hosted endpoint is held to it by `khost::admit` |
| `RECEIPT`    | 5     | a receipt the device must have left; see [effects.md](effects.md#receipt-conditioned-warrants) | yes |
| `DECLASSIFY` | 6     | label bits the holder may take off one message; see [effects.md](effects.md#declassification) | yes: `Revoked` once spent; spent by `take_declassify` |
| `WINDOW` | 11 | the TID whose real-time reservation the capability stands on; a derive passes 0 and the kernel writes the caller's | yes: a use is refused (`Quota`) while that reservation has used its budget up and passes again once it is replenished; refused for good when the task or its reservation is gone. It takes nothing from a `QUOTA` beside it. Every copy keeps it, so a server or a ring's poller acts for a real-time task only inside the time that task was admitted for. Local to a kernel |
| `NET` | 12 | the number of a network scope of the signed topology ([abi.md](abi.md#allocation-table), [network.md](network.md#rights)) | minted by a row's `net` grant and kept by the objects made with it: the address or port an op names must be in the scope; a use on a capability that is not of kind `Net` is refused |
| `METHOD_MASK` | 13 | mask of IDL methods of a devif endpoint (bit n is method n) | reserved and known; a use is refused until the evaluator exists |

A kind the kernel does not know is refused wherever a warrant is built
(`Caveats::with` returns `MissingPerms`), and a full list is `NoSpace`. A
request for a condition the kernel cannot honour is refused rather than
ignored.

Rules for the interaction of caveats:

- Two `EXPIRY` caveats, or a caveat and the warrant's own deadline, give the
  earlier time. Two `OP_MASK` caveats give the intersection of their masks.
- A `QUOTA` is charged last: only a use that every other check passed takes a
  count. Presence tests (a scan for a held capability) charge nothing and name
  no op. A call that names a resource rather than a handle (the MMIO map, a
  held launch grant) and the `time` warrant of `SYS_SCHEDCTL` resolve as a
  use instead: only the first matching capability whose caveats pass is
  charged. Quotas are taken all or none: a
  spent one gives back those already taken.
  The take is one compare-and-swap of the caveat's word, so concurrent users
  never spend more than is left, and a window quota refills in the same swap
  when the window's index changes. A spent count is `Revoked` (answered `CapStale`,
  the capability is dead, cause 1 in the record); a spent window is
  `Spent` (answered `Quota`, the next window refills it, cause 2). Exhaustion refuses the use (`Revoked`) and
  writes a `cap-quota` record (`Refuse`, at powers of two of the table's
  count) whose first number names the caveat kind, its place in the list and
  the cause. Where it is charged depends on who knows the op: a typed handler's
  resolve charges it; a call to an endpoint is resolved first without
  (`CapTable::get_call`) and charged by the destination: a task-served
  endpoint's call at once (`charge_call`), a kernel-hosted interface's in
  `khost::admit` (`charge_hosted`), where an op the IDL declares `#[idempotent]`
  is never charged or refused. The four `Motor` ops that are effects behind the
  effect gate (`speed`, `drive`, `direction`, `command`) charge one count per
  reversible effect instead; the other `Motor` ops (the PID ops) take one use
  in `admit`
  (`charge_effect`, from `motor_host`): a stop, an effect toward the device's
  safe state, takes none and is never refused by a spent quota; it goes
  through and the overrun is a `cap-quota` record with verdict `Admit`. A
  count is of uses that passed the quota, not of effects that landed. A
  task-served endpoint's call takes its use after the checks that can still
  refuse the call (`endpoint::charge_dest`), and gives it back when the call
  then finds no slot.
- A copy shares a count quota out: a DUP or a badged mint takes the source's
  whole count (the source is then spent) and a window quota cannot be copied
  (`MissingPerms`); a MOVE keeps the count it has, and so does the renewed
  handle of a revoke. A message or a spawn that is undone gives the source back
  the uses its copy did not spend. A fork, native or Linux,
  copies no quota: it is refused, with a `cap-denial` record against the
  child, because each child would count again what its parent still holds.
  A capability that is dead when the fork starts (expired, revoked) is not
  copied and does not stop it: the child's handle or descriptor names nothing.
- An `OP_MASK` caveat is discharged only by a resolve that names the op
  (`CapTable::get_op`). Every resolve in the syscall layer does: a typed
  handler names the op it is (`NODE_READ`, `PORT_BIND`, ...), a numbered
  syscall or a ring entry the class-only op (index 0) of its class, and
  releasing a handle (close, destroy, unmap) is the `CTL` class. A mask is a
  set of classes, so a capability with no `CTL` in its mask cannot be closed
  by its holder until the task exits. The handles of an endpoint, a memory
  object, an open file and a socket are the exception, since dropping
  authority is no escalation and a client could otherwise make a server keep
  what it sent: they close whatever their mask, deadline or quota say. One
  that was revoked is freed by the sweep. A resolve that names no op (`get`; what
  is left of it is in the IPC paths of `azos_ipc`) refuses a capability
  carrying an op mask (`MissingPerms`) and leaves a receipt, a `CapDenial`
  `Refuse` per table at the powers of two, so the mask fails closed where the
  op is not carried and the call site is found.
- **Per-kind op classes are opt-in.** Classes 0..9 mean the same on every
  kind and a capability without a mask reaches them. Classes 10..15
  (`CLASS_PER_KIND`, the escape class `CLASS_ESCAPE` included) require an
  `OP_MASK` naming the class.
  The gate checks the op's kind and class assignment before consulting the
  warrant. A capability without an op mask is refused classes 10..15
  (`MissingPerms`) and leaves a `CapDenial` `Deny` record at the powers of two.
  A refused use takes no `QUOTA` count. `ENDPOINT_DERIVE`, and a transfer of any
  other kind, cannot introduce per-kind authority by appending the first op mask
  (`MissingPerms`): a derive keeps a class its source holds or drops it.
  The IDL method mask of a hosted endpoint
  stays all ones without a caveat. `METHOD_MASK` reserves its own ABI number;
  the hosted implementation currently still interprets `OP_MASK` as an IDL mask.
- **A call to an endpoint the kernel hosted** is the one IPC path that does
  carry an op, only later than the resolve: the request names it (the IDL op
  number, counted from 1) after the capability has resolved. Its resolve
  (`CapTable::get_hosted_uncontained`) therefore passes an `OP_MASK` and
  evaluates every other caveat as for a use; `khost::admit` then holds the call
  to the mask (`CapTable::hosted_op_mask`, bit n = op n, the intersection of the
  masks on the capability) before any interface runs, and a refused call is the
  call's `E_PERM` with a capability denial recorded. Op 0 and ops past bit 63
  are in no mask. A capability to a task-hosted endpoint that carries a mask
  still resolves nothing. A topology grant of a kernel-hosted interface says
  the ops with its `ops` key (`design/static-topology.md`); `RPCSRV.ELF` and
  `MCPD.ELF` hold `READ` on `linkkey` masked to `node_dh`, so a Diffie-Hellman
  under their own node key is all they can ask of the key sector, and `SSHD.ELF` holds `READ` and
  `WRITE` on `keys` masked to `generate`, `public` and `sign`, so the host key is
  all it can ask of the keystore.
- `DECLASSIFY` is the one caveat that grants instead of restricting. A derive
  cannot add one (`narrow_warrant` returns `MissingPerms`) and a source that
  carries one has no copy (`derive_warrant` returns `MissingPerms`); only
  `CapTable::mint_badged_issued` makes it.

**Storage.** A slot whose warrant has a deadline or any caveat has the hot
word's `EXPIRES` flag set; that is the single test the resolve makes, and the
resolve cache never answers for such a word. The caveats themselves live in a
small per-table pool of blocks (`CaveatBlock`), one block per eight slots (at
least one), named from the warrant's meta word. Each block records its owning
slot and generation, so a lock-free reader that finds a block re-granted to
another slot refuses instead of evaluating or charging someone else's caveats.
A free clears the slot word before it wipes the warrant or the block (a release
fence between them), and a lock-free reader loads the word, reads the side
tables, then re-loads the word after an acquire fence: a changed word refuses
the use, so a delete racing a resolve never yields an answer computed from
wiped words. A use that takes from a block with no lock (a `QUOTA` count, a
`DECLASSIFY`) counts itself in the block's owner word, which still has to name its
slot, and a freed block is filled again only when no taker is left, so nothing is
ever taken from another capability's caveats. A MOVE takes the whole count from its
source. A call's `QUOTA` charge and refund run under the table's lock, and so does the
take of a declassify warrant. A call through a capability with neither, or with a
warrant and no label to lower, takes no table lock.
When the pool is full a grant that needs a block fails with `NoSpace`, and a
transfer checks the receiver's free blocks before the sender loses anything.

Source: `crates/core/caps/src/cap.rs` (`caveat`, `Caveat`, `Caveats`,
`CAVEATS_MAX`, `CaveatBlock`, `CapTable::gate`, `CapTable::get_op`,
`CapTable::mint_badged_caveated`, `CapTable::mint_badged_issued`),
`crates/core/abi/src/invoke.rs` (`ENDPOINT_DERIVE`).

## Where a native syscall may trap

With `SYSCALL_VDSO_ONLY` enabled (the default on non-micro builds), the kernel
takes a native syscall only from its number's entry in the vDSO code page. A trap
anywhere else is answered `Denied` with a bounded `[VDSO]` record and the task
goes on. `tools/lint/vdso_entry_lint.py` keeps native Rust, C and assembly
sources free of raw trap instructions, and `tools/lint/vdso_image_trap_scan.py`
checks the images the build bound for the same instructions.

Residual: the code page is at the fixed `VDSO_CODE_VA`, so a return-oriented
chain can still reach the right entry with the registers set. The check covers
a trap injected or present in a program's own text, not code that reaches the
vDSO.

## Domain-subtree policies

A Domain created by a task of another Domain is that Domain's child (a spawn
and a fork are; a kernel task is a root). A creator whose Domain has ended
creates nothing: a task whose parent task or parent Domain is gone is refused,
never started in a new root Domain with none of its creator's limits. A
topology `[policy.NAME]` row binds limits to the Domain of the task row it
names (`domain = "..."`). With `scope = "self"` the limits bind that Domain;
with `scope = "subtree"` they bind it and every Domain created beneath it,
however deep. The limits are checked at
creation time, whatever capabilities the creating task holds.

| Limit               | Default | Meaning                                                  |
|---------------------|---------|----------------------------------------------------------|
| `create_endpoints`  | `true`  | may the Domain create endpoints (`DOMAIN_CREATE_ENDPOINT`) |
| `create_ports`      | `true`  | may the Domain create ports (`DOMAIN_CREATE_PORT`)         |
| `memobj_max_pages`  | `0`     | largest memory object, in 4 KiB pages, for `SYS_MO_CREATE`; 0 is no ceiling |

A limit only narrows. A row that restricts nothing is refused at admission.
`Limits::narrow` combines two sets of limits by taking what both allow, and the
smaller non-zero memory-object ceiling.

`domain::check_create` walks the actor's own words (its `self` and `subtree`
rows and its floor), then the `subtree` words of its ancestors, nearest first,
at most `WALK_MAX` (8) of them, and returns the first limit that refuses.
Because a bound must not become a hole, the chain is kept within `WALK_MAX` by
construction: creating a Domain under one already `WALK_MAX` levels deep is
refused, so the walk always reaches every ancestor. When a Domain with children
ends, the children are re-attached to its parent and its subtree limits are
folded into their `floor`, which the walk applies as part of the Domain itself,
so a limit outlives the Domain that carried it. An exec that replaces a parent's
rows folds the old subtree limits the same way into the children it has.

A refusal answers `Denied` and writes a `Rule::SubtreePolicy` record (verdict
`Refuse`; the numbers are the Domain whose limit refused, how many levels above
the actor it is, and the refused action). `creation_gate` in
`crates/core/syscall/src/families.rs` is the single check the three creation
paths make before they create anything, and `install_policy` binds a row's
policies to the Domain its task runs in, at a spawn, at the autorun loader's
exec and at a Linux `execve` (`install_image`, `install_autorun`, `install_exec`).

Source: `crates/core/sched/src/domain.rs` (`Limits`, `Create`, `WALK_MAX`,
`set_policy`, `refusal`, `check_create`), `crates/core/topology/src/types.rs`
(`PolicySpec`, `PolicyScope`), `crates/core/syscall/src/families.rs`
(`creation_gate`, `install_policy`), `crates/core/abi/src/invoke.rs`
(`DOMAIN_CREATE_ENDPOINT`, `DOMAIN_CREATE_PORT`),
`crates/core/abi/src/syscall_nr.rs` (`SYS_MO_CREATE`).

## Admin warrants instead of root

No native syscall decides by a user id. A privileged action is allowed
because the task holds a specific capability for it, granted by its row in the
signed topology, and the grant is as narrow as the action.

- **The task view.** `ty::TASK` is a `Domain`-kind capability with `READ` on the
  single target `"tasks"`: the warrant the admin introspection region (the
  task list, the wake log, the decision records) is granted against. The
  built-in topology grants it as `TASK_VIEW_CAP`.
- **The view regions.** `inspect.names`, `inspect.rpc`, `inspect.mcp`,
  `inspect.components`, `inspect.logins`, `inspect.clock`, `inspect.device` (the
  device id, the topology counter floor and the boot count, for the installer and
  the RPC server) and `inspect.usb` (what names a USB device, for the servers that
  ask an administrator about one) carry what one service needs; `inspect_region::seed_mint` grants a view
  only to a row that declares it (`READ|MAP`), and the kernel builds it for
  exactly those rows.
- **The admin introspection region.** `inspect.admin` names other tasks, so
  `inspect_region::seed_mint` grants it only to a task whose table already
  holds the task view; the task view is the admin warrant. The grant is exactly
  `READ | MAP`, so the holder can neither write the tree nor hand the region on.
  The check is made when the capability is granted; a mapping made then outlives
  it. The public region (`inspect.public`) needs no warrant.
- **Consequential commands.** `AUTHORITY_TABLE` lists the shell commands that
  need `WRITE` on a named kernel-hosted endpoint: `reboot` and `shutdown` on
  the power endpoint, and (under the console lockdown) `config set` of
  `watchdog_ms` and `ota rollback` on the config and OTA endpoints. The ring-3
  tools are checked per op by the kernel-hosted interface they call, over the
  caller's own capability. Under `CONSOLE_LOCKDOWN` the console is seeded with
  none of these capabilities, so every row is refused and recorded. The console of a held start that a person opened
  gets `WRITE` on the power and OTA endpoints (`HELD_SEED_IFACES`), and no config. A command that
  asks for a check and has no row is refused too (`may_proceed`); a host test
  reads every `check_power_row` call of the recovery console and fails when its
  command has no row.
- **A seed that runs out of room.** A row capability the topology declares and the
  minter declines (a kind this build does not serve, rights it does not allow) leaves the
  task with less, and the spawn says so. A mint refused with the task's table full, or a
  kernel-memory charge refused, is not a decline: the spawn stops there, the child does not
  run, and the caller gets `NoMemory`.
- **Task policies.** The subtree policy above is the other administrative
  lever: a parent's `subtree` row bounds every Domain beneath it.
- **The pledge.** A program can narrow, one way, which syscall cases and
  `SYS_INVOKE` op classes its own Domain may still use (`DOMAIN_PLEDGE`); see
  [abi.md](abi.md#cases-entry-counters-and-the-pledge). It removes authority
  and grants none.
- **User sessions.** A Domain's owner (`owner_root`, 0 for the system, else an
  opaque account id: the `id` of the user's `[login.NAME]` row) is
  inherited from the Domain that created it and changes only at a spawn with
  `SPAWN_F_USER`, which spends the one-shot login grant
  the `keys` interface's `login` op arms for the calling task when a
  credential matches a `[login.NAME]` row of the signed topology. The grant
  lapses after Kconfig `LOGIN_GRANT_TTL_S` (default 20 s) and ends with its
  task; without it the spawn is refused with `Denied` and one `exec-grant`
  refusal record (basis 4, digest prefix 0). A Domain holds one grant at a
  time. Another of its tasks can neither spend nor drop it, and may arm its own
  only when it is gone (`NOT_READY` until then).
- **Whose session it is.** The grant says how the person was known: a
  credential at the console (`login`, `first_user`), a key over SSH
  (`login_grant`), or nobody, on a console with no user. Only the first starts
  a session clean of the data labels its starter had read, and only for a
  program whose row or class names the principal `user`. Every other session
  keeps them.

Source: `crates/core/topology/src/builder.rs` (`TASK_VIEW_CAP`,
`INSPECT_ADMIN_CAP`), `crates/core/ipc/src/inspect_region.rs` (`seed_mint`),
`crates/core/syscall/src/keys.rs` (`take_grant`),
`crates/core/syscall/src/exec_grant.rs` (`begin_session`),
`crates/core/sched/src/domain.rs` (`login_grant`),
`crates/core/caps/src/authority_policy.rs` (`AUTHORITY_TABLE`,
`console_seed_ifaces`, `may_proceed`),
`crates/core/ipc/src/cap_seed.rs`.

## Warrants across nodes

An endpoint on another node is called through a proxy endpoint served by the RPC
server (`userspace/services/rpcsrv`, built on `userspace/lib/rpc`). This is a
ring-3 library; the kernel contributes the caveat evaluation and
`ENDPOINT_DERIVE`. Nothing leaves a node except through an `export` entry of the
RPC server's topology row, and every session is authenticated and sealed.

What crosses a link is a **token**, not a capability: the issuing node, an
interface id, and a list of caveats chained by HMAC-SHA256 in the manner of a
macaroon.

```text
sig0  = HMAC(session key, "azos-rpc warrant/1" || session || issuer || iface)
sigN  = HMAC(sig(N-1), kind || arg)
token = issuer, iface, count, count * (kind, arg), sigN
```

Only a holder of the session key can start a chain. Anyone holding a token can
extend it with one more HMAC step, which needs no key, and no one can shorten or
edit it, because that would need a signature the token does not keep. Binding
the session and issuer into `sig0` stops a token from one session, or reflected
from the other end of the same session, from verifying elsewhere.

A request and an answer carry the message's label, and the receiving node adds that it crossed: the service that serves an
agent's call works under the agent's label there too. A message that says of its data what the frame has no mark for (a wide
label, an origin, an outcome) is refused before it is sent, and a body with a mark the reader does not serve, or with bytes
past its end, is refused on arrival.

The caller's node starts a token and narrows it to the receiving node with a
`NODE` caveat. The serving node verifies the chain and refuses what does not
hold (`session::Refusal`): another issuer, an interface it does not serve to the
peer, an edited, dropped or reordered caveat, a wrong node, an `EXPIRY` that has
run out, a spent `QUOTA`, an `OP_MASK` that leaves no op, or a `DECLASSIFY`
caveat (which only a local user session issues). It then re-mints the token
(`session::Remint`) into a local capability through `ENDPOINT_DERIVE`:

- `EXPIRY` on the wire is the time left when the frame is sent, because clocks
  differ between nodes; the receiver anchors it on its own clock.
- The derived capability is a child of the exporting node's own capability on
  the endpoint, attenuated to the call right, badged with the session id, and
  carrying the token's caveats, so it is never less restricted than the token.
- The warrants a session holds are cached by interface and caveat set, and
  none outlives the token that uses it.
- A `QUOTA` is counted by the serving node per lineage of the token (the chain
  up to that caveat, which every narrowed copy shares), so narrowing a token
  never renews its budget.

A broken session revokes everything minted over it on both nodes. A withdrawn
export is revoked on the peers: `Rpc::revoke_export` closes what the node lent
over the endpoint and sends each peer that holds descending authority a sealed
revoke notice. The peer stops offering the interface, closes the objects it
re-minted and acknowledges. A peer that has not answered within the bound
(Kconfig `RPC_REVOKE_BOUND_MS`) has its session broken. Both nodes record
`Rule::RemoteRevoke`.

Source: `userspace/lib/rpc/src/lib.rs`, `userspace/lib/rpc/src/wire.rs`
(`Token`, `cav`), `userspace/lib/rpc/src/session.rs` (`Remint`, `Refusal`,
`Budget`, `Quota`), `userspace/lib/rpc/src/engine.rs` (`warrant`,
`revoke_export`), `crates/core/abi/src/invoke.rs` (`ENDPOINT_DERIVE`),
`userspace/services/rpcsrv/Kconfig.rpc` (`RPC_REVOKE_BOUND_MS`).

## The `azos_caps` contract

The capability store and the per-image syscall filter are one crate,
`crates/core/caps`, with its own owner. IPC (`azos_ipc`) is a client of it,
like the syscall handlers: it holds no capability state of its own.

| Module | What it owns |
|--------|--------------|
| `cap` | `Cap<T>`, `CapTable`, `CapPerms`, the target kinds (`cap::targets`), the warrant tree, caveats, quotas and the degrade level |
| `objref` | the packed (index, generation) resource word, and the generation sweep per kind |
| `cap_store` | the per-Domain tables: grant, resolve (`get`, `get_op`, `get_call`), derive, move, share, close, revoke, sweep, reset at exit |
| `file_cap` | `Cap<File>` over a directory tree |
| `authority_policy` | the table of which command needs which console authority |
| `seccomp` | the image profiles bound to each image's SHA-256, and their filters |
| `spawn_policy` | `SYS_SPAWN_EX`'s plan, decided from the image digest alone |

Depends on: `azos_abi`, `azos_common`, `azos_crypto`, `azos_decision`,
`azos_devif`, `azos_limits`, `azos_mm` (the tables' slab cache), `azos_sched`
(TID to pool slot, the current task's filter), `azos_sync`, and `azos_wcet`
only because `#[wcet]` expands to it. Used by `azos_ipc`,
`azos_syscall`, the kernel, `azos_recovery`, the robot's behaviour and
safety-core crates and the bench harness.

Not in it: the topology-to-table bridge `cap_seed`, and the capability faces of
other subsystems' objects (`memobj_cap`, `launch_cap`, `irq_bind`, `mmio_cap`,
`ioport_cap`, `dma_bind`), which stay in `crates/core/ipc/src`. `cap_seed`
mints endpoints, lines, windows and port ranges, and asks the block driver
whether a partition exists, so it sits above both crates.
A `block` endpoint's badge names a partition: `n + 1` is partition `n` of the boot
disk, and a badge with its top bit set is a digest of a partition's GPT GUID, on any
disk. The block host resolves both with `azos_drv_block::registry`, and `cap_seed`
mints one only while the partition is there. When its disk is taken out the device
generation of the badge moves on and the capability is stale for good.

The hooks the store calls out through are installed once at boot
(`kernel/src/boot/caps/mod.rs`, `kernel/src/boot/ipc/mod.rs`): the kernel-memory charge, the move and sweep
notices for memory objects, and the capability event for ports. Each is one
load and an indirect call, as before the split.

### Cost

The split adds no trap, copy, lock or indirect call. Every call into the crate
is a direct call or is inlined: generic functions are instantiated in the
caller, and the accessors IPC and `seccomp.rs` used to inline inside their own
crate (`CapTables::get`, the `CapTable` accessors, the current task's filter)
carry `#[inline]`, because the release profile builds with `lto = false` and
one codegen unit per crate. A function without the attribute is a call from
every other crate, as it was from `azos_syscall` before.

Measured on the kernels `make size-check` and `make size-check-microvm`
build, against the tree before the split:

| Kernel | `.text` | `.rodata` | `.data` | `.bss` |
|--------|---------|-----------|---------|--------|
| riscv64-qemu | +3,032 (+0.10 %) | 0 | 0 | 0 |
| x86_64-microvm | +3,872 (+0.13 %) | 0 | +256 | 0 |
| aarch64-microvm | +4,032 (+0.13 %) | 0 | 0 | 0 |

The growth is the inlined accessors: on riscv64, 112 calls to
`CapTables::get` from the syscall handlers and the kernel became inline loads.
On x86_64 every named data object keeps its size; the 256 bytes are space
between objects, and the PIE relocations grow by 264 bytes.

The IPC call path (`azos_syscall::fastpath::entry`) loses its call to
`CapTables::get`; `fastpath::call_ordinary`, `call_wait` and `accept_wait`
are the same instructions. Where a function now calls something it did not,
it inlined the function that made the call, except on three cold paths
(`endpoint::named_cap_core` at a named lookup, `cap_seed` at boot, and
`seccomp::activate_profile` with `install_image_profile`), where the
compiler now leaves a drop or a slot accessor out of line. One byte-wide atomic in `cap_store`'s resolve,
`cap::senders::PENDING`, is cleared with the masked sequence of an address
whose alignment is not known in the calling crate; the test before it, which
is all the common case runs, is unchanged. On aarch64, `do_schedule` grows by
80 bytes: with `seccomp.rs` out of the scheduler's codegen unit, the compiler
duplicates one tail, and each path still makes its one call to `rt::arm`.
These were read from the call graphs of all three kernels.

Source: `crates/core/caps/src/lib.rs`, `crates/core/caps/Cargo.toml`.
