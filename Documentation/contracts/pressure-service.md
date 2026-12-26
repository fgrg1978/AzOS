# The pressure service contract (`pressd`)

Memory and CPU stalls are a policy question: whom to ask to shrink, whom to end, in what
order. The kernel measures a Domain's stall and reports it as a port event
(`PORT_EVENT_PRESSURE`, `PORT_EVENT_PRESSURE_FULL`, `PORT_EVENT_PRESSURE_CPU` in
`crates/core/abi/src/syscall_nr.rs`: `source_id` is the level, `code` the stalled share of the
window in per mille). The policy runs in ring 3, in one service, and the topology gives it
what it needs and nothing else.

## The row

```toml
[pressure_service]
task = "PRESSD.ELF"
trim_wait_ms = 500
terminates = ["BATCH.ELF", "UI.ELF"]
```

| Key | Meaning |
|-----|---------|
| `task` | The `[task.NAME]` row that is the service. Required. |
| `trim_wait_ms` | How long a Domain asked to shrink has before it is ended, at least 1. Required. |
| `terminates` | The rows whose Domains the service may end: at least one, at most `PRESSURE_TERMINATES_MAX`, each once. Required. |

The section is part of format minor 9 (`PRESSURE_SECTION_MINOR`): a file that declares an older minor and
carries it is refused as an unknown section.

At most one row. The topology refuses it, and the whole topology with it, when:

- a name is outside the endpoint alphabet, the wait is 0, the list is empty or repeats a name, or the
  service is in its own list;
- the service's task, or a task in the list, has no `[task.NAME]` row;
- a task in the list is a kernel row, the component manager, a row with a real-time class
  (`safety_critical`, `hard_rt`, `soft_rt`) or a row with a CPU profile of its own.

The authority to end a Domain is given for the listed rows only. There is no ambient authority to
end anything: a Domain not in the list cannot be ended by the service.

## The grants

The service's row holds one grant for each row of its list, and nothing else of a Domain:

```toml
caps = [
  { kind = "domain", target = "victim.BATCH.ELF", perm = "rw" },
  { kind = "domain", target = "victim.UI.ELF", perm = "rw" },
]
```

A `victim.<ROW>` grant is the right to be handed a `Cap<Domain>` with `READ|WRITE` on the live Domain of that
row; nothing is minted when the service starts. The service asks for it by the row's place in the list:
`SYS_CAP_INFO` with `CAP_INFO_VICTIM` (`a2` the place, most expendable first). The kernel answers only the
service row, only for a row whose grant is `kind = "domain"`, `rw` and not `transfer`, and only while that row
is running: `NotFound` otherwise (ask again later), `Invalid` past the list. The handle is minted on the first
ask and reused after it; a row that restarted is another Domain and the next ask hands the new one. So the
service does not depend on its row starting after its victims; the topology still lists it after them. The
handle is never transferable, so the service cannot hand it on. `READ` observes the Domain's pressure, `WRITE`
asks it to shrink and ends it. `CAP_INFO_VICTIM` with `a3 = 1` answers the row's `trim_wait_ms`, so the
program carries no copy of it.
The neverallow rule `pressure-service-holds-only-its-list` refuses a topology in which another row holds a
`victim.` grant, the service holds one for a row off its list or with other rights, or the service holds
any other Domain grant (the task view, `tasks`, included).

## The reserve

The service must not stall on the pressure it resolves. Its own task row holds a reserve, and the
neverallow rule `pressure-service-needs-reserve` refuses a topology whose service row has none:

- memory: `mem = "locked"` with `mem_pages`, a reservation counted once by memory admission;
- CPU: a declared real-time profile (`period_us`, `runtime_us`) in a class with admission control, which
  boot admission books like any other reservation.

## The program

`PRESSD.ELF` is built from `userspace/services/pressd` (Kconfig `USERSPACE_PRESSD`; no built-in topology row:
the signed topology names it, its `[pressure_service]` row and the grants). It makes one port, asks for each
listed Domain, observes its pressure under the Domain's place as key, and sleeps on the port until an event or
the nearer of the end of a wait and the next look for a victim it holds no Domain for. `PRESSD_ACT_PERMILLE` is
the stalled share, per mille, at which a warning counts (the code of the memory pressure events; 0 makes
every warning count), `PRESSD_TRIM_PAGES` the pages one request asks for and `PRESSD_PROBE_MS` the period of the look for a
missing victim. The program keeps the worst level each victim reported: pressure is on while any victim reports
it.

## The policy

`userspace/services/pressd/src/policy.rs` is the decision half and holds no clock, syscall or
allocation; `service.rs` is the state around it, with the calls it makes behind a trait. Victims are the listed rows, most expendable first: the class the topology gives a row decides
(`Topology::pressure_victims`: the less urgent priority band first, rows of one band in the order the row
lists them). A victim is its place in that list, never an id a task chose.

1. A stall is pressure when its level is critical, or its level is a warning and its share reaches the
   trigger. Each resource (`MemSome`, `MemFull`, `CpuSome`) is judged on its own.
2. With pressure on and nothing being waited on, the first victim not yet asked is asked to shrink.
3. If the pressure is still on `trim_wait_ms` later, that victim is ended. A victim is never ended
   without having been asked, and never before the wait.
4. After an end the service waits one `trim_wait_ms` before it asks the next one.
5. When no resource is pressed any more, victims that were asked are forgotten and may be asked again.
6. A Domain that ended on its own is not asked; a restarted row is a new Domain.

## The request to shrink and the pressure of another Domain

- A Domain that wants to be asked binds a port for its own pressure (`PORT_SRC_PRESSURE` on `DOMAIN_SELF`).
  `DOMAIN_TRIM` on a handle with `WRITE` (`w0` the pages wanted, `w1` the wait in milliseconds) posts one
  `PORT_EVENT_TRIM` on that port: `source_id` the pages, held to what the Domain holds charged and at
  least 1, `code` the wait, `key` the key it bound the port with. The Domain sends no reply: what it
  released shows in its next pressure event. A Domain with no such port, or whose port is gone, answers
  `NotFound`; a port whose queue is full answers `Again`. Every request is recorded (`trim-request`).
- The service reads the pressure of a listed Domain with `PORT_SRC_PRESSURE` on its `victim.` handle
  (needs `READ`): its port becomes that Domain's observer and hears the events the Domain's own port
  hears. One live observer per Domain; another port is `Busy`, and a port that is gone is replaced. The
  observer slot is a second one: it does not take the Domain's own binding.
- The wait of the policy is `trim_wait_ms` whether or not anyone listens: a Domain that was asked is never
  ended earlier than the row says.

## What the contract does not cover

The kernel's own last resort for a Domain the service did not end is the kernel's (`Documentation/memory.md`,
"The kernel's last resort"): a trim or a stop the service makes counts as its act, and a service that stays
silent for `PRESSURE_SERVICE_DEADLINE_MS` while a listed Domain is critical is overruled. The service has no part when a
program finds no frame at all, and the list has: the kernel ends the Domain furthest past its declared base, and when
nobody is, the first Domain of the list that runs (the same page, "No frame for a page a program may use"). A Domain the
service stopped is waited for by both rules before they end another.
