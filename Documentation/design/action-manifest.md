# Action manifest and core types

> **Status:** draft
>
> **Supersedes:** none
> **Superseded by:** none

## Summary

A program or service that offers something a person or another program can ask
for declares it once, in a table of `ActionSpec` rows. The same row is read by
the shell palette, by `sshd`, by the typed validation that runs before a spawn,
and by any view that paints a confirmation. The row has two carriers: an ELF
section for tools started by spawn, and a side table next to `OpInfo` for
services reached by IPC. A single small vocabulary of core types describes the
parameters of an action and the data of a view component. The manifest only
narrows authority: it never grants any, and it is not a registry.

This note reserves nothing in code. No type, constant, attribute or padding
word is allocated by it; the crate that holds `ActionSpec` is built when its
first consumer (the shell) is.

Source: `crates/core/idl/src/lib.rs` (`OpInfo`, `Wire`),
`crates/core/abi/src/ushell.rs` (`Move`), `Documentation/idl.md`.

## Motivation

Four lists of command names are kept by hand today (shell path table,
`toolbox` dispatch, `coreutils` names, `help` text) and they disagree. A fifth
place, the confirmation sheet of a risky request, needs the same facts: what
the action is called, what it takes, what it can do to the world. A second
vocabulary for sheet fields and for view components would double that work.

Source: `userspace/services/sh/src/path.rs`,
`userspace/services/toolbox/src/main.rs`.

## Detailed design

### One row, two carriers

`ActionSpec` is a const row:

| Field | Meaning |
|---|---|
| `id` | stable action id, unique across the image |
| `invoke` | `spawn` or `ipc` |
| `params` | ordered list of (name, core type, designation rights where the type is an object) |
| `effect` | device effect: the classes the action can cause, from the effect vocabulary the topology already uses |
| `flow` | information flow: what the action reads and where the result may go |
| `undo` | whether and how the action can be undone |

The three axes (`effect`, `flow`, `undo`) are separate fields. One value
cannot stand for two of them: a read that sends data out has no device effect
and a high flow; a file delete has a file effect, no flow and a snapshot undo.

Carriers:

- **spawn**: the table is a section of the tool's ELF image. The loader never
  reads it; the shell reads it from the image before the spawn, to validate
  and to preview.
- **ipc**: the table sits beside the `OpInfo` rows of the interface and is
  generated with them. An op that is not an action has no row.

The carrier is chosen by `invoke`, not by the type of the provider. A row whose
carrier and `invoke` disagree is refused.

### Core types

One vocabulary serves action parameters, view components and the typed fields
of a confirmation sheet:

| Type | Content |
|---|---|
| `Bool` | one bit |
| `Int` | signed 64-bit, optional declared range |
| `Amount` | integer in minor units plus a unit id (a currency or a physical unit) |
| `Enum` | index into a declared list of labels |
| `Text` | bounded UTF-8; the bound is declared |
| `Time` | an instant or a duration, in nanoseconds, declared which |
| `ObjectRef` | a designated object: kind and rights, resolved to a capability by the system, never by name |
| `Url` | bounded text with a scheme check |
| `Image` | a `Blob` whose schema is an image format |
| `Blob` | capability to a read-only object plus offset, length and schema id; the layout is fixed elsewhere |

The set is small and owned by the core ABI and the display (`hmi`) guardians.
Its ids are signed with the image and fall under the uniqueness lint of the
IDL ids. A new type is an additive minor; an id is never reused.

Source: `crates/core/idl/src/lib.rs` (`Wire`, `Cap`, `Lent`).

### What each carrier holds, how it is checked, what is refused

Holds: the `ActionSpec` rows above and nothing else. No provider prose, no
help text meant for a planner, no licence text.

Checked at spawn (userspace, before the kernel call):

- every argument parses as its declared core type and is in its bound;
- every `ObjectRef` is resolved by the designation library to a capability with
  at most the declared rights;
- the declared `effect` is a subset of what the image's topology row can reach;
  a manifest that declares more than its row gains nothing, and the row is the
  bound.

An unknown token in any field narrows: the action is treated as having the
widest effect and the narrowest allowed use, and a validator that does not know
a core type refuses the call. A token never widens anything.

Refused:

- a registry as a service, or any call that registers an action at run time,
  or any name-to-capability lookup;
- "ask once and remember" kept as a table that is consulted; a remembered
  consent is a warrant with expiry and revocation;
- a typed-pipe syscall, and a schema id in `Move` or in a role entry; the
  kernel never reads it, and the padding stays zero;
- `clap` or any derive that generates an IDL op for a tool started by spawn;
- `shell.run(Text)` offered as an action to any principal but a typed human
  request;
- a manifest generated from `--help` and treated as authority;
- the planner receiving provider prose: it sees the action id and the typed
  signature, nothing else.

### Configuration and per-profile use

The table is useful in every profile (palette, `sshd`, validation). A profile
that paints views from declarations (the AI profile) uses the same rows and the
same core types; code that exists only for that profile depends on its preset
and is on by default only there.

Source: `Documentation/design/user-shell.md`, `Documentation/idl.md`.

## Drawbacks

A row per action costs flash on small targets: the table on `rv32` must stay
small (a budget of about 64 B per action is the line past which the reduced
table is used). A shared vocabulary couples the shell and the views: changing
a type touches both.

## Rationale and alternatives

- **One row, three axes.** One `effect` word cannot tell a read that leaks from
  a write that does not; a planner or a sheet needs the three apart.
- **No broker, no store.** A service that returns capabilities by name is a
  global lookup. Callers hold the grants they were given and a library on the
  caller side picks among them.
- **Narrowing only.** A manifest that granted would be an ambient list of
  entitlements.
- **Generated from `--help`:** rejected; authority comes from signed data.
- **Two vocabularies (actions, views):** rejected; the sheet and the component
  would diverge.

Source: `Documentation/design/capability-model.md`.

## Prior art

Binder's service manager and launchd return handles by name, which makes them
global registries. Entitlement manifests on macOS grant; here the manifest
only narrows. TCC and polkit keep a consulted "remembered" table; here a
remembered consent is a warrant.

## Unresolved questions

- The exact set of core types: the test is on paper. Write 20 real action
  signatures and 10 real screens using only these types; if more than one in
  five needs a new type, the set is wrong.
- `Amount` units: a closed list of ids or a table in the image.
- The size of a row on `rv32`, measured with a manifest of six actions.

## Future possibilities

Attributes on IDL ops that carry an `ActionSpec` are additive in the IDL macro;
the `Blob` layout is decided in its own note; a grammar for voice can be
generated from the same table.
