# Human interface contract

What every profile shares for keys, focus, input events and screen surfaces. A profile adds its own shell on top (the
desktop windows, the declarative renderer of the AI profile, the industrial panel); none of them changes the rules here.
Each section says what the code does today and what the contract adds. A line marked **contract** is not in the code; the
section "Who builds what" names the fragment that builds it.

Sources of the current behaviour: `userspace/services/inputd/src/focus.rs`, `userspace/services/compositor/src`,
`crates/drivers/input/wire/src/event.rs`, `userspace/services/compositor/Kconfig.display`. The services are described in
[services](services.md#inputd).

## 1. Who delivers keys, who grants focus

| Act | Owner | Authority |
|-----|-------|-----------|
| Read the devices, write the stream | the drivers (`azos_drv_input`) | the `input.events` region |
| Deliver keys and pointer to the holder | `inputd` | the holder's ring, made by `inputd` |
| Decide who may hold the focus | the trusted compositor | the call right on `endpoint.input` that carries `TRUSTED_BADGE` |
| Move the pointer, hit-test, pick a window | the compositor | its own window table |

- **inputd delivers; the compositor grants.** The compositor never sees a key meant for an application. It receives the
  pointer (position and buttons) so it can hit-test, and it tells `inputd` which task is to hold the focus. A client's ring
  is made by `inputd` and is that client's alone.
- **Focus is a warrant** (today): a capability on `inputd`'s endpoint with a badge only `inputd` names, revoked when the
  focus moves. A closed ring carries the close word.
- **`endpoint.input` is not ambient (contract).** Today every program started through the toolbox holds the plain call right
  and may call `take_focus`. Under the contract a plain `take_focus` is a request the compositor may grant; `inputd` accepts
  a grant only from the trusted badge. The plain right then carries `status` and `release` through a live warrant only. The
  topology row of a client names the right it needs; the default row of a program has none.
- **Minimum hold (today, kept as a fallback).** `INPUTD_FOCUS_HOLD_MS` refuses a plain `take_focus` made less than that
  long after the holder's grant. With `COMPOSITOR` set it defaults above 0 (`Kconfig.display`; `tools/gate/rows/hmi.d`
  checks it). It is a rate limit, not an owner check, and it stays as the brake of a build without a compositor. A build
  that sets it to 0 with a compositor is outside the contract.
- **Voice, agents and synthetic input never hold keys of trust.** See section 3.

## 2. Event word 2.0

Today one event is 8 bytes: `type | code << 16 | value << 32` (`azos_input_wire::event::pack`), `type` and `code` as in
`EV_KEY`, `EV_REL`, `EV_ABS`. Bit 15 is `STREAM_CONSOLE`, set on the stream only. **Contract:** an event is 16 bytes, two
words; word 0 is unchanged.

| Word 1 field | Bits | Meaning |
|--------------|------|---------|
| `device` | 0..15 | id of the input device, assigned by the driver that owns it; 0 is the kernel console keyboard |
| `origin` | 16..19 | who produced the event, below |
| `person` | 20..23 | reserved, must be zero: the slot of the person who acted, 0 the session's. A reader refuses an event that sets it (`event::person_untold`) |
| `time` | 24..63 | microseconds on the monotonic clock, wrapping; readers compare differences |

`origin` values: `HW` (0, a device read by a driver), `TRUSTED` (1, written by the compositor or `inputd` itself, for
instance a focus-in press), `SYNTH` (2, injected by a program through an injection right), `VOICE` (3, from the
speech path). Values above 3 are reserved and a reader treats them as `SYNTH`.

Rules:

- **The producer writes `origin`.** A ring has one writer; the reader cannot write it. A driver writes `HW`; `inputd`
  copies the producer's origin and never raises it.
- **`origin` is not the origin of `MsgDesc`.** The IPC descriptor's origin names the sender of a message to the kernel. The
  event's names the source of a physical or synthetic input. They share a word in neither struct, and code never converts
  one into the other.
- **A pointer or key from `SYNTH` or `VOICE` is delivered like any other** to the holder, with its origin visible. Only the
  trusted paths in section 3 refuse them.
- Ring capacities (`RING_CAP`, `STREAM_CAP`) are counted in events; the region layout changes with the slot size and the
  `const` assertions in `events.rs` keep the offsets honest.
- Touch contacts use `EV_ABS` multitouch codes with one `device` per panel and the contact slot in the code; the touch card
  (HWg-touch-modeset) fixes the codes.

## 3. Chords and the trusted path

A chord is recognised by the driver on the `HW` stream before routing, so no client sees its keys. The table gives the
action; the key assignment is a signed configuration entry with the default shown. Changing it is a security-relevant
update.

| Action | Default chord | Effect | Accepted from |
|--------|---------------|--------|---------------|
| SAK | Ctrl+Alt+Delete (today) | the server takes the focus, counts the chord on the `trusted` page, sets attention pending; the compositor draws the trusted banner and then opens the gate | `HW` only |
| CONFIRM | Enter or the confirm button **on a trusted sheet** | resolves the sheet for the request it names | `HW` only, only while the sheet holds the focus |
| DENY | Esc or the deny button on a trusted sheet; also the sheet's timeout | resolves the sheet as refused | `HW` and the timeout |
| LAUNCH | a single reserved key (Meta) | opens the launcher of the profile's shell | `HW` |
| AGENT-STOP | a reserved key pair, stated by the profile | stops the running agent run and revokes what it was lent | `HW` only; also works with no shell running |

- **Nothing confirms by voice or by synthetic input.** A CONFIRM or a SAK whose event `origin` is not `HW` is dropped by the
  driver or `inputd` and counted; it never reaches a sheet. The same holds for pointer clicks injected with `SYNTH`.
- **Sheets are drawn by the trusted compositor only**, from a record of the decision server (N), never from client
  pixels or client text. A client names the request; the sheet states what the system knows about it (who, what, which
  authority). A sheet mints the permission its gate asks for and nothing else.
- **Secrets are typed on a sheet started by the SAK.** A password, a payment entry or a key export is a trusted sheet. The
  keys go to the sheet; the shell, the renderer and the applications never receive them, so they are not in the trusted
  base of passwords. Ordinary text, including an IME, is edited in the profile's shell, which hands applications typed
  events (`value`, `action`), not keys.
- While *attention pending* is set, no program but the trusted surface may take the focus (today's gate).
- **A code is the kernel's alone (today).** What a person must read and no program may (the code of a keyboard plugged in
  after boot) is not a sheet: the kernel draws it on the trusted plane (`crates/drivers/fb/src/trusted.rs`), over the
  compositor too. The compositor is not told, cannot read it back and cannot cover it; its frames are copied around the
  rectangle, and the kernel draws its last surface there again when the plane goes. A panic takes the screen. The desktop,
  laptop and ia presets build the screen in (`FB_GENERIC`), without the text console or the compositor. With no screen
  the code goes to the board's UART alone. A contained machine shows it in both places: its person may have a serial line
  and no monitor. A UART the board wires to another device (Kconfig `UART_CONSOLE_WIRED`, or the one of `UART_BRIDGE_BASE`)
  never gets it: without a screen no code is drawn, and what needed one is refused. A keyboard already
  let in (USB, PS/2 or virtio) admits the new one by typing the code with Ctrl and Alt held; the lines say so. Typed there
  without them, the code is replaced.

## 4. Surfaces

A **surface** is either

1. **typed content**: data owned by a view object and painted by the system, or
2. **client pixels**: a canvas whose pixels the client owns.

Both are drawn by the compositor into a class and a layer. Today the compositor draws the trusted banner above its windows
(`trust.rs`, `windows.rs`); the five classes below are **contract**.

| Class | z order | Who may place it | Content |
|-------|---------|------------------|---------|
| Trusted | top | the trusted compositor | the banner, the "why was this refused" panel |
| Safety | below Trusted | the trusted compositor, from the safety rows | e-stop and fault indicators |
| Sheet | below Safety | the trusted compositor, from a decision record | confirmation sheets, secret entry |
| App | below Sheet | the shell, within the grant of the client | windows and the shell's own output |
| Background | bottom | the compositor | wallpaper |

The z law: **a lower class is never drawn above a higher one**, by any request, rectangle, opacity or overlay plane. The
compositor sorts by class first and by the shell's order inside a class. A client chooses neither class nor layer: the
class follows from the right the surface was attached with.

- **The profile's renderer is a separate ring-3 domain**, not part of the trusted compositor. Its output is a surface of
  class App, whatever it draws. It cannot place a Sheet, a Safety or a Trusted surface and cannot cover one.
- **Parsing client bytes.** A renderer reads an application's description from a private copy or from an immutable sealed
  epoch, bounded in size and depth, never in place from memory the application can still write (a time-of-check to
  time-of-use change). The parser has a fuzz target before the feature has users, and a hostile-writer test (E6) that
  changes the buffer while it is read.
- **One arena object per application view** for typed content: the tree, the data table, small images and the packed
  strings, as offsets inside it. No capability table lives inside shared memory; sub-resources are offsets. A large image from
  another producer arrives as a **second, read-only borrowed object**, with a bound per view. Any profile feature that adds
  shared objects states how many it adds per application view.
- **Buffer placement** (what the compositor needs from the display): a surface says its size and format; the compositor
  chooses the placement (a band of physically contiguous pages today, `bands.rs`), and a client never receives the display
  buffer. The display output object (connector, mode, planes) belongs to the compositor alone; one claim per connector, made by
  the thread that presents.
- **Per-record sheet, sensor page, agent page.** The sheet is drawn from the decision record (section 3). A sensor or
  agent status page is typed content of class App; it reads what its owner publishes and cannot raise itself above a Sheet.
- The renderer is a reserved task: overload shedding never picks it. With the agent off the profile's shell stays a usable
  declarative interface.

## 5. Kconfig

A new symbol has a real reader, a stated effect and a default per profile. Symbols of the AI layer depend on the AI preset and
default on only there. The following exist and are read:

| Symbol | Reader | Default |
|--------|--------|---------|
| `INPUTD` | topology builder, drivers' stream | the QEMU defconfigs |
| `COMPOSITOR` | topology builder, `inputd` gate | graphical profiles |
| `DISPLAY_BEAT_MS` | the kernel's display host | 1000; 0: a display under a still picture is never asked |
| `INPUTD_FOCUS_HOLD_MS` | `inputd` (`azos_limits`) | 10000 on `PRESET_IOT_HMI` and `PRESET_WEARABLE`, 2000 with `COMPOSITOR`, else 0 |
| `COMPOSITOR_FRAME_MS`, `COMPOSITOR_BANNER_MS` | the compositor | see `Kconfig.display` |
| `HMI_TRUSTED_PLANE` | `azos_fb`, `kernel/src/boot/usb/gate.rs` | with `USB_HID`, `USB_HID_CONFIRM` or `ENTROPY_UNSEEDED_HOLD` |
| `HMI_TRUSTED_SERIAL` | `kernel/src/boot/usb/gate.rs` | server and gateway |

## 6. Who builds what

| Fragment | Builds | Depends on this document |
|----------|--------|--------------------------|
| I3-03 | event word 2.0 in `drivers/input/wire/src/event.rs` and the drivers (another area's files) | section 2 |
| I4-01, I4-02 | the focus grant by the compositor, `endpoint.input` no longer ambient | sections 1 and 3 |
| I4-06 | mechanism for one arena object per view | section 4 |
| L5 | the IA profile's renderer and shell | section 4; it adds none of the rules above |

`core-abi` is not widened by this document. The ABI snapshot changes only when I3-03 changes the wire crate.

## 7. Tests the contract asks for

Each rule gets a test whose canary goes red when the rule is removed:

- `take_focus` by a plain caller during attention pending, and inside the hold, is refused (exists: `tests/host/inputd-tests`).
- A grant from a non-trusted badge is refused once `endpoint.input` is not ambient.
- A CONFIRM with `origin` other than `HW` never resolves a sheet.
- A surface attached with an App right is never above a Sheet in the composed frame (`tests/host/compositor-tests`).
- A writer that changes the shared buffer during a parse changes nothing the renderer acted on.
