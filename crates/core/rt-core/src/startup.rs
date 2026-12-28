// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The startup block `SYS_SPAWN_EX` leaves (the second argument register of the entry), read once before `main`, and the roles the spawner lent by name, never by a number. A lookup is bounded by the counted roles and makes no trap.

use core::cell::UnsafeCell;
use core::sync::atomic::AtomicU64;

use crate::pipe_end::PipeEnd;
use azos_abi::call_error::TableError;
use azos_abi::cap::{ty, CapError, CapHandle, CapRef, CapTarget, HandleWord};
pub use azos_abi::ushell::{Role, RoleEntry, Shape, StartupBlock};
use azos_abi::ushell::{role_entry, STARTUP_BLOCK_SIZE, STARTUP_ROLES};
use azos_abi::version::Header;

const ROLE_WORDS: usize = azos_abi::ushell::ROLE_GRANT as usize + azos_abi::ushell::ROLE_GRANTS as usize;

#[repr(C)]
struct State {
    present: bool,
    block: StartupBlock,
    roles: [RoleEntry; STARTUP_ROLES],
    /// The pipe end the role of the same index was lent as.
    pipes: [HandleWord; STARTUP_ROLES],
    places: [AtomicU64; ROLE_WORDS],
}

/// Names nothing, and no reader takes it for a block.
const NO_BLOCK: StartupBlock = StartupBlock {
    version: Header { major: 0, minor: 0, size: 0 },
    magic: 0,
    flags: 0,
    argc: 0,
    nroles: 0,
    argv: 0,
    argv_bytes: 0,
    pers_bytes: 0,
    pers: 0,
    roles: 0,
    vdso_base: 0,
};

const _: () = {
    use core::mem::{align_of, offset_of, size_of};
    let block = offset_of!(State, block);
    let roles = (block + STARTUP_BLOCK_SIZE).next_multiple_of(align_of::<RoleEntry>());
    let pipes = (roles + STARTUP_ROLES * size_of::<RoleEntry>()).next_multiple_of(align_of::<HandleWord>());
    let places = (pipes + STARTUP_ROLES * size_of::<HandleWord>()).next_multiple_of(align_of::<AtomicU64>());
    assert!(offset_of!(State, present) == 0 && block == align_of::<StartupBlock>());
    assert!(offset_of!(State, roles) == roles && offset_of!(State, pipes) == pipes && offset_of!(State, places) == places);
    assert!(size_of::<State>() == (places + ROLE_WORDS * size_of::<AtomicU64>()).next_multiple_of(align_of::<State>()));
};

#[repr(transparent)]
struct Cell(UnsafeCell<State>);
// SAFETY: init writes before any thread exists; then only the atomic cursor words may change.
unsafe impl Sync for Cell {}

// Both runtime copies use the same symbol; the program's definition wins over std's.
// The number is the layout of `State`: a changed layout takes another, so a std built before it does not link over it.
#[cfg_attr(feature = "rustc-dep-of-std", linkage = "weak")]
#[export_name = "azos_startup_state_1"]
static STATE: Cell = Cell(UnsafeCell::new(State {
    present: false,
    block: NO_BLOCK,
    roles: [RoleEntry::EMPTY; STARTUP_ROLES],
    pipes: [0; STARTUP_ROLES],
    places: [const { AtomicU64::new(0) }; ROLE_WORDS],
}));

extern "Rust" {
    #[link_name = "azos_startup_state_1"]
    static SHARED_STATE: Cell;
}

impl State {
    fn block(&self) -> Option<StartupBlock> {
        self.present.then_some(self.block)
    }
}

fn state() -> &'static State {
    // SAFETY: see `Cell`; after init only atomic cursor words change.
    unsafe { &*SHARED_STATE.0.get() }
}

/// What the spawner lent as a role.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lent {
    /// The console ([`Role::Console`]): no handle, the row's console.
    Console,
    /// An end of a byte pipe, mapped before `main`.
    Pipe(PipeEnd),
    /// A handle in this process's capability table.
    Handle(HandleWord),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lend {
    pub what: Lent,
    pub shape: Shape,
    /// The byte of a lent file where the spawner stood.
    pub at: u64,
}

/// The startup block at `a1`, its roles read into `roles`: `Ok(None)` without one, and the code to exit with for one this program cannot read, which must never run as if nothing had been passed. `bytes` reads the region.
pub fn startup_at<'a>(
    a1: usize,
    roles: &mut [RoleEntry],
    bytes: impl Fn(u64, usize) -> &'a [u8],
) -> Result<Option<StartupBlock>, u16> {
    if a1 == 0 {
        return Ok(None);
    }
    let base = a1 as u64;
    StartupBlock::region_len(bytes(base, STARTUP_BLOCK_SIZE), base)
        .and_then(|len| StartupBlock::read(bytes(base, len), base, roles))
        .map(Some)
        .ok_or(azos_abi::exit_note::EXIT_STARTUP_REFUSED)
}

/// The `i`-th of the NUL-terminated strings in `blob`.
pub fn cstr_at(blob: &[u8], i: usize) -> Option<&[u8]> {
    if blob.last() != Some(&0) {
        return None;
    }
    blob.split_inclusive(|&b| b == 0).nth(i).map(|s| &s[..s.len() - 1])
}

/// Read the startup block at `a1`, first thing in the entry. No block leaves the defaults. `adopt` maps a region lent as a role and answers the pipe end it is; a region that is no pipe empties the role. Whether a block was taken; `Err` is the exit code of a block this program cannot read ([`startup_at`]).
///
/// # Safety
/// `a1` is the entry register the kernel passed, or zero: when it names a block, the block's startup region is mapped and readable. No other thread exists yet.
pub unsafe fn init(a1: usize, mut adopt: impl FnMut(HandleWord, Role) -> Option<PipeEnd>) -> Result<bool, u16> {
    let mut entries = [RoleEntry::EMPTY; STARTUP_ROLES];
    // SAFETY: the caller's contract; `startup_at` reads only what the block's header says its region holds.
    let Some(sb) = startup_at(a1, &mut entries, |ptr, len| unsafe { blob(ptr, len as u32) })? else { return Ok(false) };
    let mut pipes = [0; STARTUP_ROLES];
    for (e, pipe) in entries[..sb.nroles as usize].iter_mut().zip(&mut pipes) {
        let region = CapHandle::from_wire(e.handle).is_some_and(|h| h.kind() == ty::SHM.raw());
        if let Some(role) = e.role().filter(|_| region) {
            *pipe = adopt(e.handle as HandleWord, role).map_or(0, PipeEnd::to_word);
            if *pipe == 0 {
                *e = RoleEntry::EMPTY;
            }
        }
    }
    // SAFETY: before `main`; see `Cell`.
    unsafe { *SHARED_STATE.0.get() = State { present: true, block: sb, roles: entries, pipes, places: [const { AtomicU64::new(0) }; ROLE_WORDS] } };
    Ok(true)
}

/// # Safety
/// `ptr` and `len` name readable memory for the rest of the process, or `len` is zero.
unsafe fn blob(ptr: u64, len: u32) -> &'static [u8] {
    if ptr == 0 || len == 0 {
        return &[];
    }
    unsafe { core::slice::from_raw_parts(ptr as *const u8, len as usize) }
}

/// The arguments' bytes and the personality's.
fn tails() -> (&'static [u8], &'static [u8]) {
    let Some(b) = state().block() else { return (&[], &[]) };
    // SAFETY: `init` checked both tails against the startup region.
    unsafe { (blob(b.argv, b.argv_bytes), blob(b.pers, b.pers_bytes)) }
}

/// Number of arguments (0 without a startup block).
pub fn argc() -> usize {
    state().block().map_or(0, |b| b.argc as usize)
}

/// Argument `i` (`arg(0)` is the name the program was run by).
pub fn arg(i: usize) -> Option<&'static [u8]> {
    cstr_at(argv_blob(), i)
}

/// NUL-separated startup arguments, including their terminators.
pub fn argv_blob() -> &'static [u8] {
    tails().0
}

/// Opaque startup bytes reserved for a compatibility runtime.
pub fn personality_blob() -> &'static [u8] {
    tails().1
}

/// The startup block's counted roles, `None` without a block.
pub fn roles() -> Option<&'static [RoleEntry]> {
    let s = state();
    Some(&s.roles[..s.block()?.nroles as usize])
}

/// What `roles` lent as `role`, a pipe as its region's handle; `None` when nothing was. With no startup block only the console is lent.
pub fn lend(roles: Option<&[RoleEntry]>, role: Role) -> Option<Lend> {
    let Some(roles) = roles else {
        return (role == Role::Console).then_some(Lend { what: Lent::Console, shape: Shape::default(), at: 0 });
    };
    let e = role_entry(roles, role)?;
    let what = match e.handle {
        0 => Lent::Console,
        h => Lent::Handle(h as HandleWord),
    };
    Some(Lend { what, shape: Shape::from_word(e.shape).unwrap_or_default(), at: e.at })
}

/// Bytes read since the spawner's starting offset, shared by both runtime copies.
/// One reader at a time for each role.
pub fn file_cursor(role: Role) -> Option<&'static AtomicU64> {
    state().places.get(usize::from(role.word()))
}

/// What the spawner lent this process as `role`.
pub fn role(role: Role) -> Option<Lend> {
    let mut lent = lend(roles(), role)?;
    let at = roles().and_then(|r| r.iter().position(|e| e.role == role.word()));
    if let Some(end) = at.and_then(|i| PipeEnd::from_word(state().pipes[i])) {
        lent.what = Lent::Pipe(end);
    }
    Some(lent)
}

/// The `K` the spawner lent this process as `role`: a view, because the role names it for as long as the process lives. `NotFound`
/// when no handle was lent; `Cap(WrongKind)` for a handle of another type, a pipe, or a type the role is never lent as.
pub fn cap<K: CapTarget>(as_role: Role) -> Result<CapRef<'static, K>, TableError> {
    typed(as_role, role(as_role).map(|l| l.what))
}

/// [`cap`] of what a role was found to be.
pub fn typed<K: CapTarget>(role: Role, what: Option<Lent>) -> Result<CapRef<'static, K>, TableError> {
    match what {
        None | Some(Lent::Console) => Err(TableError::NotFound),
        Some(Lent::Handle(h)) if role.admits(K::TYPE) => CapRef::from_raw(h).ok_or(TableError::Cap(CapError::WrongKind)),
        Some(Lent::Handle(_) | Lent::Pipe(_)) => Err(TableError::Cap(CapError::WrongKind)),
    }
}
