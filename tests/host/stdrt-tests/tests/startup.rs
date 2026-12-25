// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The startup block and the roles the spawner lent, through the runtime core libsys and stdrt share.

use azos_abi::ushell::{layout_startup, Role, RoleEntry, Shape};
use azos_rt_core::startup::{self, lend, Lend, Lent};
use azos_abi::cap::{ty, CapHandle};
use azos_rt_core::pipe_end::PipeEnd;

#[repr(C, align(16))]
struct Region([u8; 512]);

#[test]
fn no_block_lends_console() {
    assert_eq!(lend(None, Role::Console), Some(Lend { what: Lent::Console, shape: Shape::Bytes, at: 0 }));
    assert_eq!(lend(None, Role::In), None);
    assert_eq!(lend(None, Role::Out), None);
}

#[test]
fn lent_handles_keep_their_shape() {
    let roles = [
        RoleEntry::new(Role::In, 7),
        RoleEntry { shape: Shape::Records.word(), ..RoleEntry::new(Role::Grant(1), 9) },
    ];
    assert_eq!(lend(Some(&roles), Role::In).map(|l| l.what), Some(Lent::Handle(7)));
    assert_eq!(lend(Some(&roles), Role::Grant(1)), Some(Lend { what: Lent::Handle(9), shape: Shape::Records, at: 0 }));
    assert_eq!(lend(Some(&roles), Role::Log), None);
}

#[test]
fn console_role_without_handle() {
    let roles = [RoleEntry::new(Role::Console, 0)];
    assert_eq!(lend(Some(&roles), Role::Console).map(|l| l.what), Some(Lent::Console));
    assert_eq!(lend(Some(&roles), Role::Out), None);
}

/// One test reads the process-wide state, so it is the only caller of `init` in this binary.
#[test]
fn init_publishes_adopted_roles() {
    let mut region = Box::new(Region([0; 512]));
    let base = region.0.as_ptr() as u64;
    let region_of = |slot| CapHandle::pack_checked(ty::SHM, 1, slot).unwrap().to_word();
    let roles = [
        RoleEntry::new(Role::In, region_of(5) as u64), RoleEntry::new(Role::Out, 6), RoleEntry::new(Role::Console, 0),
        RoleEntry::new(Role::Log, region_of(7) as u64),
        RoleEntry::new(Role::Dir, CapHandle::pack_checked(ty::FILE, 1, 8).unwrap().to_word() as u64),
    ];
    let used = layout_startup(&mut region.0, base, b"prog\0arg\0", 2, b"", 0, &roles, 0x20000, 32).expect("layout");
    assert!(used <= region.0.len());
    let end = PipeEnd::new(0, false).unwrap();
    // Only regions are offered, each with its role. The second is no pipe.
    let mut offered = Vec::new();
    let adopt = |h, role| {
        offered.push((h, role));
        (role == Role::In).then_some(end)
    };
    // SAFETY: the block lies in `region`, which outlives the process's use of it, and no other thread reads the state.
    assert_eq!(unsafe { startup::init(base as usize, adopt) }, Ok(true));
    assert_eq!(offered, [(region_of(5), Role::In), (region_of(7), Role::Log)]);
    assert_eq!(startup::argc(), 2);
    use std::sync::atomic::Ordering;
    let input = startup::file_cursor(Role::In).unwrap();
    input.store(12, Ordering::Relaxed);
    assert_eq!(startup::file_cursor(Role::In).unwrap().load(Ordering::Relaxed), 12);
    assert_eq!(startup::file_cursor(Role::Out).unwrap().load(Ordering::Relaxed), 0);
    assert_eq!(startup::arg(1), Some(&b"arg"[..]));
    assert_eq!(startup::role(Role::In).map(|l| l.what), Some(Lent::Pipe(end)));
    assert_eq!(startup::role(Role::Out).map(|l| l.what), Some(Lent::Handle(6)));
    assert_eq!(startup::role(Role::Console).map(|l| l.what), Some(Lent::Console));
    assert!(startup::cap::<azos_abi::cap::targets::Dir>(Role::Dir).is_ok());
    assert_eq!(startup::role(Role::Log), None, "a region that is no pipe empties the role");
    std::mem::forget(region);
}

/// A role gives a handle of the type asked, and only a type the role is lent as.
/// **Canary.** Drop `role.admits(K::TYPE)` in `startup::typed`: an endpoint lent as the directory comes back as one.
#[test]
fn role_gives_its_lent_type() {
    use azos_abi::call_error::TableError;
    use azos_abi::cap::{targets::{Dir, Endpoint, File, Shm}, CapError};
    let word = |t| CapHandle::pack_checked(t, 1, 4).unwrap().to_word();
    let (file, endpoint) = (Some(Lent::Handle(word(ty::FILE))), Some(Lent::Handle(word(ty::ENDPOINT))));
    let wrong = Some(TableError::Cap(CapError::WrongKind));
    assert_eq!(startup::typed::<File>(Role::Out, file).map(|f| f.raw()), Ok(word(ty::FILE)));
    assert_eq!(startup::typed::<Endpoint>(Role::In, endpoint).map(|t| t.raw()), Ok(word(ty::ENDPOINT)));
    assert_eq!(startup::typed::<File>(Role::In, endpoint).err(), wrong);
    assert_eq!(startup::typed::<Endpoint>(Role::Dir, endpoint).err(), wrong);
    assert_eq!(startup::typed::<Dir>(Role::Dir, file).map(|d| d.raw()), Ok(word(ty::FILE)));
    let pipe = Some(Lent::Pipe(PipeEnd::new(1, true).unwrap()));
    assert_eq!(startup::typed::<Shm>(Role::Out, pipe).err(), wrong, "a pipe is a PipeEnd, not its region");
    assert_eq!(startup::typed::<File>(Role::Grant(0), None).err(), Some(TableError::NotFound));
    assert_eq!(startup::typed::<File>(Role::Out, Some(Lent::Console)).err(), Some(TableError::NotFound));
}

/// A block this program cannot read is a refusal with the exit code, never a start without one.
#[test]
fn unreadable_block_refused() {
    let mut region = Box::new(Region([0; 512]));
    let base = region.0.as_ptr() as u64;
    layout_startup(&mut region.0, base, b"", 0, b"", 0, &[], 0x20000, 32).expect("layout");
    assert!(matches!(startup::startup_at(base as usize, &mut [], |_, len| &region.0[..len]), Ok(Some(_))));
    region.0[0] ^= 0xff;
    let refused = startup::startup_at(base as usize, &mut [], |_, len| &region.0[..len]);
    assert_eq!(refused.map(|b| b.is_some()), Err(azos_abi::exit_note::EXIT_STARTUP_REFUSED));
    assert_eq!(startup::startup_at(0, &mut [], |_, _| &[]).map(|b| b.is_some()), Ok(false));
}

/// Every call branches through the base the block names.
#[test]
fn vdso_base_from_block() {
    let mut region = Box::new(Region([0; 512]));
    let base = region.0.as_ptr() as u64;
    let moved = 0x4000_0000u64;
    layout_startup(&mut region.0, base, b"", 0, b"", 0, &[], moved, 32).expect("layout");
    // SAFETY: the block lies in `region`, alive for the whole test.
    unsafe { startup::adopt_vdso(base as usize) };
    assert_eq!(azos_abi::vdso::user_base() as u64, moved);
}
