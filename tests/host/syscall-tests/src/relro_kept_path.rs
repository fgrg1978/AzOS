// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
fn code(src: &str) -> String {
    src.lines().map(|l| l.split("//").next().unwrap()).collect::<Vec<_>>().join("\n").split_whitespace().collect()
}

fn from<'a>(src: &'a str, at: &str) -> &'a str {
    &src[src.find(at).unwrap_or_else(|| panic!("{at} moved"))..]
}

#[test]
fn kept_paths_seal_relro() {
    let process = code(include_str!("../../../../crates/core/sched/src/process.rs"));
    let spawn = code(include_str!("../../../../crates/core/sched/src/spawn.rs"));
    assert!(from(&process, "fnload_image(").contains("ElfImage::Cached{pages,kept}=>(load_elf_cached(pages,kept.entry,kept.brk,kept.stack,kept.relro,kept.zero,kept.wide_va),"),
            "an exec from kept frames forgets the RELRO range");
    assert!(spawn.contains("ElfImage::Cached{pages,kept}=>(crate::process::load_elf_cached(pages,kept.entry,kept.brk,kept.stack,kept.relro,kept.zero,kept.wide_va).ok_or("),
            "a spawn from kept frames forgets the RELRO range");
    assert!(from(&process, "pub(crate)fnload_elf_cached(").contains("finish_user_space(user_pt,entry,brkasusize,n,stack,relro,Areas::FIXED,wide_va)"),
            "the kept range does not reach the context");

    assert!(from(&process, "fnload_elf_into(").contains("Ok(range)=>[range,end.calls],"), "the loader forgets the pages its system image calls it through");
    let admit = from(&process, "fnexec_admit(");
    let made = admit.find("aspace::create(ctx.user_ptasusize)").expect("the exec builds its space");
    let seal = admit.find("ifletErr(why)=seal_relro(space,&ctx,vdso::VDSO_USER_BASE){").expect("the exec seals");
    let refused = seal + admit[seal..].find("azos_mm::aspace::destroy(space);returnErr(why);}").expect("an exec runs with RELRO writable");
    assert!(made < seal && refused < admit.find("open_high_area(").expect("the exec opens the high area"));
    let made = spawn.find("azos_mm::aspace::create(user_pt)").expect("the spawn builds its space");
    let seal = spawn.find("ifletErr(why)=crate::process::seal_relro(space,&ctx,vdso_base){").expect("the spawn seals");
    let refused = seal + spawn[seal..].find("azos_mm::aspace::destroy(space);returnErr(why.into());}").expect("a spawn runs with RELRO writable");
    assert!(made < seal && refused < spawn.find("open_high_area(").expect("the spawn opens the high area"));
}

/// A native image gets the place of its vDSO in its own word before the seal, at the place it is then mapped, and does not start
/// without one. What is written: `vdso_base_handed_before_seal`.
///
/// Mutants `native-without-vdso-word`, `vdso-word-not-asked`, `vdso-word-of-another-place`.
#[test]
fn native_images_told_their_vdso() {
    let process = code(include_str!("../../../../crates/core/sched/src/process.rs"));
    let spawn = code(include_str!("../../../../crates/core/sched/src/spawn.rs"));
    assert!(from(&process, "fnload_elf_into(").contains("Some(ExecContext{zero,vdso_word:native,..ctx})"), "the loader does not say the image has a word");
    let seal = from(&process, "fnseal_relro(");
    let told = seal
        .find("ifctx.vdso_word{matchuaccess::hand_vdso_base(space.root(),&ctx.relro,vdso){Some(0)=>returnErr(LoadError::OldBuild),None=>returnErr(LoadError::Image),Some(_)=>{}}}")
        .expect("a native image without the word runs");
    assert!(told < seal.find("seal_ranges(").expect("the seal"));
    let drawn = spawn.find("letvdso_base=ifstartup_block&&!linux{").expect("the spawn draws the place");
    let told = spawn.find("seal_relro(space,&ctx,vdso_base)").expect("the image is told another place than the drawn one");
    assert!(drawn < told && told < spawn.find("map_vdso(space,vdso_base)").expect("the vDSO is mapped there"));
}

/// An image without the word is told apart from a damaged one: its launch names the program, and the caller hears `AbiVersion`.
/// In a running kernel: `an_image_without_the_vdso_word_is_told_apart`.
///
/// Mutants `old-build-as-bad-image`, `old-build-refused-plain`, `old-build-exec-plain`, `old-build-unnamed`,
/// `old-build-autorun-unnamed`.
#[test]
fn old_build_is_named() {
    let process = code(include_str!("../../../../crates/core/sched/src/process.rs"));
    let spawn = code(include_str!("../../../../crates/core/sched/src/spawn.rs"));
    let call = code(include_str!("../../../../crates/core/syscall/src/spawn.rs"));
    let loader = code(include_str!("../../../../kernel/src/tasks/loader.rs"));
    assert!(process.contains("OLD_BUILD:&str=\"builtforanolderAzOS,buildorinstallitagain\";"));
    assert!(spawn.contains("LoadError::OldBuild=>SpawnError::OldBuild,"), "a spawn hears of a damaged image");
    assert!(spawn.contains("ifwhy==crate::process::LoadError::OldBuild{crate::process::OLD_BUILD}else{") && spawn.contains("kwarn!(\"[SPAWN]REFUSED:{}--{}\",name,said);"));
    assert!(from(&call, "pubfnrefusal(").contains("SpawnError::Abi|SpawnError::OldBuild=>azos_abi::error::Status::AbiVersion.to_syscall_ret(),"));
    assert!(from(&process, "fnstatus(").contains("LoadError::Abi(_)|LoadError::OldBuild=>Status::AbiVersion,"));
    assert!(from(&process, "fnexec_install(").contains("Err(why)=>why.status(),"), "an exec answers without the reason");
    assert!(loader.contains("LoadError::OldBuild)=>{azos_records::kerr!(\"[AUTORUN]REFUSED:{}--{}\",profile.image,azos_sched::process::OLD_BUILD);return;}"));
}

/// The probe holds the word against the address the kernel wrote in the startup block: `user_base` reads the word itself.
///
/// Mutant `vdso-word-against-itself`.
#[test]
fn probe_asks_the_startup_block() {
    let probe = code(include_str!("../../../../userspace/tests/abitest/src/memory.rs"));
    let check = from(&probe, "fncheck_vdso_word_sealed(startup:Option<&azos_abi::ushell::StartupBlock>)");
    let check = &check[..check.find("fncheck_aslr_places(").expect("the next check")];
    assert!(check.contains("startup.map_or(azos_abi::vdso::VDSO_USER_BASE,|block|block.vdso_baseasusize)") && check.contains("read_volatile(wordas*constusize)}==placed"));
    let main = code(include_str!("../../../../userspace/tests/abitest/src/main.rs"));
    assert!(main.contains("fn_start(_a0:usize,startup:usize)->!{abitest_main(startup)}") && main.contains("check_vdso_word_sealed(unsafe{(startupas*constazos_abi::ushell::StartupBlock).as_ref()});"));
}

/// The loader leaves the run out, and each launch path backs it with the row's rule before it asks the row's ceiling.
/// The pages themselves: `kernel/src/smokes/zero_run.rs`.
#[test]
fn zero_run_backed_and_charged() {
    let process = code(include_str!("../../../../crates/core/sched/src/process.rs"));
    let spawn = code(include_str!("../../../../crates/core/sched/src/spawn.rs"));
    assert!(from(&process, "fnload_elf_into(").contains("ifva==zero.0&&zero.0<zero.1{va=zero.1;continue;}"), "the loader takes the run");
    let run = from(&process, "fnback_zero_run(");
    let asked = run.find("ifazos_mm::pager::sealed_overlaps(space,lo,hi){").expect("a run over sealed pages is backed");
    assert!(run[asked..].contains("returnfalse;}letcanary=") && asked < run.find("map_zeroed(").expect("the run is mapped"));
    assert!(run.contains("ctx.frames=ctx.frames.saturating_add(((hi-lo)/PAGE_SIZE)asu32);"), "the run is not charged");
    for (path, backed, ceiling) in [
        (from(&process, "fnexec_admit("), "if!back_zero_run(space,&mutctx,azos_mm::pager::taken_whole(spec.locked,realtime)){aspace::destroy(space);returnErr(LoadError::Image);}", "exec_fits(d,spec.limit,ctx.frames)"),
        (from(&spawn, "pubfnspawn_prepare("), "if!crate::process::back_zero_run(space,&mutctx,azos_mm::pager::taken_whole(mem.locked,realtime)){azos_mm::aspace::destroy(space);returnErr(SpawnError::NoMemory);}", "ctx.frames>mem.limit"),
    ] {
        let at = path.find(backed).expect("a launch leaves the run unbacked");
        assert!(at < path.find(ceiling).expect("the ceiling is asked"), "the ceiling is asked before the run is counted");
    }
}
