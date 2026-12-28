// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Host tests for the shell's pure modules, the same sources `SH.ELF` and `TOOLBOX.ELF` are built from.
//! The request block is checked with `azos_abi::ushell`'s shape check, which is what the kernel runs.

/// `azos_libsys` leaves these items out on riscv32; the host builds them all.
macro_rules! word64 {
    ($($item:item)*) => { $( $item )* };
}

// `path.rs` asks which shape of the uutils commands the volume carries; the feature is the other one.
extern crate self as azos_limits;
pub const UUTILS_ONE: bool = cfg!(feature = "one-command-image");

/// The close `spawn` gives a returned capability to; nothing is lent here.
mod caps {
    pub fn close(_word: azos_abi::cap::HandleWord) -> Result<(), ()> {
        Ok(())
    }
}

#[path = "../../../../crates/core/libsys/src/spawn.rs"]
pub mod spawn;

#[allow(dead_code, reason = "The host harness exercises a subset of the imported shell and toolbox modules")]
#[path = "../../../../userspace/services/sh/src/parse.rs"]
pub mod parse;
#[allow(dead_code, reason = "The host harness exercises a subset of the imported shell and toolbox modules")]
#[path = "../../../../userspace/services/sh/src/jail.rs"]
pub mod jail;
#[allow(dead_code, reason = "The host harness exercises a subset of the imported shell and toolbox modules")]
#[path = "../../../../userspace/services/sh/src/limit.rs"]
pub mod limit;
#[allow(dead_code, reason = "The host harness exercises a subset of the imported shell and toolbox modules")]
#[path = "../../../../userspace/services/sh/src/ident.rs"]
pub mod ident;
#[allow(dead_code, reason = "The host harness exercises a subset of the imported shell and toolbox modules")]
#[path = "../../../../userspace/services/sh/src/path.rs"]
pub mod path;
#[allow(dead_code, reason = "The host harness exercises a subset of the imported shell and toolbox modules")]
#[path = "../../../../userspace/services/sh/src/req.rs"]
pub mod req;
#[allow(dead_code, reason = "The host harness exercises a subset of the imported shell and toolbox modules")]
#[path = "../../../../userspace/services/toolbox/src/ps_view.rs"]
pub mod ps_view;

#[allow(dead_code, reason = "The host harness exercises a subset of the imported shell and toolbox modules")]
#[path = "../../../../userspace/services/sh/src/jobs.rs"]
pub mod jobs;

#[path = "../../../../userspace/services/sh/src/usage.rs"]
pub mod usage;

#[path = "../../../../third_party/patches/uucore/src/lib/mods/messages.rs"]
pub mod messages;

/// The commands from uutils: which image runs each, what folder it is lent, and the texts they show.
#[cfg(test)]
mod commands {
    use crate::messages::lookup;
    use crate::path::{applet_image, asks_where, command_image, file_operand, folder_rights, AZPKG, COMMANDS, COREUTIL, TOOLBOX, UUTILS};
    use azos_abi::cap::DirRights;

    const SIX: [&[u8]; 6] = [b"basename", b"cat", b"dirname", b"false", b"pwd", b"true"];

    /// **Canary.** `command_image` answers `c.1` whatever `one` says: red.
    // covers: CONFIG_UUTILS_ONE test
    #[test]
    fn shape_picks_the_image() {
        assert_eq!(COMMANDS.iter().map(|c| c.0).collect::<Vec<_>>(), SIX);
        for name in SIX {
            let own = [&b"/fat/"[..], &name.to_ascii_uppercase(), b".ELF"].concat();
            assert_eq!(command_image(name, false), Some(&own[..]), "CONFIG_UUTILS_EACH gives each its image");
            assert_eq!(command_image(name, true), Some(UUTILS));
            assert_eq!(applet_image(name), command_image(name, crate::UUTILS_ONE));
        }
        assert_eq!(command_image(b"ls", true), None);
    }

    /// The image that knows all six runs the names the shell gives it.
    #[test]
    fn one_image_knows_every_name() {
        let table = include_str!("../../../../third_party/ports/uutils/src/lib.rs");
        for name in SIX {
            let name = core::str::from_utf8(name).unwrap();
            assert!(table.contains(&format!(": \"{name}\", uu_{name}, ")), "{name}");
        }
    }

    /// **Canary.** `folder_rights` without its first arm: `true` is lent the folder, red.
    #[test]
    fn only_readers_get_a_folder() {
        for name in SIX {
            let want = (name == b"cat").then_some(DirRights::VIEW);
            for one in [false, true] {
                assert_eq!(folder_rights(command_image(name, one).unwrap(), name), want, "{}", String::from_utf8_lossy(name));
            }
        }
        assert_eq!(folder_rights(b"/fat/TRUE.ELF", b"/fat/TRUE.ELF"), None, "named by its file");
        assert_eq!(folder_rights(COREUTIL, b"cp"), Some(DirRights::WORK));
        assert_eq!(folder_rights(TOOLBOX, b"ls"), Some(DirRights::VIEW));
        assert_eq!(folder_rights(b"/fat/TREE.ELF", b"true"), Some(DirRights::VIEW), "a name counts only in the image of all six");
    }

    /// At `/` the commands from uutils, which hold no folder, are lent the root, to look in and lend no further; other programs
    /// read from `/` by their rows. Below it a folder goes with the right to lend it on. The root is named `.` to the kernel.
    ///
    /// **Canary.** `sh-root-unlent-canary`, `sh-root-lent-on-canary`.
    #[test]
    fn root_goes_to_cat_to_look() {
        use crate::jail::{below_root, working_rights};
        use crate::path::lent_at_root;
        assert!(lent_at_root(UUTILS));
        assert!(lent_at_root(command_image(b"cat", false).unwrap()));
        for other in [COREUTIL, TOOLBOX, AZPKG, command_image(b"true", false).unwrap(), &b"/fat/RG.ELF"[..]] {
            assert!(!lent_at_root(other), "{}", String::from_utf8_lossy(other));
        }
        for root in [&b"/"[..], b"//"] {
            assert_eq!(working_rights(root, DirRights::VIEW), DirRights::VIEW);
            assert_eq!(working_rights(root, DirRights::WORK), DirRights::VIEW, "never a change at the root");
        }
        assert_eq!(working_rights(b"/fat", DirRights::VIEW), DirRights::VIEW | DirRights::LEND);
        assert_eq!(below_root(b"/\0"), b".\0");
        assert_eq!(below_root(b"//\0"), b".\0");
        assert_eq!(below_root(b"/fat/UU\0"), b"fat/UU\0");
    }

    /// The package tool gets the file a person names and no folder, so it starts from any of them.
    ///
    /// Mutants `sh-package-file-unlent`, `sh-package-tool-folder-lent`.
    #[test]
    fn package_tool_gets_its_file() {
        for order in [&b"admit"[..], b"install", b"update"] {
            assert_eq!(file_operand(AZPKG, &[b"azpkg", order, b"../A.PKG"]), Some(2));
            assert_eq!(file_operand(COREUTIL, &[b"cp", order, b"../A.PKG"]), None, "only that image");
            assert_eq!(file_operand(AZPKG, &[b"azpkg", order]), None);
            assert_eq!(file_operand(AZPKG, &[b"azpkg", order, b"A.PKG", b"B.PKG"]), None);
        }
        for words in [&[&b"azpkg"[..], b"list"][..], &[b"azpkg", b"remove", b"0A0B0C0D.AZP"], &[b"azpkg", b"upgrade", b"--all"], &[]] {
            assert_eq!(file_operand(AZPKG, words), None, "{words:?}");
        }
        assert_eq!(folder_rights(AZPKG, b"azpkg"), None);
    }

    /// **Canary.** Compare with `pwd` alone again: `pwd -P | cat` runs the program, which says `/`.
    #[test]
    fn pwd_options_ask_the_shell() {
        for words in [&[&b"pwd"[..]][..], &[b"pwd", b"-P"], &[b"pwd", b"-L", b"--physical"]] {
            assert!(asks_where(words), "{words:?}");
        }
        for words in [&[] as &[&[u8]], &[b"cat"], &[b"pwd", b"--help"], &[b"pwd", b"x"]] {
            assert!(!asks_where(words), "{words:?}");
        }
    }

    /// **Canary.** Fill what was filled (`rest = value` in `fill`): an argument with braces is read as a place, red.
    #[test]
    fn a_text_fills_its_places() {
        let ftl = "# a file\nabout = one\n  two\n    three\n\nab = short\nbad = { $what }: '{ $name }' {x}\n";
        let none: &[(&str, String)] = &[];
        assert_eq!(lookup(ftl, "about", none).as_deref(), Some("one\ntwo\n  three"));
        assert_eq!(lookup(ftl, "ab", none).as_deref(), Some("short"));
        assert_eq!(lookup(ftl, "bou", none), None);
        let args = [("what", "error".to_string()), ("name", "{ $what }".to_string())];
        assert_eq!(lookup(ftl, "bad", &args).as_deref(), Some("error: '{ $what }' {x}"));
    }

    /// Every text a command asks for is in its file or in the shared one, so no one is shown the name of a text.
    ///
    /// **Canary.** Drop a line of `third_party/patches/uucore/locales/en-US.ftl`: red.
    #[test]
    fn every_asked_text_exists() {
        macro_rules! at {
            ($p:literal) => {
                include_str!(concat!("../../../../third_party/", $p))
            };
        }
        let shared = at!("patches/uucore/locales/en-US.ftl");
        let sources = [
            (at!("patches/uucore/src/lib/lib.rs"), ""),
            (at!("patches/uucore/src/lib/mods/error.rs"), ""),
            (at!("patches/uucore/src/lib/mods/clap_localization.rs"), ""),
            (at!("vendor/uu_basename/src/basename.rs"), at!("vendor/uu_basename/locales/en-US.ftl")),
            (at!("patches/uu_cat/src/cat.rs"), at!("patches/uu_cat/locales/en-US.ftl")),
            (at!("patches/uu_dirname/src/dirname.rs"), at!("patches/uu_dirname/locales/en-US.ftl")),
            (at!("vendor/uu_false/src/false.rs"), at!("vendor/uu_false/locales/en-US.ftl")),
            (at!("vendor/uu_pwd/src/pwd.rs"), at!("vendor/uu_pwd/locales/en-US.ftl")),
            (at!("vendor/uu_true/src/true.rs"), at!("vendor/uu_true/locales/en-US.ftl")),
        ];
        let mut asked = 0;
        for (source, own) in sources {
            for call in ["translate!(", "translate_text!("] {
                for after in source.split(call).skip(1) {
                    let Some(id) = after.trim_start().strip_prefix('"').and_then(|t| t.split('"').next()) else { continue };
                    asked += 1;
                    assert!([own, shared].iter().any(|f| lookup(f, id, &[]).is_some()), "no file has the text `{id}`");
                }
            }
        }
        assert!(asked > 50, "found only {asked} texts");
    }
}

/// A job is waited on by the handles its spawns gave, each until it ends and never again.
#[cfg(test)]
mod job_table {
    use crate::jobs::{Job, Look, Took, LOST};

    fn job(stages: &[(u32, usize)]) -> Job {
        let mut j = Job::new(1);
        for &(tid, dom) in stages {
            j.started(tid, dom, 0);
        }
        j
    }

    /// **Canary.** Count a job done when its first stage ends (`any` for `all` in `finished`): the second assertion goes red.
    #[test]
    fn job_ends_with_every_stage() {
        let mut j = job(&[(10, 0xa), (11, 0xb)]);
        let mut closed = Vec::new();
        assert!(j.reap(|d| if d == 0xa { Look::Ended(3) } else { Look::Running }, |d| closed.push(d)));
        assert!(!j.finished());
        assert_eq!((j.status, &closed[..]), (0, &[0xa][..]), "the status is the last stage's");
        let mut asked = Vec::new();
        assert!(j.reap(|d| { asked.push(d); Look::Ended(5) }, |d| closed.push(d)));
        assert_eq!(asked, [0xb], "a stage that ended is not asked again");
        assert!(j.finished());
        assert_eq!((j.status, &closed[..]), (5, &[0xa, 0xb][..]), "each handle is closed once");
        assert!(!j.reap(|_| panic!("asked"), |_| panic!("closed")));
    }

    /// **Canary.** Skip a stage with no handle instead of ending it as lost: the job never finishes.
    #[test]
    fn lost_stage_ends_as_lost() {
        let mut j = job(&[(10, 0)]);
        assert!(j.reap(|_| panic!("asked about no handle"), |_| panic!("closed no handle")));
        assert!(j.finished());
        assert_eq!(j.status, LOST);
        let mut j = job(&[(10, 0xa)]);
        assert!(j.reap(|_| Look::Lost, |_| {}));
        assert_eq!((j.finished(), j.status), (true, LOST), "another wait took its end");
    }

    /// The folder a stage was lent can be taken back once while it runs, and is closed with the stage else.
    /// While something is still ending the shell keeps the handle to ask with, and one it could not take back.
    /// **Mutation.** Leave the word in place after it was taken back: it is closed again when the stage ends.
    #[test]
    fn lent_folder_taken_back_once() {
        let mut j = Job::new(1);
        j.started(10, 0xa, 0x1a);
        j.started(11, 0xb, 0);
        j.started(12, 0xc, 0x1c);
        let mut asked = Vec::new();
        assert_eq!(j.take_folders(|h| { asked.push(h); if h == 0x1a { Took::Ending(0x2a) } else { Took::All } }), Some(Took::Ending(0x2a)));
        assert_eq!(asked, [0x1a, 0x1c]);
        assert_eq!(j.take_folders(|h| { asked.push(h); Took::Failed }), Some(Took::Failed));
        assert_eq!(j.take_folders(|h| { asked.push(h); Took::All }), Some(Took::All));
        assert_eq!(asked, [0x1a, 0x1c, 0x2a, 0x2a]);
        assert_eq!(j.take_folders(|_| panic!("asked again")), None);
        let mut closed = Vec::new();
        j.reap(|_| Look::Ended(0), |d| closed.push(d));
        assert_eq!(closed, [0xa, 0xb, 0xc]);
        let mut j = Job::new(1);
        j.started(10, 0xa, 0x1a);
        closed.clear();
        j.reap(|_| Look::Ended(0), |d| closed.push(d));
        assert_eq!(closed, [0xa, 0x1a]);
    }

    /// Only a stage that runs can be named or stopped. A task the shell did not start is none of its stages.
    #[test]
    fn stage_named_while_it_runs() {
        let mut j = job(&[(10, 0xa), (11, 0xb)]);
        assert_eq!((j.stage(11), j.stage(12)), (Some(0xb), None));
        j.reap(|d| if d == 0xb { Look::Ended(0) } else { Look::Running }, |_| {});
        assert_eq!(j.stage(11), None);
        assert_eq!(j.running().collect::<Vec<_>>(), [0xa]);
    }
}

#[cfg(test)]
mod identity {
    use crate::ident::prompt;

    fn p(user: Option<&[u8]>) -> String {
        let mut b = [0u8; 32];
        let n = prompt(user, b"azos$ ", &mut b);
        String::from_utf8(b[..n].to_vec()).unwrap()
    }

    /// A user's session names whose it is. The system's does not. The prompt still fits the terminal's.
    /// **Canary.** Ignore `USER`: the first assertion reads `azos$ `.
    #[test]
    fn the_prompt_names_the_user_of_a_session() {
        assert_eq!(p(Some(b"alice")), "alice@azos$ ");
        assert_eq!(p(None), "azos$ ");
        assert_eq!(p(Some(b"")), "azos$ ", "an empty USER is none");
        assert!(p(Some(b"sixteen-bytes-ok")).len() <= 32);
    }

    /// The environment is the spawner's. What is not a name is not echoed to the terminal.
    /// **Canary.** Copy `USER` as it is: the escape sequence reaches the prompt.
    #[test]
    fn a_user_name_with_control_bytes_is_cut_where_it_stops_being_a_name() {
        assert_eq!(p(Some(b"al[2Jice")), "al@azos$ ");
        assert_eq!(p(Some(b"[31mred")), "azos$ ");
        assert_eq!(p(Some(b"waytoolongusername-of-all")), "waytoolonguserna@azos$ ");
    }
}

#[cfg(test)]
mod parser {
    use crate::parse::{parse, ParseError, Pipeline, Redir, Vars};

    struct Env(Vec<(&'static [u8], &'static [u8])>);
    impl Vars for Env {
        fn get(&self, name: &[u8]) -> Option<&[u8]> {
            self.0.iter().find(|(k, _)| *k == name).map(|(_, v)| *v)
        }
    }

    fn env() -> Env {
        Env(vec![(b"FOO", b"bar"), (b"?", b"130"), (b"SP", b"a b")])
    }

    fn words(p: &Pipeline, c: usize) -> Vec<String> {
        (0..p.cmds[c].argc).map(|i| String::from_utf8(p.arg(c, i).to_vec()).unwrap()).collect()
    }

    fn ok(line: &str) -> Pipeline {
        let mut p = Pipeline::new();
        parse(line.as_bytes(), &env(), &mut p).unwrap_or_else(|e| panic!("{line}: {e:?}"));
        p
    }

    fn err(line: &str) -> ParseError {
        let mut p = Pipeline::new();
        parse(line.as_bytes(), &env(), &mut p).expect_err(line)
    }

    #[test]
    fn words_split_on_blanks() {
        let p = ok("  echo   hi\tthere ");
        assert_eq!(p.n, 1);
        assert_eq!(words(&p, 0), ["echo", "hi", "there"]);
        assert!(!p.background);
    }

    #[test]
    fn empty_and_comment_lines_are_no_command() {
        assert_eq!(ok("").n, 0);
        assert_eq!(ok("   # nothing").n, 0);
        assert_eq!(words(&ok("echo a # b"), 0), ["echo", "a"]);
        assert_eq!(words(&ok("echo a#b"), 0), ["echo", "a#b"]);
    }

    #[test]
    fn quoting_and_escapes() {
        assert_eq!(words(&ok(r#"echo 'a $FOO b' "c $FOO d" e\ f"#), 0),
                   ["echo", "a $FOO b", "c bar d", "e f"]);
        assert_eq!(words(&ok(r#"echo "x\"y" "\$FOO" """#), 0), ["echo", "x\"y", "$FOO", ""]);
        assert_eq!(words(&ok("echo a'b'\"c\"d"), 0), ["echo", "abcd"]);
    }

    #[test]
    fn variables_expand_and_unset_is_empty() {
        assert_eq!(words(&ok("echo $FOO ${FOO}x $? $NOPE. $"), 0), ["echo", "bar", "barx", "130", ".", "$"]);
        // No field splitting. A value with a blank stays one word.
        assert_eq!(words(&ok("echo $SP"), 0), ["echo", "a b"]);
    }

    #[test]
    fn unterminated_quotes_are_refused() {
        assert_eq!(err("echo 'abc"), ParseError::Unterminated);
        assert_eq!(err("echo \"abc"), ParseError::Unterminated);
    }

    #[test]
    fn pipelines_split_into_stages() {
        let p = ok("ls /fat | cat | wc");
        assert_eq!(p.n, 3);
        assert_eq!(words(&p, 0), ["ls", "/fat"]);
        assert_eq!(words(&p, 2), ["wc"]);
        assert_eq!(err("ls |"), ParseError::EmptyCommand);
        assert_eq!(err("| ls"), ParseError::EmptyCommand);
        assert_eq!(err("a | | b"), ParseError::EmptyCommand);
        assert_eq!(err("a|b|c|d|e"), ParseError::TooManyStages);
    }

    #[test]
    fn redirections_parse_with_and_without_blanks() {
        let p = ok("cat <in >out 2>>err");
        let c = p.cmds[0];
        assert_eq!(p.word(c.stdin.unwrap()), b"in");
        match c.stdout {
            Redir::File { path, append } => {
                assert_eq!(p.word(path), b"out");
                assert!(!append);
            }
            r => panic!("{r:?}"),
        }
        match c.stderr {
            Redir::File { path, append } => {
                assert_eq!(p.word(path), b"err");
                assert!(append);
            }
            r => panic!("{r:?}"),
        }
        assert_eq!(words(&p, 0), ["cat"]);
    }

    #[test]
    fn stderr_to_stdout_aliases() {
        let p = ok("args > f 2>&1");
        assert_eq!(p.cmds[0].stderr, Redir::ToStdout);
        assert!(matches!(p.cmds[0].stdout, Redir::File { append: false, .. }));
        // A lone `2` is a word.
        assert_eq!(words(&ok("echo 2 x2>y"), 0), ["echo", "2", "x2"]);
    }

    #[test]
    fn redirection_errors() {
        assert_eq!(err("cat <"), ParseError::MissingTarget);
        assert_eq!(err("cat > | wc"), ParseError::MissingTarget);
        assert_eq!(err("cat >a >b"), ParseError::Conflict);
        assert_eq!(err("cat a | wc <b"), ParseError::Conflict);
        assert_eq!(err("cat a >f | wc"), ParseError::Conflict);
        // A target that expands to nothing is refused, as bash's "ambiguous redirect": an unset variable or an empty quoted word, for `<`, `>`, `>>` and `2>`.
        // **Canary.** Accept `Tok::Word(w)` whatever its length: these are parsed with an empty path.
        for line in ["cat < $NOPE", "echo x > $NOPE", "echo x >> \"\"", "cat 2> ''"] {
            assert_eq!(err(line), ParseError::MissingTarget, "{line}");
        }
        assert_eq!(words(&ok("cat < $FOO"), 0), ["cat"], "a set variable still names the file");
    }

    #[test]
    fn background_only_at_the_end() {
        let p = ok("spin &");
        assert!(p.background);
        assert_eq!(words(&p, 0), ["spin"]);
        assert_eq!(err("a & b"), ParseError::MisplacedAmp);
        assert_eq!(err("&"), ParseError::EmptyCommand);
    }

    #[test]
    fn unsupported_syntax_is_refused_not_guessed() {
        for l in ["a; b", "a && b", "a || b", "echo $(ls)", "echo `ls`", "echo ${FOO"] {
            assert_eq!(err(l), ParseError::Unsupported, "{l}");
        }
    }

    #[test]
    fn too_many_arguments() {
        let line = format!("echo {}", vec!["x"; 15].join(" "));
        assert_eq!(ok(&line).cmds[0].argc, 16);
        let line = format!("echo {}", vec!["x"; 16].join(" "));
        assert_eq!(err(&line), ParseError::TooManyArgs);
    }

    #[test]
    fn the_arena_bound_holds() {
        let big = "y".repeat(300);
        let line = format!("echo {big} {big} {big} {big}");
        assert_eq!(err(&line), ParseError::TooLong);
    }
}

#[cfg(test)]
mod paths {
    use crate::path::{applet_image, elf_name, join, resolve, PathError, PATH_MAX};

    fn is_applet(name: &[u8]) -> bool {
        applet_image(name).is_some()
    }

    fn j(cwd: &str, p: &str) -> String {
        let mut o = [0u8; PATH_MAX];
        let n = join(cwd.as_bytes(), p.as_bytes(), &mut o).unwrap();
        String::from_utf8(o[..n].to_vec()).unwrap()
    }

    #[test]
    fn join_normalises() {
        assert_eq!(j("/", "fat"), "/fat");
        assert_eq!(j("/fat", "A.TXT"), "/fat/A.TXT");
        assert_eq!(j("/fat", "/tmp//x/"), "/tmp/x");
        assert_eq!(j("/fat/sub", ".."), "/fat");
        assert_eq!(j("/fat", "../../.."), "/");
        assert_eq!(j("/fat", "./a/./b/../c"), "/fat/a/c");
        assert_eq!(j("/", ""), "/");
    }

    #[test]
    fn eight_three_names() {
        let mut o = [0u8; 12];
        let n = elf_name(b"toolbox", &mut o).unwrap();
        assert_eq!(&o[..n], b"TOOLBOX.ELF");
        let n = elf_name(b"Hello.elf", &mut o).unwrap();
        assert_eq!(&o[..n], b"HELLO.ELF");
        assert_eq!(elf_name(b"abcdefghi", &mut o), Err(PathError::NameTooLong));
        assert_eq!(elf_name(b"abcdefgh", &mut o).map(|n| n), Ok(12));
        assert_eq!(elf_name(b"a.b", &mut o), Err(PathError::BadName));
        assert_eq!(elf_name(b".elf", &mut o), Err(PathError::BadName));
    }

    #[test]
    fn resolve_walks_path_in_order_and_is_case_insensitive() {
        let files = ["/fat/HELLO.ELF", "/opt/HELLO.ELF", "/opt/TOOL.ELF"];
        let mut exists = |p: &[u8]| files.iter().any(|f| f.as_bytes() == p);
        let mut o = [0u8; PATH_MAX];
        let n = resolve(b"hello", b"/", b"/fat:/opt", &mut exists, &mut o).unwrap();
        assert_eq!(&o[..n], b"/fat/HELLO.ELF");
        let n = resolve(b"Tool", b"/", b"/fat:/opt", &mut exists, &mut o).unwrap();
        assert_eq!(&o[..n], b"/opt/TOOL.ELF");
        assert_eq!(resolve(b"nope", b"/", b"/fat:/opt", &mut exists, &mut o), Err(PathError::NotFound));
        assert_eq!(resolve(b"ninechars", b"/", b"/fat", &mut exists, &mut o), Err(PathError::NameTooLong));
    }

    #[test]
    fn a_name_with_a_slash_is_a_path() {
        let mut exists = |p: &[u8]| p == b"/fat/HELLO.ELF";
        let mut o = [0u8; PATH_MAX];
        let n = resolve(b"./HELLO.ELF", b"/fat", b"", &mut exists, &mut o).unwrap();
        assert_eq!(&o[..n], b"/fat/HELLO.ELF");
        assert_eq!(resolve(b"/fat/hello.elf", b"/", b"", &mut exists, &mut o), Err(PathError::NotFound),
                   "a path is used as typed, not case-folded");
    }

    #[test]
    fn applets_are_the_toolbox_table() {
        for a in ["ls", "cat", "echo", "wc", "args", "spin", "hold", "yes", "sleep", "true", "false", "ps", "inspect", "host", "ntp", "swapon", "swapoff"] {
            assert!(is_applet(a.as_bytes()), "{a}");
        }
        assert!(!is_applet(b"cd"));
    }

    #[test]
    fn the_basic_utilities_are_applets_and_the_refused_ones_too() {
        for a in azos_coreutils::NAMES {
            assert!(is_applet(a), "{}", String::from_utf8_lossy(a));
        }
        for a in ["cp", "mv", "rm", "mkdir", "grep", "sort", "chmod", "ln"] {
            assert!(is_applet(a.as_bytes()), "{a}");
        }
    }
}

#[cfg(test)]
mod request_block {
    use crate::req::{Lend, ReqBuilder, REQUEST_CAPACITY};
    use azos_abi::ushell::{Move, Role, SpawnReq, SPAWN_F_DIE_WITH_PARENT, SPAWN_REQ_SIZE};

    pub(super) fn decode(b: &ReqBuilder, flags: u32) -> (SpawnReq, Vec<Move>, Vec<u8>) {
        let mut storage = [0; REQUEST_CAPACITY];
        let raw = b.finish(flags, &mut storage).unwrap();
        let r = SpawnReq::from_bytes(raw).unwrap();
        let end = SPAWN_REQ_SIZE + r.nmoves as usize * size_of::<Move>();
        let moves: Vec<_> = raw[SPAWN_REQ_SIZE..end].chunks_exact(size_of::<Move>()).map(|m| Move::from_bytes(m).unwrap()).collect();
        let argv = raw[end..].to_vec();
        assert_eq!(r.check_shape(&moves, &argv, &[], 32, 256 * 1024), Ok(()));
        assert_eq!(raw.len(), r.version.size as usize);
        (r, moves, argv)
    }

    #[test]
    fn dropped_arguments_are_wiped() {
        let mut b = core::mem::ManuallyDrop::new(ReqBuilder::new());
        assert!(b.arg(b"hunter2"));
        // SAFETY: dropped once, and it owns nothing, so what is left may be read.
        unsafe { core::mem::ManuallyDrop::drop(&mut b) };
        assert_eq!(b.argv_blob(), [0; 8]);
    }

    #[test]
    fn the_builder_produces_a_block_the_kernel_shape_check_accepts() {
        let mut b = ReqBuilder::new();
        assert!(b.arg(b"args"));
        assert!(b.arg(b"one"));
        assert!(b.console());
        assert!(b.role(Role::Log, Lend::Handle(0x1234)));
        assert!(b.role(Role::In, Lend::Handle(0x55)));
        let (r, moves, argv) = decode(&b, SPAWN_F_DIE_WITH_PARENT);
        assert_eq!(r.argc, 2);
        assert_eq!(r.pers_bytes, 0);
        assert_eq!(r.nmoves, 3);
        assert!(moves.contains(&Move::console()));
        assert!(moves.contains(&Move::handle(Role::Log, 0x1234)));
        assert!(moves.contains(&Move::handle(Role::In, 0x55)));
        assert_eq!(argv, b"args\0one\0");
    }

    #[test]
    fn builder_handles_three_hundred_args() {
        let mut b = ReqBuilder::new();
        for _ in 0..300 { assert!(b.arg(b"x")); }
        assert_eq!(decode(&b, 0).0.argc, 300);
        assert!(!b.arg(b"bad\0arg"));
        assert!(!b.arg(&[b'a'; 1040]));
    }

    #[test]
    fn the_lent_terminal_is_an_offered_endpoint_entry() {
        let mut b = ReqBuilder::new();
        b.arg(b"kibi");
        b.role(Role::In, Lend::Terminal(0x77));
        b.console();
        let (_, moves, _) = decode(&b, 0);
        let t = moves.iter().find(|m| m.role() == Some(Role::In)).unwrap();
        assert_eq!(t.handle, 0x77);
        assert!(t.is_endpoint() && t.offered());
        let c = moves.iter().find(|m| m.role() == Some(Role::Console)).unwrap();
        assert_eq!(*c, Move::console());
    }

    #[test]
    fn a_role_is_lent_once_and_the_list_is_bounded() {
        let mut b = ReqBuilder::new();
        b.arg(b"x");
        assert!(b.role(Role::Log, Lend::Handle(0x10)));
        assert!(b.role(Role::Log, Lend::Handle(0x20)));
        assert!(b.console());
        assert!(b.console());
        let (r, moves, _) = decode(&b, 0);
        assert_eq!(r.nmoves, 2);
        assert!(moves.contains(&Move::handle(Role::Log, 0x20)));
        let mut b = ReqBuilder::new();
        for n in 0..31 { assert!(b.role(Role::Grant(n), Lend::Handle(1 + n as azos_abi::cap::HandleWord))); }
        assert!(b.console());
        assert!(!b.role(Role::In, Lend::Handle(9)));
        assert!(b.role(Role::Grant(0), Lend::Handle(9)));
        assert_eq!(decode(&b, 0).0.nmoves, 32);
    }
}

#[cfg(test)]
mod ps {
    use crate::ps_view::{Leaf, Table, HEADER, ROWS_MAX};

    /// The leaves the kernel's admin tree holds for row `row`, in its order, TID first.
    fn task(t: &mut Table, row: u32, tid: u64, parent: u64, pri: u64, state: &str, name: &str) {
        let p = |f: &str| format!("sched/tasks/{row}/{f}");
        t.feed(&p("tid"), Leaf::U64(tid));
        t.feed(&p("name"), Leaf::Str(name));
        t.feed(&p("state"), Leaf::Str(state));
        t.feed(&p("priority"), Leaf::U64(pri));
        t.feed(&p("parent"), Leaf::U64(parent));
    }

    fn text(t: &Table) -> String {
        let mut s = String::new();
        t.render(&mut s).unwrap();
        s
    }

    #[test]
    fn the_listing_keeps_the_format_the_procfs_file_had() {
        let mut t = Table::new();
        task(&mut t, 0, 1, 0, 8, "S", "kernel");
        task(&mut t, 1, 12, 1, 24, "R", "SH.ELF");
        assert_eq!(text(&t), format!("{HEADER}    1     0   8 S kernel\n   12     1  24 R SH.ELF\n"));
        assert_eq!(HEADER, "  TID  PPID PRI S NAME\n");
    }

    /// A free row (TID 0) is not a task. The kernel's list is a fixed set of rows, written where a task is made or freed.
    #[test]
    fn a_free_row_is_not_listed() {
        let mut t = Table::new();
        task(&mut t, 0, 1, 0, 8, "S", "kernel");
        task(&mut t, 1, 0, 0, 0, "", "");
        task(&mut t, 2, 30, 1, 24, "Z", "gone");
        assert_eq!(t.len(), 2);
        assert_eq!(text(&t), format!("{HEADER}    1     0   8 S kernel\n   30     1  24 Z gone\n"));
    }

    #[test]
    fn only_leaves_under_sched_tasks_are_tasks() {
        let mut t = Table::new();
        t.feed("sched/tasks_ready", Leaf::U64(3));
        t.feed("sched/tasks", Leaf::U64(3));
        t.feed("sched/tasks/7", Leaf::U64(3));
        t.feed("sched/tasks/x/tid", Leaf::U64(9));
        t.feed("sched/tasks//tid", Leaf::U64(9));
        t.feed("memory/pages_free", Leaf::U64(9));
        t.feed("sched/tasks/7/extra", Leaf::U64(1));
        assert_eq!(t.len(), 0, "row 7 holds no TID yet");
        t.feed("sched/tasks/7/tid", Leaf::U64(7));
        assert_eq!(t.len(), 1, "only the row 7 task");
        t.feed("sched/tasks/7/priority", Leaf::Str("wrong kind"));
        t.feed("sched/tasks/7/state", Leaf::U64(1));
        assert_eq!(text(&t), format!("{HEADER}    7     0   0 ? \n"));
    }

    #[test]
    fn a_walk_retried_starts_from_nothing() {
        let mut t = Table::new();
        task(&mut t, 0, 1, 0, 8, "S", "kernel");
        t.clear();
        task(&mut t, 0, 2, 1, 9, "R", "again");
        assert_eq!(text(&t), format!("{HEADER}    2     1   9 R again\n"));
    }

    #[test]
    fn tasks_past_the_table_are_counted_once_each() {
        let mut t = Table::new();
        for row in 0..(ROWS_MAX as u32 + 3) {
            task(&mut t, row, row as u64 + 1, 0, 1, "R", "t");
        }
        assert_eq!(t.len(), ROWS_MAX);
        assert!(text(&t).ends_with("... 3 more\n"));
    }

    #[test]
    fn a_name_longer_than_the_kernel_publishes_is_cut() {
        let mut t = Table::new();
        task(&mut t, 0, 5, 0, 1, "R", "0123456789abcdefXYZ");
        assert!(text(&t).ends_with(" R 0123456789abcdef\n"));
    }
}

/// `jail [-w] DIR command`: what the stage asks for, and the request the shell builds from it.
#[cfg(test)]
mod jails {
    use crate::jail::{split, JailError};
    use crate::req::{Lend, ReqBuilder};
    use azos_abi::cap::DirRights;
    use azos_abi::ushell::Role;

    fn w(s: &[&'static str]) -> Vec<&'static [u8]> {
        s.iter().map(|x| x.as_bytes()).collect()
    }

    /// **A jail is read-only unless asked otherwise.** `jail DIR cmd` lists and reads, `jail -w DIR cmd` changes too, and neither lends the directory on. The command starts at the word after the directory. A missing directory, a missing command, or another option is refused before anything is minted.
    /// **Canary.** `jail-writable-canary`: the default is writable.
    #[test]
    fn jail_defaults_to_read_only() {
        let j = split(&w(&["jail", "/fat/job", "ls", "-l"])).unwrap();
        assert_eq!((j.dir, j.rights, j.skip), (&b"/fat/job"[..], DirRights::VIEW, 2));
        let j = split(&w(&["jail", "-w", "job", "cp", "a", "b"])).unwrap();
        assert_eq!((j.dir, j.rights, j.skip), (&b"job"[..], DirRights::WORK, 3));
        assert_eq!(split(&w(&["jail"])), Err(JailError::NoDir));
        assert_eq!(split(&w(&["jail", "-w"])), Err(JailError::NoDir));
        assert_eq!(split(&w(&["jail", "d"])), Err(JailError::NoCommand));
        assert_eq!(split(&w(&["jail", "-w", "d"])), Err(JailError::NoCommand));
        assert_eq!(split(&w(&["jail", "-x", "d", "ls"])), Err(JailError::BadOption));
    }

    /// **The shell lends write on the volume and the scratch, and nowhere else.** The stick keeps one writer, the shell.
    #[test]
    fn write_lent_on_volume_only() {
        for dir in ["/fat", "/fat/job", "/fat/a/b", "/tmp/SH", "/tmp"] {
            assert!(crate::jail::lends_write(dir.as_bytes()), "{dir}");
        }
        for dir in ["/usb", "/usb/fat", "/", "/fatx", "/ext4/fat", "fat", ""] {
            assert!(!crate::jail::lends_write(dir.as_bytes()), "{dir}");
        }
    }

    /// The directory travels as `Role::Dir`. The lend list holds that role with the handle the shell minted, beside the console, and passes `SpawnReq::check_shape`.
    #[test]
    fn jail_lends_the_dir_role() {
        let mut rb = ReqBuilder::new();
        assert!(rb.arg(b"ls"));
        assert!(rb.role(Role::Dir, Lend::Directory(0x77, DirRights::VIEW)));
        assert!(rb.console());
        let (_, moves, _) = super::request_block::decode(&rb, 0);
        assert!(moves.iter().any(|m| m.role() == Some(Role::Dir) && m.handle == 0x77 && !m.is_endpoint()));
        assert!(moves.iter().any(|m| m.role() == Some(Role::Dir) && m.dir_rights() == Some(DirRights::VIEW) && !m.same_rights()));
    }
}

/// `limit --mem SIZE command`: the page limit the shell asks the kernel for, and what it refuses before anything starts.
#[cfg(test)]
mod limits {
    use crate::limit::{split, Limit, LimitError};
    use azos_coreutils::util::size_bytes;

    fn w(s: &[&'static str]) -> Vec<&'static [u8]> {
        s.iter().map(|x| x.as_bytes()).collect()
    }

    /// **A limit is never looser than asked.** SIZE is rounded up to whole pages of the running kernel's size, so the
    /// program never gets less than SIZE either. The command starts after the size.
    /// **Mutant** `sh-limit-rounds-down`: 6K on 4 KiB pages is 1 page.
    #[test]
    fn limit_is_whole_kernel_pages() {
        assert_eq!(split(&w(&["limit", "--mem", "6K", "hold", "1M"]), 4096), Ok(Limit { pages: 2, skip: 3 }));
        assert_eq!(split(&w(&["limit", "--mem", "1M", "wc"]), 4096), Ok(Limit { pages: 256, skip: 3 }));
        assert_eq!(split(&w(&["limit", "--mem", "64K", "wc"]), 65536), Ok(Limit { pages: 1, skip: 3 }));
        assert_eq!(split(&w(&["limit", "--mem", "1", "wc"]), 16384), Ok(Limit { pages: 1, skip: 3 }));
    }

    /// **A limit the shell cannot say exactly starts nothing.** No `--mem`, no size, a size of 0, a size with another
    /// letter, a size past what a page count holds, and a missing command are refused.
    /// **Mutant** `size-zero-kept`: `0K` is a size.
    #[test]
    fn unclear_limit_starts_nothing() {
        assert_eq!(split(&w(&["limit"]), 4096), Err(LimitError::Usage));
        assert_eq!(split(&w(&["limit", "-m", "1M", "wc"]), 4096), Err(LimitError::Usage));
        assert_eq!(split(&w(&["limit", "--mem"]), 4096), Err(LimitError::Usage));
        for bad in ["0", "0K", "K", "1Q", "1.5M", "-1M", "20000G", "99999999999999999999"] {
            assert_eq!(split(&w(&["limit", "--mem", bad, "wc"]), 4096), Err(LimitError::BadSize), "{bad}");
        }
        assert_eq!(split(&w(&["limit", "--mem", "1M"]), 4096), Err(LimitError::NoCommand));
    }

    #[test]
    fn sizes_are_powers_of_1024() {
        assert_eq!(size_bytes(b"512"), Some(512));
        assert_eq!(size_bytes(b"1k"), Some(1 << 10));
        assert_eq!(size_bytes(b"2M"), Some(2 << 20));
        assert_eq!(size_bytes(b"3G"), Some(3 << 30));
        assert_eq!(size_bytes(b"20000000000G"), None);
        assert_eq!(size_bytes(b""), None);
    }
}

#[test]
fn shell_explains_spawn_budget_refusal() {
    assert_eq!(req::failure_reason(-(azos_abi::error::Status::Quota as isize)), b"image exceeds its topology memory budget");
}

#[cfg(test)]
mod redirect {
    use crate::parse::redirect_flags;
    use azos_abi::fs::OpenFlags as F;

    /// Canary `redirect-overwrites-canary`: the second program of `(a; b) > f` writes over the first.
    #[test]
    fn output_redirects_only_add() {
        for append in [false, true] {
            let f = redirect_flags(true, append);
            assert!(f.contains(F::WRITE | F::CREATE | F::APPEND), "append {append}");
            assert_eq!(f.contains(F::TRUNCATE), !append, "`>` empties the file, `>>` keeps it");
        }
        assert_eq!(redirect_flags(false, false), F::READ);
    }
}

#[cfg(test)]
mod builtin_use {
    use crate::usage::{exit_code, kill_targets, misuse};

    fn said(line: &str) -> Option<&'static str> {
        let words: Vec<&[u8]> = line.split(' ').filter(|w| !w.is_empty()).map(str::as_bytes).collect();
        misuse(words[0], &words[1..]).map(|u| core::str::from_utf8(u).unwrap())
    }

    #[test]
    fn a_word_no_builtin_takes_is_refused() {
        for line in ["exit abc", "exit 256", "exit -1", "exit 1 2", "help x", "pwd x", "pwd -P x", "history 3", "jobs -l", "wait 12",
                     "wait %", "wait %x", "type", "kill", "kill -9", "kill -KILL", "kill -15 4", "kill 4 -9", "cd /a /b"] {
            let name = line.split(' ').next().unwrap();
            assert!(said(line).is_some_and(|u| u.starts_with(&format!("usage: {name}"))), "{line}: {:?}", said(line));
        }
    }

    #[test]
    fn every_use_a_builtin_has_is_taken() {
        for line in ["exit", "exit 0", "exit 255", "help", "pwd", "pwd -L", "pwd --physical", "history", "jobs", "wait", "wait %1 %2",
                     "type cd", "kill %1", "kill -9 7", "kill abc", "cd", "cd /fat", "echo -x y", "true x", "take", "cat a b"] {
            assert_eq!(said(line), None, "{line}");
        }
    }

    #[test]
    fn exit_takes_a_status_from_0_to_255() {
        assert_eq!(exit_code(b"0"), Some(0));
        assert_eq!(exit_code(b"007"), Some(7));
        assert_eq!(exit_code(b"255"), Some(255));
        for bad in [&b"256"[..], b"1000", b"", b"+1", b"1x"] {
            assert_eq!(exit_code(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn kill_forces_only_when_asked_first() {
        let w = |s: &'static str| -> Vec<&'static [u8]> { s.split(' ').map(str::as_bytes).collect() };
        assert_eq!(kill_targets(&w("-9 3 %1")), Some((true, &w("3 %1")[..])));
        assert_eq!(kill_targets(&w("3")), Some((false, &w("3")[..])));
        assert_eq!(kill_targets(&[]), None);
    }
}
