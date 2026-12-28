// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
use super::*;

// ── The scanner ─────────────────────────────────────────────────────

/// Comments removed. String literal contents blanked unless `keep_strings`
/// (an `asm!` template is a string, and so is `in("a7")`).
pub(super) fn lex(src: &str, keep_strings: bool) -> String {
    let b = src.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        let next = b.get(i + 1).copied();
        if c == b'/' && next == Some(b'/') {
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
        } else if c == b'/' && next == Some(b'*') {
            let mut depth = 0;
            while i < b.len() {
                if b[i] == b'/' && b.get(i + 1) == Some(&b'*') {
                    depth += 1;
                    i += 2;
                } else if b[i] == b'*' && b.get(i + 1) == Some(&b'/') {
                    depth -= 1;
                    i += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    if b[i] == b'\n' {
                        out.push(b'\n');
                    }
                    i += 1;
                }
            }
        } else if c == b'"' {
            out.push(b'"');
            i += 1;
            while i < b.len() && b[i] != b'"' {
                let n = if b[i] == b'\\' { 2 } else { 1 };
                if keep_strings {
                    out.extend_from_slice(&b[i..(i + n).min(b.len())]);
                }
                i += n;
            }
            out.push(b'"');
            i += 1;
        } else if c == b'\'' {
            // A char literal ('x', '\n', '\u{..}') or a lifetime ('a).
            if next == Some(b'\\') {
                let mut j = i + 2;
                while j < b.len() && b[j] != b'\'' {
                    j += 1;
                }
                out.extend_from_slice(b"' '");
                i = j + 1;
            } else if b.get(i + 2) == Some(&b'\'') {
                out.extend_from_slice(b"' '");
                i += 3;
            } else {
                out.push(b'\'');
                i += 1;
            }
        } else {
            out.push(c);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub(super) fn is_ident(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

/// `(offset, identifier)` for every identifier in `code`.
pub(super) fn idents(code: &str) -> Vec<(usize, &str)> {
    let b = code.as_bytes();
    let mut v = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if (b[i].is_ascii_alphabetic() || b[i] == b'_') && (i == 0 || !is_ident(b[i - 1])) {
            if b[i..].starts_with(b"r#") && b.get(i + 2).is_some_and(|&c| is_ident(c)) {
                i += 2;
            }
            let s = i;
            while i < b.len() && is_ident(b[i]) {
                i += 1;
            }
            v.push((s, &code[s..i]));
        } else {
            i += 1;
        }
    }
    v
}

pub(super) fn next_non_ws(code: &str, mut at: usize) -> Option<u8> {
    let b = code.as_bytes();
    while at < b.len() && b[at].is_ascii_whitespace() {
        at += 1;
    }
    b.get(at).copied()
}

/// Split off the last identifier and its trailing path separator.
fn path_parent(before: &str) -> Option<(&str, &str)> {
    let before = before.strip_suffix("r#").unwrap_or(before);
    let head = before.trim_end().strip_suffix("::")?.trim_end();
    let start = head.bytes().rposition(|c| !is_ident(c)).map_or(0, |i| i + 1);
    let (parent, name) = head.split_at(start);
    Some((parent.strip_suffix("r#").unwrap_or(parent), name))
}

fn libsys_root(before: &str) -> bool {
    matches!(path_parent(before), Some((_, "sys" | "azos_libsys" | "azos_lx_sys")))
}

pub(super) fn libsys_module_before(before: &str) -> Option<&str> {
    let (parent, module) = path_parent(before)?;
    if module == "azos_posix_compat" {
        return Some("posix");
    }
    (libsys_root(parent) && module != "posix").then_some(module)
}

pub(super) fn rand_reach(path: &str, id: &str) -> Option<&'static RandReach> {
    if id == "Error" {
        return None; // re-exported error type
    }
    let (_, reach) = RAND_REACH.iter().find(|r| r.0 == id)
        .unwrap_or_else(|| panic!("{path}: `sys::rand::{id}` is missing from RAND_REACH"));
    Some(reach)
}

/// Is the path that ends at `end` called: `(` next, or a turbofish
/// (`::<..>`, generics nested) and then `(`? Canary
/// `scan-shapes-narrow-canary`: a turbofish hides the call.
pub(super) fn called_at(code: &str, end: usize) -> bool {
    let b = code.as_bytes();
    let skip = |mut i: usize| {
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        i
    };
    let mut i = skip(end);
    if !cfg!(feature = "scan-shapes-narrow-canary") && code[i..].starts_with("::") {
        let j = skip(i + 2);
        if b.get(j) == Some(&b'<') {
            let mut depth = 0usize;
            let mut k = j;
            while k < b.len() {
                match b[k] {
                    b'<' => depth += 1,
                    b'>' => {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                    }
                    _ => {}
                }
                k += 1;
            }
            i = skip(k + 1);
        }
    }
    b.get(i) == Some(&b'(')
}

/// Does `code` (lexed) name the `Cap` handle type of `azos_abi`, whichever
/// path it takes to it: `Cap` right after `sys::`, `azos_libsys::`,
/// `cap::` or `prelude::` (the re-exports and the `azos_abi::cap` and
/// `azos_abi::prelude` paths, in a path or a grouped `use`), `Cap` in a
/// `use` list of `sys`, `azos_libsys` or `azos_abi` (renamed or not), or a
/// glob of `azos_abi::prelude`, which brings it in unnamed. A holder closes
/// the handle on drop. Another crate's `Cap` (`azos_idl::Cap`, a plain
/// word with no drop) is not it. Canary `scan-shapes-narrow-canary`: only
/// `sys::Cap` and `azos_libsys::Cap` count.
pub(super) fn names_cap(code: &str) -> bool {
    if cfg!(feature = "scan-shapes-narrow-canary") {
        return ["sys::Cap<", "sys::Cap::", "azos_libsys::Cap<", "azos_libsys::Cap::"].iter().any(|q| code.contains(q));
    }
    let compact = |t: &str| t.chars().filter(|c| !c.is_whitespace()).collect::<String>();
    let all = compact(code);
    if all.contains("useazos_abi::prelude::*") || all.contains("useazos_abi::prelude::{*") {
        return true;
    }
    let b = code.as_bytes();
    idents(code).into_iter().filter(|&(_, id)| id == "Cap").any(|(at, _)| {
        // The path segment before it: `<ident> ::` Cap.
        let head = code[..at].trim_end();
        if let Some(h) = head.strip_suffix("::") {
            let h = h.trim_end();
            let seg = &h[h.bytes().rposition(|c| !is_ident(c)).map_or(0, |i| i + 1)..];
            if ["sys", "azos_libsys", "cap", "prelude"].contains(&seg) {
                return true;
            }
        }
        // Inside a `use` item of libsys or the ABI: the nearest `use`
        // before it, with no `;` between.
        code[..at]
            .match_indices("use")
            .filter(|&(u, _)| (u == 0 || !is_ident(b[u - 1])) && b.get(u + 3).is_some_and(|c| c.is_ascii_whitespace()))
            .last()
            .is_some_and(|(u, _)| {
                let item = compact(&code[u..at]);
                !item.contains(';')
                    && ["usesys::", "useazos_libsys::", "useazos_abi::"].iter().any(|p| item.starts_with(p))
            })
    })
}

pub(super) fn prev_non_ws(code: &str, at: usize) -> Option<u8> {
    code.as_bytes()[..at].iter().rev().find(|c| !c.is_ascii_whitespace()).copied()
}

/// Offset one past the bracket that closes the one at `open`.
pub(super) fn close_of(code: &str, open: usize, l: u8, r: u8) -> usize {
    let b = code.as_bytes();
    let mut depth = 0;
    for (k, &c) in b.iter().enumerate().skip(open) {
        if c == l {
            depth += 1;
        } else if c == r {
            depth -= 1;
            if depth == 0 {
                return k + 1;
            }
        }
    }
    panic!("unbalanced `{}` at byte {open}", l as char);
}

/// Every `SYS_*` name in `syscall_nr.rs`, with its number.
pub(super) fn numbers() -> BTreeMap<String, u16> {
    let mut m = BTreeMap::new();
    for line in SYSCALL_NR.lines() {
        let Some(rest) = line.trim().strip_prefix("pub const SYS_") else { continue };
        let Some((name, val)) = rest.split_once(": u64 =") else { continue };
        if let Ok(n) = val.trim().trim_end_matches(';').trim().parse::<u64>() {
            m.insert(format!("SYS_{name}"), n as u16);
        }
    }
    assert!(m.len() > 20, "read only {} numbers out of syscall_nr.rs", m.len());
    m
}

/// Every op in `invoke.rs` (`pub const NAME: u16 = op(CapKind::K, CLASS_C, N);`),
/// with its value as `azos_abi::invoke::op` computes it. The kind is the
/// name's prefix too: a mismatch is a typo in the ABI file.
pub(super) fn op_names() -> BTreeMap<String, u16> {
    use azos_abi::invoke::{CLASS_ADMIN, CLASS_CTL, CLASS_FS_MUTATE, CLASS_DRIVER, CLASS_FS_OPEN, CLASS_MODULE, CLASS_NET, CLASS_READ, CLASS_WAIT, CLASS_WRITE};
    use azos_abi::cap::CapKind;
    let mut m = BTreeMap::new();
    for line in INVOKE_ABI.lines() {
        let Some(rest) = line.strip_prefix("pub const ") else { continue };
        let Some((name, tail)) = rest.split_once(": u16 = op(CapKind::") else { continue };
        let tail = tail.trim_end_matches(';').trim_end_matches(')');
        let mut it = tail.split(',').map(str::trim);
        let kind = match it.next().unwrap() {
            "Endpoint" => CapKind::Endpoint,
            "MemObj" => CapKind::MemObj,
            "Queue" => CapKind::Queue,
            "Port" => CapKind::Port,
            "Domain" => CapKind::Domain,
            "Node" => CapKind::Node,
            "Device" => CapKind::Device,
            "Log" => CapKind::Log,
            "Net" => CapKind::Net,
            other => panic!("invoke.rs: `{name}` names the kind `{other}`"),
        };
        let class = match it.next().unwrap() {
            "CLASS_CONNECT" => azos_abi::invoke::CLASS_CONNECT,
            "CLASS_DEBUG" => azos_abi::invoke::reserved_op::CLASS_DEBUG,
            "CLASS_DGRAM" => azos_abi::invoke::CLASS_DGRAM,
            "CLASS_FILTER_STEER" => azos_abi::invoke::CLASS_FILTER_STEER,
            "CLASS_LISTEN" => azos_abi::invoke::CLASS_LISTEN,
            "CLASS_SERVE" => azos_abi::invoke::CLASS_SERVE,
            "CLASS_READ" => CLASS_READ,
            "CLASS_WRITE" => CLASS_WRITE,
            "CLASS_WAIT" => CLASS_WAIT,
            "CLASS_CTL" => CLASS_CTL,
            "CLASS_ADMIN" => CLASS_ADMIN,
            "CLASS_FS_OPEN" => CLASS_FS_OPEN,
            "CLASS_FS_MUTATE" => CLASS_FS_MUTATE,
            "CLASS_MODULE" => CLASS_MODULE,
            "CLASS_NET" => CLASS_NET,
            "CLASS_DRIVER" => CLASS_DRIVER,
            other => panic!("invoke.rs: `{name}` names the class `{other}`"),
        };
        let n: u8 = it.next().unwrap().parse().unwrap_or_else(|_| panic!("invoke.rs: `{name}` index"));
        let upper = format!("{kind:?}").to_uppercase();
        assert!(name.starts_with(&format!("{upper}_")), "invoke.rs: `{name}` is not prefixed by its kind {upper}");
        assert!(m.insert(name.to_string(), azos_abi::invoke::op(kind, class, n)).is_none(), "{name} twice");
    }
    assert!(!m.is_empty(), "read no op out of invoke.rs");
    m
}

/// libsys fn name -> (`SYS_*` and op names in its body, identifiers it calls).
pub(super) type Fns = BTreeMap<String, (BTreeSet<String>, BTreeSet<String>)>;

/// The type of the `impl Drop for TYPE` the code before a `fn` is inside.
pub(super) fn trait_target<'a>(before: &'a str, tr: &str) -> Option<&'a str> {
    let at = before.rfind("impl")?;
    let ids = idents(&before[at..]);
    let i = ids.iter().position(|(_, id)| *id == tr)?;
    match (ids.get(i + 1), ids.get(i + 2)) {
        (Some((_, "for")), Some((_, ty))) => Some(ty),
        _ => None,
    }
}
/// An owned handle consumed by the sole statement of an if-let success arm has no drop.
fn returns_raw_handle(before_path: &str, after_name: &str) -> bool {
    let Some(binding) = before_path.trim_end().strip_suffix('=')
        .and_then(|s| s.trim_end().strip_suffix(')'))
        .and_then(|s| s.rsplit_once("if let Ok(").map(|(_, binding)| binding)) else { return false };
    if binding.is_empty() || !binding.bytes().all(is_ident) || !after_name.starts_with('(') {
        return false;
    }
    let body = after_name[close_of(after_name, 0, b'(', b')')..].trim_start();
    if !body.starts_with('{') {
        return false;
    }
    body[1..close_of(body, 0, b'{', b'}') - 1].trim() == format!("return {binding}.into_raw();")
}

pub(super) fn libsys_fns() -> Fns {
    let mut fns = Fns::new();
    // Re-exported from azos_abi: it loads one word and issues nothing.
    assert!(LIBSYS[0].contains("pub use azos_abi::vdso::user_base as vdso_user_base;"));
    fns.insert("vdso_user_base".to_string(), Default::default());
    let ops = op_names();
    let sources = LIBSYS.iter().map(|&s| ("", s)).chain(LIBSYS_MODULES.iter().copied());
    for (module, src) in sources {
        let code = lex(src, false);
        let b = code.as_bytes();
        let ids = idents(&code);
        for w in ids.windows(2) {
            let ((_, kw), (name_at, name)) = (w[0], w[1]);
            if kw != "fn" {
                continue;
            }
            let mut k = name_at + name.len();
            while k < b.len() && b[k].is_ascii_whitespace() {
                k += 1;
            }
            if b.get(k) == Some(&b'<') {
                k = close_of(&code, k, b'<', b'>');
                while k < b.len() && b[k].is_ascii_whitespace() {
                    k += 1;
                }
            }
            if b.get(k) != Some(&b'(') {
                continue; // `fn(..)` as a type, not a definition
            }
            // The body opens at the first `{` outside brackets; a `;` there
            // first means a declaration. `[u8; N]` in a signature is why
            // the brackets are counted.
            let mut k = close_of(&code, k, b'(', b')');
            let mut depth = 0i32;
            let mut open = None;
            while k < b.len() {
                match b[k] {
                    b'(' | b'[' => depth += 1,
                    b')' | b']' => depth -= 1,
                    b'{' if depth == 0 => {
                        open = Some(k);
                        break;
                    }
                    b';' if depth == 0 => break,
                    _ => {}
                }
                k += 1;
            }
            let Some(open) = open else { continue };
            let body = &code[open..close_of(&code, open, b'{', b'}')];
            let mut syms = BTreeSet::new();
            let mut calls = BTreeSet::new();
            for (at, id) in idents(body) {
                if id.starts_with("SYS_") || ops.contains_key(id) {
                    syms.insert(id.to_string());
                } else if called_at(body, at + id.len())
                    && prev_non_ws(body, at) != Some(b'.')
                {
                    // `domain::spawn(..)` from another module is kept
                    // qualified; a bare name resolves in `closure`.
                    let under = LIBSYS_MODULES.iter().map(|&(m, _)| m).find(|m| {
                        body[..at].strip_suffix(&format!("{m}::")).is_some_and(|r| r.as_bytes().last().is_none_or(|&c| !is_ident(c)))
                    });
                    calls.insert(match under {
                        Some(m) => format!("{m}::{id}"),
                        None => id.to_string(),
                    });
                }
            }
            // A `Drop` or `Default` body is keyed by its type: one module may have several.
            let tr = match name { "drop" => "Drop", "default" => "Default", _ => "" };
            let name = match trait_target(&code[..name_at], tr) {
                Some(ty) => format!("{ty}::{name}"),
                None => name.to_string(),
            };
            let key = if module.is_empty() { name.clone() } else { format!("{module}::{name}") };
            // Constructors of two types, and the one word of each kind of handle (`caps::Names`, `caps::Handle`), and what both views of a mapping do (`mem::Mapped`, `mem::Loan`, `mem::Pages`), and the words of each argument (`invoke_args`), and a port write and its instruction (`device`), share a bare name. Nothing is lost while neither body issues a call.
            let issues = !syms.is_empty();
            if let Some((had, more)) = fns.get_mut(&key) {
                assert!(
                    !issues && had.is_empty() && matches!(name.as_str(), "new" | "name" | "base" | "bytes" | "give" | "at" | "read" | "write" | "shared" | "leak" | "put"),
                    "libsys defines `{name}` more than once; this scanner would merge \
                     the bodies. Teach it which one the image compiles.",
                );
                more.extend(calls);
                continue;
            }
            fns.insert(key, (syms, calls));
        }
    }
    for name in ["arg", "argc", "argv_blob", "personality_blob"] {
        let target = format!("startup::{name}");
        assert!(fns.contains_key(&target));
        assert!(fns.insert(name.into(), (BTreeSet::new(), BTreeSet::from([target]))).is_none());
    }
    assert!(fns.len() > 150, "found only {} libsys fns", fns.len());
    fns
}

/// The libsys modules the std port compiles by path (`crates/core/stdrt/src/native.rs`).
pub(super) fn native_modules() -> BTreeSet<&'static str> {
    let src = include_str!("../../../../../crates/core/stdrt/src/native.rs");
    let mods: BTreeSet<&str> =
        src.lines().filter_map(|l| l.trim().strip_prefix("#[path = \"../../libsys/src/")?.strip_suffix(".rs\"]")).collect();
    assert!(mods.contains("caps") && mods.contains("pipe"), "read no libsys module out of stdrt/src/native.rs");
    mods
}

/// What a std port file reaches through the libsys modules it compiles ([`native_modules`]): the closure of every
/// `module::name(..)` call or `module::name` handed over, `PIPE_REACH` for the pipe, and a contended lock's sleep and
/// wake. A function imported by name, or a call the libsys scan does not define, panics: a trap moved into a helper
/// never drops out of a row in silence. Canary `stdrt-calls-unfollowed-canary`: nothing is followed.
pub(super) fn stdrt_calls(fns: &Fns, src: &str) -> BTreeSet<String> {
    let mut reach = BTreeSet::new();
    if cfg!(feature = "stdrt-calls-unfollowed-canary") {
        return reach;
    }
    let native = native_modules();
    let code = lex(src, false);
    let mut imported = BTreeSet::new();
    let prefix = "use crate::native::";
    for (at, _) in code.match_indices(prefix) {
        let tail = &code[at + prefix.len()..];
        let list = &tail[..tail.find(';').expect("`use` without `;`")];
        for (i, id) in idents(list) {
            let to_member = list[i + id.len()..].trim_start().starts_with("::");
            if native.contains(id) && !to_member {
                imported.insert(id.to_string());
            } else if matches!(id, "Lock" | "Parked") {
                reach.extend(["futex::wait", "futex::wake", "sleep"].iter().flat_map(|f| closure(fns, f)));
            }
            assert!(
                to_member || native.contains(id) || id == "self" || !id.starts_with(|c: char| c.is_ascii_lowercase()),
                "stdrt imports `{id}` from crate::native by name; the scanner follows `module::name(..)` only",
            );
        }
    }
    for (at, id) in idents(&code) {
        let Some((rest, m)) = path_parent(&code[..at]) else { continue };
        let under_native = path_parent(rest).is_some_and(|(_, parent)| parent == "native");
        let bare = path_parent(rest).is_none() && imported.contains(m);
        if !native.contains(m) || !(under_native || bare) || !id.starts_with(|c: char| c.is_ascii_lowercase()) {
            continue;
        }
        if next_non_ws(&code, at + id.len()) == Some(b':') {
            continue;
        }
        if m == "pipe" {
            let r = PIPE_REACH.iter().find(|r| r.0 == id).unwrap_or_else(|| panic!("stdrt names `pipe::{id}`, which PIPE_REACH does not describe"));
            reach.extend(r.1.iter().map(|s| s.to_string()));
            continue;
        }
        let key = format!("{m}::{id}");
        assert!(fns.contains_key(&key), "stdrt names `{key}`, which the libsys scan does not define");
        reach.extend(closure(fns, &key));
    }
    reach
}

pub(super) fn closure(fns: &Fns, root: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut seen = BTreeSet::new();
    let mut stack = vec![root.to_string()];
    while let Some(n) = stack.pop() {
        if !seen.insert(n.clone()) {
            continue;
        }
        let Some((syms, calls)) = fns.get(&n) else { continue };
        out.extend(syms.iter().cloned());
        // A bare call inside a module names that module's function first,
        // then the root's.
        let module = n.split_once("::").map(|(m, _)| m);
        for c in calls {
            let local = module.filter(|_| !c.contains("::")).map(|m| format!("{m}::{c}"));
            match local.filter(|l| fns.contains_key(l)) {
                Some(l) => stack.push(l),
                None if fns.contains_key(c) => stack.push(c.clone()),
                None => {}
            }
        }
    }
    out
}

/// The number(s) an `in("a7") <tok>` at `at` issues.
pub(super) fn resolve_a7(code: &str, at: usize, tok: &str, nrs: &BTreeMap<String, u16>) -> Vec<u16> {
    let bare = tok.strip_suffix("u64").unwrap_or(tok).trim_end_matches('_');
    if let Ok(n) = bare.parse::<u64>() {
        return vec![n as u16];
    }
    if let Some(&n) = nrs.get(bare) {
        return vec![n];
    }
    // `const TOK: u64 = N;` in the same file.
    let decl = format!("const {bare}");
    for (i, _) in code.match_indices(&decl) {
        let tail = &code[i + decl.len()..];
        if tail.as_bytes().first().is_some_and(|&c| is_ident(c)) {
            continue;
        }
        if let Some(eq) = tail.find('=') {
            let digits: String =
                tail[eq + 1..].trim_start().chars().take_while(|c| c.is_ascii_digit()).collect();
            if let Ok(n) = digits.parse::<u64>() {
                return vec![n as u16];
            }
        }
    }
    // The first parameter of the enclosing fn: every call site's literal.
    let fn_at = code[..at].rfind("fn ").expect("an `in(\"a7\")` outside any fn");
    let ids = idents(&code[fn_at..]);
    let (fname, param) = (ids[1].1, ids[2].1);
    assert_eq!(param, bare, "a7 = `{tok}` is neither a literal, a SYS_* name, a local const \
                             nor the first parameter of `{fname}`");
    let mut found = Vec::new();
    for (i, _) in code.match_indices(&format!("{fname}(")) {
        if i > 0 && is_ident(code.as_bytes()[i - 1]) || code[..i].trim_end().ends_with("fn") {
            continue;
        }
        let arg: String = code[i + fname.len() + 1..]
            .trim_start()
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        let n = arg.strip_suffix("u64").unwrap_or(&arg).trim_end_matches('_').parse::<u64>();
        found.push(n.unwrap_or_else(|_| panic!("`{fname}({arg}, ..)`: the scanner resolves \
                                                only integer literals here")) as u16);
    }
    assert!(!found.is_empty(), "`{fname}` issues a raw ecall and is never called");
    found
}

/// The native numbers a Linux C image's calls reach. Every
/// `lx_scN(NR_<name>` call names a Linux call; its `#define NR_<name> N`
/// must be the personality's number for that name, and the call must be
/// one the personality answers. A call through a bare number (no `NR_`
/// name) is a probe the personality refuses on its own (`Unsupported`),
/// which reaches nothing.
pub(super) fn derive_linux_c(path: &str, src: &str, out: &mut BTreeSet<u16>) {
    // Comments out first: the file's own prose names the call shape.
    let mut code = String::new();
    for line in src.lines() {
        let l = line.split("//").next().unwrap_or("");
        code.push_str(l);
        code.push('\n');
    }
    for line in code.lines() {
        let Some(rest) = line.trim().strip_prefix("#define NR_") else { continue };
        let mut it = rest.split_whitespace();
        let (Some(name), Some(n)) = (it.next(), it.next()) else { continue };
        let n: u64 = n.parse().unwrap_or_else(|_| panic!("{path}: NR_{name} is not a number"));
        assert_eq!(azos_linux_abi::number_of(name), Some(n),
            "{path}: NR_{name} = {n} is not the personality's number for `{name}`");
    }
    let mut calls = 0;
    for (i, _) in code.match_indices("lx_sc") {
        let rest = code[i + 5..].trim_start_matches(|c: char| c.is_ascii_digit());
        let Some(rest) = rest.strip_prefix('(') else { continue };
        let Some(name) = rest.trim_start().strip_prefix("NR_") else { continue };
        let name: String = name.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
        let n = azos_linux_abi::number_of(&name)
            .unwrap_or_else(|| panic!("{path}: calls Linux `{name}`, which the personality does not answer"));
        out.extend(azos_linux_abi::native_reach(n).unwrap().iter().copied());
        calls += 1;
    }
    // The ring-3 runtime that hosts the personality makes a few native
    // calls of its own, whatever the program asks.
    out.extend(azos_linux_rt::RUNTIME_NATIVE.iter().copied());
    assert!(calls > 0, "{path}: no `lx_scN(NR_<name>, ..)` call found");
}

pub(super) fn sources_of(image: &str) -> (Lang, &'static [(&'static str, &'static str)]) {
    SOURCES
        .iter()
        .find(|s| s.0 == image)
        .map(|s| (s.1, s.2))
        .unwrap_or_else(|| panic!("no SOURCES entry for {image}"))
}

/// Every syscall number the image's source issues, statically.
pub(super) fn derive(image: &str) -> BTreeSet<u16> {
    derive_both(image).0
}

/// The (kind, class) pairs `image`'s source needs of `SYS_INVOKE`'s ops: the
/// op names its libsys wrappers use, and the raw assembly that names one.
pub(super) fn derive_ops(image: &str) -> BTreeSet<(u8, u8)> {
    let (_, files) = sources_of(image);
    let mut ops = derive_both(image).1;
    for &(img, op, needle) in RING_ENTRY_OPS.iter().filter(|r| r.0 == image) {
        assert!(
            files.iter().any(|&(_, src)| lex(src, false).contains(needle)),
            "{img}: RING_ENTRY_OPS lists op {op:#x} but no source submits `{needle}`: stale row",
        );
        ops.insert(op);
    }
    ops.into_iter().map(|o| (azos_abi::invoke::op_kind(o), azos_abi::invoke::op_class(o))).collect()
}

/// The syscall numbers and the ops (as `invoke::op` values) `image` issues.
pub(super) fn derive_both(image: &str) -> (BTreeSet<u16>, BTreeSet<u16>) {
    let (lang, files) = sources_of(image);
    derive_files(image, lang, files)
}

/// [`derive_both`] for source files that are not an image of their own
/// (`image` only names the pipe-stage rule).
pub(super) fn derive_files(image: &str, lang: Lang, files: &[(&str, &str)]) -> (BTreeSet<u16>, BTreeSet<u16>) {
    let nrs = numbers();
    let opn = op_names();
    let mut out = BTreeSet::new();
    let mut ops_out = BTreeSet::new();
    if lang == Lang::LinuxC {
        for &(path, src) in files {
            derive_linux_c(path, src, &mut out);
        }
        // The ring-3 runtime that hosts the personality issues these
        // ops for the program's Linux calls.
        ops_out.extend(azos_linux_rt::RUNTIME_OPS.iter().copied());
        return (out, ops_out);
    }
    if lang == Lang::Asm {
        for &(path, src) in files {
            for line in src.lines() {
                let code = line.split('#').next().unwrap().trim();
                if let Some(rest) = code.strip_prefix("li") {
                    if let Some(n) = rest.trim().strip_prefix("a7,") {
                        let n = n.trim();
                        out.insert(n.parse::<u16>().ok().or_else(|| numbers().get(n).copied()).unwrap_or_else(|| {
                            panic!("{path}: `{code}`: neither a decimal syscall number nor a SYS_* name")
                        }));
                    }
                }
            }
            assert!(!out.is_empty(), "{path}: no `li a7, N` found");
            // The console write is assembled in as a defsym
            // (`tools/build/syscall_defs.py`): `INVOKE_CONSOLE_WRITE`.
            if src.contains("INVOKE_CONSOLE_WRITE") {
                ops_out.insert(opn["LOG_CONSOLE_WRITE"]);
            }
        }
        return (out, ops_out);
    }
    let fns = libsys_fns();
    if lang == Lang::RustStd {
        // Whatever the program says, `std` can reach these: every
        // `SYS_*` and op the port layer names, and the socket layer's when
        // the program names `std::net`.
        let net = files.iter().any(|&(_, src)| lex(src, false).contains("std::net"));
        let fs = files.iter().any(|&(_, src)| lex(src, false).contains("std::fs"));
        let id = files.iter().any(|&(_, src)| lex(src, false).contains("process::id("));
        for src in STDRT.iter().chain(STDRT_NET.iter().filter(|_| net)).chain(STDRT_FS.iter().filter(|_| fs)).chain(STDRT_ID.iter().filter(|_| id)) {
            for (_, id) in idents(&lex(src, false)) {
                if let Some(&o) = opn.get(id) {
                    ops_out.insert(o);
                } else if id.starts_with("SYS_") {
                    out.insert(*nrs.get(id).unwrap_or_else(|| panic!("stdrt names {id}, which syscall_nr.rs does not define")));
                }
            }
            for s in stdrt_calls(&fns, src) {
                match opn.get(s.as_str()) {
                    Some(&o) => {
                        ops_out.insert(o);
                    }
                    None => {
                        out.insert(*nrs.get(&s).unwrap_or_else(|| panic!("stdrt reaches {s}, which neither syscall_nr.rs nor invoke.rs defines")));
                    }
                }
            }
        }
    }
    if lang == Lang::RustStd {
        let names = |what: &str| files.iter().any(|&(_, src)| lex(src, false).contains(what));
        let process = names("process::{Command") || names("process::Command");
        let mut reach: BTreeSet<String> = BTreeSet::new();
        if process {
            reach.extend(STD_PROCESS.iter().flat_map(|root| closure(&fns, root)));
            reach.insert("NODE_SUBDIR".to_string());
            reach.insert("SYS_CAP_CLOSE".to_string());
        }
        if process || names("io::pipe(") {
            reach.extend(PIPE_REACH.iter().flat_map(|r| r.1).map(|s| s.to_string()));
        }
        for s in &reach {
            match opn.get(s.as_str()) {
                Some(&o) => {
                    ops_out.insert(o);
                }
                None => {
                    out.insert(*nrs.get(s).unwrap_or_else(|| panic!("std::process reaches {s}, which neither syscall_nr.rs nor invoke.rs defines")));
                }
            }
        }
    }
    for &(path, src) in files {
        let code = lex(src, false);
        let with_strings = lex(src, true);
        // `#[sys::main]` / `#[azos::main]` (azos_libsys_macros) writes the
        // entry, whose end is `sys::exit`, and a panic handler that is too.
        let compact: String = code.chars().filter(|c| !c.is_whitespace()).collect();
        // The test harness (`crates/core/libsys/src/utest.rs`) issues one
        // call of its own, the console write of its TAP lines, whose
        // closure is `UTEST_REACH`; any other name under `utest::` is a call
        // this scanner does not follow.
        let utest_rest = compact.replace("::utest::run()", "");
        assert!(
            !utest_rest.contains("::utest::"),
            "{path}: names the test harness (`utest`) beyond `run()`, whose calls this scanner does not follow; \
             describe them (like DEV_REACH) before an image carries a test",
        );
        if compact.contains("::utest::run()") {
            for s in closure(&fns, UTEST_REACH) {
                if let Some(&o) = opn.get(s.as_str()) {
                    ops_out.insert(o);
                } else {
                    out.insert(*nrs.get(&s).unwrap_or_else(|| panic!("libsys {UTEST_REACH} issues {s}, which neither syscall_nr.rs nor invoke.rs defines")));
                }
            }
        }
        if ["sys", "azos", "azos_libsys"].iter().any(|q| compact.contains(&format!("#[{q}::main"))) {
            for s in closure(&fns, "exit") {
                out.insert(*nrs.get(&s).unwrap_or_else(|| panic!("libsys exit issues {s}, which syscall_nr.rs does not define")));
            }
        }
        // The device-interface transports the source names: `Ep` is the
        // v2 call and `Regs` the register form, so the calls it issues
        // are the transport's, whichever client stub it drives.
        let mut dev_transports: Vec<&str> = Vec::new();
        // A program that holds a `Cap<T>` closes it when it drops it
        // (`azos_cap_close`, `SYS_CAP_CLOSE`).
        let mut holds_cap = names_cap(&code);
        let mut imported_modules = BTreeSet::new();
        for prefix in ["use sys::", "use azos_libsys::", "use azos_lx_sys::", "use azos_posix_compat::"] {
            for (at, _) in code.match_indices(prefix) {
                let tail = &code[at + prefix.len()..];
                let list = &tail[..tail.find(';').expect("`use` without `;`")];
                // `use sys::dev::{..}`: the device-interface clients; the
                // module is not a function, and the names under it are
                // types and traits.
                if is_libsys_module(list.trim()) {
                    imported_modules.insert(list.trim());
                    continue;
                }
                let dev_list = list.strip_prefix("dev::");
                if let Some(l) = dev_list {
                    for (_, id) in idents(l) {
                        if id == "Ep" || id == "Regs" {
                            dev_transports.push(id);
                        }
                    }
                }
                let list = dev_list.unwrap_or(list);
                let group_module = list.split_once("::{").map(|(module, _)| module).filter(|m| is_libsys_module(m));
                assert!(!list.contains('*'), "{path}: glob import from libsys");
                for (at, id) in idents(list) {
                    holds_cap |= id == "Cap";
                    if dev_list.is_some() && id == "outcome" {
                        // dev::outcome exports status constants.
                        continue;
                    }
                    if id == "self" {
                        if let Some(module) = group_module {
                            imported_modules.insert(module);
                            continue;
                        }
                    }
                    // A module on the way to a type (`use sys::domain::Stop`).
                    if is_libsys_module(id) && list[at + id.len()..].starts_with("::") {
                        continue;
                    }
                    // `sys::spawn` is a module that only writes the request's bytes.
                    if id == "spawn" && !fns.contains_key(id) {
                        assert!(!include_str!("../../../../../crates/core/libsys/src/spawn.rs").contains("syscall"));
                        continue;
                    }
                    assert!(
                        !id.starts_with(|c: char| c.is_ascii_lowercase()),
                        "{path}: imports libsys fn `{id}` by name. The scanner follows \
                         `sys::NAME(..)` calls only; call it qualified or teach the scanner.",
                    );
                }
            }
        }
        for (at, id) in idents(&code) {
            let before = &code[..at];
            let after = code[at + id.len()..].trim_start();
            let qualified = libsys_root(before);
            let has_member = after.strip_prefix("::").is_some_and(|tail| !tail.trim_start().starts_with('<'));
            if qualified && has_member && !is_libsys_module(id) && !ROOT_TYPE_PATHS.contains(&id)
                && !cfg!(feature = "scanner-unknown-module-skip-canary")
            {
                panic!("{path}: unknown libsys module `{id}`");
            }
            let module = libsys_module_before(before).or_else(|| {
                let (_, name) = path_parent(before)?;
                imported_modules.contains(name).then_some(name)
            });
            // An op the program names itself (a generic wrapper such as
            // `sys::trace_ctl::<OP>(cap, ..)` takes the op as an argument).
            if let Some(&o) = opn.get(id) {
                ops_out.insert(o);
                continue;
            }
            // `sys::dev::NAME(..)`: a device-interface client.
            let dev = module == Some("dev") || (path.starts_with("crates/core/libsys/")
                && matches!(path_parent(before), Some((_, "dev"))));
            if dev && (id == "Ep" || id == "Regs") {
                dev_transports.push(id);
                continue;
            }
            if dev && called_at(&code, at + id.len()) {
                let reach = DEV_REACH
                    .iter()
                    .find(|r| r.0 == id)
                    .unwrap_or_else(|| panic!("{path}: calls `sys::dev::{id}(..)`, which DEV_REACH does not describe"));
                for s in reach.1 {
                    out.insert(*nrs.get(*s).unwrap_or_else(|| panic!("DEV_REACH names {s}, which syscall_nr.rs does not define")));
                }
                continue;
            }
            if module == Some("rand") {
                if let Some(reach) = rand_reach(path, id) {
                    out.extend(reach.syscalls.iter().map(|s| nrs[*s]));
                }
                continue;
            }
            // Typed calls are followed through the module's own body.
            if let Some(m) = module.filter(|m| TYPED_MODULES.contains(m)
                && !matches!(*m, "dev" | "pipe" | "utest")) {
                if !called_at(&code, at + id.len()) {
                    continue; // a type or a const of the module
                }
                let key = format!("{m}::{id}");
                assert!(fns.contains_key(&key), "{path}: calls `sys::{key}(..)`, which libsys does not define");
                let before_module = path_parent(before).unwrap().0;
                let before_path = path_parent(before_module).map_or(before_module, |(parent, _)| parent);
                let ret = typed_return(m, id);
                let consumed = ret.trim_start().starts_with("Result<Cap<") && returns_raw_handle(before_path, after);
                holds_cap |= typed_returns_cap(&ret) && !consumed;
                for s in typed_drops(&fns, m, id).iter().chain([&key]).flat_map(|k| closure(&fns, k)) {
                    if let Some(&o) = opn.get(s.as_str()) {
                        ops_out.insert(o);
                    } else {
                        out.insert(*nrs.get(&s).unwrap_or_else(|| panic!("libsys issues {s}, which syscall_nr.rs does not define")));
                    }
                }
                continue;
            }
            // `sys::pipe::NAME(..)`: the process's POSIX pipe.
            if module == Some("pipe") && called_at(&code, at + id.len()) {
                let reach = PIPE_REACH
                    .iter()
                    .find(|r| r.0 == id)
                    .unwrap_or_else(|| panic!("{path}: calls `sys::pipe::{id}(..)`, which PIPE_REACH does not describe"));
                for s in reach.1 {
                    if let Some(&o) = opn.get(*s) {
                        ops_out.insert(o);
                    } else {
                        out.insert(*nrs.get(*s).unwrap_or_else(|| panic!("PIPE_REACH names {s}, which syscall_nr.rs does not define")));
                    }
                }
                continue;
            }
            // `sys::Lock<T>` and `sys::Parked` (libsys lock.rs): types, but a
            // contended lock sleeps on its word, rests when the program is
            // asked to stop, and wakes who sleeps.
            if qualified && matches!(id, "Lock" | "Parked") {
                for s in ["futex::wait", "futex::wake", "sleep"].iter().flat_map(|f| closure(&fns, f)) {
                    out.insert(*nrs.get(&s).unwrap_or_else(|| panic!("libsys issues {s}, which syscall_nr.rs does not define")));
                }
                continue;
            }
            // `lock.with(sys::yield_now, ..)`: a libsys function handed over
            // by name is issued by whoever calls it, so it counts as a call.
            let next = next_non_ws(&code, at + id.len());
            let by_name = fns.contains_key(id) && !matches!(next, Some(b'!' | b':'));
            if !qualified || (!called_at(&code, at + id.len()) && !by_name) {
                continue; // not a call: a const, a type, a macro (`sys::cstr!`)
            }
            // `#[sys::main(panic_exit = 70)]`: an attribute macro, whose
            // effect is derived above (its entry ends in `sys::exit`).
            if (id == "main" || id == "test")
                && ["azos_libsys::", "sys::", "azos::"].iter().any(|q| before.strip_suffix(q).is_some_and(|r| r.ends_with("#[")))
            {
                continue;
            }
            assert!(fns.contains_key(id), "{path}: calls `sys::{id}(..)`, which libsys does not define");
            for s in closure(&fns, id) {
                if let Some(&o) = opn.get(&s) {
                    ops_out.insert(o);
                    continue;
                }
                out.insert(*nrs.get(&s).unwrap_or_else(|| {
                    panic!("libsys issues {s}, which syscall_nr.rs does not define")
                }));
            }
        }
        if holds_cap {
            for s in closure(&fns, "azos_cap_close") {
                out.insert(*nrs.get(&s).unwrap_or_else(|| panic!("libsys azos_cap_close issues {s}, which syscall_nr.rs does not define")));
            }
        }
        if !dev_transports.is_empty() {
            out.insert(*nrs.get("SYS_IPC_CALL").unwrap_or_else(|| panic!("SYS_IPC_CALL is not defined")));
        }
        let a7 = "in(\"a7\")";
        let sites: Vec<usize> = with_strings.match_indices(a7).map(|(i, _)| i).collect();
        assert_eq!(
            trap_sites(&with_strings, RV_TRAPS),
            sites.len(),
            "{path}: an `ecall` whose a7 is not set by `in(\"a7\")`; the scanner cannot see \
             what it issues",
        );
        for at in sites {
            let tok: String = with_strings[at + a7.len()..]
                .trim_start()
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            out.extend(resolve_a7(&with_strings, at, &tok, &nrs));
        }
    }
    if PIPE_CHILDREN.contains(&image) || pipe_stages().iter().any(|s| s == image) {
        for s in PIPE_STAGE_REACH {
            if let Some(&o) = opn.get(*s) {
                ops_out.insert(o);
            } else {
                out.insert(*nrs.get(*s).unwrap_or_else(|| panic!("PIPE_STAGE_REACH names {s}, which syscall_nr.rs does not define")));
            }
        }
    }
    (out, ops_out)
}

/// A native call site: the raw trap, or the branch to the number's vDSO
/// entry that replaced it (`azos_abi::vdso::syscall_entry`; the sysabi
/// probes carry the entry in a fixed register).
pub(super) const RV_TRAPS: &[&str] = &["\"ecall\"", "\"jalr {entry}\"", "\"jalr a5\"", "\"jalr a6\""];
pub(super) const ARM_TRAPS: &[&str] = &["\"svc #0\"", "\"blr {entry}\"", "\"blr x5\"", "\"blr x6\""];

pub(super) fn trap_sites(src: &str, traps: &[&str]) -> usize {
    traps.iter().map(|t| src.matches(t).count()).sum()
}

pub(super) fn named(table: &[(&str, &str, &str)], image: &str) -> BTreeSet<u16> {
    let nrs = numbers();
    table
        .iter()
        .filter(|r| r.0 == image)
        .map(|r| *nrs.get(r.1).unwrap_or_else(|| panic!("{} names no syscall", r.1)))
        .collect()
}

/// What `image`'s row must allow: its derived set, minus the calls it never
/// issues, the calls it issues to see the filter refuse, and the raw probes
/// its audit mode lets through to the dispatcher.
pub(super) fn expected(image: &str) -> BTreeSet<u16> {
    let never = named(NEVER_ISSUED, image);
    let probes = named(REFUSAL_PROBES, image);
    let audited: BTreeSet<u16> = AUDITED_PROBES
        .iter()
        .chain(AUDITED_LIVE_CALLS)
        .filter(|a| a.0 == image)
        .map(|a| a.1)
        .collect();
    derive(image)
        .into_iter()
        .filter(|n| !never.contains(n) && !probes.contains(n) && !audited.contains(n))
        .collect()
}

/// One copy line of a disk-image recipe: `(condition, $(VAR), NAME.ELF)`.
/// A plain `mcopy -i $@ $(VAR) ::NAME` is unconditional; the form
/// `$(call image_if,SYM,mcopy -i $@ $(VAR) ::NAME)` copies only when the
/// configuration enables `USERSPACE_<SYM>` (the condition is `SYM`).
/// `image_if_x86_64` asks the configuration of the x86_64 kernel instead.
pub(super) fn copy_line(l: &str) -> Option<(Option<&str>, &str, &str)> {
    let t = l.trim();
    let guarded = t.strip_prefix("$(call image_if,").or_else(|| t.strip_prefix("$(call image_if_x86_64,"));
    let (cond, copy) = match guarded {
        Some(rest) => {
            let (sym, copy) = rest.strip_suffix(')')?.split_once(',')?;
            (Some(sym), copy)
        }
        None => (None, t),
    };
    let (var, name) = copy.strip_prefix("mcopy -i $@ ")?.split_once(" ::")?;
    Some((cond, var, name))
}

/// `mcopy -i $@ $(X_ELF) ::NAME.ELF` in the Makefile's disk-image recipe.
pub(super) fn shipped_images() -> BTreeSet<String> {
    let set: BTreeSet<String> = MAKEFILE
        .lines()
        .filter_map(|l| {
            let (_, var, name) = copy_line(l)?;
            if !var.starts_with("$(") {
                return None;
            }
            // A file under a directory of the volume is data a service
            // reads, not an image the kernel starts: `make azos-guest`
            // copies the guest kernel to VM/KERNEL.ELF, which VMMD.ELF
            // loads into guest RAM. The same holds in the two lists below.
            (name.ends_with(".ELF") && !name.contains('/')).then(|| name.to_string())
        })
        .collect();
    assert!(set.len() >= 11, "found only {set:?} in the Makefile's image recipe");
    set
}
