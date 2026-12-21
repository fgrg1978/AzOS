// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
use syn::ext::IdentExt;
use syn::punctuated::Punctuated;
use syn::visit::Visit;
use syn::{Expr, ExprLit, Lit, Meta, Token};

type LintArgs = Punctuated<Meta, Token![,]>;

fn named(path: &syn::Path, name: &str) -> bool {
    path.get_ident().is_some_and(|id| id.unraw() == name)
}

#[derive(Default)]
struct Suppressions(Vec<(String, LintArgs)>);

impl Visit<'_> for Suppressions {
    fn visit_attribute(&mut self, attr: &syn::Attribute) {
        self.meta(&attr.meta);
    }
}

impl Suppressions {
    fn meta(&mut self, meta: &Meta) {
        let Meta::List(list) = meta else { return };
        if named(&list.path, "cfg_attr") {
            let attrs = list.parse_args_with(|input: syn::parse::ParseStream| {
                input.parse::<Expr>()?;
                input.parse::<Token![,]>()?;
                LintArgs::parse_terminated(input)
            }).expect("cfg_attr predicate and attributes");
            attrs.iter().for_each(|m| self.meta(m));
        } else if named(&list.path, "allow") || named(&list.path, "expect") {
            let args = list.parse_args_with(LintArgs::parse_terminated).expect("lint attribute arguments");
            self.0.push((list.tokens.to_string(), args));
        }
    }
}

fn reason_value(args: &LintArgs) -> Option<String> {
    args.iter().find_map(|m| match m {
        Meta::NameValue(nv) if named(&nv.path, "reason") => match &nv.value {
            Expr::Lit(ExprLit { lit: Lit::Str(s), .. }) => Some(s.value().split_whitespace().collect::<Vec<_>>().join(" ")),
            _ => None,
        },
        _ => None,
    })
}

fn dead_code_suppressions(src: &str) -> Vec<(String, LintArgs)> {
    let mut found = Suppressions::default();
    found.visit_file(&syn::parse_file(src).expect("Rust source"));
    found.0.retain(|(_, args)| args.iter().any(|m| {
        matches!(m, Meta::Path(p) if named(p, "dead_code") || named(p, "unused") || named(p, "warnings"))
    }));
    found.0
}

fn dead_code_allow_problems(src: &str) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    let mut problems = Vec::new();
    for (text, args) in dead_code_suppressions(src) {
        match reason_value(&args) {
            None => problems.push(format!("no reason: {text}")),
            Some(r) if r.is_empty() => problems.push(format!("empty reason: {text}")),
            Some(r) => {
                if r.contains("harness imports only part") {
                    problems.push(format!("boilerplate reason: {r}"));
                }
                if !seen.insert(r.clone()) {
                    problems.push(format!("reason pasted twice: {r}"));
                }
            }
        }
    }
    problems
}

#[test]
fn dead_code_allow_reasons() {
    let src = include_str!("lib.rs");
    let problems = dead_code_allow_problems(src);
    assert!(problems.is_empty(), "{problems:?}");
}

#[test]
fn reason_guard_examples() {
    let bare = "#[allow(dead_code)]\nmod a;\n";
    assert_eq!(dead_code_allow_problems(bare).len(), 1, "bare allow passed");
    let empty = "#[allow(dead_code, reason = \"  \")]\nmod a;\n";
    assert_eq!(dead_code_allow_problems(empty).len(), 1, "empty reason passed");
    let boiler = "#[allow(\n    dead_code,\n    reason = \"the harness uses a slice of it\"\n)]\nmod a;\n";
    assert_eq!(dead_code_allow_problems(boiler).len(), 0, "different wording is not boilerplate");
    let boiler = "#[allow(\n    dead_code,\n    reason = \"harness imports only part of it\"\n)]\nmod a;\n";
    assert_eq!(dead_code_allow_problems(boiler).len(), 1, "boilerplate passed");
    let dup = concat!(
        "#[allow(dead_code, reason = \"same words here\")]\nmod a;\n",
        "#[allow(\n    dead_code,\n    reason = \"same   words\n        here\",\n)]\nmod b;\n",
        "#[allow(dead_code, reason = \"same \\\n   words here\")]\nmod c;\n",
    );
    assert_eq!(dead_code_allow_problems(dup).len(), 2, "reformatted duplicates passed");
    let ok = "#[allow(dead_code, reason = \"one\")]\nmod a;\n#[allow(dead_code, reason = \"two\")]\nmod b;\n";
    assert!(dead_code_allow_problems(ok).is_empty());
}

#[test]
fn detects_spaced_and_inner_attributes() {
    assert_eq!(dead_code_allow_problems("#[allow (dead_code)]\nmod a;\n").len(), 1);
    assert_eq!(dead_code_allow_problems("#[ allow( dead_code )]\nmod a;\n").len(), 1);
    assert_eq!(dead_code_allow_problems("#! [allow(dead_code)]\n").len(), 1);
    assert_eq!(dead_code_allow_problems("#[allow(unused, dead_code)]\nmod a;\n").len(), 1);
    for group in ["unused", "warnings"] {
        assert_eq!(dead_code_allow_problems(&format!("#[allow({group})]\nmod a;")).len(), 1);
    }
    assert_eq!(dead_code_allow_problems("#[r#cfg_attr(test, r#allow(r#dead_code))]\nmod a;").len(), 1);
    assert!(dead_code_allow_problems("#[r#expect(r#dead_code, r#reason = \"used on target\")]\nmod a;").is_empty());
}

#[test]
fn ignores_comments_and_strings() {
    let src = concat!(
        "/* #[allow(dead_code)] */\n",
        "/* outer /* #[allow(dead_code)] */ #[allow(dead_code)] */\n",
        "// #[allow(dead_code)]\n",
        "const S: &str = \"#[allow(dead_code)]\";\n",
        "const R: &str = r#\"#[allow(dead_code)] \"quoted\" \"#;\n",
        "const C: char = '\"'; fn f<'a>(_: &'a str) {}\n",
    );
    assert!(dead_code_allow_problems(src).is_empty(), "{:?}", dead_code_allow_problems(src));
}

#[test]
fn decodes_rust_string_reasons() {
    let raw = "#[allow(dead_code, reason = r#\"needs \"quotes\" here\"#)]\nmod a;\n";
    assert!(dead_code_allow_problems(raw).is_empty(), "raw-string reason rejected");
    for escaped in ["\\t", "\\n", "\\u{20}", "\\x20", " \\t \\\n   "] {
        let src = format!("#[allow(dead_code, reason = \"{escaped}\")]\nmod a;\n");
        assert_eq!(dead_code_allow_problems(&src).len(), 1, "blank reason {escaped:?} passed");
    }
    let blank_raw = "#[allow(dead_code, reason = r\" \t \")]\nmod a;\n";
    assert_eq!(dead_code_allow_problems(blank_raw).len(), 1, "blank raw reason passed");
    let dup = concat!(
        "#[allow(dead_code, reason = \"same words\")]\nmod a;\n",
        "#[allow(dead_code, reason = r#\"same\twords\"#)]\nmod b;\n",
        "#[allow(dead_code, reason = \"same\\u{20}words\")]\nmod c;\n",
        "#[allow(dead_code, reason = \"same\\u{2_0}words\")]\nmod d;\n",
    );
    assert_eq!(dead_code_allow_problems(dup).len(), 3, "escaped or raw duplicates passed");
}

#[test]
fn reads_cfg_attr_suppressions() {
    let dup = concat!(
        "#[allow(dead_code, reason = \"same\")]\nmod a;\n",
        "#[cfg_attr(test, allow(dead_code, reason = \"same\"))]\nmod b;\n",
        "#[cfg_attr(all(), cfg_attr(test, expect(dead_code, reason = \"same\")))]\nmod c;\n",
    );
    assert_eq!(dead_code_allow_problems(dup).len(), 2, "conditional duplicates passed");
    let bare = "#[cfg_attr(feature = \"x\", allow(dead_code))]\nmod a;\n";
    assert_eq!(dead_code_allow_problems(bare).len(), 1, "conditional bare allow passed");
    assert_eq!(dead_code_allow_problems("#[cfg_attr(true, allow(dead_code))]\nmod a;").len(), 1);
    let other = "#[cfg_attr(test, derive(Clone))]\nstruct A;\n";
    assert!(dead_code_allow_problems(other).is_empty());
}

#[test]
fn ignores_attribute_text_inside_macros() {
    let src = concat!(
        "const S: &str = stringify!(#[allow(dead_code)]);\n",
        "macro_rules! m { () => { #[allow(dead_code)] fn f() {} }; }\n",
    );
    assert!(dead_code_allow_problems(src).is_empty(), "{:?}", dead_code_allow_problems(src));
}
