// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 human
// IronDivi - https://github.com/DiviDomains/IronDivi
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published
// by the Free Software Foundation, version 3.

//! A4: every task and thread irondivid starts goes through tasks.rs, which
//! names it and says whether its panic ends the node; main's is the only
//! `catch_unwind` in the node, so a main-thread panic always ends the run
//! with 101. The node crates still start their own tasks: their number may
//! only fall.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

/// The ways to start a task or a thread (split, so this file does not match)
const SPAWNS: [&str; 5] = [
    concat!("tokio::", "spawn("),
    concat!("spawn_", "blocking("),
    concat!("thread::", "spawn("),
    concat!("task::", "spawn("),
    concat!("thread::Builder", "::new()"),
];
const CATCH: &str = concat!("catch_", "unwind(");

/// The crates the node is built from, besides irondivid
const NODE_CRATES: [&str; 10] = [
    "divi-node",
    "divi-network",
    "divi-rpc",
    "divi-storage",
    "divi-primitives",
    "divi-wallet",
    "divi-crypto",
    "divi-masternode",
    "divi-webui",
    "divi-electrum",
];

/// Non-test task/thread spawn sites in the node crates; none may be added.
const CRATE_SPAWNS: [(&str, usize); 11] = [
    ("divi-electrum/src/lib.rs", 4),
    ("divi-electrum/src/session.rs", 1),
    ("divi-network/src/blocking.rs", 1),
    ("divi-network/src/torcontrol.rs", 1),
    ("divi-node/src/node.rs", 16),
    ("divi-node/src/staker.rs", 1),
    ("divi-node/src/zmq.rs", 5),
    ("divi-rpc/src/rest.rs", 1),
    ("divi-rpc/src/server.rs", 4),
    ("divi-wallet/src/wallet_db.rs", 1),
    ("divi-webui/src/lib.rs", 2),
];

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// Skip whitespace and comments starting at `i` (returns first non-whitespace/non-comment index).
fn skip_ws_and_comments(bytes: &[u8], mut i: usize) -> usize {
    let n = bytes.len();
    while i < n {
        if bytes[i].is_ascii_whitespace() {
            i += 1;
        } else if i + 1 < n && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            i += 2;
            while i < n && bytes[i] != b'\n' {
                i += 1;
            }
        } else if i + 1 < n && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            i += 2;
            let mut depth = 1usize;
            while i < n && depth > 0 {
                if i + 1 < n && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if i + 1 < n && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
        } else {
            break;
        }
    }
    i
}

/// If `bytes[i..]` starts a Rust raw string (`r#*"..."#*` or `br#*"..."#*` or `cr#*"..."#*`),
/// return the index immediately after its closing quotes and hashes.
fn match_raw_string(bytes: &[u8], i: usize) -> Option<usize> {
    let n = bytes.len();
    let mut k = i;
    if k < n && (bytes[k] == b'b' || bytes[k] == b'c') {
        k += 1;
    }
    if k >= n || bytes[k] != b'r' {
        return None;
    }
    k += 1;
    let mut hashes = 0usize;
    while k < n && bytes[k] == b'#' {
        hashes += 1;
        k += 1;
    }
    if k >= n || bytes[k] != b'"' {
        return None;
    }
    k += 1;
    while k < n {
        if bytes[k] == b'"' {
            let mut end = k + 1;
            let mut matched = 0usize;
            while matched < hashes && end < n && bytes[end] == b'#' {
                matched += 1;
                end += 1;
            }
            if matched == hashes {
                return Some(end);
            }
        }
        k += 1;
    }
    Some(n)
}

/// Skip a normal/byte string literal starting at `bytes[i] == b'"'` (or `b"..."` / `c"..."`).
fn skip_string(bytes: &[u8], mut i: usize) -> usize {
    let n = bytes.len();
    if i < n && (bytes[i] == b'b' || bytes[i] == b'c') {
        i += 1;
    }
    if i < n && bytes[i] == b'"' {
        i += 1;
    }
    while i < n {
        if bytes[i] == b'\\' {
            i = (i + 2).min(n);
        } else if bytes[i] == b'"' {
            return i + 1;
        } else {
            i += 1;
        }
    }
    n
}

/// Skip a character or byte literal (`'a'`, `'\''`, `'\x7f'`, `b'{'`), returning `None` if `'` starts a lifetime.
fn skip_char_literal(bytes: &[u8], i: usize) -> Option<usize> {
    let n = bytes.len();
    let mut q = i;
    if q < n && bytes[q] == b'b' {
        q += 1;
    }
    if q >= n || bytes[q] != b'\'' {
        return None;
    }
    let mut k = q + 1;
    if k >= n {
        return None;
    }
    if bytes[k] == b'\\' {
        k += 2;
        while k < n && bytes[k] != b'\'' && bytes[k] != b'\n' && (k - q) <= 10 {
            k += 1;
        }
        if k < n && bytes[k] == b'\'' {
            return Some(k + 1);
        }
        return None;
    }
    // Single UTF-8 scalar or ASCII byte followed by closing `'`
    let s = std::str::from_utf8(&bytes[k..]).ok()?;
    let ch = s.chars().next()?;
    let next = k + ch.len_utf8();
    if next < n && bytes[next] == b'\'' {
        Some(next + 1)
    } else {
        None
    }
}

/// Skip one balanced bracket/brace/paren group starting at `bytes[i]` (`[`, `{`, or `(`).
fn skip_balanced(bytes: &[u8], mut i: usize, open: u8, close: u8) -> usize {
    let n = bytes.len();
    let mut depth = 0usize;
    while i < n {
        if let Some(next) = match_raw_string(bytes, i) {
            i = next;
        } else if bytes[i] == b'"'
            || (i + 1 < n && (bytes[i] == b'b' || bytes[i] == b'c') && bytes[i + 1] == b'"')
        {
            i = skip_string(bytes, i);
        } else if let Some(next) = skip_char_literal(bytes, i) {
            i = next;
        } else if i + 1 < n && bytes[i] == b'/' && (bytes[i + 1] == b'/' || bytes[i + 1] == b'*') {
            i = skip_ws_and_comments(bytes, i);
        } else if bytes[i] == open {
            depth += 1;
            i += 1;
        } else if bytes[i] == close {
            depth -= 1;
            i += 1;
            if depth == 0 {
                return i;
            }
        } else {
            i += 1;
        }
    }
    n
}

fn is_ident_continue(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_ident_boundary_before(bytes: &[u8], i: usize) -> bool {
    i == 0 || !is_ident_continue(bytes[i - 1])
}

fn normalized_attr_inner(attr_slice: &str) -> String {
    attr_slice
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect()
}

/// Strip every `#[cfg(test)]` item (inline `mod tests { ... }`, external `mod tests;`,
/// test functions/statics/consts/impls) while keeping comments, strings, raw strings
/// (`r#"A="open"#`), and character literals (`'{'`) accurately parsed.
fn strip_cfg_test(src: &str) -> String {
    let bytes = src.as_bytes();
    let n = bytes.len();
    let mut out = String::with_capacity(src.len());
    let mut i = 0usize;

    while i < n {
        if let Some(next) = match_raw_string(bytes, i) {
            out.push_str(&src[i..next]);
            i = next;
        } else if bytes[i] == b'"'
            || (i + 1 < n && (bytes[i] == b'b' || bytes[i] == b'c') && bytes[i + 1] == b'"')
        {
            let next = skip_string(bytes, i);
            out.push_str(&src[i..next]);
            i = next;
        } else if let Some(next) = skip_char_literal(bytes, i) {
            out.push_str(&src[i..next]);
            i = next;
        } else if i + 1 < n && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            let start = i;
            i += 2;
            while i < n && bytes[i] != b'\n' {
                i += 1;
            }
            out.push_str(&src[start..i]);
        } else if i + 1 < n && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            let start = i;
            i = skip_ws_and_comments(bytes, i);
            out.push_str(&src[start..i]);
        } else if i + 1 < n && bytes[i] == b'#' && bytes[i + 1] == b'[' {
            let bracket_start = i + 1;
            let attr_end = skip_balanced(bytes, bracket_start, b'[', b']');
            let inner = normalized_attr_inner(&src[bracket_start + 1..attr_end.saturating_sub(1)]);
            if inner == "cfg(test)" {
                // Skip any chained outer attributes and then skip the item itself (`{...}` or `;`)
                i = skip_ws_and_comments(bytes, attr_end);
                while i + 1 < n && bytes[i] == b'#' && bytes[i + 1] == b'[' {
                    i = skip_balanced(bytes, i + 1, b'[', b']');
                    i = skip_ws_and_comments(bytes, i);
                }
                while i < n {
                    if let Some(next) = match_raw_string(bytes, i) {
                        i = next;
                    } else if bytes[i] == b'"'
                        || (i + 1 < n
                            && (bytes[i] == b'b' || bytes[i] == b'c')
                            && bytes[i + 1] == b'"')
                    {
                        i = skip_string(bytes, i);
                    } else if let Some(next) = skip_char_literal(bytes, i) {
                        i = next;
                    } else if i + 1 < n
                        && bytes[i] == b'/'
                        && (bytes[i + 1] == b'/' || bytes[i + 1] == b'*')
                    {
                        i = skip_ws_and_comments(bytes, i);
                    } else if bytes[i] == b'{' {
                        i = skip_balanced(bytes, i, b'{', b'}');
                        break;
                    } else if bytes[i] == b';' {
                        i += 1;
                        break;
                    } else {
                        i += 1;
                    }
                }
            } else {
                out.push_str(&src[i..attr_end]);
                i = attr_end;
            }
        } else {
            let ch_len = src[i..].chars().next().map_or(1, char::len_utf8);
            out.push_str(&src[i..i + ch_len]);
            i += ch_len;
        }
    }

    out
}

fn mod_dir_for_file(file: &Path) -> PathBuf {
    let name = file.file_name().and_then(|n| n.to_str()).unwrap_or("");
    let parent = file.parent().unwrap_or_else(|| Path::new("."));
    if matches!(name, "main.rs" | "lib.rs" | "mod.rs") {
        parent.to_path_buf()
    } else {
        parent.join(file.file_stem().unwrap())
    }
}

/// Extract non-test external `mod <ident>;` declarations from already-stripped source
/// and resolve them to child `.rs` paths.
fn child_modules(file: &Path, stripped_src: &str) -> Vec<PathBuf> {
    let bytes = stripped_src.as_bytes();
    let n = bytes.len();
    let base_dir = mod_dir_for_file(file);
    let mut mod_stack: Vec<String> = Vec::new();
    let mut brace_stack: Vec<bool> = Vec::new();
    let mut out = Vec::new();
    let mut i = 0usize;

    while i < n {
        if let Some(next) = match_raw_string(bytes, i) {
            i = next;
        } else if bytes[i] == b'"'
            || (i + 1 < n && (bytes[i] == b'b' || bytes[i] == b'c') && bytes[i + 1] == b'"')
        {
            i = skip_string(bytes, i);
        } else if let Some(next) = skip_char_literal(bytes, i) {
            i = next;
        } else if i + 1 < n && bytes[i] == b'/' && (bytes[i + 1] == b'/' || bytes[i + 1] == b'*') {
            i = skip_ws_and_comments(bytes, i);
        } else if bytes[i] == b'{' {
            brace_stack.push(false);
            i += 1;
        } else if bytes[i] == b'}' {
            if brace_stack.pop() == Some(true) {
                mod_stack.pop();
            }
            i += 1;
        } else if bytes[i..].starts_with(b"mod")
            && is_ident_boundary_before(bytes, i)
            && i + 3 < n
            && !is_ident_continue(bytes[i + 3])
        {
            let after_kw = skip_ws_and_comments(bytes, i + 3);
            let mut end_ident = after_kw;
            while end_ident < n && is_ident_continue(bytes[end_ident]) {
                end_ident += 1;
            }
            if end_ident > after_kw {
                let name = &stripped_src[after_kw..end_ident];
                let after_ident = skip_ws_and_comments(bytes, end_ident);
                if after_ident < n && bytes[after_ident] == b';' {
                    let mut dir = base_dir.clone();
                    for sub in &mod_stack {
                        dir = dir.join(sub);
                    }
                    let rs = dir.join(format!("{name}.rs"));
                    let mod_rs = dir.join(name).join("mod.rs");
                    if rs.is_file() {
                        out.push(rs);
                    } else if mod_rs.is_file() {
                        out.push(mod_rs);
                    }
                    i = after_ident + 1;
                    continue;
                } else if after_ident < n && bytes[after_ident] == b'{' {
                    mod_stack.push(name.to_string());
                    brace_stack.push(true);
                    i = after_ident + 1;
                    continue;
                }
            }
            i += 3;
        } else {
            i += 1;
        }
    }

    out
}

/// Collect `(path, stripped_non_test_source)` for every reachable production module from `entry`.
fn collect_production_modules(entry: &Path) -> Vec<(PathBuf, String)> {
    let mut seen = HashSet::new();
    let mut stack = vec![entry.to_path_buf()];
    let mut out = Vec::new();
    while let Some(path) = stack.pop() {
        let canon = std::fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
        if !seen.insert(canon) {
            continue;
        }
        let raw = std::fs::read_to_string(&path).unwrap();
        let stripped = strip_cfg_test(&raw);
        for child in child_modules(&path, &stripped) {
            stack.push(child);
        }
        out.push((path, stripped));
    }
    out
}

fn spawns(text: &str) -> usize {
    // `tasks::spawn_blocking(` is the named form tasks.rs gives
    let named = text.matches(concat!("tasks::spawn_", "blocking(")).count();
    SPAWNS
        .iter()
        .map(|s| text.matches(s).count())
        .sum::<usize>()
        - named
}

#[test]
fn irondivid_starts_tasks_only_through_tasks_rs() {
    let entry = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/main.rs");
    let mut found = Vec::new();
    for (file, text) in collect_production_modules(&entry) {
        if file.ends_with("tasks.rs") {
            continue;
        }
        if spawns(&text) > 0 {
            found.push(file.display().to_string());
        }
    }
    assert!(found.is_empty(), "start it with tasks.rs: {found:?}");
}

#[test]
fn main_has_the_only_catch_unwind() {
    let mut files =
        collect_production_modules(&Path::new(env!("CARGO_MANIFEST_DIR")).join("src/main.rs"));
    for name in NODE_CRATES {
        files.extend(collect_production_modules(
            &root().join("crates").join(name).join("src/lib.rs"),
        ));
    }
    let mut found = Vec::new();
    for (file, text) in files {
        let n = text.matches(CATCH).count();
        if n > 0 {
            found.push((file.display().to_string(), n));
        }
    }
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(
        found[0].0.ends_with("src/main.rs") && found[0].1 == 1,
        "{found:?}"
    );
}

#[test]
fn the_node_crates_start_no_new_tasks() {
    let crates = root().join("crates");
    let mut grown = Vec::new();
    for name in NODE_CRATES {
        let entry = crates.join(name).join("src/lib.rs");
        for (file, text) in collect_production_modules(&entry) {
            let rel = file.strip_prefix(&crates).unwrap().display().to_string();
            let n = spawns(&text);
            let allowed = CRATE_SPAWNS
                .iter()
                .find(|(f, _)| *f == rel)
                .map_or(0, |(_, n)| *n);
            if n > allowed {
                grown.push(format!("{rel}: {n} (at most {allowed})"));
            }
        }
    }
    assert!(
        grown.is_empty(),
        "start it through a named, supervised task: {grown:?}"
    );
}

#[test]
fn strip_cfg_test_handles_raw_strings_nested_blocks_and_external_test_mods() {
    let sample = r##"
pub fn prod_one() {
    let _ = tokio::spawn(async {});
    let _s = r#"A="open"#;
    let _c = '{';
}

#[cfg(test)]
mod tests;

#[cfg(test)]
#[allow(dead_code)]
mod inline_tests {
    fn helper() {
        let _ = std::panic::catch_unwind(|| {});
        let _ = tokio::task::spawn_blocking(|| {});
        let _s = r#"#[cfg(not(test))] "#;
    }
}

pub fn prod_two() {
    let _ = std::thread::spawn(|| {});
}

#[cfg(test)]
fn stray_test_fn() {
    let _ = std::panic::catch_unwind(|| {});
}
"##;
    let stripped = strip_cfg_test(sample);
    assert_eq!(spawns(&stripped), 2);
    assert_eq!(stripped.matches(CATCH).count(), 0);
    assert!(!stripped.contains("mod tests;"));
    assert!(stripped.contains("pub fn prod_two()"));
}
