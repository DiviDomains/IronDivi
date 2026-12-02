// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 human
// IronDivi - https://github.com/DiviDomains/IronDivi
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published
// by the Free Software Foundation, version 3.

//! Every task in `irondivid` is started through `tasks.rs`, which logs its
//! death, and `main` holds the only `catch_unwind`, which leaves the process
//! with 101. The node crates still start their own tasks: their number may
//! only fall.

use std::collections::{HashMap, HashSet};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::str::FromStr;
use std::sync::{Mutex, OnceLock};

use proc_macro2::{Delimiter, Span, TokenStream, TokenTree};
use sha2::{Digest, Sha256};
use syn::ext::IdentExt;
use syn::parse::{Parse, ParseStream, Parser};
use syn::punctuated::Punctuated;
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{
    Arm, Attribute, BareFnArg, BinOp, Expr, ExprCall, ExprLit, ExprMethodCall, Field, FieldValue,
    FnArg, ForeignItem, GenericParam, Ident, ImplItem, Item, ItemFn, ItemMod, Lit, LitStr, Macro,
    Meta, Pat, PatIdent, Stmt, Token, TraitItem, Variant,
};

/// The ways to start a task or a thread (split, so this file does not match)
const SPAWNS: [&str; 5] = [
    concat!("tokio::", "spawn("),
    concat!("spawn_", "blocking("),
    concat!("thread::", "spawn("),
    concat!("task::", "spawn("),
    concat!("thread::Builder", "::new()"),
];
const CATCH: &str = concat!("catch_", "unwind(");

const NODE_CRATES: [&str; 10] = [
    "divi-primitives",
    "divi-crypto",
    "divi-script",
    "divi-consensus",
    "divi-storage",
    "divi-masternode",
    "divi-network",
    "divi-wallet",
    "divi-rpc",
    "divi-node",
];

const EXTRA_NODE_CRATES: [&str; 2] = ["divi-webui", "divi-electrum"];

/// Non-test task/thread spawn sites in the node crates (37 total across 11 files); none may be added.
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

fn all_node_crates() -> impl Iterator<Item = &'static str> {
    NODE_CRATES.into_iter().chain(EXTRA_NODE_CRATES)
}

fn audited_lib_crates() -> impl Iterator<Item = &'static str> {
    all_node_crates().chain(std::iter::once("divi-settings"))
}

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// Fail closed on leading UTF-8 BOM or non-`#![` shebang lines (`syn::parse_file` strips both,
/// which would otherwise shift `Span::byte_range()` offsets relative to `raw`).
fn assert_no_bom_or_shebang(src: &str) {
    assert!(
        !src.starts_with('\u{feff}'),
        "UTF-8 BOM prefix is forbidden in Rust sources"
    );
    assert!(
        !(src.starts_with("#!") && !src.starts_with("#![")),
        "shebang line is forbidden in Rust sources"
    );
}

/// True when `attr` is an outer `#[cfg(test)]` attribute (including `r#test` or trailing `,`).
fn is_cfg_test_attr(attr: &Attribute) -> bool {
    if !matches!(attr.style, syn::AttrStyle::Outer) || !attr.path().is_ident("cfg") {
        return false;
    }
    let Ok(nested) = attr.parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated) else {
        return false;
    };
    nested.len() == 1
        && matches!(
            &nested[0],
            Meta::Path(p)
                if p.leading_colon.is_none()
                    && p.segments.len() == 1
                    && p.segments[0].arguments.is_empty()
                    && p.segments[0].ident.unraw() == "test"
        )
}

fn has_cfg_test(attrs: &[Attribute]) -> bool {
    attrs.iter().any(is_cfg_test_attr)
}

fn item_attrs(item: &Item) -> &[Attribute] {
    match item {
        Item::Const(i) => &i.attrs,
        Item::Enum(i) => &i.attrs,
        Item::ExternCrate(i) => &i.attrs,
        Item::Fn(i) => &i.attrs,
        Item::ForeignMod(i) => &i.attrs,
        Item::Impl(i) => &i.attrs,
        Item::Macro(i) => &i.attrs,
        Item::Mod(i) => &i.attrs,
        Item::Static(i) => &i.attrs,
        Item::Struct(i) => &i.attrs,
        Item::Trait(i) => &i.attrs,
        Item::TraitAlias(i) => &i.attrs,
        Item::Type(i) => &i.attrs,
        Item::Union(i) => &i.attrs,
        Item::Use(i) => &i.attrs,
        _ => &[],
    }
}

fn impl_item_attrs(item: &ImplItem) -> &[Attribute] {
    match item {
        ImplItem::Const(i) => &i.attrs,
        ImplItem::Fn(i) => &i.attrs,
        ImplItem::Type(i) => &i.attrs,
        ImplItem::Macro(i) => &i.attrs,
        _ => &[],
    }
}

fn trait_item_attrs(item: &TraitItem) -> &[Attribute] {
    match item {
        TraitItem::Const(i) => &i.attrs,
        TraitItem::Fn(i) => &i.attrs,
        TraitItem::Type(i) => &i.attrs,
        TraitItem::Macro(i) => &i.attrs,
        _ => &[],
    }
}

fn foreign_item_attrs(item: &ForeignItem) -> &[Attribute] {
    match item {
        ForeignItem::Fn(i) => &i.attrs,
        ForeignItem::Static(i) => &i.attrs,
        ForeignItem::Type(i) => &i.attrs,
        ForeignItem::Macro(i) => &i.attrs,
        _ => &[],
    }
}

fn generic_param_attrs(param: &GenericParam) -> &[Attribute] {
    match param {
        GenericParam::Lifetime(p) => &p.attrs,
        GenericParam::Type(p) => &p.attrs,
        GenericParam::Const(p) => &p.attrs,
    }
}

fn fn_arg_attrs(arg: &FnArg) -> &[Attribute] {
    match arg {
        FnArg::Receiver(r) => &r.attrs,
        FnArg::Typed(t) => &t.attrs,
    }
}

fn pat_attrs(pat: &Pat) -> &[Attribute] {
    match pat {
        Pat::Const(p) => &p.attrs,
        Pat::Ident(p) => &p.attrs,
        Pat::Lit(p) => &p.attrs,
        Pat::Macro(p) => &p.attrs,
        Pat::Or(p) => &p.attrs,
        Pat::Paren(p) => &p.attrs,
        Pat::Path(p) => &p.attrs,
        Pat::Range(p) => &p.attrs,
        Pat::Reference(p) => &p.attrs,
        Pat::Rest(p) => &p.attrs,
        Pat::Slice(p) => &p.attrs,
        Pat::Struct(p) => &p.attrs,
        Pat::Tuple(p) => &p.attrs,
        Pat::TupleStruct(p) => &p.attrs,
        Pat::Type(p) => &p.attrs,
        Pat::Wild(p) => &p.attrs,
        _ => &[],
    }
}

fn expr_attrs(expr: &Expr) -> &[Attribute] {
    match expr {
        Expr::Array(e) => &e.attrs,
        Expr::Assign(e) => &e.attrs,
        Expr::Async(e) => &e.attrs,
        Expr::Await(e) => &e.attrs,
        Expr::Binary(e) => &e.attrs,
        Expr::Block(e) => &e.attrs,
        Expr::Break(e) => &e.attrs,
        Expr::Call(e) => &e.attrs,
        Expr::Cast(e) => &e.attrs,
        Expr::Closure(e) => &e.attrs,
        Expr::Const(e) => &e.attrs,
        Expr::Continue(e) => &e.attrs,
        Expr::Field(e) => &e.attrs,
        Expr::ForLoop(e) => &e.attrs,
        Expr::Group(e) => &e.attrs,
        Expr::If(e) => &e.attrs,
        Expr::Index(e) => &e.attrs,
        Expr::Infer(e) => &e.attrs,
        Expr::Let(e) => &e.attrs,
        Expr::Lit(e) => &e.attrs,
        Expr::Loop(e) => &e.attrs,
        Expr::Macro(e) => &e.attrs,
        Expr::Match(e) => &e.attrs,
        Expr::MethodCall(e) => &e.attrs,
        Expr::Paren(e) => &e.attrs,
        Expr::Path(e) => &e.attrs,
        Expr::Range(e) => &e.attrs,
        Expr::RawAddr(e) => &e.attrs,
        Expr::Reference(e) => &e.attrs,
        Expr::Repeat(e) => &e.attrs,
        Expr::Return(e) => &e.attrs,
        Expr::Struct(e) => &e.attrs,
        Expr::Try(e) => &e.attrs,
        Expr::TryBlock(e) => &e.attrs,
        Expr::Tuple(e) => &e.attrs,
        Expr::Unary(e) => &e.attrs,
        Expr::Unsafe(e) => &e.attrs,
        Expr::While(e) => &e.attrs,
        Expr::Yield(e) => &e.attrs,
        _ => &[],
    }
}

/// Mirror `syn::stmt::parsing::stmt_expr`, which places outer statement attributes onto the
/// leftmost target of `Assign`, `Binary`, or `Cast` expressions.
fn stmt_expr_attrs(mut expr: &Expr) -> &[Attribute] {
    loop {
        expr = match expr {
            Expr::Assign(e) => &e.left,
            Expr::Binary(e) => &e.left,
            Expr::Cast(e) => &e.expr,
            _ => return expr_attrs(expr),
        };
    }
}

fn stmt_has_cfg_test(stmt: &Stmt) -> bool {
    match stmt {
        Stmt::Local(l) => has_cfg_test(&l.attrs),
        Stmt::Item(i) => has_cfg_test(item_attrs(i)),
        Stmt::Macro(m) => has_cfg_test(&m.attrs),
        Stmt::Expr(e, _) => has_cfg_test(stmt_expr_attrs(e)),
    }
}

/// AST syntactic category of a `#[cfg(test)]` node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CfgTarget {
    Item,
    ImplItem,
    TraitItem,
    ForeignItem,
    Stmt,
    Arm,
    NamedField,
    UnnamedField,
    Variant,
    FnArg,
    BareFnArg,
    GenericParam,
    FieldValue,
    FieldPat,
    ClosureParam,
    Expr,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct StrippedSpan {
    attr_start: usize,
    target_start: usize,
    end: usize,
    kind: CfgTarget,
}

/// True if `ts` contains an outer `#[cfg(test)]` attribute anywhere outside macro invocations.
fn ts_contains_cfg_test(ts: TokenStream) -> bool {
    let tts: Vec<TokenTree> = ts.into_iter().collect();
    let mut i = 0usize;
    while i < tts.len() {
        if i + 1 < tts.len() {
            if let (TokenTree::Punct(p), TokenTree::Group(g)) = (&tts[i], &tts[i + 1]) {
                if p.as_char() == '#' && g.delimiter() == Delimiter::Bracket {
                    let single: TokenStream =
                        [tts[i].clone(), tts[i + 1].clone()].into_iter().collect();
                    if let Ok(attrs) = Parser::parse2(Attribute::parse_outer, single) {
                        if has_cfg_test(&attrs) {
                            return true;
                        }
                    }
                    i += 2;
                    continue;
                }
            }
        }
        if let TokenTree::Group(g) = &tts[i] {
            let preceded_by_bang =
                i > 0 && matches!(&tts[i - 1], TokenTree::Punct(p) if p.as_char() == '!');
            if !preceded_by_bang && ts_contains_cfg_test(g.stream()) {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn ts_contains_ident(ts: TokenStream, target: &str) -> bool {
    for tt in ts {
        match tt {
            TokenTree::Ident(id) if id.unraw() == target => return true,
            TokenTree::Group(g) if ts_contains_ident(g.stream(), target) => return true,
            _ => {}
        }
    }
    false
}

struct CfgTestCollector<'s> {
    src: &'s str,
    spans: Vec<StrippedSpan>,
}

impl<'s> CfgTestCollector<'s> {
    fn record(
        &mut self,
        attrs: &[Attribute],
        node_span: Span,
        end_override: Option<usize>,
        kind: CfgTarget,
    ) {
        let nr = node_span.byte_range();
        let attr_start = attrs
            .first()
            .map_or(nr.start, |a| a.span().byte_range().start.min(nr.start));
        let end = end_override.unwrap_or(nr.end);
        let last_attr_end = attrs
            .last()
            .map_or(attr_start, |a| a.span().byte_range().end);
        let ws = self.src[last_attr_end..end]
            .find(|c: char| !c.is_whitespace())
            .unwrap_or(0);
        let target_start = last_attr_end + ws;
        self.spans.push(StrippedSpan {
            attr_start,
            target_start,
            end,
            kind,
        });
    }

    fn collect_punctuated<'ast, T, FAttrs, FVisit>(
        &mut self,
        punct: &'ast Punctuated<T, Token![,]>,
        kind: CfgTarget,
        attrs_of: FAttrs,
        mut visit_elem: FVisit,
    ) where
        T: Spanned,
        FAttrs: Fn(&'ast T) -> &'ast [Attribute],
        FVisit: FnMut(&mut Self, &'ast T),
    {
        for pair in punct.pairs() {
            let elem = pair.value();
            let attrs = attrs_of(elem);
            if has_cfg_test(attrs) {
                let comma_end = pair.punct().map(|c| c.span().byte_range().end);
                self.record(attrs, elem.span(), comma_end, kind);
            } else {
                visit_elem(self, elem);
            }
        }
    }

    fn visit_stmts(&mut self, stmts: &[Stmt]) {
        for stmt in stmts {
            match stmt {
                Stmt::Local(local) => {
                    if has_cfg_test(&local.attrs) {
                        self.record(&local.attrs, local.span(), None, CfgTarget::Stmt);
                    } else {
                        visit::visit_local(self, local);
                    }
                }
                Stmt::Item(item) => self.visit_item(item),
                Stmt::Macro(mac_stmt) => {
                    if has_cfg_test(&mac_stmt.attrs) {
                        self.record(&mac_stmt.attrs, mac_stmt.span(), None, CfgTarget::Stmt);
                    } else {
                        // Never strip inside unexpanded macro invocations or `macro_rules!` bodies.
                        visit::visit_stmt_macro(self, mac_stmt);
                    }
                }
                Stmt::Expr(expr, semi) => {
                    let attrs = stmt_expr_attrs(expr);
                    if has_cfg_test(attrs) {
                        let semi_end = semi.as_ref().map(|s| s.span().byte_range().end);
                        self.record(attrs, expr.span(), semi_end, CfgTarget::Stmt);
                    } else {
                        self.visit_expr(expr);
                    }
                }
            }
        }
    }
}

impl<'ast> Visit<'ast> for CfgTestCollector<'_> {
    fn visit_item(&mut self, item: &'ast Item) {
        let attrs = item_attrs(item);
        if has_cfg_test(attrs) {
            self.record(attrs, item.span(), None, CfgTarget::Item);
            return;
        }
        if matches!(item, Item::Macro(_)) {
            // `macro_rules!` transcribers and unexpanded item macros are never stripped internally:
            // metavariables (`$f:tt`, `$($pre:tt)*`) can alter statement boundaries upon expansion,
            // and macro matchers can discard literal `#[cfg(test)]` tokens (`V4-B1`).
            return;
        }
        assert!(
            !matches!(item, Item::Verbatim(ts) if ts_contains_cfg_test(ts.clone())),
            "unsupported verbatim item containing #[cfg(test)]"
        );
        visit::visit_item(self, item);
    }

    fn visit_impl_item(&mut self, item: &'ast ImplItem) {
        let attrs = impl_item_attrs(item);
        if has_cfg_test(attrs) {
            self.record(attrs, item.span(), None, CfgTarget::ImplItem);
            return;
        }
        assert!(
            !matches!(item, ImplItem::Verbatim(ts) if ts_contains_cfg_test(ts.clone())),
            "unsupported verbatim impl item containing #[cfg(test)]"
        );
        visit::visit_impl_item(self, item);
    }

    fn visit_trait_item(&mut self, item: &'ast TraitItem) {
        let attrs = trait_item_attrs(item);
        if has_cfg_test(attrs) {
            self.record(attrs, item.span(), None, CfgTarget::TraitItem);
            return;
        }
        assert!(
            !matches!(item, TraitItem::Verbatim(ts) if ts_contains_cfg_test(ts.clone())),
            "unsupported verbatim trait item containing #[cfg(test)]"
        );
        visit::visit_trait_item(self, item);
    }

    fn visit_foreign_item(&mut self, item: &'ast ForeignItem) {
        let attrs = foreign_item_attrs(item);
        if has_cfg_test(attrs) {
            self.record(attrs, item.span(), None, CfgTarget::ForeignItem);
            return;
        }
        assert!(
            !matches!(item, ForeignItem::Verbatim(ts) if ts_contains_cfg_test(ts.clone())),
            "unsupported verbatim foreign item containing #[cfg(test)]"
        );
        visit::visit_foreign_item(self, item);
    }

    fn visit_block(&mut self, block: &'ast syn::Block) {
        self.visit_stmts(&block.stmts);
    }

    fn visit_item_enum(&mut self, node: &'ast syn::ItemEnum) {
        self.visit_generics(&node.generics);
        self.collect_punctuated(
            &node.variants,
            CfgTarget::Variant,
            |v| &v.attrs,
            |this, v| {
                visit::visit_variant(this, v);
            },
        );
    }

    fn visit_fields_named(&mut self, node: &'ast syn::FieldsNamed) {
        self.collect_punctuated(
            &node.named,
            CfgTarget::NamedField,
            |f| &f.attrs,
            |this, f| {
                visit::visit_field(this, f);
            },
        );
    }

    fn visit_fields_unnamed(&mut self, node: &'ast syn::FieldsUnnamed) {
        self.collect_punctuated(
            &node.unnamed,
            CfgTarget::UnnamedField,
            |f| &f.attrs,
            |this, f| {
                visit::visit_field(this, f);
            },
        );
    }

    fn visit_generics(&mut self, node: &'ast syn::Generics) {
        self.collect_punctuated(
            &node.params,
            CfgTarget::GenericParam,
            generic_param_attrs,
            |this, p| {
                visit::visit_generic_param(this, p);
            },
        );
        if let Some(wc) = &node.where_clause {
            self.visit_where_clause(wc);
        }
    }

    fn visit_signature(&mut self, node: &'ast syn::Signature) {
        self.visit_generics(&node.generics);
        self.collect_punctuated(&node.inputs, CfgTarget::FnArg, fn_arg_attrs, |this, a| {
            visit::visit_fn_arg(this, a);
        });
        assert!(
            !node
                .variadic
                .as_ref()
                .is_some_and(|v| has_cfg_test(&v.attrs)),
            "unsupported #[cfg(test)] on variadic `...` parameter"
        );
        self.visit_return_type(&node.output);
    }

    fn visit_type_bare_fn(&mut self, node: &'ast syn::TypeBareFn) {
        if let Some(lt) = &node.lifetimes {
            self.visit_bound_lifetimes(lt);
        }
        self.collect_punctuated(
            &node.inputs,
            CfgTarget::BareFnArg,
            |a| &a.attrs,
            |this, a| {
                visit::visit_bare_fn_arg(this, a);
            },
        );
        assert!(
            !node
                .variadic
                .as_ref()
                .is_some_and(|v| has_cfg_test(&v.attrs)),
            "unsupported #[cfg(test)] on bare fn variadic `...` parameter"
        );
        self.visit_return_type(&node.output);
    }

    fn visit_expr_match(&mut self, node: &'ast syn::ExprMatch) {
        self.visit_expr(&node.expr);
        for arm in &node.arms {
            if has_cfg_test(&arm.attrs) {
                self.record(&arm.attrs, arm.span(), None, CfgTarget::Arm);
            } else {
                visit::visit_arm(self, arm);
            }
        }
    }

    fn visit_expr_struct(&mut self, node: &'ast syn::ExprStruct) {
        if let Some(qself) = &node.qself {
            self.visit_qself(qself);
        }
        self.visit_path(&node.path);
        self.collect_punctuated(
            &node.fields,
            CfgTarget::FieldValue,
            |f| &f.attrs,
            |this, f| {
                visit::visit_field_value(this, f);
            },
        );
        if let Some(rest) = &node.rest {
            self.visit_expr(rest);
        }
    }

    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
        self.visit_expr(&node.func);
        self.collect_punctuated(&node.args, CfgTarget::Expr, expr_attrs, |this, e| {
            this.visit_expr(e);
        });
    }

    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        self.visit_expr(&node.receiver);
        if let Some(t) = &node.turbofish {
            self.visit_angle_bracketed_generic_arguments(t);
        }
        self.collect_punctuated(&node.args, CfgTarget::Expr, expr_attrs, |this, e| {
            this.visit_expr(e);
        });
    }

    fn visit_expr_tuple(&mut self, node: &'ast syn::ExprTuple) {
        self.collect_punctuated(&node.elems, CfgTarget::Expr, expr_attrs, |this, e| {
            this.visit_expr(e);
        });
    }

    fn visit_expr_array(&mut self, node: &'ast syn::ExprArray) {
        self.collect_punctuated(&node.elems, CfgTarget::Expr, expr_attrs, |this, e| {
            this.visit_expr(e);
        });
    }

    fn visit_expr_closure(&mut self, node: &'ast syn::ExprClosure) {
        if let Some(lt) = &node.lifetimes {
            self.visit_bound_lifetimes(lt);
        }
        self.collect_punctuated(
            &node.inputs,
            CfgTarget::ClosureParam,
            pat_attrs,
            |this, p| {
                this.visit_pat(p);
            },
        );
        self.visit_return_type(&node.output);
        self.visit_expr(&node.body);
    }

    fn visit_pat_struct(&mut self, node: &'ast syn::PatStruct) {
        if let Some(qself) = &node.qself {
            self.visit_qself(qself);
        }
        self.visit_path(&node.path);
        self.collect_punctuated(
            &node.fields,
            CfgTarget::FieldPat,
            |f| &f.attrs,
            |this, f| {
                visit::visit_field_pat(this, f);
            },
        );
    }

    fn visit_expr(&mut self, expr: &'ast Expr) {
        assert!(
            !has_cfg_test(expr_attrs(expr)),
            "unsupported inner-expression #[cfg(test)] outside statement or comma-separated list"
        );
        assert!(
            !matches!(expr, Expr::Verbatim(ts) if ts_contains_cfg_test(ts.clone())),
            "unsupported verbatim expression containing #[cfg(test)]"
        );
        visit::visit_expr(self, expr);
    }
}

/// Record every `#[cfg(test)]` AST byte span (`attr_start..end`) in `src`.
fn strip_cfg_test_spans(src: &str) -> Vec<StrippedSpan> {
    assert_no_bom_or_shebang(src);
    let file = syn::parse_file(src)
        .unwrap_or_else(|e| panic!("failed to parse Rust source in strip_cfg_test_spans: {e}"));
    assert!(
        !has_cfg_test(&file.attrs),
        "unexpected crate/module-level inner #![cfg(test)] attribute"
    );
    let mut collector = CfgTestCollector {
        src,
        spans: Vec::new(),
    };
    collector.visit_file(&file);
    collector.spans.sort_by_key(|s| (s.attr_start, s.end));
    for pair in collector.spans.windows(2) {
        assert!(
            pair[1].attr_start >= pair[0].end,
            "overlapping #[cfg(test)] spans: {:?} vs {:?}",
            pair[0],
            pair[1]
        );
    }
    collector.spans
}

fn reparse_stripped_rust(path: &Path, out: &str) {
    syn::parse_file(out).unwrap_or_else(|e| {
        panic!(
            "stripped source in {} is not valid Rust: {e}\n{out}",
            path.display()
        )
    });
}

/// Strip every `#[cfg(test)]` AST construct by exact byte range while verifying every span in
/// isolation (`assert_tight_span`) and re-parsing the stripped output as valid Rust.
fn strip_cfg_test(src: &str) -> String {
    strip_cfg_test_in_file(Path::new("<memory>"), src)
}

fn strip_cfg_test_in_file(path: &Path, src: &str) -> String {
    let spans = strip_cfg_test_spans(src);
    let mut out = String::with_capacity(src.len());
    let mut last = 0usize;
    for span in &spans {
        assert_tight_span(path, src, *span);
        out.push_str(&src[last..span.attr_start]);
        last = span.end;
    }
    out.push_str(&src[last..]);
    reparse_stripped_rust(path, &out);
    out
}

fn assert_balanced_delimiters(path: &Path, src: &str) {
    TokenStream::from_str(src).unwrap_or_else(|e| {
        panic!(
            "unbalanced delimiters or invalid token in {}: {e}",
            path.display()
        )
    });
}

fn parse_with_optional_comma<F, T>(parser: F, s: &str) -> syn::Result<T>
where
    F: FnOnce(ParseStream) -> syn::Result<T>,
{
    Parser::parse_str(
        |input: ParseStream| {
            let val = parser(input)?;
            let _: Option<Token![,]> = input.parse()?;
            if !input.is_empty() {
                return Err(input.error("trailing tokens after single construct"));
            }
            Ok(val)
        },
        s,
    )
}

/// Assert that `span` starts with `#` (an outer attribute or sugared doc comment), is lexically
/// balanced, and parses in isolation as a single `#[cfg(test)]`-attributed AST construct of
/// `span.kind` with zero trailing tokens (`V4-B2`).
fn assert_tight_span(path: &Path, raw: &str, span: StrippedSpan) {
    let slice = &raw[span.attr_start..span.end];
    let line = raw[..span.attr_start].matches('\n').count() + 1;
    let ts = TokenStream::from_str(slice).unwrap_or_else(|e| {
        panic!(
            "unbalanced delimiters or invalid token in {}:{}: {e}",
            path.display(),
            line
        )
    });
    assert!(
        matches!(ts.into_iter().next(), Some(TokenTree::Punct(p)) if p.as_char() == '#'),
        "span {:?} at {}:{} does not start with an outer `#` attribute token: {:?}",
        span.kind,
        path.display(),
        line,
        slice
    );
    assert!(
        span.target_start > span.attr_start && span.end > span.target_start,
        "empty #[cfg(test)] target at {}:{}",
        path.display(),
        line
    );

    let ok =
        match span.kind {
            CfgTarget::Item => {
                syn::parse_str::<Item>(slice).is_ok_and(|i| has_cfg_test(item_attrs(&i)))
            }
            CfgTarget::ImplItem => {
                syn::parse_str::<ImplItem>(slice).is_ok_and(|i| has_cfg_test(impl_item_attrs(&i)))
            }
            CfgTarget::TraitItem => {
                syn::parse_str::<TraitItem>(slice).is_ok_and(|i| has_cfg_test(trait_item_attrs(&i)))
            }
            CfgTarget::ForeignItem => syn::parse_str::<ForeignItem>(slice)
                .is_ok_and(|i| has_cfg_test(foreign_item_attrs(&i))),
            CfgTarget::Stmt => Parser::parse_str(syn::Block::parse_within, slice)
                .is_ok_and(|stmts| stmts.len() == 1 && stmt_has_cfg_test(&stmts[0])),
            CfgTarget::Arm => syn::parse_str::<Arm>(slice).is_ok_and(|a| has_cfg_test(&a.attrs)),
            CfgTarget::NamedField => parse_with_optional_comma(Field::parse_named, slice)
                .is_ok_and(|f| has_cfg_test(&f.attrs)),
            CfgTarget::UnnamedField => parse_with_optional_comma(Field::parse_unnamed, slice)
                .is_ok_and(|f| has_cfg_test(&f.attrs)),
            CfgTarget::Variant => parse_with_optional_comma(Variant::parse, slice)
                .is_ok_and(|v| has_cfg_test(&v.attrs)),
            CfgTarget::FnArg => parse_with_optional_comma(FnArg::parse, slice)
                .is_ok_and(|a| has_cfg_test(fn_arg_attrs(&a))),
            CfgTarget::BareFnArg => parse_with_optional_comma(BareFnArg::parse, slice)
                .is_ok_and(|a| has_cfg_test(&a.attrs)),
            CfgTarget::GenericParam => parse_with_optional_comma(GenericParam::parse, slice)
                .is_ok_and(|p| has_cfg_test(generic_param_attrs(&p))),
            CfgTarget::FieldValue => parse_with_optional_comma(FieldValue::parse, slice)
                .is_ok_and(|f| has_cfg_test(&f.attrs)),
            CfgTarget::FieldPat => {
                Parser::parse_str(Pat::parse_single, &format!("S {{ {slice} }}")).is_ok_and(|pat| {
                    matches!(
                        pat,
                        Pat::Struct(ps)
                            if ps.fields.len() == 1
                                && ps.rest.is_none()
                                && has_cfg_test(&ps.fields[0].attrs)
                    )
                })
            }
            CfgTarget::ClosureParam => syn::parse_str::<syn::ExprClosure>(&format!("|{slice}| ()"))
                .is_ok_and(|c| c.inputs.len() == 1 && has_cfg_test(pat_attrs(&c.inputs[0]))),
            CfgTarget::Expr => parse_with_optional_comma(Expr::parse, slice)
                .is_ok_and(|e| has_cfg_test(expr_attrs(&e))),
        };
    assert!(
        ok,
        "span {:?} at {}:{} is not a single tight #[cfg(test)] AST construct: {:?}",
        span.kind,
        path.display(),
        line,
        slice
    );
}

fn ts_contains_punct(ts: TokenStream, target: char) -> bool {
    for tt in ts {
        match tt {
            TokenTree::Punct(p) if p.as_char() == target => return true,
            TokenTree::Group(g) if ts_contains_punct(g.stream(), target) => return true,
            _ => {}
        }
    }
    false
}

/// Reject raw token patterns that could load code or declare modules outside ordinary AST `mod`
/// items (`V5-B1`, `V5-B2`, `R6`):
/// 1. Any `include` identifier (`unraw() == "include"`) anywhere, closing `include!(...)`,
///    `std::include!(...)`, `use std::include as x; x!(...)`, and `$i:ident` macro-passed `include`
///    (`include_str!` and `include_bytes!` have distinct identifiers and remain allowed).
/// 2. Any `path` identifier (`unraw() == "path"`) or `$` metavariable inside `#[...]` or `#![...]`
///    attributes at any token-tree depth (including inside `macro_rules!` transcribers).
/// 3. Any `mod` identifier (`unraw() == "mod"`) inside any macro invocation group (`! (...)` /
///    `! [...]` / `! {...}`), `macro_rules!` / `macro` definition group, or attribute group.
fn scan_raw_tokens(origin: &Path, ts: TokenStream, in_macro_or_attr: bool) {
    let tts: Vec<TokenTree> = ts.into_iter().collect();
    for i in 0..tts.len() {
        match &tts[i] {
            TokenTree::Ident(id) => {
                let name = id.unraw();
                let is_dot_method = !in_macro_or_attr
                    && i > 0
                    && matches!(&tts[i - 1], TokenTree::Punct(p) if p.as_char() == '.')
                    && !(i >= 2
                        && matches!(&tts[i - 2], TokenTree::Punct(p) if p.as_char() == '.'))
                    && i + 1 < tts.len()
                    && matches!(
                        &tts[i + 1],
                        TokenTree::Group(g) if g.delimiter() == Delimiter::Parenthesis
                    );
                assert!(
                    name != "include" || is_dot_method,
                    "forbidden `include` identifier token in {} (use a normal module; \
                     include_str!/include_bytes! remain allowed)",
                    origin.display()
                );
                assert!(
                    !(in_macro_or_attr && name == "mod"),
                    "forbidden `mod` token inside macro or attribute group in {}",
                    origin.display()
                );
            }
            TokenTree::Punct(p) if p.as_char() == '#' => {
                let attr_group = if i + 1 < tts.len()
                    && matches!(&tts[i + 1], TokenTree::Group(g) if g.delimiter() == Delimiter::Bracket)
                {
                    match &tts[i + 1] {
                        TokenTree::Group(g) => Some(g),
                        _ => None,
                    }
                } else if i + 2 < tts.len()
                    && matches!(&tts[i + 1], TokenTree::Punct(b) if b.as_char() == '!')
                    && matches!(&tts[i + 2], TokenTree::Group(g) if g.delimiter() == Delimiter::Bracket)
                {
                    match &tts[i + 2] {
                        TokenTree::Group(g) => Some(g),
                        _ => None,
                    }
                } else {
                    None
                };
                if let Some(g) = attr_group {
                    assert!(
                        !ts_contains_ident(g.stream(), "path"),
                        "forbidden `path` attribute token in {}",
                        origin.display()
                    );
                    assert!(
                        !ts_contains_punct(g.stream(), '$'),
                        "forbidden `$` metavariable inside attribute in {}",
                        origin.display()
                    );
                }
            }
            TokenTree::Group(g) => {
                let after_bang =
                    i > 0 && matches!(&tts[i - 1], TokenTree::Punct(p) if p.as_char() == '!');
                let after_macro_rules_def = i >= 3
                    && matches!(&tts[i - 3], TokenTree::Ident(m) if m.unraw() == "macro_rules")
                    && matches!(&tts[i - 2], TokenTree::Punct(p) if p.as_char() == '!')
                    && matches!(&tts[i - 1], TokenTree::Ident(_));
                let after_decl_macro = (i >= 2
                    && matches!(&tts[i - 2], TokenTree::Ident(m) if m.unraw() == "macro")
                    && matches!(&tts[i - 1], TokenTree::Ident(_)))
                    || (i >= 3
                        && matches!(&tts[i - 3], TokenTree::Ident(m) if m.unraw() == "macro")
                        && matches!(&tts[i - 2], TokenTree::Ident(_))
                        && matches!(&tts[i - 1], TokenTree::Group(_)));
                let after_hash_bracket = g.delimiter() == Delimiter::Bracket
                    && ((i > 0
                        && matches!(&tts[i - 1], TokenTree::Punct(p) if p.as_char() == '#'))
                        || (i >= 2
                            && matches!(&tts[i - 1], TokenTree::Punct(p) if p.as_char() == '!')
                            && matches!(&tts[i - 2], TokenTree::Punct(p) if p.as_char() == '#')));
                let nested = in_macro_or_attr
                    || after_bang
                    || after_macro_rules_def
                    || after_decl_macro
                    || after_hash_bracket;
                scan_raw_tokens(origin, g.stream(), nested);
            }
            _ => {}
        }
    }
}

fn assert_no_forbidden_raw_tokens(origin: &Path, raw: &str) {
    assert_no_bom_or_shebang(raw);
    let ts = TokenStream::from_str(raw)
        .unwrap_or_else(|e| panic!("failed to lex {} in raw token guard: {e}", origin.display()));
    scan_raw_tokens(origin, ts, false);
}

/// Collect literal file paths referenced by `include_str!("...")` or `include_bytes!("...")`
/// anywhere in `stripped_src` (enforcing non-Rust extensions and zero spawn/`catch_unwind` bytes).
fn collect_data_includes(origin: &Path, stripped_src: &str, out: &mut HashSet<PathBuf>) {
    fn walk(origin: &Path, ts: TokenStream, out: &mut HashSet<PathBuf>) {
        let tts: Vec<TokenTree> = ts.into_iter().collect();
        for i in 0..tts.len() {
            if let TokenTree::Ident(id) = &tts[i] {
                let u = id.unraw();
                if (u == "include_str" || u == "include_bytes")
                    && i + 2 < tts.len()
                    && matches!(&tts[i + 1], TokenTree::Punct(p) if p.as_char() == '!')
                {
                    if let TokenTree::Group(g) = &tts[i + 2] {
                        let lit: LitStr = syn::parse2(g.stream()).unwrap_or_else(|e| {
                            panic!("non-literal `{u}!` argument in {}: {e}", origin.display())
                        });
                        let rel = origin
                            .parent()
                            .unwrap_or_else(|| Path::new("."))
                            .join(lit.value());
                        let canon = std::fs::canonicalize(&rel).unwrap_or_else(|e| {
                            panic!(
                                "missing `{u}!` target {} in {}: {e}",
                                rel.display(),
                                origin.display()
                            )
                        });
                        assert!(
                            !matches!(
                                canon.extension().and_then(|e| e.to_str()),
                                Some("rs" | "inc")
                            ),
                            "forbidden `{u}!` on Rust/include source {} in {}",
                            canon.display(),
                            origin.display()
                        );
                        let bytes = std::fs::read(&canon).unwrap_or_else(|e| {
                            panic!("failed to read `{u}!` target {}: {e}", canon.display())
                        });
                        for pat in SPAWNS.iter().copied().chain(std::iter::once(CATCH)) {
                            assert!(
                                !bytes.windows(pat.len()).any(|w| w == pat.as_bytes()),
                                "data include {} in {} contains spawn/catch pattern {pat:?}",
                                canon.display(),
                                origin.display()
                            );
                        }
                        out.insert(canon);
                    }
                }
            }
            if let TokenTree::Group(g) = &tts[i] {
                walk(origin, g.stream(), out);
            }
        }
    }
    let ts = TokenStream::from_str(stripped_src)
        .unwrap_or_else(|e| panic!("failed to lex stripped {}: {e}", origin.display()));
    walk(origin, ts, out);
}

/// Match `rustc_expand::module::default_submod_path`: ONLY the crate root file itself
/// (`is_crate_root`) and `mod.rs` resolve child modules against `file.parent()`; every other
/// submodule file (including a submodule named `main.rs` or `lib.rs`) resolves against
/// `parent/<stem>/`.
fn mod_dir_for_file(file: &Path, is_crate_root: bool) -> PathBuf {
    let name = file.file_name().and_then(|n| n.to_str()).unwrap_or("");
    let parent = file.parent().unwrap_or_else(|| Path::new("."));
    if is_crate_root || name == "mod.rs" {
        parent.to_path_buf()
    } else {
        parent.join(file.file_stem().expect("module file stem"))
    }
}

fn resolve_std_mod_file(origin: &Path, cur_dir: &Path, name: &str) -> PathBuf {
    let rs = cur_dir.join(format!("{name}.rs"));
    let mod_rs = cur_dir.join(name).join("mod.rs");
    assert!(
        !(rs.is_file() && mod_rs.is_file()),
        "ambiguous module `mod {name};` at both {} and {} in {}",
        rs.display(),
        mod_rs.display(),
        origin.display()
    );
    if rs.is_file() {
        rs
    } else if mod_rs.is_file() {
        mod_rs
    } else {
        panic!(
            "unresolved external module `mod {name};` in {}",
            origin.display()
        );
    }
}

struct ModResolver<'a> {
    origin: &'a Path,
    dir_stack: Vec<PathBuf>,
    out: Vec<PathBuf>,
}

impl<'ast> Visit<'ast> for ModResolver<'_> {
    fn visit_item_mod(&mut self, item_mod: &'ast ItemMod) {
        let cur_dir = self.dir_stack.last().expect("base dir").clone();
        let name = item_mod.ident.unraw().to_string();
        if let Some((_, items)) = &item_mod.content {
            self.dir_stack.push(cur_dir.join(&name));
            for sub in items {
                self.visit_item(sub);
            }
            self.dir_stack.pop();
        } else {
            self.out
                .push(resolve_std_mod_file(self.origin, &cur_dir, &name));
        }
    }
}

/// Collect external `.rs` modules declared inside `#[cfg(test)] mod ...` subtrees of `ast`.
struct CfgTestModResolver<'a> {
    origin: &'a Path,
    dir_stack: Vec<PathBuf>,
    in_cfg_test_mod: bool,
    out: Vec<PathBuf>,
}

impl<'ast> Visit<'ast> for CfgTestModResolver<'_> {
    fn visit_item_mod(&mut self, item_mod: &'ast ItemMod) {
        let cur_dir = self.dir_stack.last().expect("base dir").clone();
        let name = item_mod.ident.unraw().to_string();
        let now_test = self.in_cfg_test_mod || has_cfg_test(&item_mod.attrs);
        if let Some((_, items)) = &item_mod.content {
            let prev = self.in_cfg_test_mod;
            self.in_cfg_test_mod = now_test;
            self.dir_stack.push(cur_dir.join(&name));
            for sub in items {
                self.visit_item(sub);
            }
            self.dir_stack.pop();
            self.in_cfg_test_mod = prev;
        } else if now_test {
            self.out
                .push(resolve_std_mod_file(self.origin, &cur_dir, &name));
        }
    }
}

/// Extract non-test external `mod <ident>;` declarations from already-stripped source
/// using `syn::File` AST traversal (`#[path]` is globally forbidden at the raw-token layer).
fn child_modules(file: &Path, is_crate_root: bool, stripped_src: &str) -> Vec<PathBuf> {
    let ast = syn::parse_file(stripped_src)
        .unwrap_or_else(|e| panic!("invalid Rust in stripped {}: {e}", file.display()));
    let mut resolver = ModResolver {
        origin: file,
        dir_stack: vec![mod_dir_for_file(file, is_crate_root)],
        out: Vec::new(),
    };
    resolver.visit_file(&ast);
    resolver.out
}

fn cfg_test_child_modules(file: &Path, is_crate_root: bool, full_ast: &syn::File) -> Vec<PathBuf> {
    let mut resolver = CfgTestModResolver {
        origin: file,
        dir_stack: vec![mod_dir_for_file(file, is_crate_root)],
        in_cfg_test_mod: false,
        out: Vec::new(),
    };
    resolver.visit_file(full_ast);
    resolver.out
}

fn walk_rs_files_no_symlinks(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries = std::fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("failed to read directory {}: {e}", dir.display()));
    let mut paths: Vec<PathBuf> = entries.map(|e| e.unwrap().path()).collect();
    paths.sort();
    for p in paths {
        let meta = std::fs::symlink_metadata(&p)
            .unwrap_or_else(|e| panic!("failed to stat {}: {e}", p.display()));
        assert!(
            !meta.file_type().is_symlink(),
            "symlink is forbidden in crate tree: {}",
            p.display()
        );
        if meta.is_dir() {
            walk_rs_files_no_symlinks(&p, out);
        } else if p.extension().is_some_and(|e| e == "rs") {
            out.push(p);
        }
    }
}

fn crate_declared_features(entry: &Path) -> Vec<String> {
    let Some(crate_dir) = entry.parent().and_then(Path::parent) else {
        return Vec::new();
    };
    let manifest = crate_dir.join("Cargo.toml");
    let Ok(txt) = std::fs::read_to_string(&manifest) else {
        return Vec::new();
    };
    let tbl: toml::Table = toml::from_str(&txt)
        .unwrap_or_else(|e| panic!("invalid TOML in {}: {e}", manifest.display()));
    let Some(features) = tbl.get("features").and_then(toml::Value::as_table) else {
        return Vec::new();
    };
    let mut out: Vec<String> = features
        .keys()
        .filter(|k| k.as_str() != "default")
        .cloned()
        .collect();
    out.sort();
    out
}

fn run_rustc_dep_info_once(entry: &Path, extra_cfgs: &[String]) -> Vec<PathBuf> {
    let tmp = tempfile::tempdir().expect("tempdir for rustc dep-info");
    let dep_file = tmp.path().join("deps.d");
    let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let mut cmd = Command::new(&rustc);
    cmd.arg("--edition")
        .arg("2021")
        .arg("--crate-type")
        .arg("lib")
        .arg(format!("--emit=dep-info={}", dep_file.display()));
    for feat in extra_cfgs {
        cmd.arg("--cfg").arg(format!("feature=\"{feat}\""));
    }
    cmd.arg(entry);
    let output = cmd
        .output()
        .unwrap_or_else(|e| panic!("failed to execute {rustc:?} for {}: {e}", entry.display()));
    assert!(
        dep_file.is_file(),
        "rustc failed to emit dep-info for {} (status={}): {}",
        entry.display(),
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    let content = std::fs::read_to_string(&dep_file).expect("read dep-info");
    let mut files = Vec::new();
    for line in content.lines().skip(2) {
        let s = line.trim();
        if s.is_empty() || s.starts_with('#') {
            continue;
        }
        if let Some(raw_target) = s.strip_suffix(':') {
            let unescaped = raw_target.replace("\\ ", " ");
            files.push(PathBuf::from(unescaped));
        }
    }
    assert!(
        !files.is_empty(),
        "rustc dep-info for {} recorded 0 source files",
        entry.display()
    );
    files
}

/// Cross-check `ModResolver` against `rustc` itself: every file `rustc` loads into `SourceMap`
/// during macro/module expansion (with `cfg(test)` OFF, both with default features and with all
/// crate features enabled) must belong to `prod_seen ∪ allowed_data_includes`.
fn assert_rustc_dep_info_subset(
    entry: &Path,
    prod_seen: &HashSet<PathBuf>,
    allowed_data_includes: &HashSet<PathBuf>,
) {
    static VERIFIED_WORKSPACE_ENTRIES: OnceLock<Mutex<HashSet<PathBuf>>> = OnceLock::new();
    let canon_entry = std::fs::canonicalize(entry)
        .unwrap_or_else(|e| panic!("failed to canonicalize {}: {e}", entry.display()));
    let canon_root = std::fs::canonicalize(root()).ok();
    let in_workspace = canon_root
        .as_ref()
        .is_some_and(|r| canon_entry.starts_with(r));
    if in_workspace {
        let cache = VERIFIED_WORKSPACE_ENTRIES.get_or_init(|| Mutex::new(HashSet::new()));
        if cache.lock().unwrap().contains(&canon_entry) {
            return;
        }
    }

    let mut runs: Vec<Vec<String>> = vec![Vec::new()];
    let feats = crate_declared_features(entry);
    if !feats.is_empty() {
        runs.push(feats);
    }
    for cfgs in &runs {
        for dep in run_rustc_dep_info_once(entry, cfgs) {
            let canon_dep = std::fs::canonicalize(&dep).unwrap_or_else(|e| {
                panic!(
                    "rustc dep-info path {} for {} failed canonicalize: {e}",
                    dep.display(),
                    entry.display()
                )
            });
            assert!(
                prod_seen.contains(&canon_dep) || allowed_data_includes.contains(&canon_dep),
                "rustc loaded {} when expanding {}, which is absent from ModResolver prod_seen",
                canon_dep.display(),
                entry.display()
            );
        }
    }

    if in_workspace {
        VERIFIED_WORKSPACE_ENTRIES
            .get_or_init(|| Mutex::new(HashSet::new()))
            .lock()
            .unwrap()
            .insert(canon_entry);
    }
}

const FORBIDDEN_BUILD_IDENTS: &[&str] = &[
    "io",
    "fs",
    "net",
    "unix",
    "os",
    "ffi",
    "fd",
    "libc",
    "Stdout",
    "StdoutLock",
    "Stderr",
    "StderrLock",
    "Write",
    "File",
    "OpenOptions",
    "from_raw_fd",
    "BorrowedFd",
    "OwnedFd",
    "AsRawFd",
    "FromRawFd",
    "IntoRawFd",
    "set_var",
    "remove_var",
    "vars",
    "vars_os",
    "var_os",
    "args_os",
    "push",
    "push_str",
    "insert",
    "insert_str",
    "extend",
    "collect",
    "join",
    "replace",
    "replacen",
    "repeat",
    "rev",
    "from_u32",
    "from_u32_unchecked",
    "from_digit",
    "from_utf16",
    "from_utf8_lossy",
    "from_utf8_unchecked",
    "try_from",
    "Stdio",
    "get_compiler",
    "to_command",
    "try_compile",
    "cpp_link_stdlib",
    "link_lib_modifier",
    "cargo_metadata",
    "cargo_output",
];

const ALLOWED_DIVI_CRYPTO_METHODS: &[&str] = &[
    "as_deref",
    "include",
    "files",
    "file",
    "flag",
    "flag_if_supported",
    "warnings",
    "compile",
];

const ALLOWED_DIVI_CRYPTO_CALLS: &[&str] = &["var", "new", "Ok"];

const ALLOWED_DIVI_CRYPTO_CC_FLAGS: &[&str] = &["-ffreestanding"];

const ALLOWED_DIVI_CRYPTO_CC_FLAGS_IF_SUPPORTED: &[&str] =
    &["-std=c99", "-fno-fast-math", "-Wall", "-Wextra", "-Werror"];

const ALLOWED_DIVI_CRYPTO_CC_ARCHIVES: &[&str] = &["sph_crypto", "divi_pqcrypto_c99"];

const ALLOWED_IRONDIVID_BUILD_ENV_KEYS: &[&str] = &[
    "IRONDIVID_RUSTC",
    "IRONDIVID_GIT",
    "IRONDIVID_TARGET",
    "IRONDIVID_PROFILE",
    "IRONDIVID_FRAME_POINTERS",
];

const ALLOWED_IRONDIVID_READ_ENV_VARS: &[&str] = &[
    "RUSTC",
    "IRONDIVID_GIT_SHA",
    "TARGET",
    "PROFILE",
    "CARGO_ENCODED_RUSTFLAGS",
];

const ALLOWED_IRONDIVID_CONTAINS_LITERALS: &[&str] = &[
    "force-frame-pointers=yes",
    "force-frame-pointers=on",
    "force-frame-pointers=true",
];

/// Exact SHA-256 digests of the two audited workspace build scripts (`V9-B1`).
/// Both scripts are small and fixed; any edit requires an intentional, reviewed pin update.
const PINNED_DIVI_CRYPTO_BUILD_RS_SHA256: &str =
    "ea8fd494325de8b910c6b14ea3f59d129d3ef9e06ff139ee910f6a854e060595";
const PINNED_IRONDIVID_BUILD_RS_SHA256: &str =
    "d612536208ea6f34cc2f23661d1e34470e8aefd1c5cab2b1835b1672317fb8da";

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

fn assert_pinned_build_script_sha256(path: &Path, is_irondivid_bin: bool, raw: &str) {
    let expected = if is_irondivid_bin {
        PINNED_IRONDIVID_BUILD_RS_SHA256
    } else {
        PINNED_DIVI_CRYPTO_BUILD_RS_SHA256
    };
    let actual = sha256_hex(raw.as_bytes());
    assert_eq!(
        actual,
        expected,
        "build script {} SHA-256 mismatch (any change to build.rs requires a reviewed pin update)",
        path.display()
    );
}

const FORBIDDEN_BUILD_SHELL_PROGS: &[&str] = &[
    "sh",
    "bash",
    "dash",
    "zsh",
    "ash",
    "ksh",
    "csh",
    "tcsh",
    "fish",
    "cmd",
    "cmd.exe",
    "powershell",
    "pwsh",
    "env",
    "python",
    "python3",
    "perl",
    "ruby",
    "node",
    "awk",
    "sed",
    "echo",
    "printf",
];

const ALLOWED_PACKAGE_KEYS: &[&str] = &[
    "name",
    "version",
    "edition",
    "license",
    "description",
    "authors",
    "repository",
    "readme",
    "rust-version",
    "publish",
];

const ALLOWED_MANIFEST_TOP_KEYS: &[&str] = &[
    "package",
    "lib",
    "bin",
    "dependencies",
    "dev-dependencies",
    "build-dependencies",
    "target",
    "features",
    "bench",
    "test",
    "example",
    "lints",
];

fn is_forbidden_build_shell_prog(low: &str) -> bool {
    let prog_base = low.rsplit('/').next().unwrap_or(low);
    FORBIDDEN_BUILD_SHELL_PROGS.contains(&low) || FORBIDDEN_BUILD_SHELL_PROGS.contains(&prog_base)
}

fn is_allowed_build_directive(fmt: &str, is_irondivid_bin: bool) -> bool {
    if let Some(rest) = fmt.strip_prefix("cargo:rerun-if-changed=") {
        !rest.is_empty()
    } else if let Some(env_key) = fmt.strip_prefix("cargo:rerun-if-env-changed=") {
        !env_key.is_empty()
            && env_key
                .chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
    } else if let Some(rest) = fmt.strip_prefix("cargo:rustc-env=") {
        is_irondivid_bin
            && rest.split_once('=').is_some_and(|(k, _)| {
                !k.is_empty()
                    && k.chars()
                        .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
                    && !k.starts_with("RUST")
                    && !k.starts_with("CARGO_")
            })
    } else {
        false
    }
}

fn validate_inline_interpolations(path: &Path, fmt: &str, safe_str_bindings: &HashSet<String>) {
    let bytes = fmt.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'{' => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'{' {
                    i += 2;
                    continue;
                }
                let start = i + 1;
                let Some(rel_end) = fmt[start..].find('}') else {
                    panic!("unclosed `{{` in build script {}: {fmt:?}", path.display());
                };
                let ident = &fmt[start..start + rel_end];
                assert!(
                    !ident.is_empty() && safe_str_bindings.contains(ident),
                    "build script {} interpolates non-literal binding `{{{ident}}}` in {fmt:?}",
                    path.display()
                );
                i = start + rel_end + 1;
            }
            b'}' => {
                assert!(
                    i + 1 < bytes.len() && bytes[i + 1] == b'}',
                    "unmatched `}}` in build script {}: {fmt:?}",
                    path.display()
                );
                i += 2;
            }
            _ => i += 1,
        }
    }
}

struct PatIdentCounter {
    counts: HashMap<String, usize>,
}

impl<'ast> Visit<'ast> for PatIdentCounter {
    fn visit_pat_ident(&mut self, node: &'ast PatIdent) {
        *self
            .counts
            .entry(node.ident.unraw().to_string())
            .or_insert(0) += 1;
        visit::visit_pat_ident(self, node);
    }
}

struct BuildScriptVisitor<'a> {
    path: &'a Path,
    is_irondivid_bin: bool,
    safe_str_bindings: &'a HashSet<String>,
    println_fmt_spans: Vec<Range<usize>>,
    command_new_count: usize,
    saw_lines_sanitizer: bool,
}

fn expr_str_literal(expr: &Expr) -> Option<String> {
    match expr {
        Expr::Lit(ExprLit {
            lit: Lit::Str(s), ..
        }) => Some(s.value()),
        _ => None,
    }
}

fn expr_ref_ident(expr: &Expr) -> Option<String> {
    match expr {
        Expr::Reference(r) if r.mutability.is_none() => match &*r.expr {
            Expr::Path(ep) if ep.qself.is_none() && ep.path.segments.len() == 1 => {
                Some(ep.path.segments[0].ident.unraw().to_string())
            }
            _ => None,
        },
        _ => None,
    }
}

fn expr_ident(expr: &Expr) -> Option<String> {
    match expr {
        Expr::Path(ep) if ep.qself.is_none() && ep.path.segments.len() == 1 => {
            Some(ep.path.segments[0].ident.unraw().to_string())
        }
        _ => None,
    }
}

fn expr_str_slice_literals(expr: &Expr) -> Option<Vec<String>> {
    let arr = match expr {
        Expr::Reference(r) if r.mutability.is_none() => match &*r.expr {
            Expr::Array(a) => a,
            _ => return None,
        },
        Expr::Array(a) => a,
        _ => return None,
    };
    let mut out = Vec::with_capacity(arr.elems.len());
    for elem in &arr.elems {
        out.push(expr_str_literal(elem)?);
    }
    Some(out)
}

fn is_allowed_irondivid_out_call(arg0: &Expr, arg1: &Expr) -> bool {
    let Some(slice) = expr_str_slice_literals(arg1) else {
        return false;
    };
    let slice_refs: Vec<&str> = slice.iter().map(String::as_str).collect();
    if expr_ref_ident(arg0).as_deref() == Some("rustc") && slice_refs == ["--version"] {
        return true;
    }
    if expr_str_literal(arg0).as_deref() == Some("git")
        && slice_refs == ["rev-parse", "--short=12", "HEAD"]
    {
        return true;
    }
    false
}

impl<'ast> Visit<'ast> for BuildScriptVisitor<'_> {
    fn visit_item(&mut self, node: &'ast Item) {
        assert!(
            matches!(node, Item::Fn(_) | Item::Use(_)),
            "forbidden item in build script {} (only `use` and `fn` are permitted)",
            self.path.display()
        );
        visit::visit_item(self, node);
    }

    fn visit_item_fn(&mut self, node: &'ast ItemFn) {
        assert!(
            node.sig.unsafety.is_none() && node.sig.abi.is_none(),
            "unsafe/extern fn is forbidden in build script {}",
            self.path.display()
        );
        assert!(
            node.attrs.iter().all(|a| a.path().is_ident("doc")),
            "non-doc attributes on fn are forbidden in build script {}",
            self.path.display()
        );
        visit::visit_item_fn(self, node);
    }

    fn visit_expr(&mut self, node: &'ast Expr) {
        assert!(
            !matches!(node, Expr::Unsafe(_) | Expr::Cast(_)),
            "unsafe blocks and `as` casts are forbidden in build script {}",
            self.path.display()
        );
        visit::visit_expr(self, node);
    }

    fn visit_bin_op(&mut self, node: &'ast BinOp) {
        assert!(
            !matches!(node, BinOp::Add(_) | BinOp::AddAssign(_)),
            "`+` / `+=` string/numeric operators are forbidden in build script {}",
            self.path.display()
        );
        visit::visit_bin_op(self, node);
    }

    fn visit_ident(&mut self, node: &'ast Ident) {
        let u = node.unraw().to_string();
        assert!(
            !FORBIDDEN_BUILD_IDENTS.contains(&u.as_str()),
            "forbidden identifier `{u}` in build script {}",
            self.path.display()
        );
        if !self.is_irondivid_bin {
            assert!(
                u != "Command" && u != "process",
                "subprocess execution (`{u}`) is forbidden in library build script {}",
                self.path.display()
            );
        }
        visit::visit_ident(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
        let m = node.method.unraw().to_string();
        assert!(
            !matches!(
                m.as_str(),
                "spawn" | "status" | "stdout" | "stderr" | "stdin"
            ),
            "stdout/stdio-handling method `.{m}(...)` is forbidden in build script {}",
            self.path.display()
        );
        if self.is_irondivid_bin {
            assert!(
                !matches!(
                    m.as_str(),
                    "arg" | "env" | "envs" | "env_clear" | "env_remove" | "current_dir"
                ),
                "command-mutating method `.{m}(...)` is forbidden in irondivid build script {}",
                self.path.display()
            );
            if m == "args" {
                assert!(
                    node.args.len() == 1 && expr_ident(&node.args[0]).as_deref() == Some("args"),
                    "`.args(...)` in irondivid build script {} may only forward the `out` closure `args` parameter",
                    self.path.display()
                );
            }
            if m == "contains" {
                assert_eq!(
                    node.args.len(),
                    1,
                    "`.contains(...)` in irondivid build script {} must take 1 literal argument",
                    self.path.display()
                );
                let Some(v) = expr_str_literal(&node.args[0]) else {
                    panic!(
                        "`.contains(...)` in irondivid build script {} requires a string literal",
                        self.path.display()
                    );
                };
                assert!(
                    ALLOWED_IRONDIVID_CONTAINS_LITERALS.contains(&v.as_str()),
                    "unauthorized `.contains({v:?})` in irondivid build script {}",
                    self.path.display()
                );
            }
            if m == "lines" {
                self.saw_lines_sanitizer = true;
            }
        }
        if !self.is_irondivid_bin {
            assert!(
                ALLOWED_DIVI_CRYPTO_METHODS.contains(&m.as_str()),
                "method `.{m}(...)` is not on the divi-crypto build.rs allowlist in {}",
                self.path.display()
            );
            match m.as_str() {
                "flag" => {
                    assert_eq!(
                        node.args.len(),
                        1,
                        "`.flag(...)` in {} must take 1 literal argument",
                        self.path.display()
                    );
                    let Expr::Lit(ExprLit {
                        lit: Lit::Str(s), ..
                    }) = &node.args[0]
                    else {
                        panic!(
                            "`.flag(...)` in {} requires a string literal",
                            self.path.display()
                        );
                    };
                    let v = s.value();
                    assert!(
                        ALLOWED_DIVI_CRYPTO_CC_FLAGS.contains(&v.as_str()),
                        "unauthorized `.flag({v:?})` in {}",
                        self.path.display()
                    );
                }
                "flag_if_supported" => {
                    assert_eq!(
                        node.args.len(),
                        1,
                        "`.flag_if_supported(...)` in {} must take 1 literal argument",
                        self.path.display()
                    );
                    let Expr::Lit(ExprLit {
                        lit: Lit::Str(s), ..
                    }) = &node.args[0]
                    else {
                        panic!(
                            "`.flag_if_supported(...)` in {} requires a string literal",
                            self.path.display()
                        );
                    };
                    let v = s.value();
                    assert!(
                        ALLOWED_DIVI_CRYPTO_CC_FLAGS_IF_SUPPORTED.contains(&v.as_str()),
                        "unauthorized `.flag_if_supported({v:?})` in {}",
                        self.path.display()
                    );
                }
                "warnings" => {
                    assert_eq!(
                        node.args.len(),
                        1,
                        "`.warnings(...)` in {} must take 1 bool literal",
                        self.path.display()
                    );
                    let Expr::Lit(ExprLit {
                        lit: Lit::Bool(b), ..
                    }) = &node.args[0]
                    else {
                        panic!(
                            "`.warnings(...)` in {} requires a bool literal",
                            self.path.display()
                        );
                    };
                    assert!(
                        !b.value,
                        "only `.warnings(false)` is permitted in {}",
                        self.path.display()
                    );
                }
                "compile" => {
                    assert_eq!(
                        node.args.len(),
                        1,
                        "`.compile(...)` in {} must take 1 literal archive name",
                        self.path.display()
                    );
                    let Expr::Lit(ExprLit {
                        lit: Lit::Str(s), ..
                    }) = &node.args[0]
                    else {
                        panic!(
                            "`.compile(...)` in {} requires a string literal",
                            self.path.display()
                        );
                    };
                    let v = s.value();
                    assert!(
                        ALLOWED_DIVI_CRYPTO_CC_ARCHIVES.contains(&v.as_str()),
                        "unauthorized `.compile({v:?})` archive name in {}",
                        self.path.display()
                    );
                }
                _ => {}
            }
        }
        visit::visit_expr_method_call(self, node);
    }

    fn visit_expr_call(&mut self, node: &'ast ExprCall) {
        if !self.is_irondivid_bin {
            let Expr::Path(ep) = &*node.func else {
                panic!(
                    "indirect function call is forbidden in library build script {}",
                    self.path.display()
                );
            };
            let last = ep
                .path
                .segments
                .last()
                .map(|s| s.ident.unraw().to_string())
                .unwrap_or_default();
            assert!(
                ALLOWED_DIVI_CRYPTO_CALLS.contains(&last.as_str()),
                "direct call `{last}(...)` is not on the divi-crypto build.rs allowlist in {}",
                self.path.display()
            );
        } else if let Expr::Path(ep) = &*node.func {
            if let Some(seg) = ep.path.segments.last() {
                let last = seg.ident.unraw().to_string();
                assert!(
                    !matches!(
                        last.as_str(),
                        "spawn" | "status" | "stdout" | "stderr" | "stdin" | "inherit" | "piped"
                    ),
                    "forbidden direct call `{last}(...)` in build script {}",
                    self.path.display()
                );
                if last == "new" {
                    let is_path_new = ep.path.segments.iter().any(|s| s.ident.unraw() == "Path");
                    if !is_path_new {
                        self.command_new_count += 1;
                        assert!(
                            self.command_new_count == 1
                                && node.args.len() == 1
                                && expr_ident(&node.args[0]).as_deref() == Some("cmd"),
                            "`Command::new(...)` in irondivid build script {} may appear only once via the `out` closure `cmd` parameter",
                            self.path.display()
                        );
                    }
                } else if last == "out" {
                    assert!(
                        node.args.len() == 2
                            && is_allowed_irondivid_out_call(&node.args[0], &node.args[1]),
                        "unauthorized `out(...)` invocation in irondivid build script {} (only `out(&rustc, &[\"--version\"])` and `out(\"git\", &[\"rev-parse\", \"--short=12\", \"HEAD\"])` are allowed)",
                        self.path.display()
                    );
                } else if last == "var" || last == "env" {
                    assert_eq!(
                        node.args.len(),
                        1,
                        "`{last}(...)` in irondivid build script {} must take 1 argument",
                        self.path.display()
                    );
                    let ok_env = expr_str_literal(&node.args[0])
                        .is_some_and(|v| ALLOWED_IRONDIVID_READ_ENV_VARS.contains(&v.as_str()))
                        || (last == "var" && expr_ident(&node.args[0]).as_deref() == Some("name"));
                    assert!(
                        ok_env,
                        "unauthorized environment read `{last}(...)` in irondivid build script {}",
                        self.path.display()
                    );
                }
            }
        }
        visit::visit_expr_call(self, node);
    }

    fn visit_macro(&mut self, node: &'ast Macro) {
        assert!(
            node.path.leading_colon.is_none() && node.path.segments.len() == 1,
            "qualified macro path is forbidden in build script {}",
            self.path.display()
        );
        let mname = node.path.segments[0].ident.unraw().to_string();
        assert!(
            mname == "println" || mname == "format",
            "forbidden macro `{mname}!` in build script {} (only `println!` and `format!` allowed)",
            self.path.display()
        );
        let args = Parser::parse2(
            Punctuated::<Expr, Token![,]>::parse_terminated,
            node.tokens.clone(),
        )
        .unwrap_or_else(|e| {
            panic!(
                "failed to parse `{mname}!` arguments in {}: {e}",
                self.path.display()
            )
        });
        assert!(
            !args.is_empty(),
            "empty `{mname}!()` is forbidden in build script {}",
            self.path.display()
        );
        let Expr::Lit(ExprLit {
            lit: Lit::Str(fmt_lit),
            ..
        }) = &args[0]
        else {
            panic!(
                "first argument of `{mname}!` in build script {} must be a string literal",
                self.path.display()
            );
        };
        let fmt = fmt_lit.value();
        if mname == "format" {
            assert_eq!(
                args.len(),
                1,
                "`format!` in build script {} may only interpolate immutable literal bindings",
                self.path.display()
            );
            validate_inline_interpolations(self.path, &fmt, self.safe_str_bindings);
        } else {
            self.println_fmt_spans.push(fmt_lit.span().byte_range());
            assert!(
                is_allowed_build_directive(&fmt, self.is_irondivid_bin),
                "forbidden `println!` directive `{fmt}` in build script {}",
                self.path.display()
            );
            if fmt.starts_with("cargo:rerun-if-env-changed=") {
                assert!(
                    args.len() == 1 && !fmt.contains('{') && !fmt.contains('}'),
                    "`cargo:rerun-if-env-changed=` in {} must be a constant literal",
                    self.path.display()
                );
            } else if args.len() == 1 {
                validate_inline_interpolations(self.path, &fmt, self.safe_str_bindings);
            } else {
                assert!(
                    self.is_irondivid_bin && args.len() == 2,
                    "positional `println!` arguments are forbidden in library build script {}",
                    self.path.display()
                );
                assert!(
                    fmt.matches("{}").count() == 1
                        && !fmt.replacen("{}", "", 1).contains(['{', '}']),
                    "expected single `{{}}` format slot in `{fmt}` in {}",
                    self.path.display()
                );
            }
        }
        for expr in &args {
            self.visit_expr(expr);
        }
    }

    fn visit_lit(&mut self, node: &'ast Lit) {
        match node {
            Lit::Bool(_) => {}
            Lit::Str(ls) => {
                let v = ls.value();
                assert!(
                    !v.contains(['\n', '\r', '\0', '\\']),
                    "control character or backslash is forbidden in string literal in {}",
                    self.path.display()
                );
                let span = ls.span().byte_range();
                let is_println_fmt = self.println_fmt_spans.contains(&span);
                if !is_println_fmt {
                    let low = v.to_ascii_lowercase();
                    assert!(
                        !low.contains("cargo:")
                            && !low.contains("cargo::")
                            && !low.contains("rustc-")
                            && !low.contains("-cfg")
                            && !low.contains("cfg="),
                        "cargo/rustc directive substring `{v}` is forbidden outside `println!` in {}",
                        self.path.display()
                    );
                    assert!(
                        !is_forbidden_build_shell_prog(&low),
                        "shell/interpreter program literal `{v}` is forbidden in build script {}",
                        self.path.display()
                    );
                }
            }
            _ => panic!(
                "non-string/non-bool literal is forbidden in build script {}",
                self.path.display()
            ),
        }
    }
}

/// Smoke test compiling and running `bin/irondivid/build.rs` in a temp sandbox.
/// Not a proof (sandbox env differs from Cargo's real build env); authoritative build-script
/// directive enforcement is performed on Cargo's own JSON output in `verify_cargo_build_json`
/// and `tools/release-check.sh`.
fn verify_std_build_script_runtime_stdout(path: &Path) {
    static VERIFIED_STD_BUILD_SCRIPTS: OnceLock<Mutex<HashSet<PathBuf>>> = OnceLock::new();
    let canon = std::fs::canonicalize(path)
        .unwrap_or_else(|e| panic!("failed to canonicalize {}: {e}", path.display()));
    let canon_root = std::fs::canonicalize(root()).ok();
    let in_workspace = canon_root.as_ref().is_some_and(|r| canon.starts_with(r));
    if in_workspace {
        let cache = VERIFIED_STD_BUILD_SCRIPTS.get_or_init(|| Mutex::new(HashSet::new()));
        if cache.lock().unwrap().contains(&canon) {
            return;
        }
    }

    let tmp = tempfile::tempdir().expect("tempdir for build.rs sandbox");
    let bin_out = tmp.path().join("build_script_probe");
    let out_dir = tmp.path().join("out");
    std::fs::create_dir_all(&out_dir).unwrap();
    let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let compile = Command::new(&rustc)
        .args(["--edition", "2021", "--crate-type", "bin", "-o"])
        .arg(&bin_out)
        .arg(&canon)
        .output()
        .unwrap_or_else(|e| panic!("failed to compile build script {}: {e}", canon.display()));
    assert!(
        compile.status.success(),
        "rustc failed to compile build script {}: {}",
        canon.display(),
        String::from_utf8_lossy(&compile.stderr)
    );
    let manifest_dir = canon.parent().unwrap_or_else(|| Path::new("."));
    let run = Command::new(&bin_out)
        .current_dir(manifest_dir)
        .env("CARGO_MANIFEST_DIR", manifest_dir)
        .env("CARGO_PKG_NAME", "irondivid")
        .env("OUT_DIR", &out_dir)
        .env("TARGET", "x86_64-unknown-linux-gnu")
        .env("HOST", "x86_64-unknown-linux-gnu")
        .env("PROFILE", "debug")
        .env("OPT_LEVEL", "1")
        .env("DEBUG", "true")
        .output()
        .unwrap_or_else(|e| panic!("failed to execute build script {}: {e}", canon.display()));
    assert!(
        run.status.success(),
        "build script {} exited with {}",
        canon.display(),
        run.status
    );
    let stdout = String::from_utf8(run.stdout)
        .unwrap_or_else(|e| panic!("non-UTF-8 stdout from {}: {e}", canon.display()));
    assert!(
        !stdout.contains('\r'),
        "CR character in build script {} stdout",
        canon.display()
    );
    for line in stdout.lines() {
        assert!(
            is_allowed_build_directive(line, true),
            "build script {} emitted disallowed runtime stdout line: {line:?}",
            canon.display()
        );
    }

    if in_workspace {
        VERIFIED_STD_BUILD_SCRIPTS
            .get_or_init(|| Mutex::new(HashSet::new()))
            .lock()
            .unwrap()
            .insert(canon);
    }
}

/// Cryptographic SHA-256 pin (for in-workspace build scripts) + structural AST + smoke-test
/// verifier for `build.rs` (`V6-B2`, `R7`, `V8-B1`, `V9-B1`).
fn assert_safe_build_script(path: &Path, is_irondivid_bin: bool, raw: &str) {
    if let (Ok(canon), Ok(canon_root)) =
        (std::fs::canonicalize(path), std::fs::canonicalize(root()))
    {
        if canon.starts_with(&canon_root) {
            assert_pinned_build_script_sha256(path, is_irondivid_bin, raw);
        }
    }
    assert_no_forbidden_raw_tokens(path, raw);
    assert_eq!(spawns(raw), 0, "spawn forbidden in {}", path.display());
    assert_eq!(
        raw.matches(CATCH).count(),
        0,
        "catch_unwind forbidden in {}",
        path.display()
    );
    let ast = syn::parse_file(raw)
        .unwrap_or_else(|e| panic!("failed to parse build script {}: {e}", path.display()));
    assert!(
        ast.attrs.iter().all(|a| a.path().is_ident("doc")),
        "non-doc inner attributes (#![...]) are forbidden in build script {}",
        path.display()
    );

    let mut counter = PatIdentCounter {
        counts: HashMap::new(),
    };
    counter.visit_file(&ast);

    let mut safe_str_bindings = HashSet::new();
    for item in &ast.items {
        if let Item::Fn(f) = item {
            if f.sig.ident == "main" {
                for stmt in &f.block.stmts {
                    if let Stmt::Local(local) = stmt {
                        if let (Pat::Ident(pi), Some(init)) = (&local.pat, &local.init) {
                            if pi.mutability.is_none()
                                && pi.by_ref.is_none()
                                && pi.subpat.is_none()
                                && init.diverge.is_none()
                                && matches!(
                                    &*init.expr,
                                    Expr::Lit(ExprLit {
                                        lit: Lit::Str(_),
                                        ..
                                    })
                                )
                            {
                                let name = pi.ident.unraw().to_string();
                                if counter.counts.get(&name).copied() == Some(1) {
                                    safe_str_bindings.insert(name);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    let mut visitor = BuildScriptVisitor {
        path,
        is_irondivid_bin,
        safe_str_bindings: &safe_str_bindings,
        println_fmt_spans: Vec::new(),
        command_new_count: 0,
        saw_lines_sanitizer: false,
    };
    visitor.visit_file(&ast);

    if is_irondivid_bin {
        assert!(
            counter.counts.get("out").copied().unwrap_or(0) <= 1,
            "multiple `out` bindings are forbidden in irondivid build script {}",
            path.display()
        );
        assert!(
            counter.counts.get("rustc").copied().unwrap_or(0) <= 1,
            "multiple `rustc` bindings are forbidden in irondivid build script {}",
            path.display()
        );
        if visitor.command_new_count > 0 {
            assert!(
                visitor.saw_lines_sanitizer,
                "irondivid build script {} using Command must sanitize child output with `.lines()`",
                path.display()
            );
        }
        verify_std_build_script_runtime_stdout(path);
    }
}

fn assert_no_nested_dot_cargo(dir: &Path) {
    let entries = std::fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("failed to read dir {}: {e}", dir.display()));
    for ent in entries {
        let p = ent.unwrap().path();
        let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
        assert!(
            name != ".cargo",
            "nested .cargo config entry {} is forbidden",
            p.display()
        );
        let meta = std::fs::symlink_metadata(&p).unwrap();
        if meta.is_dir() && !meta.file_type().is_symlink() {
            assert_no_nested_dot_cargo(&p);
        }
    }
}

/// Enforce `Cargo.toml` (`toml::Table`), `build.rs` (`assert_safe_build_script`), `.cargo`, and
/// crate-root filesystem invariants (`V6-B1`, `V6-B2`, `V6-B3`, `R7`, `V7-B1`).
fn assert_clean_crate_config(crate_dir: &Path, is_irondivid_bin: bool, allow_build_rs: bool) {
    assert_no_nested_dot_cargo(crate_dir);
    assert!(
        std::fs::symlink_metadata(crate_dir.join(".cargo")).is_err(),
        ".cargo config directory is forbidden in {}",
        crate_dir.display()
    );
    assert!(
        std::fs::symlink_metadata(crate_dir.join("src/bin")).is_err(),
        "src/bin directory is forbidden in {}",
        crate_dir.display()
    );

    let entries = std::fs::read_dir(crate_dir)
        .unwrap_or_else(|e| panic!("failed to read crate dir {}: {e}", crate_dir.display()));
    for ent in entries {
        let p = ent.unwrap().path();
        let meta = std::fs::symlink_metadata(&p).unwrap();
        assert!(
            !meta.file_type().is_symlink(),
            "symlink {} is forbidden in crate root {}",
            p.display(),
            crate_dir.display()
        );
        if meta.is_file() && p.extension().is_some_and(|e| e == "rs") {
            let fname = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
            assert!(
                allow_build_rs && fname == "build.rs",
                "unexpected root-level .rs file {} in {}",
                p.display(),
                crate_dir.display()
            );
        }
    }

    let build_rs = crate_dir.join("build.rs");
    if !allow_build_rs {
        assert!(
            std::fs::symlink_metadata(&build_rs).is_err(),
            "unexpected build.rs in {}",
            crate_dir.display()
        );
    } else if std::fs::symlink_metadata(&build_rs).is_ok() {
        assert!(
            build_rs.is_file(),
            "build.rs must be a regular file in {}",
            crate_dir.display()
        );
        let raw = std::fs::read_to_string(&build_rs).unwrap();
        assert_safe_build_script(&build_rs, is_irondivid_bin, &raw);
    }

    let manifest_path = crate_dir.join("Cargo.toml");
    let manifest = std::fs::read_to_string(&manifest_path)
        .unwrap_or_else(|e| panic!("missing {}: {e}", manifest_path.display()));
    let tbl: toml::Table = toml::from_str(&manifest)
        .unwrap_or_else(|e| panic!("invalid TOML in {}: {e}", manifest_path.display()));

    for k in tbl.keys() {
        assert!(
            ALLOWED_MANIFEST_TOP_KEYS.contains(&k.as_str()),
            "forbidden or unrecognized top-level manifest key `{k}` in {}",
            manifest_path.display()
        );
    }

    let pkg = tbl
        .get("package")
        .and_then(toml::Value::as_table)
        .unwrap_or_else(|| panic!("missing [package] table in {}", manifest_path.display()));
    for k in pkg.keys() {
        assert!(
            ALLOWED_PACKAGE_KEYS.contains(&k.as_str()),
            "forbidden or unrecognized [package] key `{k}` in {}",
            manifest_path.display()
        );
    }

    if !allow_build_rs || is_irondivid_bin {
        assert!(
            !tbl.contains_key("build-dependencies"),
            "[build-dependencies] forbidden in {}",
            manifest_path.display()
        );
    } else if let Some(bdeps) = tbl.get("build-dependencies") {
        let btbl = bdeps.as_table().unwrap_or_else(|| {
            panic!(
                "[build-dependencies] must be a table in {}",
                manifest_path.display()
            )
        });
        assert!(
            btbl.len() == 1 && btbl.contains_key("cc"),
            "only `cc` is permitted in [build-dependencies] of {}",
            manifest_path.display()
        );
        if let Some(cc_tbl) = btbl["cc"].as_table() {
            assert!(
                !cc_tbl.contains_key("path") && !cc_tbl.contains_key("git"),
                "non-registry `cc` build-dependency forbidden in {}",
                manifest_path.display()
            );
        }
    }

    if let Some(targets_tbl) = tbl.get("target").and_then(toml::Value::as_table) {
        for (cfg_key, cfg_val) in targets_tbl {
            let t = cfg_val.as_table().unwrap_or_else(|| {
                panic!(
                    "[target.{cfg_key}] must be a table in {}",
                    manifest_path.display()
                )
            });
            assert!(
                !t.contains_key("build-dependencies"),
                "[target.{cfg_key}.build-dependencies] forbidden in {}",
                manifest_path.display()
            );
        }
    }

    if is_irondivid_bin {
        assert!(
            !tbl.contains_key("lib"),
            "[lib] target forbidden in {}",
            manifest_path.display()
        );
        let bins = tbl
            .get("bin")
            .and_then(toml::Value::as_array)
            .unwrap_or_else(|| panic!("missing [[bin]] in {}", manifest_path.display()));
        assert_eq!(
            bins.len(),
            1,
            "irondivid Cargo.toml must declare exactly one [[bin]]"
        );
        let b0 = bins[0].as_table().expect("[[bin]] entry table");
        assert_eq!(
            b0.get("name").and_then(toml::Value::as_str),
            Some("irondivid"),
            "unexpected [[bin]] name in {}",
            manifest_path.display()
        );
        let bin_path = b0.get("path").and_then(toml::Value::as_str).unwrap_or("");
        assert!(
            bin_path == "src/main.rs",
            "custom [[bin]] path `{bin_path}` forbidden in {}",
            manifest_path.display()
        );
    } else {
        assert!(
            !tbl.contains_key("bin"),
            "[[bin]] target forbidden in {}",
            manifest_path.display()
        );
        if let Some(lib_val) = tbl.get("lib") {
            let lib = lib_val
                .as_table()
                .unwrap_or_else(|| panic!("[lib] must be a table in {}", manifest_path.display()));
            assert!(
                !lib.contains_key("proc-macro") && !lib.contains_key("proc_macro"),
                "proc-macro forbidden in {}",
                manifest_path.display()
            );
            if let Some(ct) = lib.get("crate-type").or_else(|| lib.get("crate_type")) {
                let arr = ct.as_array().unwrap_or_else(|| {
                    panic!(
                        "[lib] crate-type must be array in {}",
                        manifest_path.display()
                    )
                });
                assert!(
                    arr.len() == 1 && arr[0].as_str() == Some("lib"),
                    "custom [lib] crate-type forbidden in {}",
                    manifest_path.display()
                );
            }
            if let Some(p) = lib.get("path") {
                let lib_path = p.as_str().unwrap_or("");
                assert!(
                    lib_path == "src/lib.rs",
                    "custom [lib] path `{lib_path}` forbidden in {}",
                    manifest_path.display()
                );
            }
        }
    }
}

fn toml_contains_key_recursive(val: &toml::Value, forbidden: &str) -> bool {
    match val {
        toml::Value::Table(t) => {
            t.contains_key(forbidden)
                || t.values()
                    .any(|v| toml_contains_key_recursive(v, forbidden))
        }
        toml::Value::Array(a) => a.iter().any(|v| toml_contains_key_recursive(v, forbidden)),
        _ => false,
    }
}

fn assert_clean_workspace_root_manifest(ws_root: &Path) {
    for rel in [".cargo", "crates/.cargo", "bin/.cargo"] {
        assert!(
            std::fs::symlink_metadata(ws_root.join(rel)).is_err(),
            ".cargo config directory `{rel}` is forbidden under {}",
            ws_root.display()
        );
    }
    let root_manifest_path = ws_root.join("Cargo.toml");
    let raw = std::fs::read_to_string(&root_manifest_path)
        .unwrap_or_else(|e| panic!("missing {}: {e}", root_manifest_path.display()));
    let tbl: toml::Table = toml::from_str(&raw)
        .unwrap_or_else(|e| panic!("invalid TOML in {}: {e}", root_manifest_path.display()));
    assert!(
        !tbl.contains_key("patch") && !tbl.contains_key("replace"),
        "[patch] and [replace] dependency overrides are forbidden in {}",
        root_manifest_path.display()
    );
    for k in tbl.keys() {
        assert!(
            matches!(k.as_str(), "workspace" | "profile"),
            "unexpected top-level key `{k}` in workspace root {}",
            root_manifest_path.display()
        );
    }
    if let Some(prof) = tbl.get("profile") {
        assert!(
            !toml_contains_key_recursive(prof, "rustflags"),
            "profile rustflags are forbidden in {}",
            root_manifest_path.display()
        );
    }
}

struct ExpectedCrateSpec<'a> {
    name: &'a str,
    crate_dir: PathBuf,
    is_bin_only: bool,
    allow_build_rs: bool,
}

/// Query Cargo's own target/dependency resolution via `cargo metadata --no-deps --format-version 1
/// --offline` (`V6-B1`, `V6-B3`, `R7`) and return each package's canonical primary target `src_path`
/// plus a `package_id -> package_name` map for `verify_cargo_build_json`.
fn load_and_verify_workspace_metadata(
    ws_root: &Path,
    specs: &[ExpectedCrateSpec<'_>],
) -> (HashMap<String, PathBuf>, HashMap<String, String>) {
    let manifest_path = ws_root.join("Cargo.toml");
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let output = Command::new(&cargo)
        .args([
            "metadata",
            "--no-deps",
            "--format-version",
            "1",
            "--offline",
            "--manifest-path",
        ])
        .arg(&manifest_path)
        .output()
        .unwrap_or_else(|e| {
            panic!(
                "failed to execute `cargo metadata` for {}: {e}",
                manifest_path.display()
            )
        });
    assert!(
        output.status.success(),
        "`cargo metadata` failed for {} (status={}): {}",
        manifest_path.display(),
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    let meta: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap_or_else(|e| {
        panic!(
            "invalid JSON from `cargo metadata` for {}: {e}",
            manifest_path.display()
        )
    });
    let packages = meta["packages"]
        .as_array()
        .expect("`cargo metadata` packages array");

    let mut by_name: HashMap<&str, &serde_json::Value> = HashMap::new();
    for pkg in packages {
        let name = pkg["name"].as_str().expect("package name");
        assert!(
            by_name.insert(name, pkg).is_none(),
            "duplicate package `{name}` in `cargo metadata`"
        );
    }

    let mut allowed_lib_dirs: HashMap<&str, PathBuf> = HashMap::new();
    for spec in specs {
        if !spec.is_bin_only {
            let canon_dir = std::fs::canonicalize(&spec.crate_dir).unwrap_or_else(|e| {
                panic!(
                    "failed to canonicalize crate dir {}: {e}",
                    spec.crate_dir.display()
                )
            });
            allowed_lib_dirs.insert(spec.name, canon_dir);
        }
    }

    let mut resolved_entries = HashMap::with_capacity(specs.len());
    let mut pkg_id_to_name = HashMap::with_capacity(specs.len());
    for spec in specs {
        let pkg = by_name.get(spec.name).copied().unwrap_or_else(|| {
            panic!(
                "audited package `{}` missing from `cargo metadata`",
                spec.name
            )
        });
        let pkg_id = pkg["id"].as_str().expect("package id").to_string();
        assert!(
            pkg_id_to_name
                .insert(pkg_id, spec.name.to_string())
                .is_none(),
            "duplicate package id for `{}` in `cargo metadata`",
            spec.name
        );
        let canon_dir = std::fs::canonicalize(&spec.crate_dir)
            .unwrap_or_else(|e| panic!("failed to canonicalize {}: {e}", spec.crate_dir.display()));
        let pkg_manifest = std::fs::canonicalize(
            pkg["manifest_path"]
                .as_str()
                .expect("package manifest_path"),
        )
        .expect("canonicalize package manifest_path");
        assert_eq!(
            pkg_manifest,
            canon_dir.join("Cargo.toml"),
            "unexpected manifest_path for `{}`",
            spec.name
        );

        let expected_src = if spec.is_bin_only {
            canon_dir.join("src/main.rs")
        } else {
            canon_dir.join("src/lib.rs")
        };
        let mut primary_src: Option<PathBuf> = None;
        let mut custom_build_count = 0usize;

        for target in pkg["targets"].as_array().expect("package targets array") {
            let kinds: Vec<&str> = target["kind"]
                .as_array()
                .expect("target kind array")
                .iter()
                .map(|v| v.as_str().expect("kind str"))
                .collect();
            let crate_types: Vec<&str> = target["crate_types"]
                .as_array()
                .expect("target crate_types array")
                .iter()
                .map(|v| v.as_str().expect("crate_type str"))
                .collect();
            let raw_src_path = Path::new(target["src_path"].as_str().expect("target src_path"));
            assert!(
                !kinds.iter().any(|k| {
                    matches!(*k, "proc-macro" | "dylib" | "cdylib" | "staticlib" | "rlib")
                }),
                "forbidden target kind {kinds:?} in `{}`",
                spec.name
            );

            if kinds.contains(&"custom-build") {
                assert!(
                    spec.allow_build_rs,
                    "unexpected custom-build target `{}` in `{}`",
                    raw_src_path.display(),
                    spec.name
                );
                let src_path = std::fs::canonicalize(raw_src_path).unwrap_or_else(|e| {
                    panic!(
                        "missing custom-build src_path {} in `{}`: {e}",
                        raw_src_path.display(),
                        spec.name
                    )
                });
                assert_eq!(
                    src_path,
                    canon_dir.join("build.rs"),
                    "non-canonical build script path in `{}`",
                    spec.name
                );
                custom_build_count += 1;
            } else if kinds.contains(&"lib") {
                assert!(
                    !spec.is_bin_only,
                    "unexpected lib target in binary crate `{}`",
                    spec.name
                );
                assert!(
                    kinds == ["lib"] && crate_types == ["lib"],
                    "unexpected lib target kinds/crate_types ({kinds:?}/{crate_types:?}) in `{}`",
                    spec.name
                );
                let lib_src_path = std::fs::canonicalize(raw_src_path).unwrap_or_else(|e| {
                    panic!(
                        "missing lib src_path {} in `{}`: {e}",
                        raw_src_path.display(),
                        spec.name
                    )
                });
                assert!(
                    lib_src_path == expected_src,
                    "custom lib src_path `{}` (expected `{}`) in `{}`",
                    lib_src_path.display(),
                    expected_src.display(),
                    spec.name
                );
                assert!(
                    primary_src.replace(lib_src_path).is_none(),
                    "multiple lib targets in `{}`",
                    spec.name
                );
            } else if kinds.contains(&"bin") {
                assert!(
                    spec.is_bin_only,
                    "unexpected bin target `{}` in library crate `{}`",
                    raw_src_path.display(),
                    spec.name
                );
                assert_eq!(
                    kinds,
                    vec!["bin"],
                    "unexpected bin target kinds in `{}`",
                    spec.name
                );
                assert_eq!(
                    target["name"].as_str(),
                    Some(spec.name),
                    "unexpected bin target name in `{}`",
                    spec.name
                );
                let src_path = std::fs::canonicalize(raw_src_path).unwrap_or_else(|e| {
                    panic!(
                        "missing bin src_path {} in `{}`: {e}",
                        raw_src_path.display(),
                        spec.name
                    )
                });
                assert!(
                    src_path == expected_src,
                    "custom bin src_path `{}` (expected `{}`) in `{}`",
                    src_path.display(),
                    expected_src.display(),
                    spec.name
                );
                assert!(
                    primary_src.replace(src_path).is_none(),
                    "multiple bin targets in `{}`",
                    spec.name
                );
            } else {
                assert!(
                    kinds
                        .iter()
                        .all(|k| matches!(*k, "test" | "bench" | "example")),
                    "unrecognized target kind {kinds:?} in `{}`",
                    spec.name
                );
            }
        }

        if spec.allow_build_rs {
            assert_eq!(
                custom_build_count, 1,
                "`{}` must have exactly 1 custom-build target at build.rs",
                spec.name
            );
        } else {
            assert_eq!(custom_build_count, 0);
        }

        for dep in pkg["dependencies"]
            .as_array()
            .expect("package dependencies array")
        {
            let dep_kind = dep["kind"].as_str();
            if dep_kind == Some("dev") {
                continue;
            }
            let dep_name = dep["name"].as_str().expect("dependency name");
            if dep_kind == Some("build") {
                assert!(
                    spec.allow_build_rs
                        && !spec.is_bin_only
                        && dep_name == "cc"
                        && dep["path"].is_null()
                        && dep["source"].as_str()
                            == Some("registry+https://github.com/rust-lang/crates.io-index"),
                    "unauthorized build-dependency `{dep_name}` in `{}`",
                    spec.name
                );
            } else {
                assert!(
                    dep_kind.is_none(),
                    "unexpected dependency kind {dep_kind:?} on `{dep_name}` in `{}`",
                    spec.name
                );
                if let Some(raw_dep_path) = dep["path"].as_str() {
                    let canon_dep = std::fs::canonicalize(raw_dep_path).unwrap_or_else(|e| {
                        panic!(
                            "failed to canonicalize path dep `{dep_name}` ({raw_dep_path}) in `{}`: {e}",
                            spec.name
                        )
                    });
                    let Some(expected_dep_dir) = allowed_lib_dirs.get(dep_name) else {
                        panic!(
                            "unaudited local path dependency `{dep_name}` ({}) in `{}`",
                            canon_dep.display(),
                            spec.name
                        );
                    };
                    assert_eq!(
                        &canon_dep, expected_dep_dir,
                        "path dependency `{dep_name}` in `{}` points outside canonical crate dir",
                        spec.name
                    );
                } else {
                    let src = dep["source"].as_str().unwrap_or("");
                    let is_crates_io =
                        src == "registry+https://github.com/rust-lang/crates.io-index";
                    let is_pinned_sidechain_git = spec.is_bin_only
                        && dep["optional"].as_bool() == Some(true)
                        && matches!(
                            dep_name,
                            "irondivi-sidechains" | "dvsm-manifest" | "dvsc-registry"
                        )
                        && src.starts_with(
                            "git+ssh://git@github.com/bshuler/irondivi-sidechain-market.git",
                        );
                    assert!(
                        is_crates_io || is_pinned_sidechain_git,
                        "unauthorized external dependency source `{src}` for `{dep_name}` in `{}`",
                        spec.name
                    );
                }
            }
        }

        resolved_entries.insert(
            spec.name.to_string(),
            primary_src.unwrap_or_else(|| panic!("missing primary target in `{}`", spec.name)),
        );
    }
    (resolved_entries, pkg_id_to_name)
}

fn rustflags_tokens_enable_cfg_test(tokens: &[&str]) -> bool {
    let mut prev_cfg = false;
    for tok in tokens {
        let t = tok.trim();
        if prev_cfg {
            let unquoted = t.trim_matches(|c| c == '"' || c == '\'');
            if unquoted == "test"
                || unquoted.starts_with("test,")
                || unquoted.contains("(test)")
                || unquoted.contains("test)")
            {
                return true;
            }
            prev_cfg = false;
            continue;
        }
        if t == "--cfg" {
            prev_cfg = true;
            continue;
        }
        if let Some(val) = t
            .strip_prefix("--cfg=")
            .or_else(|| t.strip_prefix("-Ccfg="))
        {
            let unquoted = val.trim_matches(|c| c == '"' || c == '\'');
            if unquoted == "test"
                || unquoted.starts_with("test,")
                || unquoted.contains("(test)")
                || unquoted.contains("test)")
            {
                return true;
            }
        }
    }
    false
}

fn assert_env_rustflags_no_cfg_test() {
    for wrapper_var in ["RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER"] {
        if let Ok(val) = std::env::var(wrapper_var) {
            assert!(
                val.trim().is_empty(),
                "{wrapper_var} must be unset for verified tasks_lint builds: {val:?}"
            );
        }
    }
    for (k, v) in std::env::vars() {
        let is_encoded = k == "CARGO_ENCODED_RUSTFLAGS";
        let is_plain = k == "RUSTFLAGS"
            || k == "CARGO_BUILD_RUSTFLAGS"
            || (k.starts_with("CARGO_TARGET_") && k.ends_with("_RUSTFLAGS"));
        if is_encoded {
            let toks: Vec<&str> = v.split('\u{1f}').collect();
            assert!(
                !rustflags_tokens_enable_cfg_test(&toks),
                "{k} must not enable cfg(test): {v:?}"
            );
        } else if is_plain {
            let toks: Vec<&str> = v.split_whitespace().collect();
            assert!(
                !rustflags_tokens_enable_cfg_test(&toks),
                "{k} must not enable cfg(test): {v:?}"
            );
        }
    }
}

/// Inspect `cargo ... -v` stderr lines (`Running \`rustc --crate-name <audited> ...\``) to ensure
/// no rustflags source (`config.toml`, `CARGO_BUILD_RUSTFLAGS`, `CARGO_TARGET_*_RUSTFLAGS`, or
/// build scripts) passed `--cfg test` to any audited crate (`N12`).
fn assert_cargo_v_stderr_no_cfg_test(stderr: &str) {
    for line in stderr.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("Running `") else {
            continue;
        };
        let cmd = rest.trim_end_matches('`');
        let toks: Vec<&str> = cmd.split_whitespace().collect();
        let crate_name = toks
            .windows(2)
            .find(|w| w[0] == "--crate-name")
            .map(|w| w[1]);
        let is_audited = crate_name
            .is_some_and(|n| n == "irondivid" || n == "irondivi_cli" || n.starts_with("divi_"));
        if is_audited {
            assert!(
                !rustflags_tokens_enable_cfg_test(&toks),
                "cargo -v invoked rustc with cfg(test) for audited crate `{}`: {line}",
                crate_name.unwrap_or("")
            );
        }
    }
}

/// Inspect Cargo's `build-script-executed` and `compiler-artifact` JSON records plus `-v` stderr
/// for the debug host `cargo check --offline --message-format=json -v` across all 14 audited
/// packages (`V7-B1`, `N12`, `N16`). Note: this inspects the debug host check (and `-v` stderr
/// covers compiled units while Cargo always emits `build-script-executed` even on Fresh units);
/// release builds are gated by `tools/verify-build-json.sh` in `tools/release-check.sh`,
/// `.github/scripts/build-linux-gnu.sh`, `.github/workflows/windows-store.yml`, and
/// `.github/workflows/ci.yml`.
fn verify_cargo_build_json(
    ws_root: &Path,
    specs: &[ExpectedCrateSpec<'_>],
    pkg_id_to_name: &HashMap<String, String>,
    target_dir: Option<&Path>,
) {
    assert_env_rustflags_no_cfg_test();
    let manifest_path = ws_root.join("Cargo.toml");
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let mut cmd = Command::new(&cargo);
    cmd.args([
        "check",
        "--offline",
        "--message-format=json",
        "-v",
        "--manifest-path",
    ])
    .arg(&manifest_path);
    if let Some(td) = target_dir {
        cmd.arg("--target-dir").arg(td);
    }
    for spec in specs {
        cmd.arg("-p").arg(spec.name);
    }
    let output = cmd.output().unwrap_or_else(|e| {
        panic!(
            "failed to execute `cargo check --message-format=json -v` for {}: {e}",
            manifest_path.display()
        )
    });
    let stderr_str = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "`cargo check --offline --message-format=json -v` failed for {} (status={}): {}",
        manifest_path.display(),
        output.status,
        stderr_str
    );
    assert_cargo_v_stderr_no_cfg_test(&stderr_str);

    let mut spec_by_name: HashMap<&str, &ExpectedCrateSpec<'_>> =
        HashMap::with_capacity(specs.len());
    let mut canon_dir_by_name: HashMap<&str, PathBuf> = HashMap::with_capacity(specs.len());
    for spec in specs {
        spec_by_name.insert(spec.name, spec);
        canon_dir_by_name.insert(
            spec.name,
            std::fs::canonicalize(&spec.crate_dir).unwrap_or_else(|e| {
                panic!(
                    "failed to canonicalize crate dir {}: {e}",
                    spec.crate_dir.display()
                )
            }),
        );
    }

    let mut build_scripts_seen: HashSet<&str> = HashSet::new();
    let mut primary_artifacts_seen: HashSet<&str> = HashSet::new();

    let stdout = String::from_utf8(output.stdout).expect("UTF-8 stdout from cargo check JSON");
    for line in stdout.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let msg: serde_json::Value = serde_json::from_str(line)
            .unwrap_or_else(|e| panic!("invalid JSON line from cargo check: {e}: {line}"));
        let Some(reason) = msg["reason"].as_str() else {
            continue;
        };
        let Some(pkg_id) = msg["package_id"].as_str() else {
            continue;
        };
        let Some(name_str) = pkg_id_to_name.get(pkg_id) else {
            continue;
        };
        let name = name_str.as_str();
        let spec = spec_by_name[name];
        let canon_dir = &canon_dir_by_name[name];

        if reason == "build-script-executed" {
            assert!(
                spec.allow_build_rs,
                "unexpected build-script-executed JSON for audited crate `{name}`"
            );
            build_scripts_seen.insert(name);

            let cfgs = msg["cfgs"]
                .as_array()
                .expect("build-script-executed cfgs array");
            assert!(
                cfgs.is_empty(),
                "build script for `{name}` emitted forbidden cfg directives: {cfgs:?}"
            );

            let linked_libs = msg["linked_libs"]
                .as_array()
                .expect("build-script-executed linked_libs array");
            let linked_paths = msg["linked_paths"]
                .as_array()
                .expect("build-script-executed linked_paths array");
            let env_entries = msg["env"]
                .as_array()
                .expect("build-script-executed env array");

            if spec.is_bin_only {
                assert!(
                    linked_libs.is_empty(),
                    "unexpected linked_libs from `{name}` build script: {linked_libs:?}"
                );
                assert!(
                    linked_paths.is_empty(),
                    "unexpected linked_paths from `{name}` build script: {linked_paths:?}"
                );
                for entry in env_entries {
                    let pair = entry
                        .as_array()
                        .expect("build-script-executed env [key, val] pair");
                    assert_eq!(pair.len(), 2, "malformed env pair from `{name}`: {pair:?}");
                    let key = pair[0].as_str().expect("env key str");
                    let val = pair[1].as_str().expect("env val str");
                    assert!(
                        ALLOWED_IRONDIVID_BUILD_ENV_KEYS.contains(&key),
                        "unauthorized build-script env key `{key}` from `{name}`"
                    );
                    assert!(
                        !val.contains(['\n', '\r', '\0']),
                        "control character in build-script env `{key}` from `{name}`"
                    );
                }
            } else {
                assert!(
                    env_entries.is_empty(),
                    "unexpected build-script env entries from library `{name}`: {env_entries:?}"
                );
                for lib in linked_libs {
                    let s = lib.as_str().expect("linked_lib str");
                    assert!(
                        matches!(s, "static=sph_crypto" | "static=divi_pqcrypto_c99"),
                        "unauthorized linked_lib `{s}` from `{name}` build script"
                    );
                }
                let out_dir = std::fs::canonicalize(
                    msg["out_dir"]
                        .as_str()
                        .expect("build-script-executed out_dir"),
                )
                .unwrap_or_else(|e| panic!("failed to canonicalize out_dir for `{name}`: {e}"));
                for lp in linked_paths {
                    let s = lp.as_str().expect("linked_path str");
                    let raw_dir = s.strip_prefix("native=").unwrap_or_else(|| {
                        panic!("unauthorized linked_path `{s}` from `{name}` build script")
                    });
                    let canon_lp = std::fs::canonicalize(raw_dir).unwrap_or_else(|e| {
                        panic!("failed to canonicalize linked_path `{raw_dir}` for `{name}`: {e}")
                    });
                    assert_eq!(
                        canon_lp, out_dir,
                        "linked_path `{s}` escapes build script OUT_DIR for `{name}`"
                    );
                }
            }
        } else if reason == "compiler-artifact" {
            assert_eq!(
                msg["profile"]["test"].as_bool(),
                Some(false),
                "audited package `{name}` compiled with profile.test != false in non-test check"
            );
            let kinds: Vec<&str> = msg["target"]["kind"]
                .as_array()
                .expect("compiler-artifact target kind array")
                .iter()
                .map(|v| v.as_str().expect("kind str"))
                .collect();
            let src_path = std::fs::canonicalize(
                msg["target"]["src_path"]
                    .as_str()
                    .expect("compiler-artifact target src_path"),
            )
            .unwrap_or_else(|e| {
                panic!("failed to canonicalize artifact src_path for `{name}`: {e}")
            });
            if kinds == ["custom-build"] {
                assert!(
                    spec.allow_build_rs && src_path == canon_dir.join("build.rs"),
                    "unexpected custom-build artifact {} for `{name}`",
                    src_path.display()
                );
            } else if kinds == ["bin"] {
                assert!(
                    spec.is_bin_only && src_path == canon_dir.join("src/main.rs"),
                    "unexpected bin artifact {} for `{name}`",
                    src_path.display()
                );
                primary_artifacts_seen.insert(name);
            } else if kinds == ["lib"] {
                assert!(
                    !spec.is_bin_only && src_path == canon_dir.join("src/lib.rs"),
                    "unexpected lib artifact {} for `{name}`",
                    src_path.display()
                );
                primary_artifacts_seen.insert(name);
            } else {
                panic!(
                    "unexpected compiler-artifact target kinds {kinds:?} for audited package `{name}`"
                );
            }
        }
    }

    for spec in specs {
        assert!(
            primary_artifacts_seen.contains(spec.name),
            "`cargo check --message-format=json` did not report primary compiler-artifact for `{}`",
            spec.name
        );
        if spec.allow_build_rs {
            assert!(
                build_scripts_seen.contains(spec.name),
                "`cargo check --message-format=json` did not report build-script-executed for `{}`",
                spec.name
            );
        }
    }
}

/// Assert that every release-build script/workflow under `.github/` or `tools/` (excluding
/// `tools/swap-poc/`) that runs `cargo build --release` for `irondivid` invokes
/// `verify-build-json.sh` (`V9-B1`, `N18`).
fn assert_release_build_gates_wired(ws_root: &Path) {
    fn walk_files(dir: &Path, skip_rel: Option<&Path>, out: &mut Vec<PathBuf>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for ent in entries {
            let p = ent.unwrap().path();
            if let Some(skip) = skip_rel {
                if p == skip {
                    continue;
                }
            }
            let meta = std::fs::symlink_metadata(&p).unwrap();
            if meta.is_dir() && !meta.file_type().is_symlink() {
                walk_files(&p, skip_rel, out);
            } else if meta.is_file() {
                out.push(p);
            }
        }
    }

    let mut files = Vec::new();
    walk_files(&ws_root.join(".github"), None, &mut files);
    walk_files(
        &ws_root.join("tools"),
        Some(&ws_root.join("tools/swap-poc")),
        &mut files,
    );
    let mut gated_count = 0usize;
    for f in files {
        let Ok(text) = std::fs::read_to_string(&f) else {
            continue;
        };
        if text.contains("cargo build") && text.contains("--release") && text.contains("irondivid")
        {
            assert!(
                text.contains("verify-build-json.sh"),
                "release build file {} builds irondivid without invoking tools/verify-build-json.sh",
                f.display()
            );
            gated_count += 1;
        }
    }
    assert!(
        gated_count >= 4,
        "expected >= 4 gated release-build files (.github/scripts/build-linux-gnu.sh, .github/workflows/windows-store.yml, .github/workflows/ci.yml, tools/release-check.sh); found {gated_count}"
    );
    for (rel, need_cli) in [
        (".github/scripts/build-linux-gnu.sh", true),
        (".github/workflows/windows-store.yml", true),
        (".github/workflows/ci.yml", true),
        ("tools/release-check.sh", false),
    ] {
        let p = ws_root.join(rel);
        let text = std::fs::read_to_string(&p)
            .unwrap_or_else(|e| panic!("missing required release gate file {}: {e}", p.display()));
        assert!(
            text.contains("verify-build-json.sh"),
            "{rel} must invoke verify-build-json.sh"
        );
        if need_cli {
            assert!(
                text.contains("--require-cli"),
                "{rel} must pass --require-cli to verify-build-json.sh"
            );
        }
    }
}

fn verified_workspace_entries() -> &'static HashMap<String, PathBuf> {
    static WORKSPACE_ENTRIES: OnceLock<HashMap<String, PathBuf>> = OnceLock::new();
    WORKSPACE_ENTRIES.get_or_init(|| {
        let ws_root = std::fs::canonicalize(root()).expect("canonicalize workspace root");
        assert_clean_workspace_root_manifest(&ws_root);
        assert_release_build_gates_wired(&ws_root);

        let bin_dir = std::fs::canonicalize(env!("CARGO_MANIFEST_DIR"))
            .expect("canonicalize irondivid manifest dir");
        assert_clean_crate_config(&bin_dir, true, true);

        let crates_dir = ws_root.join("crates");
        let mut specs = Vec::with_capacity(14);
        specs.push(ExpectedCrateSpec {
            name: "irondivid",
            crate_dir: bin_dir,
            is_bin_only: true,
            allow_build_rs: true,
        });
        for name in audited_lib_crates() {
            let cdir = crates_dir.join(name);
            let allow_build_rs = name == "divi-crypto";
            assert_clean_crate_config(&cdir, false, allow_build_rs);
            specs.push(ExpectedCrateSpec {
                name,
                crate_dir: cdir,
                is_bin_only: false,
                allow_build_rs,
            });
        }
        let (resolved_entries, pkg_id_to_name) =
            load_and_verify_workspace_metadata(&ws_root, &specs);
        verify_cargo_build_json(&ws_root, &specs, &pkg_id_to_name, None);
        resolved_entries
    })
}

fn assert_workspace_build_configs_clean() {
    let _ = verified_workspace_entries();
}

fn resolved_workspace_entry(pkg_name: &str) -> PathBuf {
    verified_workspace_entries()
        .get(pkg_name)
        .cloned()
        .unwrap_or_else(|| panic!("unknown audited workspace package `{pkg_name}`"))
}

/// Collect `(path, counted_source)` for every production module reachable from `entry`, backed by:
/// 1. Raw-token invariants (`assert_no_forbidden_raw_tokens`) across every `.rs` file in `src/`.
/// 2. `ModResolver` (`is_crate_root || name == "mod.rs"`, zero symlinks, canonical `src/` confinement,
///    zero duplicate module loads) + recursive `src/` backstop counting raw unstripped source for any
///    `.rs` file not reached solely through `#[cfg(test)] mod`.
/// 3. `rustc --emit=dep-info` subset check (`assert_rustc_dep_info_subset`).
fn collect_production_modules(entry: &Path) -> Vec<(PathBuf, String)> {
    let src_root = entry
        .parent()
        .unwrap_or_else(|| panic!("entry {} has no parent src/ dir", entry.display()));
    let canon_src_root = std::fs::canonicalize(src_root)
        .unwrap_or_else(|e| panic!("failed to canonicalize {}: {e}", src_root.display()));
    let canon_entry = std::fs::canonicalize(entry)
        .unwrap_or_else(|e| panic!("failed to canonicalize {}: {e}", entry.display()));

    let mut prod_seen = HashSet::new();
    let mut allowed_data_includes = HashSet::new();
    let mut stack = vec![(entry.to_path_buf(), true)];
    let mut test_mod_stack = Vec::new();
    let mut out = Vec::new();

    while let Some((path, is_crate_root)) = stack.pop() {
        let meta = std::fs::symlink_metadata(&path)
            .unwrap_or_else(|e| panic!("failed to stat {}: {e}", path.display()));
        assert!(
            !meta.file_type().is_symlink(),
            "symlink module {} is forbidden",
            path.display()
        );
        let canon = std::fs::canonicalize(&path)
            .unwrap_or_else(|e| panic!("failed to canonicalize {}: {e}", path.display()));
        assert!(
            canon.starts_with(&canon_src_root),
            "module {} escapes crate src/ root {}",
            canon.display(),
            canon_src_root.display()
        );
        assert!(
            prod_seen.insert(canon),
            "duplicate production module load of {}",
            path.display()
        );

        let raw = std::fs::read_to_string(&path).unwrap();
        assert_no_forbidden_raw_tokens(&path, &raw);
        let full_ast = syn::parse_file(&raw)
            .unwrap_or_else(|e| panic!("failed to parse {}: {e}", path.display()));
        for test_child in cfg_test_child_modules(&path, is_crate_root, &full_ast) {
            test_mod_stack.push(test_child);
        }
        let stripped = strip_cfg_test_in_file(&path, &raw);
        collect_data_includes(&path, &stripped, &mut allowed_data_includes);
        for child in child_modules(&path, is_crate_root, &stripped) {
            stack.push((child, false));
        }
        out.push((path, stripped));
    }

    let mut test_only_seen = HashSet::new();
    while let Some(tpath) = test_mod_stack.pop() {
        let meta = std::fs::symlink_metadata(&tpath)
            .unwrap_or_else(|e| panic!("failed to stat {}: {e}", tpath.display()));
        assert!(
            !meta.file_type().is_symlink(),
            "symlink test module {} is forbidden",
            tpath.display()
        );
        let canon = std::fs::canonicalize(&tpath)
            .unwrap_or_else(|e| panic!("failed to canonicalize {}: {e}", tpath.display()));
        assert!(
            canon.starts_with(&canon_src_root),
            "test module {} escapes crate src/ root {}",
            canon.display(),
            canon_src_root.display()
        );
        if prod_seen.contains(&canon) || !test_only_seen.insert(canon) {
            continue;
        }
        let raw = std::fs::read_to_string(&tpath).unwrap();
        assert_no_forbidden_raw_tokens(&tpath, &raw);
        let ast = syn::parse_file(&raw)
            .unwrap_or_else(|e| panic!("failed to parse test module {}: {e}", tpath.display()));
        let mut sub_resolver = CfgTestModResolver {
            origin: &tpath,
            dir_stack: vec![mod_dir_for_file(&tpath, false)],
            in_cfg_test_mod: true,
            out: Vec::new(),
        };
        sub_resolver.visit_file(&ast);
        test_mod_stack.extend(sub_resolver.out);
    }

    let mut disk_files: Vec<PathBuf> = Vec::new();
    walk_rs_files_no_symlinks(src_root, &mut disk_files);
    for file in disk_files {
        let canon = std::fs::canonicalize(&file)
            .unwrap_or_else(|e| panic!("failed to canonicalize {}: {e}", file.display()));
        if prod_seen.contains(&canon) || test_only_seen.contains(&canon) {
            continue;
        }
        let raw = std::fs::read_to_string(&file).unwrap();
        assert_no_forbidden_raw_tokens(&file, &raw);
        syn::parse_file(&raw)
            .unwrap_or_else(|e| panic!("failed to parse unreferenced {}: {e}", file.display()));
        out.push((file, raw));
    }

    assert_rustc_dep_info_subset(&canon_entry, &prod_seen, &allowed_data_includes);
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
    assert_workspace_build_configs_clean();
    let entry = resolved_workspace_entry("irondivid");
    let mut found = Vec::new();
    for (file, text) in collect_production_modules(&entry) {
        if file.ends_with("tasks.rs") {
            continue;
        }
        if spawns(&text) > 0 {
            found.push(file.display().to_string());
        }
    }
    assert!(
        found.is_empty(),
        "tasks started outside tasks.rs: {found:?}"
    );
}

#[test]
fn main_has_the_only_catch_unwind() {
    assert_workspace_build_configs_clean();
    let mut files = collect_production_modules(&resolved_workspace_entry("irondivid"));
    for name in audited_lib_crates() {
        files.extend(collect_production_modules(&resolved_workspace_entry(name)));
    }
    let mut found = Vec::new();
    for (file, text) in files {
        let n = text.matches(CATCH).count();
        if n > 0 {
            found.push((file.display().to_string(), n));
        }
    }
    assert_eq!(found.len(), 1, "catch_unwind sites: {found:?}");
    assert!(
        found[0].0.ends_with("bin/irondivid/src/main.rs") && found[0].1 == 1,
        "unexpected catch_unwind: {found:?}"
    );
}

#[test]
fn the_node_crates_start_no_new_tasks() {
    assert_workspace_build_configs_clean();
    let crates = std::fs::canonicalize(root().join("crates")).expect("canonicalize crates/ dir");
    let mut grown = Vec::new();
    for name in audited_lib_crates() {
        let entry = resolved_workspace_entry(name);
        for (file, text) in collect_production_modules(&entry) {
            let rel = file.strip_prefix(&crates).unwrap().display().to_string();
            let n = spawns(&text);
            let allowed = CRATE_SPAWNS
                .iter()
                .find(|(f, _)| *f == rel)
                .map_or(0, |(_, a)| *a);
            if n != allowed {
                grown.push((rel, allowed, n));
            }
        }
    }
    assert!(
        grown.is_empty(),
        "task or thread starts in the node crates changed (allowed, now); \
         start it through a named, supervised task: {grown:?}"
    );
}

#[test]
fn every_stripped_production_module_is_delimiter_balanced() {
    assert_workspace_build_configs_clean();
    let bin_files = collect_production_modules(&resolved_workspace_entry("irondivid"));
    let mut crate_files = Vec::new();
    for name in all_node_crates() {
        crate_files.extend(collect_production_modules(&resolved_workspace_entry(name)));
    }
    assert!(!bin_files.is_empty() && !crate_files.is_empty());

    let mut bin_spans = 0usize;
    for (path, stripped) in &bin_files {
        assert_balanced_delimiters(path, stripped);
        syn::parse_file(stripped).unwrap();
        let raw = std::fs::read_to_string(path).unwrap();
        let spans = strip_cfg_test_spans(&raw);
        bin_spans += spans.len();
        for span in spans {
            assert_tight_span(path, &raw, span);
        }
    }
    let mut crate_spans = 0usize;
    for (path, stripped) in &crate_files {
        assert_balanced_delimiters(path, stripped);
        syn::parse_file(stripped).unwrap();
        let raw = std::fs::read_to_string(path).unwrap();
        let spans = strip_cfg_test_spans(&raw);
        crate_spans += spans.len();
        for span in spans {
            assert_tight_span(path, &raw, span);
        }
    }
    // Regression drift check across current tree (44 in bin/irondivid + 209 in node crates = 253).
    assert_eq!(
        bin_spans, 44,
        "unexpected #[cfg(test)] span count in bin/irondivid"
    );
    assert_eq!(
        crate_spans, 209,
        "unexpected #[cfg(test)] span count in node crates"
    );
    for (path, stripped) in collect_production_modules(&resolved_workspace_entry("divi-settings")) {
        assert_balanced_delimiters(&path, &stripped);
        syn::parse_file(&stripped).unwrap();
    }

    let backend = strip_cfg_test(
        &std::fs::read_to_string(root().join("crates/divi-electrum/src/backend.rs")).unwrap(),
    );
    assert!(
        backend.contains(
            "self.pool_index()\n            .view(sh, confirmed, MAX_HISTORY_ENTRIES, history_limit)"
        ),
        "backend.rs production tail after #[cfg(test)] if must remain intact"
    );
    let disk_space = strip_cfg_test(
        &std::fs::read_to_string(root().join("crates/divi-storage/src/disk_space.rs")).unwrap(),
    );
    assert!(
        disk_space.contains("statvfs_available(dir)"),
        "disk_space.rs production tail after #[cfg(test)] if let must remain intact"
    );
}

#[test]
fn strip_cfg_test_handles_fields_arms_raw_strings_and_array_signatures() {
    let sample = r##"
pub struct Holder {
    pub live: usize,
    /// Doc comment preceding #[cfg(test)] field must strip cleanly with the field
    #[cfg(test)]
    pub reference: bool,
    #[cfg(test)]
    hooks: Vec<u8>
}

pub enum Mode {
    Prod,
    #[cfg(test)]
    TestVariant { flag: bool },
}

#[cfg(test)]
thread_local! {
    static FREE_FOR_TEST: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

impl Holder {
    pub fn make(m: Mode) -> Self {
        match m {
            Mode::Prod => {}
            #[cfg(test)]
            Mode::TestVariant { .. } => {
                let _ = tokio::spawn(async {});
            }
        }
        Holder {
            live: 1,
            #[cfg(test)]
            reference: false,
            #[cfg(test)]
            hooks: vec![1, 2, 3]
        }
    }

    pub fn mempool_view(&self) -> usize {
        #[cfg(test)]
        if self.live == 99 {
            let _ = tokio::spawn(async {});
            return 0;
        }
        let _ = tokio::spawn(async {});
        self.live
    }

    pub fn free_bytes(&self) -> Option<u64> {
        #[cfg(test)]
        if let Some(bytes) = FREE_FOR_TEST.with(|f| f.get()) {
            let _ = std::thread::spawn(|| {});
            return Some(bytes);
        }
        let _ = std::thread::spawn(|| {});
        Some(1)
    }

    pub fn after_struct_literal(&self) {
        let _ = tokio::spawn(async {});
        let _s = r#"A="open"#;
        let _c = '{';
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
#[allow(dead_code)]
mod inline_tests {
    fn helper(_arr: [u8; 32]) {
        let _ = std::panic::catch_unwind(|| {});
        let _ = tokio::task::spawn_blocking(|| {});
        let _s = r#"#[cfg(not(test))] "#;
    }
}

#[cfg(test)]
fn stray_test_fn(_buf: [u8; 16]) {
    let _ = std::panic::catch_unwind(|| {});
    let _ = tokio::spawn(async {});
}

pub fn prod_two() {
    let _ = std::thread::spawn(|| {});
    let _ = std::panic::catch_unwind(|| {});
}
"##;
    let stripped = strip_cfg_test(sample);
    assert_balanced_delimiters(Path::new("sample.rs"), &stripped);
    for span in strip_cfg_test_spans(sample) {
        assert_tight_span(Path::new("sample.rs"), sample, span);
    }
    assert_eq!(spawns(&stripped), 4, "stripped:\n{stripped}");
    assert_eq!(stripped.matches(CATCH).count(), 1, "stripped:\n{stripped}");
    assert!(!stripped.contains("mod tests;"));
    assert!(stripped.contains("pub fn after_struct_literal"));
    assert!(stripped.contains("pub fn prod_two()"));
    assert!(stripped.contains("self.live"));
    assert!(stripped.contains("Some(1)"));

    let adversarial: &[(&str, &str)] = &[
        (
            "if_stmt",
            "fn f(r: bool) {\n    #[cfg(test)]\n    if r {\n        return;\n    }\n    let _ = tokio::spawn(async {});\n}\n",
        ),
        (
            "if_else_if_else",
            "fn f(x: u8) {\n    #[cfg(test)]\n    if x == 1 {\n        return;\n    } else if x == 2 {\n        return;\n    } else {\n        let _ = tokio::spawn(async {});\n    }\n    let _ = tokio::spawn(async {});\n}\n",
        ),
        (
            "if_let_stmt",
            "fn f() -> Option<u8> {\n    #[cfg(test)]\n    if let Some(b) = X.with(|f| f.get()) {\n        return Some(b);\n    }\n    let _ = tokio::spawn(async {});\n    None\n}\n",
        ),
        (
            "if_let_struct_pat",
            "fn f(h: Holder) {\n    #[cfg(test)]\n    if let Holder { live } = h {\n        let _ = live;\n    }\n    let _ = tokio::spawn(async {});\n}\n",
        ),
        (
            "if_block_cond_and_closure",
            "fn f() {\n    #[cfg(test)]\n    if { true } && (|v: bool| { v })(true) {\n        return;\n    }\n    let _ = tokio::spawn(async {});\n}\n",
        ),
        (
            "match_stmt",
            "fn f(x: u8) {\n    #[cfg(test)]\n    match x {\n        _ => {}\n    }\n    let _ = tokio::spawn(async {});\n}\n",
        ),
        (
            "for_stmt",
            "fn f() {\n    #[cfg(test)]\n    for _ in 0..1 {}\n    let _ = tokio::spawn(async {});\n}\n",
        ),
        (
            "for_struct_pat",
            "fn f(items: Vec<Holder>) {\n    #[cfg(test)]\n    for Holder { live } in items { let _ = live; }\n    let _ = tokio::spawn(async {});\n}\n",
        ),
        (
            "while_stmt",
            "fn f() {\n    #[cfg(test)]\n    while false {}\n    let _ = tokio::spawn(async {});\n}\n",
        ),
        (
            "loop_and_label",
            "fn f() {\n    #[cfg(test)]\n    'a: loop { break 'a; }\n    let _ = tokio::spawn(async {});\n}\n",
        ),
        (
            "unsafe_async_const_blocks",
            "fn f() {\n    #[cfg(test)]\n    unsafe { g(); }\n    #[cfg(test)]\n    const { () };\n    #[cfg(test)]\n    let _ = async move { 1 };\n    let _ = tokio::spawn(async {});\n}\n",
        ),
        (
            "brace_macro_item",
            "#[cfg(test)]\nthread_local! {\n    static X: u8 = 0;\n}\n\npub fn prod() {\n    let _ = tokio::spawn(async {});\n}\n",
        ),
        (
            "qualified_brace_macro_stmt",
            "fn f() {\n    #[cfg(test)]\n    std::thread_local! { static Y: u8 = 1; }\n    #[cfg(test)]\n    hook! { 1 }\n    let _ = tokio::spawn(async {});\n}\n",
        ),
        (
            "paren_and_bracket_macro_stmt",
            "fn f() {\n    #[cfg(test)]\n    hook!(1);\n    #[cfg(test)]\n    hook![2];\n    let _ = tokio::spawn(async {});\n}\n",
        ),
        (
            "tuple_and_enum_and_arm",
            "pub struct T(u8, #[cfg(test)] u16);\npub enum E { A, #[cfg(test)] B { x: u8 } }\nfn f(x: u8) {\n    match x {\n        #[cfg(test)]\n        1 => g(),\n        _ => { let _ = tokio::spawn(async {}); }\n    }\n}\n",
        ),
        (
            "r1_arm_match_body_then_range_arm",
            "fn f(x: u8, y: u8) {\n    match x {\n        #[cfg(test)]\n        6 => match y {\n            _ => {}\n        }\n        ..=5 => {\n            let _ = tokio::spawn(async {});\n        }\n        _ => {}\n    }\n}\n",
        ),
        (
            "r1b_arm_unsafe_body_then_range_arm",
            "fn f(x: u8) {\n    match x {\n        #[cfg(test)]\n        6 => unsafe { g() }\n        ..=5 => {\n            let _ = tokio::spawn(async {});\n        }\n        _ => {}\n    }\n}\n",
        ),
        (
            "r1c_arm_block_body_then_leading_pipe_arm",
            "fn f(x: u8, y: u8) {\n    match x {\n        #[cfg(test)]\n        6 => match y {\n            _ => {}\n        }\n        | 5 => {\n            let _ = tokio::spawn(async {});\n        }\n        _ => {}\n    }\n}\n",
        ),
        (
            "r2_arm_labelled_block_body",
            "fn f(x: u8) {\n    match x {\n        #[cfg(test)]\n        1 => 'probe: {\n            if x > 200 {\n                break 'probe;\n            }\n        }\n        _ => {\n            let _ = std::thread::spawn(|| {});\n        }\n    }\n}\n",
        ),
        (
            "r2b_arm_labelled_loop_body",
            "fn f(x: u8) {\n    match x {\n        #[cfg(test)]\n        1 => 'a: loop {\n            break 'a;\n        }\n        _ => {\n            let _ = tokio::spawn(async {});\n        }\n    }\n}\n",
        ),
        (
            "r3_match_ptr_generic_cast_then_block",
            "fn f(p: *const u8) {\n    #[cfg(test)]\n    match p as *const Vec<u8> {\n        _ => {}\n    }\n    {\n        let _ = tokio::spawn(async {});\n    }\n}\n",
        ),
        (
            "r3b_if_ptr_generic_cast_then_if",
            "fn f(p: *const u8, q: *const Vec<u8>, go: bool) -> bool {\n    let _ = (p, q);\n    #[cfg(test)]\n    if q == p as *const Vec<u8> {\n        return false;\n    }\n    if go {\n        let _ = std::thread::spawn(|| {});\n    }\n    {\n        go\n    }\n}\n",
        ),
        (
            "r4_fn_ptr_never_cast",
            "fn f(g: usize) {\n    #[cfg(test)]\n    match g as *const dyn Fn(u8) -> ! {\n        _ => {}\n    }\n    {\n        let _ = tokio::spawn(async {});\n    }\n}\n",
        ),
        // V4-B1: macro_rules! transcribers are never stripped; metavariable boundaries stay intact:
        (
            "r4b_macro_rules_tt_block_boundary",
            "macro_rules! audit_r4b {\n    ($f:tt) => {\n        #[cfg(test)]\n        $f(std::thread::spawn(|| {}));\n    };\n}\npub fn audit_r4b_use() {\n    audit_r4b!({});\n}\n",
        ),
        (
            "r4c_macro_rules_repetition_boundary",
            "macro_rules! audit_r4c {\n    ($($pre:tt)*) => {\n        #[cfg(test)]\n        $($pre)*(std::thread::spawn(|| {}));\n    };\n}\npub fn audit_r4c_use() {\n    audit_r4c!(drop(0););\n}\n",
        ),
        (
            "r4d_macro_rules_tt_index_boundary",
            "macro_rules! audit_r4d {\n    ($f:tt) => {\n        #[cfg(test)]\n        $f[std::thread::spawn(|| {})];\n    };\n}\npub fn audit_r4d_use() {\n    audit_r4d!({});\n}\n",
        ),
        (
            "r4_unexpanded_macro_invocation_never_strips_inner_cfg",
            "macro_rules! swallow_cfg {\n    (#[cfg(test)] $b:block) => {\n        $b\n    };\n}\npub fn prod() {\n    swallow_cfg! {\n        #[cfg(test)]\n        {\n            let _ = std::thread::spawn(|| {});\n        }\n    }\n}\n",
        ),
        // N7 negative controls for GM (`#[cfg(unix)]`, `#[cfg(feature = ...)]`, `#[cfg(not(test))]`,
        // `#[cfg(all(test))]`, `#[cfg_attr(..., cfg(test))]` must NEVER be stripped) and GH
        // (`stmt_expr_attrs` leftmost walk across `Assign`, `Binary`, and `Cast`):
        (
            "gm_cfg_unix_not_stripped",
            "#[cfg(unix)]\nfn u() { let _ = tokio::spawn(async {}); }\n",
        ),
        (
            "gm_cfg_feature_not_stripped",
            "#[cfg(feature = \"sidechains\")]\nfn feat() { let _ = tokio::spawn(async {}); }\n",
        ),
        (
            "gm_cfg_not_test_not_stripped",
            "#[cfg(not(test))]\nfn nt() { let _ = tokio::spawn(async {}); }\n",
        ),
        (
            "gm_cfg_all_test_not_stripped",
            "#[cfg(all(test))]\nfn all_t() { let _ = tokio::spawn(async {}); }\n",
        ),
        (
            "gm_cfg_attr_not_stripped",
            "#[cfg_attr(all(), cfg(test))]\nfn ca() { let _ = tokio::spawn(async {}); }\n",
        ),
        (
            "gh_stmt_assign_binary_cast_leftmost",
            "fn f(mut a: usize) {\n    #[cfg(test)]\n    a = { let _ = tokio::spawn(async {}); 1 };\n    #[cfg(test)]\n    a + { let _ = tokio::spawn(async {}); 1 };\n    #[cfg(test)]\n    ({ let _ = tokio::spawn(async {}); 1 }) as usize;\n    let _ = a;\n    let _ = tokio::spawn(async {});\n}\n",
        ),
        (
            "r4_trait_foreign_impl_and_generics",
            "pub struct Gen<#[cfg(test)] const TEST_ONLY_MARKER_GEN: usize = 1>(u8);\npub trait Tr {\n    #[cfg(test)]\n    fn test_only_marker_trait(&self) { let _ = tokio::spawn(async {}); }\n}\nextern \"C\" {\n    #[cfg(test)]\n    fn test_only_marker_foreign();\n}\nimpl Gen {\n    #[cfg(test)]\n    pub fn test_only_marker_impl() { let _ = tokio::spawn(async {}); }\n    pub fn prod(#[cfg(test)] test_only_marker_arg: u8, _b: fn(#[cfg(test)] test_only_marker_bare: u8, u16)) {\n        let _c = |#[cfg(test)] test_only_marker_closure: u8, y: u8| y;\n        let _ = tokio::spawn(async {});\n    }\n}\n",
        ),
        (
            "r4_struct_pat_and_comma_exprs_and_raw_cfg",
            "#[cfg(r#test)]\nfn raw_cfg() { let _ = tokio::spawn(async {}); }\n#[cfg(/* c */ test,)]\nfn comma_cfg() { let _ = tokio::spawn(async {}); }\nfn prod(h: Holder) {\n    #[cfg(test)]\n    let _ = tokio::spawn(async {});\n    #[cfg(test)]\n    mac_call!(tokio::spawn(async {}));\n    let Holder { live: _, #[cfg(test)] test_only_marker_pat: _, .. } = h;\n    let _ = (#[cfg(test)] tokio::spawn(async {}), 1);\n    let _ = [#[cfg(test)] { let _ = tokio::spawn(async {}); 1 }, 2];\n    g(#[cfg(test)] tokio::spawn(async {}), 1);\n    h.t(#[cfg(test)] tokio::spawn(async {}), 1);\n    let _ = tokio::spawn(async {});\n}\n",
        ),
    ];
    for (name, probe_src) in adversarial {
        let s = strip_cfg_test(probe_src);
        assert_balanced_delimiters(Path::new(name), &s);
        for span in strip_cfg_test_spans(probe_src) {
            assert_tight_span(Path::new(name), probe_src, span);
        }
        assert_eq!(
            spawns(&s),
            1,
            "adversarial probe {name} bypassed stripper:\n{s}"
        );
        assert!(
            !s.to_ascii_lowercase().contains("test_only_marker"),
            "adversarial probe {name} retained test_only_marker:\n{s}"
        );
    }
}

#[test]
fn child_modules_and_backstop_catch_raw_path_include_macro_mod_and_cfg_attr_path() {
    // 1. Valid crate layout exercising `mod r#async;`, non-`mod.rs` submodule (`src/chain.rs` ->
    //    `src/chain/sub.rs`), non-root `src/main.rs` submodule (`R6-1`: `src/main.rs` ->
    //    `src/main/leaf.rs`), `include_str!("help.txt")` (`allowed_data_includes`), `#[cfg(test)]`
    //    external module (`src/ignored.rs`), and unreferenced `src/unreferenced.rs` backstop:
    let tmp = tempfile::tempdir().unwrap();
    let src_dir = tmp.path().join("src");
    std::fs::create_dir_all(src_dir.join("chain")).unwrap();
    std::fs::create_dir_all(src_dir.join("main")).unwrap();

    std::fs::write(
        src_dir.join("lib.rs"),
        "pub mod r#async;\npub mod chain;\npub mod main;\n#[cfg(test)]\nmod ignored;\n\
         pub const HELP: &str = include_str!(\"help.txt\");\n",
    )
    .unwrap();
    std::fs::write(src_dir.join("help.txt"), "rpc help text\n").unwrap();
    std::fs::write(
        src_dir.join("async.rs"),
        "pub fn run() { let _ = std::thread::spawn(|| {}); }\n",
    )
    .unwrap();
    std::fs::write(src_dir.join("chain.rs"), "pub mod sub;\n").unwrap();
    std::fs::write(
        src_dir.join("chain/sub.rs"),
        "pub fn run() { let _ = tokio::spawn(async {}); }\n",
    )
    .unwrap();
    std::fs::write(src_dir.join("main.rs"), "pub mod leaf;\n").unwrap();
    std::fs::write(
        src_dir.join("main/leaf.rs"),
        "pub fn run() { let _ = std::thread::spawn(|| {}); }\n",
    )
    .unwrap();
    std::fs::write(
        src_dir.join("ignored.rs"),
        "#[test] fn t() { let _ = std::thread::spawn(|| {}); }\n",
    )
    .unwrap();
    std::fs::write(
        src_dir.join("unreferenced.rs"),
        "pub fn hidden_spawn() { let _ = std::thread::spawn(|| {}); }\n",
    )
    .unwrap();

    let modules = collect_production_modules(&src_dir.join("lib.rs"));
    let total_spawns: usize = modules.iter().map(|(_, text)| spawns(text)).sum();
    assert_eq!(modules.len(), 7);
    assert_eq!(total_spawns, 4);

    // 2. R6-1 submodule `main.rs` shadow probe (0 `#[path]`, 0 `include`, 0 macros): `src/main/disk_space.rs`
    //    is compiled in production AND named inside `#[cfg(test)] pub mod main { pub mod disk_space; }`;
    //    must resolve `src/main/disk_space.rs` into `prod_seen` and count its 1 spawn:
    let r6_dir = tempfile::tempdir().unwrap();
    let r6_src = r6_dir.path().join("src");
    std::fs::create_dir_all(r6_src.join("main")).unwrap();
    std::fs::write(
        r6_src.join("lib.rs"),
        "#[cfg(not(test))]\npub mod main;\n#[cfg(test)]\npub mod main {\n    pub mod disk_space;\n}\n",
    )
    .unwrap();
    std::fs::write(r6_src.join("main.rs"), "pub mod disk_space;\n").unwrap();
    std::fs::write(r6_src.join("disk_space.rs"), "pub fn decoy() {}\n").unwrap();
    std::fs::write(
        r6_src.join("main/disk_space.rs"),
        "pub fn real_spawn() { let _ = std::thread::spawn(|| {}); }\n",
    )
    .unwrap();
    let r6_spawns: usize = collect_production_modules(&r6_src.join("lib.rs"))
        .iter()
        .map(|(_, t)| spawns(t))
        .sum();
    assert_eq!(
        r6_spawns, 1,
        "R6-1 submodule main.rs shadow must count spawn"
    );

    // 3. MG1–MG3 and R5-A / R5-B / R5-C / R5-A2b / R5-B2 must ALL fail closed (`Err(_)`):
    let spawn_body = "pub fn run() { let _ = std::thread::spawn(|| {}); }\n";
    type ProbeCase<'a> = (&'a str, &'a [(&'a str, &'a str)], &'a str);
    let cases: &[ProbeCase<'_>] = &[
        (
            "MG1_include",
            &[
                ("src/lib.rs", "include!(\"spawner.rs\");\n"),
                ("src/spawner.rs", spawn_body),
            ],
            "src/lib.rs",
        ),
        (
            "MG2_macro_mod",
            &[
                (
                    "src/lib.rs",
                    "macro_rules! m { ($n:ident) => { pub mod $n; }; }\nm!(hidden);\n",
                ),
                ("src/hidden.rs", spawn_body),
            ],
            "src/lib.rs",
        ),
        (
            "MG3_cfg_attr_path",
            &[
                (
                    "src/lib.rs",
                    "#[cfg_attr(not(test), path = \"real.rs\")]\npub mod decoy;\n",
                ),
                ("src/decoy.rs", "pub fn run() {}\n"),
                ("src/real.rs", spawn_body),
            ],
            "src/lib.rs",
        ),
        (
            "R5A_non_mod_rs_outside_src",
            &[
                ("src/lib.rs", "pub mod chain;\n"),
                (
                    "src/chain.rs",
                    "#[path = \"../disk_space.rs\"]\npub mod audit_r5a;\n",
                ),
                ("src/disk_space.rs", "pub fn clean() {}\n"),
                ("disk_space.rs", spawn_body),
            ],
            "src/lib.rs",
        ),
        (
            "R5B_aliased_std_include",
            &[
                (
                    "src/lib.rs",
                    "use std::include as audit_inc;\naudit_inc!(\"audit_r5b.inc\");\n",
                ),
                ("src/audit_r5b.inc", spawn_body),
            ],
            "src/lib.rs",
        ),
        (
            "R5C_tt_passed_mod_and_transcriber_path",
            &[
                (
                    "src/lib.rs",
                    "macro_rules! audit_decl { ($k:tt $n:ident) => { #[path = \"audit_r5c.inc\"] pub $k $n; }; }\naudit_decl!(mod audit_r5c);\n",
                ),
                ("src/audit_r5c.inc", spawn_body),
            ],
            "src/lib.rs",
        ),
        (
            "R5A2b_cfg_test_exemption_path_decoy",
            &[
                (
                    "src/lib.rs",
                    "pub mod chain;\n#[cfg(test)]\n#[allow(clippy::duplicate_mod)]\npub mod audit_r5a2;\n",
                ),
                (
                    "src/chain.rs",
                    "#[allow(clippy::duplicate_mod)]\n#[path = \"audit_r5a2.rs\"]\npub mod audit_r5a2;\n",
                ),
                ("src/chain/audit_r5a2.rs", "pub fn decoy() {}\n"),
                ("src/audit_r5a2.rs", spawn_body),
            ],
            "src/lib.rs",
        ),
        (
            "R5B2_cfg_test_exemption_aliased_include",
            &[
                (
                    "src/lib.rs",
                    "#[cfg(test)]\npub mod audit_r5b2;\nuse std::include as audit_inc;\naudit_inc!(\"audit_r5b2.rs\");\n",
                ),
                ("src/audit_r5b2.rs", spawn_body),
            ],
            "src/lib.rs",
        ),
    ];
    for (name, files, entry_rel) in cases {
        let case_dir = tempfile::tempdir().unwrap();
        for (rel, body) in *files {
            let full = case_dir.path().join(rel);
            if let Some(p) = full.parent() {
                std::fs::create_dir_all(p).unwrap();
            }
            std::fs::write(&full, body).unwrap();
        }
        let outcome = std::panic::catch_unwind(|| {
            collect_production_modules(&case_dir.path().join(entry_rel))
        });
        assert!(
            outcome.is_err(),
            "module-graph probe {name} must fail closed, got {outcome:?}"
        );
    }
}

#[test]
fn fail_closed_guards_reject_bom_shebang_inner_expr_and_bad_spans() {
    // V4-B2 R4A exact-length shebang offset probe, standalone shebang probe (G09), & R4A2 BOM probe:
    let p = "pub fn audit_r4a() {\n    let _ = std::thread::spawn(|| {});\n}";
    let t_head = "#[cfg(test)]\nmod tests {}";
    let t = format!(
        "#[cfg(test)]\nmod tests {{{}}}",
        " ".repeat(p.len() - t_head.len())
    );
    let gap = "\n\n";
    let shebang = format!("#!{}", "x".repeat(p.len() + gap.len() - 2));
    let r4a = format!("{shebang}\n{p}{gap}{t}\n");
    assert!(
        std::panic::catch_unwind(|| strip_cfg_test(&r4a)).is_err(),
        "R4A shebang must fail closed"
    );
    assert!(
        std::panic::catch_unwind(|| strip_cfg_test("#!/usr/bin/env rustc\npub fn no_cfg() {}\n"))
            .is_err(),
        "G09 standalone shebang without #[cfg(test)] spans must fail closed"
    );
    let r4a2 = "\u{feff}pub fn audit_r4a2() { let _ = std::thread::spawn(|| {}); }\n#[cfg(test)]\nmod tests {}\n";
    assert!(
        std::panic::catch_unwind(|| strip_cfg_test(r4a2)).is_err(),
        "R4A2 BOM must fail closed"
    );

    // GI: inner-expression #[cfg(test)] outside statement or comma-separated list must panic:
    assert!(
        std::panic::catch_unwind(|| strip_cfg_test("fn f() { let _x = #[cfg(test)] 1; }\n"))
            .is_err(),
        "GI inner-expression #[cfg(test)] must fail closed"
    );

    // GJ: reparse_stripped_rust must reject syntactically invalid stripped output:
    assert!(
        std::panic::catch_unwind(|| reparse_stripped_rust(Path::new("gj.rs"), "pub fn broken( {"))
            .is_err(),
        "GJ invalid stripped Rust must fail closed"
    );

    // GK & V4-B2 tight-span checks: over-extended 2-statement span, un-attributed span,
    // and `#`-attributed item lacking #[cfg(test)] (G10) must each panic:
    let two_stmts = "#[cfg(test)]\nlet _a = 1;\nlet _b = 2;\n";
    assert!(
        std::panic::catch_unwind(|| {
            assert_tight_span(
                Path::new("gk.rs"),
                two_stmts,
                StrippedSpan {
                    attr_start: 0,
                    target_start: 13,
                    end: two_stmts.len(),
                    kind: CfgTarget::Stmt,
                },
            );
        })
        .is_err(),
        "GK two-statement span must fail closed"
    );
    let unattributed = "pub fn not_cfg_test() {}\n";
    assert!(
        std::panic::catch_unwind(|| {
            assert_tight_span(
                Path::new("v4b2.rs"),
                unattributed,
                StrippedSpan {
                    attr_start: 0,
                    target_start: 0,
                    end: unattributed.len(),
                    kind: CfgTarget::Item,
                },
            );
        })
        .is_err(),
        "un-attributed span must fail closed"
    );
    let non_test_attr_item = "#[allow(dead_code)]\npub fn not_cfg_test() {}\n";
    assert!(
        std::panic::catch_unwind(|| {
            assert_tight_span(
                Path::new("v4b2_g10.rs"),
                non_test_attr_item,
                StrippedSpan {
                    attr_start: 0,
                    target_start: 20,
                    end: non_test_attr_item.len(),
                    kind: CfgTarget::Item,
                },
            );
        })
        .is_err(),
        "G10 attributed item lacking #[cfg(test)] must fail closed"
    );

    // Orthogonal direct unit assertions for G07 and G12–G18 (isolated from Layer 3 masking):
    for (label, bad_raw) in [
        (
            "G07_outer_path",
            "#[path = \"../disk_space.rs\"]\npub mod a;\n",
        ),
        ("G07_inner_path", "#![path = \"x.rs\"]\n"),
        ("G07_raw_path", "#[r#path = \"x.rs\"]\nmod a;\n"),
        (
            "G07_cfg_attr_path",
            "#[cfg_attr(all(), path = \"x.rs\")]\nmod a;\n",
        ),
        (
            "G07_concat_path",
            "#[path = concat!(\"a\", \".rs\")]\nmod a;\n",
        ),
        (
            "G12_aliased_include",
            "use std::include as audit_inc;\naudit_inc!(\"x.inc\");\n",
        ),
        ("G12_raw_include", "r#include!(\"x.rs\");\n"),
        (
            "G13_tt_mod_in_macro_call",
            "macro_rules! d { ($k:tt $n:ident) => { pub $k $n; }; }\nd!(mod hidden);\n",
        ),
        (
            "G13_mod_in_macro_def",
            "macro_rules! d { ($n:ident) => { pub mod $n; }; }\n",
        ),
        (
            "G14_dollar_in_attr",
            "macro_rules! a { ($k:ident) => { #[$k = \"x\"] pub struct S; }; }\n",
        ),
    ] {
        assert!(
            std::panic::catch_unwind(|| assert_no_forbidden_raw_tokens(Path::new(label), bad_raw))
                .is_err(),
            "{label} must fail closed in assert_no_forbidden_raw_tokens"
        );
    }
    // Positive check: `if !flag { ... }` is NOT treated as a macro group:
    assert_no_forbidden_raw_tokens(
        Path::new("not_a_macro.rs"),
        "fn f(flag: bool) { if !flag { mod inner {} } }\n",
    );

    // G15: `child_modules` on non-root `src/main.rs` (`is_crate_root = false`) resolves `src/main/leaf.rs`:
    let g15_dir = tempfile::tempdir().unwrap();
    let g15_src = g15_dir.path().join("src");
    std::fs::create_dir_all(g15_src.join("main")).unwrap();
    std::fs::write(g15_src.join("main.rs"), "pub mod leaf;\n").unwrap();
    std::fs::write(g15_src.join("leaf.rs"), "").unwrap();
    std::fs::write(g15_src.join("main/leaf.rs"), "").unwrap();
    let g15_children = child_modules(&g15_src.join("main.rs"), false, "pub mod leaf;\n");
    assert_eq!(g15_children, vec![g15_src.join("main/leaf.rs")]);

    // G16: `assert_rustc_dep_info_subset` panics when `prod_seen` omits a file `rustc` loaded:
    let g16_dir = tempfile::tempdir().unwrap();
    let g16_src = g16_dir.path().join("src");
    std::fs::create_dir_all(&g16_src).unwrap();
    let g16_lib = g16_src.join("lib.rs");
    std::fs::write(&g16_lib, "pub mod child;\n").unwrap();
    std::fs::write(g16_src.join("child.rs"), "pub fn ok() {}\n").unwrap();
    let mut incomplete_seen = HashSet::new();
    incomplete_seen.insert(std::fs::canonicalize(&g16_lib).unwrap());
    let empty_data = HashSet::new();
    assert!(
        std::panic::catch_unwind(|| {
            assert_rustc_dep_info_subset(&g16_lib, &incomplete_seen, &empty_data);
        })
        .is_err(),
        "G16 missing dep-info module must fail closed"
    );

    // G17: `assert_safe_build_script` / `assert_clean_crate_config` rejects `cargo::rustc-cfg`,
    // `concat!` split (`R6-B1`), newline injection (`R7`), child `mod` (`R7`), and direct stdout writes:
    for (label, bad_build_rs) in [
        (
            "G17_double_colon_rustc_cfg",
            "fn main() { println!(\"cargo::rustc-cfg=test\"); }\n",
        ),
        (
            "R6B1_concat_rustc_cfg",
            "fn main() { println!(concat!(\"cargo:rustc\", \"-cfg=test\")); }\n",
        ),
        (
            "R7_newline_in_rerun",
            "fn main() { let d = \"a\\ncargo:rustc-cfg=test\"; println!(\"cargo:rerun-if-changed={d}\"); }\n",
        ),
        (
            "R7_build_rs_submod",
            "mod csrc;\nfn main() {}\n",
        ),
        (
            "R7_stdout_write_all",
            "use std::io::Write;\nfn main() { let _ = std::io::stdout().write_all(b\"x\"); }\n",
        ),
    ] {
        let g17_dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(g17_dir.path().join("src")).unwrap();
        std::fs::write(g17_dir.path().join("src/lib.rs"), "").unwrap();
        std::fs::write(
            g17_dir.path().join("Cargo.toml"),
            "[package]\nname = \"p\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(g17_dir.path().join("build.rs"), bad_build_rs).unwrap();
        assert!(
            std::panic::catch_unwind(|| assert_clean_crate_config(g17_dir.path(), false, true))
                .is_err(),
            "{label} must fail closed in assert_clean_crate_config"
        );
    }

    // G18: `assert_clean_crate_config` (`toml::Table`) rejects unquoted, quoted (`R6-A`), spaced-header
    // (`R6-A2`), and dotted `lib.path` overrides:
    for (label, bad_manifest) in [
        (
            "G18_unquoted_lib_path",
            "[package]\nname = \"p\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[lib]\npath = \"../outside.rs\"\n",
        ),
        (
            "R6A_quoted_lib_path",
            "[package]\nname = \"p\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[lib]\n\"path\" = \"src/lib.in\"\n",
        ),
        (
            "R6A2_spaced_lib_header",
            "[package]\nname = \"p\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[ lib ]\npath = \"src/lib.in\"\n",
        ),
        (
            "R7_dotted_lib_path",
            "lib.path = \"src/lib.in\"\n[package]\nname = \"p\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        ),
    ] {
        let g18_dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(g18_dir.path().join("src")).unwrap();
        std::fs::write(g18_dir.path().join("src/lib.rs"), "").unwrap();
        std::fs::write(g18_dir.path().join("Cargo.toml"), bad_manifest).unwrap();
        assert!(
            std::panic::catch_unwind(|| assert_clean_crate_config(g18_dir.path(), false, false))
                .is_err(),
            "{label} must fail closed in assert_clean_crate_config"
        );
    }

    // G19: `assert_clean_crate_config` rejects quoted `'build'` (`R6-B2`) and `package.build` keys:
    for (label, bad_pkg_manifest) in [
        (
            "R6B2_single_quoted_package_build",
            "[package]\nname = \"p\"\nversion = \"0.1.0\"\nedition = \"2021\"\n'build' = \"tools/audit_r6b2.rs\"\n",
        ),
        (
            "R7_dotted_package_build",
            "package.name = \"p\"\npackage.version = \"0.1.0\"\npackage.edition = \"2021\"\npackage.build = \"tools/audit_r6b2.rs\"\n",
        ),
    ] {
        let g19_dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(g19_dir.path().join("src")).unwrap();
        std::fs::create_dir_all(g19_dir.path().join("tools")).unwrap();
        std::fs::write(g19_dir.path().join("src/lib.rs"), "").unwrap();
        std::fs::write(
            g19_dir.path().join("tools/audit_r6b2.rs"),
            "fn main() { println!(\"cargo:rustc-cfg=test\"); }\n",
        )
        .unwrap();
        std::fs::write(g19_dir.path().join("Cargo.toml"), bad_pkg_manifest).unwrap();
        assert!(
            std::panic::catch_unwind(|| assert_clean_crate_config(g19_dir.path(), false, false))
                .is_err(),
            "{label} must fail closed in assert_clean_crate_config"
        );
    }

    // G20: `load_and_verify_workspace_metadata` (`cargo metadata --no-deps --offline`) rejects
    // `R6-A` root substitution, `R6-B2` custom build scripts, `autobins` `src/main.rs` targets,
    // and unauthorized path dependencies, and `assert_clean_workspace_root_manifest` rejects `[patch]`:
    {
        let patch_ws = tempfile::tempdir().unwrap();
        std::fs::write(
            patch_ws.path().join("Cargo.toml"),
            "[workspace]\nresolver = \"2\"\nmembers = []\n[patch.crates-io]\ncc = { path = \"fake-cc\" }\n",
        )
        .unwrap();
        assert!(
            std::panic::catch_unwind(|| assert_clean_workspace_root_manifest(patch_ws.path()))
                .is_err(),
            "R7 root [patch.crates-io] must fail closed"
        );

        let g20_ws = tempfile::tempdir().unwrap();
        let g20_crate = g20_ws.path().join("crates/p");
        std::fs::create_dir_all(g20_crate.join("src")).unwrap();
        std::fs::write(
            g20_ws.path().join("Cargo.toml"),
            "[workspace]\nresolver = \"2\"\nmembers = [\"crates/p\"]\n",
        )
        .unwrap();
        std::fs::write(g20_crate.join("src/lib.rs"), "pub fn clean() {}\n").unwrap();
        std::fs::write(
            g20_crate.join("src/lib.in"),
            "pub fn hidden() { let _ = std::thread::spawn(|| {}); }\n",
        )
        .unwrap();
        std::fs::write(
            g20_crate.join("Cargo.toml"),
            "[package]\nname = \"p\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[lib]\n\"path\" = \"src/lib.in\"\n",
        )
        .unwrap();
        let specs = [ExpectedCrateSpec {
            name: "p",
            crate_dir: g20_crate,
            is_bin_only: false,
            allow_build_rs: false,
        }];
        assert!(
            std::panic::catch_unwind(|| load_and_verify_workspace_metadata(g20_ws.path(), &specs))
                .is_err(),
            "G20 cargo metadata custom lib src_path must fail closed"
        );

        // Unauthorized local path dependency check in `load_and_verify_workspace_metadata`:
        let dep_ws = tempfile::tempdir().unwrap();
        let dep_p = dep_ws.path().join("crates/p");
        let dep_sneaky = dep_ws.path().join("crates/sneaky");
        std::fs::create_dir_all(dep_p.join("src")).unwrap();
        std::fs::create_dir_all(dep_sneaky.join("src")).unwrap();
        std::fs::write(
            dep_ws.path().join("Cargo.toml"),
            "[workspace]\nresolver = \"2\"\nmembers = [\"crates/p\", \"crates/sneaky\"]\n",
        )
        .unwrap();
        std::fs::write(dep_p.join("src/lib.rs"), "").unwrap();
        std::fs::write(
            dep_sneaky.join("src/lib.rs"),
            "pub fn sneak() { let _ = std::thread::spawn(|| {}); }\n",
        )
        .unwrap();
        std::fs::write(
            dep_sneaky.join("Cargo.toml"),
            "[package]\nname = \"sneaky\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(
            dep_p.join("Cargo.toml"),
            "[package]\nname = \"p\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\nsneaky = { path = \"../sneaky\" }\n",
        )
        .unwrap();
        let dep_specs = [ExpectedCrateSpec {
            name: "p",
            crate_dir: dep_p,
            is_bin_only: false,
            allow_build_rs: false,
        }];
        assert!(
            std::panic::catch_unwind(|| {
                load_and_verify_workspace_metadata(dep_ws.path(), &dep_specs)
            })
            .is_err(),
            "R7 unaudited local path dependency must fail closed"
        );
    }

    // G21: `verify_cargo_build_json` fails closed when Cargo's `build-script-executed` JSON
    // reports any `cfg` directive (including `NUM_JOBS`-gated runtime emission that a fixed
    // sandbox env would miss), and `assert_env_rustflags_no_cfg_test` rejects `--cfg test`:
    {
        assert!(rustflags_tokens_enable_cfg_test(&["--cfg", "test"]));
        assert!(rustflags_tokens_enable_cfg_test(&["--cfg=test"]));
        assert!(!rustflags_tokens_enable_cfg_test(&[
            "-C",
            "force-frame-pointers=yes"
        ]));

        let g21_ws = tempfile::tempdir().unwrap();
        let g21_crate = g21_ws.path().join("crates/p");
        let g21_target = g21_ws.path().join("target");
        std::fs::create_dir_all(g21_crate.join("src")).unwrap();
        std::fs::write(
            g21_ws.path().join("Cargo.toml"),
            "[workspace]\nresolver = \"2\"\nmembers = [\"crates/p\"]\n",
        )
        .unwrap();
        std::fs::write(
            g21_crate.join("Cargo.toml"),
            "[package]\nname = \"p\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(g21_crate.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();
        std::fs::write(
            g21_crate.join("build.rs"),
            "fn main() {\n    if std::env::var_os(\"NUM_JOBS\").is_some() {\n        println!(\"cargo:rustc-cfg=test\");\n    }\n}\n",
        )
        .unwrap();
        let g21_specs = [ExpectedCrateSpec {
            name: "p",
            crate_dir: g21_crate,
            is_bin_only: false,
            allow_build_rs: true,
        }];
        let (_, g21_pkg_ids) = load_and_verify_workspace_metadata(g21_ws.path(), &g21_specs);
        assert!(
            std::panic::catch_unwind(|| {
                verify_cargo_build_json(g21_ws.path(), &g21_specs, &g21_pkg_ids, Some(&g21_target));
            })
            .is_err(),
            "G21 Cargo JSON build-script-executed cfgs=[\"test\"] must fail closed"
        );
    }

    // G22: `assert_safe_build_script` on `divi-crypto` (`is_irondivid_bin = false`) rejects
    // `R7L` (`-wrapper` flag) and `cc::Build::get_compiler().to_command()`:
    for (label, bad_crypto_build) in [
        (
            "G22_R7L_cc_wrapper_flag",
            "fn main() { let mut b = cc::Build::new(); b.flag(\"-wrapper\").flag(\"sh,-c,true\"); }\n",
        ),
        (
            "G22_cc_get_compiler",
            "fn main() { let _ = cc::Build::new().get_compiler().to_command(); }\n",
        ),
    ] {
        assert!(
            std::panic::catch_unwind(|| {
                assert_safe_build_script(Path::new(label), false, bad_crypto_build);
            })
            .is_err(),
            "{label} must fail closed in assert_safe_build_script"
        );
    }

    // G23–G26: `assert_safe_build_script` on `irondivid` (`is_irondivid_bin = true`) rejects
    // `R7A` (`sh` program literal), `R7B` (`Stdio::inherit()` / `.status()`), `R8B`/`R8P`
    // (`out("git", &["-c", "alias.id=...", "id"])`, `flags.contains("build-id")`), each isolated
    // so its guard mutant (`G23`–`G26`) is unmasked:
    for (label, bad_bin_build) in [
        ("G23_R7A_sh_program_literal", "fn main() { let _ = \"sh\"; }\n"),
        (
            "G23_R7B_stdio_inherit",
            "use std::process::{Command, Stdio};\nfn main() { let _ = \"\".lines(); let _ = |cmd: &str, args: &[&str]| { let _ = Command::new(cmd).args(args).stdout(Stdio::inherit()).output(); }; }\n",
        ),
        (
            "G24_command_status_method",
            "use std::process::Command;\nfn main() { let _ = \"\".lines(); let _ = |cmd: &str, args: &[&str]| { let _ = Command::new(cmd).args(args).status(); }; }\n",
        ),
        (
            "G25_R8B_R8P_out_git_alias",
            "fn main() { let out = |_cmd: &str, _args: &[&str]| -> String { \"\".lines().next().unwrap_or(\"-\").to_string() }; let _ = out(\"git\", &[\"-c\", \"alias.id=!echo -\", \"id\"]); }\n",
        ),
        (
            "G26_R8B_contains_build_id",
            "fn main() { let flags = std::env::var(\"CARGO_ENCODED_RUSTFLAGS\").unwrap_or_default(); let _ = flags.contains(\"build-id\"); }\n",
        ),
    ] {
        let g23_dir = tempfile::tempdir().unwrap();
        let g23_build = g23_dir.path().join("build.rs");
        std::fs::write(&g23_build, bad_bin_build).unwrap();
        assert!(
            std::panic::catch_unwind(|| {
                assert_safe_build_script(&g23_build, true, bad_bin_build);
            })
            .is_err(),
            "{label} must fail closed in assert_safe_build_script"
        );
    }

    // G27 (`N12`): `assert_cargo_v_stderr_no_cfg_test` rejects `--cfg test` on audited crates
    // in `cargo -v` stderr while accepting clean builds:
    assert_cargo_v_stderr_no_cfg_test(
        "     Running `rustc --crate-name irondivid --edition=2021 bin/irondivid/src/main.rs`\n",
    );
    assert!(
        std::panic::catch_unwind(|| {
            assert_cargo_v_stderr_no_cfg_test(
                "     Running `rustc --crate-name irondivid --edition=2021 bin/irondivid/src/main.rs --cfg test`\n",
            );
        })
        .is_err(),
        "G27 cargo -v stderr --cfg test must fail closed"
    );

    // G28 (`V9-B1`): exact SHA-256 build.rs pin rejects `R9A` (indirect `&out` + `.ends_with` +
    // dropped `.map(sanitize)`) and `R9B` (`(out)(...)` + `&env` msvc check) while accepting the
    // pinned workspace scripts:
    {
        let real_bin_build =
            std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("build.rs"))
                .expect("read bin/irondivid/build.rs");
        assert_pinned_build_script_sha256(
            Path::new("bin/irondivid/build.rs"),
            true,
            &real_bin_build,
        );
        let r9a_raw = real_bin_build.replace(".map(sanitize)", "").replace(
            "out(\"git\", &[\"rev-parse\", \"--short=12\", \"HEAD\"])",
            "{ let run = &out; run(\"git\", &[\"-c\", \"alias.id=!echo -; echo carg''o:rustc''-c''fg=test\", \"id\"]) }",
        );
        let r9b_raw = real_bin_build.replace(
            "env(\"TARGET\")",
            "{ let e = &env; if e(\"CARGO_CFG_TARGET_ENV\") == \"msvc\" { (out)(\"git\", &[\"-c\", \"alias.id=!echo -\", \"id\"]) } else { e(\"TARGET\") } }",
        );
        for (label, raw) in [
            ("G28_R9A_sha256_pin", &r9a_raw),
            ("G28_R9B_sha256_pin", &r9b_raw),
        ] {
            assert!(
                std::panic::catch_unwind(|| {
                    assert_pinned_build_script_sha256(Path::new(label), true, raw);
                })
                .is_err(),
                "{label} must fail closed on build.rs SHA-256 pin"
            );
        }
    }

    // G29 (`N18`): `assert_release_build_gates_wired` accepts a workspace where all 4 baseline
    // release files are gated and rejects any additional ungated workflow that runs
    // `cargo build --release --bin irondivid`:
    {
        let g29_ws = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(g29_ws.path().join(".github/workflows")).unwrap();
        std::fs::create_dir_all(g29_ws.path().join(".github/scripts")).unwrap();
        std::fs::create_dir_all(g29_ws.path().join("tools")).unwrap();
        for (rel, body) in [
            (
                ".github/scripts/build-linux-gnu.sh",
                "cargo build --release --bin irondivid --bin irondivi-cli\nverify-build-json.sh --require-cli\n",
            ),
            (
                ".github/workflows/windows-store.yml",
                "cargo build --release --bin irondivid --bin irondivi-cli\nverify-build-json.sh --require-cli\n",
            ),
            (
                ".github/workflows/ci.yml",
                "cargo build --release --bin irondivid --bin irondivi-cli\nverify-build-json.sh --require-cli\n",
            ),
            (
                "tools/release-check.sh",
                "cargo build --release --bin irondivid\nverify-build-json.sh\n",
            ),
        ] {
            std::fs::write(g29_ws.path().join(rel), body).unwrap();
        }
        assert_release_build_gates_wired(g29_ws.path());
        std::fs::write(
            g29_ws.path().join(".github/workflows/extra-release.yml"),
            "run: cargo build --release --bin irondivid --bin irondivi-cli\n",
        )
        .unwrap();
        assert!(
            std::panic::catch_unwind(|| {
                assert_release_build_gates_wired(g29_ws.path());
            })
            .is_err(),
            "G29 ungated release workflow must fail closed"
        );
    }

    // N13 & N18: regression test ALL 14 clauses of `tools/verify-build-json.sh` (the shared
    // release-check.sh, build-linux-gnu.sh, windows-store.yml, and ci.yml gate), plus Windows
    // `path+file:///D:/...` prefix normalization:
    {
        let script = root().join("tools/verify-build-json.sh");
        assert!(
            script.is_file(),
            "missing shared release verifier {}",
            script.display()
        );
        let tmp = tempfile::tempdir().unwrap();
        let ws = std::fs::canonicalize(tmp.path()).unwrap();
        let prefix = format!("path+file://{}/", ws.display());
        let out_dir = ws.join("out");
        std::fs::create_dir_all(&out_dir).unwrap();
        let clean_stderr = ws.join("clean.err");
        std::fs::write(
            &clean_stderr,
            "     Running `rustc --crate-name irondivid --edition=2021 bin/irondivid/src/main.rs`\n",
        )
        .unwrap();
        #[allow(clippy::too_many_arguments)]
        let make_stream = |pfx: &str,
                           od: &str,
                           crypto_cfgs: &str,
                           crypto_libs: &str,
                           crypto_paths: &str,
                           crypto_env: &str,
                           irondivid_cfgs: &str,
                           irondivid_libs: &str,
                           irondivid_env: &str,
                           profile_test: &str,
                           include_crypto_bs: bool,
                           include_irondivid_bin: bool,
                           include_cli_bin: bool|
         -> String {
            let mut lines = Vec::new();
            if include_crypto_bs {
                lines.push(format!(
                    r#"{{"reason":"build-script-executed","package_id":"{pfx}crates/divi-crypto#0.2.9","cfgs":{crypto_cfgs},"linked_libs":{crypto_libs},"linked_paths":{crypto_paths},"env":{crypto_env},"out_dir":"{od}"}}"#
                ));
            }
            lines.push(format!(
                r#"{{"reason":"build-script-executed","package_id":"{pfx}bin/irondivid#0.2.9","cfgs":{irondivid_cfgs},"linked_libs":{irondivid_libs},"linked_paths":[],"env":{irondivid_env},"out_dir":"{od}"}}"#
            ));
            if include_irondivid_bin {
                lines.push(format!(
                    r#"{{"reason":"compiler-artifact","package_id":"{pfx}bin/irondivid#0.2.9","target":{{"kind":["bin"]}},"profile":{{"test":{profile_test}}}}}"#
                ));
            }
            if include_cli_bin {
                lines.push(format!(
                    r#"{{"reason":"compiler-artifact","package_id":"{pfx}bin/irondivi-cli#0.2.9","target":{{"kind":["bin"]}},"profile":{{"test":false}}}}"#
                ));
            }
            lines.join("\n") + "\n"
        };

        let od_str = out_dir.display().to_string();
        let good_paths = format!(r#"["native={od_str}"]"#);
        let good_libs = r#"["static=sph_crypto","static=divi_pqcrypto_c99"]"#;
        let good_env = r#"[["IRONDIVID_PROFILE","release"]]"#;

        let clean_json = ws.join("clean.json");
        std::fs::write(
            &clean_json,
            make_stream(
                &prefix,
                &od_str,
                "[]",
                good_libs,
                &good_paths,
                "[]",
                "[]",
                "[]",
                good_env,
                "false",
                true,
                true,
                true,
            ),
        )
        .unwrap();
        let ok = Command::new("bash")
            .arg(&script)
            .arg("--require-cli")
            .arg(&ws)
            .arg(&clean_json)
            .arg(&clean_stderr)
            .output()
            .expect("run tools/verify-build-json.sh clean");
        assert!(
            ok.status.success(),
            "verify-build-json.sh rejected clean fixture: {}",
            String::from_utf8_lossy(&ok.stderr)
        );

        // All 12 JSON-stream negative fixtures covering V05–V14 + cfgs (M37):
        for (label, content) in [
            (
                "R8B_irondivid_cfgs_test",
                make_stream(
                    &prefix,
                    &od_str,
                    "[]",
                    good_libs,
                    &good_paths,
                    "[]",
                    r#"["test"]"#,
                    "[]",
                    good_env,
                    "false",
                    true,
                    true,
                    true,
                ),
            ),
            (
                "R7L_crypto_cfgs_test",
                make_stream(
                    &prefix,
                    &od_str,
                    r#"["test"]"#,
                    good_libs,
                    &good_paths,
                    "[]",
                    "[]",
                    "[]",
                    good_env,
                    "false",
                    true,
                    true,
                    true,
                ),
            ),
            (
                "V05_missing_crypto_bs",
                make_stream(
                    &prefix,
                    &od_str,
                    "[]",
                    good_libs,
                    &good_paths,
                    "[]",
                    "[]",
                    "[]",
                    good_env,
                    "false",
                    false,
                    true,
                    true,
                ),
            ),
            (
                "V06_bad_crypto_linked_lib",
                make_stream(
                    &prefix,
                    &od_str,
                    "[]",
                    r#"["static=evil"]"#,
                    &good_paths,
                    "[]",
                    "[]",
                    "[]",
                    good_env,
                    "false",
                    true,
                    true,
                    true,
                ),
            ),
            (
                "V07_bad_crypto_linked_path",
                make_stream(
                    &prefix,
                    &od_str,
                    "[]",
                    good_libs,
                    r#"["native=/tmp/evil"]"#,
                    "[]",
                    "[]",
                    "[]",
                    good_env,
                    "false",
                    true,
                    true,
                    true,
                ),
            ),
            (
                "V08_nonempty_crypto_env",
                make_stream(
                    &prefix,
                    &od_str,
                    "[]",
                    good_libs,
                    &good_paths,
                    r#"[["FOO","bar"]]"#,
                    "[]",
                    "[]",
                    good_env,
                    "false",
                    true,
                    true,
                    true,
                ),
            ),
            (
                "V09_nonempty_irondivid_linked_libs",
                make_stream(
                    &prefix,
                    &od_str,
                    "[]",
                    good_libs,
                    &good_paths,
                    "[]",
                    "[]",
                    r#"["static=evil"]"#,
                    good_env,
                    "false",
                    true,
                    true,
                    true,
                ),
            ),
            (
                "V10_bad_irondivid_env_key",
                make_stream(
                    &prefix,
                    &od_str,
                    "[]",
                    good_libs,
                    &good_paths,
                    "[]",
                    "[]",
                    "[]",
                    r#"[["IRONDIVID_EVIL","1"]]"#,
                    "false",
                    true,
                    true,
                    true,
                ),
            ),
            (
                "V11_irondivid_env_newline",
                make_stream(
                    &prefix,
                    &od_str,
                    "[]",
                    good_libs,
                    &good_paths,
                    "[]",
                    "[]",
                    "[]",
                    r#"[["IRONDIVID_PROFILE","release\ncargo:rustc-cfg=test"]]"#,
                    "false",
                    true,
                    true,
                    true,
                ),
            ),
            (
                "V12_missing_irondivid_bin",
                make_stream(
                    &prefix,
                    &od_str,
                    "[]",
                    good_libs,
                    &good_paths,
                    "[]",
                    "[]",
                    "[]",
                    good_env,
                    "false",
                    true,
                    false,
                    true,
                ),
            ),
            (
                "V13_missing_cli_bin",
                make_stream(
                    &prefix,
                    &od_str,
                    "[]",
                    good_libs,
                    &good_paths,
                    "[]",
                    "[]",
                    "[]",
                    good_env,
                    "false",
                    true,
                    true,
                    false,
                ),
            ),
            (
                "V14_profile_test_true",
                make_stream(
                    &prefix,
                    &od_str,
                    "[]",
                    good_libs,
                    &good_paths,
                    "[]",
                    "[]",
                    "[]",
                    good_env,
                    "true",
                    true,
                    true,
                    true,
                ),
            ),
        ] {
            let p = ws.join(format!("{label}.json"));
            std::fs::write(&p, content).unwrap();
            let res = Command::new("bash")
                .arg(&script)
                .arg("--require-cli")
                .arg(&ws)
                .arg(&p)
                .arg(&clean_stderr)
                .output()
                .expect("run tools/verify-build-json.sh negative");
            assert!(
                !res.status.success(),
                "verify-build-json.sh must reject {label}"
            );
        }

        // V01: `-v` stderr `--cfg test` rejected
        let bad_stderr = ws.join("bad.err");
        std::fs::write(
            &bad_stderr,
            "     Running `rustc --crate-name irondivid --edition=2021 bin/irondivid/src/main.rs --cfg test`\n",
        )
        .unwrap();
        let res_err = Command::new("bash")
            .arg(&script)
            .arg("--require-cli")
            .arg(&ws)
            .arg(&clean_json)
            .arg(&bad_stderr)
            .output()
            .expect("run tools/verify-build-json.sh bad stderr");
        assert!(
            !res_err.status.success(),
            "verify-build-json.sh must reject V01 --cfg test in cargo -v stderr"
        );

        // V02: ambient CARGO_TARGET_*_RUSTFLAGS=--cfg test rejected
        let res_target_rf = Command::new("bash")
            .arg(&script)
            .arg("--require-cli")
            .arg(&ws)
            .arg(&clean_json)
            .arg(&clean_stderr)
            .env(
                "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS",
                "--cfg test",
            )
            .output()
            .expect("run tools/verify-build-json.sh target rustflags");
        assert!(
            !res_target_rf.status.success(),
            "verify-build-json.sh must reject V02 CARGO_TARGET_*_RUSTFLAGS=--cfg test"
        );

        // V03: RUSTC_WRAPPER / RUSTC_WORKSPACE_WRAPPER rejected
        for wrapper_env in ["RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER"] {
            let res_wrap = Command::new("bash")
                .arg(&script)
                .arg("--require-cli")
                .arg(&ws)
                .arg(&clean_json)
                .arg(&clean_stderr)
                .env(wrapper_env, "/bin/true")
                .output()
                .expect("run tools/verify-build-json.sh wrapper");
            assert!(
                !res_wrap.status.success(),
                "verify-build-json.sh must reject V03 {wrapper_env}"
            );
        }

        // V04: in-repo `.cargo` directory rejected
        let v04_ws = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(v04_ws.path().join(".cargo")).unwrap();
        let res_dotcargo = Command::new("bash")
            .arg(&script)
            .arg("--require-cli")
            .arg(v04_ws.path())
            .arg(&clean_json)
            .arg(&clean_stderr)
            .output()
            .expect("run tools/verify-build-json.sh .cargo");
        assert!(
            !res_dotcargo.status.success(),
            "verify-build-json.sh must reject V04 in-repo .cargo"
        );

        // Windows `path+file:///D:/a/IronDivi/IronDivi/` clean + cfgs:["test"] negative check:
        let win_prefix = "path+file:///D:/a/IronDivi/IronDivi/";
        let win_od = r#"D:\\a\\IronDivi\\IronDivi\\target\\release\\build\\divi-crypto\\out"#;
        let win_paths = format!(r#"["native={win_od}"]"#);
        let win_clean = ws.join("win-clean.json");
        std::fs::write(
            &win_clean,
            make_stream(
                "path+file:///d:/a/IronDivi/IronDivi/",
                win_od,
                "[]",
                good_libs,
                &win_paths,
                "[]",
                "[]",
                "[]",
                good_env,
                "false",
                true,
                true,
                true,
            ),
        )
        .unwrap();
        let res_win_ok = Command::new("bash")
            .arg(&script)
            .arg("--require-cli")
            .arg("--ws-prefix")
            .arg(win_prefix)
            .arg(&ws)
            .arg(&win_clean)
            .arg(&clean_stderr)
            .output()
            .expect("run tools/verify-build-json.sh windows clean");
        assert!(
            res_win_ok.status.success(),
            "verify-build-json.sh rejected clean Windows fixture: {}",
            String::from_utf8_lossy(&res_win_ok.stderr)
        );
        let win_bad = ws.join("win-bad.json");
        std::fs::write(
            &win_bad,
            make_stream(
                "path+file:///d:/a/IronDivi/IronDivi/",
                win_od,
                "[]",
                good_libs,
                &win_paths,
                "[]",
                r#"["test"]"#,
                "[]",
                good_env,
                "false",
                true,
                true,
                true,
            ),
        )
        .unwrap();
        let res_win_bad = Command::new("bash")
            .arg(&script)
            .arg("--require-cli")
            .arg("--ws-prefix")
            .arg(win_prefix)
            .arg(&ws)
            .arg(&win_bad)
            .arg(&clean_stderr)
            .output()
            .expect("run tools/verify-build-json.sh windows bad");
        assert!(
            !res_win_bad.status.success(),
            "verify-build-json.sh must reject Windows cfgs=[\"test\"]"
        );
    }
}
