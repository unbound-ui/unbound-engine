use std::collections::BTreeSet;

use proc_macro::TokenStream;
use proc_macro2::{Span, TokenStream as TokenStream2, TokenTree};
use quote::{ToTokens, format_ident, quote};
use syn::ext::IdentExt;
use syn::parse::{Parse, ParseStream};
use syn::spanned::Spanned;
use syn::{
    Attribute, Data, DataEnum, DeriveInput, Error, Expr, ExprGroup, ExprLit, ExprParen, ExprUnary,
    Fields, GenericArgument, Ident, Lit, LitStr, MacroDelimiter, Meta, Path, PathArguments,
    ReturnType, Token, Type, UnOp, parse_macro_input,
};

mod det_hash;

#[proc_macro_derive(Inspectable, attributes(inspect))]
pub fn derive_inspectable(input: TokenStream) -> TokenStream {
    let input = parse_macro_input!(input as DeriveInput);
    match expand_inspectable(&input) {
        Ok(tokens) => tokens.into(),
        Err(err) => err.to_compile_error().into(),
    }
}

#[proc_macro_derive(DeterministicHash, attributes(det_hash))]
pub fn derive_deterministic_hash(input: TokenStream) -> TokenStream {
    let input = parse_macro_input!(input as DeriveInput);
    match det_hash::expand_deterministic_hash(&input) {
        Ok(tokens) => tokens.into(),
        Err(err) => err.to_compile_error().into(),
    }
}

struct ContainerConfig {
    core_path: Path,
}

impl Default for ContainerConfig {
    fn default() -> Self {
        Self {
            core_path: syn::parse_quote!(::unbound_engine_core),
        }
    }
}

#[derive(Default)]
struct FieldConfig {
    min: Option<(f64, Span, Span)>,
    max: Option<(f64, Span, Span)>,
    step: Option<(f64, Span, Span)>,
    read_only: Option<Span>,
    skip: Option<Span>,
    label: Option<(String, Span)>,
    group: Option<(String, Span)>,
    tooltip: Option<(String, Span)>,
}

enum FieldAttrItem {
    Min {
        value: f64,
        key_span: Span,
        val_span: Span,
    },
    Max {
        value: f64,
        key_span: Span,
        val_span: Span,
    },
    Step {
        value: f64,
        key_span: Span,
        val_span: Span,
    },
    ReadOnly(Span),
    Skip(Span),
    Label {
        value: String,
        key_span: Span,
    },
    Group {
        value: String,
        key_span: Span,
    },
    Tooltip {
        value: String,
        key_span: Span,
    },
}

struct FieldAttrList {
    items: Vec<FieldAttrItem>,
}

const ALLOWED_FIELD_ATTRS: &str =
    "min, max, step, read_only, readonly, skip, label, group, tooltip";

const FIELD_ATTR_CANDIDATES: &[&str] = &[
    "min",
    "max",
    "step",
    "read_only",
    "readonly",
    "skip",
    "label",
    "group",
    "tooltip",
];

const ALLOWED_VARIANT_ATTRS: &str = "label, tooltip, skip";

const VARIANT_ATTR_CANDIDATES: &[&str] = &["label", "tooltip", "skip"];

#[derive(Default)]
struct VariantConfig {
    skip: Option<Span>,
    label: Option<(String, Span)>,
    tooltip: Option<(String, Span)>,
}

enum VariantAttrItem {
    Skip(Span),
    Label { value: String, key_span: Span },
    Tooltip { value: String, key_span: Span },
}

struct VariantAttrList {
    items: Vec<VariantAttrItem>,
}

pub(crate) fn damerau_levenshtein(a: &str, b: &str) -> usize {
    let a_chars: Vec<char> = a.chars().collect();
    let b_chars: Vec<char> = b.chars().collect();
    let a_len = a_chars.len();
    let b_len = b_chars.len();

    if a_len == 0 {
        return b_len;
    }
    if b_len == 0 {
        return a_len;
    }

    let cols = b_len + 1;
    let mut matrix = vec![0usize; (a_len + 1) * cols];
    for (i, row) in matrix.chunks_exact_mut(cols).enumerate() {
        row[0] = i;
    }
    for (j, cell) in matrix.iter_mut().take(cols).enumerate() {
        *cell = j;
    }

    for i in 1..=a_len {
        for j in 1..=b_len {
            let cost = usize::from(a_chars[i - 1] != b_chars[j - 1]);
            let mut best = (matrix[(i - 1) * cols + j] + 1)
                .min(matrix[i * cols + (j - 1)] + 1)
                .min(matrix[(i - 1) * cols + (j - 1)] + cost);
            if i > 1
                && j > 1
                && a_chars[i - 1] == b_chars[j - 2]
                && a_chars[i - 2] == b_chars[j - 1]
            {
                best = best.min(matrix[(i - 2) * cols + (j - 2)] + 1);
            }
            matrix[i * cols + j] = best;
        }
    }

    matrix[a_len * cols + b_len]
}

fn suggest_field_attr(key: &str) -> Option<&'static str> {
    let normalized = key.to_ascii_lowercase();
    match normalized.as_str() {
        "minimum" | "lower" | "min_value" => return Some("min"),
        "maximum" | "upper" | "max_value" => return Some("max"),
        "steps" | "increment" | "stride" => return Some("step"),
        "read_only" | "readonly" | "immutable" | "const" => return Some("read_only"),
        "ignore" | "hidden" | "hide" | "omit" => return Some("skip"),
        "name" | "title" | "display" | "display_name" => return Some("label"),
        "category" | "section" => return Some("group"),
        "tool_tip" | "desc" | "description" | "hint" | "help" => return Some("tooltip"),
        _ => {}
    }

    let max_dist = if normalized.len() <= 3 { 1 } else { 2 };
    let mut best: Option<(&'static str, usize)> = None;
    for &candidate in FIELD_ATTR_CANDIDATES {
        let dist = damerau_levenshtein(&normalized, candidate);
        if dist <= max_dist && best.is_none_or(|(_, best_dist)| dist < best_dist) {
            best = Some((candidate, dist));
        }
    }
    best.map(|(candidate, _)| candidate)
}

fn suggest_variant_attr(key: &str) -> Option<&'static str> {
    let normalized = key.to_ascii_lowercase();
    match normalized.as_str() {
        "ignore" | "hidden" | "hide" | "omit" => return Some("skip"),
        "name" | "title" | "display" | "display_name" => return Some("label"),
        "tool_tip" | "desc" | "description" | "hint" | "help" => return Some("tooltip"),
        _ => {}
    }

    let max_dist = if normalized.len() <= 3 { 1 } else { 2 };
    let mut best: Option<(&'static str, usize)> = None;
    for &candidate in VARIANT_ATTR_CANDIDATES {
        let dist = damerau_levenshtein(&normalized, candidate);
        if dist <= max_dist && best.is_none_or(|(_, best_dist)| dist < best_dist) {
            best = Some((candidate, dist));
        }
    }
    best.map(|(candidate, _)| candidate)
}

fn suggest_container_attr(key: &str) -> Option<&'static str> {
    let normalized = key.to_ascii_lowercase();
    match normalized.as_str() {
        "crate_path" | "core_path" | "core" | "path" => return Some("crate"),
        _ => {}
    }
    if damerau_levenshtein(&normalized, "crate") <= 2 {
        Some("crate")
    } else {
        None
    }
}

pub(crate) fn combine_error(acc: &mut Option<Error>, err: Error) {
    match acc {
        Some(existing) => existing.combine(err),
        None => *acc = Some(err),
    }
}

fn parse_numeric_attr_value(
    input: ParseStream<'_>,
    key: &str,
    example: &str,
    key_span: Span,
) -> syn::Result<(f64, Span)> {
    if !input.peek(Token![=]) {
        return Err(Error::new(
            key_span,
            format!("`{key}` in #[inspect(...)] requires a value, e.g. `{key} = {example}`"),
        ));
    }
    let eq: Token![=] = input.parse()?;
    if input.is_empty() || input.peek(Token![,]) {
        return Err(Error::new(
            eq.span(),
            format!("expected numeric literal for `{key}` in #[inspect(...)]"),
        ));
    }
    let (value, val_span) = parse_signed_number(input)?;
    Ok((normalize_zero(value), val_span))
}

fn parse_string_attr_value(
    input: ParseStream<'_>,
    key: &str,
    key_span: Span,
) -> syn::Result<(String, Span)> {
    if !input.peek(Token![=]) {
        return Err(Error::new(
            key_span,
            format!("`{key}` in #[inspect(...)] requires a string literal, e.g. `{key} = \"...\"`"),
        ));
    }
    let eq: Token![=] = input.parse()?;
    if input.is_empty() || input.peek(Token![,]) {
        return Err(Error::new(
            eq.span(),
            format!("expected string literal for `{key}` in #[inspect(...)]"),
        ));
    }
    let lit: LitStr = input.parse().map_err(|_| {
        Error::new(
            input.span(),
            format!("expected string literal for `{key}` in #[inspect(...)]"),
        )
    })?;
    let val_span = lit.span();
    let value = lit.value();
    if value.trim().is_empty() {
        return Err(Error::new(
            val_span,
            format!("`{key}` in #[inspect(...)] must not be empty"),
        ));
    }
    Ok((value, val_span))
}

fn reject_flag_arguments(input: ParseStream<'_>, key: &str) -> syn::Result<()> {
    if input.peek(Token![=]) {
        let eq: Token![=] = input.parse()?;
        return Err(Error::new(
            eq.span(),
            format!("flag `{key}` in #[inspect(...)] does not take a value"),
        ));
    }
    if input.peek(syn::token::Paren) {
        let content;
        let paren = syn::parenthesized!(content in input);
        let _ = content.parse::<TokenStream2>();
        return Err(Error::new(
            paren.span.join(),
            format!("flag `{key}` in #[inspect(...)] does not take arguments"),
        ));
    }
    if input.peek(syn::token::Bracket) {
        let content;
        let bracket = syn::bracketed!(content in input);
        let _ = content.parse::<TokenStream2>();
        return Err(Error::new(
            bracket.span.join(),
            format!("flag `{key}` in #[inspect(...)] does not take arguments"),
        ));
    }
    if input.peek(syn::token::Brace) {
        let content;
        let brace = syn::braced!(content in input);
        let _ = content.parse::<TokenStream2>();
        return Err(Error::new(
            brace.span.join(),
            format!("flag `{key}` in #[inspect(...)] does not take arguments"),
        ));
    }
    Ok(())
}

impl Parse for FieldAttrList {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        if input.is_empty() {
            return Err(Error::new(
                input.span(),
                format!("empty #[inspect()] attribute; expected one of: {ALLOWED_FIELD_ATTRS}"),
            ));
        }

        let mut items = Vec::new();
        while !input.is_empty() {
            let ident = Ident::parse_any(input).map_err(|_| {
                Error::new(
                    input.span(),
                    format!(
                        "expected #[inspect(...)] field attribute name; expected one of: {ALLOWED_FIELD_ATTRS}"
                    ),
                )
            })?;
            let key = ident.to_string();
            match key.as_str() {
                "min" => {
                    let (value, val_span) =
                        parse_numeric_attr_value(input, "min", "0.0", ident.span())?;
                    items.push(FieldAttrItem::Min {
                        value,
                        key_span: ident.span(),
                        val_span,
                    });
                }
                "max" => {
                    let (value, val_span) =
                        parse_numeric_attr_value(input, "max", "100.0", ident.span())?;
                    items.push(FieldAttrItem::Max {
                        value,
                        key_span: ident.span(),
                        val_span,
                    });
                }
                "step" => {
                    let (value, val_span) =
                        parse_numeric_attr_value(input, "step", "0.5", ident.span())?;
                    items.push(FieldAttrItem::Step {
                        value,
                        key_span: ident.span(),
                        val_span,
                    });
                }
                "label" => {
                    let (value, _) = parse_string_attr_value(input, "label", ident.span())?;
                    items.push(FieldAttrItem::Label {
                        value,
                        key_span: ident.span(),
                    });
                }
                "group" => {
                    let (value, _) = parse_string_attr_value(input, "group", ident.span())?;
                    items.push(FieldAttrItem::Group {
                        value,
                        key_span: ident.span(),
                    });
                }
                "tooltip" => {
                    let (value, _) = parse_string_attr_value(input, "tooltip", ident.span())?;
                    items.push(FieldAttrItem::Tooltip {
                        value,
                        key_span: ident.span(),
                    });
                }
                "read_only" | "readonly" => {
                    reject_flag_arguments(input, &key)?;
                    items.push(FieldAttrItem::ReadOnly(ident.span()));
                }
                "skip" => {
                    reject_flag_arguments(input, "skip")?;
                    items.push(FieldAttrItem::Skip(ident.span()));
                }
                _ => {
                    let msg = if key == "crate" {
                        format!(
                            "unknown #[inspect(...)] field attribute `crate`; `crate = \"...\"` is only valid as a container attribute on the struct or enum; expected one of: {ALLOWED_FIELD_ATTRS}"
                        )
                    } else if let Some(suggestion) = suggest_field_attr(&key) {
                        format!(
                            "unknown #[inspect(...)] field attribute `{key}`; did you mean `{suggestion}`? expected one of: {ALLOWED_FIELD_ATTRS}"
                        )
                    } else {
                        format!(
                            "unknown #[inspect(...)] field attribute `{key}`; expected one of: {ALLOWED_FIELD_ATTRS}"
                        )
                    };
                    return Err(Error::new(ident.span(), msg));
                }
            }
            if input.peek(Token![,]) {
                let _: Token![,] = input.parse()?;
            } else if !input.is_empty() {
                return Err(Error::new(
                    input.span(),
                    "expected `,` between #[inspect(...)] arguments",
                ));
            }
        }
        Ok(Self { items })
    }
}

impl Parse for VariantAttrList {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        if input.is_empty() {
            return Err(Error::new(
                input.span(),
                format!(
                    "empty #[inspect()] attribute on enum variant; expected one of: {ALLOWED_VARIANT_ATTRS}"
                ),
            ));
        }

        let mut items = Vec::new();
        while !input.is_empty() {
            let ident = Ident::parse_any(input).map_err(|_| {
                Error::new(
                    input.span(),
                    format!(
                        "expected #[inspect(...)] enum variant attribute name; expected one of: {ALLOWED_VARIANT_ATTRS}"
                    ),
                )
            })?;
            let key = ident.to_string();
            match key.as_str() {
                "label" => {
                    let (value, _) = parse_string_attr_value(input, "label", ident.span())?;
                    items.push(VariantAttrItem::Label {
                        value,
                        key_span: ident.span(),
                    });
                }
                "tooltip" => {
                    let (value, _) = parse_string_attr_value(input, "tooltip", ident.span())?;
                    items.push(VariantAttrItem::Tooltip {
                        value,
                        key_span: ident.span(),
                    });
                }
                "skip" => {
                    reject_flag_arguments(input, "skip")?;
                    items.push(VariantAttrItem::Skip(ident.span()));
                }
                _ => {
                    let msg = if key == "crate" {
                        format!(
                            "unknown #[inspect(...)] enum variant attribute `crate`; `crate = \"...\"` is only valid as a container attribute on the enum; expected one of: {ALLOWED_VARIANT_ATTRS}"
                        )
                    } else if matches!(
                        key.as_str(),
                        "min" | "max" | "step" | "read_only" | "readonly" | "group"
                    ) {
                        format!(
                            "unknown #[inspect(...)] enum variant attribute `{key}`; `{key}` is a field attribute and must be placed on a variant field rather than the enum variant; expected one of: {ALLOWED_VARIANT_ATTRS}"
                        )
                    } else if let Some(suggestion) = suggest_variant_attr(&key) {
                        format!(
                            "unknown #[inspect(...)] enum variant attribute `{key}`; did you mean `{suggestion}`? expected one of: {ALLOWED_VARIANT_ATTRS}"
                        )
                    } else {
                        format!(
                            "unknown #[inspect(...)] enum variant attribute `{key}`; expected one of: {ALLOWED_VARIANT_ATTRS}"
                        )
                    };
                    return Err(Error::new(ident.span(), msg));
                }
            }
            if input.peek(Token![,]) {
                let _: Token![,] = input.parse()?;
            } else if !input.is_empty() {
                return Err(Error::new(
                    input.span(),
                    "expected `,` between #[inspect(...)] arguments",
                ));
            }
        }
        Ok(Self { items })
    }
}

struct ContainerAttrItem {
    core_path: Path,
}

impl Parse for ContainerAttrItem {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        if input.is_empty() {
            return Err(Error::new(
                input.span(),
                "empty container #[inspect()] attribute; expected `crate = \"...\"`",
            ));
        }
        if input.peek(Token![crate]) {
            let crate_kw: Token![crate] = input.parse()?;
            if !input.peek(Token![=]) {
                return Err(Error::new(
                    crate_kw.span(),
                    "container attribute `crate` requires a string path, e.g. `crate = \"path::to::core\"`",
                ));
            }
            let eq: Token![=] = input.parse()?;
            if input.is_empty() || input.peek(Token![,]) {
                return Err(Error::new(
                    eq.span(),
                    "container attribute `crate` requires a string path, e.g. `crate = \"path::to::core\"`",
                ));
            }
            let lit: LitStr = input.parse().map_err(|_| {
                Error::new(
                    input.span(),
                    "container attribute `crate` requires a string path, e.g. `crate = \"path::to::core\"`",
                )
            })?;
            if lit.value().trim().is_empty() {
                return Err(Error::new_spanned(
                    &lit,
                    "container #[inspect(crate = \"...\")] path must not be empty",
                ));
            }
            let core_path: Path = lit.parse().map_err(|err| {
                Error::new_spanned(
                    &lit,
                    format!("invalid module path in container #[inspect(crate = \"...\")]: {err}"),
                )
            })?;
            if core_path
                .segments
                .iter()
                .any(|seg| !matches!(seg.arguments, PathArguments::None))
            {
                return Err(Error::new_spanned(
                    &lit,
                    "container #[inspect(crate = \"...\")] must be a plain module path without generic arguments",
                ));
            }
            if input.peek(Token![,]) {
                let _: Token![,] = input.parse()?;
            }
            if !input.is_empty() {
                if input.peek(Token![crate]) {
                    let dup_kw: Token![crate] = input.parse()?;
                    return Err(Error::new(
                        dup_kw.span(),
                        "duplicate container #[inspect(crate = \"...\")] attribute",
                    ));
                }
                return Err(Error::new(
                    input.span(),
                    "unexpected trailing tokens in container #[inspect(...)]",
                ));
            }
            return Ok(Self { core_path });
        }
        if let Ok(ident) = Ident::parse_any(input) {
            let key = ident.to_string();
            let msg = if FIELD_ATTR_CANDIDATES.contains(&key.as_str()) {
                format!(
                    "unknown container #[inspect(...)] attribute `{ident}`; `{key}` is a field attribute and must be placed on a field rather than the container; expected `crate = \"...\"`"
                )
            } else if let Some(suggestion) = suggest_container_attr(&key) {
                format!(
                    "unknown container #[inspect(...)] attribute `{ident}`; did you mean `{suggestion}`? expected `crate = \"...\"`"
                )
            } else {
                format!(
                    "unknown container #[inspect(...)] attribute `{ident}`; expected `crate = \"...\"`"
                )
            };
            return Err(Error::new(ident.span(), msg));
        }
        Err(Error::new(
            input.span(),
            "unknown container #[inspect(...)] attribute; expected `crate = \"...\"`",
        ))
    }
}

fn normalize_zero(value: f64) -> f64 {
    if value == 0.0 { 0.0 } else { value }
}

fn unraw_ident(ident: &Ident) -> String {
    let mut raw = ident.to_string();
    if raw.starts_with("r#") {
        raw.drain(..2);
    }
    raw
}

fn parse_signed_number(input: ParseStream<'_>) -> syn::Result<(f64, Span)> {
    let expr: Expr = input.parse()?;
    let span = expr.span();
    let value = eval_numeric_expr(&expr)?;
    Ok((value, span))
}

fn eval_numeric_expr(expr: &Expr) -> syn::Result<f64> {
    match expr {
        Expr::Lit(ExprLit { lit, .. }) => match lit {
            Lit::Float(f) => f.base10_parse::<f64>(),
            Lit::Int(i) => i.base10_parse::<f64>(),
            _ => Err(Error::new_spanned(
                lit,
                "expected numeric literal for #[inspect(...)] bound",
            )),
        },
        Expr::Unary(ExprUnary {
            op: UnOp::Neg(_),
            expr: inner,
            ..
        }) => Ok(-eval_numeric_expr(inner)?),
        Expr::Group(ExprGroup { expr: inner, .. }) | Expr::Paren(ExprParen { expr: inner, .. }) => {
            eval_numeric_expr(inner)
        }
        _ => Err(Error::new_spanned(
            expr,
            "expected numeric literal for #[inspect(...)] bound",
        )),
    }
}

fn parse_container_config(attrs: &[Attribute]) -> syn::Result<ContainerConfig> {
    let mut cfg = ContainerConfig::default();
    let mut seen_crate = false;
    for attr in attrs {
        if !attr.path().is_ident("inspect") {
            continue;
        }
        let list = match &attr.meta {
            Meta::List(list) if matches!(list.delimiter, MacroDelimiter::Paren(_)) => list,
            _ => {
                return Err(Error::new_spanned(
                    attr,
                    "expected parenthesized container attribute, e.g. #[inspect(crate = \"path::to::core\")]",
                ));
            }
        };
        if list.tokens.is_empty() {
            return Err(Error::new_spanned(
                attr,
                "empty container #[inspect()] attribute; expected `crate = \"...\"`",
            ));
        }
        let item: ContainerAttrItem = list.parse_args()?;
        if seen_crate {
            return Err(Error::new_spanned(
                attr,
                "duplicate container #[inspect(crate = \"...\")] attribute",
            ));
        }
        cfg.core_path = item.core_path;
        seen_crate = true;
    }
    Ok(cfg)
}

fn parse_variant_config(attrs: &[Attribute]) -> syn::Result<VariantConfig> {
    let mut cfg = VariantConfig::default();
    for attr in attrs {
        if !attr.path().is_ident("inspect") {
            continue;
        }
        let meta_list = match &attr.meta {
            Meta::List(list) if matches!(list.delimiter, MacroDelimiter::Paren(_)) => list,
            _ => {
                return Err(Error::new_spanned(
                    attr,
                    "expected parenthesized enum variant attribute, e.g. #[inspect(label = \"...\", tooltip = \"...\")] or #[inspect(skip)]",
                ));
            }
        };
        if meta_list.tokens.is_empty() {
            return Err(Error::new_spanned(
                attr,
                format!(
                    "empty #[inspect()] attribute on enum variant; expected one of: {ALLOWED_VARIANT_ATTRS}"
                ),
            ));
        }
        let list: VariantAttrList = meta_list.parse_args()?;
        for item in list.items {
            match item {
                VariantAttrItem::Skip(span) => {
                    if cfg.skip.is_some() {
                        return Err(Error::new(span, "duplicate `skip` in #[inspect(...)]"));
                    }
                    cfg.skip = Some(span);
                }
                VariantAttrItem::Label { value, key_span } => {
                    if cfg.label.is_some() {
                        return Err(Error::new(key_span, "duplicate `label` in #[inspect(...)]"));
                    }
                    cfg.label = Some((value, key_span));
                }
                VariantAttrItem::Tooltip { value, key_span } => {
                    if cfg.tooltip.is_some() {
                        return Err(Error::new(
                            key_span,
                            "duplicate `tooltip` in #[inspect(...)]",
                        ));
                    }
                    cfg.tooltip = Some((value, key_span));
                }
            }
        }
    }

    if cfg.skip.is_some() {
        let conflict = cfg
            .label
            .as_ref()
            .map(|(_, span)| ("label", *span))
            .or_else(|| cfg.tooltip.as_ref().map(|(_, span)| ("tooltip", *span)));
        if let Some((attr_name, span)) = conflict {
            return Err(Error::new(
                span,
                format!("`skip` cannot be combined with `{attr_name}` in #[inspect(...)]"),
            ));
        }
    }

    Ok(cfg)
}

fn parse_field_config(attrs: &[Attribute]) -> syn::Result<FieldConfig> {
    let mut cfg = FieldConfig::default();
    for attr in attrs {
        if !attr.path().is_ident("inspect") {
            continue;
        }
        let meta_list = match &attr.meta {
            Meta::List(list) if matches!(list.delimiter, MacroDelimiter::Paren(_)) => list,
            _ => {
                return Err(Error::new_spanned(
                    attr,
                    "expected parenthesized field attribute, e.g. #[inspect(min = 0.0, max = 1.0)]",
                ));
            }
        };
        if meta_list.tokens.is_empty() {
            return Err(Error::new_spanned(
                attr,
                format!("empty #[inspect()] attribute; expected one of: {ALLOWED_FIELD_ATTRS}"),
            ));
        }
        let list: FieldAttrList = meta_list.parse_args()?;
        for item in list.items {
            match item {
                FieldAttrItem::Min {
                    value,
                    key_span,
                    val_span,
                } => {
                    if cfg.min.is_some() {
                        return Err(Error::new(key_span, "duplicate `min` in #[inspect(...)]"));
                    }
                    if !value.is_finite() {
                        return Err(Error::new(val_span, "`min` must be a finite number"));
                    }
                    cfg.min = Some((value, key_span, val_span));
                }
                FieldAttrItem::Max {
                    value,
                    key_span,
                    val_span,
                } => {
                    if cfg.max.is_some() {
                        return Err(Error::new(key_span, "duplicate `max` in #[inspect(...)]"));
                    }
                    if !value.is_finite() {
                        return Err(Error::new(val_span, "`max` must be a finite number"));
                    }
                    cfg.max = Some((value, key_span, val_span));
                }
                FieldAttrItem::Step {
                    value,
                    key_span,
                    val_span,
                } => {
                    if cfg.step.is_some() {
                        return Err(Error::new(key_span, "duplicate `step` in #[inspect(...)]"));
                    }
                    if !value.is_finite() || value <= 0.0 {
                        return Err(Error::new(
                            val_span,
                            "`step` must be a finite positive number",
                        ));
                    }
                    cfg.step = Some((value, key_span, val_span));
                }
                FieldAttrItem::ReadOnly(span) => {
                    if cfg.read_only.is_some() {
                        return Err(Error::new(span, "duplicate `read_only` in #[inspect(...)]"));
                    }
                    cfg.read_only = Some(span);
                }
                FieldAttrItem::Skip(span) => {
                    if cfg.skip.is_some() {
                        return Err(Error::new(span, "duplicate `skip` in #[inspect(...)]"));
                    }
                    cfg.skip = Some(span);
                }
                FieldAttrItem::Label { value, key_span } => {
                    if cfg.label.is_some() {
                        return Err(Error::new(key_span, "duplicate `label` in #[inspect(...)]"));
                    }
                    cfg.label = Some((value, key_span));
                }
                FieldAttrItem::Group { value, key_span } => {
                    if cfg.group.is_some() {
                        return Err(Error::new(key_span, "duplicate `group` in #[inspect(...)]"));
                    }
                    cfg.group = Some((value, key_span));
                }
                FieldAttrItem::Tooltip { value, key_span } => {
                    if cfg.tooltip.is_some() {
                        return Err(Error::new(
                            key_span,
                            "duplicate `tooltip` in #[inspect(...)]",
                        ));
                    }
                    cfg.tooltip = Some((value, key_span));
                }
            }
        }
    }

    if let (Some((min, _, min_span)), Some((max, _, _))) = (cfg.min, cfg.max)
        && min > max
    {
        return Err(Error::new(
            min_span,
            format!("`min` ({min}) must not exceed `max` ({max})"),
        ));
    }

    if cfg.skip.is_some() {
        let conflict = cfg
            .min
            .map(|(_, key_span, _)| ("min", key_span))
            .or_else(|| cfg.max.map(|(_, key_span, _)| ("max", key_span)))
            .or_else(|| cfg.step.map(|(_, key_span, _)| ("step", key_span)))
            .or_else(|| cfg.read_only.map(|span| ("read_only", span)))
            .or_else(|| cfg.label.as_ref().map(|(_, span)| ("label", *span)))
            .or_else(|| cfg.group.as_ref().map(|(_, span)| ("group", *span)))
            .or_else(|| cfg.tooltip.as_ref().map(|(_, span)| ("tooltip", *span)));
        if let Some((attr_name, span)) = conflict {
            return Err(Error::new(
                span,
                format!("`skip` cannot be combined with `{attr_name}` in #[inspect(...)]"),
            ));
        }
    }

    Ok(cfg)
}

pub(crate) fn collect_cfg_attrs(attrs: &[Attribute]) -> Vec<&Attribute> {
    attrs
        .iter()
        .filter(|attr| attr.path().is_ident("cfg"))
        .collect()
}

fn token_stream_uses_ident(stream: TokenStream2, params: &BTreeSet<String>) -> bool {
    for tree in stream {
        match tree {
            TokenTree::Ident(ident) => {
                if params.contains(&ident.to_string()) {
                    return true;
                }
            }
            TokenTree::Group(group) => {
                if token_stream_uses_ident(group.stream(), params) {
                    return true;
                }
            }
            TokenTree::Punct(_) | TokenTree::Literal(_) => {}
        }
    }
    false
}

pub(crate) fn type_uses_generic_params(ty: &Type, params: &BTreeSet<String>) -> bool {
    match ty {
        Type::Path(tp) => {
            if let Some(qself) = &tp.qself
                && type_uses_generic_params(&qself.ty, params)
            {
                return true;
            }
            if tp.qself.is_none()
                && tp.path.leading_colon.is_none()
                && let Some(first) = tp.path.segments.first()
                && params.contains(&first.ident.to_string())
            {
                return true;
            }
            for seg in &tp.path.segments {
                match &seg.arguments {
                    PathArguments::None => {}
                    PathArguments::AngleBracketed(args) => {
                        for arg in &args.args {
                            let used = match arg {
                                GenericArgument::Type(inner) => {
                                    type_uses_generic_params(inner, params)
                                }
                                GenericArgument::Const(expr) => {
                                    token_stream_uses_ident(expr.to_token_stream(), params)
                                }
                                GenericArgument::AssocType(assoc) => {
                                    type_uses_generic_params(&assoc.ty, params)
                                }
                                GenericArgument::AssocConst(assoc) => {
                                    token_stream_uses_ident(assoc.value.to_token_stream(), params)
                                }
                                GenericArgument::Constraint(constraint) => {
                                    token_stream_uses_ident(constraint.to_token_stream(), params)
                                }
                                _ => false,
                            };
                            if used {
                                return true;
                            }
                        }
                    }
                    PathArguments::Parenthesized(args) => {
                        if args
                            .inputs
                            .iter()
                            .any(|input| type_uses_generic_params(input, params))
                        {
                            return true;
                        }
                        if let ReturnType::Type(_, ret_ty) = &args.output
                            && type_uses_generic_params(ret_ty, params)
                        {
                            return true;
                        }
                    }
                }
            }
            false
        }
        Type::Array(arr) => {
            type_uses_generic_params(&arr.elem, params)
                || token_stream_uses_ident(arr.len.to_token_stream(), params)
        }
        Type::Reference(r) => type_uses_generic_params(&r.elem, params),
        Type::Tuple(t) => t
            .elems
            .iter()
            .any(|elem| type_uses_generic_params(elem, params)),
        Type::Slice(s) => type_uses_generic_params(&s.elem, params),
        Type::Ptr(p) => type_uses_generic_params(&p.elem, params),
        Type::Paren(p) => type_uses_generic_params(&p.elem, params),
        Type::Group(g) => type_uses_generic_params(&g.elem, params),
        Type::BareFn(f) => {
            f.inputs
                .iter()
                .any(|arg| type_uses_generic_params(&arg.ty, params))
                || matches!(
                    &f.output,
                    ReturnType::Type(_, ret_ty) if type_uses_generic_params(ret_ty, params)
                )
        }
        _ => token_stream_uses_ident(ty.to_token_stream(), params),
    }
}

fn build_range_tokens(core_path: &Path, cfg: &FieldConfig) -> TokenStream2 {
    if cfg.min.is_some() || cfg.max.is_some() || cfg.step.is_some() {
        let min_tok = match cfg.min {
            Some((v, _, _)) => quote!(::core::option::Option::Some(#v)),
            None => quote!(::core::option::Option::None),
        };
        let max_tok = match cfg.max {
            Some((v, _, _)) => quote!(::core::option::Option::Some(#v)),
            None => quote!(::core::option::Option::None),
        };
        let step_tok = match cfg.step {
            Some((v, _, _)) => quote!(::core::option::Option::Some(#v)),
            None => quote!(::core::option::Option::None),
        };
        quote! {
            ::core::option::Option::Some(#core_path::inspect::NumericRange {
                min: #min_tok,
                max: #max_tok,
                step: #step_tok,
            })
        }
    } else {
        quote!(::core::option::Option::None)
    }
}

fn build_range_check_tokens(
    core_path: &Path,
    field_name: &str,
    value_ident: &Ident,
    cfg: &FieldConfig,
) -> TokenStream2 {
    if cfg.min.is_some() || cfg.max.is_some() {
        let min_tok = match cfg.min {
            Some((v, _, _)) => quote!(::core::option::Option::Some(#v)),
            None => quote!(::core::option::Option::None),
        };
        let max_tok = match cfg.max {
            Some((v, _, _)) => quote!(::core::option::Option::Some(#v)),
            None => quote!(::core::option::Option::None),
        };
        quote! {
            #core_path::inspect::validate_field_range(#field_name, &#value_ident, #min_tok, #max_tok)?;
        }
    } else {
        TokenStream2::new()
    }
}

fn build_ui_meta_entry(
    core_path: &Path,
    field_name: &str,
    cfg: &FieldConfig,
    cfg_attrs: &[&Attribute],
) -> Option<TokenStream2> {
    if cfg.label.is_none() && cfg.group.is_none() && cfg.tooltip.is_none() {
        return None;
    }
    let label_tok = match &cfg.label {
        Some((s, _)) => quote!(::core::option::Option::Some(#s)),
        None => quote!(::core::option::Option::None),
    };
    let group_tok = match &cfg.group {
        Some((s, _)) => quote!(::core::option::Option::Some(#s)),
        None => quote!(::core::option::Option::None),
    };
    let tooltip_tok = match &cfg.tooltip {
        Some((s, _)) => quote!(::core::option::Option::Some(#s)),
        None => quote!(::core::option::Option::None),
    };
    Some(quote! {
        #(#cfg_attrs)*
        #core_path::inspect::FieldUiMeta {
            field_name: #field_name,
            label: #label_tok,
            group: #group_tok,
            tooltip: #tooltip_tok,
        }
    })
}

fn add_generic_bounds(
    generics: &mut syn::Generics,
    core_path: &Path,
    inspect_field_types: &[&Type],
    default_types: &[&Type],
) {
    let mut generic_params = BTreeSet::new();
    for ty_param in generics.type_params() {
        generic_params.insert(ty_param.ident.to_string());
    }
    for const_param in generics.const_params() {
        generic_params.insert(const_param.ident.to_string());
    }
    if generic_params.is_empty() {
        return;
    }

    let mut seen_inspect = BTreeSet::new();
    let mut bounded_inspect = Vec::new();
    for field_ty in inspect_field_types {
        if !type_uses_generic_params(field_ty, &generic_params) {
            continue;
        }
        let key = field_ty.to_token_stream().to_string();
        if seen_inspect.insert(key) {
            bounded_inspect.push(*field_ty);
        }
    }

    let mut seen_default = BTreeSet::new();
    let mut bounded_default = Vec::new();
    for field_ty in default_types {
        if !type_uses_generic_params(field_ty, &generic_params) {
            continue;
        }
        let key = field_ty.to_token_stream().to_string();
        if seen_default.insert(key) {
            bounded_default.push(*field_ty);
        }
    }

    if !bounded_inspect.is_empty() || !bounded_default.is_empty() {
        let where_clause = generics.make_where_clause();
        for field_ty in bounded_inspect {
            where_clause
                .predicates
                .push(syn::parse_quote!(#field_ty: #core_path::inspect::InspectField));
        }
        for field_ty in bounded_default {
            where_clause
                .predicates
                .push(syn::parse_quote!(#field_ty: ::core::default::Default));
        }
    }
}

fn expand_inspectable(input: &DeriveInput) -> syn::Result<TokenStream2> {
    let container_cfg = parse_container_config(&input.attrs)?;
    let core_path = &container_cfg.core_path;

    match &input.data {
        Data::Struct(data_struct) => expand_struct(input, core_path, &data_struct.fields),
        Data::Enum(data_enum) => expand_enum(input, core_path, data_enum),
        Data::Union(data_union) => Err(Error::new_spanned(
            data_union.union_token,
            "#[derive(Inspectable)] does not support unions",
        )),
    }
}

fn expand_struct(
    input: &DeriveInput,
    core_path: &Path,
    fields: &Fields,
) -> syn::Result<TokenStream2> {
    let struct_ident = &input.ident;
    let struct_name_str = unraw_ident(struct_ident);

    struct StructFieldEntry<'a> {
        field_name: String,
        member: TokenStream2,
        field: &'a syn::Field,
    }

    let struct_fields: Vec<StructFieldEntry<'_>> = match fields {
        Fields::Named(fields) => fields
            .named
            .iter()
            .map(|field| {
                let ident = field
                    .ident
                    .as_ref()
                    .ok_or_else(|| Error::new_spanned(field, "expected named field"))?;
                Ok(StructFieldEntry {
                    field_name: unraw_ident(ident),
                    member: quote!(#ident),
                    field,
                })
            })
            .collect::<syn::Result<Vec<_>>>()?,
        Fields::Unnamed(fields) => fields
            .unnamed
            .iter()
            .enumerate()
            .map(|(idx, field)| {
                let index = syn::Index::from(idx);
                StructFieldEntry {
                    field_name: idx.to_string(),
                    member: quote!(#index),
                    field,
                }
            })
            .collect(),
        Fields::Unit => Vec::new(),
    };

    let field_count = struct_fields.len();
    let mut errors: Option<Error> = None;
    let mut meta_entries = Vec::with_capacity(field_count);
    let mut ui_meta_entries = Vec::new();
    let mut get_arms = Vec::with_capacity(field_count);
    let mut set_arms = Vec::with_capacity(field_count);
    let mut active_field_types = Vec::with_capacity(field_count);
    let mut has_writable_field = false;
    let mut has_unconditional_writable_field = false;
    let value_ident = format_ident!("value");

    for entry in struct_fields {
        let field = entry.field;
        let cfg = match parse_field_config(&field.attrs) {
            Ok(cfg) => cfg,
            Err(err) => {
                combine_error(&mut errors, err);
                continue;
            }
        };
        if cfg.skip.is_some() {
            continue;
        }
        let member = &entry.member;
        let field_name = entry.field_name;
        let field_ty = &field.ty;
        let field_ty_str = field_ty.to_token_stream().to_string();
        let read_only = cfg.read_only.is_some();
        let cfg_attrs = collect_cfg_attrs(&field.attrs);

        active_field_types.push(field_ty);

        let range_tokens = build_range_tokens(core_path, &cfg);

        meta_entries.push(quote! {
            #(#cfg_attrs)*
            #core_path::inspect::FieldMeta {
                name: #field_name,
                type_name: #field_ty_str,
                kind: <#field_ty as #core_path::inspect::InspectField>::KIND,
                range: #range_tokens,
                read_only: #read_only,
            }
        });

        if let Some(ui_entry) = build_ui_meta_entry(core_path, &field_name, &cfg, &cfg_attrs) {
            ui_meta_entries.push(ui_entry);
        }

        get_arms.push(quote! {
            #(#cfg_attrs)*
            #field_name => ::core::result::Result::Ok(
                #core_path::inspect::InspectField::to_field_value(&self.#member)
            ),
        });

        if read_only {
            set_arms.push(quote! {
                #(#cfg_attrs)*
                #field_name => ::core::result::Result::Err(
                    #core_path::inspect::InspectError::ReadOnly(::std::string::ToString::to_string(#field_name))
                ),
            });
        } else {
            has_writable_field = true;
            if cfg_attrs.is_empty() {
                has_unconditional_writable_field = true;
            }
            let range_check = build_range_check_tokens(core_path, &field_name, &value_ident, &cfg);

            set_arms.push(quote! {
                #(#cfg_attrs)*
                #field_name => {
                    #range_check
                    #core_path::inspect::InspectField::set_from_field_value(
                        &mut self.#member,
                        #field_name,
                        value,
                    )
                }
            });
        }
    }

    if let Some(err) = errors {
        return Err(err);
    }

    let mut generics = input.generics.clone();
    add_generic_bounds(&mut generics, core_path, &active_field_types, &[]);
    let (impl_generics, ty_generics, where_clause) = generics.split_for_impl();

    let fields_body = if meta_entries.is_empty() {
        quote!(&[])
    } else {
        quote! {
            const {
                let fields: &[#core_path::inspect::FieldMeta] = &[
                    #(#meta_entries,)*
                ];
                fields
            }
        }
    };

    let field_ui_metas_method = if ui_meta_entries.is_empty() {
        TokenStream2::new()
    } else {
        quote! {
            fn field_ui_metas() -> &'static [#core_path::inspect::FieldUiMeta] {
                const {
                    let ui_metas: &[#core_path::inspect::FieldUiMeta] = &[
                        #(#ui_meta_entries,)*
                    ];
                    ui_metas
                }
            }
        }
    };

    let get_body = if get_arms.is_empty() {
        quote! {
            ::core::result::Result::Err(
                #core_path::inspect::InspectError::UnknownField(::std::string::ToString::to_string(name))
            )
        }
    } else {
        quote! {
            match name {
                #(#get_arms)*
                _ => ::core::result::Result::Err(
                    #core_path::inspect::InspectError::UnknownField(::std::string::ToString::to_string(name))
                ),
            }
        }
    };

    let value_param = if has_writable_field {
        quote!(value)
    } else {
        quote!(_value)
    };

    let suppress_cfg_unused_value = if has_writable_field && !has_unconditional_writable_field {
        quote!(let _ = &value;)
    } else {
        TokenStream2::new()
    };

    let set_body = if set_arms.is_empty() {
        quote! {
            ::core::result::Result::Err(
                #core_path::inspect::InspectError::UnknownField(::std::string::ToString::to_string(name))
            )
        }
    } else {
        quote! {
            #suppress_cfg_unused_value
            match name {
                #(#set_arms)*
                _ => ::core::result::Result::Err(
                    #core_path::inspect::InspectError::UnknownField(::std::string::ToString::to_string(name))
                ),
            }
        }
    };

    Ok(quote! {
        #[automatically_derived]
        #[allow(deprecated)]
        impl #impl_generics #core_path::inspect::Inspectable for #struct_ident #ty_generics #where_clause {
            fn type_name() -> &'static ::core::primitive::str {
                #struct_name_str
            }

            fn fields() -> &'static [#core_path::inspect::FieldMeta] {
                #fields_body
            }

            fn field_metas(&self) -> &'static [#core_path::inspect::FieldMeta] {
                <Self as #core_path::inspect::Inspectable>::fields()
            }

            #field_ui_metas_method

            fn get_field(
                &self,
                name: &::core::primitive::str,
            ) -> ::core::result::Result<#core_path::inspect::FieldValue, #core_path::inspect::InspectError> {
                #get_body
            }

            fn set_field(
                &mut self,
                name: &::core::primitive::str,
                #value_param: #core_path::inspect::FieldValue,
            ) -> ::core::result::Result<(), #core_path::inspect::InspectError> {
                #set_body
            }
        }
    })
}

enum VariantFieldKind<'a> {
    Unnamed,
    Named(&'a Ident),
}

struct ParsedVariantField<'a> {
    field_name: String,
    kind: VariantFieldKind<'a>,
    binding_ident: Ident,
    field_ty: &'a Type,
    cfg: FieldConfig,
    cfg_attrs: Vec<&'a Attribute>,
    skipped: bool,
}

fn expand_enum(
    input: &DeriveInput,
    core_path: &Path,
    data_enum: &DataEnum,
) -> syn::Result<TokenStream2> {
    let enum_ident = &input.ident;
    let enum_name_str = unraw_ident(enum_ident);
    let variant_count = data_enum.variants.len();

    let mut errors: Option<Error> = None;
    let mut variant_meta_entries = Vec::with_capacity(variant_count);
    let mut active_variant_arms = Vec::with_capacity(variant_count);
    let mut field_metas_arms = Vec::with_capacity(variant_count);
    let mut get_field_arms = Vec::with_capacity(variant_count);
    let mut set_field_arms = Vec::with_capacity(variant_count);
    let mut to_field_value_arms = Vec::with_capacity(variant_count);
    let mut same_variant_update_arms = Vec::with_capacity(variant_count);
    let mut switch_variant_arms = Vec::with_capacity(variant_count);
    let mut inspect_field_types = Vec::new();
    let mut default_types = Vec::new();
    let mut has_skipped_variant = false;

    let value_ident = format_ident!("value");
    let field_val_ident = format_ident!("__field_val");

    for variant in &data_enum.variants {
        let variant_cfg = match parse_variant_config(&variant.attrs) {
            Ok(cfg) => cfg,
            Err(err) => {
                combine_error(&mut errors, err);
                VariantConfig::default()
            }
        };

        let variant_ident = &variant.ident;
        let variant_name = unraw_ident(variant_ident);
        let variant_cfg_attrs = collect_cfg_attrs(&variant.attrs);

        let wildcard_pat = match &variant.fields {
            Fields::Unit => quote!(Self::#variant_ident),
            Fields::Unnamed(_) => quote!(Self::#variant_ident(..)),
            Fields::Named(_) => quote!(Self::#variant_ident { .. }),
        };

        if variant_cfg.skip.is_some() {
            has_skipped_variant = true;
            active_variant_arms.push(quote! {
                #(#variant_cfg_attrs)*
                #wildcard_pat => ::core::option::Option::None,
            });
            field_metas_arms.push(quote! {
                #(#variant_cfg_attrs)*
                #wildcard_pat => &[],
            });
            get_field_arms.push(quote! {
                #(#variant_cfg_attrs)*
                #wildcard_pat => ::core::result::Result::Err(
                    #core_path::inspect::InspectError::UnknownField(
                        ::std::string::ToString::to_string(name)
                    )
                ),
            });
            set_field_arms.push(quote! {
                #(#variant_cfg_attrs)*
                #wildcard_pat => ::core::result::Result::Err(
                    #core_path::inspect::InspectError::UnknownField(
                        ::std::string::ToString::to_string(name)
                    )
                ),
            });
            to_field_value_arms.push(quote! {
                #(#variant_cfg_attrs)*
                #wildcard_pat => #core_path::inspect::FieldValue::Enum {
                    variant: #variant_name,
                    fields: ::std::collections::BTreeMap::new(),
                },
            });
            continue;
        }

        let mut parsed_fields = Vec::new();
        let mut meta_entries = Vec::new();
        let mut ui_meta_entries = Vec::new();

        if variant_cfg.label.is_some() || variant_cfg.tooltip.is_some() {
            let label_tok = match &variant_cfg.label {
                Some((s, _)) => quote!(::core::option::Option::Some(#s)),
                None => quote!(::core::option::Option::None),
            };
            let tooltip_tok = match &variant_cfg.tooltip {
                Some((s, _)) => quote!(::core::option::Option::Some(#s)),
                None => quote!(::core::option::Option::None),
            };
            ui_meta_entries.push(quote! {
                #(#variant_cfg_attrs)*
                #core_path::inspect::FieldUiMeta {
                    field_name: "",
                    label: #label_tok,
                    group: ::core::option::Option::None,
                    tooltip: #tooltip_tok,
                }
            });
        }

        match &variant.fields {
            Fields::Unit => {}
            Fields::Unnamed(unnamed) => {
                for (idx, field) in unnamed.unnamed.iter().enumerate() {
                    let cfg = match parse_field_config(&field.attrs) {
                        Ok(cfg) => cfg,
                        Err(err) => {
                            combine_error(&mut errors, err);
                            continue;
                        }
                    };
                    let skipped = cfg.skip.is_some();
                    let field_name = idx.to_string();
                    let field_ty = &field.ty;
                    let cfg_attrs = collect_cfg_attrs(&field.attrs);
                    default_types.push(field_ty);

                    if !skipped {
                        inspect_field_types.push(field_ty);
                        let field_ty_str = field_ty.to_token_stream().to_string();
                        let read_only = cfg.read_only.is_some();
                        let range_tokens = build_range_tokens(core_path, &cfg);
                        meta_entries.push(quote! {
                            #(#cfg_attrs)*
                            #core_path::inspect::FieldMeta {
                                name: #field_name,
                                type_name: #field_ty_str,
                                kind: <#field_ty as #core_path::inspect::InspectField>::KIND,
                                range: #range_tokens,
                                read_only: #read_only,
                            }
                        });
                        if let Some(ui_entry) =
                            build_ui_meta_entry(core_path, &field_name, &cfg, &cfg_attrs)
                        {
                            ui_meta_entries.push(ui_entry);
                        }
                    }

                    parsed_fields.push(ParsedVariantField {
                        field_name,
                        kind: VariantFieldKind::Unnamed,
                        binding_ident: format_ident!("__field_{idx}"),
                        field_ty,
                        cfg,
                        cfg_attrs,
                        skipped,
                    });
                }
            }
            Fields::Named(named) => {
                for (idx, field) in named.named.iter().enumerate() {
                    let cfg = match parse_field_config(&field.attrs) {
                        Ok(cfg) => cfg,
                        Err(err) => {
                            combine_error(&mut errors, err);
                            continue;
                        }
                    };
                    let skipped = cfg.skip.is_some();
                    let member_ident = field
                        .ident
                        .as_ref()
                        .ok_or_else(|| Error::new_spanned(field, "expected named field"))?;
                    let field_name = unraw_ident(member_ident);
                    let field_ty = &field.ty;
                    let cfg_attrs = collect_cfg_attrs(&field.attrs);
                    default_types.push(field_ty);

                    if !skipped {
                        inspect_field_types.push(field_ty);
                        let field_ty_str = field_ty.to_token_stream().to_string();
                        let read_only = cfg.read_only.is_some();
                        let range_tokens = build_range_tokens(core_path, &cfg);
                        meta_entries.push(quote! {
                            #(#cfg_attrs)*
                            #core_path::inspect::FieldMeta {
                                name: #field_name,
                                type_name: #field_ty_str,
                                kind: <#field_ty as #core_path::inspect::InspectField>::KIND,
                                range: #range_tokens,
                                read_only: #read_only,
                            }
                        });
                        if let Some(ui_entry) =
                            build_ui_meta_entry(core_path, &field_name, &cfg, &cfg_attrs)
                        {
                            ui_meta_entries.push(ui_entry);
                        }
                    }

                    parsed_fields.push(ParsedVariantField {
                        field_name,
                        kind: VariantFieldKind::Named(member_ident),
                        binding_ident: format_ident!("__field_{idx}"),
                        field_ty,
                        cfg,
                        cfg_attrs,
                        skipped,
                    });
                }
            }
        }

        let variant_fields_slice = if meta_entries.is_empty() {
            quote!(&[])
        } else {
            quote! {
                &[#(#meta_entries,)*]
            }
        };

        let variant_ui_metas_slice = if ui_meta_entries.is_empty() {
            quote!(&[])
        } else {
            quote! {
                &[#(#ui_meta_entries,)*]
            }
        };

        variant_meta_entries.push(quote! {
            #(#variant_cfg_attrs)*
            #core_path::inspect::VariantMeta {
                name: #variant_name,
                fields: #variant_fields_slice,
                ui_metas: #variant_ui_metas_slice,
            }
        });

        active_variant_arms.push(quote! {
            #(#variant_cfg_attrs)*
            #wildcard_pat => ::core::option::Option::Some(#variant_name),
        });

        let field_metas_body = if meta_entries.is_empty() {
            quote!(&[])
        } else {
            quote! {
                const {
                    let fields: &[#core_path::inspect::FieldMeta] = &[
                        #(#meta_entries,)*
                    ];
                    fields
                }
            }
        };

        field_metas_arms.push(quote! {
            #(#variant_cfg_attrs)*
            #wildcard_pat => #field_metas_body,
        });

        let ref_pat = build_variant_pattern(variant_ident, &variant.fields, &parsed_fields, false);
        let mut_pat = build_variant_pattern(variant_ident, &variant.fields, &parsed_fields, true);

        let mut variant_get_arms = Vec::new();
        let mut variant_set_arms = Vec::new();
        let mut to_map_inserts = Vec::new();
        let mut known_key_arms = Vec::new();
        let mut read_only_consume_arms = Vec::new();
        let mut same_variant_apply_stmts = Vec::new();
        let mut construct_decls = Vec::new();
        let mut construct_apply_stmts = Vec::new();
        let mut has_non_skipped = false;
        let mut has_writable = false;

        for pf in &parsed_fields {
            let field_name = &pf.field_name;
            let binding = &pf.binding_ident;
            let field_ty = pf.field_ty;
            let cfg_attrs = &pf.cfg_attrs;
            let read_only = pf.cfg.read_only.is_some();

            if pf.skipped {
                construct_decls.push(quote! {
                    #(#cfg_attrs)*
                    let #binding: #field_ty = ::core::default::Default::default();
                });
                continue;
            }

            has_non_skipped = true;

            variant_get_arms.push(quote! {
                #(#cfg_attrs)*
                #field_name => ::core::result::Result::Ok(
                    #core_path::inspect::InspectField::to_field_value(#binding)
                ),
            });

            to_map_inserts.push(quote! {
                #(#cfg_attrs)*
                __fields.insert(
                    ::std::string::ToString::to_string(#field_name),
                    #core_path::inspect::InspectField::to_field_value(#binding),
                );
            });

            if read_only {
                variant_set_arms.push(quote! {
                    #(#cfg_attrs)*
                    #field_name => ::core::result::Result::Err(
                        #core_path::inspect::InspectError::ReadOnly(
                            ::std::string::ToString::to_string(#field_name)
                        )
                    ),
                });
                known_key_arms.push(quote! {
                    #(#cfg_attrs)*
                    #field_name => {
                        return ::core::result::Result::Err(
                            #core_path::inspect::InspectError::ReadOnly(
                                ::std::string::ToString::to_string(#field_name)
                            )
                        );
                    }
                });
                read_only_consume_arms.push(quote! {
                    #(#cfg_attrs)*
                    #field_name => {
                        return ::core::result::Result::Err(
                            #core_path::inspect::InspectError::ReadOnly(__key)
                        );
                    }
                });
                construct_decls.push(quote! {
                    #(#cfg_attrs)*
                    let #binding: #field_ty = ::core::default::Default::default();
                });
            } else {
                has_writable = true;
                let direct_range_check =
                    build_range_check_tokens(core_path, field_name, &value_ident, &pf.cfg);
                variant_set_arms.push(quote! {
                    #(#cfg_attrs)*
                    #field_name => {
                        #direct_range_check
                        #core_path::inspect::InspectField::set_from_field_value(
                            #binding,
                            #field_name,
                            value,
                        )
                    }
                });

                known_key_arms.push(quote! {
                    #(#cfg_attrs)*
                    #field_name => {}
                });

                let map_range_check =
                    build_range_check_tokens(core_path, field_name, &field_val_ident, &pf.cfg);
                same_variant_apply_stmts.push(quote! {
                    #(#cfg_attrs)*
                    if let ::core::option::Option::Some(#field_val_ident) =
                        ::std::collections::BTreeMap::remove(&mut __fields, #field_name)
                    {
                        #map_range_check
                        #core_path::inspect::InspectField::set_from_field_value(
                            #binding,
                            #field_name,
                            #field_val_ident,
                        )?;
                    }
                });

                construct_decls.push(quote! {
                    #(#cfg_attrs)*
                    let mut #binding: #field_ty = ::core::default::Default::default();
                });
                construct_apply_stmts.push(quote! {
                    #(#cfg_attrs)*
                    if let ::core::option::Option::Some(#field_val_ident) =
                        ::std::collections::BTreeMap::remove(&mut __fields, #field_name)
                    {
                        #map_range_check
                        #core_path::inspect::InspectField::set_from_field_value(
                            &mut #binding,
                            #field_name,
                            #field_val_ident,
                        )?;
                    }
                });
            }
        }

        let variant_get_body = if variant_get_arms.is_empty() {
            quote! {
                ::core::result::Result::Err(
                    #core_path::inspect::InspectError::UnknownField(
                        ::std::string::ToString::to_string(name)
                    )
                )
            }
        } else {
            quote! {
                match name {
                    #(#variant_get_arms)*
                    _ => ::core::result::Result::Err(
                        #core_path::inspect::InspectError::UnknownField(
                            ::std::string::ToString::to_string(name)
                        )
                    ),
                }
            }
        };

        get_field_arms.push(quote! {
            #(#variant_cfg_attrs)*
            #ref_pat => #variant_get_body,
        });

        let variant_set_body = if variant_set_arms.is_empty() {
            quote! {
                ::core::result::Result::Err(
                    #core_path::inspect::InspectError::UnknownField(
                        ::std::string::ToString::to_string(name)
                    )
                )
            }
        } else {
            quote! {
                match name {
                    #(#variant_set_arms)*
                    _ => ::core::result::Result::Err(
                        #core_path::inspect::InspectError::UnknownField(
                            ::std::string::ToString::to_string(name)
                        )
                    ),
                }
            }
        };

        set_field_arms.push(quote! {
            #(#variant_cfg_attrs)*
            #mut_pat => #variant_set_body,
        });

        let to_map_body = if has_non_skipped {
            quote! {
                let mut __fields = ::std::collections::BTreeMap::new();
                #(#to_map_inserts)*
                #core_path::inspect::FieldValue::Enum {
                    variant: #variant_name,
                    fields: __fields,
                }
            }
        } else {
            quote! {
                #core_path::inspect::FieldValue::Enum {
                    variant: #variant_name,
                    fields: ::std::collections::BTreeMap::new(),
                }
            }
        };

        to_field_value_arms.push(quote! {
            #(#variant_cfg_attrs)*
            #ref_pat => {
                #to_map_body
            }
        });

        let key_validation = if known_key_arms.is_empty() {
            quote! {
                let mut __fields = __fields;
                if let ::core::option::Option::Some((__key, _)) =
                    ::std::collections::BTreeMap::pop_first(&mut __fields)
                {
                    return ::core::result::Result::Err(
                        #core_path::inspect::InspectError::UnknownField(__key)
                    );
                }
            }
        } else if !has_writable {
            quote! {
                for (__key, _) in __fields {
                    match __key.as_str() {
                        #(#read_only_consume_arms)*
                        _ => {
                            return ::core::result::Result::Err(
                                #core_path::inspect::InspectError::UnknownField(__key)
                            );
                        }
                    }
                }
            }
        } else {
            quote! {
                if !::std::collections::BTreeMap::is_empty(&__fields) {
                    for __key in ::std::collections::BTreeMap::keys(&__fields) {
                        match __key.as_str() {
                            #(#known_key_arms)*
                            _ => {
                                return ::core::result::Result::Err(
                                    #core_path::inspect::InspectError::UnknownField(
                                        ::core::clone::Clone::clone(__key)
                                    )
                                );
                            }
                        }
                    }
                }
            }
        };

        let same_variant_apply_block = if has_writable {
            quote! {
                if !::std::collections::BTreeMap::is_empty(&__fields) {
                    let mut __fields = __fields;
                    #(#same_variant_apply_stmts)*
                }
            }
        } else {
            TokenStream2::new()
        };

        same_variant_update_arms.push(quote! {
            #(#variant_cfg_attrs)*
            (#variant_name, #mut_pat) => {
                #key_validation
                #same_variant_apply_block
                ::core::result::Result::Ok(())
            }
        });

        let construct_expr =
            build_variant_constructor(variant_ident, &variant.fields, &parsed_fields);
        let construct_apply_block = if has_writable {
            quote! {
                if !::std::collections::BTreeMap::is_empty(&__fields) {
                    let mut __fields = __fields;
                    #(#construct_apply_stmts)*
                }
            }
        } else {
            TokenStream2::new()
        };

        switch_variant_arms.push(quote! {
            #(#variant_cfg_attrs)*
            #variant_name => {
                #key_validation
                #(#construct_decls)*
                #construct_apply_block
                *self = #construct_expr;
                ::core::result::Result::Ok(())
            }
        });
    }

    if let Some(err) = errors {
        return Err(err);
    }

    let mut generics = input.generics.clone();
    add_generic_bounds(
        &mut generics,
        core_path,
        &inspect_field_types,
        &default_types,
    );
    let (impl_generics, ty_generics, where_clause) = generics.split_for_impl();

    let enum_variants_body = if variant_meta_entries.is_empty() {
        quote!(&[])
    } else {
        quote! {
            const {
                let variants: &[#core_path::inspect::VariantMeta] = &[
                    #(#variant_meta_entries,)*
                ];
                variants
            }
        }
    };

    let (
        field_metas_body,
        active_variant_body,
        get_field_body,
        set_field_body,
        to_field_value_body,
        set_from_field_value_body,
    ) = if data_enum.variants.is_empty() {
        (
            quote!(match *self {}),
            quote!(match *self {}),
            quote! {
                let _ = name;
                match *self {}
            },
            quote! {
                let _ = (name, value);
                match *self {}
            },
            quote!(match *self {}),
            quote! {
                match value {
                    #core_path::inspect::FieldValue::Enum { variant, .. } => {
                        ::core::result::Result::Err(
                            #core_path::inspect::InspectError::UnknownField(
                                ::std::string::ToString::to_string(variant)
                            )
                        )
                    }
                    other => ::core::result::Result::Err(
                        #core_path::inspect::InspectError::TypeMismatch {
                            field: ::std::string::ToString::to_string(field),
                            expected: <Self as #core_path::inspect::InspectField>::KIND,
                            actual: other.kind(),
                        }
                    ),
                }
            },
        )
    } else {
        let self_guard = if has_skipped_variant {
            quote! {
                if (name.is_empty() || name == "self")
                    && <Self as #core_path::inspect::Inspectable>::active_variant(self).is_some()
            }
        } else {
            quote!(if name.is_empty() || name == "self")
        };

        (
            quote! {
                match self {
                    #(#field_metas_arms)*
                }
            },
            quote! {
                match self {
                    #(#active_variant_arms)*
                }
            },
            quote! {
                #self_guard {
                    return ::core::result::Result::Ok(
                        <Self as #core_path::inspect::InspectField>::to_field_value(self)
                    );
                }
                match self {
                    #(#get_field_arms)*
                }
            },
            quote! {
                #self_guard {
                    return <Self as #core_path::inspect::InspectField>::set_from_field_value(
                        self,
                        name,
                        value,
                    );
                }
                match self {
                    #(#set_field_arms)*
                }
            },
            quote! {
                match self {
                    #(#to_field_value_arms)*
                }
            },
            quote! {
                match value {
                    #core_path::inspect::FieldValue::Enum { variant, fields: __fields } => {
                        if <Self as #core_path::inspect::Inspectable>::active_variant(self)
                            == ::core::option::Option::Some(variant)
                        {
                            match (variant, self) {
                                #(#same_variant_update_arms)*
                                _ => ::core::result::Result::Err(
                                    #core_path::inspect::InspectError::UnknownField(
                                        ::std::string::ToString::to_string(variant)
                                    )
                                ),
                            }
                        } else {
                            match variant {
                                #(#switch_variant_arms)*
                                _ => ::core::result::Result::Err(
                                    #core_path::inspect::InspectError::UnknownField(
                                        ::std::string::ToString::to_string(variant)
                                    )
                                ),
                            }
                        }
                    }
                    other => ::core::result::Result::Err(
                        #core_path::inspect::InspectError::TypeMismatch {
                            field: ::std::string::ToString::to_string(field),
                            expected: <Self as #core_path::inspect::InspectField>::KIND,
                            actual: other.kind(),
                        }
                    ),
                }
            },
        )
    };

    Ok(quote! {
        #[automatically_derived]
        #[allow(deprecated)]
        impl #impl_generics #core_path::inspect::InspectField for #enum_ident #ty_generics #where_clause {
            const KIND: #core_path::inspect::FieldKind = #core_path::inspect::FieldKind::Enum;

            fn to_field_value(&self) -> #core_path::inspect::FieldValue {
                #to_field_value_body
            }

            fn set_from_field_value(
                &mut self,
                field: &::core::primitive::str,
                value: #core_path::inspect::FieldValue,
            ) -> ::core::result::Result<(), #core_path::inspect::InspectError> {
                #set_from_field_value_body
            }
        }

        #[automatically_derived]
        #[allow(deprecated)]
        impl #impl_generics #core_path::inspect::Inspectable for #enum_ident #ty_generics #where_clause {
            fn type_name() -> &'static ::core::primitive::str {
                #enum_name_str
            }

            fn fields() -> &'static [#core_path::inspect::FieldMeta] {
                &[]
            }

            fn field_metas(&self) -> &'static [#core_path::inspect::FieldMeta] {
                #field_metas_body
            }

            fn enum_variants() -> &'static [#core_path::inspect::VariantMeta] {
                #enum_variants_body
            }

            fn active_variant(&self) -> ::core::option::Option<&'static ::core::primitive::str> {
                #active_variant_body
            }

            fn get_field(
                &self,
                name: &::core::primitive::str,
            ) -> ::core::result::Result<#core_path::inspect::FieldValue, #core_path::inspect::InspectError> {
                #get_field_body
            }

            fn set_field(
                &mut self,
                name: &::core::primitive::str,
                value: #core_path::inspect::FieldValue,
            ) -> ::core::result::Result<(), #core_path::inspect::InspectError> {
                #set_field_body
            }
        }
    })
}

fn build_variant_pattern(
    variant_ident: &Ident,
    fields: &Fields,
    parsed: &[ParsedVariantField<'_>],
    is_mut: bool,
) -> TokenStream2 {
    match fields {
        Fields::Unit => quote!(Self::#variant_ident),
        Fields::Unnamed(_) => {
            let elems: Vec<TokenStream2> = parsed
                .iter()
                .map(|pf| {
                    let cfg_attrs = &pf.cfg_attrs;
                    let bind = &pf.binding_ident;
                    if pf.skipped || (is_mut && pf.cfg.read_only.is_some()) {
                        quote!(#(#cfg_attrs)* _)
                    } else {
                        quote!(#(#cfg_attrs)* #bind)
                    }
                })
                .collect();
            quote!(Self::#variant_ident(#(#elems),*))
        }
        Fields::Named(_) => {
            let mut has_ignored = false;
            let mut elems = Vec::with_capacity(parsed.len());
            for pf in parsed {
                let VariantFieldKind::Named(member) = pf.kind else {
                    continue;
                };
                let cfg_attrs = &pf.cfg_attrs;
                let bind = &pf.binding_ident;
                if pf.skipped || (is_mut && pf.cfg.read_only.is_some()) {
                    has_ignored = true;
                } else {
                    elems.push(quote!(#(#cfg_attrs)* #member: #bind));
                }
            }
            if has_ignored {
                if elems.is_empty() {
                    quote!(Self::#variant_ident { .. })
                } else {
                    quote!(Self::#variant_ident { #(#elems,)* .. })
                }
            } else {
                quote!(Self::#variant_ident { #(#elems),* })
            }
        }
    }
}

fn build_variant_constructor(
    variant_ident: &Ident,
    fields: &Fields,
    parsed: &[ParsedVariantField<'_>],
) -> TokenStream2 {
    match fields {
        Fields::Unit => quote!(Self::#variant_ident),
        Fields::Unnamed(_) => {
            let elems: Vec<TokenStream2> = parsed
                .iter()
                .map(|pf| {
                    let cfg_attrs = &pf.cfg_attrs;
                    let bind = &pf.binding_ident;
                    quote!(#(#cfg_attrs)* #bind)
                })
                .collect();
            quote!(Self::#variant_ident(#(#elems),*))
        }
        Fields::Named(_) => {
            let elems: Vec<TokenStream2> = parsed
                .iter()
                .filter_map(|pf| {
                    let VariantFieldKind::Named(member) = pf.kind else {
                        return None;
                    };
                    let cfg_attrs = &pf.cfg_attrs;
                    let bind = &pf.binding_ident;
                    Some(quote!(#(#cfg_attrs)* #member: #bind))
                })
                .collect();
            quote!(Self::#variant_ident { #(#elems),* })
        }
    }
}

#[cfg(test)]
mod tests {
    use syn::{DeriveInput, parse_quote};

    use super::expand_inspectable;

    fn expand_ok(input: &DeriveInput) -> String {
        expand_inspectable(input)
            .expect("expected macro expansion to succeed")
            .to_string()
    }

    fn expand_err(input: &DeriveInput) -> String {
        let err = expand_inspectable(input).expect_err("expected macro expansion to fail");
        let compile_err = err.to_compile_error().to_string();
        assert!(
            compile_err.contains("compile_error"),
            "error should lower to compile_error!: {compile_err}"
        );
        err.to_string()
    }

    fn expand_all_errs(input: &DeriveInput) -> Vec<String> {
        let err = expand_inspectable(input).expect_err("expected macro expansion to fail");
        let compile_err = err.to_compile_error().to_string();
        assert!(
            compile_err.contains("compile_error"),
            "error should lower to compile_error!: {compile_err}"
        );
        err.into_iter().map(|e| e.to_string()).collect()
    }

    #[test]
    fn expansion_is_deterministic_across_repeated_invocations() {
        let input: DeriveInput = parse_quote! {
            #[inspect(crate = "crate::mock_core",)]
            struct TransformSpec {
                #[inspect(min = -10.0, max = 10.0, step = 0.25, label = "Speed", group = "Motion", tooltip = "Linear speed")]
                speed: f32,
                #[inspect(read_only)]
                id: u64,
                r#type: String,
                #[inspect(skip)]
                cache: usize,
            }
        };
        let first = expand_ok(&input);
        let second = expand_ok(&input);
        assert_eq!(first, second);
        assert!(first.contains("# [automatically_derived]"));
        assert!(first.contains(":: core :: primitive :: str"));
        assert!(first.contains("\"type\""));
        assert!(first.contains("self . r#type"));
        assert!(!first.contains("\"r#type\""));
        assert!(!first.contains("\"cache\""));
        assert!(first.contains("field_ui_metas"));
        assert!(first.contains("\"Speed\""));
        assert!(first.contains("\"Motion\""));
        assert!(first.contains("\"Linear speed\""));
    }

    #[test]
    fn unit_and_empty_braced_structs_expand_without_unused_value_binding_or_degenerate_match() {
        let unit: DeriveInput = parse_quote! {
            struct MarkerUnit;
        };
        let empty: DeriveInput = parse_quote! {
            struct EmptyBraced {}
        };
        let unit_out = expand_ok(&unit);
        let empty_out = expand_ok(&empty);
        assert!(unit_out.contains("_value :"));
        assert!(empty_out.contains("_value :"));
        assert!(!unit_out.contains("match name"));
        assert!(!empty_out.contains("match name"));
        assert!(unit_out.contains("\"MarkerUnit\""));
        assert!(empty_out.contains("\"EmptyBraced\""));
    }

    #[test]
    fn generic_struct_adds_deduplicated_bounds_only_for_generic_non_skipped_fields() {
        let input: DeriveInput = parse_quote! {
            struct Holder<T, U, const N: usize> {
                first: T,
                second: T,
                concrete: i32,
                global_shadow: ::other_mod::T,
                const_wrapped: FixedBuf<N>,
                #[inspect(skip)]
                marker: ::core::marker::PhantomData<U>,
            }
        };
        let out = expand_ok(&input);
        let t_bound = "T : :: unbound_engine_core :: inspect :: InspectField";
        assert_eq!(out.matches(t_bound).count(), 1);
        assert!(out.contains("FixedBuf < N > : :: unbound_engine_core :: inspect :: InspectField"));
        assert!(!out.contains("i32 : :: unbound_engine_core :: inspect :: InspectField"));
        assert!(!out.contains("other_mod :: T : :: unbound_engine_core"));
        assert!(!out.contains("U : :: unbound_engine_core :: inspect :: InspectField"));
    }

    #[test]
    fn generic_struct_with_associated_type_and_existing_where_clause_expands_cleanly() {
        let input: DeriveInput = parse_quote! {
            pub(crate) struct WithAssoc<'a, 'b: 'a, T: SpecTrait = DefaultSpec, const N: usize = 4>
            where
                T: Clone,
            {
                assoc: <T as SpecTrait>::Output,
                #[inspect(skip)]
                borrows: (&'a str, &'b str),
            }
        };
        let out = expand_ok(&input);
        assert!(out.contains("T : Clone"));
        assert!(out.contains(
            "< T as SpecTrait > :: Output : :: unbound_engine_core :: inspect :: InspectField"
        ));
        assert!(out.contains("\"WithAssoc\""));
    }

    #[test]
    fn cfg_attributes_on_fields_propagate_to_meta_and_accessors() {
        let input: DeriveInput = parse_quote! {
            struct CfgOnlyWritable {
                #[cfg(feature = "extra")]
                #[inspect(min = 0.0, max = 10.0)]
                extra: f32,
                #[inspect(read_only)]
                id: u64,
            }
        };
        let out = expand_ok(&input);
        assert_eq!(out.matches("# [cfg (feature = \"extra\")]").count(), 3);
        assert!(out.contains("let _ = & value ;"));
    }

    #[test]
    fn negative_zero_bounds_are_normalized_to_positive_zero() {
        let input: DeriveInput = parse_quote! {
            struct ZeroBounds {
                #[inspect(min = -0.0, max = -0.0)]
                value: f32,
            }
        };
        let out = expand_ok(&input);
        assert!(!out.contains("- 0f64"));
        assert!(!out.contains("-0f64"));
        assert!(out.contains("0f64"));
    }

    #[test]
    fn enums_expand_deterministically_and_unions_and_tuple_structs_fail() {
        let rich_enum: DeriveInput = parse_quote! {
            enum RichEnum {
                Unit,
                Tuple(#[inspect(min = 0.0, label = "Amount")] f32, String),
                Named {
                    #[inspect(group = "Combat", tooltip = "Hit damage")]
                    damage: i32,
                },
            }
        };
        let enum_out = expand_ok(&rich_enum);
        assert!(enum_out.contains("enum_variants"));
        assert!(enum_out.contains("active_variant"));
        assert!(enum_out.contains("\"Unit\""));
        assert!(enum_out.contains("\"Tuple\""));
        assert!(enum_out.contains("\"Named\""));
        assert!(enum_out.contains("\"0\""));
        assert!(enum_out.contains("\"1\""));
        assert!(enum_out.contains("BTreeMap"));
        assert!(!enum_out.contains(concat!("Hash", "Map")));
        assert!(!enum_out.contains(concat!("Hash", "Set")));

        let empty_enum_input: DeriveInput = parse_quote! {
            enum EmptyEnum {}
        };
        let empty_enum_out = expand_ok(&empty_enum_input);
        assert!(empty_enum_out.contains("\"EmptyEnum\""));

        let union_input: DeriveInput = parse_quote! {
            union BadUnion { a: i32, b: f32 }
        };
        assert!(expand_err(&union_input).contains("does not support unions"));

        let newtype_input: DeriveInput = parse_quote! {
            struct Speed(#[inspect(min = 0.0, max = 100.0, label = "Speed")] f32);
        };
        let newtype_out = expand_ok(&newtype_input);
        assert!(newtype_out.contains("\"Speed\""));
        assert!(newtype_out.contains("\"0\""));
        assert!(newtype_out.contains("self . 0"));
        assert!(newtype_out.contains("field_ui_metas"));

        let tuple_input: DeriveInput = parse_quote! {
            struct Pair(i32, #[inspect(read_only)] f32);
        };
        let tuple_out = expand_ok(&tuple_input);
        assert!(tuple_out.contains("\"0\""));
        assert!(tuple_out.contains("\"1\""));
        assert!(tuple_out.contains("self . 0"));
        assert!(tuple_out.contains("self . 1"));
        assert!(tuple_out.contains("ReadOnly"));

        let empty_tuple_input: DeriveInput = parse_quote! {
            struct EmptyTuple();
        };
        let empty_tuple_out = expand_ok(&empty_tuple_input);
        assert!(empty_tuple_out.contains("_value :"));
        assert!(!empty_tuple_out.contains("match name"));
        assert!(empty_tuple_out.contains("\"EmptyTuple\""));
    }

    #[test]
    fn malformed_container_attributes_return_clear_syn_errors() {
        let empty_attr: DeriveInput = parse_quote! {
            #[inspect()]
            struct S { x: i32 }
        };
        assert!(expand_err(&empty_attr).contains("empty container #[inspect()] attribute"));

        let bare_attr: DeriveInput = parse_quote! {
            #[inspect]
            struct S { x: i32 }
        };
        assert!(expand_err(&bare_attr).contains("expected parenthesized container attribute"));

        let name_value_attr: DeriveInput = parse_quote! {
            #[inspect = "crate"]
            struct S { x: i32 }
        };
        assert!(
            expand_err(&name_value_attr).contains("expected parenthesized container attribute")
        );

        let bracket_attr: DeriveInput = parse_quote! {
            #[inspect[crate = "crate"]]
            struct S { x: i32 }
        };
        assert!(expand_err(&bracket_attr).contains("expected parenthesized container attribute"));

        let missing_eq: DeriveInput = parse_quote! {
            #[inspect(crate)]
            struct S { x: i32 }
        };
        assert!(expand_err(&missing_eq).contains("requires a string path"));

        let unknown_attr: DeriveInput = parse_quote! {
            #[inspect(foo = "bar")]
            struct S { x: i32 }
        };
        let err = expand_err(&unknown_attr);
        assert!(err.contains("unknown container #[inspect(...)] attribute `foo`"));

        let empty_path: DeriveInput = parse_quote! {
            #[inspect(crate = "   ")]
            struct S { x: i32 }
        };
        assert!(expand_err(&empty_path).contains("must not be empty"));

        let generic_path: DeriveInput = parse_quote! {
            #[inspect(crate = "crate::core<T>")]
            struct S { x: i32 }
        };
        assert!(expand_err(&generic_path).contains("without generic arguments"));

        let invalid_path: DeriveInput = parse_quote! {
            #[inspect(crate = "crate::123")]
            struct S { x: i32 }
        };
        assert!(!expand_err(&invalid_path).is_empty());

        let trailing_tokens: DeriveInput = parse_quote! {
            #[inspect(crate = "crate", extra = "x")]
            struct S { x: i32 }
        };
        assert!(expand_err(&trailing_tokens).contains("unexpected trailing tokens"));

        let duplicate_crate: DeriveInput = parse_quote! {
            #[inspect(crate = "crate")]
            #[inspect(crate = "crate")]
            struct S { x: i32 }
        };
        assert!(expand_err(&duplicate_crate).contains("duplicate container"));
    }

    #[test]
    fn malformed_field_attributes_return_clear_syn_errors() {
        let empty_attr: DeriveInput = parse_quote! {
            struct S {
                #[inspect()]
                x: i32,
            }
        };
        assert!(expand_err(&empty_attr).contains("empty #[inspect()] attribute"));

        let bare_attr: DeriveInput = parse_quote! {
            struct S {
                #[inspect]
                x: i32,
            }
        };
        assert!(expand_err(&bare_attr).contains("expected parenthesized field attribute"));

        let name_value_attr: DeriveInput = parse_quote! {
            struct S {
                #[inspect = "skip"]
                x: i32,
            }
        };
        assert!(expand_err(&name_value_attr).contains("expected parenthesized field attribute"));

        let bracket_attr: DeriveInput = parse_quote! {
            struct S {
                #[inspect[skip]]
                x: i32,
            }
        };
        assert!(expand_err(&bracket_attr).contains("expected parenthesized field attribute"));

        let unknown_key: DeriveInput = parse_quote! {
            struct S {
                #[inspect(unknown = 1)]
                x: i32,
            }
        };
        assert!(expand_err(&unknown_key).contains("unknown #[inspect(...)] field attribute"));

        let keyword_key: DeriveInput = parse_quote! {
            struct S {
                #[inspect(crate = "x")]
                x: i32,
            }
        };
        let keyword_err = expand_err(&keyword_key);
        assert!(keyword_err.contains("unknown #[inspect(...)] field attribute `crate`"));
        assert!(keyword_err.contains("container attribute"));

        let missing_min_val: DeriveInput = parse_quote! {
            struct S {
                #[inspect(min)]
                x: f32,
            }
        };
        assert!(expand_err(&missing_min_val).contains("requires a value"));

        let missing_max_val: DeriveInput = parse_quote! {
            struct S {
                #[inspect(max)]
                x: f32,
            }
        };
        assert!(expand_err(&missing_max_val).contains("requires a value"));

        let missing_step_val: DeriveInput = parse_quote! {
            struct S {
                #[inspect(step)]
                x: f32,
            }
        };
        assert!(expand_err(&missing_step_val).contains("requires a value"));

        let missing_label_val: DeriveInput = parse_quote! {
            struct S {
                #[inspect(label)]
                x: f32,
            }
        };
        assert!(expand_err(&missing_label_val).contains("requires a string literal"));

        let non_str_group: DeriveInput = parse_quote! {
            struct S {
                #[inspect(group = 123)]
                x: f32,
            }
        };
        assert!(expand_err(&non_str_group).contains("expected string literal"));

        let empty_tooltip: DeriveInput = parse_quote! {
            struct S {
                #[inspect(tooltip = "   ")]
                x: f32,
            }
        };
        assert!(expand_err(&empty_tooltip).contains("must not be empty"));

        let dup_label: DeriveInput = parse_quote! {
            struct S {
                #[inspect(label = "A", label = "B")]
                x: f32,
            }
        };
        assert!(expand_err(&dup_label).contains("duplicate `label`"));

        let dup_group: DeriveInput = parse_quote! {
            struct S {
                #[inspect(group = "A")]
                #[inspect(group = "B")]
                x: f32,
            }
        };
        assert!(expand_err(&dup_group).contains("duplicate `group`"));

        let dup_tooltip: DeriveInput = parse_quote! {
            struct S {
                #[inspect(tooltip = "A", tooltip = "B")]
                x: f32,
            }
        };
        assert!(expand_err(&dup_tooltip).contains("duplicate `tooltip`"));

        let missing_comma: DeriveInput = parse_quote! {
            struct S {
                #[inspect(min = 0.0 max = 1.0)]
                x: f32,
            }
        };
        assert!(expand_err(&missing_comma).contains("expected `,`"));

        let flag_with_value: DeriveInput = parse_quote! {
            struct S {
                #[inspect(read_only = true)]
                x: i32,
            }
        };
        assert!(expand_err(&flag_with_value).contains("does not take a value"));

        let flag_with_args: DeriveInput = parse_quote! {
            struct S {
                #[inspect(read_only(true))]
                x: i32,
            }
        };
        assert!(expand_err(&flag_with_args).contains("does not take arguments"));

        let skip_with_value: DeriveInput = parse_quote! {
            struct S {
                #[inspect(skip = true)]
                x: i32,
            }
        };
        assert!(expand_err(&skip_with_value).contains("does not take a value"));

        let skip_with_args: DeriveInput = parse_quote! {
            struct S {
                #[inspect(skip(true))]
                x: i32,
            }
        };
        assert!(expand_err(&skip_with_args).contains("does not take arguments"));

        let dup_min: DeriveInput = parse_quote! {
            struct S {
                #[inspect(min = 0.0, min = 1.0)]
                x: f32,
            }
        };
        assert!(expand_err(&dup_min).contains("duplicate `min`"));

        let dup_max: DeriveInput = parse_quote! {
            struct S {
                #[inspect(max = 5.0)]
                #[inspect(max = 6.0)]
                x: f32,
            }
        };
        assert!(expand_err(&dup_max).contains("duplicate `max`"));

        let dup_step: DeriveInput = parse_quote! {
            struct S {
                #[inspect(step = 0.5, step = 1.0)]
                x: f32,
            }
        };
        assert!(expand_err(&dup_step).contains("duplicate `step`"));

        let dup_ro: DeriveInput = parse_quote! {
            struct S {
                #[inspect(read_only, readonly)]
                x: f32,
            }
        };
        assert!(expand_err(&dup_ro).contains("duplicate `read_only`"));

        let dup_skip: DeriveInput = parse_quote! {
            struct S {
                #[inspect(skip)]
                #[inspect(skip)]
                x: f32,
            }
        };
        assert!(expand_err(&dup_skip).contains("duplicate `skip`"));

        let bad_literal: DeriveInput = parse_quote! {
            struct S {
                #[inspect(min = "abc")]
                x: f32,
            }
        };
        assert!(expand_err(&bad_literal).contains("expected numeric literal"));

        let overflow_min: DeriveInput = parse_quote! {
            struct S {
                #[inspect(min = 1e400)]
                x: f32,
            }
        };
        assert!(expand_err(&overflow_min).contains("finite number"));

        let overflow_max: DeriveInput = parse_quote! {
            struct S {
                #[inspect(max = -1e400)]
                x: f32,
            }
        };
        assert!(expand_err(&overflow_max).contains("finite number"));

        let overflow_step: DeriveInput = parse_quote! {
            struct S {
                #[inspect(step = 1e400)]
                x: f32,
            }
        };
        assert!(expand_err(&overflow_step).contains("finite positive number"));

        let zero_step: DeriveInput = parse_quote! {
            struct S {
                #[inspect(step = 0.0)]
                x: f32,
            }
        };
        assert!(expand_err(&zero_step).contains("finite positive number"));

        let neg_zero_step: DeriveInput = parse_quote! {
            struct S {
                #[inspect(step = -0.0)]
                x: f32,
            }
        };
        assert!(expand_err(&neg_zero_step).contains("finite positive number"));

        let neg_step: DeriveInput = parse_quote! {
            struct S {
                #[inspect(step = -1.0)]
                x: f32,
            }
        };
        assert!(expand_err(&neg_step).contains("finite positive number"));

        let inverted_range: DeriveInput = parse_quote! {
            struct S {
                #[inspect(min = 10.0, max = 5.0)]
                x: f32,
            }
        };
        assert!(expand_err(&inverted_range).contains("must not exceed"));

        let inverted_split: DeriveInput = parse_quote! {
            struct S {
                #[inspect(min = 10.0)]
                #[inspect(max = 5.0)]
                x: f32,
            }
        };
        assert!(expand_err(&inverted_split).contains("must not exceed"));

        let invalid_on_skipped: DeriveInput = parse_quote! {
            struct S {
                #[inspect(skip, min = 10.0, max = 5.0)]
                x: f32,
            }
        };
        assert!(expand_err(&invalid_on_skipped).contains("must not exceed"));
    }

    fn fnv1a_64(bytes: &[u8]) -> u64 {
        let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
        for &byte in bytes {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(0x0100_0000_01b3);
        }
        hash
    }

    #[test]
    fn mutually_exclusive_skip_combinations_return_clear_errors() {
        let cases: [(&str, DeriveInput, &str); 10] = [
            (
                "skip + read_only",
                parse_quote! {
                    struct S {
                        #[inspect(skip, read_only)]
                        x: i32,
                    }
                },
                "`skip` cannot be combined with `read_only`",
            ),
            (
                "skip + readonly",
                parse_quote! {
                    struct S {
                        #[inspect(skip, readonly)]
                        x: i32,
                    }
                },
                "`skip` cannot be combined with `read_only`",
            ),
            (
                "skip + min",
                parse_quote! {
                    struct S {
                        #[inspect(skip, min = 0.0)]
                        x: f32,
                    }
                },
                "`skip` cannot be combined with `min`",
            ),
            (
                "skip + max",
                parse_quote! {
                    struct S {
                        #[inspect(skip, max = 10.0)]
                        x: f32,
                    }
                },
                "`skip` cannot be combined with `max`",
            ),
            (
                "skip + step",
                parse_quote! {
                    struct S {
                        #[inspect(skip, step = 0.5)]
                        x: f32,
                    }
                },
                "`skip` cannot be combined with `step`",
            ),
            (
                "skip + label",
                parse_quote! {
                    struct S {
                        #[inspect(skip, label = "X")]
                        x: f32,
                    }
                },
                "`skip` cannot be combined with `label`",
            ),
            (
                "skip + group",
                parse_quote! {
                    struct S {
                        #[inspect(skip, group = "G")]
                        x: f32,
                    }
                },
                "`skip` cannot be combined with `group`",
            ),
            (
                "skip + tooltip",
                parse_quote! {
                    struct S {
                        #[inspect(skip, tooltip = "T")]
                        x: f32,
                    }
                },
                "`skip` cannot be combined with `tooltip`",
            ),
            (
                "split skip + min",
                parse_quote! {
                    struct S {
                        #[inspect(skip)]
                        #[inspect(min = 1.0)]
                        x: f32,
                    }
                },
                "`skip` cannot be combined with `min`",
            ),
            (
                "split read_only + skip",
                parse_quote! {
                    struct S {
                        #[inspect(read_only)]
                        #[inspect(skip)]
                        x: i32,
                    }
                },
                "`skip` cannot be combined with `read_only`",
            ),
        ];

        for (label, input, expected) in cases {
            let err = expand_err(&input);
            assert!(
                err.contains(expected),
                "case `{label}` expected `{expected}`, got `{err}`"
            );
        }
    }

    #[test]
    fn extended_diagnostics_matrix_covers_delimiters_ui_meta_and_non_finite_values() {
        let duplicate_inline_crate: DeriveInput = parse_quote! {
            #[inspect(crate = "crate::a", crate = "crate::b")]
            struct S { x: i32 }
        };
        assert!(expand_err(&duplicate_inline_crate).contains("duplicate container"));

        let brace_container: DeriveInput = parse_quote! {
            #[inspect{crate = "crate"}]
            struct S { x: i32 }
        };
        assert!(
            expand_err(&brace_container).contains("expected parenthesized container attribute")
        );

        let non_ident_container: DeriveInput = parse_quote! {
            #[inspect(123)]
            struct S { x: i32 }
        };
        assert!(expand_err(&non_ident_container).contains("unknown container #[inspect(...)]"));

        let empty_group_key: DeriveInput = parse_quote! {
            struct S {
                #[inspect(group = "")]
                x: i32,
            }
        };
        assert!(expand_err(&empty_group_key).contains("must not be empty"));

        let unknown_ui_key: DeriveInput = parse_quote! {
            struct S {
                #[inspect(category = "General")]
                x: i32,
            }
        };
        assert!(
            expand_err(&unknown_ui_key)
                .contains("unknown #[inspect(...)] field attribute `category`")
        );

        let brace_field: DeriveInput = parse_quote! {
            struct S {
                #[inspect{read_only}]
                x: i32,
            }
        };
        assert!(expand_err(&brace_field).contains("expected parenthesized field attribute"));

        let nan_ident_min: DeriveInput = parse_quote! {
            struct S {
                #[inspect(min = NaN)]
                x: f32,
            }
        };
        assert!(expand_err(&nan_ident_min).contains("expected numeric literal"));

        let inf_path_max: DeriveInput = parse_quote! {
            struct S {
                #[inspect(max = f64::INFINITY)]
                x: f32,
            }
        };
        assert!(expand_err(&inf_path_max).contains("expected numeric literal"));

        let expr_min: DeriveInput = parse_quote! {
            struct S {
                #[inspect(min = 1.0 + 2.0)]
                x: f32,
            }
        };
        assert!(expand_err(&expr_min).contains("expected numeric literal"));

        let underflow_step: DeriveInput = parse_quote! {
            struct S {
                #[inspect(step = 1e-400)]
                x: f32,
            }
        };
        assert!(expand_err(&underflow_step).contains("finite positive number"));

        let neg_grouped_step: DeriveInput = parse_quote! {
            struct S {
                #[inspect(step = -(0.25))]
                x: f32,
            }
        };
        assert!(expand_err(&neg_grouped_step).contains("finite positive number"));

        let inverted_negative_range: DeriveInput = parse_quote! {
            struct S {
                #[inspect(min = (-1.0), max = (-5.0))]
                x: f32,
            }
        };
        assert!(expand_err(&inverted_negative_range).contains("must not exceed"));

        let generic_tuple: DeriveInput = parse_quote! {
            struct GenericTuple<T>(T, #[inspect(skip)] i32);
        };
        let generic_tuple_out = expand_ok(&generic_tuple);
        assert!(
            generic_tuple_out.contains("T : :: unbound_engine_core :: inspect :: InspectField")
        );
        assert!(generic_tuple_out.contains("self . 0"));
        assert!(!generic_tuple_out.contains("\"1\""));
    }

    #[test]
    fn unknown_attribute_typos_and_aliases_suggest_closest_valid_key() {
        let field_cases: [(&str, DeriveInput, &str); 11] = [
            (
                "camelCase readOnly",
                parse_quote! { struct S { #[inspect(readOnly)] x: i32 } },
                "did you mean `read_only`?",
            ),
            (
                "transposed lable",
                parse_quote! { struct S { #[inspect(lable = "HP")] x: f32 } },
                "did you mean `label`?",
            ),
            (
                "typo grup",
                parse_quote! { struct S { #[inspect(grup = "Core")] x: f32 } },
                "did you mean `group`?",
            ),
            (
                "snake tool_tip",
                parse_quote! { struct S { #[inspect(tool_tip = "Info")] x: f32 } },
                "did you mean `tooltip`?",
            ),
            (
                "typo skp",
                parse_quote! { struct S { #[inspect(skp)] x: i32 } },
                "did you mean `skip`?",
            ),
            (
                "plural steps",
                parse_quote! { struct S { #[inspect(steps = 0.5)] x: f32 } },
                "did you mean `step`?",
            ),
            (
                "alias minimum",
                parse_quote! { struct S { #[inspect(minimum = 0.0)] x: f32 } },
                "did you mean `min`?",
            ),
            (
                "alias maximum",
                parse_quote! { struct S { #[inspect(maximum = 10.0)] x: f32 } },
                "did you mean `max`?",
            ),
            (
                "alias category",
                parse_quote! { struct S { #[inspect(category = "Stats")] x: f32 } },
                "did you mean `group`?",
            ),
            (
                "alias hidden",
                parse_quote! { struct S { #[inspect(hidden)] x: i32 } },
                "did you mean `skip`?",
            ),
            (
                "typo toltip",
                parse_quote! { struct S { #[inspect(toltip = "Help")] x: f32 } },
                "did you mean `tooltip`?",
            ),
        ];

        for (label, input, expected) in field_cases {
            let err = expand_err(&input);
            assert!(
                err.contains(expected),
                "case `{label}` expected `{expected}`, got `{err}`"
            );
        }

        let unrelated: DeriveInput = parse_quote! {
            struct S {
                #[inspect(zzzzz = 1)]
                x: i32,
            }
        };
        assert!(!expand_err(&unrelated).contains("did you mean"));

        let container_typo: DeriveInput = parse_quote! {
            #[inspect(crat = "crate")]
            struct S { x: i32 }
        };
        assert!(expand_err(&container_typo).contains("did you mean `crate`?"));

        let container_alias: DeriveInput = parse_quote! {
            #[inspect(crate_path = "crate")]
            struct S { x: i32 }
        };
        assert!(expand_err(&container_alias).contains("did you mean `crate`?"));

        let field_attr_on_container: DeriveInput = parse_quote! {
            #[inspect(skip)]
            struct S { x: i32 }
        };
        let field_on_container_err = expand_err(&field_attr_on_container);
        assert!(field_on_container_err.contains("is a field attribute"));
    }

    #[test]
    fn enum_variant_level_inspect_attrs_and_missing_values_after_eq_fail_cleanly() {
        let valid_variant_attrs: DeriveInput = parse_quote! {
            enum State {
                #[inspect(skip)]
                Hidden(i32),
                #[inspect(label = "Running", tooltip = "Active simulation")]
                Active(f32),
            }
        };
        let valid_out = expand_ok(&valid_variant_attrs);
        assert!(valid_out.contains("\"Running\""));
        assert!(valid_out.contains("\"Active simulation\""));
        assert!(valid_out.contains("field_name : \"\""));
        assert!(valid_out.contains("Option :: None"));
        assert!(valid_out.contains("active_variant (self) . is_some ()"));

        let variant_typo: DeriveInput = parse_quote! {
            enum State {
                #[inspect(lable = "Bad")]
                Idle,
            }
        };
        assert!(expand_err(&variant_typo).contains("did you mean `label`?"));

        let variant_field_attr: DeriveInput = parse_quote! {
            enum State {
                #[inspect(min = 0.0)]
                Idle,
            }
        };
        assert!(expand_err(&variant_field_attr).contains("is a field attribute"));

        let variant_skip_with_label: DeriveInput = parse_quote! {
            enum State {
                #[inspect(skip, label = "Hidden")]
                Hidden,
            }
        };
        assert!(
            expand_err(&variant_skip_with_label).contains("`skip` cannot be combined with `label`")
        );

        let variant_skip_with_tooltip: DeriveInput = parse_quote! {
            enum State {
                #[inspect(skip, tooltip = "Hidden")]
                Hidden,
            }
        };
        assert!(
            expand_err(&variant_skip_with_tooltip)
                .contains("`skip` cannot be combined with `tooltip`")
        );

        let empty_min_eq: DeriveInput = parse_quote! {
            struct S {
                #[inspect(min =)]
                x: f32,
            }
        };
        assert!(expand_err(&empty_min_eq).contains("expected numeric literal for `min`"));

        let empty_min_before_comma: DeriveInput = parse_quote! {
            struct S {
                #[inspect(min =, max = 10.0)]
                x: f32,
            }
        };
        assert!(expand_err(&empty_min_before_comma).contains("expected numeric literal for `min`"));

        let empty_label_eq: DeriveInput = parse_quote! {
            struct S {
                #[inspect(label =)]
                x: f32,
            }
        };
        assert!(expand_err(&empty_label_eq).contains("expected string literal for `label`"));

        let empty_crate_eq: DeriveInput = parse_quote! {
            #[inspect(crate =)]
            struct S { x: i32 }
        };
        assert!(expand_err(&empty_crate_eq).contains("requires a string path"));
    }

    #[test]
    fn multi_field_and_multi_variant_errors_are_aggregated_in_single_pass() {
        let bad_struct: DeriveInput = parse_quote! {
            struct BadStruct {
                #[inspect(min = 10.0, max = 2.0)]
                a: f32,
                #[inspect(step = 0.0)]
                b: f32,
                #[inspect(lable = "C")]
                c: i32,
            }
        };
        let struct_errs = expand_all_errs(&bad_struct);
        assert_eq!(struct_errs.len(), 3);
        assert!(struct_errs[0].contains("must not exceed"));
        assert!(struct_errs[1].contains("finite positive number"));
        assert!(struct_errs[2].contains("did you mean `label`?"));

        let bad_enum: DeriveInput = parse_quote! {
            enum BadEnum {
                #[inspect(toltip = "Unit tip")]
                Unit,
                Tuple(#[inspect(step = -1.0)] f32),
                Named {
                    #[inspect(min = 5.0, max = 1.0)]
                    value: f32,
                },
            }
        };
        let enum_errs = expand_all_errs(&bad_enum);
        assert_eq!(enum_errs.len(), 3);
        assert!(enum_errs[0].contains("did you mean `tooltip`?"));
        assert!(enum_errs[1].contains("finite positive number"));
        assert!(enum_errs[2].contains("must not exceed"));
    }

    #[test]
    fn expanded_tokens_use_absolute_paths_and_produce_identical_hashes() {
        let input: DeriveInput = parse_quote! {
            struct ComplexDeterministic<'a, T, const N: usize>
            where
                T: ::core::clone::Clone,
            {
                #[inspect(min = -100.0, max = 100.0, step = 0.25, label = "Scalar", group = "Math", tooltip = "Clamped scalar")]
                scalar: f32,
                #[inspect(read_only)]
                tag: u64,
                payload: T,
                #[cfg(feature = "extra")]
                extra: i32,
                #[inspect(skip)]
                borrow: &'a ::core::primitive::str,
            }
        };

        let baseline = expand_ok(&input);
        let baseline_hash = fnv1a_64(baseline.as_bytes());
        for _ in 0..8 {
            let current = expand_ok(&input);
            assert_eq!(current, baseline);
            assert_eq!(fnv1a_64(current.as_bytes()), baseline_hash);
        }

        assert!(baseline.contains(":: core :: option :: Option :: Some"));
        assert!(baseline.contains(":: core :: option :: Option :: None"));
        assert!(baseline.contains(":: core :: result :: Result :: Ok"));
        assert!(baseline.contains(":: core :: result :: Result :: Err"));
        assert!(baseline.contains(":: core :: primitive :: str"));
        assert!(baseline.contains(":: std :: string :: ToString :: to_string"));
        assert!(baseline.contains(":: unbound_engine_core :: inspect :: Inspectable"));
        assert!(baseline.contains(":: unbound_engine_core :: inspect :: FieldMeta"));
        assert!(baseline.contains(":: unbound_engine_core :: inspect :: FieldUiMeta"));
        assert!(!baseline.contains(concat!("Hash", "Map")));
        assert!(!baseline.contains(concat!("Hash", "Set")));
    }

    #[test]
    fn enum_expansion_is_byte_deterministic_and_uses_zero_alloc_fast_paths() {
        let input: DeriveInput = parse_quote! {
            enum ActionState<T> {
                Idle,
                AllSkipped(#[inspect(skip)] u64),
                ReadOnlyOnly {
                    #[inspect(read_only, label = "Id")]
                    id: u64,
                },
                Active {
                    #[inspect(min = 0.0, max = 100.0, step = 1.0, group = "Combat")]
                    power: f32,
                    r#type: T,
                },
            }
        };

        let baseline = expand_ok(&input);
        let baseline_hash = fnv1a_64(baseline.as_bytes());
        for _ in 0..8 {
            let current = expand_ok(&input);
            assert_eq!(current, baseline);
            assert_eq!(fnv1a_64(current.as_bytes()), baseline_hash);
        }

        assert!(baseline.contains(":: std :: collections :: BTreeMap :: pop_first"));
        assert!(baseline.contains("for (__key , _) in __fields"));
        assert!(baseline.contains(":: std :: collections :: BTreeMap :: is_empty (& __fields)"));
        assert!(baseline.contains(":: std :: collections :: BTreeMap :: keys (& __fields)"));
        assert!(baseline.contains(":: std :: collections :: BTreeMap :: remove (& mut __fields"));
        assert!(baseline.contains("InspectError :: UnknownField (__key)"));
        assert!(baseline.contains("InspectError :: ReadOnly (__key)"));
        assert!(!baseline.contains("Vec :: new"));
        assert!(!baseline.contains("vec !"));
        assert!(!baseline.contains(concat!("Hash", "Map")));
        assert!(!baseline.contains(concat!("Hash", "Set")));
    }

    #[test]
    fn struct_expansion_uses_static_const_slices_without_hot_path_heap_allocations() {
        let input: DeriveInput = parse_quote! {
            struct ZeroAllocStruct {
                #[inspect(min = 0.0, max = 10.0, label = "Weight", group = "Physics", tooltip = "Mass")]
                weight: f32,
                #[inspect(read_only)]
                tag: u64,
                active: bool,
            }
        };

        let out = expand_ok(&input);
        assert!(out.contains("const { let fields : & ["));
        assert!(out.contains("const { let ui_metas : & ["));
        assert!(!out.contains("Vec :: new"));
        assert!(!out.contains("vec !"));
        assert!(!out.contains("String :: new"));
        assert!(!out.contains("Clone :: clone"));
        assert!(!out.contains("format !"));
    }

    #[test]
    fn hardened_container_and_field_diagnostics_cover_boundary_inputs() {
        let valid_crate_then_unknown: DeriveInput = parse_quote! {
            #[inspect(crate = "crate::a")]
            #[inspect(foo = "bar")]
            struct S { x: i32 }
        };
        assert!(
            expand_err(&valid_crate_then_unknown)
                .contains("unknown container #[inspect(...)] attribute `foo`")
        );

        let valid_crate_then_empty: DeriveInput = parse_quote! {
            #[inspect(crate = "crate::a")]
            #[inspect()]
            struct S { x: i32 }
        };
        assert!(
            expand_err(&valid_crate_then_empty).contains("empty container #[inspect()] attribute")
        );

        let non_str_crate_ident: DeriveInput = parse_quote! {
            #[inspect(crate = my_core)]
            struct S { x: i32 }
        };
        assert!(expand_err(&non_str_crate_ident).contains("requires a string path"));

        let non_str_crate_int: DeriveInput = parse_quote! {
            #[inspect(crate = 123)]
            struct S { x: i32 }
        };
        assert!(expand_err(&non_str_crate_int).contains("requires a string path"));

        let invalid_crate_path: DeriveInput = parse_quote! {
            #[inspect(crate = "crate::123")]
            struct S { x: i32 }
        };
        assert!(expand_err(&invalid_crate_path).contains("invalid module path in container"));

        let leading_comma_field: DeriveInput = parse_quote! {
            struct S {
                #[inspect(, min = 0.0)]
                x: f32,
            }
        };
        assert!(
            expand_err(&leading_comma_field)
                .contains("expected #[inspect(...)] field attribute name")
        );

        let double_comma_field: DeriveInput = parse_quote! {
            struct S {
                #[inspect(min = 0.0, , max = 1.0)]
                x: f32,
            }
        };
        assert!(
            expand_err(&double_comma_field)
                .contains("expected #[inspect(...)] field attribute name")
        );

        let literal_field_key: DeriveInput = parse_quote! {
            struct S {
                #[inspect(123)]
                x: f32,
            }
        };
        assert!(
            expand_err(&literal_field_key)
                .contains("expected #[inspect(...)] field attribute name")
        );

        let flag_bracket_cases: [DeriveInput; 4] = [
            parse_quote! { struct S { #[inspect(skip[true])] x: i32 } },
            parse_quote! { struct S { #[inspect(skip{true})] x: i32 } },
            parse_quote! { struct S { #[inspect(read_only[true])] x: i32 } },
            parse_quote! { struct S { #[inspect(readonly{true})] x: i32 } },
        ];
        for input in flag_bracket_cases {
            assert!(expand_err(&input).contains("does not take arguments"));
        }
    }

    #[test]
    fn damerau_levenshtein_flat_buffer_matches_expected_edit_distances() {
        assert_eq!(super::damerau_levenshtein("", ""), 0);
        assert_eq!(super::damerau_levenshtein("min", ""), 3);
        assert_eq!(super::damerau_levenshtein("", "label"), 5);
        assert_eq!(super::damerau_levenshtein("label", "label"), 0);
        assert_eq!(super::damerau_levenshtein("lable", "label"), 1);
        assert_eq!(super::damerau_levenshtein("label", "lable"), 1);
        assert_eq!(super::damerau_levenshtein("toltip", "tooltip"), 1);
        assert_eq!(super::damerau_levenshtein("grup", "group"), 1);
        assert_eq!(super::damerau_levenshtein("read_only", "readonly"), 1);
    }
}
