//! `unbound-engine-macros`: L0 static metadata proc-macro crate providing `#[derive(Inspectable)]`.

use std::collections::BTreeSet;

use proc_macro::TokenStream;
use proc_macro2::{Span, TokenStream as TokenStream2, TokenTree};
use quote::{ToTokens, quote};
use syn::ext::IdentExt;
use syn::parse::{Parse, ParseStream};
use syn::spanned::Spanned;
use syn::{
    Attribute, Data, DeriveInput, Error, Expr, ExprGroup, ExprLit, ExprParen, ExprUnary, Fields,
    GenericArgument, Ident, Lit, MacroDelimiter, Meta, Path, PathArguments, ReturnType, Token,
    Type, UnOp, parse_macro_input,
};

/// Derives `Inspectable` static field metadata and dynamic get/set accessors for named or unit
/// structs.
///
/// Supported container-level attributes:
/// - `#[inspect(crate = "path::to::core")]`: overrides the core crate path
///   (defaults to `::unbound_engine_core`).
///
/// Supported field-level attributes:
/// - `#[inspect(min = <f64>, max = <f64>, step = <f64>)]`: declares numeric bounds and step;
/// - `#[inspect(read_only)]` / `#[inspect(readonly)]`: marks the field as read-only;
/// - `#[inspect(skip)]`: excludes the field from static metadata and dynamic access.
#[proc_macro_derive(Inspectable, attributes(inspect))]
pub fn derive_inspectable(input: TokenStream) -> TokenStream {
    let input = parse_macro_input!(input as DeriveInput);
    match expand_inspectable(&input) {
        Ok(tokens) => tokens.into(),
        Err(err) => err.to_compile_error().into(),
    }
}

/// Container-level `#[inspect(...)]` configuration.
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

/// Field-level `#[inspect(...)]` configuration.
#[derive(Default)]
struct FieldConfig {
    min: Option<(f64, Span, Span)>,
    max: Option<(f64, Span, Span)>,
    step: Option<(f64, Span, Span)>,
    read_only: Option<Span>,
    skip: Option<Span>,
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
}

struct FieldAttrList {
    items: Vec<FieldAttrItem>,
}

impl Parse for FieldAttrList {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        if input.is_empty() {
            return Err(Error::new(
                input.span(),
                "empty #[inspect()] attribute; expected one of: min, max, step, read_only, readonly, skip",
            ));
        }

        let mut items = Vec::new();
        while !input.is_empty() {
            let ident = Ident::parse_any(input)?;
            let key = ident.to_string();
            match key.as_str() {
                "min" => {
                    if !input.peek(Token![=]) {
                        return Err(Error::new(
                            ident.span(),
                            "`min` in #[inspect(...)] requires a value, e.g. `min = 0.0`",
                        ));
                    }
                    let _: Token![=] = input.parse()?;
                    let (value, val_span) = parse_signed_number(input)?;
                    items.push(FieldAttrItem::Min {
                        value: normalize_zero(value),
                        key_span: ident.span(),
                        val_span,
                    });
                }
                "max" => {
                    if !input.peek(Token![=]) {
                        return Err(Error::new(
                            ident.span(),
                            "`max` in #[inspect(...)] requires a value, e.g. `max = 100.0`",
                        ));
                    }
                    let _: Token![=] = input.parse()?;
                    let (value, val_span) = parse_signed_number(input)?;
                    items.push(FieldAttrItem::Max {
                        value: normalize_zero(value),
                        key_span: ident.span(),
                        val_span,
                    });
                }
                "step" => {
                    if !input.peek(Token![=]) {
                        return Err(Error::new(
                            ident.span(),
                            "`step` in #[inspect(...)] requires a value, e.g. `step = 0.5`",
                        ));
                    }
                    let _: Token![=] = input.parse()?;
                    let (value, val_span) = parse_signed_number(input)?;
                    items.push(FieldAttrItem::Step {
                        value: normalize_zero(value),
                        key_span: ident.span(),
                        val_span,
                    });
                }
                "read_only" | "readonly" => {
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
                    items.push(FieldAttrItem::ReadOnly(ident.span()));
                }
                "skip" => {
                    if input.peek(Token![=]) {
                        let eq: Token![=] = input.parse()?;
                        return Err(Error::new(
                            eq.span(),
                            "flag `skip` in #[inspect(...)] does not take a value",
                        ));
                    }
                    if input.peek(syn::token::Paren) {
                        let content;
                        let paren = syn::parenthesized!(content in input);
                        let _ = content.parse::<TokenStream2>();
                        return Err(Error::new(
                            paren.span.join(),
                            "flag `skip` in #[inspect(...)] does not take arguments",
                        ));
                    }
                    items.push(FieldAttrItem::Skip(ident.span()));
                }
                _ => {
                    return Err(Error::new(
                        ident.span(),
                        format!(
                            "unknown #[inspect(...)] field attribute `{key}`; expected one of: min, max, step, read_only, readonly, skip"
                        ),
                    ));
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
            let _: Token![=] = input.parse()?;
            let lit: syn::LitStr = input.parse()?;
            if lit.value().trim().is_empty() {
                return Err(Error::new_spanned(
                    &lit,
                    "container #[inspect(crate = \"...\")] path must not be empty",
                ));
            }
            let core_path: Path = lit.parse()?;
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
            return Err(Error::new(
                ident.span(),
                format!(
                    "unknown container #[inspect(...)] attribute `{ident}`; expected `crate = \"...\"`"
                ),
            ));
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
    let raw = ident.to_string();
    raw.strip_prefix("r#").unwrap_or(&raw).to_string()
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
        if seen_crate {
            return Err(Error::new_spanned(
                attr,
                "duplicate container #[inspect(crate = \"...\")] attribute",
            ));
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
        cfg.core_path = item.core_path;
        seen_crate = true;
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
                "empty #[inspect()] attribute; expected one of: min, max, step, read_only, readonly, skip",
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
            .or_else(|| cfg.read_only.map(|span| ("read_only", span)));
        if let Some((attr_name, span)) = conflict {
            return Err(Error::new(
                span,
                format!("`skip` cannot be combined with `{attr_name}` in #[inspect(...)]"),
            ));
        }
    }

    Ok(cfg)
}

fn collect_cfg_attrs(attrs: &[Attribute]) -> Vec<&Attribute> {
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

fn type_uses_generic_params(ty: &Type, params: &BTreeSet<String>) -> bool {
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

fn expand_inspectable(input: &DeriveInput) -> syn::Result<TokenStream2> {
    let container_cfg = parse_container_config(&input.attrs)?;
    let core_path = &container_cfg.core_path;
    let struct_ident = &input.ident;
    let struct_name_str = unraw_ident(struct_ident);

    let named_fields: Vec<&syn::Field> = match &input.data {
        Data::Struct(data_struct) => match &data_struct.fields {
            Fields::Named(fields) => fields.named.iter().collect(),
            Fields::Unit => Vec::new(),
            Fields::Unnamed(fields) => {
                return Err(Error::new_spanned(
                    fields,
                    "#[derive(Inspectable)] only supports structs with named fields or unit structs",
                ));
            }
        },
        Data::Enum(data_enum) => {
            return Err(Error::new_spanned(
                data_enum.enum_token,
                "#[derive(Inspectable)] does not support enums",
            ));
        }
        Data::Union(data_union) => {
            return Err(Error::new_spanned(
                data_union.union_token,
                "#[derive(Inspectable)] does not support unions",
            ));
        }
    };

    let mut meta_entries = Vec::new();
    let mut get_arms = Vec::new();
    let mut set_arms = Vec::new();
    let mut active_field_types = Vec::new();
    let mut has_writable_field = false;
    let mut has_unconditional_writable_field = false;

    for field in named_fields {
        let cfg = parse_field_config(&field.attrs)?;
        if cfg.skip.is_some() {
            continue;
        }
        let field_ident = field
            .ident
            .as_ref()
            .ok_or_else(|| Error::new_spanned(field, "expected named field"))?;
        let field_name = unraw_ident(field_ident);
        let field_ty = &field.ty;
        let field_ty_str = field_ty.to_token_stream().to_string();
        let read_only = cfg.read_only.is_some();
        let cfg_attrs = collect_cfg_attrs(&field.attrs);

        active_field_types.push(field_ty);

        let range_tokens = if cfg.min.is_some() || cfg.max.is_some() || cfg.step.is_some() {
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
        };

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

        get_arms.push(quote! {
            #(#cfg_attrs)*
            #field_name => ::core::result::Result::Ok(
                #core_path::inspect::InspectField::to_field_value(&self.#field_ident)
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
            let range_check = if cfg.min.is_some() || cfg.max.is_some() {
                let min_tok = match cfg.min {
                    Some((v, _, _)) => quote!(::core::option::Option::Some(#v)),
                    None => quote!(::core::option::Option::None),
                };
                let max_tok = match cfg.max {
                    Some((v, _, _)) => quote!(::core::option::Option::Some(#v)),
                    None => quote!(::core::option::Option::None),
                };
                quote! {
                    #core_path::inspect::validate_field_range(#field_name, &value, #min_tok, #max_tok)?;
                }
            } else {
                TokenStream2::new()
            };

            set_arms.push(quote! {
                #(#cfg_attrs)*
                #field_name => {
                    #range_check
                    #core_path::inspect::InspectField::set_from_field_value(
                        &mut self.#field_ident,
                        #field_name,
                        value,
                    )
                }
            });
        }
    }

    let mut generics = input.generics.clone();
    let mut generic_params = BTreeSet::new();
    for ty_param in generics.type_params() {
        generic_params.insert(ty_param.ident.to_string());
    }
    for const_param in generics.const_params() {
        generic_params.insert(const_param.ident.to_string());
    }

    if !generic_params.is_empty() && !active_field_types.is_empty() {
        let mut seen_bounds = BTreeSet::new();
        let mut bounded_types = Vec::new();
        for field_ty in &active_field_types {
            if !type_uses_generic_params(field_ty, &generic_params) {
                continue;
            }
            let key = field_ty.to_token_stream().to_string();
            if seen_bounds.insert(key) {
                bounded_types.push(*field_ty);
            }
        }
        if !bounded_types.is_empty() {
            let where_clause = generics.make_where_clause();
            for field_ty in bounded_types {
                where_clause
                    .predicates
                    .push(syn::parse_quote!(#field_ty: #core_path::inspect::InspectField));
            }
        }
    }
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

    #[test]
    fn expansion_is_deterministic_across_repeated_invocations() {
        let input: DeriveInput = parse_quote! {
            #[inspect(crate = "crate::mock_core",)]
            struct TransformSpec {
                #[inspect(min = -10.0, max = 10.0, step = 0.25)]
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
    fn unsupported_items_return_clear_syn_errors() {
        let enum_input: DeriveInput = parse_quote! {
            enum BadEnum { A, B }
        };
        assert!(expand_err(&enum_input).contains("does not support enums"));

        let empty_enum_input: DeriveInput = parse_quote! {
            enum EmptyEnum {}
        };
        assert!(expand_err(&empty_enum_input).contains("does not support enums"));

        let union_input: DeriveInput = parse_quote! {
            union BadUnion { a: i32, b: f32 }
        };
        assert!(expand_err(&union_input).contains("does not support unions"));

        let tuple_input: DeriveInput = parse_quote! {
            struct BadTuple(i32, f32);
        };
        assert!(
            expand_err(&tuple_input)
                .contains("only supports structs with named fields or unit structs")
        );

        let empty_tuple_input: DeriveInput = parse_quote! {
            struct EmptyTuple();
        };
        assert!(
            expand_err(&empty_tuple_input)
                .contains("only supports structs with named fields or unit structs")
        );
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
        assert!(expand_err(&keyword_key).contains("unknown #[inspect(...)] field attribute"));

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
        let cases: [(&str, DeriveInput, &str); 7] = [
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
    fn extended_diagnostics_matrix_covers_delimiters_unknown_groups_and_non_finite_values() {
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
        assert!(
            expand_err(&empty_group_key)
                .contains("unknown #[inspect(...)] field attribute `group`")
        );

        let long_group_key: DeriveInput = parse_quote! {
            struct S {
                #[inspect(group = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")]
                x: i32,
            }
        };
        assert!(
            expand_err(&long_group_key).contains("unknown #[inspect(...)] field attribute `group`")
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
            struct GenericTuple<T>(T, i32);
        };
        assert!(
            expand_err(&generic_tuple)
                .contains("only supports structs with named fields or unit structs")
        );

        let struct_enum: DeriveInput = parse_quote! {
            enum RichEnum {
                Named { value: i32 },
            }
        };
        assert!(expand_err(&struct_enum).contains("does not support enums"));
    }

    #[test]
    fn expanded_tokens_use_absolute_paths_and_produce_identical_hashes() {
        let input: DeriveInput = parse_quote! {
            struct ComplexDeterministic<'a, T, const N: usize>
            where
                T: ::core::clone::Clone,
            {
                #[inspect(min = -100.0, max = 100.0, step = 0.25)]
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
        assert!(!baseline.contains("HashMap"));
        assert!(!baseline.contains("HashSet"));
    }
}
