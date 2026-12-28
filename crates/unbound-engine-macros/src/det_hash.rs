use std::collections::BTreeSet;

use proc_macro2::{Span, TokenStream as TokenStream2};
use quote::{ToTokens, format_ident, quote};
use syn::ext::IdentExt;
use syn::parse::{Parse, ParseStream};
use syn::spanned::Spanned;
use syn::{
    Attribute, Data, DataEnum, DeriveInput, Error, Fields, Ident, LitStr, MacroDelimiter, Meta,
    Path, PathArguments, Token, Type,
};

use crate::{collect_cfg_attrs, combine_error, damerau_levenshtein, type_uses_generic_params};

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
    skip: Option<Span>,
}

enum FieldAttrItem {
    Skip(Span),
}

struct FieldAttrList {
    items: Vec<FieldAttrItem>,
}

const ALLOWED_FIELD_ATTRS: &str = "skip";

fn suggest_field_attr(key: &str) -> Option<&'static str> {
    let normalized = key.to_ascii_lowercase();
    match normalized.as_str() {
        "ignore" | "hidden" | "hide" | "omit" | "exclude" | "transient" | "cache" => {
            return Some("skip");
        }
        _ => {}
    }
    if damerau_levenshtein(&normalized, "skip") <= 2 {
        Some("skip")
    } else {
        None
    }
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

fn reject_flag_arguments(input: ParseStream<'_>, key: &str) -> syn::Result<()> {
    if input.peek(Token![=]) {
        let eq: Token![=] = input.parse()?;
        return Err(Error::new(
            eq.span(),
            format!("flag `{key}` in #[det_hash(...)] does not take a value"),
        ));
    }
    if input.peek(syn::token::Paren) {
        let content;
        let paren = syn::parenthesized!(content in input);
        let _ = content.parse::<TokenStream2>();
        return Err(Error::new(
            paren.span.join(),
            format!("flag `{key}` in #[det_hash(...)] does not take arguments"),
        ));
    }
    if input.peek(syn::token::Bracket) {
        let content;
        let bracket = syn::bracketed!(content in input);
        let _ = content.parse::<TokenStream2>();
        return Err(Error::new(
            bracket.span.join(),
            format!("flag `{key}` in #[det_hash(...)] does not take arguments"),
        ));
    }
    if input.peek(syn::token::Brace) {
        let content;
        let brace = syn::braced!(content in input);
        let _ = content.parse::<TokenStream2>();
        return Err(Error::new(
            brace.span.join(),
            format!("flag `{key}` in #[det_hash(...)] does not take arguments"),
        ));
    }
    Ok(())
}

impl Parse for FieldAttrList {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        if input.is_empty() {
            return Err(Error::new(
                input.span(),
                format!("empty #[det_hash()] attribute; expected: {ALLOWED_FIELD_ATTRS}"),
            ));
        }

        let mut items = Vec::new();
        while !input.is_empty() {
            let ident = Ident::parse_any(input).map_err(|_| {
                Error::new(
                    input.span(),
                    format!(
                        "expected #[det_hash(...)] field attribute name; expected: {ALLOWED_FIELD_ATTRS}"
                    ),
                )
            })?;
            let key = ident.to_string();
            match key.as_str() {
                "skip" => {
                    reject_flag_arguments(input, "skip")?;
                    items.push(FieldAttrItem::Skip(ident.span()));
                }
                _ => {
                    let msg = if key == "crate" {
                        format!(
                            "unknown #[det_hash(...)] field attribute `crate`; `crate = \"...\"` is only valid as a container attribute on the struct or enum; expected: {ALLOWED_FIELD_ATTRS}"
                        )
                    } else if let Some(suggestion) = suggest_field_attr(&key) {
                        format!(
                            "unknown #[det_hash(...)] field attribute `{key}`; did you mean `{suggestion}`? expected: {ALLOWED_FIELD_ATTRS}"
                        )
                    } else {
                        format!(
                            "unknown #[det_hash(...)] field attribute `{key}`; expected: {ALLOWED_FIELD_ATTRS}"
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
                    "expected `,` between #[det_hash(...)] arguments",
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
                "empty container #[det_hash()] attribute; expected `crate = \"...\"`",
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
                    "container #[det_hash(crate = \"...\")] path must not be empty",
                ));
            }
            let core_path: Path = lit.parse().map_err(|err| {
                Error::new_spanned(
                    &lit,
                    format!("invalid module path in container #[det_hash(crate = \"...\")]: {err}"),
                )
            })?;
            if core_path
                .segments
                .iter()
                .any(|seg| !matches!(seg.arguments, PathArguments::None))
            {
                return Err(Error::new_spanned(
                    &lit,
                    "container #[det_hash(crate = \"...\")] must be a plain module path without generic arguments",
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
                        "duplicate container #[det_hash(crate = \"...\")] attribute",
                    ));
                }
                return Err(Error::new(
                    input.span(),
                    "unexpected trailing tokens in container #[det_hash(...)]",
                ));
            }
            return Ok(Self { core_path });
        }
        if let Ok(ident) = Ident::parse_any(input) {
            let key = ident.to_string();
            let msg = if key == "skip" {
                "unknown container #[det_hash(...)] attribute `skip`; `skip` is a field attribute and must be placed on a field rather than the container; expected `crate = \"...\"`".to_string()
            } else if let Some(suggestion) = suggest_container_attr(&key) {
                format!(
                    "unknown container #[det_hash(...)] attribute `{ident}`; did you mean `{suggestion}`? expected `crate = \"...\"`"
                )
            } else {
                format!(
                    "unknown container #[det_hash(...)] attribute `{ident}`; expected `crate = \"...\"`"
                )
            };
            return Err(Error::new(ident.span(), msg));
        }
        Err(Error::new(
            input.span(),
            "unknown container #[det_hash(...)] attribute; expected `crate = \"...\"`",
        ))
    }
}

fn parse_container_config(attrs: &[Attribute]) -> syn::Result<ContainerConfig> {
    let mut cfg = ContainerConfig::default();
    let mut seen_crate = false;
    for attr in attrs {
        if !attr.path().is_ident("det_hash") {
            continue;
        }
        let list = match &attr.meta {
            Meta::List(list) if matches!(list.delimiter, MacroDelimiter::Paren(_)) => list,
            _ => {
                return Err(Error::new_spanned(
                    attr,
                    "expected parenthesized container attribute, e.g. #[det_hash(crate = \"path::to::core\")]",
                ));
            }
        };
        if list.tokens.is_empty() {
            return Err(Error::new_spanned(
                attr,
                "empty container #[det_hash()] attribute; expected `crate = \"...\"`",
            ));
        }
        let item: ContainerAttrItem = list.parse_args()?;
        if seen_crate {
            return Err(Error::new_spanned(
                attr,
                "duplicate container #[det_hash(crate = \"...\")] attribute",
            ));
        }
        cfg.core_path = item.core_path;
        seen_crate = true;
    }
    Ok(cfg)
}

fn parse_field_config(attrs: &[Attribute]) -> syn::Result<FieldConfig> {
    let mut cfg = FieldConfig::default();
    for attr in attrs {
        if !attr.path().is_ident("det_hash") {
            continue;
        }
        let meta_list = match &attr.meta {
            Meta::List(list) if matches!(list.delimiter, MacroDelimiter::Paren(_)) => list,
            _ => {
                return Err(Error::new_spanned(
                    attr,
                    "expected parenthesized field attribute, e.g. #[det_hash(skip)]",
                ));
            }
        };
        if meta_list.tokens.is_empty() {
            return Err(Error::new_spanned(
                attr,
                format!("empty #[det_hash()] attribute; expected: {ALLOWED_FIELD_ATTRS}"),
            ));
        }
        let list: FieldAttrList = meta_list.parse_args()?;
        for item in list.items {
            match item {
                FieldAttrItem::Skip(span) => {
                    if cfg.skip.is_some() {
                        return Err(Error::new(span, "duplicate `skip` in #[det_hash(...)]"));
                    }
                    cfg.skip = Some(span);
                }
            }
        }
    }
    Ok(cfg)
}

fn reject_variant_det_hash_attrs(attrs: &[Attribute]) -> syn::Result<()> {
    let mut errors: Option<Error> = None;
    for attr in attrs {
        if attr.path().is_ident("det_hash") {
            combine_error(
                &mut errors,
                Error::new_spanned(
                    attr,
                    "#[det_hash(...)] is not supported on enum variants; place #[det_hash(skip)] on variant fields or #[det_hash(crate = \"...\")] on the enum",
                ),
            );
        }
    }
    if let Some(err) = errors {
        Err(err)
    } else {
        Ok(())
    }
}

fn add_generic_bounds(
    generics: &mut syn::Generics,
    core_path: &Path,
    hashed_field_types: &[&Type],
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

    let mut seen = BTreeSet::new();
    let mut bounded = Vec::new();
    for field_ty in hashed_field_types {
        if !type_uses_generic_params(field_ty, &generic_params) {
            continue;
        }
        let key = field_ty.to_token_stream().to_string();
        if seen.insert(key) {
            bounded.push(*field_ty);
        }
    }

    if !bounded.is_empty() {
        let where_clause = generics.make_where_clause();
        for field_ty in bounded {
            where_clause.predicates.push(syn::parse_quote!(
                #field_ty: #core_path::det_hash::DeterministicHash
            ));
        }
    }
}

pub(crate) fn expand_deterministic_hash(input: &DeriveInput) -> syn::Result<TokenStream2> {
    let container_cfg = parse_container_config(&input.attrs)?;
    let core_path = &container_cfg.core_path;

    match &input.data {
        Data::Struct(data_struct) => expand_struct(input, core_path, &data_struct.fields),
        Data::Enum(data_enum) => expand_enum(input, core_path, data_enum),
        Data::Union(data_union) => Err(Error::new_spanned(
            data_union.union_token,
            "#[derive(DeterministicHash)] does not support unions",
        )),
    }
}

fn expand_struct(
    input: &DeriveInput,
    core_path: &Path,
    fields: &Fields,
) -> syn::Result<TokenStream2> {
    let struct_ident = &input.ident;

    struct StructFieldEntry<'a> {
        member: TokenStream2,
        field: &'a syn::Field,
    }

    let struct_fields: Vec<StructFieldEntry<'_>> = match fields {
        Fields::Named(named) => named
            .named
            .iter()
            .map(|field| {
                let ident = field
                    .ident
                    .as_ref()
                    .ok_or_else(|| Error::new_spanned(field, "expected named field"))?;
                Ok(StructFieldEntry {
                    member: quote!(#ident),
                    field,
                })
            })
            .collect::<syn::Result<Vec<_>>>()?,
        Fields::Unnamed(unnamed) => unnamed
            .unnamed
            .iter()
            .enumerate()
            .map(|(idx, field)| {
                let index = syn::Index::from(idx);
                StructFieldEntry {
                    member: quote!(#index),
                    field,
                }
            })
            .collect(),
        Fields::Unit => Vec::new(),
    };

    let mut errors: Option<Error> = None;
    let mut hash_stmts = Vec::with_capacity(struct_fields.len());
    let mut active_field_types = Vec::with_capacity(struct_fields.len());
    let mut has_unconditional_field = false;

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
        let field_ty = &field.ty;
        let cfg_attrs = collect_cfg_attrs(&field.attrs);
        if cfg_attrs.is_empty() {
            has_unconditional_field = true;
        }
        active_field_types.push(field_ty);
        hash_stmts.push(quote! {
            #(#cfg_attrs)*
            <#field_ty as #core_path::det_hash::DeterministicHash>::deterministic_hash(
                &self.#member,
                hasher,
            );
        });
    }

    if let Some(err) = errors {
        return Err(err);
    }

    let mut generics = input.generics.clone();
    add_generic_bounds(&mut generics, core_path, &active_field_types);
    let (impl_generics, ty_generics, where_clause) = generics.split_for_impl();

    let hasher_param = if hash_stmts.is_empty() {
        quote!(_hasher)
    } else {
        quote!(hasher)
    };
    let suppress_cfg_unused_hasher = if !hash_stmts.is_empty() && !has_unconditional_field {
        quote!(let _ = &hasher;)
    } else {
        TokenStream2::new()
    };

    Ok(quote! {
        #[automatically_derived]
        #[allow(deprecated)]
        impl #impl_generics #core_path::det_hash::DeterministicHash for #struct_ident #ty_generics #where_clause {
            fn deterministic_hash(&self, #hasher_param: &mut #core_path::hash::Blake3Hasher) {
                #suppress_cfg_unused_hasher
                #(#hash_stmts)*
            }
        }
    })
}

enum VariantFieldKind<'a> {
    Unnamed,
    Named(&'a Ident),
}

struct ParsedVariantField<'a> {
    kind: VariantFieldKind<'a>,
    binding_ident: Ident,
    field_ty: &'a Type,
    cfg_attrs: Vec<&'a Attribute>,
    skipped: bool,
}

fn expand_enum(
    input: &DeriveInput,
    core_path: &Path,
    data_enum: &DataEnum,
) -> syn::Result<TokenStream2> {
    let enum_ident = &input.ident;
    let mut errors: Option<Error> = None;
    let mut match_arms = Vec::with_capacity(data_enum.variants.len());
    let mut active_field_types = Vec::new();
    let mut has_unconditional_variant = false;

    for (variant_idx, variant) in data_enum.variants.iter().enumerate() {
        if let Err(err) = reject_variant_det_hash_attrs(&variant.attrs) {
            combine_error(&mut errors, err);
        }

        let discriminant = u32::try_from(variant_idx).map_err(|_| {
            Error::new_spanned(
                variant,
                "#[derive(DeterministicHash)] supports at most u32::MAX enum variants",
            )
        })?;
        let variant_ident = &variant.ident;
        let variant_cfg_attrs = collect_cfg_attrs(&variant.attrs);
        if variant_cfg_attrs.is_empty() {
            has_unconditional_variant = true;
        }

        let mut parsed_fields = Vec::new();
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
                    let field_ty = &field.ty;
                    let cfg_attrs = collect_cfg_attrs(&field.attrs);
                    if !skipped {
                        active_field_types.push(field_ty);
                    }
                    parsed_fields.push(ParsedVariantField {
                        kind: VariantFieldKind::Unnamed,
                        binding_ident: format_ident!("__field_{idx}"),
                        field_ty,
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
                    let member_ident = field
                        .ident
                        .as_ref()
                        .ok_or_else(|| Error::new_spanned(field, "expected named field"))?;
                    let skipped = cfg.skip.is_some();
                    let field_ty = &field.ty;
                    let cfg_attrs = collect_cfg_attrs(&field.attrs);
                    if !skipped {
                        active_field_types.push(field_ty);
                    }
                    parsed_fields.push(ParsedVariantField {
                        kind: VariantFieldKind::Named(member_ident),
                        binding_ident: format_ident!("__field_{idx}"),
                        field_ty,
                        cfg_attrs,
                        skipped,
                    });
                }
            }
        }

        let pattern = build_variant_pattern(variant_ident, &variant.fields, &parsed_fields);
        let field_hash_stmts: Vec<TokenStream2> = parsed_fields
            .iter()
            .filter(|pf| !pf.skipped)
            .map(|pf| {
                let binding = &pf.binding_ident;
                let field_ty = pf.field_ty;
                let cfg_attrs = &pf.cfg_attrs;
                quote! {
                    #(#cfg_attrs)*
                    <#field_ty as #core_path::det_hash::DeterministicHash>::deterministic_hash(
                        #binding,
                        hasher,
                    );
                }
            })
            .collect();

        match_arms.push(quote! {
            #(#variant_cfg_attrs)*
            #pattern => {
                #core_path::hash::Blake3Hasher::write_u32(hasher, #discriminant);
                #(#field_hash_stmts)*
            }
        });
    }

    if let Some(err) = errors {
        return Err(err);
    }

    let mut generics = input.generics.clone();
    add_generic_bounds(&mut generics, core_path, &active_field_types);
    let (impl_generics, ty_generics, where_clause) = generics.split_for_impl();

    let (hasher_param, body) = if data_enum.variants.is_empty() {
        (quote!(_hasher), quote!(match *self {}))
    } else {
        let suppress_cfg_unused_hasher = if !has_unconditional_variant {
            quote!(let _ = &hasher;)
        } else {
            TokenStream2::new()
        };
        (
            quote!(hasher),
            quote! {
                #suppress_cfg_unused_hasher
                match self {
                    #(#match_arms)*
                }
            },
        )
    };

    Ok(quote! {
        #[automatically_derived]
        #[allow(deprecated)]
        impl #impl_generics #core_path::det_hash::DeterministicHash for #enum_ident #ty_generics #where_clause {
            fn deterministic_hash(&self, #hasher_param: &mut #core_path::hash::Blake3Hasher) {
                #body
            }
        }
    })
}

fn build_variant_pattern(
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
                    if pf.skipped {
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
                if pf.skipped {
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

#[cfg(test)]
mod tests {
    use syn::{DeriveInput, parse_quote};

    use super::expand_deterministic_hash;

    fn expand_ok(input: &DeriveInput) -> String {
        expand_deterministic_hash(input)
            .expect("expected macro expansion to succeed")
            .to_string()
    }

    fn expand_err(input: &DeriveInput) -> String {
        let err = expand_deterministic_hash(input).expect_err("expected macro expansion to fail");
        let compile_err = err.to_compile_error().to_string();
        assert!(
            compile_err.contains("compile_error"),
            "error should lower to compile_error!: {compile_err}"
        );
        err.to_string()
    }

    fn expand_all_errs(input: &DeriveInput) -> Vec<String> {
        let err = expand_deterministic_hash(input).expect_err("expected macro expansion to fail");
        let compile_err = err.to_compile_error().to_string();
        assert!(
            compile_err.contains("compile_error"),
            "error should lower to compile_error!: {compile_err}"
        );
        err.into_iter().map(|e| e.to_string()).collect()
    }

    #[test]
    fn named_tuple_unit_and_enum_expand_deterministically() {
        let named: DeriveInput = parse_quote! {
            #[det_hash(crate = "crate::mock_core",)]
            struct BodyState {
                x: f32,
                r#type: u64,
                #[det_hash(skip,)]
                cached_norm: f32,
            }
        };
        let first = expand_ok(&named);
        let second = expand_ok(&named);
        assert_eq!(first, second);
        assert!(first.contains("# [automatically_derived]"));
        assert!(first.contains("crate :: mock_core :: det_hash :: DeterministicHash"));
        assert!(first.contains("crate :: mock_core :: hash :: Blake3Hasher"));
        assert!(first.contains("& self . x"));
        assert!(first.contains("& self . r#type"));
        assert!(!first.contains("cached_norm"));

        let tuple: DeriveInput = parse_quote! {
            struct Pair(f32, #[det_hash(skip)] u64, i32);
        };
        let tuple_out = expand_ok(&tuple);
        assert!(tuple_out.contains(":: unbound_engine_core :: det_hash :: DeterministicHash"));
        assert!(tuple_out.contains("& self . 0"));
        assert!(!tuple_out.contains("& self . 1"));
        assert!(tuple_out.contains("& self . 2"));

        let unit: DeriveInput = parse_quote! {
            struct UnitMarker;
        };
        let unit_out = expand_ok(&unit);
        assert!(
            unit_out.contains("_hasher : & mut :: unbound_engine_core :: hash :: Blake3Hasher")
        );

        let empty_tuple: DeriveInput = parse_quote! {
            struct EmptyTuple();
        };
        assert!(expand_ok(&empty_tuple).contains("_hasher :"));

        let rich_enum: DeriveInput = parse_quote! {
            enum Action {
                Idle,
                Move(f32, #[det_hash(skip)] u64),
                Cast {
                    spell_id: u32,
                    #[det_hash(skip)]
                    preview: bool,
                },
            }
        };
        let enum_out = expand_ok(&rich_enum);
        assert!(enum_out.contains("write_u32 (hasher , 0u32)"));
        assert!(enum_out.contains("write_u32 (hasher , 1u32)"));
        assert!(enum_out.contains("write_u32 (hasher , 2u32)"));
        assert!(enum_out.contains("Self :: Move (__field_0 , _)"));
        assert!(enum_out.contains("Self :: Cast { spell_id : __field_0 , .. }"));
        assert!(!enum_out.contains("preview"));

        let empty_enum: DeriveInput = parse_quote! {
            enum Never {}
        };
        let empty_enum_out = expand_ok(&empty_enum);
        assert!(empty_enum_out.contains("_hasher :"));
        assert!(empty_enum_out.contains("match * self { }"));
    }

    #[test]
    fn generic_bounds_apply_only_to_non_skipped_generic_fields() {
        let input: DeriveInput = parse_quote! {
            struct Container<'a, T, U, const N: usize>
            where
                T: Clone,
            {
                primary: T,
                duplicate: T,
                concrete: u32,
                shadow: ::other::T,
                arr: [T; N],
                #[det_hash(skip)]
                ignored_u: U,
                #[det_hash(skip)]
                label: &'a str,
            }
        };
        let out = expand_ok(&input);
        let t_bound = "T : :: unbound_engine_core :: det_hash :: DeterministicHash";
        assert_eq!(out.matches(t_bound).count(), 1);
        assert!(out.contains("[T ; N] : :: unbound_engine_core :: det_hash :: DeterministicHash"));
        assert!(out.contains("T : Clone"));
        assert!(!out.contains("u32 : :: unbound_engine_core :: det_hash :: DeterministicHash"));
        assert!(!out.contains("other :: T : :: unbound_engine_core"));
        assert!(!out.contains("U : :: unbound_engine_core :: det_hash :: DeterministicHash"));
    }

    #[test]
    fn cfg_attributes_propagate_and_guard_hasher_usage() {
        let input: DeriveInput = parse_quote! {
            struct CfgOnly {
                #[cfg(feature = "extra")]
                extra: u32,
                #[det_hash(skip)]
                cached: u64,
            }
        };
        let out = expand_ok(&input);
        assert!(out.contains("let _ = & hasher ;"));
        assert!(out.contains("# [cfg (feature = \"extra\")]"));
    }

    #[test]
    fn unions_and_malformed_attributes_produce_clear_diagnostics() {
        let bad_union: DeriveInput = parse_quote! {
            union RawBits { a: u32, b: f32 }
        };
        assert!(expand_err(&bad_union).contains("does not support unions"));

        let container_cases: [(&str, DeriveInput, &str); 11] = [
            (
                "empty container attr",
                parse_quote! { #[det_hash()] struct S { x: i32 } },
                "empty container #[det_hash()] attribute",
            ),
            (
                "bare container attr",
                parse_quote! { #[det_hash] struct S { x: i32 } },
                "expected parenthesized container attribute",
            ),
            (
                "bracket container attr",
                parse_quote! { #[det_hash[crate = "crate"]] struct S { x: i32 } },
                "expected parenthesized container attribute",
            ),
            (
                "missing eq",
                parse_quote! { #[det_hash(crate)] struct S { x: i32 } },
                "requires a string path",
            ),
            (
                "empty crate path",
                parse_quote! { #[det_hash(crate = "  ")] struct S { x: i32 } },
                "must not be empty",
            ),
            (
                "generic crate path",
                parse_quote! { #[det_hash(crate = "crate::core<T>")] struct S { x: i32 } },
                "without generic arguments",
            ),
            (
                "duplicate container crate",
                parse_quote! {
                    #[det_hash(crate = "crate::a")]
                    #[det_hash(crate = "crate::b")]
                    struct S { x: i32 }
                },
                "duplicate container",
            ),
            (
                "trailing container tokens",
                parse_quote! { #[det_hash(crate = "crate", extra = 1)] struct S { x: i32 } },
                "unexpected trailing tokens",
            ),
            (
                "typo container attr",
                parse_quote! { #[det_hash(crat = "crate")] struct S { x: i32 } },
                "did you mean `crate`?",
            ),
            (
                "alias container attr",
                parse_quote! { #[det_hash(crate_path = "crate")] struct S { x: i32 } },
                "did you mean `crate`?",
            ),
            (
                "skip on container",
                parse_quote! { #[det_hash(skip)] struct S { x: i32 } },
                "is a field attribute",
            ),
        ];
        for (label, input, expected) in container_cases {
            let err = expand_err(&input);
            assert!(
                err.contains(expected),
                "case `{label}` expected `{expected}`, got `{err}`"
            );
        }

        let field_cases: [(&str, DeriveInput, &str); 11] = [
            (
                "empty field attr",
                parse_quote! { struct S { #[det_hash()] x: i32 } },
                "empty #[det_hash()] attribute",
            ),
            (
                "bare field attr",
                parse_quote! { struct S { #[det_hash] x: i32 } },
                "expected parenthesized field attribute",
            ),
            (
                "skip with value",
                parse_quote! { struct S { #[det_hash(skip = true)] x: i32 } },
                "does not take a value",
            ),
            (
                "skip with parens",
                parse_quote! { struct S { #[det_hash(skip(true))] x: i32 } },
                "does not take arguments",
            ),
            (
                "skip with brackets",
                parse_quote! { struct S { #[det_hash(skip[true])] x: i32 } },
                "does not take arguments",
            ),
            (
                "skip with braces",
                parse_quote! { struct S { #[det_hash(skip{true})] x: i32 } },
                "does not take arguments",
            ),
            (
                "duplicate skip",
                parse_quote! { struct S { #[det_hash(skip, skip)] x: i32 } },
                "duplicate `skip`",
            ),
            (
                "crate on field",
                parse_quote! { struct S { #[det_hash(crate = "crate")] x: i32 } },
                "only valid as a container attribute",
            ),
            (
                "typo field attr",
                parse_quote! { struct S { #[det_hash(skp)] x: i32 } },
                "did you mean `skip`?",
            ),
            (
                "alias field attr",
                parse_quote! { struct S { #[det_hash(ignore)] x: i32 } },
                "did you mean `skip`?",
            ),
            (
                "unknown field attr",
                parse_quote! { struct S { #[det_hash(zzzzz)] x: i32 } },
                "unknown #[det_hash(...)] field attribute `zzzzz`",
            ),
        ];
        for (label, input, expected) in field_cases {
            let err = expand_err(&input);
            assert!(
                err.contains(expected),
                "case `{label}` expected `{expected}`, got `{err}`"
            );
        }

        let variant_attr: DeriveInput = parse_quote! {
            enum E {
                #[det_hash(skip)]
                A,
            }
        };
        assert!(expand_err(&variant_attr).contains("not supported on enum variants"));
    }

    #[test]
    fn multi_field_and_multi_variant_errors_aggregate_in_single_pass() {
        let bad_struct: DeriveInput = parse_quote! {
            struct Bad {
                #[det_hash(skp)]
                a: i32,
                #[det_hash(skip = true)]
                b: i32,
            }
        };
        let struct_errs = expand_all_errs(&bad_struct);
        assert_eq!(struct_errs.len(), 2);
        assert!(struct_errs[0].contains("did you mean `skip`?"));
        assert!(struct_errs[1].contains("does not take a value"));

        let bad_enum: DeriveInput = parse_quote! {
            enum BadEnum {
                #[det_hash(skip)]
                A,
                B(#[det_hash(ignore)] u32),
                C {
                    #[det_hash(crate = "crate")]
                    x: i32,
                },
            }
        };
        let enum_errs = expand_all_errs(&bad_enum);
        assert_eq!(enum_errs.len(), 3);
        assert!(enum_errs[0].contains("not supported on enum variants"));
        assert!(enum_errs[1].contains("did you mean `skip`?"));
        assert!(enum_errs[2].contains("only valid as a container attribute"));
    }
}
