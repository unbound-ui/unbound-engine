//! `unbound-engine-macros`: L0 static metadata proc-macro crate providing `#[derive(Inspectable)]`.

use proc_macro::TokenStream;
use proc_macro2::{Span, TokenStream as TokenStream2};
use quote::{ToTokens, quote};
use syn::ext::IdentExt;
use syn::parse::{Parse, ParseStream};
use syn::{
    Attribute, Data, DeriveInput, Error, Expr, ExprGroup, ExprLit, ExprParen, ExprUnary, Fields,
    Ident, Lit, Path, Token, UnOp, parse_macro_input,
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
    min: Option<(f64, Span)>,
    max: Option<(f64, Span)>,
    step: Option<(f64, Span)>,
    read_only: Option<Span>,
    skip: Option<Span>,
}

enum FieldAttrItem {
    Min(f64, Span),
    Max(f64, Span),
    Step(f64, Span),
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
                    let _: Token![=] = input.parse()?;
                    let value = normalize_zero(parse_signed_number(input)?);
                    items.push(FieldAttrItem::Min(value, ident.span()));
                }
                "max" => {
                    let _: Token![=] = input.parse()?;
                    let value = normalize_zero(parse_signed_number(input)?);
                    items.push(FieldAttrItem::Max(value, ident.span()));
                }
                "step" => {
                    let _: Token![=] = input.parse()?;
                    let value = normalize_zero(parse_signed_number(input)?);
                    items.push(FieldAttrItem::Step(value, ident.span()));
                }
                "read_only" | "readonly" => {
                    if input.peek(Token![=]) {
                        return Err(Error::new(
                            input.span(),
                            format!("flag `{key}` in #[inspect(...)] does not take a value"),
                        ));
                    }
                    items.push(FieldAttrItem::ReadOnly(ident.span()));
                }
                "skip" => {
                    if input.peek(Token![=]) {
                        return Err(Error::new(
                            input.span(),
                            "flag `skip` in #[inspect(...)] does not take a value",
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
            let _: Token![crate] = input.parse()?;
            let _: Token![=] = input.parse()?;
            let lit: syn::LitStr = input.parse()?;
            if lit.value().trim().is_empty() {
                return Err(Error::new_spanned(
                    &lit,
                    "container #[inspect(crate = \"...\")] path must not be empty",
                ));
            }
            let core_path: Path = lit.parse()?;
            if input.peek(Token![,]) {
                let _: Token![,] = input.parse()?;
            }
            if !input.is_empty() {
                return Err(Error::new(
                    input.span(),
                    "unexpected trailing tokens in container #[inspect(...)]",
                ));
            }
            return Ok(Self { core_path });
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

fn parse_signed_number(input: ParseStream<'_>) -> syn::Result<f64> {
    let expr: Expr = input.parse()?;
    eval_numeric_expr(&expr)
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
        let item: ContainerAttrItem = attr.parse_args()?;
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
        let list: FieldAttrList = attr.parse_args()?;
        for item in list.items {
            match item {
                FieldAttrItem::Min(val, span) => {
                    if cfg.min.is_some() {
                        return Err(Error::new(span, "duplicate `min` in #[inspect(...)]"));
                    }
                    if !val.is_finite() {
                        return Err(Error::new(span, "`min` must be a finite number"));
                    }
                    cfg.min = Some((val, span));
                }
                FieldAttrItem::Max(val, span) => {
                    if cfg.max.is_some() {
                        return Err(Error::new(span, "duplicate `max` in #[inspect(...)]"));
                    }
                    if !val.is_finite() {
                        return Err(Error::new(span, "`max` must be a finite number"));
                    }
                    cfg.max = Some((val, span));
                }
                FieldAttrItem::Step(val, span) => {
                    if cfg.step.is_some() {
                        return Err(Error::new(span, "duplicate `step` in #[inspect(...)]"));
                    }
                    if !val.is_finite() || val <= 0.0 {
                        return Err(Error::new(span, "`step` must be a finite positive number"));
                    }
                    cfg.step = Some((val, span));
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

    if let (Some((min, min_span)), Some((max, _))) = (cfg.min, cfg.max)
        && min > max
    {
        return Err(Error::new(
            min_span,
            format!("`min` ({min}) must not exceed `max` ({max})"),
        ));
    }

    Ok(cfg)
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

        active_field_types.push(field_ty);

        let range_tokens = if cfg.min.is_some() || cfg.max.is_some() || cfg.step.is_some() {
            let min_tok = match cfg.min {
                Some((v, _)) => quote!(::core::option::Option::Some(#v)),
                None => quote!(::core::option::Option::None),
            };
            let max_tok = match cfg.max {
                Some((v, _)) => quote!(::core::option::Option::Some(#v)),
                None => quote!(::core::option::Option::None),
            };
            let step_tok = match cfg.step {
                Some((v, _)) => quote!(::core::option::Option::Some(#v)),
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
            #core_path::inspect::FieldMeta {
                name: #field_name,
                type_name: #field_ty_str,
                kind: <#field_ty as #core_path::inspect::InspectField>::KIND,
                range: #range_tokens,
                read_only: #read_only,
            }
        });

        get_arms.push(quote! {
            #field_name => ::core::result::Result::Ok(
                #core_path::inspect::InspectField::to_field_value(&self.#field_ident)
            ),
        });

        if read_only {
            set_arms.push(quote! {
                #field_name => ::core::result::Result::Err(
                    #core_path::inspect::InspectError::ReadOnly(::std::string::ToString::to_string(#field_name))
                ),
            });
        } else {
            has_writable_field = true;
            let range_check = if cfg.min.is_some() || cfg.max.is_some() {
                let min_tok = match cfg.min {
                    Some((v, _)) => quote!(::core::option::Option::Some(#v)),
                    None => quote!(::core::option::Option::None),
                };
                let max_tok = match cfg.max {
                    Some((v, _)) => quote!(::core::option::Option::Some(#v)),
                    None => quote!(::core::option::Option::None),
                };
                quote! {
                    #core_path::inspect::validate_field_range(#field_name, &value, #min_tok, #max_tok)?;
                }
            } else {
                TokenStream2::new()
            };

            set_arms.push(quote! {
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
    if generics.type_params().next().is_some() && !active_field_types.is_empty() {
        let where_clause = generics.make_where_clause();
        for field_ty in &active_field_types {
            where_clause
                .predicates
                .push(syn::parse_quote!(#field_ty: #core_path::inspect::InspectField));
        }
    }
    let (impl_generics, ty_generics, where_clause) = generics.split_for_impl();

    let fields_body = if meta_entries.is_empty() {
        quote!(&[])
    } else {
        quote! {
            const {
                &[
                    #(#meta_entries,)*
                ]
            }
        }
    };

    let value_param = if has_writable_field {
        quote!(value)
    } else {
        quote!(_value)
    };

    Ok(quote! {
        impl #impl_generics #core_path::inspect::Inspectable for #struct_ident #ty_generics #where_clause {
            fn type_name() -> &'static str {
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
                name: &str,
            ) -> ::core::result::Result<#core_path::inspect::FieldValue, #core_path::inspect::InspectError> {
                match name {
                    #(#get_arms)*
                    _ => ::core::result::Result::Err(
                        #core_path::inspect::InspectError::UnknownField(::std::string::ToString::to_string(name))
                    ),
                }
            }

            fn set_field(
                &mut self,
                name: &str,
                #value_param: #core_path::inspect::FieldValue,
            ) -> ::core::result::Result<(), #core_path::inspect::InspectError> {
                match name {
                    #(#set_arms)*
                    _ => ::core::result::Result::Err(
                        #core_path::inspect::InspectError::UnknownField(::std::string::ToString::to_string(name))
                    ),
                }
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
        expand_inspectable(input)
            .expect_err("expected macro expansion to fail")
            .to_string()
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
        assert!(first.contains("\"type\""));
        assert!(first.contains("self . r#type"));
        assert!(!first.contains("\"r#type\""));
        assert!(!first.contains("\"cache\""));
    }

    #[test]
    fn unit_and_empty_braced_structs_expand_without_unused_value_binding() {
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
        assert!(unit_out.contains("\"MarkerUnit\""));
        assert!(empty_out.contains("\"EmptyBraced\""));
    }

    #[test]
    fn generic_struct_adds_where_bounds_only_for_non_skipped_fields() {
        let input: DeriveInput = parse_quote! {
            struct Holder<T, U> {
                value: T,
                #[inspect(skip)]
                marker: ::core::marker::PhantomData<U>,
            }
        };
        let out = expand_ok(&input);
        assert!(out.contains("T : :: unbound_engine_core :: inspect :: InspectField"));
        assert!(!out.contains("U : :: unbound_engine_core :: inspect :: InspectField"));
    }

    #[test]
    fn unsupported_items_return_clear_syn_errors() {
        let enum_input: DeriveInput = parse_quote! {
            enum BadEnum { A, B }
        };
        assert!(expand_err(&enum_input).contains("does not support enums"));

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
        assert!(!expand_err(&bare_attr).is_empty());

        let name_value_attr: DeriveInput = parse_quote! {
            #[inspect = "crate"]
            struct S { x: i32 }
        };
        assert!(!expand_err(&name_value_attr).is_empty());

        let unknown_attr: DeriveInput = parse_quote! {
            #[inspect(foo = "bar")]
            struct S { x: i32 }
        };
        assert!(expand_err(&unknown_attr).contains("unknown container #[inspect(...)] attribute"));

        let empty_path: DeriveInput = parse_quote! {
            #[inspect(crate = "   ")]
            struct S { x: i32 }
        };
        assert!(expand_err(&empty_path).contains("must not be empty"));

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
        assert!(!expand_err(&bare_attr).is_empty());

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

        let skip_with_value: DeriveInput = parse_quote! {
            struct S {
                #[inspect(skip = true)]
                x: i32,
            }
        };
        assert!(expand_err(&skip_with_value).contains("does not take a value"));

        let dup_min: DeriveInput = parse_quote! {
            struct S {
                #[inspect(min = 0.0, min = 1.0)]
                x: f32,
            }
        };
        assert!(expand_err(&dup_min).contains("duplicate `min`"));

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

        let zero_step: DeriveInput = parse_quote! {
            struct S {
                #[inspect(step = 0.0)]
                x: f32,
            }
        };
        assert!(expand_err(&zero_step).contains("finite positive number"));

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

        let invalid_on_skipped: DeriveInput = parse_quote! {
            struct S {
                #[inspect(skip, min = 10.0, max = 5.0)]
                x: f32,
            }
        };
        assert!(expand_err(&invalid_on_skipped).contains("must not exceed"));
    }
}
