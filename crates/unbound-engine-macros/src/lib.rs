//! `unbound-engine-macros`：L0 静态元数据过程宏 crate，提供 `#[derive(Inspectable)]` 派生实现。

use proc_macro::TokenStream;
use proc_macro2::{Span, TokenStream as TokenStream2};
use quote::{ToTokens, quote};
use syn::parse::{Parse, ParseStream};
use syn::{
    Attribute, Data, DeriveInput, Error, Expr, ExprLit, ExprUnary, Fields, Ident, Lit, Path, Token,
    UnOp, parse_macro_input,
};

/// 为具名结构体派生 `Inspectable` 静态字段元数据与动态读写访问器。
///
/// 支持结构体级属性：
/// - `#[inspect(crate = "path::to::core")]`：自定义核心 crate 路径（默认 `::unbound_engine_core`）。
///
/// 支持字段级属性：
/// - `#[inspect(min = <f64>, max = <f64>, step = <f64>)]`：声明数值范围与步长约束；
/// - `#[inspect(read_only)]` / `#[inspect(readonly)]`：将字段标记为只读；
/// - `#[inspect(skip)]`：从静态元数据与动态读写中跳过该字段。
#[proc_macro_derive(Inspectable, attributes(inspect))]
pub fn derive_inspectable(input: TokenStream) -> TokenStream {
    let input = parse_macro_input!(input as DeriveInput);
    match expand_inspectable(&input) {
        Ok(tokens) => tokens.into(),
        Err(err) => err.to_compile_error().into(),
    }
}

/// 结构体级 `#[inspect(...)]` 配置。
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

/// 字段级 `#[inspect(...)]` 配置。
#[derive(Default)]
struct FieldConfig {
    min: Option<(f64, Span)>,
    max: Option<(f64, Span)>,
    step: Option<(f64, Span)>,
    read_only: bool,
    skip: bool,
}

enum FieldAttrItem {
    Min(f64, Span),
    Max(f64, Span),
    Step(f64, Span),
    ReadOnly,
    Skip,
}

struct FieldAttrList {
    items: Vec<FieldAttrItem>,
}

impl Parse for FieldAttrList {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        let mut items = Vec::new();
        while !input.is_empty() {
            let ident: Ident = input.parse()?;
            let key = ident.to_string();
            match key.as_str() {
                "min" => {
                    let _: Token![=] = input.parse()?;
                    let value = parse_signed_number(input)?;
                    items.push(FieldAttrItem::Min(value, ident.span()));
                }
                "max" => {
                    let _: Token![=] = input.parse()?;
                    let value = parse_signed_number(input)?;
                    items.push(FieldAttrItem::Max(value, ident.span()));
                }
                "step" => {
                    let _: Token![=] = input.parse()?;
                    let value = parse_signed_number(input)?;
                    items.push(FieldAttrItem::Step(value, ident.span()));
                }
                "read_only" | "readonly" => {
                    items.push(FieldAttrItem::ReadOnly);
                }
                "skip" => {
                    items.push(FieldAttrItem::Skip);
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
        if input.peek(Token![crate]) {
            let _: Token![crate] = input.parse()?;
            let _: Token![=] = input.parse()?;
            let lit: syn::LitStr = input.parse()?;
            let core_path: Path = lit.parse()?;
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
                FieldAttrItem::ReadOnly => {
                    cfg.read_only = true;
                }
                FieldAttrItem::Skip => {
                    cfg.skip = true;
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
    let struct_name_str = struct_ident.to_string();

    let named_fields = match &input.data {
        Data::Struct(data_struct) => match &data_struct.fields {
            Fields::Named(fields) => &fields.named,
            Fields::Unnamed(fields) => {
                return Err(Error::new_spanned(
                    fields,
                    "#[derive(Inspectable)] only supports structs with named fields",
                ));
            }
            Fields::Unit => {
                return Err(Error::new_spanned(
                    input,
                    "#[derive(Inspectable)] does not support unit structs",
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

    for field in named_fields {
        let cfg = parse_field_config(&field.attrs)?;
        if cfg.skip {
            continue;
        }
        let field_ident = field
            .ident
            .as_ref()
            .ok_or_else(|| Error::new_spanned(field, "expected named field"))?;
        let field_name = field_ident.to_string();
        let field_ty = &field.ty;
        let field_ty_str = field_ty.to_token_stream().to_string();
        let read_only = cfg.read_only;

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

    let (impl_generics, ty_generics, where_clause) = input.generics.split_for_impl();

    Ok(quote! {
        impl #impl_generics #core_path::inspect::Inspectable for #struct_ident #ty_generics #where_clause {
            fn type_name() -> &'static str {
                #struct_name_str
            }

            fn fields() -> &'static [#core_path::inspect::FieldMeta] {
                const FIELDS: &[#core_path::inspect::FieldMeta] = &[
                    #(#meta_entries,)*
                ];
                FIELDS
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
                value: #core_path::inspect::FieldValue,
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
