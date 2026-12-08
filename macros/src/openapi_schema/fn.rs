use super::*;

/// Appends a JSON-escaped string literal (including quotes) into `out`.
///
/// # Arguments
///
/// - `&mut String` - Destination JSON buffer.
/// - `&str` - Raw text slice to escape.
fn push_json_escaped(out: &mut String, text: &str) {
    out.push('"');
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let code: u32 = c as u32;
                let escaped: String = format!("\\u{code:04x}");
                out.push_str(&escaped);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Splits a Rust snake_case or PascalCase identifier into lowercase words.
///
/// # Arguments
///
/// - `&str` - Identifier text.
///
/// # Returns
///
/// - `Vec<String>` - Lowercase word components.
fn split_ident_words(ident: &str) -> Vec<String> {
    let mut words: Vec<String> = Vec::new();
    let mut current: String = String::new();
    for ch in ident.chars() {
        if ch == '_' || ch == '-' {
            if !current.is_empty() {
                words.push(current);
                current = String::new();
            }
            continue;
        }
        if ch.is_uppercase() && !current.is_empty() {
            words.push(current);
            current = String::new();
        }
        current.push(ch.to_ascii_lowercase());
    }
    if !current.is_empty() {
        words.push(current);
    }
    words
}

/// Appends a non-empty ASCII word with its first character uppercased into `out`.
///
/// # Arguments
///
/// - `&mut String` - Destination buffer.
/// - `&str` - Non-empty lowercase word.
fn push_capitalized(out: &mut String, word: &str) {
    for (idx, ch) in word.chars().enumerate() {
        if idx == 0 {
            out.push(ch.to_ascii_uppercase());
        } else {
            out.push(ch);
        }
    }
}

/// Applies a serde-compatible `rename_all` case conversion rule to an identifier.
///
/// # Arguments
///
/// - `&str` - Raw Rust field or variant name.
/// - `Option<&str>` - Optional `rename_all` strategy string.
///
/// # Returns
///
/// - `String` - Converted wire name.
pub(crate) fn apply_rename_all(raw: &str, rule: Option<&str>) -> String {
    let Some(strategy) = rule else {
        return raw.to_owned();
    };
    let words: Vec<String> = split_ident_words(raw);
    match strategy {
        OAS_CASE_LOWER => raw.to_ascii_lowercase(),
        OAS_CASE_UPPER => raw.to_ascii_uppercase(),
        OAS_CASE_SNAKE => words.join("_"),
        OAS_CASE_SCREAMING_SNAKE => words.join("_").to_ascii_uppercase(),
        OAS_CASE_KEBAB => words.join("-"),
        OAS_CASE_CAMEL => {
            let mut out: String = String::new();
            for (idx, word) in words.iter().enumerate() {
                if idx == 0 {
                    out.push_str(word);
                } else {
                    push_capitalized(&mut out, word);
                }
            }
            out
        }
        OAS_CASE_PASCAL => {
            let mut out: String = String::new();
            for word in &words {
                push_capitalized(&mut out, word);
            }
            out
        }
        _ => raw.to_owned(),
    }
}

/// Extracts joined trimmed doc comment lines from `#[doc = "..."]` attributes.
///
/// # Arguments
///
/// - `&[Attribute]` - Attribute slice to inspect.
///
/// # Returns
///
/// - `Option<String>` - Trimmed doc string when non-empty.
fn extract_doc_text(attrs: &[Attribute]) -> Option<String> {
    let mut lines: Vec<String> = Vec::new();
    for attr in attrs {
        if !attr.path().is_ident(OA_ATTR_DOC) {
            continue;
        }
        if let Meta::NameValue(nv) = &attr.meta
            && let Expr::Lit(expr_lit) = &nv.value
            && let Lit::Str(lit_str) = &expr_lit.lit
        {
            for line in lit_str.value().lines() {
                let trimmed: &str = line.trim();
                if !trimmed.is_empty() {
                    lines.push(trimmed.to_owned());
                }
            }
        }
    }
    if lines.is_empty() {
        None
    } else {
        Some(lines.join("\n"))
    }
}

/// Extracts container-level metadata from `#[serde(...)]`, `#[openapi_schema(...)]`, and docs.
///
/// # Arguments
///
/// - `&[Attribute]` - Container attributes.
///
/// # Returns
///
/// - `OpenApiContainerMeta` - Parsed container metadata.
fn extract_container_meta(attrs: &[Attribute]) -> OpenApiContainerMeta {
    let mut meta: OpenApiContainerMeta = OpenApiContainerMeta {
        rename_all: None,
        description: extract_doc_text(attrs),
    };
    for attr in attrs {
        let is_serde: bool = attr.path().is_ident(OAS_ATTR_SERDE);
        let is_oa: bool = attr.path().is_ident(OAS_ATTR_SCHEMA);
        if !is_serde && !is_oa {
            continue;
        }
        let _: Result<()> = attr.parse_nested_meta(|nested: meta::ParseNestedMeta<'_>| {
            if nested.path.is_ident(OAS_KEY_RENAME_ALL) {
                let lit: LitStr = nested.value()?.parse()?;
                meta.rename_all = Some(lit.value());
            } else if is_oa && nested.path.is_ident(OAS_KEY_DESCRIPTION) {
                let lit: LitStr = nested.value()?.parse()?;
                meta.description = Some(lit.value());
            } else if nested.input.peek(Token![=]) {
                let _: Token![=] = nested.input.parse()?;
                let _: Expr = nested.input.parse()?;
            }
            Ok(())
        });
    }
    meta
}

/// Extracts field or variant metadata from `#[serde(...)]`, `#[openapi_schema(...)]`, and docs.
///
/// # Arguments
///
/// - `&[Attribute]` - Field or variant attributes.
///
/// # Returns
///
/// - `OpenApiFieldMeta` - Parsed field metadata.
fn extract_field_meta(attrs: &[Attribute]) -> OpenApiFieldMeta {
    let mut meta: OpenApiFieldMeta = OpenApiFieldMeta {
        rename: None,
        skip: false,
        description: extract_doc_text(attrs),
        format: None,
        example: None,
        nullable: false,
    };
    for attr in attrs {
        let is_serde: bool = attr.path().is_ident(OAS_ATTR_SERDE);
        let is_oa: bool = attr.path().is_ident(OAS_ATTR_SCHEMA);
        if !is_serde && !is_oa {
            continue;
        }
        let _: Result<()> = attr.parse_nested_meta(|nested: meta::ParseNestedMeta<'_>| {
            if nested.path.is_ident(OAS_KEY_RENAME) {
                let lit: LitStr = nested.value()?.parse()?;
                meta.rename = Some(lit.value());
            } else if nested.path.is_ident(OAS_KEY_SKIP)
                || nested.path.is_ident(OAS_KEY_SKIP_SER)
                || nested.path.is_ident(OAS_KEY_SKIP_DE)
            {
                meta.skip = true;
            } else if is_oa && nested.path.is_ident(OAS_KEY_DESCRIPTION) {
                let lit: LitStr = nested.value()?.parse()?;
                meta.description = Some(lit.value());
            } else if is_oa && nested.path.is_ident(OAS_KEY_FORMAT) {
                let lit: LitStr = nested.value()?.parse()?;
                meta.format = Some(lit.value());
            } else if is_oa && nested.path.is_ident(OAS_KEY_EXAMPLE) {
                let lit: LitStr = nested.value()?.parse()?;
                meta.example = Some(lit.value());
            } else if is_oa && nested.path.is_ident(OAS_KEY_NULLABLE) {
                meta.nullable = true;
            } else if nested.input.peek(Token![=]) {
                let _: Token![=] = nested.input.parse()?;
                let _: Expr = nested.input.parse()?;
            }
            Ok(())
        });
    }
    meta
}

/// Extracts the inner type argument `T` from a generic path segment like `Option<T>` or `Vec<T>`.
///
/// # Arguments
///
/// - `&PathSegment` - Generic path segment to inspect.
/// - `usize` - Zero-based type argument index.
///
/// # Returns
///
/// - `Option<&Type>` - Referenced generic type argument if present.
fn extract_generic_type_arg(segment: &PathSegment, index: usize) -> Option<&Type> {
    let PathArguments::AngleBracketed(ref args) = segment.arguments else {
        return None;
    };
    args.args
        .iter()
        .filter_map(|arg: &GenericArgument| match arg {
            GenericArgument::Type(ty) => Some(ty),
            _ => None,
        })
        .nth(index)
}

/// Unwraps `Option<T>` and reports `(inner_type, is_optional)`.
///
/// # Arguments
///
/// - `&Type` - Field type to inspect.
///
/// # Returns
///
/// - `(&Type, bool)` - Inner type and `true` when wrapped in `Option<T>`.
fn unwrap_option_type(ty: &Type) -> (&Type, bool) {
    if let Type::Path(type_path) = ty {
        let last: &PathSegment = &type_path.path.segments[type_path.path.segments.len() - 1];
        if last.ident == OAS_TY_OPTION
            && let Some(inner) = extract_generic_type_arg(last, 0)
        {
            return (inner, true);
        }
    }
    (ty, false)
}

/// Converts a Rust [`Type`] into an OpenAPI 3.1.0 JSON Schema string at compile time.
///
/// # Arguments
///
/// - `&Type` - Rust type expression.
///
/// # Returns
///
/// - `String` - Compact valid OpenAPI 3.1.0 JSON Schema fragment.
fn type_to_schema_json(ty: &Type) -> String {
    match ty {
        Type::Reference(type_ref) => type_to_schema_json(&type_ref.elem),
        Type::Slice(type_slice) => {
            let inner: String = type_to_schema_json(&type_slice.elem);
            format!("{OAS_PREFIX_ARRAY_ITEMS}{inner}}}")
        }
        Type::Array(type_array) => {
            let inner: String = type_to_schema_json(&type_array.elem);
            format!("{OAS_PREFIX_ARRAY_ITEMS}{inner}}}")
        }
        Type::Tuple(type_tuple) => {
            if type_tuple.elems.is_empty() {
                OAS_SCHEMA_NULL.to_owned()
            } else {
                let mut out: String = OAS_PREFIX_ARRAY_TUPLE.to_owned();
                for (idx, elem) in type_tuple.elems.iter().enumerate() {
                    if idx > 0 {
                        out.push(',');
                    }
                    out.push_str(&type_to_schema_json(elem));
                }
                out.push_str("]}");
                out
            }
        }
        Type::Path(type_path) => {
            let last: &PathSegment = &type_path.path.segments[type_path.path.segments.len() - 1];
            let ident: String = last.ident.to_string();
            match ident.as_str() {
                OAS_TY_BOOL => OAS_SCHEMA_BOOL.to_owned(),
                "i8" | "i16" | "i32" => OAS_SCHEMA_INT32.to_owned(),
                "i64" | OAS_TY_I128 | OAS_TY_ISIZE => OAS_SCHEMA_INT64.to_owned(),
                "u8" | "u16" | "u32" => OAS_SCHEMA_UINT32.to_owned(),
                "u64" | OAS_TY_U128 | OAS_TY_USIZE => OAS_SCHEMA_UINT64.to_owned(),
                "f32" => OAS_SCHEMA_FLOAT.to_owned(),
                "f64" => OAS_SCHEMA_DOUBLE.to_owned(),
                OAS_TY_STRING | "str" | OAS_TY_CHAR => OAS_SCHEMA_STRING.to_owned(),
                "Cow" | "Box" | "Arc" | "Rc" => extract_generic_type_arg(last, 0)
                    .map(type_to_schema_json)
                    .unwrap_or_else(|| OAS_SCHEMA_OBJECT.to_owned()),
                "Vec" | OAS_TY_VEC_DEQUE | OAS_TY_HASH_SET | OAS_TY_BTREE_SET => {
                    let inner: String = extract_generic_type_arg(last, 0)
                        .map(type_to_schema_json)
                        .unwrap_or_else(|| OAS_SCHEMA_OBJECT.to_owned());
                    format!("{OAS_PREFIX_ARRAY_ITEMS}{inner}}}")
                }
                OAS_TY_HASH_MAP | OAS_TY_BTREE_MAP | OAS_TY_HASH_MAP_XX => {
                    let val: String = extract_generic_type_arg(last, 1)
                        .map(type_to_schema_json)
                        .unwrap_or_else(|| OAS_SCHEMA_OBJECT.to_owned());
                    format!("{OAS_PREFIX_MAP_VALUES}{val}}}")
                }
                OAS_TY_VALUE => "{}".to_owned(),
                _ => OAS_SCHEMA_OBJECT.to_owned(),
            }
        }
        _ => OAS_SCHEMA_OBJECT.to_owned(),
    }
}

/// Decorates a JSON Schema object string with optional description, format, example, and nullable wrapper.
///
/// # Arguments
///
/// - `String` - Base JSON Schema object string ending in `}`.
/// - `&OpenApiFieldMeta` - Metadata overrides to apply.
///
/// # Returns
///
/// - `String` - Enriched OpenAPI 3.1.0 JSON Schema fragment.
fn decorate_field_schema(mut base: String, meta: &OpenApiFieldMeta) -> String {
    let _: Option<char> = base.pop();
    if let Some(desc) = &meta.description {
        base.push_str(OAS_FIELD_DESCRIPTION);
        push_json_escaped(&mut base, desc);
    }
    if let Some(fmt_val) = &meta.format {
        base.push_str(OAS_FIELD_FORMAT);
        push_json_escaped(&mut base, fmt_val);
    }
    if let Some(ex) = &meta.example {
        base.push_str(OAS_FIELD_EXAMPLE);
        push_json_escaped(&mut base, ex);
    }
    base.push('}');
    if meta.nullable {
        format!("{OAS_PREFIX_ANY_OF}{base}{OAS_SUFFIX_NULLABLE_ANY_OF}")
    } else {
        base
    }
}

/// Injects an optional container description into a JSON Schema object string.
///
/// # Arguments
///
/// - `String` - Base JSON Schema object string ending in `}`.
/// - `Option<&str>` - Optional description text.
///
/// # Returns
///
/// - `String` - JSON Schema string with optional description appended.
fn attach_description(mut base: String, description: Option<&str>) -> String {
    let Some(desc) = description else {
        return base;
    };
    let _: Option<char> = base.pop();
    base.push_str(OAS_FIELD_DESCRIPTION);
    push_json_escaped(&mut base, desc);
    base.push('}');
    base
}

/// Renders named struct fields into a complete OpenAPI 3.1.0 object JSON Schema.
///
/// # Arguments
///
/// - `&FieldsNamed` - Named struct fields.
/// - `Option<&str>` - Optional `rename_all` strategy.
/// - `Option<&str>` - Optional object-level description.
///
/// # Returns
///
/// - `String` - Compact OpenAPI 3.1.0 object schema JSON.
fn named_fields_to_schema(
    fields: &FieldsNamed,
    rename_all: Option<&str>,
    description: Option<&str>,
) -> String {
    let mut out: String = OAS_PREFIX_OBJECT.to_owned();
    if let Some(desc) = description {
        out.push_str(OAS_FIELD_DESCRIPTION);
        push_json_escaped(&mut out, desc);
    }
    let mut props: Vec<(String, String)> = Vec::new();
    let mut required: Vec<String> = Vec::new();
    for field in &fields.named {
        let fmeta: OpenApiFieldMeta = extract_field_meta(&field.attrs);
        if fmeta.skip {
            continue;
        }
        let raw_name: String = field
            .ident
            .as_ref()
            .map(Ident::to_string)
            .unwrap_or_default();
        let wire_name: String = fmeta
            .rename
            .clone()
            .unwrap_or_else(|| apply_rename_all(&raw_name, rename_all));
        let (inner_ty, is_opt): (&Type, bool) = unwrap_option_type(&field.ty);
        let schema: String = decorate_field_schema(type_to_schema_json(inner_ty), &fmeta);
        if !is_opt {
            required.push(wire_name.clone());
        }
        props.push((wire_name, schema));
    }
    if !props.is_empty() {
        out.push_str(OAS_FIELD_PROPERTIES);
        for (idx, (name, schema)) in props.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            push_json_escaped(&mut out, name);
            out.push(':');
            out.push_str(schema);
        }
        out.push('}');
    }
    if !required.is_empty() {
        out.push_str(OAS_FIELD_REQUIRED);
        for (idx, req) in required.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            push_json_escaped(&mut out, req);
        }
        out.push(']');
    }
    out.push('}');
    out
}

/// Renders tuple struct fields into an OpenAPI 3.1.0 schema (transparent unwrap for newtypes).
///
/// # Arguments
///
/// - `&FieldsUnnamed` - Unnamed tuple struct fields.
/// - `Option<&str>` - Optional container description.
///
/// # Returns
///
/// - `String` - Compact OpenAPI 3.1.0 JSON Schema.
fn unnamed_fields_to_schema(fields: &FieldsUnnamed, description: Option<&str>) -> String {
    let active: Vec<(&Field, OpenApiFieldMeta)> = fields
        .unnamed
        .iter()
        .map(|f: &Field| (f, extract_field_meta(&f.attrs)))
        .filter(|(_, m): &(&Field, OpenApiFieldMeta)| !m.skip)
        .collect();
    if active.len() == 1 {
        let (field, fmeta): &(&Field, OpenApiFieldMeta) = &active[0];
        let (inner_ty, _): (&Type, bool) = unwrap_option_type(&field.ty);
        let base: String = decorate_field_schema(type_to_schema_json(inner_ty), fmeta);
        return attach_description(base, description);
    }
    let mut out: String = OAS_PREFIX_ARRAY_TUPLE.to_owned();
    for (idx, (field, fmeta)) in active.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let (inner_ty, _): (&Type, bool) = unwrap_option_type(&field.ty);
        out.push_str(&decorate_field_schema(type_to_schema_json(inner_ty), fmeta));
    }
    out.push_str("]}");
    attach_description(out, description)
}

/// Renders an enum definition into an OpenAPI 3.1.0 JSON Schema (string enum or `oneOf`).
///
/// # Arguments
///
/// - `&DataEnum` - Parsed enum variants.
/// - `&OpenApiContainerMeta` - Container metadata.
///
/// # Returns
///
/// - `String` - Compact OpenAPI 3.1.0 JSON Schema.
fn enum_to_schema(data_enum: &DataEnum, cmeta: &OpenApiContainerMeta) -> String {
    let active: Vec<(&Variant, OpenApiFieldMeta)> = data_enum
        .variants
        .iter()
        .map(|v: &Variant| (v, extract_field_meta(&v.attrs)))
        .filter(|(_, m): &(&Variant, OpenApiFieldMeta)| !m.skip)
        .collect();
    let all_unit: bool = active
        .iter()
        .all(|(v, _): &(&Variant, OpenApiFieldMeta)| matches!(v.fields, Fields::Unit));
    if all_unit {
        let mut out: String = OAS_PREFIX_STRING_ENUM.to_owned();
        for (idx, (variant, vmeta)) in active.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            let wire: String = vmeta.rename.clone().unwrap_or_else(|| {
                apply_rename_all(&variant.ident.to_string(), cmeta.rename_all.as_deref())
            });
            push_json_escaped(&mut out, &wire);
        }
        out.push_str("]}");
        return attach_description(out, cmeta.description.as_deref());
    }
    let mut out: String = OAS_PREFIX_ONE_OF.to_owned();
    for (idx, (variant, vmeta)) in active.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let wire: String = vmeta.rename.clone().unwrap_or_else(|| {
            apply_rename_all(&variant.ident.to_string(), cmeta.rename_all.as_deref())
        });
        match &variant.fields {
            Fields::Unit => {
                out.push_str(OAS_PREFIX_CONST);
                push_json_escaped(&mut out, &wire);
                out.push('}');
            }
            Fields::Unnamed(unnamed) => {
                let inner: String = unnamed_fields_to_schema(unnamed, vmeta.description.as_deref());
                out.push_str(OAS_PREFIX_OBJECT);
                out.push_str(OAS_FIELD_PROPERTIES);
                push_json_escaped(&mut out, &wire);
                out.push(':');
                out.push_str(&inner);
                out.push('}');
                out.push_str(OAS_FIELD_REQUIRED);
                push_json_escaped(&mut out, &wire);
                out.push_str("]}");
            }
            Fields::Named(named) => {
                let inner: String =
                    named_fields_to_schema(named, None, vmeta.description.as_deref());
                out.push_str(OAS_PREFIX_OBJECT);
                out.push_str(OAS_FIELD_PROPERTIES);
                push_json_escaped(&mut out, &wire);
                out.push(':');
                out.push_str(&inner);
                out.push('}');
                out.push_str(OAS_FIELD_REQUIRED);
                push_json_escaped(&mut out, &wire);
                out.push_str("]}");
            }
        }
    }
    out.push_str("]}");
    attach_description(out, cmeta.description.as_deref())
}

/// Internal implementation for `#[derive(OpenApiSchema)]`.
///
/// Emits only compile-time `OPENAPI_SCHEMA_NAME` and `OPENAPI_SCHEMA_JSON` associated constants
/// with zero runtime request-handling overhead.
///
/// # Arguments
///
/// - `proc_macro2::TokenStream` - Input derive token stream.
///
/// # Returns
///
/// - `proc_macro2::TokenStream` - Generated `impl` block with compile-time OpenAPI schema constants.
pub(crate) fn openapi_schema_derive_macro(
    input: proc_macro2::TokenStream,
) -> proc_macro2::TokenStream {
    let derive_input: DeriveInput = match parse2(input) {
        Ok(parsed) => parsed,
        Err(err) => return err.to_compile_error(),
    };
    let cmeta: OpenApiContainerMeta = extract_container_meta(&derive_input.attrs);
    let schema_json: String = match &derive_input.data {
        Data::Struct(data_struct) => match &data_struct.fields {
            Fields::Named(named) => named_fields_to_schema(
                named,
                cmeta.rename_all.as_deref(),
                cmeta.description.as_deref(),
            ),
            Fields::Unnamed(unnamed) => {
                unnamed_fields_to_schema(unnamed, cmeta.description.as_deref())
            }
            Fields::Unit => {
                attach_description(OAS_SCHEMA_OBJECT.to_owned(), cmeta.description.as_deref())
            }
        },
        Data::Enum(data_enum) => enum_to_schema(data_enum, &cmeta),
        Data::Union(_) => {
            return Error::new_spanned(&derive_input.ident, OAS_ERR_UNSUPPORTED_UNION)
                .to_compile_error();
        }
    };
    let ident: &Ident = &derive_input.ident;
    let name_str: String = ident.to_string();
    let (impl_generics, ty_generics, where_clause): (
        ImplGenerics<'_>,
        TypeGenerics<'_>,
        Option<&WhereClause>,
    ) = derive_input.generics.split_for_impl();
    quote! {
    /// Implements `impl #impl_generics #ident #ty_generics #where_clause`.
            impl #impl_generics #ident #ty_generics #where_clause {
                /// Compile-time OpenAPI schema component name.
                pub const OPENAPI_SCHEMA_NAME: &'static str = #name_str;
                /// Compile-time OpenAPI 3.1.0 JSON Schema definition (zero runtime overhead).
                pub const OPENAPI_SCHEMA_JSON: &'static str = #schema_json;
            }
        }
}
