use super::*;

/// Skips ASCII whitespace, commas (insignificant in GraphQL), and `# ...` comments.
///
/// # Arguments
///
/// - `&[u8]` - Source query bytes.
/// - `&mut usize` - Current byte cursor advanced past trivia.
#[inline(always)]
pub(crate) fn skip_trivia(src: &[u8], pos: &mut usize) {
    let mut i: usize = *pos;
    let len: usize = src.len();
    while i < len {
        let kind: u8 = GRAPHQL_TRIVIA_LUT[src[i] as usize];
        if kind == 1 {
            i += 1;
        } else if kind == 2 {
            i += 1;
            while i < len && src[i] != b'\n' {
                i += 1;
            }
        } else {
            break;
        }
    }
    *pos = i;
}

/// Parses a GraphQL identifier (`[_A-Za-z][_0-9A-Za-z]*`) starting at the current cursor without skipping trivia.
///
/// # Arguments
///
/// - `&'a [u8]` - Source query bytes positioned at the candidate identifier start.
/// - `&mut usize` - Current byte cursor.
///
/// # Returns
///
/// - `Option<&'a [u8]>` - Parsed ASCII identifier bytes, if present at cursor.
#[inline(always)]
pub(crate) fn parse_ident_bytes_at<'a>(src: &'a [u8], pos: &mut usize) -> Option<&'a [u8]> {
    let start: usize = *pos;
    let len: usize = src.len();
    if start >= len || !GRAPHQL_IDENT_START_LUT[src[start] as usize] {
        return None;
    }
    let mut end: usize = start + 1;
    while end < len && GRAPHQL_IDENT_CONT_LUT[src[end] as usize] {
        end += 1;
    }
    *pos = end;
    Some(&src[start..end])
}

/// Parses a GraphQL identifier (`[_A-Za-z][_0-9A-Za-z]*`) as a zero-copy ASCII byte slice.
///
/// # Arguments
///
/// - `&'a [u8]` - Source query bytes.
/// - `&mut usize` - Current byte cursor.
///
/// # Returns
///
/// - `Option<&'a [u8]>` - Parsed ASCII identifier bytes, if present at cursor.
#[inline(always)]
pub(crate) fn parse_ident_bytes<'a>(src: &'a [u8], pos: &mut usize) -> Option<&'a [u8]> {
    skip_trivia(src, pos);
    parse_ident_bytes_at(src, pos)
}

/// Parses a GraphQL identifier (`[_A-Za-z][_0-9A-Za-z]*`) into an owned `String` without skipping trivia.
///
/// # Arguments
///
/// - `&[u8]` - Source query bytes positioned at the candidate identifier start.
/// - `&mut usize` - Current byte cursor.
///
/// # Returns
///
/// - `Option<String>` - Parsed identifier, if present at cursor.
#[inline(always)]
pub(crate) fn parse_ident_at(src: &[u8], pos: &mut usize) -> Option<String> {
    parse_ident_bytes_at(src, pos)
        .map(|bytes: &[u8]| unsafe { String::from_utf8_unchecked(bytes.to_vec()) })
}

/// Parses a GraphQL identifier (`[_A-Za-z][_0-9A-Za-z]*`) into an owned `String`.
///
/// # Arguments
///
/// - `&[u8]` - Source query bytes.
/// - `&mut usize` - Current byte cursor.
///
/// # Returns
///
/// - `Option<String>` - Parsed identifier, if present at cursor.
#[inline]
pub(crate) fn parse_ident(src: &[u8], pos: &mut usize) -> Option<String> {
    skip_trivia(src, pos);
    parse_ident_at(src, pos)
}

/// Returns a shared immutable empty GraphQL variables map without allocating.
///
/// # Returns
///
/// - `Arc<Map<String, Value>>` - Shared empty variables map.
#[inline(always)]
pub(crate) fn empty_graphql_vars() -> Arc<Map<String, Value>> {
    Arc::clone(EMPTY_GRAPHQL_VARS.get_or_init(|| Arc::new(Map::new())))
}

/// Returns a shared immutable empty GraphQL arguments map without allocating.
///
/// # Returns
///
/// - `Arc<BTreeMap<String, Value>>` - Shared empty arguments map.
#[inline(always)]
pub(crate) fn empty_graphql_args() -> Arc<BTreeMap<String, Value>> {
    Arc::clone(EMPTY_GRAPHQL_ARGS.get_or_init(|| Arc::new(BTreeMap::new())))
}

/// Computes the AST cache shard index for `query` using `XxHash3_64`.
///
/// # Arguments
///
/// - `&str` - Raw GraphQL query string.
///
/// # Returns
///
/// - `usize` - Shard index in `0..GRAPHQL_AST_CACHE_SHARDS`.
#[inline(always)]
pub(crate) fn graphql_query_shard_index(query: &str) -> usize {
    let mut hasher: XxHash3_64 = XxHash3_64::default();
    hasher.write(query.as_bytes());
    (hasher.finish() as usize) & (GRAPHQL_AST_CACHE_SHARDS - 1)
}

/// Serializes a [`GraphqlResponse`] into a pre-sized `Vec<u8>` buffer.
///
/// # Arguments
///
/// - `&GraphqlResponse` - Response envelope to serialize.
///
/// # Returns
///
/// - `Vec<u8>` - Serialized JSON bytes.
#[inline]
pub(crate) fn serialize_graphql_response(resp: &GraphqlResponse) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(GRAPHQL_JSON_INITIAL_CAP);
    let _: Result<(), Error> = to_writer(&mut out, resp);
    out
}

/// Evaluates a [`CachedArgValue`] against request variables into a concrete JSON [`Value`].
///
/// # Arguments
///
/// - `&CachedArgValue` - Cached argument template node.
/// - `&Map<String, Value>` - Request variable bindings.
///
/// # Returns
///
/// - `Value` - Concrete JSON value.
#[inline]
pub(crate) fn resolve_cached_arg(val: &CachedArgValue, vars: &Map<String, Value>) -> Value {
    match val {
        CachedArgValue::Static(v) => v.clone(),
        CachedArgValue::Var(name) => vars.get(name).cloned().unwrap_or(Value::Null),
        CachedArgValue::Array(items) => Value::Array(
            items
                .iter()
                .map(|item: &CachedArgValue| resolve_cached_arg(item, vars))
                .collect(),
        ),
        CachedArgValue::Object(entries) => {
            let mut obj: Map<String, Value> = Map::with_capacity(entries.len());
            for (k, v) in entries {
                let _: Option<Value> = obj.insert(k.clone(), resolve_cached_arg(v, vars));
            }
            Value::Object(obj)
        }
    }
}

/// Parses a GraphQL value literal or `$variable` reference through a monomorphized [`GraphqlAstBuilder`].
///
/// # Arguments
///
/// - `&B` - AST builder implementation.
/// - `&[u8]` - Source query bytes.
/// - `&mut usize` - Current byte cursor.
/// - `usize` - Remaining nesting depth guard.
///
/// # Returns
///
/// - `Result<B::ArgVal, String>` - Parsed value node or syntax error.
pub(crate) fn parse_value_with<B>(
    builder: &B,
    src: &[u8],
    pos: &mut usize,
    depth_left: usize,
) -> Result<B::ArgVal, String>
where
    B: GraphqlAstBuilder,
{
    if depth_left == 0 {
        return Err(ERR_DEPTH_EXCEEDED.to_owned());
    }
    skip_trivia(src, pos);
    if *pos >= src.len() {
        return Err(ERR_UNEXPECTED_EOF_VALUE.to_owned());
    }
    let b: u8 = src[*pos];
    if b == b'$' {
        *pos += 1;
        let var_bytes: &[u8] =
            parse_ident_bytes(src, pos).ok_or_else(|| ERR_EXPECTED_VAR_NAME.to_owned())?;
        let var_name: &str = unsafe { from_utf8_unchecked(var_bytes) };
        return Ok(builder.resolve_var(var_name));
    }
    if b == b'"' {
        *pos += 1;
        let mut out: String = String::new();
        let mut seg_start: usize = *pos;
        while *pos < src.len() {
            let ch: u8 = src[*pos];
            if ch == b'"' {
                if seg_start < *pos
                    && let Ok(chunk) = from_utf8(&src[seg_start..*pos])
                {
                    out.push_str(chunk);
                }
                *pos += 1;
                return Ok(builder.make_static(Value::String(out)));
            }
            if ch == b'\\' {
                if seg_start < *pos
                    && let Ok(chunk) = from_utf8(&src[seg_start..*pos])
                {
                    out.push_str(chunk);
                }
                *pos += 1;
                if *pos < src.len() {
                    let esc: u8 = src[*pos];
                    *pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        other => out.push(other as char),
                    }
                    seg_start = *pos;
                }
            } else {
                *pos += 1;
            }
        }
        return Err(ERR_UNTERMINATED_STRING.to_owned());
    }
    if b == b'[' {
        *pos += 1;
        let mut acc: B::ArrayAcc = builder.new_array();
        loop {
            skip_trivia(src, pos);
            if *pos < src.len() && src[*pos] == b']' {
                *pos += 1;
                return Ok(builder.finish_array(acc));
            }
            let elem: B::ArgVal = parse_value_with(builder, src, pos, depth_left - 1)?;
            builder.push_array(&mut acc, elem);
        }
    }
    if b == b'{' {
        *pos += 1;
        let mut acc: B::ObjectAcc = builder.new_object();
        loop {
            skip_trivia(src, pos);
            if *pos < src.len() && src[*pos] == b'}' {
                *pos += 1;
                return Ok(builder.finish_object(acc));
            }
            let key: String =
                parse_ident(src, pos).ok_or_else(|| ERR_EXPECTED_OBJ_KEY.to_owned())?;
            skip_trivia(src, pos);
            if *pos >= src.len() || src[*pos] != b':' {
                return Err(ERR_EXPECTED_OBJ_COLON.to_owned());
            }
            *pos += 1;
            let val: B::ArgVal = parse_value_with(builder, src, pos, depth_left - 1)?;
            builder.insert_object(&mut acc, key, val);
        }
    }
    if b == b'-' || b.is_ascii_digit() {
        let start: usize = *pos;
        if b == b'-' {
            *pos += 1;
        }
        let mut is_float: bool = false;
        while *pos < src.len() {
            let c: u8 = src[*pos];
            if c.is_ascii_digit() {
                *pos += 1;
            } else if c == b'.' || c == b'e' || c == b'E' || c == b'+' || c == b'-' {
                is_float = true;
                *pos += 1;
            } else {
                break;
            }
        }
        let raw: &str = from_utf8(&src[start..*pos]).map_err(|_| ERR_INVALID_NUMBER.to_owned())?;
        if is_float {
            let n: f64 = raw
                .parse::<f64>()
                .map_err(|_| ERR_INVALID_FLOAT.to_owned())?;
            let num: Number = Number::from_f64(n).ok_or_else(|| ERR_NON_FINITE_FLOAT.to_owned())?;
            return Ok(builder.make_static(Value::Number(num)));
        }
        let n: i64 = raw.parse::<i64>().map_err(|_| ERR_INVALID_INT.to_owned())?;
        return Ok(builder.make_static(Value::Number(Number::from(n))));
    }
    let ident_bytes: &[u8] =
        parse_ident_bytes_at(src, pos).ok_or_else(|| ERR_UNEXPECTED_TOKEN.to_owned())?;
    let val: Value = if ident_bytes == KW_TRUE.as_bytes() {
        Value::Bool(true)
    } else if ident_bytes == KW_FALSE.as_bytes() {
        Value::Bool(false)
    } else if ident_bytes == KW_NULL.as_bytes() {
        Value::Null
    } else {
        Value::String(unsafe { String::from_utf8_unchecked(ident_bytes.to_vec()) })
    };
    Ok(builder.make_static(val))
}

/// Parses a GraphQL selection set through a monomorphized [`GraphqlAstBuilder`] enforcing depth and complexity limits.
///
/// # Arguments
///
/// - `&B` - AST builder implementation.
/// - `&[u8]` - Source query bytes.
/// - `&mut usize` - Current byte cursor positioned at `{`.
/// - `usize` - Current nesting depth (starting at `1`).
/// - `usize` - Maximum allowed nesting depth.
/// - `&mut usize` - Running total selected field counter.
/// - `usize` - Maximum allowed selected fields.
///
/// # Returns
///
/// - `Result<(Vec<B::Field>, bool), String>` - Parsed fields and whether any sibling names collide.
pub(crate) fn parse_selection_set_with<B>(
    builder: &B,
    src: &[u8],
    pos: &mut usize,
    depth: usize,
    max_depth: usize,
    field_count: &mut usize,
    max_fields: usize,
) -> Result<(Vec<B::Field>, bool), String>
where
    B: GraphqlAstBuilder,
{
    if depth > max_depth {
        return Err(ERR_DEPTH_EXCEEDED.to_owned());
    }
    skip_trivia(src, pos);
    if *pos >= src.len() || src[*pos] != b'{' {
        return Err(ERR_EXPECTED_LBRACE.to_owned());
    }
    *pos += 1;
    let mut fields: Vec<B::Field> = Vec::new();
    let mut has_duplicate_names: bool = false;
    loop {
        skip_trivia(src, pos);
        if *pos >= src.len() {
            return Err(ERR_UNCLOSED_SELECTION.to_owned());
        }
        if src[*pos] == b'}' {
            *pos += 1;
            return Ok((fields, has_duplicate_names));
        }
        *field_count += 1;
        if *field_count > max_fields {
            return Err(ERR_COMPLEXITY_EXCEEDED.to_owned());
        }
        let first_ident: String =
            parse_ident_at(src, pos).ok_or_else(|| ERR_EXPECTED_FIELD_NAME.to_owned())?;
        skip_trivia(src, pos);
        let (alias, name): (Option<String>, String) = if *pos < src.len() && src[*pos] == b':' {
            *pos += 1;
            let actual: String =
                parse_ident(src, pos).ok_or_else(|| ERR_EXPECTED_ALIAS_TARGET.to_owned())?;
            skip_trivia(src, pos);
            (Some(first_ident), actual)
        } else {
            (None, first_ident)
        };
        builder.check_duplicate_name(&fields, &name, &mut has_duplicate_names);
        let mut args_acc: B::ArgsAcc = builder.new_args();
        if *pos < src.len() && src[*pos] == b'(' {
            *pos += 1;
            loop {
                skip_trivia(src, pos);
                if *pos < src.len() && src[*pos] == b')' {
                    *pos += 1;
                    break;
                }
                let arg_name: String =
                    parse_ident_at(src, pos).ok_or_else(|| ERR_EXPECTED_ARG_NAME.to_owned())?;
                skip_trivia(src, pos);
                if *pos >= src.len() || src[*pos] != b':' {
                    return Err(ERR_EXPECTED_ARG_COLON.to_owned());
                }
                *pos += 1;
                let arg_val: B::ArgVal = parse_value_with(builder, src, pos, max_depth)?;
                builder.insert_arg(&mut args_acc, arg_name, arg_val);
            }
            skip_trivia(src, pos);
        }
        let (sub_fields, has_duplicate_sub_names): (Vec<B::Field>, bool) =
            if *pos < src.len() && src[*pos] == b'{' {
                parse_selection_set_with(
                    builder,
                    src,
                    pos,
                    depth + 1,
                    max_depth,
                    field_count,
                    max_fields,
                )?
            } else {
                (Vec::new(), false)
            };
        fields.push(builder.build_field(
            alias,
            name,
            args_acc,
            sub_fields,
            has_duplicate_sub_names,
        ));
    }
}

/// Parses a GraphQL operation header and root selection set through a monomorphized [`GraphqlAstBuilder`].
///
/// # Arguments
///
/// - `&B` - AST builder implementation.
/// - `&str` - GraphQL query document string.
/// - `usize` - Maximum nesting depth.
/// - `usize` - Maximum total field selections.
///
/// # Returns
///
/// - `Result<B::Operation, String>` - Parsed operation AST or syntax/limit error.
pub(crate) fn parse_document_with<B>(
    builder: &B,
    query: &str,
    max_depth: usize,
    max_fields: usize,
) -> Result<B::Operation, String>
where
    B: GraphqlAstBuilder,
{
    let src: &[u8] = query.as_bytes();
    let mut pos: usize = 0;
    skip_trivia(src, &mut pos);
    if pos >= src.len() {
        return Err(ERR_MISSING_QUERY.to_owned());
    }
    let mut kind: OperationKind = OperationKind::Query;
    let mut name: Option<String> = None;
    if src[pos] != b'{' {
        let kw_bytes: &[u8] =
            parse_ident_bytes_at(src, &mut pos).ok_or_else(|| ERR_EXPECTED_OPERATION.to_owned())?;
        kind = if kw_bytes == KW_QUERY.as_bytes() {
            OperationKind::Query
        } else if kw_bytes == KW_MUTATION.as_bytes() {
            OperationKind::Mutation
        } else {
            let kw: &str = unsafe { from_utf8_unchecked(kw_bytes) };
            return Err(format!("unsupported GraphQL operation keyword: {kw}"));
        };
        skip_trivia(src, &mut pos);
        if pos < src.len() && GRAPHQL_IDENT_START_LUT[src[pos] as usize] {
            name = parse_ident_at(src, &mut pos);
            skip_trivia(src, &mut pos);
        }
        if pos < src.len() && src[pos] == b'(' {
            let mut paren_depth: usize = 1;
            pos += 1;
            while pos < src.len() && paren_depth > 0 {
                if src[pos] == b'(' {
                    paren_depth += 1;
                } else if src[pos] == b')' {
                    paren_depth -= 1;
                }
                pos += 1;
            }
        }
    }
    let mut field_count: usize = 0;
    let (selections, _): (Vec<B::Field>, bool) = parse_selection_set_with(
        builder,
        src,
        &mut pos,
        1,
        max_depth.max(1),
        &mut field_count,
        max_fields.max(1),
    )?;
    Ok(builder.build_operation(kind, name, selections))
}

/// Parses a GraphQL operation document into a reusable variable-parameterized [`CachedOperation`].
///
/// # Arguments
///
/// - `&str` - GraphQL query document string.
/// - `usize` - Maximum nesting depth.
/// - `usize` - Maximum total field selections.
///
/// # Returns
///
/// - `Result<CachedOperation, String>` - Reusable operation AST or syntax/limit error.
pub(crate) fn parse_cached_graphql_document(
    query: &str,
    max_depth: usize,
    max_fields: usize,
) -> Result<CachedOperation, String> {
    parse_document_with(&CachedGraphqlBuilder, query, max_depth, max_fields)
}

/// Parses a GraphQL operation document into a [`ParsedOperation`] with DoS depth and complexity limits.
///
/// # Arguments
///
/// - `&str` - GraphQL query document string.
/// - `&Map<String, Value>` - Request variables map.
/// - `usize` - Maximum nesting depth.
/// - `usize` - Maximum total field selections.
///
/// # Returns
///
/// - `Result<ParsedOperation, String>` - Parsed operation AST or error message.
pub fn parse_graphql_document(
    query: &str,
    vars: &Map<String, Value>,
    max_depth: usize,
    max_fields: usize,
) -> Result<ParsedOperation, String> {
    let builder: DirectGraphqlBuilder<'_> = DirectGraphqlBuilder { vars };
    parse_document_with(&builder, query, max_depth, max_fields)
}

/// Projects a JSON value according to cached sub-field selections, moving subtrees without cloning when names are unique.
///
/// # Arguments
///
/// - `Value` - Value produced by a field resolver.
/// - `&[CachedFieldSelection]` - Requested sub-field templates (empty returns `value` unchanged).
/// - `bool` - `true` when sibling selections reference the same field name more than once.
///
/// # Returns
///
/// - `Value` - Projected JSON value.
pub(crate) fn project_cached_selection(
    value: Value,
    sub_fields: &[CachedFieldSelection],
    has_duplicate_names: bool,
) -> Value {
    if sub_fields.is_empty() {
        return value;
    }
    match value {
        Value::Object(mut map) => {
            let mut out: Map<String, Value> = Map::with_capacity(sub_fields.len());
            for sel in sub_fields {
                let child: Value = if has_duplicate_names {
                    map.get(sel.name.as_str()).cloned().unwrap_or(Value::Null)
                } else {
                    map.remove(sel.name.as_str()).unwrap_or(Value::Null)
                };
                let projected: Value =
                    project_cached_selection(child, &sel.sub_fields, sel.has_duplicate_sub_names);
                let _: Option<Value> = out.insert(sel.response_key.clone(), projected);
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(
            items
                .into_iter()
                .map(|item: Value| project_cached_selection(item, sub_fields, has_duplicate_names))
                .collect(),
        ),
        other => other,
    }
}
