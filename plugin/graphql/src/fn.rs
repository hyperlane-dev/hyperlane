use super::*;

/// Skips ASCII whitespace, commas (insignificant in GraphQL), and `# ...` comments.
///
/// # Arguments
///
/// - `&[u8]` - Source query bytes.
/// - `&mut usize` - Current byte cursor advanced past trivia.
#[inline]
pub(crate) fn skip_trivia(src: &[u8], pos: &mut usize) {
    while *pos < src.len() {
        let b: u8 = src[*pos];
        if b.is_ascii_whitespace() || b == b',' {
            *pos += 1;
        } else if b == b'#' {
            *pos += 1;
            while *pos < src.len() && src[*pos] != b'\n' {
                *pos += 1;
            }
        } else {
            break;
        }
    }
}

/// Parses a GraphQL identifier (`[_A-Za-z][_0-9A-Za-z]*`).
///
/// # Arguments
///
/// - `&[u8]` - Source query bytes.
/// - `&mut usize` - Current byte cursor.
///
/// # Returns
///
/// - `Option<String>` - Parsed identifier, if present at cursor.
pub(crate) fn parse_ident(src: &[u8], pos: &mut usize) -> Option<String> {
    skip_trivia(src, pos);
    let start: usize = *pos;
    if start >= src.len() {
        return None;
    }
    let first: u8 = src[start];
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return None;
    }
    *pos += 1;
    while *pos < src.len() && (src[*pos].is_ascii_alphanumeric() || src[*pos] == b'_') {
        *pos += 1;
    }
    from_utf8(&src[start..*pos]).ok().map(str::to_owned)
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

/// Materializes a [`CachedFieldSelection`] into a public [`FieldSelection`] with resolved variables.
///
/// # Arguments
///
/// - `&CachedFieldSelection` - Cached selection template.
/// - `&Map<String, Value>` - Request variable bindings.
///
/// # Returns
///
/// - `FieldSelection` - Concrete field selection AST.
pub(crate) fn materialize_field_selection(
    cached: &CachedFieldSelection,
    vars: &Map<String, Value>,
) -> FieldSelection {
    let arguments: BTreeMap<String, Value> = if cached.dynamic_arguments.is_empty() {
        (*cached.static_arguments).clone()
    } else {
        let mut map: BTreeMap<String, Value> = BTreeMap::new();
        for (k, v) in &cached.dynamic_arguments {
            let _: Option<Value> = map.insert(k.clone(), resolve_cached_arg(v, vars));
        }
        map
    };
    let sub_fields: Vec<FieldSelection> = cached
        .sub_fields
        .iter()
        .map(|sub: &CachedFieldSelection| materialize_field_selection(sub, vars))
        .collect();
    FieldSelection {
        alias: cached.alias.clone(),
        name: cached.name.clone(),
        arguments,
        sub_fields,
    }
}

/// Parses a GraphQL value literal or `$variable` reference into a cacheable [`CachedArgValue`].
///
/// # Arguments
///
/// - `&[u8]` - Source query bytes.
/// - `&mut usize` - Current byte cursor.
/// - `usize` - Remaining nesting depth guard.
///
/// # Returns
///
/// - `Result<(CachedArgValue, bool), String>` - Parsed value node and `true` if it references any variable.
pub(crate) fn parse_cached_value(
    src: &[u8],
    pos: &mut usize,
    depth_left: usize,
) -> Result<(CachedArgValue, bool), String> {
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
        let var_name: String =
            parse_ident(src, pos).ok_or_else(|| ERR_EXPECTED_VAR_NAME.to_owned())?;
        return Ok((CachedArgValue::Var(var_name), true));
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
                return Ok((CachedArgValue::Static(Value::String(out)), false));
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
        let mut static_items: Vec<Value> = Vec::new();
        let mut dynamic_items: Option<Vec<CachedArgValue>> = None;
        loop {
            skip_trivia(src, pos);
            if *pos < src.len() && src[*pos] == b']' {
                *pos += 1;
                if let Some(arr) = dynamic_items {
                    return Ok((CachedArgValue::Array(arr), true));
                }
                return Ok((CachedArgValue::Static(Value::Array(static_items)), false));
            }
            let (elem, _): (CachedArgValue, bool) = parse_cached_value(src, pos, depth_left - 1)?;
            if let Some(arr) = dynamic_items.as_mut() {
                arr.push(elem);
            } else if let CachedArgValue::Static(v) = elem {
                static_items.push(v);
            } else {
                let mut arr: Vec<CachedArgValue> = Vec::with_capacity(static_items.len() + 1);
                for prev in static_items.drain(..) {
                    arr.push(CachedArgValue::Static(prev));
                }
                arr.push(elem);
                dynamic_items = Some(arr);
            }
        }
    }
    if b == b'{' {
        *pos += 1;
        let mut static_obj: Map<String, Value> = Map::new();
        let mut dynamic_entries: Option<Vec<(String, CachedArgValue)>> = None;
        loop {
            skip_trivia(src, pos);
            if *pos < src.len() && src[*pos] == b'}' {
                *pos += 1;
                if let Some(entries) = dynamic_entries {
                    return Ok((CachedArgValue::Object(entries), true));
                }
                return Ok((CachedArgValue::Static(Value::Object(static_obj)), false));
            }
            let key: String =
                parse_ident(src, pos).ok_or_else(|| ERR_EXPECTED_OBJ_KEY.to_owned())?;
            skip_trivia(src, pos);
            if *pos >= src.len() || src[*pos] != b':' {
                return Err(ERR_EXPECTED_OBJ_COLON.to_owned());
            }
            *pos += 1;
            let (val, _): (CachedArgValue, bool) = parse_cached_value(src, pos, depth_left - 1)?;
            if let Some(entries) = dynamic_entries.as_mut() {
                entries.push((key, val));
            } else if let CachedArgValue::Static(v) = val {
                let _: Option<Value> = static_obj.insert(key, v);
            } else {
                let mut entries: Vec<(String, CachedArgValue)> =
                    Vec::with_capacity(static_obj.len() + 1);
                for (prev_k, prev_v) in take(&mut static_obj) {
                    entries.push((prev_k, CachedArgValue::Static(prev_v)));
                }
                entries.push((key, val));
                dynamic_entries = Some(entries);
            }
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
            return Ok((CachedArgValue::Static(Value::Number(num)), false));
        }
        let n: i64 = raw.parse::<i64>().map_err(|_| ERR_INVALID_INT.to_owned())?;
        return Ok((
            CachedArgValue::Static(Value::Number(Number::from(n))),
            false,
        ));
    }
    let ident: String = parse_ident(src, pos).ok_or_else(|| ERR_UNEXPECTED_TOKEN.to_owned())?;
    let val: Value = match ident.as_str() {
        KW_TRUE => Value::Bool(true),
        KW_FALSE => Value::Bool(false),
        KW_NULL => Value::Null,
        _ => Value::String(ident),
    };
    Ok((CachedArgValue::Static(val), false))
}

/// Parses a GraphQL selection set into reusable [`CachedFieldSelection`] nodes enforcing depth and complexity limits.
///
/// # Arguments
///
/// - `&[u8]` - Source query bytes.
/// - `&mut usize` - Current byte cursor positioned at `{`.
/// - `usize` - Current nesting depth (starting at `1`).
/// - `usize` - Maximum allowed nesting depth.
/// - `&mut usize` - Running total selected field counter.
/// - `usize` - Maximum allowed selected fields.
///
/// # Returns
///
/// - `Result<(Vec<CachedFieldSelection>, bool), String>` - Parsed fields and whether any sibling names collide.
pub(crate) fn parse_cached_selection_set(
    src: &[u8],
    pos: &mut usize,
    depth: usize,
    max_depth: usize,
    field_count: &mut usize,
    max_fields: usize,
) -> Result<(Vec<CachedFieldSelection>, bool), String> {
    if depth > max_depth {
        return Err(ERR_DEPTH_EXCEEDED.to_owned());
    }
    skip_trivia(src, pos);
    if *pos >= src.len() || src[*pos] != b'{' {
        return Err(ERR_EXPECTED_LBRACE.to_owned());
    }
    *pos += 1;
    let mut fields: Vec<CachedFieldSelection> = Vec::new();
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
            parse_ident(src, pos).ok_or_else(|| ERR_EXPECTED_FIELD_NAME.to_owned())?;
        skip_trivia(src, pos);
        let (alias, name): (Option<String>, String) = if *pos < src.len() && src[*pos] == b':' {
            *pos += 1;
            let actual: String =
                parse_ident(src, pos).ok_or_else(|| ERR_EXPECTED_ALIAS_TARGET.to_owned())?;
            (Some(first_ident), actual)
        } else {
            (None, first_ident)
        };
        if !has_duplicate_names
            && fields
                .iter()
                .any(|existing: &CachedFieldSelection| existing.name == name)
        {
            has_duplicate_names = true;
        }
        let mut static_map: BTreeMap<String, Value> = BTreeMap::new();
        let mut dynamic_opt: Option<Vec<(String, CachedArgValue)>> = None;
        skip_trivia(src, pos);
        if *pos < src.len() && src[*pos] == b'(' {
            *pos += 1;
            loop {
                skip_trivia(src, pos);
                if *pos < src.len() && src[*pos] == b')' {
                    *pos += 1;
                    break;
                }
                let arg_name: String =
                    parse_ident(src, pos).ok_or_else(|| ERR_EXPECTED_ARG_NAME.to_owned())?;
                skip_trivia(src, pos);
                if *pos >= src.len() || src[*pos] != b':' {
                    return Err(ERR_EXPECTED_ARG_COLON.to_owned());
                }
                *pos += 1;
                let (arg_val, _): (CachedArgValue, bool) = parse_cached_value(src, pos, max_depth)?;
                if let Some(dyn_args) = dynamic_opt.as_mut() {
                    dyn_args.push((arg_name, arg_val));
                } else if let CachedArgValue::Static(v) = arg_val {
                    let _: Option<Value> = static_map.insert(arg_name, v);
                } else {
                    let mut dyn_args: Vec<(String, CachedArgValue)> =
                        Vec::with_capacity(static_map.len() + 1);
                    for (prev_k, prev_v) in static_map.iter() {
                        dyn_args.push((prev_k.clone(), CachedArgValue::Static(prev_v.clone())));
                    }
                    static_map.clear();
                    dyn_args.push((arg_name, arg_val));
                    dynamic_opt = Some(dyn_args);
                }
            }
        }
        let mut static_arguments: Arc<BTreeMap<String, Value>> = empty_graphql_args();
        let mut dynamic_arguments: Vec<(String, CachedArgValue)> = Vec::new();
        if let Some(dyn_args) = dynamic_opt {
            dynamic_arguments = dyn_args;
        } else if !static_map.is_empty() {
            static_arguments = Arc::new(static_map);
        }
        skip_trivia(src, pos);
        let (sub_fields, has_duplicate_sub_names): (Vec<CachedFieldSelection>, bool) =
            if *pos < src.len() && src[*pos] == b'{' {
                parse_cached_selection_set(src, pos, depth + 1, max_depth, field_count, max_fields)?
            } else {
                (Vec::new(), false)
            };
        let response_key: String = match &alias {
            Some(a) => a.clone(),
            None => name.clone(),
        };
        fields.push(CachedFieldSelection {
            alias,
            name,
            response_key,
            static_arguments,
            dynamic_arguments,
            sub_fields,
            has_duplicate_sub_names,
        });
    }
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
    let src: &[u8] = query.as_bytes();
    let mut pos: usize = 0;
    skip_trivia(src, &mut pos);
    if pos >= src.len() {
        return Err(ERR_MISSING_QUERY.to_owned());
    }
    let mut kind: OperationKind = OperationKind::Query;
    let mut name: Option<String> = None;
    if src[pos] != b'{' {
        let kw: String =
            parse_ident(src, &mut pos).ok_or_else(|| ERR_EXPECTED_OPERATION.to_owned())?;
        kind = match kw.as_str() {
            KW_QUERY => OperationKind::Query,
            KW_MUTATION => OperationKind::Mutation,
            _ => return Err(format!("unsupported GraphQL operation keyword: {kw}")),
        };
        skip_trivia(src, &mut pos);
        if pos < src.len() && (src[pos].is_ascii_alphabetic() || src[pos] == b'_') {
            name = parse_ident(src, &mut pos);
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
    let (selections, _): (Vec<CachedFieldSelection>, bool) = parse_cached_selection_set(
        src,
        &mut pos,
        1,
        max_depth.max(1),
        &mut field_count,
        max_fields.max(1),
    )?;
    Ok(CachedOperation {
        kind,
        name,
        selections,
    })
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
    let cached: CachedOperation = parse_cached_graphql_document(query, max_depth, max_fields)?;
    let selections: Vec<FieldSelection> = cached
        .selections
        .iter()
        .map(|sel: &CachedFieldSelection| materialize_field_selection(sel, vars))
        .collect();
    Ok(ParsedOperation {
        kind: cached.kind,
        name: cached.name,
        selections,
    })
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
