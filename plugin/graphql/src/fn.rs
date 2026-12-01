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

/// Parses a GraphQL value literal or `$variable` reference into a `serde_json::Value`.
///
/// # Arguments
///
/// - `&[u8]` - Source query bytes.
/// - `&mut usize` - Current byte cursor.
/// - `&Map<String, Value>` - Request variable bindings.
/// - `usize` - Remaining nesting depth guard.
///
/// # Returns
///
/// - `Result<Value, String>` - Parsed value or syntax error.
pub(crate) fn parse_value(
    src: &[u8],
    pos: &mut usize,
    vars: &Map<String, Value>,
    depth_left: usize,
) -> Result<Value, String> {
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
        return Ok(vars.get(&var_name).cloned().unwrap_or(Value::Null));
    }
    if b == b'"' {
        *pos += 1;
        let mut out: String = String::new();
        while *pos < src.len() {
            let ch: u8 = src[*pos];
            *pos += 1;
            if ch == b'"' {
                return Ok(Value::String(out));
            }
            if ch == b'\\' && *pos < src.len() {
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
            } else {
                out.push(ch as char);
            }
        }
        return Err(ERR_UNTERMINATED_STRING.to_owned());
    }
    if b == b'[' {
        *pos += 1;
        let mut arr: Vec<Value> = Vec::new();
        loop {
            skip_trivia(src, pos);
            if *pos < src.len() && src[*pos] == b']' {
                *pos += 1;
                return Ok(Value::Array(arr));
            }
            arr.push(parse_value(src, pos, vars, depth_left - 1)?);
        }
    }
    if b == b'{' {
        *pos += 1;
        let mut obj: Map<String, Value> = Map::new();
        loop {
            skip_trivia(src, pos);
            if *pos < src.len() && src[*pos] == b'}' {
                *pos += 1;
                return Ok(Value::Object(obj));
            }
            let key: String =
                parse_ident(src, pos).ok_or_else(|| ERR_EXPECTED_OBJ_KEY.to_owned())?;
            skip_trivia(src, pos);
            if *pos >= src.len() || src[*pos] != b':' {
                return Err(ERR_EXPECTED_OBJ_COLON.to_owned());
            }
            *pos += 1;
            let val: Value = parse_value(src, pos, vars, depth_left - 1)?;
            let _: Option<Value> = obj.insert(key, val);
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
            return Ok(Value::Number(num));
        }
        let n: i64 = raw.parse::<i64>().map_err(|_| ERR_INVALID_INT.to_owned())?;
        return Ok(Value::Number(Number::from(n)));
    }
    let ident: String = parse_ident(src, pos).ok_or_else(|| ERR_UNEXPECTED_TOKEN.to_owned())?;
    match ident.as_str() {
        KW_TRUE => Ok(Value::Bool(true)),
        KW_FALSE => Ok(Value::Bool(false)),
        KW_NULL => Ok(Value::Null),
        _ => Ok(Value::String(ident)),
    }
}

/// Parses a GraphQL selection set `{ field1(arg: 1) { sub } ... }` enforcing depth and field limits.
///
/// # Arguments
///
/// - `&[u8]` - Source query bytes.
/// - `&mut usize` - Current byte cursor positioned at `{`.
/// - `&Map<String, Value>` - Request variables.
/// - `usize` - Current nesting depth (starting at `1`).
/// - `usize` - Maximum allowed nesting depth.
/// - `&mut usize` - Running total selected field counter.
/// - `usize` - Maximum allowed selected fields.
///
/// # Returns
///
/// - `Result<Vec<FieldSelection>, String>` - Parsed fields or validation error.
pub(crate) fn parse_selection_set(
    src: &[u8],
    pos: &mut usize,
    vars: &Map<String, Value>,
    depth: usize,
    max_depth: usize,
    field_count: &mut usize,
    max_fields: usize,
) -> Result<Vec<FieldSelection>, String> {
    if depth > max_depth {
        return Err(ERR_DEPTH_EXCEEDED.to_owned());
    }
    skip_trivia(src, pos);
    if *pos >= src.len() || src[*pos] != b'{' {
        return Err(ERR_EXPECTED_LBRACE.to_owned());
    }
    *pos += 1;
    let mut fields: Vec<FieldSelection> = Vec::new();
    loop {
        skip_trivia(src, pos);
        if *pos >= src.len() {
            return Err(ERR_UNCLOSED_SELECTION.to_owned());
        }
        if src[*pos] == b'}' {
            *pos += 1;
            return Ok(fields);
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
        let mut arguments: BTreeMap<String, Value> = BTreeMap::new();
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
                let arg_val: Value = parse_value(src, pos, vars, max_depth)?;
                let _: Option<Value> = arguments.insert(arg_name, arg_val);
            }
        }
        skip_trivia(src, pos);
        let sub_fields: Vec<FieldSelection> = if *pos < src.len() && src[*pos] == b'{' {
            parse_selection_set(
                src,
                pos,
                vars,
                depth + 1,
                max_depth,
                field_count,
                max_fields,
            )?
        } else {
            Vec::new()
        };
        fields.push(FieldSelection {
            alias,
            name,
            arguments,
            sub_fields,
        });
    }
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
    let selections: Vec<FieldSelection> = parse_selection_set(
        src,
        &mut pos,
        vars,
        1,
        max_depth.max(1),
        &mut field_count,
        max_fields.max(1),
    )?;
    Ok(ParsedOperation {
        kind,
        name,
        selections,
    })
}

/// Projects a JSON object according to requested sub-field selections (supporting aliases).
///
/// # Arguments
///
/// - `Value` - Value produced by a field resolver.
/// - `&[FieldSelection]` - Requested sub-fields (empty returns `value` unchanged).
///
/// # Returns
///
/// - `Value` - Projected JSON value.
pub(crate) fn project_selection(value: Value, sub_fields: &[FieldSelection]) -> Value {
    if sub_fields.is_empty() {
        return value;
    }
    match value {
        Value::Object(map) => {
            let mut out: Map<String, Value> = Map::with_capacity(sub_fields.len());
            for sel in sub_fields {
                let out_key: &str = sel.response_key();
                let child: Value = map.get(sel.get_name()).cloned().unwrap_or(Value::Null);
                let projected: Value = project_selection(child, sel.get_sub_fields());
                let _: Option<Value> = out.insert(out_key.to_owned(), projected);
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(
            items
                .into_iter()
                .map(|item: Value| project_selection(item, sub_fields))
                .collect(),
        ),
        other => other,
    }
}
