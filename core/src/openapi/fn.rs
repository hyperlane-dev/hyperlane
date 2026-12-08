use super::*;

/// Collects all statically registered [`OpenApiEndpointMeta`] entries in deterministic order.
///
/// Reads the static `inventory` linker table once on demand with zero impact on request-handling QPS.
///
/// # Returns
///
/// - `Vec<&'static OpenApiEndpointMeta>` - Sorted static endpoint metadata references.
pub fn collect_openapi_endpoints() -> Vec<&'static OpenApiEndpointMeta> {
    let mut endpoints: Vec<&'static OpenApiEndpointMeta> =
        inventory::iter::<OpenApiEndpointMeta>().collect();
    endpoints.sort_by(|a: &&OpenApiEndpointMeta, b: &&OpenApiEndpointMeta| {
        a.get_path()
            .cmp(b.get_path())
            .then_with(|| a.get_methods().cmp(b.get_methods()))
            .then_with(|| a.try_get_operation_id().cmp(&b.try_get_operation_id()))
    });
    endpoints
}

/// Normalizes a Hyperlane route pattern into an OpenAPI 3.1.0 path template.
///
/// Strips inline parameter regular expressions such as `/users/{id:[0-9]+}` into `/users/{id}`.
///
/// # Arguments
///
/// - `&str` - Raw Hyperlane route pattern.
///
/// # Returns
///
/// - `String` - Normalized OpenAPI path template.
pub fn normalize_openapi_path(raw_path: &str) -> String {
    let bytes: &[u8] = raw_path.as_bytes();
    let mut out: String = String::with_capacity(raw_path.len());
    let mut idx: usize = 0;
    while idx < bytes.len() {
        if bytes[idx] == b'{' {
            let start: usize = idx + 1;
            let mut depth: usize = 1;
            let mut end: usize = start;
            let mut colon_pos: Option<usize> = None;
            while end < bytes.len() {
                let b: u8 = bytes[end];
                if b == b'{' {
                    depth += 1;
                } else if b == b'}' {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                } else if b == b':' && depth == 1 && colon_pos.is_none() {
                    colon_pos = Some(end);
                }
                end += 1;
            }
            if depth == 0 {
                let name_end: usize = colon_pos.unwrap_or(end);
                let name: &str = raw_path[start..name_end].trim();
                out.push('{');
                out.push_str(name);
                out.push('}');
                idx = end + 1;
                continue;
            }
        }
        let ch_start: usize = idx;
        let ch: char = raw_path[ch_start..].chars().next().unwrap_or_default();
        out.push(ch);
        idx += ch.len_utf8();
    }
    out
}

/// Extracts all OpenAPI path parameter names declared in `raw_path`.
///
/// # Arguments
///
/// - `&str` - Raw Hyperlane route pattern.
///
/// # Returns
///
/// - `Vec<String>` - Ordered unique path parameter names.
pub fn extract_openapi_path_params(raw_path: &str) -> Vec<String> {
    let normalized: String = normalize_openapi_path(raw_path);
    let bytes: &[u8] = normalized.as_bytes();
    let mut params: Vec<String> = Vec::new();
    let mut idx: usize = 0;
    while idx < bytes.len() {
        if bytes[idx] == b'{' {
            let start: usize = idx + 1;
            let mut end: usize = start;
            while end < bytes.len() && bytes[end] != b'}' {
                end += 1;
            }
            if end < bytes.len() {
                let name: &str = normalized[start..end].trim();
                if !name.is_empty() && !params.iter().any(|existing: &String| existing == name) {
                    params.push(name.to_owned());
                }
                idx = end + 1;
                continue;
            }
        }
        idx += 1;
    }
    params
}

/// Appends a JSON-escaped string literal (including quotes) to `out`.
///
/// # Arguments
///
/// - `&mut String` - Destination JSON buffer.
/// - `&str` - Raw string slice.
fn push_json_str(out: &mut String, input: &str) {
    out.push('"');
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let code: u32 = c as u32;
                let hex: String = format!("\\u{code:04x}");
                out.push_str(&hex);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Renders an OpenAPI 3.1.0 JSON specification directly from all statically registered endpoints.
///
/// # Arguments
///
/// - `&str` - Human-readable API title.
/// - `&str` - Semantic API version string.
///
/// # Returns
///
/// - `String` - Complete OpenAPI 3.1.0 JSON document.
pub fn render_openapi_json(title: &str, version: &str) -> String {
    let endpoints: Vec<&'static OpenApiEndpointMeta> = collect_openapi_endpoints();
    let mut grouped: Vec<(String, Vec<(String, &'static OpenApiEndpointMeta)>)> = Vec::new();
    for meta in endpoints {
        let norm_path: String = normalize_openapi_path(meta.get_path());
        let idx: usize = match grouped.iter().position(
            |(p, _): &(String, Vec<(String, &'static OpenApiEndpointMeta)>)| *p == norm_path,
        ) {
            Some(pos) => pos,
            None => {
                let pos: usize = grouped.len();
                grouped.push((norm_path, Vec::new()));
                pos
            }
        };
        let slot: &mut Vec<(String, &'static OpenApiEndpointMeta)> = &mut grouped[idx].1;
        for &method in meta.get_methods() {
            let lower: String = method.trim().to_ascii_lowercase();
            if !lower.is_empty() {
                if let Some(existing) = slot
                    .iter_mut()
                    .find(|(m, _): &&mut (String, &'static OpenApiEndpointMeta)| *m == lower)
                {
                    existing.1 = meta;
                } else {
                    slot.push((lower, meta));
                }
            }
        }
    }
    let mut out: String = String::with_capacity(512);
    out.push_str(JSON_OPENAPI_PREFIX);
    push_json_str(&mut out, OPENAPI_META_VERSION);
    out.push_str(JSON_INFO_TITLE_PREFIX);
    push_json_str(&mut out, title);
    out.push_str(JSON_INFO_VERSION_PREFIX);
    push_json_str(&mut out, version);
    out.push_str(JSON_PATHS_PREFIX);
    for (path_idx, (path, ops)) in grouped.iter().enumerate() {
        if path_idx > 0 {
            out.push(',');
        }
        push_json_str(&mut out, path);
        out.push_str(":{");
        let inferred_path_params: Vec<String> = extract_openapi_path_params(path);
        for (op_idx, (method, meta)) in ops.iter().enumerate() {
            if op_idx > 0 {
                out.push(',');
            }
            push_json_str(&mut out, method);
            out.push_str(JSON_SUMMARY_PREFIX);
            push_json_str(&mut out, meta.get_summary());
            if let Some(desc) = meta.try_get_description() {
                out.push_str(JSON_DESC_PREFIX);
                push_json_str(&mut out, desc);
            }
            if let Some(op_id) = meta.try_get_operation_id() {
                out.push_str(JSON_OP_ID_PREFIX);
                push_json_str(&mut out, op_id);
            }
            if meta.get_deprecated() {
                out.push_str(JSON_DEPRECATED_TRUE);
            }
            if !meta.get_tags().is_empty() {
                out.push_str(JSON_TAGS_PREFIX);
                for (t_idx, &tag) in meta.get_tags().iter().enumerate() {
                    if t_idx > 0 {
                        out.push(',');
                    }
                    push_json_str(&mut out, tag);
                }
                out.push(']');
            }
            let mut all_params: Vec<(String, String, bool, Option<&'static str>)> = Vec::new();
            for p_name in &inferred_path_params {
                all_params.push((p_name.clone(), OPENAPI_LOC_PATH.to_owned(), true, None));
            }
            for param in meta.get_parameters() {
                let loc: String = param.get_location().to_ascii_lowercase();
                if let Some(existing) = all_params.iter_mut().find(
                    |(n, l, _, _): &&mut (String, String, bool, Option<&'static str>)| {
                        n == param.get_name() && l == &loc
                    },
                ) {
                    existing.2 = existing.2 || param.get_required();
                    if param.try_get_description().is_some() {
                        existing.3 = param.try_get_description();
                    }
                } else {
                    all_params.push((
                        param.get_name().to_owned(),
                        loc,
                        param.get_required(),
                        param.try_get_description(),
                    ));
                }
            }
            if !all_params.is_empty() {
                out.push_str(JSON_PARAMS_PREFIX);
                for (p_idx, (p_name, p_loc, p_req, p_desc)) in all_params.iter().enumerate() {
                    if p_idx > 0 {
                        out.push(',');
                    }
                    out.push_str(JSON_PARAM_NAME_PREFIX);
                    push_json_str(&mut out, p_name);
                    out.push_str(JSON_PARAM_IN_PREFIX);
                    push_json_str(&mut out, p_loc);
                    out.push_str(JSON_PARAM_REQ_PREFIX);
                    out.push_str(if *p_req { JSON_TRUE } else { JSON_FALSE });
                    if let Some(desc) = p_desc {
                        out.push_str(JSON_DESC_PREFIX);
                        push_json_str(&mut out, desc);
                    }
                    out.push('}');
                }
                out.push(']');
            }
            if let Some(body_ct) = meta.try_get_request_body_content_type() {
                out.push_str(JSON_REQ_BODY_PREFIX);
                push_json_str(&mut out, body_ct);
                if let Some(schema_json) = meta.try_get_request_body_schema() {
                    out.push_str(JSON_SCHEMA_PREFIX);
                    out.push_str(schema_json);
                    out.push_str(JSON_REQ_BODY_SCHEMA_CLOSE);
                } else {
                    out.push_str(JSON_REQ_BODY_SUFFIX);
                }
            }
            out.push_str(JSON_RESPONSES_PREFIX);
            if meta.get_responses().is_empty() {
                let code_str: String = OPENAPI_DEFAULT_STATUS.to_string();
                push_json_str(&mut out, &code_str);
                out.push_str(JSON_RESP_DESC_PREFIX);
                push_json_str(&mut out, OPENAPI_DEFAULT_OK_DESC);
                out.push('}');
            } else {
                for (r_idx, resp) in meta.get_responses().iter().enumerate() {
                    if r_idx > 0 {
                        out.push(',');
                    }
                    let code_str: String = resp.get_status().to_string();
                    push_json_str(&mut out, &code_str);
                    out.push_str(JSON_RESP_DESC_PREFIX);
                    push_json_str(&mut out, resp.get_description());
                    if let Some(ct) = resp.try_get_content_type() {
                        out.push_str(JSON_RESP_CONTENT_PREFIX);
                        push_json_str(&mut out, ct);
                        if let Some(schema_json) = resp.try_get_schema() {
                            out.push_str(JSON_SCHEMA_PREFIX);
                            out.push_str(schema_json);
                            out.push_str(JSON_RESP_SCHEMA_CLOSE);
                        } else {
                            out.push_str(JSON_RESP_CONTENT_SUFFIX);
                        }
                    }
                    out.push('}');
                }
            }
            out.push_str("}}");
        }
        out.push('}');
    }
    out.push_str("}}");
    out
}
