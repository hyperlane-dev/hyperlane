use super::*;

/// Predicate used by serde to omit `false` boolean fields.
///
/// # Arguments
///
/// - `&bool` - Reference to boolean flag.
///
/// # Returns
///
/// - `bool` - `true` when the flag is `false`.
pub(crate) fn is_false(value: &bool) -> bool {
    !*value
}

/// Builds the default OpenAPI media-type schema entry `{ "schema": { "type": "object" } }`.
///
/// # Returns
///
/// - `Value` - JSON value describing an object-typed media schema.
pub(crate) fn default_object_schema() -> Value {
    let mut inner: Map<String, Value> = Map::new();
    let _: Option<Value> = inner.insert(
        OPENAPI_KEY_TYPE.to_owned(),
        Value::String(OPENAPI_SCHEMA_OBJECT.to_owned()),
    );
    let mut outer: Map<String, Value> = Map::new();
    let _: Option<Value> = outer.insert(OPENAPI_KEY_SCHEMA.to_owned(), Value::Object(inner));
    Value::Object(outer)
}

/// Builds an OpenAPI media-type schema entry from an optional compile-time JSON Schema string.
///
/// Falls back to [`default_object_schema`] when `raw_schema` is absent or cannot be parsed.
///
/// # Arguments
///
/// - `Option<&str>` - Optional raw JSON Schema document.
///
/// # Returns
///
/// - `Value` - JSON value `{ "schema": ... }`.
pub(crate) fn media_type_schema(raw_schema: Option<&str>) -> Value {
    if let Some(schema_json) = raw_schema
        && let Ok(parsed) = from_str::<Value>(schema_json)
    {
        let mut outer: Map<String, Value> = Map::new();
        let _: Option<Value> = outer.insert(OPENAPI_KEY_SCHEMA.to_owned(), parsed);
        return Value::Object(outer);
    }
    default_object_schema()
}

/// Computes a strong quoted `XxHash3_64` ETag for pre-serialized OpenAPI payloads.
///
/// # Arguments
///
/// - `&[u8]` - Pre-serialized response body bytes.
///
/// # Returns
///
/// - `String` - Strong quoted ETag (`"<16-hex>"`).
pub(crate) fn compute_strong_etag(bytes: &[u8]) -> String {
    let mut hasher: XxHash3_64 = XxHash3_64::default();
    hasher.write(bytes);
    let digest: u64 = hasher.finish();
    let mut out: [u8; 18] = [b'"'; 18];
    let raw: [u8; 8] = digest.to_be_bytes();
    for i in 0..8usize {
        out[1 + i * 2] = HEX_LOWER[(raw[i] >> 4) as usize];
        out[2 + i * 2] = HEX_LOWER[(raw[i] & 0x0f) as usize];
    }
    from_utf8(&out).unwrap_or_default().to_owned()
}

/// Escapes HTML special characters in API titles embedded inside the interactive docs page.
///
/// # Arguments
///
/// - `&str` - Raw text string.
///
/// # Returns
///
/// - `String` - HTML-escaped text.
pub(crate) fn html_escape(input: &str) -> String {
    let mut out: String = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Evaluates `If-None-Match` against the precomputed strong `spec_etag` with zero-alloc fast paths.
///
/// # Arguments
///
/// - `&Request` - Incoming HTTP request.
/// - `&str` - Precomputed strong quoted ETag for the OpenAPI document.
///
/// # Returns
///
/// - `bool` - `true` when the client's `If-None-Match` matches `spec_etag`.
#[inline]
pub(crate) fn matches_spec_etag(request: &Request, spec_etag: &str) -> bool {
    let headers: &RequestHeaders = request.get_headers();
    if headers.is_empty() {
        return false;
    }
    let Some(values) = headers.get(IF_NONE_MATCH) else {
        return false;
    };
    if values.len() == 1 {
        let first: &str = values[0].as_str();
        let raw: &[u8] = first.as_bytes();
        let mut start: usize = 0;
        let mut end: usize = raw.len();
        while start < end && (raw[start] == BYTE_SPACE || raw[start] == BYTE_TAB) {
            start += 1;
        }
        while end > start && (raw[end - 1] == BYTE_SPACE || raw[end - 1] == BYTE_TAB) {
            end -= 1;
        }
        let trimmed: &str = &first[start..end];
        if trimmed == ETAG_WILDCARD || trimmed == spec_etag {
            return true;
        }
        let tb: &[u8] = trimmed.as_bytes();
        if tb.len() >= 2
            && tb[0] == BYTE_QUOTE
            && tb[tb.len() - 1] == BYTE_QUOTE
            && !tb.contains(&BYTE_COMMA)
        {
            return false;
        }
    }
    request.matches_if_none_match(spec_etag)
}

/// Stashes the matched OpenAPI prebuilt wire selector in `ctx` so `handle` avoids re-checking path/ETag.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `u8` - Wire selector (`0 = spec_200`, `1 = spec_304`, `2 = docs_200`).
#[inline(always)]
pub(crate) fn stash_openapi_wire_kind(ctx: &mut Context, kind: u8) {
    let slot: &'static OnceLock<ArcAnySendSync> = match kind {
        OPENAPI_WIRE_SPEC_304 => &OPENAPI_WIRE_KIND_SPEC_304,
        OPENAPI_WIRE_DOCS_200 => &OPENAPI_WIRE_KIND_DOCS_200,
        _ => &OPENAPI_WIRE_KIND_SPEC_200,
    };
    let marker: ArcAnySendSync = Arc::clone(slot.get_or_init(|| Arc::new(kind)));
    let _: Option<ArcAnySendSync> = ctx
        .get_mut_attributes()
        .insert(ATTR_OPENAPI_WIRE_MAP_KEY.to_owned(), marker);
}

/// Consumes any OpenAPI wire selector stashed by `OpenapiHook::try_handle_sync`.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
///
/// # Returns
///
/// - `Option<u8>` - Stashed wire selector, if present.
#[inline(always)]
pub(crate) fn take_openapi_wire_kind(ctx: &mut Context) -> Option<u8> {
    if ctx.get_attributes().is_empty() {
        return None;
    }
    ctx.get_mut_attributes()
        .remove(ATTR_OPENAPI_WIRE_MAP_KEY)
        .and_then(|arc: ArcAnySendSync| arc.downcast_ref::<u8>().copied())
}

/// Renders a self-contained zero-CDN HTML interactive OpenAPI viewer pointing at `spec_path`.
///
/// # Arguments
///
/// - `&str` - API title.
/// - `&str` - API version.
/// - `&str` - Endpoint path of `/openapi.json`.
///
/// # Returns
///
/// - `String` - Complete HTML document.
pub(crate) fn render_docs_html(title: &str, version: &str, spec_path: &str) -> String {
    let safe_title: String = html_escape(title);
    let safe_version: String = html_escape(version);
    let safe_spec: String = html_escape(spec_path);
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>{safe_title} ({safe_version})</title><style>body{{font-family:system-ui,sans-serif;max-width:960px;margin:2rem auto;padding:0 1rem;color:#111}}code,pre{{background:#f4f4f6;padding:.2rem .4rem;border-radius:4px}}pre{{padding:1rem;overflow:auto}}.op{{border:1px solid #ddd;border-radius:8px;padding:1rem;margin:.75rem 0}}.m{{font-weight:700;text-transform:uppercase;margin-right:.5rem;color:#0b5fff}}</style></head><body><h1>{safe_title} <small>{safe_version}</small></h1><p>Spec: <a href=\"{safe_spec}\">{safe_spec}</a></p><div id=\"ops\">Loading specification...</div><script>fetch('{safe_spec}').then(r=>r.json()).then(spec=>{{const root=document.getElementById('ops');root.innerHTML='';for(const [path,methods] of Object.entries(spec.paths||{{}})){{for(const [m,op] of Object.entries(methods)){{const el=document.createElement('div');el.className='op';el.innerHTML='<span class=\"m\">'+m+'</span><code>'+path+'</code> — '+(op.summary||'');root.appendChild(el);}}}}}});</script></body></html>"
    )
}
