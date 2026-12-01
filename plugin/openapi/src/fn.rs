use super::*;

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
