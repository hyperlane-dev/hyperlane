use super::*;

/// Classifies an HPACK header name once on dynamic-table insertion for fast indexed dispatch.
///
/// # Arguments
///
/// - `&str` - Validated HPACK header name.
///
/// # Returns
///
/// - `u8` - Pre-classified tag (`HPACK_TAG_PLAIN_REGULAR`, `HPACK_TAG_AUTHORITY`, or `HPACK_TAG_SPECIAL`).
#[inline(always)]
pub(super) fn classify_hpack_header_name(name: &str) -> u8 {
    if name.starts_with(':') {
        if name == HPACK_PSEUDO_AUTHORITY {
            return HPACK_TAG_AUTHORITY;
        }
        if name == HPACK_PSEUDO_PATH {
            return HPACK_TAG_PATH;
        }
        return HPACK_TAG_SPECIAL;
    }
    let is_special: bool = match name.len() {
        2 => name == TE,
        4 => name == HOST,
        6 => name == EXPECT,
        7 => name == UPGRADE,
        10 => name == CONNECTION || name == KEEP_ALIVE,
        14 => name == CONTENT_LENGTH,
        16 => name == PROXY_CONNECTION,
        17 => name == TRANSFER_ENCODING,
        _ => false,
    };
    if is_special {
        HPACK_TAG_SPECIAL
    } else {
        HPACK_TAG_PLAIN_REGULAR
    }
}

/// Decodes one RFC 7541 string literal (raw or Huffman-encoded) with a 7-bit length prefix.
///
/// # Arguments
///
/// - `&'a [u8]` - Input bytes starting at the length/Huffman prefix byte.
/// - `&mut Vec<u8>` - Reusable scratch buffer filled only when the Huffman bit is set.
/// - `&mut Option<&'static [[u16; 256]]>` - Lazily cached Huffman lookup tables.
///
/// # Returns
///
/// - `Result<(&'a [u8], bool, usize), HpackDecodeError>` - `(raw_slice, used_scratch, bytes_consumed)`.
#[inline(always)]
fn decode_hpack_string<'a>(
    buf: &'a [u8],
    scratch: &mut Vec<u8>,
    tables_cache: &mut Option<&'static [[u16; 256]]>,
) -> Result<(&'a [u8], bool, usize), HpackDecodeError> {
    let first: u8 = *buf.first().ok_or(HpackDecodeError::Compression)?;
    let is_huffman: bool = (first & 0x80) != 0;
    let low: u8 = first & 0x7F;
    let (int_bytes, len): (usize, usize) = if low < 127 {
        (1, usize::from(low))
    } else {
        let (len_u64, consumed): (u64, usize) =
            decode_prefix_int(buf, 7).map_err(|_: RequestError| HpackDecodeError::Compression)?;
        let parsed: usize = usize::try_from(len_u64).map_err(|_| HpackDecodeError::Compression)?;
        (consumed, parsed)
    };
    let end: usize = int_bytes
        .checked_add(len)
        .ok_or(HpackDecodeError::Compression)?;
    let raw: &'a [u8] = buf
        .get(int_bytes..end)
        .ok_or(HpackDecodeError::Compression)?;
    if is_huffman {
        let tables: &'static [[u16; 256]] = tables_cache.get_or_insert_with(huffman_tables);
        decode_huffman_with_tables(raw, scratch, tables)
            .map_err(|_: RequestError| HpackDecodeError::Compression)?;
        Ok((&[], true, end))
    } else {
        Ok((raw, false, end))
    }
}

/// Decodes the next HPACK header field or table size update and invokes `on_field`.
///
/// # Arguments
///
/// - `&[u8]` - Full HPACK header block payload.
/// - `&mut usize` - Current byte cursor inside `payload`.
/// - `&mut HpackDynamicTable` - Connection HPACK dynamic table and scratch buffers.
/// - `&mut Option<&'static [[u16; 256]]>` - Lazily cached Huffman decode tables.
/// - `&mut bool` - Whether dynamic table size updates are still permitted at this position.
/// - `F` - Callback invoked with `(name, value, is_static_indexed, classification_tag)` for each decoded field.
///
/// # Returns
///
/// - `Result<(), HpackDecodeError>` - `Ok(())` on success, or a compression error.
#[inline(never)]
fn step_hpack_field<F>(
    payload: &[u8],
    pos: &mut usize,
    table: &mut HpackDynamicTable,
    tables_cache: &mut Option<&'static [[u16; 256]]>,
    allow_size_update: &mut bool,
    on_field: F,
) -> Result<(), HpackDecodeError>
where
    F: FnOnce(&str, &str, bool, u8),
{
    let first: u8 = payload[*pos];
    if (first & 0x80) != 0 {
        *allow_size_update = false;
        let low: u8 = first & 0x7F;
        let idx: usize = if low < 127 {
            *pos += 1;
            usize::from(low)
        } else {
            let (idx_u64, consumed): (u64, usize) = decode_prefix_int(&payload[*pos..], 7)
                .map_err(|_: RequestError| HpackDecodeError::Compression)?;
            *pos += consumed;
            usize::try_from(idx_u64).map_err(|_| HpackDecodeError::Compression)?
        };
        let is_static: bool = (1..=HPACK_STATIC_LEN).contains(&idx);
        let (name, value, tag): (&str, &str, u8) =
            table.get_tagged(idx).ok_or(HpackDecodeError::Compression)?;
        on_field(name, value, is_static, tag);
        return Ok(());
    }
    if (first & 0xE0) == 0x20 {
        if !*allow_size_update {
            return Err(HpackDecodeError::Compression);
        }
        let (size_u64, consumed): (u64, usize) = decode_prefix_int(&payload[*pos..], 5)
            .map_err(|_: RequestError| HpackDecodeError::Compression)?;
        *pos += consumed;
        let new_size: usize =
            usize::try_from(size_u64).map_err(|_| HpackDecodeError::Compression)?;
        if !table.update_max_size(new_size) {
            return Err(HpackDecodeError::Compression);
        }
        return Ok(());
    }
    *allow_size_update = false;
    let incremental: bool = (first & 0xC0) == 0x40;
    let (prefix_bits, max_low): (u8, u8) = if incremental { (6, 63) } else { (4, 15) };
    let low: u8 = first & max_low;
    let name_idx: usize = if low < max_low {
        *pos += 1;
        usize::from(low)
    } else if let Some(&next) = payload.get(*pos + 1)
        && next < 0x80
    {
        *pos += 2;
        usize::from(max_low) + usize::from(next)
    } else {
        let (name_idx_u64, name_int_len): (u64, usize) =
            decode_prefix_int(&payload[*pos..], prefix_bits)
                .map_err(|_: RequestError| HpackDecodeError::Compression)?;
        *pos += name_int_len;
        usize::try_from(name_idx_u64).map_err(|_| HpackDecodeError::Compression)?
    };
    let mut val_scratch: Vec<u8> = mem::take(&mut table.val_scratch);
    let mut name_scratch: Vec<u8> = Vec::new();
    let (static_name, name_raw, name_in_scratch, known_tag): (
        Option<&'static str>,
        &[u8],
        bool,
        Option<u8>,
    ) = if name_idx > 0 && name_idx <= HPACK_STATIC_LEN {
        (
            Some(HPACK_STATIC_TABLE[name_idx - 1].0),
            &[],
            false,
            Some(HPACK_STATIC_TAGS[name_idx - 1]),
        )
    } else if name_idx == 0 {
        name_scratch = mem::take(&mut table.name_scratch);
        let res: Result<(&[u8], bool, usize), HpackDecodeError> =
            decode_hpack_string(&payload[*pos..], &mut name_scratch, tables_cache);
        let (raw, used_scratch, consumed): (&[u8], bool, usize) = match res {
            Ok(ok) => ok,
            Err(err) => {
                table.name_scratch = name_scratch;
                table.val_scratch = val_scratch;
                return Err(err);
            }
        };
        *pos += consumed;
        (None, raw, used_scratch, None)
    } else {
        name_scratch = mem::take(&mut table.name_scratch);
        let Some((dyn_name, _, dyn_tag)) = table.get_tagged(name_idx) else {
            table.name_scratch = name_scratch;
            table.val_scratch = val_scratch;
            return Err(HpackDecodeError::Compression);
        };
        name_scratch.clear();
        name_scratch.extend_from_slice(dyn_name.as_bytes());
        (None, &[], true, Some(dyn_tag))
    };
    let val_res: Result<(&[u8], bool, usize), HpackDecodeError> =
        decode_hpack_string(&payload[*pos..], &mut val_scratch, tables_cache);
    let (val_raw, val_in_scratch, val_consumed): (&[u8], bool, usize) = match val_res {
        Ok(ok) => ok,
        Err(err) => {
            if name_scratch.capacity() > 0 {
                table.name_scratch = name_scratch;
            }
            table.val_scratch = val_scratch;
            return Err(err);
        }
    };
    *pos += val_consumed;
    let name_bytes: &[u8] = if let Some(s) = static_name {
        s.as_bytes()
    } else if name_in_scratch {
        name_scratch.as_slice()
    } else {
        name_raw
    };
    let val_bytes: &[u8] = if val_in_scratch {
        val_scratch.as_slice()
    } else {
        val_raw
    };
    let name_valid: Result<&str, RequestError> = if let Some(s) = static_name {
        Ok(s)
    } else if name_bytes.starts_with(b":") {
        from_utf8(name_bytes).map_err(|_| RequestError::HttpRead(HttpStatus::BadRequest))
    } else {
        validate_h3_header_name(name_bytes)
    };
    let val_valid: Result<&str, RequestError> = validate_h3_header_value(val_bytes);
    if let (Ok(name_str), Ok(val_str)) = (name_valid, val_valid) {
        let tag: u8 = known_tag.unwrap_or_else(|| classify_hpack_header_name(name_str));
        on_field(name_str, val_str, false, tag);
        if incremental {
            table.insert_tagged(name_str, val_str, tag);
        }
    } else {
        on_field(EMPTY_STR, EMPTY_STR, false, HPACK_TAG_SPECIAL);
    }
    if name_scratch.capacity() > 0 {
        name_scratch.clear();
        table.name_scratch = name_scratch;
    }
    val_scratch.clear();
    table.val_scratch = val_scratch;
    Ok(())
}

/// Outlined validation for HPACK `CONNECT` or custom non-HTTP/HTTPS request schemes.
///
/// # Arguments
///
/// - `&Method` - Parsed HTTP method.
/// - `Option<&str>` - Resolved scheme string, if present.
/// - `bool` - Whether `:path` was provided.
/// - `bool` - Whether `:authority` was provided.
/// - `&mut String` - Request target string (normalized to `/` for `CONNECT`).
///
/// # Returns
///
/// - `Result<(), HpackDecodeError>` - `Ok(())` when valid, or `400 Bad Request`.
#[cold]
#[inline(never)]
fn validate_hpack_connect_or_custom_scheme(
    method: &Method,
    scheme_str: Option<&str>,
    has_path: bool,
    has_authority: bool,
    target: &mut String,
) -> Result<(), HpackDecodeError> {
    if *method == Method::Connect {
        if has_path || scheme_str.is_some() || !has_authority {
            return Err(HpackDecodeError::Request(RequestError::HttpRead(
                HttpStatus::BadRequest,
            )));
        }
        target.clear();
        target.push_str(DEFAULT_HTTP_PATH);
        return Ok(());
    }
    let Some(scheme_value) = scheme_str else {
        return Err(HpackDecodeError::Request(RequestError::HttpRead(
            HttpStatus::BadRequest,
        )));
    };
    let scheme_bytes: &[u8] = scheme_value.as_bytes();
    let scheme_valid: bool = scheme_bytes.first().is_some_and(u8::is_ascii_alphabetic)
        && scheme_bytes
            .iter()
            .all(|byte: &u8| byte.is_ascii_alphanumeric() || H3_SCHEME_PUNCTUATION.contains(byte));
    if !(has_path && scheme_valid && scheme_value.parse::<Scheme>().is_ok()) {
        return Err(HpackDecodeError::Request(RequestError::HttpRead(
            HttpStatus::BadRequest,
        )));
    }
    Ok(())
}

/// Decodes a trailing HTTP/2 `HEADERS` block solely to keep [`HpackDynamicTable`] synchronized.
///
/// # Arguments
///
/// - `&[u8]` - Encoded HPACK trailer block bytes.
/// - `&mut HpackDynamicTable` - Connection HPACK dynamic table.
///
/// # Returns
///
/// - `Result<(), HpackDecodeError>` - `Ok(())` when valid, or a compression/protocol error.
pub(crate) fn decode_hpack_trailers(
    payload: &[u8],
    table: &mut HpackDynamicTable,
) -> Result<(), HpackDecodeError> {
    let mut pos: usize = 0;
    let mut allow_size_update: bool = true;
    let mut tables_cache: Option<&'static [[u16; 256]]> = None;
    let mut bad_trailer: bool = false;
    while pos < payload.len() {
        step_hpack_field(
            payload,
            &mut pos,
            table,
            &mut tables_cache,
            &mut allow_size_update,
            |name: &str, _val: &str, _is_static: bool, _tag: u8| {
                if name.is_empty() || name.starts_with(':') {
                    bad_trailer = true;
                }
            },
        )?;
    }
    if bad_trailer {
        return Err(HpackDecodeError::Request(RequestError::HttpRead(
            HttpStatus::BadRequest,
        )));
    }
    Ok(())
}

/// Outlined cold path validating uncached `:authority` and `host` headers for HTTP/2 requests.
///
/// # Arguments
///
/// - `(bool, bool, bool, bool)` - `(has_authority, authority_matches_cached, has_host, host_matches_cached)`.
/// - `(&[u8], Option<&str>)` - Uncached `:authority` inline bytes and optional heap string.
/// - `(&'a [u8], Option<&'a str>)` - Uncached `host` inline bytes and optional heap string.
/// - `Option<&str>` - Resolved request scheme for default-port equivalence checks.
/// - `&'a mut String` - Connection-local cached last validated `:authority` string.
///
/// # Returns
///
/// - `Result<&'a str, HpackDecodeError>` - Effective validated host string, or invalid-host error.
#[cold]
#[inline(never)]
fn resolve_hpack_authority_host_slow<'a>(
    flags: (bool, bool, bool, bool),
    authority_data: (&[u8], Option<&str>),
    host_data: (&'a [u8], Option<&'a str>),
    scheme_str: Option<&str>,
    last_valid_authority: &'a mut String,
) -> Result<&'a str, HpackDecodeError> {
    let (has_authority, authority_matches_cached, has_host, host_matches_cached): (
        bool,
        bool,
        bool,
        bool,
    ) = flags;
    if has_authority && !authority_matches_cached {
        let auth: &str = match authority_data.1 {
            Some(owned) => owned,
            // SAFETY: `authority_data.0` was copied directly from validated UTF-8 `val_slice`.
            None => unsafe { from_utf8_unchecked(authority_data.0) },
        };
        if !is_valid_authority_value(auth) {
            return Err(HpackDecodeError::Request(RequestError::InvalidUrlHost(
                HttpStatus::BadRequest,
            )));
        }
        last_valid_authority.clear();
        last_valid_authority.push_str(auth);
    }
    let auth_str: Option<&str> = if has_authority {
        Some(last_valid_authority.as_str())
    } else {
        None
    };
    let host_str: Option<&str> = if has_host {
        if host_matches_cached {
            Some(last_valid_authority.as_str())
        } else {
            Some(match host_data.1 {
                Some(owned) => owned,
                // SAFETY: `host_data.0` was copied directly from validated UTF-8 `val_slice`.
                None => unsafe { from_utf8_unchecked(host_data.0) },
            })
        }
    } else {
        None
    };
    if !host_matches_cached
        && let Some(host) = host_str
        && auth_str != Some(host)
        && !is_valid_authority_value(host)
    {
        return Err(HpackDecodeError::Request(RequestError::InvalidUrlHost(
            HttpStatus::BadRequest,
        )));
    }
    if let (Some(auth), Some(host)) = (auth_str, host_str)
        && auth != host
        && !same_authority(auth, host, scheme_str)
    {
        return Err(HpackDecodeError::Request(RequestError::InvalidUrlHost(
            HttpStatus::BadRequest,
        )));
    }
    Ok(auth_str.or(host_str).unwrap_or(EMPTY_STR))
}

/// Decodes an RFC 7541 HPACK request header block directly into `request` and `target` in place.
///
/// Writes directly into Hyperlane's recycled request buffers and connection-local header pool
/// with zero `http::HeaderMap` or `http::Uri` allocations. Keeps `table` synchronized even
/// when semantic HTTP/2 request errors occur so the connection stays reusable.
///
/// # Arguments
///
/// - `&[u8]` - Complete `HEADERS` (+ `CONTINUATION`) HPACK block bytes.
/// - `&RequestConfig` - Security limits for headers, path, and body size.
/// - `usize` - Maximum total uncompressed header list size (`SETTINGS_MAX_HEADER_LIST_SIZE`).
/// - `&mut HpackDynamicTable` - Per-connection HPACK dynamic table.
/// - `H3DecodeDest<'_>` - Destination `(request, target, local_pool)` buffers.
/// - `&mut String` - Connection-local cached last validated `:authority` string.
///
/// # Returns
///
/// - `Result<H2DecodedRequestMeta, HpackDecodeError>` - Framing metadata or decode/request error.
pub(crate) fn decode_hpack_request(
    payload: &[u8],
    config: &RequestConfig,
    max_header_list_size: usize,
    table: &mut HpackDynamicTable,
    dest: H3DecodeDest<'_>,
    last_valid_authority: &mut String,
) -> Result<H2DecodedRequestMeta, HpackDecodeError> {
    let (request, target, local_pool): (
        &mut Request,
        &mut String,
        &mut Vec<(String, VecDeque<String>)>,
    ) = dest;
    if !request.get_querys().is_empty() {
        drain_protocol_headers_to_pool(request.get_mut_querys(), local_pool);
    }
    if !request.get_body().is_empty() {
        request.get_mut_body().clear();
    }
    if request.get_headers().len() > MAX_PROTOCOL_REUSED_HEADERS {
        drain_protocol_headers_to_pool(request.get_mut_headers(), local_pool);
    }
    if *request.get_version() != HttpVersion::Http2 {
        request.set_version(HttpVersion::Http2);
    }
    let max_header_count: usize = config.get_max_header_count();
    let max_key_size: usize = config.get_max_header_key_size();
    let max_val_size: usize = config.get_max_header_value_size();
    let max_body_size: usize = config.get_max_body_size();
    let has_header_limits: bool = (max_header_count & max_key_size & max_val_size) != usize::MAX;
    let mut method: Option<Method> = None;
    let mut scheme: Option<&'static str> = None;
    let mut has_path: bool = false;
    let mut is_root_path: bool = false;
    let mut pos: usize = 0;
    let mut allow_size_update: bool = true;
    let mut total_list_size: usize = 0;
    if payload.len() >= 2
        && (payload[0] == HPACK_IDX_METHOD_GET || payload[0] == HPACK_IDX_METHOD_POST)
    {
        let is_get: bool = payload[0] == HPACK_IDX_METHOD_GET;
        method = Some(if is_get { Method::Get } else { Method::Post });
        total_list_size += HPACK_PSEUDO_METHOD.len()
            + if is_get {
                WIRE_METHOD_GET.len()
            } else {
                WIRE_METHOD_POST.len()
            }
            + HPACK_ENTRY_OVERHEAD;
        allow_size_update = false;
        pos = 1;
        if payload[1] == HPACK_IDX_SCHEME_HTTP {
            scheme = Some(HTTP_SCHEME);
            total_list_size += HPACK_PSEUDO_SCHEME.len() + HTTP_SCHEME.len() + HPACK_ENTRY_OVERHEAD;
            pos = 2;
        } else if payload[1] == HPACK_IDX_SCHEME_HTTPS {
            scheme = Some(HTTPS_SCHEME);
            total_list_size +=
                HPACK_PSEUDO_SCHEME.len() + HTTPS_SCHEME.len() + HPACK_ENTRY_OVERHEAD;
            pos = 2;
        }
        if payload.get(pos) == Some(&HPACK_IDX_PATH_ROOT) {
            has_path = true;
            is_root_path = true;
            if target.as_str() != DEFAULT_HTTP_PATH {
                target.clear();
                target.push_str(DEFAULT_HTTP_PATH);
            }
            total_list_size +=
                HPACK_PSEUDO_PATH.len() + DEFAULT_HTTP_PATH.len() + HPACK_ENTRY_OVERHEAD;
            pos += 1;
        }
    }
    let mut tables_cache: Option<&'static [[u16; 256]]> = None;
    let prev_len: usize = request.get_headers().len();
    let reuse_headers: bool = prev_len > 0;
    let cached_authority: &str = last_valid_authority.as_str();
    let mut acc: HpackFieldAcc<'_, '_> = HpackFieldAcc {
        request,
        target,
        local_pool,
        cached_authority,
        max_header_list_size,
        max_header_count,
        max_key_size,
        max_val_size,
        max_body_size,
        has_header_limits,
        total_list_size,
        method,
        scheme,
        scheme_owned: None,
        has_path,
        is_root_path,
        authority_buf: StackBuf::new(),
        has_authority: false,
        authority_matches_cached: false,
        authority_owned: None,
        host_buf: StackBuf::new(),
        has_host: false,
        host_matches_cached: false,
        host_owned: None,
        declared_content_length: None,
        expect_continue: false,
        seen_regular_header: false,
        header_count: 0,
        reuse_headers,
        touched_mask: 0,
        new_stack: StackBuf::new(),
        new_overflow: None,
        header_seen_mask: 0,
        first_req_error: None,
    };
    while pos < payload.len() {
        let first: u8 = payload[pos];
        if first == HPACK_IDX_PATH_ROOT {
            allow_size_update = false;
            pos += 1;
            acc.ingest_root_path();
            continue;
        }
        if (first & 0x80) != 0 && first < 0xFF {
            allow_size_update = false;
            pos += 1;
            let idx: usize = usize::from(first & 0x7F);
            let Some((name_slice, val_slice, tag)) = table.get_tagged(idx) else {
                drain_protocol_headers_to_pool(acc.request.get_mut_headers(), acc.local_pool);
                return Err(HpackDecodeError::Compression);
            };
            acc.ingest_tagged(name_slice, val_slice, idx <= HPACK_STATIC_LEN, tag);
            continue;
        }
        let step_res: Result<(), HpackDecodeError> = step_hpack_field(
            payload,
            &mut pos,
            table,
            &mut tables_cache,
            &mut allow_size_update,
            |name_slice: &str, val_slice: &str, is_static: bool, tag: u8| {
                acc.ingest_tagged(name_slice, val_slice, is_static, tag);
            },
        );
        if let Err(err) = step_res {
            drain_protocol_headers_to_pool(acc.request.get_mut_headers(), acc.local_pool);
            return Err(err);
        }
    }
    let HpackFieldAcc {
        request,
        target,
        local_pool,
        method,
        scheme,
        scheme_owned,
        has_path,
        is_root_path,
        authority_buf,
        has_authority,
        authority_matches_cached,
        authority_owned,
        host_buf,
        has_host,
        host_matches_cached,
        host_owned,
        declared_content_length,
        expect_continue,
        touched_mask,
        mut new_stack,
        new_overflow,
        first_req_error,
        ..
    } = acc;
    if let Some(err) = first_req_error {
        drain_protocol_headers_to_pool(request.get_mut_headers(), local_pool);
        return Err(HpackDecodeError::Request(err));
    }
    if reuse_headers {
        finalize_reused_protocol_headers(
            request.get_mut_headers(),
            touched_mask,
            prev_len,
            &mut new_stack,
            new_overflow,
            local_pool,
        );
    }
    let Some(method) = method else {
        return Err(HpackDecodeError::Request(RequestError::HttpRead(
            HttpStatus::BadRequest,
        )));
    };
    let scheme_str: Option<&str> = scheme.or(scheme_owned.as_deref());
    if method == Method::Connect || scheme.is_none() {
        validate_hpack_connect_or_custom_scheme(
            &method,
            scheme_str,
            has_path,
            has_authority,
            target,
        )?;
    } else if !has_path {
        return Err(HpackDecodeError::Request(RequestError::HttpRead(
            HttpStatus::BadRequest,
        )));
    }
    if method != Method::Connect
        && !is_root_path
        && !target.starts_with(DEFAULT_HTTP_PATH)
        && !(target == "*" && method == Method::Options)
    {
        return Err(HpackDecodeError::Request(RequestError::HttpRead(
            HttpStatus::BadRequest,
        )));
    }
    let split_target: Option<(&str, &str)> = if is_root_path || method == Method::Connect {
        None
    } else {
        let Some(parts) = split_validated_protocol_target(target.as_str()) else {
            return Err(HpackDecodeError::Request(RequestError::HttpRead(
                HttpStatus::BadRequest,
            )));
        };
        Some(parts)
    };
    let max_path_size: usize = config.get_max_path_size();
    if max_path_size != DEFAULT_LOW_SECURITY_MAX_PATH_SIZE && target.len() > max_path_size {
        return Err(HpackDecodeError::Request(RequestError::PathTooLong(
            HttpStatus::URITooLong,
        )));
    }
    let effective_host: &str = if has_authority && authority_matches_cached && !has_host {
        last_valid_authority.as_str()
    } else {
        resolve_hpack_authority_host_slow(
            (
                has_authority,
                authority_matches_cached,
                has_host,
                host_matches_cached,
            ),
            (authority_buf.as_slice(), authority_owned.as_deref()),
            (host_buf.as_slice(), host_owned.as_deref()),
            scheme_str,
            last_valid_authority,
        )?
    };
    let host_out: &mut String = request.get_mut_host();
    if host_out.as_str() != effective_host {
        host_out.clear();
        host_out.push_str(effective_host);
    }
    if let Some((clean_path, query_str)) = split_target {
        let req_path: &mut String = request.get_mut_path();
        if req_path.as_str() != clean_path {
            req_path.clear();
            req_path.push_str(clean_path);
        }
        if !query_str.is_empty() {
            fill_request_querys_from_pool(query_str, request.get_mut_querys(), local_pool);
        }
    } else {
        let req_path: &mut String = request.get_mut_path();
        if req_path.as_str() != DEFAULT_HTTP_PATH {
            req_path.clear();
            req_path.push_str(DEFAULT_HTTP_PATH);
        }
    }
    let is_head: bool = method.is_head();
    request.set_method(method);
    Ok(H2DecodedRequestMeta {
        declared_content_length,
        expect_continue: expect_continue && declared_content_length != Some(0),
        is_head,
    })
}

/// Encodes `:status` using RFC 7541 HPACK static indices when available, or literal without indexing.
///
/// # Arguments
///
/// - `usize` - Validated three-digit HTTP status code.
/// - `&mut Vec<u8>` - Destination HPACK header block buffer.
#[inline(always)]
pub(crate) fn encode_hpack_status(status_code: usize, out: &mut Vec<u8>) {
    let static_byte: Option<u8> = match status_code {
        200 => Some(0x88),
        204 => Some(0x89),
        206 => Some(0x8A),
        304 => Some(0x8B),
        400 => Some(0x8C),
        404 => Some(0x8D),
        500 => Some(0x8E),
        _ => None,
    };
    if let Some(byte) = static_byte {
        out.push(byte);
        return;
    }
    let digits: [u8; 5] = [
        0x08,
        0x03,
        (status_code / 100) as u8 + ZERO_STR_U8,
        ((status_code / 10) % 10) as u8 + ZERO_STR_U8,
        (status_code % 10) as u8 + ZERO_STR_U8,
    ];
    out.extend_from_slice(&digits);
}

/// Resolves common lowercase response header names to their 1-based RFC 7541 static table index.
///
/// # Arguments
///
/// - `&[u8]` - Lowercase header name bytes.
///
/// # Returns
///
/// - `Option<u64>` - 1-based HPACK static table index, or `None`.
#[inline(always)]
fn hpack_static_name_index(name: &[u8]) -> Option<u64> {
    match name.len() {
        3 if name == HPACK_NAME_AGE => Some(21),
        4 => {
            if name == HPACK_NAME_DATE {
                return Some(33);
            }
            if name == HPACK_NAME_ETAG {
                return Some(34);
            }
            if name == HPACK_NAME_LINK {
                return Some(45);
            }
            if name == HPACK_NAME_VARY {
                return Some(59);
            }
            None
        }
        5 if name == HPACK_NAME_ALLOW => Some(22),
        6 if name == HPACK_NAME_SERVER => Some(54),
        7 if name == HPACK_NAME_EXPIRES => Some(36),
        8 if name == HPACK_NAME_LOCATION => Some(46),
        10 if name == HPACK_NAME_SET_COOKIE => Some(55),
        11 if name == HPACK_NAME_RETRY_AFTER => Some(53),
        12 if name == HPACK_NAME_CONTENT_TYPE => Some(31),
        13 => {
            if name == HPACK_NAME_CACHE_CONTROL {
                return Some(24);
            }
            if name == HPACK_NAME_ACCEPT_RANGES {
                return Some(18);
            }
            if name == HPACK_NAME_CONTENT_RANGE {
                return Some(30);
            }
            if name == HPACK_NAME_LAST_MODIFIED {
                return Some(44);
            }
            None
        }
        14 if name == HPACK_NAME_CONTENT_LENGTH => Some(28),
        16 => {
            if name == HPACK_NAME_CONTENT_ENCODING {
                return Some(26);
            }
            if name == HPACK_NAME_CONTENT_LANGUAGE {
                return Some(27);
            }
            if name == HPACK_NAME_CONTENT_LOCATION {
                return Some(29);
            }
            if name == HPACK_NAME_WWW_AUTHENTICATE {
                return Some(61);
            }
            None
        }
        19 if name == HPACK_NAME_CONTENT_DISPOSITION => Some(25),
        25 if name == HPACK_NAME_HSTS => Some(56),
        27 if name == HPACK_NAME_ACAO => Some(20),
        _ => None,
    }
}

/// Appends one HPACK literal-without-indexing header field using static name indices when available.
///
/// # Arguments
///
/// - `&[u8]` - Lowercase header name bytes.
/// - `&[u8]` - Header value bytes.
/// - `&mut Vec<u8>` - Destination HPACK header block buffer.
#[inline(always)]
pub(crate) fn encode_hpack_header(name: &[u8], value: &[u8], out: &mut Vec<u8>) {
    if let Some(idx) = hpack_static_name_index(name) {
        encode_prefix_int(0x00, 4, idx, out);
    } else {
        out.push(0x00);
        encode_prefix_int(0x00, 7, name.len() as u64, out);
        out.extend_from_slice(name);
    }
    encode_prefix_int(0x00, 7, value.len() as u64, out);
    out.extend_from_slice(value);
}

/// Parses a canonical `200 OK` or gRPC wire head prefix into `(body_len, digits, body_start, is_grpc)`.
///
/// # Arguments
///
/// - `&[u8]` - Candidate serialized response bytes (head + optional body).
///
/// # Returns
///
/// - `Option<(usize, &[u8], usize, bool)>` - `(body_len, digits, body_start, is_grpc)` when matched.
#[inline(always)]
pub(crate) fn try_parse_fast_h2_200_wire(bytes: &[u8]) -> Option<(usize, &[u8], usize, bool)> {
    let (prefix_len, rest, is_grpc): (usize, &[u8], bool) =
        if let Some(after) = bytes.strip_prefix(FAST_PROTOCOL_H2_200_PREFIX) {
            (FAST_PROTOCOL_H2_200_PREFIX.len(), after, false)
        } else if let Some(after) = bytes.strip_prefix(FAST_PROTOCOL_H11_200_PREFIX) {
            (FAST_PROTOCOL_H11_200_PREFIX.len(), after, false)
        } else {
            let after: &[u8] = bytes.strip_prefix(FAST_PROTOCOL_H2_GRPC_PREFIX)?;
            (FAST_PROTOCOL_H2_GRPC_PREFIX.len(), after, true)
        };
    let max_digits: usize = rest.len().min(20);
    let mut digits_len: usize = 0;
    let mut length: usize = 0;
    while digits_len < max_digits {
        let byte: u8 = rest[digits_len];
        if !byte.is_ascii_digit() {
            break;
        }
        length = length
            .checked_mul(10)?
            .checked_add((byte - ZERO_STR_U8) as usize)?;
        digits_len += 1;
    }
    let suffix: &[u8] = if is_grpc {
        FAST_PROTOCOL_GRPC_SUFFIX
    } else {
        FAST_PROTOCOL_DEFAULT_SUFFIX
    };
    if digits_len == 0 || !rest[digits_len..].starts_with(suffix) {
        return None;
    }
    let digits: &[u8] = &rest[..digits_len];
    let body_start: usize = prefix_len + digits_len + suffix.len();
    Some((length, digits, body_start, is_grpc))
}

/// Resolves a canonical `200 OK` [`Response`] to its pre-encoded HPACK content-type and zero-body template.
///
/// # Arguments
///
/// - `&Response` - The framework response to inspect.
/// - `bool` - Whether the caller invoked a head-only send (`try_send_response_head`).
///
/// # Returns
///
/// - `Option<(&'static [u8], &'static [u8])>` - `(ct_hpack_field, zero_body_hpack_block)` when matched.
#[inline(always)]
pub(crate) fn match_fast_h2_200_ct(
    response: &Response,
    is_head_call: bool,
) -> Option<(&'static [u8], &'static [u8])> {
    if response.get_status_code() != HttpStatus::Ok.code() || is_head_call {
        return None;
    }
    let resp_headers: &ResponseHeaders = response.get_headers();
    if resp_headers.is_empty() {
        return Some((HPACK_FIELD_CT_HTML_UTF8, H2_STATIC_200_ZERO_HTML));
    }
    if resp_headers.len() != 1 {
        return None;
    }
    resp_headers
        .iter()
        .next()
        .and_then(|(name, vals): (&String, &VecDeque<String>)| {
            if name.len() == 12 && name.eq_ignore_ascii_case(CONTENT_TYPE) && vals.len() == 1 {
                match vals[0].trim().as_bytes() {
                    QPACK_CONTENT_TYPE_HTML => {
                        Some((HPACK_FIELD_CT_HTML_UTF8, H2_STATIC_200_ZERO_HTML))
                    }
                    QPACK_CONTENT_TYPE_PLAIN => {
                        Some((HPACK_FIELD_CT_PLAIN, H2_STATIC_200_ZERO_PLAIN))
                    }
                    QPACK_CONTENT_TYPE_PLAIN_UTF8 => {
                        Some((HPACK_FIELD_CT_PLAIN_UTF8, H2_STATIC_200_ZERO_PLAIN_UTF8))
                    }
                    QPACK_CONTENT_TYPE_JSON => Some((HPACK_FIELD_CT_JSON, H2_STATIC_200_ZERO_JSON)),
                    _ => None,
                }
            } else {
                None
            }
        })
}

/// Fast-path HPACK encoder writing a canonical `200 OK` or gRPC head into a caller stack buffer.
///
/// # Arguments
///
/// - `&[u8]` - Candidate serialized response bytes (head + optional body).
/// - `bool` - Whether the incoming request method was `HEAD`.
/// - `&mut [MaybeUninit<u8>; 80]` - Uninitialized stack destination buffer for the raw HPACK header block.
///
/// # Returns
///
/// - `Option<(H2EncodedResponseMeta, usize, usize)>` - `(meta, hpack_len, body_start)` when matched.
#[inline(always)]
pub(crate) fn try_encode_fast_h2_200_wire_stack(
    bytes: &[u8],
    is_head: bool,
    out: &mut [MaybeUninit<u8>; 80],
) -> Option<(H2EncodedResponseMeta, usize, usize)> {
    let (length, digits, body_start, is_grpc): (usize, &[u8], usize, bool) =
        try_parse_fast_h2_200_wire(bytes)?;
    let digits_len: usize = digits.len();
    let tail_fields: &[u8] = if is_grpc {
        HPACK_FIELDS_GRPC_OK
    } else {
        HPACK_FIELD_CT_HTML_UTF8
    };
    let tail_start: usize = 4 + digits_len;
    let total: usize = tail_start + tail_fields.len();
    let dst: *mut u8 = out.as_mut_ptr().cast::<u8>();
    // SAFETY: `total <= 4 + 20 + 47 = 71 <= 80`; all source slices are disjoint from `out`.
    unsafe {
        dst.write(HPACK_IDX_STATUS_200);
        dst.add(1).write(HPACK_LIT_CONTENT_LENGTH_NAME[0]);
        dst.add(2).write(HPACK_LIT_CONTENT_LENGTH_NAME[1]);
        dst.add(3).write(digits_len as u8);
        ptr::copy_nonoverlapping(digits.as_ptr(), dst.add(4), digits_len);
        ptr::copy_nonoverlapping(tail_fields.as_ptr(), dst.add(tail_start), tail_fields.len());
    }
    Some((
        H2EncodedResponseMeta {
            announced_len: if is_head { None } else { Some(length) },
            suppress_body: is_head,
        },
        total,
        body_start,
    ))
}

/// Encodes an HTTP/2 HPACK header block directly from a framework [`Response`].
///
/// Returns `None` when active compression, `Transfer-Encoding`, or `Connection`-nominated headers
/// require falling back to the standard serialized wire path.
///
/// # Arguments
///
/// - `&Response` - The framework response to encode.
/// - `bool` - Whether the caller invoked a head-only send (`try_send_response_head`).
/// - `bool` - Whether the incoming request method was `HEAD`.
/// - `&mut Vec<u8>` - Destination buffer receiving the raw HPACK header block bytes.
///
/// # Returns
///
/// - `Option<Result<H2EncodedResponseMeta, ResponseError>>` - Encoded framing metadata, or `None`.
#[inline(never)]
pub(crate) fn encode_hpack_response_direct(
    response: &Response,
    is_head_call: bool,
    req_is_head: bool,
    out: &mut Vec<u8>,
) -> Option<Result<H2EncodedResponseMeta, ResponseError>> {
    let status_code: usize = response.get_status_code();
    if let Err(error) = validate_status_code(status_code) {
        return Some(Err(error));
    }
    let effective_is_head: bool = is_head_call || req_is_head;
    let is_bodyless: bool = (100..=199).contains(&status_code)
        || status_code == HttpStatus::NoContent.code()
        || status_code == HttpStatus::ResetContent.code()
        || status_code == HttpStatus::NotModified.code();
    let suppress_body: bool = is_bodyless_status(status_code, effective_is_head);
    let body_len: usize = response.get_body().len();
    let resp_headers: &ResponseHeaders = response.get_headers();
    if resp_headers.is_empty() && status_code == HttpStatus::Ok.code() && !is_head_call {
        let mut digits_buf: [MaybeUninit<u8>; B_20] = [const { MaybeUninit::uninit() }; B_20];
        let digits: &[u8] = format_usize_digits(body_len, &mut digits_buf);
        let total: usize = 4 + digits.len() + HPACK_FIELD_CT_HTML_UTF8.len();
        let mut writer: VecSpareWriter<'_> = VecSpareWriter::with_reserved(out, total);
        // SAFETY: `writer` reserved exact `total` bytes matching all writes below.
        unsafe {
            writer.write_bytes_unchecked(&[
                HPACK_IDX_STATUS_200,
                HPACK_LIT_CONTENT_LENGTH_NAME[0],
                HPACK_LIT_CONTENT_LENGTH_NAME[1],
                digits.len() as u8,
            ]);
            writer.write_bytes_unchecked(digits);
            writer.write_bytes_unchecked(HPACK_FIELD_CT_HTML_UTF8);
        }
        let _: usize = writer.finish();
        return Some(Ok(H2EncodedResponseMeta {
            announced_len: if suppress_body { None } else { Some(body_len) },
            suppress_body,
        }));
    }
    for (name, values) in resp_headers {
        if values.is_empty() {
            continue;
        }
        match name.len() {
            10 if name.eq_ignore_ascii_case(CONNECTION) => {
                for raw in values {
                    for token in raw.split(COMMA_U8 as char) {
                        let token: &str = token.trim();
                        if !token.is_empty()
                            && !token.eq_ignore_ascii_case(KEEP_ALIVE)
                            && !token.eq_ignore_ascii_case(CLOSE)
                        {
                            return None;
                        }
                    }
                }
            }
            16 if name.eq_ignore_ascii_case(CONTENT_ENCODING) => {
                if values.back().is_some_and(|val: &String| {
                    !val.parse::<Compress>().unwrap_or_default().is_unknown()
                }) {
                    return None;
                }
            }
            17 if name.eq_ignore_ascii_case(TRANSFER_ENCODING) => {
                return None;
            }
            _ => {}
        }
    }
    encode_hpack_status(status_code, out);
    let mut has_content_type: bool = false;
    let mut is_event_stream: bool = false;
    let mut lower_buf: [MaybeUninit<u8>; 64] = [MaybeUninit::uninit(); 64];
    for (name, values) in resp_headers {
        if values.is_empty() {
            continue;
        }
        let name_bytes: &[u8] = name.as_bytes();
        if name.starts_with(PSEUDO_HEADER_PREFIX)
            || is_hop_by_hop_h3_header(name)
            || !is_valid_response_header_name(name_bytes)
        {
            continue;
        }
        if name.len() == 14 && name.eq_ignore_ascii_case(CONTENT_LENGTH) {
            continue;
        }
        if name.len() == 12 && name.eq_ignore_ascii_case(CONTENT_TYPE) {
            has_content_type = true;
            is_event_stream = values.back().is_some_and(|last_val: &String| {
                last_val
                    .split(SEMICOLON_U8 as char)
                    .next()
                    .unwrap_or(EMPTY_STR)
                    .trim()
                    .eq_ignore_ascii_case(TEXT_EVENT_STREAM)
            });
        }
        let has_upper: bool = name_bytes.iter().any(|b: &u8| b.is_ascii_uppercase());
        if !has_upper {
            for raw_val in values {
                let val_bytes: &[u8] = raw_val.trim().as_bytes();
                if is_valid_response_header_value(val_bytes) {
                    encode_hpack_header(name_bytes, val_bytes, out);
                }
            }
        } else if name_bytes.len() <= lower_buf.len() {
            for (idx, &b) in name_bytes.iter().enumerate() {
                lower_buf[idx].write(b.to_ascii_lowercase());
            }
            // SAFETY: Every element in `0..name_bytes.len()` was initialized in the loop above.
            let lower_name: &[u8] =
                unsafe { RawCast::uninit_slice_assume_init(&lower_buf, name_bytes.len()) };
            for raw_val in values {
                let val_bytes: &[u8] = raw_val.trim().as_bytes();
                if is_valid_response_header_value(val_bytes) {
                    encode_hpack_header(lower_name, val_bytes, out);
                }
            }
        } else {
            let lowered: String = name.to_ascii_lowercase();
            for raw_val in values {
                let val_bytes: &[u8] = raw_val.trim().as_bytes();
                if is_valid_response_header_value(val_bytes) {
                    encode_hpack_header(lowered.as_bytes(), val_bytes, out);
                }
            }
        }
    }
    if !is_bodyless && !has_content_type {
        out.extend_from_slice(HPACK_FIELD_CT_HTML_UTF8);
    }
    let emit_cl: Option<usize> = if is_bodyless {
        if status_code == HttpStatus::ResetContent.code() {
            Some(0)
        } else {
            None
        }
    } else if is_event_stream {
        None
    } else if !is_head_call || body_len != 0 {
        Some(body_len)
    } else {
        None
    };
    if let Some(len) = emit_cl {
        let mut digits_buf: [MaybeUninit<u8>; B_20] = [const { MaybeUninit::uninit() }; B_20];
        let digits: &[u8] = format_usize_digits(len, &mut digits_buf);
        out.extend_from_slice(&HPACK_LIT_CONTENT_LENGTH_NAME);
        out.push(digits.len() as u8);
        out.extend_from_slice(digits);
    }
    Some(Ok(H2EncodedResponseMeta {
        announced_len: if suppress_body { None } else { emit_cl },
        suppress_body,
    }))
}

/// Parses an HTTP/1.1/2 response head and writes an HPACK header block directly into `out`.
///
/// # Arguments
///
/// - `&[u8]` - Serialized HTTP response head up to and including `\r\n\r\n`.
/// - `bool` - Whether the incoming request method was `HEAD`.
/// - `&mut Vec<u8>` - Destination buffer receiving the raw HPACK header block bytes.
///
/// # Returns
///
/// - `Result<H2EncodedResponseMeta, ResponseError>` - Framing metadata or validation error.
pub(crate) fn encode_hpack_response_head(
    head: &[u8],
    is_head: bool,
    out: &mut Vec<u8>,
) -> Result<H2EncodedResponseMeta, ResponseError> {
    let text: &str =
        from_utf8(head).map_err(|error: Utf8Error| ResponseError::Send(error.to_string()))?;
    let mut lines: Split<'_, &'static str> = text.split(CRLF);
    let status_line: &str = lines.next().unwrap_or(EMPTY_STR);
    let mut parts: SplitWhitespace<'_> = status_line.split_whitespace();
    let version: &str = parts
        .next()
        .ok_or_else(|| ResponseError::Send(MISSING_RESPONSE_VERSION.to_owned()))?;
    if !version.starts_with(HTTP_VERSION_PREFIX) {
        return Err(ResponseError::Send(MISSING_RESPONSE_VERSION.to_owned()));
    }
    let status_token: &str = parts
        .next()
        .ok_or_else(|| ResponseError::Send(MISSING_RESPONSE_STATUS.to_owned()))?;
    let status_code: usize = status_token
        .parse::<usize>()
        .map_err(|error: ParseIntError| ResponseError::Send(error.to_string()))?;
    validate_status_code(status_code)?;
    let hide_length: bool = hides_entity_length(status_code);
    let suppress_body: bool = is_bodyless_status(status_code, is_head);
    let mut parsed_lines: StackBuf<(&str, &str), 32> = StackBuf::new();
    let mut overflow_lines: Vec<(&str, &str)> = Vec::new();
    let mut nominated: StackBuf<&str, 8> = StackBuf::new();
    let mut overflow_nominated: Vec<&str> = Vec::new();
    let mut announced_len: Option<usize> = None;
    for line in lines {
        if line.is_empty() {
            break;
        }
        let Some((name, value)) = line.split_once(COLON) else {
            return Err(ResponseError::Send(MALFORMED_RESPONSE_HEADER.to_owned()));
        };
        let trimmed_name: &str = name.trim();
        let trimmed_value: &str = value.trim();
        if !is_valid_response_header_name(trimmed_name.as_bytes())
            || !is_valid_response_header_value(trimmed_value.as_bytes())
        {
            return Err(ResponseError::Send(MALFORMED_RESPONSE_HEADER.to_owned()));
        }
        if trimmed_name.eq_ignore_ascii_case(TRANSFER_ENCODING) {
            return Err(ResponseError::Send(
                UNSUPPORTED_TRANSFER_ENCODING.to_owned(),
            ));
        }
        if trimmed_name.eq_ignore_ascii_case(CONNECTION) {
            for token in trimmed_value.split(COMMA_STR) {
                let token: &str = token.trim();
                if !token.is_empty()
                    && !token.eq_ignore_ascii_case(KEEP_ALIVE)
                    && !token.eq_ignore_ascii_case(CLOSE)
                    && let Err(extra) = nominated.try_push(token)
                {
                    overflow_nominated.push(extra);
                }
            }
            continue;
        }
        if trimmed_name.eq_ignore_ascii_case(CONTENT_LENGTH) {
            let value_len: usize = parse_ascii_length(trimmed_value)
                .map_err(|error: RequestError| ResponseError::Send(error.to_string()))?;
            match announced_len {
                None => announced_len = Some(value_len),
                Some(existing) if existing == value_len => {}
                Some(_) => {
                    return Err(ResponseError::Send(OVERFLOWING_RESPONSE_BODY.to_owned()));
                }
            }
            if hide_length {
                continue;
            }
        }
        if let Err(pair) = parsed_lines.try_push((trimmed_name, trimmed_value)) {
            overflow_lines.push(pair);
        }
    }
    encode_hpack_status(status_code, out);
    let mut lower_buf: [MaybeUninit<u8>; 64] = [MaybeUninit::uninit(); 64];
    let nom_slice: &[&str] = nominated.as_slice();
    for &(name, value) in parsed_lines.as_slice().iter().chain(overflow_lines.iter()) {
        if is_hop_by_hop_h3_header(name)
            || nom_slice
                .iter()
                .chain(overflow_nominated.iter())
                .any(|token: &&str| token.eq_ignore_ascii_case(name))
        {
            continue;
        }
        let name_bytes: &[u8] = name.as_bytes();
        let has_upper: bool = name_bytes.iter().any(|b: &u8| b.is_ascii_uppercase());
        if !has_upper {
            encode_hpack_header(name_bytes, value.as_bytes(), out);
        } else if name_bytes.len() <= lower_buf.len() {
            for (idx, &b) in name_bytes.iter().enumerate() {
                lower_buf[idx].write(b.to_ascii_lowercase());
            }
            // SAFETY: Every element in `0..name_bytes.len()` was initialized in the loop above.
            let lower_name: &[u8] =
                unsafe { RawCast::uninit_slice_assume_init(&lower_buf, name_bytes.len()) };
            encode_hpack_header(lower_name, value.as_bytes(), out);
        } else {
            let lowered: String = name.to_ascii_lowercase();
            encode_hpack_header(lowered.as_bytes(), value.as_bytes(), out);
        }
    }
    Ok(H2EncodedResponseMeta {
        announced_len: if suppress_body { None } else { announced_len },
        suppress_body,
    })
}
