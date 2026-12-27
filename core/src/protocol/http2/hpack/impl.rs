use super::*;

/// Inherent implementation of [`HpackDynamicTable`].
impl HpackDynamicTable {
    /// Creates an empty HPACK dynamic table bounded by `max_size`.
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum dynamic table capacity in bytes.
    ///
    /// # Returns
    ///
    /// - `Self` - The initialized dynamic table.
    pub(crate) fn new(max_size: usize) -> Self {
        Self {
            entries: VecDeque::new(),
            free_pool: Vec::new(),
            size: 0,
            max_size,
            protocol_max_size: max_size,
            name_scratch: Vec::new(),
            val_scratch: Vec::new(),
        }
    }

    /// Returns the number of entries currently stored in the dynamic table.
    ///
    /// # Returns
    ///
    /// - `usize` - Active dynamic entry count.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        let Self { entries, .. } = self;
        entries.len()
    }

    /// Returns the current RFC 7541 §4.1 accounting size in bytes.
    ///
    /// # Returns
    ///
    /// - `usize` - Dynamic table byte size.
    #[cfg(test)]
    pub(crate) fn byte_size(&self) -> usize {
        let Self { size, .. } = self;
        *size
    }

    /// Resolves a 1-based HPACK index into the static or dynamic table with its pre-classified tag.
    ///
    /// # Arguments
    ///
    /// - `usize` - 1-based HPACK field index (`1..=61` static, `62..` dynamic).
    ///
    /// # Returns
    ///
    /// - `Option<(&str, &str, u8)>` - The `(name, value, tag)` tuple, or `None` when out of bounds.
    #[inline(always)]
    pub(crate) fn get_tagged(&self, index: usize) -> Option<(&str, &str, u8)> {
        if index == 0 {
            return None;
        }
        if index <= HPACK_STATIC_LEN {
            let (name, value): (&str, &str) = HPACK_STATIC_TABLE[index - 1];
            return Some((name, value, HPACK_STATIC_TAGS[index - 1]));
        }
        let Self { entries, .. } = self;
        let dyn_idx: usize = index - HPACK_STATIC_LEN - 1;
        entries
            .get(dyn_idx)
            .map(|entry: &(String, String, u8)| (entry.0.as_str(), entry.1.as_str(), entry.2))
    }

    /// Resolves a 1-based HPACK index into the static or dynamic table.
    ///
    /// # Arguments
    ///
    /// - `usize` - 1-based HPACK field index (`1..=61` static, `62..` dynamic).
    ///
    /// # Returns
    ///
    /// - `Option<(&str, &str)>` - The `(name, value)` pair, or `None` when out of bounds.
    #[cfg(test)]
    #[inline(always)]
    pub(crate) fn get(&self, index: usize) -> Option<(&str, &str)> {
        self.get_tagged(index)
            .map(|(name, value, _): (&str, &str, u8)| (name, value))
    }

    /// Recycles an evicted `(String, String)` pair into the connection-local free pool.
    ///
    /// # Arguments
    ///
    /// - `&mut Vec<(String, String)>` - Connection-local free pool.
    /// - `(String, String)` - Evicted entry to retain when within capacity bounds.
    #[inline(always)]
    fn recycle_entry(free_pool: &mut Vec<(String, String)>, entry: (String, String)) {
        if free_pool.len() < HPACK_FREE_POOL_CAP
            && entry.0.capacity() <= MAX_POOLED_STRING_CAPACITY
            && entry.1.capacity() <= MAX_POOLED_STRING_CAPACITY
        {
            free_pool.push(entry);
        }
    }

    /// Evicts oldest dynamic entries until `size <= target_size`.
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum desired byte size after eviction.
    #[inline(never)]
    fn evict_to(&mut self, target_size: usize) {
        let Self {
            entries,
            free_pool,
            size,
            ..
        } = self;
        let mut keep: usize = entries.len();
        while *size > target_size {
            keep -= 1;
            let entry: &(String, String, u8) = &entries[keep];
            let entry_bytes: usize = entry.0.len() + entry.1.len() + HPACK_ENTRY_OVERHEAD;
            *size = size.saturating_sub(entry_bytes);
        }
        for (name, value, _) in entries.drain(keep..) {
            Self::recycle_entry(free_pool, (name, value));
        }
    }

    /// Applies an RFC 7541 §6.3 dynamic table size update instruction.
    ///
    /// # Arguments
    ///
    /// - `usize` - Requested new maximum dynamic table size.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when within `protocol_max_size`, or `false` on compression error.
    #[cold]
    #[inline(never)]
    pub(crate) fn update_max_size(&mut self, new_max: usize) -> bool {
        let protocol_limit: usize = {
            let Self {
                protocol_max_size, ..
            } = self;
            *protocol_max_size
        };
        if new_max > protocol_limit {
            return false;
        }
        {
            let Self { max_size, .. } = self;
            *max_size = new_max;
        }
        self.evict_to(new_max);
        true
    }

    /// Inserts a validated `(name, value)` pair at the front of the dynamic table (RFC 7541 §4.4).
    ///
    /// # Arguments
    ///
    /// - `&str` - Lowercase header name.
    /// - `&str` - Validated header value.
    #[cfg(test)]
    #[inline(always)]
    pub(crate) fn insert(&mut self, name: &str, value: &str) {
        self.insert_tagged(name, value, classify_hpack_header_name(name));
    }

    /// Inserts a validated `(name, value)` pair with a pre-computed classification tag.
    ///
    /// # Arguments
    ///
    /// - `&str` - Lowercase header name.
    /// - `&str` - Validated header value.
    /// - `u8` - Pre-classified header tag (`HPACK_TAG_*`).
    #[inline(never)]
    pub(super) fn insert_tagged(&mut self, name: &str, value: &str, tag: u8) {
        let entry_size: usize = name
            .len()
            .saturating_add(value.len())
            .saturating_add(HPACK_ENTRY_OVERHEAD);
        let limit: usize = {
            let Self { max_size, .. } = self;
            *max_size
        };
        if entry_size > limit {
            self.evict_to(0);
            return;
        }
        let target: usize = limit - entry_size;
        self.evict_to(target);
        let Self {
            entries,
            free_pool,
            size,
            ..
        } = self;
        let (mut key_buf, mut val_buf): (String, String) = free_pool
            .pop()
            .unwrap_or_else(|| (String::new(), String::new()));
        key_buf.clear();
        key_buf.push_str(name);
        val_buf.clear();
        val_buf.push_str(value);
        entries.push_front((key_buf, val_buf, tag));
        *size += entry_size;
    }
}

/// Inherent implementation of [`HpackFieldAcc`].
impl HpackFieldAcc<'_, '_> {
    /// Fast path ingesting static-indexed `:path: /` (`0x84`) without table lookup or string matching.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(super) fn ingest_root_path(&mut self) {
        let Self {
            target,
            max_header_list_size,
            total_list_size,
            has_path,
            is_root_path,
            seen_regular_header,
            first_req_error,
            ..
        } = self;
        *total_list_size = total_list_size.saturating_add(
            HPACK_PSEUDO_PATH.len() + DEFAULT_HTTP_PATH.len() + HPACK_ENTRY_OVERHEAD,
        );
        if *total_list_size > *max_header_list_size {
            if first_req_error.is_none() {
                *first_req_error = Some(RequestError::TooManyHeaders(
                    HttpStatus::RequestHeaderFieldsTooLarge,
                ));
            }
            return;
        }
        if first_req_error.is_some() {
            return;
        }
        if *seen_regular_header || *has_path {
            *first_req_error = Some(RequestError::HttpRead(HttpStatus::BadRequest));
            return;
        }
        *has_path = true;
        *is_root_path = true;
        if target.as_str() != DEFAULT_HTTP_PATH {
            target.clear();
            target.push_str(DEFAULT_HTTP_PATH);
        }
    }

    /// Outlined handler for non-path/non-authority HPACK pseudo-headers (`:method`, `:scheme`, or invalid).
    ///
    /// # Arguments
    ///
    /// - `&str` - Decoded pseudo-header name starting with `:`.
    /// - `&str` - Decoded pseudo-header value.
    /// - `bool` - Whether the entry came from the RFC 7541 static table.
    #[inline(never)]
    fn ingest_other_pseudo(&mut self, name_slice: &str, val_slice: &str, is_static: bool) {
        let Self {
            method,
            scheme,
            scheme_owned,
            seen_regular_header,
            first_req_error,
            ..
        } = self;
        if *seen_regular_header {
            *first_req_error = Some(RequestError::HttpRead(HttpStatus::BadRequest));
            return;
        }
        match name_slice {
            HPACK_PSEUDO_METHOD => {
                if method.is_some() || val_slice.is_empty() {
                    *first_req_error = Some(RequestError::HttpRead(HttpStatus::BadRequest));
                    return;
                }
                if !is_static
                    && !val_slice
                        .bytes()
                        .all(|byte: u8| H3_TOKEN_TABLE[byte as usize])
                {
                    *first_req_error = Some(RequestError::HttpRead(HttpStatus::BadRequest));
                    return;
                }
                *method = Some(match val_slice.as_bytes() {
                    WIRE_METHOD_GET => Method::Get,
                    WIRE_METHOD_POST => Method::Post,
                    WIRE_METHOD_PUT => Method::Put,
                    WIRE_METHOD_DELETE => Method::Delete,
                    WIRE_METHOD_HEAD => Method::Head,
                    WIRE_METHOD_OPTIONS => Method::Options,
                    WIRE_METHOD_PATCH => Method::Patch,
                    WIRE_METHOD_CONNECT => Method::Connect,
                    WIRE_METHOD_TRACE => Method::Trace,
                    _ => Method::Unknown(val_slice.to_owned()),
                });
            }
            HPACK_PSEUDO_SCHEME => {
                if scheme.is_some() || scheme_owned.is_some() || val_slice.is_empty() {
                    *first_req_error = Some(RequestError::HttpRead(HttpStatus::BadRequest));
                    return;
                }
                if val_slice == HTTP_SCHEME {
                    *scheme = Some(HTTP_SCHEME);
                } else if val_slice == HTTPS_SCHEME {
                    *scheme = Some(HTTPS_SCHEME);
                } else {
                    *scheme_owned = Some(val_slice.to_owned());
                }
            }
            _ => {
                *first_req_error = Some(RequestError::HttpRead(HttpStatus::BadRequest));
            }
        }
    }

    /// Outlined validation for special HPACK regular headers (`te`, `host`, `expect`, `content-length`, and forbidden connection headers).
    ///
    /// # Arguments
    ///
    /// - `&str` - Lowercase special header name.
    /// - `&str` - Decoded header value.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when validation succeeded and the header should be stored.
    #[inline(never)]
    fn validate_special_regular(&mut self, name_slice: &str, val_slice: &str) -> bool {
        let Self {
            cached_authority,
            max_body_size,
            has_authority,
            authority_matches_cached,
            host_buf,
            has_host,
            host_matches_cached,
            host_owned,
            declared_content_length,
            expect_continue,
            first_req_error,
            ..
        } = self;
        match name_slice.len() {
            2 => {
                if !val_slice.eq_ignore_ascii_case(HTTP_TE_TRAILERS) {
                    *first_req_error = Some(RequestError::HttpRead(HttpStatus::BadRequest));
                    return false;
                }
            }
            4 => {
                if *has_host {
                    *first_req_error = Some(RequestError::InvalidUrlHost(HttpStatus::BadRequest));
                    return false;
                }
                *has_host = true;
                if !cached_authority.is_empty()
                    && (!*has_authority || *authority_matches_cached)
                    && val_slice == *cached_authority
                {
                    *host_matches_cached = true;
                } else {
                    let bytes: &[u8] = val_slice.as_bytes();
                    if !host_buf.try_extend_from_slice(bytes) {
                        *host_owned = Some(val_slice.to_owned());
                    }
                }
            }
            6 => {
                if contains_continue_member(val_slice.as_bytes()) {
                    *expect_continue = true;
                }
            }
            14 => {
                if declared_content_length.is_some() {
                    *first_req_error =
                        Some(RequestError::InvalidContentLength(HttpStatus::BadRequest));
                    return false;
                }
                match parse_ascii_length(val_slice) {
                    Ok(parsed_len) => {
                        if *max_body_size != DEFAULT_LOW_SECURITY_MAX_BODY_SIZE
                            && parsed_len > *max_body_size
                        {
                            *first_req_error = Some(RequestError::ContentLengthTooLarge(
                                HttpStatus::PayloadTooLarge,
                            ));
                            return false;
                        }
                        *declared_content_length = Some(parsed_len);
                    }
                    Err(err) => {
                        *first_req_error = Some(err);
                        return false;
                    }
                }
            }
            _ => {
                *first_req_error = Some(RequestError::HttpRead(HttpStatus::BadRequest));
                return false;
            }
        }
        true
    }

    /// Ingests one decoded HPACK header field into the request accumulator using its pre-classified tag.
    ///
    /// # Arguments
    ///
    /// - `&str` - Decoded header name.
    /// - `&str` - Decoded header value.
    /// - `bool` - Whether the field came from the RFC 7541 static table.
    /// - `u8` - Pre-classified header tag (`HPACK_TAG_*`).
    #[inline(always)]
    pub(super) fn ingest_tagged(
        &mut self,
        name_slice: &str,
        val_slice: &str,
        is_static: bool,
        tag: u8,
    ) {
        let Self {
            total_list_size,
            max_header_list_size,
            first_req_error,
            ..
        } = self;
        *total_list_size = total_list_size
            .saturating_add(name_slice.len())
            .saturating_add(val_slice.len())
            .saturating_add(HPACK_ENTRY_OVERHEAD);
        if *total_list_size > *max_header_list_size {
            if first_req_error.is_none() {
                *first_req_error = Some(RequestError::TooManyHeaders(
                    HttpStatus::RequestHeaderFieldsTooLarge,
                ));
            }
            return;
        }
        if first_req_error.is_some() {
            return;
        }
        if tag != HPACK_TAG_PLAIN_REGULAR {
            if tag == HPACK_TAG_SPECIAL && name_slice.is_empty() {
                let Self {
                    first_req_error, ..
                } = self;
                *first_req_error = Some(RequestError::HttpRead(HttpStatus::BadRequest));
                return;
            }
            if tag == HPACK_TAG_PATH {
                let Self {
                    seen_regular_header,
                    has_path,
                    is_root_path,
                    target,
                    first_req_error,
                    ..
                } = self;
                if *seen_regular_header || *has_path || val_slice.is_empty() {
                    *first_req_error = Some(RequestError::HttpRead(HttpStatus::BadRequest));
                    return;
                }
                *has_path = true;
                *is_root_path = val_slice == DEFAULT_HTTP_PATH;
                if target.as_str() != val_slice {
                    target.clear();
                    target.push_str(val_slice);
                }
                return;
            }
            if tag == HPACK_TAG_AUTHORITY {
                let Self {
                    seen_regular_header,
                    has_authority,
                    cached_authority,
                    authority_matches_cached,
                    authority_buf,
                    authority_owned,
                    first_req_error,
                    ..
                } = self;
                if *seen_regular_header || *has_authority {
                    *first_req_error = Some(RequestError::HttpRead(HttpStatus::BadRequest));
                    return;
                }
                *has_authority = true;
                if !cached_authority.is_empty() && val_slice == *cached_authority {
                    *authority_matches_cached = true;
                } else {
                    let bytes: &[u8] = val_slice.as_bytes();
                    if !authority_buf.try_extend_from_slice(bytes) {
                        *authority_owned = Some(val_slice.to_owned());
                    }
                }
                return;
            }
            if name_slice.starts_with(':') {
                self.ingest_other_pseudo(name_slice, val_slice, is_static);
                return;
            }
        }
        {
            let Self {
                seen_regular_header,
                header_count,
                has_header_limits,
                max_header_count,
                max_key_size,
                max_val_size,
                first_req_error,
                ..
            } = self;
            *seen_regular_header = true;
            *header_count += 1;
            if *has_header_limits {
                if *header_count > *max_header_count {
                    *first_req_error = Some(RequestError::TooManyHeaders(
                        HttpStatus::RequestHeaderFieldsTooLarge,
                    ));
                    return;
                }
                if name_slice.len() > *max_key_size {
                    *first_req_error = Some(RequestError::HeaderKeyTooLong(HttpStatus::BadRequest));
                    return;
                }
                if val_slice.len() > *max_val_size {
                    *first_req_error =
                        Some(RequestError::HeaderValueTooLong(HttpStatus::BadRequest));
                    return;
                }
            }
        }
        if tag == HPACK_TAG_SPECIAL && !self.validate_special_regular(name_slice, val_slice) {
            return;
        }
        let Self {
            request,
            local_pool,
            reuse_headers,
            touched_mask,
            new_stack,
            new_overflow,
            header_seen_mask,
            ..
        } = self;
        if *reuse_headers {
            if !try_update_reused_protocol_header(
                request.get_mut_headers(),
                touched_mask,
                name_slice,
                val_slice,
            ) {
                stage_new_protocol_header(
                    new_stack,
                    new_overflow,
                    local_pool,
                    name_slice,
                    val_slice,
                );
            }
        } else {
            insert_pooled_map_entry(
                request.get_mut_headers(),
                local_pool,
                header_seen_mask,
                name_slice,
                val_slice,
            );
        }
    }
}
