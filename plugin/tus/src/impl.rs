use super::*;

/// Implements [`Display`] for [`TusError`].
impl Display for TusError {
    /// Formats a TUS configuration or initialization error message.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPrefix(prefix) => write!(formatter, "{ERR_INVALID_PREFIX}{prefix}"),
            Self::InvalidMaxUploadSize => formatter.write_str(ERR_INVALID_MAX_UPLOAD_SIZE),
            Self::InvalidMaxChunkSize => formatter.write_str(ERR_INVALID_MAX_CHUNK_SIZE),
            Self::InvalidMaxActiveUploads => formatter.write_str(ERR_INVALID_MAX_ACTIVE),
            Self::InvalidHeaderValue(val) => write!(formatter, "{ERR_INVALID_HEADER_VALUE}{val}"),
            Self::AlreadyInitialized => formatter.write_str(ERR_ALREADY_INITIALIZED),
        }
    }
}

/// Implements [`Error`] for [`TusError`].
impl Error for TusError {}

/// Implements [`Default`] for [`TusSessionShard`].
impl Default for TusSessionShard {
    /// Creates an empty session shard backed by `HashMapXxHash3_64`.
    ///
    /// # Returns
    ///
    /// - `Self` - Initialized shard.
    fn default() -> Self {
        Self {
            sessions: RwLock::new(HashMapXxHash3_64::default()),
            min_expiry_secs: AtomicU64::new(u64::MAX),
        }
    }
}

/// Implements [`Default`] for [`TusConfig`].
impl Default for TusConfig {
    /// Creates a production-ready default TUS 1.0.0 configuration.
    ///
    /// # Returns
    ///
    /// - `Self` - Default configuration mounted at `"/files"` with `100 MiB` upload cap.
    fn default() -> Self {
        Self {
            mode: TusMode::Enforce,
            initially_enabled: true,
            endpoint_prefix: DEFAULT_TUS_ENDPOINT_PREFIX.to_owned(),
            max_upload_size: DEFAULT_MAX_UPLOAD_SIZE,
            max_chunk_size: DEFAULT_MAX_CHUNK_SIZE,
            upload_ttl_secs: DEFAULT_UPLOAD_TTL_SECS,
            max_active_uploads: DEFAULT_MAX_ACTIVE_UPLOADS,
            max_metadata_bytes: DEFAULT_MAX_METADATA_BYTES,
            enable_creation_with_upload: true,
            enable_termination: true,
            enable_checksum: true,
            error_content_type: DEFAULT_ERROR_CONTENT_TYPE.to_owned(),
        }
    }
}

/// Inherent implementation of [`TusEngineInner`].
impl TusEngineInner {
    /// Returns the active thread's cache-line-aligned telemetry stripe.
    ///
    /// # Returns
    ///
    /// - `&TusTelemetryStripe` - Reference to the worker's telemetry stripe.
    #[inline(always)]
    fn stripe(&self) -> &TusTelemetryStripe {
        let Self { telemetry, .. } = self;
        &telemetry[current_telemetry_stripe()]
    }

    /// Notifies the optional observer of a TUS lifecycle event.
    ///
    /// # Arguments
    ///
    /// - `TusDecision` - Decision produced for the request.
    /// - `&str` - Upload identifier (empty when not applicable).
    /// - `&Request` - Incoming HTTP request.
    /// - `usize` - Current byte offset.
    /// - `Option<usize>` - Declared total upload length.
    /// - `usize` - Payload bytes appended in this operation.
    fn notify_observer(
        &self,
        decision: TusDecision,
        upload_id: &str,
        request: &Request,
        offset: usize,
        total_length: Option<usize>,
        chunk_bytes: usize,
    ) {
        let Self { observer, .. } = self;
        if let Some(obs) = observer {
            let event: TusEvent = TusEvent {
                decision,
                upload_id: upload_id.to_owned(),
                path: request.get_path().clone(),
                method: request.get_method().clone(),
                offset,
                total_length,
                chunk_bytes,
            };
            obs.on_tus_event(&event);
        }
    }

    /// Sweeps expired sessions from a single shard and decrements the global active upload counter.
    ///
    /// # Arguments
    ///
    /// - `&TusSessionShard` - Shard tracking the earliest session expiration timestamp.
    /// - `&mut HashMapXxHash3_64<String, TusUploadSession>` - Locked shard map.
    /// - `u64` - Current UNIX timestamp in seconds.
    ///
    /// # Returns
    ///
    /// - `usize` - Number of expired sessions removed.
    fn sweep_shard_expired(
        &self,
        shard: &TusSessionShard,
        map: &mut HashMapXxHash3_64<String, TusUploadSession>,
        now_secs: u64,
    ) -> usize {
        let before: usize = map.len();
        let mut next_min: u64 = u64::MAX;
        map.retain(|_: &String, session: &mut TusUploadSession| {
            let keep: bool = session
                .expires_at_secs
                .is_none_or(|exp: u64| exp > now_secs);
            if keep
                && let Some(exp) = session.expires_at_secs
                && exp < next_min
            {
                next_min = exp;
            }
            keep
        });
        shard.min_expiry_secs.store(next_min, Ordering::Relaxed);
        let removed: usize = before - map.len();
        if removed > 0 {
            let Self { active_uploads, .. } = self;
            active_uploads.fetch_sub(removed, Ordering::Relaxed);
            self.stripe()
                .expired
                .fetch_add(removed as u64, Ordering::Relaxed);
        }
        removed
    }

    /// Builds a pending rejection response and updates the matching telemetry counter.
    ///
    /// # Arguments
    ///
    /// - `TusRejectReason` - Rejection classification.
    /// - `Option<usize>` - Optional current `Upload-Offset` included on `409 Conflict`.
    ///
    /// # Returns
    ///
    /// - `TusPendingResponse` - Prepared response for emission.
    fn make_rejection(
        &self,
        reason: TusRejectReason,
        conflict_offset: Option<usize>,
    ) -> TusPendingResponse {
        let stripe: &TusTelemetryStripe = self.stripe();
        let Self {
            error_content_type,
            prebuilt_412_wire,
            prebuilt_415_wire,
            prebuilt_460_wire,
            prebuilt_413_wire,
            prebuilt_404_wire,
            prebuilt_400_wire,
            prebuilt_405_wire,
            prebuilt_503_wire,
            ..
        } = self;
        let mut headers: [(&'static str, Cow<'static, str>); TUS_PENDING_MAX_HEADERS] =
            empty_pending_headers();
        match reason {
            TusRejectReason::UnsupportedVersion => {
                stripe.rejected_version.fetch_add(1, Ordering::Relaxed);
                headers[0] = (HEADER_TUS_VERSION, Cow::Borrowed(TUS_PROTOCOL_VERSION));
                headers[1] = (CONTENT_TYPE, Cow::Owned(error_content_type.clone()));
                TusPendingResponse {
                    status_code: HttpStatus::PreconditionFailed.code(),
                    reason_phrase: None,
                    headers,
                    headers_len: 2,
                    body: BODY_ERR_VERSION.as_bytes(),
                    frozen_wire: Some(Arc::clone(prebuilt_412_wire)),
                }
            }
            TusRejectReason::UnsupportedMediaType => {
                stripe.rejected_bad_request.fetch_add(1, Ordering::Relaxed);
                headers[0] = (HEADER_TUS_RESUMABLE, Cow::Borrowed(TUS_PROTOCOL_VERSION));
                headers[1] = (CONTENT_TYPE, Cow::Owned(error_content_type.clone()));
                TusPendingResponse {
                    status_code: HttpStatus::UnsupportedMediaType.code(),
                    reason_phrase: None,
                    headers,
                    headers_len: 2,
                    body: BODY_ERR_MEDIA_TYPE.as_bytes(),
                    frozen_wire: Some(Arc::clone(prebuilt_415_wire)),
                }
            }
            TusRejectReason::OffsetConflict => {
                stripe.rejected_offset.fetch_add(1, Ordering::Relaxed);
                let current: usize = conflict_offset.unwrap_or(0);
                headers[0] = (HEADER_TUS_RESUMABLE, Cow::Borrowed(TUS_PROTOCOL_VERSION));
                headers[1] = (CONTENT_TYPE, Cow::Owned(error_content_type.clone()));
                headers[2] = (
                    HEADER_UPLOAD_OFFSET,
                    Cow::Owned(format_usize_string(current)),
                );
                TusPendingResponse {
                    status_code: HttpStatus::Conflict.code(),
                    reason_phrase: None,
                    headers,
                    headers_len: 3,
                    body: BODY_ERR_OFFSET_CONFLICT.as_bytes(),
                    frozen_wire: None,
                }
            }
            TusRejectReason::ChecksumMismatch => {
                stripe.rejected_checksum.fetch_add(1, Ordering::Relaxed);
                headers[0] = (HEADER_TUS_RESUMABLE, Cow::Borrowed(TUS_PROTOCOL_VERSION));
                headers[1] = (CONTENT_TYPE, Cow::Owned(error_content_type.clone()));
                TusPendingResponse {
                    status_code: TUS_STATUS_CHECKSUM_MISMATCH,
                    reason_phrase: Some(REASON_CHECKSUM_MISMATCH),
                    headers,
                    headers_len: 2,
                    body: BODY_ERR_CHECKSUM_MISMATCH.as_bytes(),
                    frozen_wire: Some(Arc::clone(prebuilt_460_wire)),
                }
            }
            TusRejectReason::PayloadTooLarge => {
                stripe.rejected_limit.fetch_add(1, Ordering::Relaxed);
                headers[0] = (HEADER_TUS_RESUMABLE, Cow::Borrowed(TUS_PROTOCOL_VERSION));
                headers[1] = (CONTENT_TYPE, Cow::Owned(error_content_type.clone()));
                TusPendingResponse {
                    status_code: HttpStatus::PayloadTooLarge.code(),
                    reason_phrase: None,
                    headers,
                    headers_len: 2,
                    body: BODY_ERR_TOO_LARGE.as_bytes(),
                    frozen_wire: Some(Arc::clone(prebuilt_413_wire)),
                }
            }
            TusRejectReason::NotFound => {
                stripe.not_found.fetch_add(1, Ordering::Relaxed);
                headers[0] = (HEADER_TUS_RESUMABLE, Cow::Borrowed(TUS_PROTOCOL_VERSION));
                headers[1] = (CONTENT_TYPE, Cow::Owned(error_content_type.clone()));
                TusPendingResponse {
                    status_code: HttpStatus::NotFound.code(),
                    reason_phrase: None,
                    headers,
                    headers_len: 2,
                    body: BODY_ERR_NOT_FOUND.as_bytes(),
                    frozen_wire: Some(Arc::clone(prebuilt_404_wire)),
                }
            }
            TusRejectReason::BadRequest => {
                stripe.rejected_bad_request.fetch_add(1, Ordering::Relaxed);
                headers[0] = (HEADER_TUS_RESUMABLE, Cow::Borrowed(TUS_PROTOCOL_VERSION));
                headers[1] = (CONTENT_TYPE, Cow::Owned(error_content_type.clone()));
                TusPendingResponse {
                    status_code: HttpStatus::BadRequest.code(),
                    reason_phrase: None,
                    headers,
                    headers_len: 2,
                    body: BODY_ERR_BAD_REQUEST.as_bytes(),
                    frozen_wire: Some(Arc::clone(prebuilt_400_wire)),
                }
            }
            TusRejectReason::MethodNotAllowed => {
                stripe.rejected_bad_request.fetch_add(1, Ordering::Relaxed);
                headers[0] = (HEADER_TUS_RESUMABLE, Cow::Borrowed(TUS_PROTOCOL_VERSION));
                headers[1] = (CONTENT_TYPE, Cow::Owned(error_content_type.clone()));
                TusPendingResponse {
                    status_code: HttpStatus::MethodNotAllowed.code(),
                    reason_phrase: None,
                    headers,
                    headers_len: 2,
                    body: BODY_ERR_METHOD_NOT_ALLOWED.as_bytes(),
                    frozen_wire: Some(Arc::clone(prebuilt_405_wire)),
                }
            }
            TusRejectReason::CapacityExceeded => {
                stripe.rejected_limit.fetch_add(1, Ordering::Relaxed);
                headers[0] = (HEADER_TUS_RESUMABLE, Cow::Borrowed(TUS_PROTOCOL_VERSION));
                headers[1] = (CONTENT_TYPE, Cow::Owned(error_content_type.clone()));
                TusPendingResponse {
                    status_code: HttpStatus::ServiceUnavailable.code(),
                    reason_phrase: None,
                    headers,
                    headers_len: 2,
                    body: BODY_ERR_CAPACITY_FULL.as_bytes(),
                    frozen_wire: Some(Arc::clone(prebuilt_503_wire)),
                }
            }
        }
    }

    /// Handles a TUS `OPTIONS` discovery request.
    ///
    /// # Arguments
    ///
    /// - `&Request` - Incoming HTTP request.
    ///
    /// # Returns
    ///
    /// - `(TusDecisionRecord, TusPendingResponse)` - Decision record and `204` capability response.
    fn handle_options(&self, request: &Request) -> (TusDecisionRecord, TusPendingResponse) {
        self.stripe().options_served.fetch_add(1, Ordering::Relaxed);
        let Self {
            extensions_header,
            max_size_header,
            enable_checksum,
            prebuilt_options_wire,
            ..
        } = self;
        let mut headers: [(&'static str, Cow<'static, str>); TUS_PENDING_MAX_HEADERS] =
            empty_pending_headers();
        headers[0] = (HEADER_TUS_RESUMABLE, Cow::Borrowed(TUS_PROTOCOL_VERSION));
        headers[1] = (HEADER_TUS_VERSION, Cow::Borrowed(TUS_PROTOCOL_VERSION));
        headers[2] = (HEADER_TUS_MAX_SIZE, Cow::Owned(max_size_header.clone()));
        headers[3] = (HEADER_TUS_EXTENSION, Cow::Owned(extensions_header.clone()));
        let mut headers_len: usize = 4;
        if *enable_checksum {
            headers[headers_len] = (
                HEADER_TUS_CHECKSUM_ALGORITHM,
                Cow::Borrowed(SUPPORTED_CHECKSUM_ALGORITHMS),
            );
            headers_len += 1;
        }
        let record: TusDecisionRecord = TusDecisionRecord {
            decision: TusDecision::OptionsServed,
            upload_id: String::new(),
            offset: 0,
            total_length: None,
            chunk_bytes: 0,
        };
        self.notify_observer(TusDecision::OptionsServed, "", request, 0, None, 0);
        let resp: TusPendingResponse = TusPendingResponse {
            status_code: HttpStatus::NoContent.code(),
            reason_phrase: None,
            headers,
            headers_len,
            body: &[],
            frozen_wire: Some(Arc::clone(prebuilt_options_wire)),
        };
        (record, resp)
    }

    /// Handles a TUS `POST` upload creation (including optional `creation-with-upload`).
    ///
    /// # Arguments
    ///
    /// - `&Request` - Incoming HTTP `POST` request.
    ///
    /// # Returns
    ///
    /// - `(TusDecisionRecord, TusPendingResponse)` - Decision record and `201 Created` or error response.
    fn handle_post(&self, request: &Request) -> (TusDecisionRecord, TusPendingResponse) {
        let post_hdrs: TusPostHeaders<'_> = extract_post_headers(request.get_headers());
        if post_hdrs.tus_resumable != Some(TUS_PROTOCOL_VERSION) {
            return self.reject_with(request, "", TusRejectReason::UnsupportedVersion, None);
        }
        let Self {
            endpoint_prefix,
            max_upload_size,
            max_chunk_size,
            upload_ttl_secs,
            max_active_uploads,
            max_metadata_bytes,
            enable_creation_with_upload,
            enable_checksum,
            next_upload_seq,
            active_uploads,
            shards,
            ..
        } = self;
        let len_header: Option<&str> = post_hdrs.upload_length;
        let defer_header: Option<&str> = post_hdrs.upload_defer_length;
        let declared_length: Option<usize> = match (len_header, defer_header) {
            (Some(len_str), None) => {
                let Some(parsed) = parse_ascii_usize(len_str) else {
                    return self.reject_with(request, "", TusRejectReason::BadRequest, None);
                };
                if parsed > *max_upload_size {
                    return self.reject_with(request, "", TusRejectReason::PayloadTooLarge, None);
                }
                Some(parsed)
            }
            (None, Some(defer_str)) if defer_str == DEFER_LENGTH_ONE => None,
            _ => return self.reject_with(request, "", TusRejectReason::BadRequest, None),
        };
        let (metadata_raw, metadata_pairs): (String, MetadataPairs) =
            match post_hdrs.upload_metadata {
                Some(raw) => {
                    let Some(pairs) = parse_upload_metadata(raw, *max_metadata_bytes) else {
                        return self.reject_with(request, "", TusRejectReason::BadRequest, None);
                    };
                    (raw.to_owned(), pairs)
                }
                None => (String::new(), Vec::new()),
            };
        let body: &[u8] = request.get_body();
        let mut initial_bytes: &[u8] = &[];
        if !body.is_empty() {
            if !*enable_creation_with_upload {
                return self.reject_with(request, "", TusRejectReason::BadRequest, None);
            }
            let Some(ct) = post_hdrs.content_type else {
                return self.reject_with(request, "", TusRejectReason::UnsupportedMediaType, None);
            };
            if !is_tus_offset_content_type(ct) {
                return self.reject_with(request, "", TusRejectReason::UnsupportedMediaType, None);
            }
            if body.len() > *max_chunk_size {
                return self.reject_with(request, "", TusRejectReason::PayloadTooLarge, None);
            }
            if let Some(total) = declared_length
                && body.len() > total
            {
                return self.reject_with(request, "", TusRejectReason::PayloadTooLarge, None);
            }
            if *enable_checksum && let Some(cs_raw) = post_hdrs.upload_checksum {
                let Some((algo, expected)) = parse_upload_checksum(cs_raw) else {
                    return self.reject_with(request, "", TusRejectReason::BadRequest, None);
                };
                if !verify_chunk_checksum(algo, &expected, body) {
                    return self.reject_with(request, "", TusRejectReason::ChecksumMismatch, None);
                }
            }
            initial_bytes = body;
        }
        let now_secs: u64 = current_unix_secs();
        let seq: u64 = next_upload_seq.fetch_add(1, Ordering::Relaxed) + 1;
        let upload_id: String = generate_upload_id(seq, now_secs);
        let shard_idx: usize = upload_shard_index(&upload_id);
        let shard: &TusSessionShard = &shards[shard_idx];
        let mut map: RwLockWriteGuard<'_, HashMapXxHash3_64<String, TusUploadSession>> = shard
            .sessions
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        if *upload_ttl_secs > 0 && shard.min_expiry_secs.load(Ordering::Relaxed) <= now_secs {
            let _: usize = self.sweep_shard_expired(shard, &mut map, now_secs);
        }
        let prev_active: usize = active_uploads.fetch_add(1, Ordering::Relaxed);
        if prev_active >= *max_active_uploads {
            active_uploads.fetch_sub(1, Ordering::Relaxed);
            drop(map);
            return self.reject_with(request, "", TusRejectReason::CapacityExceeded, None);
        }
        let expires_at_secs: Option<u64> = if *upload_ttl_secs > 0 {
            let exp: u64 = now_secs.saturating_add(*upload_ttl_secs);
            shard.min_expiry_secs.fetch_min(exp, Ordering::Relaxed);
            Some(exp)
        } else {
            None
        };
        let initial_len: usize = initial_bytes.len();
        let data: Vec<u8> = if initial_len > 0 {
            initial_bytes.to_vec()
        } else {
            Vec::new()
        };
        let is_complete: bool = declared_length == Some(initial_len);
        map.insert(
            upload_id.clone(),
            TusUploadSession {
                length: declared_length,
                metadata: metadata_raw,
                metadata_pairs,
                expires_at_secs,
                data,
            },
        );
        drop(map);
        let stripe: &TusTelemetryStripe = self.stripe();
        stripe.created.fetch_add(1, Ordering::Relaxed);
        if initial_len > 0 {
            stripe.chunks_received.fetch_add(1, Ordering::Relaxed);
            stripe
                .bytes_received
                .fetch_add(initial_len as u64, Ordering::Relaxed);
        }
        let decision: TusDecision = if is_complete {
            stripe.completed.fetch_add(1, Ordering::Relaxed);
            TusDecision::Completed
        } else {
            TusDecision::Created
        };
        let mut location: String =
            String::with_capacity(endpoint_prefix.len() + 1 + upload_id.len());
        location.push_str(endpoint_prefix);
        location.push('/');
        location.push_str(&upload_id);
        let mut resp_headers: [(&'static str, Cow<'static, str>); TUS_PENDING_MAX_HEADERS] =
            empty_pending_headers();
        resp_headers[0] = (HEADER_TUS_RESUMABLE, Cow::Borrowed(TUS_PROTOCOL_VERSION));
        resp_headers[1] = (LOCATION, Cow::Owned(location));
        resp_headers[2] = (
            HEADER_UPLOAD_OFFSET,
            Cow::Owned(format_usize_string(initial_len)),
        );
        let mut headers_len: usize = 3;
        if let Some(exp) = expires_at_secs {
            resp_headers[headers_len] =
                (HEADER_UPLOAD_EXPIRES, Cow::Owned(format_imf_fixdate(exp)));
            headers_len += 1;
        }
        self.notify_observer(
            decision,
            &upload_id,
            request,
            initial_len,
            declared_length,
            initial_len,
        );
        let record: TusDecisionRecord = TusDecisionRecord {
            decision,
            upload_id,
            offset: initial_len,
            total_length: declared_length,
            chunk_bytes: initial_len,
        };
        let resp: TusPendingResponse = TusPendingResponse {
            status_code: HttpStatus::Created.code(),
            reason_phrase: None,
            headers: resp_headers,
            headers_len,
            body: &[],
            frozen_wire: None,
        };
        (record, resp)
    }

    /// Handles a TUS `HEAD` offset discovery query for `upload_id`.
    ///
    /// # Arguments
    ///
    /// - `&Request` - Incoming HTTP `HEAD` request.
    /// - `&str` - Upload session identifier.
    ///
    /// # Returns
    ///
    /// - `(TusDecisionRecord, TusPendingResponse)` - Decision record and `200 OK` or `404` response.
    fn handle_head(
        &self,
        request: &Request,
        upload_id: &str,
    ) -> (TusDecisionRecord, TusPendingResponse) {
        if get_request_header(request.get_headers(), HEADER_TUS_RESUMABLE)
            != Some(TUS_PROTOCOL_VERSION)
        {
            return self.reject_with(
                request,
                upload_id,
                TusRejectReason::UnsupportedVersion,
                None,
            );
        }
        let Self { shards, .. } = self;
        let shard_idx: usize = upload_shard_index(upload_id);
        let read_guard: RwLockReadGuard<'_, HashMapXxHash3_64<String, TusUploadSession>> = shards
            [shard_idx]
            .sessions
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        let (offset, length, metadata, expires_at_secs, expired, now_secs): (
            usize,
            Option<usize>,
            Option<String>,
            Option<u64>,
            bool,
            u64,
        ) = match read_guard.get(upload_id) {
            Some(session) => {
                let (is_expired, now): (bool, u64) = match session.expires_at_secs {
                    Some(exp) => {
                        let now: u64 = current_unix_secs();
                        (exp <= now, now)
                    }
                    None => (false, 0),
                };
                let meta_opt: Option<String> = if session.metadata.is_empty() {
                    None
                } else {
                    Some(session.metadata.clone())
                };
                (
                    session.data.len(),
                    session.length,
                    meta_opt,
                    session.expires_at_secs,
                    is_expired,
                    now,
                )
            }
            None => {
                drop(read_guard);
                return self.reject_with(request, upload_id, TusRejectReason::NotFound, None);
            }
        };
        drop(read_guard);
        if expired {
            let shard: &TusSessionShard = &shards[shard_idx];
            let mut write_guard: RwLockWriteGuard<'_, HashMapXxHash3_64<String, TusUploadSession>> =
                shard
                    .sessions
                    .write()
                    .unwrap_or_else(PoisonError::into_inner);
            let _: usize = self.sweep_shard_expired(shard, &mut write_guard, now_secs);
            drop(write_guard);
            return self.reject_with(request, upload_id, TusRejectReason::NotFound, None);
        }
        self.stripe().head_served.fetch_add(1, Ordering::Relaxed);
        let mut resp_headers: [(&'static str, Cow<'static, str>); TUS_PENDING_MAX_HEADERS] =
            empty_pending_headers();
        resp_headers[0] = (HEADER_TUS_RESUMABLE, Cow::Borrowed(TUS_PROTOCOL_VERSION));
        resp_headers[1] = (
            HEADER_UPLOAD_OFFSET,
            Cow::Owned(format_usize_string(offset)),
        );
        resp_headers[2] = (CACHE_CONTROL, Cow::Borrowed(CACHE_CONTROL_NO_STORE));
        resp_headers[3] = match length {
            Some(total) => (HEADER_UPLOAD_LENGTH, Cow::Owned(format_usize_string(total))),
            None => (HEADER_UPLOAD_DEFER_LENGTH, Cow::Borrowed(DEFER_LENGTH_ONE)),
        };
        let mut headers_len: usize = 4;
        if let Some(meta) = metadata {
            resp_headers[headers_len] = (HEADER_UPLOAD_METADATA, Cow::Owned(meta));
            headers_len += 1;
        }
        if let Some(exp) = expires_at_secs {
            resp_headers[headers_len] =
                (HEADER_UPLOAD_EXPIRES, Cow::Owned(format_imf_fixdate(exp)));
            headers_len += 1;
        }
        self.notify_observer(
            TusDecision::HeadServed,
            upload_id,
            request,
            offset,
            length,
            0,
        );
        let record: TusDecisionRecord = TusDecisionRecord {
            decision: TusDecision::HeadServed,
            upload_id: upload_id.to_owned(),
            offset,
            total_length: length,
            chunk_bytes: 0,
        };
        let resp: TusPendingResponse = TusPendingResponse {
            status_code: HttpStatus::Ok.code(),
            reason_phrase: None,
            headers: resp_headers,
            headers_len,
            body: &[],
            frozen_wire: None,
        };
        (record, resp)
    }

    /// Handles a TUS `PATCH` chunk append for `upload_id`.
    ///
    /// # Arguments
    ///
    /// - `&Request` - Incoming HTTP `PATCH` request.
    /// - `&str` - Upload session identifier.
    ///
    /// # Returns
    ///
    /// - `(TusDecisionRecord, TusPendingResponse)` - Decision record and `204 No Content` or error response.
    fn handle_patch(
        &self,
        request: &Request,
        upload_id: &str,
    ) -> (TusDecisionRecord, TusPendingResponse) {
        let patch_hdrs: TusPatchHeaders<'_> = extract_patch_headers(request.get_headers());
        if patch_hdrs.tus_resumable != Some(TUS_PROTOCOL_VERSION) {
            return self.reject_with(
                request,
                upload_id,
                TusRejectReason::UnsupportedVersion,
                None,
            );
        }
        let Some(ct) = patch_hdrs.content_type else {
            return self.reject_with(
                request,
                upload_id,
                TusRejectReason::UnsupportedMediaType,
                None,
            );
        };
        if !is_tus_offset_content_type(ct) {
            return self.reject_with(
                request,
                upload_id,
                TusRejectReason::UnsupportedMediaType,
                None,
            );
        }
        let Some(offset_str) = patch_hdrs.upload_offset else {
            return self.reject_with(request, upload_id, TusRejectReason::BadRequest, None);
        };
        let Some(client_offset) = parse_ascii_usize(offset_str) else {
            return self.reject_with(request, upload_id, TusRejectReason::BadRequest, None);
        };
        let Self {
            max_upload_size,
            max_chunk_size,
            enable_checksum,
            shards,
            active_uploads,
            ..
        } = self;
        let body: &[u8] = request.get_body();
        if body.len() > *max_chunk_size {
            return self.reject_with(request, upload_id, TusRejectReason::PayloadTooLarge, None);
        }
        let deferred_len_update: Option<usize> = match patch_hdrs.upload_length {
            Some(raw_len) => {
                let Some(parsed) = parse_ascii_usize(raw_len) else {
                    return self.reject_with(request, upload_id, TusRejectReason::BadRequest, None);
                };
                if parsed > *max_upload_size {
                    return self.reject_with(
                        request,
                        upload_id,
                        TusRejectReason::PayloadTooLarge,
                        None,
                    );
                }
                Some(parsed)
            }
            None => None,
        };
        if *enable_checksum && let Some(cs_raw) = patch_hdrs.upload_checksum {
            let Some((algo, expected)) = parse_upload_checksum(cs_raw) else {
                return self.reject_with(request, upload_id, TusRejectReason::BadRequest, None);
            };
            if !verify_chunk_checksum(algo, &expected, body) {
                return self.reject_with(
                    request,
                    upload_id,
                    TusRejectReason::ChecksumMismatch,
                    None,
                );
            }
        }
        let shard_idx: usize = upload_shard_index(upload_id);
        let mut map: RwLockWriteGuard<'_, HashMapXxHash3_64<String, TusUploadSession>> = shards
            [shard_idx]
            .sessions
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        let Some(session) = map.get_mut(upload_id) else {
            drop(map);
            return self.reject_with(request, upload_id, TusRejectReason::NotFound, None);
        };
        if let Some(exp) = session.expires_at_secs
            && exp <= current_unix_secs()
        {
            let _: Option<TusUploadSession> = map.remove(upload_id);
            active_uploads.fetch_sub(1, Ordering::Relaxed);
            self.stripe().expired.fetch_add(1, Ordering::Relaxed);
            drop(map);
            return self.reject_with(request, upload_id, TusRejectReason::NotFound, None);
        }
        let current_offset: usize = session.data.len();
        if client_offset != current_offset {
            drop(map);
            return self.reject_with(
                request,
                upload_id,
                TusRejectReason::OffsetConflict,
                Some(current_offset),
            );
        }
        if let Some(new_total) = deferred_len_update {
            if session.length.is_some() {
                drop(map);
                return self.reject_with(request, upload_id, TusRejectReason::BadRequest, None);
            }
            session.length = Some(new_total);
        }
        let new_offset: usize = current_offset.saturating_add(body.len());
        let exceeds_declared: bool = session
            .length
            .is_some_and(|total: usize| new_offset > total);
        if new_offset > *max_upload_size || exceeds_declared {
            drop(map);
            return self.reject_with(request, upload_id, TusRejectReason::PayloadTooLarge, None);
        }
        session.data.extend_from_slice(body);
        let final_length: Option<usize> = session.length;
        let expires_at_secs: Option<u64> = session.expires_at_secs;
        let is_complete: bool = final_length == Some(new_offset);
        drop(map);
        let stripe: &TusTelemetryStripe = self.stripe();
        stripe.chunks_received.fetch_add(1, Ordering::Relaxed);
        stripe
            .bytes_received
            .fetch_add(body.len() as u64, Ordering::Relaxed);
        let decision: TusDecision = if is_complete {
            stripe.completed.fetch_add(1, Ordering::Relaxed);
            TusDecision::Completed
        } else {
            TusDecision::ChunkAppended
        };
        let mut resp_headers: [(&'static str, Cow<'static, str>); TUS_PENDING_MAX_HEADERS] =
            empty_pending_headers();
        resp_headers[0] = (HEADER_TUS_RESUMABLE, Cow::Borrowed(TUS_PROTOCOL_VERSION));
        resp_headers[1] = (
            HEADER_UPLOAD_OFFSET,
            Cow::Owned(format_usize_string(new_offset)),
        );
        let mut headers_len: usize = 2;
        if let Some(exp) = expires_at_secs {
            resp_headers[headers_len] =
                (HEADER_UPLOAD_EXPIRES, Cow::Owned(format_imf_fixdate(exp)));
            headers_len += 1;
        }
        self.notify_observer(
            decision,
            upload_id,
            request,
            new_offset,
            final_length,
            body.len(),
        );
        let record: TusDecisionRecord = TusDecisionRecord {
            decision,
            upload_id: upload_id.to_owned(),
            offset: new_offset,
            total_length: final_length,
            chunk_bytes: body.len(),
        };
        let resp: TusPendingResponse = TusPendingResponse {
            status_code: HttpStatus::NoContent.code(),
            reason_phrase: None,
            headers: resp_headers,
            headers_len,
            body: &[],
            frozen_wire: None,
        };
        (record, resp)
    }

    /// Handles a TUS `DELETE` termination request for `upload_id`.
    ///
    /// # Arguments
    ///
    /// - `&Request` - Incoming HTTP `DELETE` request.
    /// - `&str` - Upload session identifier.
    ///
    /// # Returns
    ///
    /// - `(TusDecisionRecord, TusPendingResponse)` - Decision record and `204 No Content` or error response.
    fn handle_delete(
        &self,
        request: &Request,
        upload_id: &str,
    ) -> (TusDecisionRecord, TusPendingResponse) {
        let Self {
            enable_termination,
            shards,
            active_uploads,
            ..
        } = self;
        if !*enable_termination {
            return self.reject_with(request, upload_id, TusRejectReason::MethodNotAllowed, None);
        }
        if get_request_header(request.get_headers(), HEADER_TUS_RESUMABLE)
            != Some(TUS_PROTOCOL_VERSION)
        {
            return self.reject_with(
                request,
                upload_id,
                TusRejectReason::UnsupportedVersion,
                None,
            );
        }
        let shard_idx: usize = upload_shard_index(upload_id);
        let mut map: RwLockWriteGuard<'_, HashMapXxHash3_64<String, TusUploadSession>> = shards
            [shard_idx]
            .sessions
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        let Some(removed) = map.remove(upload_id) else {
            drop(map);
            return self.reject_with(request, upload_id, TusRejectReason::NotFound, None);
        };
        active_uploads.fetch_sub(1, Ordering::Relaxed);
        drop(map);
        self.stripe().terminated.fetch_add(1, Ordering::Relaxed);
        let offset: usize = removed.data.len();
        let total_length: Option<usize> = removed.length;
        self.notify_observer(
            TusDecision::Terminated,
            upload_id,
            request,
            offset,
            total_length,
            0,
        );
        let record: TusDecisionRecord = TusDecisionRecord {
            decision: TusDecision::Terminated,
            upload_id: upload_id.to_owned(),
            offset,
            total_length,
            chunk_bytes: 0,
        };
        let mut resp_headers: [(&'static str, Cow<'static, str>); TUS_PENDING_MAX_HEADERS] =
            empty_pending_headers();
        resp_headers[0] = (HEADER_TUS_RESUMABLE, Cow::Borrowed(TUS_PROTOCOL_VERSION));
        let resp: TusPendingResponse = TusPendingResponse {
            status_code: HttpStatus::NoContent.code(),
            reason_phrase: None,
            headers: resp_headers,
            headers_len: 1,
            body: &[],
            frozen_wire: None,
        };
        (record, resp)
    }

    /// Helper producing a rejection record, notifying any observer, and building the error response.
    ///
    /// # Arguments
    ///
    /// - `&Request` - Incoming HTTP request.
    /// - `&str` - Upload identifier (empty if none).
    /// - `TusRejectReason` - Rejection classification.
    /// - `Option<usize>` - Optional current offset for `409 Conflict`.
    ///
    /// # Returns
    ///
    /// - `(TusDecisionRecord, TusPendingResponse)` - Rejection record and response.
    fn reject_with(
        &self,
        request: &Request,
        upload_id: &str,
        reason: TusRejectReason,
        conflict_offset: Option<usize>,
    ) -> (TusDecisionRecord, TusPendingResponse) {
        let decision: TusDecision = TusDecision::Rejected(reason);
        let offset: usize = conflict_offset.unwrap_or(0);
        self.notify_observer(decision, upload_id, request, offset, None, 0);
        let record: TusDecisionRecord = TusDecisionRecord {
            decision,
            upload_id: upload_id.to_owned(),
            offset,
            total_length: None,
            chunk_bytes: 0,
        };
        let resp: TusPendingResponse = self.make_rejection(reason, conflict_offset);
        (record, resp)
    }

    /// Evaluates one HTTP request against the TUS engine synchronously.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` on zero-alloc bypass/monitor; `None` when a TUS response must be sent asynchronously.
    fn evaluate_sync(&self, ctx: &mut Context) -> Option<Status> {
        let Self {
            mode,
            enabled,
            endpoint_prefix,
            ..
        } = self;
        if !enabled.load(Ordering::Relaxed) {
            self.stripe().skipped.fetch_add(1, Ordering::Relaxed);
            return Some(Status::Continue);
        }
        let route_match: Option<Option<&str>> =
            match_tus_route(ctx.get_request().get_path(), endpoint_prefix);
        let Some(item_opt) = route_match else {
            self.stripe().skipped.fetch_add(1, Ordering::Relaxed);
            return Some(Status::Continue);
        };
        if *mode == TusMode::Monitor {
            let upload_id: String = item_opt.unwrap_or("").to_owned();
            let req: &Request = ctx.get_request();
            self.notify_observer(TusDecision::Monitored, &upload_id, req, 0, None, 0);
            store_tus_decision(
                ctx,
                TusDecisionRecord {
                    decision: TusDecision::Monitored,
                    upload_id,
                    offset: 0,
                    total_length: None,
                    chunk_bytes: 0,
                },
            );
            return Some(Status::Continue);
        }
        let req: &Request = ctx.get_request();
        let method: &Method = req.get_method();
        let (record, pending): (TusDecisionRecord, TusPendingResponse) = match item_opt {
            None => match *method {
                Method::Options => self.handle_options(req),
                Method::Post => self.handle_post(req),
                _ => self.reject_with(req, "", TusRejectReason::MethodNotAllowed, None),
            },
            Some(upload_id) => match *method {
                Method::Options => self.handle_options(req),
                Method::Head => self.handle_head(req, upload_id),
                Method::Patch => self.handle_patch(req, upload_id),
                Method::Delete => self.handle_delete(req, upload_id),
                _ => self.reject_with(req, upload_id, TusRejectReason::MethodNotAllowed, None),
            },
        };
        store_tus_decision(ctx, record);
        store_tus_pending(ctx, pending);
        None
    }
}

/// Inherent implementation of [`TusEngine`].
impl TusEngine {
    /// Compiles a validated [`TusConfig`] into a lock-free, 32-shard TUS 1.0.0 engine.
    ///
    /// # Arguments
    ///
    /// - `TusConfig` - Configuration specifying endpoint prefix, limits, TTL, and extensions.
    ///
    /// # Returns
    ///
    /// - `Result<Self, TusError>` - Compiled engine or validation error.
    pub fn compile(config: TusConfig) -> Result<Self, TusError> {
        Self::compile_with_observer(config, None)
    }

    /// Compiles a validated [`TusConfig`] with an optional non-blocking [`TusObserver`].
    ///
    /// # Arguments
    ///
    /// - `TusConfig` - Configuration specifying endpoint prefix, limits, TTL, and extensions.
    /// - `Option<Arc<dyn TusObserver>>` - Optional lifecycle event observer.
    ///
    /// # Returns
    ///
    /// - `Result<Self, TusError>` - Compiled engine or validation error.
    pub fn compile_with_observer(
        config: TusConfig,
        observer: Option<Arc<dyn TusObserver>>,
    ) -> Result<Self, TusError> {
        let endpoint_prefix: String = normalize_endpoint_prefix(config.get_endpoint_prefix())?;
        let max_upload_size: usize = config.get_max_upload_size();
        if max_upload_size == 0 {
            return Err(TusError::InvalidMaxUploadSize);
        }
        let max_chunk_size: usize = config.get_max_chunk_size();
        if max_chunk_size == 0 || max_chunk_size > max_upload_size {
            return Err(TusError::InvalidMaxChunkSize);
        }
        let max_active_uploads: usize = config.get_max_active_uploads();
        if max_active_uploads == 0 {
            return Err(TusError::InvalidMaxActiveUploads);
        }
        let error_content_type: String = config.get_error_content_type().clone();
        if error_content_type.is_empty() || !is_valid_header_value(error_content_type.as_bytes()) {
            return Err(TusError::InvalidHeaderValue(error_content_type));
        }
        let upload_ttl_secs: u64 = config.get_upload_ttl_secs();
        let enable_creation_with_upload: bool = config.get_enable_creation_with_upload();
        let enable_termination: bool = config.get_enable_termination();
        let enable_checksum: bool = config.get_enable_checksum();
        let extensions_header: String = build_extensions_header(
            enable_creation_with_upload,
            enable_termination,
            enable_checksum,
            upload_ttl_secs > 0,
        );
        let max_size_header: String = max_upload_size.to_string();
        let mut opt_headers: Vec<(&str, &str)> = vec![
            (HEADER_TUS_RESUMABLE, TUS_PROTOCOL_VERSION),
            (HEADER_TUS_VERSION, TUS_PROTOCOL_VERSION),
            (HEADER_TUS_MAX_SIZE, max_size_header.as_str()),
            (HEADER_TUS_EXTENSION, extensions_header.as_str()),
        ];
        if enable_checksum {
            opt_headers.push((HEADER_TUS_CHECKSUM_ALGORITHM, SUPPORTED_CHECKSUM_ALGORITHMS));
        }
        let prebuilt_options_wire: Arc<[u8]> = build_frozen_wire(
            HttpStatus::NoContent.code(),
            &HttpStatus::NoContent.to_string(),
            &opt_headers,
            &[],
        );
        let prebuilt_412_wire: Arc<[u8]> = build_frozen_wire(
            HttpStatus::PreconditionFailed.code(),
            &HttpStatus::PreconditionFailed.to_string(),
            &[
                (HEADER_TUS_VERSION, TUS_PROTOCOL_VERSION),
                (CONTENT_TYPE, error_content_type.as_str()),
            ],
            BODY_ERR_VERSION.as_bytes(),
        );
        let common_err_headers: [(&str, &str); 2] = [
            (HEADER_TUS_RESUMABLE, TUS_PROTOCOL_VERSION),
            (CONTENT_TYPE, error_content_type.as_str()),
        ];
        let prebuilt_415_wire: Arc<[u8]> = build_frozen_wire(
            HttpStatus::UnsupportedMediaType.code(),
            &HttpStatus::UnsupportedMediaType.to_string(),
            &common_err_headers,
            BODY_ERR_MEDIA_TYPE.as_bytes(),
        );
        let prebuilt_460_wire: Arc<[u8]> = build_frozen_wire(
            TUS_STATUS_CHECKSUM_MISMATCH,
            REASON_CHECKSUM_MISMATCH,
            &common_err_headers,
            BODY_ERR_CHECKSUM_MISMATCH.as_bytes(),
        );
        let prebuilt_413_wire: Arc<[u8]> = build_frozen_wire(
            HttpStatus::PayloadTooLarge.code(),
            &HttpStatus::PayloadTooLarge.to_string(),
            &common_err_headers,
            BODY_ERR_TOO_LARGE.as_bytes(),
        );
        let prebuilt_404_wire: Arc<[u8]> = build_frozen_wire(
            HttpStatus::NotFound.code(),
            &HttpStatus::NotFound.to_string(),
            &common_err_headers,
            BODY_ERR_NOT_FOUND.as_bytes(),
        );
        let prebuilt_400_wire: Arc<[u8]> = build_frozen_wire(
            HttpStatus::BadRequest.code(),
            &HttpStatus::BadRequest.to_string(),
            &common_err_headers,
            BODY_ERR_BAD_REQUEST.as_bytes(),
        );
        let prebuilt_405_wire: Arc<[u8]> = build_frozen_wire(
            HttpStatus::MethodNotAllowed.code(),
            &HttpStatus::MethodNotAllowed.to_string(),
            &common_err_headers,
            BODY_ERR_METHOD_NOT_ALLOWED.as_bytes(),
        );
        let prebuilt_503_wire: Arc<[u8]> = build_frozen_wire(
            HttpStatus::ServiceUnavailable.code(),
            &HttpStatus::ServiceUnavailable.to_string(),
            &common_err_headers,
            BODY_ERR_CAPACITY_FULL.as_bytes(),
        );
        let shards: Box<[TusSessionShard; SESSION_SHARD_COUNT]> =
            Box::new(from_fn(|_: usize| TusSessionShard::default()));
        let telemetry: Box<[TusTelemetryStripe; TELEMETRY_STRIPE_COUNT]> =
            Box::new(from_fn(|_: usize| TusTelemetryStripe::default()));
        Ok(Self {
            inner: Arc::new(TusEngineInner {
                mode: config.get_mode(),
                enabled: AtomicBool::new(config.get_initially_enabled()),
                endpoint_prefix,
                max_upload_size,
                max_chunk_size,
                upload_ttl_secs,
                max_active_uploads,
                max_metadata_bytes: config.get_max_metadata_bytes(),
                enable_creation_with_upload,
                enable_termination,
                enable_checksum,
                extensions_header,
                max_size_header,
                error_content_type,
                prebuilt_options_wire,
                prebuilt_412_wire,
                prebuilt_415_wire,
                prebuilt_460_wire,
                prebuilt_413_wire,
                prebuilt_404_wire,
                prebuilt_400_wire,
                prebuilt_405_wire,
                prebuilt_503_wire,
                next_upload_seq: AtomicU64::new(0),
                active_uploads: AtomicUsize::new(0),
                shards,
                observer,
                telemetry,
            }),
        })
    }

    /// Returns whether the runtime kill-switch is currently enabled.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when armed, `false` when bypassed.
    #[inline(always)]
    pub fn is_enabled(&self) -> bool {
        let Self { inner } = self;
        inner.enabled.load(Ordering::Relaxed)
    }

    /// Updates the lock-free runtime kill-switch (`false` bypasses all requests with zero allocations).
    ///
    /// # Arguments
    ///
    /// - `bool` - Desired enabled state.
    #[inline(always)]
    pub fn set_enabled(&self, enabled: bool) {
        let Self { inner } = self;
        inner.enabled.store(enabled, Ordering::Relaxed);
    }

    /// Returns the number of currently active upload sessions across all 32 shards.
    ///
    /// # Returns
    ///
    /// - `usize` - Current active upload count.
    #[inline(always)]
    pub fn active_upload_count(&self) -> usize {
        let Self { inner } = self;
        inner.active_uploads.load(Ordering::Relaxed)
    }

    /// Returns a cloned snapshot of an active upload session by `upload_id`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Upload session identifier.
    ///
    /// # Returns
    ///
    /// - `Option<TusUploadSnapshot>` - Snapshot if found and not expired, or `None`.
    pub fn get_upload(&self, upload_id: &str) -> Option<TusUploadSnapshot> {
        let Self { inner } = self;
        let shard_idx: usize = upload_shard_index(upload_id);
        let now_secs: u64 = current_unix_secs();
        let guard: RwLockReadGuard<'_, HashMapXxHash3_64<String, TusUploadSession>> = inner.shards
            [shard_idx]
            .sessions
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        let session: &TusUploadSession = guard.get(upload_id)?;
        if session
            .expires_at_secs
            .is_some_and(|exp: u64| exp <= now_secs)
        {
            return None;
        }
        let offset: usize = session.data.len();
        Some(TusUploadSnapshot {
            id: upload_id.to_owned(),
            offset,
            length: session.length,
            metadata: session.metadata.clone(),
            metadata_pairs: session.metadata_pairs.clone(),
            expires_at_secs: session.expires_at_secs,
            completed: session.length == Some(offset),
            data: session.data.clone(),
        })
    }

    /// Removes an upload session and returns its final snapshot when present.
    ///
    /// # Arguments
    ///
    /// - `&str` - Upload session identifier.
    ///
    /// # Returns
    ///
    /// - `Option<TusUploadSnapshot>` - Removed upload snapshot, or `None` if absent.
    pub fn take_upload(&self, upload_id: &str) -> Option<TusUploadSnapshot> {
        let Self { inner } = self;
        let shard_idx: usize = upload_shard_index(upload_id);
        let mut guard: RwLockWriteGuard<'_, HashMapXxHash3_64<String, TusUploadSession>> = inner
            .shards[shard_idx]
            .sessions
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        let session: TusUploadSession = guard.remove(upload_id)?;
        inner.active_uploads.fetch_sub(1, Ordering::Relaxed);
        let offset: usize = session.data.len();
        Some(TusUploadSnapshot {
            id: upload_id.to_owned(),
            offset,
            length: session.length,
            metadata: session.metadata,
            metadata_pairs: session.metadata_pairs,
            expires_at_secs: session.expires_at_secs,
            completed: session.length == Some(offset),
            data: session.data,
        })
    }

    /// Sweeps all expired upload sessions across all 32 shards.
    ///
    /// # Returns
    ///
    /// - `usize` - Total number of expired sessions removed.
    pub fn sweep_expired(&self) -> usize {
        let Self { inner } = self;
        let now_secs: u64 = current_unix_secs();
        let mut removed: usize = 0;
        for shard in inner.shards.iter() {
            let mut map: RwLockWriteGuard<'_, HashMapXxHash3_64<String, TusUploadSession>> = shard
                .sessions
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            removed += inner.sweep_shard_expired(shard, &mut map, now_secs);
        }
        removed
    }

    /// Aggregates a point-in-time telemetry snapshot across all 32 stripes.
    ///
    /// # Returns
    ///
    /// - `TusMetricsSnapshot` - Aggregated telemetry counters.
    pub fn metrics(&self) -> TusMetricsSnapshot {
        let Self { inner } = self;
        let mut snap: TusMetricsSnapshot = TusMetricsSnapshot::default();
        for stripe in inner.telemetry.iter() {
            snap.created += stripe.created.load(Ordering::Relaxed);
            snap.chunks_received += stripe.chunks_received.load(Ordering::Relaxed);
            snap.completed += stripe.completed.load(Ordering::Relaxed);
            snap.terminated += stripe.terminated.load(Ordering::Relaxed);
            snap.expired += stripe.expired.load(Ordering::Relaxed);
            snap.bytes_received += stripe.bytes_received.load(Ordering::Relaxed);
            snap.options_served += stripe.options_served.load(Ordering::Relaxed);
            snap.head_served += stripe.head_served.load(Ordering::Relaxed);
            snap.rejected_version += stripe.rejected_version.load(Ordering::Relaxed);
            snap.rejected_offset += stripe.rejected_offset.load(Ordering::Relaxed);
            snap.rejected_checksum += stripe.rejected_checksum.load(Ordering::Relaxed);
            snap.rejected_limit += stripe.rejected_limit.load(Ordering::Relaxed);
            snap.rejected_bad_request += stripe.rejected_bad_request.load(Ordering::Relaxed);
            snap.not_found += stripe.not_found.load(Ordering::Relaxed);
            snap.skipped += stripe.skipped.load(Ordering::Relaxed);
        }
        snap
    }

    /// Evaluates one HTTP request synchronously without touching the stream.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` on bypass/monitor, or `None` when a TUS response is queued.
    #[inline(always)]
    pub fn evaluate_sync(&self, ctx: &mut Context) -> Option<Status> {
        let Self { inner } = self;
        inner.evaluate_sync(ctx)
    }

    /// Emits a queued TUS response onto `stream` using frozen HTTP/1.1 wire bytes when eligible,
    /// falling back to structured [`Response`] emission for HTTP/2, HTTP/3, `HEAD`, or dynamic headers.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client transport stream.
    /// - `&mut Context` - Active request context holding [`ATTR_TUS_PENDING_RESPONSE`].
    ///
    /// # Returns
    ///
    /// - `Status` - [`Status::Reject`] after emitting the TUS response, or [`Status::Continue`] if none was queued.
    pub async fn emit_pending_response(stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(pending) = take_tus_pending(ctx) else {
            return Status::Continue;
        };
        let is_h11: bool = ctx.get_request().get_version().is_http1_1();
        let is_head: bool = ctx.get_request().get_method().is_head();
        if is_h11 {
            if !is_head && let Some(wire) = pending.frozen_wire {
                let _: Result<(), ResponseError> = stream.try_send(wire.as_ref()).await;
                return Status::Reject;
            }
            let mut stack_buf: [MaybeUninit<u8>; TUS_WIRE_STACK_CAP] =
                [MaybeUninit::uninit(); TUS_WIRE_STACK_CAP];
            if let Some(wire) = format_tus_h11_wire_stack(&pending, is_head, &mut stack_buf) {
                let _: Result<(), ResponseError> = stream.try_send(wire).await;
                return Status::Reject;
            }
        }
        let req_version: HttpVersion = ctx.get_request().get_version().clone();
        let resp: &mut Response = ctx.get_mut_response();
        resp.reset();
        resp.set_version(req_version)
            .set_status_code(pending.status_code);
        if let Some(phrase) = pending.reason_phrase {
            resp.set_reason_phrase(phrase);
        }
        for (name, value) in &pending.headers[..pending.headers_len] {
            resp.set_header(name, value.as_ref());
        }
        if !is_head && !pending.body.is_empty() {
            resp.set_body(pending.body);
        }
        let data: Vec<u8> = ctx.build_response();
        let _: Result<(), ResponseError> = stream.try_send(data).await;
        Status::Reject
    }

    /// Evaluates and handles a single TUS request end-to-end against `stream` and `ctx`.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client transport stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Status` - [`Status::Continue`] for bypassed/monitored traffic, or [`Status::Reject`] after serving TUS.
    pub async fn handle(&self, stream: &mut Stream, ctx: &mut Context) -> Status {
        if let Some(status) = self.evaluate_sync(ctx) {
            return status;
        }
        Self::emit_pending_response(stream, ctx).await
    }
}

/// Inherent implementation of [`TusPlugin`].
impl TusPlugin {
    /// Compiles and installs the global [`TusEngine`] once for [`TusRequestHook`].
    ///
    /// # Arguments
    ///
    /// - `TusConfig` - TUS 1.0.0 plugin configuration.
    ///
    /// # Returns
    ///
    /// - `Result<(), TusError>` - `Ok(())` on first valid initialization, or validation/already-initialized error.
    pub fn init(config: TusConfig) -> Result<(), TusError> {
        Self::init_with_observer(config, None)
    }

    /// Compiles and installs the global [`TusEngine`] with an optional [`TusObserver`].
    ///
    /// # Arguments
    ///
    /// - `TusConfig` - TUS 1.0.0 plugin configuration.
    /// - `Option<Arc<dyn TusObserver>>` - Optional non-blocking lifecycle observer.
    ///
    /// # Returns
    ///
    /// - `Result<(), TusError>` - `Ok(())` on first valid initialization, or error.
    pub fn init_with_observer(
        config: TusConfig,
        observer: Option<Arc<dyn TusObserver>>,
    ) -> Result<(), TusError> {
        let engine: TusEngine = TusEngine::compile_with_observer(config, observer)?;
        TUS_ENGINE
            .set(engine)
            .map_err(|_: TusEngine| TusError::AlreadyInitialized)
    }

    /// Returns a cloned handle to the globally installed [`TusEngine`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<TusEngine>` - Installed engine handle, or `None` when unconfigured.
    pub fn engine() -> Option<TusEngine> {
        TUS_ENGINE.get().cloned()
    }

    /// Returns whether the global TUS kill-switch is armed (`false` when uninitialized).
    ///
    /// # Returns
    ///
    /// - `bool` - Active enabled state.
    pub fn is_enabled() -> bool {
        TUS_ENGINE.get().is_some_and(TusEngine::is_enabled)
    }

    /// Updates the global TUS kill-switch when initialized.
    ///
    /// # Arguments
    ///
    /// - `bool` - Desired enabled state.
    pub fn set_enabled(enabled: bool) {
        if let Some(engine) = TUS_ENGINE.get() {
            engine.set_enabled(enabled);
        }
    }

    /// Returns a snapshot of an active upload from the global engine, if initialized and present.
    ///
    /// # Arguments
    ///
    /// - `&str` - Upload session identifier.
    ///
    /// # Returns
    ///
    /// - `Option<TusUploadSnapshot>` - Upload snapshot or `None`.
    pub fn get_upload(upload_id: &str) -> Option<TusUploadSnapshot> {
        TUS_ENGINE
            .get()
            .and_then(|engine: &TusEngine| engine.get_upload(upload_id))
    }

    /// Removes and returns an upload snapshot from the global engine, if initialized and present.
    ///
    /// # Arguments
    ///
    /// - `&str` - Upload session identifier.
    ///
    /// # Returns
    ///
    /// - `Option<TusUploadSnapshot>` - Removed upload snapshot or `None`.
    pub fn take_upload(upload_id: &str) -> Option<TusUploadSnapshot> {
        TUS_ENGINE
            .get()
            .and_then(|engine: &TusEngine| engine.take_upload(upload_id))
    }

    /// Sweeps expired uploads across all 32 shards of the global engine.
    ///
    /// # Returns
    ///
    /// - `usize` - Number of expired sessions removed (`0` when uninitialized).
    pub fn sweep_expired() -> usize {
        TUS_ENGINE.get().map_or(0, TusEngine::sweep_expired)
    }

    /// Returns aggregated telemetry metrics from the global engine (zeros when uninitialized).
    ///
    /// # Returns
    ///
    /// - `TusMetricsSnapshot` - Aggregated telemetry snapshot.
    pub fn metrics() -> TusMetricsSnapshot {
        TUS_ENGINE
            .get()
            .map_or_else(TusMetricsSnapshot::default, TusEngine::metrics)
    }
}

/// Implements [`ServerHook`] for [`TusRequestHook`].
impl ServerHook for TusRequestHook {
    /// Zero-allocation synchronous fast path bypassing uninitialized, disabled, and non-TUS routes.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active transport stream (untouched on bypass).
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` on zero-alloc bypass, or `None` to emit a TUS response in [`Self::handle`].
    #[inline(always)]
    fn try_handle_sync(_stream: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(engine) = TUS_ENGINE.get() else {
            return Some(Status::Continue);
        };
        engine.evaluate_sync(ctx)
    }

    /// Constructs the hook instance when async response emission is required.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active transport stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Default hook instance.
    async fn new(_stream: &mut Stream, _ctx: &mut Context) -> Self {
        Self
    }

    /// Emits the queued TUS response onto `stream` and halts downstream routing with [`Status::Reject`].
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Active transport stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Status` - [`Status::Reject`] after emitting TUS response, or [`Status::Continue`] if bypassed.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        TusEngine::emit_pending_response(stream, ctx).await
    }
}
