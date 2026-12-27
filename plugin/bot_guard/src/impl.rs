use super::*;

/// Formats [`BotGuardError`] into a human-readable diagnostic message.
impl Display for BotGuardError {
    /// Writes the formatted error message into `formatter`.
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
            Self::InvalidPath(path) => write!(formatter, "{ERR_INVALID_PATH_PREFIX}{path}"),
            Self::InvalidHeaderName(name) => {
                write!(formatter, "{ERR_INVALID_HEADER_NAME_PREFIX}{name}")
            }
            Self::InvalidHeaderValue(val) => {
                write!(formatter, "{ERR_INVALID_HEADER_VALUE_PREFIX}{val}")
            }
            Self::InvalidThreshold => formatter.write_str(ERR_INVALID_THRESHOLD),
            Self::AlreadyInitialized => formatter.write_str(ERR_ALREADY_INITIALIZED),
        }
    }
}

/// Marks [`BotGuardError`] as a standard error type.
impl Error for BotGuardError {}

/// Inherent implementation of [`BotCategory`].
impl BotCategory {
    /// Returns the canonical lowercase header label for this bot category.
    ///
    /// # Returns
    ///
    /// - `&'static str` - Static ASCII label (`standard`, `verified-crawler`, `headless-automation`, or `malicious-bot`).
    #[inline(always)]
    pub const fn as_label(self) -> &'static str {
        match self {
            Self::Standard => LABEL_CATEGORY_STANDARD,
            Self::VerifiedCrawler => LABEL_CATEGORY_VERIFIED,
            Self::HeadlessAutomation => LABEL_CATEGORY_HEADLESS,
            Self::MaliciousBot => LABEL_CATEGORY_MALICIOUS,
        }
    }
}

/// Default enterprise-safe configuration for [`BotGuardConfig`].
impl Default for BotGuardConfig {
    /// Constructs a default [`BotGuardConfig`] in [`BotGuardMode::Block`] with built-in signatures and anomaly weights.
    ///
    /// # Returns
    ///
    /// - `Self` - Default bot-guard configuration.
    fn default() -> Self {
        Self {
            mode: BotGuardMode::Block,
            enable_builtin_crawlers: true,
            enable_builtin_malicious: true,
            enable_builtin_headless: true,
            trust_verified_crawlers: true,
            custom_allow_crawlers: Vec::new(),
            custom_deny_bots: Vec::new(),
            custom_headless_bots: Vec::new(),
            max_ua_len: DEFAULT_MAX_UA_LEN,
            risk_threshold: DEFAULT_RISK_THRESHOLD,
            weight_headless: DEFAULT_WEIGHT_HEADLESS,
            weight_missing_ua: DEFAULT_WEIGHT_MISSING_UA,
            weight_oversized_ua: DEFAULT_WEIGHT_OVERSIZED_UA,
            weight_missing_accept: DEFAULT_WEIGHT_MISSING_ACCEPT,
            weight_missing_accept_language: DEFAULT_WEIGHT_MISSING_ACCEPT_LANGUAGE,
            weight_missing_sec_fetch: DEFAULT_WEIGHT_MISSING_SEC_FETCH,
            weight_missing_sec_ch_ua: DEFAULT_WEIGHT_MISSING_SEC_CH_UA,
            weight_http10_browser: DEFAULT_WEIGHT_HTTP10_BROWSER,
            rate_window_ms: DEFAULT_RATE_WINDOW_MS,
            rate_max_requests: DEFAULT_RATE_MAX_REQUESTS,
            max_tracked_clients: DEFAULT_MAX_TRACKED_CLIENTS,
            trust_proxy_headers: false,
            tag_request_headers: true,
            tag_response_headers: true,
            category_header: DEFAULT_BOT_HEADER_CATEGORY.to_owned(),
            score_header: DEFAULT_BOT_HEADER_SCORE.to_owned(),
            anomalies_header: DEFAULT_BOT_HEADER_ANOMALIES.to_owned(),
            exempt_paths: Vec::new(),
            exempt_prefixes: Vec::new(),
            include_prefixes: Vec::new(),
            allowed_methods: METHOD_MASK_ALL,
            reject_content_type: DEFAULT_BOT_REJECT_CONTENT_TYPE.to_owned(),
            block_body: DEFAULT_BOT_BLOCK_BODY.as_bytes().to_vec(),
            rate_limit_body: DEFAULT_BOT_RATE_LIMIT_BODY.as_bytes().to_vec(),
        }
    }
}

/// Inherent implementation of [`UaDfa`].
impl UaDfa {
    /// Classifies `ua_bytes` and collects browser-fingerprint hints using 4-byte nibble-LUT root skipping.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Raw `User-Agent` header bytes.
    ///
    /// # Returns
    ///
    /// - `(BotCategory, u8)` - Highest-priority matched classification and [`UA_HINT_*`](crate) mask.
    #[cfg(not(target_arch = "aarch64"))]
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn classify_scalar_with_hints(&self, ua_bytes: &[u8]) -> (BotCategory, u8) {
        let Self {
            class_map,
            transitions,
            root_start_lo,
            root_start_hi,
            ..
        } = self;
        let t_ptr: *const u32 = transitions.as_ptr();
        let cm_ptr: *const u8 = class_map.as_ptr();
        let in_ptr: *const u8 = ua_bytes.as_ptr();
        let len: usize = ua_bytes.len();
        let mut idx: usize = 0;
        let mut state: usize = 0;
        let mut acc: u32 = 0;
        while idx < len {
            if state == 0 && idx + 4 <= len {
                let b0: u8 = ua_bytes[idx];
                let b1: u8 = ua_bytes[idx + 1];
                let b2: u8 = ua_bytes[idx + 2];
                let b3: u8 = ua_bytes[idx + 3];
                let h0: u8 =
                    root_start_lo[(b0 & 0x0F) as usize] & root_start_hi[(b0 >> 4) as usize];
                let h1: u8 =
                    root_start_lo[(b1 & 0x0F) as usize] & root_start_hi[(b1 >> 4) as usize];
                let h2: u8 =
                    root_start_lo[(b2 & 0x0F) as usize] & root_start_hi[(b2 >> 4) as usize];
                let h3: u8 =
                    root_start_lo[(b3 & 0x0F) as usize] & root_start_hi[(b3 >> 4) as usize];
                let mut any_hit: u8 = h0;
                any_hit |= h1;
                any_hit |= h2;
                any_hit |= h3;
                if any_hit == 0 {
                    idx += 4;
                    continue;
                }
            }
            let byte: u8 = unsafe { *in_ptr.add(idx) };
            idx += 1;
            let sym: usize = usize::from(unsafe { *cm_ptr.add(usize::from(byte)) });
            let packed: u32 = unsafe { *t_ptr.add(state + sym) };
            state = (packed & DFA_STATE_OFFSET_MASK) as usize;
            acc |= packed;
        }
        let hints: u8 = ((acc >> DFA_HINT_SHIFT) & DFA_HINT_MASK) as u8;
        (dfa_acc_to_category(acc), hints)
    }

    /// Classifies `ua_bytes` and collects browser-fingerprint hints using `x86_64` SSSE3 3-byte Teddy or 1-byte `pshufb` skipping.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Raw `User-Agent` header bytes.
    ///
    /// # Returns
    ///
    /// - `(BotCategory, u8)` - Highest-priority matched classification and [`UA_HINT_*`](crate) mask.
    #[cfg(all(target_arch = "x86_64", target_feature = "ssse3"))]
    #[target_feature(enable = "ssse3")]
    pub(crate) unsafe fn classify_ssse3_with_hints(&self, ua_bytes: &[u8]) -> (BotCategory, u8) {
        let Self {
            class_map,
            transitions,
            root_start_lo,
            root_start_hi,
            use_teddy3,
            teddy_lo0,
            teddy_hi0,
            teddy_lo1,
            teddy_hi1,
            teddy_lo2,
            teddy_hi2,
        } = self;
        let t_ptr: *const u32 = transitions.as_ptr();
        let cm_ptr: *const u8 = class_map.as_ptr();
        let in_ptr: *const u8 = ua_bytes.as_ptr();
        let len: usize = ua_bytes.len();
        let mut idx: usize = 0;
        let mut state: usize = 0;
        let mut acc: u32 = 0;
        unsafe {
            let v0f: __m128i = _mm_set1_epi8(0x0F);
            let vzero: __m128i = _mm_setzero_si128();
            if *use_teddy3 {
                let vlo0: __m128i = _mm_loadu_si128(teddy_lo0.as_ptr().cast::<__m128i>());
                let vhi0: __m128i = _mm_loadu_si128(teddy_hi0.as_ptr().cast::<__m128i>());
                let vlo1: __m128i = _mm_loadu_si128(teddy_lo1.as_ptr().cast::<__m128i>());
                let vhi1: __m128i = _mm_loadu_si128(teddy_hi1.as_ptr().cast::<__m128i>());
                let vlo2: __m128i = _mm_loadu_si128(teddy_lo2.as_ptr().cast::<__m128i>());
                let vhi2: __m128i = _mm_loadu_si128(teddy_hi2.as_ptr().cast::<__m128i>());
                while idx < len {
                    if state == 0 && idx + 18 <= len {
                        let c0: __m128i = _mm_loadu_si128(in_ptr.add(idx).cast::<__m128i>());
                        let c1: __m128i = _mm_loadu_si128(in_ptr.add(idx + 1).cast::<__m128i>());
                        let c2: __m128i = _mm_loadu_si128(in_ptr.add(idx + 2).cast::<__m128i>());
                        let m0: __m128i = _mm_and_si128(
                            _mm_shuffle_epi8(vlo0, _mm_and_si128(c0, v0f)),
                            _mm_shuffle_epi8(vhi0, _mm_and_si128(_mm_srli_epi16(c0, 4), v0f)),
                        );
                        let m1: __m128i = _mm_and_si128(
                            _mm_shuffle_epi8(vlo1, _mm_and_si128(c1, v0f)),
                            _mm_shuffle_epi8(vhi1, _mm_and_si128(_mm_srli_epi16(c1, 4), v0f)),
                        );
                        let m2: __m128i = _mm_and_si128(
                            _mm_shuffle_epi8(vlo2, _mm_and_si128(c2, v0f)),
                            _mm_shuffle_epi8(vhi2, _mm_and_si128(_mm_srli_epi16(c2, 4), v0f)),
                        );
                        let hits: __m128i = _mm_and_si128(_mm_and_si128(m0, m1), m2);
                        let zero_mask: i32 = _mm_movemask_epi8(_mm_cmpeq_epi8(hits, vzero));
                        let hit_mask: u32 = (!zero_mask as u32) & 0xFFFF;
                        if hit_mask == 0 {
                            idx += 16;
                            continue;
                        }
                        idx += hit_mask.trailing_zeros() as usize;
                    }
                    let byte: u8 = *in_ptr.add(idx);
                    idx += 1;
                    let sym: usize = usize::from(*cm_ptr.add(usize::from(byte)));
                    let packed: u32 = *t_ptr.add(state + sym);
                    state = (packed & DFA_STATE_OFFSET_MASK) as usize;
                    acc |= packed;
                }
            } else {
                let vlo_tbl: __m128i = _mm_loadu_si128(root_start_lo.as_ptr().cast::<__m128i>());
                let vhi_tbl: __m128i = _mm_loadu_si128(root_start_hi.as_ptr().cast::<__m128i>());
                while idx < len {
                    if state == 0 && idx + 16 <= len {
                        let chunk: __m128i = _mm_loadu_si128(in_ptr.add(idx).cast::<__m128i>());
                        let lo: __m128i = _mm_and_si128(chunk, v0f);
                        let hi: __m128i = _mm_and_si128(_mm_srli_epi16(chunk, 4), v0f);
                        let hits: __m128i = _mm_and_si128(
                            _mm_shuffle_epi8(vlo_tbl, lo),
                            _mm_shuffle_epi8(vhi_tbl, hi),
                        );
                        let zero_mask: i32 = _mm_movemask_epi8(_mm_cmpeq_epi8(hits, vzero));
                        let hit_mask: u32 = (!zero_mask as u32) & 0xFFFF;
                        if hit_mask == 0 {
                            idx += 16;
                            continue;
                        }
                        idx += hit_mask.trailing_zeros() as usize;
                    }
                    let byte: u8 = *in_ptr.add(idx);
                    idx += 1;
                    let sym: usize = usize::from(*cm_ptr.add(usize::from(byte)));
                    let packed: u32 = *t_ptr.add(state + sym);
                    state = (packed & DFA_STATE_OFFSET_MASK) as usize;
                    acc |= packed;
                }
            }
        }
        let hints: u8 = ((acc >> DFA_HINT_SHIFT) & DFA_HINT_MASK) as u8;
        (dfa_acc_to_category(acc), hints)
    }

    /// Dispatches `User-Agent` DFA classification on `x86_64` between SSSE3 `pshufb` and portable scalar kernels.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Raw `User-Agent` header bytes.
    /// - `bool` - Whether SSSE3 acceleration should be used.
    ///
    /// # Returns
    ///
    /// - `(BotCategory, u8)` - Highest-priority matched classification and [`UA_HINT_*`](crate) mask.
    #[cfg(all(target_arch = "x86_64", target_feature = "ssse3"))]
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn classify_x86_or_scalar_with_hints(
        &self,
        ua_bytes: &[u8],
        use_ssse3: bool,
    ) -> (BotCategory, u8) {
        if use_ssse3 {
            unsafe { self.classify_ssse3_with_hints(ua_bytes) }
        } else {
            self.classify_scalar_with_hints(ua_bytes)
        }
    }

    /// Implements the `classify_x86_or_scalar` operation on [`UaDfa`].
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Shared reference to a `[u8]`.
    /// - `bool` - A boolean (`bool`).
    ///
    /// # Returns
    ///
    /// - `BotCategory` - A `BotCategory` value.
    #[cfg(all(target_arch = "x86_64", target_feature = "ssse3", test))]
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn classify_x86_or_scalar(&self, ua_bytes: &[u8], use_ssse3: bool) -> BotCategory {
        self.classify_x86_or_scalar_with_hints(ua_bytes, use_ssse3)
            .0
    }

    /// Scans `ua_bytes` in a single `O(n)` pass returning both bot category and browser-fingerprint hint bits.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Raw `User-Agent` header bytes.
    ///
    /// # Returns
    ///
    /// - `(BotCategory, u8)` - Highest-priority matched classification and [`UA_HINT_*`](crate) mask.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn classify_with_hints(&self, ua_bytes: &[u8]) -> (BotCategory, u8) {
        #[cfg(target_arch = "aarch64")]
        {
            let Self {
                class_map,
                transitions,
                root_start_lo,
                root_start_hi,
                use_teddy3,
                teddy_t0,
                teddy_t1,
                teddy_t2,
            } = self;
            let t_ptr: *const u32 = transitions.as_ptr();
            let cm_ptr: *const u8 = class_map.as_ptr();
            let in_ptr: *const u8 = ua_bytes.as_ptr();
            let len: usize = ua_bytes.len();
            let mut idx: usize = 0;
            let mut state: usize = 0;
            let mut acc: u32 = 0;
            unsafe {
                if len < 16 {
                    while idx < len {
                        let byte: u8 = *in_ptr.add(idx);
                        idx += 1;
                        let sym: usize = usize::from(*cm_ptr.add(usize::from(byte)));
                        let packed: u32 = *t_ptr.add(state + sym);
                        state = (packed & DFA_STATE_OFFSET_MASK) as usize;
                        acc |= packed;
                    }
                } else if *use_teddy3 && len >= 18 {
                    let t0: uint8x16x4_t = uint8x16x4_t(
                        vld1q_u8(teddy_t0.as_ptr()),
                        vld1q_u8(teddy_t0.as_ptr().add(16)),
                        vld1q_u8(teddy_t0.as_ptr().add(32)),
                        vld1q_u8(teddy_t0.as_ptr().add(48)),
                    );
                    let t1: uint8x16x4_t = uint8x16x4_t(
                        vld1q_u8(teddy_t1.as_ptr()),
                        vld1q_u8(teddy_t1.as_ptr().add(16)),
                        vld1q_u8(teddy_t1.as_ptr().add(32)),
                        vld1q_u8(teddy_t1.as_ptr().add(48)),
                    );
                    let t2: uint8x16x4_t = uint8x16x4_t(
                        vld1q_u8(teddy_t2.as_ptr()),
                        vld1q_u8(teddy_t2.as_ptr().add(16)),
                        vld1q_u8(teddy_t2.as_ptr().add(32)),
                        vld1q_u8(teddy_t2.as_ptr().add(48)),
                    );
                    let v20: uint8x16_t = vdupq_n_u8(0x20);
                    let v40: uint8x16_t = vdupq_n_u8(0x40);
                    while idx < len {
                        if state == 0 && idx + 18 <= len {
                            let f0: uint8x16_t =
                                neon_fold_ascii(vld1q_u8(in_ptr.add(idx)), v20, v40);
                            let f2: uint8x16_t =
                                neon_fold_ascii(vld1q_u8(in_ptr.add(idx + 2)), v20, v40);
                            let f1: uint8x16_t = vextq_u8::<1>(f0, vextq_u8::<14>(f2, f2));
                            let hits: uint8x16_t = vandq_u8(
                                vandq_u8(vqtbl4q_u8(t0, f0), vqtbl4q_u8(t1, f1)),
                                vqtbl4q_u8(t2, f2),
                            );
                            let nz: uint8x16_t = vtstq_u8(hits, hits);
                            let mask64: u64 = vget_lane_u64::<0>(vreinterpret_u64_u8(
                                vshrn_n_u16::<4>(vreinterpretq_u16_u8(nz)),
                            ));
                            if mask64 == 0 {
                                idx += 16;
                                continue;
                            }
                            idx += (mask64.trailing_zeros() >> 2) as usize;
                        }
                        let byte: u8 = *in_ptr.add(idx);
                        idx += 1;
                        let sym: usize = usize::from(*cm_ptr.add(usize::from(byte)));
                        let packed: u32 = *t_ptr.add(state + sym);
                        state = (packed & DFA_STATE_OFFSET_MASK) as usize;
                        acc |= packed;
                    }
                } else {
                    let vlo_tbl: uint8x16_t = vld1q_u8(root_start_lo.as_ptr());
                    let vhi_tbl: uint8x16_t = vld1q_u8(root_start_hi.as_ptr());
                    let v0f: uint8x16_t = vdupq_n_u8(0x0F);
                    while idx < len {
                        if state == 0 && idx + 16 <= len {
                            let chunk: uint8x16_t = vld1q_u8(in_ptr.add(idx));
                            let lo: uint8x16_t = vandq_u8(chunk, v0f);
                            let hi: uint8x16_t = vshrq_n_u8::<4>(chunk);
                            let hits: uint8x16_t =
                                vandq_u8(vqtbl1q_u8(vlo_tbl, lo), vqtbl1q_u8(vhi_tbl, hi));
                            let nz: uint8x16_t = vtstq_u8(hits, hits);
                            let mask64: u64 = vget_lane_u64::<0>(vreinterpret_u64_u8(
                                vshrn_n_u16::<4>(vreinterpretq_u16_u8(nz)),
                            ));
                            if mask64 == 0 {
                                idx += 16;
                                continue;
                            }
                            idx += (mask64.trailing_zeros() >> 2) as usize;
                        }
                        let byte: u8 = *in_ptr.add(idx);
                        idx += 1;
                        let sym: usize = usize::from(*cm_ptr.add(usize::from(byte)));
                        let packed: u32 = *t_ptr.add(state + sym);
                        state = (packed & DFA_STATE_OFFSET_MASK) as usize;
                        acc |= packed;
                    }
                }
            }
            let hints: u8 = ((acc >> DFA_HINT_SHIFT) & DFA_HINT_MASK) as u8;
            (dfa_acc_to_category(acc), hints)
        }
        #[cfg(all(target_arch = "x86_64", target_feature = "ssse3"))]
        {
            self.classify_x86_or_scalar_with_hints(ua_bytes, true)
        }
        #[cfg(not(any(
            target_arch = "aarch64",
            all(target_arch = "x86_64", target_feature = "ssse3")
        )))]
        {
            self.classify_scalar_with_hints(ua_bytes)
        }
    }

    /// Scans `ua_bytes` in a single `O(n)` pass with zero heap allocations and returns the highest-priority match.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Raw `User-Agent` header bytes.
    ///
    /// # Returns
    ///
    /// - `BotCategory` - Highest-priority matched classification (`MaliciousBot > HeadlessAutomation > VerifiedCrawler > Standard`).
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn classify(&self, ua_bytes: &[u8]) -> BotCategory {
        self.classify_with_hints(ua_bytes).0
    }
}

/// Inherent implementation of [`BotRateShard`].
impl BotRateShard {
    /// Records one hit for `key_hash` at monotonic timestamp `now_ms`, reporting whether `max_requests` was exceeded.
    ///
    /// # Arguments
    ///
    /// - `u64` - Non-zero 64-bit client digest.
    /// - `u64` - Current monotonic millisecond timestamp.
    /// - `u64` - Rate window duration in milliseconds.
    /// - `u32` - Maximum permitted requests per window.
    /// - `usize` - Maximum tracked client slots in this shard.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when the client exceeded `max_requests` inside the active window.
    #[inline(always)]
    pub(crate) fn record_hit(
        &self,
        key_hash: u64,
        now_ms: u64,
        window_ms: u64,
        max_requests: u32,
        per_shard_cap: usize,
    ) -> bool {
        let Self {
            fast_key,
            fast_state,
            entries,
        } = self;
        let fast_eligible: bool = per_shard_cap >= 2
            && key_hash != 0
            && now_ms < FAST_RATE_MAX_MS
            && max_requests <= FAST_RATE_MAX_LIMIT;
        if fast_eligible && fast_key.load(Ordering::Acquire) == key_hash {
            let cur_state: u64 = fast_state.load(Ordering::Relaxed);
            let win_start: u64 = cur_state >> FAST_RATE_WINDOW_SHIFT;
            if now_ms.saturating_sub(win_start) >= window_ms {
                fast_state.store((now_ms << FAST_RATE_WINDOW_SHIFT) | 1u64, Ordering::Relaxed);
                return false;
            }
            if (cur_state & FAST_RATE_SATURATE_BIT) != 0 {
                return true;
            }
            let prev: u64 = fast_state.fetch_add(1, Ordering::Relaxed);
            let next_cnt: u32 = ((prev & FAST_RATE_COUNT_MASK) as u32).saturating_add(1);
            return next_cnt > max_requests;
        }
        let mut guard: MutexGuard<'_, Vec<BotRateEntry>> =
            entries.lock().unwrap_or_else(PoisonError::into_inner);
        if fast_eligible && fast_key.load(Ordering::Relaxed) == 0 {
            fast_state.store((now_ms << FAST_RATE_WINDOW_SHIFT) | 1u64, Ordering::Release);
            fast_key.store(key_hash, Ordering::Release);
            return false;
        }
        let overflow_cap: usize = if per_shard_cap >= 2 && fast_key.load(Ordering::Relaxed) != 0 {
            per_shard_cap - 1
        } else {
            per_shard_cap
        };
        let mut expired_slot: Option<usize> = None;
        let mut oldest_idx: usize = 0;
        let mut oldest_ts: u64 = u64::MAX;
        for (idx, entry) in guard.iter_mut().enumerate() {
            if entry.key_hash == key_hash {
                if now_ms.saturating_sub(entry.window_start_ms) >= window_ms {
                    entry.window_start_ms = now_ms;
                    entry.count = 1;
                    return false;
                }
                entry.count = entry.count.saturating_add(1);
                return entry.count > max_requests;
            }
            if expired_slot.is_none() && now_ms.saturating_sub(entry.window_start_ms) >= window_ms {
                expired_slot = Some(idx);
            }
            if entry.window_start_ms < oldest_ts {
                oldest_ts = entry.window_start_ms;
                oldest_idx = idx;
            }
        }
        let fresh: BotRateEntry = BotRateEntry {
            key_hash,
            window_start_ms: now_ms,
            count: 1,
        };
        if let Some(slot) = expired_slot {
            guard[slot] = fresh;
        } else if guard.len() < overflow_cap {
            guard.push(fresh);
        } else {
            guard[oldest_idx] = fresh;
        }
        false
    }
}

/// Inherent implementation of [`BotGuardEngineInner`].
impl BotGuardEngineInner {
    /// Checks whether `(path, method)` is excluded from bot-guard evaluation.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    /// - `&Method` - Incoming HTTP method.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when the request must be bypassed as [`BotGuardDecision::Exempted`].
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn is_exempt(&self, path: &str, method: &Method) -> bool {
        let Self {
            allowed_methods,
            exempt_small,
            exempt_set,
            exempt_first_mask,
            min_exempt_len,
            max_exempt_len,
            exempt_prefixes,
            exempt_prefix_mask,
            has_root_exempt_prefix,
            min_exempt_prefix_len,
            include_prefixes,
            include_prefix_mask,
            has_root_include_prefix,
            min_include_prefix_len,
            has_exemption_rules,
            ..
        } = self;
        if (*allowed_methods & method_to_mask(method)) == 0 {
            return true;
        }
        if !*has_exemption_rules {
            return false;
        }
        let pb: &[u8] = path.as_bytes();
        let plen: usize = pb.len();
        if !include_prefixes.is_empty() {
            let can_match_include: bool = plen >= *min_include_prefix_len
                && (*has_root_include_prefix || mask256_has(include_prefix_mask, pb[1]));
            if !can_match_include
                || !include_prefixes
                    .iter()
                    .any(|prefix: &String| matches_segment_prefix(path, prefix.as_str()))
            {
                return true;
            }
        }
        if plen >= *min_exempt_len
            && plen <= *max_exempt_len
            && (plen < 2 || mask256_has(exempt_first_mask, pb[1]))
        {
            if let Some(set) = exempt_set {
                if set.contains(path) {
                    return true;
                }
            } else if exempt_small
                .iter()
                .any(|exact: &String| exact.len() == plen && exact.as_bytes() == pb)
            {
                return true;
            }
        }
        plen >= *min_exempt_prefix_len
            && (*has_root_exempt_prefix || mask256_has(exempt_prefix_mask, pb[1]))
            && exempt_prefixes
                .iter()
                .any(|prefix: &String| matches_segment_prefix(path, prefix.as_str()))
    }

    /// Computes composite bot risk score (`0..=100`) from category and header-anomaly bitmask.
    ///
    /// # Arguments
    ///
    /// - `BotCategory` - Classified `User-Agent` category.
    /// - `u16` - Triggered header-anomaly bitmask.
    ///
    /// # Returns
    ///
    /// - `u16` - Composite risk score clamped to `0..=100`.
    #[inline(always)]
    pub(crate) fn compute_risk_score(&self, category: BotCategory, anomaly_mask: u16) -> u16 {
        let Self {
            trust_verified_crawlers,
            weight_headless,
            weight_missing_ua,
            weight_oversized_ua,
            weight_missing_accept,
            weight_missing_accept_language,
            weight_missing_sec_fetch,
            weight_missing_sec_ch_ua,
            weight_http10_browser,
            ..
        } = self;
        if anomaly_mask == ANOMALY_NONE && category == BotCategory::Standard {
            return 0;
        }
        if category == BotCategory::MaliciousBot {
            return MAX_RISK_SCORE;
        }
        if category == BotCategory::VerifiedCrawler && *trust_verified_crawlers {
            return 0;
        }
        let mut score: u16 = if category == BotCategory::HeadlessAutomation {
            *weight_headless
        } else {
            0
        };
        if anomaly_mask == ANOMALY_NONE {
            return score.min(MAX_RISK_SCORE);
        }
        if (anomaly_mask & ANOMALY_MISSING_UA) != 0 {
            score = score.saturating_add(*weight_missing_ua);
        }
        if (anomaly_mask & ANOMALY_OVERSIZED_UA) != 0 {
            score = score.saturating_add(*weight_oversized_ua);
        }
        if (anomaly_mask & ANOMALY_MISSING_ACCEPT) != 0 {
            score = score.saturating_add(*weight_missing_accept);
        }
        if (anomaly_mask & ANOMALY_MISSING_ACCEPT_LANGUAGE) != 0 {
            score = score.saturating_add(*weight_missing_accept_language);
        }
        if (anomaly_mask & ANOMALY_MISSING_SEC_FETCH) != 0 {
            score = score.saturating_add(*weight_missing_sec_fetch);
        }
        if (anomaly_mask & ANOMALY_MISSING_SEC_CH_UA) != 0 {
            score = score.saturating_add(*weight_missing_sec_ch_ua);
        }
        if (anomaly_mask & ANOMALY_HTTP10_MODERN_BROWSER) != 0 {
            score = score.saturating_add(*weight_http10_browser);
        }
        score.min(MAX_RISK_SCORE)
    }

    /// Stamps bot classification, risk score, and anomaly mask onto configured request/response headers.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    /// - `BotAssessment` - Evaluated bot assessment.
    #[cold]
    #[inline(never)]
    pub(crate) fn apply_tag_headers(&self, ctx: &mut Context, assessment: BotAssessment) {
        let Self {
            tag_request_headers,
            tag_response_headers,
            category_header,
            score_header,
            anomalies_header,
            category_header_lower,
            score_header_lower,
            anomalies_header_lower,
            ..
        } = self;
        if !*tag_request_headers && !*tag_response_headers {
            return;
        }
        let cat_label: &str = assessment.get_category().as_label();
        let score_str: &str = score_label(assessment.get_risk_score());
        let mut mask_buf: [u8; 6] = [0; 6];
        let mask_str: &str = format_anomalies_stack(assessment.get_anomaly_mask(), &mut mask_buf);
        if *tag_request_headers {
            let req: &mut Request = ctx.get_mut_request();
            set_request_header_lower_reused(req, category_header_lower.as_str(), cat_label);
            set_request_header_lower_reused(req, score_header_lower.as_str(), score_str);
            set_request_header_lower_reused(req, anomalies_header_lower.as_str(), mask_str);
        }
        if *tag_response_headers {
            ctx.get_mut_response().set_headers_batch(&[
                (category_header.as_str(), cat_label),
                (score_header.as_str(), score_str),
                (anomalies_header.as_str(), mask_str),
            ]);
        }
    }
}

/// Inherent implementation of [`BotGuardEngine`].
impl BotGuardEngine {
    /// Validates and compiles `config` into an immutable zero-allocation-hot-path [`BotGuardEngine`].
    ///
    /// # Arguments
    ///
    /// - `BotGuardConfig` - Bot mitigation, signature, scoring, rate-tracking, and scoping configuration.
    ///
    /// # Returns
    ///
    /// - `Result<Self, BotGuardError>` - Compiled engine handle or validation error.
    pub fn compile(config: BotGuardConfig) -> Result<Self, BotGuardError> {
        let threshold: u16 = config.get_risk_threshold();
        let rate_max: u32 = config.get_rate_max_requests();
        let rate_window: u64 = config.get_rate_window_ms();
        let max_clients: usize = config.get_max_tracked_clients();
        if threshold == 0
            || threshold > MAX_RISK_SCORE
            || (rate_max > 0 && (rate_window == 0 || max_clients == 0))
        {
            return Err(BotGuardError::InvalidThreshold);
        }
        for name in [
            config.get_category_header().as_str(),
            config.get_score_header().as_str(),
            config.get_anomalies_header().as_str(),
        ] {
            if !is_valid_header_name(name) {
                return Err(BotGuardError::InvalidHeaderName(name.to_owned()));
            }
        }
        let reject_ct: &str = config.get_reject_content_type().as_str();
        if !is_valid_header_value_bytes(reject_ct.as_bytes()) {
            return Err(BotGuardError::InvalidHeaderValue(reject_ct.to_owned()));
        }
        let mut normalized_exempt_paths: Vec<String> =
            Vec::with_capacity(config.get_exempt_paths().len());
        for raw in config.get_exempt_paths() {
            normalized_exempt_paths.push(normalize_route_path(raw)?);
        }
        let mut normalized_exempt_prefixes: Vec<String> =
            Vec::with_capacity(config.get_exempt_prefixes().len());
        for raw in config.get_exempt_prefixes() {
            normalized_exempt_prefixes.push(normalize_route_path(raw)?);
        }
        let mut normalized_include_prefixes: Vec<String> =
            Vec::with_capacity(config.get_include_prefixes().len());
        for raw in config.get_include_prefixes() {
            normalized_include_prefixes.push(normalize_route_path(raw)?);
        }
        let mut patterns: Vec<(String, u8)> = Vec::new();
        if config.get_enable_builtin_crawlers() {
            for pat in BUILTIN_VERIFIED_CRAWLERS {
                patterns.push((pat.to_owned(), DFA_CLASS_VERIFIED));
            }
        }
        for pat in config.get_custom_allow_crawlers() {
            if !pat.is_empty() {
                patterns.push((pat.to_ascii_lowercase(), DFA_CLASS_VERIFIED));
            }
        }
        if config.get_enable_builtin_headless() {
            for pat in BUILTIN_HEADLESS_AUTOMATION {
                patterns.push((pat.to_owned(), DFA_CLASS_HEADLESS));
            }
        }
        for pat in config.get_custom_headless_bots() {
            if !pat.is_empty() {
                patterns.push((pat.to_ascii_lowercase(), DFA_CLASS_HEADLESS));
            }
        }
        if config.get_enable_builtin_malicious() {
            for pat in BUILTIN_MALICIOUS_BOTS {
                patterns.push((pat.to_owned(), DFA_CLASS_MALICIOUS));
            }
        }
        for pat in config.get_custom_deny_bots() {
            if !pat.is_empty() {
                patterns.push((pat.to_ascii_lowercase(), DFA_CLASS_MALICIOUS));
            }
        }
        let ua_dfa: UaDfa = compile_ua_dfa(&patterns);
        let has_exemption_rules: bool = !normalized_exempt_paths.is_empty()
            || !normalized_exempt_prefixes.is_empty()
            || !normalized_include_prefixes.is_empty();
        let mut exempt_first_mask: [u64; 4] = [0u64; 4];
        let mut min_exempt_len: usize = usize::MAX;
        let mut max_exempt_len: usize = 0;
        for path in &normalized_exempt_paths {
            let pb: &[u8] = path.as_bytes();
            if pb.len() < min_exempt_len {
                min_exempt_len = pb.len();
            }
            if pb.len() > max_exempt_len {
                max_exempt_len = pb.len();
            }
            if pb.len() >= 2 {
                mask256_set(&mut exempt_first_mask, pb[1]);
            }
        }
        let mut exempt_prefix_mask: [u64; 4] = [0u64; 4];
        let mut has_root_exempt_prefix: bool = false;
        let mut min_exempt_prefix_len: usize = usize::MAX;
        for prefix in &normalized_exempt_prefixes {
            let pb: &[u8] = prefix.as_bytes();
            min_exempt_prefix_len = min_exempt_prefix_len.min(pb.len());
            if pb.len() == 1 {
                has_root_exempt_prefix = true;
            } else {
                mask256_set(&mut exempt_prefix_mask, pb[1]);
            }
        }
        let mut include_prefix_mask: [u64; 4] = [0u64; 4];
        let mut has_root_include_prefix: bool = false;
        let mut min_include_prefix_len: usize = usize::MAX;
        for prefix in &normalized_include_prefixes {
            let pb: &[u8] = prefix.as_bytes();
            min_include_prefix_len = min_include_prefix_len.min(pb.len());
            if pb.len() == 1 {
                has_root_include_prefix = true;
            } else {
                mask256_set(&mut include_prefix_mask, pb[1]);
            }
        }
        let (exempt_small, exempt_set): CompiledExemptPaths =
            if normalized_exempt_paths.len() > EXEMPT_SET_THRESHOLD {
                let mut set: HashSetXxHash3_64<String> =
                    HashSetXxHash3_64Factory::hash_set_xx_hash3_64();
                for path in normalized_exempt_paths {
                    set.insert(path);
                }
                (Box::new([]), Some(set))
            } else {
                (normalized_exempt_paths.into_boxed_slice(), None)
            };
        let retry_secs: u64 = rate_window.div_ceil(1000).max(1);
        let retry_after_secs: String = retry_secs.to_string();
        let (prebuilt_block_wire, prebuilt_block_head_wire): FrozenWirePair =
            build_frozen_reject_wires(
                HttpStatus::Forbidden,
                reject_ct,
                config.get_block_body(),
                None,
            );
        let (prebuilt_rate_wire, prebuilt_rate_head_wire): FrozenWirePair =
            build_frozen_reject_wires(
                HttpStatus::TooManyRequests,
                reject_ct,
                config.get_rate_limit_body(),
                Some(retry_after_secs.as_str()),
            );
        let per_shard_cap: usize = max_clients.div_ceil(RATE_SHARD_COUNT).max(1);
        let rate_shards: Box<[BotRateShard; RATE_SHARD_COUNT]> =
            Box::new(from_fn(|_: usize| BotRateShard {
                fast_key: AtomicU64::new(0),
                fast_state: AtomicU64::new(0),
                entries: Mutex::new(Vec::new()),
            }));
        let telemetry: Box<[BotTelemetryStripe; TELEMETRY_STRIPE_COUNT]> =
            Box::new(from_fn(|_: usize| BotTelemetryStripe::default()));
        Ok(Self {
            inner: Arc::new(BotGuardEngineInner {
                mode: config.get_mode(),
                trust_verified_crawlers: config.get_trust_verified_crawlers(),
                ua_dfa,
                max_ua_len: config.get_max_ua_len(),
                risk_threshold: threshold,
                weight_headless: config.get_weight_headless(),
                weight_missing_ua: config.get_weight_missing_ua(),
                weight_oversized_ua: config.get_weight_oversized_ua(),
                weight_missing_accept: config.get_weight_missing_accept(),
                weight_missing_accept_language: config.get_weight_missing_accept_language(),
                weight_missing_sec_fetch: config.get_weight_missing_sec_fetch(),
                weight_missing_sec_ch_ua: config.get_weight_missing_sec_ch_ua(),
                weight_http10_browser: config.get_weight_http10_browser(),
                rate_window_ms: rate_window,
                rate_max_requests: rate_max,
                per_shard_cap,
                trust_proxy_headers: config.get_trust_proxy_headers(),
                rate_shards,
                tag_request_headers: config.get_tag_request_headers(),
                tag_response_headers: config.get_tag_response_headers(),
                category_header: config.get_category_header().clone(),
                score_header: config.get_score_header().clone(),
                anomalies_header: config.get_anomalies_header().clone(),
                category_header_lower: config.get_category_header().to_ascii_lowercase(),
                score_header_lower: config.get_score_header().to_ascii_lowercase(),
                anomalies_header_lower: config.get_anomalies_header().to_ascii_lowercase(),
                has_exemption_rules,
                exempt_small,
                exempt_set,
                exempt_first_mask,
                min_exempt_len,
                max_exempt_len,
                exempt_prefixes: normalized_exempt_prefixes.into_boxed_slice(),
                exempt_prefix_mask,
                has_root_exempt_prefix,
                min_exempt_prefix_len,
                include_prefixes: normalized_include_prefixes.into_boxed_slice(),
                include_prefix_mask,
                has_root_include_prefix,
                min_include_prefix_len,
                allowed_methods: config.get_allowed_methods(),
                reject_content_type: reject_ct.to_owned(),
                block_body: config.get_block_body().clone(),
                rate_limit_body: config.get_rate_limit_body().clone(),
                retry_after_secs,
                prebuilt_block_wire,
                prebuilt_block_head_wire,
                prebuilt_rate_wire,
                prebuilt_rate_head_wire,
                telemetry,
            }),
        })
    }

    /// Directly classifies a `User-Agent` byte slice through the compiled Aho-Corasick DFA.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Raw `User-Agent` bytes.
    ///
    /// # Returns
    ///
    /// - `BotCategory` - Zero-allocation `O(n)` classification result.
    #[inline(always)]
    pub fn classify_user_agent(&self, user_agent: &[u8]) -> BotCategory {
        let Self { inner } = self;
        inner.ua_dfa.classify(user_agent)
    }

    /// Evaluates `User-Agent` DFA, header anomalies, behavioral rate tracking, and enforcement policy.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active Hyperlane stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `BotAssessment` - Computed category, risk score, anomaly mask, and decision.
    pub fn evaluate(&self, stream: &mut Stream, ctx: &mut Context) -> BotAssessment {
        let Self { inner } = self;
        let stripe: &BotTelemetryStripe = current_telemetry_stripe(&inner.telemetry);
        stripe.evaluated.fetch_add(1, Ordering::Relaxed);
        let path: &str = ctx.get_request().get_path().as_str();
        let method: &Method = ctx.get_request().get_method();
        if inner.is_exempt(path, method) {
            stripe.exempted.fetch_add(1, Ordering::Relaxed);
            return BotAssessment {
                category: BotCategory::Standard,
                risk_score: 0,
                anomaly_mask: ANOMALY_NONE,
                decision: BotGuardDecision::Exempted,
            };
        }
        let need_proxy: bool = inner.rate_max_requests > 0 && inner.trust_proxy_headers;
        let scanned: ScannedBotHeaders<'_> =
            scan_bot_headers(ctx.get_request().get_headers(), need_proxy);
        let (category, ua_hints): (BotCategory, u8) = match scanned.user_agent {
            Some(ua) => inner.ua_dfa.classify_with_hints(ua.as_bytes()),
            None => (BotCategory::Standard, 0),
        };
        match category {
            BotCategory::VerifiedCrawler => {
                stripe.verified_crawlers.fetch_add(1, Ordering::Relaxed);
            }
            BotCategory::MaliciousBot => {
                stripe.malicious_bots.fetch_add(1, Ordering::Relaxed);
            }
            BotCategory::HeadlessAutomation => {
                stripe.headless_bots.fetch_add(1, Ordering::Relaxed);
            }
            BotCategory::Standard => {}
        }
        let mut anomaly_mask: u16 = compute_header_anomalies_from_scan(
            ctx.get_request(),
            &scanned,
            inner.max_ua_len,
            ua_hints,
        );
        if anomaly_mask != ANOMALY_NONE {
            stripe.header_anomalies.fetch_add(1, Ordering::Relaxed);
        }
        let mut risk_score: u16 = inner.compute_risk_score(category, anomaly_mask);
        let mut rate_exceeded: bool = false;
        let bypass_rate: bool =
            category == BotCategory::VerifiedCrawler && inner.trust_verified_crawlers;
        if inner.rate_max_requests > 0 && !bypass_rate {
            let has_proxy_hint: bool = scanned
                .x_forwarded_for
                .is_some_and(|v: &str| !v.trim_ascii().is_empty())
                || scanned
                    .x_real_ip
                    .is_some_and(|v: &str| !v.trim_ascii().is_empty());
            let peer_addr: Option<SocketAddr> = if has_proxy_hint {
                None
            } else {
                stream.get_peer_addr().ok()
            };
            let key_hash: u64 = compute_client_key_hash_from_scan(
                peer_addr,
                scanned.x_forwarded_for,
                scanned.x_real_ip,
            );
            let shard_idx: usize = (key_hash as usize) & RATE_SHARD_MASK;
            let now_ms: u64 = monotonic_millis();
            if inner.rate_shards[shard_idx].record_hit(
                key_hash,
                now_ms,
                inner.rate_window_ms,
                inner.rate_max_requests,
                inner.per_shard_cap,
            ) {
                rate_exceeded = true;
                anomaly_mask |= ANOMALY_RATE_EXCEEDED;
                risk_score = MAX_RISK_SCORE;
            }
        }
        let is_violation: bool = rate_exceeded || risk_score >= inner.risk_threshold;
        let decision: BotGuardDecision = match inner.mode {
            BotGuardMode::Block => {
                if rate_exceeded {
                    stripe.rate_limited.fetch_add(1, Ordering::Relaxed);
                    BotGuardDecision::RateLimited
                } else if is_violation {
                    stripe.blocked.fetch_add(1, Ordering::Relaxed);
                    BotGuardDecision::Blocked
                } else {
                    stripe.allowed.fetch_add(1, Ordering::Relaxed);
                    BotGuardDecision::Allowed
                }
            }
            BotGuardMode::TagHeader => {
                stripe.tagged.fetch_add(1, Ordering::Relaxed);
                stripe.allowed.fetch_add(1, Ordering::Relaxed);
                BotGuardDecision::Tagged
            }
            BotGuardMode::Monitor => {
                if is_violation {
                    stripe.monitored.fetch_add(1, Ordering::Relaxed);
                    BotGuardDecision::Monitored
                } else {
                    stripe.allowed.fetch_add(1, Ordering::Relaxed);
                    BotGuardDecision::Allowed
                }
            }
        };
        let assessment: BotAssessment = BotAssessment {
            category,
            risk_score,
            anomaly_mask,
            decision,
        };
        if inner.mode == BotGuardMode::TagHeader {
            inner.apply_tag_headers(ctx, assessment);
        }
        if let Some(slot) =
            find_attr_slot_mut(ctx.get_mut_attributes(), ATTR_BOT_GUARD_ASSESSMENT_MAP_KEY)
            && let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<BotAssessment>()
        {
            *existing = assessment;
        } else {
            let _: Option<ArcAnySendSync> = ctx.get_mut_attributes().insert(
                ATTR_BOT_GUARD_ASSESSMENT_MAP_KEY.to_owned(),
                Arc::new(assessment),
            );
        }
        assessment
    }

    /// Sends the prebuilt `403 Forbidden` or `429 Too Many Requests` rejection wire response onto `stream`.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active Hyperlane stream.
    /// - `&mut Context` - Active Hyperlane request context.
    /// - `BotGuardDecision` - Blocking decision (`Blocked` or `RateLimited`).
    pub async fn send_reject_response(
        &self,
        stream: &mut Stream,
        ctx: &mut Context,
        decision: BotGuardDecision,
    ) {
        let Self { inner } = self;
        let is_head: bool = ctx.get_request().get_method().is_head();
        let is_rate_limit: bool = decision == BotGuardDecision::RateLimited;
        if ctx.get_request().get_version().is_http1_1() {
            let wire: &[u8] = if is_rate_limit {
                if is_head {
                    inner.prebuilt_rate_head_wire.as_slice()
                } else {
                    inner.prebuilt_rate_wire.as_slice()
                }
            } else if is_head {
                inner.prebuilt_block_head_wire.as_slice()
            } else {
                inner.prebuilt_block_wire.as_slice()
            };
            let _: Result<(), ResponseError> = stream.try_send(wire).await;
            return;
        }
        let status: HttpStatus = if is_rate_limit {
            HttpStatus::TooManyRequests
        } else {
            HttpStatus::Forbidden
        };
        let body: &[u8] = if is_rate_limit {
            inner.rate_limit_body.as_slice()
        } else {
            inner.block_body.as_slice()
        };
        let resp: &mut Response = ctx.get_mut_response();
        resp.set_status_code(status.code())
            .set_header(CONTENT_TYPE, inner.reject_content_type.as_str())
            .set_body(body);
        if is_rate_limit {
            resp.set_header(RETRY_AFTER, inner.retry_after_secs.as_str());
        }
        let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
    }

    /// Aggregates a point-in-time telemetry snapshot across all 32 cache-line-aligned atomic stripes.
    ///
    /// # Returns
    ///
    /// - `BotGuardMetricsSnapshot` - Aggregated request, classification, and mitigation counters.
    pub fn metrics(&self) -> BotGuardMetricsSnapshot {
        let Self { inner } = self;
        let mut snap: BotGuardMetricsSnapshot = BotGuardMetricsSnapshot::default();
        for stripe in inner.telemetry.iter() {
            snap.evaluated += stripe.evaluated.load(Ordering::Relaxed);
            snap.allowed += stripe.allowed.load(Ordering::Relaxed);
            snap.blocked += stripe.blocked.load(Ordering::Relaxed);
            snap.rate_limited += stripe.rate_limited.load(Ordering::Relaxed);
            snap.monitored += stripe.monitored.load(Ordering::Relaxed);
            snap.tagged += stripe.tagged.load(Ordering::Relaxed);
            snap.exempted += stripe.exempted.load(Ordering::Relaxed);
            snap.verified_crawlers += stripe.verified_crawlers.load(Ordering::Relaxed);
            snap.malicious_bots += stripe.malicious_bots.load(Ordering::Relaxed);
            snap.headless_bots += stripe.headless_bots.load(Ordering::Relaxed);
            snap.header_anomalies += stripe.header_anomalies.load(Ordering::Relaxed);
        }
        snap
    }
}

/// Inherent implementation of [`BotGuardPlugin`].
impl BotGuardPlugin {
    /// Compiles `config` and installs the process-wide [`BotGuardEngine`] once for [`BotGuardHook`].
    ///
    /// # Arguments
    ///
    /// - `BotGuardConfig` - Bot mitigation configuration.
    ///
    /// # Returns
    ///
    /// - `Result<BotGuardEngine, BotGuardError>` - Installed engine handle, or validation/duplicate error.
    pub fn init(config: BotGuardConfig) -> Result<BotGuardEngine, BotGuardError> {
        let engine: BotGuardEngine = BotGuardEngine::compile(config)?;
        BOT_GUARD_ENGINE
            .set(engine.clone())
            .map_err(|_| BotGuardError::AlreadyInitialized)?;
        Ok(engine)
    }

    /// Returns a cloned handle to the globally installed [`BotGuardEngine`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<BotGuardEngine>` - Global engine handle, or `None`.
    #[inline(always)]
    pub fn engine() -> Option<BotGuardEngine> {
        BOT_GUARD_ENGINE.get().cloned()
    }

    /// Returns the aggregated metrics snapshot of the globally installed [`BotGuardEngine`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<BotGuardMetricsSnapshot>` - Global telemetry snapshot, or `None`.
    pub fn metrics() -> Option<BotGuardMetricsSnapshot> {
        BOT_GUARD_ENGINE.get().map(BotGuardEngine::metrics)
    }

    /// Reads the [`BotAssessment`] stored in `ctx` under [`ATTR_BOT_GUARD_ASSESSMENT`], if present.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<BotAssessment>` - Stored bot assessment, or `None`.
    pub fn get_assessment(ctx: &Context) -> Option<BotAssessment> {
        find_attr_ref(ctx.get_attributes(), ATTR_BOT_GUARD_ASSESSMENT_MAP_KEY)
            .and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<BotAssessment>())
            .copied()
    }
}

/// Implements [`ServerHook`] for [`BotGuardHook`] with a zero-future synchronous fast path.
impl ServerHook for BotGuardHook {
    /// Evaluates bot policy synchronously without allocating a future whenever the plugin is
    /// uninitialized, exempted, allowed, tagged, or monitored.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active Hyperlane stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when permitted, or `None` to asynchronously emit `403`/`429`.
    #[inline(always)]
    fn try_handle_sync(stream: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(engine) = BOT_GUARD_ENGINE.get() else {
            return Some(Status::Continue);
        };
        let assessment: BotAssessment = engine.evaluate(stream, ctx);
        if matches!(
            assessment.get_decision(),
            BotGuardDecision::Blocked | BotGuardDecision::RateLimited
        ) {
            None
        } else {
            Some(Status::Continue)
        }
    }

    /// Constructs [`BotGuardHook`] for async rejection delivery.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active Hyperlane stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Sends the frozen `403`/`429` or structured HTTP/2/HTTP/3 rejection response and terminates the pipeline.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Active Hyperlane stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Reject` after sending rejection bytes, or `Status::Continue` when permitted.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(engine) = BOT_GUARD_ENGINE.get() else {
            return Status::Continue;
        };
        let decision: BotGuardDecision = match BotGuardPlugin::get_assessment(ctx) {
            Some(existing)
                if matches!(
                    existing.get_decision(),
                    BotGuardDecision::Blocked | BotGuardDecision::RateLimited
                ) =>
            {
                existing.get_decision()
            }
            _ => engine.evaluate(stream, ctx).get_decision(),
        };
        if matches!(
            decision,
            BotGuardDecision::Blocked | BotGuardDecision::RateLimited
        ) {
            engine.send_reject_response(stream, ctx, decision).await;
            return Status::Reject;
        }
        Status::Continue
    }
}
