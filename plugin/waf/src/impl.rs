use super::*;

/// Implements [`Display`] for [`WafCategory`].
impl Display for WafCategory {
    /// Formats the threat category as a stable lowercase label.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Destination formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting result.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let label: &str = match self {
            Self::SqlInjection => LABEL_CATEGORY_SQLI,
            Self::CrossSiteScripting => LABEL_CATEGORY_XSS,
            Self::PathTraversal => LABEL_CATEGORY_TRAVERSAL,
            Self::CommandInjection => LABEL_CATEGORY_CMDI,
            Self::SsrfOrXxe => LABEL_CATEGORY_SSRF_XXE,
            Self::ScannerUserAgent => LABEL_CATEGORY_SCANNER_UA,
            Self::Custom => LABEL_CATEGORY_CUSTOM,
        };
        f.write_str(label)
    }
}

/// Implements [`Display`] for [`WafLocation`].
impl Display for WafLocation {
    /// Formats the matched request component as a stable lowercase label.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Destination formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting result.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let label: &str = match self {
            Self::Path => LABEL_LOCATION_PATH,
            Self::Query => LABEL_LOCATION_QUERY,
            Self::Header => LABEL_LOCATION_HEADER,
            Self::UserAgent => LABEL_LOCATION_USER_AGENT,
            Self::Body => LABEL_LOCATION_BODY,
        };
        f.write_str(label)
    }
}

/// Inherent constructors for [`WafRule`].
impl WafRule {
    /// Creates a new signature rule.
    ///
    /// # Arguments
    ///
    /// - `I` - Rule identifier convertible into `String`.
    /// - `P` - Case-insensitive substring pattern convertible into `String`.
    /// - `WafCategory` - Threat category assigned to this rule.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed WAF signature rule.
    pub fn new<I, P>(id: I, pattern: P, category: WafCategory) -> Self
    where
        I: Into<String>,
        P: Into<String>,
    {
        Self {
            id: id.into(),
            pattern: pattern.into(),
            category,
        }
    }
}

/// Implements [`Default`] for [`WafConfig`].
impl Default for WafConfig {
    /// Returns a production-hardened [`WafConfig`] with all built-in rule categories enabled in [`WafMode::Block`].
    ///
    /// # Returns
    ///
    /// - `Self` - Default WAF configuration.
    fn default() -> Self {
        Self {
            mode: WafMode::Block,
            enable_sqli: true,
            enable_xss: true,
            enable_path_traversal: true,
            enable_cmd_injection: true,
            enable_ssrf_xxe: true,
            enable_scanner_ua: true,
            inspect_path: true,
            inspect_query: true,
            inspect_headers: true,
            inspect_body: true,
            max_body_inspect_bytes: DEFAULT_MAX_BODY_INSPECT_BYTES,
            exempt_paths: Vec::new(),
            exempt_prefixes: Vec::new(),
            custom_rules: Vec::new(),
            reject_status: HttpStatus::Forbidden,
            reject_content_type: DEFAULT_WAF_REJECT_CONTENT_TYPE.to_owned(),
            reject_body: DEFAULT_WAF_REJECT_BODY.to_vec(),
        }
    }
}

/// Inherent fluent builders for [`WafConfig`].
impl WafConfig {
    /// Sets the enforcement mode (`Block` or `Monitor`).
    ///
    /// # Arguments
    ///
    /// - `WafMode` - Target enforcement mode.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_mode(mut self, mode: WafMode) -> Self {
        self.set_mode(mode);
        self
    }

    /// Enables or disables built-in SQL injection signatures.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to include SQL injection signatures.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_sqli(mut self, enabled: bool) -> Self {
        self.set_enable_sqli(enabled);
        self
    }

    /// Enables or disables built-in cross-site scripting signatures.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to include XSS signatures.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_xss(mut self, enabled: bool) -> Self {
        self.set_enable_xss(enabled);
        self
    }

    /// Enables or disables built-in path traversal and LFI signatures.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to include path traversal signatures.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_path_traversal(mut self, enabled: bool) -> Self {
        self.set_enable_path_traversal(enabled);
        self
    }

    /// Enables or disables built-in OS command injection signatures.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to include command injection signatures.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_cmd_injection(mut self, enabled: bool) -> Self {
        self.set_enable_cmd_injection(enabled);
        self
    }

    /// Enables or disables built-in SSRF, XXE, and template/JNDI signatures.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to include SSRF/XXE signatures.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_ssrf_xxe(mut self, enabled: bool) -> Self {
        self.set_enable_ssrf_xxe(enabled);
        self
    }

    /// Enables or disables built-in scanner `User-Agent` signatures.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to include scanner `User-Agent` signatures.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_scanner_ua(mut self, enabled: bool) -> Self {
        self.set_enable_scanner_ua(enabled);
        self
    }

    /// Enables or disables inspection of request paths.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to inspect request paths.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_inspect_path(mut self, enabled: bool) -> Self {
        self.set_inspect_path(enabled);
        self
    }

    /// Enables or disables inspection of query parameter keys and values.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to inspect query parameters.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_inspect_query(mut self, enabled: bool) -> Self {
        self.set_inspect_query(enabled);
        self
    }

    /// Enables or disables inspection of request headers.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to inspect request headers.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_inspect_headers(mut self, enabled: bool) -> Self {
        self.set_inspect_headers(enabled);
        self
    }

    /// Enables or disables inspection of request bodies.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to inspect request bodies.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_inspect_body(mut self, enabled: bool) -> Self {
        self.set_inspect_body(enabled);
        self
    }

    /// Sets the maximum number of leading request body bytes scanned (`0` scans the entire body).
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum body bytes to inspect.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_max_body_inspect_bytes(mut self, limit: usize) -> Self {
        self.set_max_body_inspect_bytes(limit);
        self
    }

    /// Adds an exact request path exempt from WAF inspection.
    ///
    /// # Arguments
    ///
    /// - `P` - Exact request path convertible into `String`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_exempt_path<P>(mut self, path: P) -> Self
    where
        P: Into<String>,
    {
        self.get_mut_exempt_paths().push(path.into());
        self
    }

    /// Adds a segment-bounded path prefix exempt from WAF inspection.
    ///
    /// # Arguments
    ///
    /// - `P` - Route prefix convertible into `String`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_exempt_prefix<P>(mut self, prefix: P) -> Self
    where
        P: Into<String>,
    {
        self.get_mut_exempt_prefixes().push(prefix.into());
        self
    }

    /// Appends a custom signature rule to the primary payload DFA.
    ///
    /// # Arguments
    ///
    /// - `WafRule` - Custom WAF signature rule.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_custom_rule(mut self, rule: WafRule) -> Self {
        self.get_mut_custom_rules().push(rule);
        self
    }

    /// Overrides the HTTP status, `Content-Type`, and body emitted on blocked requests.
    ///
    /// # Arguments
    ///
    /// - `HttpStatus` - Rejection HTTP status code.
    /// - `C` - Rejection `Content-Type` header value.
    /// - `B` - Rejection response body bytes.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_reject_response<C, B>(
        mut self,
        status: HttpStatus,
        content_type: C,
        body: B,
    ) -> Self
    where
        C: Into<String>,
        B: Into<Vec<u8>>,
    {
        self.set_reject_status(status);
        self.set_reject_content_type(content_type.into());
        self.set_reject_body(body.into());
        self
    }
}

/// Inherent compilation and zero-allocation DFA matching for [`AhoCorasickDfa`].
impl AhoCorasickDfa {
    /// Compiles a list of `(rule_id, pattern, category)` entries into an alphabet-compressed flat-table DFA.
    ///
    /// # Arguments
    ///
    /// - `&[(String, String, WafCategory)]` - Source rules to compile (empty patterns are ignored).
    ///
    /// # Returns
    ///
    /// - `Self` - Compiled L1-friendly flat-table Aho-Corasick DFA.
    pub(crate) fn compile(entries: &[(String, String, WafCategory)]) -> Self {
        let mut class_map: [u8; 256] = [0u8; 256];
        let mut next_class: u8 = 1;
        let mut rules: Vec<CompiledRuleMeta> = Vec::new();
        let mut patterns: Vec<Vec<u8>> = Vec::new();
        for (id, pattern, category) in entries.iter() {
            if pattern.is_empty() {
                continue;
            }
            let mut folded: Vec<u8> = Vec::with_capacity(pattern.len());
            for &byte in pattern.as_bytes() {
                let lower: u8 = byte.to_ascii_lowercase();
                if class_map[usize::from(lower)] == 0 {
                    let assigned: u8 = next_class;
                    next_class = next_class.saturating_add(1);
                    class_map[usize::from(lower)] = assigned;
                    let upper: u8 = lower.to_ascii_uppercase();
                    class_map[usize::from(upper)] = assigned;
                }
                folded.push(lower);
            }
            rules.push(CompiledRuleMeta {
                id: id.clone(),
                category: *category,
            });
            patterns.push(folded);
        }
        let stride: usize = usize::from(next_class);
        if patterns.is_empty() {
            return Self {
                use_teddy: false,
                teddy_b0_lo: [0u8; 16],
                teddy_b0_hi: [0u8; 16],
                teddy_b1_lo: [0u8; 16],
                teddy_b1_hi: [0u8; 16],
                root_start_lo: [0u8; 16],
                root_start_hi: [0u8; 16],
                class_map,
                stride,
                transitions: vec![0u32; stride].into_boxed_slice(),
                outputs: vec![NO_MATCH].into_boxed_slice(),
                rules: Vec::new().into_boxed_slice(),
            };
        }
        let mut transitions: Vec<u32> = vec![0u32; stride];
        let mut outputs: Vec<u32> = vec![NO_MATCH];
        for (rule_idx, pat) in patterns.iter().enumerate() {
            let mut state: usize = 0;
            for &byte in pat.iter() {
                let cls: usize = usize::from(class_map[usize::from(byte)]);
                let slot: usize = state * stride + cls;
                let mut next: usize = transitions[slot] as usize;
                if next == 0 {
                    next = outputs.len();
                    transitions[slot] = next as u32;
                    transitions.resize((next + 1) * stride, 0u32);
                    outputs.push(NO_MATCH);
                }
                state = next;
            }
            if outputs[state] == NO_MATCH {
                outputs[state] = rule_idx as u32;
            }
        }
        let num_states: usize = outputs.len();
        let mut fail: Vec<usize> = vec![0usize; num_states];
        let mut queue: VecDeque<usize> = VecDeque::with_capacity(num_states);
        for &child_u32 in &transitions[1..stride] {
            let child: usize = child_u32 as usize;
            if child != 0 {
                queue.push_back(child);
            }
        }
        while let Some(state) = queue.pop_front() {
            let f_state: usize = fail[state];
            if outputs[state] == NO_MATCH {
                outputs[state] = outputs[f_state];
            }
            let row_offset: usize = state * stride;
            let fail_row_offset: usize = f_state * stride;
            for cls in 0..stride {
                let child: usize = transitions[row_offset + cls] as usize;
                let fallback: u32 = transitions[fail_row_offset + cls];
                if child != 0 {
                    fail[child] = fallback as usize;
                    queue.push_back(child);
                } else {
                    transitions[row_offset + cls] = fallback;
                }
            }
        }
        for slot in &mut transitions {
            let next_state: usize = *slot as usize;
            let row_offset: u32 = (next_state * stride) as u32;
            let accept_flag: u32 = if outputs[next_state] != NO_MATCH {
                WAF_ACCEPT_BIT
            } else {
                0
            };
            *slot = row_offset | accept_flag;
        }
        let mut root_start_lo: [u8; 16] = [0u8; 16];
        let mut root_start_hi: [u8; 16] = [1, 2, 4, 8, 16, 32, 64, 128, 0, 0, 0, 0, 0, 0, 0, 0];
        for (byte_val, &cls_u8) in class_map.iter().enumerate() {
            let cls: usize = usize::from(cls_u8);
            if transitions[cls] != 0 {
                let lo: usize = byte_val & 0x0F;
                let hi: usize = byte_val >> 4;
                if hi < 8 {
                    root_start_lo[lo] |= 1u8 << hi;
                } else {
                    root_start_lo[lo] = 0xFF;
                    root_start_hi[hi] = 0xFF;
                }
            }
        }
        let use_teddy: bool = patterns.iter().all(|pat: &Vec<u8>| pat.len() >= 2);
        let mut teddy_b0_lo: [u8; 16] = [0u8; 16];
        let mut teddy_b0_hi: [u8; 16] = [0u8; 16];
        let mut teddy_b1_lo: [u8; 16] = [0u8; 16];
        let mut teddy_b1_hi: [u8; 16] = [0u8; 16];
        if use_teddy {
            let mut seen_bigrams: Vec<(u8, u8)> = Vec::new();
            for pat in &patterns {
                let f0: u8 = pat[0] | 0x20;
                let f1: u8 = pat[1] | 0x20;
                if !seen_bigrams.contains(&(f0, f1)) {
                    let bucket_bit: u8 = 1u8 << (seen_bigrams.len() & 7);
                    seen_bigrams.push((f0, f1));
                    teddy_b0_lo[(f0 & 0x0F) as usize] |= bucket_bit;
                    teddy_b0_hi[(f0 >> 4) as usize] |= bucket_bit;
                    teddy_b1_lo[(f1 & 0x0F) as usize] |= bucket_bit;
                    teddy_b1_hi[(f1 >> 4) as usize] |= bucket_bit;
                }
            }
        }
        Self {
            use_teddy,
            teddy_b0_lo,
            teddy_b0_hi,
            teddy_b1_lo,
            teddy_b1_hi,
            root_start_lo,
            root_start_hi,
            class_map,
            stride,
            transitions: transitions.into_boxed_slice(),
            outputs: outputs.into_boxed_slice(),
            rules: rules.into_boxed_slice(),
        }
    }

    /// Reports whether this DFA contains zero compiled signatures.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when no patterns are compiled.
    #[inline(always)]
    pub(crate) fn is_empty(&self) -> bool {
        let Self { rules, .. } = self;
        rules.is_empty()
    }

    /// Returns the number of compiled signatures in this DFA.
    ///
    /// # Returns
    ///
    /// - `usize` - Signature count.
    #[inline(always)]
    pub(crate) fn rule_count(&self) -> usize {
        let Self { rules, .. } = self;
        rules.len()
    }

    /// Returns the total number of DFA states in this automaton.
    ///
    /// # Returns
    ///
    /// - `usize` - DFA state count.
    #[inline(always)]
    pub(crate) fn state_count(&self) -> usize {
        let Self { outputs, .. } = self;
        outputs.len()
    }

    /// Scans `input` from byte offset `start_idx` using streaming percent-decoding and `+`-to-space decoding.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Full input byte slice.
    /// - `usize` - Starting byte offset where `state == 0`.
    /// - `bool` - Whether `+` is decoded as ASCII space (`true` for query components).
    ///
    /// # Returns
    ///
    /// - `Option<&CompiledRuleMeta>` - First matched rule metadata, if any.
    #[cold]
    #[inline(never)]
    fn find_decoded_streaming_from(
        &self,
        input: &[u8],
        mut idx: usize,
        decode_plus: bool,
    ) -> Option<&CompiledRuleMeta> {
        let Self {
            class_map,
            stride,
            transitions,
            outputs,
            rules,
            ..
        } = self;
        let stride_val: usize = *stride;
        let t_ptr: *const u32 = transitions.as_ptr();
        let in_ptr: *const u8 = input.as_ptr();
        let len: usize = input.len();
        let mut state: usize = 0;
        while idx < len {
            let raw: u8 = unsafe { *in_ptr.add(idx) };
            let byte: u8 = if raw == BYTE_PERCENT && idx + 2 < len {
                if let (Some(hi), Some(lo)) =
                    (hex_nibble(input[idx + 1]), hex_nibble(input[idx + 2]))
                {
                    idx += 3;
                    (hi << 4) | lo
                } else {
                    idx += 1;
                    raw
                }
            } else if decode_plus && raw == BYTE_PLUS {
                idx += 1;
                BYTE_SPACE
            } else {
                idx += 1;
                raw
            };
            let cls: usize = usize::from(class_map[usize::from(byte)]);
            let raw_t: u32 = unsafe { *t_ptr.add(state + cls) };
            state = (raw_t & WAF_STATE_OFFSET_MASK) as usize;
            if (raw_t & WAF_ACCEPT_BIT) != 0 {
                let hit: u32 = outputs[state / stride_val];
                return Some(&rules[hit as usize]);
            }
        }
        None
    }

    /// Verifies a candidate starting at `idx` using raw DFA steps until returning to `state == 0`, accepting, or hitting a URL-decode trigger.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Full input byte slice.
    /// - `usize` - Candidate start index (`state == 0`).
    /// - `bool` - Whether `%` (and `+` when `decode_plus`) should trigger streaming fallback.
    /// - `bool` - Whether `+` is decoded as ASCII space.
    ///
    /// # Returns
    ///
    /// - `Result<Option<&CompiledRuleMeta>, usize>` - `Ok(Some(rule))` on match, `Ok(None)` when DFA returned cleanly, or `Err(next_idx)` giving the new `state == 0` cursor.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    fn verify_from_root(
        &self,
        input: &[u8],
        start_idx: usize,
        check_decode: bool,
        decode_plus: bool,
    ) -> Result<Option<&CompiledRuleMeta>, usize> {
        let Self {
            class_map,
            stride,
            transitions,
            outputs,
            rules,
            ..
        } = self;
        let stride_val: usize = *stride;
        let t_ptr: *const u32 = transitions.as_ptr();
        let in_ptr: *const u8 = input.as_ptr();
        let len: usize = input.len();
        let mut idx: usize = start_idx;
        let mut state: usize = 0;
        while idx < len {
            let byte: u8 = unsafe { *in_ptr.add(idx) };
            if check_decode && (byte == BYTE_PERCENT || (decode_plus && byte == BYTE_PLUS)) {
                return Ok(self.find_decoded_streaming_from(input, start_idx, decode_plus));
            }
            idx += 1;
            let cls: usize = usize::from(class_map[usize::from(byte)]);
            let raw_t: u32 = unsafe { *t_ptr.add(state + cls) };
            state = (raw_t & WAF_STATE_OFFSET_MASK) as usize;
            if (raw_t & WAF_ACCEPT_BIT) != 0 {
                let hit: u32 = outputs[state / stride_val];
                return Ok(Some(&rules[hit as usize]));
            }
            if state == 0 {
                return Err(idx);
            }
        }
        Ok(None)
    }

    /// Scans `input` using 2-byte 8-bucket Teddy SIMD (`aarch64` NEON) fused with single-pass URL-decode detection.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Input byte slice to inspect.
    /// - `bool` - Whether `%` (and `+` when `decode_plus`) should trigger streaming URL-decode fallback.
    /// - `bool` - Whether `+` is decoded as ASCII space.
    ///
    /// # Returns
    ///
    /// - `Option<&CompiledRuleMeta>` - First matched rule metadata, if any.
    #[cfg(target_arch = "aarch64")]
    #[inline]
    fn find_teddy_aarch64(
        &self,
        input: &[u8],
        check_decode: bool,
        decode_plus: bool,
    ) -> Option<&CompiledRuleMeta> {
        let Self {
            teddy_b0_lo,
            teddy_b0_hi,
            teddy_b1_lo,
            teddy_b1_hi,
            ..
        } = self;
        let len: usize = input.len();
        if len < 2 {
            return None;
        }
        let in_ptr: *const u8 = input.as_ptr();
        let mut idx: usize = 0;
        if len >= 17 {
            unsafe {
                let vb0_lo: uint8x16_t = vld1q_u8(teddy_b0_lo.as_ptr());
                let vb0_hi: uint8x16_t = vld1q_u8(teddy_b0_hi.as_ptr());
                let vb1_lo: uint8x16_t = vld1q_u8(teddy_b1_lo.as_ptr());
                let vb1_hi: uint8x16_t = vld1q_u8(teddy_b1_hi.as_ptr());
                let v0f: uint8x16_t = vdupq_n_u8(0x0F);
                let v20: uint8x16_t = vdupq_n_u8(0x20);
                let vpct: uint8x16_t = vdupq_n_u8(BYTE_PERCENT);
                let vplus: uint8x16_t = vdupq_n_u8(BYTE_PLUS);
                while idx + 1 < len {
                    let (base, skip_bits): (usize, u32) = if idx + 17 <= len {
                        (idx, 0)
                    } else {
                        let tail_start: usize = len - 17;
                        (tail_start, ((idx - tail_start) << 2) as u32)
                    };
                    let c0: uint8x16_t = vld1q_u8(in_ptr.add(base));
                    let c1: uint8x16_t = vld1q_u8(in_ptr.add(base + 1));
                    let f0: uint8x16_t = vorrq_u8(c0, v20);
                    let f1: uint8x16_t = vorrq_u8(c1, v20);
                    let m0: uint8x16_t = vandq_u8(
                        vqtbl1q_u8(vb0_lo, vandq_u8(f0, v0f)),
                        vqtbl1q_u8(vb0_hi, vshrq_n_u8::<4>(f0)),
                    );
                    let m1: uint8x16_t = vandq_u8(
                        vqtbl1q_u8(vb1_lo, vandq_u8(f1, v0f)),
                        vqtbl1q_u8(vb1_hi, vshrq_n_u8::<4>(f1)),
                    );
                    let mut hits: uint8x16_t = vandq_u8(m0, m1);
                    if check_decode {
                        let pct_hit: uint8x16_t = vorrq_u8(vceqq_u8(c0, vpct), vceqq_u8(c1, vpct));
                        hits = vorrq_u8(hits, pct_hit);
                        if decode_plus {
                            let plus_hit: uint8x16_t =
                                vorrq_u8(vceqq_u8(c0, vplus), vceqq_u8(c1, vplus));
                            hits = vorrq_u8(hits, plus_hit);
                        }
                    }
                    if vmaxvq_u8(hits) == 0 {
                        if skip_bits != 0 {
                            return None;
                        }
                        idx += 16;
                        continue;
                    }
                    let nz: uint8x16_t = vtstq_u8(hits, hits);
                    let mask64: u64 = vget_lane_u64::<0>(vreinterpret_u64_u8(vshrn_n_u16::<4>(
                        vreinterpretq_u16_u8(nz),
                    ))) >> skip_bits;
                    if mask64 == 0 {
                        return None;
                    }
                    let cand: usize = idx + (mask64.trailing_zeros() >> 2) as usize;
                    match self.verify_from_root(input, cand, check_decode, decode_plus) {
                        Ok(res) => return res,
                        Err(next_idx) => idx = next_idx,
                    }
                }
                return None;
            }
        }
        let Self {
            class_map,
            stride,
            transitions,
            outputs,
            rules,
            ..
        } = self;
        let stride_val: usize = *stride;
        let t_ptr: *const u32 = transitions.as_ptr();
        let mut state: usize = 0;
        while idx < len {
            let byte: u8 = unsafe { *in_ptr.add(idx) };
            if check_decode && (byte == BYTE_PERCENT || (decode_plus && byte == BYTE_PLUS)) {
                return self.find_decoded_streaming_from(input, 0, decode_plus);
            }
            idx += 1;
            let cls: usize = usize::from(class_map[usize::from(byte)]);
            let raw_t: u32 = unsafe { *t_ptr.add(state + cls) };
            state = (raw_t & WAF_STATE_OFFSET_MASK) as usize;
            if (raw_t & WAF_ACCEPT_BIT) != 0 {
                let hit: u32 = outputs[state / stride_val];
                return Some(&rules[hit as usize]);
            }
        }
        None
    }

    /// Scans `input` using 2-byte 8-bucket Teddy scalar fallback fused with URL-decode detection.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Input byte slice to inspect.
    /// - `bool` - Whether `%` (and `+` when `decode_plus`) should trigger streaming fallback.
    /// - `bool` - Whether `+` is decoded as ASCII space.
    ///
    /// # Returns
    ///
    /// - `Option<&CompiledRuleMeta>` - First matched rule metadata, if any.
    #[cfg(not(target_arch = "aarch64"))]
    #[inline]
    fn find_teddy_scalar(
        &self,
        input: &[u8],
        check_decode: bool,
        decode_plus: bool,
    ) -> Option<&CompiledRuleMeta> {
        let Self {
            teddy_b0_lo,
            teddy_b0_hi,
            teddy_b1_lo,
            teddy_b1_hi,
            ..
        } = self;
        let len: usize = input.len();
        if len < 2 {
            return None;
        }
        let in_ptr: *const u8 = input.as_ptr();
        let mut idx: usize = 0;
        while idx + 1 < len {
            let b0: u8 = unsafe { *in_ptr.add(idx) };
            let b1: u8 = unsafe { *in_ptr.add(idx + 1) };
            if check_decode
                && (b0 == BYTE_PERCENT
                    || b1 == BYTE_PERCENT
                    || (decode_plus && (b0 == BYTE_PLUS || b1 == BYTE_PLUS)))
            {
                return self.find_decoded_streaming_from(input, idx, decode_plus);
            }
            let f0: u8 = b0 | 0x20;
            let f1: u8 = b1 | 0x20;
            let m0: u8 = teddy_b0_lo[(f0 & 0x0F) as usize] & teddy_b0_hi[(f0 >> 4) as usize];
            let m1: u8 = teddy_b1_lo[(f1 & 0x0F) as usize] & teddy_b1_hi[(f1 >> 4) as usize];
            if (m0 & m1) != 0 {
                match self.verify_from_root(input, idx, check_decode, decode_plus) {
                    Ok(res) => return res,
                    Err(next_idx) => idx = next_idx,
                }
            } else {
                idx += 1;
            }
        }
        None
    }

    /// Scans `input` using 2-byte 8-bucket Teddy `x86_64` SSSE3 `pshufb` fused with URL-decode detection.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Input byte slice to inspect.
    /// - `bool` - Whether `%` (and `+` when `decode_plus`) should trigger streaming fallback.
    /// - `bool` - Whether `+` is decoded as ASCII space.
    ///
    /// # Returns
    ///
    /// - `Option<&CompiledRuleMeta>` - First matched rule metadata, if any.
    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "ssse3")]
    unsafe fn find_teddy_ssse3(
        &self,
        input: &[u8],
        check_decode: bool,
        decode_plus: bool,
    ) -> Option<&CompiledRuleMeta> {
        let Self {
            teddy_b0_lo,
            teddy_b0_hi,
            teddy_b1_lo,
            teddy_b1_hi,
            ..
        } = self;
        let len: usize = input.len();
        if len < 2 {
            return None;
        }
        let in_ptr: *const u8 = input.as_ptr();
        let mut idx: usize = 0;
        if len >= 17 {
            unsafe {
                let vb0_lo: __m128i = _mm_loadu_si128(teddy_b0_lo.as_ptr().cast::<__m128i>());
                let vb0_hi: __m128i = _mm_loadu_si128(teddy_b0_hi.as_ptr().cast::<__m128i>());
                let vb1_lo: __m128i = _mm_loadu_si128(teddy_b1_lo.as_ptr().cast::<__m128i>());
                let vb1_hi: __m128i = _mm_loadu_si128(teddy_b1_hi.as_ptr().cast::<__m128i>());
                let v0f: __m128i = _mm_set1_epi8(0x0F);
                let v20: __m128i = _mm_set1_epi8(0x20);
                let vzero: __m128i = _mm_setzero_si128();
                let vpct: __m128i = _mm_set1_epi8(BYTE_PERCENT as i8);
                let vplus: __m128i = _mm_set1_epi8(BYTE_PLUS as i8);
                while idx + 1 < len {
                    let (base, skip): (usize, usize) = if idx + 17 <= len {
                        (idx, 0)
                    } else {
                        let tail_start: usize = len - 17;
                        (tail_start, idx - tail_start)
                    };
                    let c0: __m128i = _mm_loadu_si128(in_ptr.add(base).cast::<__m128i>());
                    let c1: __m128i = _mm_loadu_si128(in_ptr.add(base + 1).cast::<__m128i>());
                    let f0: __m128i = _mm_or_si128(c0, v20);
                    let f1: __m128i = _mm_or_si128(c1, v20);
                    let m0: __m128i = _mm_and_si128(
                        _mm_shuffle_epi8(vb0_lo, _mm_and_si128(f0, v0f)),
                        _mm_shuffle_epi8(vb0_hi, _mm_and_si128(_mm_srli_epi16(f0, 4), v0f)),
                    );
                    let m1: __m128i = _mm_and_si128(
                        _mm_shuffle_epi8(vb1_lo, _mm_and_si128(f1, v0f)),
                        _mm_shuffle_epi8(vb1_hi, _mm_and_si128(_mm_srli_epi16(f1, 4), v0f)),
                    );
                    let mut hits: __m128i = _mm_and_si128(m0, m1);
                    if check_decode {
                        let pct_hit: __m128i =
                            _mm_or_si128(_mm_cmpeq_epi8(c0, vpct), _mm_cmpeq_epi8(c1, vpct));
                        hits = _mm_or_si128(hits, pct_hit);
                        if decode_plus {
                            let plus_hit: __m128i =
                                _mm_or_si128(_mm_cmpeq_epi8(c0, vplus), _mm_cmpeq_epi8(c1, vplus));
                            hits = _mm_or_si128(hits, plus_hit);
                        }
                    }
                    let zero_mask: i32 = _mm_movemask_epi8(_mm_cmpeq_epi8(hits, vzero));
                    let hit_mask: u32 = ((!zero_mask as u32) & 0xFFFF) >> skip;
                    if hit_mask == 0 {
                        if skip != 0 {
                            return None;
                        }
                        idx += 16;
                        continue;
                    }
                    let cand: usize = idx + (hit_mask.trailing_zeros() as usize);
                    match self.verify_from_root(input, cand, check_decode, decode_plus) {
                        Ok(res) => return res,
                        Err(next_idx) => idx = next_idx,
                    }
                }
                return None;
            }
        }
        self.find_teddy_scalar(input, check_decode, decode_plus)
    }

    /// Dispatches 2-byte Teddy scanning between `x86_64` SSSE3 and scalar paths.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Input byte slice to inspect.
    /// - `bool` - Whether `%` (and `+` when `decode_plus`) should trigger streaming fallback.
    /// - `bool` - Whether `+` is decoded as ASCII space.
    /// - `bool` - Whether to execute the SSSE3 kernel (`true`) or scalar fallback (`false`).
    ///
    /// # Returns
    ///
    /// - `Option<&CompiledRuleMeta>` - First matched rule metadata, if any.
    #[cfg(target_arch = "x86_64")]
    #[inline]
    pub(crate) fn find_teddy_x86_or_scalar(
        &self,
        input: &[u8],
        check_decode: bool,
        decode_plus: bool,
        use_ssse3: bool,
    ) -> Option<&CompiledRuleMeta> {
        if use_ssse3 {
            unsafe { self.find_teddy_ssse3(input, check_decode, decode_plus) }
        } else {
            self.find_teddy_scalar(input, check_decode, decode_plus)
        }
    }

    /// Scans `input` in a single zero-allocation `O(n)` pass fusing 2-byte Teddy SIMD with streaming percent-decoding.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Input byte slice to inspect.
    /// - `bool` - Whether `+` is decoded as ASCII space (`true` for query components).
    ///
    /// # Returns
    ///
    /// - `Option<&CompiledRuleMeta>` - First matched rule metadata, if any.
    #[inline]
    pub(crate) fn find_decoded(
        &self,
        input: &[u8],
        decode_plus: bool,
    ) -> Option<&CompiledRuleMeta> {
        if self.is_empty() || input.is_empty() {
            return None;
        }
        let Self { use_teddy, .. } = self;
        if *use_teddy {
            #[cfg(target_arch = "aarch64")]
            {
                return self.find_teddy_aarch64(input, true, decode_plus);
            }
            #[cfg(target_arch = "x86_64")]
            {
                return self.find_teddy_x86_or_scalar(input, true, decode_plus, has_x86_ssse3());
            }
            #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
            {
                return self.find_teddy_scalar(input, true, decode_plus);
            }
        }
        self.find_decoded_streaming_from(input, 0, decode_plus)
    }

    /// Scans raw `input` bytes using 4-byte unrolled nibble-LUT root-state skipping (portable fallback).
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Raw byte slice to inspect.
    ///
    /// # Returns
    ///
    /// - `Option<&CompiledRuleMeta>` - First matched rule metadata, if any.
    #[cfg(not(target_arch = "aarch64"))]
    #[inline]
    pub(crate) fn find_raw_scalar(&self, input: &[u8]) -> Option<&CompiledRuleMeta> {
        let Self {
            class_map,
            stride,
            transitions,
            outputs,
            rules,
            root_start_lo,
            root_start_hi,
            ..
        } = self;
        let stride_val: usize = *stride;
        let t_ptr: *const u32 = transitions.as_ptr();
        let in_ptr: *const u8 = input.as_ptr();
        let len: usize = input.len();
        let mut idx: usize = 0;
        let mut state: usize = 0;
        while idx < len {
            if state == 0 && idx + 4 <= len {
                let b0: u8 = input[idx];
                let b1: u8 = input[idx + 1];
                let b2: u8 = input[idx + 2];
                let b3: u8 = input[idx + 3];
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
            let cls: usize = usize::from(class_map[usize::from(byte)]);
            let raw: u32 = unsafe { *t_ptr.add(state + cls) };
            state = (raw & WAF_STATE_OFFSET_MASK) as usize;
            if (raw & WAF_ACCEPT_BIT) != 0 {
                let hit: u32 = outputs[state / stride_val];
                return Some(&rules[hit as usize]);
            }
        }
        None
    }

    /// Scans raw `input` bytes using 16-byte `x86_64` SSSE3 `pshufb` nibble-LUT root-state skipping.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Raw byte slice to inspect.
    ///
    /// # Returns
    ///
    /// - `Option<&CompiledRuleMeta>` - First matched rule metadata, if any.
    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "ssse3")]
    pub(crate) unsafe fn find_raw_ssse3(&self, input: &[u8]) -> Option<&CompiledRuleMeta> {
        let Self {
            class_map,
            stride,
            transitions,
            outputs,
            rules,
            root_start_lo,
            root_start_hi,
            ..
        } = self;
        let stride_val: usize = *stride;
        let t_ptr: *const u32 = transitions.as_ptr();
        let in_ptr: *const u8 = input.as_ptr();
        let len: usize = input.len();
        let mut idx: usize = 0;
        let mut state: usize = 0;
        unsafe {
            let vlo_tbl: __m128i = _mm_loadu_si128(root_start_lo.as_ptr().cast::<__m128i>());
            let vhi_tbl: __m128i = _mm_loadu_si128(root_start_hi.as_ptr().cast::<__m128i>());
            let v0f: __m128i = _mm_set1_epi8(0x0F);
            let vzero: __m128i = _mm_setzero_si128();
            while idx < len {
                if state == 0 && len >= 16 {
                    if idx + 16 <= len {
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
                    } else {
                        let tail_start: usize = len - 16;
                        let skip: usize = idx - tail_start;
                        let chunk: __m128i =
                            _mm_loadu_si128(in_ptr.add(tail_start).cast::<__m128i>());
                        let lo: __m128i = _mm_and_si128(chunk, v0f);
                        let hi: __m128i = _mm_and_si128(_mm_srli_epi16(chunk, 4), v0f);
                        let hits: __m128i = _mm_and_si128(
                            _mm_shuffle_epi8(vlo_tbl, lo),
                            _mm_shuffle_epi8(vhi_tbl, hi),
                        );
                        let zero_mask: i32 = _mm_movemask_epi8(_mm_cmpeq_epi8(hits, vzero));
                        let hit_mask: u32 = ((!zero_mask as u32) & 0xFFFF) >> skip;
                        if hit_mask == 0 {
                            return None;
                        }
                        idx += hit_mask.trailing_zeros() as usize;
                    }
                }
                let byte: u8 = *in_ptr.add(idx);
                idx += 1;
                let cls: usize = usize::from(class_map[usize::from(byte)]);
                let raw: u32 = *t_ptr.add(state + cls);
                state = (raw & WAF_STATE_OFFSET_MASK) as usize;
                if (raw & WAF_ACCEPT_BIT) != 0 {
                    let hit: u32 = outputs[state / stride_val];
                    return Some(&rules[hit as usize]);
                }
            }
        }
        None
    }

    /// Dispatches raw scanning on `x86_64` between SSSE3 `pshufb` and portable scalar kernels.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Raw byte slice to inspect.
    /// - `bool` - Whether SSSE3 acceleration should be used.
    ///
    /// # Returns
    ///
    /// - `Option<&CompiledRuleMeta>` - First matched rule metadata, if any.
    #[cfg(target_arch = "x86_64")]
    #[inline(always)]
    pub(crate) fn find_raw_x86_or_scalar(
        &self,
        input: &[u8],
        use_ssse3: bool,
    ) -> Option<&CompiledRuleMeta> {
        if use_ssse3 {
            unsafe { self.find_raw_ssse3(input) }
        } else {
            self.find_raw_scalar(input)
        }
    }

    /// Scans raw `input` bytes using exact 16-byte SIMD root-state skipping and zero-allocation DFA transitions.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Raw byte slice to inspect.
    ///
    /// # Returns
    ///
    /// - `Option<&CompiledRuleMeta>` - First matched rule metadata, if any.
    #[inline]
    pub(crate) fn find_raw(&self, input: &[u8]) -> Option<&CompiledRuleMeta> {
        if self.is_empty() || input.is_empty() {
            return None;
        }
        let Self { use_teddy, .. } = self;
        if *use_teddy {
            #[cfg(target_arch = "aarch64")]
            {
                return self.find_teddy_aarch64(input, false, false);
            }
            #[cfg(target_arch = "x86_64")]
            {
                return self.find_teddy_x86_or_scalar(input, false, false, has_x86_ssse3());
            }
            #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
            {
                return self.find_teddy_scalar(input, false, false);
            }
        }
        #[cfg(target_arch = "aarch64")]
        {
            let Self {
                class_map,
                stride,
                transitions,
                outputs,
                rules,
                root_start_lo,
                root_start_hi,
                ..
            } = self;
            let stride_val: usize = *stride;
            let t_ptr: *const u32 = transitions.as_ptr();
            let in_ptr: *const u8 = input.as_ptr();
            let len: usize = input.len();
            let mut idx: usize = 0;
            let mut state: usize = 0;
            unsafe {
                let vlo_tbl: uint8x16_t = vld1q_u8(root_start_lo.as_ptr());
                let vhi_tbl: uint8x16_t = vld1q_u8(root_start_hi.as_ptr());
                let v0f: uint8x16_t = vdupq_n_u8(0x0F);
                while idx < len {
                    if state == 0 {
                        if len >= 16 {
                            if idx + 16 <= len {
                                let chunk: uint8x16_t = vld1q_u8(in_ptr.add(idx));
                                let lo: uint8x16_t = vandq_u8(chunk, v0f);
                                let hi: uint8x16_t = vshrq_n_u8::<4>(chunk);
                                let hits: uint8x16_t =
                                    vandq_u8(vqtbl1q_u8(vlo_tbl, lo), vqtbl1q_u8(vhi_tbl, hi));
                                if vmaxvq_u8(hits) == 0 {
                                    idx += 16;
                                    continue;
                                }
                                let nz: uint8x16_t = vtstq_u8(hits, hits);
                                let mask64: u64 = vget_lane_u64::<0>(vreinterpret_u64_u8(
                                    vshrn_n_u16::<4>(vreinterpretq_u16_u8(nz)),
                                ));
                                idx += (mask64.trailing_zeros() >> 2) as usize;
                            } else {
                                let tail_start: usize = len - 16;
                                let skip_bits: u32 = ((idx - tail_start) << 2) as u32;
                                let chunk: uint8x16_t = vld1q_u8(in_ptr.add(tail_start));
                                let lo: uint8x16_t = vandq_u8(chunk, v0f);
                                let hi: uint8x16_t = vshrq_n_u8::<4>(chunk);
                                let hits: uint8x16_t =
                                    vandq_u8(vqtbl1q_u8(vlo_tbl, lo), vqtbl1q_u8(vhi_tbl, hi));
                                if vmaxvq_u8(hits) == 0 {
                                    return None;
                                }
                                let nz: uint8x16_t = vtstq_u8(hits, hits);
                                let mask64: u64 = vget_lane_u64::<0>(vreinterpret_u64_u8(
                                    vshrn_n_u16::<4>(vreinterpretq_u16_u8(nz)),
                                )) >> skip_bits;
                                if mask64 == 0 {
                                    return None;
                                }
                                idx += (mask64.trailing_zeros() >> 2) as usize;
                            }
                        } else {
                            while idx < len {
                                let b: u8 = *in_ptr.add(idx);
                                if (root_start_lo[(b & 0x0F) as usize]
                                    & root_start_hi[(b >> 4) as usize])
                                    != 0
                                {
                                    break;
                                }
                                idx += 1;
                            }
                            if idx >= len {
                                return None;
                            }
                        }
                    }
                    let byte: u8 = *in_ptr.add(idx);
                    idx += 1;
                    let cls: usize = usize::from(class_map[usize::from(byte)]);
                    let raw: u32 = *t_ptr.add(state + cls);
                    state = (raw & WAF_STATE_OFFSET_MASK) as usize;
                    if (raw & WAF_ACCEPT_BIT) != 0 {
                        let hit: u32 = outputs[state / stride_val];
                        return Some(&rules[hit as usize]);
                    }
                }
                None
            }
        }
        #[cfg(target_arch = "x86_64")]
        {
            self.find_raw_x86_or_scalar(input, has_x86_ssse3())
        }
        #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
        {
            self.find_raw_scalar(input)
        }
    }
}

/// Default construction for [`WafMetrics`].
impl Default for WafMetrics {
    /// Allocates 32 zeroed cache-line-aligned telemetry stripes.
    ///
    /// # Returns
    ///
    /// - `Self` - Initialized sharded telemetry container.
    fn default() -> Self {
        Self {
            stripes: Box::new(from_fn(|_: usize| WafMetricStripe::default())),
        }
    }
}

/// Inherent compilation, evaluation, telemetry, and wire rejection for [`WafEngine`].
impl WafEngine {
    /// Compiles `config` into a ready-to-serve [`WafEngine`].
    ///
    /// # Arguments
    ///
    /// - `WafConfig` - WAF configuration and rule selection.
    ///
    /// # Returns
    ///
    /// - `Self` - Compiled zero-allocation WAF engine.
    pub fn new(config: WafConfig) -> Self {
        let mut payload_entries: Vec<(String, String, WafCategory)> = Vec::new();
        if config.get_enable_sqli() {
            for &(id, pat) in BUILTIN_SQLI_RULES.iter() {
                payload_entries.push((id.to_owned(), pat.to_owned(), WafCategory::SqlInjection));
            }
        }
        if config.get_enable_xss() {
            for &(id, pat) in BUILTIN_XSS_RULES.iter() {
                payload_entries.push((
                    id.to_owned(),
                    pat.to_owned(),
                    WafCategory::CrossSiteScripting,
                ));
            }
        }
        if config.get_enable_path_traversal() {
            for &(id, pat) in BUILTIN_TRAVERSAL_RULES.iter() {
                payload_entries.push((id.to_owned(), pat.to_owned(), WafCategory::PathTraversal));
            }
        }
        if config.get_enable_cmd_injection() {
            for &(id, pat) in BUILTIN_CMDI_RULES.iter() {
                payload_entries.push((
                    id.to_owned(),
                    pat.to_owned(),
                    WafCategory::CommandInjection,
                ));
            }
        }
        if config.get_enable_ssrf_xxe() {
            for &(id, pat) in BUILTIN_SSRF_XXE_RULES.iter() {
                payload_entries.push((id.to_owned(), pat.to_owned(), WafCategory::SsrfOrXxe));
            }
        }
        for custom in config.get_custom_rules().iter() {
            payload_entries.push((
                custom.get_id().clone(),
                custom.get_pattern().clone(),
                custom.get_category(),
            ));
        }
        let mut ua_entries: Vec<(String, String, WafCategory)> = Vec::new();
        if config.get_enable_scanner_ua() {
            for &(id, pat) in BUILTIN_SCANNER_UA_RULES.iter() {
                ua_entries.push((id.to_owned(), pat.to_owned(), WafCategory::ScannerUserAgent));
            }
        }
        let payload_dfa: AhoCorasickDfa = AhoCorasickDfa::compile(&payload_entries);
        let ua_dfa: AhoCorasickDfa = AhoCorasickDfa::compile(&ua_entries);
        let raw_exempt_paths: &Vec<String> = config.get_exempt_paths();
        let (exempt_path_set, exempt_paths_small): (
            Option<HashSetXxHash3_64<String>>,
            Vec<String>,
        ) = if raw_exempt_paths.len() > EXEMPT_HASH_THRESHOLD {
            let mut set: HashSetXxHash3_64<String> =
                HashSetXxHash3_64Factory::hash_set_xx_hash3_64();
            for path in raw_exempt_paths.iter() {
                let _: bool = set.insert(path.clone());
            }
            (Some(set), Vec::new())
        } else {
            (None, raw_exempt_paths.clone())
        };
        let exempt_prefixes: Vec<String> = config
            .get_exempt_prefixes()
            .iter()
            .map(|p: &String| normalize_prefix(p))
            .collect();
        let (exempt_first_mask, has_root_exempt): ([u64; 4], bool) =
            build_exempt_first_mask(raw_exempt_paths, &exempt_prefixes);
        let has_exemptions: bool = exempt_path_set.is_some()
            || !exempt_paths_small.is_empty()
            || !exempt_prefixes.is_empty();
        let mode: WafMode = config.get_mode();
        let inspect_path: bool = config.get_inspect_path();
        let inspect_query: bool = config.get_inspect_query();
        let inspect_headers: bool = config.get_inspect_headers();
        let inspect_body: bool = config.get_inspect_body();
        let has_ua_dfa: bool = !ua_dfa.is_empty();
        let max_body_inspect_bytes: usize = config.get_max_body_inspect_bytes();
        let prebuilt_reject_wire: Arc<[u8]> = build_reject_wire(&config);
        Self {
            config,
            payload_dfa,
            ua_dfa,
            exempt_path_set,
            exempt_paths_small,
            exempt_prefixes,
            exempt_first_mask,
            has_root_exempt,
            has_exemptions,
            mode,
            inspect_path,
            inspect_query,
            inspect_headers,
            inspect_body,
            has_ua_dfa,
            max_body_inspect_bytes,
            prebuilt_reject_wire,
            metrics: WafMetrics::default(),
        }
    }

    /// Returns a reference to the retained [`WafConfig`].
    ///
    /// # Returns
    ///
    /// - `&WafConfig` - Active WAF configuration.
    #[inline(always)]
    pub fn get_config(&self) -> &WafConfig {
        let Self { config, .. } = self;
        config
    }

    /// Returns the total number of active compiled signatures across payload and `User-Agent` DFAs.
    ///
    /// # Returns
    ///
    /// - `usize` - Total compiled signature count.
    #[inline(always)]
    pub fn rule_count(&self) -> usize {
        let Self {
            payload_dfa,
            ua_dfa,
            ..
        } = self;
        payload_dfa.rule_count() + ua_dfa.rule_count()
    }

    /// Returns the total number of compiled DFA states across payload and `User-Agent` DFAs.
    ///
    /// # Returns
    ///
    /// - `usize` - Total DFA state count.
    #[inline(always)]
    pub fn state_count(&self) -> usize {
        let Self {
            payload_dfa,
            ua_dfa,
            ..
        } = self;
        payload_dfa.state_count() + ua_dfa.state_count()
    }

    /// Captures a lock-free snapshot of all WAF telemetry counters.
    ///
    /// # Returns
    ///
    /// - `WafMetricsSnapshot` - Current counter snapshot.
    #[inline]
    pub fn metrics(&self) -> WafMetricsSnapshot {
        let Self { metrics, .. } = self;
        let mut inspected_total: u64 = 0;
        let mut blocked_total: u64 = 0;
        let mut monitored_total: u64 = 0;
        let mut exempt_total: u64 = 0;
        for stripe in metrics.stripes.iter() {
            inspected_total += stripe.inspected_total.load(Ordering::Relaxed);
            blocked_total += stripe.blocked_total.load(Ordering::Relaxed);
            monitored_total += stripe.monitored_total.load(Ordering::Relaxed);
            exempt_total += stripe.exempt_total.load(Ordering::Relaxed);
        }
        WafMetricsSnapshot {
            inspected_total,
            blocked_total,
            monitored_total,
            exempt_total,
        }
    }

    /// Reports whether `path` bypasses inspection via an exact exempt path or prefix.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when `path` is exempt from WAF inspection.
    #[inline]
    pub fn is_path_exempt(&self, path: &str) -> bool {
        let Self {
            exempt_path_set,
            exempt_paths_small,
            exempt_prefixes,
            exempt_first_mask,
            has_root_exempt,
            has_exemptions,
            ..
        } = self;
        if !*has_exemptions {
            return false;
        }
        if !*has_root_exempt {
            let p_bytes: &[u8] = path.as_bytes();
            if p_bytes.len() < 2
                || (exempt_first_mask[(p_bytes[1] >> 6) as usize] & (1u64 << (p_bytes[1] & 63)))
                    == 0
            {
                return false;
            }
        }
        if let Some(set) = exempt_path_set
            && set.contains(path)
        {
            return true;
        }
        if exempt_paths_small
            .iter()
            .any(|exempt: &String| exempt.as_str() == path)
        {
            return true;
        }
        exempt_prefixes
            .iter()
            .any(|prefix: &String| prefix_matches(path, prefix))
    }

    /// Inspects `request` across enabled components and returns the first matched signature if any.
    ///
    /// # Arguments
    ///
    /// - `&Request` - Incoming HTTP request.
    ///
    /// # Returns
    ///
    /// - `Option<WafMatch>` - First matched signature and component location, or `None` if clean.
    #[inline]
    fn find_first_match(&self, request: &Request) -> Option<WafMatch> {
        let Self {
            payload_dfa,
            ua_dfa,
            inspect_path,
            inspect_query,
            inspect_headers,
            inspect_body,
            has_ua_dfa,
            max_body_inspect_bytes,
            ..
        } = self;
        if *inspect_path
            && let Some(meta) = payload_dfa.find_decoded(request.get_path().as_bytes(), false)
        {
            return Some(WafMatch {
                rule_id: meta.id.clone(),
                category: meta.category,
                location: WafLocation::Path,
            });
        }
        if *inspect_query && !request.get_querys().is_empty() {
            for (key, values) in request.get_querys().iter() {
                if let Some(meta) = payload_dfa.find_decoded(key.as_bytes(), true) {
                    return Some(WafMatch {
                        rule_id: meta.id.clone(),
                        category: meta.category,
                        location: WafLocation::Query,
                    });
                }
                for val in values.iter() {
                    if let Some(meta) = payload_dfa.find_decoded(val.as_bytes(), true) {
                        return Some(WafMatch {
                            rule_id: meta.id.clone(),
                            category: meta.category,
                            location: WafLocation::Query,
                        });
                    }
                }
            }
        }
        if *inspect_headers && !request.get_headers().is_empty() {
            let check_ua: bool = *has_ua_dfa;
            let ua_bytes: &[u8] = USER_AGENT.as_bytes();
            let ua_len: usize = ua_bytes.len();
            for (key, values) in request.get_headers().iter() {
                let is_ua: bool = check_ua
                    && key.len() == ua_len
                    && (key.as_bytes() == ua_bytes || key.eq_ignore_ascii_case(USER_AGENT));
                for val in values.iter() {
                    if is_ua && let Some(meta) = ua_dfa.find_raw(val.as_bytes()) {
                        return Some(WafMatch {
                            rule_id: meta.id.clone(),
                            category: meta.category,
                            location: WafLocation::UserAgent,
                        });
                    }
                    if let Some(meta) = payload_dfa.find_decoded(val.as_bytes(), false) {
                        return Some(WafMatch {
                            rule_id: meta.id.clone(),
                            category: meta.category,
                            location: WafLocation::Header,
                        });
                    }
                }
            }
        }
        if *inspect_body {
            let body: &[u8] = request.get_body();
            if !body.is_empty() {
                let limit: usize = *max_body_inspect_bytes;
                let slice: &[u8] = if limit > 0 && body.len() > limit {
                    &body[..limit]
                } else {
                    body
                };
                if let Some(meta) = payload_dfa.find_decoded(slice, false) {
                    return Some(WafMatch {
                        rule_id: meta.id.clone(),
                        category: meta.category,
                        location: WafLocation::Body,
                    });
                }
            }
        }
        None
    }

    /// Evaluates `request` against all compiled WAF rules, updating atomic telemetry counters.
    ///
    /// # Arguments
    ///
    /// - `&Request` - Incoming HTTP request.
    ///
    /// # Returns
    ///
    /// - `WafDecision` - Enforcement action and optional match diagnostics.
    #[inline]
    pub fn evaluate(&self, request: &Request) -> WafDecision {
        let Self { mode, metrics, .. } = self;
        let stripe: &WafMetricStripe = &metrics.stripes[current_waf_stripe()];
        if self.is_path_exempt(request.get_path()) {
            let _: u64 = stripe.exempt_total.fetch_add(1, Ordering::Relaxed);
            return WafDecision {
                action: WafAction::Exempt,
                matched: None,
            };
        }
        let _: u64 = stripe.inspected_total.fetch_add(1, Ordering::Relaxed);
        let Some(hit) = self.find_first_match(request) else {
            return WafDecision {
                action: WafAction::Allow,
                matched: None,
            };
        };
        match *mode {
            WafMode::Block => {
                let _: u64 = stripe.blocked_total.fetch_add(1, Ordering::Relaxed);
                WafDecision {
                    action: WafAction::Block,
                    matched: Some(hit),
                }
            }
            WafMode::Monitor => {
                let _: u64 = stripe.monitored_total.fetch_add(1, Ordering::Relaxed);
                WafDecision {
                    action: WafAction::Monitor,
                    matched: Some(hit),
                }
            }
        }
    }

    /// Stores `waf_match` inside `ctx` attributes under [`ATTR_WAF_MATCH`].
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    /// - `WafMatch` - Match metadata to attach.
    #[inline]
    pub fn put_match(ctx: &mut Context, waf_match: WafMatch) {
        if let Some(slot) = find_attr_mut(ctx.get_mut_attributes(), ATTR_WAF_MATCH)
            && let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<WafMatch>()
        {
            *existing = waf_match;
            return;
        }
        let _: Option<ArcAnySendSync> = ctx
            .get_mut_attributes()
            .insert(ATTR_WAF_MATCH.to_owned(), Arc::new(waf_match));
    }

    /// Retrieves a previously recorded [`WafMatch`] from `ctx` attributes, if any.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<WafMatch>` - Cloned match metadata when a WAF rule fired.
    #[inline]
    pub fn get_match(ctx: &Context) -> Option<WafMatch> {
        find_attr_ref(ctx.get_attributes(), ATTR_WAF_MATCH)
            .and_then(|raw: &ArcAnySendSync| raw.downcast_ref::<WafMatch>().cloned())
    }

    /// Sends the configured rejection response using prebuilt frozen wire bytes on HTTP/1.1 or framed response on HTTP/2/HTTP/3.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    pub(crate) async fn send_reject(&self, stream: &mut Stream, ctx: &mut Context) {
        let Self {
            config,
            prebuilt_reject_wire,
            ..
        } = self;
        if ctx.get_request().get_version().is_http1_1() {
            let _: Result<(), ResponseError> = stream.try_send(prebuilt_reject_wire.as_ref()).await;
            return;
        }
        ctx.get_mut_response()
            .set_status_code(config.get_reject_status().code())
            .set_header(CONTENT_TYPE, config.get_reject_content_type())
            .set_body(config.get_reject_body().clone());
        let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
    }
}

/// Process-wide singleton management for [`WafPlugin`].
impl WafPlugin {
    /// Initializes `slot` once with a compiled [`WafEngine`] for `config`.
    ///
    /// # Arguments
    ///
    /// - `&OnceLock<Self>` - Target initialization slot.
    /// - `WafConfig` - WAF configuration.
    ///
    /// # Returns
    ///
    /// - `&Self` - Reference to the initialized plugin instance.
    pub fn init_in(slot: &OnceLock<Self>, config: WafConfig) -> &Self {
        slot.get_or_init(|| Self {
            engine: Arc::new(WafEngine::new(config)),
        })
    }

    /// Initializes the global [`WafPlugin`] singleton once before server startup.
    ///
    /// # Arguments
    ///
    /// - `WafConfig` - WAF configuration.
    ///
    /// # Returns
    ///
    /// - `&'static Self` - Reference to the process-wide plugin instance.
    pub fn init(config: WafConfig) -> &'static Self {
        Self::init_in(&GLOBAL_WAF_PLUGIN, config)
    }

    /// Returns the initialized global [`WafPlugin`], or `None` if unconfigured.
    ///
    /// # Returns
    ///
    /// - `Option<&'static Self>` - Reference to the global plugin if initialized.
    #[inline(always)]
    pub fn get() -> Option<&'static Self> {
        GLOBAL_WAF_PLUGIN.get()
    }

    /// Returns the shared [`WafEngine`] owned by this plugin.
    ///
    /// # Returns
    ///
    /// - `&Arc<WafEngine>` - Compiled WAF engine.
    #[inline(always)]
    pub fn get_engine(&self) -> &Arc<WafEngine> {
        let Self { engine } = self;
        engine
    }

    /// Captures a telemetry snapshot from the global [`WafPlugin`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<WafMetricsSnapshot>` - Counter snapshot when initialized.
    #[inline]
    pub fn metrics() -> Option<WafMetricsSnapshot> {
        Self::get().map(|plugin: &Self| plugin.get_engine().metrics())
    }
}

/// Implements [`ServerHook`] for [`WafHook`].
impl ServerHook for WafHook {
    /// Constructs a per-request [`WafHook`].
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Synchronously evaluates clean, exempt, unconfigured, or monitored requests without async futures.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when admitted/exempt/monitored/unconfigured; `None` when blocked.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(plugin) = WafPlugin::get() else {
            return Some(Status::Continue);
        };
        let decision: WafDecision = plugin.get_engine().evaluate(ctx.get_request());
        let action: WafAction = decision.get_action();
        let WafDecision { matched, .. } = decision;
        if let Some(hit) = matched {
            WafEngine::put_match(ctx, hit);
        }
        if action == WafAction::Block {
            mark_waf_rejected(ctx);
            return None;
        }
        Some(Status::Continue)
    }

    /// Flushes a blocked WAF response or evaluates direct hook invocations.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Reject` after sending the rejection response; `Status::Continue` otherwise.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(plugin) = WafPlugin::get() else {
            return Status::Continue;
        };
        let engine: &WafEngine = plugin.get_engine();
        if take_waf_rejected(ctx) {
            engine.send_reject(stream, ctx).await;
            return Status::Reject;
        }
        let decision: WafDecision = engine.evaluate(ctx.get_request());
        let action: WafAction = decision.get_action();
        let WafDecision { matched, .. } = decision;
        if let Some(hit) = matched {
            WafEngine::put_match(ctx, hit);
        }
        if action == WafAction::Block {
            engine.send_reject(stream, ctx).await;
            return Status::Reject;
        }
        Status::Continue
    }
}
