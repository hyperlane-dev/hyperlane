use super::*;

// Associate a plugin registry with the specified type.
collect!(HookType);

/// Provides a default implementation for RouteMatcher.
impl Default for RouteMatcher {
    /// Creates a new, empty RouteMatcher.
    ///
    /// # Returns
    ///
    /// - `RouteMatcher` - A new RouteMatcher with empty storage for static, dynamic, and regex route.
    #[inline(always)]
    fn default() -> Self {
        Self {
            static_route: HashMapXxHash3_64Factory::hash_map_xx_hash3_64(),
            dynamic_route: HashMapXxHash3_64Factory::hash_map_xx_hash3_64(),
            regex_route: HashMapXxHash3_64Factory::hash_map_xx_hash3_64(),
        }
    }
}

/// Implements the `PartialEq` trait for `RoutePattern`.
///
/// This allows for comparing two `RoutePattern` instances for equality.
impl PartialEq for RoutePattern {
    /// Checks if two `RoutePattern` instances are equal.
    ///
    /// # Arguments
    ///
    /// - `&Self` - The other `RoutePattern` instance to compare against.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` if the instances are equal, `false` otherwise.
    #[inline(always)]
    fn eq(&self, other: &Self) -> bool {
        self.get_0() == other.get_0()
    }
}

/// Implements the `Eq` trait for `RoutePattern`.
///
/// This indicates that `RoutePattern` has a total equality relation.
impl Eq for RoutePattern {}

/// Implements the `Hash` trait for `RoutePattern`.
///
/// This allows `RoutePattern` to be used as a key in hash-based collections.
impl Hash for RoutePattern {
    /// Hashes the `RoutePattern` instance.
    ///
    /// # Arguments
    ///
    /// - `&mut H` - The hasher to use.
    #[inline(always)]
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.get_0().hash(state);
    }
}

/// Implements the `PartialOrd` trait for `RoutePattern`.
///
/// This allows for partial ordering of `RoutePattern` instances.
impl PartialOrd for RoutePattern {
    /// Partially compares two `RoutePattern` instances.
    ///
    /// # Arguments
    ///
    /// - `&Self` - The other `RoutePattern` instance to compare against.
    ///
    /// # Returns
    ///
    /// - `Option<Ordering>` - The ordering of the two instances.
    #[inline(always)]
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Implements the `Ord` trait for `RoutePattern`.
///
/// This allows for total ordering of `RoutePattern` instances.
impl Ord for RoutePattern {
    /// Compares two `RoutePattern` instances.
    ///
    /// # Arguments
    ///
    /// - `&Self` - The other `RoutePattern` instance to compare against.
    ///
    /// # Returns
    ///
    /// - `Ordering` - The ordering of the two instances.
    #[inline(always)]
    fn cmp(&self, other: &Self) -> Ordering {
        self.get_0().cmp(other.get_0())
    }
}

/// Implements the `PartialEq` trait for `RouteMatcher`.
///
/// This allows for comparing two `RouteMatcher` instances for equality.
impl PartialEq for RouteMatcher {
    /// Checks if two `RouteMatcher` instances are equal.
    ///
    /// # Arguments
    ///
    /// - `&Self` - The other `RouteMatcher` instance to compare against.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` if the instances are equal, `false` otherwise.
    fn eq(&self, other: &Self) -> bool {
        if self.get_static_route().len() != other.get_static_route().len() {
            return false;
        }
        for key in self.get_static_route().keys() {
            if !other.get_static_route().contains_key(key) {
                return false;
            }
        }
        if self.get_dynamic_route().len() != other.get_dynamic_route().len() {
            return false;
        }
        for (segment_count, routes) in self.get_dynamic_route() {
            match other.get_dynamic_route().get(segment_count) {
                Some(other_routes) if routes.len() == other_routes.len() => {
                    for (pattern, _) in routes {
                        if !other_routes
                            .iter()
                            .any(|entry: &(RoutePattern, ServerHookHandler)| &entry.0 == pattern)
                        {
                            return false;
                        }
                    }
                }
                _ => return false,
            }
        }
        if self.get_regex_route().len() != other.get_regex_route().len() {
            return false;
        }
        for (segment_count, routes) in self.get_regex_route() {
            match other.get_regex_route().get(segment_count) {
                Some(other_routes) if routes.len() == other_routes.len() => {
                    for (pattern, _) in routes {
                        if !other_routes
                            .iter()
                            .any(|entry: &(RoutePattern, ServerHookHandler)| &entry.0 == pattern)
                        {
                            return false;
                        }
                    }
                }
                _ => return false,
            }
        }
        true
    }
}

/// Implements the `Eq` trait for `RouteMatcher`.
///
/// This indicates that `RouteMatcher` has a total equality relation.
impl Eq for RouteMatcher {}

/// Implements the `Eq` trait for `RouteSegment`.
///
/// This indicates that `RouteSegment` has a total equality relation.
impl Eq for RouteSegment {}

/// Implements the `PartialOrd` trait for `RouteSegment`.
///
/// This allows for partial ordering of `RouteSegment` instances.
impl PartialOrd for RouteSegment {
    /// Partially compares two `RouteSegment` instances.
    ///
    /// # Arguments
    ///
    /// - `&Self` - The other `RouteSegment` instance to compare against.
    ///
    /// # Returns
    ///
    /// - `Option<Ordering>` - The ordering of the two instances.
    #[inline(always)]
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Implements the `Ord` trait for `RouteSegment`.
///
/// This allows for total ordering of `RouteSegment` instances.
impl Ord for RouteSegment {
    /// Compares two `RouteSegment` instances.
    ///
    /// # Arguments
    ///
    /// - `&Self` - The other `RouteSegment` instance to compare against.
    ///
    /// # Returns
    ///
    /// - `Ordering` - The ordering of the two instances.
    #[inline(always)]
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (Self::Static(left_static), Self::Static(right_static)) => {
                left_static.cmp(right_static)
            }
            (Self::Dynamic(left_dynamic), Self::Dynamic(right_dynamic)) => {
                left_dynamic.cmp(right_dynamic)
            }
            (Self::Regex(left_name, left_regex), Self::Regex(right_name, right_regex)) => left_name
                .cmp(right_name)
                .then_with(|| left_regex.as_str().cmp(right_regex.as_str())),
            (Self::Static(_), _) => Ordering::Less,
            (_, Self::Static(_)) => Ordering::Greater,
            (Self::Dynamic(_), _) => Ordering::Less,
            (_, Self::Dynamic(_)) => Ordering::Greater,
        }
    }
}

/// Implements the `PartialEq` trait for `RouteSegment`.
///
/// This allows for comparing two `RouteSegment` instances for equality.
impl PartialEq for RouteSegment {
    /// Checks if two `RouteSegment` instances are equal.
    ///
    /// # Arguments
    ///
    /// - `&Self` - The other `RouteSegment` instance to compare against.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` if the instances are equal, `false` otherwise.
    #[inline(always)]
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Static(left_value), Self::Static(right_value)) => left_value == right_value,
            (Self::Dynamic(left_value), Self::Dynamic(right_value)) => left_value == right_value,
            (Self::Regex(left_name, left_regex), Self::Regex(right_name, right_regex)) => {
                left_name == right_name && left_regex.as_str() == right_regex.as_str()
            }
            _ => false,
        }
    }
}

/// Implements the `Hash` trait for `RouteSegment`.
///
/// This allows `RouteSegment` to be used in hash-based collections.
impl Hash for RouteSegment {
    /// Hashes the `RouteSegment` instance.
    ///
    /// # Arguments
    ///
    /// - `&mut H` - The hasher to use.
    #[inline(always)]
    fn hash<H: Hasher>(&self, state: &mut H) {
        match self {
            Self::Static(static_value) => {
                0u8.hash(state);
                static_value.hash(state);
            }
            Self::Dynamic(dynamic_value) => {
                1u8.hash(state);
                dynamic_value.hash(state);
            }
            Self::Regex(name, regex) => {
                2u8.hash(state);
                name.hash(state);
                regex.as_str().hash(state);
            }
        }
    }
}

/// Fast ASCII bitmask helpers for common character-class route regex patterns.
impl FastAsciiClass {
    /// Sets a single ASCII byte bit inside `(lo, hi)`.
    ///
    /// # Arguments
    ///
    /// - `&mut u64` - Lower 64-bit mask (`0..64`).
    /// - `&mut u64` - Upper 64-bit mask (`64..128`).
    /// - `u8` - ASCII byte (`< 128`).
    #[inline(always)]
    fn set_bit(lo: &mut u64, hi: &mut u64, byte: u8) {
        if byte < 64 {
            *lo |= 1u64 << byte;
        } else {
            *hi |= 1u64 << (byte - 64);
        }
    }

    /// Reports whether `byte` cannot be represented inside a fast ASCII bracket class.
    ///
    /// # Arguments
    ///
    /// - `u8` - Candidate byte inside `[...]`.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when the byte is non-ASCII or a regex class metacharacter.
    #[inline(always)]
    fn is_unsupported_class_byte(byte: u8) -> bool {
        byte >= 128 || byte == b'\\' || byte == b'[' || byte == b']'
    }

    /// Attempts to compile a raw route regex pattern (without `\A(?:...)\z`) into a 128-bit ASCII mask.
    ///
    /// Supports exact single-class patterns such as `[a-z0-9-]+`, `[0-9]+`, `[a-zA-Z0-9_-]*`, `\d+`, and `\w+`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Raw route parameter regex pattern.
    ///
    /// # Returns
    ///
    /// - `Option<Self>` - Compiled bitmask when equivalent to the regex engine, or `None`.
    pub(super) fn try_compile(pattern: &str) -> Option<Self> {
        let bytes: &[u8] = pattern.as_bytes();
        if bytes.len() < 2 {
            return None;
        }
        let last: u8 = bytes[bytes.len() - 1];
        let allow_empty: bool = match last {
            b'+' => false,
            b'*' => true,
            _ => return None,
        };
        let body: &[u8] = &bytes[..bytes.len() - 1];
        let mut lo: u64 = 0;
        let mut hi: u64 = 0;
        if body == b"\\d" {
            for b in b'0'..=b'9' {
                Self::set_bit(&mut lo, &mut hi, b);
            }
            return Some(Self {
                lo,
                hi,
                allow_empty,
            });
        }
        if body == b"\\w" {
            for b in b'0'..=b'9' {
                Self::set_bit(&mut lo, &mut hi, b);
            }
            for b in b'A'..=b'Z' {
                Self::set_bit(&mut lo, &mut hi, b);
            }
            for b in b'a'..=b'z' {
                Self::set_bit(&mut lo, &mut hi, b);
            }
            Self::set_bit(&mut lo, &mut hi, b'_');
            return Some(Self {
                lo,
                hi,
                allow_empty,
            });
        }
        if body.len() < 3 || body[0] != b'[' || body[body.len() - 1] != b']' {
            return None;
        }
        let inner: &[u8] = &body[1..body.len() - 1];
        if inner[0] == b'^' {
            return None;
        }
        let mut idx: usize = 0;
        while idx < inner.len() {
            let b: u8 = inner[idx];
            if Self::is_unsupported_class_byte(b) {
                return None;
            }
            if idx + 2 < inner.len() && inner[idx + 1] == b'-' {
                let end_b: u8 = inner[idx + 2];
                if Self::is_unsupported_class_byte(end_b) {
                    return None;
                }
                for ch in b..=end_b {
                    Self::set_bit(&mut lo, &mut hi, ch);
                }
                idx += 3;
            } else {
                Self::set_bit(&mut lo, &mut hi, b);
                idx += 1;
            }
        }
        Some(Self {
            lo,
            hi,
            allow_empty,
        })
    }

    /// Evaluates whether every byte of `input` belongs to this ASCII character class.
    ///
    /// # Arguments
    ///
    /// - `&str` - Candidate path segment or tail slice.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when `input` matches the compiled class.
    #[inline(always)]
    pub(crate) fn is_match(self, input: &str) -> bool {
        let Self {
            allow_empty,
            lo,
            hi,
        } = self;
        let bytes: &[u8] = input.as_bytes();
        if bytes.is_empty() {
            return allow_empty;
        }
        for &b in bytes {
            if b >= 128 {
                return false;
            }
            let mask: u64 = if b < 64 { lo } else { hi };
            let bit: u64 = 1u64 << (b & 63);
            if (mask & bit) == 0 {
                return false;
            }
        }
        true
    }
}

/// Manages route patterns, including parsing and matching.
///
/// This struct is responsible for defining and validating route structures,
/// supporting static, dynamic, and regex-based path matching.
impl RoutePattern {
    /// Returns the precompiled ASCII fast-matcher slice aligned 1:1 with pattern segments.
    ///
    /// # Returns
    ///
    /// - `&[Option<FastAsciiClass>]` - Precompiled fast matchers for regex segments.
    #[inline(always)]
    pub(crate) fn fast_ascii_classes(&self) -> &[Option<FastAsciiClass>] {
        let Self(_, fast_classes) = self;
        fast_classes.as_slice()
    }
    /// Creates a new RoutePattern by parsing a route string.
    ///
    /// # Arguments
    ///
    /// - `&str` - The raw route string to parse.
    ///
    /// # Returns
    ///
    /// - `Result<RoutePattern, RouteError>` - The parsed RoutePattern on success, or RouteError on failure.
    pub(crate) fn new(route: &str) -> Result<RoutePattern, RouteError> {
        let (segments, fast_matchers): (Vec<RouteSegment>, Vec<Option<FastAsciiClass>>) =
            Self::parse_route(route)?;
        Ok(Self(segments, fast_matchers))
    }

    /// Parses a raw route string into RouteSegments and optional fast ASCII class matchers.
    ///
    /// This is the core logic for interpreting the route syntax.
    ///
    /// # Arguments
    ///
    /// - `&str` - The raw route string.
    ///
    /// # Returns
    ///
    /// - `Result<(Vec<RouteSegment>, Vec<Option<FastAsciiClass>>), RouteError>` - Segments and fast matchers.
    fn parse_route(
        route: &str,
    ) -> Result<(Vec<RouteSegment>, Vec<Option<FastAsciiClass>>), RouteError> {
        if route.is_empty() {
            return Err(RouteError::EmptyPattern);
        }
        let route: &str = route.strip_prefix(DEFAULT_HTTP_PATH).unwrap_or(route);
        if route.is_empty() {
            return Ok((Vec::new(), Vec::new()));
        }
        let estimated_segments: usize = route.matches(DEFAULT_HTTP_PATH).count() + 1;
        let mut segments: Vec<RouteSegment> = Vec::with_capacity(estimated_segments);
        let mut fast_matchers: Vec<Option<FastAsciiClass>> = Vec::with_capacity(estimated_segments);
        for segment in route.split(DEFAULT_HTTP_PATH) {
            if segment.starts_with(LEFT_BRACKET) && segment.ends_with(RIGHT_BRACKET) {
                let content: &str = &segment[1..segment.len() - 1];
                if let Some((name, pattern)) = content.split_once(COLON) {
                    let anchored: String = format!("\\A(?:{pattern})\\z");
                    match Regex::new(&anchored) {
                        Ok(regex) => {
                            segments.push(RouteSegment::Regex(name.to_owned(), regex));
                            fast_matchers.push(FastAsciiClass::try_compile(pattern));
                        }
                        Err(error) => {
                            return Err(RouteError::InvalidRegexPattern(format!(
                                "Invalid regex pattern '{}{}{}",
                                pattern, COLON, error
                            )));
                        }
                    }
                } else {
                    segments.push(RouteSegment::Dynamic(content.to_owned()));
                    fast_matchers.push(None);
                }
            } else {
                segments.push(RouteSegment::Static(segment.to_owned()));
                fast_matchers.push(None);
            }
        }
        Ok((segments, fast_matchers))
    }

    /// Matches this route pattern against a request path and populates `params`
    /// in place without allocating an intermediate segment vector.
    ///
    /// # Arguments
    ///
    /// - `&str` - The request path to match against.
    /// - `&mut HashMapXxHash3_64<String, String>` - The recycled parameter map to populate on match.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` if the pattern matched and `params` was populated.
    pub(crate) fn try_match_path_into(
        &self,
        path: &str,
        params: &mut HashMapXxHash3_64<String, String>,
    ) -> bool {
        let trimmed: &str = path.strip_prefix(DEFAULT_HTTP_PATH).unwrap_or(path);
        let route_segments: &[RouteSegment] = self.get_0().as_slice();
        let route_segments_len: usize = route_segments.len();
        if trimmed.is_empty() {
            return route_segments_len == 0;
        }
        let tail_regex_seg: Option<(&str, &Regex)> = match route_segments.last() {
            Some(RouteSegment::Regex(name, regex)) => Some((name.as_str(), regex)),
            _ => None,
        };
        let Some((tail_name, tail_regex)) = tail_regex_seg else {
            let mut captured: [MaybeUninit<(&str, &str)>; 16] =
                [const { MaybeUninit::uninit() }; 16];
            let mut captured_len: usize = 0;
            let mut overflow: Option<Vec<(&str, &str)>> = None;
            let mut seg_idx: usize = 0;
            for part in trimmed.split(DEFAULT_HTTP_PATH) {
                if part.is_empty() {
                    return false;
                }
                let Some(expected) = route_segments.get(seg_idx) else {
                    return false;
                };
                match expected {
                    RouteSegment::Static(literal) => {
                        if part != literal.as_str() {
                            return false;
                        }
                    }
                    RouteSegment::Dynamic(param_name) => {
                        if captured_len < captured.len() {
                            captured[captured_len].write((param_name.as_str(), part));
                            captured_len += 1;
                        } else {
                            overflow
                                .get_or_insert_with(Vec::new)
                                .push((param_name.as_str(), part));
                        }
                    }
                    RouteSegment::Regex(param_name, regex) => {
                        let matched: bool = match self.1.get(seg_idx).copied().flatten() {
                            Some(fast) => fast.is_match(part),
                            None => regex.is_match(part),
                        };
                        if !matched {
                            return false;
                        }
                        if captured_len < captured.len() {
                            captured[captured_len].write((param_name.as_str(), part));
                            captured_len += 1;
                        } else {
                            overflow
                                .get_or_insert_with(Vec::new)
                                .push((param_name.as_str(), part));
                        }
                    }
                }
                seg_idx += 1;
            }
            if seg_idx != route_segments_len {
                return false;
            }
            if overflow.is_none() && params.len() == captured_len && captured_len > 0 {
                let mut all_present: bool = true;
                for slot in &captured[..captured_len] {
                    // SAFETY: Every slot in `0..captured_len` was initialized via `MaybeUninit::write`.
                    let (param_name, _): (&str, &str) = unsafe { slot.assume_init() };
                    if !params.contains_key(param_name) {
                        all_present = false;
                        break;
                    }
                }
                if all_present {
                    for slot in &captured[..captured_len] {
                        // SAFETY: Every slot in `0..captured_len` was initialized via `MaybeUninit::write`.
                        let (param_name, part): (&str, &str) = unsafe { slot.assume_init() };
                        let _: Option<()> =
                            params.get_mut(param_name).map(|existing: &mut String| {
                                existing.clear();
                                existing.push_str(part);
                            });
                    }
                    return true;
                }
            }
            if !params.is_empty() {
                return_route_param_entries(params.drain());
            }
            if captured_len > 0 {
                ROUTE_PARAM_POOL.with(|pool: &RefCell<Vec<(String, String)>>| {
                    let mut pool: RefMut<'_, Vec<(String, String)>> = pool.borrow_mut();
                    for slot in &captured[..captured_len] {
                        // SAFETY: Every slot in `0..captured_len` was initialized via `MaybeUninit::write`.
                        let (param_name, part): (&str, &str) = unsafe { slot.assume_init() };
                        let (mut key, mut val): (String, String) = pool.pop().unwrap_or_default();
                        key.clear();
                        val.clear();
                        key.push_str(param_name);
                        val.push_str(part);
                        params.insert(key, val);
                    }
                    if let Some(extra) = overflow {
                        for (param_name, part) in extra {
                            let (mut key, mut val): (String, String) =
                                pool.pop().unwrap_or_default();
                            key.clear();
                            val.clear();
                            key.push_str(param_name);
                            val.push_str(part);
                            params.insert(key, val);
                        }
                    }
                });
            }
            return true;
        };
        let prefix_len: usize = route_segments_len - 1;
        let mut captured: [MaybeUninit<(&str, &str)>; 16] = [const { MaybeUninit::uninit() }; 16];
        let mut captured_len: usize = 0;
        let mut overflow: Option<Vec<(&str, &str)>> = None;
        let sep_byte: u8 = DEFAULT_HTTP_PATH_BYTES[0];
        let trimmed_bytes: &[u8] = trimmed.as_bytes();
        let mut offset: usize = 0;
        for (seg_idx, expected) in route_segments[..prefix_len].iter().enumerate() {
            if offset >= trimmed_bytes.len() {
                return false;
            }
            let rel_end: usize = trimmed_bytes[offset..]
                .iter()
                .position(|byte: &u8| *byte == sep_byte)
                .unwrap_or(trimmed_bytes.len() - offset);
            let seg_end: usize = offset + rel_end;
            let part: &str = &trimmed[offset..seg_end];
            if part.is_empty() {
                return false;
            }
            match expected {
                RouteSegment::Static(literal) => {
                    if part != literal.as_str() {
                        return false;
                    }
                }
                RouteSegment::Dynamic(param_name) => {
                    if captured_len < captured.len() {
                        captured[captured_len].write((param_name.as_str(), part));
                        captured_len += 1;
                    } else {
                        overflow
                            .get_or_insert_with(Vec::new)
                            .push((param_name.as_str(), part));
                    }
                }
                RouteSegment::Regex(param_name, regex) => {
                    let matched: bool = match self.1.get(seg_idx).copied().flatten() {
                        Some(fast) => fast.is_match(part),
                        None => regex.is_match(part),
                    };
                    if !matched {
                        return false;
                    }
                    if captured_len < captured.len() {
                        captured[captured_len].write((param_name.as_str(), part));
                        captured_len += 1;
                    } else {
                        overflow
                            .get_or_insert_with(Vec::new)
                            .push((param_name.as_str(), part));
                    }
                }
            }
            offset = if seg_end < trimmed_bytes.len() {
                seg_end + 1
            } else {
                trimmed_bytes.len()
            };
        }
        let tail_slice: &str = trimmed.get(offset..).unwrap_or(EMPTY_STR);
        let tail_matched: bool = match self.1.last().copied().flatten() {
            Some(fast) => fast.is_match(tail_slice),
            None => tail_regex.is_match(tail_slice),
        };
        if !tail_matched {
            return false;
        }
        if overflow.is_none() && params.len() == captured_len + 1 {
            let mut all_present: bool = params.contains_key(tail_name);
            if all_present {
                for slot in &captured[..captured_len] {
                    // SAFETY: Every slot in `0..captured_len` was initialized via `MaybeUninit::write`.
                    let (param_name, _): (&str, &str) = unsafe { slot.assume_init() };
                    if !params.contains_key(param_name) {
                        all_present = false;
                        break;
                    }
                }
            }
            if all_present {
                for slot in &captured[..captured_len] {
                    // SAFETY: Every slot in `0..captured_len` was initialized via `MaybeUninit::write`.
                    let (param_name, part): (&str, &str) = unsafe { slot.assume_init() };
                    let _: Option<()> = params.get_mut(param_name).map(|existing: &mut String| {
                        existing.clear();
                        existing.push_str(part);
                    });
                }
                let _: Option<()> = params.get_mut(tail_name).map(|existing_tail: &mut String| {
                    existing_tail.clear();
                    existing_tail.push_str(tail_slice);
                });
                return true;
            }
        }
        if !params.is_empty() {
            return_route_param_entries(params.drain());
        }
        ROUTE_PARAM_POOL.with(|pool: &RefCell<Vec<(String, String)>>| {
            let mut pool: RefMut<'_, Vec<(String, String)>> = pool.borrow_mut();
            for slot in &captured[..captured_len] {
                // SAFETY: Every slot in `0..captured_len` was initialized via `MaybeUninit::write`.
                let (param_name, part): (&str, &str) = unsafe { slot.assume_init() };
                let (mut key, mut val): (String, String) = pool.pop().unwrap_or_default();
                key.clear();
                val.clear();
                key.push_str(param_name);
                val.push_str(part);
                params.insert(key, val);
            }
            if let Some(extra) = overflow {
                for (param_name, part) in extra {
                    let (mut key, mut val): (String, String) = pool.pop().unwrap_or_default();
                    key.clear();
                    val.clear();
                    key.push_str(param_name);
                    val.push_str(part);
                    params.insert(key, val);
                }
            }
            let (mut tail_key, mut tail_val): (String, String) = pool.pop().unwrap_or_default();
            tail_key.clear();
            tail_val.clear();
            tail_key.push_str(tail_name);
            tail_val.push_str(tail_slice);
            params.insert(tail_key, tail_val);
        });
        true
    }

    /// Checks if the route pattern is static.
    ///
    /// # Returns
    ///
    /// - `bool` - true if the pattern is static, false otherwise.
    #[inline(always)]
    pub(crate) fn is_static(&self) -> bool {
        self.get_0()
            .iter()
            .all(|segment: &RouteSegment| matches!(segment, RouteSegment::Static(_)))
    }

    /// Checks if the route pattern is dynamic.
    ///
    /// # Returns
    ///
    /// - `bool` - true if the pattern is dynamic, false otherwise.
    #[inline(always)]
    pub(crate) fn is_dynamic(&self) -> bool {
        self.get_0()
            .iter()
            .any(|segment: &RouteSegment| matches!(segment, RouteSegment::Dynamic(_)))
            && self
                .get_0()
                .iter()
                .all(|segment: &RouteSegment| !matches!(segment, RouteSegment::Regex(_, _)))
    }

    /// Gets the number of segments in this route pattern.
    ///
    /// # Returns
    ///
    /// - `usize` - The number of segments.
    #[inline(always)]
    pub(crate) fn segment_count(&self) -> usize {
        self.get_0().len()
    }

    /// Checks if the last segment is a regex pattern.
    ///
    /// # Returns
    ///
    /// - `bool` - true if the last segment is a regex, false otherwise.
    #[inline(always)]
    pub(crate) fn has_tail_regex(&self) -> bool {
        matches!(self.get_0().last(), Some(RouteSegment::Regex(_, _)))
    }
}

/// Manages a collection of route, enabling efficient lookup and dispatch.
///
/// This struct stores route categorized by type (static, dynamic, regex)
/// to quickly find the appropriate hook for incoming requests.
impl RouteMatcher {
    /// Creates a new, empty RouteMatcher.
    ///
    /// # Returns
    ///
    /// - `RouteMatcher` - A new RouteMatcher instance with empty route stores.
    #[inline(always)]
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Counts the number of segments in a path.
    ///
    /// # Arguments
    ///
    /// - `&str` - The path to count segments in.
    ///
    /// # Returns
    ///
    /// - `usize` - The number of segments.
    #[inline(always)]
    fn count_path_segments(path: &str) -> usize {
        let path: &str = path.strip_prefix(DEFAULT_HTTP_PATH).unwrap_or(path);
        if path.is_empty() {
            return 0;
        }
        let sep: u8 = DEFAULT_HTTP_PATH_BYTES[0];
        let mut count: usize = 1;
        for &byte in path.as_bytes() {
            if byte == sep {
                count += 1;
            }
        }
        count
    }

    /// Adds a new route and its hook to the matcher.
    ///
    /// Adds a route hook to the matcher.
    ///
    /// This method categorizes the route as static, dynamic, or regex based on its pattern
    /// and stores it in the appropriate collection.
    ///
    /// # Arguments
    ///
    /// - `&str` - The route pattern string.
    /// - `ServerHookHandler` - The boxed route hook.
    ///
    /// # Returns
    ///
    /// - `Result<(), RouteError>` - Ok on success, or RouteError if pattern is duplicate.
    pub(crate) fn add(&mut self, pattern: &str, hook: ServerHookHandler) -> Result<(), RouteError> {
        let route_pattern: RoutePattern = RoutePattern::new(pattern)?;
        if route_pattern.is_static() {
            if self.get_static_route().contains_key(pattern) {
                return Err(RouteError::DuplicatePattern(pattern.to_owned()));
            }
            self.get_mut_static_route()
                .insert(pattern.to_string(), hook);
            return Ok(());
        }
        let target_map: &mut ServerHookPatternRoute = if route_pattern.is_dynamic() {
            self.get_mut_dynamic_route()
        } else {
            self.get_mut_regex_route()
        };
        let segment_count: usize = route_pattern.segment_count();
        let routes_for_count: &mut Vec<(RoutePattern, ServerHookHandler)> =
            target_map.entry(segment_count).or_default();
        match routes_for_count.binary_search_by(|entry: &(RoutePattern, ServerHookHandler)| {
            entry.0.cmp(&route_pattern)
        }) {
            Ok(_) => return Err(RouteError::DuplicatePattern(pattern.to_owned())),
            Err(pos) => routes_for_count.insert(pos, (route_pattern, hook)),
        }
        Ok(())
    }

    /// Resolves a route hook by reference (no Arc::clone) for hot-path use.
    ///
    /// Returns a reference to the matched `ServerHookHandler` if any. The
    /// caller must clone if it needs to retain the hook beyond the await point.
    /// Returns `None` if no route matched.
    ///
    /// # Arguments
    ///
    /// - `&'a self` - The route table to search.
    /// - `&mut Context` - The request context (for storing route params).
    /// - `&str` - The request path to resolve.
    ///
    /// # Returns
    ///
    /// - `Option<&'a ServerHookHandler>`: The matched handler, or `None` when no
    ///   route matched.
    pub fn try_resolve_route<'a>(
        &'a self,
        ctx: &mut Context,
        path: &str,
    ) -> Option<&'a ServerHookHandler> {
        if let Some(hook) = self.get_static_route().get(path) {
            return Some(hook);
        }
        if self.get_dynamic_route().is_empty() && self.get_regex_route().is_empty() {
            return None;
        }
        let path_segment_count: usize = Self::count_path_segments(path);
        if let Some(routes) = self.get_dynamic_route().get(&path_segment_count) {
            for (pattern, hook) in routes {
                if pattern.try_match_path_into(path, ctx.get_mut_route_params()) {
                    return Some(hook);
                }
            }
        }
        if let Some(routes) = self.get_regex_route().get(&path_segment_count) {
            for (pattern, hook) in routes {
                if pattern.try_match_path_into(path, ctx.get_mut_route_params()) {
                    return Some(hook);
                }
            }
        }
        for (&segment_count, routes) in self.get_regex_route() {
            if segment_count == path_segment_count || segment_count > path_segment_count + 1 {
                continue;
            }
            for (pattern, hook) in routes {
                if pattern.has_tail_regex()
                    && pattern.try_match_path_into(path, ctx.get_mut_route_params())
                {
                    return Some(hook);
                }
            }
        }
        None
    }
}
