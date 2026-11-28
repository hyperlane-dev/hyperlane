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
            static_route: hash_map_xx_hash3_64(),
            dynamic_route: hash_map_xx_hash3_64(),
            regex_route: hash_map_xx_hash3_64(),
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

/// Manages route patterns, including parsing and matching.
///
/// This struct is responsible for defining and validating route structures,
/// supporting static, dynamic, and regex-based path matching.
impl RoutePattern {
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
        Ok(Self(Self::parse_route(route)?))
    }

    /// Parses a raw route string into RouteSegments.
    ///
    /// This is the core logic for interpreting the route syntax.
    ///
    /// # Arguments
    ///
    /// - `&str` - The raw route string.
    ///
    /// # Returns
    ///
    /// - `Result<RouteSegmentList, RouteError>` - Vector of RouteSegments on success, or RouteError on failure.
    fn parse_route(route: &str) -> Result<RouteSegmentList, RouteError> {
        if route.is_empty() {
            return Err(RouteError::EmptyPattern);
        }
        let route: &str = route.strip_prefix(DEFAULT_HTTP_PATH).unwrap_or(route);
        if route.is_empty() {
            return Ok(Vec::new());
        }
        let estimated_segments: usize = route.matches(DEFAULT_HTTP_PATH).count() + 1;
        let mut segments: RouteSegmentList = Vec::with_capacity(estimated_segments);
        for segment in route.split(DEFAULT_HTTP_PATH) {
            if segment.starts_with(LEFT_BRACKET) && segment.ends_with(RIGHT_BRACKET) {
                let content: &str = &segment[1..segment.len() - 1];
                if let Some((name, pattern)) = content.split_once(COLON) {
                    let anchored: String = format!("\\A(?:{pattern})\\z");
                    match Regex::new(&anchored) {
                        Ok(regex) => {
                            segments.push(RouteSegment::Regex(name.to_owned(), regex));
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
                }
            } else {
                segments.push(RouteSegment::Static(segment.to_owned()));
            }
        }
        Ok(segments)
    }

    /// Fast-path matcher for purely static route patterns.
    ///
    /// Walks the request path bytes once, comparing each segment against the
    /// expected static literal in the pattern. Performs **no Vec allocation**
    /// and returns an empty `RouteParams` on success.
    ///
    /// The caller must guarantee `self.is_purely_static()` is `true` and that
    /// `path` is non-empty after the leading `/` has been trimmed.
    ///
    /// # Arguments
    ///
    /// - `&str` - The request path (already trimmed of the leading slash).
    ///
    /// # Returns
    ///
    /// - `Option<RouteParams>` - `Some` with an empty params map on match, `None` otherwise.
    fn try_match_static_path(&self, path: &str) -> Option<RouteParams> {
        let route_segments_len: usize = self.get_0().len();
        let path_bytes: &[u8] = path.as_bytes();
        let path_separator_byte: u8 = DEFAULT_HTTP_PATH_BYTES[0];
        let mut segment_start: usize = 0;
        let mut matched_segments: usize = 0;
        let mut saw_content: bool = false;
        for (byte_index, &current_byte) in path_bytes.iter().enumerate() {
            if current_byte == path_separator_byte {
                saw_content = true;
                let expected: &str = match self.get_0().get(matched_segments) {
                    Some(RouteSegment::Static(s)) => s.as_str(),
                    Some(_) => return None,
                    None => return None,
                };
                if &path[segment_start..byte_index] != expected {
                    return None;
                }
                matched_segments += 1;
                segment_start = byte_index + 1;
            }
        }
        if segment_start < path.len() {
            saw_content = true;
            let expected: &str = match self.get_0().get(matched_segments) {
                Some(RouteSegment::Static(s)) => s.as_str(),
                Some(_) => return None,
                None => return None,
            };
            if &path[segment_start..] != expected {
                return None;
            }
            matched_segments += 1;
        }
        let all_matched: bool = matched_segments == route_segments_len;
        let empty_single_match: bool = !saw_content && route_segments_len == 1 && path.is_empty();
        if all_matched || empty_single_match {
            Some(hash_map_xx_hash3_64())
        } else {
            None
        }
    }

    /// Matches this route pattern against a request path and populates `params`
    /// in place without allocating an intermediate segment vector.
    ///
    /// # Arguments
    ///
    /// - `&str` - The request path to match against.
    /// - `&mut RouteParams` - The recycled parameter map to populate on match.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` if the pattern matched and `params` was populated.
    pub(crate) fn try_match_path_into(&self, path: &str, params: &mut RouteParams) -> bool {
        let trimmed: &str = path.strip_prefix(DEFAULT_HTTP_PATH).unwrap_or(path);
        let route_segments: &[RouteSegment] = self.get_0().as_slice();
        let route_segments_len: usize = route_segments.len();
        if trimmed.is_empty() {
            return route_segments_len == 0;
        }
        if self.is_static() {
            return self.try_match_static_path(trimmed).is_some();
        }
        let is_tail_regex: bool = matches!(route_segments.last(), Some(RouteSegment::Regex(_, _)));
        if !is_tail_regex {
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
                        if !regex.is_match(part) {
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
            if !params.is_empty() {
                for pair in params.drain() {
                    return_route_param_entry(pair);
                }
            }
            for slot in &captured[..captured_len] {
                // SAFETY: Every slot in `0..captured_len` was initialized via `MaybeUninit::write`.
                let (param_name, part): (&str, &str) = unsafe { slot.assume_init() };
                let (mut key, mut val): (String, String) = take_route_param_entry();
                key.push_str(param_name);
                val.push_str(part);
                params.insert(key, val);
            }
            if let Some(extra) = overflow {
                for (param_name, part) in extra {
                    let (mut key, mut val): (String, String) = take_route_param_entry();
                    key.push_str(param_name);
                    val.push_str(part);
                    params.insert(key, val);
                }
            }
            return true;
        }
        match self.try_match_path(path) {
            Some(matched) => {
                *params = matched;
                true
            }
            None => false,
        }
    }

    /// Matches this route pattern against a request path.
    ///
    /// If the pattern matches, extracts any dynamic or regex parameters.
    ///
    /// # Arguments
    ///
    /// - `&str` - The request path to match against.
    ///
    /// # Returns
    ///
    /// - `Option<RouteParams>` - Some with parameters if matched, None otherwise.
    pub(crate) fn try_match_path(&self, path: &str) -> Option<RouteParams> {
        let path: &str = path.strip_prefix(DEFAULT_HTTP_PATH).unwrap_or(path);
        let route_segments_len: usize = self.get_0().len();
        let is_tail_regex: bool = matches!(self.get_0().last(), Some(RouteSegment::Regex(_, _)));
        if path.is_empty() {
            if route_segments_len == 0 {
                return Some(hash_map_xx_hash3_64());
            }
            return None;
        }
        if self.is_static() {
            return self.try_match_static_path(path);
        }
        let mut path_segments: PathComponentList = Vec::with_capacity(route_segments_len);
        for segment in path.split(DEFAULT_HTTP_PATH) {
            if segment.is_empty() {
                if !is_tail_regex {
                    return None;
                }
                if path_segments.len() < route_segments_len - 1 {
                    return None;
                }
            }
            path_segments.push(segment);
        }
        let path_segments_len: usize = path_segments.len();
        if (!is_tail_regex && path_segments_len != route_segments_len)
            || (is_tail_regex && path_segments_len < route_segments_len - 1)
        {
            return None;
        }
        let mut params: RouteParams = hash_map_xx_hash3_64();
        for (idx, segment) in self.get_0().iter().enumerate() {
            match segment {
                RouteSegment::Static(expected_path) => {
                    if path_segments.get(idx).copied() != Some(expected_path.as_str()) {
                        return None;
                    }
                }
                RouteSegment::Dynamic(param_name) => {
                    let val: &str = path_segments.get(idx)?;
                    if val.is_empty() {
                        return None;
                    }
                    params.insert(param_name.clone(), val.to_string());
                }
                RouteSegment::Regex(param_name, regex) => {
                    if idx == route_segments_len - 1 {
                        let segment_value: String = path_segments[idx..].join(DEFAULT_HTTP_PATH);
                        if !regex.is_match(&segment_value) {
                            return None;
                        }
                        params.insert(param_name.clone(), segment_value);
                        return Some(params);
                    }
                    let val: &str = path_segments.get(idx)?;
                    if !regex.is_match(val) {
                        return None;
                    }
                    params.insert(param_name.clone(), val.to_string());
                }
            }
        }
        Some(params)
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
