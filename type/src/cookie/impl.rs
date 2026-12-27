use super::*;

/// Implements the `std::error::Error` trait for `CookieError`.
impl Error for CookieError {}

/// Implements the `Display` trait for `CookieError`.
impl Display for CookieError {
    /// Formats the `CookieError` variant into a human-readable string.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - The formatter used for writing the formatted string.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - The formatting result.
    #[inline(always)]
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidName => write!(f, "Invalid cookie name"),
            Self::InvalidValue => write!(f, "Invalid cookie value"),
            Self::InvalidAttribute => write!(f, "Invalid cookie attribute"),
            Self::Unknown => write!(f, "Unknown cookie error"),
        }
    }
}

/// Implementation for `CookieBuilder`.
impl CookieBuilder {
    /// Creates a new cookie builder instance.
    ///
    /// # Arguments
    ///
    /// - `N` - The cookie name, which requires the `AsRef<str>` bound.
    /// - `V` - The cookie value, which requires the `AsRef<str>` bound.
    ///
    /// # Returns
    ///
    /// - `CookieBuilder` - A new builder instance.
    #[inline(always)]
    pub fn new<N, V>(name: N, value: V) -> Self
    where
        N: AsRef<str>,
        V: AsRef<str>,
    {
        Self {
            name: name.as_ref().to_owned(),
            value: value.as_ref().to_owned(),
            expires: None,
            max_age: None,
            domain: None,
            path: None,
            secure: None,
            http_only: None,
            same_site: None,
        }
    }

    /// Parses a `Set-Cookie` header string into a `CookieBuilder`.
    ///
    /// This method takes a `Set-Cookie` header string and extracts the various
    /// attributes of a cookie, populating a `CookieBuilder` instance.
    ///
    /// A name that is not a token and a value that carries a control byte are
    /// refused, because RFC 6265 Section 4.1.1 admits neither in a cookie
    /// pair, and a name that carries a separator would turn the rest of the
    /// name into an attribute. An attribute whose value carries a control byte
    /// or a semicolon is skipped rather than kept, for the same reason.
    ///
    /// # Arguments
    ///
    /// - `C` - The `Set-Cookie` header string to parse, which requires the `AsRef<str>` bound.
    ///
    /// # Returns
    ///
    /// A `CookieBuilder` instance populated with the parsed cookie attributes.
    #[inline(always)]
    pub fn parse<C>(cookie: C) -> Self
    where
        C: AsRef<str>,
    {
        Self::parse_str(cookie.as_ref())
    }

    /// Outlined non-generic `Set-Cookie` header parser.
    ///
    /// # Arguments
    ///
    /// - `&str` - The `Set-Cookie` header string to parse.
    ///
    /// # Returns
    ///
    /// - `Self` - Populated [`CookieBuilder`] instance.
    fn parse_str(cookie_ref: &str) -> Self {
        let mut cookie_builder: Self = Self::default();
        let bytes: &[u8] = cookie_ref.as_bytes();
        let len: usize = bytes.len();
        let first_end: usize = find_byte_swar(bytes, SEMICOLON_U8).unwrap_or(len);
        let first_part: &str = trim_cookie_slice(&cookie_ref[..first_end]);
        if let Some(eq_rel) = find_byte_swar(first_part.as_bytes(), EQUAL_U8) {
            let name: &str = trim_cookie_slice(&first_part[..eq_rel]);
            let value: &str = trim_cookie_slice(&first_part[eq_rel + 1..]);
            if is_cookie_name_valid(name) && !has_control_byte(value.as_bytes()) {
                cookie_builder.set_name(name);
                cookie_builder.set_value(value);
            }
        }
        if first_end >= len {
            return cookie_builder;
        }
        let mut pos: usize = first_end + 1;
        while pos < len {
            let seg_start: usize = pos;
            match find_semi_or_eq(&bytes[seg_start..]) {
                Some((rel, delim)) if delim == EQUAL_U8 => {
                    let eq_idx: usize = seg_start + rel;
                    let val_start: usize = eq_idx + 1;
                    let seg_end: usize = match find_byte_swar(&bytes[val_start..], SEMICOLON_U8) {
                        Some(s_rel) => val_start + s_rel,
                        None => len,
                    };
                    pos = if seg_end < len { seg_end + 1 } else { len };
                    let key: &str = trim_cookie_slice(&cookie_ref[seg_start..eq_idx]);
                    let value: &str = trim_cookie_slice(&cookie_ref[val_start..seg_end]);
                    if !is_cookie_attribute_valid(value) {
                        continue;
                    }
                    match key.len() {
                        4 if key.eq_ignore_ascii_case(COOKIE_PATH_LOWERCASE) => {
                            cookie_builder.set_path(value);
                        }
                        6 if key.eq_ignore_ascii_case(COOKIE_DOMAIN_LOWERCASE) => {
                            cookie_builder.set_domain(value);
                        }
                        7 if key.eq_ignore_ascii_case(COOKIE_EXPIRES_LOWERCASE) => {
                            cookie_builder.set_expires(value);
                        }
                        7 if key.eq_ignore_ascii_case(COOKIE_MAX_AGE_LOWERCASE) => {
                            if let Ok(max_age_value) = value.parse::<i64>() {
                                cookie_builder.set_max_age(max_age_value);
                            }
                        }
                        8 if key.eq_ignore_ascii_case(COOKIE_SAME_SITE_LOWERCASE) => {
                            cookie_builder.set_same_site(value);
                        }
                        _ => {}
                    }
                }
                other => {
                    let seg_end: usize = match other {
                        Some((rel, _)) => seg_start + rel,
                        None => len,
                    };
                    pos = if seg_end < len { seg_end + 1 } else { len };
                    let part: &str = trim_cookie_slice(&cookie_ref[seg_start..seg_end]);
                    match part.len() {
                        6 if part.eq_ignore_ascii_case(COOKIE_SECURE_LOWERCASE) => {
                            cookie_builder.secure();
                        }
                        8 if part.eq_ignore_ascii_case(COOKIE_HTTP_ONLY_LOWERCASE) => {
                            cookie_builder.http_only();
                        }
                        _ => {}
                    }
                }
            }
        }
        cookie_builder
    }

    /// Sets the expiration date for the cookie.
    ///
    /// # Arguments
    ///
    /// - `E` - The expiration date, which requires the `AsRef<str>` bound.
    ///
    /// # Returns
    ///
    /// The `CookieBuilder` instance for method chaining.
    #[inline(always)]
    pub fn set_expires<E>(&mut self, expires: E) -> &mut Self
    where
        E: AsRef<str>,
    {
        self.expires = Some(expires.as_ref().to_owned());
        self
    }

    /// Sets the maximum age for the cookie in seconds.
    ///
    /// # Arguments
    ///
    /// - `M` - The maximum age in seconds, which requires the `Into<i64>` bound.
    ///
    /// # Returns
    ///
    /// The `CookieBuilder` instance for method chaining.
    #[inline(always)]
    pub fn set_max_age<M>(&mut self, max_age: M) -> &mut Self
    where
        M: Into<i64>,
    {
        self.max_age = Some(max_age.into());
        self
    }

    /// Sets the domain for the cookie.
    ///
    /// # Arguments
    ///
    /// - `D` - The domain for the cookie, which requires the `AsRef<str>` bound.
    ///
    /// # Returns
    ///
    /// The `CookieBuilder` instance for method chaining.
    #[inline(always)]
    pub fn set_domain<D>(&mut self, domain: D) -> &mut Self
    where
        D: AsRef<str>,
    {
        self.domain = Some(domain.as_ref().to_owned());
        self
    }

    /// Sets the path for the cookie.
    ///
    /// # Arguments
    ///
    /// - `T` - The path for the cookie, which requires the `AsRef<str>` bound.
    ///
    /// # Returns
    ///
    /// The `CookieBuilder` instance for method chaining.
    #[inline(always)]
    pub fn set_path<T>(&mut self, path: T) -> &mut Self
    where
        T: AsRef<str>,
    {
        self.path = Some(path.as_ref().to_owned());
        self
    }

    /// Sets the `Secure` flag for the cookie.
    ///
    /// This flag indicates that the cookie should only be transmitted over secure (HTTPS) connections.
    ///
    /// # Returns
    ///
    /// The `CookieBuilder` instance for method chaining.
    #[inline(always)]
    pub fn secure(&mut self) -> &mut Self {
        *self.get_mut_secure() = Some(true);
        self
    }

    /// Sets the `HttpOnly` flag for the cookie.
    ///
    /// This flag prevents client-side JavaScript from accessing the cookie.
    ///
    /// # Returns
    ///
    /// The `CookieBuilder` instance for method chaining.
    #[inline(always)]
    pub fn http_only(&mut self) -> &mut Self {
        *self.get_mut_http_only() = Some(true);
        self
    }

    /// Explicitly disables the `Secure` flag for the cookie.
    ///
    /// This method explicitly sets the `Secure` flag to `false`, which may be useful
    /// for overriding default secure settings or for testing purposes.
    ///
    /// # Returns
    ///
    /// The `CookieBuilder` instance for method chaining.
    #[inline(always)]
    pub fn disable_secure(&mut self) -> &mut Self {
        *self.get_mut_secure() = Some(false);
        self
    }

    /// Explicitly disables the `HttpOnly` flag for the cookie.
    ///
    /// This method explicitly sets the `HttpOnly` flag to `false`, which may be useful
    /// for overriding default HttpOnly settings or for testing purposes.
    ///
    /// # Returns
    ///
    /// The `CookieBuilder` instance for method chaining.
    #[inline(always)]
    pub fn disable_http_only(&mut self) -> &mut Self {
        *self.get_mut_http_only() = Some(false);
        self
    }

    /// Sets the `SameSite` policy for the cookie.
    ///
    /// # Arguments
    ///
    /// - `T` - The `SameSite` policy, which requires the `AsRef<str>` bound.
    ///
    /// # Returns
    ///
    /// The `CookieBuilder` instance for method chaining.
    #[inline(always)]
    pub fn set_same_site<T>(&mut self, same_site: T) -> &mut Self
    where
        T: AsRef<str>,
    {
        self.same_site = Some(same_site.as_ref().to_owned());
        self
    }

    /// Builds the cookie string according to the `Set-Cookie` header format.
    ///
    /// The name, the value and every attribute are checked against the
    /// grammar of RFC 6265 Section 4.1.1 first, so a value that carries a
    /// control byte cannot end the header line and turn the rest of the
    /// cookie into a second header. A cookie that fails the check is not
    /// emitted at all, which is safer than emitting a truncated one.
    ///
    /// # Returns
    ///
    /// - `String` - A formatted cookie string ready to be sent in a `Set-Cookie` header.
    pub fn build(&self) -> String {
        self.try_build().unwrap_or_default()
    }

    /// Builds the cookie string, reporting why a cookie may not be built.
    ///
    /// The name, the value and every attribute are checked against the
    /// grammar of RFC 6265 Section 4.1.1. A name that is not a token would
    /// end early and turn the rest of it into an attribute, a value that
    /// carries a control byte would end the header line, and an attribute
    /// that carries a semicolon would start another attribute.
    ///
    /// # Returns
    ///
    /// - `Result<String, CookieError>` - The formatted cookie string, or the
    ///   reason the cookie cannot be represented.
    pub fn try_build(&self) -> Result<String, CookieError> {
        if self.get_name().is_empty() {
            return Err(CookieError::InvalidName);
        }
        if !is_cookie_name_valid(self.get_name()) {
            return Err(CookieError::InvalidName);
        }
        if !is_cookie_value_valid(self.get_value()) {
            return Err(CookieError::InvalidValue);
        }
        if let Some(expires_value) = self.try_get_expires()
            && !is_cookie_attribute_valid(expires_value)
        {
            return Err(CookieError::InvalidAttribute);
        }
        if let Some(domain_value) = self.try_get_domain()
            && !is_cookie_attribute_valid(domain_value)
        {
            return Err(CookieError::InvalidAttribute);
        }
        if let Some(path_value) = self.try_get_path()
            && !is_cookie_attribute_valid(path_value)
        {
            return Err(CookieError::InvalidAttribute);
        }
        if let Some(same_site_value) = self.try_get_same_site()
            && !is_cookie_attribute_valid(same_site_value)
        {
            return Err(CookieError::InvalidAttribute);
        }
        let mut max_age_buf: [u8; 20] = [0u8; 20];
        let mut max_age_start: usize = max_age_buf.len();
        let has_max_age: bool = if let Some(max_age_value) = self.try_get_max_age() {
            let mut num: u64 = max_age_value.unsigned_abs();
            while num >= 100 {
                let pair: usize = ((num % 100) as usize) * 2;
                num /= 100;
                max_age_start -= 2;
                max_age_buf[max_age_start] = DIGITS_200[pair];
                max_age_buf[max_age_start + 1] = DIGITS_200[pair + 1];
            }
            if num < 10 {
                max_age_start -= 1;
                max_age_buf[max_age_start] = ZERO_STR_U8 + (num as u8);
            } else {
                let pair: usize = (num as usize) * 2;
                max_age_start -= 2;
                max_age_buf[max_age_start] = DIGITS_200[pair];
                max_age_buf[max_age_start + 1] = DIGITS_200[pair + 1];
            }
            if max_age_value < 0 {
                max_age_start -= 1;
                max_age_buf[max_age_start] = COOKIE_MINUS_SIGN;
            }
            true
        } else {
            false
        };
        let mut total_len: usize = self.get_name().len() + 1 + self.get_value().len();
        if let Some(expires_value) = self.try_get_expires() {
            total_len += COOKIE_EXPIRES_ATTRIBUTE_LOWERCASE.len() + expires_value.len();
        }
        if has_max_age {
            total_len +=
                COOKIE_MAX_AGE_ATTRIBUTE_LOWERCASE.len() + (max_age_buf.len() - max_age_start);
        }
        if let Some(domain_value) = self.try_get_domain() {
            total_len += COOKIE_DOMAIN_ATTRIBUTE_LOWERCASE.len() + domain_value.len();
        }
        if let Some(path_value) = self.try_get_path() {
            total_len += COOKIE_PATH_ATTRIBUTE_LOWERCASE.len() + path_value.len();
        }
        if let Some(true) = self.try_get_secure() {
            total_len += COOKIE_SECURE_ATTRIBUTE_LOWERCASE.len();
        }
        if let Some(true) = self.try_get_http_only() {
            total_len += COOKIE_HTTP_ONLY_ATTRIBUTE_LOWERCASE.len();
        }
        if let Some(same_site_value) = self.try_get_same_site() {
            total_len += COOKIE_SAME_SITE_ATTRIBUTE_LOWERCASE.len() + same_site_value.len();
        }
        let mut out: Vec<u8> = Vec::new();
        let mut writer: VecSpareWriter<'_> = VecSpareWriter::with_reserved(&mut out, total_len);
        // SAFETY: `writer` reserved exact `total_len` bytes matching every valid UTF-8 write below.
        unsafe {
            writer.write_bytes_unchecked(self.get_name().as_bytes());
            writer.write_byte_unchecked(EQUAL_U8);
            writer.write_bytes_unchecked(self.get_value().as_bytes());
            if let Some(expires_value) = self.try_get_expires() {
                writer.write_bytes_unchecked(COOKIE_EXPIRES_ATTRIBUTE_LOWERCASE.as_bytes());
                writer.write_bytes_unchecked(expires_value.as_bytes());
            }
            if has_max_age {
                writer.write_bytes_unchecked(COOKIE_MAX_AGE_ATTRIBUTE_LOWERCASE.as_bytes());
                writer.write_bytes_unchecked(&max_age_buf[max_age_start..]);
            }
            if let Some(domain_value) = self.try_get_domain() {
                writer.write_bytes_unchecked(COOKIE_DOMAIN_ATTRIBUTE_LOWERCASE.as_bytes());
                writer.write_bytes_unchecked(domain_value.as_bytes());
            }
            if let Some(path_value) = self.try_get_path() {
                writer.write_bytes_unchecked(COOKIE_PATH_ATTRIBUTE_LOWERCASE.as_bytes());
                writer.write_bytes_unchecked(path_value.as_bytes());
            }
            if let Some(true) = self.try_get_secure() {
                writer.write_bytes_unchecked(COOKIE_SECURE_ATTRIBUTE_LOWERCASE.as_bytes());
            }
            if let Some(true) = self.try_get_http_only() {
                writer.write_bytes_unchecked(COOKIE_HTTP_ONLY_ATTRIBUTE_LOWERCASE.as_bytes());
            }
            if let Some(same_site_value) = self.try_get_same_site() {
                writer.write_bytes_unchecked(COOKIE_SAME_SITE_ATTRIBUTE_LOWERCASE.as_bytes());
                writer.write_bytes_unchecked(same_site_value.as_bytes());
            }
        }
        let _: usize = writer.finish();
        // SAFETY: Every component written into `out` was a valid `&str` or ASCII byte slice.
        Ok(unsafe { String::from_utf8_unchecked(out) })
    }
}

/// Implementation for `Cookie`.
impl Cookie {
    /// Finds the first valid cookie value matching `target_name` without allocating a map.
    ///
    /// Applies the exact same RFC 6265 validation and first-match precedence as [`Cookie::parse`].
    ///
    /// # Arguments
    ///
    /// - `&'a str` - Raw `Cookie` header string.
    /// - `&str` - Cookie name to search for.
    ///
    /// # Returns
    ///
    /// - `Option<&'a str>` - Borrowed cookie value slice if found and valid.
    #[inline]
    pub fn find_value<'a>(cookie: &'a str, target_name: &str) -> Option<&'a str> {
        let target_bytes: &[u8] = target_name.as_bytes();
        let target_len: usize = target_bytes.len();
        if target_len == 0 || !is_cookie_name_valid(target_name) {
            return None;
        }
        let bytes: &[u8] = cookie.as_bytes();
        let len: usize = bytes.len();
        let mut pos: usize = 0;
        while pos < len {
            while pos < len && bytes[pos].is_ascii_whitespace() {
                pos += 1;
            }
            if pos >= len {
                break;
            }
            let seg_end: usize = match find_byte_swar(&bytes[pos..], SEMICOLON_U8) {
                Some(rel) => pos + rel,
                None => len,
            };
            let next_pos: usize = if seg_end < len { seg_end + 1 } else { len };
            if pos + target_len < seg_end
                && &bytes[pos..pos + target_len] == target_bytes
                && bytes[pos + target_len] == EQUAL_U8
            {
                let raw_val: &str = trim_cookie_slice(&cookie[pos + target_len + 1..seg_end]);
                if !has_control_byte(raw_val.as_bytes()) {
                    return Some(raw_val);
                }
                pos = next_pos;
                continue;
            }
            if let Some(eq_rel) = find_byte_swar(&bytes[pos..seg_end], EQUAL_U8) {
                let eq_idx: usize = pos + eq_rel;
                let raw_name: &str = trim_cookie_slice(&cookie[pos..eq_idx]);
                if raw_name.as_bytes() == target_bytes {
                    let raw_val: &str = trim_cookie_slice(&cookie[eq_idx + 1..seg_end]);
                    if !has_control_byte(raw_val.as_bytes()) {
                        return Some(raw_val);
                    }
                }
            }
            pos = next_pos;
        }
        None
    }

    /// Finds the first valid cookie values matching all `target_names` in a single byte pass.
    ///
    /// Applies the exact same RFC 6265 validation and first-match precedence as [`Cookie::find_value`]
    /// while scanning the `Cookie` header only once and stopping early once every target is found.
    ///
    /// # Arguments
    ///
    /// - `&'a str` - Raw `Cookie` header string.
    /// - `[&str; N]` - Target cookie names to extract.
    ///
    /// # Returns
    ///
    /// - `[Option<&'a str>; N]` - Borrowed cookie value slices aligned with `target_names`.
    #[inline]
    pub fn find_values<'a, const N: usize>(
        cookie: &'a str,
        target_names: [&str; N],
    ) -> [Option<&'a str>; N] {
        let mut results: [Option<&'a str>; N] = [None; N];
        let mut valid_mask: [bool; N] = [false; N];
        let mut remaining: usize = 0;
        let mut idx: usize = 0;
        while idx < N {
            if is_cookie_name_valid(target_names[idx]) {
                valid_mask[idx] = true;
                remaining += 1;
            }
            idx += 1;
        }
        if remaining == 0 {
            return results;
        }
        let bytes: &[u8] = cookie.as_bytes();
        let len: usize = bytes.len();
        let mut pos: usize = 0;
        while pos < len {
            let seg_start: usize = pos;
            let seg_end: usize = match find_byte_swar(&bytes[seg_start..], SEMICOLON_U8) {
                Some(rel) => seg_start + rel,
                None => len,
            };
            pos = if seg_end < len { seg_end + 1 } else { len };
            if let Some(eq_rel) = find_byte_swar(&bytes[seg_start..seg_end], EQUAL_U8) {
                let eq_idx: usize = seg_start + eq_rel;
                let raw_name: &[u8] = trim_cookie_slice(&cookie[seg_start..eq_idx]).as_bytes();
                let mut k_idx: usize = 0;
                while k_idx < N {
                    if valid_mask[k_idx]
                        && results[k_idx].is_none()
                        && raw_name == target_names[k_idx].as_bytes()
                    {
                        let raw_val: &str = trim_cookie_slice(&cookie[eq_idx + 1..seg_end]);
                        if !has_control_byte(raw_val.as_bytes()) {
                            results[k_idx] = Some(raw_val);
                            remaining -= 1;
                            if remaining == 0 {
                                return results;
                            }
                        }
                    }
                    k_idx += 1;
                }
            }
        }
        results
    }

    /// Parses a `Cookie` header string into a collection of key-value pairs.
    ///
    /// This method takes a `Cookie` header string (typically from a `Cookie` request header)
    /// and parses it into a map of cookie names to their values.
    ///
    /// A pair whose name is not a token and a pair whose value carries a
    /// control byte are skipped, because RFC 6265 Section 4.1.1 admits
    /// neither, and a name that carries a separator would let the rest of
    /// the name be read as part of the value.
    ///
    /// # Arguments
    ///
    /// - `C` - The `Cookie` header string to parse, which requires the `AsRef<str>` bound.
    ///
    /// # Returns
    ///
    /// A `HashMapXxHash3_64<String, String>` collection (a hash map) containing all parsed cookie key-value pairs.
    #[inline(always)]
    pub fn parse<C>(cookie: C) -> HashMapXxHash3_64<String, String>
    where
        C: AsRef<str>,
    {
        Self::parse_str(cookie.as_ref())
    }

    /// Outlined non-generic `Cookie` header parser pre-sizing the output map from semicolon counts.
    ///
    /// # Arguments
    ///
    /// - `&str` - Raw `Cookie` header string.
    ///
    /// # Returns
    ///
    /// - `HashMapXxHash3_64<String, String>` - Parsed cookie key-value pairs.
    fn parse_str(cookie: &str) -> HashMapXxHash3_64<String, String> {
        let cookie_ref: &str = trim_cookie_slice(cookie);
        if cookie_ref.is_empty() {
            return HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
        }
        let mut cookies: HashMapXxHash3_64<String, String> =
            HashMap::with_capacity_and_hasher(8, BuildHasherDefault::default());
        Self::parse_into(cookie_ref, &mut cookies);
        cookies
    }

    /// Parses cookie pairs from `cookie` directly into `cookies`, preserving first-match precedence.
    ///
    /// # Arguments
    ///
    /// - `&str` - Raw `Cookie` header string.
    /// - `&mut HashMapXxHash3_64<String, String>` - Destination cookie map.
    pub(crate) fn parse_into(cookie: &str, cookies: &mut HashMapXxHash3_64<String, String>) {
        let cookie_ref: &str = trim_cookie_slice(cookie);
        if cookie_ref.is_empty() {
            return;
        }
        let bytes: &[u8] = cookie_ref.as_bytes();
        let len: usize = bytes.len();
        let mut pos: usize = 0;
        while pos < len {
            let seg_start: usize = pos;
            match find_semi_or_eq(&bytes[seg_start..]) {
                Some((rel, delim)) if delim == EQUAL_U8 => {
                    let eq_idx: usize = seg_start + rel;
                    let val_start: usize = eq_idx + 1;
                    let seg_end: usize = match find_byte_swar(&bytes[val_start..], SEMICOLON_U8) {
                        Some(s_rel) => val_start + s_rel,
                        None => len,
                    };
                    pos = if seg_end < len { seg_end + 1 } else { len };
                    let name: &str = trim_cookie_slice(&cookie_ref[seg_start..eq_idx]);
                    if !is_cookie_name_valid(name) {
                        continue;
                    }
                    let value: &str = trim_cookie_slice(&cookie_ref[val_start..seg_end]);
                    if has_control_byte(value.as_bytes()) {
                        continue;
                    }
                    if !cookies.contains_key(name) {
                        cookies.insert(name.to_owned(), value.to_owned());
                    }
                }
                other => {
                    let seg_end: usize = match other {
                        Some((rel, _)) => seg_start + rel,
                        None => len,
                    };
                    pos = if seg_end < len { seg_end + 1 } else { len };
                }
            }
        }
    }
}
