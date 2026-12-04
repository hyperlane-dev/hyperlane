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
    pub fn parse<C>(cookie: C) -> Self
    where
        C: AsRef<str>,
    {
        let mut cookie_builder: Self = Self::default();
        let mut parts: Split<'_, char> = cookie.as_ref().split(SEMICOLON_U8 as char);
        let Some(first_part) = parts.next() else {
            return cookie_builder;
        };
        let name_value_pair: &str = first_part.trim();
        if let Some((name, value)) = name_value_pair.split_once(EQUAL_U8 as char) {
            let name: &str = name.trim();
            let value: &str = value.trim();
            if is_cookie_name_valid(name) && !value.bytes().any(is_control_byte) {
                cookie_builder.set_name(name);
                cookie_builder.set_value(value);
            }
        }
        for part in parts {
            let part: &str = part.trim();
            if part.is_empty() {
                continue;
            }
            if let Some((key, value)) = part.split_once(EQUAL_U8 as char) {
                let key: &str = key.trim();
                let value: &str = value.trim();
                if !is_cookie_attribute_valid(value) {
                    continue;
                }
                if key.eq_ignore_ascii_case(COOKIE_EXPIRES_LOWERCASE) {
                    cookie_builder.set_expires(value);
                } else if key.eq_ignore_ascii_case(COOKIE_MAX_AGE_LOWERCASE) {
                    if let Ok(max_age_value) = value.parse::<i64>() {
                        cookie_builder.set_max_age(max_age_value);
                    }
                } else if key.eq_ignore_ascii_case(COOKIE_DOMAIN_LOWERCASE) {
                    cookie_builder.set_domain(value);
                } else if key.eq_ignore_ascii_case(COOKIE_PATH_LOWERCASE) {
                    cookie_builder.set_path(value);
                } else if key.eq_ignore_ascii_case(COOKIE_SAME_SITE_LOWERCASE) {
                    cookie_builder.set_same_site(value);
                }
            } else if part.eq_ignore_ascii_case(COOKIE_SECURE_LOWERCASE) {
                cookie_builder.secure();
            } else if part.eq_ignore_ascii_case(COOKIE_HTTP_ONLY_LOWERCASE) {
                cookie_builder.http_only();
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
            loop {
                max_age_start -= 1;
                max_age_buf[max_age_start] = ZERO_STR_U8 + (num % 10) as u8;
                num /= 10;
                if num == 0 {
                    break;
                }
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
        let mut cookie_string: String = String::with_capacity(total_len);
        cookie_string.push_str(self.get_name());
        cookie_string.push_str(EQUAL);
        cookie_string.push_str(self.get_value());
        if let Some(expires_value) = self.try_get_expires() {
            cookie_string.push_str(COOKIE_EXPIRES_ATTRIBUTE_LOWERCASE);
            cookie_string.push_str(expires_value);
        }
        if has_max_age {
            cookie_string.push_str(COOKIE_MAX_AGE_ATTRIBUTE_LOWERCASE);
            // SAFETY: `max_age_buf[max_age_start..]` contains only ASCII digits and optional '-'.
            let max_age_str: &str = unsafe { from_utf8_unchecked(&max_age_buf[max_age_start..]) };
            cookie_string.push_str(max_age_str);
        }
        if let Some(domain_value) = self.try_get_domain() {
            cookie_string.push_str(COOKIE_DOMAIN_ATTRIBUTE_LOWERCASE);
            cookie_string.push_str(domain_value);
        }
        if let Some(path_value) = self.try_get_path() {
            cookie_string.push_str(COOKIE_PATH_ATTRIBUTE_LOWERCASE);
            cookie_string.push_str(path_value);
        }
        if let Some(true) = self.try_get_secure() {
            cookie_string.push_str(COOKIE_SECURE_ATTRIBUTE_LOWERCASE);
        }
        if let Some(true) = self.try_get_http_only() {
            cookie_string.push_str(COOKIE_HTTP_ONLY_ATTRIBUTE_LOWERCASE);
        }
        if let Some(same_site_value) = self.try_get_same_site() {
            cookie_string.push_str(COOKIE_SAME_SITE_ATTRIBUTE_LOWERCASE);
            cookie_string.push_str(same_site_value);
        }
        Ok(cookie_string)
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
        if target_name.is_empty() || !is_cookie_name_valid(target_name) {
            return None;
        }
        for part in cookie.split(SEMICOLON_U8 as char) {
            let trimmed: &str = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some((name, value)) = trimmed.split_once(EQUAL_U8 as char) {
                let name: &str = name.trim();
                if name == target_name {
                    let value: &str = value.trim();
                    if !value.bytes().any(is_control_byte) {
                        return Some(value);
                    }
                }
            }
        }
        None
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
    pub fn parse<C>(cookie: C) -> HashMapXxHash3_64<String, String>
    where
        C: AsRef<str>,
    {
        let cookie_ref: &str = cookie.as_ref();
        if cookie_ref.trim().is_empty() {
            return hash_map_xx_hash3_64();
        }
        let estimated: usize = cookie_ref
            .as_bytes()
            .iter()
            .filter(|byte: &&u8| **byte == SEMICOLON_U8)
            .count()
            + 1;
        let mut cookies: HashMapXxHash3_64<String, String> =
            HashMap::with_capacity_and_hasher(estimated, BuildHasherDefault::default());
        for part in cookie_ref.split(SEMICOLON_U8 as char) {
            let part: &str = part.trim();
            if part.is_empty() {
                continue;
            }
            if let Some((name, value)) = part.split_once(EQUAL_U8 as char) {
                let name: &str = name.trim();
                let value: &str = value.trim();
                if is_cookie_name_valid(name)
                    && !value.bytes().any(is_control_byte)
                    && !cookies.contains_key(name)
                {
                    cookies.insert(name.to_owned(), value.to_owned());
                }
            }
        }
        cookies
    }
}
