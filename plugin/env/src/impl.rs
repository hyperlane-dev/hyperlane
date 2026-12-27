use super::*;

/// Formats [`EnvError`] for diagnostics.
impl Display for EnvError {
    /// Renders a human-readable environment configuration error.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing(k) => write!(f, "{ERR_MISSING}: {k}"),
            Self::Parse { key, reason } => write!(f, "{ERR_PARSE} '{key}': {reason}"),
            Self::Syntax { line, reason } => write!(f, "{ERR_SYNTAX} at line {line}: {reason}"),
            Self::Io(msg) => write!(f, "{ERR_IO}: {msg}"),
        }
    }
}

/// Marks [`EnvError`] as a standard error type.
impl Error for EnvError {}

/// Constructors and safe exposure methods for [`SecretValue`].
impl SecretValue {
    /// Wraps a raw secret string in [`SecretValue`].
    ///
    /// # Arguments
    ///
    /// - `S` - Secret value.
    ///
    /// # Returns
    ///
    /// - `Self` - Redacting wrapper.
    pub fn new<S>(value: S) -> Self
    where
        S: Into<String>,
    {
        Self {
            inner: value.into(),
        }
    }

    /// Explicitly exposes the underlying secret slice at the exact use site.
    ///
    /// # Returns
    ///
    /// - `&str` - Underlying secret value.
    #[inline(always)]
    pub fn expose(&self) -> &str {
        let Self { inner } = self;
        inner.as_str()
    }

    /// Reports whether the secret is empty.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when empty.
    #[inline(always)]
    pub fn is_empty(&self) -> bool {
        let Self { inner } = self;
        inner.is_empty()
    }
}

/// Redacts [`SecretValue`] in `Debug` output.
impl Debug for SecretValue {
    /// Writes `[REDACTED]`.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED_MARKER)
    }
}

/// Redacts [`SecretValue`] in `Display` output.
impl Display for SecretValue {
    /// Writes `[REDACTED]`.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED_MARKER)
    }
}

/// Layered loading, typed extraction, and Hyperlane [`ServerConfig`] assembly for [`EnvPlugin`].
impl EnvPlugin {
    /// Parses `.env` text into an ordered key-value map supporting quotes, `export`, comments, and `${VAR}`.
    ///
    /// # Arguments
    ///
    /// - `&str` - `.env` document content.
    ///
    /// # Returns
    ///
    /// - `Result<BTreeMap<String, String>, EnvError>` - Parsed key-value map or syntax error.
    pub fn parse_dotenv(content: &str) -> Result<BTreeMap<String, String>, EnvError> {
        let mut out: BTreeMap<String, String> = BTreeMap::new();
        for_each_dotenv_line(content, |line_no: usize, trimmed: &str| {
            let (key, val_trim): (&str, &str) = split_env_key_value(trimmed, line_no)?;
            let value: String =
                parse_env_value(val_trim, &|k: &str| out.get(k).map(String::as_str), line_no)?;
            if let Some(slot) = out.get_mut(key) {
                *slot = value;
            } else {
                let _: Option<String> = out.insert(key.to_owned(), value);
            }
            Ok(())
        })?;
        Ok(out)
    }

    /// Creates an empty [`EnvPlugin`] with no prefix.
    ///
    /// # Returns
    ///
    /// - `Self` - Empty configuration loader.
    pub fn new() -> Self {
        Self::default()
    }

    /// Loads current OS process environment variables into a new [`EnvPlugin`].
    ///
    /// # Returns
    ///
    /// - `Self` - Configuration populated from OS environment.
    pub fn from_process_env() -> Self {
        let mut loader: Self = Self::new();
        let _: &mut Self = loader.merge_process_env();
        loader
    }

    /// Parses `.env` text into a new [`EnvPlugin`].
    ///
    /// # Arguments
    ///
    /// - `&str` - `.env` content string.
    ///
    /// # Returns
    ///
    /// - `Result<Self, EnvError>` - Loaded environment configuration or syntax error.
    pub fn from_dotenv_str(content: &str) -> Result<Self, EnvError> {
        let mut values: HashMapXxHash3_64<String, String> =
            HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
        parse_dotenv_into_map(content, &mut values)?;
        Ok(Self {
            prefix: String::new(),
            values,
        })
    }

    /// Sets the automatic key prefix (for example [`DEFAULT_ENV_PREFIX`] `"HYPERLANE_"`).
    ///
    /// # Arguments
    ///
    /// - `S` - Prefix string.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated loader.
    pub fn with_prefix<S>(self, prefix: S) -> Self
    where
        S: Into<String>,
    {
        Self {
            prefix: prefix.into(),
            ..self
        }
    }

    /// Initializes the global [`EnvPlugin`] singleton once.
    ///
    /// # Arguments
    ///
    /// - `Self` - Loaded environment configuration.
    ///
    /// # Returns
    ///
    /// - `&'static Self` - Reference to the global plugin.
    pub fn init(plugin: Self) -> &'static Self {
        ENV_PLUGIN.get_or_init(|| plugin)
    }

    /// Returns the initialized global [`EnvPlugin`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<&'static Self>` - Reference to the global plugin, or `None`.
    #[inline(always)]
    pub fn get() -> Option<&'static Self> {
        ENV_PLUGIN.get()
    }

    /// Merges all entries from a `.env` file on disk into `self`.
    ///
    /// # Arguments
    ///
    /// - `&Path` - Path to `.env` file.
    ///
    /// # Returns
    ///
    /// - `Result<&mut Self, EnvError>` - Mutable reference or I/O/syntax error.
    pub fn merge_dotenv_file(&mut self, path: &Path) -> Result<&mut Self, EnvError> {
        let content: String =
            fs::read_to_string(path).map_err(|e: io::Error| EnvError::Io(e.to_string()))?;
        let Self { values, .. } = self;
        parse_dotenv_into_map(&content, values)?;
        Ok(self)
    }

    /// Merges OS process environment variables on top of existing entries.
    ///
    /// # Returns
    ///
    /// - `&mut Self` - Mutable reference for chaining.
    pub fn merge_process_env(&mut self) -> &mut Self {
        let Self { values, .. } = self;
        for (k, v) in env::vars() {
            let _: Option<String> = values.insert(k, v);
        }
        self
    }

    /// Sets or overrides a single key-value pair.
    ///
    /// # Arguments
    ///
    /// - `K` - Key name.
    /// - `V` - Value string.
    ///
    /// # Returns
    ///
    /// - `&mut Self` - Mutable reference for chaining.
    pub fn set<K, V>(&mut self, key: K, value: V) -> &mut Self
    where
        K: Into<String>,
        V: Into<String>,
    {
        let Self { values, .. } = self;
        let _: Option<String> = values.insert(key.into(), value.into());
        self
    }

    /// Resolves the full lookup key by prepending `prefix` when configured.
    ///
    /// # Arguments
    ///
    /// - `&str` - Logical key name.
    ///
    /// # Returns
    ///
    /// - `String` - Prefixed key name.
    fn full_key(&self, key: &str) -> String {
        let Self { prefix, .. } = self;
        if prefix.is_empty() {
            key.to_owned()
        } else {
            format!("{prefix}{key}")
        }
    }

    /// Looks up a raw string value by key (honoring any configured prefix) without heap allocation on common keys.
    ///
    /// # Arguments
    ///
    /// - `&str` - Logical key name.
    ///
    /// # Returns
    ///
    /// - `Option<&str>` - Stored string value if present.
    #[inline(always)]
    pub fn get_str(&self, key: &str) -> Option<&str> {
        let Self { prefix, values } = self;
        if values.is_empty() {
            return None;
        }
        if prefix.is_empty() {
            return values.get(key).map(String::as_str);
        }
        let total: usize = prefix.len() + key.len();
        if total <= ENV_KEY_STACK_CAP {
            let mut stack: [MaybeUninit<u8>; ENV_KEY_STACK_CAP] =
                [const { MaybeUninit::uninit() }; ENV_KEY_STACK_CAP];
            let resolved: &str = unsafe {
                let dst: *mut u8 = stack.as_mut_ptr().cast::<u8>();
                copy_nonoverlapping(prefix.as_ptr(), dst, prefix.len());
                copy_nonoverlapping(key.as_ptr(), dst.add(prefix.len()), key.len());
                from_utf8_unchecked(from_raw_parts(dst.cast_const(), total))
            };
            return values.get(resolved).map(String::as_str);
        }
        let resolved: String = self.full_key(key);
        values.get(&resolved).map(String::as_str)
    }

    /// Reads a required string value or returns [`EnvError::Missing`].
    ///
    /// # Arguments
    ///
    /// - `&str` - Logical key name.
    ///
    /// # Returns
    ///
    /// - `Result<String, EnvError>` - String value or missing error.
    #[inline]
    pub fn require_string(&self, key: &str) -> Result<String, EnvError> {
        self.get_str(key)
            .map(str::to_owned)
            .ok_or_else(|| EnvError::Missing(self.full_key(key)))
    }

    /// Reads a secret value wrapped in [`SecretValue`].
    ///
    /// # Arguments
    ///
    /// - `&str` - Logical key name.
    ///
    /// # Returns
    ///
    /// - `Result<SecretValue, EnvError>` - Secret wrapper or missing error.
    #[inline]
    pub fn require_secret(&self, key: &str) -> Result<SecretValue, EnvError> {
        self.require_string(key).map(SecretValue::new)
    }

    /// Parses an optional value into any [`FromStr`] type.
    ///
    /// # Arguments
    ///
    /// - `&str` - Logical key name.
    ///
    /// # Returns
    ///
    /// - `Result<Option<T>, EnvError>` - Parsed value if set, `Ok(None)` if absent, or parse error.
    #[inline]
    pub fn get_parse<T>(&self, key: &str) -> Result<Option<T>, EnvError>
    where
        T: FromStr,
        T::Err: Display,
    {
        let Some(raw) = self.get_str(key) else {
            return Ok(None);
        };
        let parsed: T = raw
            .trim_ascii()
            .parse::<T>()
            .map_err(|e: T::Err| EnvError::Parse {
                key: self.full_key(key),
                reason: e.to_string(),
            })?;
        Ok(Some(parsed))
    }

    /// Parses an optional human-friendly boolean (`true/false/1/0/yes/no/on/off`).
    ///
    /// # Arguments
    ///
    /// - `&str` - Logical key name.
    ///
    /// # Returns
    ///
    /// - `Result<Option<bool>, EnvError>` - Parsed bool, `None` when absent, or parse error.
    #[inline]
    pub fn get_bool(&self, key: &str) -> Result<Option<bool>, EnvError> {
        let Some(raw) = self.get_str(key) else {
            return Ok(None);
        };
        let bytes: &[u8] = raw.trim_ascii().as_bytes();
        let parsed: Option<bool> = match bytes.len() {
            1 => match bytes[0] {
                b'1' => Some(true),
                b'0' => Some(false),
                _ => None,
            },
            2 => {
                let w: u16 = u16::from_ne_bytes([bytes[0], bytes[1]]) | ASCII_LOWER_MASK_U16;
                if w == BOOL_ON_U16 {
                    Some(true)
                } else if w == BOOL_NO_U16 {
                    Some(false)
                } else {
                    None
                }
            }
            3 => {
                let w: u16 = u16::from_ne_bytes([bytes[0], bytes[1]]) | ASCII_LOWER_MASK_U16;
                let last: u8 = bytes[2] | 0x20;
                if w == BOOL_YE_U16 && last == b's' {
                    Some(true)
                } else if w == BOOL_OF_U16 && last == b'f' {
                    Some(false)
                } else {
                    None
                }
            }
            4 => {
                let w: u32 = u32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
                    | ASCII_LOWER_MASK_U32;
                if w == BOOL_TRUE_U32 { Some(true) } else { None }
            }
            5 => {
                let w: u32 = u32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
                    | ASCII_LOWER_MASK_U32;
                if w == BOOL_FALS_U32 && (bytes[4] | 0x20) == b'e' {
                    Some(false)
                } else {
                    None
                }
            }
            _ => None,
        };
        match parsed {
            Some(flag) => Ok(Some(flag)),
            None => Err(EnvError::Parse {
                key: self.full_key(key),
                reason: ERR_INVALID_BOOL.to_owned(),
            }),
        }
    }

    /// Parses an optional duration string (`"250ms"`, `"30s"`, `"5m"`, `"1h"`).
    ///
    /// # Arguments
    ///
    /// - `&str` - Logical key name.
    ///
    /// # Returns
    ///
    /// - `Result<Option<Duration>, EnvError>` - Parsed duration, `None` when absent, or parse error.
    #[inline]
    pub fn get_duration(&self, key: &str) -> Result<Option<Duration>, EnvError> {
        let Some(raw) = self.get_str(key) else {
            return Ok(None);
        };
        let t: &str = raw.trim_ascii();
        let bytes: &[u8] = t.as_bytes();
        let len: usize = bytes.len();
        let dur: Option<Duration> = if len == 0 {
            None
        } else {
            match bytes[len - 1] {
                b's' if len >= 2 && bytes[len - 2] == b'm' => {
                    parse_u64_ascii(t[..len - 2].trim_ascii()).map(Duration::from_millis)
                }
                b's' => parse_u64_ascii(t[..len - 1].trim_ascii()).map(Duration::from_secs),
                b'm' => parse_u64_ascii(t[..len - 1].trim_ascii())
                    .map(|v: u64| Duration::from_secs(v.saturating_mul(60))),
                b'h' => parse_u64_ascii(t[..len - 1].trim_ascii())
                    .map(|v: u64| Duration::from_secs(v.saturating_mul(3600))),
                _ => parse_u64_ascii(t).map(Duration::from_secs),
            }
        };
        match dur {
            Some(d) => Ok(Some(d)),
            None => Err(EnvError::Parse {
                key: self.full_key(key),
                reason: ERR_INVALID_DURATION.to_owned(),
            }),
        }
    }

    /// Builds a Hyperlane [`ServerConfig`] from `ADDRESS`/`HOST`+`PORT`, `NODELAY`, `TTL`, `PROTOCOL`, and `TLS_CERT`/`TLS_KEY`.
    ///
    /// # Returns
    ///
    /// - `Result<ServerConfig, EnvError>` - Populated [`ServerConfig`] or parse error.
    pub fn load_server_config(&self) -> Result<ServerConfig, EnvError> {
        let mut cfg: ServerConfig = ServerConfig::default();
        if let Some(addr) = self.get_str(KEY_ADDRESS) {
            cfg.set_address(addr.trim());
        } else if let (Some(host), Some(port)) = (self.get_str(KEY_HOST), self.get_str(KEY_PORT)) {
            cfg.set_address(format!("{}:{}", host.trim(), port.trim()));
        }
        if let Some(nodelay) = self.get_bool(KEY_NODELAY)? {
            cfg.set_nodelay(Some(nodelay));
        }
        let ttl: Option<u32> = self.get_parse(KEY_TTL)?;
        if let Some(ttl_val) = ttl {
            cfg.set_ttl(Some(ttl_val));
        }
        if let Some(proto_raw) = self.get_str(KEY_PROTOCOL) {
            let trimmed: &str = proto_raw.trim();
            let proto: ServerProtocol = if trimmed.eq_ignore_ascii_case(PROTO_HTTP1) {
                ServerProtocol::Http1
            } else if trimmed.eq_ignore_ascii_case(PROTO_HTTP2) {
                ServerProtocol::Http2
            } else if trimmed.eq_ignore_ascii_case(PROTO_HTTP3) {
                ServerProtocol::Http3
            } else {
                return Err(EnvError::Parse {
                    key: self.full_key(KEY_PROTOCOL),
                    reason: ERR_INVALID_PROTOCOL.to_owned(),
                });
            };
            cfg.set_protocol(proto);
        }
        if let (Some(cert), Some(key)) = (self.get_str(KEY_TLS_CERT), self.get_str(KEY_TLS_KEY)) {
            cfg.set_tls(Some(TlsConfig::new(
                cert.trim().to_owned(),
                key.trim().to_owned(),
            )));
        }
        Ok(cfg)
    }
}
