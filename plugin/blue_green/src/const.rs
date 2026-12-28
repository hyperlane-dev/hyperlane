/// Context attribute key storing the per-request [`BlueGreenSummary`](crate::BlueGreenSummary).
pub const BLUE_GREEN_SUMMARY_ATTR: &str = "hyperlane_plugin_blue_green_summary";

/// Context attribute key opting the current request out of Blue/Green routing.
pub const BLUE_GREEN_BYPASS_ATTR: &str = "hyperlane_plugin_blue_green_bypass";

/// Default request override header carrying `blue` or `green`.
pub const DEFAULT_OVERRIDE_HEADER: &str = "x-deployment-slot";

/// Default preview cookie name carrying `blue` or `green`.
pub const DEFAULT_PREVIEW_COOKIE: &str = "hl_slot";

/// Default authorization header carrying the internal preview token.
pub const DEFAULT_PREVIEW_TOKEN_HEADER: &str = "x-preview-token";

/// Default request header carrying the sticky cohort key during gradual ramp/drain.
pub const DEFAULT_COHORT_HEADER: &str = "x-tenant-id";

/// Default downstream header injected with the selected upstream pool identifier.
pub const DEFAULT_TARGET_POOL_HEADER: &str = "x-target-pool";

/// Default downstream header injected with the selected deployment color (`blue` or `green`).
pub const DEFAULT_DEPLOYMENT_COLOR_HEADER: &str = "x-deployment-color";

/// Default response header stamped with the serving deployment slot (`blue` or `green`).
pub const DEFAULT_SERVED_BY_HEADER: &str = "x-served-by-slot";

/// Default upstream pool identifier assigned to the Blue slot.
pub const DEFAULT_BLUE_POOL: &str = "pool-blue";

/// Default upstream pool identifier assigned to the Green slot.
pub const DEFAULT_GREEN_POOL: &str = "pool-green";

/// Default hash seed mixed into sticky cohort `XxHash3_64` bucketing.
pub const DEFAULT_HASH_SEED: &str = "hl-bg-v1";

/// Default fallback cohort key when neither header, cookie, nor peer IP is available.
pub const DEFAULT_FALLBACK_COHORT: &str = "anonymous";

/// Canonical lowercase string label for the Blue deployment slot.
pub const SLOT_LABEL_BLUE: &str = "blue";

/// Canonical lowercase string label for the Green deployment slot.
pub const SLOT_LABEL_GREEN: &str = "green";

/// Maximum basis-point ramp weight (`10_000` = `100.00%`).
pub const MAX_RAMP_BPS: u16 = 10_000;

/// Default cooldown interval in milliseconds between consecutive cutover or rollback operations.
pub const DEFAULT_MIN_COOLDOWN_MS: u64 = 30_000;

/// Default sticky preview cookie `Max-Age` in seconds (`3_600` = 1 hour).
pub const DEFAULT_COOKIE_MAX_AGE_SECS: u64 = 3_600;

/// Default rolling error window duration in milliseconds (`60_000` = 60 seconds).
pub const DEFAULT_ERROR_WINDOW_MS: u64 = 60_000;

/// Default minimum response samples required before automatic 5xx rollback may trigger.
pub const DEFAULT_AUTO_ROLLBACK_MIN_SAMPLES: u64 = 20;

/// Default 5xx error rate threshold in basis points (`500` = `5.00%`).
pub const DEFAULT_AUTO_ROLLBACK_ERROR_BPS: u16 = 500;

/// Preset gradual ramp weight (`1_000` = `10.00%`).
pub const PRESET_GRADUAL_RAMP_10PCT_BPS: u16 = 1_000;

/// Preset strict auto-rollback cooldown in milliseconds (`10_000` = 10 seconds).
pub const PRESET_STRICT_COOLDOWN_MS: u64 = 10_000;

/// Number of cache-line-aligned atomic telemetry stripes.
pub(crate) const TELEMETRY_STRIPE_COUNT: usize = 32;

/// Bitmask for `TELEMETRY_STRIPE_COUNT` power-of-two wrapping.
pub(crate) const TELEMETRY_STRIPE_MASK: usize = TELEMETRY_STRIPE_COUNT - 1;

/// Numeric encoding for [`DeploymentSlot::Blue`](crate::DeploymentSlot::Blue).
pub(crate) const SLOT_U8_BLUE: u8 = 0;

/// Numeric encoding for [`DeploymentSlot::Green`](crate::DeploymentSlot::Green).
pub(crate) const SLOT_U8_GREEN: u8 = 1;

/// DIR-16 IPv4 lookup table entry count (`65_536` `/16` prefixes).
pub(crate) const DIR16_TABLE_LEN: usize = 65_536;

/// High-bit tag in a DIR-16 entry indicating a `/17`–`/32` sub-interval bucket index.
pub(crate) const DIR16_INDIRECT_BIT: u32 = 0x8000_0000;

/// Direct full-`/16` match marker inside a DIR-16 entry.
pub(crate) const DIR16_DIRECT_MATCH: u32 = 1;

/// Small-map linear scan threshold avoiding hashing on compact request/response/attribute maps.
pub(crate) const SMALL_MAP_CAP_LIMIT: usize = 8;

/// Maximum linear-scan interval count inside a `/16` or IPv6 CIDR bucket before binary search.
pub(crate) const LINEAR_INTERVAL_LIMIT: usize = 8;

/// Stack buffer capacity for zero-allocation IPv4/IPv6 formatting.
pub(crate) const IP_STACK_CAP: usize = 48;

/// Stack buffer capacity for zero-allocation `Vary` header merging.
pub(crate) const VARY_STACK_CAP: usize = 256;

/// Maximum valid header name or pool identifier length.
pub(crate) const MAX_CONFIG_STR_LEN: usize = 128;

/// Maximum valid IPv4 prefix length.
pub(crate) const IPV4_MAX_PREFIX: u8 = 32;

/// Maximum valid IPv6 prefix length.
pub(crate) const IPV6_MAX_PREFIX: u8 = 128;

/// Lowest HTTP `5xx` status code counted toward automatic error-rate rollback.
pub(crate) const HTTP_5XX_MIN: usize = 500;

/// Highest HTTP `5xx` status code counted toward automatic error-rate rollback.
pub(crate) const HTTP_5XX_MAX: usize = 599;

/// Root URL path string.
pub(crate) const ROOT_PATH: &str = "/";

/// Wildcard `Vary` value.
pub(crate) const VARY_WILDCARD: &str = "*";

/// Comma-space separator for `Vary` header merging.
pub(crate) const VARY_SEP: &str = ", ";

/// Preformatted `Set-Cookie` base attribute suffix.
pub(crate) const COOKIE_ATTR_BASE: &str = "; Path=/; HttpOnly; SameSite=Lax";

/// Preformatted `Set-Cookie` `Secure` attribute suffix.
pub(crate) const COOKIE_ATTR_SECURE: &str = "; Secure";

/// Preformatted `Set-Cookie` `Max-Age=` attribute prefix.
pub(crate) const COOKIE_ATTR_MAX_AGE: &str = "; Max-Age=";

/// Preset trusted loopback IPv4 CIDR.
pub(crate) const CIDR_LOOPBACK_V4: &str = "127.0.0.0/8";

/// Preset trusted RFC 1918 `10.0.0.0/8` CIDR.
pub(crate) const CIDR_RFC1918_10: &str = "10.0.0.0/8";

/// Preset trusted RFC 1918 `172.16.0.0/12` CIDR.
pub(crate) const CIDR_RFC1918_172: &str = "172.16.0.0/12";

/// Preset trusted RFC 1918 `192.168.0.0/16` CIDR.
pub(crate) const CIDR_RFC1918_192: &str = "192.168.0.0/16";

/// Preset default preview token for `StickyCookiePreview`.
pub(crate) const PRESET_PREVIEW_TOKEN: &str = "hl-preview-internal-token";

/// Context map key prefix used by Hyperlane `Context::set_attribute` / `get_attribute`.
pub(crate) const ATTR_SUMMARY_MAP_KEY: &str = "hyperlane_plugin_blue_green_summary";

/// Context map key for manual per-request bypass attribute.
pub(crate) const ATTR_BYPASS_MAP_KEY: &str = "hyperlane_plugin_blue_green_bypass";

/// Lowercase ASCII decision label for active slot routing.
pub(crate) const DECISION_LABEL_ACTIVE: &str = "active";

/// Lowercase ASCII decision label for gradual ramp routing.
pub(crate) const DECISION_LABEL_RAMP: &str = "ramp";

/// Lowercase ASCII decision label for header preview override.
pub(crate) const DECISION_LABEL_OVERRIDE_HEADER: &str = "override-header";

/// Lowercase ASCII decision label for cookie preview override.
pub(crate) const DECISION_LABEL_OVERRIDE_COOKIE: &str = "override-cookie";

/// Lowercase ASCII decision label for per-route slot pin.
pub(crate) const DECISION_LABEL_ROUTE_PIN: &str = "route-pin";

/// Lowercase ASCII decision label for route/manual/disabled bypass.
pub(crate) const DECISION_LABEL_BYPASS: &str = "bypass";

/// Lowercase ASCII decision label for monitor-only dry-run evaluation.
pub(crate) const DECISION_LABEL_MONITOR: &str = "monitor";

/// Auto-rollback validation message for zero window duration.
pub(crate) const ERR_AUTO_ROLLBACK_WINDOW: &str = "error_window_ms must be > 0";

/// Auto-rollback validation message for zero minimum sample count.
pub(crate) const ERR_AUTO_ROLLBACK_MIN_SAMPLES: &str = "auto_rollback_min_samples must be > 0";

/// Auto-rollback validation message for out-of-range basis-point error threshold.
pub(crate) const ERR_AUTO_ROLLBACK_ERROR_BPS: &str = "auto_rollback_error_bps must be 1..=10000";

/// ASCII space byte.
pub(crate) const BYTE_SPACE: u8 = b' ';

/// ASCII horizontal tab byte.
pub(crate) const BYTE_TAB: u8 = b'\t';

/// ASCII forward slash byte.
pub(crate) const BYTE_SLASH: u8 = b'/';

/// ASCII semicolon byte.
pub(crate) const BYTE_SEMICOLON: u8 = b';';

/// ASCII equals byte.
pub(crate) const BYTE_EQUALS: u8 = b'=';

/// ASCII colon byte.
pub(crate) const BYTE_COLON: u8 = b':';

/// ASCII comma byte.
pub(crate) const BYTE_COMMA: u8 = b',';

/// ASCII DEL byte.
pub(crate) const BYTE_DEL: u8 = 0x7F;

/// ASCII digit `'0'` byte.
pub(crate) const BYTE_ZERO: u8 = b'0';

/// SWAR constant with `0x01` in each of the 8 byte lanes.
pub(crate) const SWAR_LO_ONES: u64 = 0x0101_0101_0101_0101;

/// SWAR constant with `0x80` in each of the 8 byte lanes.
pub(crate) const SWAR_HI_BITS: u64 = 0x8080_8080_8080_8080;

/// Packed lowercase ASCII `"blue"` (`b'b' | b'l'<<8 | b'u'<<16 | b'e'<<24` in little-endian).
pub(crate) const PACKED_BLUE_LE: u32 = u32::from_le_bytes(*b"blue");

/// Packed lowercase ASCII `"gree"` prefix of `"green"` in little-endian.
pub(crate) const PACKED_GREE_LE: u32 = u32::from_le_bytes(*b"gree");

/// Case-folding bitmask for 4 ASCII bytes (`0x20` per lane).
pub(crate) const CASE_FOLD_U32: u32 = 0x2020_2020;

/// Lowercase hexadecimal digits for zero-allocation IPv6 formatting.
pub(crate) const HEX_LOWER_DIGITS: &[u8; 16] = b"0123456789abcdef";

/// Two-digit ASCII decimal lookup table for fast IPv4 octet formatting.
pub(crate) const DEC_PAIR_LUT: &[u8; 200] = b"\
0001020304050607080910111213141516171819\
2021222324252627282930313233343536373839\
4041424344454647484950515253545556575859\
6061626364656667686970717273747576777879\
8081828384858687888990919293949596979899";

/// RFC 9110 HTTP token character (`tchar`) lookup table.
pub(crate) const HTTP_TOKEN_LUT: [bool; 256] = {
    let mut lut: [bool; 256] = [false; 256];
    let mut b: usize = 0;
    while b < 256 {
        let ch: u8 = b as u8;
        lut[b] = ch.is_ascii_alphanumeric()
            || matches!(
                ch,
                b'!' | b'#'
                    | b'$'
                    | b'%'
                    | b'&'
                    | b'\''
                    | b'*'
                    | b'+'
                    | b'-'
                    | b'.'
                    | b'^'
                    | b'_'
                    | b'`'
                    | b'|'
                    | b'~'
            );
        b += 1;
    }
    lut
};
