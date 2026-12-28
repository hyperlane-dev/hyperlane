/// Request [`Context`](hyperlane::Context) attribute key storing the resolved [`GeoLookup`](crate::GeoLookup).
pub const ATTR_GEO_INFO: &str = "hyperlane_plugin_geoip_info";

/// Default downstream enrichment header carrying the ISO-3166-1 alpha-2 country code.
pub const DEFAULT_GEOIP_HEADER_COUNTRY: &str = "X-Geo-Country";

/// Default downstream enrichment header carrying the two-letter continent code.
pub const DEFAULT_GEOIP_HEADER_CONTINENT: &str = "X-Geo-Continent";

/// Default downstream enrichment header carrying the Autonomous System Number.
pub const DEFAULT_GEOIP_HEADER_ASN: &str = "X-Geo-ASN";

/// Default downstream enrichment header carrying comma-separated risk flags.
pub const DEFAULT_GEOIP_HEADER_FLAGS: &str = "X-Geo-Flags";

/// Cloudflare client IP forwarding header name.
pub const CF_CONNECTING_IP: &str = "cf-connecting-ip";

/// Default HTTP rejection body emitted on GeoIP policy blocks (`451 Unavailable For Legal Reasons`).
pub const DEFAULT_GEOIP_REJECT_BODY: &str = "Unavailable For Legal Reasons";

/// Default `Content-Type` header emitted on GeoIP policy blocks.
pub const DEFAULT_GEOIP_REJECT_CONTENT_TYPE: &str = "text/plain; charset=utf-8";

/// Default maximum trusted proxy hops peeled right-to-left from forwarding headers.
pub const DEFAULT_GEOIP_MAX_TRUSTED_HOPS: usize = 8;

/// Empty risk-flag mask indicating no anonymous proxy, Tor, datacenter, or bot classification.
pub const GEO_FLAG_NONE: u8 = 0;

/// Risk flag marking an anonymous or open proxy network.
pub const GEO_FLAG_PROXY: u8 = 1 << 0;

/// Risk flag marking a Tor exit node.
pub const GEO_FLAG_TOR: u8 = 1 << 1;

/// Risk flag marking a cloud or hosting datacenter network.
pub const GEO_FLAG_DATACENTER: u8 = 1 << 2;

/// Risk flag marking an automated bot or crawler network.
pub const GEO_FLAG_BOT: u8 = 1 << 3;

/// Empty continent bitmask matching no continent.
pub const CONTINENT_MASK_NONE: u8 = 0;

/// Continent bitmask bit for Africa (`AF`).
pub const CONTINENT_MASK_AF: u8 = 1 << 0;

/// Continent bitmask bit for Antarctica (`AN`).
pub const CONTINENT_MASK_AN: u8 = 1 << 1;

/// Continent bitmask bit for Asia (`AS`).
pub const CONTINENT_MASK_AS: u8 = 1 << 2;

/// Continent bitmask bit for Europe (`EU`).
pub const CONTINENT_MASK_EU: u8 = 1 << 3;

/// Continent bitmask bit for North America (`NA`).
pub const CONTINENT_MASK_NA: u8 = 1 << 4;

/// Continent bitmask bit for Oceania (`OC`).
pub const CONTINENT_MASK_OC: u8 = 1 << 5;

/// Continent bitmask bit for South America (`SA`).
pub const CONTINENT_MASK_SA: u8 = 1 << 6;

/// Continent bitmask bit for records with an unknown continent code.
pub const CONTINENT_MASK_UNKNOWN: u8 = 1 << 7;

/// HTTP method bit for `GET`.
pub const METHOD_MASK_GET: u16 = 1 << 0;

/// HTTP method bit for `POST`.
pub const METHOD_MASK_POST: u16 = 1 << 1;

/// HTTP method bit for `PUT`.
pub const METHOD_MASK_PUT: u16 = 1 << 2;

/// HTTP method bit for `DELETE`.
pub const METHOD_MASK_DELETE: u16 = 1 << 3;

/// HTTP method bit for `PATCH`.
pub const METHOD_MASK_PATCH: u16 = 1 << 4;

/// HTTP method bit for `HEAD`.
pub const METHOD_MASK_HEAD: u16 = 1 << 5;

/// HTTP method bit for `OPTIONS`.
pub const METHOD_MASK_OPTIONS: u16 = 1 << 6;

/// HTTP method bit for `CONNECT`.
pub const METHOD_MASK_CONNECT: u16 = 1 << 7;

/// HTTP method bit for `TRACE`.
pub const METHOD_MASK_TRACE: u16 = 1 << 8;

/// HTTP method bit for custom/unknown HTTP methods.
pub const METHOD_MASK_OTHER: u16 = 1 << 9;

/// HTTP method bitmask matching all HTTP methods.
pub const METHOD_MASK_ALL: u16 = 0x03FF;

/// Number of cache-line-aligned atomic telemetry stripes.
pub(crate) const TELEMETRY_STRIPE_COUNT: usize = 32;

/// Number of `u64` words in the 88-byte L1-resident ISO-3166-1 alpha-2 country bitset (`11 * 64 = 704 >= 676`).
pub(crate) const COUNTRY_BITSET_WORDS: usize = 11;

/// Number of uppercase ASCII letters (`A..=Z`).
pub(crate) const COUNTRY_ALPHABET_LEN: usize = 26;

/// Number of entries in the IPv4 DIR-16 fast root table (`2^16`).
pub(crate) const DIR16_TABLE_LEN: usize = 65_536;

/// High bit marking a DIR-16 entry as an index into `v4_buckets` instead of a direct `GeoRecord` index.
pub(crate) const DIR16_BUCKET_FLAG: u32 = 0x8000_0000;

/// Bitmask extracting the bucket index from a DIR-16 bucket entry.
pub(crate) const DIR16_INDEX_MASK: u32 = 0x7FFF_FFFF;

/// Number of `/8` radix buckets in the IPv6 CSR interval table.
pub(crate) const V6_RADIX_BUCKETS: usize = 256;

/// Length of the IPv6 CSR offset table (`V6_RADIX_BUCKETS + 1`).
pub(crate) const V6_OFFSET_LEN: usize = V6_RADIX_BUCKETS + 1;

/// Maximum distinct `GeoRecord` entries representable by a non-zero `u16` index.
pub(crate) const MAX_GEO_RECORDS: usize = 65_534;

/// Maximum forwarding header length scanned before treating the header as hostile.
pub(crate) const MAX_IP_HEADER_BYTES: usize = 2048;

/// Maximum exact exempt paths scanned linearly before upgrading to an `XxHash3_64` hash set.
pub(crate) const EXEMPT_SET_THRESHOLD: usize = 8;

/// Maximum ASN list length scanned linearly before upgrading to an `XxHash3_64` hash set.
pub(crate) const ASN_SMALL_THRESHOLD: usize = 8;

/// Maximum sorted interval bucket length scanned linearly before switching to binary search.
pub(crate) const LINEAR_BUCKET_THRESHOLD: usize = 8;

/// Maximum map capacity eligible for zero-hash linear scan fast paths.
pub(crate) const SMALL_MAP_CAP_LIMIT: usize = 16;

/// Two-digit ASCII decimal lookup pairs for zero-allocation stack ASN formatting.
pub(crate) const DEC_DIGITS_LUT: &[u8; 200] = b"00010203040506070809\
10111213141516171819\
20212223242526272829\
30313233343536373839\
40414243444546474849\
50515253545556575859\
60616263646566676869\
70717273747576777879\
80818283848586878889\
90919293949596979899";

/// Maximum IPv4 CIDR prefix length.
pub(crate) const IPV4_MAX_PREFIX: u8 = 32;

/// Maximum IPv6 CIDR prefix length.
pub(crate) const IPV6_MAX_PREFIX: u8 = 128;

/// RFC 7239 `Forwarded` directive prefix for client address (`for=`).
pub(crate) const FORWARDED_FOR_PREFIX: &str = "for=";

/// RFC 7239 obfuscated `unknown` client token.
pub(crate) const FORWARDED_UNKNOWN: &str = "unknown";

/// Risk-flag label for proxy classification.
#[cfg(test)]
pub(crate) const LABEL_FLAG_PROXY: &str = "proxy";

/// Risk-flag label for Tor classification.
#[cfg(test)]
pub(crate) const LABEL_FLAG_TOR: &str = "tor";

/// Risk-flag label for datacenter classification.
#[cfg(test)]
pub(crate) const LABEL_FLAG_DATACENTER: &str = "datacenter";

/// Risk-flag label for bot classification.
#[cfg(test)]
pub(crate) const LABEL_FLAG_BOT: &str = "bot";

/// Error display prefix for invalid CIDR strings.
pub(crate) const ERR_INVALID_CIDR_PREFIX: &str = "invalid geoip cidr: ";

/// Error display prefix for invalid ISO-3166-1 alpha-2 country codes.
pub(crate) const ERR_INVALID_COUNTRY_PREFIX: &str = "invalid iso-3166-1 country code: ";

/// Error display prefix for invalid continent codes.
pub(crate) const ERR_INVALID_CONTINENT_PREFIX: &str = "invalid continent code: ";

/// Error display prefix for invalid route paths.
pub(crate) const ERR_INVALID_PATH_PREFIX: &str = "invalid geoip path: ";

/// Error display prefix for invalid HTTP header names.
pub(crate) const ERR_INVALID_HEADER_NAME_PREFIX: &str = "invalid geoip header name: ";

/// Error display prefix for invalid HTTP header values.
pub(crate) const ERR_INVALID_HEADER_VALUE_PREFIX: &str = "invalid geoip header value: ";

/// Error display prefix when distinct records exceed `u16` capacity.
pub(crate) const ERR_TOO_MANY_RECORDS_PREFIX: &str = "geoip record table capacity exceeded: ";

/// Error display message when `GeoIpPlugin::init` is called more than once.
pub(crate) const ERR_ALREADY_INITIALIZED: &str = "geoip plugin is already initialized";

/// ASCII uppercase `'A'` byte offset for ISO-3166-1 country bit indexing.
pub(crate) const BYTE_UPPER_A: u8 = b'A';

/// ASCII `'0'` byte offset for decimal digit parsing and formatting.
pub(crate) const BYTE_ZERO: u8 = b'0';

/// ASCII horizontal tab byte (`0x09`).
pub(crate) const BYTE_TAB: u8 = b'\t';

/// ASCII forward slash byte (`'/'`).
pub(crate) const BYTE_SLASH: u8 = b'/';

/// ASCII period byte (`'.'`).
pub(crate) const BYTE_DOT: u8 = b'.';

/// ASCII comma byte (`','`).
#[cfg(test)]
pub(crate) const BYTE_COMMA: u8 = b',';

/// Root route path constant.
pub(crate) const ROOT_PATH: &str = "/";

/// Two-byte continent code for Africa.
pub(crate) const CONTINENT_CODE_AF: [u8; 2] = *b"AF";

/// Two-byte continent code for Antarctica.
pub(crate) const CONTINENT_CODE_AN: [u8; 2] = *b"AN";

/// Two-byte continent code for Asia.
pub(crate) const CONTINENT_CODE_AS: [u8; 2] = *b"AS";

/// Two-byte continent code for Europe.
pub(crate) const CONTINENT_CODE_EU: [u8; 2] = *b"EU";

/// Two-byte continent code for North America.
pub(crate) const CONTINENT_CODE_NA: [u8; 2] = *b"NA";

/// Two-byte continent code for Oceania.
pub(crate) const CONTINENT_CODE_OC: [u8; 2] = *b"OC";

/// Two-byte continent code for South America.
pub(crate) const CONTINENT_CODE_SA: [u8; 2] = *b"SA";

/// Permitted non-alphanumeric RFC 9110 HTTP token punctuation bytes.
pub(crate) const HTTP_TOKEN_EXTRA_BYTES: &[u8] = b"!#$%&'*+-.^_`|~";

/// Bitmask covering all known [`GEO_FLAG_*`](crate) risk flags.
pub(crate) const GEO_FLAG_KNOWN_MASK: u8 = 0x0F;

/// Preformatted `Context` attribute map key for [`ATTR_GEO_INFO`].
pub(crate) const ATTR_GEO_INFO_MAP_KEY: &str = "External(\"hyperlane_plugin_geoip_info\")";

/// SWAR low-bit lane constant for 8-byte ASCII validation.
pub(crate) const SWAR_LO_ONES: u64 = 0x0101_0101_0101_0101;

/// SWAR high-bit lane constant for 8-byte ASCII validation.
pub(crate) const SWAR_HI_BITS: u64 = 0x8080_8080_8080_8080;

/// Precomputed comma-separated risk-flag labels for all 16 combinations of `GEO_FLAG_*` bits.
pub(crate) const GEO_FLAGS_LABELS: [&str; 16] = [
    "",
    "proxy",
    "tor",
    "proxy,tor",
    "datacenter",
    "proxy,datacenter",
    "tor,datacenter",
    "proxy,tor,datacenter",
    "bot",
    "proxy,bot",
    "tor,bot",
    "proxy,tor,bot",
    "datacenter,bot",
    "proxy,datacenter,bot",
    "tor,datacenter,bot",
    "proxy,tor,datacenter,bot",
];
