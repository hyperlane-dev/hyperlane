/// Default MCP Streamable HTTP endpoint path.
pub const DEFAULT_MCP_ENDPOINT: &str = "/mcp";

/// Default MCP protocol revision advertised during `initialize`.
pub const DEFAULT_MCP_PROTOCOL_VERSION: &str = "2025-03-26";

/// HTTP header carrying the negotiated MCP session identifier.
pub const MCP_SESSION_ID_HEADER: &str = "mcp-session-id";

/// Default maximum concurrent MCP sessions stored in memory.
pub const DEFAULT_MCP_MAX_SESSIONS: usize = 1024;

/// Default maximum incoming JSON-RPC request body size (1 MiB).
pub const DEFAULT_MCP_MAX_BODY_SIZE: usize = 1024 * 1024;

/// Default MCP session idle TTL in milliseconds (30 minutes).
pub const DEFAULT_MCP_SESSION_TTL_MS: u64 = 1_800_000;

/// Number of independent session shards to reduce write-lock contention.
pub(crate) const MCP_SESSION_SHARD_COUNT: usize = 16;

/// Exact byte length of a minted MCP session identifier (`"mcp-sess-"` + 32 lowercase hex digits).
pub(crate) const MCP_SESSION_ID_LEN: usize = MCP_SESSION_PREFIX.len() + 32;

/// Strict lowercase ASCII hex decode lookup table (`0..=15` for `0-9a-f`, `0xFF` otherwise).
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const MCP_HEX_DECODE_LUT: [u8; 256] = {
    let mut lut: [u8; 256] = [0xFF; 256];
    let mut b: usize = b'0' as usize;
    while b <= b'9' as usize {
        lut[b] = (b - b'0' as usize) as u8;
        b += 1;
    }
    let mut c: usize = b'a' as usize;
    while c <= b'f' as usize {
        lut[c] = (c - b'a' as usize + 10) as u8;
        c += 1;
    }
    lut
};

/// Two-digit ASCII decimal lookup table for direct JSON-RPC id and code formatting.
pub(crate) const MCP_DEC_DIGITS_LUT: &[u8; 200] = b"00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899";

/// Pre-formatted decimal ASCII slices `"0"`..=`"99"` for zero-division small JSON-RPC integer ids.
pub(crate) const MCP_DEC_0_99: [&[u8]; 100] = [
    b"0", b"1", b"2", b"3", b"4", b"5", b"6", b"7", b"8", b"9", b"10", b"11", b"12", b"13", b"14",
    b"15", b"16", b"17", b"18", b"19", b"20", b"21", b"22", b"23", b"24", b"25", b"26", b"27",
    b"28", b"29", b"30", b"31", b"32", b"33", b"34", b"35", b"36", b"37", b"38", b"39", b"40",
    b"41", b"42", b"43", b"44", b"45", b"46", b"47", b"48", b"49", b"50", b"51", b"52", b"53",
    b"54", b"55", b"56", b"57", b"58", b"59", b"60", b"61", b"62", b"63", b"64", b"65", b"66",
    b"67", b"68", b"69", b"70", b"71", b"72", b"73", b"74", b"75", b"76", b"77", b"78", b"79",
    b"80", b"81", b"82", b"83", b"84", b"85", b"86", b"87", b"88", b"89", b"90", b"91", b"92",
    b"93", b"94", b"95", b"96", b"97", b"98", b"99",
];

/// JSON-RPC 2.0 envelope prefix preceding the correlation `id`.
pub(crate) const MCP_WIRE_ENVELOPE_PREFIX: &[u8] = br#"{"jsonrpc":"2.0","id":"#;

/// JSON-RPC 2.0 separator introducing the `"result"` payload.
pub(crate) const MCP_WIRE_RESULT_SEP: &[u8] = br#","result":"#;

/// JSON-RPC 2.0 suffix completing a `"ping"` response (`,"result":{}}`).
pub(crate) const MCP_WIRE_PING_SUFFIX: &[u8] = br#","result":{}}"#;

/// JSON-RPC 2.0 separator introducing `"error":{"code":`.
pub(crate) const MCP_WIRE_ERROR_CODE_SEP: &[u8] = br#","error":{"code":"#;

/// JSON-RPC 2.0 separator introducing `"message":` inside an error object.
pub(crate) const MCP_WIRE_ERROR_MSG_SEP: &[u8] = br#","message":"#;

/// JSON-RPC 2.0 closing braces for an error envelope.
pub(crate) const MCP_WIRE_ERROR_SUFFIX: &[u8] = b"}}";

/// JSON prefix introducing `"protocolVersion":` in an `initialize` result.
pub(crate) const MCP_WIRE_INIT_PROTO: &[u8] = br#"{"protocolVersion":"#;

/// Static capabilities block and `"serverInfo":{"name":` prefix in an `initialize` result.
pub(crate) const MCP_WIRE_INIT_CAPS_NAME: &[u8] = br#","capabilities":{"tools":{"listChanged":false},"resources":{"subscribe":false,"listChanged":false},"prompts":{"listChanged":false}},"serverInfo":{"name":"#;

/// Separator introducing `"version":` in an `initialize` result.
pub(crate) const MCP_WIRE_INIT_VERSION: &[u8] = br#","version":"#;

/// Closing braces completing an `initialize` envelope.
pub(crate) const MCP_WIRE_INIT_SUFFIX: &[u8] = b"}}}";

/// JSON literal `null` bytes.
pub(crate) const MCP_JSON_NULL: &[u8] = b"null";

/// JSON field key for JSON-RPC version (`"jsonrpc"`).
pub(crate) const KEY_JSONRPC: &str = "jsonrpc";

/// JSON field key for JSON-RPC method (`"method"`).
pub(crate) const KEY_METHOD: &str = "method";

/// JSON field key for JSON-RPC params (`"params"`).
pub(crate) const KEY_PARAMS: &str = "params";

/// JSON field key for JSON-RPC correlation id (`"id"`).
pub(crate) const KEY_ID: &str = "id";

/// Serde visitor expectation message for JSON-RPC request field names.
pub(crate) const EXPECTING_MCP_FIELD: &str = "a JSON-RPC 2.0 field name";

/// Serde visitor expectation message for JSON-RPC correlation ids.
pub(crate) const EXPECTING_MCP_ID: &str = "a JSON-RPC 2.0 correlation id";

/// Serde visitor expectation message for JSON-RPC request objects.
pub(crate) const EXPECTING_MCP_REQUEST: &str = "a JSON-RPC 2.0 request object";

/// Serde visitor expectation message for MCP params objects.
pub(crate) const EXPECTING_MCP_PARAMS: &str = "an MCP params JSON value";

/// Prefix prepended to generated MCP session identifiers.
pub(crate) const MCP_SESSION_PREFIX: &str = "mcp-sess-";

/// Lowercase hexadecimal alphabet used for SIMD and stack-allocated session token formatting.
#[cfg(target_arch = "aarch64")]
pub(crate) const MCP_HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

/// Two-character lowercase hexadecimal lookup table for fast stack session ID formatting.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const MCP_HEX_PAIR_LUT: &[u8; 512] = b"000102030405060708090a0b0c0d0e0f\
101112131415161718191a1b1c1d1e1f\
202122232425262728292a2b2c2d2e2f\
303132333435363738393a3b3c3d3e3f\
404142434445464748494a4b4c4d4e4f\
505152535455565758595a5b5c5d5e5f\
606162636465666768696a6b6c6d6e6f\
707172737475767778797a7b7c7d7e7f\
808182838485868788898a8b8c8d8e8f\
909192939495969798999a9b9c9d9e9f\
a0a1a2a3a4a5a6a7a8a9aaabacadaeaf\
b0b1b2b3b4b5b6b7b8b9babbbcbdbebf\
c0c1c2c3c4c5c6c7c8c9cacbcccdcecf\
d0d1d2d3d4d5d6d7d8d9dadbdcdddedf\
e0e1e2e3e4e5e6e7e8e9eaebecedeeef\
f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff";

/// SplitMix64 Weyl increment constant.
pub(crate) const SPLITMIX_GAMMA: u64 = 0x9E37_79B9_7F4A_7C15;

/// SplitMix64 first avalanche multiplier.
pub(crate) const SPLITMIX_MUL1: u64 = 0xBF58_476D_1CE4_E5B9;

/// SplitMix64 second avalanche multiplier.
pub(crate) const SPLITMIX_MUL2: u64 = 0x94D0_49BB_1331_11EB;

/// JSON-RPC version string required by MCP messages.
pub(crate) const MCP_JSONRPC_VERSION: &str = "2.0";

/// Default server display name when none is supplied.
pub(crate) const DEFAULT_MCP_SERVER_NAME: &str = "hyperlane-mcp";

/// Default server version when none is supplied.
pub(crate) const DEFAULT_MCP_SERVER_VERSION: &str = "1.0.0";

/// JSON-RPC Parse Error code.
pub(crate) const MCP_ERR_PARSE: i64 = -32700;

/// JSON-RPC Invalid Request code.
pub(crate) const MCP_ERR_INVALID_REQUEST: i64 = -32600;

/// JSON-RPC Method Not Found code.
pub(crate) const MCP_ERR_METHOD_NOT_FOUND: i64 = -32601;

/// JSON-RPC Invalid Params code.
pub(crate) const MCP_ERR_INVALID_PARAMS: i64 = -32602;

/// JSON-RPC Internal Error code.
pub(crate) const MCP_ERR_INTERNAL: i64 = -32603;

/// MCP `initialize` method name.
pub(crate) const METHOD_INITIALIZE: &str = "initialize";

/// MCP `notifications/initialized` method name.
pub(crate) const METHOD_NOTIF_INITIALIZED: &str = "notifications/initialized";

/// MCP `ping` method name.
pub(crate) const METHOD_PING: &str = "ping";

/// MCP `tools/list` method name.
pub(crate) const METHOD_TOOLS_LIST: &str = "tools/list";

/// MCP `tools/call` method name.
pub(crate) const METHOD_TOOLS_CALL: &str = "tools/call";

/// MCP `resources/list` method name.
pub(crate) const METHOD_RESOURCES_LIST: &str = "resources/list";

/// MCP `resources/read` method name.
pub(crate) const METHOD_RESOURCES_READ: &str = "resources/read";

/// MCP `prompts/list` method name.
pub(crate) const METHOD_PROMPTS_LIST: &str = "prompts/list";

/// MCP `prompts/get` method name.
pub(crate) const METHOD_PROMPTS_GET: &str = "prompts/get";

/// Error text for JSON parse failure.
pub(crate) const MSG_MCP_PARSE_ERROR: &str = "Parse error";

/// Error text for malformed JSON-RPC envelope.
pub(crate) const MSG_MCP_INVALID_REQUEST: &str = "Invalid Request";

/// Error text for unknown MCP method.
pub(crate) const MSG_MCP_METHOD_NOT_FOUND: &str = "Method not found";

/// Error text for missing or invalid method parameters.
pub(crate) const MSG_MCP_INVALID_PARAMS: &str = "Invalid params";

/// Error text when the MCP session table reaches `max_sessions`.
pub(crate) const MSG_MCP_SESSION_LIMIT: &str = "MCP session limit reached";

/// Error text when an unknown tool name is invoked.
pub(crate) const MSG_MCP_UNKNOWN_TOOL: &str = "Unknown MCP tool";

/// Error text when an unknown resource URI is requested.
pub(crate) const MSG_MCP_UNKNOWN_RESOURCE: &str = "Unknown MCP resource";

/// Error text when an unknown prompt name is requested.
pub(crate) const MSG_MCP_UNKNOWN_PROMPT: &str = "Unknown MCP prompt";

/// JSON field key for MCP content block type.
pub(crate) const KEY_TYPE: &str = "type";

/// JSON field key and value for MCP text content.
pub(crate) const KEY_TEXT: &str = "text";

/// JSON field key for entity name.
pub(crate) const KEY_NAME: &str = "name";

/// JSON field key for tool or prompt arguments.
pub(crate) const KEY_ARGUMENTS: &str = "arguments";

/// JSON field key for resource URI.
pub(crate) const KEY_URI: &str = "uri";

/// ASCII digit zero byte (`0`).
pub(crate) const ASCII_ZERO: u8 = b'0';

/// ASCII minus byte (`-`).
pub(crate) const ASCII_MINUS: u8 = b'-';

/// ASCII double quote byte (`"`).
pub(crate) const ASCII_QUOTE: u8 = b'"';

/// ASCII backslash byte (`\`).
pub(crate) const ASCII_BACKSLASH: u8 = b'\\';

/// ASCII closing brace byte (`}`).
pub(crate) const ASCII_RBRACE: u8 = b'}';

/// Maximum registered tool/resource/prompt count scanned linearly before hashing.
pub(crate) const MCP_SMALL_REGISTRY_LIMIT: usize = 16;

/// Small-map linear scan capacity threshold for compact HTTP request header maps.
pub(crate) const MCP_SMALL_HEADER_MAP_CAP: usize = 16;

/// JSON boolean `true` literal bytes.
pub(crate) const MCP_JSON_TRUE: &[u8] = b"true";

/// JSON boolean `false` literal bytes.
pub(crate) const MCP_JSON_FALSE: &[u8] = b"false";

/// JSON prefix introducing `{"content":[` inside a `tools/call` result.
pub(crate) const MCP_WIRE_TOOL_CONTENT_OPEN: &[u8] = br#"{"content":["#;

/// JSON prefix for a standard MCP text content block `{"type":"text","text":`.
pub(crate) const MCP_WIRE_TEXT_BLOCK_PREFIX: &[u8] = br#"{"type":"text","text":"#;

/// JSON suffix closing a non-error `tools/call` result (`],"isError":false}}`).
pub(crate) const MCP_WIRE_TOOL_SUFFIX_OK: &[u8] = br#"],"isError":false}}"#;

/// JSON suffix closing an error `tools/call` result (`],"isError":true}}`).
pub(crate) const MCP_WIRE_TOOL_SUFFIX_ERR: &[u8] = br#"],"isError":true}}"#;

/// Reciprocal multiplier for branchless `u32` division by `100` (`ceil(2^37 / 100)`).
pub(crate) const MCP_RECIP_DIV100_MUL: u64 = 0x51EB_851F;

/// Right-shift applied after [`MCP_RECIP_DIV100_MUL`] multiplication.
pub(crate) const MCP_RECIP_DIV100_SHIFT: u32 = 37;

/// Upper bound below which 32-bit reciprocal division by `100` is exact.
pub(crate) const MCP_FAST_DIV100_MAX: u64 = u32::MAX as u64;

/// Initial capacity in bytes pre-allocated for JSON-RPC tool/prompt result serialization.
pub(crate) const MCP_TOOL_RESULT_INITIAL_CAP: usize = 256;

/// JSON prefix introducing `{"contents":[{"uri":` in a `resources/read` result.
pub(crate) const MCP_WIRE_RES_READ_URI: &[u8] = br#"{"contents":[{"uri":"#;

/// JSON separator introducing `"mimeType":` in a `resources/read` result.
pub(crate) const MCP_WIRE_RES_READ_MIME: &[u8] = br#","mimeType":"#;

/// JSON separator introducing `"text":` in a `resources/read` result.
pub(crate) const MCP_WIRE_RES_READ_TEXT: &[u8] = br#","text":"#;

/// Closing brackets completing a `resources/read` envelope.
pub(crate) const MCP_WIRE_RES_READ_SUFFIX: &[u8] = b"}]}}";

/// SWAR high-bit mask for 8-byte parallel JSON string escape scanning.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_HIGH_BITS: u64 = 0x8080_8080_8080_8080;

/// SWAR broadcast of `0x20` for `< 0x20` control byte detection.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_SPACE_BROADCAST: u64 = 0x2020_2020_2020_2020;

/// SWAR broadcast of `0x01` for exact byte-equality detection.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_ONES_BROADCAST: u64 = 0x0101_0101_0101_0101;

/// SWAR broadcast of `b'"'` (`0x22`) for JSON quote detection.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_QUOTE_BROADCAST: u64 = 0x2222_2222_2222_2222;

/// SWAR broadcast of `b'\\'` (`0x5c`) for JSON backslash detection.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_BACKSLASH_BROADCAST: u64 = 0x5c5c_5c5c_5c5c_5c5c;

/// ASCII opening brace byte (`{`).
pub(crate) const ASCII_LBRACE: u8 = b'{';

/// ASCII colon byte (`:`).
pub(crate) const ASCII_COLON: u8 = b':';

/// ASCII comma byte (`,`).
pub(crate) const ASCII_COMMA: u8 = b',';

/// Raw key bytes for `"jsonrpc"`.
pub(crate) const KEY_BYTES_JSONRPC: &[u8] = b"jsonrpc";

/// Raw key bytes for `"method"`.
pub(crate) const KEY_BYTES_METHOD: &[u8] = b"method";

/// Raw key bytes for `"id"`.
pub(crate) const KEY_BYTES_ID: &[u8] = b"id";

/// Seen-field bitmask flag for `"jsonrpc"`.
pub(crate) const MCP_SEEN_JSONRPC: u8 = 1;

/// Seen-field bitmask flag for `"method"`.
pub(crate) const MCP_SEEN_METHOD: u8 = 2;

/// Raw UTF-8 bytes of the `"params"` envelope key.
pub(crate) const KEY_BYTES_PARAMS: &[u8] = b"params";

/// Raw UTF-8 bytes of the `"uri"` params key.
pub(crate) const KEY_BYTES_URI: &[u8] = b"uri";

/// Raw UTF-8 bytes of the `"name"` params key.
pub(crate) const KEY_BYTES_NAME: &[u8] = b"name";

/// Raw UTF-8 bytes of the `"arguments"` params key.
pub(crate) const KEY_BYTES_ARGUMENTS: &[u8] = b"arguments";

/// Seen-field bitmask flag for `"id"`.
pub(crate) const MCP_SEEN_ID: u8 = 4;

/// Seen-field bitmask flag for `"params"`.
pub(crate) const MCP_SEEN_PARAMS: u8 = 8;
