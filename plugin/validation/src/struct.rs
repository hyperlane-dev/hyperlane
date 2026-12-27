use super::*;

/// Validation rule applied to a single HTTP header or query parameter.
#[derive(Clone, Data, Debug, PartialEq)]
pub struct ParamRule {
    /// Header or query parameter name (header matching is ASCII case-insensitive).
    pub(crate) name: String,
    /// Rejects the request when the parameter is absent if `true`.
    #[get(type(copy))]
    pub(crate) required: bool,
    /// Optional inclusive minimum byte length.
    #[get(type(copy))]
    pub(crate) min_len: Option<usize>,
    /// Optional inclusive maximum byte length.
    #[get(type(copy))]
    pub(crate) max_len: Option<usize>,
    /// Rejects non-ASCII values when `true`.
    #[get(type(copy))]
    pub(crate) ascii_only: bool,
    /// Optional inclusive minimum signed 64-bit integer bound.
    #[get(type(copy))]
    pub(crate) int_min: Option<i64>,
    /// Optional inclusive maximum signed 64-bit integer bound.
    #[get(type(copy))]
    pub(crate) int_max: Option<i64>,
    /// Optional inclusive minimum finite floating-point bound.
    #[get(type(copy))]
    pub(crate) float_min: Option<f64>,
    /// Optional inclusive maximum finite floating-point bound.
    #[get(type(copy))]
    pub(crate) float_max: Option<f64>,
    /// Optional `O(1)` allowlist of exact permitted values (empty disables enum check).
    pub(crate) allowed_values: HashSetXxHash3_64<String>,
    /// Optional required value prefix.
    #[get(type(clone))]
    pub(crate) prefix: Option<String>,
    /// Optional required value suffix.
    #[get(type(clone))]
    pub(crate) suffix: Option<String>,
    /// Optional branchless LUT format validator (`Uuid`, `Email`, `IsoDate`, `AlphaNum`).
    #[get(type(copy))]
    pub(crate) format: Option<StringFormat>,
}

/// Validation rule for a single top-level property inside a JSON object body.
#[derive(Clone, Data, Debug, PartialEq)]
pub struct JsonPropertyRule {
    /// Exact JSON object property name.
    pub(crate) name: String,
    /// Expected JSON value type.
    #[get(type(copy))]
    pub(crate) value_type: JsonValueType,
    /// Rejects the request when the property is omitted if `true`.
    #[get(type(copy))]
    pub(crate) required: bool,
    /// Optional minimum byte length (for strings) or item count (for arrays).
    #[get(type(copy))]
    pub(crate) min_len: Option<usize>,
    /// Optional maximum byte length (for strings) or item count (for arrays).
    #[get(type(copy))]
    pub(crate) max_len: Option<usize>,
    /// Optional inclusive minimum numeric value (for `Integer` or `Number`).
    #[get(type(copy))]
    pub(crate) min_num: Option<f64>,
    /// Optional inclusive maximum numeric value (for `Integer` or `Number`).
    #[get(type(copy))]
    pub(crate) max_num: Option<f64>,
    /// Optional branchless LUT format validator (applied to string properties).
    #[get(type(copy))]
    pub(crate) format: Option<StringFormat>,
    /// Optional `O(1)` allowlist of permitted string values (empty disables enum check).
    pub(crate) allowed_values: HashSetXxHash3_64<String>,
}

/// Zero-DOM streaming JSON body schema enforced directly over `&[u8]`.
#[derive(Clone, Data, Debug, PartialEq)]
pub struct JsonBodySchema {
    /// Expected JSON root value type (typically [`JsonValueType::Object`] or [`JsonValueType::Array`]).
    #[get(type(copy))]
    pub(crate) root_type: JsonValueType,
    /// Rejects empty request bodies when `true`.
    #[get(type(copy))]
    pub(crate) required_body: bool,
    /// Maximum nested array/object depth permitted (`>= 1`).
    #[get(type(copy))]
    pub(crate) max_depth: usize,
    /// Maximum raw JSON body byte length permitted.
    #[get(type(copy))]
    pub(crate) max_body_bytes: usize,
    /// Optional minimum item count when `root_type` is [`JsonValueType::Array`].
    #[get(type(copy))]
    pub(crate) min_items: Option<usize>,
    /// Optional maximum item count when `root_type` is [`JsonValueType::Array`].
    #[get(type(copy))]
    pub(crate) max_items: Option<usize>,
    /// Permits undeclared top-level object properties when `true`; rejects them when `false`.
    #[get(type(copy))]
    pub(crate) additional_properties: bool,
    /// Property schemas enforced on top-level JSON object keys.
    pub(crate) properties: Vec<JsonPropertyRule>,
}

/// Route-scoped validation schema combining path/method targeting with header, query, and JSON rules.
#[derive(Clone, Data, Debug, PartialEq)]
pub struct RouteSchema {
    /// Target route path (exact match when `is_prefix` is `false`, segment-bounded prefix when `true`).
    pub(crate) path: String,
    /// Matches segment-bounded subpaths when `true`; exact path only when `false`.
    #[get(type(copy))]
    pub(crate) is_prefix: bool,
    /// HTTP methods guarded by this schema (empty matches all methods).
    pub(crate) methods: Vec<Method>,
    /// Header validation rules evaluated before query and body validation.
    pub(crate) headers: Vec<ParamRule>,
    /// Query parameter validation rules.
    pub(crate) query_params: Vec<ParamRule>,
    /// Optional streaming zero-DOM JSON body schema.
    #[get(type(clone))]
    pub(crate) json_body: Option<JsonBodySchema>,
}

/// Structured validation failure returned on rejected requests and encoded as RFC 9457 Problem Details.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct ValidationFailure {
    /// Failure category (`Header`, `Query`, `Body`, or `JsonSyntax`).
    #[get(type(copy))]
    pub(crate) kind: ValidationErrorKind,
    /// Name of the offending header, query parameter, JSON property, or `"$body"`.
    pub(crate) field: String,
    /// Human-readable English explanation of the violated constraint.
    pub(crate) message: String,
    /// HTTP status code emitted for this rejection (`400` or `422`).
    #[get(type(copy))]
    pub(crate) status_code: usize,
}

/// Top-level configuration for [`ValidationPlugin`].
#[derive(Clone, Data, Debug, PartialEq)]
pub struct ValidationConfig {
    /// Route validation schemas compiled into an `O(1)` exact table and sorted prefix table.
    pub(crate) routes: Vec<RouteSchema>,
    /// Exact request paths bypassing validation completely.
    pub(crate) bypass_paths: HashSetXxHash3_64<String>,
    /// HTTP status code emitted for semantic JSON schema violations (default `422`).
    #[get(type(copy))]
    pub(crate) semantic_status_code: usize,
    /// RFC 9457 `type` URI emitted in Problem Details JSON responses (default `"about:blank"`).
    pub(crate) problem_type_uri: String,
}

/// Point-in-time snapshot of 32-stripe cache-line-isolated validation telemetry counters.
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct ValidationStatsSnapshot {
    /// Total requests that matched a route schema and passed all checks.
    #[get(type(copy))]
    pub(crate) validated_ok: u64,
    /// Total requests rejected due to header validation failure.
    #[get(type(copy))]
    pub(crate) rejected_header: u64,
    /// Total requests rejected due to query parameter validation failure.
    #[get(type(copy))]
    pub(crate) rejected_query: u64,
    /// Total requests rejected due to JSON body schema violation.
    #[get(type(copy))]
    pub(crate) rejected_body: u64,
    /// Total requests rejected due to malformed JSON syntax or nesting depth violation.
    #[get(type(copy))]
    pub(crate) rejected_json_syntax: u64,
    /// Total requests bypassed via `bypass_paths` or unmatched routes.
    #[get(type(copy))]
    pub(crate) bypassed: u64,
}

/// Single cache-line-aligned per-thread telemetry stripe preventing cross-core false sharing.
#[repr(align(128))]
#[derive(Debug, Default)]
pub(crate) struct ValidationMetricStripe {
    /// Validated requests recorded on this stripe.
    pub(crate) validated_ok: AtomicU64,
    /// Header rejections recorded on this stripe.
    pub(crate) rejected_header: AtomicU64,
    /// Query rejections recorded on this stripe.
    pub(crate) rejected_query: AtomicU64,
    /// JSON schema body rejections recorded on this stripe.
    pub(crate) rejected_body: AtomicU64,
    /// JSON syntax/depth rejections recorded on this stripe.
    pub(crate) rejected_json_syntax: AtomicU64,
    /// Bypassed/unmatched requests recorded on this stripe.
    pub(crate) bypassed: AtomicU64,
}

/// 32-way cache-line-isolated atomic telemetry table for [`ValidationPlugin`].
#[derive(Debug)]
pub(crate) struct ValidationMetrics {
    /// Per-thread counter stripes summed lazily on [`ValidationPlugin::stats`].
    pub(crate) stripes: Box<[ValidationMetricStripe; VALIDATION_METRIC_STRIPES]>,
}

/// Compiled parameter rule with pre-lowercased header lookup key.
#[derive(Debug)]
pub(crate) struct CompiledParamRule {
    /// Pre-lowercased lookup key (for headers) or exact query parameter name.
    pub(crate) lookup_key: String,
    /// Original rule specification.
    pub(crate) rule: ParamRule,
}

/// Compiled zero-DOM JSON body schema with `O(1)` property index and required-field bitmask.
#[derive(Debug)]
pub(crate) struct CompiledJsonBodySchema {
    /// Original JSON body schema configuration.
    pub(crate) schema: JsonBodySchema,
    /// `O(1)` lookup table mapping property name to index in `schema.properties`.
    pub(crate) prop_index: HashMapXxHash3_64<String, usize>,
    /// Compact flat property table scanned linearly when `properties.len() <= SMALL_JSON_PROP_LIMIT`.
    pub(crate) prop_small: Box<[(Box<str>, usize)]>,
    /// 256-bit first-byte prefilter mask over declared property names.
    pub(crate) prop_first_mask: [u64; 4],
    /// Minimum property name byte length (`usize::MAX` when empty).
    pub(crate) prop_min_len: usize,
    /// Maximum property name byte length.
    pub(crate) prop_max_len: usize,
    /// Bitmask of required property indices in `0..64` for single-cycle completion checks.
    pub(crate) required_mask: u64,
    /// Required property indices `>= 64` for large schemas.
    pub(crate) required_overflow: Vec<usize>,
}

/// Compiled route validation entry with bitmask method filter and pre-indexed schemas.
#[derive(Debug)]
pub(crate) struct CompiledRouteSchema {
    /// Normalized path (exact or segment-bounded prefix).
    pub(crate) path: String,
    /// Bitmask of matched standard methods (`0` matches all methods).
    pub(crate) method_mask: u16,
    /// Fallback list of custom/unknown HTTP methods.
    pub(crate) custom_methods: Vec<Method>,
    /// Compiled header validation rules.
    pub(crate) headers: Vec<CompiledParamRule>,
    /// Compiled query validation rules.
    pub(crate) query_params: Vec<CompiledParamRule>,
    /// Optional compiled JSON body schema.
    pub(crate) json_body: Option<CompiledJsonBodySchema>,
}

/// Shared compiled interior state of [`ValidationPlugin`].
#[derive(Debug)]
pub(crate) struct ValidationPluginInner {
    /// Retained configuration snapshot.
    pub(crate) config: ValidationConfig,
    /// `O(1)` exact-path route schema map.
    pub(crate) exact_routes: HashMapXxHash3_64<String, Vec<CompiledRouteSchema>>,
    /// Flat exact-path route table scanned linearly when `exact_routes.len() <= SMALL_ROUTE_LINEAR_LIMIT`.
    pub(crate) exact_small: Box<[(Box<str>, Vec<CompiledRouteSchema>)]>,
    /// 256-bit byte-1 prefilter mask over non-root exact routes.
    pub(crate) exact_mask: [u64; 4],
    /// Whether root `"/"` is registered as an exact route.
    pub(crate) exact_has_root: bool,
    /// Minimum exact route byte length (`usize::MAX` when empty).
    pub(crate) exact_min_len: usize,
    /// Maximum exact route byte length.
    pub(crate) exact_max_len: usize,
    /// Segment-bounded prefix route schemas sorted by descending prefix length.
    pub(crate) prefix_routes: Vec<CompiledRouteSchema>,
    /// 256-bit byte-1 prefilter mask over non-root prefix routes.
    pub(crate) prefix_mask: [u64; 4],
    /// Whether root `"/"` is registered as a prefix route.
    pub(crate) prefix_has_root: bool,
    /// Minimum prefix route byte length (`usize::MAX` when empty).
    pub(crate) prefix_min_len: usize,
    /// `O(1)` set of exact bypass paths.
    pub(crate) bypass_paths: HashSetXxHash3_64<String>,
    /// Flat exact bypass path list scanned linearly when count `<= SMALL_BYPASS_LINEAR_LIMIT`.
    pub(crate) bypass_small: Box<[Box<str>]>,
    /// 256-bit byte-1 prefilter mask over non-root bypass paths.
    pub(crate) bypass_mask: [u64; 4],
    /// Whether root `"/"` is registered as a bypass path.
    pub(crate) bypass_has_root: bool,
    /// Minimum bypass path byte length (`usize::MAX` when empty).
    pub(crate) bypass_min_len: usize,
    /// Maximum bypass path byte length.
    pub(crate) bypass_max_len: usize,
    /// 32-stripe cache-line-isolated telemetry counters.
    pub(crate) metrics: ValidationMetrics,
}

/// Streaming zero-DOM RFC 8259 byte scanner for JSON body validation.
pub(crate) struct JsonScanner<'a> {
    /// Raw JSON input bytes.
    pub(crate) bytes: &'a [u8],
    /// Current byte cursor inside `bytes`.
    pub(crate) pos: usize,
    /// Current nested object/array depth.
    pub(crate) depth: usize,
    /// Maximum permitted nesting depth.
    pub(crate) max_depth: usize,
}

/// Opt-in compiled zero-DOM HTTP request and JSON schema validation plugin.
#[derive(Clone, Debug)]
pub struct ValidationPlugin {
    /// Shared compiled routing table, schemas, and sharded metrics.
    pub(crate) inner: Arc<ValidationPluginInner>,
}

/// Opt-in request middleware automatically registered at priority `-74`.
#[derive(Clone, Copy, Debug, Default)]
#[hyperlane::request_middleware(-74)]
pub struct ValidationHook;
