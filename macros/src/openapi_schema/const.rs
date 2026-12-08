/// Attribute identifier for `#[openapi_schema(...)]`.
pub(crate) const OAS_ATTR_SCHEMA: &str = "openapi_schema";

/// Attribute identifier for `#[serde(...)]`.
pub(crate) const OAS_ATTR_SERDE: &str = "serde";

/// Attribute key for field or variant renaming.
pub(crate) const OAS_KEY_RENAME: &str = "rename";

/// Container attribute key for bulk case renaming.
pub(crate) const OAS_KEY_RENAME_ALL: &str = "rename_all";

/// Attribute key for skipping a field or variant.
pub(crate) const OAS_KEY_SKIP: &str = "skip";

/// Attribute key for skipping serialization.
pub(crate) const OAS_KEY_SKIP_SER: &str = "skip_serializing";

/// Attribute key for skipping deserialization.
pub(crate) const OAS_KEY_SKIP_DE: &str = "skip_deserializing";

/// Attribute key for custom schema description.
pub(crate) const OAS_KEY_DESCRIPTION: &str = "description";

/// Attribute key for OpenAPI format override.
pub(crate) const OAS_KEY_FORMAT: &str = "format";

/// Attribute key for OpenAPI example value.
pub(crate) const OAS_KEY_EXAMPLE: &str = "example";

/// Attribute key marking a field nullable.
pub(crate) const OAS_KEY_NULLABLE: &str = "nullable";

/// Serde rename strategy: lowercase.
pub(crate) const OAS_CASE_LOWER: &str = "lowercase";

/// Serde rename strategy: UPPERCASE.
pub(crate) const OAS_CASE_UPPER: &str = "UPPERCASE";

/// Serde rename strategy: snake_case.
pub(crate) const OAS_CASE_SNAKE: &str = "snake_case";

/// Serde rename strategy: SCREAMING_SNAKE_CASE.
pub(crate) const OAS_CASE_SCREAMING_SNAKE: &str = "SCREAMING_SNAKE_CASE";

/// Serde rename strategy: camelCase.
pub(crate) const OAS_CASE_CAMEL: &str = "camelCase";

/// Serde rename strategy: PascalCase.
pub(crate) const OAS_CASE_PASCAL: &str = "PascalCase";

/// Serde rename strategy: kebab-case.
pub(crate) const OAS_CASE_KEBAB: &str = "kebab-case";

/// JSON Schema snippet for `bool`.
pub(crate) const OAS_SCHEMA_BOOL: &str = "{\"type\":\"boolean\"}";

/// JSON Schema snippet for 32-bit signed integers.
pub(crate) const OAS_SCHEMA_INT32: &str = "{\"type\":\"integer\",\"format\":\"int32\"}";

/// JSON Schema snippet for 64-bit signed integers.
pub(crate) const OAS_SCHEMA_INT64: &str = "{\"type\":\"integer\",\"format\":\"int64\"}";

/// JSON Schema snippet for 32-bit unsigned integers.
pub(crate) const OAS_SCHEMA_UINT32: &str =
    "{\"type\":\"integer\",\"format\":\"int32\",\"minimum\":0}";

/// JSON Schema snippet for 64-bit unsigned integers.
pub(crate) const OAS_SCHEMA_UINT64: &str =
    "{\"type\":\"integer\",\"format\":\"int64\",\"minimum\":0}";

/// JSON Schema snippet for 32-bit floats.
pub(crate) const OAS_SCHEMA_FLOAT: &str = "{\"type\":\"number\",\"format\":\"float\"}";

/// JSON Schema snippet for 64-bit floats.
pub(crate) const OAS_SCHEMA_DOUBLE: &str = "{\"type\":\"number\",\"format\":\"double\"}";

/// JSON Schema snippet for strings.
pub(crate) const OAS_SCHEMA_STRING: &str = "{\"type\":\"string\"}";

/// JSON Schema snippet for null / unit type.
pub(crate) const OAS_SCHEMA_NULL: &str = "{\"type\":\"null\"}";

/// JSON Schema snippet for generic objects.
pub(crate) const OAS_SCHEMA_OBJECT: &str = "{\"type\":\"object\"}";

/// JSON Schema prefix for object schemas.
pub(crate) const OAS_PREFIX_OBJECT: &str = "{\"type\":\"object\"";

/// JSON Schema prefix for array schemas with item schema.
pub(crate) const OAS_PREFIX_ARRAY_ITEMS: &str = "{\"type\":\"array\",\"items\":";

/// JSON Schema prefix for tuple schemas with prefixItems.
pub(crate) const OAS_PREFIX_ARRAY_TUPLE: &str = "{\"type\":\"array\",\"prefixItems\":[";

/// JSON Schema prefix for map schemas with additionalProperties.
pub(crate) const OAS_PREFIX_MAP_VALUES: &str = "{\"type\":\"object\",\"additionalProperties\":";

/// JSON Schema prefix for string enum schemas.
pub(crate) const OAS_PREFIX_STRING_ENUM: &str = "{\"type\":\"string\",\"enum\":[";

/// JSON Schema prefix for `oneOf` union schemas.
pub(crate) const OAS_PREFIX_ONE_OF: &str = "{\"oneOf\":[";

/// JSON Schema prefix for `anyOf` nullable wrappers.
pub(crate) const OAS_PREFIX_ANY_OF: &str = "{\"anyOf\":[";

/// JSON Schema suffix for `anyOf` nullable wrappers.
pub(crate) const OAS_SUFFIX_NULLABLE_ANY_OF: &str = ",{\"type\":\"null\"}]}";

/// JSON Schema field prefix for `"properties":{`.
pub(crate) const OAS_FIELD_PROPERTIES: &str = ",\"properties\":{";

/// JSON Schema field prefix for `"required":[`.
pub(crate) const OAS_FIELD_REQUIRED: &str = ",\"required\":[";

/// JSON Schema field prefix for `"description":`.
pub(crate) const OAS_FIELD_DESCRIPTION: &str = ",\"description\":";

/// JSON Schema field prefix for `"format":`.
pub(crate) const OAS_FIELD_FORMAT: &str = ",\"format\":";

/// JSON Schema field prefix for `"example":`.
pub(crate) const OAS_FIELD_EXAMPLE: &str = ",\"example\":";

/// JSON Schema prefix for constant string variant.
pub(crate) const OAS_PREFIX_CONST: &str = "{\"const\":";

/// Rust type identifier `Option`.
pub(crate) const OAS_TY_OPTION: &str = "Option";

/// Rust type identifier `bool`.
pub(crate) const OAS_TY_BOOL: &str = "bool";

/// Rust type identifier `String`.
pub(crate) const OAS_TY_STRING: &str = "String";

/// Rust type identifier `char`.
pub(crate) const OAS_TY_CHAR: &str = "char";

/// Rust type identifier `isize`.
pub(crate) const OAS_TY_ISIZE: &str = "isize";

/// Rust type identifier `usize`.
pub(crate) const OAS_TY_USIZE: &str = "usize";

/// Rust type identifier `i128`.
pub(crate) const OAS_TY_I128: &str = "i128";

/// Rust type identifier `u128`.
pub(crate) const OAS_TY_U128: &str = "u128";

/// Rust type identifier `VecDeque`.
pub(crate) const OAS_TY_VEC_DEQUE: &str = "VecDeque";

/// Rust type identifier `HashSet`.
pub(crate) const OAS_TY_HASH_SET: &str = "HashSet";

/// Rust type identifier `BTreeSet`.
pub(crate) const OAS_TY_BTREE_SET: &str = "BTreeSet";

/// Rust type identifier `HashMap`.
pub(crate) const OAS_TY_HASH_MAP: &str = "HashMap";

/// Rust type identifier `BTreeMap`.
pub(crate) const OAS_TY_BTREE_MAP: &str = "BTreeMap";

/// Rust type identifier `HashMapXxHash3_64`.
pub(crate) const OAS_TY_HASH_MAP_XX: &str = "HashMapXxHash3_64";

/// Rust type identifier `Value`.
pub(crate) const OAS_TY_VALUE: &str = "Value";

/// Error message when `#[derive(OpenApiSchema)]` is applied to a union.
pub(crate) const OAS_ERR_UNSUPPORTED_UNION: &str =
    "#[derive(OpenApiSchema)] does not support unions";
