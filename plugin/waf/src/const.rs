/// [`hyperlane::Context`] attribute key storing the matched [`crate::WafMatch`] when a rule fires.
pub const ATTR_WAF_MATCH: &str = "hyperlane.waf.match";

/// Default maximum request body bytes inspected per request (`64 KiB`).
pub const DEFAULT_MAX_BODY_INSPECT_BYTES: usize = 65_536;

/// Default `Content-Type` header emitted on blocked WAF responses.
pub const DEFAULT_WAF_REJECT_CONTENT_TYPE: &str = "text/plain; charset=utf-8";

/// Default response body emitted on blocked WAF responses.
pub const DEFAULT_WAF_REJECT_BODY: &[u8] = b"Forbidden";

/// Internal [`hyperlane::Context`] attribute key stashing a synchronous rejection marker for async flush.
pub(crate) const ATTR_WAF_REJECTED_MARKER: &str = "hyperlane.waf.rejected";

/// Path separator prefix used for route-prefix normalization.
pub(crate) const PATH_SLASH: &str = "/";

/// Trailing slash character trimmed during prefix normalization.
pub(crate) const PATH_SLASH_CHAR: char = '/';

/// Separator byte checked for segment-bounded prefix matching.
pub(crate) const PATH_SLASH_BYTE: u8 = b'/';

/// Percent byte introducing URL percent-encoded octets.
pub(crate) const BYTE_PERCENT: u8 = b'%';

/// Plus byte decoded as space in query string inspection.
pub(crate) const BYTE_PLUS: u8 = b'+';

/// Space byte emitted when decoding `+` in query strings.
pub(crate) const BYTE_SPACE: u8 = b' ';

/// Sentinel value indicating no matching rule terminates at a DFA state.
pub(crate) const NO_MATCH: u32 = u32::MAX;

/// Maximum number of inline exempt paths scanned linearly before hash lookup.
pub(crate) const EXEMPT_HASH_THRESHOLD: usize = 4;

/// Built-in SQL injection signatures `(rule_id, pattern)`.
pub(crate) const BUILTIN_SQLI_RULES: [(&str, &str); 11] = [
    ("sqli-union-select", "union select"),
    ("sqli-union-all-select", "union all select"),
    ("sqli-or-tautology-quote", "' or '1'='1"),
    ("sqli-or-tautology-num", "' or 1=1"),
    ("sqli-drop-table", "; drop table"),
    ("sqli-delete-from", "; delete from"),
    ("sqli-waitfor-delay", "waitfor delay"),
    ("sqli-sleep-call", "sleep("),
    ("sqli-benchmark-call", "benchmark("),
    ("sqli-info-schema", "information_schema"),
    ("sqli-into-outfile", "into outfile"),
];

/// Built-in cross-site scripting signatures `(rule_id, pattern)`.
pub(crate) const BUILTIN_XSS_RULES: [(&str, &str); 10] = [
    ("xss-script-open", "<script"),
    ("xss-script-close", "</script"),
    ("xss-javascript-uri", "javascript:"),
    ("xss-onerror-attr", "onerror="),
    ("xss-onload-attr", "onload="),
    ("xss-onclick-attr", "onclick="),
    ("xss-onmouseover-attr", "onmouseover="),
    ("xss-document-cookie", "document.cookie"),
    ("xss-iframe-tag", "<iframe"),
    ("xss-svg-onload", "<svg/onload"),
];

/// Built-in path traversal and local file inclusion signatures `(rule_id, pattern)`.
pub(crate) const BUILTIN_TRAVERSAL_RULES: [(&str, &str); 6] = [
    ("lfi-dotdot-slash", "../"),
    ("lfi-dotdot-backslash", "..\\"),
    ("lfi-etc-passwd", "/etc/passwd"),
    ("lfi-etc-shadow", "/etc/shadow"),
    ("lfi-proc-self", "/proc/self/"),
    ("lfi-windows-dir", "c:\\windows\\"),
];

/// Built-in OS command injection signatures `(rule_id, pattern)`.
pub(crate) const BUILTIN_CMDI_RULES: [(&str, &str); 7] = [
    ("cmdi-semicolon-cat", "; cat "),
    ("cmdi-semicolon-bash", "; bash "),
    ("cmdi-pipe-sh", "| sh"),
    ("cmdi-pipe-bash", "| bash"),
    ("cmdi-subshell", "$("),
    ("cmdi-bin-sh", "/bin/sh"),
    ("cmdi-bin-bash", "/bin/bash"),
];

/// Built-in SSRF, XXE, and template injection signatures `(rule_id, pattern)`.
pub(crate) const BUILTIN_SSRF_XXE_RULES: [(&str, &str); 6] = [
    ("xxe-entity", "<!entity"),
    ("xxe-doctype", "<!doctype"),
    ("ssrf-file-uri", "file:///"),
    ("ssrf-gopher-uri", "gopher://"),
    ("ssrf-aws-metadata", "169.254.169.254"),
    ("ssti-jndi-lookup", "${jndi:"),
];

/// Built-in automated scanner `User-Agent` signatures `(rule_id, pattern)`.
pub(crate) const BUILTIN_SCANNER_UA_RULES: [(&str, &str); 7] = [
    ("ua-sqlmap", "sqlmap"),
    ("ua-nikto", "nikto"),
    ("ua-acunetix", "acunetix"),
    ("ua-nessus", "nessus"),
    ("ua-masscan", "masscan"),
    ("ua-dirbuster", "dirbuster"),
    ("ua-zgrab", "zgrab"),
];

/// Display label for [`crate::WafCategory::SqlInjection`].
pub(crate) const LABEL_CATEGORY_SQLI: &str = "sqli";

/// Display label for [`crate::WafCategory::CrossSiteScripting`].
pub(crate) const LABEL_CATEGORY_XSS: &str = "xss";

/// Display label for [`crate::WafCategory::PathTraversal`].
pub(crate) const LABEL_CATEGORY_TRAVERSAL: &str = "path-traversal";

/// Display label for [`crate::WafCategory::CommandInjection`].
pub(crate) const LABEL_CATEGORY_CMDI: &str = "cmdi";

/// Display label for [`crate::WafCategory::SsrfOrXxe`].
pub(crate) const LABEL_CATEGORY_SSRF_XXE: &str = "ssrf-xxe";

/// Display label for [`crate::WafCategory::ScannerUserAgent`].
pub(crate) const LABEL_CATEGORY_SCANNER_UA: &str = "scanner-ua";

/// Display label for [`crate::WafCategory::Custom`].
pub(crate) const LABEL_CATEGORY_CUSTOM: &str = "custom";

/// Display label for [`crate::WafLocation::Path`].
pub(crate) const LABEL_LOCATION_PATH: &str = "path";

/// Display label for [`crate::WafLocation::Query`].
pub(crate) const LABEL_LOCATION_QUERY: &str = "query";

/// Display label for [`crate::WafLocation::Header`].
pub(crate) const LABEL_LOCATION_HEADER: &str = "header";

/// Display label for [`crate::WafLocation::UserAgent`].
pub(crate) const LABEL_LOCATION_USER_AGENT: &str = "user-agent";

/// Display label for [`crate::WafLocation::Body`].
pub(crate) const LABEL_LOCATION_BODY: &str = "body";
