use super::*;

/// Strongly typed RFC 8942 HTTP Client Hint token.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum ClientHint {
    /// Low-entropy User-Agent brand and significant version list (`Sec-CH-UA`).
    SecChUa,
    /// Low-entropy mobile device boolean indicator (`Sec-CH-UA-Mobile`).
    SecChUaMobile,
    /// Low-entropy operating system platform name (`Sec-CH-UA-Platform`).
    SecChUaPlatform,
    /// High-entropy operating system version (`Sec-CH-UA-Platform-Version`).
    SecChUaPlatformVersion,
    /// High-entropy CPU architecture (`Sec-CH-UA-Arch`).
    SecChUaArch,
    /// High-entropy CPU architecture bitness (`Sec-CH-UA-Bitness`).
    SecChUaBitness,
    /// High-entropy device hardware model (`Sec-CH-UA-Model`).
    SecChUaModel,
    /// High-entropy full User-Agent brand and version list (`Sec-CH-UA-Full-Version-List`).
    SecChUaFullVersionList,
    /// User preferred color scheme (`Sec-CH-Prefers-Color-Scheme`).
    SecChPrefersColorScheme,
    /// User reduced-motion accessibility preference (`Sec-CH-Prefers-Reduced-Motion`).
    SecChPrefersReducedMotion,
    /// Device pixel ratio (`DPR`).
    Dpr,
    /// Requested resource display width in physical pixels (`Width`).
    Width,
    /// Layout viewport width in CSS pixels (`Viewport-Width`).
    ViewportWidth,
    /// Approximate client RAM in GiB (`Device-Memory`).
    DeviceMemory,
    /// Client data-saving preference (`Save-Data`).
    SaveData,
    /// Estimated application-layer round-trip time in milliseconds (`RTT`).
    Rtt,
    /// Estimated effective bandwidth in Mbps (`Downlink`).
    Downlink,
    /// Effective connection type classification (`ECT`).
    Ect,
    /// Custom RFC 9110 token client hint header name.
    Custom(Arc<str>),
}

/// Network Information API effective connection type reported by the `ECT` client hint.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum EffectiveConnectionType {
    /// Extremely slow connection (`slow-2g`).
    Slow2G,
    /// 2G-class connection (`2g`).
    TwoG,
    /// 3G-class connection (`3g`).
    ThreeG,
    /// 4G or faster broadband connection (`4g`).
    FourG,
}

/// User color scheme preference reported by `Sec-CH-Prefers-Color-Scheme`.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum ColorSchemePreference {
    /// User prefers a light color scheme (`light`).
    Light,
    /// User prefers a dark color scheme (`dark`).
    Dark,
    /// User has expressed no color scheme preference (`no-preference`).
    NoPreference,
}

/// User motion accessibility preference reported by `Sec-CH-Prefers-Reduced-Motion`.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum ReducedMotionPreference {
    /// User prefers reduced non-essential motion (`reduce`).
    Reduce,
    /// User has expressed no motion preference (`no-preference`).
    NoPreference,
}

/// Predefined RFC 8942 Client Hints negotiation presets.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum ClientHintsPreset {
    /// Balanced low-entropy + preference hints (`Sec-CH-UA`, `Sec-CH-UA-Mobile`, `Sec-CH-UA-Platform`, `Sec-CH-Prefers-Color-Scheme`, `DPR`, `Viewport-Width`, `Save-Data`).
    #[default]
    Standard,
    /// Responsive image and media delivery hints (`DPR`, `Width`, `Viewport-Width`, `Device-Memory`, `Save-Data`, `ECT`, `Downlink`, `RTT`).
    ResponsiveMedia,
    /// High-entropy User-Agent client hints (`Sec-CH-UA`, `Sec-CH-UA-Mobile`, `Sec-CH-UA-Platform`, `Sec-CH-UA-Platform-Version`, `Sec-CH-UA-Arch`, `Sec-CH-UA-Bitness`, `Sec-CH-UA-Model`, `Sec-CH-UA-Full-Version-List`).
    UserAgentHighEntropy,
    /// Minimal low-overhead hints (`Sec-CH-UA-Mobile`, `Sec-CH-Prefers-Color-Scheme`, `Save-Data`).
    Minimal,
}

/// Configuration or initialization error returned by [`crate::ClientHintsEngine::compile`] and [`crate::ClientHintsPlugin::init`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ClientHintsError {
    /// A `ClientHint::Custom` token is empty or contains non-RFC 9110 `tchar` bytes.
    InvalidHintName(String),
    /// A path override prefix does not start with `'/'` or contains control characters.
    InvalidPathPrefix(String),
    /// [`crate::ClientHintsPlugin::init`] was called after the global engine was already installed.
    AlreadyInitialized,
}
