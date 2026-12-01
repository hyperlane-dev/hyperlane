/// Strength of automatically generated entity tags.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum EtagStrength {
    /// Strong entity tag (`"<16-hex>"`), valid for byte-for-byte comparisons and `If-Match`.
    #[default]
    Strong,
    /// Weak entity tag (`W/"<16-hex>"`), valid for semantic equivalence and `If-None-Match`.
    Weak,
}
