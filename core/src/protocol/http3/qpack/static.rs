use super::*;

/// Lazily constructed 8-bit prefix lookup table for RFC 7541 Huffman decoding.
pub(crate) static HUFFMAN_DECODE_TABLES: OnceLock<Vec<[u16; 256]>> = OnceLock::new();

/// Lazily constructed 12-bit 2-symbol root lookup table accelerating common 5/6-bit RFC 7541 Huffman runs.
pub(crate) static HUFFMAN_ROOT_12: OnceLock<Box<[u32; 4096]>> = OnceLock::new();
