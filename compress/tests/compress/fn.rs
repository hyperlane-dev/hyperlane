use super::*;

#[test]
fn from_str_maps_known_encoding_names() {
    let gzip: Compress = "gzip".parse::<Compress>().unwrap_or_default();
    let deflate: Compress = "deflate".parse::<Compress>().unwrap_or_default();
    let brotli: Compress = "br".parse::<Compress>().unwrap_or_default();
    let unknown: Compress = "lzma".parse::<Compress>().unwrap_or_default();
    let empty: Compress = "".parse::<Compress>().unwrap_or_default();
    assert_eq!(gzip, Compress::Gzip);
    assert_eq!(deflate, Compress::Deflate);
    assert_eq!(brotli, Compress::Br);
    assert_eq!(unknown, Compress::Unknown);
    assert_eq!(empty, Compress::Unknown);
    assert_eq!("xx".parse::<Compress>().unwrap(), Compress::Unknown);
    assert_eq!("foobar".parse::<Compress>().unwrap(), Compress::Unknown);
}

#[test]
fn from_str_is_case_insensitive() {
    let upper: Compress = "GZIP".parse::<Compress>().unwrap_or_default();
    let mixed: Compress = "DeFlAtE".parse::<Compress>().unwrap_or_default();
    let brotli: Compress = "BR".parse::<Compress>().unwrap_or_default();
    assert_eq!(upper, Compress::Gzip);
    assert_eq!(mixed, Compress::Deflate);
    assert_eq!(brotli, Compress::Br);
}

#[test]
fn display_renders_content_encoding_token() {
    assert_eq!(Compress::Gzip.to_string(), "gzip");
    assert_eq!(Compress::Deflate.to_string(), "deflate");
    assert_eq!(Compress::Br.to_string(), "br");
    assert_eq!(Compress::Unknown.to_string(), "");
}

#[test]
fn display_round_trips_through_from_str() {
    let variants: Vec<Compress> = vec![
        Compress::Gzip,
        Compress::Deflate,
        Compress::Br,
        Compress::Unknown,
    ];
    for variant in variants {
        let text: String = variant.to_string();
        let parsed: Compress = text.parse::<Compress>().unwrap_or_default();
        if variant == Compress::Unknown {
            assert_eq!(parsed, Compress::Unknown);
        } else {
            assert_eq!(parsed, variant);
        }
    }
}

#[test]
fn is_unknown_is_true_only_for_unknown() {
    assert!(Compress::Unknown.is_unknown());
    assert!(!Compress::Gzip.is_unknown());
    assert!(!Compress::Deflate.is_unknown());
    assert!(!Compress::Br.is_unknown());
}

#[test]
fn default_is_unknown() {
    assert_eq!(Compress::default(), Compress::Unknown);
    assert!(Compress::default().is_unknown());
}

#[test]
fn from_reads_content_encoding_header() {
    let mut headers: HashMap<String, String, BuildHasherDefault<XxHash3_64>> =
        HashMap::with_hasher(BuildHasherDefault::default());
    assert_eq!(Compress::from(&headers), Compress::Unknown);
    headers.insert(String::from("content-encoding"), String::from("gzip"));
    assert_eq!(Compress::from(&headers), Compress::Gzip);
    headers.insert(String::from("content-encoding"), String::from("deflate"));
    assert_eq!(Compress::from(&headers), Compress::Deflate);
    headers.insert(String::from("content-encoding"), String::from("br"));
    assert_eq!(Compress::from(&headers), Compress::Br);
    headers.insert(String::from("content-encoding"), String::from("lzma"));
    assert_eq!(Compress::from(&headers), Compress::Unknown);
}

#[test]
fn from_ignores_unrelated_headers() {
    let mut headers: HashMap<String, String, BuildHasherDefault<XxHash3_64>> =
        HashMap::with_hasher(BuildHasherDefault::default());
    headers.insert(String::from("accept"), String::from("gzip"));
    assert_eq!(Compress::from(&headers), Compress::Unknown);
}

#[test]
fn gzip_round_trip_restores_payload() {
    let payload: Vec<u8> = b"hyperlane gzip round trip payload".to_vec();
    let encoded: Cow<'_, [u8]> = Compress::Gzip.encode(&payload, 1_024_000);
    let decoded: Cow<'_, [u8]> = Compress::Gzip.decode(&encoded, 1_024_000);
    assert_eq!(*decoded, payload);
}

#[test]
fn deflate_round_trip_restores_payload() {
    let payload: Vec<u8> = b"hyperlane deflate round trip payload".to_vec();
    let encoded: Cow<'_, [u8]> = Compress::Deflate.encode(&payload, 1_024_000);
    let decoded: Cow<'_, [u8]> = Compress::Deflate.decode(&encoded, 1_024_000);
    assert_eq!(*decoded, payload);
}

#[test]
fn brotli_round_trip_restores_payload() {
    let payload: Vec<u8> = b"hyperlane brotli round trip payload".to_vec();
    let encoded: Cow<'_, [u8]> = Compress::Br.encode(&payload, 1_024_000);
    let decoded: Cow<'_, [u8]> = Compress::Br.decode(&encoded, 1_024_000);
    assert_eq!(*decoded, payload);
}

#[test]
fn every_known_variant_round_trips() {
    let payload: Vec<u8> = b"hyperlane all variants round trip".to_vec();
    let variants: Vec<Compress> = vec![Compress::Gzip, Compress::Deflate, Compress::Br];
    for variant in variants {
        let encoded: Cow<'_, [u8]> = variant.encode(&payload, 1_024_000);
        let decoded: Cow<'_, [u8]> = variant.decode(&encoded, 1_024_000);
        assert_eq!(*decoded, payload);
    }
}

#[test]
fn unknown_passes_data_through_unchanged() {
    let payload: Vec<u8> = b"hyperlane passthrough payload".to_vec();
    let encoded: Cow<'_, [u8]> = Compress::Unknown.encode(&payload, 1_024_000);
    let decoded: Cow<'_, [u8]> = Compress::Unknown.decode(&payload, 1_024_000);
    assert_eq!(*encoded, payload);
    assert_eq!(*decoded, payload);
}

#[test]
fn empty_input_round_trips_for_every_variant() {
    let payload: Vec<u8> = Vec::new();
    let variants: Vec<Compress> = vec![
        Compress::Gzip,
        Compress::Deflate,
        Compress::Br,
        Compress::Unknown,
    ];
    for variant in variants {
        let encoded: Cow<'_, [u8]> = variant.encode(&payload, 1_024_000);
        let decoded: Cow<'_, [u8]> = variant.decode(&encoded, 1_024_000);
        assert_eq!(*decoded, payload);
    }
}

#[test]
fn corrupt_input_decodes_to_empty_for_known_variants() {
    let garbage: Vec<u8> = vec![0x00, 0x01, 0x02, 0x03, 0x04, 0x05];
    let gzip: Cow<'_, [u8]> = Compress::Gzip.decode(&garbage, 1_024_000);
    let deflate: Cow<'_, [u8]> = Compress::Deflate.decode(&garbage, 1_024_000);
    let brotli: Cow<'_, [u8]> = Compress::Br.decode(&garbage, 1_024_000);
    assert!(gzip.is_empty());
    assert!(deflate.is_empty());
    assert!(brotli.is_empty());
}

#[test]
fn large_payload_round_trips_across_all_variants() {
    let mut payload: Vec<u8> = Vec::with_capacity(65_536);
    for index in 0..65_536u32 {
        payload.push((index % 251) as u8);
    }
    let variants: Vec<Compress> = vec![Compress::Gzip, Compress::Deflate, Compress::Br];
    for variant in variants {
        let encoded: Cow<'_, [u8]> = variant.encode(&payload, 1_024_000);
        let decoded: Cow<'_, [u8]> = variant.decode(&encoded, 1_024_000);
        assert_eq!(decoded.len(), payload.len());
        assert_eq!(*decoded, payload);
    }
}

#[test]
fn variants_are_ordered_and_hashable() {
    assert!(Compress::Gzip < Compress::Deflate);
    assert!(Compress::Deflate < Compress::Br);
    assert!(Compress::Br < Compress::Unknown);
    let mut set: HashSet<Compress> = HashSet::new();
    set.insert(Compress::Gzip);
    set.insert(Compress::Gzip);
    set.insert(Compress::Br);
    assert_eq!(set.len(), 2);
}

#[test]
fn as_str_renders_field_token() {
    assert_eq!(Compress::Gzip.as_str(), "gzip");
    assert_eq!(Compress::Deflate.as_str(), "deflate");
    assert_eq!(Compress::Br.as_str(), "br");
    assert_eq!(Compress::Unknown.as_str(), "");
}

#[test]
fn from_accept_encoding_picks_single_coding() {
    assert_eq!(Compress::from_accept_encoding("gzip"), Some(Compress::Gzip));
    assert_eq!(
        Compress::from_accept_encoding("deflate"),
        Some(Compress::Deflate)
    );
    assert_eq!(Compress::from_accept_encoding("br"), Some(Compress::Br));
}

#[test]
fn from_accept_encoding_is_case_insensitive() {
    assert_eq!(Compress::from_accept_encoding("GZIP"), Some(Compress::Gzip));
    assert_eq!(Compress::from_accept_encoding("Br"), Some(Compress::Br));
    assert_eq!(
        Compress::from_accept_encoding("BR;Q=1.0"),
        Some(Compress::Br)
    );
}

#[test]
fn from_accept_encoding_prefers_brotli_on_a_tie() {
    assert_eq!(
        Compress::from_accept_encoding("gzip, br"),
        Some(Compress::Br)
    );
    assert_eq!(
        Compress::from_accept_encoding("deflate, gzip"),
        Some(Compress::Gzip)
    );
    assert_eq!(
        Compress::from_accept_encoding("gzip;q=0.8, br;q=0.8"),
        Some(Compress::Br)
    );
}

#[test]
fn from_accept_encoding_respects_quality_order() {
    assert_eq!(
        Compress::from_accept_encoding("gzip;q=0.5, br"),
        Some(Compress::Br)
    );
    assert_eq!(
        Compress::from_accept_encoding("br;q=0.5, gzip"),
        Some(Compress::Gzip)
    );
    assert_eq!(
        Compress::from_accept_encoding("br;q=0.2, deflate;q=0.9, gzip;q=0.4"),
        Some(Compress::Deflate)
    );
}

#[test]
fn from_accept_encoding_refuses_zero_quality() {
    assert_eq!(Compress::from_accept_encoding("br;q=0"), None);
    assert_eq!(Compress::from_accept_encoding("br;q=0.0"), None);
    assert_eq!(
        Compress::from_accept_encoding("br;q=0, gzip"),
        Some(Compress::Gzip)
    );
}

#[test]
fn from_accept_encoding_ignores_unknown_codings() {
    assert_eq!(Compress::from_accept_encoding("zstd"), None);
    assert_eq!(
        Compress::from_accept_encoding("lzma, gzip"),
        Some(Compress::Gzip)
    );
    assert_eq!(Compress::from_accept_encoding("identity"), None);
}

#[test]
fn from_accept_encoding_applies_wildcard() {
    assert_eq!(Compress::from_accept_encoding("*"), Some(Compress::Br));
    assert_eq!(
        Compress::from_accept_encoding("gzip, *;q=0"),
        Some(Compress::Gzip)
    );
    assert_eq!(
        Compress::from_accept_encoding("br;q=0.3, *;q=0.9"),
        Some(Compress::Gzip)
    );
    assert_eq!(Compress::from_accept_encoding("*;q=0"), None);
}

#[test]
fn from_accept_encoding_returns_none_for_absent_or_empty_field() {
    assert_eq!(Compress::from_accept_encoding(""), None);
    assert_eq!(Compress::from_accept_encoding("   "), None);
    assert_eq!(Compress::from_accept_encoding(","), None);
    assert_eq!(Compress::from_accept_encoding(";;"), None);
}

#[test]
fn from_accept_encoding_refuses_quality_outside_the_unit_interval() {
    assert_eq!(Compress::from_accept_encoding("gzip;q=1.5"), None);
    assert_eq!(Compress::from_accept_encoding("gzip;q=-1"), None);
    assert_eq!(Compress::from_accept_encoding("gzip;q=abc"), None);
    assert_eq!(Compress::from_accept_encoding("gzip;q=nan"), None);
    assert_eq!(Compress::from_accept_encoding("gzip;q=inf"), None);
    assert_eq!(
        Compress::from_accept_encoding("gzip;q=2, br;q=0.5"),
        Some(Compress::Br)
    );
}

#[test]
fn from_accept_encoding_ignores_unknown_parameters() {
    assert_eq!(
        Compress::from_accept_encoding("gzip;version=2"),
        Some(Compress::Gzip)
    );
    assert_eq!(
        Compress::from_accept_encoding("br;charset=utf-8;q=0.5, gzip;q=1"),
        Some(Compress::Gzip)
    );
    assert_eq!(
        Compress::from_accept_encoding("  gzip ; q = 0.9  "),
        Some(Compress::Gzip)
    );
}

#[test]
fn compress_full_branch_and_encode_into_coverage() {
    assert_eq!("x-gzip".parse::<Compress>().unwrap(), Compress::Gzip);
    assert_eq!("X-GZIP".parse::<Compress>().unwrap(), Compress::Gzip);
    assert_eq!(
        Compress::from_accept_encoding("a, zz, foobar, unknown, x-gzip;flag;q=0.5"),
        Some(Compress::Gzip)
    );
    assert_eq!(Compress::from_accept_encoding("gzip;q=0."), None);
    assert_eq!(Compress::from_accept_encoding("gzip;q=0.a"), None);
    assert_eq!(
        Compress::from_accept_encoding("gzip;q=0.25"),
        Some(Compress::Gzip)
    );
    assert_eq!(Compress::from_accept_encoding("gzip;q=0.a5"), None);
    assert_eq!(Compress::from_accept_encoding("gzip;q=0.2a"), None);
    assert_eq!(
        Compress::from_accept_encoding("gzip;q=0.255"),
        Some(Compress::Gzip)
    );
    assert_eq!(Compress::from_accept_encoding("gzip;q=0.a55"), None);
    assert_eq!(Compress::from_accept_encoding("gzip;q=0.2a5"), None);
    assert_eq!(Compress::from_accept_encoding("gzip;q=0.25a"), None);
    assert_eq!(
        Compress::from_accept_encoding("gzip;q=1.000"),
        Some(Compress::Gzip)
    );
    assert_eq!(Compress::from_accept_encoding("gzip;q=1.0000"), None);
    let mut mixed_headers: HashMap<String, String, BuildHasherDefault<XxHash3_64>> =
        HashMap::with_hasher(BuildHasherDefault::default());
    mixed_headers.insert("Content-Encoding".to_owned(), "br".to_owned());
    assert_eq!(Compress::from(&mixed_headers), Compress::Br);
    let payload: Vec<u8> = b"hyperlane encode_into test payload ".repeat(1200);
    for variant in [
        Compress::Gzip,
        Compress::Deflate,
        Compress::Br,
        Compress::Unknown,
    ] {
        let mut buf: Vec<u8> = Vec::new();
        assert!(variant.encode_into(&payload, &mut buf));
        let decoded: Cow<'_, [u8]> = variant.decode(&buf, 65_536);
        assert_eq!(*decoded, payload);
    }
    assert!(Compress::Deflate.decode(&[], 1024).is_empty());
    assert!(Compress::Br.decode(&[], 1024).is_empty());
    let truncated_deflate: Vec<u8> = {
        let full: Cow<'_, [u8]> = Compress::Deflate.encode(b"truncated stream test", 1024);
        full[..full.len() - 1].to_vec()
    };
    assert!(
        Compress::Deflate
            .decode(&truncated_deflate, 1024)
            .is_empty()
    );
    let mut incompressible: Vec<u8> = Vec::with_capacity(96_000);
    let mut state: u64 = 0x1234_5678_9abc_def0;
    for _ in 0..96_000 {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1);
        incompressible.push((state >> 32) as u8);
    }
    let br_large: Cow<'_, [u8]> = Compress::Br.encode(&incompressible, 16);
    assert_eq!(*Compress::Br.decode(&br_large, 16), incompressible);
    let def_large: Cow<'_, [u8]> = Compress::Deflate.encode(&incompressible, 16);
    assert_eq!(*Compress::Deflate.decode(&def_large, 16), incompressible);
}

#[test]
fn gzip_header_flags_and_error_branches_are_covered() {
    let payload: &[u8] = b"gzip optional header fields test";
    let raw_deflate: Cow<'_, [u8]> = Compress::Deflate.encode(payload, 1024);
    let mut payload_crc: Crc = Crc::new();
    payload_crc.update(payload);
    let trailer_crc: [u8; 4] = payload_crc.sum().to_le_bytes();
    let trailer_isize: [u8; 4] = (payload.len() as u32).to_le_bytes();
    let mut full_header_gz: Vec<u8> = vec![0x1f, 0x8b, 0x08, 0x1e, 0, 0, 0, 0, 0, 255];
    full_header_gz.extend_from_slice(&3u16.to_le_bytes());
    full_header_gz.extend_from_slice(b"abc");
    full_header_gz.extend_from_slice(b"file.txt\0");
    full_header_gz.extend_from_slice(b"comment\0");
    let mut hcrc: Crc = Crc::new();
    hcrc.update(&full_header_gz);
    full_header_gz.extend_from_slice(&(hcrc.sum() as u16).to_le_bytes());
    full_header_gz.extend_from_slice(&raw_deflate);
    full_header_gz.extend_from_slice(&trailer_crc);
    full_header_gz.extend_from_slice(&trailer_isize);
    assert_eq!(&*Compress::Gzip.decode(&full_header_gz, 1024), payload);
    let mut multi: Vec<u8> = full_header_gz.clone();
    multi.extend_from_slice(&full_header_gz);
    let mut expected_multi: Vec<u8> = payload.to_vec();
    expected_multi.extend_from_slice(payload);
    assert_eq!(*Compress::Gzip.decode(&multi, 1024), expected_multi);
    let mut short_second: Vec<u8> = full_header_gz.clone();
    short_second.extend_from_slice(&[0x1f, 0x8b, 0x08]);
    assert!(Compress::Gzip.decode(&short_second, 1024).is_empty());
    let mut bad_id1: Vec<u8> = full_header_gz.clone();
    bad_id1[0] = 0x00;
    assert!(Compress::Gzip.decode(&bad_id1, 1024).is_empty());
    let mut bad_id2: Vec<u8> = full_header_gz.clone();
    bad_id2[1] = 0x00;
    assert!(Compress::Gzip.decode(&bad_id2, 1024).is_empty());
    let mut bad_method: Vec<u8> = full_header_gz.clone();
    bad_method[2] = 0x09;
    assert!(Compress::Gzip.decode(&bad_method, 1024).is_empty());
    let mut bad_reserved: Vec<u8> = full_header_gz.clone();
    bad_reserved[3] = 0x20;
    assert!(Compress::Gzip.decode(&bad_reserved, 1024).is_empty());
    let mut trunc_fextra_len: Vec<u8> = vec![0x1f, 0x8b, 0x08, 0x04, 0, 0, 0, 0, 0, 255, 0];
    let mut pad_first: Vec<u8> = Compress::Gzip.encode(b"ok", 64).into_owned();
    pad_first.extend_from_slice(&trunc_fextra_len);
    assert!(Compress::Gzip.decode(&pad_first, 1024).is_empty());
    trunc_fextra_len.extend_from_slice(&[0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 0]);
    assert!(Compress::Gzip.decode(&trunc_fextra_len, 1024).is_empty());
    let no_nul_fname: Vec<u8> = vec![
        0x1f, 0x8b, 0x08, 0x08, 0, 0, 0, 0, 0, 255, b'a', b'b', b'c', b'd', b'e', b'f', b'g', b'h',
    ];
    assert!(Compress::Gzip.decode(&no_nul_fname, 1024).is_empty());
    let no_nul_fcomment: Vec<u8> = vec![
        0x1f, 0x8b, 0x08, 0x10, 0, 0, 0, 0, 0, 255, b'a', b'b', b'c', b'd', b'e', b'f', b'g', b'h',
    ];
    assert!(Compress::Gzip.decode(&no_nul_fcomment, 1024).is_empty());
    let mut trunc_fhcrc: Vec<u8> = Compress::Gzip.encode(b"ok", 64).into_owned();
    trunc_fhcrc.extend_from_slice(&[0x1f, 0x8b, 0x08, 0x02, 0, 0, 0, 0, 0, 255, 0x01]);
    assert!(Compress::Gzip.decode(&trunc_fhcrc, 1024).is_empty());
    let mut bad_fhcrc: Vec<u8> = full_header_gz.clone();
    let fhcrc_pos: usize = 10 + 2 + 3 + 9 + 8;
    bad_fhcrc[fhcrc_pos] ^= 0xff;
    assert!(Compress::Gzip.decode(&bad_fhcrc, 1024).is_empty());
    let mut trunc_trailer: Vec<u8> = full_header_gz.clone();
    trunc_trailer.pop();
    assert!(Compress::Gzip.decode(&trunc_trailer, 1024).is_empty());
    let mut bad_crc: Vec<u8> = full_header_gz.clone();
    let len_gz: usize = bad_crc.len();
    bad_crc[len_gz - 8] ^= 0xff;
    assert!(Compress::Gzip.decode(&bad_crc, 1024).is_empty());
    let mut bad_isize: Vec<u8> = full_header_gz.clone();
    bad_isize[len_gz - 1] ^= 0xff;
    assert!(Compress::Gzip.decode(&bad_isize, 1024).is_empty());
    let mut fname_only_gz: Vec<u8> = vec![0x1f, 0x8b, 0x08, 0x08, 0, 0, 0, 0, 0, 255];
    fname_only_gz.extend_from_slice(b"name.txt\0");
    fname_only_gz.extend_from_slice(&raw_deflate);
    fname_only_gz.extend_from_slice(&trailer_crc);
    fname_only_gz.extend_from_slice(&trailer_isize);
    assert_eq!(
        Compress::Gzip.decode(&fname_only_gz, 1024).as_ref(),
        payload
    );
}

#[test]
fn brotli_allocator_all_types_and_pool_bounds() {
    let mut pool: Box<BrotliBufferPool> = Box::default();
    let mut alloc: BrotliPoolPtr = brotli::BrotliPoolPtr {
        pool: RawPtr::from_mut(pool.as_mut()),
    };
    let empty_u8: PooledSlice<u8> = Allocator::<u8>::alloc_cell(&mut alloc, 0);
    assert!(empty_u8.slice().is_empty());
    Allocator::<u8>::free_cell(&mut alloc, empty_u8);
    let exact_a: PooledSlice<u8> = Allocator::<u8>::alloc_cell(&mut alloc, 64);
    Allocator::<u8>::free_cell(&mut alloc, exact_a);
    let exact_b: PooledSlice<u8> = Allocator::<u8>::alloc_cell(&mut alloc, 64);
    Allocator::<u8>::free_cell(&mut alloc, exact_b);
    let oversized: PooledSlice<u8> = Allocator::<u8>::alloc_cell(&mut alloc, 600_000);
    Allocator::<u8>::free_cell(&mut alloc, oversized);
    let mut pool_fill: Vec<PooledSlice<u16>> = Vec::new();
    for _ in 0..20 {
        pool_fill.push(Allocator::<u16>::alloc_cell(&mut alloc, 16));
    }
    for cell in pool_fill {
        Allocator::<u16>::free_cell(&mut alloc, cell);
    }
    let s_i32: PooledSlice<i32> = Allocator::<i32>::alloc_cell(&mut alloc, 8);
    Allocator::<i32>::free_cell(&mut alloc, s_i32);
    let s_u32: PooledSlice<u32> = Allocator::<u32>::alloc_cell(&mut alloc, 8);
    Allocator::<u32>::free_cell(&mut alloc, s_u32);
    let s_u64: PooledSlice<u64> = Allocator::<u64>::alloc_cell(&mut alloc, 8);
    Allocator::<u64>::free_cell(&mut alloc, s_u64);
    let s_cmd: PooledSlice<Command> = Allocator::<Command>::alloc_cell(&mut alloc, 4);
    Allocator::<Command>::free_cell(&mut alloc, s_cmd);
    let s_flt: PooledSlice<floatX> = Allocator::<floatX>::alloc_cell(&mut alloc, 4);
    Allocator::<floatX>::free_cell(&mut alloc, s_flt);
    let s_v8: PooledSlice<v8> = Allocator::<v8>::alloc_cell(&mut alloc, 4);
    Allocator::<v8>::free_cell(&mut alloc, s_v8);
    let s_s16: PooledSlice<s16> = Allocator::<s16>::alloc_cell(&mut alloc, 4);
    Allocator::<s16>::free_cell(&mut alloc, s_s16);
    let s_pdf: PooledSlice<PDF> = Allocator::<PDF>::alloc_cell(&mut alloc, 4);
    Allocator::<PDF>::free_cell(&mut alloc, s_pdf);
    let s_sc: PooledSlice<StaticCommand> = Allocator::<StaticCommand>::alloc_cell(&mut alloc, 4);
    Allocator::<StaticCommand>::free_cell(&mut alloc, s_sc);
    let s_hl: PooledSlice<HistogramLiteral> =
        Allocator::<HistogramLiteral>::alloc_cell(&mut alloc, 2);
    Allocator::<HistogramLiteral>::free_cell(&mut alloc, s_hl);
    let s_hc: PooledSlice<HistogramCommand> =
        Allocator::<HistogramCommand>::alloc_cell(&mut alloc, 2);
    Allocator::<HistogramCommand>::free_cell(&mut alloc, s_hc);
    let s_hd: PooledSlice<HistogramDistance> =
        Allocator::<HistogramDistance>::alloc_cell(&mut alloc, 2);
    Allocator::<HistogramDistance>::free_cell(&mut alloc, s_hd);
    let s_hp: PooledSlice<HistogramPair> = Allocator::<HistogramPair>::alloc_cell(&mut alloc, 2);
    Allocator::<HistogramPair>::free_cell(&mut alloc, s_hp);
    let s_ct: PooledSlice<ContextType> = Allocator::<ContextType>::alloc_cell(&mut alloc, 4);
    Allocator::<ContextType>::free_cell(&mut alloc, s_ct);
    let s_ht: PooledSlice<HuffmanTree> = Allocator::<HuffmanTree>::alloc_cell(&mut alloc, 4);
    Allocator::<HuffmanTree>::free_cell(&mut alloc, s_ht);
    let s_zn: PooledSlice<ZopfliNode> = Allocator::<ZopfliNode>::alloc_cell(&mut alloc, 2);
    Allocator::<ZopfliNode>::free_cell(&mut alloc, s_zn);
    let mut cb_pool: Box<BrotliBufferPool> = Box::default();
    let mut cb_state: BrotliEncoderStateStruct<BrotliPoolPtr> =
        BrotliEncoderStateStruct::new(brotli::BrotliPoolPtr {
            pool: RawPtr::from_mut(cb_pool.as_mut()),
        });
    cb_state.params.log_meta_block = true;
    let mut cb_in_avail: usize = 4;
    let mut cb_in_off: usize = 0;
    let mut cb_out_avail: usize = 64;
    let mut cb_out_off: usize = 0;
    let mut cb_out: [u8; 64] = [0u8; 64];
    let mut cb_total: Option<usize> = Some(0);
    let _: bool = cb_state.compress_stream(
        BrotliEncoderOperation::BROTLI_OPERATION_FINISH,
        &mut cb_in_avail,
        b"abcd",
        &mut cb_in_off,
        &mut cb_out_avail,
        &mut cb_out,
        &mut cb_out_off,
        &mut cb_total,
        &mut brotli::noop_metablock_cb,
    );
    BrotliEncoderDestroyInstance(&mut cb_state);
    let mut hc_list: Vec<Vec<HuffmanCode>> = Vec::new();
    let mut hc_alloc: TypedPoolAlloc<'_, HuffmanCode> =
        brotli::TypedPoolAlloc { list: &mut hc_list };
    let s_hcode: PooledSlice<HuffmanCode> = Allocator::<HuffmanCode>::alloc_cell(&mut hc_alloc, 4);
    Allocator::<HuffmanCode>::free_cell(&mut hc_alloc, s_hcode);
    let mut small_dup: HashMap<String, String, BuildHasherDefault<XxHash3_64>> =
        HashMap::with_hasher(BuildHasherDefault::default());
    small_dup.insert("Content-Encoding".to_owned(), "deflate".to_owned());
    small_dup.insert("CONTENT-ENCODING".to_owned(), "br".to_owned());
    small_dup.insert("x-same-len-16-aa".to_owned(), "gzip".to_owned());
    assert!(matches!(
        Compress::from(&small_dup),
        Compress::Deflate | Compress::Br
    ));
    small_dup.insert("content-encoding".to_owned(), "gzip".to_owned());
    assert_eq!(Compress::from(&small_dup), Compress::Gzip);
    let mut large_hdrs: HashMap<String, String, BuildHasherDefault<XxHash3_64>> =
        HashMap::with_hasher(BuildHasherDefault::default());
    for idx in 0..10usize {
        large_hdrs.insert(format!("x-header-{idx}"), "v".to_owned());
    }
    assert_eq!(Compress::from(&large_hdrs), Compress::Unknown);
    large_hdrs.insert("Content-Encoding".to_owned(), "br".to_owned());
    assert_eq!(Compress::from(&large_hdrs), Compress::Br);
    large_hdrs.insert("content-encoding".to_owned(), "gzip".to_owned());
    assert_eq!(Compress::from(&large_hdrs), Compress::Gzip);
    let one_mib: Vec<u8> = vec![b'z'; 1 << 20];
    let one_mib_br: Cow<'_, [u8]> = Compress::Br.encode(&one_mib, 4096);
    assert_eq!(
        Compress::Br.decode(&one_mib_br, 4096).as_ref(),
        one_mib.as_slice()
    );
}

#[test]
fn large_fused_gzip_and_x_gzip_precedence() {
    assert_eq!(
        Compress::from_accept_encoding("gzip;q=0.9, x-gzip;q=0.2, deflate;q=0.5"),
        Some(Compress::Gzip)
    );
    assert_eq!(
        Compress::from_accept_encoding("x-gzip;q=0.9, gzip;q=0.2, deflate;q=0.5"),
        Some(Compress::Gzip)
    );
    let large_payload: Vec<u8> = b"hyperlane large fused gzip payload ".repeat(9000);
    let large_gz: Cow<'_, [u8]> = Compress::Gzip.encode(&large_payload, 65_536);
    assert_eq!(
        Compress::Gzip
            .decode(&large_gz, large_payload.len())
            .as_ref(),
        large_payload.as_slice()
    );
    for variant in [Compress::Gzip, Compress::Deflate, Compress::Br] {
        let mut out: Vec<u8> = Vec::new();
        assert!(variant.encode_into(&[], &mut out));
        assert!(variant.decode(&out, 64).is_empty());
    }
    let mut prealloc_deflate: Vec<u8> = Vec::with_capacity(2048);
    assert!(Compress::Deflate.encode_into(b"preallocated deflate payload", &mut prealloc_deflate));
    assert_eq!(
        Compress::Deflate.decode(&prealloc_deflate, 64).as_ref(),
        b"preallocated deflate payload"
    );
}

#[test]
fn brotli_pool_reuse_and_multipass_encode() {
    assert_eq!("x-gzip".parse::<Compress>().unwrap(), Compress::Gzip);
    assert_eq!("abcdefg".parse::<Compress>().unwrap(), Compress::Unknown);
    let mut std_pool: Vec<Vec<u8>> = vec![
        Vec::with_capacity(2048),
        Vec::with_capacity(128),
        Vec::with_capacity(160),
    ];
    let std_empty: crate::brotli::PooledSlice<u8> =
        crate::brotli::alloc_from_list(0, &mut std_pool);
    assert!(std_empty.0.is_empty());
    let std_small: crate::brotli::PooledSlice<u8> =
        crate::brotli::alloc_from_list(100, &mut std_pool);
    assert_eq!(std_small.0.len(), 100);
    let mut pool: Vec<Vec<u8>> = vec![Vec::with_capacity(32), Vec::with_capacity(2048)];
    let empty: crate::brotli::PooledSlice<u8> = crate::brotli::alloc_from_list_reuse(0, &mut pool);
    assert!(empty.0.is_empty());
    let first: crate::brotli::PooledSlice<u8> =
        crate::brotli::alloc_from_list_reuse(128, &mut pool);
    assert_eq!(first.0.len(), 128);
    crate::brotli::free_to_list(first, &mut pool);
    let exact: crate::brotli::PooledSlice<u8> =
        crate::brotli::alloc_from_list_reuse(128, &mut pool);
    assert_eq!(exact.0.len(), 128);
    crate::brotli::free_to_list(exact, &mut pool);
    let shrunk: crate::brotli::PooledSlice<u8> =
        crate::brotli::alloc_from_list_reuse(64, &mut pool);
    assert_eq!(shrunk.0.len(), 64);
    crate::brotli::free_to_list(shrunk, &mut pool);
    let grown: crate::brotli::PooledSlice<u8> = crate::brotli::alloc_from_list_reuse(96, &mut pool);
    assert_eq!(grown.0.len(), 96);
    crate::brotli::free_to_list(grown, &mut pool);
    let mut noisy: Vec<u8> = Vec::with_capacity(180_000);
    let mut state: u64 = 0x1234_5678_9abc_def0;
    for _ in 0..180_000usize {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        noisy.push((state >> 56) as u8);
    }
    let encoded: Cow<'_, [u8]> = Compress::Br.encode(&noisy, 4096);
    assert_eq!(
        Compress::Br.decode(&encoded, noisy.len()).as_ref(),
        noisy.as_slice()
    );
}

#[test]
fn accept_encoding_simd_and_unweighted_full_branch_coverage() {
    assert_eq!("bx".parse::<Compress>().unwrap(), Compress::Unknown);
    assert_eq!(
        Compress::from_accept_encoding("bx;q=0.5, br;q=0.8"),
        Some(Compress::Br)
    );
    assert_eq!(
        Compress::from_accept_encoding("zstd;q=0.5, gzip;q=0.8"),
        Some(Compress::Gzip)
    );
    assert_eq!(
        Compress::from_accept_encoding("gzip;x=1;q=0.5"),
        Some(Compress::Gzip)
    );
    assert_eq!(
        Compress::from_accept_encoding("a, bx, zstd, x-gzip, deflate, unknown7"),
        Some(Compress::Gzip)
    );
    assert_eq!(
        Compress::from_accept_encoding("deflate, zstd"),
        Some(Compress::Deflate)
    );
    assert_eq!(
        Compress::from_accept_encoding("x-gzip, zstd"),
        Some(Compress::Gzip)
    );
    assert_eq!(
        Compress::from_accept_encoding("a, bx, xx, zstd, foobar, unknown"),
        None
    );
    assert_eq!(
        Compress::from_accept_encoding("identity, zstd, lz4, snappy, brotli-unknown-encoding-long"),
        None
    );
    assert_eq!(
        Compress::from_accept_encoding(
            "customencodinglong01;q=0.1, customencodinglong02;q=0.2, br;q=0.9"
        ),
        Some(Compress::Br)
    );
    assert_eq!(
        Compress::from_accept_encoding(
            "customencoding01, customencoding02, customencoding03, deflate"
        ),
        Some(Compress::Deflate)
    );
}
