use super::*;

#[test]
fn point_to_point_key_is_independent_of_identifier_order() {
    let ascending: String = BroadcastType::<String>::get_key(BroadcastType::PointToPoint(
        String::from("alice"),
        String::from("bob"),
    ));
    let descending: String = BroadcastType::<String>::get_key(BroadcastType::PointToPoint(
        String::from("bob"),
        String::from("alice"),
    ));
    assert_eq!(ascending, descending);
    assert_eq!(ascending, String::from("ptp--alice-bob"));
}

#[test]
fn point_to_point_key_repeats_a_self_paired_identifier() {
    let key: String = BroadcastType::<String>::get_key(BroadcastType::PointToPoint(
        String::from("carol"),
        String::from("carol"),
    ));
    assert_eq!(key, String::from("ptp--carol-carol"));
}

#[test]
fn point_to_point_key_orders_numeric_identifiers_by_value() {
    let key: String = BroadcastType::<u8>::get_key(BroadcastType::PointToPoint(10, 2));
    assert_eq!(key, String::from("ptp--2-10"));
    let swapped: String = BroadcastType::<u8>::get_key(BroadcastType::PointToPoint(2, 10));
    assert_eq!(key, swapped);
}

#[test]
fn point_to_point_key_orders_floating_point_identifiers_by_value() {
    let key: String = BroadcastType::<f64>::get_key(BroadcastType::PointToPoint(1.5, 0.5));
    assert_eq!(key, String::from("ptp--0.5-1.5"));
    let swapped: String = BroadcastType::<f64>::get_key(BroadcastType::PointToPoint(0.5, 1.5));
    assert_eq!(key, swapped);
}

#[test]
fn point_to_group_key_is_the_group_name_behind_the_point_to_group_prefix() {
    let key: String =
        BroadcastType::<String>::get_key(BroadcastType::PointToGroup(String::from("room-7")));
    assert_eq!(key, String::from("ptg--room-7"));
}

#[test]
fn unknown_broadcast_type_key_is_the_empty_string() {
    let key: String = BroadcastType::<String>::get_key(BroadcastType::Unknown);
    assert_eq!(key, String::new());
    assert!(key.is_empty());
}

#[test]
fn get_key_renders_scalar_payloads_through_their_display_form() {
    let character: String = BroadcastType::<char>::get_key(BroadcastType::PointToGroup('x'));
    assert_eq!(character, String::from("ptg--x"));
    let boolean: String = BroadcastType::<bool>::get_key(BroadcastType::PointToPoint(true, false));
    assert_eq!(boolean, String::from("ptp--false-true"));
    let slice: String = BroadcastType::<&str>::get_key(BroadcastType::PointToGroup("room"));
    assert_eq!(slice, String::from("ptg--room"));
    let signed: String = BroadcastType::<i64>::get_key(BroadcastType::PointToPoint(-3, 4));
    assert_eq!(signed, String::from("ptp---3-4"));
    let unsigned: String = BroadcastType::<u128>::get_key(BroadcastType::PointToGroup(
        340282366920938463463374607431768211455,
    ));
    assert_eq!(
        unsigned,
        String::from("ptg--340282366920938463463374607431768211455")
    );
}

#[test]
fn get_key_renders_network_payloads_through_their_display_form() {
    let v4: String =
        BroadcastType::<Ipv4Addr>::get_key(BroadcastType::PointToGroup(Ipv4Addr::new(10, 0, 0, 1)));
    assert_eq!(v4, String::from("ptg--10.0.0.1"));
    let v6: String =
        BroadcastType::<Ipv6Addr>::get_key(BroadcastType::PointToGroup(Ipv6Addr::LOCALHOST));
    assert_eq!(v6, String::from("ptg--::1"));
    let ip: String = BroadcastType::<IpAddr>::get_key(BroadcastType::PointToGroup(IpAddr::V4(
        Ipv4Addr::new(127, 0, 0, 1),
    )));
    assert_eq!(ip, String::from("ptg--127.0.0.1"));
    let socket: String = BroadcastType::<SocketAddr>::get_key(BroadcastType::PointToGroup(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 8080),
    ));
    assert_eq!(socket, String::from("ptg--127.0.0.1:8080"));
}

#[test]
fn get_key_renders_non_zero_payloads_through_their_display_form() {
    let nine: NonZeroU8 = NonZeroU8::new(9).unwrap_or(NonZeroU8::MIN);
    let unsigned: String = BroadcastType::<NonZeroU8>::get_key(BroadcastType::PointToGroup(nine));
    assert_eq!(unsigned, String::from("ptg--9"));
    let minus_two: NonZeroI32 = NonZeroI32::new(-2).unwrap_or(NonZeroI32::MIN);
    let signed: String =
        BroadcastType::<NonZeroI32>::get_key(BroadcastType::PointToGroup(minus_two));
    assert_eq!(signed, String::from("ptg---2"));
    let size: NonZeroUsize = NonZeroUsize::new(1024).unwrap_or(NonZeroUsize::MIN);
    let on_host: String = BroadcastType::<NonZeroUsize>::get_key(BroadcastType::PointToGroup(size));
    assert_eq!(on_host, String::from("ptg--1024"));
}

#[test]
fn get_key_never_merges_a_point_to_point_key_with_a_point_to_group_key() {
    let group: String =
        BroadcastType::<String>::get_key(BroadcastType::PointToGroup(String::from("a-b")));
    let pair: String = BroadcastType::<String>::get_key(BroadcastType::PointToPoint(
        String::from("a"),
        String::from("b"),
    ));
    assert_ne!(group, pair);
    let unknown: String = BroadcastType::<String>::get_key(BroadcastType::Unknown);
    assert_ne!(group, unknown);
    assert_ne!(pair, unknown);
}

#[test]
fn default_broadcast_type_is_unknown() {
    let owned: BroadcastType<String> = BroadcastType::default();
    assert_eq!(owned, BroadcastType::Unknown);
    let borrowed: BroadcastType<&str> = BroadcastType::default();
    assert_eq!(borrowed, BroadcastType::Unknown);
    let numeric: BroadcastType<u8> = BroadcastType::default();
    assert!(matches!(numeric, BroadcastType::Unknown));
}

#[test]
fn broadcast_type_is_copy_when_its_payload_is_copy() {
    let original: BroadcastType<u8> = BroadcastType::PointToPoint(3, 4);
    let moved: BroadcastType<u8> = original;
    let reused: BroadcastType<u8> = original;
    assert_eq!(moved, reused);
    assert_eq!(original, BroadcastType::PointToPoint(3, 4));
}

#[test]
fn broadcast_type_with_an_owned_payload_survives_being_cloned() {
    let original: BroadcastType<String> = BroadcastType::PointToGroup(String::from("room"));
    let clone: BroadcastType<String> = original.clone();
    assert_eq!(original, clone);
    assert!(matches!(original, BroadcastType::PointToGroup(_)));
}

#[test]
fn distinct_broadcast_types_collapse_in_a_hash_set_by_value() {
    let mut set: HashSet<BroadcastType<String>> = HashSet::new();
    set.insert(BroadcastType::PointToGroup(String::from("room")));
    set.insert(BroadcastType::PointToGroup(String::from("room")));
    set.insert(BroadcastType::PointToPoint(
        String::from("a"),
        String::from("b"),
    ));
    set.insert(BroadcastType::PointToPoint(
        String::from("b"),
        String::from("a"),
    ));
    set.insert(BroadcastType::Unknown);
    set.insert(BroadcastType::Unknown);
    assert_eq!(set.len(), 4);
    assert!(set.contains(&BroadcastType::PointToPoint(
        String::from("a"),
        String::from("b")
    )));
    assert!(set.contains(&BroadcastType::PointToPoint(
        String::from("b"),
        String::from("a")
    )));
}

#[test]
fn point_to_point_equality_ignores_the_sorted_key_but_not_the_tuple_order() {
    let forward: BroadcastType<String> =
        BroadcastType::PointToPoint(String::from("a"), String::from("b"));
    let reverse: BroadcastType<String> =
        BroadcastType::PointToPoint(String::from("b"), String::from("a"));
    assert_ne!(forward, reverse);
    assert_eq!(
        BroadcastType::get_key(forward.clone()),
        BroadcastType::get_key(reverse)
    );
    assert_eq!(forward, forward.clone());
    assert_ne!(forward, BroadcastType::Unknown);
}

#[test]
fn debug_names_the_variant_and_renders_its_payload() {
    let group: String = format!(
        "{:?}",
        BroadcastType::<String>::PointToGroup(String::from("room"))
    );
    assert_eq!(group, String::from("PointToGroup(\"room\")"));
    let pair: String = format!("{:?}", BroadcastType::<&str>::PointToPoint("a", "b"));
    assert_eq!(pair, String::from("PointToPoint(\"a\", \"b\")"));
    let unknown: String = format!("{:?}", BroadcastType::<u8>::Unknown);
    assert_eq!(unknown, String::from("Unknown"));
}

#[test]
fn broadcast_type_trait_covers_owned_scalar_identifiers() {
    let _: BroadcastType<String> = BroadcastType::Unknown;
    let _: BroadcastType<&str> = BroadcastType::Unknown;
    let _: BroadcastType<char> = BroadcastType::Unknown;
    let _: BroadcastType<bool> = BroadcastType::Unknown;
    let _: BroadcastType<i8> = BroadcastType::Unknown;
    let _: BroadcastType<i16> = BroadcastType::Unknown;
    let _: BroadcastType<i32> = BroadcastType::Unknown;
    let _: BroadcastType<i64> = BroadcastType::Unknown;
    let _: BroadcastType<i128> = BroadcastType::Unknown;
    let _: BroadcastType<isize> = BroadcastType::Unknown;
    let _: BroadcastType<u8> = BroadcastType::Unknown;
    let _: BroadcastType<u16> = BroadcastType::Unknown;
    let _: BroadcastType<u32> = BroadcastType::Unknown;
    let _: BroadcastType<u64> = BroadcastType::Unknown;
    let _: BroadcastType<u128> = BroadcastType::Unknown;
    let _: BroadcastType<usize> = BroadcastType::Unknown;
    let _: BroadcastType<f32> = BroadcastType::Unknown;
    let _: BroadcastType<f64> = BroadcastType::Unknown;
}

#[test]
fn broadcast_type_trait_covers_network_non_zero_and_infallible_identifiers() {
    let _: BroadcastType<IpAddr> = BroadcastType::Unknown;
    let _: BroadcastType<Ipv4Addr> = BroadcastType::Unknown;
    let _: BroadcastType<Ipv6Addr> = BroadcastType::Unknown;
    let _: BroadcastType<SocketAddr> = BroadcastType::Unknown;
    let _: BroadcastType<NonZeroU8> = BroadcastType::Unknown;
    let _: BroadcastType<NonZeroU16> = BroadcastType::Unknown;
    let _: BroadcastType<NonZeroU32> = BroadcastType::Unknown;
    let _: BroadcastType<NonZeroU64> = BroadcastType::Unknown;
    let _: BroadcastType<NonZeroU128> = BroadcastType::Unknown;
    let _: BroadcastType<NonZeroUsize> = BroadcastType::Unknown;
    let _: BroadcastType<NonZeroI8> = BroadcastType::Unknown;
    let _: BroadcastType<NonZeroI16> = BroadcastType::Unknown;
    let _: BroadcastType<NonZeroI32> = BroadcastType::Unknown;
    let _: BroadcastType<NonZeroI64> = BroadcastType::Unknown;
    let _: BroadcastType<NonZeroI128> = BroadcastType::Unknown;
    let _: BroadcastType<NonZeroIsize> = BroadcastType::Unknown;
    let _: BroadcastType<Infallible> = BroadcastType::Unknown;
}

#[test]
fn broadcast_type_trait_covers_reference_identifiers() {
    let _: BroadcastType<&String> = BroadcastType::Unknown;
    let _: BroadcastType<&&str> = BroadcastType::Unknown;
    let _: BroadcastType<&char> = BroadcastType::Unknown;
    let _: BroadcastType<&bool> = BroadcastType::Unknown;
    let _: BroadcastType<&i8> = BroadcastType::Unknown;
    let _: BroadcastType<&i16> = BroadcastType::Unknown;
    let _: BroadcastType<&i32> = BroadcastType::Unknown;
    let _: BroadcastType<&i64> = BroadcastType::Unknown;
    let _: BroadcastType<&i128> = BroadcastType::Unknown;
    let _: BroadcastType<&isize> = BroadcastType::Unknown;
    let _: BroadcastType<&u8> = BroadcastType::Unknown;
    let _: BroadcastType<&u16> = BroadcastType::Unknown;
    let _: BroadcastType<&u32> = BroadcastType::Unknown;
    let _: BroadcastType<&u128> = BroadcastType::Unknown;
    let _: BroadcastType<&usize> = BroadcastType::Unknown;
    let _: BroadcastType<&f32> = BroadcastType::Unknown;
    let _: BroadcastType<&f64> = BroadcastType::Unknown;
    let _: BroadcastType<&IpAddr> = BroadcastType::Unknown;
    let _: BroadcastType<&Ipv4Addr> = BroadcastType::Unknown;
    let _: BroadcastType<&Ipv6Addr> = BroadcastType::Unknown;
    let _: BroadcastType<&SocketAddr> = BroadcastType::Unknown;
    let _: BroadcastType<&NonZeroU8> = BroadcastType::Unknown;
    let _: BroadcastType<&NonZeroU16> = BroadcastType::Unknown;
    let _: BroadcastType<&NonZeroU32> = BroadcastType::Unknown;
    let _: BroadcastType<&NonZeroU64> = BroadcastType::Unknown;
    let _: BroadcastType<&NonZeroU128> = BroadcastType::Unknown;
    let _: BroadcastType<&NonZeroUsize> = BroadcastType::Unknown;
    let _: BroadcastType<&NonZeroI8> = BroadcastType::Unknown;
    let _: BroadcastType<&NonZeroI16> = BroadcastType::Unknown;
    let _: BroadcastType<&NonZeroI32> = BroadcastType::Unknown;
    let _: BroadcastType<&NonZeroI64> = BroadcastType::Unknown;
    let _: BroadcastType<&NonZeroI128> = BroadcastType::Unknown;
    let _: BroadcastType<&NonZeroIsize> = BroadcastType::Unknown;
    let _: BroadcastType<&Infallible> = BroadcastType::Unknown;
}

fn exercise_broadcast_trait_value<T>(val: T)
where
    T: BroadcastTypeTrait,
{
    let _: Option<&str> = val.as_broadcast_str();
    let mut stack: [u8; 64] = [0u8; 64];
    let _: Option<usize> = val.write_broadcast_bytes(&mut stack);
    let mut out: String = String::new();
    assert!(val.write_broadcast_key(&mut out).is_ok());
    assert_eq!(out, val.to_string());
}

fn exercise_broadcast_trait_ref<'a, T>(val: &'a T)
where
    &'a T: BroadcastTypeTrait,
{
    exercise_broadcast_trait_value::<&'a T>(val);
}

#[test]
fn exercise_all_broadcast_type_trait_impls_owned_and_ref() {
    let s: String = String::from("abc");
    let str_slice: &str = "def";
    let ch: char = 'z';
    let b: bool = true;
    let vi8: i8 = -8;
    let vi16: i16 = -16;
    let vi32: i32 = -32;
    let vi64: i64 = -64;
    let vi128: i128 = -128;
    let visize: isize = -1;
    let vu8: u8 = 8;
    let vu16: u16 = 16;
    let vu32: u32 = 32;
    let vu64: u64 = 64;
    let vu128: u128 = 128;
    let vusize: usize = 1;
    let vf32: f32 = 1.5;
    let vf64: f64 = 2.5;
    let v4: Ipv4Addr = Ipv4Addr::LOCALHOST;
    let v6: Ipv6Addr = Ipv6Addr::LOCALHOST;
    let ip: IpAddr = IpAddr::V4(v4);
    let sa: SocketAddr = SocketAddr::new(ip, 80);
    let nzu8: NonZeroU8 = NonZeroU8::new(1).unwrap();
    let nzu16: NonZeroU16 = NonZeroU16::new(2).unwrap();
    let nzu32: NonZeroU32 = NonZeroU32::new(3).unwrap();
    let nzu64: NonZeroU64 = NonZeroU64::new(4).unwrap();
    let nzu128: NonZeroU128 = NonZeroU128::new(5).unwrap();
    let nzusize: NonZeroUsize = NonZeroUsize::new(6).unwrap();
    let nzi8: NonZeroI8 = NonZeroI8::new(-1).unwrap();
    let nzi16: NonZeroI16 = NonZeroI16::new(-2).unwrap();
    let nzi32: NonZeroI32 = NonZeroI32::new(-3).unwrap();
    let nzi64: NonZeroI64 = NonZeroI64::new(-4).unwrap();
    let nzi128: NonZeroI128 = NonZeroI128::new(-5).unwrap();
    let nzisize: NonZeroIsize = NonZeroIsize::new(-6).unwrap();
    exercise_broadcast_trait_value(s.clone());
    exercise_broadcast_trait_value(str_slice);
    exercise_broadcast_trait_value(ch);
    exercise_broadcast_trait_value(b);
    exercise_broadcast_trait_value(vi8);
    exercise_broadcast_trait_value(vi16);
    exercise_broadcast_trait_value(vi32);
    exercise_broadcast_trait_value(vi64);
    exercise_broadcast_trait_value(vi128);
    exercise_broadcast_trait_value(visize);
    exercise_broadcast_trait_value(vu8);
    exercise_broadcast_trait_value(vu16);
    exercise_broadcast_trait_value(vu32);
    exercise_broadcast_trait_value(vu64);
    exercise_broadcast_trait_value(vu128);
    exercise_broadcast_trait_value(vusize);
    exercise_broadcast_trait_value(vf32);
    exercise_broadcast_trait_value(vf64);
    exercise_broadcast_trait_value(v4);
    exercise_broadcast_trait_value(v6);
    exercise_broadcast_trait_value(ip);
    exercise_broadcast_trait_value(sa);
    exercise_broadcast_trait_value(nzu8);
    exercise_broadcast_trait_value(nzu16);
    exercise_broadcast_trait_value(nzu32);
    exercise_broadcast_trait_value(nzu64);
    exercise_broadcast_trait_value(nzu128);
    exercise_broadcast_trait_value(nzusize);
    exercise_broadcast_trait_value(nzi8);
    exercise_broadcast_trait_value(nzi16);
    exercise_broadcast_trait_value(nzi32);
    exercise_broadcast_trait_value(nzi64);
    exercise_broadcast_trait_value(nzi128);
    exercise_broadcast_trait_value(nzisize);
    exercise_broadcast_trait_ref(&s);
    exercise_broadcast_trait_ref(&str_slice);
    exercise_broadcast_trait_ref(&ch);
    exercise_broadcast_trait_ref(&b);
    exercise_broadcast_trait_ref(&vi8);
    exercise_broadcast_trait_ref(&vi16);
    exercise_broadcast_trait_ref(&vi32);
    exercise_broadcast_trait_ref(&vi64);
    exercise_broadcast_trait_ref(&vi128);
    exercise_broadcast_trait_ref(&visize);
    exercise_broadcast_trait_ref(&vu8);
    exercise_broadcast_trait_ref(&vu16);
    exercise_broadcast_trait_ref(&vu32);
    exercise_broadcast_trait_ref(&vu64);
    exercise_broadcast_trait_ref(&vu128);
    exercise_broadcast_trait_ref(&vusize);
    exercise_broadcast_trait_ref(&vf32);
    exercise_broadcast_trait_ref(&vf64);
    exercise_broadcast_trait_ref(&v4);
    exercise_broadcast_trait_ref(&v6);
    exercise_broadcast_trait_ref(&ip);
    exercise_broadcast_trait_ref(&sa);
    exercise_broadcast_trait_ref(&nzu8);
    exercise_broadcast_trait_ref(&nzu16);
    exercise_broadcast_trait_ref(&nzu32);
    exercise_broadcast_trait_ref(&nzu64);
    exercise_broadcast_trait_ref(&nzu128);
    exercise_broadcast_trait_ref(&nzusize);
    exercise_broadcast_trait_ref(&nzi8);
    exercise_broadcast_trait_ref(&nzi16);
    exercise_broadcast_trait_ref(&nzi32);
    exercise_broadcast_trait_ref(&nzi64);
    exercise_broadcast_trait_ref(&nzi128);
    exercise_broadcast_trait_ref(&nzisize);
}

#[test]
fn test_with_key_slow_custom_keys_and_fixed_bytes_overflows() {
    let custom_short: CustomBroadcastKey = CustomBroadcastKey("short".to_owned());
    assert_eq!(
        BroadcastType::get_key(BroadcastType::PointToGroup(custom_short.clone())),
        "ptg--short"
    );
    assert_eq!(
        BroadcastType::get_key(BroadcastType::PointToPoint(
            CustomBroadcastKey("b".to_owned()),
            CustomBroadcastKey("a".to_owned()),
        )),
        "ptp--a-b"
    );
    let custom_long: CustomBroadcastKey = CustomBroadcastKey("x".repeat(70));
    assert_eq!(
        BroadcastType::get_key(BroadcastType::PointToGroup(custom_long.clone())),
        format!("ptg--{}", "x".repeat(70))
    );
    assert_eq!(
        BroadcastType::get_key(BroadcastType::PointToPoint(
            CustomBroadcastKey("a".repeat(60)),
            CustomBroadcastKey("b".to_owned()),
        )),
        format!("ptp--{}-b", "a".repeat(60))
    );
    assert_eq!(
        BroadcastType::get_key(BroadcastType::PointToPoint(
            CustomBroadcastKey("a".repeat(59)),
            CustomBroadcastKey("b".to_owned()),
        )),
        format!("ptp--{}-b", "a".repeat(59))
    );
    assert_eq!(
        BroadcastType::get_key(BroadcastType::PointToPoint(
            CustomBroadcastKey("a".repeat(50)),
            CustomBroadcastKey("b".repeat(15)),
        )),
        format!("ptp--{}-{}", "a".repeat(50), "b".repeat(15))
    );
    assert_eq!(
        BroadcastType::get_key(BroadcastType::PointToGroup("s".repeat(70))),
        format!("ptg--{}", "s".repeat(70))
    );
    assert_eq!(
        BroadcastType::PointToGroup("s".repeat(70)).with_key(|k: &str| k.to_owned()),
        format!("ptg--{}", "s".repeat(70))
    );
    assert_eq!(
        BroadcastType::get_key(BroadcastType::PointToPoint("a".repeat(40), "b".repeat(40))),
        format!("ptp--{}-{}", "a".repeat(40), "b".repeat(40))
    );
    assert_eq!(
        BroadcastType::PointToPoint("a".repeat(40), "b".repeat(40))
            .with_key(|k: &str| k.to_owned()),
        format!("ptp--{}-{}", "a".repeat(40), "b".repeat(40))
    );
    let bad_utf8: FixedBytesBroadcastKey = FixedBytesBroadcastKey {
        bytes: vec![0xFF, 0xFE],
        text: "bad".to_owned(),
    };
    assert_eq!(
        BroadcastType::get_key(BroadcastType::PointToGroup(bad_utf8.clone())),
        "ptg--bad"
    );
    assert_eq!(
        BroadcastType::get_key(BroadcastType::PointToPoint(bad_utf8.clone(), bad_utf8)),
        "ptp--bad-bad"
    );
    let exact_59: FixedBytesBroadcastKey = FixedBytesBroadcastKey {
        bytes: vec![b'k'; 59],
        text: "k".repeat(59),
    };
    assert_eq!(
        BroadcastType::get_key(BroadcastType::PointToPoint(exact_59.clone(), exact_59)),
        format!("ptp--{}-{}", "k".repeat(59), "k".repeat(59))
    );
    let forty: FixedBytesBroadcastKey = FixedBytesBroadcastKey {
        bytes: vec![b'm'; 40],
        text: "m".repeat(40),
    };
    assert_eq!(
        BroadcastType::get_key(BroadcastType::PointToPoint(forty.clone(), forty)),
        format!("ptp--{}-{}", "m".repeat(40), "m".repeat(40))
    );
}

#[test]
fn test_decimal_char_bool_frame_and_pool_helpers() {
    let mut empty: [u8; 0] = [];
    let mut one: [u8; 1] = [0u8; 1];
    let mut two: [u8; 2] = [0u8; 2];
    let mut big: [u8; 64] = [0u8; 64];
    assert_eq!(write_u64_decimal_bytes(5, &mut empty), None);
    assert_eq!(write_u64_decimal_bytes(5, &mut one), Some(1));
    assert_eq!(&one, b"5");
    assert_eq!(write_u64_decimal_bytes(123, &mut two), None);
    let n123: usize = write_u64_decimal_bytes(123, &mut big).unwrap();
    assert_eq!(&big[..n123], b"123");
    let n1234: usize = write_u64_decimal_bytes(1234, &mut big).unwrap();
    assert_eq!(&big[..n1234], b"1234");
    let n_large: usize = write_u64_decimal_bytes(5_000_000_000, &mut big).unwrap();
    assert_eq!(&big[..n_large], b"5000000000");
    assert_eq!(write_i64_decimal_bytes(-1, &mut empty), None);
    assert_eq!(write_i64_decimal_bytes(-1, &mut one), None);
    let ni64: usize = write_i64_decimal_bytes(-42, &mut big).unwrap();
    assert_eq!(&big[..ni64], b"-42");
    let pi64: usize = write_i64_decimal_bytes(42, &mut big).unwrap();
    assert_eq!(&big[..pi64], b"42");
    let nu128_small: usize = write_u128_decimal_bytes(42u128, &mut big).unwrap();
    assert_eq!(&big[..nu128_small], b"42");
    assert_eq!(
        write_u128_decimal_bytes(10_000_000_000_000_000_000_000u128, &mut two),
        None
    );
    let nu128_odd: usize =
        write_u128_decimal_bytes(10_000_000_000_000_000_000_000u128, &mut big).unwrap();
    assert_eq!(&big[..nu128_odd], b"10000000000000000000000");
    let nu128_even: usize =
        write_u128_decimal_bytes(100_000_000_000_000_000_000_000u128, &mut big).unwrap();
    assert_eq!(&big[..nu128_even], b"100000000000000000000000");
    assert_eq!(write_i128_decimal_bytes(-1, &mut empty), None);
    assert_eq!(write_i128_decimal_bytes(-1, &mut one), None);
    let ni128: usize = write_i128_decimal_bytes(i128::MIN, &mut big).unwrap();
    assert_eq!(&big[..ni128], i128::MIN.to_string().as_bytes());
    let pi128: usize =
        write_i128_decimal_bytes(10_000_000_000_000_000_000_000i128, &mut big).unwrap();
    assert_eq!(&big[..pi128], b"10000000000000000000000");
    assert_eq!(write_char_utf8_bytes('€', &mut two), None);
    let nch: usize = write_char_utf8_bytes('€', &mut big).unwrap();
    assert_eq!(&big[..nch], "€".as_bytes());
    assert_eq!(write_bool_bytes(true, &mut two), None);
    assert_eq!(write_bool_bytes(false, &mut two), None);
    let nbt: usize = write_bool_bytes(true, &mut big).unwrap();
    assert_eq!(&big[..nbt], b"true");
    let nbf: usize = write_bool_bytes(false, &mut big).unwrap();
    assert_eq!(&big[..nbf], b"false");
    let mut wire: Vec<u8> = Vec::new();
    append_ws_server_frames(b"", &mut wire);
    assert_eq!(wire, WS_EMPTY_TEXT_FRAME);
    wire.clear();
    append_ws_server_frames(&[0xFF, 0xFE], &mut wire);
    assert_eq!(wire[0], WS_FIN_BIT | WS_OPCODE_BINARY);
    wire.clear();
    let med: Vec<u8> = vec![b'a'; 200];
    append_ws_server_frames(&med, &mut wire);
    assert_eq!(wire, WebSocketFrame::create_frame_list(&med).concat());
    wire.clear();
    let mut split_utf8: String = "a".repeat(MAX_FRAME_SIZE - 1);
    split_utf8.push('€');
    split_utf8.push_str(&"b".repeat(50));
    append_ws_server_frames(split_utf8.as_bytes(), &mut wire);
    assert_eq!(
        wire,
        WebSocketFrame::create_frame_list(split_utf8.as_bytes()).concat()
    );
    wire.clear();
    let large_bin: Vec<u8> = vec![0xFFu8; MAX_FRAME_SIZE + 200];
    append_ws_server_frames(&large_bin, &mut wire);
    assert_eq!(wire, WebSocketFrame::create_frame_list(&large_bin).concat());
    assert_eq!(build_ws_server_frames(b"").as_ref(), &WS_EMPTY_TEXT_FRAME);
    assert_eq!(
        build_ws_server_frames("€".as_bytes()).as_ref(),
        WebSocketFrame::create_frame_list("€").concat().as_slice()
    );
    assert_eq!(
        build_ws_server_frames(&[0xFF]).as_ref(),
        WebSocketFrame::create_frame_list([0xFFu8])
            .concat()
            .as_slice()
    );
    assert_eq!(
        build_ws_server_frames(&med).as_ref(),
        WebSocketFrame::create_frame_list(&med).concat().as_slice()
    );
    let heap_payload: Vec<u8> = vec![b'z'; 600];
    assert_eq!(
        build_ws_server_frames(&heap_payload).as_ref(),
        WebSocketFrame::create_frame_list(&heap_payload)
            .concat()
            .as_slice()
    );
    return_ws_coalesce_buf(Vec::new());
    return_ws_coalesce_buf(Vec::with_capacity(WS_FRAME_BUF_MAX_RETAIN + 1));
    for _ in 0..(WS_MAX_POOLED_COALESCE_BUFS + 2) {
        return_ws_coalesce_buf(Vec::with_capacity(64));
    }
    let mut drained: Vec<WsScratchBuf> = Vec::new();
    for _ in 0..WS_MAX_POOLED_COALESCE_BUFS {
        drained.push(take_ws_coalesce_buf());
    }
    drop(drained);
}
