use super::*;

#[tokio::test]
async fn get_panic_from_join_error() {
    let message: &'static str = "Test panic message";
    let join_handle: JoinHandle<()> = spawn(async {
        panic!("{}", message.to_string());
    });
    let join_error: JoinError = join_handle.await.unwrap_err();
    let panic_struct: PanicData = PanicData::from_join_error(join_error);
    assert!(!panic_struct.try_get_message().is_none());
    assert!(
        panic_struct
            .try_get_message()
            .clone()
            .unwrap_or_default()
            .contains(message)
    );
}

#[test]
fn test_attribute_from_conversions_and_derives() {
    let from_str_attr: Attribute = Attribute::from("user_id");
    let from_string_attr: Attribute = Attribute::from(String::from("user_id"));
    let from_internal_attr: Attribute = Attribute::from(InternalAttribute::TaskPanicData);
    assert_eq!(from_str_attr, from_string_attr);
    assert_ne!(from_str_attr, from_internal_attr);
    assert_eq!(from_str_attr.clone(), from_str_attr);
    let mut hasher_a: DefaultHasher = DefaultHasher::new();
    from_str_attr.hash(&mut hasher_a);
    let mut hasher_b: DefaultHasher = DefaultHasher::new();
    from_string_attr.hash(&mut hasher_b);
    assert_eq!(hasher_a.finish(), hasher_b.finish());
    let display_ext: String = format!("{from_str_attr}");
    let debug_ext: String = format!("{from_str_attr:?}");
    let pretty_ext: String = format!("{from_str_attr:#?}");
    assert!(!display_ext.is_empty());
    assert!(!debug_ext.is_empty());
    assert!(!pretty_ext.is_empty());
    let display_int: String = format!("{from_internal_attr}");
    let debug_int: String = format!("{from_internal_attr:?}");
    let pretty_int: String = format!("{from_internal_attr:#?}");
    assert!(!display_int.is_empty());
    assert!(!debug_int.is_empty());
    assert!(!pretty_int.is_empty());
    let json_ext: String = to_string(&from_str_attr).unwrap();
    let roundtrip_ext: Attribute = from_str(&json_ext).unwrap();
    assert_eq!(roundtrip_ext, from_str_attr);
    let json_int: String = to_string(&from_internal_attr).unwrap();
    let roundtrip_int: Attribute = from_str(&json_int).unwrap();
    assert_eq!(roundtrip_int, from_internal_attr);
    struct FailWriter(usize);
    impl fmt::Write for FailWriter {
        fn write_str(&mut self, _s: &str) -> fmt::Result {
            if self.0 == 0 {
                return Err(fmt::Error);
            }
            self.0 -= 1;
            Ok(())
        }
    }
    for limit in 0..8_usize {
        let mut writer: FailWriter = FailWriter(limit);
        let _: fmt::Result = fmt::write(&mut writer, format_args!("{from_str_attr:?}"));
        let mut writer_int: FailWriter = FailWriter(limit);
        let _: fmt::Result = fmt::write(&mut writer_int, format_args!("{from_internal_attr:?}"));
    }
}
