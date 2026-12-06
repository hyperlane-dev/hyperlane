use super::*;

#[test]
fn panic_new() {
    let panic: PanicData = PanicData::new(
        Some("message".to_string()),
        Some("location".to_string()),
        Some("payload".to_string()),
    );
    assert_eq!(panic.try_get_message(), &Some("message".to_string()));
    assert_eq!(panic.try_get_location(), &Some("location".to_string()));
    assert_eq!(panic.try_get_payload(), &Some("payload".to_string()));
}

#[tokio::test]
async fn from_join_error() {
    let handle: JoinHandle<()> = spawn(async {
        panic!("test panic");
    });
    let result: Result<(), JoinError> = handle.await;
    assert!(result.is_err());
    if let Err(join_error) = result {
        let is_panic: bool = PanicData::from_join_error(join_error)
            .try_get_message()
            .clone()
            .unwrap_or_default()
            .contains("test panic");
        assert!(is_panic);
    }
}

#[tokio::test]
async fn panic_data_from_join_error_covers_abort_empty_and_non_string() {
    let aborted_handle: JoinHandle<()> = spawn(async {
        sleep(Duration::from_secs(10)).await;
    });
    aborted_handle.abort();
    let abort_err: JoinError = aborted_handle.await.unwrap_err();
    let abort_data: PanicData = PanicData::from_join_error(abort_err);
    assert!(abort_data.try_get_message().is_some());
    let empty_handle: JoinHandle<()> = spawn(async {
        panic!("");
    });
    let empty_err: JoinError = empty_handle.await.unwrap_err();
    let empty_data: PanicData = PanicData::from_join_error(empty_err);
    assert!(
        empty_data
            .try_get_message()
            .as_deref()
            .is_some_and(|msg: &str| !msg.is_empty())
    );
    let non_str_handle: JoinHandle<()> = spawn(async {
        panic_any(42_i32);
    });
    let non_str_err: JoinError = non_str_handle.await.unwrap_err();
    let non_str_data: PanicData = PanicData::from_join_error(non_str_err);
    assert!(non_str_data.try_get_message().is_some());
    let default_data: PanicData = PanicData::default();
    let display_text: String = format!("{default_data}");
    let debug_text: String = format!("{default_data:?}");
    let pretty_text: String = format!("{default_data:#?}");
    assert!(!display_text.is_empty());
    assert!(!debug_text.is_empty());
    assert!(!pretty_text.is_empty());
    let json_text: String = to_string(&non_str_data).unwrap();
    let decoded: PanicData = from_str(&json_text).unwrap();
    assert_eq!(decoded, non_str_data);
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
    for limit in 0..16_usize {
        let mut writer: FailWriter = FailWriter(limit);
        let _: fmt::Result = fmt::write(&mut writer, format_args!("{default_data:?}"));
    }
}
