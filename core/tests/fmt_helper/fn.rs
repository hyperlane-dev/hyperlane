use super::*;

pub(crate) fn assert_debug_write_errors<T>(value: &T)
where
    T: fmt::Debug,
{
    let mut saw_err: bool = false;
    for allow in 0..=256 {
        let mut writer: CountdownFmtWriter = CountdownFmtWriter { allow };
        if fmt::write(&mut writer, format_args!("{value:?}")).is_ok() {
            break;
        }
        saw_err = true;
    }
    assert!(saw_err);
}
