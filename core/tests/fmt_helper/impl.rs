use super::*;

impl fmt::Write for CountdownFmtWriter {
    fn write_str(&mut self, _s: &str) -> fmt::Result {
        if self.allow == 0 {
            return Err(fmt::Error);
        }
        self.allow -= 1;
        Ok(())
    }
}
