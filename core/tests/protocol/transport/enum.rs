use super::*;

#[derive(Debug)]
pub(super) enum ReadStep {
    Data(Vec<u8>),
    Pending,
    Eof,
    Err(ErrorKind),
}

#[derive(Debug)]
pub(super) enum WriteStep {
    Allow(usize),
    Zero,
    Pending,
    Err(ErrorKind),
}
