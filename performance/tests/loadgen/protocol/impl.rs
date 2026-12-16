use super::*;

impl MockTransport {
    pub(crate) fn new(reads: Vec<io::Result<Vec<u8>>>) -> Self {
        Self {
            reads: VecDeque::from(reads),
        }
    }
}

impl AsyncRead for MockTransport {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.reads.pop_front() {
            Some(Ok(chunk)) => {
                buf.put_slice(&chunk);
                Poll::Ready(Ok(()))
            }
            Some(Err(error)) => Poll::Ready(Err(error)),
            None => Poll::Ready(Ok(())),
        }
    }
}

impl AsyncWrite for MockTransport {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl TempCertDir {
    pub(crate) fn new(label: &str) -> Self {
        let nonce: u128 = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let path: PathBuf = temp_dir().join(format!("hyperlane-lg-{label}-{}-{nonce}", id()));
        CertificateGenerator::generate_certificates(&path).unwrap();
        Self { path }
    }

    pub(crate) fn ca(&self) -> String {
        self.path.join("ca.pem").display().to_string()
    }

    pub(crate) fn cert(&self) -> String {
        self.path.join("leaf.pem").display().to_string()
    }

    pub(crate) fn key(&self) -> String {
        self.path.join("leaf.key").display().to_string()
    }
}

impl Drop for TempCertDir {
    fn drop(&mut self) {
        let _: Result<(), io::Error> = fs::remove_dir_all(&self.path);
    }
}
