use super::*;

/// Static methods for [`CertificateGenerator`].
impl CertificateGenerator {
    /// Generates a certificate authority and a verified server certificate.
    ///
    /// # Arguments
    ///
    /// - `&Path` - The directory that receives `ca.pem`, `leaf.pem` and `leaf.key`.
    ///
    /// # Returns
    ///
    /// - `Result<(), String>` - Success, or the failed generation or cleanup step.
    pub fn generate_certificates(target: &Path) -> Result<(), String> {
        match fs::create_dir_all(target) {
            Ok(()) => {}
            Err(error) => {
                return Err(format!("could not create {}: {error}", target.display()));
            }
        }
        let nonce: u128 = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let work: PathBuf = env::temp_dir().join(format!("{CERT_WORK_PREFIX}{}-{nonce}", id()));
        match fs::create_dir(&work) {
            Ok(()) => {}
            Err(error) => {
                return Err(format!(
                    "could not create temporary directory {}: {error}",
                    work.display()
                ));
            }
        }
        let result: Result<(), String> = generate_in_work(target, &work);
        let cleanup: Result<(), io::Error> = fs::remove_dir_all(&work);
        match (result, cleanup) {
            (Err(error), _) => Err(error),
            (Ok(()), Err(error)) => Err(format!(
                "could not remove temporary directory {}: {error}",
                work.display()
            )),
            (Ok(()), Ok(())) => Ok(()),
        }
    }
}
