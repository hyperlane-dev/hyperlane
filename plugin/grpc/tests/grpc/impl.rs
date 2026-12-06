use super::*;

impl GrpcInterceptor for RejectPathInterceptor {
    fn before_call(&self, path: &str) -> Result<(), GrpcError> {
        let Self { blocked_path } = self;
        if path == *blocked_path {
            return Err(GrpcError::new(
                GrpcStatus::PermissionDenied,
                "blocked % path",
            ));
        }
        Ok(())
    }
}
