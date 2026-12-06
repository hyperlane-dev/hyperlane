use super::*;

pub(super) type H2AcceptItem =
    Result<(http::Request<h2::RecvStream>, SendResponse<H2BodyBuf>), h2::Error>;
