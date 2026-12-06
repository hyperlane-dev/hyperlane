mod etag;

use super::*;

use std::{io, net::SocketAddr};

use hyperlane::{
    IF_NONE_MATCH, RequestConfig,
    tokio::{
        self,
        net::{TcpListener, TcpStream},
    },
};
