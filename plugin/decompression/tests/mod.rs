mod decompression;

use super::*;
use brotli::CompressorWriter;
use flate2::{
    Compression,
    write::{DeflateEncoder, GzEncoder, ZlibEncoder},
};
use hyperlane::{
    HttpVersion, RequestConfig,
    tokio::{
        io::AsyncReadExt,
        net::{TcpListener, TcpStream},
        runtime::{Builder, Runtime},
    },
};
use std::{io::Write, net::SocketAddr, sync::Mutex, thread};
