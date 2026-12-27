mod jwks_verifier;

use std::{net::SocketAddr, str::from_utf8};

use {
    hyperlane::RequestConfig,
    ring::{
        hmac::{Tag, sign},
        pkcs8::Document,
        rand::SystemRandom,
        signature::{
            ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, Ed25519KeyPair, KeyPair,
            RSA_PKCS1_SHA256, RSA_PSS_SHA256, RsaEncoding, RsaKeyPair, Signature,
        },
    },
    tokio::{
        io::AsyncReadExt,
        net::{TcpListener, TcpStream},
        spawn,
        task::JoinHandle,
    },
};

use super::*;
