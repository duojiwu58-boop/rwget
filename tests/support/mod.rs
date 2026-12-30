//! Shared loopback servers, isolated subprocess sandbox, SHA-256 helper,
//! and read-only compatibility fixture loader for `rwget` integration tests.

#[allow(dead_code)]
pub mod concurrent_http;
pub mod fixture;
pub mod ftp;
#[allow(dead_code)]
pub mod h2_server;
#[cfg(feature = "http3")]
#[allow(dead_code)]
pub mod h3_server;
pub mod http;
pub mod http_proxy;
pub mod sandbox;
pub mod sha256;
pub mod socks5;
#[allow(dead_code)]
pub mod tls;
