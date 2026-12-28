//! Shared loopback servers, isolated subprocess sandbox, SHA-256 helper,
//! and read-only compatibility fixture loader for `rwget` integration tests.

pub mod fixture;
pub mod ftp;
pub mod http;
pub mod http_proxy;
pub mod sandbox;
pub mod sha256;
pub mod socks5;
