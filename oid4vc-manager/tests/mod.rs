#![allow(
    clippy::unwrap_used,
    reason = "a test may panic; `allow-unwrap-in-tests` misses the helpers outside `#[test]` functions"
)]

pub mod common;
pub mod oid4vci;
pub mod oid4vp;
pub mod siopv2;
