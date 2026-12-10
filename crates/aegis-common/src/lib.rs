//! Shared types for aegis-mcp.
//!
//! Without the `user` feature this crate is `#![no_std]` and exposes only the
//! `#[repr(C)]` structures shared with the kernel programs in `aegis-ebpf`.
#![cfg_attr(not(feature = "user"), no_std)]

pub mod events;
#[cfg(feature = "user")]
pub mod policy;

#[cfg(feature = "user")]
pub use policy::{Policy, PolicyError, ServerPolicy, TaintPolicy, Tier};

/// JSON-RPC error codes emitted by aegis-mcp. They sit in the
/// implementation-defined server error range (-32000..-32099).
pub mod codes {
    pub const SCHEMA_DRIFT: i64 = -32001;
    pub const TAINT_VIOLATION: i64 = -32002;
    pub const UNPINNED_TOOL: i64 = -32003;
    pub const SYSCALL_VIOLATION: i64 = -32004;
    pub const POLICY_DENIED: i64 = -32005;
}
