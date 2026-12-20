//! host-exec — token-gated localhost bridge for host-only commands.
//!
//! A sandboxed agent (docker terminal backend) keeps its tools isolated but still needs a
//! narrow, auditable way to run host commands. This crate provides the HTTP bridge, the
//! policy engine (argv allowlist, path jail, forbidden patterns, confirm-gated destructive
//! verbs), the executor (fixed argv, no shell) and JSONL receipts.
//!
//! Loopback only, token on every route except `/health`, every call recorded.

pub mod client;
pub mod exec;
pub mod policy;
pub mod rattle_core;
pub mod rattle_wire;
pub mod receipts;
pub mod server;
pub mod token;
pub mod verified_wire;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
