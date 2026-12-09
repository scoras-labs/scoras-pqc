// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! # Scoras PQC
//!
//! Cryptographic inventory and post-quantum readiness for code, configuration
//! and TLS endpoints, maintained by Scoras Digital.
//!
//! The library behind the `scoras-pqc` binary. It inventories source trees for
//! quantum-vulnerable and weak cryptography (read-only, offline) and probes TLS
//! endpoints for the hybrid post-quantum key exchange `X25519MLKEM768`
//! (handshake only), and reads the algorithms SSH servers offer in their key
//! exchange initialisation. It never implements cryptography: TLS runs on rustls with
//! the aws-lc-rs provider.
//!
//! Detection is pattern-based and has false positives. Results are not a
//! certification or an audit.

#![forbid(unsafe_code)]

pub mod algorithms;
pub mod baseline;
pub mod catalog;
pub mod cert;
pub mod clock;
pub mod fingerprint;
pub mod i18n;
pub mod ignore;
pub mod keys;
pub mod model;
pub mod output;
pub mod policy;
pub mod report;
pub mod scan;
pub mod ssh;
pub mod tls;

/// Product name, used in every report.
pub const TOOL_NAME: &str = "Scoras PQC";
/// Version of this build (from Cargo.toml).
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
/// Organization that maintains the project.
pub const VENDOR: &str = "Scoras Digital";
/// Canonical repository URL.
pub const REPO_URL: &str = "https://github.com/scoras-labs/scoras-pqc";
