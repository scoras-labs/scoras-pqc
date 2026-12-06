// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! Report writers: Markdown, JSON, CSV and SVG.

/// Output format selectable with `--format`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, clap::ValueEnum)]
pub enum Format {
    /// Markdown report for humans.
    Md,
    /// Stable JSON for automation.
    Json,
    /// CSV, one row per finding (scan) or per measurement (tls).
    Csv,
    /// SVG readiness chart (tls only).
    Svg,
}
