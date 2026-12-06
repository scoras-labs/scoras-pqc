// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! Static inventory engine behind `scoras-pqc scan`: rule catalog, tree walk,
//! whole-file rules and secret redaction. Read-only and offline: it never
//! modifies the target and never opens a network connection.
