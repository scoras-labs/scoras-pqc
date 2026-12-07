; SPDX-License-Identifier: Apache-2.0
; Copyright 2026 Scoras Tecnologia Digital LTDA
;
; TypeScript and TSX only, added to queries/javascript.scm.

; import crypto = require('node:crypto')
(import_statement
  (import_require_clause
    (identifier) @require.name
    source: (string
      (string_fragment) @require.source)))
