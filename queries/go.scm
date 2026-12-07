; SPDX-License-Identifier: Apache-2.0
; Copyright 2026 Scoras Tecnologia Digital LTDA
;
; Tree-sitter queries for Go, read by src/scan/ast/go.rs. They only collect:
; imports (to resolve package names to import paths), calls, and comments.
; The map from a resolved call to a catalog asset is in the Rust module.

; import "crypto/rsa", import r "crypto/rsa"
(import_spec
  name: (_)? @import.name
  path: (interpreted_string_literal
    (interpreted_string_literal_content) @import.path))

; f(...), pkg.F(...), x.pkg.F(...)
(call_expression
  function: [
    (identifier)
    (selector_expression)
  ] @call.function
  arguments: (argument_list) @call.arguments) @call

; Not code.
(comment) @noncode
