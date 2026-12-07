; SPDX-License-Identifier: Apache-2.0
; Copyright 2026 Scoras Tecnologia Digital LTDA
;
; Tree-sitter queries for Python, read by src/scan/ast/python.rs. They only
; collect: imports (to resolve local names to module paths), calls, and the
; text that is not code (comments and bare strings such as docstrings). The
; map from a resolved call to a catalog asset is in the Rust module.

; import a.b.c
(import_statement
  name: (dotted_name) @import.module)

; import a.b as c
(import_statement
  name: (aliased_import
    name: (dotted_name) @import.module
    alias: (identifier) @import.alias))

; from a.b import c
(import_from_statement
  module_name: (dotted_name) @from.module
  name: (dotted_name) @from.name)

; from a.b import c as d
(import_from_statement
  module_name: (dotted_name) @from.module
  name: (aliased_import
    name: (dotted_name) @from.name
    alias: (identifier) @from.alias))

; f(...), a.b.f(...)
(call
  function: [(identifier) (attribute)] @call.function
  arguments: (argument_list) @call.arguments) @call

; Not code: comments, and strings that are a whole statement (docstrings).
(comment) @noncode
(expression_statement
  (string) @noncode)
