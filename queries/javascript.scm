; SPDX-License-Identifier: Apache-2.0
; Copyright 2026 Scoras Tecnologia Digital LTDA
;
; Tree-sitter queries for JavaScript, read by src/scan/ast/javascript.rs.
; TypeScript and TSX use these plus queries/typescript.scm. They only
; collect: what `import`, `require` and aliases bind, the names declared
; locally, calls, and comments. The map from a resolved call to a catalog
; asset is in the Rust module.

; import crypto from 'node:crypto'
(import_statement
  (import_clause
    (identifier) @import.default)
  source: (string
    (string_fragment) @import.source))

; import * as crypto from 'node:crypto'
(import_statement
  (import_clause
    (namespace_import
      (identifier) @import.namespace))
  source: (string
    (string_fragment) @import.source))

; import { createHash, generateKeyPairSync as gen } from 'node:crypto'
(import_statement
  (import_clause
    (named_imports
      (import_specifier
        name: (_) @import.name
        alias: (identifier)? @import.alias)))
  source: (string
    (string_fragment) @import.source))

; const crypto = require('node:crypto')
(variable_declarator
  name: (identifier) @require.name
  value: (call_expression
    function: (identifier) @require.function
    arguments: (arguments
      .
      (string
        (string_fragment) @require.source)))
  (#eq? @require.function "require"))

; var import_crypto = __toESM(require("crypto")), as compilers and bundlers
; write imports.
(variable_declarator
  name: (identifier) @require.name
  value: (call_expression
    function: (identifier) @require.wrapper
    arguments: (arguments
      .
      (call_expression
        function: (identifier) @require.function
        arguments: (arguments
          .
          (string
            (string_fragment) @require.source)))))
  (#eq? @require.function "require")
  (#match? @require.wrapper "^_*(toESM|importDefault|importStar|interopRequireDefault|interopRequireWildcard)$"))

; const { createHash, sign: rsaSign } = require('node:crypto')
(variable_declarator
  name: (object_pattern) @require.pattern
  value: (call_expression
    function: (identifier) @require.function
    arguments: (arguments
      .
      (string
        (string_fragment) @require.source)))
  (#eq? @require.function "require"))

; const subtle = window.crypto.subtle
(variable_declarator
  name: (identifier) @alias.name
  value: (member_expression) @alias.value)

; Any other local name: it shadows a global of the same name.
(variable_declarator
  name: (identifier) @local.name)

; f(...), a.b.f(...), (0, a.f)(...), new A.B(...)
(call_expression
  function: [
    (identifier)
    (member_expression)
    (parenthesized_expression)
  ] @call.function
  arguments: (arguments) @call.arguments) @call

(new_expression
  constructor: [
    (identifier)
    (member_expression)
  ] @call.function
  arguments: (arguments) @call.arguments) @call

; Not code.
(comment) @noncode
