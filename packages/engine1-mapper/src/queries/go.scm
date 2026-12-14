; Go unified symbol, import, and call-site queries

; Top-level functions
(function_declaration
  name: (identifier) @fn.name) @fn.def

; Methods on receiver types
(method_declaration
  receiver: (parameter_list) @method.receiver
  name: (field_identifier) @method.name) @method.def

; Struct and interface type declarations
(type_spec
  name: (type_identifier) @class.name
  type: [(struct_type) (interface_type)]) @class.def

; Imports
(import_spec
  path: (interpreted_string_literal) @import.path) @import.spec

; Call sites
(call_expression
  function: (_) @call.callee
  arguments: (argument_list) @call.args) @call.expr
