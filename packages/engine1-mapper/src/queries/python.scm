; Python unified symbol, decorator, import, export, and call-site queries

; Functions and methods (disambiguated by enclosing class_definition)
(function_definition
  name: (identifier) @fn.name) @fn.def

; Classes
(class_definition
  name: (identifier) @class.name) @class.def

; Decorators
(decorator) @decorator

; Imports
(import_statement) @import.stmt
(import_from_statement) @import_from.stmt

; Explicit module exports via __all__ = [...] or (...)
(module
  (expression_statement
    (assignment
      left: (identifier) @py_all.name
      right: [(list) (tuple)] @py_all.value
      (#eq? @py_all.name "__all__"))))

; Call sites
(call
  function: (_) @call.callee
  arguments: (argument_list) @call.args) @call.expr
