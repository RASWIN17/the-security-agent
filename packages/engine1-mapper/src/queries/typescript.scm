; TypeScript unified symbol, decorator, import, export, and call-site queries

; Functions
(function_declaration
  name: (identifier) @fn.name) @fn.def

(generator_function_declaration
  name: (identifier) @fn.name) @fn.def

(variable_declarator
  name: (identifier) @fn.name
  value: [
    (arrow_function)
    (function_expression)
    (generator_function)
  ] @fn.value) @fn.var_def

; Default-exported anonymous functions (export default function() {} / export default () => {})
(export_statement
  "default"
  value: [
    (arrow_function)
    (function_expression)
    (generator_function)
  ] @fn.default_anon) @fn.default_export

; Classes
(class_declaration
  name: (type_identifier) @class.name) @class.def

(abstract_class_declaration
  name: (type_identifier) @class.name) @class.def

(variable_declarator
  name: (identifier) @class.name
  value: (class) @class.value) @class.var_def

; Methods & arrow/function class fields
(method_definition
  name: [
    (property_identifier)
    (private_property_identifier)
    (computed_property_name)
    (string)
  ] @method.name) @method.def

(public_field_definition
  name: [
    (property_identifier)
    (private_property_identifier)
  ] @method.name
  value: [
    (arrow_function)
    (function_expression)
    (generator_function)
  ] @method.value) @method.field_def

; Decorators
(decorator) @decorator

; Static ES imports & TS import-require
(import_statement
  source: (string) @import.source) @import.stmt

(import_statement
  (import_require_clause
    (identifier) @import_req.name
    source: (string) @import_req.source)) @import_req.stmt

; Dynamic import(...)
(call_expression
  function: (import)
  arguments: (arguments) @dyn_import.args) @dyn_import.call

; CommonJS require(...)
(call_expression
  function: (identifier) @require.fn
  arguments: (arguments) @require.args
  (#eq? @require.fn "require")) @require.call

; Exports & re-exports (including export * / export * as ns / export { ... } from ...)
(export_statement) @export.stmt

; CommonJS exports (module.exports = ... / exports.foo = ...)
(assignment_expression
  left: (member_expression
    object: (identifier) @cjs_export.obj
    property: (property_identifier) @cjs_export.prop)
  right: (_) @cjs_export.rhs
  (#any-of? @cjs_export.obj "module" "exports")) @cjs_export.assign

; Call sites & constructor calls
(call_expression
  function: (_) @call.callee
  arguments: (arguments) @call.args) @call.expr

(new_expression
  constructor: (_) @new.callee) @new.expr
