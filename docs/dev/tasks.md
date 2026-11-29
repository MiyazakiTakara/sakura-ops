# Sakura Task v1 library (NEXT-014a)

Status: `internal/task` is a pure Go library. It parses, validates, canonicalizes and digests
task definitions. It has no database, HTTP API or UI, and it executes nothing: passing
validation does not make a task runnable. Storage and publishing of TaskVersions, API and UI
are NEXT-014b. Normative contract: [../14-workflow-engine.md](../14-workflow-engine.md).

## Usage

```go
c, err := task.NewCompiler(task.BuiltinRegistry())   // compiles the embedded schema, no network
def, err := c.Compile(src, task.FormatAuto)          // FormatAuto, FormatYAML, FormatJSON
var te *task.Error
if errors.As(err, &te) { for _, i := range te.Issues { /* i.Code, i.Path, i.Line, i.Column */ } }
// def.Digest, def.Canonical, def.Risk, def.Capabilities, def.Task
```

Pipeline: size/BOM/UTF-8 checks, strict decode (own JSON reader, YAML at `yaml.Node` level),
JSON Schema Draft 2020-12 (`schemas/sakura-task-v1.schema.json`, embedded through package
`schemas`), semantic validation against the registry, normalization, RFC 8785 canonical JSON,
SHA-256. A rejected document returns no `Definition`. Up to 20 issues are reported, then
`too_many_issues`.

Issue paths are RFC 6901 JSON pointers. Line and column (1-based) point at the offending key
or value, for YAML and JSON alike.

## Error codes (stable, the UI translates them)

| Stage | Code | Meaning |
| --- | --- | --- |
| input | `input_too_large` | over 64 KiB |
| input | `empty_document` | empty, whitespace or comments only |
| input | `bom_not_allowed` | leading UTF-8 byte order mark; save without BOM |
| input | `invalid_utf8` | invalid UTF-8 in the input or in a decoded string |
| input | `unknown_format` | `Format` value not supported |
| decode | `syntax_error` | not valid YAML or JSON |
| decode | `multiple_documents` | more than one YAML document or JSON value |
| decode | `trailing_data` | JSON value followed by other text |
| decode | `max_depth_exceeded` | nesting deeper than 16 |
| decode | `duplicate_key` | same key twice in one mapping (YAML or JSON) |
| decode | `yaml_alias`, `yaml_anchor` | aliases and anchors |
| decode | `yaml_merge_key` | `<<` merge key |
| decode | `yaml_tag_not_allowed` | any explicit tag, including `!!str` |
| decode | `non_string_key` | key is a number, bool, null or a complex key |
| decode | `float_not_allowed` | `1.0`, `1e3`, any fraction or exponent |
| decode | `nan_inf_not_allowed` | NaN, Infinity |
| decode | `timestamp_not_allowed` | plain YAML timestamp; quote it for a string |
| decode | `ambiguous_scalar` | plain `yes`/`no`/`on`/`off`/`y`/`n`, `~`, empty value, `1:30`, non-lowercase `true`/`false`/`null`; quote it |
| decode | `invalid_integer` | hex, octal, `+1`, `1_0`, leading zero (YAML) |
| decode | `invalid_number` | JSON leading zero or `-0` |
| decode | `integer_out_of_range` | outside +/-(2^53-1) |
| decode | `invalid_string` | U+0000 or a lone surrogate |
| decode | `unsupported_yaml_node` | node kind the model cannot hold |
| schema | `schema_violation` | generic structural violation (pattern, const, enum, min/max, no alternative matched) |
| schema | `invalid_type` | wrong JSON type |
| schema | `missing_field` | required field absent |
| schema | `unknown_field` | field the schema does not define |
| schema | `forbidden_field` | `hosts`, `risk`, `sudo`, `become`, `command`, `executable`, `adapter`, `credential`, `approval`, `disable_validation` |
| schema | `limit_exceeded` | more than 32 steps or inputs, too many properties |
| semantic | `duplicate_step_id` | step id used twice |
| semantic | `unknown_action`, `unknown_action_version` | not in the registry |
| semantic | `unknown_param`, `missing_param` | parameter not in the contract / required one absent |
| semantic | `type_mismatch` | literal, default, enum, reference or comparison of the wrong type |
| semantic | `param_constraint` | enum, length, item count or integer bounds of the contract |
| semantic | `unknown_input`, `unknown_step`, `unknown_output_field` | dangling reference |
| semantic | `forward_reference` | reference to the step itself or a later step |
| semantic | `ordering_requires_integer` | gt/gte/lt/lte on a non-integer |
| semantic | `enum_not_allowed_for_list` | enum on a `string_list` input |
| semantic | `default_not_in_enum` | default outside the input's own enum |
| semantic | `input_enum_not_allowed` | input enum allows a value the action parameter refuses |
| semantic | `secret_like_input`, `secret_like_value` | conservative secret heuristics |
| any | `too_many_issues`, `internal_error` | issue cap reached; schema/code mismatch (a bug) |

## Strictness decisions worth knowing

- YAML 1.2, strict JSON-compatible subset. Plain `yes`/`no`/`on`/`off`/`y`/`n` are rejected, not
  coerced and not kept as strings, so one document means the same in every YAML parser.
  Quote them (`"yes"`). Keys too: an input called `y` must be written `"y"`.
- BOM is rejected. Unicode is never normalized: NFC and NFD spellings are different strings
  and produce different digests.
- `null` is only the literal `null`. A `null` literal never satisfies a typed parameter.
- Secret heuristics are conservative (documented in `secrets.go`): input names with a
  `password`, `secret`, `token`, `key`, `credential` token (split on `-`/`_`) and literals in
  well-known credential formats. They are a safety net, not a scanner.

## Adding an ActionContract

1. Contracts are trusted Go code, shipped in the release: add an entry to `BuiltinContracts()`
   in `internal/task/builtin_contracts.go` with ID, version, `Risk`, typed `Params`
   (`MaxLen` required for string/string_list, `MaxItems` for string_list), `Outputs` (use
   `out(...)`, it appends the common fields), capabilities, timeout and allowed adapters.
2. Use the real risk class from `docs/04-task-catalog.md`. When unsure choose the higher class.
   Registering an action does not make it runnable.
3. Published versions are immutable: a change in semantics is a new `Version`, never an edit
   of an existing one.
4. Add the action to `TestBuiltinRiskClassesFollowTheCatalog`, and a `builtin/tasks` manifest if
   it is a catalog task, then refresh the golden digests.

The registry is a value (`NewRegistry`, `BuiltinRegistry`); there is no global registration
and `Lookup` returns copies.

## Golden digests and tests

`internal/task/testdata/digests.golden` lists the digest and risk of every file in
`builtin/tasks` and `examples/tasks`. A digest changes only when the document, the canonical
model or the schema semantics change, so a diff in this file needs a reason in the PR:

```
go test ./internal/task -run Golden -update
git diff internal/task/testdata/digests.golden
```

`FuzzParse` (`internal/task/fuzz_test.go`) is picked up by `make fuzz-short`; it also checks
that the canonical form of an accepted document compiles to the same digest again.
