# Sakura Task v1 library (NEXT-014a)

Status: `internal/task` is a pure Go library (storage, publishing and the catalog API are in the last section). It parses, validates, canonicalizes and digests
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

| Stage    | Code                                                    | Meaning                                                                                                               |
| -------- | ------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------- |
| input    | `input_too_large`                                       | over 64 KiB                                                                                                           |
| input    | `empty_document`                                        | empty, whitespace or comments only                                                                                    |
| input    | `bom_not_allowed`                                       | leading UTF-8 byte order mark; save without BOM                                                                       |
| input    | `invalid_utf8`                                          | invalid UTF-8 in the input or in a decoded string                                                                     |
| input    | `unknown_format`                                        | `Format` value not supported                                                                                          |
| decode   | `syntax_error`                                          | not valid YAML or JSON                                                                                                |
| decode   | `multiple_documents`                                    | more than one YAML document or JSON value                                                                             |
| decode   | `trailing_data`                                         | JSON value followed by other text                                                                                     |
| decode   | `max_depth_exceeded`                                    | nesting deeper than 16                                                                                                |
| decode   | `duplicate_key`                                         | same key twice in one mapping (YAML or JSON)                                                                          |
| decode   | `yaml_alias`, `yaml_anchor`                             | aliases and anchors                                                                                                   |
| decode   | `yaml_merge_key`                                        | `<<` merge key                                                                                                        |
| decode   | `yaml_tag_not_allowed`                                  | any explicit tag, including `!!str`                                                                                   |
| decode   | `non_string_key`                                        | key is a number, bool, null or a complex key                                                                          |
| decode   | `float_not_allowed`                                     | `1.0`, `1e3`, any fraction or exponent                                                                                |
| decode   | `nan_inf_not_allowed`                                   | NaN, Infinity                                                                                                         |
| decode   | `timestamp_not_allowed`                                 | plain YAML timestamp; quote it for a string                                                                           |
| decode   | `ambiguous_scalar`                                      | plain `yes`/`no`/`on`/`off`/`y`/`n`, `~`, empty value, `1:30`, non-lowercase `true`/`false`/`null`; quote it          |
| decode   | `invalid_integer`                                       | hex, octal, `+1`, `1_0`, leading zero (YAML)                                                                          |
| decode   | `invalid_number`                                        | JSON leading zero or `-0`                                                                                             |
| decode   | `integer_out_of_range`                                  | outside +/-(2^53-1)                                                                                                   |
| decode   | `invalid_string`                                        | U+0000 or a lone surrogate                                                                                            |
| decode   | `unsupported_yaml_node`                                 | node kind the model cannot hold                                                                                       |
| schema   | `schema_violation`                                      | generic structural violation (pattern, const, enum, min/max, no alternative matched)                                  |
| schema   | `invalid_type`                                          | wrong JSON type                                                                                                       |
| schema   | `missing_field`                                         | required field absent                                                                                                 |
| schema   | `unknown_field`                                         | field the schema does not define                                                                                      |
| schema   | `forbidden_field`                                       | `hosts`, `risk`, `sudo`, `become`, `command`, `executable`, `adapter`, `credential`, `approval`, `disable_validation` |
| schema   | `limit_exceeded`                                        | more than 32 steps or inputs, too many properties                                                                     |
| semantic | `duplicate_step_id`                                     | step id used twice                                                                                                    |
| semantic | `unknown_action`, `unknown_action_version`              | not in the registry                                                                                                   |
| semantic | `unknown_param`, `missing_param`                        | parameter not in the contract / required one absent                                                                   |
| semantic | `type_mismatch`                                         | literal, default, enum, reference or comparison of the wrong type                                                     |
| semantic | `param_constraint`                                      | enum, length, item count or integer bounds of the contract                                                            |
| semantic | `unknown_input`, `unknown_step`, `unknown_output_field` | dangling reference                                                                                                    |
| semantic | `forward_reference`                                     | reference to the step itself or a later step                                                                          |
| semantic | `ordering_requires_integer`                             | gt/gte/lt/lte on a non-integer                                                                                        |
| semantic | `enum_not_allowed_for_list`                             | enum on a `string_list` input                                                                                         |
| semantic | `default_not_in_enum`                                   | default outside the input's own enum                                                                                  |
| semantic | `input_enum_not_allowed`                                | input enum allows a value the action parameter refuses                                                                |
| semantic | `secret_like_input`, `secret_like_value`                | conservative secret heuristics                                                                                        |
| any      | `too_many_issues`, `internal_error`                     | issue cap reached; schema/code mismatch (a bug)                                                                       |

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

# Storage and publishing (NEXT-014b)

Status: tasks are stored, versioned and published; the catalog API exists. The UI (NEXT-014c) is described in docs/dev/ux-shell.md, "Task screens".
Nothing is executed: `availability.runnable` is a catalog fact, not a promise of execution.

## Lifecycle

```
source text --validate (stateless)--> ok / issues           POST /api/v1/tasks/validate
source text --import--> draft (only if it compiles)         POST /api/v1/task-drafts
draft --replace (If-Match)--> draft                         PUT  /api/v1/task-drafts/{id}
draft --publish (task.publish + reauth + If-Match)--> immutable TaskVersion
task  --retire (task.publish + reauth)--> no new versions, old ones stay readable
```

- A draft stores the author's text (YAML or JSON, at most 64 KiB) only when it compiles, so an
  invalid source is a 422 `invalid_task` with `issues` and writes nothing. A draft is private to its
  owner (another user's draft is 404, administrators included), at most 50 per user, deleted for
  good (audited).
- `GET` of a draft recompiles it now: the registry, the reserved ids and the published versions may
  have changed. Extra issue codes besides the parser's: `reserved_slug`, `task_retired`,
  `version_conflict`, `version_not_greater`.
- Publish compiles the stored source again on the server inside the transaction, whatever the client
  saw, and needs `If-Match` with the reviewed draft revision (428 / 412). The draft is kept (it holds
  the author's text, which a version does not) so a lost response can be retried. Drafts left after a
  publish are never purged automatically; the owner deletes them (cap 50).
- Rules enforced in the service, the transaction and the database trigger: the id must not be a
  builtin id nor `validate` (the API word); a retired task takes no version; the version must be
  strictly greater than every published version; the same version with other content is 409
  `version_conflict`; publishing content that is already published returns the existing version
  (200, nothing written, audited as `unchanged`).
- Retire is for custom tasks only (builtin: 409 `builtin_immutable`), final, idempotent, and keeps
  every version readable. Retired tasks are hidden from the catalog unless `include_retired=true`.

## What is stored, and why bytes

`task_versions.canonical` is the exact RFC 8785 byte string the digest was computed over, in a
`bytea`. `jsonb` would reorder keys and break `sha256(canonical) = digest`. The database insert trigger
recomputes the digest and cross-checks version, name, task id and the list of actions against the
document; every read re-verifies the stored bytes against the stored digest and answers 503
`integrity_error` instead of serving a row that does not match. The definition endpoint builds
`inputs` and `steps` from the stored document, not from the current registry, so a version published
earlier stays readable whatever a later release does to the registry.

## Immutability

- The application role has no UPDATE and no DELETE on `task_versions` and no DELETE on `tasks`
  (it may only set `retired_at`/`retired_by`).
- A trigger refuses UPDATE, DELETE and TRUNCATE of a published version for every role, the migration
  role and superusers included; the only way to change a published version is a restore from backup.
- Integration tests assert both layers (`TestPublishedRowsAreImmutableInTheDatabase`).

## Builtin tasks

The 18 manifests in `builtin/tasks/*.yaml` are embedded in the binary (package `builtin`) and
loaded as `source=builtin`, published, no publisher, by the hub **at startup**, after the database
schema is verified to be the one the binary needs and before the hub listens. Never in a request.

- The sync is idempotent (a version stored with the same digest is left alone) and one transaction
  under an advisory lock, so two hubs starting together do not interleave.
- **Reserved namespace.** Every builtin id starts with `linux-`, `agent-`, `sakura-` or `builtin-`, and a
  custom id may not (CHECK `tasks_custom_not_in_builtin_namespace`, the service answers 409
  `slug_reserved` at import, replace and copy; `validate` stays reserved too). A unit test fails CI when an embedded
  builtin id is outside these prefixes, so a release cannot add a builtin that collides with an
  existing custom task. Tasks can be neither renamed nor deleted, which is why this must hold by
  construction.
- Same id and version with a different digest is **drift**: the hub logs the task, version and both
  digests and refuses to start (exit 1), writing nothing. A release that changes a builtin must bump
  `metadata.version`; old versions stay. A custom task that already uses a builtin id can now only
  exist through manual SQL; the start is refused the same way. Recovery: roll the release back, or
  an operator with the migrator role, after a backup, disables the guard triggers and renames or
  removes the offending `tasks` row in a maintenance window (no API or application grant can do it),
  then restarts the hub.
- If the database is down or not migrated at startup, the hub still starts (as before), logs a
  warning and retries every 15 s until the sync succeeds; a permanent failure found by a retry stops the hub.
- Builtin loading is not audited per row (no actor); the result (`inserted`, `unchanged`) is logged.
- Builtins are never editable. "Copy as custom" (`POST /tasks/{slug}/versions/{n}/copy`, `task.write`)
  copies the JSON model with only `metadata.id` replaced (structured re-encoding, not text
  replacement) into a draft owned by the caller. No approval or grant is inherited.

## Availability

`task.Availability(actions)` is the single place deciding `runnable`. It is true only when every
action has an accepted adapter; today the only accepted action is `sakura.simulator.echo`, so every
builtin shows `runnable=false`, `reason=adapter_not_accepted`. Accepting a real adapter is a change to
that function in the PR that ships and tests the adapter.

## Namespace and API layout

Drafts live under `/api/v1/task-drafts`, not `/api/v1/tasks/drafts`: `drafts` is a valid slug and the
pattern `/tasks/drafts/{id}` is ambiguous with `/tasks/{slug}/retire` in Go's ServeMux. For the same
reason the slug `validate` (`POST /tasks/validate`) is reserved, in the service and by a CHECK.

## Permissions

See docs/15-permissions.md ("Stan implementacji (NEXT-014b)"). Reads need `host.read` in some scope;
validate, drafts and copy need `task.write`; publish and retire need `task.publish` globally and a
fresh password confirmation. Mutations are session-only and are rechecked in their transaction.

## Migration, rollback, recovery

`db/migrations/00008_tasks.sql` is forward-only (docs/dev/database.md). It replaces the audit action
CHECK with every action of 00007 plus `task.*`. Rollback is a restore from backup; because published
versions are immutable by design there is no down path that could lose them silently. Builtin rows
are recreated by the next startup sync.
