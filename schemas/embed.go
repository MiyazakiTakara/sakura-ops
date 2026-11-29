// Package schemas embeds the normative JSON Schemas so that Go code validates against the
// exact files published in this directory.
package schemas

import _ "embed"

// TaskV1 is schemas/sakura-task-v1.schema.json (Sakura Task v1, JSON Schema Draft 2020-12).
//
//go:embed sakura-task-v1.schema.json
var TaskV1 []byte
