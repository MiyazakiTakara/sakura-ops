package task

// Hard limits of Sakura Task v1 (docs/14-workflow-engine.md). Steps, inputs and per-value
// limits are also expressed in the JSON Schema; the schema and these constants must agree.
const (
	MaxInputBytes = 64 << 10 // 64 KiB of source text
	MaxDepth      = 16       // nesting of mappings/sequences; the root mapping is depth 1
	MaxSteps      = 32
	MaxInputs     = 32
	MaxIssues     = 20 // issues reported before decoding stops collecting more

	// MaxSafeInteger is 2^53-1: the largest integer exactly representable in every JSON
	// implementation, and the only integer range the model accepts.
	MaxSafeInteger int64 = 1<<53 - 1
)
