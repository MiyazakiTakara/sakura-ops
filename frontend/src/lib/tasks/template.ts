// The text a new task starts from: a valid, minimal Sakura Task v1 with one read-only step. It
// uses a custom-looking id; publishing it is still the author's explicit decision.
export const NEW_TASK_YAML = `apiVersion: "sakuraops/v1"
kind: "Task"
metadata:
  id: "moje-zadanie"
  version: 1
  name: "Moje zadanie"
steps:
  - id: "main"
    action: "linux.facts"
    version: 1
`;
