package task

import "fmt"

// collector gathers issues with source positions, capped at MaxIssues.
type collector struct {
	locs   map[string]pos
	issues []Issue
	full   bool
	seen   map[string]bool
}

func newCollector(locs map[string]pos) *collector {
	return &collector{locs: locs, seen: map[string]bool{}}
}

// locate finds the position of path, falling back to the nearest known ancestor.
func (c *collector) locate(path string) pos {
	for {
		if p, ok := c.locs[path]; ok {
			return p
		}
		if path == "" {
			return pos{}
		}
		i := len(path) - 1
		for i >= 0 && path[i] != '/' {
			i--
		}
		path = path[:max(i, 0)]
	}
}

func (c *collector) add(code Code, path, format string, args ...any) {
	if c.full {
		return
	}
	msg := fmt.Sprintf(format, args...)
	key := string(code) + "\x00" + path + "\x00" + msg
	if c.seen[key] {
		return
	}
	c.seen[key] = true
	if len(c.issues) >= MaxIssues {
		c.full = true
		c.issues = append(c.issues, Issue{Code: CodeTooManyIssues, Message: fmt.Sprintf("more than %d issues; fix these first", MaxIssues)})
		return
	}
	p := c.locate(path)
	c.issues = append(c.issues, Issue{Code: code, Path: path, Line: p.line, Column: p.col, Message: msg})
}

func (c *collector) err() *Error {
	if len(c.issues) == 0 {
		return nil
	}
	return &Error{Issues: c.issues}
}
