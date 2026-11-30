package boundary

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// NEXT-021 security review: mechanical guards over the whole source tree.

// TestNoBinaryCanSpawnAProcessOrExposeADebugSurface: AGENTS.md forbids os/exec and a shell.
// Today no shipped binary links os/exec at all, which is stronger than "never called with
// untrusted input"; this keeps it true, together with the packages that would add an
// execution or debugging surface (plugins, CGI, pprof, expvar).
func TestNoBinaryCanSpawnAProcessOrExposeADebugSurface(t *testing.T) {
	root := moduleRoot(t)
	banned := map[string]string{
		"os/exec":        "process spawning (no shell, no helper in the MVP)",
		"plugin":         "loading code at run time",
		"net/http/cgi":   "CGI execution",
		"net/http/pprof": "debug handlers on a default mux",
		"expvar":         "debug variables on a default mux",
	}
	bins := []string{"sakuraops-server", "sakuraops-agent", "sakuraops-gateway", "sakuraops-worker", "sakuraops-signer", "sakuraops-issuer", "sakuraops-migrate"}
	for _, b := range bins {
		set := map[string]bool{}
		for _, d := range deps(t, root, "./cmd/"+b) {
			set[d] = true
		}
		if len(set) < 20 {
			t.Fatalf("suspiciously small dependency list for %s", b)
		}
		for pkg, why := range banned {
			if set[pkg] {
				t.Errorf("%s links %s: %s", b, pkg, why)
			}
		}
	}
}

// goFiles returns the non-test Go files of cmd/ and internal/ (the code that ships).
func goFiles(t *testing.T, root string) []string {
	t.Helper()
	var out []string
	for _, top := range []string{"cmd", "internal"} {
		err := filepath.WalkDir(filepath.Join(root, top), func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if d.Name() == "testdata" || d.Name() == "dbgen" || d.Name() == "spike" {
					return filepath.SkipDir
				}
				return nil
			}
			if strings.HasSuffix(p, ".go") && !strings.HasSuffix(p, "_test.go") {
				out = append(out, p)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	sort.Strings(out)
	return out
}

// TestNoProcessExecutionInSource: no call of syscall.Exec/ForkExec/StartProcess and no
// import of os/exec in shipped code (the spike and tests are outside the shipped tree).
func TestNoProcessExecutionInSource(t *testing.T) {
	root := moduleRoot(t)
	files := goFiles(t, root)
	if len(files) < 100 {
		t.Fatalf("only %d files scanned", len(files))
	}
	exec := regexp.MustCompile(`^(Exec|ForkExec|StartProcess)$`)
	for _, f := range files {
		fset := token.NewFileSet()
		af, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, im := range af.Imports {
			if im.Path.Value == `"os/exec"` || im.Path.Value == `"plugin"` {
				t.Errorf("%s imports %s", rel(root, f), im.Path.Value)
			}
		}
		ast.Inspect(af, func(n ast.Node) bool {
			if c, ok := n.(*ast.CallExpr); ok {
				if se, ok := c.Fun.(*ast.SelectorExpr); ok && exec.MatchString(se.Sel.Name) {
					if id, ok := se.X.(*ast.Ident); ok && (id.Name == "syscall" || id.Name == "unix" || id.Name == "os") {
						t.Errorf("%s: %s.%s", rel(root, f), id.Name, se.Sel.Name)
					}
				}
			}
			return true
		})
	}
}

func rel(root, f string) string { r, _ := filepath.Rel(root, f); return r }

// sensitive names: a log attribute key or the variable passed as its value that looks like
// a secret. Matching is by word, case-insensitive, so "key_id" and "request_id" are not hits.
var sensitiveWord = regexp.MustCompile(`(?i)(pass(word|wd|phrase)?|secret|token|csrf|cookie|dsn|database_?url|private|credential|authorization|bearer|envelope|signature|nonce|seed|pem|hash|salt|session_?(id|token)|api_?key|privkey|pkcs)`)

// allowedLogAttrs are the only places where a name matching sensitiveWord is logged. Each
// entry is a reviewed fact: the value is not secret (a count, a boolean, a public id) and
// the reason is written next to it. A new hit fails the test until it is reviewed.
var allowedLogAttrs = map[string]string{
	"cmd/sakuraops-server/authflags.go:secure_cookies":  "a boolean: whether the Secure cookie attribute is on",
	"cmd/sakuraops-server/authflags.go:insecureCookies": "the flag behind the same boolean",
	"internal/apitoken/apitoken.go:token_id":            "the database row id of the token (a UUID); the bearer value is never stored, only its hash",
	"internal/auth/auth.go:session_id":                  "the database row id of the session (a UUID); the cookie value is never stored, only its hash",
}

type logHit struct{ file, call, what string }

// TestNoSecretShapedValueIsLogged scans every slog-style call (Debug/Info/Warn/Error/Log/
// LogAttrs/With) and every fmt.Fprint*(os.Stderr/os.Stdout) / fmt.Print* / log.* call of
// shipped code. A hit is a key or a value expression whose name looks like a credential.
func TestNoSecretShapedValueIsLogged(t *testing.T) {
	root := moduleRoot(t)
	levels := map[string]bool{"Debug": true, "Info": true, "Warn": true, "Error": true, "DebugContext": true, "InfoContext": true, "WarnContext": true, "ErrorContext": true}
	var hits []logHit
	calls := 0
	for _, f := range goFiles(t, root) {
		fset := token.NewFileSet()
		af, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(af, func(n ast.Node) bool {
			c, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			se, ok := c.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			var args []ast.Expr
			switch {
			case levels[se.Sel.Name] && len(c.Args) > 0 && strings.Contains(strings.ToLower(exprName(se.X)), "log"):
				args = c.Args
			case isPrintToStd(se, c):
				args = c.Args
			default:
				return true
			}
			calls++
			pos := fset.Position(c.Pos())
			for _, a := range args {
				for _, w := range sensitiveNames(a) {
					k := rel(root, f) + ":" + w
					if _, ok := allowedLogAttrs[k]; ok {
						continue
					}
					hits = append(hits, logHit{fmt.Sprintf("%s:%d", rel(root, f), pos.Line), se.Sel.Name, w})
				}
			}
			return true
		})
	}
	if calls < 100 {
		t.Fatalf("only %d logging calls recognised; the scanner is broken", calls)
	}
	for _, h := range hits {
		t.Errorf("%s: %s logs a value or key named %q; if it is not a secret, add %q to allowedLogAttrs with the reason", h.file, h.call, h.what, strings.SplitN(h.file, ":", 2)[0]+":"+h.what)
	}
	t.Logf("%d logging calls scanned", calls)
}

func isPrintToStd(se *ast.SelectorExpr, c *ast.CallExpr) bool {
	id, ok := se.X.(*ast.Ident)
	if !ok {
		return false
	}
	switch id.Name {
	case "log":
		return true
	case "fmt":
		switch se.Sel.Name {
		case "Print", "Printf", "Println":
			return true
		case "Fprint", "Fprintf", "Fprintln":
			if len(c.Args) > 0 {
				if s, ok := c.Args[0].(*ast.SelectorExpr); ok {
					if x, ok := s.X.(*ast.Ident); ok && x.Name == "os" && (s.Sel.Name == "Stderr" || s.Sel.Name == "Stdout") {
						return true
					}
				}
			}
		}
	}
	return false
}

// sensitiveNames returns the sensitive identifiers or string keys in one argument: a
// string literal key, a variable, or a selector chain; call arguments are looked into
// (a hash of a password is still derived from one), but string literals that are the
// message text (contain spaces) are not.
func sensitiveNames(e ast.Expr) []string {
	var out []string
	ast.Inspect(e, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.BasicLit:
			if x.Kind == token.STRING {
				s := strings.Trim(x.Value, "`\"")
				if !strings.ContainsAny(s, " :%") && sensitiveWord.MatchString(s) {
					out = append(out, s)
				}
			}
		case *ast.Ident:
			if sensitiveWord.MatchString(x.Name) {
				out = append(out, x.Name)
			}
		case *ast.SelectorExpr:
			if sensitiveWord.MatchString(x.Sel.Name) {
				out = append(out, x.Sel.Name)
			}
		}
		return true
	})
	return out
}

// exprName flattens a receiver such as s.log or slog.Default() to its identifiers.
func exprName(e ast.Expr) string {
	var parts []string
	ast.Inspect(e, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok {
			parts = append(parts, id.Name)
		}
		return true
	})
	return strings.Join(parts, ".")
}

// TestNoSQLIsBuiltFromStrings: SQL is a constant (hand-written or sqlc) executed with bound
// parameters. A SQL keyword inside a fmt.Sprintf format or a string concatenation is how
// injection starts, so none exists in shipped code outside the generated package.
func TestNoSQLIsBuiltFromStrings(t *testing.T) {
	root := moduleRoot(t)
	sql := regexp.MustCompile(`(?i)\b(select\s.+\sfrom|insert\s+into|update\s+\S+\s+set|delete\s+from|alter\s+table|create\s+table)\b`)
	n := 0
	for _, f := range goFiles(t, root) {
		if strings.Contains(f, "/dbgen/") {
			continue
		}
		fset := token.NewFileSet()
		af, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(af, func(nd ast.Node) bool {
			switch x := nd.(type) {
			case *ast.CallExpr:
				if se, ok := x.Fun.(*ast.SelectorExpr); ok && id(se.X) == "fmt" && strings.HasPrefix(se.Sel.Name, "Sprint") && len(x.Args) > 0 {
					n++
					if lit, ok := x.Args[0].(*ast.BasicLit); ok && sql.MatchString(lit.Value) {
						t.Errorf("%s:%d: SQL inside %s", rel(root, f), fset.Position(x.Pos()).Line, se.Sel.Name)
					}
				}
			case *ast.BinaryExpr:
				if x.Op == token.ADD {
					for _, side := range []ast.Expr{x.X, x.Y} {
						if lit, ok := side.(*ast.BasicLit); ok && lit.Kind == token.STRING && sql.MatchString(lit.Value) {
							// Concatenating constants (a long query split over lines) is fine; a non-literal operand is not.
							if _, bothLit := x.X.(*ast.BasicLit); !bothLit || !isLit(x.Y) {
								t.Errorf("%s:%d: SQL concatenated with a non-constant", rel(root, f), fset.Position(x.Pos()).Line)
							}
						}
					}
				}
			}
			return true
		})
	}
	if n < 20 {
		t.Fatalf("only %d Sprintf calls seen; the scanner is broken", n)
	}
}

func id(e ast.Expr) string {
	if i, ok := e.(*ast.Ident); ok {
		return i.Name
	}
	return ""
}

func isLit(e ast.Expr) bool {
	switch x := e.(type) {
	case *ast.BasicLit:
		return true
	case *ast.BinaryExpr:
		return isLit(x.X) && isLit(x.Y)
	case *ast.ParenExpr:
		return isLit(x.X)
	}
	return false
}
