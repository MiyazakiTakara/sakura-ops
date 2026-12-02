// Package enrolltoken reads the one-time enrollment token on the host: from a file that only its owner can read (never a symbolic
// link), or from a terminal prompt without echo. It never takes the token from an argument or the environment, and it links no network code.
package enrolltoken

import (
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"

	"golang.org/x/term"

	"github.com/MiyazakiTakara/sakura-ops/internal/agentident/secretfile"
)

var tokenRE = regexp.MustCompile(`^enr_[A-Za-z0-9_-]{43}$`)

// ErrShape is returned for text that is not an enrollment token. The text itself is never in the message.
var ErrShape = errors.New("enrolltoken: not an enrollment token (expected enr_ followed by 43 characters)")

// Valid reports whether s has the shape of a token.
func Valid(s string) bool { return tokenRE.MatchString(s) }

// FromFile reads the token from path: a regular file, not a symlink, owned by the current user, mode 0600 or stricter
// (secretfile.ReadPrivate), at most 256 bytes, one line.
func FromFile(path string) (string, error) {
	b, err := secretfile.ReadPrivate(path, 256)
	if err != nil {
		return "", fmt.Errorf("token file: %w", err)
	}
	s := strings.TrimRight(string(b), "\r\n \t")
	if !tokenRE.MatchString(s) {
		return "", ErrShape
	}
	return s, nil
}

// Prompt reads the token from the terminal without echo. It refuses a non-terminal input (a pipe would put the token in a script).
func Prompt(fd int, out *os.File) (string, error) {
	if !term.IsTerminal(fd) {
		return "", errors.New("enrolltoken: no terminal to prompt on; use -token-file")
	}
	fmt.Fprint(out, "Enrollment token (not shown): ")
	b, err := term.ReadPassword(fd)
	fmt.Fprintln(out)
	if err != nil {
		return "", err
	}
	s := strings.TrimSpace(string(b))
	if !tokenRE.MatchString(s) {
		return "", ErrShape
	}
	return s, nil
}
