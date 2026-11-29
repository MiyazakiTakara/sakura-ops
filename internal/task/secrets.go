package task

import (
	"regexp"
	"strings"
)

// Secret heuristics are deliberately conservative: they exist to stop the obvious mistake of
// pasting a credential into a definition, not to detect secrets in general. A definition must
// never carry secrets at all (docs/14-workflow-engine.md); real secret handling lives
// elsewhere.
//
//   - Input names: split on '-' and '_'; any token in secretNameTokens rejects the input
//     (secret_like_input), e.g. db_password, api-token, ssh_key. Plain words that merely
//     contain such a token as a substring (monkey, keyboard) pass.
//   - Literal strings (with, defaults, enums, when.right): only well-known formats are
//     rejected (secret_like_value): PEM private key headers, JSON Web Tokens, Bearer
//     credentials, GitHub tokens, AWS access key IDs.
var secretNameTokens = map[string]bool{
	"password": true, "passwd": true, "passphrase": true, "secret": true, "secrets": true,
	"token": true, "tokens": true, "key": true, "keys": true, "apikey": true, "privatekey": true,
	"credential": true, "credentials": true,
}

var secretValueRes = []*regexp.Regexp{
	regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`),
	regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`),
	regexp.MustCompile(`(?i)^bearer\s+[A-Za-z0-9._~+/=-]{16,}$`),
	regexp.MustCompile(`^(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}$`),
	regexp.MustCompile(`^github_pat_[A-Za-z0-9_]{30,}$`),
	regexp.MustCompile(`^(AKIA|ASIA)[0-9A-Z]{16}$`),
}

func secretLikeName(name string) bool {
	for _, tok := range strings.FieldsFunc(strings.ToLower(name), func(r rune) bool { return r == '-' || r == '_' }) {
		if secretNameTokens[tok] {
			return true
		}
	}
	return false
}

func secretLikeValue(v any) bool {
	switch x := v.(type) {
	case string:
		return secretLikeString(x)
	case []string:
		for _, s := range x {
			if secretLikeString(s) {
				return true
			}
		}
	}
	return false
}

func secretLikeString(s string) bool {
	for _, re := range secretValueRes {
		if re.MatchString(s) {
			return true
		}
	}
	return false
}
