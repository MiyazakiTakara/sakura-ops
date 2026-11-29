// Package passwd hashes and verifies local passwords with Argon2id and applies
// the password policy.
//
// Hashes are PHC strings ("$argon2id$v=19$m=...,t=...,p=...$salt$hash", unpadded
// standard base64) that carry their own parameters, so the defaults can be raised
// later without invalidating stored hashes. Verification compares in constant
// time and bounds the parameters it accepts from a stored string, so a corrupted
// or hostile row cannot make the hub allocate gigabytes.
package passwd

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

// Policy limits. MaxBytes bounds the hashing input (cost and memory), MinRunes
// is the minimum number of characters.
const (
	MinRunes = 12
	MaxBytes = 256
)

// Bounds applied to parameters parsed from a stored hash (and to configured ones).
const (
	maxMemoryKiB = 256 * 1024
	maxTime      = 10
	maxThreads   = 16
	minSaltLen   = 8
	maxSaltLen   = 64
	minKeyLen    = 16
	maxKeyLen    = 64
	maxEncoded   = 512
)

// Params are the Argon2id cost parameters.
type Params struct {
	MemoryKiB uint32 // m
	Time      uint32 // t
	Threads   uint8  // p
	SaltLen   uint32
	KeyLen    uint32
}

// DefaultParams is RFC 9106 section 4 "second recommended option" reduced to p=2:
// 64 MiB, 3 passes. Measured cost is in docs/dev/auth.md (BenchmarkHash).
func DefaultParams() Params {
	return Params{MemoryKiB: 64 * 1024, Time: 3, Threads: 2, SaltLen: 16, KeyLen: 32}
}

// Validate rejects parameters outside the safe range.
func (p Params) Validate() error {
	switch {
	case p.MemoryKiB < 8*uint32(p.Threads) || p.MemoryKiB > maxMemoryKiB:
		return errors.New("passwd: memory out of range")
	case p.Time < 1 || p.Time > maxTime:
		return errors.New("passwd: time out of range")
	case p.Threads < 1 || p.Threads > maxThreads:
		return errors.New("passwd: threads out of range")
	case p.SaltLen < minSaltLen || p.SaltLen > maxSaltLen:
		return errors.New("passwd: salt length out of range")
	case p.KeyLen < minKeyLen || p.KeyLen > maxKeyLen:
		return errors.New("passwd: key length out of range")
	}
	return nil
}

// Errors are sentinels; messages never contain the password or the hash.
var (
	ErrMalformedHash = errors.New("passwd: malformed password hash")
	ErrBusy          = errors.New("passwd: too many concurrent hash operations")
)

// Policy errors.
var (
	ErrTooShort = fmt.Errorf("password must have at least %d characters", MinRunes)
	ErrTooLong  = fmt.Errorf("password must not exceed %d bytes", MaxBytes)
	ErrNUL      = errors.New("password must not contain NUL")
	ErrNotUTF8  = errors.New("password must be valid UTF-8")
	ErrSameUser = errors.New("password must differ from the username")
)

// CheckPolicy validates a new password. username may be empty.
func CheckPolicy(password, username string) error {
	switch {
	case len(password) > MaxBytes:
		return ErrTooLong
	case strings.ContainsRune(password, 0):
		return ErrNUL
	case !utf8.ValidString(password):
		return ErrNotUTF8
	case utf8.RuneCountInString(password) < MinRunes:
		return ErrTooShort
	case username != "" && strings.EqualFold(password, username):
		return ErrSameUser
	}
	return nil
}

// Acceptable reports whether a presented password may be hashed at all. It is
// the cheap pre-check for login: oversized or NUL-bearing input is never hashed.
func Acceptable(password string) bool {
	return len(password) <= MaxBytes && !strings.ContainsRune(password, 0)
}

// Hasher hashes and verifies with bounded concurrency: each Argon2id run holds
// up to MemoryKiB of memory, so unbounded parallel logins would be a memory DoS.
type Hasher struct {
	params Params
	sem    chan struct{}
}

// NewHasher validates params and limits concurrent operations to maxConcurrent
// (values below 1 mean 1).
func NewHasher(p Params, maxConcurrent int) (*Hasher, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	if maxConcurrent < 1 {
		maxConcurrent = 1
	}
	return &Hasher{params: p, sem: make(chan struct{}, maxConcurrent)}, nil
}

// Params returns the parameters used for new hashes.
func (h *Hasher) Params() Params { return h.params }

func (h *Hasher) acquire(ctx context.Context) error {
	select {
	case h.sem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("%w: %v", ErrBusy, ctx.Err())
	}
}

func (h *Hasher) release() { <-h.sem }

// Hash returns the PHC string for password. The policy is NOT checked here.
func (h *Hasher) Hash(ctx context.Context, password string) (string, error) {
	if err := h.acquire(ctx); err != nil {
		return "", err
	}
	defer h.release()
	salt := make([]byte, h.params.SaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("passwd: read random salt: %w", err)
	}
	key := argon2.IDKey([]byte(password), salt, h.params.Time, h.params.MemoryKiB, h.params.Threads, h.params.KeyLen)
	return encode(h.params, salt, key), nil
}

// Verify checks password against an encoded hash in constant time. It returns
// ErrMalformedHash for an unparsable or out-of-bounds hash, (false, nil) for a
// wrong password.
func (h *Hasher) Verify(ctx context.Context, password, encoded string) (bool, error) {
	p, salt, want, err := Parse(encoded)
	if err != nil {
		return false, err
	}
	if err := h.acquire(ctx); err != nil {
		return false, err
	}
	defer h.release()
	got := argon2.IDKey([]byte(password), salt, p.Time, p.MemoryKiB, p.Threads, uint32(len(want)))
	return subtle.ConstantTimeCompare(got, want) == 1, nil
}

// NeedsRehash reports whether a stored hash uses weaker parameters than the
// current ones (for a later rehash-on-login).
func (h *Hasher) NeedsRehash(encoded string) bool {
	p, _, want, err := Parse(encoded)
	if err != nil {
		return true
	}
	c := h.params
	return p.MemoryKiB < c.MemoryKiB || p.Time < c.Time || p.Threads < c.Threads || uint32(len(want)) < c.KeyLen
}

func encode(p Params, salt, key []byte) string {
	b64 := base64.RawStdEncoding
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, p.MemoryKiB, p.Time, p.Threads, b64.EncodeToString(salt), b64.EncodeToString(key))
}

// Parse decodes and bounds-checks a PHC string. It is strict: only argon2id,
// version 19, exactly the parameters m,t,p in that order, unpadded standard base64.
func Parse(encoded string) (Params, []byte, []byte, error) {
	bad := func() (Params, []byte, []byte, error) { return Params{}, nil, nil, ErrMalformedHash }
	if len(encoded) == 0 || len(encoded) > maxEncoded {
		return bad()
	}
	parts := strings.Split(encoded, "$")
	// "" "argon2id" "v=19" "m=..,t=..,p=.." salt hash
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" || parts[2] != "v=19" {
		return bad()
	}
	var p Params
	kv := strings.Split(parts[3], ",")
	if len(kv) != 3 {
		return bad()
	}
	vals := [3]uint64{}
	for i, name := range [3]string{"m", "t", "p"} {
		v, ok := strings.CutPrefix(kv[i], name+"=")
		if !ok || v == "" || (len(v) > 1 && v[0] == '0') {
			return bad()
		}
		n, err := strconv.ParseUint(v, 10, 32)
		if err != nil {
			return bad()
		}
		vals[i] = n
	}
	if vals[2] > maxThreads {
		return bad()
	}
	p.MemoryKiB, p.Time, p.Threads = uint32(vals[0]), uint32(vals[1]), uint8(vals[2])
	b64 := base64.RawStdEncoding.Strict()
	salt, err := b64.DecodeString(parts[4])
	if err != nil {
		return bad()
	}
	key, err := b64.DecodeString(parts[5])
	if err != nil {
		return bad()
	}
	p.SaltLen, p.KeyLen = uint32(len(salt)), uint32(len(key))
	if p.Validate() != nil {
		return bad()
	}
	return p, salt, key, nil
}
