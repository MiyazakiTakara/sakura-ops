package passwd

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// fast keeps unit tests quick; the defaults are exercised by TestDefaultParams and BenchmarkHash.
func fast() Params { return Params{MemoryKiB: 64, Time: 1, Threads: 1, SaltLen: 16, KeyLen: 32} }

func newFast(t testing.TB) *Hasher {
	t.Helper()
	h, err := NewHasher(fast(), 2)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestRoundTrip(t *testing.T) {
	t.Parallel()
	h := newFast(t)
	ctx := context.Background()
	enc, err := h.Hash(ctx, "correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(enc, "$argon2id$v=19$m=64,t=1,p=1$") {
		t.Fatalf("unexpected PHC prefix: %q", enc)
	}
	if ok, err := h.Verify(ctx, "correct horse battery", enc); err != nil || !ok {
		t.Fatalf("verify right password: %v, %v", ok, err)
	}
	for _, wrong := range []string{"", "correct horse batterY", "correct horse battery ", strings.Repeat("a", 300)} {
		if ok, err := h.Verify(ctx, wrong, enc); err != nil || ok {
			t.Fatalf("verify %q: %v, %v", wrong, ok, err)
		}
	}
	enc2, _ := h.Hash(ctx, "correct horse battery")
	if enc == enc2 {
		t.Fatal("two hashes of the same password are identical: salt is not random")
	}
}

func TestParseRejectsMalformed(t *testing.T) {
	t.Parallel()
	h := newFast(t)
	good, err := h.Hash(context.Background(), "correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(good, "$") // "", argon2id, v=19, params, salt, key
	join := func(p ...string) string { return strings.Join(p, "$") }
	cases := map[string]string{
		"empty":          "",
		"garbage":        "not a hash",
		"bcrypt":         "$2a$10$abcdefghijklmnopqrstuuabcdefghijklmnopqrstuvwxyz01234",
		"argon2i":        join("", "argon2i", parts[2], parts[3], parts[4], parts[5]),
		"argon2d":        join("", "argon2d", parts[2], parts[3], parts[4], parts[5]),
		"old version":    join("", "argon2id", "v=16", parts[3], parts[4], parts[5]),
		"no version":     join("", "argon2id", parts[3], parts[4], parts[5]),
		"missing hash":   join("", "argon2id", parts[2], parts[3], parts[4]),
		"extra field":    good + "$x",
		"param order":    join("", "argon2id", parts[2], "t=1,m=64,p=1", parts[4], parts[5]),
		"missing param":  join("", "argon2id", parts[2], "m=64,t=1", parts[4], parts[5]),
		"extra param":    join("", "argon2id", parts[2], "m=64,t=1,p=1,x=1", parts[4], parts[5]),
		"leading zero":   join("", "argon2id", parts[2], "m=064,t=1,p=1", parts[4], parts[5]),
		"negative":       join("", "argon2id", parts[2], "m=-64,t=1,p=1", parts[4], parts[5]),
		"zero time":      join("", "argon2id", parts[2], "m=64,t=0,p=1", parts[4], parts[5]),
		"zero threads":   join("", "argon2id", parts[2], "m=64,t=1,p=0", parts[4], parts[5]),
		"huge memory":    join("", "argon2id", parts[2], "m=4194304,t=1,p=1", parts[4], parts[5]),
		"huge time":      join("", "argon2id", parts[2], "m=64,t=4000000000,p=1", parts[4], parts[5]),
		"huge threads":   join("", "argon2id", parts[2], "m=64,t=1,p=255", parts[4], parts[5]),
		"overflow":       join("", "argon2id", parts[2], "m=99999999999999999999,t=1,p=1", parts[4], parts[5]),
		"padded base64":  join("", "argon2id", parts[2], parts[3], parts[4]+"=", parts[5]),
		"bad base64":     join("", "argon2id", parts[2], parts[3], "!!!!", parts[5]),
		"short salt":     join("", "argon2id", parts[2], parts[3], "AAAA", parts[5]),
		"short key":      join("", "argon2id", parts[2], parts[3], parts[4], "AAAA"),
		"too long":       good + strings.Repeat("A", 600),
		"nul":            good[:len(good)-1] + "\x00",
		"empty salt":     join("", "argon2id", parts[2], parts[3], "", parts[5]),
		"memory < 8p":    join("", "argon2id", parts[2], "m=4,t=1,p=1", parts[4], parts[5]),
		"whitespace":     " " + good,
		"trailing space": good + " ",
	}
	for name, enc := range cases {
		if _, _, _, err := Parse(enc); !errors.Is(err, ErrMalformedHash) {
			t.Errorf("%s: Parse err = %v, want ErrMalformedHash", name, err)
		}
		if ok, err := h.Verify(context.Background(), "correct horse battery", enc); ok || !errors.Is(err, ErrMalformedHash) {
			t.Errorf("%s: Verify = %v, %v", name, ok, err)
		}
	}
	if _, _, _, err := Parse(good); err != nil {
		t.Fatalf("control: good hash rejected: %v", err)
	}
}

func TestVerifyUsesStoredParams(t *testing.T) {
	t.Parallel()
	weak, err := NewHasher(Params{MemoryKiB: 64, Time: 1, Threads: 1, SaltLen: 16, KeyLen: 32}, 1)
	if err != nil {
		t.Fatal(err)
	}
	strong, err := NewHasher(Params{MemoryKiB: 128, Time: 2, Threads: 1, SaltLen: 16, KeyLen: 32}, 1)
	if err != nil {
		t.Fatal(err)
	}
	enc, _ := weak.Hash(context.Background(), "correct horse battery")
	if ok, err := strong.Verify(context.Background(), "correct horse battery", enc); err != nil || !ok {
		t.Fatalf("verify across parameter change: %v, %v", ok, err)
	}
	if !strong.NeedsRehash(enc) || weak.NeedsRehash(enc) || !weak.NeedsRehash("junk") {
		t.Fatal("NeedsRehash wrong")
	}
}

func TestParamsValidate(t *testing.T) {
	t.Parallel()
	if err := DefaultParams().Validate(); err != nil {
		t.Fatalf("defaults invalid: %v", err)
	}
	bad := []Params{
		{MemoryKiB: 0, Time: 1, Threads: 1, SaltLen: 16, KeyLen: 32},
		{MemoryKiB: maxMemoryKiB + 1, Time: 1, Threads: 1, SaltLen: 16, KeyLen: 32},
		{MemoryKiB: 64, Time: 0, Threads: 1, SaltLen: 16, KeyLen: 32},
		{MemoryKiB: 64, Time: 1, Threads: 0, SaltLen: 16, KeyLen: 32},
		{MemoryKiB: 64, Time: 1, Threads: 1, SaltLen: 4, KeyLen: 32},
		{MemoryKiB: 64, Time: 1, Threads: 1, SaltLen: 16, KeyLen: 4},
	}
	for i, p := range bad {
		if _, err := NewHasher(p, 1); err == nil {
			t.Errorf("case %d: invalid params accepted", i)
		}
	}
}

// TestDefaultParams pins the documented defaults (docs/dev/auth.md) so that a
// change is a conscious edit of code, docs and this test.
func TestDefaultParams(t *testing.T) {
	t.Parallel()
	want := Params{MemoryKiB: 65536, Time: 3, Threads: 2, SaltLen: 16, KeyLen: 32}
	if got := DefaultParams(); got != want {
		t.Fatalf("DefaultParams = %+v, want %+v (update docs/dev/auth.md too)", got, want)
	}
}

func TestPolicy(t *testing.T) {
	t.Parallel()
	ok := []string{"correct horse battery", strings.Repeat("a", 12), "zażółć gęślą jaźń", strings.Repeat("x", MaxBytes)}
	for _, p := range ok {
		if err := CheckPolicy(p, "alice"); err != nil {
			t.Errorf("%q rejected: %v", p, err)
		}
	}
	bad := map[string]struct {
		pw   string
		user string
		want error
	}{
		"short":    {"short", "alice", ErrTooShort},
		"11 chars": {strings.Repeat("a", 11), "alice", ErrTooShort},
		"empty":    {"", "alice", ErrTooShort},
		"too long": {strings.Repeat("a", MaxBytes+1), "alice", ErrTooLong},
		"nul":      {"correct horse\x00battery", "alice", ErrNUL},
		"bad utf8": {"correct horse \xff\xfe battery", "alice", ErrNotUTF8},
		"username": {"Alice-Example", "alice-example", ErrSameUser},
	}
	for name, c := range bad {
		if err := CheckPolicy(c.pw, c.user); !errors.Is(err, c.want) {
			t.Errorf("%s: err = %v, want %v", name, err, c.want)
		}
	}
	if Acceptable("a\x00b") || Acceptable(strings.Repeat("a", MaxBytes+1)) || !Acceptable("fine") {
		t.Fatal("Acceptable wrong")
	}
}

func TestConcurrencyBound(t *testing.T) {
	t.Parallel()
	h, err := NewHasher(fast(), 1)
	if err != nil {
		t.Fatal(err)
	}
	h.sem <- struct{}{} // occupy the only slot
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := h.Hash(ctx, "correct horse battery"); !errors.Is(err, ErrBusy) {
		t.Fatalf("Hash with busy hasher: %v", err)
	}
	enc, _ := newFast(t).Hash(context.Background(), "correct horse battery")
	if _, err := h.Verify(ctx, "x", enc); !errors.Is(err, ErrBusy) {
		t.Fatalf("Verify with busy hasher: %v", err)
	}
	<-h.sem
}

func FuzzParse(f *testing.F) {
	h, _ := NewHasher(fast(), 1)
	good, _ := h.Hash(context.Background(), "correct horse battery")
	for _, s := range []string{good, "", "$", "$argon2id$v=19$m=64,t=1,p=1$AAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAA", "$$$$$", "$argon2id$v=19$m=,t=,p=$$"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		p, salt, key, err := Parse(s)
		if err != nil {
			if !errors.Is(err, ErrMalformedHash) {
				t.Fatalf("unexpected error type: %v", err)
			}
			return
		}
		// Accepted input must be within the bounds that protect the hub.
		if p.Validate() != nil || int(p.SaltLen) != len(salt) || int(p.KeyLen) != len(key) {
			t.Fatalf("accepted out-of-bounds hash %q: %+v", s, p)
		}
		if p.MemoryKiB > maxMemoryKiB || p.Time > maxTime {
			t.Fatalf("accepted unbounded cost: %+v", p)
		}
	})
}

// BenchmarkHash documents the cost of the default parameters
// (go test -bench Hash -benchtime 5x ./internal/passwd); results in docs/dev/auth.md.
func BenchmarkHash(b *testing.B) {
	h, err := NewHasher(DefaultParams(), 1)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := h.Hash(context.Background(), "correct horse battery"); err != nil {
			b.Fatal(err)
		}
	}
}
