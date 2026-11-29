package journal

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func dir(t *testing.T) string {
	d := t.TempDir()
	if err := os.Chmod(d, 0o700); err != nil {
		t.Fatal(err)
	}
	return d
}

func TestAppendReplay(t *testing.T) {
	d := dir(t)
	j, recs, err := Open(d)
	if err != nil || len(recs) != 0 {
		t.Fatal(err, recs)
	}
	for _, s := range []string{`{"a":1}`, `{"b":2}`} {
		if err := j.Append([]byte(s)); err != nil {
			t.Fatal(err)
		}
	}
	j.Close()
	j2, recs, err := Open(d)
	if err != nil || len(recs) != 2 || string(recs[1]) != `{"b":2}` {
		t.Fatal(err, recs)
	}
	st, _ := os.Stat(filepath.Join(d, FileName))
	if st.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", st.Mode())
	}
	j2.Close()
}

func TestSecondOpenRefused(t *testing.T) {
	d := dir(t)
	j, _, err := Open(d)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	if _, _, err := Open(d); !errors.Is(err, ErrLocked) {
		t.Fatalf("second open: %v", err)
	}
	j.Close()
	j3, _, err := Open(d)
	if err != nil {
		t.Fatalf("after close: %v", err)
	}
	j3.Close()
}

func TestTornTailTruncated(t *testing.T) {
	for _, cut := range []int{1, 5, 12} { // partial last line at several points
		d := dir(t)
		j, _, _ := Open(d)
		_ = j.Append([]byte(`{"a":1}`))
		_ = j.Append([]byte(`{"b":22222}`))
		j.Close()
		p := filepath.Join(d, FileName)
		st, _ := os.Stat(p)
		if err := os.Truncate(p, st.Size()-int64(cut)); err != nil {
			t.Fatal(err)
		}
		j, recs, err := Open(d)
		if err != nil || len(recs) != 1 {
			t.Fatalf("cut %d: %v %d", cut, err, len(recs))
		}
		if err := j.Append([]byte(`{"c":3}`)); err != nil {
			t.Fatal(err)
		}
		j.Close()
		_, recs, err = Open(d)
		if err != nil || len(recs) != 2 {
			t.Fatalf("after append: %v %d", err, len(recs))
		}
	}
}

func TestMidFileCorruptionFailsClosed(t *testing.T) {
	d := dir(t)
	j, _, _ := Open(d)
	_ = j.Append([]byte(`{"a":1}`))
	_ = j.Append([]byte(`{"b":2}`))
	j.Close()
	p := filepath.Join(d, FileName)
	b, _ := os.ReadFile(p)
	b[len(header)+1+12] ^= 0xff // inside the first record's payload
	_ = os.WriteFile(p, b, 0o600)
	if _, _, err := Open(d); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("got %v", err)
	}
}

func TestBadHeaderAndPermissions(t *testing.T) {
	d := dir(t)
	p := filepath.Join(d, FileName)
	_ = os.WriteFile(p, []byte("garbage\n"), 0o600)
	if _, _, err := Open(d); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("header: %v", err)
	}
	d = dir(t)
	_ = os.WriteFile(filepath.Join(d, FileName), nil, 0o644)
	_ = os.Chmod(filepath.Join(d, FileName), 0o644)
	if _, _, err := Open(d); err == nil {
		t.Fatal("a world-readable journal must be refused")
	}
	d = dir(t)
	_ = os.Symlink("/etc/passwd", filepath.Join(d, FileName))
	if _, _, err := Open(d); err == nil {
		t.Fatal("a symlinked journal must be refused")
	}
}

func TestCompactAndFault(t *testing.T) {
	d := dir(t)
	j, _, _ := Open(d)
	for i := 0; i < 5; i++ {
		_ = j.Append([]byte(`{"x":1}`))
	}
	before := j.Size()
	if err := j.Compact([][]byte{[]byte(`{"live":1}`)}); err != nil {
		t.Fatal(err)
	}
	if j.Size() >= before {
		t.Error("compaction did not shrink")
	}
	if err := j.Append([]byte(`{"after":1}`)); err != nil {
		t.Fatal(err)
	}
	boom := errors.New("boom")
	j.SetFault(func([]byte) error { return boom })
	if err := j.Append([]byte(`{"lost":1}`)); !errors.Is(err, boom) {
		t.Fatal(err)
	}
	j.Close()
	if err := j.Append([]byte(`{}`)); !errors.Is(err, ErrClosed) {
		t.Fatal(err)
	}
	_, recs, err := Open(d)
	if err != nil || len(recs) != 2 || string(recs[0]) != `{"live":1}` {
		t.Fatal(err, recs)
	}
	if err := (&Journal{}).Append(make([]byte, MaxRecordBytes+1)); !errors.Is(err, ErrTooLarge) {
		t.Fatal(err)
	}
}
