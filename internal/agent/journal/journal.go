// Package journal is the agent's local durable journal: an append-only record log in the state directory.
//
// Why not an embedded database: the agent needs one ordered log of small state transitions, replayed at start. An
// append-only file with fsync after every record needs no dependency (no new supply-chain surface in a binary that
// runs on every host), has crash behaviour that fits in this file, and is easy to test by truncating it.
//
// File format (journal.log, mode 0600): a first line "sakuraops-journal v1", then one record per line:
//
//	<crc32-ieee of the JSON, 8 lower-case hex digits> <space> <compact JSON object> <LF>
//
// Durability: Append writes the whole line with one write(2), then fsync(2)s the file; it returns only after fsync
// succeeded. A crash can leave one torn LAST line (a partial write, or a line whose CRC fails): Open truncates it
// (the record was never acknowledged to anybody, because Append had not returned). A bad record that is NOT the last
// one is corruption, not a torn write: Open fails closed with ErrCorrupt and the agent does not start. Compact
// rewrites the live records to journal.log.tmp, fsyncs it, renames it over journal.log and fsyncs the directory.
//
// One agent per state directory: Open takes an exclusive, non-blocking flock(2) on journal.lock (a separate file,
// so that the rename in Compact never drops the lock). The lock lives as long as the process or Close.
package journal

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"sync"
	"syscall"
)

const (
	// FileName and LockName are the names inside the state directory.
	FileName = "journal.log"
	LockName = "journal.lock"
	header   = "sakuraops-journal v1"
	// MaxRecordBytes bounds one record (the replay refuses a longer line).
	MaxRecordBytes = 64 << 10
)

var (
	// ErrLocked: another process holds the state directory.
	ErrLocked = errors.New("journal: state directory is locked by another agent")
	// ErrCorrupt: a record that is not the last one fails its CRC or does not parse, or the header is wrong.
	ErrCorrupt = errors.New("journal: corrupt record")
	// ErrClosed: the journal was closed.
	ErrClosed = errors.New("journal: closed")
	// ErrTooLarge: a record exceeds MaxRecordBytes.
	ErrTooLarge = errors.New("journal: record too large")
)

// Journal is an open journal. It is safe for concurrent use; appends are serialised.
type Journal struct {
	mu     sync.Mutex
	dir    string
	f      *os.File
	lock   *os.File
	size   int64
	closed bool
	// fault, when set (tests), is called before every Append with the payload; a non-nil error aborts the append
	// before anything is written (a crash before persistence).
	fault func(payload []byte) error
}

// Open creates or opens the journal in dir (which must already exist and be a safe directory: the caller checks
// ownership and mode). It returns the replayed raw payloads in order. A torn last line is truncated.
func Open(dir string) (*Journal, [][]byte, error) {
	lock, err := os.OpenFile(filepath.Join(dir, LockName), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, nil, fmt.Errorf("journal: open lock: %w", err)
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		lock.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, nil, ErrLocked
		}
		return nil, nil, fmt.Errorf("journal: flock: %w", err)
	}
	j := &Journal{dir: dir, lock: lock}
	payloads, err := j.openFile()
	if err != nil {
		lock.Close()
		return nil, nil, err
	}
	return j, payloads, nil
}

func (j *Journal) path() string { return filepath.Join(j.dir, FileName) }

func (j *Journal) openFile() ([][]byte, error) {
	p := j.path()
	f, err := os.OpenFile(p, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, fmt.Errorf("journal: open: %w", err)
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0o077 != 0 {
		f.Close()
		return nil, fmt.Errorf("journal: %s must be a regular file with mode 0600", FileName)
	}
	data, err := io.ReadAll(io.LimitReader(f, 1<<40))
	if err != nil {
		f.Close()
		return nil, err
	}
	payloads, good, err := parse(data)
	if err != nil {
		f.Close()
		return nil, err
	}
	if good == 0 { // new file (or only a torn header): write the header durably
		if err := f.Truncate(0); err != nil {
			f.Close()
			return nil, err
		}
		if _, err := f.WriteAt([]byte(header+"\n"), 0); err != nil {
			f.Close()
			return nil, err
		}
		good = int64(len(header) + 1)
		if err := f.Sync(); err != nil {
			f.Close()
			return nil, err
		}
		if err := syncDir(j.dir); err != nil {
			f.Close()
			return nil, err
		}
	} else if good < int64(len(data)) { // torn tail
		if err := f.Truncate(good); err != nil {
			f.Close()
			return nil, err
		}
		if err := f.Sync(); err != nil {
			f.Close()
			return nil, err
		}
	}
	if _, err := f.Seek(good, io.SeekStart); err != nil {
		f.Close()
		return nil, err
	}
	j.f, j.size = f, good
	return payloads, nil
}

// parse returns the payloads, and the byte length of the valid prefix. A bad or partial LAST line is dropped; a
// bad line followed by more data is ErrCorrupt.
func parse(data []byte) ([][]byte, int64, error) {
	if len(data) == 0 {
		return nil, 0, nil
	}
	hl := []byte(header + "\n")
	if !bytes.HasPrefix(data, hl) {
		if bytes.HasPrefix(hl, data) { // torn header on a new file
			return nil, 0, nil
		}
		return nil, 0, fmt.Errorf("%w: bad header", ErrCorrupt)
	}
	off := int64(len(hl))
	var out [][]byte
	rest := data[len(hl):]
	r := bufio.NewReaderSize(bytes.NewReader(rest), 1<<16)
	for {
		line, err := r.ReadBytes('\n')
		if err == io.EOF {
			// no trailing LF: torn last line (or nothing left)
			return out, off, nil
		}
		if err != nil {
			return nil, 0, err
		}
		payload, ok := decodeLine(line[:len(line)-1])
		if !ok {
			if _, perr := r.Peek(1); perr == io.EOF { // last line, bad CRC: torn
				return out, off, nil
			}
			return nil, 0, fmt.Errorf("%w: at byte %d", ErrCorrupt, off)
		}
		out = append(out, payload)
		off += int64(len(line))
	}
}

func decodeLine(line []byte) ([]byte, bool) {
	if len(line) < 10 || line[8] != ' ' || len(line)-9 > MaxRecordBytes {
		return nil, false
	}
	var sum [4]byte
	if _, err := hex.Decode(sum[:], line[:8]); err != nil {
		return nil, false
	}
	payload := line[9:]
	want := uint32(sum[0])<<24 | uint32(sum[1])<<16 | uint32(sum[2])<<8 | uint32(sum[3])
	if crc32.ChecksumIEEE(payload) != want {
		return nil, false
	}
	return append([]byte(nil), payload...), true
}

func encodeLine(payload []byte) []byte {
	sum := crc32.ChecksumIEEE(payload)
	line := make([]byte, 0, len(payload)+10)
	line = append(line, fmt.Sprintf("%08x ", sum)...)
	line = append(line, payload...)
	return append(line, '\n')
}

// Append durably adds one record (compact JSON without a newline). It returns after fsync.
func (j *Journal) Append(payload []byte) error {
	if len(payload) > MaxRecordBytes || bytes.IndexByte(payload, '\n') >= 0 {
		return ErrTooLarge
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.closed {
		return ErrClosed
	}
	if j.fault != nil {
		if err := j.fault(payload); err != nil {
			return err
		}
	}
	line := encodeLine(payload)
	n, err := j.f.Write(line)
	if err != nil || n != len(line) {
		// Undo a partial write so the file stays well formed; if that fails the next Open truncates it.
		_ = j.f.Truncate(j.size)
		_, _ = j.f.Seek(j.size, io.SeekStart)
		if err == nil {
			err = io.ErrShortWrite
		}
		return fmt.Errorf("journal: write: %w", err)
	}
	if err := j.f.Sync(); err != nil {
		return fmt.Errorf("journal: fsync: %w", err)
	}
	j.size += int64(n)
	return nil
}

// Size is the current length of the journal file in bytes.
func (j *Journal) Size() int64 {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.size
}

// Compact atomically replaces the journal by the given records (the live state).
func (j *Journal) Compact(payloads [][]byte) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.closed {
		return ErrClosed
	}
	tmp := j.path() + ".tmp"
	_ = os.Remove(tmp)
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return fmt.Errorf("journal: compact: %w", err)
	}
	var size int64
	w := bufio.NewWriter(f)
	write := func(b []byte) error { n, err := w.Write(b); size += int64(n); return err }
	if err := write([]byte(header + "\n")); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	for _, p := range payloads {
		if err := write(encodeLine(p)); err != nil {
			f.Close()
			os.Remove(tmp)
			return err
		}
	}
	if err := w.Flush(); err == nil {
		err = f.Sync()
		if err != nil {
			f.Close()
			os.Remove(tmp)
			return err
		}
	} else {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, j.path()); err != nil {
		f.Close()
		os.Remove(tmp)
		return fmt.Errorf("journal: compact rename: %w", err)
	}
	if err := syncDir(j.dir); err != nil {
		f.Close()
		return err
	}
	_ = j.f.Close()
	j.f, j.size = f, size // f is positioned at its end
	return nil
}

// Close releases the file and the directory lock. Idempotent.
func (j *Journal) Close() error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.closed {
		return nil
	}
	j.closed = true
	err := j.f.Close()
	if e := j.lock.Close(); err == nil { // closing the descriptor drops the flock
		err = e
	}
	return err
}

// SetFault installs a failure injector (tests only; the agent binary never calls it).
func (j *Journal) SetFault(f func(payload []byte) error) {
	j.mu.Lock()
	j.fault = f
	j.mu.Unlock()
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
