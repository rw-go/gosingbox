package anytls

import (
	"bytes"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

type writeFuncConn struct {
	net.Conn
	write func([]byte) (int, error)
}

func (c writeFuncConn) Write(p []byte) (int, error) { return c.write(p) }

// Stand in for TLS splitting one write into several ciphertext records.
func splitRecords(wire net.Conn) net.Conn {
	return writeFuncConn{write: func(p []byte) (int, error) {
		total := 0
		for len(p) > 0 {
			n, err := wire.Write(p[:min(len(p), 16406)])
			total += n
			if err != nil {
				return total, err
			}
			p = p[n:]
		}
		return total, nil
	}}
}

func TestRecordBatchBoundaries(t *testing.T) {
	var got bytes.Buffer
	var sizes []int
	wire := &recordConn{Conn: writeFuncConn{write: func(p []byte) (int, error) {
		sizes = append(sizes, len(p))
		return got.Write(p)
	}}}
	conn := &frameTLSConn{Conn: splitRecords(wire), wire: wire}
	var expected bytes.Buffer
	for _, size := range []int{4*16406 + 28, 2 * 16406, 40066, 94000} {
		data := make([]byte, size)
		for i := range data {
			data[i] = byte(i)
		}
		expected.Write(data)
		if err := conn.WriteFrame(data); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got.Bytes(), expected.Bytes()) || wire.pending != nil {
			t.Fatalf("incomplete frame of %d", size)
		}
		if size <= 65535+128 && sizes[len(sizes)-1] != size {
			t.Fatalf("unexpected writes %v", sizes)
		}
		if _, err := conn.Write([]byte("ping")); err != nil {
			t.Fatal(err)
		}
		expected.WriteString("ping")
		if !bytes.Equal(got.Bytes(), expected.Bytes()) || sizes[len(sizes)-1] != 4 {
			t.Fatal("small write delayed")
		}
	}
}

func TestRecordBatchFailure(t *testing.T) {
	for _, failure := range []error{io.ErrShortWrite, net.ErrClosed} {
		for _, size := range []int{4 * 16406, 4*16406 + 28} {
			calls := 0
			wire := &recordConn{Conn: writeFuncConn{write: func(b []byte) (int, error) {
				calls++
				if failure == io.ErrShortWrite {
					return len(b) - 1, nil
				}
				return 0, failure
			}}}
			conn := &frameTLSConn{Conn: splitRecords(wire), wire: wire}
			if err := conn.WriteFrame(make([]byte, size)); !errors.Is(err, failure) {
				t.Fatalf("got %v, want %v", err, failure)
			}
			if _, err := wire.Write([]byte("late")); !errors.Is(err, failure) || calls != 1 || wire.pending != nil {
				t.Fatalf("write after failure: %v, calls %d", err, calls)
			}
		}
	}
}

func TestCloseUnblocksFinalFlush(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	started := make(chan struct{})
	wire := &recordConn{Conn: writeFuncConn{Conn: a, write: func(p []byte) (int, error) {
		close(started)
		return a.Write(p)
	}}}
	conn := &frameTLSConn{Conn: splitRecords(wire), wire: wire}
	done := make(chan error, 1)
	go func() { done <- conn.WriteFrame(make([]byte, 2*16406)) }()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("flush did not start")
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("closed pipe write succeeded")
		}
	case <-time.After(time.Second):
		t.Fatal("flush still blocked")
	}
}
