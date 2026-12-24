package anytls

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
)

// Count actual Go TLS records at the transport. Neither handshake writes
// nor partial application reads should affect this count.
func TestTLSFramePair(t *testing.T) {
	srv := httptest.NewTLSServer(nil)
	defer srv.Close()
	for _, tc := range []struct {
		name                   string
		spare, records, writes int
	}{
		{"aligned", 6, 9, 1}, {"no extra headroom", 0, 10, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, b := net.Pipe()
			defer a.Close()
			defer b.Close()
			a.SetDeadline(time.Now().Add(5 * time.Second))
			b.SetDeadline(time.Now().Add(5 * time.Second))
			var poll bool
			var writes, records int
			wire := &recordConn{Conn: writeFuncConn{Conn: a, write: func(p []byte) (int, error) {
				if poll {
					writes++
					for rest := p; len(rest) > 0; {
						if len(rest) < 5 {
							return 0, io.ErrUnexpectedEOF
						}
						size := 5 + int(binary.BigEndian.Uint16(rest[3:5]))
						if len(rest) < size {
							return 0, io.ErrUnexpectedEOF
						}
						records++
						rest = rest[size:]
					}
				}
				return a.Write(p)
			}}}
			server := tls.Server(wire, &tls.Config{Certificates: srv.TLS.Certificates, DynamicRecordSizingDisabled: true, SessionTicketsDisabled: true, MinVersion: tls.VersionTLS13})
			client := tls.Client(b, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13})
			frame := &frameTLSConn{Conn: server, wire: wire}
			const size = 65535 + 7
			want := make([]byte, 2*size)
			for i := range want {
				want[i] = byte(i * 13)
			}
			first := buf.As(want[:size:size])
			second := buf.NewSize(size + tc.spare)
			defer second.Release()
			second.Resize(tc.spare, 0)
			second.Write(want[size:])
			got := make([]byte, len(want))
			done := make(chan error, 1)
			go func() { _, err := io.ReadFull(client, got); done <- err }()
			if err := server.Handshake(); err != nil {
				t.Fatal(err)
			}
			poll = true
			if err := frame.WriteFramePair(first, second); err != nil {
				t.Fatal(err)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, want) || records != tc.records || writes != tc.writes || wire.pending != nil {
				t.Fatalf("data match %v, records %d, writes %d", bytes.Equal(got, want), records, writes)
			}
		})
	}
}

func TestFramePairFailsClosed(t *testing.T) {
	for _, fail := range []error{io.ErrShortWrite, net.ErrClosed} {
		calls := 0
		wire := &recordConn{Conn: writeFuncConn{write: func(p []byte) (int, error) {
			t.Error("partial batch sent")
			return 0, io.ErrClosedPipe
		}}}
		c := &frameTLSConn{wire: wire, Conn: writeFuncConn{write: func(p []byte) (int, error) {
			calls++
			if calls == 1 {
				return wire.Write(p)
			}
			if fail == io.ErrShortWrite {
				return len(p) - 1, nil
			}
			return 0, fail
		}}}
		if err := c.WriteFramePair(buf.As(make([]byte, 65536)), buf.As(make([]byte, 32768))); !errors.Is(err, fail) {
			t.Fatal(err)
		}
		if _, err := wire.Write([]byte("late")); !errors.Is(err, fail) || wire.pending != nil || c.inFrame.Load() {
			t.Fatalf("after error: %v", err)
		}
	}
}
