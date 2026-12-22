package shadowio

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"io"
	"net"
	"os"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func tcpPair(t *testing.T) (*net.TCPConn, *net.TCPConn) {
	t.Helper()
	l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	check(t, err)
	defer l.Close()
	a, err := net.DialTCP("tcp4", nil, l.Addr().(*net.TCPAddr))
	check(t, err)
	t.Cleanup(func() { a.Close() })
	b, err := l.AcceptTCP()
	check(t, err)
	t.Cleanup(func() { b.Close() })
	check(t, b.SetReadBuffer(256<<10))
	check(t, a.SetDeadline(time.Now().Add(4*time.Second)))
	check(t, b.SetDeadline(time.Now().Add(4*time.Second)))
	return a, b
}

func lowWater(t *testing.T, c *net.TCPConn) int {
	t.Helper()
	raw, err := c.SyscallConn()
	check(t, err)
	var n int
	var inner error
	check(t, raw.Control(func(fd uintptr) {
		n, inner = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVLOWAT)
	}))
	check(t, inner)
	return n
}

func waitWater(t *testing.T, c *net.TCPConn, want int) {
	t.Helper()
	limit := time.Now().Add(time.Second)
	for {
		got := lowWater(t, c)
		if got == want {
			return
		}
		if time.Now().After(limit) {
			t.Fatalf("SO_RCVLOWAT = %d, want %d", got, want)
		}
		time.Sleep(time.Millisecond)
	}
}

type wrappedReader struct {
	io.Reader
	replaceable bool
	n           int
}

func (r *wrappedReader) Upstream() any           { return r.Reader }
func (r *wrappedReader) ReaderReplaceable() bool { return r.replaceable }
func (r *wrappedReader) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	r.n += n
	return n, err
}

func TestPayloadBoundaries(t *testing.T) {
	for _, test := range []string{"split", "close", "truncated", "timeout", "pipelined"} {
		t.Run(test, func(t *testing.T) {
			a, b := tcpPair(t)
			in := bytes.Repeat([]byte{0x5e}, 65535+Overhead)
			out := make([]byte, len(in))
			_, err := a.Write(in[:700])
			check(t, err)
			r := payloadReader{enabled: true}
			done := make(chan error, 1)
			go func() { done <- r.readFull(&wrappedReader{Reader: b, replaceable: true}, out) }()
			waitWater(t, b, len(in)-700)
			switch test {
			case "close":
				check(t, b.Close())
			case "timeout":
				check(t, b.SetReadDeadline(time.Now().Add(5*time.Millisecond)))
			case "truncated":
				check(t, a.CloseWrite())
			case "pipelined":
				_, err = a.Write(append(in[700:], 42))
				check(t, err)
			default:
				_, err = a.Write(in[700 : len(in)-1])
				check(t, err)
				time.Sleep(2 * time.Millisecond)
				_, err = a.Write(in[len(in)-1:])
				check(t, err)
			}
			select {
			case err = <-done:
			case <-time.After(2 * time.Second):
				t.Fatal("read blocked")
			}
			if test != "close" && lowWater(t, b) != 1 {
				t.Fatal("low-water mark leaked")
			}
			switch test {
			case "close":
				if !errors.Is(err, net.ErrClosed) {
					t.Fatal(err)
				}
			case "truncated":
				if err != io.ErrUnexpectedEOF {
					t.Fatal(err)
				}
			case "timeout":
				if !errors.Is(err, os.ErrDeadlineExceeded) {
					t.Fatal(err)
				}
			default:
				check(t, err)
				if !bytes.Equal(in, out) {
					t.Fatal("wrong payload")
				}
				if test != "pipelined" {
					_, err = a.Write([]byte{42})
					check(t, err)
				}
				_, err = io.ReadFull(b, out[:1])
				check(t, err)
				if out[0] != 42 {
					t.Fatal("lost following byte")
				}
			}
		})
	}
}

func TestPayloadFallback(t *testing.T) {
	for _, test := range []string{"disabled", "small", "counted", "custom", "limited"} {
		t.Run(test, func(t *testing.T) {
			a, b := tcpPair(t)
			r := payloadReader{enabled: test != "disabled"}
			size := minPayload + Overhead
			switch test {
			case "small":
				size--
			case "custom":
				raw, err := b.SyscallConn()
				check(t, err)
				var inner error
				check(t, raw.Control(func(fd uintptr) { inner = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVLOWAT, 7) }))
				check(t, inner)
			case "limited":
				check(t, b.SetReadBuffer(16<<10))
			}
			original := lowWater(t, b)
			src := &wrappedReader{Reader: b, replaceable: test != "counted"}
			in := bytes.Repeat([]byte{23}, size)
			out := make([]byte, size)
			_, err := a.Write(in)
			check(t, err)
			check(t, r.readFull(src, out))
			if src.n != size || r.socket != nil || !bytes.Equal(in, out) || lowWater(t, b) != original {
				t.Fatal("unexpected bypass or socket change")
			}
		})
	}
}

// Use a nonblocking pipe to deliver a prefix and reject SO_RCVLOWAT.
type pipeRaw struct {
	syscall.RawConn
	fd int
}

func (p pipeRaw) Read(f func(uintptr) bool) error {
	if !f(uintptr(p.fd)) {
		return errors.New("unexpected poll on pipe")
	}
	return nil
}

func TestPayloadUnsupportedOption(t *testing.T) {
	a, b := tcpPair(t)
	var pipe [2]int
	check(t, unix.Pipe2(pipe[:], unix.O_NONBLOCK|unix.O_CLOEXEC))
	defer unix.Close(pipe[0])
	defer unix.Close(pipe[1])
	s, _ := newPayloadSocket(b)
	if s == nil {
		t.Fatal("socket not usable")
	}
	s.raw = pipeRaw{s.raw, pipe[0]}
	r := payloadReader{enabled: true, socket: s}
	in := bytes.Repeat([]byte{4}, minPayload+Overhead)
	in[0] = 51
	_, err := unix.Write(pipe[1], in[:12])
	check(t, err)
	_, err = a.Write(in[12:])
	check(t, err)
	out := make([]byte, len(in))
	check(t, r.readFull(b, out))
	if !s.disabled || !bytes.Equal(in, out) || lowWater(t, b) != 1 {
		t.Fatal("failed to resume at prefix boundary")
	}
}

func TestPayloadAuthentication(t *testing.T) {
	for _, test := range []string{"valid", "bad-length", "bad-body"} {
		t.Run(test, func(t *testing.T) {
			a, b := tcpPair(t)
			block, err := aes.NewCipher(make([]byte, 32))
			check(t, err)
			gcm, err := cipher.NewGCM(block)
			check(t, err)
			var wire bytes.Buffer
			w := NewWriter(&wire, gcm, nil, 65535)
			in := bytes.Repeat([]byte{42}, 65536)
			_, err = w.Write(in)
			check(t, err)
			switch test {
			case "bad-length":
				wire.Bytes()[0] ^= 1
			case "bad-body":
				wire.Bytes()[100] ^= 1
			}
			_, err = a.Write(wire.Bytes())
			check(t, err)
			r := NewReader(b, gcm)
			r.EnableDynamicLowWater()
			out := make([]byte, len(in))
			n, err := io.ReadFull(r, out)
			if test == "valid" {
				check(t, err)
				if !bytes.Equal(in, out) {
					t.Fatal("roundtrip")
				}
			} else if n != 0 || err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("invalid input returned n=%d err=%v", n, err)
			}
			if (test == "bad-length") != (r.payload.socket == nil) || lowWater(t, b) != 1 {
				t.Fatal("unexpected low-water path")
			}
		})
	}
}

func TestPayloadReceiveBufferGrowth(t *testing.T) {
	_, b := tcpPair(t)
	check(t, b.SetReadBuffer(32<<10))
	r := payloadReader{enabled: true}
	if r.selectSocket(b) != nil || !r.enabled {
		t.Fatal("small buffer must defer activation")
	}
	check(t, b.SetReadBuffer(256<<10))
	for i := 1; i < bufferCheckInterval; i++ {
		if r.selectSocket(b) != nil {
			t.Fatal("rechecked too early")
		}
	}
	if r.selectSocket(b) == nil {
		t.Fatal("missed receive buffer growth")
	}
}

func TestPayloadResetFailureClosesSocket(t *testing.T) {
	a, b := tcpPair(t)
	s, _ := newPayloadSocket(b)
	if s == nil {
		t.Fatal("socket not usable")
	}
	s.reset = func(uintptr) { s.resetErr = unix.EPERM }
	body := make([]byte, minPayload+Overhead)
	done := make(chan error, 1)
	go func() { done <- s.readFull(body) }()
	waitWater(t, b, len(body))
	_, err := a.Write(make([]byte, len(body)))
	check(t, err)
	if err := <-done; !errors.Is(err, unix.EPERM) {
		t.Fatalf("reset error = %v", err)
	}
	if _, err = b.Read(body[:1]); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("socket left usable after reset failure: %v", err)
	}
}

func TestPayloadConcurrentSockets(t *testing.T) {
	for i := 0; i < 8; i++ {
		t.Run(string(rune('a'+i)), func(t *testing.T) {
			a, b := tcpPair(t)
			data := bytes.Repeat([]byte{byte(i + 1)}, 65535+Overhead)
			t.Parallel()
			done := make(chan error, 1)
			go func() {
				for n := 0; n < 12; n++ {
					for pos := 0; pos < len(data); {
						end := pos + 4093
						if end > len(data) {
							end = len(data)
						}
						if _, err := a.Write(data[pos:end]); err != nil {
							done <- err
							return
						}
						pos = end
					}
					if _, err := a.Write([]byte{byte(n)}); err != nil {
						done <- err
						return
					}
				}
				done <- a.CloseWrite()
			}()
			r := payloadReader{enabled: true}
			got := make([]byte, len(data))
			for n := 0; n < 12; n++ {
				check(t, r.readFull(b, got))
				if !bytes.Equal(got, data) || lowWater(t, b) != 1 {
					t.Fatal("bad payload or leaked mark")
				}
				check(t, r.readFull(b, got[:1]))
				if got[0] != byte(n) {
					t.Fatal("bad following byte")
				}
			}
			check(t, <-done)
			if err := r.readFull(b, got); err != io.EOF {
				t.Fatalf("want clean EOF, got %v", err)
			}
		})
	}
}
