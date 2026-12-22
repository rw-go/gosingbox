package shadowio

import (
	"io"
	"net"
	"os"
	"syscall"

	N "github.com/sagernet/sing/common/network"
	"golang.org/x/sys/unix"
)

const (
	minPayload          = 32 << 10
	minPending          = 8 << 10
	minReceiveBuffer    = 128 << 10
	bufferCheckInterval = 16
)

// Only the SS2022 client enables this, after verifying the response header.
func (r *Reader) EnableDynamicLowWater() {
	r.payload.enabled = true
}

type payloadReader struct {
	enabled bool
	skip    int
	socket  *payloadSocket
}

func (r *payloadReader) readFull(src io.Reader, p []byte) error {
	if r.enabled && len(p) >= minPayload+Overhead {
		if s := r.selectSocket(src); s != nil {
			return s.readFull(p)
		}
	}
	_, err := io.ReadFull(src, p)
	return err
}

func (r *payloadReader) selectSocket(src io.Reader) *payloadSocket {
	if r.skip > 0 {
		r.skip--
		return nil
	}
	// Respect wrappers that require reads through their own methods
	// (e.g. buffered data, counters, or another protocol).
	tcp, ok := N.CastReader[*net.TCPConn](src)
	if !ok {
		r.enabled = false
		return nil
	}
	if r.socket == nil || r.socket.tcp != tcp {
		var smallBuffer bool
		r.socket, smallBuffer = newPayloadSocket(tcp)
		if smallBuffer {
			// Linux may grow the receive buffer after the first few RTTs.
			// Recheck periodically without changing SO_RCVBUF ourselves.
			r.skip = bufferCheckInterval - 1
			return nil
		}
	}
	if r.socket == nil || r.socket.disabled {
		r.enabled = false
		return nil
	}
	return r.socket
}

// Like the nonce and cache, this state belongs to the single read side.
// Bind the callbacks once per connection, not once per record.
type payloadSocket struct {
	tcp      *net.TCPConn
	raw      syscall.RawConn
	poll     func(uintptr) bool
	reset    func(uintptr)
	disabled bool
	pending  []byte
	mark     int
	readErr  error
	resetErr error
}

func newPayloadSocket(tcp *net.TCPConn) (socket *payloadSocket, smallBuffer bool) {
	raw, err := tcp.SyscallConn()
	if err != nil {
		return nil, false
	}
	var usable bool
	err = raw.Control(func(fd uintptr) {
		// Leave custom low-water settings and small receive buffers alone.
		low, err := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVLOWAT)
		if err != nil || low != 1 {
			return
		}
		size, err := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF)
		smallBuffer = err == nil && size < minReceiveBuffer
		usable = err == nil && !smallBuffer
	})
	if err != nil || !usable {
		return nil, smallBuffer
	}
	s := &payloadSocket{tcp: tcp, raw: raw, mark: 1}
	s.poll = s.readReady
	s.reset = func(fd uintptr) {
		s.resetErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVLOWAT, 1)
	}
	return s, false
}

// p is exactly one authenticated length plus its tag. Never wait for the
// following length field. RawConn.Read keeps Go's poller, deadlines and Close.
func (s *payloadSocket) readFull(p []byte) error {
	s.pending, s.readErr = p, nil
	err := s.raw.Read(s.poll)
	remaining := s.pending
	s.pending = nil
	if s.mark != 1 {
		controlErr := s.raw.Control(s.reset)
		if controlErr != nil || s.resetErr != nil {
			// A raised mark could stall the next short header.
			s.tcp.Close()
			if controlErr != nil {
				return controlErr
			}
			return os.NewSyscallError("setsockopt", s.resetErr)
		}
		s.mark = 1
	}
	if err != nil {
		return err
	}
	if s.disabled {
		// The optional setsockopt failed. Resume only the unread suffix.
		_, s.readErr = io.ReadFull(s.tcp, remaining)
	}
	if s.readErr == io.EOF && len(remaining) != len(p) {
		return io.ErrUnexpectedEOF
	}
	return s.readErr
}

func (s *payloadSocket) readReady(fd uintptr) bool {
	for len(s.pending) > 0 {
		n, err := unix.Read(int(fd), s.pending)
		switch err {
		case unix.EINTR:
			continue
		case unix.EAGAIN:
			want := len(s.pending)
			if want < minPending {
				want = 1
			}
			if want != s.mark {
				if unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVLOWAT, want) != nil {
					s.disabled = true
					return true
				}
				old := s.mark
				s.mark = want
				if want < old {
					// Data may have arrived below the old threshold before
					// setsockopt. Drain it before returning to the poller.
					continue
				}
			}
			return false
		case nil:
			if n == 0 {
				s.readErr = io.EOF
				return true
			}
			s.pending = s.pending[n:]
		default:
			s.readErr = &net.OpError{Op: "read", Net: "tcp", Source: s.tcp.LocalAddr(), Addr: s.tcp.RemoteAddr(), Err: os.NewSyscallError("read", err)}
			return true
		}
	}
	return true
}
