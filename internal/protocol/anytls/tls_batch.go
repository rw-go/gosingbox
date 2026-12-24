package anytls

import (
	"io"
	"net"
	"sync"
	"sync/atomic"

	"github.com/sagernet/sing/common/buf"
)

// frameTLSConn groups ciphertext from one or two ready AnyTLS frames. The
// session serializes application writes. No bytes are held for the next frame.
type frameTLSConn struct {
	net.Conn
	wire    *recordConn
	inFrame atomic.Bool
}

// The final flush can block after tls.Conn.Write has returned. In that case
// Close must still unblock it, without queuing a close alert behind it.
func (c *frameTLSConn) Close() error {
	if c.inFrame.Load() {
		return c.wire.Close()
	}
	return c.Conn.Close()
}

func (c *frameTLSConn) WriteFrame(p []byte) error {
	// Reserve room for record overhead without taking a full-size slab
	// for a 16 KiB block. recordConn flushes on overflow.
	storage := buf.Get(min(len(p)+512, buf.MaxPooledBufferSize))
	defer buf.Put(storage)
	return c.writeFrames(storage, p, nil)
}

var pairStorage = sync.Pool{New: func() any { return new([2 * buf.MaxPooledBufferSize]byte) }}

// At full TLS record size a 65,535-byte payload plus a 7-byte PSH header
// ends in a six-byte record. Move only that tail into the next frame's spare
// headroom, leaving the concatenated byte stream unchanged. The TLS stack
// retains control over record sizes, authentication and key updates.
func (c *frameTLSConn) WriteFramePair(first, second *buf.Buffer) error {
	const boundary = 4 * (16 << 10)
	p := first.Bytes()
	if tail := len(p) - boundary; tail > 0 {
		if tail > second.Start() {
			// A short final record flushes the batch. In this case start a
			// fresh batch for the second frame instead of sending it unbatched.
			if err := c.WriteFrame(p); err != nil {
				return err
			}
			return c.WriteFrame(second.Bytes())
		}
		copy(second.ExtendHeader(tail), p[boundary:])
		p = p[:boundary]
	}

	storage := pairStorage.Get().(*[2 * buf.MaxPooledBufferSize]byte)
	defer pairStorage.Put(storage)
	return c.writeFrames(storage[:], p, second.Bytes())
}

func (c *frameTLSConn) writeFrames(storage, p, q []byte) error {
	c.inFrame.Store(true)
	defer c.inFrame.Store(false)

	c.wire.mu.Lock()
	c.wire.pending = storage[:0]
	c.wire.mu.Unlock()

	var err error
	for _, data := range [2][]byte{p, q} {
		if len(data) == 0 {
			continue
		}
		var n int
		n, err = c.Conn.Write(data)
		if err != nil {
			break
		}
		if n != len(data) {
			err = io.ErrShortWrite
			break
		}
	}
	c.wire.mu.Lock()
	defer c.wire.mu.Unlock()
	if err != nil {
		c.wire.pending = nil
		c.wire.err = err
		return err
	}
	return c.wire.flush()
}

// recordConn sits below TLS. TLS can also write alerts or key updates from
// Read or Close. Serialize those writes and flush short records immediately.
type recordConn struct {
	net.Conn
	mu      sync.Mutex
	pending []byte
	err     error
}

func (c *recordConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err != nil {
		return 0, c.err
	}
	if c.pending == nil {
		return c.Conn.Write(p)
	}
	if len(p) > cap(c.pending)-len(c.pending) {
		if err := c.flush(); err != nil {
			return 0, err
		}
		return c.Conn.Write(p)
	}
	c.pending = append(c.pending, p...)
	if len(p) < 16<<10 {
		if err := c.flush(); err != nil {
			return 0, err
		}
	}
	return len(p), nil
}

// A failed batch may contain a partial TLS record. Never retry its suffix.
func (c *recordConn) flush() error {
	pending := c.pending
	c.pending = nil
	if len(pending) > 0 {
		n, err := c.Conn.Write(pending)
		if err == nil && n != len(pending) {
			err = io.ErrShortWrite
		}
		c.err = err
	}
	return c.err
}
