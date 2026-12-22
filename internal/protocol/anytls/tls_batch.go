package anytls

import (
	"io"
	"net"
	"sync"
	"sync/atomic"

	"github.com/sagernet/sing/common/buf"
)

// frameTLSConn groups ciphertext from a single large AnyTLS frame. The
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
	c.inFrame.Store(true)
	defer c.inFrame.Store(false)
	storage := buf.Get(buf.MaxPooledBufferSize)
	defer buf.Put(storage)
	c.wire.mu.Lock()
	c.wire.pending = storage[:0]
	c.wire.mu.Unlock()

	n, err := c.Conn.Write(p)
	c.wire.mu.Lock()
	defer c.wire.mu.Unlock()
	if err == nil && n != len(p) {
		err = io.ErrShortWrite
	}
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
