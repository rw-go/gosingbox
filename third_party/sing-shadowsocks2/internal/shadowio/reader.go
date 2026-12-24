package shadowio

import (
	"crypto/cipher"
	"encoding/binary"
	"io"

	"github.com/sagernet/sing/common/buf"
	N "github.com/sagernet/sing/common/network"
)

const PacketLengthBufferSize = 2

const (
	// Overhead
	// crypto/cipher.gcmTagSize
	// golang.org/x/crypto/chacha20poly1305.Overhead
	Overhead = 16
)

var (
	_ N.ExtendedReader = (*Reader)(nil)
	_ N.ReadWaiter     = (*Reader)(nil)
)

type Reader struct {
	reader          io.Reader
	payload         payloadReader
	cipher          cipher.AEAD
	nonce           []byte
	header          [PacketLengthBufferSize + Overhead]byte
	cache           *buf.Buffer
	queued          [2]*buf.Buffer
	readWaitOptions N.ReadWaitOptions
}

func NewReader(upstream io.Reader, cipher cipher.AEAD) *Reader {
	return &Reader{
		reader: upstream,
		cipher: cipher,
		nonce:  make([]byte, cipher.NonceSize()),
	}
}

func (r *Reader) ReadFixedBuffer(pLen int) (*buf.Buffer, error) {
	buffer := buf.NewSize(pLen + Overhead)
	_, err := buffer.ReadFullFrom(r.reader, buffer.FreeLen())
	if err != nil {
		buffer.Release()
		return nil, err
	}
	err = r.Decrypt(buffer.Index(0), buffer.Bytes())
	if err != nil {
		buffer.Release()
		return nil, err
	}
	buffer.Truncate(pLen)
	r.cache = buffer
	return buffer, nil
}

func (r *Reader) Decrypt(destination []byte, source []byte) error {
	_, err := r.cipher.Open(destination[:0], r.nonce, source, nil)
	if err != nil {
		return err
	}
	increaseNonce(r.nonce)
	return nil
}

func (r *Reader) Read(p []byte) (n int, err error) {
	for {
		if r.cache != nil {
			if r.cache.IsEmpty() {
				r.cache.Release()
				r.cache = nil
			} else {
				n = copy(p, r.cache.Bytes())
				if n > 0 {
					r.cache.Advance(n)
					return
				}
			}
		}
		r.cache, err = r.readBuffer()
		if err != nil {
			return
		}
	}
}

func (r *Reader) ReadBuffer(buffer *buf.Buffer) error {
	var err error
	for {
		if r.cache != nil {
			if r.cache.IsEmpty() {
				r.cache.Release()
				r.cache = nil
			} else {
				n := copy(buffer.FreeBytes(), r.cache.Bytes())
				if n > 0 {
					buffer.Truncate(n)
					r.cache.Advance(n)
					return nil
				}
			}
		}
		r.cache, err = r.readBuffer()
		if err != nil {
			return err
		}
	}
}

func (r *Reader) InitializeReadWaiter(options N.ReadWaitOptions) (needCopy bool) {
	r.readWaitOptions = options
	return options.NeedHeadroom()
}

func (r *Reader) WaitReadBuffer() (buffer *buf.Buffer, err error) {
	if r.readWaitOptions.NeedHeadroom() {
		for {
			if r.cache != nil {
				if r.cache.IsEmpty() {
					r.cache.Release()
					r.cache = nil
				} else {
					buffer = r.readWaitOptions.NewBuffer()
					var n int
					n, err = buffer.Write(r.cache.Bytes())
					if err != nil {
						buffer.Release()
						return
					}
					buffer.Truncate(n)
					r.cache.Advance(n)
					r.readWaitOptions.PostReturn(buffer)
					return
				}
			}
			r.cache, err = r.readBuffer()
			if err != nil {
				return
			}
		}
	} else {
		cache := r.cache
		if cache != nil {
			r.cache = nil
			return cache, nil
		}
		return r.readBuffer()
	}
}

func (r *Reader) readBuffer() (*buf.Buffer, error) {
	return r.readRecord(N.ReadWaitOptions{})
}

// WaitReadRecord hands a complete payload to a writer that accepts the
// maximum record size. A prior fixed response or partial Read still comes first.
func (r *Reader) WaitReadRecord() (*buf.Buffer, error) {
	for {
		if cached := r.cache; cached != nil {
			r.cache = nil
			if !cached.IsEmpty() {
				return r.readWaitOptions.Copy(cached), nil
			}
			cached.Release()
		}
		buffer, err := r.readRecord(r.readWaitOptions)
		if err != nil || !buffer.IsEmpty() {
			return buffer, err
		}
		buffer.Release()
	}
}

// The two slots hold wire bytes, never unverified plaintext. All read
// methods must drain these bytes before reading the transport again.
func (r *Reader) popWire() *buf.Buffer {
	b := r.queued[0]
	r.queued[0], r.queued[1] = r.queued[1], nil
	return b
}

func (r *Reader) drainWire(dst []byte) int {
	n := 0
	for len(dst) > n && r.queued[0] != nil {
		b := r.queued[0]
		k := copy(dst[n:], b.Bytes())
		b.Advance(k)
		n += k
		if b.IsEmpty() {
			r.popWire().Release()
		}
	}
	return n
}

func (r *Reader) readRecord(options N.ReadWaitOptions) (*buf.Buffer, error) {
	header := r.header[:]
	n := r.drainWire(header)
	if n < len(header) {
		if _, err := io.ReadFull(r.reader, header[n:]); err != nil {
			if n > 0 && err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			return nil, err
		}
	}
	if err := r.Decrypt(header, header); err != nil {
		return nil, err
	}
	length := int(binary.BigEndian.Uint16(header))
	size := length + Overhead
	// A fresh full block has room for the destination header where its
	// encrypted length was. Never share a buffer with the following record.
	b := r.queued[0]
	if b != nil && b.Len() <= size && b.Start() >= options.FrontHeadroom &&
		b.Cap()-b.Start() >= size+options.RearHeadroom {
		r.popWire()
	} else {
		b = options.NewBufferSize(size)
		if r.queued[0] != nil {
			b.Truncate(r.drainWire(b.FreeBytes()))
		}
		options.PostReturn(b)
	}
	if b.Len() < size {
		copied := b.Len()
		if err := r.payload.readFull(r.reader, b.Extend(size-copied)); err != nil {
			b.Release()
			if copied > 0 && err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			return nil, err
		}
	}
	if err := r.Decrypt(b.Index(0), b.Bytes()); err != nil {
		b.Release()
		return nil, err
	}
	b.Truncate(length)
	return b, nil
}
