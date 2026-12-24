//go:build linux && !with_low_memory

package shadowio

import (
	"io"
	"math"
	"os"
	"sync"

	"github.com/sagernet/sing/common/buf"
	N "github.com/sagernet/sing/common/network"
	"golang.org/x/sys/unix"
)

const (
	fullWire = PacketLengthBufferSize + Overhead + math.MaxUint16 + Overhead
	// When the transport is delivering fragments, let the existing dynamic
	// low-water reader handle the next few records before trying readv again.
	batchBackoff = 16
)

// Only unused readv buffers return here. A buffer delivered to the caller
// belongs to the normal sing allocator and must never be reused here.
var emptyBlocks = sync.Pool{New: func() any { return buf.NewSize(fullWire) }}

type recordBatch struct {
	*Reader
	poll func(uintptr) bool
	out  [2]*buf.Buffer
	skip int
	err  error
}

// NewRecordBatch is selected by sing after its copy loop grows, only when
// the destination supports vectorised writes and full-size records.
func (r *Reader) NewRecordBatch() (N.VectorisedReadWaiter, bool) {
	if !r.payload.enabled || r.cache != nil {
		return nil, false
	}
	b := &recordBatch{Reader: r}
	b.poll = b.receive
	return b, true
}

// One nonblocking read, capped at two records. Return both unused buffers
// before RawConn.Read parks so idle streams do not pin them.
func (b *recordBatch) receive(fd uintptr) bool {
	a, c := emptyBlocks.Get().(*buf.Buffer), emptyBlocks.Get().(*buf.Buffer)
	var n int
	for {
		n, b.err = unix.Readv(int(fd), [][]byte{a.FreeBytes(), c.FreeBytes()})
		if b.err != unix.EINTR {
			break
		}
	}
	if n <= fullWire {
		emptyBlocks.Put(c)
	}
	if n <= 0 {
		emptyBlocks.Put(a)
		switch b.err {
		case unix.ENOSYS, unix.EPERM, unix.EOPNOTSUPP:
			// A restricted runtime can disallow readv. No bytes were consumed.
			b.poll = nil
			b.err = nil
			return true
		case unix.EAGAIN:
			b.err = nil
			return false
		}
		if b.err != nil {
			b.err = os.NewSyscallError("readv", b.err)
		} else {
			b.err = io.EOF
		}
		return true
	}
	a.Truncate(min(n, fullWire))
	b.queued[0] = a
	if n > fullWire {
		c.Truncate(n - fullWire)
		b.queued[1] = c
	}
	if n < fullWire {
		b.skip = batchBackoff
	}
	return true
}

func (b *recordBatch) discardWire() {
	for b.queued[0] != nil {
		b.popWire().Release()
	}
}

func (b *recordBatch) WaitReadBuffers() ([]*buf.Buffer, error) {
	if b.err != nil {
		return nil, b.err
	}
	b.out = [2]*buf.Buffer{}
	if b.skip > 0 {
		b.skip--
	} else if b.queued[0] == nil && b.poll != nil && b.payload.enabled && b.readWaitOptions.BatchSize >= 2 {
		if s := b.payload.selectSocket(b.reader); s != nil {
			if err := s.raw.Read(b.poll); err != nil {
				b.discardWire()
				return nil, err
			}
			if b.err != nil {
				return nil, b.err
			}
		}
	}
	first, err := b.WaitReadRecord()
	if err != nil {
		b.discardWire()
		return nil, err
	}
	b.out[0] = first
	if first.Len() != math.MaxUint16 {
		b.skip = batchBackoff
	}
	// No extra waiting. Even a maximum-length second record must already
	// fit. An empty record must not trigger a blocking read for a third.
	if b.queued[0] != nil && b.queued[0].Len() == fullWire {
		tail, err := b.readRecord(b.readWaitOptions)
		if err != nil {
			// Deliver the authenticated first record before reporting the
			// terminal error, just as two separate reads would.
			b.err = err
			b.discardWire()
		} else if tail.IsEmpty() {
			tail.Release()
		} else {
			b.out[1] = tail
			return b.out[:], nil
		}
	}
	return b.out[:1], nil
}
