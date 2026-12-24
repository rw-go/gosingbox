package shadowaead_2022

import (
	"errors"
	"math"

	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

var _ N.ReadWaiter = (*clientConn)(nil)

func (c *clientConn) InitializeReadWaiter(options N.ReadWaitOptions) (needCopy bool) {
	c.readWaitOptions = options
	if c.reader != nil {
		c.reader.InitializeReadWaiter(options)
	}
	return options.NeedHeadroom() && !c.fullRecords()
}

// A full-size destination (e.g. AnyTLS) can take ownership of each
// authenticated SS2022 payload, including space for its own framing.
func (c *clientConn) fullRecords() bool {
	return c.readWaitOptions.MTU >= math.MaxUint16 && c.readWaitOptions.NeedHeadroom()
}

func (c *clientConn) WaitReadBuffer() (buffer *buf.Buffer, err error) {
	if c.reader == nil {
		err = c.readResponse()
		if err != nil {
			return
		}
	}
	if c.fullRecords() {
		return c.reader.WaitReadRecord()
	}
	return c.reader.WaitReadBuffer()
}

var _ N.PacketReadWaitCreator = (*clientPacketConn)(nil)

func (c *clientPacketConn) CreateReadWaiter() (N.PacketReadWaiter, bool) {
	readWaiter, isReadWaiter := bufio.CreateReadWaiter(c.reader)
	if !isReadWaiter {
		return nil, false
	}
	return &clientPacketReadWaiter{c, readWaiter}, true
}

var _ N.PacketReadWaiter = (*clientPacketReadWaiter)(nil)

type clientPacketReadWaiter struct {
	*clientPacketConn
	readWaiter N.ReadWaiter
}

func (w *clientPacketReadWaiter) InitializeReadWaiter(options N.ReadWaitOptions) (needCopy bool) {
	return w.readWaiter.InitializeReadWaiter(options)
}

func (w *clientPacketReadWaiter) WaitReadPacket() (buffer *buf.Buffer, destination M.Socksaddr, err error) {
	for {
		buffer, err = w.readWaiter.WaitReadBuffer()
		if err != nil {
			return nil, M.Socksaddr{}, err
		}
		destination, err = w.readPacket(buffer)
		if err != nil {
			buffer.Release()
			if errors.Is(err, ErrPacketIdNotUnique) {
				continue
			}
			return nil, M.Socksaddr{}, err
		}
		return buffer, destination, nil
	}
}
