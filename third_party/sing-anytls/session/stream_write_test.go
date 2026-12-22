package session

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"github.com/anytls/sing-anytls/padding"
	"github.com/sagernet/sing/common/atomic"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	N "github.com/sagernet/sing/common/network"
)

type frameSink struct {
	net.Conn
	write func([]byte) (int, error)
}

func (c frameSink) Write(p []byte) (int, error) { return c.write(p) }

func TestServerWriteBuffer(t *testing.T) {
	for _, tc := range []struct{ headroom, size int }{
		{7, 0}, {7, 1}, {16, 1400}, {7, 65528}, {7, 65535},
		{0, 16384}, {6, 31}, {7, 65536}, {0, 65537},
	} {
		t.Run(fmt.Sprintf("head%d/size%d", tc.headroom, tc.size), func(t *testing.T) {
			b := buf.NewSize(tc.headroom + tc.size)
			b.Resize(tc.headroom, 0)
			data := b.Extend(tc.size)
			for i := range data {
				data[i] = byte(i * 13)
			}
			want := bytes.Clone(data)
			offset, frames := 0, 0
			conn := frameSink{write: func(p []byte) (int, error) {
				h := rawHeader(p[:headerOverHeadSize])
				n := min(tc.size-offset, 65535)
				if h.Cmd() != cmdPSH || h.StreamID() != 0x12345678 || int(h.Length()) != n ||
					!bytes.Equal(p[headerOverHeadSize:], want[offset:offset+n]) {
					t.Fatal("invalid PSH frame or payload")
				}
				if tc.headroom >= 7 && tc.size <= 65535 && n > 0 && &p[7] != &data[0] {
					t.Fatal("server copied a payload with sufficient headroom")
				}
				offset += n
				frames++
				return len(p), nil
			}}
			stream := newStream(0x12345678, NewServerSession(conn, nil, nil, nil))
			if err := stream.WriteBuffer(b); err != nil {
				t.Fatal(err)
			}
			if b.Cap() != 0 || offset != tc.size || frames != max(1, (tc.size+65534)/65535) {
				t.Fatalf("capacity=%d sent=%d frames=%d", b.Cap(), offset, frames)
			}
		})
	}
}

func TestServerSingHeadroom(t *testing.T) {
	var frameSize int
	stream := newStream(1, NewServerSession(frameSink{write: func(p []byte) (int, error) {
		frameSize = len(p)
		return len(p), nil
	}}, nil, nil, nil))
	writer := bufio.NewExtendedWriter(stream)
	options := N.NewReadWaitOptions(nil, writer)
	if options.FrontHeadroom != headerOverHeadSize {
		t.Fatalf("sing reserved %d bytes", options.FrontHeadroom)
	}
	for _, increased := range []bool{false, true} {
		options.IncreaseBuffer = increased
		b := options.NewBuffer()
		size := b.Cap()
		b.Extend(b.FreeLen())
		if err := writer.WriteBuffer(b); err != nil {
			t.Fatal(err)
		}
		if frameSize != size || frameSize > 4*16384 {
			t.Fatalf("frame size %d exceeded or did not fill buffer of size %d", frameSize, size)
		}
	}
}

func TestWriteBufferErrors(t *testing.T) {
	fail := errors.New("write failed")
	for _, target := range []error{os.ErrDeadlineExceeded, net.ErrClosed, io.ErrShortWrite, fail} {
		for _, room := range []int{0, 7} {
			calls := 0
			s := newStream(1, NewServerSession(frameSink{write: func(p []byte) (int, error) {
				calls++
				if target == io.ErrShortWrite {
					return len(p) - 1, nil
				}
				return 0, fail
			}}, nil, nil, nil))
			wantCalls := 1
			switch target {
			case os.ErrDeadlineExceeded:
				s.SetWriteDeadline(time.Now().Add(-time.Second))
				wantCalls = 0
			case net.ErrClosed:
				s.closeLocally()
				wantCalls = 0
			}
			b := buf.NewSize(32)
			b.Resize(room, 3)
			if err := s.WriteBuffer(b); !errors.Is(err, target) || calls != wantCalls || b.Cap() != 0 {
				t.Fatalf("room=%d want %v, got %v, calls=%d capacity=%d", room, target, err, calls, b.Cap())
			}
		}
	}
}

func TestLargeWritePartialFailure(t *testing.T) {
	var calls int
	stream := newStream(1, NewServerSession(frameSink{write: func(p []byte) (int, error) {
		calls++
		if calls == 2 {
			return 0, io.ErrClosedPipe
		}
		return len(p), nil
	}}, nil, nil, nil))
	payload := bytes.Repeat([]byte{0xab}, 2*65535+1)
	want := bytes.Clone(payload)
	n, err := stream.Write(payload)
	if n != 65535 || err != io.ErrClosedPipe || calls != 2 || !bytes.Equal(payload, want) {
		t.Fatalf("Write returned %d, %v after %d frames", n, err, calls)
	}
}

func TestConcurrentFrameWrites(t *testing.T) {
	var wire bytes.Buffer
	session := NewServerSession(frameSink{write: wire.Write}, nil, nil, nil)
	large, small := newStream(1, session), newStream(2, session)
	payload := bytes.Repeat([]byte{0xab}, 2*maxFramePayload+1)
	done := make(chan error, 1)
	go func() {
		n, err := large.Write(payload)
		if err == nil && n != len(payload) {
			err = io.ErrShortWrite
		}
		done <- err
	}()
	b := buf.NewSize(8)
	b.Resize(headerOverHeadSize, 0)
	b.WriteByte(42)
	smallErr := small.WriteBuffer(b)
	if err := <-done; err != nil || smallErr != nil {
		t.Fatalf("large write: %v, small write: %v", err, smallErr)
	}
	var order []byte
	var got bytes.Buffer
	for wire.Len() > 0 {
		h := rawHeader(wire.Next(headerOverHeadSize))
		if len(h) != headerOverHeadSize || h.Cmd() != cmdPSH || wire.Len() < int(h.Length()) {
			t.Fatal("invalid frame")
		}
		p := wire.Next(int(h.Length()))
		switch h.StreamID() {
		case 1:
			got.Write(p)
		case 2:
			if !bytes.Equal(p, []byte{42}) {
				t.Fatal("incorrect small write")
			}
		default:
			t.Fatal("unexpected stream")
		}
		order = append(order, byte('0'+h.StreamID()))
	}
	if !bytes.Equal(got.Bytes(), payload) || (string(order) != "1112" && string(order) != "2111") {
		t.Fatalf("corrupted or interleaved writes, frame order %q", order)
	}
}

func TestClientWriteBufferPreservesPadding(t *testing.T) {
	var factory atomic.TypedValue[*padding.PaddingFactory]
	padding.UpdatePaddingScheme([]byte("stop=2\n1=32-32"), &factory)
	var dst bytes.Buffer
	stream := newStream(2, NewClientSession(frameSink{write: dst.Write}, &factory, nil))
	if stream.FrontHeadroom() != 0 {
		t.Fatal("unexpected client headroom")
	}
	b := buf.NewSize(16)
	b.Resize(7, 0)
	b.WriteString("abc")
	if err := stream.WriteBuffer(b); err != nil {
		t.Fatal(err)
	}
	p := dst.Bytes()
	if len(p) != 32 || p[0] != cmdPSH || string(p[7:10]) != "abc" || p[10] != cmdWaste || rawHeader(p[10:17]).Length() != 15 {
		t.Fatalf("unexpected padded frame %x", p)
	}
}

type batchingSink struct {
	frameSink
	frame func([]byte) error
}

func (s batchingSink) WriteFrame(b []byte) error { return s.frame(b) }

func TestFullBlockStream(t *testing.T) {
	var normal, batch int
	failure := errors.New("transport flush")
	conn := batchingSink{
		frameSink: frameSink{write: func(b []byte) (int, error) { normal++; return len(b), nil }},
		frame: func(b []byte) error {
			batch++
			h := rawHeader(b[:7])
			if h.Cmd() != cmdPSH || h.StreamID() != 1 || int(h.Length()) != maxFramePayload || len(b) != 7+maxFramePayload {
				t.Fatalf("invalid full frame (%d bytes)", len(b))
			}
			for i, v := range b[7:] {
				if v != byte(i) {
					t.Fatalf("corrupt byte %d", i)
				}
			}
			if batch == 2 {
				return failure
			}
			return nil
		},
	}
	sess := NewServerSession(conn, nil, nil, nil)
	relay, direct := newStream(1, sess), newStream(2, sess)
	relay.EnableFullFrames()
	client := newStream(1, NewClientSession(conn, nil, nil))
	client.EnableFullFrames()
	unsupported := newStream(1, NewServerSession(conn.frameSink, nil, nil, nil))
	unsupported.EnableFullFrames()
	if client.WriterMTU() != 0 || direct.WriterMTU() != 0 || unsupported.WriterMTU() != 0 {
		t.Fatal("changed size for an unrelated stream or transport")
	}
	o := N.NewReadWaitOptions(nil, bufio.NewExtendedWriter(relay))
	if o.MTU != maxFramePayload || o.FrontHeadroom != 7 {
		t.Fatalf("bad read options %+v", o)
	}
	small := o.NewBuffer()
	small.Extend(7)
	if err := relay.WriteBuffer(small); err != nil {
		t.Fatal(err)
	}
	o.IncreaseBuffer = true
	for _, want := range []error{nil, failure, os.ErrDeadlineExceeded} {
		if want == os.ErrDeadlineExceeded {
			relay.SetWriteDeadline(time.Now().Add(-time.Second))
		}
		b := o.NewBuffer()
		if b.FreeLen() != maxFramePayload {
			t.Fatalf("payload capacity %d", b.FreeLen())
		}
		for i := range b.Extend(maxFramePayload) {
			b.Bytes()[i] = byte(i)
		}
		if err := relay.WriteBuffer(b); !errors.Is(err, want) || b.Cap() != 0 {
			t.Fatalf("error %v, want %v, capacity %d", err, want, b.Cap())
		}
	}
	if normal != 1 || batch != 2 {
		t.Fatalf("regular writes %d, full frames %d", normal, batch)
	}
}
