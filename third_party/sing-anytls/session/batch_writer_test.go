package session

import (
	"bytes"
	"errors"
	"io"
	"testing"

	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
)

type pairSink struct {
	batchingSink
	pair func(a, b *buf.Buffer) error
}

func (s pairSink) WriteFramePair(a, b *buf.Buffer) error { return s.pair(a, b) }

func TestServerBatchWriter(t *testing.T) {
	var wire bytes.Buffer
	var pairs, singles int
	var failure error
	sink := pairSink{
		batchingSink: batchingSink{frameSink: frameSink{write: wire.Write}, frame: func(p []byte) error { singles++; _, err := wire.Write(p); return err }},
		pair: func(a, b *buf.Buffer) error {
			pairs++
			wire.Write(a.Bytes())
			wire.Write(b.Bytes())
			return failure
		},
	}
	s := newStream(35, NewServerSession(sink, nil, nil, nil))
	if _, ok := bufio.CreateVectorisedWriter(s); ok {
		t.Fatal("batching unselected stream")
	}
	s.EnableFullFrames()
	writer, ok := bufio.CreateVectorisedWriter(s)
	if !ok {
		t.Fatal("missing vectorised writer")
	}
	check := func(sizes ...int) {
		t.Helper()
		wire.Reset()
		var expect bytes.Buffer
		var bs []*buf.Buffer
		for i, size := range sizes {
			b := buf.NewSize(size + headerOverHeadSize)
			b.Resize(headerOverHeadSize, 0)
			b.Write(bytes.Repeat([]byte{byte(i + 1)}, size))
			var header [headerOverHeadSize]byte
			putDataHeader(header[:], 35, size)
			expect.Write(header[:])
			expect.Write(b.Bytes())
			bs = append(bs, b)
		}
		if err := writer.WriteVectorised(bs); !errors.Is(err, failure) {
			t.Fatalf("got %v, want %v", err, failure)
		}
		for _, b := range bs {
			if b.Cap() != 0 {
				t.Fatal("unreleased frame")
			}
		}
		if !bytes.Equal(wire.Bytes(), expect.Bytes()) {
			t.Fatal("PSH byte stream changed")
		}
	}
	check(maxFramePayload, maxFramePayload)
	check(17)
	check(16<<10, maxFramePayload)
	failure = io.ErrClosedPipe
	check(maxFramePayload, maxFramePayload)
	if pairs != 2 || singles != 2 {
		t.Fatalf("pairs %d, singles %d", pairs, singles)
	}
}
