package session

import (
	"github.com/sagernet/sing/common/buf"
	N "github.com/sagernet/sing/common/network"
)

// FramePairWriter synchronously sends two complete PSH frames in order.
// The buffers are writable, but remain owned by the stream.
type FramePairWriter interface {
	WriteFramePair(first, second *buf.Buffer) error
}

type pairStream struct {
	*Stream
	writer FramePairWriter
}

func (s *Stream) CreateVectorisedWriter() (N.VectorisedWriter, bool) {
	w, ok := s.sess.conn.(FramePairWriter)
	if !ok || !s.fullFrames.Load() {
		return nil, false
	}
	return pairStream{s, w}, true
}

func (s pairStream) WriteVectorised(bs []*buf.Buffer) error {
	if len(bs) == 1 {
		return s.WriteBuffer(bs[0])
	}
	if len(bs) != 2 || bs[0].Len() != maxFramePayload || bs[1].Len() != maxFramePayload ||
		bs[0].Start() < headerOverHeadSize || bs[1].Start() < headerOverHeadSize {
		for i, b := range bs {
			if err := s.WriteBuffer(b); err != nil {
				buf.ReleaseMulti(bs[i+1:])
				return err
			}
		}
		return nil
	}
	defer bs[0].Release()
	defer bs[1].Release()
	if err := s.checkWrite(); err != nil {
		return err
	}
	for _, b := range bs {
		putDataHeader(b.ExtendHeader(headerOverHeadSize), s.id, maxFramePayload)
	}
	s.sess.connLock.Lock()
	defer s.sess.connLock.Unlock()
	return s.writer.WriteFramePair(bs[0], bs[1])
}
