//go:build !linux

package shadowio

import "io"

type payloadReader struct{}

func (r *Reader) EnableDynamicLowWater() {}

func (*payloadReader) readFull(src io.Reader, p []byte) error {
	_, err := io.ReadFull(src, p)
	return err
}
