//go:build linux && !with_low_memory

package shadowio

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"io"
	"math"
	"net"
	"os"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
	N "github.com/sagernet/sing/common/network"
	"golang.org/x/sys/unix"
)

func batchInput(t *testing.T, keySize int, sizes ...int) (cipher.AEAD, []byte, []byte) {
	t.Helper()
	block, err := aes.NewCipher(make([]byte, keySize))
	check(t, err)
	aead, err := cipher.NewGCM(block)
	check(t, err)
	var output, plain bytes.Buffer
	w := NewWriter(&output, aead, nil, math.MaxUint16)
	for i, n := range sizes {
		if n == 0 {
			var empty [PacketLengthBufferSize + 2*Overhead]byte
			w.Encrypt(empty[:0], []byte{0, 0})
			w.Encrypt(empty[PacketLengthBufferSize+Overhead:][:0], nil)
			output.Write(empty[:])
			continue
		}
		data := bytes.Repeat([]byte{byte(i + 1)}, n)
		plain.Write(data)
		_, err := w.Write(data)
		check(t, err)
	}
	return aead, output.Bytes(), plain.Bytes()
}

func batchWaiter(t *testing.T, c io.Reader, aead cipher.AEAD) *recordBatch {
	t.Helper()
	r := NewReader(c, aead)
	r.EnableDynamicLowWater()
	w, ok := r.NewRecordBatch()
	if !ok {
		t.Fatal("missing record batch")
	}
	w.InitializeReadWaiter(N.ReadWaitOptions{MTU: math.MaxUint16, FrontHeadroom: 7, IncreaseBuffer: true, BatchSize: 8})
	return w.(*recordBatch)
}

func TestBatchLinuxReadv(t *testing.T) {
	for _, key := range []int{16, 32} {
		a, b := tcpPair(t)
		cipher, wire, plain := batchInput(t, key, 65535, 65535)
		w := batchWaiter(t, b, cipher)
		_, err := a.Write(wire)
		check(t, err)
		// Ensure both records are queued before asking for one nonblocking read.
		raw, err := b.SyscallConn()
		check(t, err)
		deadline := time.Now().Add(2 * time.Second)
		for {
			var n int
			check(t, raw.Control(func(fd uintptr) { n, err = unix.IoctlGetInt(int(fd), unix.TIOCINQ) }))
			check(t, err)
			if n == len(wire) {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("queued %d bytes", n)
			}
			time.Sleep(time.Millisecond)
		}
		got, err := w.WaitReadBuffers()
		check(t, err)
		if len(got) != 2 || got[1].Start() < 13 || !bytes.Equal(bytes.Join(buf.ToSliceMulti(got), nil), plain) {
			t.Fatal("bad full-size batch")
		}
		buf.ReleaseMulti(got)
		if lowWater(t, b) != 1 {
			t.Fatal("leaked receive low-water mark")
		}
		check(t, b.SetReadDeadline(time.Now().Add(10*time.Millisecond)))
		if _, err = w.WaitReadBuffers(); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("deadline: %v", err)
		}
	}
}

func TestBatchDoesNotWaitForNext(t *testing.T) {
	for _, n := range []int{0, 1, 17, 18, 19, fullWire - 1} {
		a, b := tcpPair(t)
		cipher, wire, plain := batchInput(t, 32, 65535, 65535)
		w := batchWaiter(t, b, cipher)
		_, err := a.Write(wire[:fullWire+n])
		check(t, err)
		got, err := w.WaitReadBuffers()
		check(t, err)
		if len(got) != 1 || !bytes.Equal(got[0].Bytes(), plain[:65535]) {
			t.Fatalf("prefix %d blocked first record", n)
		}
		buf.ReleaseMulti(got)
		_, err = a.Write(wire[fullWire+n:])
		check(t, err)
		// Even switching back to ordinary Read must preserve every queued byte.
		dst := make([]byte, 65535)
		_, err = io.ReadFull(w.Reader, dst)
		check(t, err)
		if !bytes.Equal(dst, plain[65535:]) {
			t.Fatalf("lost data after prefix %d", n)
		}
	}
}

func TestBatchRecordBoundaries(t *testing.T) {
	for _, sizes := range [][]int{{0, 65535, 1, 65535, 3}, {65535, 0, 2, 1, 65200, 3000}, {65527, 65535, 7, 32, 1024}, {1, 256, 333, 65535, 65535, 3}} {
		cipher, wire, plain := batchInput(t, 32, sizes...)
		for _, n := range []int{1, 17, 18, 19, fullWire - 1, fullWire, fullWire + 5, min(len(wire), 2*fullWire)} {
			w := batchWaiter(t, bytes.NewReader(wire[n:]), cipher)
			for i, p := 0, wire[:n]; len(p) > 0; i++ {
				size := min(len(p), fullWire)
				w.queued[i] = buf.NewSize(fullWire)
				w.queued[i].Write(p[:size])
				p = p[size:]
			}
			var got bytes.Buffer
			for {
				bs, err := w.WaitReadBuffers()
				if err == io.EOF {
					break
				}
				check(t, err)
				for _, b := range bs {
					if b.IsEmpty() || b.Start() < 7 {
						t.Fatal("invalid frame")
					}
					got.Write(b.Bytes())
					// Simulate in-place AnyTLS header generation and ciphertext reuse.
					clear(b.ExtendHeader(7))
					clear(b.FreeBytes())
					b.Release()
				}
			}
			if !bytes.Equal(got.Bytes(), plain) {
				t.Fatalf("sizes %v, prefix %d", sizes, n)
			}
		}
	}
}

func TestBatchAuthAndTruncation(t *testing.T) {
	for _, at := range []int{0, fullWire - 1, fullWire, 2*fullWire - 1} {
		cipher, wire, plain := batchInput(t, 32, 65535, 65535)
		wire[at] ^= 1
		w := batchWaiter(t, bytes.NewReader(nil), cipher)
		for i := range w.queued {
			w.queued[i] = buf.NewSize(fullWire)
			w.queued[i].Write(wire[i*fullWire : (i+1)*fullWire])
		}
		got, err := w.WaitReadBuffers()
		if at >= fullWire {
			check(t, err)
			if len(got) != 1 || !bytes.Equal(got[0].Bytes(), plain[:65535]) {
				t.Fatal("missing valid first record")
			}
			buf.ReleaseMulti(got)
			got, err = w.WaitReadBuffers()
		}
		if err == nil || err == io.EOF || got != nil || w.queued[0] != nil {
			t.Fatalf("authentication failure at %d: %v", at, err)
		}
	}
	for _, n := range []int{1, 17, 19, fullWire - 1} {
		cipher, wire, _ := batchInput(t, 16, 65535)
		w := batchWaiter(t, bytes.NewReader(nil), cipher)
		w.queued[0] = buf.NewSize(fullWire)
		w.queued[0].Write(wire[:n])
		if got, err := w.WaitReadBuffers(); got != nil || !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("truncated prefix %d: %v", n, err)
		}
	}
}

func TestBatchCloseUnblocks(t *testing.T) {
	a, b := tcpPair(t)
	defer a.Close()
	cipher, _, _ := batchInput(t, 16, 65535)
	w := batchWaiter(t, b, cipher)
	done := make(chan error, 1)
	go func() { _, err := w.WaitReadBuffers(); done <- err }()
	time.Sleep(10 * time.Millisecond)
	check(t, b.Close())
	select {
	case err := <-done:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("close blocked")
	}
}
