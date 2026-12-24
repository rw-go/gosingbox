package shadowaead_2022

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"io"
	"math"
	"testing"

	"github.com/sagernet/sing-shadowsocks2/internal/shadowio"
	"github.com/sagernet/sing/common/buf"
	N "github.com/sagernet/sing/common/network"
)

func recordCipher(t *testing.T, keySize int) cipher.AEAD {
	t.Helper()
	block, err := aes.NewCipher(make([]byte, keySize))
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	return aead
}

// Remember where the ciphertext was received, even across short reads.
type fragmentedInput struct {
	io.Reader
	payload *byte
}

func (f *fragmentedInput) Read(p []byte) (int, error) {
	if len(p) == math.MaxUint16+shadowio.Overhead {
		f.payload = &p[0]
	}
	return f.Reader.Read(p[:min(len(p), 317)])
}

func TestFullRecordHandoff(t *testing.T) {
	for _, keySize := range []int{16, 32} {
		aead := recordCipher(t, keySize)
		var wire bytes.Buffer
		w := shadowio.NewWriter(&wire, aead, nil, math.MaxUint16)
		payload := bytes.Repeat([]byte{1, 2, 3}, math.MaxUint16/3)
		if _, err := w.Write(append(payload, 42)); err != nil {
			t.Fatal(err)
		}
		input := &fragmentedInput{Reader: &wire}
		c := &clientConn{reader: shadowio.NewReader(input, aead)}
		opts := N.ReadWaitOptions{MTU: math.MaxUint16, FrontHeadroom: 7, RearHeadroom: 32}
		if c.InitializeReadWaiter(opts) {
			t.Fatal("requested an extra copy for a full-size writer")
		}
		first, err := c.WaitReadBuffer()
		if err != nil {
			t.Fatal(err)
		}
		defer first.Release()
		if first.Start() != 7 || first.FreeLen() < 32 || !bytes.Equal(first.Bytes(), payload) {
			t.Fatal("invalid payload or framing space")
		}
		if input.payload != &first.Bytes()[0] {
			t.Fatal("payload was copied")
		}
		clear(first.ExtendHeader(7))
		clear(first.Extend(32))
		opts.IncreaseBuffer = true
		if c.InitializeReadWaiter(opts) {
			t.Fatal("lost full-size support after buffer growth")
		}
		last, err := c.WaitReadBuffer()
		if err != nil {
			t.Fatal(err)
		}
		defer last.Release()
		if last.Start() != 7 || !bytes.Equal(last.Bytes(), []byte{42}) || !bytes.Equal(first.From(7)[:len(payload)], payload) {
			t.Fatal("successive records lost data or shared storage")
		}
		if b, err := c.WaitReadBuffer(); b != nil || err != io.EOF {
			t.Fatalf("unexpected final read: %v, %v", b, err)
		}
	}
}

func TestFullRecordAfterPartialRead(t *testing.T) {
	aead := recordCipher(t, 32)
	var wire bytes.Buffer
	w := shadowio.NewWriter(&wire, aead, nil, math.MaxUint16)
	for _, s := range []string{"abcdef", "ghi"} {
		if _, err := w.Write([]byte(s)); err != nil {
			t.Fatal(err)
		}
	}
	c := &clientConn{reader: shadowio.NewReader(&wire, aead)}
	opts := N.ReadWaitOptions{FrontHeadroom: 7, MTU: 4096}
	if !c.InitializeReadWaiter(opts) {
		t.Fatal("small destination must keep the bounded copy path")
	}
	small := buf.NewSize(2)
	defer small.Release()
	if err := c.ReadBuffer(small); err != nil || string(small.Bytes()) != "ab" {
		t.Fatalf("partial read failed: %v", err)
	}
	opts.MTU = math.MaxUint16
	c.InitializeReadWaiter(opts)
	for _, want := range []string{"cdef", "ghi"} {
		b, err := c.WaitReadBuffer()
		if err != nil {
			t.Fatal(err)
		}
		if b.Start() < 7 || string(b.Bytes()) != want {
			t.Fatalf("bad cached record, want %q", want)
		}
		b.Release()
	}
}

func TestFullRecordAfterResponse(t *testing.T) {
	aead := recordCipher(t, 32)
	var wire bytes.Buffer
	w := shadowio.NewWriter(&wire, aead, nil, math.MaxUint16)
	initial := []byte("first")
	fixed := make([]byte, len(initial)+shadowio.Overhead)
	w.Encrypt(fixed[:0], initial)
	wire.Write(fixed)
	// An authenticated empty record must not end the stream.
	empty := buf.NewSize(shadowio.PacketLengthBufferSize + 2*shadowio.Overhead)
	empty.Resize(shadowio.PacketLengthBufferSize+shadowio.Overhead, 0)
	if err := w.WriteBuffer(empty); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("next")); err != nil {
		t.Fatal(err)
	}
	c := new(clientConn)
	if c.InitializeReadWaiter(N.ReadWaitOptions{FrontHeadroom: 7, MTU: math.MaxUint16}) {
		t.Fatal("unexpected copy before response")
	}
	c.reader = shadowio.NewReader(&wire, aead)
	if _, err := c.reader.ReadFixedBuffer(len(initial)); err != nil {
		t.Fatal(err)
	}
	c.reader.InitializeReadWaiter(c.readWaitOptions)
	for _, want := range []string{"first", "next"} {
		b, err := c.WaitReadBuffer()
		if err != nil {
			t.Fatal(err)
		}
		if b.Start() < 7 || string(b.Bytes()) != want {
			t.Fatalf("bad response record, want %q", want)
		}
		b.Release()
	}
}

func TestFullRecordRejectedInput(t *testing.T) {
	aead := recordCipher(t, 16)
	var wire bytes.Buffer
	w := shadowio.NewWriter(&wire, aead, nil, math.MaxUint16)
	if _, err := w.Write(bytes.Repeat([]byte{13}, math.MaxUint16)); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []string{"length", "body", "truncated-header", "truncated-body"} {
		t.Run(tc, func(t *testing.T) {
			data := bytes.Clone(wire.Bytes())
			switch tc {
			case "length":
				data[0] ^= 1
			case "body":
				data[len(data)-1] ^= 1
			case "truncated-header":
				data = data[:1]
			case "truncated-body":
				data = data[:len(data)-1]
			}
			c := &clientConn{reader: shadowio.NewReader(bytes.NewReader(data), aead)}
			c.InitializeReadWaiter(N.ReadWaitOptions{FrontHeadroom: 7, MTU: math.MaxUint16})
			if b, err := c.WaitReadBuffer(); b != nil || err == nil {
				t.Fatalf("invalid input returned %v, %v", b, err)
			}
		})
	}
}
