# SS2022 TCP receive path

The node uses the client module from `github.com/sagernet/sing-shadowsocks2`
at `v0.2.2-0.20261130040933-46f0d2cda3d6` with local patch `rwnode.4`.
[UPSTREAM.json](UPSTREAM.json) records the original module checksum and file
hashes. The upstream Go sources, README and [license](LICENSE) are included.
The nested module pins the same runtime dependencies used by gosingbox.

## Scope

After validating the SS2022 server response, the client opts into dynamic
receive low-water marks. The hook in [reader.go](internal/shadowio/reader.go)
runs only after authenticating the length field. The reader must receive the
entire payload and tag before the existing AEAD check can complete. The wire
format, nonce handling, encryption and authentication are unchanged. The
SS2022 inbound uses a different module. UDP, older Shadowsocks methods, the
initial response and short payloads do not raise the low-water mark.

On Linux, [payload_linux.go](internal/shadowio/payload_linux.go) uses
`network.CastReader` to find a TCP socket through replaceable readers only.
A payload of at least 32 KiB qualifies. The initial `SO_RCVLOWAT` must be 1
and `SO_RCVBUF` must be at least 128 KiB. If the buffer is smaller, the
reader checks again after 16 qualifying records to allow TCP autotuning.

The poller reads available bytes immediately. On EAGAIN it may raise
`SO_RCVLOWAT` to the bytes still needed for this record, including the tag.
With fewer than 8 KiB pending it uses 1. The mark is restored on completion
or error, including a read deadline. A failed adjustment falls back to normal
reads for the unread suffix and future records. A failed reset closes the
socket to prevent stalling a short header. No settings persist outside
the socket. Other platforms use `io.ReadFull`.

## Full-size TCP records

The SS2022 [client read waiter](shadowaead_2022/method_wait.go) can hand a
record directly to a writer that requests framing space and accepts the full
65,535-byte payload. This includes the AnyTLS server stream when full frames
are enabled. On a normal read, after checking the length the reader allocates one buffer for
the payload, authentication tag and writer headroom. It authenticates and
decrypts in place, then passes ownership to the writer. Failed reads or
authentication release the buffer without delivering data. The reader drains
any cached response bytes first. Smaller destinations keep the bounded copy
path. The shared record reader reuses a per-connection length buffer and
never waits for the next record to finish the current one.

## Opportunistic Linux reads

On Linux, outside low-memory builds, sing can use the SS2022 client’s
[vectorised reader](internal/shadowio/batch_linux.go) after its copy loop
grows. It requires a full-size destination with headroom and vectorised
writes. The same TCP eligibility checks apply as for dynamic low-water
reads. One nonblocking readv can fill up to two maximum-sized wire buffers.
Empty buffers go back to a pool before the poller waits. After a short
record or fragmented read, the next 16 calls use the normal reader before
trying another batch.

Length and payload authentication remain in the common record reader.
It drains queued ciphertext in order, including when a field crosses
buffers. The destination can take ownership of a whole buffer only if
it contains no bytes from the next record. An incomplete first record
uses the existing bounded read for its missing bytes. A second record
is processed in the same call only when the complete maximum wire size
is already available. A failed second authentication surfaces on the
following call after the first authenticated record has been delivered.
There is no timer or wait for a second record.

## Verification

From the gosingbox module, run `go test -race github.com/sagernet/sing-shadowsocks2/...`
on Linux. The node's tagged `TestAnyTLSRelayFullBlock` also exercises the
SS2022 outbound and byte accounting through an AnyTLS shared listener.
