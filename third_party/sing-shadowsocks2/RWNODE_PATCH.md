# SS2022 TCP receive path

The node uses the client module from `github.com/sagernet/sing-shadowsocks2`
at `v0.2.2-0.20260929152114-a69d1086332b` with local patch `rwnode.1`.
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
initial response and short records retain normal reads.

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

## Verification

From the gosingbox module, run `go test -race github.com/sagernet/sing-shadowsocks2/...`
on Linux. The node's tagged `TestAnyTLSRelayFullBlock` also exercises the
SS2022 outbound and byte accounting through an AnyTLS shared listener.
