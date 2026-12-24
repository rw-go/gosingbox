# Local AnyTLS lifecycle and framing patch

Baseline: `github.com/anytls/sing-anytls v0.0.11`, commit `130d2e61b8895727bfed4942c535e91b246a9603`. The local patch identifier is `rwnode.6`. The original license is retained in `LICENSE`; `UPSTREAM.json` records hashes of every original module file. This directory is a source replacement in the root `go.mod`, not a separately published version.

The root module continues to use the locked sing-box fork and selected sing version. The copied `go.mod` retains the upstream requirements; run tests from the **root module** to exercise the actual selected dependency graph:

```bash
go test -race github.com/anytls/sing-anytls/...
```

The local patch covers the following files.

- `service.go`: synchronize authentication reads and updates; retain immutable account generations across identical updates; track and synchronously close authenticated sessions after deletion, identity change or password rotation. Register sessions under the same lock after checking the account generation again, rejecting late handshakes after removal/re-add. Recheck authorization before routing new streams; close pending unauthenticated connections and sessions on shutdown. All listeners share a 128-slot admission limit from acceptance until authentication, and the full AnyTLS authentication header + variable padding is read completely across fragmented records under a 10-second read deadline. Successful authentication releases the slot before the session runs, and new streams enforce a 10-second destination-address read deadline.
- `session/session.go`: prevent adding a stream after session closure; cap concurrent server streams per session (`MaxStreamsPerSession = 512`) and reclaim closed stream slots immediately; synchronize peer-version and buffered-write state used concurrently during connection shutdown and session reuse. Split writes larger than the 16-bit PSH length into contiguous frames under the session write lock. Report short transport writes.
- `session/stream.go`: synchronize stream error state and close-hook attachment with peer-driven closure. Server streams advertise 7 bytes of front headroom and consume sing buffers via `WriteBuffer`. The header is prepended in place when possible. The caller-owned `Write` slice, client padding path and buffers with insufficient space use the copying path. Direct downloads include the header in the 65,535-byte read buffer. The managed adapter opts selected SS2022 downloads into a 65,535-byte payload MTU with 7 additional header bytes. Once sing grows its read buffer this keeps a full block in one PSH frame. For these streams the server can pass payloads of at least 16 KiB to a synchronous `FrameWriter` under the session write lock. The transport must finish flushing before returning. Other streams keep the previous write path.
- `session/batch_writer.go` adds a vectorised writer for selected server streams with a synchronous `FramePairWriter`. Two full buffers in one read batch get separate PSH headers and share one session write lock. Single buffers, smaller frames and buffers without header space use the existing stream writer. The stream releases every buffer on completion or error. Tests in `session/batch_writer_test.go` cover the wire format, ownership and fallback.
- `session/client.go`: attach the pool hook using the synchronized stream API. The existing unsynchronized attachment was reproduced by the revocation race tests.
- `session/stream_write_test.go`: verify wire bytes, headroom, buffer ownership, size limits, concurrent writes, deadlines, errors and client padding.
- `service_test.go`: use the actual AnyTLS client/service to test credential replacement, session revocation, concurrent handshakes, late registration and shutdown.

An update is serialized with authentication and session registration. An unchanged `(password, name)` retains its generation and sessions. Revoked sessions close their transport and streams; the check at stream dispatch prevents a queued old stream from gaining usable access. A failed higher-level multi-inbound transaction may restore credentials, but cannot restore already closed sessions.

This patch is required by the local managed AnyTLS inbound adapter. It does not implement native Panel configuration parsing, client subscription generation, or every upstream protocol feature. Rebase explicitly against a future upstream/fork version, preserving the tests; do not replace this directory with an unverified newer release.
