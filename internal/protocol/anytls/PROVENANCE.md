# Managed AnyTLS adapter

`inbound.go` derives from `protocol/anytls/inbound.go` in `bitbucket.org/rwnode/sing-box-fork v1.14.10-updatable.1`, commit `f8823e9b10755499e8033bf9e74b00128ac6b567`. Original file SHA-256: `8297ea354754585d2fbcf91edccb61eccb8316fd9f9a6b57dfbc56cb4781a9b5`. The fork license is retained in this directory.

The embedded engine registers this adapter over the AnyTLS constructor in its own sing-box inbound registry. All other constructors, routing, TLS implementation and option parsing still come from the pinned fork. This keeps the adapter small and buildable in the node repository without publishing or using a machine-specific replacement for the entire sing-box module.

Local changes:

- Require ordinary TLS; reject missing TLS and Reality for this integration phase.
- Implement the existing fork's `adapter.UpdatableInbound[option.AnyTLSUser]` interface.
- Delegate updates to the locally patched `sing-anytls` service, which handles concurrent authentication and revokes old sessions.
- Register service shutdown with the sing-box lifecycle scope so active, idle and pending plaintext sessions close with the inbound.
- Add the opt-in `shared_listener` node extension. Each engine configuration owns
  its listener groups; matching listen options and distinct `tls.server_name`
  values share one TCP listener. A bounded ClientHello parser selects the member
  and replays the original bytes into its unchanged TLS/authentication path.
  Each member retains independent users, hot updates and route metadata, and the
  real source address is preserved without a local TCP forwarding hop. Unknown
  or missing SNI is rejected. The group starts only after every member is ready,
  and shutdown also closes pre-authentication connections.

`shared_listener` is a gosingbox extension, not an upstream sing-box option. The
existing Panel native JSON path preserves it without a Panel image upgrade.
The public SNI must be visible in the outer ClientHello; ECH routing is not
supported by this extension. Other protocols and ordinary AnyTLS inbounds do not
participate unless explicitly configured.

For TCP streams routed directly to an SS2022 outbound without multiplexing,
`ss2022.go` opts the server stream into full PSH frames. The routing tracker
returns each connection unchanged so the existing statistics and connection
management wrappers remain in place. With ordinary userspace TLS, `tls_batch.go`
batches writes for payloads of at least 16 KiB. The Linux SS2022 reader
can also supply two full PSH frames together. In that case the adapter
moves the six bytes beyond the first 64 KiB into unused headroom before
the second frame and combines the resulting TLS writes. This saves one
small TLS record at full record size. If space is insufficient, each frame
is flushed separately. TLS still controls record sizing, encryption and
control traffic. All batches flush synchronously without waiting for
another frame. Kernel TLS bypasses both the batching and the larger MTU.
Short writes fail the batch and prevent subsequent writes on that transport.

The node's public native configuration entry point now uses this adapter when compiled with both management APIs. Isolated tests cover the public handler, TLS/AnyTLS traffic, hot updates, management authentication and rollback. Panel business integration remains a separate stage. The local AnyTLS service patch and its provenance are documented in `third_party/sing-anytls/RWNODE_PATCH.md`.
