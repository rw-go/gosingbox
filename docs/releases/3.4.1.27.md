# 3.4.1.27

This release reduces the framing overhead of AnyTLS downloads.

- Server streams reserve seven bytes in sing buffers for the AnyTLS data
  header. Prepending it in place avoids copying the payload and keeps a
  full 65,535-byte buffer within four 16 KiB TLS records after warm-up.
- Ordinary writes and buffers without enough space retain the copying
  path. Writes beyond the 16-bit payload limit are split into consecutive
  frames. Short transport writes now return an error.
- The wire format, client padding scheme, user revocation, listener
  sharing and log defaults are unchanged. No client update is required.

The benefit depends on the sizes of the reads reaching the proxy.
Small or fragmented transfers can see little improvement or regress.

The panel-facing node version remains 3.4.1 and the embedded sing-box
version remains 1.14.3.
