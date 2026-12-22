# 3.4.1.28

This release reduces socket I/O on downloads through SS2022 relays.

- AnyTLS server streams routed to a non-multiplexed SS2022 outbound can
  carry a full 65,535-byte payload alongside the frame header. With
  userspace TLS, the server groups the encrypted records from a large
  frame into one write when possible. It flushes before returning and
  never waits for the next frame. Kernel TLS keeps its existing path.
- On Linux, the SS2022 TCP client can adjust the receive low-water mark
  while reading a large record whose length has been authenticated.
  It reads available data first and restores the socket setting after
  the record. Small receive buffers get periodic checks for growth.
  The client leaves custom low-water marks and system TCP settings alone.

The benefit depends on how data arrives. Fragmented records can require
fewer reads. Transfers that already arrive in complete records may see
little change or a slight increase in CPU use.

No client or configuration update is required. The wire formats and
traffic accounting are unchanged. The panel-facing node version remains
3.4.1 and the embedded sing-box version remains 1.14.3.
