# 3.4.6.3

This release reduces CPU use on sustained downloads through an AnyTLS
inbound and an SS2022 outbound. No configuration changes are required.

- The SS2022 client authenticates and decrypts full records in place and
  hands the buffer to AnyTLS, reserving space for its frame header.
- On Linux, eligible TCP connections can read up to two records at once.
  The first complete record is forwarded without waiting for a second.
  Short or fragmented reads temporarily switch back to single-record reads.
- When two full frames are ready together, the node aligns their TLS
  writes and flushes the ciphertext in one batch. Go TLS retains control
  of record protection and key updates.

The benefit depends on how data arrives. In local tests with 12 KB
fragments, CPU time per MiB increased by about 1–2%. A paired write uses
a pooled 144 KiB buffer. Low-memory builds keep single-record reads.

The panel displays gosingbox **3.4.6.3** and sing-box **1.14.10** after
a successful configuration push. The health check continues to report
`nodeVersion=3.4.6` for compatibility.
