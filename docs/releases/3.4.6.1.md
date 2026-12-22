# 3.4.6.1

The node reports Remnawave Node version `3.4.6` to the panel and embeds
sing-box `1.14.10` with the `v1.14.10-updatable.1` patch set.

- SS2022 multi-user inbounds use the upstream authentication-time user
  identity across hot updates. VLESS hot updates, per-user statistics
  and Clash connection metadata remain available.
- The SS2022 client follows the dependency shipped with sing-box 1.14.10.
  The AnyTLS write batching and Linux SS2022 receive optimizations from
  3.4.1.28 are retained.
- Removing the active plugin clears the pre-start cleanup configuration,
  post-start webhook and connection-drop whitelist without stopping the
  core. A failed firewall reset returns `accepted=false` and can be retried.
- The node sends `service.core_started` after a successful start or restart.
  Reapplying an identical configuration or refreshing users in place no
  longer sends an extra notification.
