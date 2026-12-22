# 3.4.6.2

The panel shows the gosingbox package version **3.4.6.2** and the embedded
sing-box version **1.14.10** after the next successful configuration push
to an upgraded node. Both new starts and hot refreshes report these values.

The start response returns the package version in `nodeInformation.version`
and the core version in `version`. The health check keeps `nodeVersion` at
`3.4.6` for the panel's semver compatibility check. No panel update is needed.
