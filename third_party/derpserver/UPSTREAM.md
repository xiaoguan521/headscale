# Embedded DERP packet admission

This directory is copied from `tailscale.com/derp/derpserver` at the version
already pinned by Headscale:
`v1.107.0-pre.0.20261221195949-d8f26741e3e1` (commit `d8f26741e3e1`).
The BSD-3-Clause license and upstream regression tests are retained.
Trailing padding in the captured `ss` test fixture is removed.

The only production changes are `Server.PacketGate` and the `quota` drop reason
in `derpserver.go`. The gate runs in `sclient.sendPacket`, after destination
lookup and queueing, immediately before writing a received-packet frame.
Without a gate the code follows the original path. It deliberately does not
classify payloads or change encryption, handshakes, mesh or STUN.

When updating Tailscale, recopy this package, reapply those two changes, and run
both the upstream tests here and `hscontrol/derp/quota` and
`hscontrol/derp/server`. Quota enforcement requires the single embedded region;
Headscale rejects external maps when quotas are enabled. There is no standalone
quota-aware `derper` binary in this change.
