# Embedded DERP relay quotas

This fork adds an optional persistent allowance to the embedded DERP server.
The feature is disabled by default. It changes no existing deployment until
`derp.quota.enabled` is set. There is no built-in allowance: set a positive byte
count through `derp.quota.limit_bytes` or `HEADSCALE_DERP_QUOTA_LIMIT_BYTES` in the
server environment. The allowance combines sent and received relay payloads for
each explicitly selected node. Enabling quotas without a positive allowance is
refused instead of using a fallback value or silently granting unlimited relay.
Restart Headscale after changing quota settings; these settings are not hot-reloaded.

The default action, `expire-node`, expires the entire node and publishes that
change to peers. It affects **both direct and relayed connections after expiry**.
Choose `deny-relay` instead to keep the node authorized and drop only relayed
payloads; existing direct paths continue to work. An exhausted relay allowance
can also prevent discovery over DERP, so new direct paths are not guaranteed.

## Build the container with GitHub Actions

The `Build Headscale DERP container` workflow builds this fork's Headscale with
its embedded DERP and quota guard. It runs on pushes to `codex/relay-quota`;
existing runs can be rerun from Actions. Manual dispatch becomes available once
the workflow is on the default branch. It does not use `Dockerfile.derper`, which
builds the original standalone Tailscale relay for integration tests.

The workflow tests configuration and DERP forwarding, builds `linux/amd64` and
`linux/arm64` with the repository's pinned Go version, and publishes a
`sha-<commit>` image tag to `ghcr.io/xiaoguan521/headscale-derp`. Subsequent steps
use its immutable digest. A container smoke test
checks the source commit, rejects missing/zero allowances, and starts the server
with an environment-provided allowance. Only then does `relay-quota` advance.

The Actions run also uploads `headscale-derp-linux-images`, containing a separate
Docker-loadable archive for each architecture, `SHA256SUMS`, and image/source
metadata. Select the archive for the destination server:

```sh
docker load -i headscale-derp-linux-amd64.tar.gz
```

The archive tags the loaded image as
`ghcr.io/xiaoguan521/headscale-derp:relay-quota`. Use this image in the existing
Compose service and keep the existing configuration and data mounts. For
registry pulls, authenticate if the GHCR package is private. No server is
automatically deployed by this workflow.

## Enable in a test deployment

Keep the control-plane URL, TLS, DNS and database configuration of your test
deployment. Add this section, substituting real IDs. Do not replace a production
configuration with this fragment. The 200 MiB (209715200 bytes) value below is an
example chosen in the server configuration, not a limit compiled into Headscale.

```yaml
derp:
  server:
    enabled: true
    verify_clients: true
    add_region_to_map: true
    region_id: 999
    region_code: self
    region_name: Self-hosted relay
    stun_listen_addr: "0.0.0.0:3478"
    private_key_path: /var/lib/headscale/derp_server_private.key
  urls: []
  paths: []
  refresh_interval: 0s
  quota:
    enabled: true
    database_path: /var/lib/headscale/relay-quota.sqlite
    limit_bytes: 209715200 # Example: 200 MiB; choose your own positive byte count.
    action: expire-node
    node_ids: ["42"]
    tags: ["tag:relay-metered"]
    exempt_node_ids: ["1"]
```

### Docker Compose environment

Alternatively, add the environment variable to the existing Headscale service
in the server's Compose file. Headscale gives the environment variable priority
over the configuration file:

```yaml
services:
  headscale:
    environment:
      HEADSCALE_DERP_QUOTA_LIMIT_BYTES: "209715200"
```

Or load it from a server-side `.env` file with an explicit `env_file` entry:

```yaml
services:
  headscale:
    env_file:
      - .env
```

```dotenv
HEADSCALE_DERP_QUOTA_LIMIT_BYTES=209715200
```

Apply changes with `docker compose up -d --force-recreate headscale`. Changing
the allowance requires a server restart or container recreation, not a rebuild
of the binary or image. Existing usage and blocking are retained; granting a
new epoch still requires an explicit administrator reset.

`server_url` must use HTTPS and the embedded DERP must be reachable. Persist the
whole `/var/lib/headscale` directory in Docker Compose, including the quota
database and its `-wal`/`-shm` files. Back it up with Headscale stopped, or use
SQLite's online backup facility. Never copy only a live database's main file.
Use one ledger for one Headscale process; multi-instance or separate `derper`
quotas are not implemented.

Selection is the union of `node_ids` and **authorized** `tags`, with exemptions
taking precedence. Client-requested tags do not select a node. Infrastructure,
exit nodes and administrator devices should be exempt unless you explicitly
want to charge their payloads too. Enabling without a selector is refused.
Removing a selector or granting an exemption never deletes recorded usage.

Quotas require the verified embedded DERP as the only advertised region.
External map URLs, files and injected maps are refused at startup instead of
silently leaving an unmetered public relay available. This does not constrain
traffic through unrelated networks or relays not managed by this Headscale.

For an isolated smoke test, use `limit_bytes: 1048576` and two disposable nodes,
then force their traffic through the embedded DERP. Verify the peer list updates
after expiry. Direct traffic by itself must not change the ledger. Restore the
desired limit before granting a new allowance. The automated tests use loopback
connections and temporary databases, with no production nodes or external API.

## Accounting and failure behavior

- A stable Headscale node ID owns its ledger entry. Key rotation, reauthentication,
  process restart and reinstalling the client do not reset that ID's usage.
- A transfer between two metered nodes charges its payload length to each node
  once. An exempt peer is not charged. This is a per-node allowance, not a single
  aggregate server bandwidth counter.
- Admission checks both endpoints atomically before charging either. A refused
  packet, unknown destination or queue drop does not charge its other endpoint.
  The first packet that cannot fit blocks the remaining allowance without
  charging that packet; the unused remainder is smaller than that packet.
- Billing covers payload bytes **accepted by the destination writer**, including
  encrypted data and discovery payloads. It excludes TCP/TLS framing, STUN and
  direct UDP. There is no unmetered payload type a modified client can select.
- This is not an acknowledgement of remote delivery. Bytes admitted just before
  a subsequent socket failure or crash stay charged. The ledger commits with
  SQLite WAL and `synchronous=FULL` before the writer accepts the payload.
- Ledger errors refuse metered relay traffic and are logged with throttling.
  The expiry outbox is durable and retried about once per second. Failed expiry
  never grants more relay bytes. A crash between expiry and acknowledging its
  outbox entry safely repeats the idempotent expiry.
- Full-node expiry does not execute `tailscale logout` on the remote device.
  It uses Headscale's normal expiry and map updates; a disconnected client learns
  the change when it reconnects. It cannot revoke data already delivered or
  synchronously tear down a WireGuard session on an unreachable remote peer.

The persistent transaction per admitted packet trades throughput for durable
accounting. Benchmark on the target storage before using a busy relay:

```sh
go test ./hscontrol/derp/quota -run '^$' -bench BenchmarkPersistentAdmission -benchmem
```

## Administrator status and reset

Both endpoints use API v0's normal authentication and scopes:

- `GET /api/headscale/v0/nodes/{id}/relay-quota` needs `devices:core:read`.
- `POST /api/headscale/v0/nodes/{id}/relay-quota/reset` needs `devices:core` and
  JSON `{"expectedGeneration": 1}` with the generation just read from GET.

They can also be called locally over Headscale's Unix socket. The examples
require `curl` on the server and permission to use that socket.

```sh
curl --unix-socket /var/run/headscale/headscale.sock \
  http://localhost/api/headscale/v0/nodes/42/relay-quota

curl --unix-socket /var/run/headscale/headscale.sock \
  -H 'Content-Type: application/json' \
  -d '{"expectedGeneration":1}' \
  http://localhost/api/headscale/v0/nodes/42/relay-quota/reset
```

Status returns `nodeId`, `usedBytes`, `limitBytes`, `generation`, `metered`,
`blocked`, `expiryPending` and `action`. A successful reset increments the
generation, clears usage/blocking and cancels pending expiry under the same lock.
A stale generation returns HTTP 412 and changes nothing. Disabled quota returns
`update_refused`. An unknown node returns 404. Reset **does not** approve or
unexpire a node: after granting the new allowance, authorize its normal login
again. If an in-progress expiry completes before reset, the node stays expired.

With `expire-node`, registration checks the authenticated machine's known
profile, or its known profiles when a new node key is presented, before accepting
another login. A still-metered, exhausted profile cannot renew itself using an
old enrollment key. A known exempt profile keeps its own access.

Use **non-reusable, non-ephemeral enrollment keys**, issued by an administrator,
for metered devices. A completely new machine identity or an administrator's
delete-and-recreate is a new enrollment, not the old node's quota epoch. This
feature is not an account-level licensing system and cannot identify a wiped
client with a new machine identity and an otherwise valid reusable key. Do not
give clients an administrator API key to query or reset their quota.

## Rollback and upstream maintenance

Stop the test deployment, restore the prior image/configuration, and remove the
`derp.quota` section when using an upstream build with strict configuration.
The primary Headscale database schema is unchanged. Retain the quota ledger:
restoring this fork without it would grant fresh allowances. Switching off
`expire-node` does not unexpire nodes that it already expired.

The pinned DERP package and its BSD license are kept in
`third_party/derpserver`; its `UPSTREAM.md` lists the minimal packet-gate patch
and the regression tests to run on a Tailscale dependency update.
