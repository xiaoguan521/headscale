# Built-in One-Time Key Issuer (Telegram Bot & Webhook / OpenClaw)

Headscale includes an optional, disabled-by-default **one-time pre-authentication key issuer** (`key_issuer`) designed for issuing short-lived, single-use enrollment keys directly from:

1. **Telegram Bot** — built-in long-polling worker inside `headscale serve` (no public webhook URL required).
1. **HTTP Webhook (`POST /bot/issue-key`)** — authenticated JSON endpoint for external bots such as **微信龙虾 (OpenClaw)**, WeChat bridges, or internal scripts.

Every key minted by `key_issuer` is strictly:

- **One-time (`reusable: false`)** — invalid immediately after a single device registers.
- **Short-lived** — default `15m`, bounded to `[1m, 24h]`.
- **Rate-limited & audited** — per-requester cooldown + rolling 24-hour cap, with structured audit logs that never print key secrets or bot tokens.
- **Relay-quota friendly** — attach `tags: ["tag:relay-metered"]` so newly enrolled devices are automatically metered by `derp.quota`.

## Configuration Example (`config.yaml`)

Combine `derp.quota` (for example, 200 MiB relayed traffic allowance while direct P2P stays unmetered) with `key_issuer`:

```yaml
server_url: https://tail.201807.xyz

derp:
  urls: []
  paths: []
  server:
    enabled: true
    region_id: 999
    verify_clients: true
    add_region_to_map: true
    stun_listen_addr: 0.0.0.0:3478
    private_key_path: /var/lib/headscale/derp_server_private.key
  quota:
    enabled: true
    database_path: /var/lib/headscale/relay-quota.sqlite
    limit_bytes: 209715200 # 200 MiB
    action: expire-node
    tags:
      - tag:relay-metered

key_issuer:
  enabled: true
  user: default
  tags:
    - tag:relay-metered
  ephemeral: false
  ttl: 15m
  max_ttl: 1h
  daily_limit: 10
  cooldown: 30s

  telegram:
    enabled: true
    bot_token: file:/run/secrets/telegram_bot_token
    allowed_user_ids:
      - "123456789"
    # Optional: restrict to specific chat or group IDs
    allowed_chat_ids: []
    poll_timeout: 30s

  webhook:
    enabled: true
    token: file:/run/secrets/key_issuer_token
    # Optional: leave empty to allow any requester string from an authenticated caller
    allowed_requesters: []
```

> **Tip**: Both `key_issuer.telegram.bot_token` and `key_issuer.webhook.token` support `file:<path>` secrets and environment variables (`HEADSCALE_KEY_ISSUER_TELEGRAM_BOT_TOKEN`, `HEADSCALE_KEY_ISSUER_WEBHOOK_TOKEN`). Secret values are automatically redacted from config dumps.

Make sure your ACL policy defines `tagOwners` for any tag listed in `key_issuer.tags`, for example:

```json
{
  "tagOwners": {
    "tag:relay-metered": ["default"]
  }
}
```

## 1. Telegram Bot Setup

If the server cannot reliably reach Telegram, follow the
[Cloudflare Worker deployment guide (中文)](https://github.com/xiaoguan521/headscale/blob/codex/relay-quota/deploy/telegram-worker/README.md).
Set `key_issuer.telegram.api_base_url` and `relay_token` together and remove
`bot_token` from Headscale. The Worker keeps the BotFather token and relays
only `getUpdates` and `sendMessage`. Headscale still runs the poller and
enforces the same allowlists and issuance limits. No Telegram webhook is needed.

For direct Telegram access, leave both relay settings empty and follow these steps.

1. Create a bot with `@BotFather` and save the bot token to `/run/secrets/telegram_bot_token` (`chmod 600`).
1. Add your numeric Telegram user ID to `key_issuer.telegram.allowed_user_ids` (quoted as a string).
    - If you do not know your numeric user ID, temporarily add any placeholder numeric ID (e.g. `"1"`), start Headscale, send `/start` to your bot, and the bot will reply with your exact numeric `User ID` and `Chat ID` while denying key issuance.
1. Supported commands:
    - `/key` — mint a one-time short-lived key and return a SyRemote-ready invite URL (`https://<server_url>?key=<key>`).
    - `/key office-pc` — mint a one-time key with a prefilled hostname (`https://<server_url>?key=<key>&hostname=office-pc`).
    - `/quota` — check your remaining 24-hour allowance and cooldown status.
    - `/help` — show command usage.

## 2. Webhook API (`POST /bot/issue-key`) & 微信龙虾 (OpenClaw) Integration

### Endpoint Specification

- **Method & Path**: `POST https://<server_url>/bot/issue-key`
- **Authentication** (either header):
    - `Authorization: Bearer <token>`
    - `X-Issuer-Token: <token>`
- **Request JSON** (all fields optional):

```json
{
  "requester": "wx:alice",
  "hostname": "alice-win",
  "ttl": "15m",
  "note": "wechat-openclaw"
}
```

You may also pass `"ttl_seconds": 900` instead of `"ttl"`. Requested lifetimes are rejected if shorter than `1m` or longer than `key_issuer.max_ttl`.

- **Response JSON (`200 OK`, `Cache-Control: no-store`)**:

```json
{
  "key": "hskey-auth-...",
  "key_id": 42,
  "login_server": "https://tail.201807.xyz",
  "invite_url": "https://tail.201807.xyz?hostname=alice-win&key=hskey-auth-...",
  "reusable": false,
  "ephemeral": false,
  "expires_at": "2026-12-26T07:15:00Z",
  "ttl_seconds": 900,
  "user": "default",
  "tags": ["tag:relay-metered"],
  "hostname": "alice-win",
  "remaining_today": 9,
  "daily_limit": 10
}
```

- **Status Codes**:
    - `200 OK`: key minted
    - `400 Bad Request`: malformed JSON, invalid hostname, or TTL out of bounds
    - `401 Unauthorized`: missing or invalid token
    - `403 Forbidden`: `requester` is not in `key_issuer.webhook.allowed_requesters`
    - `429 Too Many Requests`: cooldown or daily limit reached (includes `Retry-After` header)

### Quick `curl` Test

```bash
curl -sS -X POST https://tail.201807.xyz/bot/issue-key \
  -H "Authorization: Bearer $KEY_ISSUER_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"requester":"wx:owner","hostname":"demo-pc","ttl":"15m"}' | jq .
```

### 微信龙虾 (OpenClaw) Skill Example

Save a small script or OpenClaw skill on the machine running 微信龙虾:

```bash
#!/usr/bin/env bash
set -euo pipefail

REQUESTER="${1:-wx:owner}"
HOSTNAME="${2:-}"
TTL="${3:-15m}"

PAYLOAD=$(jq -n \
  --arg requester "$REQUESTER" \
  --arg hostname "$HOSTNAME" \
  --arg ttl "$TTL" \
  '{requester: $requester, hostname: $hostname, ttl: $ttl, note: "openclaw"}')

RESP=$(curl -sS -f -X POST "${HEADSCALE_URL%/}/bot/issue-key" \
  -H "Authorization: Bearer ${KEY_ISSUER_TOKEN}" \
  -H "Content-Type: application/json" \
  -d "$PAYLOAD")

INVITE=$(echo "$RESP" | jq -r '.invite_url')
EXPIRES=$(echo "$RESP" | jq -r '.expires_at')
REMAIN=$(echo "$RESP" | jq -r '.remaining_today')

cat <<EOF
已生成一次性短期入网链接（15分钟内有效，仅限单台设备使用一次）：
$INVITE

过期时间 (UTC)：$EXPIRES
24小时剩余次数：$REMAIN
打开 SyRemote 粘贴上方链接即可自动入网。
EOF
```

In OpenClaw's Skill instructions, tell the agent: when an authorized WeChat user asks for a SyRemote/Headscale invite key (e.g. "发个入网key" or "给新电脑发个key"), run this script with the user's WeChat ID as `REQUESTER` and reply with the output directly.
