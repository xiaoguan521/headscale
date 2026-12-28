# SyRemote Multi-User & Cross-User Remote Assistance

Headscale includes an optional `/syremote/api/*` control-plane extension enabling:

- **Per-user isolation**: Every registered SyRemote account maps 1:1 to a dedicated Headscale user. Combined with `autogroup:self` ACL rules, users only see and connect to their own devices.
- **Self-service device enrollment & management**: Logged-in clients automatically mint 5-minute single-use `PreAuthKey`s for their own user and can list, rename, or remove their own nodes.
- **Cross-user remote assistance (Partner ID + Verification Code)**: Each node receives a stable 9-digit partner ID and a 6-digit verification code (or custom fixed password). When a helper connects with a valid code, Headscale dynamically overlays a temporary, node-to-node bidirectional `AssistGrant` (default TTL 2h, immediately revocable by either side or by disabling assistance) without mutating the base ACL file.

## 1. Enable in `config.yaml`

```yaml
syremote:
  enabled: true
  require_invite_code: false # set true to require admin-issued invite codes
  admin_token: "replace-with-a-long-random-secret"
  assist_grant_ttl: 2h
  default_plan: "free"
```

> `jwt_secret` is optional: when omitted, Headscale derives a stable signing and encryption key from `noise.private_key_path`.

## 2. Recommended Multi-User ACL (`acl.json`)

```json
{
  "acls": [
    {
      "action": "accept",
      "src": ["autogroup:member"],
      "dst": ["autogroup:self:*"]
    }
  ]
}
```

With this policy:
- Devices belonging to User A can only see and reach User A's devices.
- Devices belonging to User B can only see and reach User B's devices.
- When User A assists a specific device of User B via Partner ID + Verification Code, **only that exact pair of nodes** temporarily sees each other and exchanges packets until disconnected or expired.

## 3. Bind an Existing Headscale User (Optional)

If your server already has an existing user (e.g. `xiaochen`) with enrolled devices, bind a SyRemote account to it without touching existing nodes:

```bash
curl -X POST https://hs.example.com/syremote/api/admin/bind-account \
  -H "X-SyRemote-Admin-Token: <admin_token>" \
  -H "Content-Type: application/json" \
  -d '{
    "username": "xiaochen",
    "password": "your-strong-password",
    "headscaleUserName": "xiaochen",
    "plan": "pro",
    "isAdmin": true
  }'
```

## 4. Mint Registration Invite Codes (When `require_invite_code: true`)

```bash
curl -X POST https://hs.example.com/syremote/api/admin/invite-codes \
  -H "X-SyRemote-Admin-Token: <admin_token>" \
  -H "Content-Type: application/json" \
  -d '{"maxUses": 5, "ttlHours": 168}'
```
