# 腾讯云上的 Headscale 如何通过 Cloudflare Worker 收发 Telegram 消息

适用于 `xiaoguan521/headscale` 的 `codex/relay-quota` 分支。Headscale 仍负责长轮询、用户和聊天白名单、限频、签发一次性 Key 和处理 `/quota`。腾讯云只需能通过 HTTPS 访问你自己的 Worker。

```text
腾讯云 Headscale ── HTTPS + 转发密钥 ──▶ 你的 Worker ── Bot Token ──▶ Telegram Bot API
微信 / OpenClaw ── POST /bot/issue-key ──▶ Headscale
SyRemote 客户端 ── 注册、DERP、STUN ──▶ 原来的 Headscale 和内置 DERP
```

只用独立域名（例如 `tg.example.com`）指向 Worker。保留原来的 `server_url`、微信接口和 DERP 配置。无需开放新的腾讯云入站端口，也不要给这个 Bot 设置 Telegram Webhook。

## 1. 准备两个独立的密钥

| 密钥                 | 放在哪里                           | 用途                                        |
| -------------------- | ---------------------------------- | ------------------------------------------- |
| `TELEGRAM_BOT_TOKEN` | 仅存入 Worker Secret               | 由 BotFather 签发，Worker 用它请求 Telegram |
| `RELAY_TOKEN`        | Worker Secret 和腾讯云上的只读文件 | 由你随机生成，Headscale 用它向 Worker 认证  |

Worker 能读到聊天消息和入网链接，也能影响机器人收到的指令。请使用自己控制的账号和域名，保护好两个密钥。不要复用微信签发令牌、Headscale 管理密钥或 Bot Token。不要记录请求体、Authorization 头或发往 Telegram 的完整 URL。仓库中的 Worker 默认关闭可观测性日志。

## 2. 在管理机部署 Worker

在仓库根目录执行以下命令。示例使用 Node.js 22 LTS 或更新版本、npm 和 Python 3。测试会模拟 Telegram，不会发消息。

```sh
cd deploy/telegram-worker
node --test worker.test.mjs
npx wrangler@4.177.0 deploy --dry-run
npx wrangler@4.177.0 login
```

首次部署可使用 Wrangler 返回的 `https://<名称>.<账号子域>.workers.dev`。如果腾讯云访问不稳定，使用 Cloudflare 已托管的独立子域名。将 `wrangler.jsonc` 的 `workers_dev` 改为 `false`，并在同一层加上下面的 `routes` 字段后部署。把示例域名换成自己的域名。

```json
{
  "workers_dev": false,
  "routes": [{ "pattern": "tg.example.com", "custom_domain": true }]
}
```

以下命令在仓库外创建临时目录，隐藏输入 Bot Token，并生成 32 字节随机转发密钥。保留当前终端，下一步还要使用 `$secret_dir`。如果是更新已有服务且希望沿用现有密钥，直接执行 `npx wrangler@4.177.0 deploy`，跳过密钥生成和上传。

```sh
umask 077
secret_dir="$(mktemp -d)"
python3 - "$secret_dir" <<'PY'
import getpass, json, pathlib, re, secrets, sys

directory = pathlib.Path(sys.argv[1])
bot = getpass.getpass("BotFather Token: ").strip()
if not re.fullmatch(r"[0-9]+:[A-Za-z0-9_-]+", bot):
    raise SystemExit("请检查 BotFather Token")
relay = secrets.token_hex(32)
(directory / "telegram_relay_token").write_text(relay + "\n")
(directory / "secrets.json").write_text(json.dumps({
    "TELEGRAM_BOT_TOKEN": bot, "RELAY_TOKEN": relay
}))
PY
npx wrangler@4.177.0 deploy --secrets-file "$secret_dir/secrets.json"
```

确认部署成功后，删除临时的 `secrets.json`。用安全通道只传输 `telegram_relay_token` 到服务器，下面假设 SSH 主机名为 `my-cvm`，目标目录已存在且可写。

```sh
rm -f "$secret_dir/secrets.json"
scp "$secret_dir/telegram_relay_token" my-cvm:/etc/headscale/secrets/telegram_relay_token
```

确认服务端文件完整、仅 Headscale 运行用户可读（例如权限 `0600`）。将密钥保存在密码管理器后，可删除临时文件和空目录。

```sh
rm -f "$secret_dir/telegram_relay_token"
rmdir "$secret_dir"
```

## 3. 在腾讯云配置 Headscale

先从腾讯云服务器检查域名、TLS 和 Worker 路由。这个探测没有凭据，**预期 HTTP 401**，不会消费 Telegram 消息。

```sh
curl --max-time 10 -sS -o /dev/null -w '%{http_code}\n' \
  -H 'Content-Type: application/json' -d '{}' https://tg.example.com/getUpdates
```

使用本分支包含这两个设置的新二进制，或等 [容器构建](https://github.com/xiaoguan521/headscale/actions/workflows/container-relay-quota.yml) 成功后使用 `ghcr.io/xiaoguan521/headscale-derp:relay-quota`。无法直接拉取时，参考[离线镜像导入说明](../../docs/ref/relay-quota.md)。

在现有 `key_issuer` 中替换 `telegram` 段。保留原来的 `user`、`tags`、`webhook` 和频率限制。下例中的 `default` 应换成已存在的用户。两处 ID 均为示例，请换成自己的数字 ID，限制在私聊中签发。

```yaml
key_issuer:
  enabled: true
  user: default
  tags: ["tag:relay-metered"]
  ephemeral: false
  ttl: 15m
  telegram:
    enabled: true
    api_base_url: https://tg.example.com
    relay_token: file:/run/secrets/telegram_relay_token
    allowed_user_ids: ["123456789"]
    allowed_chat_ids: ["123456789"]
    poll_timeout: 30s
```

**删除原来的 `bot_token` 和环境变量 `HEADSCALE_KEY_ISSUER_TELEGRAM_BOT_TOKEN`。** 本 Worker 使用 `relay_token`。只配 `bot_token` 时，客户端使用标准 Telegram 路径，URL 会带 Bot Token，不能这样接入本 Worker。域名只填 HTTPS 源地址，不加路径、用户名、查询参数或片段。也可以通过 `HEADSCALE_KEY_ISSUER_TELEGRAM_API_BASE_URL` 和 `HEADSCALE_KEY_ISSUER_TELEGRAM_RELAY_TOKEN` 配置，后者支持 `file:`。

使用 Docker Compose 时，在原有 Headscale 服务的 `volumes` 列表追加一项。保留配置和数据卷。

```yaml
- /etc/headscale/secrets/telegram_relay_token:/run/secrets/telegram_relay_token:ro
```

在 Compose 目录执行。离线导入镜像的环境跳过 `pull`。若直接运行二进制，把 `file:` 改成主机上的实际路径，执行 `headscale check config /etc/headscale/config.yaml` 后重启服务。配置检查不会读取密钥文件，启动时才会读取。

```sh
docker compose pull headscale
docker compose run --rm --no-deps headscale check config /etc/headscale/config.yaml
docker compose up -d --force-recreate headscale
```

如果新设备应受 200 MiB 限制，请核对 `key_issuer.tags` 与 `derp.quota.tags` 是否都包含已授权的 `tag:relay-metered`。继续使用 `limit_bytes: 209715200` 和 `action: expire-node`。详见[签发配置](../../docs/ref/key-issuer.md)和[中继配额](../../docs/ref/relay-quota.md)。

## 4. 验收和排错

1. 只运行一个轮询实例。如果这个 Bot 曾设置过 Telegram Webhook，先通过可信管理端调用 [deleteWebhook](https://core.telegram.org/bots/api#deletewebhook)。Worker 不开放管理 API。
2. 在 Telegram 私聊机器人发送 `/help` 和 `/quota`。后者显示 24 小时内的剩余签发次数。再发送 `/key office-pc`，确认入网链接仍使用 Headscale 原域名。不要把返回的 Key 贴到日志或群聊。
3. 用未授权账号发送 `/key`，确认没有收到 Key。微信继续使用原来的 `POST /bot/issue-key`。

| 现象               | 排查项                                                                               |
| ------------------ | ------------------------------------------------------------------------------------ |
| 超时或 TLS 错误    | 从腾讯云实测域名和证书，检查出站 HTTPS、防火墙及长轮询超时。避免交互式验证页面和跳转 |
| 配置提示未知字段   | 核对二进制或镜像是否包含本分支的新提交。旧镜像不支持这两个字段                       |
| 正常运行时出现 401 | 检查两端转发密钥是否一致，以及 BotFather Token 是否有效                              |
| 404、405 或 415    | 检查域名及配置。仅接受 `POST /getUpdates` 和 `POST /sendMessage`，正文为 JSON        |
| 409                | 排查其他轮询进程和 Telegram Webhook                                                  |
| 503                | 核对 Worker 的两个 Secret。转发密钥限 32–128 个字母、数字、下划线或连字符            |
| 502 或 429         | 检查上游连接或限频。不要对发送消息自动重放                                           |

**回滚**时先确认腾讯云可直达 Telegram，再同时移除 `api_base_url`、`relay_token` 及其环境变量，恢复 `bot_token: file:/run/secrets/telegram_bot_token` 并重启。如果仍无法直连，可暂时关闭 Telegram，保留已启用的微信通道。两个通道都关闭时也要关闭 `key_issuer.enabled`。不用更改 DERP 或清空配额数据库。

相关资料中，[Telegram Bot API](https://core.telegram.org/bots/api#getupdates) 说明了长轮询的要求，Cloudflare 提供 [Secrets 管理](https://developers.cloudflare.com/workers/configuration/secrets/)和[自定义域名](https://developers.cloudflare.com/workers/configuration/routing/custom-domains/)说明。
