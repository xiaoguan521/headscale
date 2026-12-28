import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { test } from "node:test";
import worker from "./worker.mjs";

const env = {
  RELAY_TOKEN: randomBytes(32).toString("hex"),
  TELEGRAM_BOT_TOKEN: `1234:${randomBytes(32).toString("hex")}`,
};

function post(path, body = "{}", headers = {}) {
  return new Request(`https://tg.example.com${path}`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${env.RELAY_TOKEN}`,
      "Content-Type": "application/json",
      "Content-Length": String(Buffer.byteLength(body)),
      ...headers,
    },
    body,
  });
}

for (const [method, payload, result] of [
  ["getUpdates", { offset: 123, timeout: 60, allowed_updates: ["message"] }, [{ update_id: 124 }]],
  ["sendMessage", { chat_id: 321, text: "一次性 Key", disable_web_page_preview: true }, { message_id: 7 }],
]) {
  test(`forwards only the ${method} payload to the configured bot`, async (t) => {
    const body = JSON.stringify(payload);
    const req = post(`/${method}`, body, { Cookie: "private", "X-Forwarded-Host": "other.example.com" });
    const upstream = t.mock.method(globalThis, "fetch", async (url, options) => {
      assert.equal(url, `https://api.telegram.org/bot${env.TELEGRAM_BOT_TOKEN}/${method}`);
      assert.equal(options.method, "POST");
      assert.equal(options.redirect, "manual");
      assert.equal(options.cache, "no-store");
      assert.deepEqual([...new Headers(options.headers)], [["content-type", "application/json"]]);
      assert.equal(await new Response(options.body).text(), body);
      return Response.json({ ok: true, result }, { headers: { "Set-Cookie": "private" } });
    });

    const response = await worker.fetch(req, env);
    assert.equal(upstream.mock.callCount(), 1);
    assert.equal(response.status, 200);
    assert.equal(response.headers.get("Cache-Control"), "no-store");
    assert.equal(response.headers.get("Set-Cookie"), null);
    assert.deepEqual(await response.json(), { ok: true, result });
  });
}

test("rejects missing secrets, unauthorized calls and other routes before fetch", async (t) => {
  const upstream = t.mock.method(globalThis, "fetch", () => {
    throw new Error("unexpected upstream request");
  });
  const missing = post("/getUpdates");
  missing.headers.delete("Authorization");
  const noLength = post("/sendMessage");
  noLength.headers.delete("Content-Length");
  const wrong = `Bearer ${randomBytes(32).toString("hex")}`;
  const invalid = [
    [missing, 401],
    [post("/getUpdates", "{}", { Authorization: wrong }), 401],
    [post("/sendMessage"), 503, { RELAY_TOKEN: env.RELAY_TOKEN }],
    [post("/sendMessage"), 503, { TELEGRAM_BOT_TOKEN: env.TELEGRAM_BOT_TOKEN }],
    [post("/sendMessage"), 503, { ...env, RELAY_TOKEN: "weak" }],
    [post("/sendMessage"), 503, { ...env, TELEGRAM_BOT_TOKEN: "123:bad/extra" }],
    [new Request("https://tg.example.com/getUpdates"), 405],
    [new Request("http://tg.example.com/sendMessage"), 404],
    [post("/setWebhook"), 404],
    [post("/bot123:abc/getUpdates"), 404],
    [post("/getUpdates?url=https://other.example.com"), 404],
    [post("/sendMessage/extra"), 404],
    [post("/sendMessage", "{}", { "Content-Type": "text/plain" }), 415],
    [post("/sendMessage", "{}", { "Content-Encoding": "gzip" }), 415],
    [post("/sendMessage", "x".repeat(65537)), 413],
    [noLength, 411],
  ];
  for (const [req, status, config = env] of invalid) {
    const response = await worker.fetch(req, config);
    assert.equal(response.status, status);
    assert.equal(response.headers.get("Cache-Control"), "no-store");
    assert.equal(await response.text(), "");
  }
  assert.equal(upstream.mock.callCount(), 0);
});

test("preserves Telegram errors without replaying redirects or disclosing secrets", async (t) => {
  for (const [status, expected] of [
    [307, 502],
    [409, 409],
    [429, 429],
    [500, 500],
    [0, 502],
  ]) {
    const upstream = t.mock.method(globalThis, "fetch", async () => {
      if (!status) throw new Error(env.TELEGRAM_BOT_TOKEN);
      return new Response(env.TELEGRAM_BOT_TOKEN, {
        status,
        headers: { Location: "https://other.example.com/" },
      });
    });
    const response = await worker.fetch(post("/sendMessage"), env);
    assert.equal(upstream.mock.callCount(), 1);
    assert.equal(response.status, expected);
    assert.equal(response.headers.get("Location"), null);
    assert.equal(await response.text(), "");
    upstream.mock.restore();
  }
});
