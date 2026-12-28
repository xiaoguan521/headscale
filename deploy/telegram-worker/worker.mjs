import { timingSafeEqual } from "node:crypto";

const encoder = new TextEncoder();
const maxBodyBytes = 64 * 1024;

function authorized(header, secret) {
  const actual = encoder.encode(header ?? "");
  const expected = encoder.encode(`Bearer ${secret}`);
  return actual.length === expected.length && timingSafeEqual(actual, expected);
}

// Never echo request data, Telegram errors, redirect targets or exceptions.
function failure(status) {
  const headers = { "Cache-Control": "no-store" };
  if (status === 405) headers.Allow = "POST";
  return new Response(null, { status, headers });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (
      url.protocol !== "https:" ||
      url.search ||
      (url.pathname !== "/getUpdates" && url.pathname !== "/sendMessage")
    ) {
      return failure(404);
    }
    if (request.method !== "POST") return failure(405);

    const { RELAY_TOKEN, TELEGRAM_BOT_TOKEN } = env;
    if (
      !/^[A-Za-z0-9_-]{32,128}$/.test(RELAY_TOKEN ?? "") ||
      !/^[0-9]+:[A-Za-z0-9_-]+$/.test(TELEGRAM_BOT_TOKEN ?? "")
    ) {
      return failure(503);
    }
    if (!authorized(request.headers.get("Authorization"), RELAY_TOKEN)) {
      return failure(401);
    }

    const type = request.headers.get("Content-Type")?.split(";")[0].trim();
    if (type?.toLowerCase() !== "application/json" || request.headers.has("Content-Encoding")) {
      return failure(415);
    }
    // Headscale sends a fixed-length JSON POST. Reject unbounded uploads.
    const length = Number(request.headers.get("Content-Length"));
    if (!Number.isSafeInteger(length) || length < 1) return failure(411);
    if (length > maxBodyBytes) return failure(413);

    try {
      const upstream = await fetch(`https://api.telegram.org/bot${TELEGRAM_BOT_TOKEN}${url.pathname}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: request.body,
        signal: request.signal,
        redirect: "manual",
        cache: "no-store",
      });
      if (!upstream.ok) {
        return failure(upstream.status >= 400 ? upstream.status : 502);
      }
      return new Response(upstream.body, {
        status: upstream.status,
        headers: { "Content-Type": "application/json", "Cache-Control": "no-store" },
      });
    } catch {
      return failure(502);
    }
  },
};
