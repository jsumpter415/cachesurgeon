const UPSTREAM_ORIGIN = "https://cachesurgeon-gateway-production.up.railway.app";
const MAX_WEBHOOK_BYTES = 1024 * 1024; // 1 MiB

function isAllowedHealth(method, pathname) {
  return (
    pathname === "/api/health" &&
    (method === "GET" || method === "HEAD" || method === "OPTIONS")
  );
}

function isAllowedBillingWebhook(method, pathname) {
  return pathname === "/api/webhooks/billing" && method === "POST";
}

function edgeError(message, status) {
  return new Response(JSON.stringify({ detail: message }), {
    status,
    headers: {
      "Content-Type": "application/json",
      "Cache-Control": "no-store",
      "X-CacheSurgeon-Edge": "cloudflare-worker",
    },
  });
}

export default {
  async fetch(request, env) {
    const incomingUrl = new URL(request.url);
    const pathname = incomingUrl.pathname;

    // Reject network-path / backslash tricks before routing.
    if (pathname.startsWith("//") || pathname.includes("\\")) {
      return edgeError("Not found", 404);
    }

    const health = isAllowedHealth(request.method, pathname);
    const billing = isAllowedBillingWebhook(request.method, pathname);
    if (!health && !billing) {
      return edgeError("Not found", 404);
    }

    const upstreamUrl = new URL(UPSTREAM_ORIGIN);
    upstreamUrl.pathname = pathname;
    if (upstreamUrl.origin !== UPSTREAM_ORIGIN) {
      return edgeError("Invalid upstream", 400);
    }

    const headers = new Headers();
    headers.set("X-Forwarded-Host", incomingUrl.host);
    headers.set("X-Forwarded-Proto", incomingUrl.protocol.replace(":", ""));
    if (env && env.ORIGIN_SECRET) {
      headers.set("X-CacheSurgeon-Origin-Auth", env.ORIGIN_SECRET);
    }

    let body;
    if (billing) {
      const sigHeaders = [
        "stripe-signature",
        "x-signature",
        "x-cachesurgeon-signature",
      ];
      let hasSig = false;
      for (const name of sigHeaders) {
        const val = request.headers.get(name);
        if (val) {
          headers.set(name, val);
          hasSig = true;
        }
      }
      if (!hasSig) {
        return edgeError("Missing webhook signature.", 401);
      }

      const contentLengthRaw = request.headers.get("content-length");
      if (contentLengthRaw !== null) {
        const contentLength = Number(contentLengthRaw);
        if (!Number.isFinite(contentLength) || contentLength > MAX_WEBHOOK_BYTES) {
          return edgeError("Webhook payload exceeds 1 MiB limit.", 413);
        }
      }

      // Buffer with a strict byte cap so chunked bodies cannot bypass Content-Length.
      const reader = request.body ? request.body.getReader() : null;
      if (reader) {
        const chunks = [];
        let total = 0;
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          total += value.byteLength;
          if (total > MAX_WEBHOOK_BYTES) {
            await reader.cancel();
            return edgeError("Webhook payload exceeds 1 MiB limit.", 413);
          }
          chunks.push(value);
        }
        const merged = new Uint8Array(total);
        let offset = 0;
        for (const chunk of chunks) {
          merged.set(chunk, offset);
          offset += chunk.byteLength;
        }
        body = merged;
      }

      const contentType = request.headers.get("content-type");
      if (contentType) headers.set("Content-Type", contentType);
      const userAgent = request.headers.get("user-agent");
      if (userAgent) headers.set("User-Agent", userAgent);
    } else {
      for (const name of [
        "origin",
        "access-control-request-method",
        "access-control-request-headers",
        "access-control-request-private-network",
      ]) {
        const val = request.headers.get(name);
        if (val) headers.set(name, val);
      }
    }

    const upstreamResponse = await fetch(upstreamUrl.toString(), {
      method: request.method,
      headers,
      body,
      redirect: "manual",
    });

    const responseHeaders = new Headers(upstreamResponse.headers);
    responseHeaders.set("X-CacheSurgeon-Edge", "cloudflare-worker");
    if (billing) {
      responseHeaders.set("Cache-Control", "no-store");
    }

    return new Response(upstreamResponse.body, {
      status: upstreamResponse.status,
      statusText: upstreamResponse.statusText,
      headers: responseHeaders,
    });
  },
};
