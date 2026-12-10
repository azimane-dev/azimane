/**
 * Azimane Official Website — Cloudflare Worker + Static Assets (azimane.dev)
 *
 * - Serves static assets from ./static via env.ASSETS
 * - Handles POST /api/waitlist with optional WAITLIST_KV or WAITLIST_WEBHOOK_URL bindings
 */

const SECURITY_HEADERS = {
  'X-Frame-Options': 'DENY',
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
  'Content-Security-Policy':
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
};

function jsonResponse(payload, status = 200) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      ...SECURITY_HEADERS
    }
  });
}

async function handleWaitlist(request, env) {
  let body;
  try {
    body = await request.json();
  } catch {
    return jsonResponse({ ok: false, error: 'Invalid JSON payload' }, 400);
  }

  const email = String(body?.email || '').trim().slice(0, 180);
  const plan = String(body?.plan || 'pro').trim().slice(0, 40);
  const harness = String(body?.harness || 'unknown').trim().slice(0, 60);
  const note = String(body?.note || '').trim().slice(0, 600);

  if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    return jsonResponse({ ok: false, error: 'Valid email is required' }, 400);
  }

  const entry = {
    email,
    plan,
    harness,
    note,
    submittedAt: new Date().toISOString()
  };

  let persisted = false;

  if (env?.WAITLIST_KV && typeof env.WAITLIST_KV.put === 'function') {
    const key = `waitlist:${Date.now()}:${crypto.randomUUID().slice(0, 8)}`;
    await env.WAITLIST_KV.put(key, JSON.stringify(entry));
    persisted = true;
  }

  if (env?.WAITLIST_WEBHOOK_URL) {
    const webhookRes = await fetch(env.WAITLIST_WEBHOOK_URL, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        content: `**[Azimane ${plan.toUpperCase()}]** ${email} (${harness})${note ? `\n> ${note}` : ''}`,
        ...entry
      })
    });
    if (webhookRes.ok) {
      persisted = true;
    }
  }

  if (!persisted) {
    return jsonResponse({ ok: false, fallback: 'mailto' }, 501);
  }

  return jsonResponse({ ok: true });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (request.method === 'POST' && url.pathname === '/api/waitlist') {
      return handleWaitlist(request, env);
    }

    const assetRes = await env.ASSETS.fetch(request);
    const headers = new Headers(assetRes.headers);
    for (const [k, v] of Object.entries(SECURITY_HEADERS)) {
      if (!headers.has(k)) headers.set(k, v);
    }
    return new Response(assetRes.body, {
      status: assetRes.status,
      statusText: assetRes.statusText,
      headers
    });
  }
};
