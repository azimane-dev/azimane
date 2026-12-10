/**
 * Cloudflare Pages Function: POST /api/waitlist
 *
 * Zero-dependency handler for Early Access / Team Demo requests.
 * Supports optional bindings configured in Cloudflare Pages Settings:
 *   - WAITLIST_WEBHOOK_URL (secret/env var): Discord, Slack, or webhook endpoint
 *   - WAITLIST_KV (KV namespace binding): stores leads under waitlist:<timestamp>:<id>
 *
 * If neither binding is configured yet, returns 501 so the frontend smoothly
 * falls back to the pre-filled mailto:hi@azimane.dev action.
 */

function jsonResponse(payload, status = 200) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store'
    }
  });
}

export async function onRequestPost(context) {
  const { request, env } = context;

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
