/**
 * Azimane Official Website — Cloudflare Worker + Static Assets (azimane.dev)
 *
 * - Serves static assets from ./static via env.ASSETS
 * - Handles POST /api/waitlist with honeypot anti-spam, attribution source, WAITLIST_KV & WAITLIST_WEBHOOK_URL
 * - Handles POST /api/metrics with cookie-free, zero-PII daily aggregate counters
 * - Handles GET /api/admin/summary protected by ADMIN_METRICS_TOKEN
 */

const SECURITY_HEADERS = {
  'X-Frame-Options': 'DENY',
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
  'Content-Security-Policy':
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
};

export const ALLOWED_METRICS = new Set([
  'page_view',
  'copy_install',
  'click_github',
  'click_npm',
  'select_pro',
  'select_team',
  'waitlist_submit_pro',
  'waitlist_submit_team',
  'waitlist_submit_enterprise',
  'demo_probe_click',
  'lang_toggle',
  'theme_toggle'
]);

const ALLOWED_PLANS = new Set(['pro', 'team', 'enterprise']);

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

function todayUtcDate(now = new Date()) {
  return now.toISOString().slice(0, 10);
}

function sanitizeSource(raw) {
  const cleaned = String(raw || '')
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_-]/g, '')
    .slice(0, 32);
  return cleaned || 'direct';
}

function constantTimeEqual(a, b) {
  const enc = new TextEncoder();
  const bufA = enc.encode(String(a || ''));
  const bufB = enc.encode(String(b || ''));
  const maxLen = Math.max(bufA.length, bufB.length);
  let diff = bufA.length ^ bufB.length;
  for (let i = 0; i < maxLen; i += 1) {
    diff |= (bufA[i] || 0) ^ (bufB[i] || 0);
  }
  return diff === 0;
}

async function incrementMetric(env, eventName, dateStr = todayUtcDate()) {
  if (!env?.WAITLIST_KV || typeof env.WAITLIST_KV.get !== 'function' || typeof env.WAITLIST_KV.put !== 'function') {
    return false;
  }
  const key = `metrics:${dateStr}`;
  let counts = {};
  try {
    const existing = await env.WAITLIST_KV.get(key);
    if (existing) {
      const parsed = JSON.parse(existing);
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        counts = parsed;
      }
    }
  } catch {
    counts = {};
  }
  counts[eventName] = Number(counts[eventName] || 0) + 1;
  await env.WAITLIST_KV.put(key, JSON.stringify(counts));
  return true;
}

async function handleMetrics(request, env) {
  let body;
  try {
    body = await request.json();
  } catch {
    return jsonResponse({ ok: false, error: 'Invalid JSON payload' }, 400);
  }

  const eventName = String(body?.event || '').trim();
  if (!ALLOWED_METRICS.has(eventName)) {
    return jsonResponse({ ok: false, error: 'Invalid metric event' }, 400);
  }

  const persisted = await incrementMetric(env, eventName);
  return jsonResponse({ ok: true, persisted });
}

async function handleWaitlist(request, env) {
  let body;
  try {
    body = await request.json();
  } catch {
    return jsonResponse({ ok: false, error: 'Invalid JSON payload' }, 400);
  }

  // Honeypot anti-spam trap: silently drop bot submissions
  if (String(body?.website || '').trim().length > 0) {
    return jsonResponse({ ok: true });
  }

  const email = String(body?.email || '').trim().slice(0, 180);
  const rawPlan = String(body?.plan || 'pro').trim().toLowerCase().slice(0, 40);
  const plan = ALLOWED_PLANS.has(rawPlan) ? rawPlan : 'pro';
  const harness = String(body?.harness || 'unknown').trim().slice(0, 60);
  const note = String(body?.note || '').trim().slice(0, 600);
  const source = sanitizeSource(body?.source);

  if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    return jsonResponse({ ok: false, error: 'Valid email is required' }, 400);
  }

  const entry = {
    email,
    plan,
    harness,
    note,
    source,
    submittedAt: new Date().toISOString()
  };

  let persisted = false;

  if (env?.WAITLIST_KV && typeof env.WAITLIST_KV.put === 'function') {
    const key = `waitlist:${Date.now()}:${crypto.randomUUID().slice(0, 8)}`;
    await env.WAITLIST_KV.put(key, JSON.stringify(entry));
    persisted = true;
  }

  if (env?.WAITLIST_WEBHOOK_URL) {
    try {
      const webhookRes = await fetch(env.WAITLIST_WEBHOOK_URL, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          content: `**[Azimane ${plan.toUpperCase()}]** ${email} (${harness} · src: ${source})${note ? `\n> ${note}` : ''}`,
          ...entry
        })
      });
      if (webhookRes.ok) {
        persisted = true;
      }
    } catch {
      // keep KV persistence status if webhook delivery fails
    }
  }

  if (!persisted) {
    return jsonResponse({ ok: false, fallback: 'mailto' }, 501);
  }

  await incrementMetric(env, `waitlist_submit_${plan}`);
  return jsonResponse({ ok: true });
}

async function listKvKeys(kv, prefix, maxKeys = 500) {
  if (!kv || typeof kv.list !== 'function') return [];
  const keys = [];
  let cursor;
  do {
    const page = await kv.list({ prefix, limit: Math.min(1000, maxKeys - keys.length), cursor });
    const batch = Array.isArray(page?.keys) ? page.keys : [];
    for (const item of batch) {
      if (item?.name) keys.push(item.name);
      if (keys.length >= maxKeys) break;
    }
    cursor = page?.list_complete ? undefined : page?.cursor;
  } while (cursor && keys.length < maxKeys);
  return keys;
}

async function handleAdminSummary(request, env) {
  const expectedToken = String(env?.ADMIN_METRICS_TOKEN || '').trim();
  if (!expectedToken) {
    return jsonResponse({ ok: false, error: 'Not found' }, 404);
  }

  const authHeader = String(request.headers.get('Authorization') || '');
  const prefix = 'Bearer ';
  const providedToken = authHeader.startsWith(prefix) ? authHeader.slice(prefix.length).trim() : '';
  if (!providedToken || !constantTimeEqual(providedToken, expectedToken)) {
    return jsonResponse({ ok: false, error: 'Unauthorized' }, 401);
  }

  const kv = env?.WAITLIST_KV;
  const waitlistKeys = await listKvKeys(kv, 'waitlist:', 500);
  const byPlan = Object.create(null);
  const bySource = Object.create(null);
  const byHarness = Object.create(null);
  const entries = [];

  for (const key of waitlistKeys) {
    try {
      const raw = await kv.get(key);
      if (!raw) continue;
      const entry = JSON.parse(raw);
      if (!entry || typeof entry !== 'object') continue;
      const plan = String(entry.plan || 'pro');
      const source = String(entry.source || 'direct');
      const harness = String(entry.harness || 'unknown');
      byPlan[plan] = (byPlan[plan] || 0) + 1;
      bySource[source] = (bySource[source] || 0) + 1;
      byHarness[harness] = (byHarness[harness] || 0) + 1;
      entries.push(entry);
    } catch {
      // ignore malformed KV records
    }
  }

  entries.sort((a, b) => String(b.submittedAt || '').localeCompare(String(a.submittedAt || '')));

  const metricsByDay = Object.create(null);
  if (kv && typeof kv.get === 'function') {
    const now = Date.now();
    for (let d = 0; d < 14; d += 1) {
      const dateStr = todayUtcDate(new Date(now - d * 86_400_000));
      try {
        const raw = await kv.get(`metrics:${dateStr}`);
        if (raw) {
          metricsByDay[dateStr] = JSON.parse(raw);
        }
      } catch {
        // ignore malformed day record
      }
    }
  }

  return jsonResponse({
    ok: true,
    generatedAt: new Date().toISOString(),
    waitlist: {
      total: entries.length,
      byPlan,
      bySource,
      byHarness,
      recent: entries.slice(0, 20)
    },
    metricsByDay
  });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (request.method === 'POST' && url.pathname === '/api/waitlist') {
      return handleWaitlist(request, env);
    }

    if (request.method === 'POST' && url.pathname === '/api/metrics') {
      return handleMetrics(request, env);
    }

    if (request.method === 'GET' && url.pathname === '/api/admin/summary') {
      return handleAdminSummary(request, env);
    }

    const assetRes = await env.ASSETS.fetch(request);
    const headers = new Headers(assetRes.headers);
    for (const [k, v] of Object.entries(SECURITY_HEADERS)) {
      if (!headers.has(k)) headers.set(k, v);
    }
    if (url.pathname === '/admin.html' || url.pathname === '/admin.js') {
      headers.set('X-Robots-Tag', 'noindex, nofollow');
      headers.set('Cache-Control', 'no-store');
    } else if (
      url.pathname === '/' ||
      url.pathname.endsWith('.html') ||
      url.pathname.endsWith('.js') ||
      url.pathname.endsWith('.css')
    ) {
      headers.set('Cache-Control', 'public, max-age=0, must-revalidate');
    }
    return new Response(assetRes.body, {
      status: assetRes.status,
      statusText: assetRes.statusText,
      headers
    });
  }
};
