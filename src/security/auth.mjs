import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export function resolveHomeDir(customHomeDir) {
  if (customHomeDir) return path.resolve(customHomeDir);
  if (process.env.AZIMANE_HOME && process.env.AZIMANE_HOME.trim()) {
    return path.resolve(process.env.AZIMANE_HOME.trim());
  }
  return path.join(os.homedir(), '.azimane');
}

function constantTimeEquals(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length || bufA.length === 0) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

export function parseCookies(cookieHeader) {
  const out = {};
  if (!cookieHeader || typeof cookieHeader !== 'string') return out;
  const parts = cookieHeader.split(';');
  for (const part of parts) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if (key) {
      try {
        out[key] = decodeURIComponent(val);
      } catch {
        out[key] = val;
      }
    }
  }
  return out;
}

export function extractBearerToken(req) {
  const auth = req.headers?.authorization;
  if (typeof auth === 'string') {
    const m = auth.match(/^Bearer\s+(.+)$/i);
    if (m && m[1]) return m[1].trim();
  }
  const xIngest = req.headers?.['x-azimane-token'];
  if (typeof xIngest === 'string' && xIngest.trim()) return xIngest.trim();
  return null;
}

export function readIngestToken(homeDir) {
  const envTok = process.env.AZIMANE_INGEST_TOKEN;
  if (envTok && envTok.trim()) return envTok.trim();
  const dir = resolveHomeDir(homeDir);
  const tokenPath = path.join(dir, 'ingest.token');
  try {
    if (fs.existsSync(tokenPath)) {
      return fs.readFileSync(tokenPath, 'utf8').trim() || null;
    }
  } catch {
    return null;
  }
  return null;
}

export function isLoopbackHostname(hostname) {
  if (!hostname) return false;
  const clean = String(hostname).toLowerCase().replace(/^\[|\]$/g, '');
  return clean === '127.0.0.1' || clean === 'localhost' || clean === '::1';
}

export class AuthManager {
  constructor(options = {}) {
    this.homeDir = resolveHomeDir(options.homeDir);
    this.ingestTokenPath = path.join(this.homeDir, 'ingest.token');

    // Ingest-only token: stored on disk (0600) so hooks/proxies can report events
    this.ingestToken =
      options.ingestToken ||
      (process.env.AZIMANE_INGEST_TOKEN && process.env.AZIMANE_INGEST_TOKEN.trim()) ||
      crypto.randomBytes(32).toString('hex');

    // Admin tokens: STRICTLY in-memory only — never written to disk
    this.bootstrapToken = options.bootstrapToken || crypto.randomBytes(32).toString('hex');
    this.bootstrapUsed = false;
    this.bootstrapTtlMs = Number(options.bootstrapTtlMs ?? 10 * 60_000);
    this.bootstrapExpiresAt = Date.now() + this.bootstrapTtlMs;
    this.adminToken = options.adminToken || crypto.randomBytes(32).toString('hex');
    this.sessionTtlMs = Number(options.sessionTtlMs ?? 24 * 60 * 60_000);
    this.maxAdminSessions = Number(options.maxAdminSessions ?? 64);
    this.adminSessions = new Map();

    if (!options.disableTokenFile) {
      this.persistIngestToken();
    }
  }

  persistIngestToken() {
    fs.mkdirSync(this.homeDir, { recursive: true, mode: 0o700 });
    fs.writeFileSync(this.ingestTokenPath, `${this.ingestToken}\n`, { encoding: 'utf8', mode: 0o600 });
    try {
      fs.chmodSync(this.ingestTokenPath, 0o600);
    } catch {
      // Windows chmod may ignore group/other bits; non-fatal
    }
  }

  isAllowedHost(hostHeader, activePort) {
    if (!hostHeader || typeof hostHeader !== 'string') return false;
    if (/[\s@/?#\\]/.test(hostHeader)) return false;
    let parsed;
    try {
      parsed = new URL(`http://${hostHeader}`);
    } catch {
      return false;
    }
    if (
      parsed.username !== '' ||
      parsed.password !== '' ||
      parsed.pathname !== '/' ||
      parsed.search !== '' ||
      parsed.hash !== ''
    ) {
      return false;
    }
    if (!isLoopbackHostname(parsed.hostname)) return false;
    if (activePort) {
      const hostPort = parsed.port ? Number(parsed.port) : 80;
      if (hostPort !== Number(activePort)) {
        return false;
      }
    }
    return true;
  }

  getAllowedCorsOrigin(originHeader, activePort) {
    if (!originHeader || typeof originHeader !== 'string') return null;
    let parsed;
    try {
      parsed = new URL(originHeader);
    } catch {
      return null;
    }
    if (parsed.protocol !== 'http:') return null;
    if (!isLoopbackHostname(parsed.hostname)) return null;
    if (activePort) {
      const originPort = parsed.port ? Number(parsed.port) : 80;
      if (originPort !== Number(activePort)) return null;
    }
    return parsed.origin;
  }

  exchangeBootstrapToken(token) {
    if (!token || typeof token !== 'string') return null;
    const trimmed = token.trim();
    const now = Date.now();

    const bootstrapActive =
      !this.bootstrapUsed &&
      typeof this.bootstrapToken === 'string' &&
      this.bootstrapToken.length > 0 &&
      now <= this.bootstrapExpiresAt;

    if (bootstrapActive && constantTimeEquals(trimmed, this.bootstrapToken)) {
      this.bootstrapUsed = true;
      this.bootstrapToken = null;
    } else if (!constantTimeEquals(trimmed, this.adminToken)) {
      return null;
    }

    for (const [existingSid, exp] of this.adminSessions.entries()) {
      if (now > exp) this.adminSessions.delete(existingSid);
    }
    while (this.adminSessions.size >= this.maxAdminSessions) {
      const oldestKey = this.adminSessions.keys().next().value;
      if (oldestKey === undefined) break;
      this.adminSessions.delete(oldestKey);
    }

    const sid = crypto.randomBytes(24).toString('hex');
    this.adminSessions.set(sid, now + this.sessionTtlMs);
    return sid;
  }

  verifyAdminRequest(req) {
    // 1. HttpOnly session cookie (browser dashboard)
    const cookies = parseCookies(req.headers?.cookie);
    const sid = cookies.azimane_session;
    if (sid && this.adminSessions.has(sid)) {
      const exp = this.adminSessions.get(sid);
      if (exp && Date.now() <= exp) {
        return true;
      }
      this.adminSessions.delete(sid);
    }
    // 2. Explicit in-memory admin bearer / header (for CLI or tests)
    const bearer = extractBearerToken(req);
    if (bearer && constantTimeEquals(bearer, this.adminToken)) {
      return true;
    }
    const xAdmin = req.headers?.['x-azimane-admin'];
    if (typeof xAdmin === 'string' && constantTimeEquals(xAdmin.trim(), this.adminToken)) {
      return true;
    }
    return false;
  }

  verifyIngestRequest(req) {
    // Admin session/token can also ingest (e.g., dashboard test probes), plus dedicated ingestToken
    if (this.verifyAdminRequest(req)) return true;
    const tok = extractBearerToken(req);
    if (tok && constantTimeEquals(tok, this.ingestToken)) {
      return true;
    }
    return false;
  }
}
