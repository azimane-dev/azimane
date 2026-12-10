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
    this.adminToken = options.adminToken || crypto.randomBytes(32).toString('hex');
    this.adminSessions = new Set();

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
    let parsed;
    try {
      parsed = new URL(`http://${hostHeader}`);
    } catch {
      return false;
    }
    if (!isLoopbackHostname(parsed.hostname)) return false;
    if (activePort && parsed.port && Number(parsed.port) !== Number(activePort)) {
      return false;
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
    if (!constantTimeEquals(trimmed, this.bootstrapToken) && !constantTimeEquals(trimmed, this.adminToken)) {
      return null;
    }
    const sid = crypto.randomBytes(24).toString('hex');
    this.adminSessions.add(sid);
    return sid;
  }

  verifyAdminRequest(req) {
    // 1. HttpOnly session cookie (browser dashboard)
    const cookies = parseCookies(req.headers?.cookie);
    if (cookies.azimane_session && this.adminSessions.has(cookies.azimane_session)) {
      return true;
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
