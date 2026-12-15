#!/usr/bin/env node
/**
 * Azimane Claude Code / Universal CLI Hook
 *
 * Reads hook JSON payload from stdin, forwards to Azimane (/api/hook/claude)
 * with the ingest-only token from AZIMANE_INGEST_TOKEN or ~/.azimane/ingest.token,
 * and exits with code 2 (blocking the tool call in Claude Code) if verdict === 'BLOCK'.
 */
import { readIngestToken } from '../src/security/auth.mjs';

const AZIMANE_URL = (process.env.AZIMANE_URL || 'http://127.0.0.1:8787').replace(/\/$/, '');
const FAIL_CLOSED = process.env.AZIMANE_FAIL_CLOSED === '1' || process.argv.includes('--fail-closed');

async function readStdin() {
  const chunks = [];
  for await (const chunk of process.stdin) {
    chunks.push(chunk);
  }
  return Buffer.concat(chunks).toString('utf8').trim();
}

async function main() {
  const raw = await readStdin();
  if (!raw) process.exit(0);

  let payload;
  try {
    payload = JSON.parse(raw);
  } catch {
    payload = { raw };
  }

  const token = readIngestToken();
  const headers = { 'Content-Type': 'application/json' };
  if (token) headers.Authorization = `Bearer ${token}`;

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 1500);

  try {
    const res = await fetch(`${AZIMANE_URL}/api/hook/claude`, {
      method: 'POST',
      headers,
      body: JSON.stringify(payload),
      signal: controller.signal
    });
    clearTimeout(timer);

    if (!res.ok) {
      if (FAIL_CLOSED) {
        process.stderr.write(`[AZIMANE] Hook rejected: server returned HTTP ${res.status}\n`);
        process.exit(2);
      }
      process.exit(0);
    }

    const result = await res.json();
    if (result.verdict === 'BLOCK') {
      const evt = result.event || {};
      const domains = Array.isArray(evt.domains) ? evt.domains.join(',') : '';
      const guidance = result.guidance || evt.guidance || '';
      process.stderr.write(
        `[AZIMANE BLOCKED] Risk=${evt.riskScore ?? 100} [${domains}] ${evt.summary || 'Dangerous tool action intercepted'}${guidance ? ` | Next step: ${guidance}` : ''}\n`
      );
      process.exit(2);
    }

    process.exit(0);
  } catch (err) {
    clearTimeout(timer);
    if (FAIL_CLOSED) {
      process.stderr.write(`[AZIMANE] Sentinel unreachable (fail-closed): ${err.message}\n`);
      process.exit(2);
    }
    process.exit(0);
  }
}

main();
