#!/usr/bin/env node
/**
 * Azimane Google Antigravity & Gemini CLI PreToolUse / BeforeTool Hook
 *
 * Reads camelCase protojson (Antigravity hooks.json) or snake_case JSON (Gemini CLI settings.json)
 * from stdin, forwards to Azimane (/api/ingest) using the ingest-only token, and ALWAYS exits
 * with code 0 emitting strict JSON {"decision":"allow"} or {"decision":"deny","reason":"..."} on stdout.
 */
import { readIngestToken } from '../src/security/auth.mjs';

const AZIMANE_URL = (process.env.AZIMANE_URL || 'http://127.0.0.1:8787').replace(/\/$/, '');
const FAIL_CLOSED = process.env.AZIMANE_FAIL_CLOSED === '1' || process.argv.includes('--fail-closed');

function parseCliHarness(argv) {
  const idx = argv.indexOf('--harness');
  if (idx !== -1 && argv[idx + 1]) return argv[idx + 1];
  return null;
}

async function readStdin() {
  const chunks = [];
  for await (const chunk of process.stdin) {
    chunks.push(chunk);
  }
  return Buffer.concat(chunks).toString('utf8').trim();
}

function normalizeGooglePayload(rawObj, forcedHarness) {
  const isAntigravity = forcedHarness === 'antigravity' || Boolean(rawObj.toolCall);
  const harness = forcedHarness || (isAntigravity ? 'antigravity' : 'gemini-cli');

  if (isAntigravity) {
    const tc = rawObj.toolCall && typeof rawObj.toolCall === 'object' ? rawObj.toolCall : {};
    const args = tc.args && typeof tc.args === 'object' ? tc.args : {};
    const toolName = String(tc.name || 'agy_tool');
    const command = String(args.CommandLine || args.command || args.cmd || args.script || '');
    const target = String(
      args.Path || args.TargetFile || args.FilePath || args.AbsolutePath || args.DirectoryPath || args.Url || args.url || toolName
    );

    return {
      harness,
      sessionId: String(rawObj.conversationId || 'antigravity-session'),
      agentName: 'Google Antigravity',
      action: `${rawObj.hookEventName || 'PreToolUse'}:${toolName}`,
      target,
      command,
      payload: JSON.stringify(args),
      source: 'antigravity-hook',
      metadata: { hookEvent: rawObj.hookEventName || 'PreToolUse', toolName }
    };
  }

  const input = rawObj.tool_input && typeof rawObj.tool_input === 'object' ? rawObj.tool_input : {};
  const toolName = String(rawObj.tool_name || 'gemini_tool');
  const command = String(input.command || input.cmd || input.script || '');
  const target = String(
    input.file_path || input.filepath || input.path || input.file || input.filename || input.dir_path || input.uri || input.url || toolName
  );

  return {
    harness,
    sessionId: String(rawObj.session_id || 'gemini-cli-session'),
    agentName: 'Google Gemini CLI',
    action: `${rawObj.hook_event_name || 'BeforeTool'}:${toolName}`,
    target,
    command,
    payload: JSON.stringify(input),
    source: 'gemini-hook',
    metadata: { hookEvent: rawObj.hook_event_name || 'BeforeTool', toolName }
  };
}

function allowExit() {
  process.stdout.write(`${JSON.stringify({ decision: 'allow' })}\n`);
  process.exit(0);
}

function denyExit(reason) {
  process.stdout.write(`${JSON.stringify({ decision: 'deny', reason })}\n`);
  process.exit(0);
}

async function main() {
  const forcedHarness = parseCliHarness(process.argv.slice(2));
  const raw = await readStdin();
  if (!raw) allowExit();

  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch {
    allowExit();
    return;
  }

  const event = normalizeGooglePayload(parsed, forcedHarness);
  const token = readIngestToken();
  const headers = { 'Content-Type': 'application/json' };
  if (token) headers.Authorization = `Bearer ${token}`;

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 1500);

  try {
    const res = await fetch(`${AZIMANE_URL}/api/ingest`, {
      method: 'POST',
      headers,
      body: JSON.stringify(event),
      signal: controller.signal
    });
    clearTimeout(timer);

    if (!res.ok) {
      if (FAIL_CLOSED) {
        denyExit(`[AZIMANE BLOCKED] Server returned HTTP ${res.status}`);
        return;
      }
      allowExit();
      return;
    }

    const result = await res.json();
    if (result.verdict === 'BLOCK') {
      const evt = result.event || {};
      const domains = Array.isArray(evt.domains) ? evt.domains.join(',') : '';
      const summary = evt.summary || 'Dangerous tool action intercepted';
      const guidance = result.guidance || evt.guidance || '';
      denyExit(`[AZIMANE BLOCKED] (${domains} | risk=${evt.riskScore ?? 100}) ${summary}${guidance ? ` | Next step: ${guidance}` : ''}`);
      return;
    }

    allowExit();
  } catch (err) {
    clearTimeout(timer);
    if (FAIL_CLOSED) {
      denyExit(`[AZIMANE BLOCKED] Sentinel unreachable (fail-closed): ${err.message}`);
      return;
    }
    allowExit();
  }
}

main();
