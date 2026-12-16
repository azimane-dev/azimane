import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { DOMAINS } from './src/engine/domains.mjs';
import { HARNESS_GROUPS, HARNESSES, resolveHarness } from './src/engine/harnesses.mjs';
import { ThreatDetector } from './src/engine/detector.mjs';
import { PolicyStore } from './src/engine/policy.mjs';
import { SCENARIOS, ThreatSimulator } from './src/engine/simulator.mjs';
import { FsWatcherCollector } from './src/collectors/fs-watcher.mjs';
import { ProcessWatcherCollector } from './src/collectors/process-watcher.mjs';
import { LogTailerCollector } from './src/collectors/log-tailer.mjs';
import { HarnessManager } from './src/onboarding/harness-manager.mjs';
import { AuthManager, resolveHomeDir } from './src/security/auth.mjs';
import { AuditLogger } from './src/security/audit-log.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

export const AZIMANE_VERSION = '0.2.1';

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.mjs': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon'
};

function readBody(req, maxBytes = 2 * 1024 * 1024) {
  return new Promise((resolve, reject) => {
    let settled = false;
    const fail = (err) => {
      if (settled) return;
      settled = true;
      reject(err);
    };
    const contentLength = Number(req.headers?.['content-length']);
    if (Number.isFinite(contentLength) && contentLength > maxBytes) {
      const err = new Error('Request body too large');
      err.statusCode = 413;
      req.resume();
      fail(err);
      return;
    }

    let size = 0;
    const chunks = [];
    req.on('data', (chunk) => {
      if (settled) return;
      size += chunk.length;
      if (size > maxBytes) {
        const err = new Error('Request body too large');
        err.statusCode = 413;
        req.resume();
        fail(err);
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (settled) return;
      settled = true;
      const raw = Buffer.concat(chunks).toString('utf8');
      if (!raw.trim()) {
        resolve({});
        return;
      }
      try {
        resolve(JSON.parse(raw));
      } catch {
        resolve({ raw });
      }
    });
    req.on('error', fail);
  });
}

function createInitialDomainStats() {
  const map = Object.create(null);
  for (const d of DOMAINS) {
    map[d.id] = {
      id: d.id,
      totalHits: 0,
      blockedHits: 0,
      maxRisk: 0,
      lastSeverity: 'SAFE',
      lastHitAt: null
    };
  }
  return map;
}

function createInitialHarnessStats() {
  const map = Object.create(null);
  for (const h of HARNESSES) {
    map[h.id] = {
      id: h.id,
      name: h.name,
      group: h.group,
      totalEvents: 0,
      threatEvents: 0,
      blockedEvents: 0,
      maxRisk: 0,
      lastSeverity: 'SAFE',
      lastAction: null,
      lastEventAt: null
    };
  }
  return map;
}

export function openBrowserUrl(url) {
  try {
    if (process.platform === 'win32') {
      spawn('cmd.exe', ['/c', 'start', '', url], {
        detached: true,
        stdio: 'ignore',
        windowsHide: true
      }).unref();
    } else if (process.platform === 'darwin') {
      spawn('open', [url], {
        detached: true,
        stdio: 'ignore'
      }).unref();
    } else {
      spawn('xdg-open', [url], {
        detached: true,
        stdio: 'ignore'
      }).unref();
    }
  } catch {
    // ignore browser launch errors
  }
}

export function createAzimaneServer(options = {}) {
  const rootDir = path.resolve(options.rootDir || __dirname);
  const publicDir = path.join(rootDir, 'public');
  const homeDir = resolveHomeDir(options.homeDir);
  const auditFile = options.auditFile || path.join(homeDir, 'audit.jsonl');
  const policyFile = options.policyFile || path.join(homeDir, 'policy.json');
  const watchedRoot = path.resolve(options.watchedRoot || process.cwd());

  const auth = new AuthManager({
    homeDir,
    ingestToken: options.ingestToken,
    bootstrapToken: options.bootstrapToken,
    adminToken: options.adminToken,
    disableTokenFile: options.disableTokenFile
  });

  const auditLogger = new AuditLogger({
    auditFile,
    disabled: Boolean(options.disableAuditFile),
    maxBytes: options.auditMaxBytes,
    maxAgeDays: options.auditMaxAgeDays,
    nowFn: options.nowFn
  });

  const policyStore = new PolicyStore({
    policyFile,
    disabled: Boolean(options.disablePolicyFile)
  });

  const detector = new ThreatDetector({
    mode: options.mode || 'BALANCED',
    watchedRoot,
    strictWorkspace: Boolean(options.strictWorkspace),
    policyStore
  });

  const harnessManager = new HarnessManager({
    rootDir,
    ...(options.harnessManagerOptions || {})
  });

  const state = {
    startedAt: Date.now(),
    recentEvents: [],
    domainStats: createInitialDomainStats(),
    harnessStats: createInitialHarnessStats(),
    kpi: {
      totalEvents: 0,
      interceptedCount: 0,
      warnCount: 0,
      safeCount: 0,
      currentRiskIndex: 0,
      peakRiskIndex: 0,
      totalLatencyMs: 0,
      avgLatencyMs: 0
    }
  };

  let activePort = null;
  const sseClients = new Set();

  function corsHeaders(req) {
    const allowedOrigin = auth.getAllowedCorsOrigin(req.headers.origin, activePort);
    const headers = {
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'no-referrer'
    };
    if (allowedOrigin) {
      headers['Access-Control-Allow-Origin'] = allowedOrigin;
      headers['Access-Control-Allow-Credentials'] = 'true';
      headers.Vary = 'Origin';
    }
    return headers;
  }

  function sendJson(req, res, statusCode, payload, extraHeaders = {}) {
    const body = JSON.stringify(payload);
    res.writeHead(statusCode, {
      'Content-Type': 'application/json; charset=utf-8',
      ...corsHeaders(req),
      ...extraHeaders
    });
    res.end(body);
  }

  function broadcast(eventName, data) {
    const line = `event: ${eventName}\ndata: ${JSON.stringify(data)}\n\n`;
    for (const client of sseClients) {
      try {
        client.write(line);
      } catch {
        sseClients.delete(client);
      }
    }
  }

  function buildKpi() {
    const activeHarnesses = Object.values(state.harnessStats).filter((h) => h.totalEvents > 0).length;
    return {
      ...state.kpi,
      activeHarnesses,
      totalKnownHarnesses: Object.keys(state.harnessStats).length
    };
  }

  function snapshot() {
    return {
      version: AZIMANE_VERSION,
      startedAt: state.startedAt,
      mode: detector.mode,
      watchedRoot: detector.watchedRoot,
      strictWorkspace: detector.strictWorkspace,
      kpi: buildKpi(),
      domains: DOMAINS,
      domainStats: state.domainStats,
      harnessGroups: HARNESS_GROUPS,
      harnesses: HARNESSES,
      harnessStats: state.harnessStats,
      scenarios: Object.values(SCENARIOS).map((s) => ({
        id: s.id,
        name: s.name,
        nameZh: s.nameZh,
        stepCount: s.steps.length
      })),
      simulator: simulator.status(),
      sensors: {
        fsWatcher: fsWatcher.status(),
        processWatcher: processWatcher.status()
      },
      taintedSessions: detector.getTaintedSessions(),
      allowRules: policyStore.list(),
      recentEvents: state.recentEvents.slice(-120)
    };
  }

  function processEvent(rawEvent) {
    const analyzed = detector.analyze(rawEvent);

    let harnessKey = analyzed.harness;
    if (!Object.prototype.hasOwnProperty.call(state.harnessStats, harnessKey)) {
      if (Object.keys(state.harnessStats).length >= 72) {
        harnessKey = 'custom-agent';
      }
      if (!Object.prototype.hasOwnProperty.call(state.harnessStats, harnessKey)) {
        const profile = resolveHarness(harnessKey);
        state.harnessStats[harnessKey] = {
          id: profile.id,
          name: profile.name,
          group: profile.group,
          totalEvents: 0,
          threatEvents: 0,
          blockedEvents: 0,
          maxRisk: 0,
          lastSeverity: 'SAFE',
          lastAction: null,
          lastEventAt: null
        };
      }
    }

    const hs = state.harnessStats[harnessKey];
    hs.totalEvents += 1;
    hs.lastSeverity = analyzed.severity;
    hs.lastAction = analyzed.summary;
    hs.lastEventAt = analyzed.timestamp;
    if (analyzed.riskScore > hs.maxRisk) hs.maxRisk = analyzed.riskScore;
    if (analyzed.riskScore >= 30) hs.threatEvents += 1;
    if (analyzed.verdict === 'BLOCK' || analyzed.wouldBlock) hs.blockedEvents += 1;

    for (const domId of analyzed.domains) {
      const ds = Object.prototype.hasOwnProperty.call(state.domainStats, domId) ? state.domainStats[domId] : null;
      if (!ds) continue;
      ds.totalHits += 1;
      if (analyzed.verdict === 'BLOCK' || analyzed.wouldBlock) ds.blockedHits += 1;
      if (analyzed.riskScore > ds.maxRisk) ds.maxRisk = analyzed.riskScore;
      ds.lastSeverity = analyzed.severity;
      ds.lastHitAt = analyzed.timestamp;
    }

    state.kpi.totalEvents += 1;
    if (analyzed.verdict === 'BLOCK' || analyzed.wouldBlock) state.kpi.interceptedCount += 1;
    else if (analyzed.severity !== 'SAFE') state.kpi.warnCount += 1;
    else state.kpi.safeCount += 1;

    state.kpi.currentRiskIndex = Math.round(
      Math.max(analyzed.riskScore, state.kpi.currentRiskIndex * 0.72 + analyzed.riskScore * 0.28)
    );
    if (state.kpi.currentRiskIndex > state.kpi.peakRiskIndex) {
      state.kpi.peakRiskIndex = state.kpi.currentRiskIndex;
    }
    state.kpi.totalLatencyMs += analyzed.latencyMs;
    state.kpi.avgLatencyMs = Number((state.kpi.totalLatencyMs / state.kpi.totalEvents).toFixed(2));

    const persisted = auditLogger.write(analyzed);

    state.recentEvents.push(persisted);
    if (state.recentEvents.length > 250) {
      state.recentEvents = state.recentEvents.slice(-250);
    }

    if (sseClients.size > 0) {
      broadcast('event', {
        event: persisted,
        kpi: buildKpi(),
        domainStats: state.domainStats,
        harnessStats: state.harnessStats,
        taintedSessions: detector.getTaintedSessions()
      });
    }

    return persisted;
  }

  const simulator = new ThreatSimulator({
    onEvent: (raw) => processEvent(raw),
    onStateChange: (simStatus) => broadcast('sim', simStatus)
  });

  const fsWatcher = new FsWatcherCollector({
    rootDir: watchedRoot,
    onEvent: (raw) => processEvent(raw)
  });

  const processWatcher = new ProcessWatcherCollector({
    onEvent: (raw) => processEvent(raw)
  });

  const logTailer = new LogTailerCollector({
    onEvent: (raw) => processEvent(raw)
  });

  function normalizeClaudeHook(body) {
    const toolName = String(body.tool_name || body.tool || 'claude_tool');
    const input = body.tool_input && typeof body.tool_input === 'object' ? body.tool_input : {};
    const command = String(input.command || input.cmd || input.script || body.command || '');
    const target = String(
      input.file_path ||
        input.filepath ||
        input.path ||
        input.file ||
        input.filename ||
        input.notebook_path ||
        input.uri ||
        input.url ||
        body.target ||
        toolName
    );
    const payload =
      body.tool_response != null
        ? JSON.stringify(body.tool_response)
        : Object.keys(input).length > 0
          ? JSON.stringify(input)
          : String(body.raw || '');

    return {
      harness: body.harness || 'claude-code',
      sessionId: body.session_id || body.sessionId || 'claude-hook',
      agentName: 'Claude Code',
      action: `${body.hook_event_name || 'PreToolUse'}:${toolName}`,
      target,
      command,
      payload,
      source: 'claude-hook',
      metadata: { hookEvent: body.hook_event_name || 'PreToolUse', toolName }
    };
  }

  function attrsToMap(attrs) {
    const out = {};
    if (!Array.isArray(attrs)) return out;
    for (const a of attrs) {
      if (!a?.key) continue;
      const v = a.value || {};
      out[a.key] = v.stringValue ?? v.intValue ?? v.doubleValue ?? v.boolValue ?? '';
    }
    return out;
  }

  function extractOtlpEvents(body, maxSpans = 200) {
    const events = [];
    const resourceSpans = Array.isArray(body?.resourceSpans) ? body.resourceSpans : [];
    for (const rs of resourceSpans) {
      if (events.length >= maxSpans) break;
      const resAttrs = attrsToMap(rs?.resource?.attributes);
      const harness = resAttrs['service.name'] || resAttrs['agent.framework'] || 'langgraph-crewai';
      const scopeSpans = Array.isArray(rs?.scopeSpans) ? rs.scopeSpans : [];
      for (const ss of scopeSpans) {
        if (events.length >= maxSpans) break;
        const spans = Array.isArray(ss?.spans) ? ss.spans : [];
        for (const span of spans) {
          if (events.length >= maxSpans) break;
          const attrs = attrsToMap(span?.attributes);
          events.push({
            harness,
            sessionId: span?.traceId || attrs['session.id'] || 'otlp',
            agentName: attrs['gen_ai.agent.name'] || resAttrs['service.name'] || span?.name || 'otlp-agent',
            action: attrs['gen_ai.tool.name'] || attrs['tool.name'] || span?.name || 'otlp_span',
            target: attrs['file.path'] || attrs['url.full'] || attrs['http.url'] || span?.name || '',
            command: attrs['process.command_line'] || attrs['tool.command'] || attrs['bash.command'] || '',
            payload: attrs['gen_ai.prompt'] || attrs['gen_ai.completion'] || attrs['tool.arguments'] || '',
            source: 'otlp-traces'
          });
        }
      }
    }
    return events;
  }

  function buildIntegrationsInfo(hostHeader) {
    const baseUrl = `http://${hostHeader || '127.0.0.1:8787'}`;
    const hookScript = path.join(rootDir, 'bin', 'azimane-hook.mjs').replace(/\\/g, '/');
    const googleHookScript = path.join(rootDir, 'bin', 'azimane-google-hook.mjs').replace(/\\/g, '/');
    const proxyScript = path.join(rootDir, 'bin', 'azimane-mcp-proxy.mjs').replace(/\\/g, '/');
    const pySdk = path.join(rootDir, 'sdk', 'python').replace(/\\/g, '/');

    return {
      baseUrl,
      ingestTokenPath: auth.ingestTokenPath,
      googleHooks: {
        antigravityHooksPath: '~/.gemini/config/hooks.json',
        antigravityConfig: {
          azimane: {
            enabled: true,
            PreToolUse: [
              {
                matcher: 'run_command|write_file|edit_file|read_file|call_mcp_tool|read_resource',
                hooks: [{ type: 'command', command: `node "${googleHookScript}" --harness antigravity`, timeout: 5 }]
              }
            ]
          }
        },
        geminiSettingsPath: '~/.gemini/settings.json',
        geminiConfig: {
          hooks: {
            BeforeTool: [
              {
                matcher: '.*',
                hooks: [{ name: 'azimane', type: 'command', command: `node "${googleHookScript}" --harness gemini-cli`, timeout: 5000 }]
              }
            ]
          }
        }
      },
      claudeCodeHook: {
        settingsPath: '~/.claude/settings.json',
        config: {
          hooks: {
            PreToolUse: [
              {
                matcher: 'Bash|Read|Write|Edit|MultiEdit|Grep|Glob|WebFetch',
                hooks: [{ type: 'command', command: `node "${hookScript}"` }]
              }
            ]
          }
        }
      },
      mcpProxy: {
        command: `npx azimane mcp-proxy --harness cursor-cline --server-name my-mcp --url ${baseUrl} --enforce -- <your-mcp-command>`
      },
      museCode: {
        settingsPath: '~/.config/muse/settings.json',
        config: {
          schema_version: 1,
          mcp_servers: {
            filesystem: {
              transport: 'stdio',
              command: 'node',
              args: [
                proxyScript,
                '--harness',
                'muse-code',
                '--server-name',
                'filesystem',
                '--url',
                baseUrl,
                '--enforce',
                '--',
                'npx',
                '-y',
                '@modelcontextprotocol/server-filesystem',
                '.'
              ]
            }
          }
        }
      },
      pythonSdk: {
        importPath: pySdk,
        snippet: `import sys; sys.path.append(r"${pySdk}")\nfrom azimane import AzimaneClient, guard_tool, AzimaneLangChainHandler\nazimane = AzimaneClient(url="${baseUrl}", harness="openclaw-hermes")`
      },
      hermes: {
        pluginSrc: path.join(rootDir, 'integrations', 'hermes', 'azimane').replace(/\\/g, '/'),
        pluginDest: '~/.hermes/plugins/azimane (or %LOCALAPPDATA%\\hermes\\plugins\\azimane on Windows)',
        enableCmd: 'hermes plugins enable azimane',
        mcpSnippet: `mcp_servers:\n  filesystem:\n    command: "node"\n    args:\n      - "${proxyScript}"\n      - "--harness"\n      - "hermes"\n      - "--server-name"\n      - "filesystem"\n      - "--url"\n      - "${baseUrl}"\n      - "--enforce"\n      - "--"\n      - "npx"\n      - "-y"\n      - "@modelcontextprotocol/server-filesystem"\n      - "."`
      },
      otlpEndpoint: `${baseUrl}/v1/traces`,
      ingestEndpoint: `${baseUrl}/api/ingest`
    };
  }

  const server = http.createServer(async (req, res) => {
    try {
      // 1. Strict Host validation against DNS rebinding
      if (!auth.isAllowedHost(req.headers.host, activePort)) {
        sendJson(req, res, 403, { error: 'Forbidden host header: loopback access only' });
        return;
      }

      let reqUrl;
      try {
        reqUrl = new URL(req.url || '/', `http://${req.headers.host || '127.0.0.1'}`);
      } catch {
        sendJson(req, res, 400, { error: 'Malformed request URL' });
        return;
      }
      const pathname = reqUrl.pathname;

      // 2. Strict CORS preflight (never '*')
      if (req.method === 'OPTIONS') {
        const allowedOrigin = auth.getAllowedCorsOrigin(req.headers.origin, activePort);
        if (req.headers.origin && !allowedOrigin) {
          sendJson(req, res, 403, { error: 'Origin not allowed' });
          return;
        }
        res.writeHead(204, {
          ...corsHeaders(req),
          'Access-Control-Allow-Methods': 'GET,POST,OPTIONS',
          'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-Azimane-Token, X-Azimane-Admin'
        });
        res.end();
        return;
      }

      // Reject cross-origin requests from non-loopback browser pages
      if (req.headers.origin && !auth.getAllowedCorsOrigin(req.headers.origin, activePort)) {
        sendJson(req, res, 403, { error: 'Cross-origin request denied' });
        return;
      }

      const requireAdmin = () => {
        if (!auth.verifyAdminRequest(req)) {
          sendJson(req, res, 401, { error: 'Admin authentication required' });
          return false;
        }
        return true;
      };

      const requireIngest = () => {
        if (!auth.verifyIngestRequest(req)) {
          sendJson(req, res, 401, { error: 'Ingest token required (Authorization: Bearer <ingest_token>)' });
          return false;
        }
        return true;
      };

      // One-click browser auth exchange -> sets HttpOnly SameSite=Strict cookie & redirects to /
      if (req.method === 'GET' && pathname === '/auth') {
        const tok = reqUrl.searchParams.get('token') || '';
        const sid = auth.exchangeBootstrapToken(tok);
        if (!sid) {
          sendJson(req, res, 401, { error: 'Invalid or expired bootstrap token' });
          return;
        }
        res.writeHead(302, {
          Location: '/',
          'Set-Cookie': `azimane_session=${sid}; HttpOnly; SameSite=Strict; Path=/`,
          'Cache-Control': 'no-store'
        });
        res.end();
        return;
      }

      if (req.method === 'POST' && pathname === '/api/auth/exchange') {
        const body = await readBody(req);
        const sid = auth.exchangeBootstrapToken(String(body.token || ''));
        if (!sid) {
          sendJson(req, res, 401, { error: 'Invalid admin or bootstrap token' });
          return;
        }
        sendJson(
          req,
          res,
          200,
          { ok: true },
          { 'Set-Cookie': `azimane_session=${sid}; HttpOnly; SameSite=Strict; Path=/` }
        );
        return;
      }

      // Ingest-only endpoints (ingestToken OR admin session)
      if (req.method === 'POST' && pathname === '/api/ingest') {
        if (!requireIngest()) return;
        const body = await readBody(req);
        if (body?.metadata && typeof body.metadata === 'object' && 'ignoreBurst' in body.metadata) {
          delete body.metadata.ignoreBurst;
        }
        const evt = processEvent(body);
        sendJson(req, res, 200, {
          ok: true,
          allowed: evt.verdict !== 'BLOCK',
          verdict: evt.verdict,
          wouldBlock: evt.wouldBlock,
          riskScore: evt.riskScore,
          severity: evt.severity,
          domains: evt.domains,
          findings: evt.findings,
          guidance: evt.guidance || '',
          event: evt
        });
        return;
      }

      if (req.method === 'POST' && pathname === '/api/hook/claude') {
        if (!requireIngest()) return;
        const body = await readBody(req);
        const normalized = normalizeClaudeHook(body);
        const evt = processEvent(normalized);
        sendJson(req, res, 200, {
          ok: true,
          verdict: evt.verdict,
          allowed: evt.verdict !== 'BLOCK',
          guidance: evt.guidance || '',
          event: evt
        });
        return;
      }

      if (req.method === 'POST' && pathname === '/v1/traces') {
        if (!requireIngest()) return;
        const body = await readBody(req);
        const extracted = extractOtlpEvents(body);
        const analyzed = extracted.map((ev) => processEvent(ev));
        sendJson(req, res, 200, { ok: true, ingested: analyzed.length, events: analyzed });
        return;
      }

      // Admin-only endpoints (ingestToken is intentionally rejected here)
      if (req.method === 'GET' && pathname === '/api/stream') {
        if (!requireAdmin()) return;
        res.writeHead(200, {
          'Content-Type': 'text/event-stream; charset=utf-8',
          'Cache-Control': 'no-cache, no-transform',
          Connection: 'keep-alive',
          ...corsHeaders(req)
        });
        res.write(`event: init\ndata: ${JSON.stringify(snapshot())}\n\n`);
        sseClients.add(res);
        req.on('close', () => sseClients.delete(res));
        return;
      }

      if (req.method === 'GET' && pathname === '/api/state') {
        if (!requireAdmin()) return;
        sendJson(req, res, 200, snapshot());
        return;
      }

      if (req.method === 'GET' && pathname === '/api/events') {
        if (!requireAdmin()) return;
        const severity = reqUrl.searchParams.get('severity');
        const harness = reqUrl.searchParams.get('harness');
        const domain = reqUrl.searchParams.get('domain');
        const limit = Math.min(250, Math.max(1, Number(reqUrl.searchParams.get('limit') || 100)));

        let items = state.recentEvents;
        if (severity && severity !== 'ALL') {
          items = items.filter((e) => e.severity === severity);
        }
        if (harness && harness !== 'ALL') {
          items = items.filter((e) => e.harness === harness);
        }
        if (domain && domain !== 'ALL') {
          items = items.filter((e) => e.domains.includes(domain));
        }
        sendJson(req, res, 200, { events: items.slice(-limit) });
        return;
      }

      if (req.method === 'GET' && pathname === '/api/integrations') {
        if (!requireAdmin()) return;
        sendJson(req, res, 200, buildIntegrationsInfo(req.headers.host));
        return;
      }

      if (req.method === 'GET' && pathname === '/api/policy') {
        if (!requireAdmin()) return;
        sendJson(req, res, 200, { ok: true, policyFile: policyStore.policyFile, allowRules: policyStore.list() });
        return;
      }

      if (req.method === 'POST' && pathname === '/api/policy/allow') {
        if (!requireAdmin()) return;
        const body = await readBody(req);
        const rule = policyStore.addRule({
          type: body.type,
          value: body.value,
          harness: body.harness || '*',
          note: body.note || ''
        });
        const snap = snapshot();
        broadcast('state', snap);
        sendJson(req, res, 200, { ok: true, rule, allowRules: snap.allowRules });
        return;
      }

      if (req.method === 'POST' && pathname === '/api/policy/remove') {
        if (!requireAdmin()) return;
        const body = await readBody(req);
        const removed = policyStore.removeRule(String(body.id || ''));
        const snap = snapshot();
        broadcast('state', snap);
        sendJson(req, res, 200, { ok: true, removed, allowRules: snap.allowRules });
        return;
      }

      if (req.method === 'POST' && pathname === '/api/mode') {
        if (!requireAdmin()) return;
        const body = await readBody(req);
        if (body.mode) detector.setMode(body.mode);
        if (typeof body.strictWorkspace === 'boolean') detector.setStrictWorkspace(body.strictWorkspace);
        if (body.watchedRoot) {
          detector.setWatchedRoot(body.watchedRoot);
          if (fsWatcher.enabled) fsWatcher.start(body.watchedRoot);
        }
        if (typeof body.fsWatcher === 'boolean') {
          if (body.fsWatcher) fsWatcher.start(body.watchedRoot);
          else fsWatcher.stop();
        }
        if (typeof body.processWatcher === 'boolean') {
          if (body.processWatcher) processWatcher.start();
          else processWatcher.stop();
        }
        if (typeof body.tailLogPath === 'string' && body.tailLogPath.trim()) {
          logTailer.watchFile(body.tailLogPath.trim(), body.harness || 'claude-code');
        }
        const snap = snapshot();
        broadcast('state', snap);
        sendJson(req, res, 200, snap);
        return;
      }

      if (req.method === 'POST' && pathname === '/api/sim/start') {
        if (!requireAdmin()) return;
        const body = await readBody(req);
        const status = simulator.start(body.scenarioId || 'killchain', Boolean(body.loop));
        sendJson(req, res, 200, { ok: true, simulator: status });
        return;
      }

      if (req.method === 'POST' && pathname === '/api/sim/stop') {
        if (!requireAdmin()) return;
        const status = simulator.stop();
        sendJson(req, res, 200, { ok: true, simulator: status });
        return;
      }

      if (req.method === 'POST' && pathname === '/api/sim/probe') {
        if (!requireAdmin()) return;
        const body = await readBody(req);
        if (body.probeType === 'fs_canary') {
          if (!fsWatcher.enabled) fsWatcher.start();
          const canaryPath = fsWatcher.triggerCanaryProbe();
          sendJson(req, res, 200, { ok: true, canaryPath });
          return;
        }
        const evt = simulator.fireProbe(body.probeType || 'rm_rf');
        sendJson(req, res, 200, { ok: true, event: evt });
        return;
      }

      if (req.method === 'GET' && pathname === '/api/onboarding/scan') {
        if (!requireAdmin()) return;
        sendJson(req, res, 200, { ok: true, items: harnessManager.scanAll() });
        return;
      }

      if (req.method === 'POST' && pathname === '/api/onboarding/protect') {
        if (!requireAdmin()) return;
        const body = await readBody(req);
        const results = harnessManager.protect(body.target || 'all');
        sendJson(req, res, 200, { ok: true, results, items: harnessManager.scanAll() });
        return;
      }

      if (req.method === 'POST' && pathname === '/api/onboarding/restore') {
        if (!requireAdmin()) return;
        const body = await readBody(req);
        const results = harnessManager.restore(body.target || 'all');
        if (body.stopSensors) {
          fsWatcher.stop();
          processWatcher.stop();
        }
        const snap = snapshot();
        broadcast('state', snap);
        sendJson(req, res, 200, { ok: true, results, items: harnessManager.scanAll(), snapshot: snap });
        return;
      }

      if (req.method === 'POST' && pathname === '/api/taint/clear') {
        if (!requireAdmin()) return;
        const body = await readBody(req);
        const cleared = detector.clearTaint(body.sessionKey);
        const snap = snapshot();
        broadcast('state', snap);
        sendJson(req, res, 200, { ok: true, cleared, taintedSessions: snap.taintedSessions });
        return;
      }

      if (req.method === 'POST' && pathname === '/api/clear') {
        if (!requireAdmin()) return;
        simulator.stop(true);
        detector.resetState();
        state.recentEvents = [];
        state.domainStats = createInitialDomainStats();
        state.harnessStats = createInitialHarnessStats();
        state.kpi = {
          totalEvents: 0,
          interceptedCount: 0,
          warnCount: 0,
          safeCount: 0,
          currentRiskIndex: 0,
          peakRiskIndex: 0,
          totalLatencyMs: 0,
          avgLatencyMs: 0
        };
        const snap = snapshot();
        broadcast('state', snap);
        sendJson(req, res, 200, snap);
        return;
      }

      // Static frontend files
      if (req.method === 'GET') {
        const relPath = pathname === '/' ? 'index.html' : pathname.replace(/^\/+/, '');
        const resolved = path.resolve(publicDir, relPath);
        if (!resolved.startsWith(publicDir + path.sep) && resolved !== path.join(publicDir, 'index.html')) {
          sendJson(req, res, 403, { error: 'Forbidden' });
          return;
        }
        if (fs.existsSync(resolved) && fs.statSync(resolved).isFile()) {
          const ext = path.extname(resolved).toLowerCase();
          res.writeHead(200, {
            'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
            'Cache-Control': 'no-store',
            'X-Content-Type-Options': 'nosniff'
          });
          fs.createReadStream(resolved).pipe(res);
          return;
        }
      }

      sendJson(req, res, 404, { error: 'Not found' });
    } catch (err) {
      if (!res.headersSent) {
        const statusCode = err?.statusCode || 500;
        sendJson(req, res, statusCode, { error: err?.message || 'Internal error' });
      }
    }
  });

  server.headersTimeout = 10_000;
  server.requestTimeout = 15_000;

  const heartbeat = setInterval(() => {
    for (const client of sseClients) {
      try {
        client.write(': ping\n\n');
      } catch {
        sseClients.delete(client);
      }
    }
  }, 15_000);
  if (heartbeat.unref) heartbeat.unref();

  return {
    server,
    auth,
    auditLogger,
    policyStore,
    detector,
    harnessManager,
    processEvent,
    snapshot,
    simulator,
    fsWatcher,
    processWatcher,
    logTailer,
    start(port = Number(process.env.PORT || 8787), host = process.env.HOST || '127.0.0.1') {
      return new Promise((resolve, reject) => {
        const onError = (err) => {
          fsWatcher.stop();
          processWatcher.stop();
          reject(err);
        };
        server.once('error', onError);
        if (options.enableWatchersByDefault === true) {
          fsWatcher.start();
          processWatcher.start();
        }
        server.listen(port, host, () => {
          server.off('error', onError);
          const addr = server.address();
          activePort = typeof addr === 'object' ? addr.port : port;
          resolve({ port: activePort, host });
        });
      });
    },
    close() {
      clearInterval(heartbeat);
      simulator.stop(true);
      fsWatcher.stop();
      processWatcher.stop();
      logTailer.stopAll();
      for (const client of sseClients) {
        try {
          client.end();
        } catch {
          // ignore
        }
      }
      sseClients.clear();
      return new Promise((resolve) => {
        if (typeof server.closeAllConnections === 'function') {
          server.closeAllConnections();
        }
        server.close(() => resolve());
      });
    }
  };
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === __filename;
if (isMain) {
  const cliPort = Number(process.env.PORT || 8787);
  const cliHost = process.env.HOST || '127.0.0.1';
  const instance = createAzimaneServer({
    enableWatchersByDefault: process.env.AZIMANE_ENABLE_WATCHERS === '1'
  });
  instance
    .start(cliPort, cliHost)
    .then(({ port, host }) => {
      const baseUrl = `http://${host}:${port}`;
      const authUrl = `${baseUrl}/auth?token=${instance.auth.bootstrapToken}`;
      console.log(`\n  AZIMANE v${AZIMANE_VERSION} // AI AGENT SENTINEL`);
      console.log(`  Dashboard : ${authUrl}`);
      console.log(`  Mode      : ${instance.detector.mode}`);
      console.log(`  Home Dir  : ${instance.auth.homeDir}`);
      console.log(`  FS Watch  : ${instance.fsWatcher.enabled ? 'ACTIVE' : 'OFF (opt-in)'}`);
      console.log(`  OS Watch  : ${instance.processWatcher.enabled ? 'ACTIVE' : 'OFF (opt-in)'}\n`);
      if (process.env.AZIMANE_OPEN_BROWSER === '1') {
        const timer = setTimeout(() => openBrowserUrl(authUrl), 300);
        if (timer.unref) timer.unref();
      }
    })
    .catch(async (err) => {
      if (err && err.code === 'EADDRINUSE') {
        console.log(`\n  [INFO] Port ${cliPort} is already in use -- Azimane is likely already running at http://${cliHost}:${cliPort}`);
        await instance.close();
        process.exit(0);
      }
      console.error(`\n  [ERROR] Failed to start Azimane server: ${err?.message || err}`);
      await instance.close();
      process.exit(1);
    });

  const shutdown = async () => {
    await instance.close();
    process.exit(0);
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}
