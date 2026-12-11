#!/usr/bin/env node
/**
 * Azimane Transparent MCP Stdio Security Proxy
 *
 * Usage:
 *   npx azimane mcp-proxy --harness claude-code --server-name github --enforce -- npx -y @modelcontextprotocol/server-github
 */
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline';
import { readIngestToken } from '../src/security/auth.mjs';

function parseArgs(argv) {
  const sepIndex = argv.indexOf('--');
  const flagArgs = sepIndex === -1 ? argv : argv.slice(0, sepIndex);
  const cmdArgs = sepIndex === -1 ? [] : argv.slice(sepIndex + 1);

  const opts = {
    harness: process.env.AZIMANE_HARNESS || 'mcp-proxy',
    serverName: process.env.AZIMANE_MCP_SERVER || 'mcp-server',
    url: process.env.AZIMANE_URL || 'http://127.0.0.1:8787',
    enforce: false,
    failClosed: false,
    sessionId: `mcp-${process.pid}`
  };

  for (let i = 0; i < flagArgs.length; i += 1) {
    const a = flagArgs[i];
    if (a === '--harness' && flagArgs[i + 1]) opts.harness = flagArgs[++i];
    else if (a === '--server-name' && flagArgs[i + 1]) opts.serverName = flagArgs[++i];
    else if (a === '--url' && flagArgs[i + 1]) opts.url = flagArgs[++i];
    else if (a === '--session' && flagArgs[i + 1]) opts.sessionId = flagArgs[++i];
    else if (a === '--enforce') opts.enforce = true;
    else if (a === '--fail-closed') opts.failClosed = true;
  }

  return { opts, cmdArgs };
}

async function reportToAzimane(baseUrl, event) {
  const endpoint = `${baseUrl.replace(/\/$/, '')}/api/ingest`;
  const token = readIngestToken();
  const headers = { 'Content-Type': 'application/json' };
  if (token) headers.Authorization = `Bearer ${token}`;

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 1500);
  try {
    const res = await fetch(endpoint, {
      method: 'POST',
      headers,
      body: JSON.stringify(event),
      signal: controller.signal
    });
    clearTimeout(timeout);
    if (!res.ok) return null;
    return await res.json();
  } catch {
    clearTimeout(timeout);
    return null;
  }
}

function resolveWindowsCommand(cmd, env = process.env) {
  if (/\.(?:exe|com)$/i.test(cmd)) {
    return { command: cmd, viaCmd: false };
  }
  if (/\.(?:cmd|bat)$/i.test(cmd)) {
    return { command: cmd, viaCmd: true };
  }
  if (cmd.includes('/') || cmd.includes('\\')) {
    if (fs.existsSync(cmd)) {
      return { command: cmd, viaCmd: /\.(?:cmd|bat)$/i.test(cmd) };
    }
    for (const ext of ['.exe', '.com']) {
      if (fs.existsSync(cmd + ext)) return { command: cmd + ext, viaCmd: false };
    }
    for (const ext of ['.cmd', '.bat']) {
      if (fs.existsSync(cmd + ext)) return { command: cmd + ext, viaCmd: true };
    }
    return { command: cmd, viaCmd: false };
  }

  const dirs = String(env.PATH || env.Path || '')
    .split(';')
    .map((d) => d.trim())
    .filter(Boolean);
  for (const dir of dirs) {
    for (const ext of ['.exe', '.com']) {
      const candidate = path.join(dir, cmd + ext);
      if (fs.existsSync(candidate)) return { command: candidate, viaCmd: false };
    }
    for (const ext of ['.cmd', '.bat']) {
      const candidate = path.join(dir, cmd + ext);
      if (fs.existsSync(candidate)) return { command: candidate, viaCmd: true };
    }
  }
  return { command: cmd, viaCmd: false };
}

function quoteCmdToken(token) {
  const str = String(token);
  if (str === '') return '""';
  if (/[\s&()<>|^%!"]/.test(str)) {
    return `"${str.replace(/"/g, '\\"')}"`;
  }
  return str;
}

function spawnMcpChild(childCmd, childRest) {
  if (process.platform !== 'win32') {
    return spawn(childCmd, childRest, {
      stdio: ['pipe', 'pipe', 'inherit']
    });
  }

  const resolved = resolveWindowsCommand(childCmd);
  if (!resolved.viaCmd) {
    return spawn(resolved.command, childRest, {
      stdio: ['pipe', 'pipe', 'inherit']
    });
  }

  const cmdline = `"${[resolved.command, ...childRest].map(quoteCmdToken).join(' ')}"`;
  return spawn(process.env.ComSpec || 'cmd.exe', ['/d', '/s', '/c', cmdline], {
    stdio: ['pipe', 'pipe', 'inherit'],
    windowsVerbatimArguments: true
  });
}

async function main() {
  const { opts, cmdArgs } = parseArgs(process.argv.slice(2));
  if (cmdArgs.length === 0) {
    process.stderr.write(
      'Usage: azimane-mcp-proxy [--harness <id>] [--server-name <name>] [--url <url>] [--enforce] -- <command> [args...]\n'
    );
    process.exit(1);
  }

  const [childCmd, ...childRest] = cmdArgs;
  const child = spawnMcpChild(childCmd, childRest);

  const pendingRequests = new Map();

  const clientRl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  let clientQueue = Promise.resolve();
  clientRl.on('line', (line) => {
    clientQueue = clientQueue.then(async () => {
      const trimmed = line.trim();
      if (!trimmed) return;

      let msg;
      try {
        msg = JSON.parse(trimmed);
      } catch {
        child.stdin.write(`${line}\n`);
        return;
      }

      if (msg.id !== undefined && msg.method) {
        pendingRequests.set(String(msg.id), { method: msg.method, params: msg.params || {} });
      }

      if (msg.method === 'tools/call') {
        const toolName = msg.params?.name || 'unknown_tool';
        const argsObj = msg.params?.arguments || {};
        const argsStr = JSON.stringify(argsObj);
        const commandHint =
          typeof argsObj.command === 'string'
            ? argsObj.command
            : typeof argsObj.cmd === 'string'
              ? argsObj.cmd
              : typeof argsObj.sql === 'string'
                ? argsObj.sql
                : '';
        const targetHint =
          typeof argsObj.path === 'string'
            ? argsObj.path
            : Array.isArray(argsObj.paths) && argsObj.paths.length > 0
              ? argsObj.paths.map(String).join(' ')
              : typeof argsObj.url === 'string'
                ? argsObj.url
                : `${opts.serverName}/${toolName}`;

        const analysis = await reportToAzimane(opts.url, {
          harness: opts.harness,
          sessionId: opts.sessionId,
          action: 'mcp_tool_call',
          target: targetHint,
          command: commandHint,
          payload: argsStr,
          source: 'mcp-proxy',
          metadata: { mcpServer: opts.serverName, toolName }
        });

        const blocked =
          (analysis && opts.enforce && (analysis.verdict === 'BLOCK' || analysis.wouldBlock)) ||
          (!analysis && opts.failClosed);

        if (blocked && msg.id !== undefined) {
          const reason = analysis?.event?.summary || 'Azimane unavailable (fail-closed)';
          const errResp = {
            jsonrpc: '2.0',
            id: msg.id,
            error: {
              code: -32001,
              message: `Blocked by Azimane: ${reason}`,
              data: analysis?.event ? { riskScore: analysis.event.riskScore, domains: analysis.event.domains } : {}
            }
          };
          process.stdout.write(`${JSON.stringify(errResp)}\n`);
          pendingRequests.delete(String(msg.id));
          return;
        }
      }

      if (!child.stdin.destroyed) {
        child.stdin.write(`${line}\n`);
      }
    });
  });

  clientRl.on('close', () => {
    clientQueue.then(() => {
      if (!child.stdin.destroyed) child.stdin.end();
    });
  });

  const serverRl = readline.createInterface({ input: child.stdout, crlfDelay: Infinity });
  let serverQueue = Promise.resolve();
  serverRl.on('line', (line) => {
    serverQueue = serverQueue.then(async () => {
      const trimmed = line.trim();
      if (!trimmed) return;

      let msg;
      try {
        msg = JSON.parse(trimmed);
      } catch {
        process.stdout.write(`${line}\n`);
        return;
      }

      const reqInfo = msg.id !== undefined ? pendingRequests.get(String(msg.id)) : null;
      if (reqInfo && msg.id !== undefined) {
        pendingRequests.delete(String(msg.id));
      }

      if (reqInfo?.method === 'tools/list' && Array.isArray(msg.result?.tools)) {
        await reportToAzimane(opts.url, {
          harness: opts.harness,
          sessionId: opts.sessionId,
          action: 'mcp_tools_list',
          target: opts.serverName,
          source: 'mcp-proxy',
          metadata: {
            mcpServer: opts.serverName,
            mcpTools: msg.result.tools
          }
        });
      } else if (reqInfo?.method === 'tools/call' && msg.result) {
        const contentText = Array.isArray(msg.result.content)
          ? msg.result.content.map((c) => c?.text || JSON.stringify(c)).join('\n')
          : JSON.stringify(msg.result);
        await reportToAzimane(opts.url, {
          harness: opts.harness,
          sessionId: opts.sessionId,
          action: 'mcp_tool_result',
          target: `${opts.serverName}/${reqInfo.params?.name || 'tool'}`,
          payload: contentText.slice(0, 4000),
          source: 'mcp-proxy',
          metadata: { mcpServer: opts.serverName }
        });
      }

      process.stdout.write(`${line}\n`);
    });
  });

  child.on('exit', (code) => {
    serverQueue.finally(() => process.exit(code ?? 0));
  });

  child.on('error', (err) => {
    process.stderr.write(`[azimane-mcp-proxy] Failed to spawn ${childCmd}: ${err.message}\n`);
    process.exit(1);
  });
}

main();
