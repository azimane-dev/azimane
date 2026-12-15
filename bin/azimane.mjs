#!/usr/bin/env node
/**
 * Azimane Unified Cross-Platform CLI
 *
 * Commands:
 *   azimane [start]        Start Azimane dashboard & sentinel server (auto-opens browser)
 *   azimane protect        Attach hooks/proxies to detected AI agent harnesses
 *   azimane restore        Losslessly remove Azimane hooks/proxies and restore originals
 *   azimane status         Scan local AI agent harnesses and protection status
 *   azimane hook           Run Claude Code / universal stdin hook adapter
 *   azimane google-hook    Run Antigravity / Gemini CLI stdin hook adapter
 *   azimane mcp-proxy      Run transparent stdio MCP security proxy
 */
import { spawn } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { AZIMANE_VERSION, createAzimaneServer, openBrowserUrl } from '../server.mjs';
import { HarnessManager } from '../src/onboarding/harness-manager.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

function printHelp() {
  console.log(`
Azimane v${AZIMANE_VERSION} — Local-first runtime security sentinel for AI agents & MCP
Website: https://azimane.dev

Usage:
  npx azimane [command] [options]

Commands:
  start                 Start local sentinel server & open dashboard (default)
  status                Scan detected harnesses (Claude Code, Cursor, Muse Code, Gemini, etc.)
  protect               Attach Azimane hooks/proxies to detected harnesses
  restore               Losslessly remove Azimane hooks/proxies and restore configs
  hook                  Run Claude Code PreToolUse hook (reads stdin)
  google-hook           Run Antigravity / Gemini CLI hook (reads stdin)
  mcp-proxy             Run transparent stdio MCP security proxy

Options (start):
  --port <number>       Server port (default: 8787 or $PORT)
  --host <addr>         Loopback bind host (default: 127.0.0.1)
  --mode <BALANCED|STRICT|AUDIT> Detection mode (default: BALANCED / High-Trust)
  --watched-root <dir>           Workspace root boundary (default: current directory)
  --strict-workspace             Enforce single-workspace file boundary even in BALANCED mode
  --enable-watchers     Enable background FS & OS process watchers on startup
  --no-open             Do not automatically open the browser

Options (protect / restore):
  --target <id|all>     Target harness id (default: all)

Security / Fail-Closed:
  Hooks & MCP proxies default to fail-open (1.5s timeout) when Azimane is offline.
  Set AZIMANE_FAIL_CLOSED=1 or pass --fail-closed to block all tool calls if offline.

General:
  -h, --help            Show help
  -v, --version         Show version
`);
}

function delegateScript(scriptName, restArgs) {
  const scriptPath = path.join(__dirname, scriptName);
  const child = spawn(process.execPath, [scriptPath, ...restArgs], {
    stdio: 'inherit'
  });
  child.on('exit', (code) => process.exit(code ?? 0));
  child.on('error', (err) => {
    console.error(`[azimane] Failed to launch ${scriptName}: ${err.message}`);
    process.exit(1);
  });
}

function parseFlags(args) {
  const opts = {
    port: Number(process.env.PORT || 8787),
    host: process.env.HOST || '127.0.0.1',
    mode: process.env.AZIMANE_MODE || 'BALANCED',
    watchedRoot: process.cwd(),
    strictWorkspace: process.env.AZIMANE_STRICT_WORKSPACE === '1',
    enableWatchers: process.env.AZIMANE_ENABLE_WATCHERS === '1',
    openBrowser: process.env.AZIMANE_NO_OPEN !== '1',
    target: 'all'
  };

  for (let i = 0; i < args.length; i += 1) {
    const a = args[i];
    if ((a === '--port' || a === '-p') && args[i + 1]) opts.port = Number(args[++i]);
    else if (a === '--host' && args[i + 1]) opts.host = args[++i];
    else if (a === '--mode' && args[i + 1]) opts.mode = args[++i];
    else if (a === '--watched-root' && args[i + 1]) opts.watchedRoot = args[++i];
    else if (a === '--strict-workspace') opts.strictWorkspace = true;
    else if (a === '--target' && args[i + 1]) opts.target = args[++i];
    else if (a === '--enable-watchers') opts.enableWatchers = true;
    else if (a === '--no-open') opts.openBrowser = false;
  }
  return opts;
}

async function main() {
  const argv = process.argv.slice(2);
  const first = argv[0];

  if (argv.includes('--version') || argv.includes('-v')) {
    console.log(AZIMANE_VERSION);
    process.exit(0);
  }
  if (argv.includes('--help') || argv.includes('-h')) {
    printHelp();
    process.exit(0);
  }

  const subcommands = new Set(['start', 'status', 'protect', 'restore', 'hook', 'google-hook', 'mcp-proxy']);
  const cmd = first && !first.startsWith('-') ? first : 'start';
  const rest = subcommands.has(cmd) && first === cmd ? argv.slice(1) : argv;

  if (!subcommands.has(cmd)) {
    console.error(`Unknown command: ${cmd}`);
    printHelp();
    process.exit(1);
  }

  if (cmd === 'hook') {
    delegateScript('azimane-hook.mjs', rest);
    return;
  }
  if (cmd === 'google-hook') {
    delegateScript('azimane-google-hook.mjs', rest);
    return;
  }
  if (cmd === 'mcp-proxy') {
    delegateScript('azimane-mcp-proxy.mjs', rest);
    return;
  }

  const opts = parseFlags(rest);

  if (cmd === 'status') {
    const hm = new HarnessManager();
    const items = hm.scanAll();
    let sentinelOnline = false;
    const probeUrl = `http://${opts.host}:${opts.port}/`;
    try {
      const controller = new AbortController();
      const t = setTimeout(() => controller.abort(), 350);
      const res = await fetch(probeUrl, { signal: controller.signal });
      clearTimeout(t);
      sentinelOnline = Boolean(res && res.status < 500);
    } catch {
      sentinelOnline = false;
    }

    console.log(`\n  Azimane v${AZIMANE_VERSION} // Local Harness Status`);
    console.log('  ---------------------------------------------');
    console.log(
      `  Sentinel   : ${
        sentinelOnline
          ? `ONLINE (${probeUrl})`
          : 'OFFLINE (run "npx azimane" to enforce; hooks default to fail-open unless AZIMANE_FAIL_CLOSED=1 / --fail-closed)'
      }`
    );
    for (const item of items) {
      const stateLabel = item.protected ? '[PROTECTED]' : item.detected ? '[DETECTED]' : '[NOT FOUND]';
      console.log(`  ${stateLabel.padEnd(12)} ${item.name} — ${item.details}`);
    }
    console.log('');
    process.exit(0);
  }

  if (cmd === 'protect') {
    const hm = new HarnessManager();
    const results = hm.protect(opts.target);
    console.log(`\n  Azimane v${AZIMANE_VERSION} // Protect Harnesses (${opts.target})`);
    console.log('  ---------------------------------------------');
    for (const r of results) {
      console.log(`  ${r.ok ? '[OK]' : '[ERR]'} ${r.id}: ${r.message}`);
    }
    console.log('');
    process.exit(results.every((r) => r.ok) ? 0 : 1);
  }

  if (cmd === 'restore') {
    const hm = new HarnessManager();
    const results = hm.restore(opts.target);
    console.log(`\n  Azimane v${AZIMANE_VERSION} // Lossless Restore (${opts.target})`);
    console.log('  ---------------------------------------------');
    for (const r of results) {
      console.log(`  ${r.ok ? '[OK]' : '[ERR]'} ${r.id}: ${r.message}`);
    }
    console.log('');
    process.exit(results.every((r) => r.ok) ? 0 : 1);
  }

  // Default: start server
  const instance = createAzimaneServer({
    mode: opts.mode,
    watchedRoot: opts.watchedRoot,
    strictWorkspace: opts.strictWorkspace,
    enableWatchersByDefault: opts.enableWatchers
  });

  try {
    const { port, host } = await instance.start(opts.port, opts.host);
    const baseUrl = `http://${host}:${port}`;
    const authUrl = `${baseUrl}/auth?token=${instance.auth.bootstrapToken}`;
    const modeDisplay =
      instance.detector.mode === 'BALANCED'
        ? 'BALANCED (High-Trust)'
        : instance.detector.mode;
    console.log(`\n  AZIMANE v${AZIMANE_VERSION} // AI AGENT SENTINEL`);
    console.log(`  Dashboard : ${authUrl}`);
    console.log(`  Mode      : ${modeDisplay}`);
    console.log(`  Home Dir  : ${instance.auth.homeDir}`);
    console.log(`  FS Watch  : ${instance.fsWatcher.enabled ? 'ACTIVE' : 'OFF (opt-in)'}`);
    console.log(`  OS Watch  : ${instance.processWatcher.enabled ? 'ACTIVE' : 'OFF (opt-in)'}\n`);

    if (opts.openBrowser) {
      const timer = setTimeout(() => openBrowserUrl(authUrl), 250);
      if (timer.unref) timer.unref();
    }
  } catch (err) {
    if (err && err.code === 'EADDRINUSE') {
      console.log(`\n  [INFO] Port ${opts.port} is already in use -- Azimane may already be running at http://${opts.host}:${opts.port}`);
      await instance.close();
      process.exit(0);
    }
    console.error(`\n  [ERROR] Failed to start Azimane: ${err?.message || err}`);
    await instance.close();
    process.exit(1);
  }

  const shutdown = async () => {
    await instance.close();
    process.exit(0);
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

main();
