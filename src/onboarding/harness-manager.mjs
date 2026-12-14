import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const DEFAULT_ROOT = path.resolve(__dirname, '../..');

function defaultRunCli(cmd, args) {
  return execFileSync(cmd, args, {
    encoding: 'utf8',
    timeout: 8000,
    stdio: ['ignore', 'pipe', 'pipe']
  });
}

function readJsonSafe(filePath) {
  if (!fs.existsSync(filePath)) return { exists: false, data: {} };
  const raw = fs.readFileSync(filePath, 'utf8').trim();
  if (!raw) return { exists: true, data: {} };
  return { exists: true, data: JSON.parse(raw) };
}

function writeJsonPretty(filePath, obj) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, `${JSON.stringify(obj, null, 2)}\n`, 'utf8');
}

function ensureBackupOnce(filePath) {
  if (!fs.existsSync(filePath)) return null;
  const backupPath = `${filePath}.azimane-backup`;
  if (!fs.existsSync(backupPath)) {
    fs.copyFileSync(filePath, backupPath);
  }
  return backupPath;
}

export class HarnessManager {
  constructor(options = {}) {
    this.rootDir = path.resolve(options.rootDir || DEFAULT_ROOT);
    this.env = options.env || process.env;
    this.homedir = path.resolve(options.homedir || os.homedir());
    this.platform = options.platform || process.platform;
    this.baseUrl = (options.baseUrl || 'http://127.0.0.1:8787').replace(/\/$/, '');
    this.nodeBin = options.nodeBin || 'node';
    this.runCli = options.runCli || defaultRunCli;
  }

  resolveNodeBin() {
    return this.nodeBin;
  }

  resolveNodeCmdToken() {
    const bin = this.resolveNodeBin();
    return bin === 'node' ? 'node' : `"${bin}"`;
  }

  getPaths() {
    const localAppData = this.env.LOCALAPPDATA || path.join(this.homedir, 'AppData', 'Local');
    const appData = this.env.APPDATA || path.join(this.homedir, 'AppData', 'Roaming');

    const hermesCandidates = [];
    if (this.env.HERMES_HOME && this.env.HERMES_HOME.trim()) {
      hermesCandidates.push(path.resolve(this.env.HERMES_HOME.trim()));
    }
    if (this.platform === 'win32') {
      hermesCandidates.push(path.join(localAppData, 'hermes'));
    }
    hermesCandidates.push(path.join(this.homedir, '.hermes'));
    const uniqueHermesDirs = [...new Set(hermesCandidates)];

    const claudeDesktopConfig =
      this.platform === 'win32'
        ? path.join(appData, 'Claude', 'claude_desktop_config.json')
        : this.platform === 'darwin'
          ? path.join(this.homedir, 'Library', 'Application Support', 'Claude', 'claude_desktop_config.json')
          : path.join(this.homedir, '.config', 'Claude', 'claude_desktop_config.json');

    const museCandidates = [];
    if (this.env.XDG_CONFIG_HOME && this.env.XDG_CONFIG_HOME.trim()) {
      museCandidates.push(path.join(path.resolve(this.env.XDG_CONFIG_HOME.trim()), 'muse'));
    }
    if (this.platform === 'win32') {
      museCandidates.push(path.join(appData, 'muse'));
      museCandidates.push(path.join(localAppData, 'muse'));
    }
    museCandidates.push(path.join(this.homedir, '.config', 'muse'));
    museCandidates.push(path.join(this.homedir, '.muse'));
    const museConfigDirs = [...new Set(museCandidates)];

    const museCliCandidates =
      this.platform === 'win32'
        ? [
            path.join(localAppData, 'Programs', 'muse', 'muse.cmd'),
            path.join(localAppData, 'Programs', 'muse', 'muse.exe')
          ]
        : [
            path.join(this.homedir, '.local', 'bin', 'muse'),
            '/usr/local/bin/muse'
          ];

    const museSettings = this.resolveMuseSettingsFile(museConfigDirs);

    return {
      hermesDirs: uniqueHermesDirs,
      geminiDir: path.join(this.homedir, '.gemini'),
      geminiSettings: path.join(this.homedir, '.gemini', 'settings.json'),
      agyDir: path.join(this.homedir, '.gemini', 'antigravity'),
      agyConfigDir: path.join(this.homedir, '.gemini', 'config'),
      agyHooksFile: path.join(this.homedir, '.gemini', 'config', 'hooks.json'),
      agyMcpFile: path.join(this.homedir, '.gemini', 'config', 'mcp_config.json'),
      claudeDir: path.join(this.homedir, '.claude'),
      claudeSettings: path.join(this.homedir, '.claude', 'settings.json'),
      museConfigDirs,
      museCliCandidates,
      museConfigDir: path.dirname(museSettings),
      museSettings,
      cursorDir: path.join(this.homedir, '.cursor'),
      cursorMcp: path.join(this.homedir, '.cursor', 'mcp.json'),
      claudeDesktopDir: path.dirname(claudeDesktopConfig),
      claudeDesktopConfig,
      windsurfDir: path.join(this.homedir, '.codeium', 'windsurf'),
      windsurfMcp: path.join(this.homedir, '.codeium', 'windsurf', 'mcp_config.json'),
      hookScript: path.join(this.rootDir, 'bin', 'azimane-hook.mjs'),
      googleHookScript: path.join(this.rootDir, 'bin', 'azimane-google-hook.mjs'),
      proxyScript: path.join(this.rootDir, 'bin', 'azimane-mcp-proxy.mjs'),
      hermesPluginSrc: path.join(this.rootDir, 'integrations', 'hermes', 'azimane')
    };
  }

  findMuseCli(candidates) {
    for (const b of candidates) {
      if (fs.existsSync(b)) return b;
    }
    return null;
  }

  resolveMuseSettingsFile(museConfigDirs) {
    for (const dir of museConfigDirs) {
      const cfg = path.join(dir, 'settings.json');
      if (fs.existsSync(cfg)) return cfg;
    }
    for (const dir of museConfigDirs) {
      if (fs.existsSync(dir)) return path.join(dir, 'settings.json');
    }
    return path.join(museConfigDirs[0], 'settings.json');
  }

  findHermesCli(hermesDirs) {
    for (const dir of hermesDirs) {
      const bins = [
        path.join(dir, 'bin', 'hermes.exe'),
        path.join(dir, 'bin', 'hermes'),
        path.join(dir, 'Scripts', 'hermes.exe'),
        path.join(dir, '.venv', 'Scripts', 'hermes.exe'),
        path.join(dir, '.venv', 'bin', 'hermes')
      ];
      for (const b of bins) {
        if (fs.existsSync(b)) return b;
      }
    }
    return null;
  }

  resolvePrimaryHermesDir(hermesDirs) {
    for (const d of hermesDirs) {
      if (fs.existsSync(d)) return d;
    }
    return hermesDirs[0];
  }

  scanAll() {
    const p = this.getPaths();
    const items = [];

    // 1. Hermes Agent
    const existingHermesDirs = p.hermesDirs.filter((d) => fs.existsSync(d));
    const hermesCli = this.findHermesCli(p.hermesDirs);
    const primaryHermes = this.resolvePrimaryHermesDir(p.hermesDirs);
    const hermesProtected = existingHermesDirs.some((d) =>
      fs.existsSync(path.join(d, 'plugins', 'azimane', 'plugin.yaml'))
    );
    items.push({
      id: 'hermes',
      name: 'Hermes Agent',
      nameZh: 'NousResearch Hermes Agent',
      kind: 'plugin',
      detected: existingHermesDirs.length > 0 || Boolean(hermesCli),
      protected: hermesProtected,
      configPath: primaryHermes,
      details: existingHermesDirs.length > 0
        ? `Detected directory: ${primaryHermes}${hermesCli ? ' (with CLI)' : ''}`
        : `No local Hermes directory found (default: ${primaryHermes})`,
      detailsZh: existingHermesDirs.length > 0
        ? `偵測到目錄: ${primaryHermes}${hermesCli ? ' (含 CLI)' : ''}`
        : `未偵測到本機 Hermes 目錄 (預設路徑: ${primaryHermes})`
    });

    // 2. Google Antigravity
    const agyDetected = fs.existsSync(p.agyDir) || fs.existsSync(p.agyConfigDir) || fs.existsSync(p.agyHooksFile);
    let agyProtected = false;
    if (fs.existsSync(p.agyHooksFile)) {
      try {
        const { data } = readJsonSafe(p.agyHooksFile);
        agyProtected = Boolean(data?.azimane && data.azimane.enabled !== false);
      } catch {
        agyProtected = false;
      }
    }
    if (!agyProtected && fs.existsSync(p.agyMcpFile)) {
      try {
        const { data } = readJsonSafe(p.agyMcpFile);
        const srvs = data?.mcpServers && typeof data.mcpServers === 'object' ? Object.values(data.mcpServers) : [];
        agyProtected = srvs.some(
          (s) => Array.isArray(s?.args) && s.args.some((a) => String(a).includes('azimane-mcp-proxy.mjs'))
        );
      } catch {
        agyProtected = false;
      }
    }
    items.push({
      id: 'antigravity',
      name: 'Google Antigravity (Hook + MCP)',
      nameZh: 'Google Antigravity (PreToolUse Hook + MCP)',
      kind: 'hook',
      detected: agyDetected,
      protected: agyProtected,
      configPath: p.agyHooksFile,
      details: agyDetected ? `Config: ${p.agyHooksFile}` : `Not found: ${p.agyDir}`,
      detailsZh: agyDetected ? `設定檔: ${p.agyHooksFile}` : `未偵測到 ${p.agyDir}`
    });

    // 3. Google Gemini CLI
    const geminiDetected = fs.existsSync(p.geminiDir) || fs.existsSync(p.geminiSettings);
    let geminiProtected = false;
    if (fs.existsSync(p.geminiSettings)) {
      try {
        const { data } = readJsonSafe(p.geminiSettings);
        const beforeList = Array.isArray(data?.hooks?.BeforeTool) ? data.hooks.BeforeTool : [];
        const hasHook = beforeList.some(
          (entry) =>
            Array.isArray(entry?.hooks) &&
            entry.hooks.some((h) => String(h?.command || '').includes('azimane-google-hook.mjs'))
        );
        const srvs = data?.mcpServers && typeof data.mcpServers === 'object' ? Object.values(data.mcpServers) : [];
        const hasMcp = srvs.some(
          (s) => Array.isArray(s?.args) && s.args.some((a) => String(a).includes('azimane-mcp-proxy.mjs'))
        );
        geminiProtected = hasHook || hasMcp;
      } catch {
        geminiProtected = false;
      }
    }
    items.push({
      id: 'gemini-cli',
      name: 'Google Gemini CLI (BeforeTool + MCP)',
      nameZh: 'Google Gemini CLI (BeforeTool Hook + MCP)',
      kind: 'hook',
      detected: geminiDetected,
      protected: geminiProtected,
      configPath: p.geminiSettings,
      details: geminiDetected ? `Config: ${p.geminiSettings}` : `Not found: ${p.geminiDir}`,
      detailsZh: geminiDetected ? `設定檔: ${p.geminiSettings}` : `未偵測到 ${p.geminiDir}`
    });

    // 4. Claude Code
    const claudeDetected = fs.existsSync(p.claudeDir) || fs.existsSync(p.claudeSettings);
    let claudeProtected = false;
    if (fs.existsSync(p.claudeSettings)) {
      try {
        const { data } = readJsonSafe(p.claudeSettings);
        const list = Array.isArray(data?.hooks?.PreToolUse) ? data.hooks.PreToolUse : [];
        claudeProtected = list.some((entry) =>
          Array.isArray(entry?.hooks) && entry.hooks.some((h) => String(h?.command || '').includes('azimane-hook.mjs'))
        );
      } catch {
        claudeProtected = false;
      }
    }
    items.push({
      id: 'claude-code',
      name: 'Claude Code CLI (PreToolUse Hook)',
      nameZh: 'Claude Code (PreToolUse Hook)',
      kind: 'hook',
      detected: claudeDetected,
      protected: claudeProtected,
      configPath: p.claudeSettings,
      details: claudeDetected ? `Config: ${p.claudeSettings}` : `Not found: ${p.claudeDir}`,
      detailsZh: claudeDetected ? `設定檔: ${p.claudeSettings}` : `未偵測到 ${p.claudeDir}`
    });

    // 5-8. MCP JSON Configs (Cursor, Claude Desktop, Windsurf, Meta Muse Code)
    const museCli = this.findMuseCli(p.museCliCandidates);
    const existingMuseDirs = p.museConfigDirs.filter((d) => fs.existsSync(d));

    const mcpTargets = [
      { id: 'cursor', name: 'Cursor IDE (MCP)', dir: p.cursorDir, file: p.cursorMcp, key: 'mcpServers', extraDetected: false },
      { id: 'claude-desktop', name: 'Claude Desktop (MCP)', dir: p.claudeDesktopDir, file: p.claudeDesktopConfig, key: 'mcpServers', extraDetected: false },
      { id: 'windsurf', name: 'Windsurf IDE (MCP)', dir: p.windsurfDir, file: p.windsurfMcp, key: 'mcpServers', extraDetected: false },
      { id: 'muse-code', name: 'Meta Muse Code (MCP)', dir: p.museConfigDir, file: p.museSettings, key: 'mcp_servers', extraDetected: existingMuseDirs.length > 0 || Boolean(museCli) }
    ];

    for (const t of mcpTargets) {
      const detected = fs.existsSync(t.dir) || fs.existsSync(t.file) || Boolean(t.extraDetected);
      let totalStdio = 0;
      let wrapped = 0;
      if (fs.existsSync(t.file)) {
        try {
          const { data } = readJsonSafe(t.file);
          const mapObj = data?.[t.key];
          const servers = mapObj && typeof mapObj === 'object' ? Object.values(mapObj) : [];
          for (const srv of servers) {
            if (srv && typeof srv.command === 'string' && (!srv.transport || srv.transport === 'stdio')) {
              totalStdio += 1;
              if (Array.isArray(srv.args) && srv.args.some((a) => String(a).includes('azimane-mcp-proxy.mjs'))) {
                wrapped += 1;
              }
            }
          }
        } catch {
          // ignore invalid json
        }
      }
      const cliNoteEn = t.id === 'muse-code' && museCli ? ` (CLI: ${museCli})` : '';
      const cliNoteZh = t.id === 'muse-code' && museCli ? ` (含 CLI: ${museCli})` : '';
      items.push({
        id: t.id,
        name: t.name,
        nameZh: t.name,
        kind: 'mcp',
        detected,
        protected: wrapped > 0,
        totalStdioServers: totalStdio,
        wrappedServers: wrapped,
        configPath: t.file,
        details: !detected
          ? `Not found: ${t.dir}`
          : totalStdio === 0
            ? `Detected${cliNoteEn}, no stdio MCP servers configured in ${t.file}`
            : `${totalStdio} stdio MCP server(s) (${wrapped} protected) in ${t.file}`,
        detailsZh: !detected
          ? `未偵測到 ${t.dir}`
          : totalStdio === 0
            ? `已偵測${cliNoteZh}，${t.file} 目前尚無 stdio MCP Server 設定`
            : `共 ${totalStdio} 個 stdio MCP Server（已保護 ${wrapped} 個）`
      });
    }

    return items;
  }

  protect(target = 'all') {
    const scan = this.scanAll();
    const targets = target === 'all' ? scan.filter((i) => i.detected).map((i) => i.id) : [target];
    const results = [];

    for (const id of targets) {
      try {
        if (id === 'hermes') results.push(this.protectHermes());
        else if (id === 'antigravity') results.push(this.protectAntigravity());
        else if (id === 'gemini-cli') results.push(this.protectGeminiCli());
        else if (id === 'claude-code') results.push(this.protectClaudeCode());
        else if (['cursor', 'claude-desktop', 'windsurf', 'muse-code'].includes(id)) results.push(this.protectMcpJson(id));
        else results.push({ id, ok: false, message: `Unknown harness target: ${id}` });
      } catch (err) {
        results.push({ id, ok: false, message: err.message });
      }
    }
    return results;
  }

  restore(target = 'all') {
    const targets =
      target === 'all'
        ? ['hermes', 'antigravity', 'gemini-cli', 'claude-code', 'cursor', 'claude-desktop', 'windsurf', 'muse-code']
        : [target];
    const results = [];

    for (const id of targets) {
      try {
        if (id === 'hermes') results.push(this.restoreHermes());
        else if (id === 'antigravity') results.push(this.restoreAntigravity());
        else if (id === 'gemini-cli') results.push(this.restoreGeminiCli());
        else if (id === 'claude-code') results.push(this.restoreClaudeCode());
        else if (['cursor', 'claude-desktop', 'windsurf', 'muse-code'].includes(id)) results.push(this.restoreMcpJson(id));
        else results.push({ id, ok: false, message: `Unknown harness target: ${id}` });
      } catch (err) {
        results.push({ id, ok: false, message: err.message });
      }
    }
    return results;
  }

  protectHermes() {
    const p = this.getPaths();
    if (!fs.existsSync(p.hermesPluginSrc)) {
      return { id: 'hermes', ok: false, message: `Missing source plugin: ${p.hermesPluginSrc}` };
    }
    const primary = this.resolvePrimaryHermesDir(p.hermesDirs);
    const installTargets = [primary];
    for (const d of p.hermesDirs) {
      if (fs.existsSync(d) && !installTargets.includes(d)) installTargets.push(d);
    }

    const installedDirs = [];
    for (const dir of installTargets) {
      const dest = path.join(dir, 'plugins', 'azimane');
      fs.mkdirSync(dest, { recursive: true });
      for (const file of ['plugin.yaml', '__init__.py']) {
        fs.copyFileSync(path.join(p.hermesPluginSrc, file), path.join(dest, file));
      }
      installedDirs.push(dest);
    }

    const cfgPath = path.join(primary, 'config.yaml');
    ensureBackupOnce(cfgPath);

    let cliNote = 'Run `hermes plugins enable azimane` to activate';
    const cli = this.findHermesCli(p.hermesDirs);
    if (cli) {
      try {
        this.runCli(cli, ['plugins', 'enable', 'azimane']);
        cliNote = 'Enabled automatically via Hermes CLI';
      } catch (err) {
        cliNote = `Plugin installed; CLI auto-enable returned: ${err.message}`;
      }
    }

    return {
      id: 'hermes',
      ok: true,
      action: 'protected',
      paths: installedDirs,
      message: `Deployed Hermes plugin to ${installedDirs[0]} (${cliNote})`
    };
  }

  restoreHermes() {
    const p = this.getPaths();
    const cli = this.findHermesCli(p.hermesDirs);
    let cliNote = '';
    if (cli) {
      try {
        this.runCli(cli, ['plugins', 'disable', 'azimane']);
        cliNote = ' (disabled via CLI)';
      } catch {
        // continue removing files safely even if CLI fails
      }
    }

    const removed = [];
    for (const dir of p.hermesDirs) {
      const pluginDir = path.join(dir, 'plugins', 'azimane');
      if (fs.existsSync(pluginDir)) {
        fs.rmSync(pluginDir, { recursive: true, force: true });
        removed.push(pluginDir);
      }

      const cfgPath = path.join(dir, 'config.yaml');
      if (fs.existsSync(cfgPath)) {
        const raw = fs.readFileSync(cfgPath, 'utf8');
        if (raw.includes('azimane')) {
          const cleaned = raw
            .split(/\r?\n/)
            .filter((line) => !/^\s*-\s*azimane\s*$/.test(line))
            .join('\n');
          fs.writeFileSync(cfgPath, cleaned, 'utf8');
        }
      }
    }

    return {
      id: 'hermes',
      ok: true,
      action: 'restored',
      removed,
      message:
        removed.length > 0
          ? `Removed Azimane plugin and restored Hermes${cliNote}`
          : 'Hermes had no Azimane plugin installed; no changes made'
    };
  }

  protectClaudeCode() {
    const p = this.getPaths();
    ensureBackupOnce(p.claudeSettings);
    const { data } = readJsonSafe(p.claudeSettings);

    if (!data.hooks || typeof data.hooks !== 'object') data.hooks = {};
    if (!Array.isArray(data.hooks.PreToolUse)) data.hooks.PreToolUse = [];

    const alreadyHas = data.hooks.PreToolUse.some(
      (entry) => Array.isArray(entry?.hooks) && entry.hooks.some((h) => String(h?.command || '').includes('azimane-hook.mjs'))
    );

    if (!alreadyHas) {
      data.hooks.PreToolUse.push({
        matcher: 'Bash|Read|Write|Edit|MultiEdit|Grep|Glob|WebFetch',
        hooks: [{ type: 'command', command: `${this.resolveNodeCmdToken()} "${p.hookScript}"` }]
      });
      writeJsonPretty(p.claudeSettings, data);
    }

    return {
      id: 'claude-code',
      ok: true,
      action: 'protected',
      path: p.claudeSettings,
      message: alreadyHas
        ? 'Claude Code hook already active in settings.json'
        : `Merged PreToolUse hook into ${p.claudeSettings} (existing settings preserved & backed up)`
    };
  }

  restoreClaudeCode() {
    const p = this.getPaths();
    if (!fs.existsSync(p.claudeSettings)) {
      return { id: 'claude-code', ok: true, action: 'restored', message: 'No Claude settings.json found; nothing to restore' };
    }

    const { data } = readJsonSafe(p.claudeSettings);
    let removedCount = 0;

    if (Array.isArray(data?.hooks?.PreToolUse)) {
      const nextPre = [];
      for (const entry of data.hooks.PreToolUse) {
        if (Array.isArray(entry?.hooks)) {
          const keptHooks = entry.hooks.filter((h) => !String(h?.command || '').includes('azimane-hook.mjs'));
          removedCount += entry.hooks.length - keptHooks.length;
          if (keptHooks.length > 0) {
            nextPre.push({ ...entry, hooks: keptHooks });
          }
        } else {
          nextPre.push(entry);
        }
      }
      if (nextPre.length > 0) data.hooks.PreToolUse = nextPre;
      else delete data.hooks.PreToolUse;

      if (Object.keys(data.hooks).length === 0) {
        delete data.hooks;
      }
    }

    if (removedCount > 0) {
      writeJsonPretty(p.claudeSettings, data);
    }

    return {
      id: 'claude-code',
      ok: true,
      action: 'restored',
      removedCount,
      message:
        removedCount > 0
          ? `Removed ${removedCount} Azimane hook(s) from ${p.claudeSettings}; all custom settings preserved`
          : 'No Azimane hooks present in Claude Code settings'
    };
  }

  resolveMcpTarget(id) {
    const p = this.getPaths();
    if (id === 'cursor') return { file: p.cursorMcp, harnessTag: 'cursor-cline', key: 'mcpServers' };
    if (id === 'claude-desktop') return { file: p.claudeDesktopConfig, harnessTag: 'claude-code', key: 'mcpServers' };
    if (id === 'windsurf') return { file: p.windsurfMcp, harnessTag: 'cursor-cline', key: 'mcpServers' };
    if (id === 'muse-code') return { file: p.museSettings, harnessTag: 'muse-code', key: 'mcp_servers' };
    throw new Error(`Unsupported MCP target: ${id}`);
  }

  wrapMcpServersMap(serversMap, harnessTag) {
    if (!serversMap || typeof serversMap !== 'object') return 0;
    const proxyFwd = this.getPaths().proxyScript.replace(/\\/g, '/');
    const nodeBin = this.resolveNodeBin();
    let wrappedCount = 0;

    for (const [srvName, srv] of Object.entries(serversMap)) {
      if (!srv || typeof srv.command !== 'string') continue;
      if (srv.transport && srv.transport !== 'stdio') continue;
      const origArgs = Array.isArray(srv.args) ? srv.args : [];
      if (origArgs.some((a) => String(a).includes('azimane-mcp-proxy.mjs'))) continue;

      serversMap[srvName] = {
        ...srv,
        command: nodeBin,
        args: [
          proxyFwd,
          '--harness',
          harnessTag,
          '--server-name',
          srvName,
          '--url',
          this.baseUrl,
          '--enforce',
          '--',
          srv.command,
          ...origArgs
        ]
      };
      wrappedCount += 1;
    }
    return wrappedCount;
  }

  unwrapMcpServersMap(serversMap) {
    if (!serversMap || typeof serversMap !== 'object') return 0;
    let unwrappedCount = 0;

    for (const [srvName, srv] of Object.entries(serversMap)) {
      if (!srv || !Array.isArray(srv.args)) continue;
      const hasProxy = srv.args.some((a) => String(a).includes('azimane-mcp-proxy.mjs'));
      if (!hasProxy) continue;

      const sepIdx = srv.args.indexOf('--');
      if (sepIdx !== -1 && srv.args[sepIdx + 1]) {
        const origCmd = srv.args[sepIdx + 1];
        const origArgs = srv.args.slice(sepIdx + 2);
        const restored = { ...srv, command: origCmd };
        if (origArgs.length > 0) restored.args = origArgs;
        else delete restored.args;
        serversMap[srvName] = restored;
        unwrappedCount += 1;
      }
    }
    return unwrappedCount;
  }

  wrapMcpServersInObject(data, harnessTag) {
    return this.wrapMcpServersMap(data?.mcpServers, harnessTag);
  }

  unwrapMcpServersInObject(data) {
    return this.unwrapMcpServersMap(data?.mcpServers);
  }

  protectAntigravity() {
    const p = this.getPaths();
    ensureBackupOnce(p.agyHooksFile);
    const { data } = readJsonSafe(p.agyHooksFile);
    const hookCmd = `${this.resolveNodeCmdToken()} "${p.googleHookScript.replace(/\\/g, '/')}" --harness antigravity`;

    data.azimane = {
      enabled: true,
      PreToolUse: [
        {
          matcher: 'run_command|write_file|edit_file|read_file|call_mcp_tool|read_resource',
          hooks: [
            {
              type: 'command',
              command: hookCmd,
              timeout: 5
            }
          ]
        }
      ]
    };
    writeJsonPretty(p.agyHooksFile, data);

    let wrappedCount = 0;
    if (fs.existsSync(p.agyMcpFile)) {
      ensureBackupOnce(p.agyMcpFile);
      const mcp = readJsonSafe(p.agyMcpFile);
      wrappedCount = this.wrapMcpServersInObject(mcp.data, 'antigravity');
      if (wrappedCount > 0) writeJsonPretty(p.agyMcpFile, mcp.data);
    }

    return {
      id: 'antigravity',
      ok: true,
      action: 'protected',
      path: p.agyHooksFile,
      wrappedCount,
      message: `Attached Antigravity PreToolUse hook to ${p.agyHooksFile}${wrappedCount > 0 ? ` (wrapped ${wrappedCount} MCP server(s))` : ''}`
    };
  }

  restoreAntigravity() {
    const p = this.getPaths();
    let removedHook = false;
    let unwrappedCount = 0;

    if (fs.existsSync(p.agyHooksFile)) {
      const { data } = readJsonSafe(p.agyHooksFile);
      if (Object.prototype.hasOwnProperty.call(data, 'azimane')) {
        delete data.azimane;
        writeJsonPretty(p.agyHooksFile, data);
        removedHook = true;
      }
    }

    if (fs.existsSync(p.agyMcpFile)) {
      const mcp = readJsonSafe(p.agyMcpFile);
      unwrappedCount = this.unwrapMcpServersInObject(mcp.data);
      if (unwrappedCount > 0) writeJsonPretty(p.agyMcpFile, mcp.data);
    }

    return {
      id: 'antigravity',
      ok: true,
      action: 'restored',
      removedHook,
      unwrappedCount,
      message:
        removedHook || unwrappedCount > 0
          ? `Restored Antigravity (removed hook=${removedHook}, unwrapped MCP=${unwrappedCount}); custom rules preserved`
          : 'Antigravity had no Azimane configuration; no changes made'
    };
  }

  protectGeminiCli() {
    const p = this.getPaths();
    ensureBackupOnce(p.geminiSettings);
    const { data } = readJsonSafe(p.geminiSettings);
    if (!data.hooks || typeof data.hooks !== 'object') data.hooks = {};
    if (!Array.isArray(data.hooks.BeforeTool)) data.hooks.BeforeTool = [];

    const alreadyHas = data.hooks.BeforeTool.some(
      (entry) =>
        Array.isArray(entry?.hooks) &&
        entry.hooks.some((h) => String(h?.command || '').includes('azimane-google-hook.mjs'))
    );

    if (!alreadyHas) {
      data.hooks.BeforeTool.push({
        matcher: '.*',
        hooks: [
          {
            name: 'azimane',
            type: 'command',
            command: `${this.resolveNodeCmdToken()} "${p.googleHookScript.replace(/\\/g, '/')}" --harness gemini-cli`,
            timeout: 5000
          }
        ]
      });
    }

    const wrappedCount = this.wrapMcpServersInObject(data, 'gemini-cli');
    if (!alreadyHas || wrappedCount > 0) {
      writeJsonPretty(p.geminiSettings, data);
    }

    return {
      id: 'gemini-cli',
      ok: true,
      action: 'protected',
      path: p.geminiSettings,
      wrappedCount,
      message: `Attached Gemini CLI BeforeTool hook to ${p.geminiSettings}${wrappedCount > 0 ? ` (wrapped ${wrappedCount} MCP server(s))` : ''}`
    };
  }

  restoreGeminiCli() {
    const p = this.getPaths();
    if (!fs.existsSync(p.geminiSettings)) {
      return { id: 'gemini-cli', ok: true, action: 'restored', message: 'No Gemini CLI settings.json found; nothing to restore' };
    }

    const { data } = readJsonSafe(p.geminiSettings);
    let removedCount = 0;

    if (Array.isArray(data?.hooks?.BeforeTool)) {
      const nextBefore = [];
      for (const entry of data.hooks.BeforeTool) {
        if (Array.isArray(entry?.hooks)) {
          const kept = entry.hooks.filter((h) => !String(h?.command || '').includes('azimane-google-hook.mjs'));
          removedCount += entry.hooks.length - kept.length;
          if (kept.length > 0) nextBefore.push({ ...entry, hooks: kept });
        } else {
          nextBefore.push(entry);
        }
      }
      if (nextBefore.length > 0) data.hooks.BeforeTool = nextBefore;
      else delete data.hooks.BeforeTool;

      if (Object.keys(data.hooks).length === 0) delete data.hooks;
    }

    const unwrappedCount = this.unwrapMcpServersInObject(data);
    if (removedCount > 0 || unwrappedCount > 0) {
      writeJsonPretty(p.geminiSettings, data);
    }

    return {
      id: 'gemini-cli',
      ok: true,
      action: 'restored',
      removedCount,
      unwrappedCount,
      message:
        removedCount > 0 || unwrappedCount > 0
          ? `Removed ${removedCount} Azimane hook(s) and restored ${unwrappedCount} MCP server(s) in ${p.geminiSettings}`
          : 'Gemini CLI had no Azimane configuration; no changes made'
    };
  }

  protectMcpJson(id) {
    const { file, harnessTag, key } = this.resolveMcpTarget(id);
    if (!fs.existsSync(file)) {
      return { id, ok: true, skipped: true, message: `${file} not found; skipped` };
    }

    ensureBackupOnce(file);
    const { data } = readJsonSafe(file);
    if (!data[key] || typeof data[key] !== 'object') {
      return { id, ok: true, skipped: true, message: `No ${key} in ${file}; nothing to wrap` };
    }

    const wrappedCount = this.wrapMcpServersMap(data[key], harnessTag);
    if (wrappedCount > 0) {
      writeJsonPretty(file, data);
    }

    return {
      id,
      ok: true,
      action: 'protected',
      wrappedCount,
      path: file,
      message:
        wrappedCount > 0
          ? `Wrapped ${wrappedCount} MCP server(s) with Azimane proxy in ${file}`
          : `All stdio MCP servers in ${file} are already protected`
    };
  }

  restoreMcpJson(id) {
    const { file, key } = this.resolveMcpTarget(id);
    if (!fs.existsSync(file)) {
      return { id, ok: true, action: 'restored', unwrappedCount: 0, message: `${file} not found; nothing to restore` };
    }

    const { data } = readJsonSafe(file);
    if (!data[key] || typeof data[key] !== 'object') {
      return { id, ok: true, action: 'restored', unwrappedCount: 0, message: `No ${key} in ${file}; no changes made` };
    }

    const unwrappedCount = this.unwrapMcpServersMap(data[key]);
    if (unwrappedCount > 0) {
      writeJsonPretty(file, data);
    }

    return {
      id,
      ok: true,
      action: 'restored',
      unwrappedCount,
      path: file,
      message:
        unwrappedCount > 0
          ? `Restored ${unwrappedCount} MCP server(s) to original commands in ${file}`
          : `${file} had no Azimane proxy wrappers; no changes made`
    };
  }
}
