import { execFile } from 'node:child_process';
import path from 'node:path';

const INTERESTING_PROC_RE =
  /^(?:powershell|pwsh|cmd|bash|sh|zsh|curl|wget|ssh|scp|nc|ncat|python|python3|node|git|claude|codex|gemini|certutil|bitsadmin|nmap|docker)(?:\.exe)?$/i;

export function parsePosixPsOutput(stdout) {
  const results = [];
  const lines = String(stdout || '').split(/\r?\n/);
  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line) continue;
    const m = line.match(/^(\d+)\s+(\d+)\s+(\S+)\s*(.*)$/);
    if (!m) continue;
    const pid = Number(m[1]);
    const ppid = Number(m[2]);
    const comm = path.basename(m[3]);
    const cmdLine = (m[4] || comm).trim();
    results.push({ pid, ppid, name: comm, cmdLine });
  }
  return results;
}

export class ProcessWatcherCollector {
  constructor(options = {}) {
    this.onEvent = options.onEvent || (() => {});
    this.intervalMs = options.intervalMs || 3500;
    this.platform = options.platform || process.platform;
    this.timer = null;
    this.enabled = false;
    this.seenPids = new Set();
    this.seeded = false;
    this.polling = false;
    this.lastError = null;
  }

  start() {
    if (this.enabled) return this.status();
    this.enabled = true;
    this.lastError = null;
    this.poll();
    this.timer = setInterval(() => this.poll(), this.intervalMs);
    if (this.timer.unref) this.timer.unref();
    return this.status();
  }

  stop() {
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
    this.enabled = false;
    return this.status();
  }

  handleProcessList(list) {
    if (!this.seeded) {
      for (const p of list) {
        if (p?.pid) this.seenPids.add(p.pid);
      }
      this.seeded = true;
      return;
    }

    for (const p of list) {
      const pid = p?.pid;
      if (!pid || this.seenPids.has(pid) || pid === process.pid) continue;
      this.seenPids.add(pid);

      const name = String(p.name || '');
      const cmdLine = String(p.cmdLine || name);
      if (
        p.ppid === process.pid &&
        /^powershell(?:\.exe)?$/i.test(name) &&
        cmdLine.includes('Get-CimInstance Win32_Process')
      ) {
        continue;
      }
      if (!INTERESTING_PROC_RE.test(name)) continue;

      this.onEvent({
        harness: 'os-process',
        sessionId: `pid-${p.ppid || 0}`,
        agentName: `OS Process (${name})`,
        action: 'process_spawn',
        target: name,
        command: cmdLine,
        source: 'process-watcher',
        metadata: { pid, ppid: p.ppid }
      });
    }

    if (this.seenPids.size > 4000) {
      const recent = Array.from(this.seenPids).slice(-1500);
      this.seenPids = new Set(recent);
    }
  }

  poll() {
    if (!this.enabled || this.polling) return;
    this.polling = true;

    if (this.platform === 'win32') {
      const psCmd =
        'Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId,Name,CommandLine | ConvertTo-Json -Compress';

      execFile(
        'powershell.exe',
        ['-NoProfile', '-NonInteractive', '-Command', psCmd],
        { timeout: 3000, maxBuffer: 4 * 1024 * 1024 },
        (err, stdout) => {
          this.polling = false;
          if (err) {
            this.lastError = err.message;
            return;
          }
          try {
            const text = String(stdout || '').trim();
            if (!text) return;
            const parsed = JSON.parse(text);
            const rawList = Array.isArray(parsed) ? parsed : [parsed];
            const normalized = rawList.map((p) => ({
              pid: p?.ProcessId,
              ppid: p?.ParentProcessId,
              name: p?.Name,
              cmdLine: p?.CommandLine
            }));
            this.handleProcessList(normalized);
          } catch (parseErr) {
            this.lastError = parseErr.message;
          }
        }
      );
      return;
    }

    if (this.platform === 'darwin' || this.platform === 'linux') {
      const psArgs =
        this.platform === 'darwin'
          ? ['-axo', 'pid=,ppid=,comm=,args=']
          : ['-eo', 'pid=,ppid=,comm=,args='];

      execFile(
        'ps',
        psArgs,
        { timeout: 3000, maxBuffer: 4 * 1024 * 1024 },
        (err, stdout) => {
          this.polling = false;
          if (err) {
            this.lastError = err.message;
            return;
          }
          try {
            const list = parsePosixPsOutput(stdout);
            this.handleProcessList(list);
          } catch (parseErr) {
            this.lastError = parseErr.message;
          }
        }
      );
      return;
    }

    this.polling = false;
  }

  status() {
    return {
      enabled: this.enabled,
      platform: this.platform,
      supported: ['win32', 'darwin', 'linux'].includes(this.platform),
      trackedPids: this.seenPids.size,
      lastError: this.lastError
    };
  }
}
