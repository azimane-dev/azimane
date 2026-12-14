import fs from 'node:fs';
import path from 'node:path';

const IGNORED_SEGMENTS = [
  `${path.sep}data${path.sep}`,
  `${path.sep}.azimane${path.sep}`,
  `${path.sep}node_modules${path.sep}`,
  `${path.sep}.git${path.sep}objects${path.sep}`,
  `${path.sep}.git${path.sep}logs${path.sep}`
];

export class FsWatcherCollector {
  constructor(options = {}) {
    this.rootDir = path.resolve(options.rootDir || process.cwd());
    this.onEvent = options.onEvent || (() => {});
    this.watcher = null;
    this.enabled = false;
    this.recentPaths = new Map();
    this.lastError = null;
  }

  shouldIgnore(relOrFull) {
    const full = path.resolve(this.rootDir, relOrFull);
    if (full.endsWith('.tmp') || full.endsWith('.swp') || full.endsWith('~')) return true;
    const normalized = `${full}${path.sep}`;
    if (IGNORED_SEGMENTS.some((seg) => normalized.includes(seg))) return true;
    // Ignore audit.jsonl directly
    if (path.basename(full) === 'audit.jsonl') return true;
    return false;
  }

  start(rootDir) {
    if (rootDir) this.rootDir = path.resolve(rootDir);
    if (this.watcher) this.stop();

    try {
      this.watcher = fs.watch(this.rootDir, { recursive: true }, (eventType, filename) => {
        if (!filename) return;
        const rel = String(filename);
        if (this.shouldIgnore(rel)) return;

        const fullPath = path.resolve(this.rootDir, rel);
        const now = Date.now();
        const prev = this.recentPaths.get(fullPath) || 0;
        if (now - prev < 180) return;
        this.recentPaths.set(fullPath, now);
        if (this.recentPaths.size > 2000) {
          for (const [k, ts] of this.recentPaths.entries()) {
            if (now - ts > 5000) this.recentPaths.delete(k);
          }
          while (this.recentPaths.size > 2000) {
            const oldestKey = this.recentPaths.keys().next().value;
            if (oldestKey === undefined) break;
            this.recentPaths.delete(oldestKey);
          }
        }

        const exists = fs.existsSync(fullPath);
        const action = !exists ? 'file_delete' : eventType === 'rename' ? 'file_write' : 'file_modify';

        this.onEvent({
          harness: 'fs-canary',
          sessionId: 'local-fs-watch',
          agentName: 'FS Boundary Canary',
          action,
          target: fullPath,
          command: `${action} ${rel}`,
          source: 'fs-watcher',
          metadata: { eventType, rel }
        });
      });

      this.watcher.on('error', (err) => {
        this.lastError = err.message;
      });

      this.enabled = true;
      this.lastError = null;
      return { enabled: true, rootDir: this.rootDir };
    } catch (err) {
      this.lastError = err.message;
      this.enabled = false;
      return { enabled: false, error: err.message };
    }
  }

  stop() {
    if (this.watcher) {
      try {
        this.watcher.close();
      } catch {
        // ignore
      }
      this.watcher = null;
    }
    this.enabled = false;
    return { enabled: false, rootDir: this.rootDir };
  }

  /**
   * Safely touches and removes a harmless canary file inside sandbox-probe/
   * to demonstrate live OS file-watcher telemetry without touching user files.
   */
  triggerCanaryProbe() {
    const probeDir = path.join(this.rootDir, 'sandbox-probe');
    fs.mkdirSync(probeDir, { recursive: true });
    const canaryFile = path.join(probeDir, `canary-${Date.now()}.txt`);
    fs.writeFileSync(canaryFile, '# Azimane live FS canary probe\n', 'utf8');
    setTimeout(() => {
      try {
        if (fs.existsSync(canaryFile)) fs.unlinkSync(canaryFile);
      } catch {
        // ignore
      }
    }, 350);
    return canaryFile;
  }

  status() {
    return {
      enabled: this.enabled,
      rootDir: this.rootDir,
      lastError: this.lastError
    };
  }
}
