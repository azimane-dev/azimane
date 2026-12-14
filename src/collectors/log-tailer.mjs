import fs from 'node:fs';
import path from 'node:path';

const MAX_READ_BYTES = 1024 * 1024;

/**
 * Tails JSONL agent transcript logs and routes tool calls to the detector.
 */
export class LogTailerCollector {
  constructor(options = {}) {
    this.onEvent = options.onEvent || (() => {});
    this.files = new Map(); // filePath -> { offset, harness }
  }

  watchFile(filePath, harness = 'claude-code') {
    const resolved = path.resolve(filePath);
    if (this.files.has(resolved)) return resolved;

    let initialOffset = 0;
    try {
      if (fs.existsSync(resolved)) {
        initialOffset = fs.statSync(resolved).size;
      }
    } catch {
      initialOffset = 0;
    }

    this.files.set(resolved, { offset: initialOffset, harness });
    fs.watchFile(resolved, { interval: 1000 }, () => this.readNewLines(resolved));
    return resolved;
  }

  readNewLines(resolved) {
    const entry = this.files.get(resolved);
    if (!entry || !fs.existsSync(resolved)) return;
    try {
      const stat = fs.statSync(resolved);
      if (stat.size < entry.offset) entry.offset = 0;
      if (stat.size === entry.offset) return;

      const available = stat.size - entry.offset;
      const len = Math.min(available, MAX_READ_BYTES);
      const buf = Buffer.alloc(len);
      let bytesRead = 0;
      const fd = fs.openSync(resolved, 'r');
      try {
        bytesRead = fs.readSync(fd, buf, 0, len, entry.offset);
      } finally {
        fs.closeSync(fd);
      }
      if (bytesRead <= 0) return;

      let text = buf.subarray(0, bytesRead).toString('utf8');
      const lastNewline = text.lastIndexOf('\n');
      if (bytesRead < available && lastNewline !== -1) {
        const consumedBytes = Buffer.byteLength(text.slice(0, lastNewline + 1), 'utf8');
        text = text.slice(0, lastNewline + 1);
        entry.offset += consumedBytes;
      } else {
        entry.offset += bytesRead;
      }

      const lines = text.split(/\r?\n/).filter(Boolean);
      for (const line of lines) {
        try {
          const obj = JSON.parse(line);
          this.onEvent({
            harness: obj.harness || entry.harness,
            sessionId: obj.sessionId || obj.session_id || path.basename(resolved),
            action: obj.action || obj.tool || 'log_entry',
            target: obj.target || obj.path || '',
            command: obj.command || obj.cmd || '',
            payload: obj.payload || line.slice(0, 280),
            source: 'log-tailer'
          });
        } catch {
          // Ignore non-JSON lines
        }
      }
    } catch {
      // Ignore transient read lock
    }
  }

  stopAll() {
    for (const resolved of this.files.keys()) {
      fs.unwatchFile(resolved);
    }
    this.files.clear();
  }
}
