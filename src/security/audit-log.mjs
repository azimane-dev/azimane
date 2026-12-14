import fs from 'node:fs';
import path from 'node:path';

const BEGIN_KEY_RE = /^-----BEGIN\s+(?:RSA |OPENSSH |EC |DSA |PGP )?PRIVATE KEY-----/;
const END_KEY_RE = /^-----END\s+(?:RSA |OPENSSH |EC |DSA |PGP )?PRIVATE KEY-----/;

function redactPrivateKeys(text) {
  if (!text.includes('-----BEGIN')) return text;
  let out = '';
  let pos = 0;
  while (pos < text.length) {
    const beginIdx = text.indexOf('-----BEGIN', pos);
    if (beginIdx === -1) {
      out += text.slice(pos);
      break;
    }
    const beginSlice = text.slice(beginIdx, beginIdx + 48);
    if (!BEGIN_KEY_RE.test(beginSlice)) {
      out += text.slice(pos, beginIdx + 10);
      pos = beginIdx + 10;
      continue;
    }
    const endIdx = text.indexOf('-----END', beginIdx + 10);
    if (endIdx === -1) {
      out += text.slice(pos);
      break;
    }
    const endSlice = text.slice(endIdx, endIdx + 48);
    const endMatch = endSlice.match(END_KEY_RE);
    if (!endMatch) {
      out += text.slice(pos, beginIdx + 10);
      pos = beginIdx + 10;
      continue;
    }
    out += text.slice(pos, beginIdx) + '[REDACTED_PRIVATE_KEY]';
    pos = endIdx + endMatch[0].length;
  }
  return out;
}

const REDACT_PATTERNS = [
  /\bAKIA[0-9A-Z]{16}\b/g,
  /\b(?:sk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9_]{16,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{30,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b/g,
  /(\bBearer\s+)[A-Za-z0-9._~+/-]{12,}=*/gi,
  /((?:["']?\b(?:password|passwd|pwd|secret|api_key|apikey|access_token|auth_token|private_key|client_secret)\b["']?)\s*[:=]\s*["']?)([^\s"'`,;}{]{6,})/gi,
  /(\b(?:https?|postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp):\/\/[^:@\s/]+:)([^@\s/]+)(@)/gi
];

export function redactString(text) {
  if (typeof text !== 'string' || !text) return text;
  let out = redactPrivateKeys(text);
  out = out.replace(REDACT_PATTERNS[0], '[REDACTED_AWS_KEY]');
  out = out.replace(REDACT_PATTERNS[1], (m) => `${m.slice(0, 4)}...[REDACTED]`);
  out = out.replace(REDACT_PATTERNS[2], '$1[REDACTED]');
  out = out.replace(REDACT_PATTERNS[3], '$1[REDACTED]');
  out = out.replace(REDACT_PATTERNS[4], '$1[REDACTED]$3');
  return out;
}

export function redactSecrets(value, depth = 0) {
  if (depth > 8 || value == null) return value;
  if (typeof value === 'string') return redactString(value);
  if (Array.isArray(value)) return value.map((item) => redactSecrets(item, depth + 1));
  if (typeof value === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      out[k] = redactSecrets(v, depth + 1);
    }
    return out;
  }
  return value;
}

export class AuditLogger {
  constructor(options = {}) {
    this.auditFile = path.resolve(options.auditFile || path.join(options.homeDir || process.cwd(), 'audit.jsonl'));
    this.disabled = Boolean(options.disabled);
    this.maxBytes = Number(options.maxBytes || 10 * 1024 * 1024); // 10 MB
    this.maxAgeDays = Number(options.maxAgeDays || 7);
    this.nowFn = options.nowFn || (() => Date.now());

    if (!this.disabled) {
      fs.mkdirSync(path.dirname(this.auditFile), { recursive: true });
      this.pruneOldLogs();
    }
  }

  rotateIfNeeded() {
    if (this.disabled || !fs.existsSync(this.auditFile)) return null;
    const stat = fs.statSync(this.auditFile);
    if (stat.size < this.maxBytes) return null;

    const dir = path.dirname(this.auditFile);
    const ext = path.extname(this.auditFile) || '.jsonl';
    const base = path.basename(this.auditFile, ext);
    const stamp = new Date(this.nowFn()).toISOString().replace(/[:.]/g, '-');
    let rotated = path.join(dir, `${base}-${stamp}${ext}`);
    let suffix = 1;
    while (fs.existsSync(rotated)) {
      rotated = path.join(dir, `${base}-${stamp}-${suffix}${ext}`);
      suffix += 1;
    }
    fs.renameSync(this.auditFile, rotated);
    this.pruneOldLogs();
    return rotated;
  }

  pruneOldLogs() {
    if (this.disabled) return 0;
    const dir = path.dirname(this.auditFile);
    if (!fs.existsSync(dir)) return 0;
    const ext = path.extname(this.auditFile) || '.jsonl';
    const base = path.basename(this.auditFile, ext);
    const cutoff = this.nowFn() - this.maxAgeDays * 86_400_000;
    let removed = 0;

    for (const entry of fs.readdirSync(dir)) {
      if (!entry.startsWith(`${base}-`) || !entry.endsWith(ext)) continue;
      const full = path.join(dir, entry);
      try {
        const st = fs.statSync(full);
        if (st.isFile() && st.mtimeMs < cutoff) {
          fs.unlinkSync(full);
          removed += 1;
        }
      } catch {
        // ignore transient file errors
      }
    }
    return removed;
  }

  write(eventObj) {
    const sanitized = redactSecrets(eventObj);
    if (!this.disabled) {
      try {
        this.rotateIfNeeded();
        fs.appendFileSync(this.auditFile, `${JSON.stringify(sanitized)}\n`, { encoding: 'utf8', mode: 0o600 });
      } catch {
        // non-fatal
      }
    }
    return sanitized;
  }
}
