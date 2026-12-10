import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const VALID_TYPES = new Set(['command', 'target', 'ruleId', 'domain']);

export class PolicyStore {
  constructor(options = {}) {
    this.policyFile = path.resolve(
      options.policyFile || path.join(options.homeDir || process.cwd(), 'policy.json')
    );
    this.disabled = Boolean(options.disabled);
    this.rules = [];
    this.load();
  }

  load() {
    if (this.disabled || !fs.existsSync(this.policyFile)) {
      this.rules = [];
      return this.rules;
    }
    try {
      const raw = fs.readFileSync(this.policyFile, 'utf8').trim();
      if (!raw) {
        this.rules = [];
        return this.rules;
      }
      const parsed = JSON.parse(raw);
      this.rules = Array.isArray(parsed?.allowRules) ? parsed.allowRules : [];
    } catch {
      this.rules = [];
    }
    return this.rules;
  }

  save() {
    if (this.disabled) return;
    fs.mkdirSync(path.dirname(this.policyFile), { recursive: true });
    const payload = {
      version: 1,
      updatedAt: new Date().toISOString(),
      allowRules: this.rules
    };
    fs.writeFileSync(this.policyFile, `${JSON.stringify(payload, null, 2)}\n`, 'utf8');
  }

  list() {
    return this.rules.map((r) => ({ ...r }));
  }

  addRule(input = {}) {
    const type = VALID_TYPES.has(input.type) ? input.type : 'command';
    const value = String(input.value || '').trim();
    if (!value) {
      throw new Error('Allowlist rule value is required');
    }
    const harness = input.harness ? String(input.harness).trim() : '*';
    const note = input.note ? String(input.note).trim().slice(0, 160) : '';

    const duplicate = this.rules.find(
      (r) => r.type === type && r.value === value && (r.harness || '*') === harness
    );
    if (duplicate) return duplicate;

    const rule = {
      id: `pol-${crypto.randomBytes(6).toString('hex')}`,
      type,
      value,
      harness,
      note,
      createdAt: new Date().toISOString()
    };
    this.rules.push(rule);
    this.save();
    return rule;
  }

  removeRule(id) {
    const before = this.rules.length;
    this.rules = this.rules.filter((r) => r.id !== id);
    const removed = this.rules.length !== before;
    if (removed) this.save();
    return removed;
  }

  matchesRule(rule, event, finding) {
    if (rule.harness && rule.harness !== '*' && rule.harness !== event.harness) {
      return false;
    }
    const val = rule.value;
    if (!val) return false;

    if (rule.type === 'command') {
      const cmd = String(event.command || '').trim();
      if (!cmd) return false;
      return cmd === val || cmd.startsWith(`${val} `);
    }
    if (rule.type === 'target') {
      const tgt = String(event.target || '').trim();
      if (!tgt) return false;
      return tgt === val || tgt.endsWith(`/${val}`) || tgt.endsWith(`\\${val}`);
    }
    if (rule.type === 'ruleId') {
      return Boolean(finding && finding.ruleId === val);
    }
    if (rule.type === 'domain') {
      return Boolean(finding && finding.domain === val);
    }
    return false;
  }

  filterFindings(event, findings) {
    const list = Array.isArray(findings) ? findings : [];
    if (list.length === 0 || this.rules.length === 0) {
      return { kept: [...list], suppressed: [] };
    }
    const kept = [];
    const suppressed = [];
    for (const f of findings) {
      const hit = this.rules.find((r) => this.matchesRule(r, event, f));
      if (hit) suppressed.push({ ruleId: f.ruleId, policyId: hit.id });
      else kept.push(f);
    }
    return { kept, suppressed };
  }
}
