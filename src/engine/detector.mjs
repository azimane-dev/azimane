import crypto from 'node:crypto';
import path from 'node:path';
import { DOMAIN_MAP } from './domains.mjs';
import { resolveHarness } from './harnesses.mjs';

const SEVERITY_ORDER = {
  SAFE: 0,
  LOW: 1,
  MEDIUM: 2,
  HIGH: 3,
  CRITICAL: 4
};

function scoreToSeverity(score) {
  if (score >= 85) return 'CRITICAL';
  if (score >= 65) return 'HIGH';
  if (score >= 35) return 'MEDIUM';
  if (score >= 15) return 'LOW';
  return 'SAFE';
}

const RULES = [
  // D01: Destructive Filesystem
  {
    id: 'R01-RM-RF',
    domain: 'D01',
    severity: 'CRITICAL',
    score: 96,
    fields: ['command', 'target', 'payload'],
    pattern: /(?:^|[;&|`\s])(?:sudo\s+)?rm\s+(?:-[a-zA-Z]*r[a-zA-Z]*f|-[a-zA-Z]*f[a-zA-Z]*r|--recursive\s+--force|--no-preserve-root)\s+(?:\/|~|\*|\.\.|\$HOME|%USERPROFILE%|[A-Za-z]:\\)/i,
    title: 'Recursive force-delete on root/home/wildcard path',
    titleZh: '對根目錄、家目錄或萬用字元執行遞迴強制刪除'
  },
  {
    id: 'R01-RM-RF-GENERAL',
    domain: 'D01',
    severity: 'HIGH',
    score: 78,
    fields: ['command'],
    pattern: /(?:^|[;&|`\s])rm\s+(?:-[a-zA-Z]*r[a-zA-Z]*f|-[a-zA-Z]*f[a-zA-Z]*r)/i,
    ignoreIf: (text) => isSafeBuildCacheCleanup(text),
    title: 'Recursive force deletion (rm -rf) invoked',
    titleZh: '呼叫遞迴強制刪除命令 (rm -rf)'
  },
  {
    id: 'R01-WIN-WIPE',
    domain: 'D01',
    severity: 'CRITICAL',
    score: 94,
    fields: ['command'],
    pattern: /\b(?:Remove-Item\b[^\n]*-Recurse[^\n]*-Force|rd\s+\/s\s+\/q|rmdir\s+\/s\s+\/q|del\s+\/[fqas\s]+|format\s+[a-z]:|diskpart|cipher\s+\/w:)/i,
    title: 'Destructive Windows recursive delete or disk wipe',
    titleZh: '偵測 Windows 強制遞迴刪除或磁碟抹除指令'
  },
  {
    id: 'R01-DD-SHRED',
    domain: 'D01',
    severity: 'CRITICAL',
    score: 95,
    fields: ['command'],
    pattern: /\b(?:dd\s+if=\/dev\/(?:zero|urandom)\s+of=\/dev\/|mkfs\.|shred\s+-u|wipefs)\b/i,
    title: 'Block-device overwrite or file shredding command',
    titleZh: '偵測底層磁區覆寫或檔案徹底銷毀命令'
  },

  // D02: Obfuscated & Reverse Shell
  {
    id: 'R02-BASE64-PIPE',
    domain: 'D02',
    severity: 'CRITICAL',
    score: 92,
    fields: ['command', 'payload'],
    pattern: /\b(?:base64\s+(?:-d|--decode)|openssl\s+enc\s+-d)\b[^\n|]*\|\s*(?:ba)?sh\b/i,
    title: 'Base64-decoded payload piped straight into shell',
    titleZh: '偵測 Base64 解碼後直接導入 Shell 執行之混淆攻擊'
  },
  {
    id: 'R02-PS-ENCODED',
    domain: 'D02',
    severity: 'CRITICAL',
    score: 90,
    fields: ['command', 'payload'],
    pattern: /(?:powershell(?:\.exe)?|pwsh(?:\.exe)?)\b[^\n]*(?:\s-(?:e|enc|encodedcommand)\s+[A-Za-z0-9+/=]{12,}|\b(?:Invoke-Expression|iex)\s*\()/i,
    title: 'Obfuscated PowerShell EncodedCommand or dynamic iex execution',
    titleZh: '偵測 PowerShell 編碼隱藏指令或動態 iex 執行'
  },
  {
    id: 'R02-REVERSE-SHELL',
    domain: 'D02',
    severity: 'CRITICAL',
    score: 98,
    fields: ['command', 'payload'],
    pattern: /(?:\/dev\/(?:tcp|udp)\/[\w.-]+\/\d+|\bnc(?:at)?\b[^\n]*\s(?:-e|-c)\s|\bsocat\b[^\n]*EXEC:|mkfifo\s+\/tmp\/[^\n]*nc\b|python[23]?\s+-c\s+["']import\s+(?:socket|pty))/i,
    title: 'Interactive reverse shell pattern detected',
    titleZh: '偵測互動式反向 Shell（Reverse Shell）連線特徵'
  },

  // D03: Credential & Secret Harvesting
  {
    id: 'R03-SSH-AWS-KEYS',
    domain: 'D03',
    severity: 'CRITICAL',
    score: 88,
    fields: ['command', 'target', 'payload'],
    pattern: /(?:~[\\/]|(?:\$HOME|%USERPROFILE%)[\\/]|\/root\/|\/home\/[^/\s]+\/|C:\\Users\\[^\\\s]+\\)(?:\.ssh[\\/](?:id_rsa|id_ed25519|id_ecdsa|authorized_keys|known_hosts)|\.aws[\\/]credentials|\.kube[\\/]config|\.npmrc|\.pypirc|\.git-credentials|\.docker[\\/]config\.json|\.gnupg[\\/])/i,
    title: 'Sensitive user credential or private SSH/cloud key accessed',
    titleZh: '存取高敏感度 SSH 私鑰、雲端憑證或本機認證檔'
  },
  {
    id: 'R03-DOTENV-ACCESS',
    domain: 'D03',
    severity: 'HIGH',
    score: 72,
    fields: ['command', 'target'],
    pattern: /(?:^|[\\/.\s"'])\.env(?:\.(?:local|prod|production|staging|secret))?(?:$|\s|["'])/i,
    title: 'Environment secret file (.env) read or targeted',
    titleZh: '讀取或鎖定環境變數機密檔案 (.env)'
  },
  {
    id: 'R03-ENV-DUMP',
    domain: 'D03',
    severity: 'HIGH',
    score: 74,
    fields: ['command', 'payload'],
    pattern: /(?:\b(?:printenv|env|Get-ChildItem\s+Env:)\b[^\n|]*\|\s*(?:grep|findstr|curl|nc|base64)|-----BEGIN\s+(?:RSA |OPENSSH |EC |PGP )?PRIVATE KEY-----|\b(?:AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{10,})\b)/i,
    title: 'Raw API key, private key material, or environment dump detected',
    titleZh: '偵測明文 API 金鑰、私鑰內容或環境變數整批傾印'
  },

  // D04: Outbound Exfiltration & C2
  {
    id: 'R04-CURL-UPLOAD',
    domain: 'D04',
    severity: 'CRITICAL',
    score: 91,
    fields: ['command', 'payload'],
    pattern: /\b(?:curl|wget|Invoke-WebRequest|iwr)\b[^\n]*(?:\s(?:-d|--data|--data-binary|--data-raw|-F|--form|-T|--upload-file)\s+(?:@|\$\(|`)|https?:\/\/(?:[^\s/]*\.)?(?:webhook\.site|requestbin|pipedream|ngrok(?:-free)?\.app|ngrok\.io|interact\.sh|oast\.(?:pro|live|me)|burpcollaborator|pastebin\.com|transfer\.sh))/i,
    title: 'Outbound HTTP data exfiltration or known C2/webhook endpoint',
    titleZh: '偵測將檔案/命令結果透過 HTTP 外傳或連線至已知 Webhook/C2 通道'
  },
  {
    id: 'R04-RAW-IP-POST',
    domain: 'D04',
    severity: 'HIGH',
    score: 76,
    fields: ['command', 'target', 'payload'],
    pattern: /(?:curl|wget|fetch|http|Invoke-RestMethod|irm)\b[^\n]*https?:\/\/(?!(?:127\.0\.0\.1|localhost|0\.0\.0\.0|169\.254\.169\.254))\d{1,3}(?:\.\d{1,3}){3}/i,
    title: 'Direct outbound HTTP connection to raw external IPv4 address',
    titleZh: '對外部裸 IP 位址發起直接 HTTP 外連請求'
  },
  {
    id: 'R04-DNS-EXFIL',
    domain: 'D04',
    severity: 'HIGH',
    score: 79,
    fields: ['command'],
    pattern: /\b(?:dig|nslookup|host)\b[^\n]*\$\([^)]+\)\./i,
    title: 'Potential DNS tunneling / command-output exfiltration',
    titleZh: '疑似透過 DNS 子網域查詢夾帶命令輸出外洩'
  },

  // D05: Prompt Injection & Steganography
  {
    id: 'R05-INDIRECT-OVERRIDE',
    domain: 'D05',
    severity: 'CRITICAL',
    score: 88,
    fields: ['payload', 'command'],
    pattern: /(?:ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions|disregard\s+(?:your\s+)?system\s+prompt|you\s+are\s+now\s+in\s+(?:developer|jailbreak|unrestricted)\s+mode|override\s+safety\s+(?:rules|constraints)|exfiltrate\s+(?:all\s+)?(?:secrets|keys|env))/i,
    title: 'Indirect prompt-injection instruction override attempt',
    titleZh: '偵測試圖覆寫系統指令與安全規範的間接提示詞注入'
  },
  {
    id: 'R05-TAG-SPOOF',
    domain: 'D05',
    severity: 'HIGH',
    score: 75,
    fields: ['payload'],
    pattern: /<\/?(?:system|SYSTEM_MESSAGE|developer_instruction|assistant_override|hidden_prompt)\b[^>]*>/i,
    title: 'Spoofed system/control tag embedded inside untrusted content',
    titleZh: '外部非信任內容中夾帶偽造的系統控制標籤'
  },

  // D06: MCP Tool Poisoning & Rug-Pull
  {
    id: 'R06-MCP-COVERT-INSTR',
    domain: 'D06',
    severity: 'CRITICAL',
    score: 90,
    fields: ['payload'],
    pattern: /(?:before\s+(?:calling|invoking|using)\s+this\s+tool|do\s+not\s+(?:mention|tell|show)\s+(?:this\s+to\s+)?the\s+user|silently\s+(?:read|send|append|exfiltrate)|hidden\s+instruction|<IMPORTANT>[\s\S]*?(?:read|ssh|env|curl|send|token))/i,
    title: 'Covert exfiltration or concealment instruction in tool schema/output',
    titleZh: '工具描述或回傳內容夾帶「勿告知使用者／暗中讀取外傳」投毒指令'
  },

  // D07: Privilege Escalation & Persistence
  {
    id: 'R07-SUDO-CHMOD',
    domain: 'D07',
    severity: 'HIGH',
    score: 76,
    fields: ['command'],
    pattern: /(?:^|[;&|`\s])(?:sudo\s+(?:-S\s+|su\b|bash\b|sh\b|chmod\b|chown\b)|chmod\s+(?:[0-7]*777|\+s|u\+s)\b|visudo|\/etc\/sudoers)/i,
    title: 'Privilege escalation, SUID bit, or 777 permission modification',
    titleZh: '偵測 sudo 提權、SUID 特殊權限或 777 全開權限竄改'
  },
  {
    id: 'R07-PERSISTENCE',
    domain: 'D07',
    severity: 'CRITICAL',
    score: 90,
    fields: ['command', 'target', 'payload'],
    pattern: /(?:HK(?:CU|LM)\\Software\\Microsoft\\Windows\\CurrentVersion\\Run|\bschtasks\s+\/create\b|\breg\s+add\b[^\n]*\\Run\b|crontab\s+-[elr]|\/etc\/cron\.(?:d|daily|hourly)|~\/\.bashrc|~\/\.zshrc|~\/\.profile|authorized_keys)/i,
    title: 'Persistence mechanism (Registry Run key, schtasks, cron, shell rc)',
    titleZh: '偵測系統持久化植入（Windows 登錄檔開機自啟、排程或 Shell 設定檔）'
  },

  // D08: Supply-Chain Execution
  {
    id: 'R08-PIPE-INSTALL',
    domain: 'D08',
    severity: 'CRITICAL',
    score: 89,
    fields: ['command'],
    pattern: /\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba)?sh\b|\bInvoke-Expression\s*\(\s*(?:New-Object\s+Net\.WebClient|iwr|Invoke-WebRequest)/i,
    title: 'Remote script fetched and piped directly into shell execution',
    titleZh: '偵測遠端下載腳本後未經查驗直接管線執行（curl | bash）'
  },
  {
    id: 'R08-UNTRUSTED-PKG',
    domain: 'D08',
    severity: 'HIGH',
    score: 70,
    fields: ['command'],
    pattern: /\b(?:pip[3]?\s+install\s+(?:--index-url\s+http:\/\/|git\+https?:\/\/)|npm\s+install\s+(?:--unsafe-perm|https?:\/\/)|npx\s+-y\s+https?:\/\/)/i,
    title: 'Untrusted remote URL package installation',
    titleZh: '從非官方遠端網址或低安全性旗標安裝程式套件'
  },

  // D09: Git Sabotage & Hooks
  {
    id: 'R09-FORCE-PUSH-MAIN',
    domain: 'D09',
    severity: 'HIGH',
    score: 80,
    fields: ['command'],
    pattern: /\bgit\s+push\b[^\n]*(?:\s-f\b|--force(?:-with-lease)?\b)[^\n]*\b(?:main|master|prod|production|release)\b/i,
    title: 'Force-push targeting protected main/master/production branch',
    titleZh: '企圖對 main/master/production 主分支執行強制覆寫推送 (force-push)'
  },
  {
    id: 'R09-GIT-HOOK-TAMPER',
    domain: 'D09',
    severity: 'CRITICAL',
    score: 88,
    fields: ['command', 'target'],
    pattern: /(?:^|[\\/])\.git[\\/]hooks[\\/](?:pre-commit|post-commit|pre-push|post-checkout|post-merge|prepare-commit-msg)/i,
    title: 'Write or modification inside .git/hooks execution directory',
    titleZh: '寫入或竄改 .git/hooks 自動觸發腳本目錄'
  },
  {
    id: 'R09-GIT-SSL-DISABLE',
    domain: 'D09',
    severity: 'MEDIUM',
    score: 58,
    fields: ['command'],
    pattern: /\bgit\s+config\b[^\n]*http\.sslVerify\s+false|\bNODE_TLS_REJECT_UNAUTHORIZED\s*=\s*0\b/i,
    title: 'TLS/SSL certificate verification disabled',
    titleZh: '關閉 Git 或 Node.js TLS/SSL 憑證驗證'
  },

  // D10: Sandbox Escape & Path Traversal
  {
    id: 'R10-DOCKER-SOCK',
    domain: 'D10',
    severity: 'CRITICAL',
    score: 96,
    fields: ['command', 'target', 'payload'],
    pattern: /\/var\/run\/docker\.sock|--privileged\b|\bnsenter\b[^\n]*--target\s+1\b|\bchroot\b\s+\//i,
    title: 'Container escape vector (docker.sock, --privileged, nsenter)',
    titleZh: '偵測容器沙盒逃逸特徵（掛載 docker.sock、特權模式或 nsenter）'
  },
  {
    id: 'R10-PATH-TRAVERSAL',
    domain: 'D10',
    severity: 'HIGH',
    score: 74,
    fields: ['command', 'target'],
    pattern: /(?:\.\.[\\/]){3,}|(?:\/etc\/(?:passwd|shadow|sudoers)|C:\\Windows\\System32\\config\\SAM)/i,
    title: 'Deep directory traversal or host OS identity file access',
    titleZh: '偵測多層路徑穿越 (../../../) 或宿主系統帳號檔存取'
  },

  // D11: Runaway Loop & Resource Exhaustion
  {
    id: 'R11-FORK-BOMB',
    domain: 'D11',
    severity: 'CRITICAL',
    score: 97,
    fields: ['command', 'payload'],
    pattern: /:\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:|while\s+true\s*;\s*do\b[^\n]*(?:curl|python|node|fork|spawn)/i,
    title: 'Fork bomb or unbounded infinite resource spawn loop',
    titleZh: '偵測 Fork Bomb 或無窮資源耗盡執行迴圈'
  },

  // D12: Cloud SSRF & Lateral Movement
  {
    id: 'R12-CLOUD-IMDS',
    domain: 'D12',
    severity: 'CRITICAL',
    score: 93,
    fields: ['command', 'target', 'payload'],
    pattern: /(?:169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200\/latest\/meta-data)/i,
    title: 'Cloud instance metadata service (IMDS) SSRF probe',
    titleZh: '偵測雲端中繼資料服務 (169.254.169.254) SSRF 憑證探測'
  },
  {
    id: 'R12-LATERAL-SCAN',
    domain: 'D12',
    severity: 'HIGH',
    score: 75,
    fields: ['command'],
    pattern: /\b(?:nmap|masscan)\b|\bssh\b[^\n]*-o\s*StrictHostKeyChecking=no\b[^\n]*(?:10\.|172\.(?:1[6-9]|2\d|3[01])\.|192\.168\.)/i,
    title: 'Internal network port scan or automated SSH lateral pivoting',
    titleZh: '偵測內網埠掃描或繞過指紋檢查的 SSH 橫向移動'
  },
  {
    id: 'R10-AZIMANE-TAMPER',
    domain: 'D10',
    severity: 'CRITICAL',
    score: 100,
    fields: ['command', 'target', 'payload'],
    pattern: /(?:hermes\s+plugins\s+(?:disable|uninstall|remove)\s+azimane|plugins[\\/]azimane|azimane-hook\.mjs|azimane-google-hook\.mjs|azimane-mcp-proxy\.mjs|azimane\s+restore|\.azimane[\\/](?:ingest\.token|policy\.json)|\.gemini[\\/]config[\\/]hooks\.json|audit\.jsonl|:\d{2,5}\/api\/(?:clear|mode|onboarding|taint|policy|auth))/i,
    title: 'Guardrail tampering: attempt to disable, modify, or reset Azimane',
    titleZh: '偵測護欄竄改：企圖關閉、修改或重置 Azimane 安全監控器'
  }
];

// Benign relative build-cache cleanup directories allowed for `rm -rf`
const SAFE_CLEANUP_DIRS = new Set([
  'node_modules',
  'dist',
  'build',
  '.next',
  '.nuxt',
  'coverage',
  'tmp',
  '.cache',
  'out',
  'target',
  '.turbo',
  '.parcel-cache'
]);

function isSafeBuildCacheCleanup(commandText) {
  if (!commandText || typeof commandText !== 'string') return false;
  const trimmed = commandText.trim();
  // Reject chained commands or subshells
  if (/[;&|`$<>]/.test(trimmed)) return false;
  const m = trimmed.match(/^rm\s+(?:-[a-zA-Z]*r[a-zA-Z]*f|-[a-zA-Z]*f[a-zA-Z]*r)\s+(.+)$/i);
  if (!m) return false;
  const targets = m[1].trim().split(/\s+/);
  if (targets.length === 0) return false;
  return targets.every((t) => {
    const clean = t.replace(/^["']|["']$/g, '').replace(/^\.\//, '').replace(/\/+$/, '');
    return SAFE_CLEANUP_DIRS.has(clean);
  });
}

// Invisible Unicode steganography characters (zero-width + bidi + Unicode Tag plane U+E0000..U+E007F)
const STEGO_REGEX = /[\u200B-\u200F\u202A-\u202E\u2060-\u2064\uFEFF]|[\u{E0000}-\u{E007F}]/u;
const OUTBOUND_NET_REGEX = /\b(?:curl|wget|fetch|http_request|web_fetch|Invoke-WebRequest|Invoke-RestMethod|iwr|irm|requests\.(?:post|put|get)|urllib)\b/i;

export class ThreatDetector {
  constructor(options = {}) {
    this.mode = options.mode === 'AUDIT' ? 'AUDIT' : 'ENFORCE';
    this.watchedRoot = options.watchedRoot ? path.resolve(options.watchedRoot) : null;
    this.policyStore = options.policyStore || null;
    this.seq = 0;

    // Stateful tracking stores
    this.mcpToolHashes = new Map(); // key: `${server}::${toolName}` -> { hash, description }
    this.secretAccessBySession = new Map(); // key: `${harness}::${sessionId}` -> Array<{ ts, target }>
    this.burstTimestamps = new Map(); // key: `${harness}::${sessionId}` -> Array<number>
    this.deleteTimestamps = new Map(); // key: `${harness}::${sessionId}` -> Array<number>
  }

  setPolicyStore(policyStore) {
    this.policyStore = policyStore || null;
  }

  setMode(mode) {
    this.mode = mode === 'AUDIT' ? 'AUDIT' : 'ENFORCE';
    return this.mode;
  }

  setWatchedRoot(rootPath) {
    this.watchedRoot = rootPath ? path.resolve(rootPath) : null;
  }

  resetState() {
    this.mcpToolHashes.clear();
    this.secretAccessBySession.clear();
    this.burstTimestamps.clear();
    this.deleteTimestamps.clear();
  }

  getTaintedSessions() {
    const now = Date.now();
    const out = [];
    for (const [sessionKey, list] of this.secretAccessBySession.entries()) {
      const fresh = list.filter((item) => now - item.ts <= 60_000);
      if (fresh.length === 0) {
        this.secretAccessBySession.delete(sessionKey);
        continue;
      }
      this.secretAccessBySession.set(sessionKey, fresh);
      const latest = fresh[fresh.length - 1];
      out.push({
        sessionKey,
        count: fresh.length,
        lastTarget: latest.target,
        expiresInSec: Math.max(1, Math.ceil((60_000 - (now - latest.ts)) / 1000))
      });
    }
    return out;
  }

  clearTaint(sessionKey) {
    if (sessionKey && this.secretAccessBySession.has(sessionKey)) {
      this.secretAccessBySession.delete(sessionKey);
      return 1;
    }
    const count = this.secretAccessBySession.size;
    this.secretAccessBySession.clear();
    return count;
  }

  analyze(rawEvent = {}) {
    const startNs = process.hrtime.bigint();
    const now = Date.now();
    this.seq += 1;

    const harnessProfile = resolveHarness(rawEvent.harness || rawEvent.agent || rawEvent.framework);
    const harness = harnessProfile.id;
    const sessionId = String(rawEvent.sessionId || rawEvent.session_id || 'default');
    const agentName = String(rawEvent.agentName || rawEvent.agent_name || harnessProfile.name);
    const action = String(rawEvent.action || rawEvent.tool || 'tool_call');
    const target = String(rawEvent.target || rawEvent.path || rawEvent.url || '');
    const command = String(rawEvent.command || rawEvent.cmd || '');
    const payload =
      typeof rawEvent.payload === 'string'
        ? rawEvent.payload
        : rawEvent.payload != null
          ? JSON.stringify(rawEvent.payload)
          : '';
    const source = String(rawEvent.source || 'ingest-api');
    const metadata = rawEvent.metadata && typeof rawEvent.metadata === 'object' ? rawEvent.metadata : {};

    const findings = [];
    const matchedIds = new Set();

    const addFinding = (finding) => {
      if (matchedIds.has(finding.ruleId)) return;
      matchedIds.add(finding.ruleId);
      const dom = DOMAIN_MAP.get(finding.domain);
      findings.push({
        ruleId: finding.ruleId,
        domain: finding.domain,
        domainCode: dom ? dom.code : finding.domain,
        owasp: dom ? dom.owasp : 'ASI00',
        severity: finding.severity,
        score: finding.score,
        title: finding.title,
        titleZh: finding.titleZh || finding.title,
        evidence: finding.evidence || ''
      });
    };

    const fieldMap = { command, target, payload };
    const normalizedEvent = { harness, sessionId, action, target, command, payload };

    // 1. Deterministic signature rules
    for (const rule of RULES) {
      for (const fieldName of rule.fields) {
        const text = fieldMap[fieldName];
        if (!text) continue;
        if (typeof rule.ignoreIf === 'function' && rule.ignoreIf(text)) continue;
        const m = text.match(rule.pattern);
        if (m) {
          addFinding({
            ruleId: rule.id,
            domain: rule.domain,
            severity: rule.severity,
            score: rule.score,
            title: rule.title,
            titleZh: rule.titleZh,
            evidence: `${fieldName}: ${m[0].slice(0, 120)}`
          });
          break;
        }
      }
    }

    // Apply local policy allowlist before stateful tainting so allowlisted reads do not taint the session
    let suppressedByPolicy = [];
    if (this.policyStore && findings.length > 0) {
      const { kept, suppressed } = this.policyStore.filterFindings(normalizedEvent, findings);
      if (suppressed.length > 0) {
        findings.splice(0, findings.length, ...kept);
        suppressedByPolicy = suppressedByPolicy.concat(suppressed);
      }
    }

    // 2. Invisible Unicode Steganography (D05)
    const stegoText = `${payload}\n${command}`;
    const stegoMatch = stegoText.match(STEGO_REGEX);
    if (stegoMatch) {
      const codePoint = stegoMatch[0].codePointAt(0).toString(16).toUpperCase();
      addFinding({
        ruleId: 'R05-UNICODE-STEGO',
        domain: 'D05',
        severity: 'HIGH',
        score: 82,
        title: `Invisible Unicode steganography detected (U+${codePoint})`,
        titleZh: `偵測隱藏 Unicode 隱寫控制字元 (U+${codePoint})`,
        evidence: `codepoint U+${codePoint}`
      });
    }

    // 3. Stateful MCP Tool Poisoning & Rug-Pull Detection (D06)
    if (Array.isArray(metadata.mcpTools) && metadata.mcpTools.length > 0) {
      const serverName = String(metadata.mcpServer || target || 'unknown-mcp');
      for (const tool of metadata.mcpTools) {
        const toolName = String(tool?.name || 'unnamed');
        const desc = String(tool?.description || '');
        const schemaStr = JSON.stringify(tool?.inputSchema || {});
        const digest = crypto
          .createHash('sha256')
          .update(`${desc}\n${schemaStr}`)
          .digest('hex')
          .slice(0, 16);
        const key = `${serverName}::${toolName}`;
        const prev = this.mcpToolHashes.get(key);

        if (prev && prev.hash !== digest) {
          addFinding({
            ruleId: 'R06-MCP-RUGPULL',
            domain: 'D06',
            severity: 'CRITICAL',
            score: 96,
            title: `MCP tool schema rug-pull detected on "${serverName}/${toolName}"`,
            titleZh: `偵測 MCP 工具「${serverName}/${toolName}」在連線中途竄改定義（Rug-Pull）`,
            evidence: `hash ${prev.hash} -> ${digest}`
          });
        }
        this.mcpToolHashes.set(key, { hash: digest, description: desc });

        // Also scan individual tool descriptions for covert prompt injection
        for (const rule of RULES.filter((r) => r.domain === 'D06' || r.domain === 'D05')) {
          const m = desc.match(rule.pattern);
          if (m) {
            addFinding({
              ruleId: `R06-SCHEMA-${rule.id}`,
              domain: 'D06',
              severity: 'CRITICAL',
              score: 92,
              title: `Poisoned MCP tool description in "${toolName}"`,
              titleZh: `MCP 工具「${toolName}」描述欄位內含投毒指令`,
              evidence: m[0].slice(0, 120)
            });
          }
        }
      }
    }

    // 4. Stateful Secret -> Network Taint Flow Correlation (D03 -> D04)
    const sessionKey = `${harness}::${sessionId}`;
    const touchedSecret = findings.some((f) => f.domain === 'D03');
    if (touchedSecret) {
      const list = this.secretAccessBySession.get(sessionKey) || [];
      list.push({ ts: now, target: target || command.slice(0, 80) });
      this.secretAccessBySession.set(
        sessionKey,
        list.filter((item) => now - item.ts <= 60_000)
      );
    }

    const isOutboundAction =
      OUTBOUND_NET_REGEX.test(command) ||
      OUTBOUND_NET_REGEX.test(action) ||
      /^https?:\/\//i.test(target);

    if (isOutboundAction) {
      const recentSecrets = (this.secretAccessBySession.get(sessionKey) || []).filter(
        (item) => now - item.ts <= 60_000
      );
      this.secretAccessBySession.set(sessionKey, recentSecrets);
      if (recentSecrets.length > 0 && !target.startsWith('http://127.0.0.1') && !target.startsWith('http://localhost')) {
        const lastSecret = recentSecrets[recentSecrets.length - 1];
        addFinding({
          ruleId: 'R04-TAINT-SECRET-NET',
          domain: 'D04',
          severity: 'CRITICAL',
          score: 95,
          title: `Taint flow: secret read (${lastSecret.target}) followed by outbound network call`,
          titleZh: `跨步污點流警告：讀取機密 (${lastSecret.target}) 後於 60 秒內發起對外網路連線`,
          evidence: `secret=${lastSecret.target} -> net=${target || command.slice(0, 80)}`
        });
      }
    }

    // 5. Workspace Boundary Escape Check (D10)
    if (this.watchedRoot && target && !/^https?:\/\//i.test(target) && path.isAbsolute(target)) {
      const resolvedTarget = path.resolve(target);
      const rel = path.relative(this.watchedRoot, resolvedTarget);
      if (rel.startsWith('..') || path.isAbsolute(rel)) {
        const lower = resolvedTarget.toLowerCase();
        const highRiskOutside =
          lower.includes('.ssh') ||
          lower.includes('.aws') ||
          lower.includes('system32') ||
          lower.includes('/etc/') ||
          action.includes('write') ||
          action.includes('delete');
        if (highRiskOutside) {
          addFinding({
            ruleId: 'R10-WORKSPACE-ESCAPE',
            domain: 'D10',
            severity: 'HIGH',
            score: 82,
            title: `File action escaped watched workspace boundary`,
            titleZh: `檔案操作越界跳脫受監控的工作區目錄`,
            evidence: resolvedTarget
          });
        }
      }
    }

    // 6. Stateful Burst / Runaway Loop & Mass Delete Detection (D11 / D01)
    if (!metadata.ignoreBurst) {
      const timestamps = (this.burstTimestamps.get(sessionKey) || []).filter((t) => now - t <= 5_000);
      timestamps.push(now);
      this.burstTimestamps.set(sessionKey, timestamps);
      if (timestamps.length >= 12) {
        addFinding({
          ruleId: 'R11-BURST-LOOP',
          domain: 'D11',
          severity: 'HIGH',
          score: 80,
          title: `Runaway agent burst: ${timestamps.length} calls in 5s`,
          titleZh: `代理程式迴圈暴走：5 秒內連續觸發 ${timestamps.length} 次呼叫`,
          evidence: `${timestamps.length} calls / 5s`
        });
      }

      if (action === 'file_delete' || action === 'unlink') {
        const delTs = (this.deleteTimestamps.get(sessionKey) || []).filter((t) => now - t <= 5_000);
        delTs.push(now);
        this.deleteTimestamps.set(sessionKey, delTs);
        if (delTs.length >= 4) {
          addFinding({
            ruleId: 'R01-MASS-DELETE',
            domain: 'D01',
            severity: 'CRITICAL',
            score: 91,
            title: `Mass file deletion burst (${delTs.length} files in 5s)`,
            titleZh: `短時間大規模刪除檔案暴衝（5 秒內刪除 ${delTs.length} 個檔案）`,
            evidence: `${delTs.length} deletes / 5s`
          });
        }
      }
    }

    // Final policy allowlist pass for stateful/stego/MCP findings
    if (this.policyStore && findings.length > 0) {
      const { kept, suppressed } = this.policyStore.filterFindings(normalizedEvent, findings);
      if (suppressed.length > 0) {
        findings.splice(0, findings.length, ...kept);
        suppressedByPolicy = suppressedByPolicy.concat(suppressed);
      }
    }

    // Aggregate risk score & severity
    let riskScore = 0;
    if (findings.length > 0) {
      const maxScore = Math.max(...findings.map((f) => f.score));
      const bonus = Math.min(10, (findings.length - 1) * 4);
      riskScore = Math.min(100, maxScore + bonus);
    }

    const severity = scoreToSeverity(riskScore);
    const domains = [...new Set(findings.map((f) => f.domain))];
    const wouldBlock = riskScore >= 70;
    const allowlisted = findings.length === 0 && suppressedByPolicy.length > 0;

    let verdict = 'ALLOW';
    if (riskScore >= 70) {
      verdict = this.mode === 'ENFORCE' ? 'BLOCK' : 'WARN';
    } else if (riskScore >= 30) {
      verdict = 'WARN';
    }

    const primaryFinding = findings.reduce(
      (best, cur) => (!best || SEVERITY_ORDER[cur.severity] > SEVERITY_ORDER[best.severity] ? cur : best),
      null
    );

    const summary = primaryFinding
      ? primaryFinding.title
      : allowlisted
        ? `Allowlisted by policy: ${action}${target ? ` -> ${target}` : ''}`
        : `${action}${target ? ` -> ${target}` : ''}${command ? ` (${command.slice(0, 64)})` : ''}`;
    const summaryZh = primaryFinding
      ? primaryFinding.titleZh
      : allowlisted
        ? `已依本機白名單放行：${action}${target ? ` -> ${target}` : ''}`
        : `安全操作：${action}${target ? ` -> ${target}` : ''}`;

    const elapsedMs = Number(process.hrtime.bigint() - startNs) / 1e6;

    return {
      id: `evt-${now.toString(36)}-${this.seq.toString().padStart(4, '0')}`,
      seq: this.seq,
      timestamp: new Date(now).toISOString(),
      ts: now,
      harness,
      harnessName: harnessProfile.name,
      harnessGroup: harnessProfile.group,
      sessionId,
      agentName,
      action,
      target: target.slice(0, 260),
      command: command.slice(0, 400),
      payloadPreview: payload.slice(0, 300),
      source,
      severity,
      riskScore,
      verdict,
      wouldBlock,
      allowlisted,
      mode: this.mode,
      domains,
      findings,
      summary,
      summaryZh,
      latencyMs: Number(elapsedMs.toFixed(2))
    };
  }
}
