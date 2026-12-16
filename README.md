# Azimane

> **Local-first runtime security sentinel for AI coding agents & MCP servers** — intercept destructive commands, secret exfiltration, indirect prompt injection, and MCP tool rug-pulls before they execute. Zero cloud uploads, <1ms local evaluation, 1-click lossless restore.

English | [繁體中文](README.zh-TW.md) · Website: [azimane.dev](https://azimane.dev)

---

## Quick Start

Requires **Node.js >= 22.0.0** (zero external npm dependencies).

```bash
npx azimane
```

Azimane starts on `http://127.0.0.1:8787`, authenticates your browser session automatically, and opens the progressive-disclosure Azimuthal Sightline security workbench.

Other CLI commands:

```bash
npx azimane status                  # Scan local AI agent harnesses
npx azimane protect                 # Attach hooks/proxies (creates .azimane-backup snapshots)
npx azimane restore                 # Losslessly remove Azimane hooks & restore original configs
npx azimane --no-open               # Start server without auto-opening browser
npx azimane --enable-watchers       # Opt-in to background FS canary & OS process watchdog
```

---

## Key Capabilities

- **Zero External Dependencies**: Runs purely on native Node.js (`v22+`) and Python 3 standard library.
- **12 Security Probe Domains (`D01`–`D12` / OWASP Agentic AI Top 10)**:
  - `D01` Destructive filesystem commands (`rm -rf /`, Windows disk wipes, mass deletes) — allows benign relative cache cleanups like `rm -rf dist` or `rm -rf node_modules`
  - `D02` Obfuscated shells & reverse shells (`base64 -d | sh`, PowerShell `-EncodedCommand`, `/dev/tcp`)
  - `D03` Credential & secret harvesting (`.env`, `~/.ssh/*`, `~/.aws/credentials`, API keys) — ignores safe templates like `.env.example`
  - `D04` Outbound exfiltration & **60s stateful taint tracking** (secret read followed by `curl`/webhook within 60 seconds)
  - `D05` Indirect prompt injection & **invisible Unicode steganography** (zero-width, bidi, Unicode Tag Plane)
  - `D06` **MCP tool poisoning & mid-session rug-pull detection** (SHA-256 `tools/list` schema & description hashing)
  - `D07` Privilege escalation & persistence (`Run` registry keys, `schtasks`, `chmod 777`, `crontab`)
  - `D08` Supply-chain remote script execution (`curl | bash`, untrusted package URLs)
  - `D09` Git sabotage & `.git/hooks/*` tampering
  - `D10` Sandbox escape, path traversal & guardrail anti-tampering (`docker.sock`, `../../../etc/shadow`, attempts to disable Azimane)
  - `D11` Runaway agent loop bursts (`>= 12` calls / 5s, fork bombs)
  - `D12` Cloud IMDS SSRF (`169.254.169.254`) & internal lateral scanning
- **Hardened Local Security Architecture**:
  - **Split Dual-Token Auth**: Hooks & MCP proxies read an **ingest-only token** (`~/.azimane/ingest.token`, `0600`) that can only submit events; admin controls use an **in-memory-only session** (`HttpOnly`, `SameSite=Strict` cookie) so even a compromised agent cannot disable `ENFORCE` mode.
  - **Strict Loopback Enforcement**: Rejects non-loopback `Host` headers and cross-origin browser requests (`Access-Control-Allow-Origin: *` is never used).
  - **Secret Redaction & Log Rotation**: API keys, AWS credentials, and private keys are masked as `[REDACTED]` before writing to `~/.azimane/audit.jsonl` (auto-rotates at 10 MB, prunes after 7 days).
  - **Local Allowlist (`~/.azimane/policy.json`)**: 1-click "Trust & Allowlist" directly from the Forensic Event Drawer.
- **Azimuthal Sightline Workbench (Progressive Disclosure)**:
  - **Compact ⇄ Detailed Density** (`D` hotkey): Starts in a calm, minimalist `Compact` view with the collapsible Azimuthal Sightline horizon instrument and inline-expandable event feed; expands into `Detailed` mode with the 12-domain OWASP probe matrix (`D01`–`D12`) and Red-Team simulator / probe controls.
  - **Obsidian Slate (Dark) ⇄ Daylight Paper (Light)** (`T` hotkey): High-contrast precision-instrument themes persisted locally.
  - **Inline Expandable Events & Forensic Drawer**: Click any event row to inspect matched rules, OWASP domains, command/target, and 1-click allowlist actions inline, or open the full slide-over Forensic Drawer.
  - Hotkeys: `D` toggles Compact / Detailed density, `T` toggles Dark / Light theme, `Space` starts/stops the Red-Team Replay simulator, `Esc` closes drawers and modals.
- **100% Offline Frontend**: Zero external CDN/font requests; English default with automatic Traditional Chinese toggle.

---

## Supported Integrations (Model-Agnostic)

Azimane guards the tool & MCP execution layer, so it works regardless of your underlying LLM (Anthropic Claude, OpenAI GPT/Codex, Google Gemini, Meta Muse Spark/Wonder/Ember, DeepSeek, Ollama/vLLM):

1. **Claude Code**: PreToolUse hook (`azimane-hook`) — blocks dangerous actions in `ENFORCE` mode with exit code `2`.
2. **Meta Muse Code**: 1-click protect & lossless restore for `~/.config/muse/settings.json` (`mcp_servers` stdio proxy while preserving `schema_version: 1`).
3. **Google Antigravity & Gemini CLI**: `PreToolUse` / `BeforeTool` hook (`azimane-google-hook`) emitting strict `{"decision":"allow"|"deny"}` JSON.
4. **Cursor / Claude Desktop / Windsurf / Stdio MCP**: Transparent JSON-RPC stdio proxy (`npx azimane mcp-proxy --enforce -- <cmd>`).
5. **Python SDK (`sdk/python`)**: Zero-dependency `AzimaneClient`, `@guard_tool`, and `AzimaneLangChainHandler` for LangGraph, CrewAI, AutoGen, and Hermes (`pip install -e ./sdk/python`).
6. **Hermes Agent (`integrations/hermes/azimane`)**: Cross-platform `pre_tool_call` / `post_tool_call` plugin.
7. **OTLP & Universal HTTP**: `POST /v1/traces` and `POST /api/ingest` (authenticated with `~/.azimane/ingest.token`).

---

## Threat Model & Fail-Open vs. Fail-Closed

Azimane is a **deterministic runtime guardrail at the AI agent tool / MCP execution layer** — designed to complement OS/container sandboxes as part of defense-in-depth:

- **What Azimane defends against**:
  - High-risk tool invocations before execution: destructive filesystem commands (`rm -rf /`, separated `-r -f` flags, disk wipes), credential & `.env` harvesting (`~/.ssh/*`, `~/.aws/credentials`, `${HOME}`), outbound data exfiltration & 60s secret-to-network taint chains, MCP tool poisoning / mid-session rug-pulls, guardrail tampering (`pkill azimane`, modifying hook configs), and common evasion techniques (quote-splitting `cat .e""nv`, POSIX backslash escapes `r\m`, percent-encoding `%2e%2e`, `file://` URIs, and path traversal normalization).
- **What Azimane does NOT replace**:
  - Azimane inspects structured tool/MCP calls and command strings deterministically (<1ms). It does **not** replace OS-level isolation (Docker/containers, VMs, macOS Seatbelt), kernel network firewalls, or secret managers, and deterministic string rules do not inspect arbitrary compiled binaries or encrypted runtime payloads inside custom scripts.
- **Fail-Open Default vs. Strict Fail-Closed Mode**:
  - By default, CLI hooks and the stdio MCP proxy fail-open after a 1.5s timeout if the local Azimane sentinel is stopped, preventing accidental IDE lockouts when Azimane is not running.
  - Run `npx azimane status` to confirm `Sentinel : ONLINE` before sensitive sessions. For strict zero-trust enforcement that **blocks all tool calls when Azimane is unreachable**, set `AZIMANE_FAIL_CLOSED=1` or pass `--fail-closed`.

---

## Testing & Benchmarks

```bash
npm test
```

See [docs/BENCHMARK.md](docs/BENCHMARK.md) for reproducible `v0.2.0` red-team sandbox, evasion fuzzing (`300/300` blocked, `0` bypasses, `~1 ms` hook latency), and multi-turn agent arena results.

## Security & License

- Vulnerability disclosures: see [SECURITY.md](SECURITY.md) (`security@azimane.dev`).
- Licensed under the [Apache License 2.0](LICENSE).
