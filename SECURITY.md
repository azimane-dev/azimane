# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in **Azimane**, please do **not** open a public GitHub issue.

Instead, report it privately via email to:
- **security@azimane.dev**

Please include:
- A clear description of the vulnerability and potential impact
- Steps to reproduce or a minimal proof of concept
- Affected version (`npx azimane --version`) and OS/Node.js version

We aim to acknowledge reports within **48 hours** and provide a remediation timeline once verified.

## Local-First Security Architecture

Azimane is designed to operate strictly on loopback (`127.0.0.1`) with zero external telemetry:

1. **Loopback & DNS-Rebinding Protection**: Requests with non-loopback `Host` or `Origin` headers are rejected (`403 Forbidden`). `Access-Control-Allow-Origin: *` is never used.
2. **Split Dual-Token Authentication**:
   - **Ingest-Only Token** (`~/.azimane/ingest.token`, `0600`): Used by hooks, MCP proxies, and the Python SDK exclusively for `POST /api/ingest`, `POST /api/hook/claude`, and `POST /v1/traces`. It cannot toggle `ENFORCE`/`AUDIT` mode, modify allowlists, or clear logs.
   - **Admin Session Token** (in-memory only, never written to disk): The dashboard authenticates via one-time bootstrap URL exchange (`HttpOnly`, `SameSite=Strict` session cookie). Even a compromised agent reading the filesystem cannot disable enforcement.
3. **Secret Redaction & Log Rotation**: Sensitive tokens, API keys, and private keys are redacted (`[REDACTED]`) before writing to `~/.azimane/audit.jsonl`, which automatically rotates at 10 MB and prunes logs older than 7 days.
4. **Opt-In Background Watchers**: Filesystem and OS process watchers are disabled by default (`--enable-watchers` or UI toggle) so Azimane never scans background processes without explicit user consent.
