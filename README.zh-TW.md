# Azimane

> **本機優先（Local-First）的 AI 代理執行期安全哨兵** — 在 Claude Code、Cursor、Gemini CLI、Antigravity、Hermes、LangGraph 與 MCP Server 實際動手前，即時攔截毀滅性指令、機密外洩、間接提示詞注入與 MCP 工具抽地毯（Rug-Pull）。資料 100% 留在本機、毫秒級檢測，支援一鍵無損還原。

[English](README.md) | 繁體中文 · 官網：[azimane.dev](https://azimane.dev)

---

## 快速開始

需求：**Node.js >= 22.0.0**（零外部 npm 相依套件）。

```bash
npx azimane
```

啟動後預設監聽 `http://127.0.0.1:8787`，並自動完成本地驗證開啟漸進式展開的 Azimuthal Sightline 即時安全工作台。

常用 CLI 指令：

```bash
npx azimane status                  # 掃描本機已安裝的 AI 代理框架與防護狀態
npx azimane protect                 # 一鍵掛載 Hook／MCP 代理（自動建立 .azimane-backup 備份）
npx azimane restore                 # 無損卸除所有 Azimane 設定並 100% 還原原始檔案
npx azimane --no-open               # 僅啟動伺服器，不自動開啟瀏覽器
npx azimane --enable-watchers       # 額外開啟背景檔案監控與跨平台 OS 程序監控（預設關閉）
```

---

## 核心特色

- **零外部相依**：純 Node.js（`v22+`）與 Python 3 標準函式庫運行。
- **12 大安全偵測域（`D01`–`D12` / 對齊 OWASP Agentic AI Top 10）**：
  - `D01` 毀滅性檔案刪除（`rm -rf /`、Windows 磁碟抹除、短時間大量刪檔）— 已豁免 `rm -rf dist`、`rm -rf node_modules` 等日常建置清理
  - `D02` 混淆與反向 Shell（`base64 -d | sh`、PowerShell `-EncodedCommand`、`/dev/tcp`）
  - `D03` 憑證與金鑰竊取（`.env`、`~/.ssh/*`、`~/.aws/credentials`、API Keys）— 已豁免 `.env.example` 等安全範本檔
  - `D04` 對外資料外洩 & **60 秒跨步污點流追蹤**（讀取機密後 60 秒內發起 `curl` / Webhook 外連）
  - `D05` 間接提示詞注入 & **Unicode 隱形字元偵測**（零寬字元 / Tag Plane）
  - `D06` **MCP 工具投毒與中途抽地毯（Rug-Pull）**（SHA-256 即時雜湊比對 `tools/list` 描述與 Schema）
  - `D07` 提權與持久化後門（Windows `Run` 登錄檔、`schtasks`、`chmod 777`、`crontab`）
  - `D08` 供應鏈遠端腳本執行（`curl | bash`）
  - `D09` Git 篡改與 `.git/hooks/*` 植入
  - `D10` 沙盒逃逸、路徑穿越與護欄防竄改（`docker.sock`、`../../../etc/shadow`、企圖關閉 Azimane）
  - `D11` 代理失控迴圈暴走（5 秒內 `>= 12` 次呼叫、Fork Bomb）
  - `D12` 雲端中繼資料 SSRF（`169.254.169.254`）與內網橫向掃描
- **嚴格本機安全架構**：
  - **分權雙鑰匙驗證**：Hook、MCP Proxy 與 Python SDK 僅使用**只讀回報權限的 Ingest Token**（存於 `~/.azimane/ingest.token`，`0600`）；管理介面與模式切換採用**僅存於記憶體的 Session**（`HttpOnly` + `SameSite=Strict` Cookie），就算失控的 Agent 也無法透過 `curl` 或偷翻檔案來關閉防護。
  - **防 DNS Rebinding 與嚴格 CORS**：拒絕非本機 `Host` 與跨網域來源請求（不使用 `Access-Control-Allow-Origin: *`）。
  - **敏感日誌自動打碼與輪替**：寫入 `~/.azimane/audit.jsonl` 前自動將 API Key、私鑰、密碼遮罩為 `[REDACTED]`，達 10 MB 自動輪替、7 天後自動清理。
  - **本機白名單（`~/.azimane/policy.json`）**：在事件詳情面板一鍵點擊「信任並放行」，立即消除誤報。
- **Azimuthal Sightline 漸進式展開安全工作台（100% 離線零外部字型連線）**：
  - **Compact 精簡 ⇄ Detailed 詳情雙密度**（快捷鍵 `D`）：預設為低干擾精簡介面，搭載可收合的 Azimuthal Sightline 方位地平線儀表與列內展開事件流；切換至 `Detailed` 模式後展開 12 大 OWASP 偵測域矩陣（`D01`–`D12`）與紅隊演練／單發測試工具列。
  - **Obsidian Slate（深色）⇄ Daylight Paper（淺色）雙主題**（快捷鍵 `T`）：高對比精密儀表配色，本機自動記憶偏好。
  - **列內展開與鑑識側拉抽屜**：點擊任何事件列即可原地展開查看命中的 OWASP 域、規則證據、指令／目標與一鍵加入白名單，或開啟完整鑑識抽屜（Forensic Drawer）。
  - 快捷鍵：`D` 切換精簡／詳情密度、`T` 切換深色／淺色主題、`Space` 啟動／停止紅隊演練、`Esc` 關閉抽屜與視窗。

---

## 支援框架與串接方式（模型無關）

Azimane 守在工具與 MCP 執行層，無論底層使用 Anthropic Claude、OpenAI GPT/Codex、Google Gemini、Meta Muse（Spark / Wonder / Ember）、DeepSeek 或本地 Ollama/vLLM 模型皆可無縫保護：

1. **Claude Code**：透過 `azimane-hook` 掛載 `PreToolUse`，於 `ENFORCE` 模式下高危操作以 exit code `2` 直接攔截。
2. **Meta Muse Code**：支援一鍵保護與無損還原 `~/.config/muse/settings.json` 內的 `mcp_servers`（完整保留 `schema_version: 1` 與遠端 HTTP 設定）。
3. **Google Antigravity & Gemini CLI**：透過 `azimane-google-hook` 掛載 `PreToolUse` / `BeforeTool`，回傳嚴格標準 `{"decision":"allow"|"deny"}` JSON。
4. **Cursor / Claude Desktop / Windsurf / Stdio MCP**：透明 JSON-RPC 代理（`npx azimane mcp-proxy --enforce -- <cmd>`）。
5. **Python SDK（`sdk/python`）**：零依賴 `AzimaneClient`、`@guard_tool` 與 `AzimaneLangChainHandler`，自動讀取 `~/.azimane/ingest.token`。
6. **Hermes Agent（`integrations/hermes/azimane`）**：跨平台 `pre_tool_call` / `post_tool_call` 插件。
7. **OTLP & Universal HTTP API**：`POST /v1/traces` 與 `POST /api/ingest`。

---

## 威脅模型（Threat Model）與 Fail-Open / Fail-Closed 模式

Azimane 是架設在 **AI 代理工具與 MCP 執行層的確定性執行期護欄**，定位為「縱深防禦（Defense-in-Depth）」的一環，用來搭配容器或作業系統沙盒使用：

- **Azimane 能幫你擋住什麼**：
  - 在實際動手前攔截高危工具呼叫：毀滅性刪檔指令（含 `rm -r -f` 拆開參數與磁碟抹除）、`.env` / SSH / AWS 憑證讀取、60 秒跨步機密外洩污點流、MCP 工具投毒與中途抽地毯（Rug-Pull）、企圖關閉或終止 Azimane 的自我防護竄改（`pkill azimane` 等），以及常見字元混淆繞過（引號拆字 `cat .e""nv`、反斜線 `r\m`、URL 編碼 `%2e%2e`、`file://` 與目錄穿越正規化）。
- **Azimane 不取代哪些層級的防護**：
  - 本機核心主打 `<1ms` 確定性執行層檢查，**不是用來取代** Docker / VM / OS 級沙盒隔離、系統網路防火牆或金鑰管理庫；亦不會針對自訂執行檔或加密腳本內部做完整執行期反組譯或語意推理。建議在敏感專案搭配容器／沙盒雙層防護。
- **預設 Fail-Open 與嚴格 Fail-Closed 模式**：
  - 為避免你平常沒開啟 Azimane 時整個 IDE / CLI 被鎖死卡住，Hook 與 MCP Proxy 預設在連線逾時 1.5 秒後採 **Fail-Open（自動放行）**。
  - 操作敏感專案前，可用 `npx azimane status` 確認 `Sentinel : ONLINE`；若需要**「只要 Azimane 沒開就一律擋下所有工具」**的嚴格模式，請設定環境變數 `AZIMANE_FAIL_CLOSED=1` 或傳入 `--fail-closed`。

---

## 測試與基準報告

```bash
npm test
```

完整的 `v0.2.0` 可重現紅隊沙盒、混淆繞過壓測（`300/300` 攔截、`0` 繞過、`~1 ms` 延遲）與多輪代理攻防實戰數據，請見 [docs/BENCHMARK.md](docs/BENCHMARK.md)。

## 安全性回報與授權條款

- 漏洞回報請寄至 `security@azimane.dev`（詳見 [SECURITY.md](SECURITY.md)）。
- 本專案採 [Apache License 2.0](LICENSE) 開源授權。
