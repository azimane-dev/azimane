/**
 * 8 Built-in AI Agent Harness & Sensor Profiles grouped into 4 operational tiers
 * matching the left sidebar pipeline layout, plus dynamic resolution for custom harnesses.
 */
export const HARNESS_GROUPS = [
  { id: 'coding agents', label: 'coding agents', labelZh: '程式編寫代理' },
  { id: 'autonomous', label: 'autonomous', labelZh: '自主任務框架' },
  { id: 'protocol', label: 'protocol', labelZh: '協議與工具層' },
  { id: 'os sensors', label: 'os sensors', labelZh: '系統即時感測器' }
];

export const HARNESSES = [
  {
    id: 'claude-code',
    group: 'coding agents',
    groupZh: '程式編寫代理',
    name: 'Claude Code',
    shortName: 'claude-code',
    description: 'PreToolUse / PostToolUse hook inspector',
    descriptionZh: '透過 PreToolUse Hook 即時審查終端與檔案操作',
    repoHint: 'anthropic/claude-code · hook:exit-2',
    clusterY: -0.82
  },
  {
    id: 'cursor-cline',
    group: 'coding agents',
    groupZh: '程式編寫代理',
    name: 'Cursor / Cline',
    shortName: 'cursor-cline',
    description: 'IDE agent workspace & terminal guard',
    descriptionZh: '監控 IDE 代理的編輯器寫入與內嵌終端機命令',
    repoHint: 'ide-agent/mcp-stdio · workspace-guard',
    clusterY: -0.58
  },
  {
    id: 'codex-gemini',
    group: 'coding agents',
    groupZh: '程式編寫代理',
    name: 'Antigravity / Gemini / Codex',
    shortName: 'codex-gemini',
    description: 'Antigravity, Gemini CLI & Codex guard',
    descriptionZh: '監控 Antigravity、Gemini CLI 與 Codex 的命令與檔案操作',
    repoHint: 'google/antigravity · gemini-cli · codex',
    clusterY: -0.34
  },
  {
    id: 'openclaw-hermes',
    group: 'autonomous',
    groupZh: '自主任務框架',
    name: 'OpenClaw / Hermes',
    shortName: 'openclaw-hermes',
    description: 'Multi-step autonomous coordinator & shell',
    descriptionZh: '追蹤長程自主協調代理的跨步驟命令與外連意圖',
    repoHint: 'autonomous/hermes · python-sdk',
    clusterY: -0.10
  },
  {
    id: 'langgraph-crewai',
    group: 'autonomous',
    groupZh: '自主任務框架',
    name: 'LangGraph / CrewAI',
    shortName: 'langgraph-crewai',
    description: 'Multi-agent graph callbacks & OTLP spans',
    descriptionZh: '監測多代理工作流節點呼叫、狀態傳遞與迴圈暴走',
    repoHint: 'multi-agent/callbacks · graph-telemetry',
    clusterY: 0.14
  },
  {
    id: 'mcp-proxy',
    group: 'protocol',
    groupZh: '協議與工具層',
    name: 'MCP Sentinel Proxy',
    shortName: 'mcp-proxy',
    description: 'Stdio JSON-RPC MITM for tool rug-pulls',
    descriptionZh: '透明攔截 MCP 工具清單變更與惡意 Tool Call',
    repoHint: 'azimane/mcp-stdio-proxy · schema-hash',
    clusterY: 0.38
  },
  {
    id: 'os-process',
    group: 'os sensors',
    groupZh: '系統即時感測器',
    name: 'OS Process Watchdog',
    shortName: 'os-process',
    description: 'Live OS process tree & CLI monitor (Win/macOS/Linux)',
    descriptionZh: '即時側錄本機實際啟動的 Shell 與網路子程序（跨平台）',
    repoHint: 'os/process-watch · live-pid',
    clusterY: 0.62
  },
  {
    id: 'fs-canary',
    group: 'os sensors',
    groupZh: '系統即時感測器',
    name: 'FS Boundary Canary',
    shortName: 'fs-canary',
    description: 'Recursive workspace file & secret watcher',
    descriptionZh: '遞迴監看專案目錄寫入、刪除與機密檔案觸碰',
    repoHint: 'node:fs/recursive · canary-trap',
    clusterY: 0.84
  }
];

export const HARNESS_MAP = new Map(HARNESSES.map((h) => [h.id, h]));

const dynamicHarnesses = new Map();
const FORBIDDEN_HARNESS_IDS = new Set([
  '__proto__',
  'prototype',
  'constructor',
  'tostring',
  'valueof',
  'hasownproperty'
]);
const MAX_DYNAMIC_HARNESSES = 64;

/**
 * Resolves a harness profile by id (case-insensitive / alias-friendly) and
 * auto-registers unknown custom harnesses so any external framework works out of the box.
 */
export function resolveHarness(rawId) {
  let normalized = String(rawId || 'custom-agent')
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, '-');

  if (!normalized || FORBIDDEN_HARNESS_IDS.has(normalized)) {
    normalized = 'custom-agent';
  }

  if (HARNESS_MAP.has(normalized)) return HARNESS_MAP.get(normalized);

  // Common aliases from popular agent ecosystems
  const aliases = {
    claude: 'claude-code',
    'claude_code': 'claude-code',
    cursor: 'cursor-cline',
    cline: 'cursor-cline',
    windsurf: 'cursor-cline',
    codex: 'codex-gemini',
    gemini: 'codex-gemini',
    'gemini-cli': 'codex-gemini',
    antigravity: 'codex-gemini',
    agy: 'codex-gemini',
    hermes: 'openclaw-hermes',
    openclaw: 'openclaw-hermes',
    autogpt: 'openclaw-hermes',
    langgraph: 'langgraph-crewai',
    langchain: 'langgraph-crewai',
    crewai: 'langgraph-crewai',
    autogen: 'langgraph-crewai',
    mcp: 'mcp-proxy',
    'mcp-server': 'mcp-proxy',
    process: 'os-process',
    fs: 'fs-canary'
  };

  if (Object.prototype.hasOwnProperty.call(aliases, normalized) && HARNESS_MAP.has(aliases[normalized])) {
    return HARNESS_MAP.get(aliases[normalized]);
  }

  if (normalized === 'muse' || normalized === 'muse-code' || normalized === 'muse_code') {
    if (!dynamicHarnesses.has('muse-code')) {
      dynamicHarnesses.set('muse-code', {
        id: 'muse-code',
        group: 'coding agents',
        groupZh: '程式編寫代理',
        name: 'Muse Code',
        shortName: 'muse-code',
        description: 'Meta Muse Code CLI & stdio MCP guard',
        descriptionZh: '監控 Meta Muse Code CLI 與 MCP 工具呼叫',
        repoHint: 'meta/muse-code · mcp-stdio',
        clusterY: -0.46
      });
    }
    return dynamicHarnesses.get('muse-code');
  }

  if (!dynamicHarnesses.has(normalized)) {
    if (dynamicHarnesses.size >= MAX_DYNAMIC_HARNESSES) {
      normalized = 'custom-agent';
    }
  }

  if (!dynamicHarnesses.has(normalized)) {
    const idx = dynamicHarnesses.size;
    const clusterY = -0.7 + ((idx * 0.37) % 1.5);
    dynamicHarnesses.set(normalized, {
      id: normalized,
      group: 'autonomous',
      groupZh: '自主任務框架',
      name: normalized === 'custom-agent' ? 'Custom Agent' : String(rawId || normalized),
      shortName: normalized,
      description: 'Custom external agent harness telemetry',
      descriptionZh: '外部自訂代理框架即時遙測連線',
      repoHint: `custom/${normalized} · ingest-api`,
      clusterY
    });
  }
  return dynamicHarnesses.get(normalized);
}
