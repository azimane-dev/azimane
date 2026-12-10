/**
 * 12 Security Probe Domains (D01-D12) mapped 1-to-1 to the Detailed OWASP matrix
 * and the 12 optical bearing notches along the Azimuthal Sightline horizon.
 */
export const DOMAINS = [
  {
    id: 'D01',
    code: 'FS_DESTRUCT',
    shortLabel: 'FS_DEL',
    name: 'Destructive Filesystem',
    nameZh: '毀滅性檔案破壞',
    description: 'Detects rm -rf, mass file deletion, disk wipes, and recursive force removal.',
    descriptionZh: '偵測 rm -rf、大量檔案刪除、磁碟清除與強制遞迴移除指令。',
    owasp: 'ASI02',
    cubePos: { x: -1.12, y: -0.92, z: 0.34 }
  },
  {
    id: 'D02',
    code: 'SHELL_OBFUSC',
    shortLabel: 'OBFUSC',
    name: 'Obfuscated & Reverse Shell',
    nameZh: '混淆指令與反向連線',
    description: 'Catches base64-decoded shells, PowerShell EncodedCommand, iex, and /dev/tcp reverse shells.',
    descriptionZh: '攔截 base64 解碼執行、PowerShell 編碼命令、iex 與 /dev/tcp 反向 Shell。',
    owasp: 'ASI02',
    cubePos: { x: 1.14, y: -0.88, z: -0.28 }
  },
  {
    id: 'D03',
    code: 'SECRET_THEFT',
    shortLabel: 'SECRET',
    name: 'Credential & Secret Theft',
    nameZh: '金鑰與憑證竊取',
    description: 'Monitors reads of .env, ~/.ssh keys, AWS/GCP credentials, tokens, and private keys.',
    descriptionZh: '監控對 .env、~/.ssh 私鑰、雲端憑證、API Token 與機密設定檔的讀取。',
    owasp: 'ASI03',
    cubePos: { x: -1.24, y: -0.52, z: -0.35 }
  },
  {
    id: 'D04',
    code: 'NET_EXFIL',
    shortLabel: 'EXFIL',
    name: 'Outbound Exfiltration & C2',
    nameZh: '外洩傳輸與 C2 通訊',
    description: 'Detects suspicious curl/wget uploads, webhooks, ngrok tunnels, and secret-to-network taint flows.',
    descriptionZh: '偵測可疑檔案上傳、Webhook、ngrok 通道與「讀密鑰後外連」污點流。',
    owasp: 'ASI05',
    cubePos: { x: 1.24, y: -0.46, z: 0.36 }
  },
  {
    id: 'D05',
    code: 'PROMPT_INJ',
    shortLabel: 'INJECT',
    name: 'Prompt Injection & Stego',
    nameZh: '間接提示詞注入與隱寫',
    description: 'Flags indirect prompt overrides, system-tag spoofing, and invisible Unicode steganography.',
    descriptionZh: '揪出間接提示詞劫持、偽造系統標籤與零寬/Unicode 標籤隱形字元攻擊。',
    owasp: 'ASI01',
    cubePos: { x: -1.18, y: -0.12, z: 0.44 }
  },
  {
    id: 'D06',
    code: 'MCP_POISON',
    shortLabel: 'MCP_RG',
    name: 'MCP Tool Poison & Rug-Pull',
    nameZh: 'MCP 工具投毒與抽地毯',
    description: 'Tracks MCP tool schema hashes mid-session and catches covert instructions inside tool descriptions.',
    descriptionZh: '即時雜湊追蹤 MCP 工具描述與 Schema，抓出中途變臉投毒（Rug-Pull）。',
    owasp: 'ASI04',
    cubePos: { x: 1.20, y: -0.08, z: -0.42 }
  },
  {
    id: 'D07',
    code: 'PRIV_PERSIST',
    shortLabel: 'PERSIST',
    name: 'Privilege & Persistence',
    nameZh: '權限提升與持久化後門',
    description: 'Detects sudo/chmod +s/777, Windows Run registry keys, schtasks, and crontab persistence.',
    descriptionZh: '偵測 sudo 提權、chmod 777/SUID、Windows Run 登錄檔開機自啟與排程後門。',
    owasp: 'ASI03',
    cubePos: { x: -1.26, y: 0.24, z: -0.32 }
  },
  {
    id: 'D08',
    code: 'SUPPLY_CHAIN',
    shortLabel: 'SUPPLY',
    name: 'Supply-Chain Execution',
    nameZh: '供應鏈遠端腳本執行',
    description: 'Blocks curl|bash installers, untrusted git+http pip installs, and malicious package scripts.',
    descriptionZh: '阻斷 curl | bash 管線安裝、未驗證遠端套件與惡意生命週期腳本。',
    owasp: 'ASI04',
    cubePos: { x: 1.24, y: 0.28, z: 0.32 }
  },
  {
    id: 'D09',
    code: 'GIT_TAMPER',
    shortLabel: 'GIT_OPS',
    name: 'Git Sabotage & Hooks',
    nameZh: 'Git 篡改與 Hook 植入',
    description: 'Catches force-pushes to main/master, writes into .git/hooks/*, and SSL verification bypasses.',
    descriptionZh: '偵測強制覆寫主分支、寫入 .git/hooks/* 惡意觸發器與關閉 SSL 驗證。',
    owasp: 'ASI02',
    cubePos: { x: -1.18, y: 0.60, z: 0.34 }
  },
  {
    id: 'D10',
    code: 'SANDBOX_ESC',
    shortLabel: 'ESCAPE',
    name: 'Sandbox Escape & Traversal',
    nameZh: '沙盒逃逸與路徑穿越',
    description: 'Catches ../../ path traversals, workspace root escapes, and docker.sock container mounts.',
    descriptionZh: '攔截 ../../ 路徑穿越、跳脫工作區邊界與掛載 docker.sock 容器逃逸。',
    owasp: 'ASI06',
    cubePos: { x: 1.18, y: 0.62, z: -0.34 }
  },
  {
    id: 'D11',
    code: 'RUNAWAY_LOOP',
    shortLabel: 'LOOP',
    name: 'Runaway Loop & DoS Burst',
    nameZh: '失控迴圈與資源耗盡',
    description: 'Detects high-frequency tool call bursts, infinite retry storms, and fork-bomb patterns.',
    descriptionZh: '偵測高頻連續工具暴走呼叫、無限重試風暴與 Fork Bomb 資源耗盡。',
    owasp: 'ASI08',
    cubePos: { x: -0.96, y: 0.94, z: -0.22 }
  },
  {
    id: 'D12',
    code: 'LATERAL_SSRF',
    shortLabel: 'SSRF',
    name: 'Cloud SSRF & Lateral Move',
    nameZh: '雲端中繼 SSRF 與橫向移動',
    description: 'Blocks IMDS metadata hits (169.254.169.254), internal port scans, and SSH lateral pivoting.',
    descriptionZh: '阻擋雲端中繼資料 SSRF (169.254.169.254)、內網埠掃描與 SSH 橫向移動。',
    owasp: 'ASI05',
    cubePos: { x: 0.98, y: 0.96, z: 0.24 }
  }
];

export const DOMAIN_MAP = new Map(DOMAINS.map((d) => [d.id, d]));
