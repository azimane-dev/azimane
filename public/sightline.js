/**
 * Azimane Sightline Instrument — Azimuthal Horizon & Bearing Telemetry
 *
 * Pure zero-dependency ES module rendering a precision optical sighting horizon
 * on HTML5 2D <canvas> with HiDPI crispness, 60fps animation (auto-pausing when
 * hidden or zero-sized), dark/light theme support, and compact/detailed density.
 */

const FONT_MONO = '"Cascadia Code", Consolas, ui-monospace, SFMono-Regular, Menlo, monospace';
const FONT_SANS = 'system-ui, -apple-system, "Segoe UI", Roboto, sans-serif';

const DEFAULT_DOMAINS = [
  { id: 'D01', code: 'FS_DESTRUCT', shortLabel: 'FS_DEL', name: 'Destructive Filesystem', owasp: 'ASI02' },
  { id: 'D02', code: 'SHELL_OBFUSC', shortLabel: 'OBFUSC', name: 'Obfuscated & Reverse Shell', owasp: 'ASI02' },
  { id: 'D03', code: 'SECRET_THEFT', shortLabel: 'SECRET', name: 'Credential & Secret Theft', owasp: 'ASI03' },
  { id: 'D04', code: 'NET_EXFIL', shortLabel: 'EXFIL', name: 'Outbound Exfiltration & C2', owasp: 'ASI05' },
  { id: 'D05', code: 'PROMPT_INJ', shortLabel: 'INJECT', name: 'Prompt Injection & Stego', owasp: 'ASI01' },
  { id: 'D06', code: 'MCP_POISON', shortLabel: 'MCP_RG', name: 'MCP Tool Poison & Rug-Pull', owasp: 'ASI04' },
  { id: 'D07', code: 'PRIV_PERSIST', shortLabel: 'PERSIST', name: 'Privilege & Persistence', owasp: 'ASI03' },
  { id: 'D08', code: 'SUPPLY_CHAIN', shortLabel: 'SUPPLY', name: 'Supply-Chain Execution', owasp: 'ASI04' },
  { id: 'D09', code: 'GIT_TAMPER', shortLabel: 'GIT_OPS', name: 'Git Sabotage & Hooks', owasp: 'ASI02' },
  { id: 'D10', code: 'SANDBOX_ESC', shortLabel: 'ESCAPE', name: 'Sandbox Escape & Traversal', owasp: 'ASI06' },
  { id: 'D11', code: 'RUNAWAY_LOOP', shortLabel: 'LOOP', name: 'Runaway Loop & DoS Burst', owasp: 'ASI08' },
  { id: 'D12', code: 'LATERAL_SSRF', shortLabel: 'SSRF', name: 'Cloud SSRF & Lateral Move', owasp: 'ASI05' }
];

const THEMES = {
  dark: {
    bgTop: '#12161F',
    bgBot: '#0D1017',
    elevated: 'rgba(23, 28, 39, 0.72)',
    horizonLine: 'rgba(138, 148, 166, 0.28)',
    hairline: 'rgba(138, 148, 166, 0.14)',
    hairlineStrong: 'rgba(138, 148, 166, 0.34)',
    gridTick: 'rgba(138, 148, 166, 0.22)',
    ink: '#EEF2F8',
    muted: '#8A94A6',
    dim: 'rgba(138, 148, 166, 0.56)',
    pillBg: 'rgba(17, 21, 29, 0.88)',
    pillBorder: 'rgba(35, 42, 56, 0.95)',
    accent: [56, 189, 248],
    safe: [34, 197, 139],
    warn: [245, 158, 11],
    block: [239, 68, 68],
    slateWave: [100, 136, 156],
    fillAlpha: 0.13
  },
  light: {
    bgTop: '#FFFFFF',
    bgBot: '#F6F8FB',
    elevated: 'rgba(238, 242, 247, 0.78)',
    horizonLine: 'rgba(15, 23, 42, 0.22)',
    hairline: 'rgba(15, 23, 42, 0.09)',
    hairlineStrong: 'rgba(15, 23, 42, 0.24)',
    gridTick: 'rgba(15, 23, 42, 0.17)',
    ink: '#0F172A',
    muted: '#5A6577',
    dim: 'rgba(90, 101, 119, 0.62)',
    pillBg: 'rgba(255, 255, 255, 0.92)',
    pillBorder: 'rgba(220, 227, 238, 0.98)',
    accent: [2, 132, 199],
    safe: [5, 150, 105],
    warn: [217, 119, 6],
    block: [220, 38, 38],
    slateWave: [71, 112, 132],
    fillAlpha: 0.11
  }
};

const ENVELOPE_BINS = 144;
const CENTER_NORM = 0.5;

function clamp(v, min, max) {
  return v < min ? min : v > max ? max : v;
}

function lerp(a, b, t) {
  return a + (b - a) * t;
}

function rgba(rgb, alpha) {
  return `rgba(${Math.round(rgb[0])}, ${Math.round(rgb[1])}, ${Math.round(rgb[2])}, ${clamp(alpha, 0, 1).toFixed(3)})`;
}

function mixRgb(a, b, t) {
  const k = clamp(t, 0, 1);
  return [
    a[0] + (b[0] - a[0]) * k,
    a[1] + (b[1] - a[1]) * k,
    a[2] + (b[2] - a[2]) * k
  ];
}

function crisp(v) {
  return Math.floor(v) + 0.5;
}

function formatBearing(norm) {
  const deg = clamp(norm, 0, 1) * 360;
  return `${deg.toFixed(1).padStart(5, '0')}°`;
}

function formatBearingInt(norm) {
  const deg = Math.round(clamp(norm, 0, 1) * 360);
  return `${String(deg).padStart(3, '0')}°`;
}

function hashStringNorm(str) {
  const s = String(str || '');
  let h = 2166136261;
  for (let i = 0; i < s.length; i++) {
    h ^= s.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return 0.14 + (((h >>> 0) % 720) / 1000);
}

function classifyEvent(evt) {
  const verdict = String(evt?.verdict || '').toUpperCase();
  const severity = String(evt?.severity || '').toUpperCase();
  const score = Number(evt?.riskScore ?? evt?.score ?? 0);

  if (verdict === 'BLOCK' || severity === 'CRITICAL') return 'block';
  if (verdict === 'WARN' || severity === 'HIGH' || severity === 'MEDIUM' || score >= 30) return 'warn';
  return 'safe';
}

function extractDomains(evt) {
  if (Array.isArray(evt?.domains) && evt.domains.length > 0) {
    return evt.domains.map((d) => String(d).toUpperCase());
  }
  if (Array.isArray(evt?.findings) && evt.findings.length > 0) {
    const out = [];
    for (const f of evt.findings) {
      if (f && f.domain) {
        const id = String(f.domain).toUpperCase();
        if (!out.includes(id)) out.push(id);
      }
    }
    return out;
  }
  return [];
}

export class SightlineInstrument {
  constructor(canvas, options = {}) {
    this.canvas = canvas || null;
    this.ctx = this.canvas ? this.canvas.getContext('2d') : null;

    this.onSelectDomain = typeof options.onSelectDomain === 'function' ? options.onSelectDomain : null;
    this.themeName = options.theme === 'light' ? 'light' : 'dark';
    this.density = options.density === 'detailed' ? 'detailed' : 'compact';

    this.width = 0;
    this.height = 0;
    this.dpr = 1;
    this.visible = false;
    this.destroyed = false;

    this.rafId = 0;
    this.lastFrameTime = 0;
    this.elapsed = 0;

    // Topology
    this.harnesses = [];
    this.domains = [];
    this.domainIndexMap = new Map();
    this._setDomains(DEFAULT_DOMAINS);

    // Interactive state
    this.selectedDomain = null;
    this.hoveredDomainIdx = -1;
    this.pointerX = -1;
    this.pointerY = -1;

    // Risk & posture state
    this.riskIndex = 0;
    this.targetRisk = 0;
    this.mode = 'BALANCED';

    // Sighting reticle spring dynamics (normalized 0..1 along horizon)
    this.reticleNorm = CENTER_NORM;
    this.reticleVel = 0;
    this.reticleTargetNorm = CENTER_NORM;
    this.reticleDwell = 0;
    this.reticleKind = 'idle'; // 'idle' | 'safe' | 'warn' | 'block'
    this.reticleColor = [...THEMES[this.themeName].accent];

    // Rolling horizon pulse envelope
    this.envSafe = new Float32Array(ENVELOPE_BINS);
    this.envWarn = new Float32Array(ENVELOPE_BINS);
    this.envBlock = new Float32Array(ENVELOPE_BINS);
    this.envScratch = new Float32Array(ENVELOPE_BINS);

    // Transient optical markers (expanding hairline rings, bearing locks, wave blips)
    this.rings = [];
    this.locks = [];
    this.domainHeat = [];
    this._resetDomainHeat();

    // Recent event telemetry caption
    this.lastSignal = null;
    this.recentActivity = 0;

    // Cached layout metrics for hit-testing
    this._layout = { padX: 32, leftX: 32, rightX: 32, spanX: 0, horizonY: 48, tickY: 64 };

    // Bound listeners
    this._onPointerMove = this._handlePointerMove.bind(this);
    this._onPointerLeave = this._handlePointerLeave.bind(this);
    this._onClick = this._handleClick.bind(this);
    this._onWindowResize = () => this.resize();
    this._onVisibilityChange = this._handleVisibilityChange.bind(this);
    this._tick = this._frame.bind(this);

    if (this.canvas) {
      this.canvas.addEventListener('pointermove', this._onPointerMove);
      this.canvas.addEventListener('pointerleave', this._onPointerLeave);
      this.canvas.addEventListener('click', this._onClick);

      if (typeof ResizeObserver !== 'undefined') {
        this._resizeObserver = new ResizeObserver(() => this.resize());
        this._resizeObserver.observe(this.canvas);
      }
    }

    if (typeof window !== 'undefined') {
      window.addEventListener('resize', this._onWindowResize, { passive: true });
    }
    if (typeof document !== 'undefined') {
      document.addEventListener('visibilitychange', this._onVisibilityChange);
    }

    this.resize();
  }

  _setDomains(list) {
    const src = Array.isArray(list) && list.length > 0 ? list : DEFAULT_DOMAINS;
    const count = src.length;
    this.domains = src.map((d, i) => {
      const id = String(d.id || `D${String(i + 1).padStart(2, '0')}`).toUpperCase();
      const norm = (i + 0.5) / count;
      return {
        id,
        code: d.code || id,
        shortLabel: d.shortLabel || id,
        name: d.name || id,
        nameZh: d.nameZh || d.name || id,
        owasp: d.owasp || '',
        index: i,
        norm,
        bearingDeg: norm * 360
      };
    });
    this.domainIndexMap = new Map(this.domains.map((d, i) => [d.id, i]));
    this._resetDomainHeat();
  }

  _resetDomainHeat() {
    this.domainHeat = this.domains.map(() => ({
      level: 0,
      kind: 'safe',
      count: 0,
      lastPulse: 0
    }));
  }

  initTopology(harnesses, domains) {
    if (Array.isArray(harnesses)) {
      this.harnesses = harnesses.slice();
    }
    if (Array.isArray(domains) && domains.length > 0) {
      this._setDomains(domains);
    }
    this.resize();
  }

  setTheme(theme) {
    const next = theme === 'light' ? 'light' : 'dark';
    if (this.themeName === next) return;
    this.themeName = next;
    const palette = THEMES[this.themeName];
    if (this.reticleKind === 'idle') {
      this.reticleColor = [...palette.accent];
    }
    if (this.visible && !this.rafId) {
      this._render();
    }
  }

  setDensity(density) {
    const next = density === 'detailed' ? 'detailed' : 'compact';
    if (this.density === next) return;
    this.density = next;
    this.resize();
    if (typeof requestAnimationFrame !== 'undefined') {
      requestAnimationFrame(() => {
        if (!this.destroyed) this.resize();
      });
    }
  }

  setSelectedDomain(domainId) {
    if (!domainId || domainId === 'ALL') {
      this.selectedDomain = null;
      if (this.reticleDwell <= 0) {
        this.reticleTargetNorm = CENTER_NORM;
      }
      return;
    }
    const id = String(domainId).toUpperCase();
    this.selectedDomain = this.domainIndexMap.has(id) ? id : null;
    if (this.selectedDomain && this.reticleDwell <= 0) {
      const idx = this.domainIndexMap.get(this.selectedDomain);
      this.reticleTargetNorm = this.domains[idx].norm;
    }
  }

  setRisk(riskIndex, mode) {
    const num = Number(riskIndex);
    if (Number.isFinite(num)) {
      this.targetRisk = clamp(num, 0, 100);
    }
    if (mode) {
      const upper = String(mode).toUpperCase();
      this.mode = upper === 'AUDIT' ? 'AUDIT' : upper === 'STRICT' ? 'STRICT' : 'BALANCED';
    }
  }

  pulseEvent(evt) {
    if (!evt || this.destroyed) return;

    const kind = classifyEvent(evt);
    const hitDomains = extractDomains(evt);
    const now = this.elapsed;

    this.recentActivity = Math.min(1, this.recentActivity + (kind === 'block' ? 0.65 : kind === 'warn' ? 0.42 : 0.16));

    if (hitDomains.length > 0) {
      let primaryIdx = -1;

      for (const domId of hitDomains) {
        const idx = this.domainIndexMap.get(domId);
        if (idx === undefined) continue;
        if (primaryIdx === -1) primaryIdx = idx;

        const dom = this.domains[idx];
        const heat = this.domainHeat[idx];
        if (heat) {
          const boost = kind === 'block' ? 1.0 : kind === 'warn' ? 0.78 : 0.38;
          heat.level = Math.min(1, Math.max(heat.level * 0.65 + boost * 0.75, boost));
          if (kind === 'block' || (kind === 'warn' && heat.kind !== 'block') || heat.level <= 0.2) {
            heat.kind = kind;
          }
          heat.count += 1;
          heat.lastPulse = now;
        }

        // Inject localized energy into the risk envelope wave
        this._injectEnvelope(dom.norm, kind, kind === 'block' ? 1.0 : kind === 'warn' ? 0.74 : 0.36);

        // Spawn vertical bearing lock & hairline rings
        if (kind === 'block') {
          this.locks.push({
            norm: dom.norm,
            domainId: dom.id,
            kind: 'block',
            age: 0,
            ttl: 2.4
          });
          this.rings.push({
            norm: dom.norm,
            kind: 'block',
            age: 0,
            ttl: 1.35,
            delay: 0,
            maxRadiusScale: 1.0
          });
          this.rings.push({
            norm: dom.norm,
            kind: 'block',
            age: 0,
            ttl: 1.6,
            delay: 0.16,
            maxRadiusScale: 1.35
          });
        } else if (kind === 'warn') {
          this.locks.push({
            norm: dom.norm,
            domainId: dom.id,
            kind: 'warn',
            age: 0,
            ttl: 1.65
          });
          this.rings.push({
            norm: dom.norm,
            kind: 'warn',
            age: 0,
            ttl: 0.95,
            delay: 0,
            maxRadiusScale: 0.68
          });
        } else {
          this.rings.push({
            norm: dom.norm,
            kind: 'safe',
            age: 0,
            ttl: 0.75,
            delay: 0,
            maxRadiusScale: 0.45
          });
        }
      }

      if (primaryIdx !== -1) {
        const primary = this.domains[primaryIdx];
        this.reticleTargetNorm = primary.norm;
        this.reticleKind = kind;
        this.reticleDwell = kind === 'block' ? 3.8 : kind === 'warn' ? 2.6 : 1.4;
        this.lastSignal = {
          kind,
          verdict: String(evt.verdict || (kind === 'block' ? 'BLOCK' : kind === 'warn' ? 'WARN' : 'ALLOW')).toUpperCase(),
          domainId: primary.id,
          shortLabel: primary.shortLabel,
          norm: primary.norm,
          harness: evt.harnessName || evt.harness || '',
          action: evt.action || '',
          age: 0
        };
      }
    } else {
      // Safe/general telemetry pulse with no domain hit: calm wave ripple along horizon
      const originNorm = hashStringNorm(`${evt.harness || 'agent'}:${evt.action || ''}:${evt.seq || Math.floor(now * 10)}`);
      this._injectEnvelope(originNorm, kind, kind === 'block' ? 0.8 : kind === 'warn' ? 0.55 : 0.34);

      if (kind !== 'safe') {
        this.locks.push({
          norm: originNorm,
          domainId: '',
          kind,
          age: 0,
          ttl: kind === 'block' ? 2.0 : 1.3
        });
        this.reticleTargetNorm = originNorm;
        this.reticleKind = kind;
        this.reticleDwell = 2.0;
      } else {
        // Gentle optical acknowledgement blip at ripple point
        this.rings.push({
          norm: originNorm,
          kind: 'safe',
          age: 0,
          ttl: 0.85,
          delay: 0,
          maxRadiusScale: 0.42
        });
        if (this.reticleDwell <= 0) {
          this.reticleKind = 'safe';
          this.reticleDwell = 0.7;
        }
      }

      this.lastSignal = {
        kind,
        verdict: String(evt.verdict || 'ALLOW').toUpperCase(),
        domainId: '',
        shortLabel: evt.action ? String(evt.action).toUpperCase().slice(0, 12) : 'NOMINAL',
        norm: originNorm,
        harness: evt.harnessName || evt.harness || '',
        action: evt.action || '',
        age: 0
      };
    }

    // Cap active transient arrays so bursts never degrade 60fps
    if (this.rings.length > 36) this.rings.splice(0, this.rings.length - 36);
    if (this.locks.length > 24) this.locks.splice(0, this.locks.length - 24);

    if (this.visible) {
      this._ensureLoop();
    }
  }

  _injectEnvelope(norm, kind, strength) {
    const center = clamp(norm, 0, 1) * (ENVELOPE_BINS - 1);
    const sigma = kind === 'block' ? 2.4 : kind === 'warn' ? 3.4 : 5.2;
    const twoSigmaSq = 2 * sigma * sigma;
    const arr = kind === 'block' ? this.envBlock : kind === 'warn' ? this.envWarn : this.envSafe;
    const radius = Math.ceil(sigma * 3);
    const start = Math.max(0, Math.floor(center - radius));
    const end = Math.min(ENVELOPE_BINS - 1, Math.ceil(center + radius));

    for (let i = start; i <= end; i++) {
      const dist = i - center;
      const g = Math.exp(-(dist * dist) / twoSigmaSq) * strength;
      arr[i] = Math.min(1.15, arr[i] + g);
    }
  }

  reset() {
    this.envSafe.fill(0);
    this.envWarn.fill(0);
    this.envBlock.fill(0);
    this.rings = [];
    this.locks = [];
    this._resetDomainHeat();
    this.lastSignal = null;
    this.recentActivity = 0;
    this.riskIndex = 0;
    this.targetRisk = 0;
    this.reticleDwell = 0;
    this.reticleKind = 'idle';
    this.reticleTargetNorm = this._restTargetNorm();
  }

  resize() {
    if (!this.canvas || !this.ctx || this.destroyed) return;

    const rect = this.canvas.getBoundingClientRect();
    const w = Math.floor(rect.width);
    const h = Math.floor(rect.height);

    if (w < 2 || h < 2) {
      this.visible = false;
      this.width = 0;
      this.height = 0;
      this._stopLoop();
      return;
    }

    const dpr = Math.min(typeof window !== 'undefined' ? (window.devicePixelRatio || 1) : 1, 2.5);
    const pixelW = Math.max(1, Math.round(w * dpr));
    const pixelH = Math.max(1, Math.round(h * dpr));

    if (this.canvas.width !== pixelW || this.canvas.height !== pixelH) {
      this.canvas.width = pixelW;
      this.canvas.height = pixelH;
    }

    this.width = w;
    this.height = h;
    this.dpr = dpr;
    this.visible = true;
    this._computeLayout();

    if (typeof document === 'undefined' || !document.hidden) {
      this._ensureLoop();
    }
  }

  destroy() {
    this.destroyed = true;
    this._stopLoop();

    if (this._resizeObserver) {
      this._resizeObserver.disconnect();
      this._resizeObserver = null;
    }

    if (this.canvas) {
      this.canvas.removeEventListener('pointermove', this._onPointerMove);
      this.canvas.removeEventListener('pointerleave', this._onPointerLeave);
      this.canvas.removeEventListener('click', this._onClick);
      this.canvas.style.cursor = '';
    }

    if (typeof window !== 'undefined') {
      window.removeEventListener('resize', this._onWindowResize);
    }
    if (typeof document !== 'undefined') {
      document.removeEventListener('visibilitychange', this._onVisibilityChange);
    }

    this.ctx = null;
    this.canvas = null;
    this.onSelectDomain = null;
  }

  _restTargetNorm() {
    if (this.selectedDomain && this.domainIndexMap.has(this.selectedDomain)) {
      return this.domains[this.domainIndexMap.get(this.selectedDomain)].norm;
    }
    return CENTER_NORM;
  }

  _computeLayout() {
    const w = this.width;
    const h = this.height;
    const isDetailed = this.density === 'detailed' && h >= 122;
    const padX = Math.round(clamp(w * 0.032, 20, 44));
    const leftX = padX;
    const rightX = Math.max(leftX + 12, w - padX);
    const spanX = rightX - leftX;

    const topScaleY = isDetailed ? 33 : 12;
    const pointerY = isDetailed ? 40 : 19;
    const horizonY = Math.round(isDetailed ? h * 0.55 : h * 0.56);
    const tickY = isDetailed ? h - 34 : h - 18;

    this._layout = {
      isDetailed,
      padX,
      leftX,
      rightX,
      spanX,
      topScaleY,
      pointerY,
      horizonY,
      tickY
    };
  }

  _handleVisibilityChange() {
    if (this.destroyed) return;
    if (document.hidden) {
      this._stopLoop();
    } else if (this.visible) {
      this.lastFrameTime = 0;
      this._ensureLoop();
    }
  }

  _hitTestDomain(x, y) {
    const { leftX, rightX, spanX } = this._layout;
    if (spanX <= 0 || this.domains.length === 0) return -1;
    if (x < leftX - 10 || x > rightX + 10 || y < 0 || y > this.height) return -1;

    const norm = clamp((x - leftX) / spanX, 0, 0.999999);
    const idx = Math.floor(norm * this.domains.length);
    return idx >= 0 && idx < this.domains.length ? idx : -1;
  }

  _handlePointerMove(e) {
    if (!this.canvas || !this.visible) return;
    const rect = this.canvas.getBoundingClientRect();
    const x = e.clientX - rect.left;
    const y = e.clientY - rect.top;
    this.pointerX = x;
    this.pointerY = y;

    const idx = this._hitTestDomain(x, y);
    if (idx !== this.hoveredDomainIdx) {
      this.hoveredDomainIdx = idx;
      this.canvas.style.cursor = idx >= 0 ? 'pointer' : 'default';
    }
  }

  _handlePointerLeave() {
    this.pointerX = -1;
    this.pointerY = -1;
    this.hoveredDomainIdx = -1;
    if (this.canvas) {
      this.canvas.style.cursor = 'default';
    }
  }

  _handleClick(e) {
    if (!this.canvas || !this.visible) return;
    const rect = this.canvas.getBoundingClientRect();
    const x = e.clientX - rect.left;
    const y = e.clientY - rect.top;
    const idx = this._hitTestDomain(x, y);

    if (idx >= 0 && this.domains[idx]) {
      const dom = this.domains[idx];
      this.rings.push({
        norm: dom.norm,
        kind: 'accent',
        age: 0,
        ttl: 0.65,
        delay: 0,
        maxRadiusScale: 0.52
      });
      if (this.onSelectDomain) {
        this.onSelectDomain(dom.id);
      }
    }
  }

  _ensureLoop() {
    if (this.rafId || this.destroyed || !this.visible) return;
    if (typeof requestAnimationFrame === 'undefined') return;
    this.lastFrameTime = 0;
    this.rafId = requestAnimationFrame(this._tick);
  }

  _stopLoop() {
    if (this.rafId && typeof cancelAnimationFrame !== 'undefined') {
      cancelAnimationFrame(this.rafId);
    }
    this.rafId = 0;
  }

  _frame(ts) {
    this.rafId = 0;
    if (this.destroyed || !this.visible) return;

    const dt = this.lastFrameTime > 0 ? clamp((ts - this.lastFrameTime) / 1000, 0.001, 0.05) : 1 / 60;
    this.lastFrameTime = ts;
    this.elapsed += dt;

    this._update(dt);
    this._render();

    if (!this.destroyed && this.visible) {
      this.rafId = requestAnimationFrame(this._tick);
    }
  }

  _update(dt) {
    const theme = THEMES[this.themeName];

    // Smooth risk index
    this.riskIndex += (this.targetRisk - this.riskIndex) * Math.min(1, dt * 6);
    this.recentActivity = Math.max(0, this.recentActivity - dt * 0.22);

    if (this.lastSignal) {
      this.lastSignal.age += dt;
      if (this.lastSignal.age > 9) {
        this.lastSignal = null;
      }
    }

    // Reticle dwell & rest target
    if (this.reticleDwell > 0) {
      this.reticleDwell = Math.max(0, this.reticleDwell - dt);
      if (this.reticleDwell === 0) {
        this.reticleKind = 'idle';
        this.reticleTargetNorm = this._restTargetNorm();
      }
    } else {
      this.reticleTargetNorm = this._restTargetNorm();
    }

    // Critically damped spring for smooth sighting needle sweep
    const stiffness = 105;
    const damping = 18.5;
    const disp = this.reticleTargetNorm - this.reticleNorm;
    const accel = disp * stiffness - this.reticleVel * damping;
    this.reticleVel += accel * dt;
    this.reticleNorm = clamp(this.reticleNorm + this.reticleVel * dt, 0.01, 0.99);

    // Smooth reticle color interpolation
    const desiredRgb =
      this.reticleKind === 'block'
        ? theme.block
        : this.reticleKind === 'warn'
          ? theme.warn
          : this.reticleKind === 'safe'
            ? theme.safe
            : theme.accent;
    const colorStep = Math.min(1, dt * 7.5);
    this.reticleColor[0] = lerp(this.reticleColor[0], desiredRgb[0], colorStep);
    this.reticleColor[1] = lerp(this.reticleColor[1], desiredRgb[1], colorStep);
    this.reticleColor[2] = lerp(this.reticleColor[2], desiredRgb[2], colorStep);

    // Diffuse & decay safe pulse wave smoothly along horizon
    const safeDecay = Math.exp(-dt * 1.45);
    const warnDecay = Math.exp(-dt * 1.15);
    const blockDecay = Math.exp(-dt * 0.92);
    const diffSafe = Math.min(0.24, dt * 11);
    const diffWarn = Math.min(0.10, dt * 5);

    this._diffuseAndDecay(this.envSafe, safeDecay, diffSafe);
    this._diffuseAndDecay(this.envWarn, warnDecay, diffWarn);
    this._diffuseAndDecay(this.envBlock, blockDecay, diffWarn * 0.5);

    // Decay per-domain activity heat
    const heatDecay = Math.exp(-dt * 0.085);
    for (let i = 0; i < this.domainHeat.length; i++) {
      const h = this.domainHeat[i];
      if (h.level > 0.002) {
        h.level *= heatDecay;
        if (h.level <= 0.002) {
          h.level = 0;
          h.kind = 'safe';
        }
      }
    }

    // Advance expanding hairline rings
    for (let i = this.rings.length - 1; i >= 0; i--) {
      const r = this.rings[i];
      r.age += dt;
      if (r.age >= r.ttl + r.delay) {
        this.rings.splice(i, 1);
      }
    }

    // Advance vertical bearing locks
    for (let i = this.locks.length - 1; i >= 0; i--) {
      const l = this.locks[i];
      l.age += dt;
      if (l.age >= l.ttl) {
        this.locks.splice(i, 1);
      }
    }
  }

  _diffuseAndDecay(arr, decay, diffusion) {
    const scratch = this.envScratch;
    const n = arr.length;
    for (let i = 0; i < n; i++) {
      const cur = arr[i];
      const left = i > 0 ? arr[i - 1] : cur * 0.6;
      const right = i < n - 1 ? arr[i + 1] : cur * 0.6;
      const next = (cur + diffusion * ((left + right) * 0.5 - cur)) * decay;
      scratch[i] = next < 0.0008 ? 0 : next;
    }
    arr.set(scratch);
  }

  _normToX(norm) {
    return this._layout.leftX + clamp(norm, 0, 1) * this._layout.spanX;
  }

  _render() {
    const ctx = this.ctx;
    if (!ctx || this.width < 2 || this.height < 2) return;

    const theme = THEMES[this.themeName];
    const w = this.width;
    const h = this.height;

    ctx.save();
    ctx.scale(this.dpr, this.dpr);
    ctx.clearRect(0, 0, w, h);

    // 1. Subtle architectural instrument backdrop
    const bgGrad = ctx.createLinearGradient(0, 0, 0, h);
    bgGrad.addColorStop(0, theme.bgTop);
    bgGrad.addColorStop(1, theme.bgBot);
    ctx.fillStyle = bgGrad;
    ctx.fillRect(0, 0, w, h);

    // 2. Corner optical framing ticks & top precision scale
    this._drawCalibrationFrame(ctx, theme);

    // 3. Detailed top telemetry readout (or compact hover caption)
    this._drawTelemetryHeader(ctx, theme);

    // 4. Horizon baseline, minor degree ticks, and risk envelope curve
    this._drawHorizonAndEnvelope(ctx, theme);

    // 5. Domain optical notches (D01-D12) + hover/selected indicators
    this._drawDomainNotches(ctx, theme);

    // 6. Active bearing locks & expanding hairline rings
    this._drawLocksAndRings(ctx, theme);

    // 7. Minimalist sighting reticle / azimuth needle
    this._drawSightingReticle(ctx, theme);

    ctx.restore();
  }

  _drawCalibrationFrame(ctx, theme) {
    const { leftX, rightX, spanX, topScaleY, pointerY, horizonY, isDetailed } = this._layout;
    const w = this.width;
    const h = this.height;

    // Subtle corner surveyor brackets
    const bLen = 8;
    const inset = 6;
    ctx.strokeStyle = theme.hairline;
    ctx.lineWidth = 1;
    ctx.beginPath();
    // Top-left
    ctx.moveTo(crisp(inset), crisp(inset + bLen));
    ctx.lineTo(crisp(inset), crisp(inset));
    ctx.lineTo(crisp(inset + bLen), crisp(inset));
    // Top-right
    ctx.moveTo(crisp(w - inset - bLen), crisp(inset));
    ctx.lineTo(crisp(w - inset), crisp(inset));
    ctx.lineTo(crisp(w - inset), crisp(inset + bLen));
    // Bottom-left
    ctx.moveTo(crisp(inset), crisp(h - inset - bLen));
    ctx.lineTo(crisp(inset), crisp(h - inset));
    ctx.lineTo(crisp(inset + bLen), crisp(h - inset));
    // Bottom-right
    ctx.moveTo(crisp(w - inset - bLen), crisp(h - inset));
    ctx.lineTo(crisp(w - inset), crisp(h - inset));
    ctx.lineTo(crisp(w - inset), crisp(h - inset - bLen));
    ctx.stroke();

    // Subtle vertical meridian guide at 180°
    const midX = crisp(leftX + spanX * 0.5);
    ctx.strokeStyle = theme.hairline;
    ctx.setLineDash([2, 3]);
    ctx.beginPath();
    ctx.moveTo(midX, pointerY + 5);
    ctx.lineTo(midX, horizonY + (isDetailed ? 18 : 10));
    ctx.stroke();
    ctx.setLineDash([]);

    // Detailed mode: subtle upper & lower optical reference hairlines
    if (isDetailed) {
      const upperRefY = crisp(horizonY - 32);
      const lowerRefY = crisp(horizonY + 18);
      ctx.strokeStyle = theme.hairline;
      ctx.beginPath();
      ctx.moveTo(leftX, upperRefY);
      ctx.lineTo(rightX, upperRefY);
      ctx.moveTo(leftX, lowerRefY);
      ctx.lineTo(rightX, lowerRefY);
      ctx.stroke();
    }

    // Cardinal degree ticks & numerals (000°, 090°, 180°, 270°, 360°)
    const cardinals = [
      { norm: 0.0, label: '000°', align: 'left' },
      { norm: 0.25, label: '090°', align: 'center' },
      { norm: 0.5, label: '180°', align: 'center' },
      { norm: 0.75, label: '270°', align: 'center' },
      { norm: 1.0, label: '360°', align: 'right' }
    ];

    ctx.font = `500 9px ${FONT_MONO}`;
    ctx.textBaseline = 'middle';

    for (const c of cardinals) {
      const x = this._normToX(c.norm);
      ctx.fillStyle = theme.dim;
      ctx.textAlign = c.align;
      ctx.fillText(c.label, x, topScaleY);

      // Small calibration tick cleanly beneath the numeral
      ctx.strokeStyle = theme.hairlineStrong;
      ctx.beginPath();
      ctx.moveTo(crisp(x), pointerY);
      ctx.lineTo(crisp(x), pointerY + 4);
      ctx.stroke();
    }
  }

  _drawTelemetryHeader(ctx, theme) {
    const { leftX, rightX, isDetailed } = this._layout;
    const hovered = this.hoveredDomainIdx >= 0 ? this.domains[this.hoveredDomainIdx] : null;

    if (isDetailed) {
      const headerY = 14;
      ctx.font = `500 10px ${FONT_MONO}`;
      ctx.textBaseline = 'middle';

      // Left readout: hovered domain info OR current reticle sighting telemetry
      let leftText = '';
      let leftColor = theme.muted;

      if (hovered) {
        const owaspTag = hovered.owasp ? ` · ${hovered.owasp}` : '';
        leftText = `BRG ${formatBearingInt(hovered.norm)} · ${hovered.id} ${hovered.shortLabel} · ${hovered.name}${owaspTag}`;
        leftColor = rgba(theme.accent, 0.95);
      } else if (this.lastSignal && this.reticleDwell > 0) {
        const sig = this.lastSignal;
        const domPart = sig.domainId ? `${sig.domainId} ${sig.shortLabel}` : sig.shortLabel;
        leftText = `AZM ${formatBearing(this.reticleNorm)} · ${sig.verdict} · ${domPart}`;
        leftColor =
          sig.kind === 'block'
            ? rgba(theme.block, 0.96)
            : sig.kind === 'warn'
              ? rgba(theme.warn, 0.95)
              : rgba(theme.safe, 0.92);
      } else if (this.selectedDomain && this.domainIndexMap.has(this.selectedDomain)) {
        const dom = this.domains[this.domainIndexMap.get(this.selectedDomain)];
        leftText = `LOCK ${formatBearingInt(dom.norm)} · ${dom.id} ${dom.shortLabel} · ${dom.name}`;
        leftColor = rgba(theme.accent, 0.92);
      } else {
        const posture = this.riskIndex >= 65 ? 'INTERCEPTED' : this.riskIndex >= 25 ? 'ELEVATED' : 'NOMINAL';
        leftText = `AZM ${formatBearing(this.reticleNorm)} · ${posture}`;
        leftColor = theme.muted;
      }

      ctx.textAlign = 'left';
      ctx.fillStyle = leftColor;
      ctx.fillText(leftText, leftX, headerY);

      // Right readout: risk envelope & mode indicator
      const riskStr = String(Math.round(this.riskIndex)).padStart(2, '0');
      const rightText = `RISK ${riskStr} · ${this.mode}`;
      ctx.textAlign = 'right';
      ctx.fillStyle =
        this.riskIndex >= 65
          ? rgba(theme.block, 0.92)
          : this.riskIndex >= 25
            ? rgba(theme.warn, 0.9)
            : theme.dim;
      ctx.fillText(rightText, rightX, headerY);
    } else if (hovered) {
      // Compact mode: crisp floating bearing callout pill on hover (never clips edges)
      const label = `${formatBearingInt(hovered.norm)} · ${hovered.id} ${hovered.shortLabel} · ${hovered.name}`;
      ctx.font = `500 9.5px ${FONT_MONO}`;
      const metrics = ctx.measureText(label);
      const padH = 7;
      const boxW = Math.min(this.width - 24, metrics.width + padH * 2);
      const boxH = 16;
      const idealX = this._normToX(hovered.norm) - boxW / 2;
      const boxX = clamp(idealX, 12, this.width - boxW - 12);
      const boxY = 5;

      ctx.fillStyle = theme.pillBg;
      ctx.strokeStyle = rgba(theme.accent, 0.45);
      ctx.lineWidth = 1;
      this._roundRect(ctx, boxX, boxY, boxW, boxH, 3);
      ctx.fill();
      ctx.stroke();

      ctx.fillStyle = theme.ink;
      ctx.textAlign = 'left';
      ctx.textBaseline = 'middle';
      ctx.save();
      ctx.beginPath();
      ctx.rect(boxX + padH - 1, boxY, boxW - padH * 2 + 2, boxH);
      ctx.clip();
      ctx.fillText(label, boxX + padH, boxY + boxH / 2 + 0.5);
      ctx.restore();
    }
  }

  _drawHorizonAndEnvelope(ctx, theme) {
    const { leftX, rightX, spanX, horizonY, isDetailed } = this._layout;
    const maxAmp = isDetailed ? 34 : 21;

    // 1. Quiet calibrated horizon baseline
    ctx.strokeStyle = theme.horizonLine;
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.moveTo(leftX, crisp(horizonY));
    ctx.lineTo(rightX, crisp(horizonY));
    ctx.stroke();

    // 2. Fine degree ticks (every 5° -> 72 ticks, accented every 30° / 90°)
    ctx.beginPath();
    for (let i = 0; i <= 72; i++) {
      const norm = i / 72;
      const x = crisp(leftX + norm * spanX);
      const isCardinal = i % 18 === 0;
      const isSectorEdge = i % 6 === 0;
      const tickTop = isCardinal ? 6 : isSectorEdge ? 4 : 2;
      const tickBot = isCardinal ? 6 : isSectorEdge ? 3 : 2;
      ctx.moveTo(x, horizonY - tickTop);
      ctx.lineTo(x, horizonY + tickBot);
    }
    ctx.strokeStyle = theme.gridTick;
    ctx.lineWidth = 1;
    ctx.stroke();

    // 3. Risk envelope / trailing pulse wave
    const riskFactor = this.riskIndex / 100;
    const breathAmp = (isDetailed ? 1.5 : 1.0) + riskFactor * (isDetailed ? 2.2 : 1.4);
    const t = this.elapsed;

    // Build point arrays
    const xs = new Float32Array(ENVELOPE_BINS);
    const ys = new Float32Array(ENVELOPE_BINS);
    let peakWarn = 0;
    let peakBlock = 0;
    let peakSafe = 0;

    for (let i = 0; i < ENVELOPE_BINS; i++) {
      const norm = i / (ENVELOPE_BINS - 1);
      xs[i] = leftX + norm * spanX;

      const s = this.envSafe[i];
      const wv = this.envWarn[i];
      const b = this.envBlock[i];

      if (s > peakSafe) peakSafe = s;
      if (wv > peakWarn) peakWarn = wv;
      if (b > peakBlock) peakBlock = b;

      // Subtle living optical micro-breath damped at left/right edges
      const edgeTaper = Math.sin(norm * Math.PI);
      const ambient =
        (Math.sin(norm * Math.PI * 6 - t * 1.15) * 0.55 +
          Math.sin(norm * Math.PI * 13 + t * 0.72) * 0.45) *
        breathAmp *
        edgeTaper;

      const energy = Math.min(1.1, s * 0.55 + wv * 0.85 + b * 1.05);
      const lift = energy * maxAmp + Math.max(0, ambient) * 0.75 + ambient * 0.25;
      ys[i] = horizonY - lift;
    }

    // Determine overall envelope stroke & fill tint smoothly
    let strokeRgb = mixRgb(theme.slateWave, theme.safe, clamp(0.35 + peakSafe * 0.65, 0, 1));
    if (peakWarn > 0.04) {
      strokeRgb = mixRgb(strokeRgb, theme.warn, clamp(peakWarn * 1.1, 0, 1));
    }
    if (peakBlock > 0.04) {
      strokeRgb = mixRgb(strokeRgb, theme.block, clamp(peakBlock * 1.25, 0, 1));
    }
    if (riskFactor > 0.25 && peakBlock < 0.05 && peakWarn < 0.05) {
      const postureRgb = riskFactor >= 0.65 ? theme.block : theme.warn;
      strokeRgb = mixRgb(strokeRgb, postureRgb, (riskFactor - 0.25) * 0.45);
    }

    // Soft vertical gradient fill under the envelope curve
    const fillGrad = ctx.createLinearGradient(0, horizonY - maxAmp, 0, horizonY);
    const activeBoost = clamp(peakSafe * 0.4 + peakWarn * 0.7 + peakBlock * 0.9, 0, 1);
    fillGrad.addColorStop(0, rgba(strokeRgb, theme.fillAlpha + activeBoost * 0.14));
    fillGrad.addColorStop(1, rgba(strokeRgb, 0.01));

    ctx.beginPath();
    ctx.moveTo(xs[0], horizonY);
    ctx.lineTo(xs[0], ys[0]);
    for (let i = 1; i < ENVELOPE_BINS - 1; i++) {
      const mx = (xs[i] + xs[i + 1]) * 0.5;
      const my = (ys[i] + ys[i + 1]) * 0.5;
      ctx.quadraticCurveTo(xs[i], ys[i], mx, my);
    }
    ctx.lineTo(xs[ENVELOPE_BINS - 1], ys[ENVELOPE_BINS - 1]);
    ctx.lineTo(xs[ENVELOPE_BINS - 1], horizonY);
    ctx.closePath();
    ctx.fillStyle = fillGrad;
    ctx.fill();

    // Crisp envelope horizon curve stroke
    ctx.beginPath();
    ctx.moveTo(xs[0], ys[0]);
    for (let i = 1; i < ENVELOPE_BINS - 1; i++) {
      const mx = (xs[i] + xs[i + 1]) * 0.5;
      const my = (ys[i] + ys[i + 1]) * 0.5;
      ctx.quadraticCurveTo(xs[i], ys[i], mx, my);
    }
    ctx.lineTo(xs[ENVELOPE_BINS - 1], ys[ENVELOPE_BINS - 1]);
    ctx.strokeStyle = rgba(strokeRgb, 0.46 + activeBoost * 0.48);
    ctx.lineWidth = 1.25;
    ctx.stroke();

    // Localized warn/block highlight overlays so multi-domain bursts keep individual colors crisp
    if (peakWarn > 0.05) {
      this._drawPartialWaveHighlight(ctx, xs, this.envWarn, horizonY, maxAmp * 0.88, theme.warn, 1.4);
    }
    if (peakBlock > 0.05) {
      this._drawPartialWaveHighlight(ctx, xs, this.envBlock, horizonY, maxAmp * 1.02, theme.block, 1.6);
    }

    // Detailed mode: subtle optical reflection echo beneath the horizon
    if (isDetailed && activeBoost > 0.04) {
      ctx.beginPath();
      for (let i = 0; i < ENVELOPE_BINS; i++) {
        const echoY = horizonY + (horizonY - ys[i]) * 0.28;
        if (i === 0) ctx.moveTo(xs[i], echoY);
        else ctx.lineTo(xs[i], echoY);
      }
      ctx.strokeStyle = rgba(strokeRgb, 0.16 + activeBoost * 0.14);
      ctx.lineWidth = 1;
      ctx.stroke();
    }
  }

  _drawPartialWaveHighlight(ctx, xs, energyArr, horizonY, scaleAmp, rgb, lineWidth) {
    let drawing = false;
    ctx.strokeStyle = rgba(rgb, 0.92);
    ctx.lineWidth = lineWidth;
    ctx.beginPath();

    for (let i = 0; i < energyArr.length; i++) {
      const val = energyArr[i];
      if (val > 0.035) {
        const y = horizonY - Math.min(1.1, val) * scaleAmp;
        if (!drawing) {
          ctx.moveTo(xs[i], y);
          drawing = true;
        } else {
          ctx.lineTo(xs[i], y);
        }
      } else if (drawing) {
        drawing = false;
      }
    }
    ctx.stroke();
  }

  _drawDomainNotches(ctx, theme) {
    const { spanX, horizonY, tickY, isDetailed } = this._layout;
    const count = this.domains.length;
    if (count === 0) return;

    const sectorW = spanX / count;
    const showShortLabels = isDetailed && sectorW >= 46;
    const compactFont = sectorW < 38 ? 8.5 : 9.5;

    for (let i = 0; i < count; i++) {
      const dom = this.domains[i];
      const heat = this.domainHeat[i] || { level: 0, kind: 'safe' };
      const x = this._normToX(dom.norm);
      const cx = crisp(x);
      const isSelected = this.selectedDomain === dom.id;
      const isHovered = this.hoveredDomainIdx === i;

      // Color for active heat / selection
      const heatRgb =
        heat.kind === 'block'
          ? theme.block
          : heat.kind === 'warn'
            ? theme.warn
            : theme.safe;

      // Subtle sector highlight backdrop when hovered or selected
      if (isSelected || isHovered) {
        const halfW = Math.max(14, Math.min(sectorW * 0.44, 34));
        const boxTop = horizonY + 5;
        const boxBot = this.height - 6;
        ctx.fillStyle = rgba(theme.accent, isSelected ? 0.10 : 0.06);
        this._roundRect(ctx, x - halfW, boxTop, halfW * 2, Math.max(14, boxBot - boxTop), 3);
        ctx.fill();

        if (isSelected) {
          // Crisp optical underline marker for selected domain filter
          ctx.fillStyle = rgba(theme.accent, 0.92);
          ctx.fillRect(x - halfW + 4, boxBot - 2, halfW * 2 - 8, 2);
        }
      }

      // Optical notch on the horizon baseline
      const notchTop = horizonY - (isSelected || isHovered ? 5 : 3);
      const notchBot = horizonY + (isSelected || isHovered ? 7 : 5);
      ctx.strokeStyle = isSelected || isHovered
        ? rgba(theme.accent, 0.95)
        : heat.level > 0.12
          ? rgba(heatRgb, 0.45 + heat.level * 0.5)
          : theme.hairlineStrong;
      ctx.lineWidth = isSelected || isHovered ? 1.5 : 1;
      ctx.beginPath();
      ctx.moveTo(cx, notchTop);
      ctx.lineTo(cx, notchBot);
      ctx.stroke();

      // Recent activity whisker rising delicately from the domain notch
      if (heat.level > 0.04) {
        const whiskerH = (isDetailed ? 14 : 9) * heat.level;
        ctx.strokeStyle = rgba(heatRgb, 0.35 + heat.level * 0.55);
        ctx.lineWidth = 1.5;
        ctx.beginPath();
        ctx.moveTo(cx, horizonY - 4);
        ctx.lineTo(cx, horizonY - 4 - whiskerH);
        ctx.stroke();

        // Tiny optical jewel dot at notch intersection
        ctx.fillStyle = rgba(heatRgb, 0.6 + heat.level * 0.4);
        ctx.beginPath();
        ctx.arc(x, horizonY, 2, 0, Math.PI * 2);
        ctx.fill();
      }

      // Domain ID label (D01 - D12)
      ctx.font = `${isSelected || isHovered ? '600' : '500'} ${compactFont}px ${FONT_MONO}`;
      ctx.textAlign = 'center';
      ctx.textBaseline = 'middle';
      ctx.fillStyle = isSelected || isHovered
        ? rgba(theme.accent, 1)
        : heat.level > 0.25
          ? rgba(heatRgb, 0.95)
          : theme.muted;
      ctx.fillText(dom.id, x, tickY);

      // Detailed density: clean short label beneath D01-D12
      if (showShortLabels) {
        ctx.font = `500 8.5px ${FONT_SANS}`;
        ctx.fillStyle = isSelected || isHovered ? theme.ink : theme.dim;
        ctx.fillText(dom.shortLabel, x, tickY + 14);
      }
    }
  }

  _drawLocksAndRings(ctx, theme) {
    const { pointerY, horizonY, tickY, isDetailed } = this._layout;

    // 1. Vertical bearing locks (crisp amber blip or sharp vermilion bearing lock)
    for (const lock of this.locks) {
      const p = clamp(lock.age / lock.ttl, 0, 1);
      // Fast attack, smooth optical decay
      const alpha = p < 0.08 ? p / 0.08 : Math.pow(1 - (p - 0.08) / 0.92, 1.45);
      if (alpha <= 0.01) continue;

      const x = this._normToX(lock.norm);
      const cx = crisp(x);
      const rgb = lock.kind === 'block' ? theme.block : theme.warn;

      if (lock.kind === 'block') {
        // Sharp full-height vermilion vertical bearing lock
        const topY = pointerY + 1;
        const botY = tickY - 10;
        ctx.strokeStyle = rgba(rgb, alpha * 0.88);
        ctx.lineWidth = 1.25;
        ctx.beginPath();
        ctx.moveTo(cx, topY);
        ctx.lineTo(cx, botY);
        ctx.stroke();

        // Top & bottom caliper ticks
        ctx.beginPath();
        ctx.moveTo(x - 4, crisp(topY));
        ctx.lineTo(x + 4, crisp(topY));
        ctx.moveTo(x - 4, crisp(botY));
        ctx.lineTo(x + 4, crisp(botY));
        ctx.stroke();

        // Precision diamond aperture lock at horizon intersection
        const d = 4.5 + (1 - alpha) * 1.5;
        ctx.fillStyle = rgba(rgb, alpha * 0.22);
        ctx.strokeStyle = rgba(rgb, alpha);
        ctx.lineWidth = 1.25;
        ctx.beginPath();
        ctx.moveTo(x, horizonY - d);
        ctx.lineTo(x + d, horizonY);
        ctx.lineTo(x, horizonY + d);
        ctx.lineTo(x - d, horizonY);
        ctx.closePath();
        ctx.fill();
        ctx.stroke();
      } else {
        // Crisp amber vertical blip centered around horizon
        const hSpan = isDetailed ? 26 : 16;
        ctx.strokeStyle = rgba(rgb, alpha * 0.9);
        ctx.lineWidth = 1.5;
        ctx.beginPath();
        ctx.moveTo(cx, horizonY - hSpan);
        ctx.lineTo(cx, horizonY + hSpan * 0.45);
        ctx.stroke();

        ctx.fillStyle = rgba(rgb, alpha);
        ctx.beginPath();
        ctx.arc(x, horizonY, 2.5, 0, Math.PI * 2);
        ctx.fill();
      }
    }

    // 2. Expanding subtle hairline rings
    const baseMaxR = isDetailed ? 38 : 25;
    for (const ring of this.rings) {
      const localAge = ring.age - ring.delay;
      if (localAge <= 0) continue;
      const p = clamp(localAge / ring.ttl, 0, 1);
      // Cubic ease-out expansion
      const eased = 1 - Math.pow(1 - p, 3);
      const alpha = Math.pow(1 - p, 1.5);
      if (alpha <= 0.01) continue;

      const x = this._normToX(ring.norm);
      const r = 4 + eased * baseMaxR * ring.maxRadiusScale;
      const rgb =
        ring.kind === 'block'
          ? theme.block
          : ring.kind === 'warn'
            ? theme.warn
            : ring.kind === 'accent'
              ? theme.accent
              : theme.safe;

      ctx.strokeStyle = rgba(rgb, alpha * (ring.kind === 'block' ? 0.82 : 0.62));
      ctx.lineWidth = ring.kind === 'block' ? 1.0 : 0.85;
      ctx.beginPath();
      ctx.arc(x, horizonY, r, 0, Math.PI * 2);
      ctx.stroke();
    }
  }

  _drawSightingReticle(ctx, theme) {
    const { pointerY, horizonY, tickY, isDetailed } = this._layout;
    const x = this._normToX(this.reticleNorm);
    const cx = crisp(x);
    const rgb = this.reticleColor;
    const isActive = this.reticleDwell > 0 || Math.abs(this.reticleVel) > 0.008;

    const topY = pointerY;
    const botY = tickY - 10;
    const radius = isDetailed ? 8.5 : 6.5;

    // Fine vertical sighting hairline (broken cleanly around reticle ring)
    ctx.strokeStyle = rgba(rgb, isActive ? 0.72 : 0.42);
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.moveTo(cx, topY + 4);
    ctx.lineTo(cx, horizonY - radius - 2);
    ctx.moveTo(cx, horizonY + radius + 2);
    ctx.lineTo(cx, botY);
    ctx.stroke();

    // Precision circular optical reticle with cardinal crosshair breaks
    ctx.strokeStyle = rgba(rgb, isActive ? 0.96 : 0.78);
    ctx.lineWidth = 1.25;
    ctx.beginPath();
    ctx.arc(x, horizonY, radius, 0, Math.PI * 2);
    ctx.stroke();

    // 4-way optical stadia ticks outside the ring
    const tickIn = radius - 1.5;
    const tickOut = radius + 3.5;
    ctx.strokeStyle = rgba(rgb, isActive ? 0.92 : 0.65);
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.moveTo(x - tickOut, crisp(horizonY));
    ctx.lineTo(x - tickIn, crisp(horizonY));
    ctx.moveTo(x + tickIn, crisp(horizonY));
    ctx.lineTo(x + tickOut, crisp(horizonY));
    ctx.moveTo(cx, horizonY - tickOut);
    ctx.lineTo(cx, horizonY - tickIn);
    ctx.moveTo(cx, horizonY + tickIn);
    ctx.lineTo(cx, horizonY + tickOut);
    ctx.stroke();

    // Center optical point
    ctx.fillStyle = rgba(rgb, 1);
    ctx.beginPath();
    ctx.arc(x, horizonY, 1.6, 0, Math.PI * 2);
    ctx.fill();

    // Downward vernier pointer at upper scale
    ctx.fillStyle = rgba(rgb, isActive ? 0.95 : 0.75);
    ctx.beginPath();
    ctx.moveTo(x, topY + 5);
    ctx.lineTo(x - 3.5, topY);
    ctx.lineTo(x + 3.5, topY);
    ctx.closePath();
    ctx.fill();

    // Subtle floating bearing readout beside the needle head when active (compact mode, when not hovering)
    if (!isDetailed && this.hoveredDomainIdx < 0 && (isActive || this.selectedDomain)) {
      const text = formatBearingInt(this.reticleNorm);
      const flipLeft = x > this.width - 70;
      ctx.font = `600 9px ${FONT_MONO}`;
      ctx.textBaseline = 'middle';
      ctx.textAlign = flipLeft ? 'right' : 'left';
      ctx.fillStyle = rgba(rgb, 0.92);
      ctx.fillText(text, flipLeft ? x - 7 : x + 7, topY + 3);
    }
  }

  _roundRect(ctx, x, y, w, h, r) {
    const radius = Math.min(r, w / 2, h / 2);
    ctx.beginPath();
    ctx.moveTo(x + radius, y);
    ctx.arcTo(x + w, y, x + w, y + h, radius);
    ctx.arcTo(x + w, y + h, x, y + h, radius);
    ctx.arcTo(x, y + h, x, y, radius);
    ctx.arcTo(x, y, x + w, y, radius);
    ctx.closePath();
  }
}
