# Azimane Design System (`DESIGN.md`)

## 1. Visual Theme & Atmosphere

Azimane is a local-first AI agent runtime security workbench modeled on an **azimuthal sighting instrument**—a calibrated surveyor's horizon built for calm, continuous situational awareness and rapid forensic inspection.

- **Aesthetic Posture**: Calm, authoritative, precision-engineered. Information density earns its space through progressive disclosure rather than competing visual spectacles.
- **Tactile Language**: Crisp `1px` hairline borders, subtle tonal surface elevation steps, tabular numeric readouts, and restraint in chromatic accents. Color carries semantic meaning exclusively: optical cyan/blue marks active instrument focus and selection; emerald signals nominal health; amber signals elevated posture or audit caution; vermilion signals intercepted threats and policy blocks.
- **Zero External Dependencies**: 100% offline-first. All typography uses native OS system font stacks; all visual indicators use pure CSS geometry, inline SVG, and HiDPI HTML5 2D canvas.

---

## 2. Color Palette & Semantic Tokens

Azimane ships with two first-class calibrated themes controlled via `<html data-theme="dark">` (default) and `<html data-theme="light">`.

### 2.1 Dark Theme — Obsidian Slate (`html[data-theme="dark"]`)

Designed for low-glare continuous monitoring with high legibility and deep tonal separation.

| Semantic Role | CSS Token | Hex / Value | Usage |
| :--- | :--- | :--- | :--- |
| Canvas Background | `--az-bg` | `#0B0D11` | Primary viewport backdrop |
| Primary Surface | `--az-surface` | `#11151D` | Header, instrument card, feed panel, drawers, modals |
| Elevated Surface | `--az-elevated` | `#171C27` | Controls, chips, inline expanded detail, sub-cards |
| Hover Surface | `--az-hover` | `#1D2433` | Interactive row and button hover state |
| Hairline Border | `--az-hairline` | `#232A38` | Structural dividers, card edges, row separators |
| Strong Border | `--az-border-strong` | `#323C50` | Active borders, modal edges, input focus base |
| Primary Ink | `--az-ink` | `#EEF2F8` | Headings, primary telemetry values, commands |
| Secondary Ink | `--az-ink-secondary` | `#B8C2D4` | Body prose, event summaries, metadata |
| Muted Ink | `--az-muted` | `#8A94A6` | Labels, timestamps, units, secondary captions |
| Optical Cyan (Accent) | `--az-accent` | `#38BDF8` | Primary CTA, active selection, focus ring, reticle |
| Nominal Emerald | `--az-nominal` | `#22C58B` | Nominal posture, `ALLOW` verdict, verified state |
| Amber Warn | `--az-warn` | `#F59E0B` | Elevated posture, `WARN` verdict, `AUDIT` mode, taint |
| Vermilion Block | `--az-block` | `#EF4444` | Intercepted posture, `BLOCK` verdict, critical threat |
| Code Surface | `--az-code-bg` | `#080A0E` | Forensic payloads, CLI snippets, JSON blocks |

### 2.2 Light Theme — Daylight Paper (`html[data-theme="light"]`)

Designed for bright office lighting, daylight code reviews, and print-like forensic legibility.

| Semantic Role | CSS Token | Hex / Value | Usage |
| :--- | :--- | :--- | :--- |
| Canvas Background | `--az-bg` | `#F6F8FB` | Primary viewport backdrop |
| Primary Surface | `--az-surface` | `#FFFFFF` | Header, instrument card, feed panel, drawers, modals |
| Elevated Surface | `--az-elevated` | `#EEF2F7` | Controls, chips, inline expanded detail, sub-cards |
| Hover Surface | `--az-hover` | `#E4EAF2` | Interactive row and button hover state |
| Hairline Border | `--az-hairline` | `#DCE3EE` | Structural dividers, card edges, row separators |
| Strong Border | `--az-border-strong` | `#C2CEE0` | Active borders, modal edges, input focus base |
| Primary Ink | `--az-ink` | `#0F172A` | Headings, primary telemetry values, commands |
| Secondary Ink | `--az-ink-secondary` | `#334155` | Body prose, event summaries, metadata |
| Muted Ink | `--az-muted` | `#5A6577` | Labels, timestamps, units, secondary captions |
| Optical Blue (Accent) | `--az-accent` | `#0284C7` | Primary CTA, active selection, focus ring, reticle |
| Nominal Emerald | `--az-nominal` | `#059669` | Nominal posture, `ALLOW` verdict, verified state |
| Amber Warn | `--az-warn` | `#D97706` | Elevated posture, `WARN` verdict, `AUDIT` mode, taint |
| Vermilion Block | `--az-block` | `#DC2626` | Intercepted posture, `BLOCK` verdict, critical threat |
| Code Surface | `--az-code-bg` | `#F1F5F9` | Forensic payloads, CLI snippets, JSON blocks |

### 2.3 Contrast & Chromatic Restraint

- Primary ink on surface exceeds WCAG AAA (`> 13:1` in both themes).
- Muted ink maintains WCAG AA readability (`>= 4.8:1` on primary surfaces).
- Semantic status tints (`--az-*-soft`) remain at `10%–14%` opacity so badges, findings, and row highlights guide the eye without visual fatigue.

---

## 3. Typography Rules

All typography relies strictly on **offline native system stacks**—never external font CDNs.

```css
--az-font-sans: -apple-system, BlinkMacSystemFont, "Segoe UI", "Inter", system-ui, Roboto, "Helvetica Neue", Arial, sans-serif;
--az-font-mono: "Cascadia Code", "SFMono-Regular", "JetBrains Mono", Consolas, ui-monospace, Menlo, Monaco, monospace;
```

### 3.1 Modular Scale & Usage

| Role | Size | Line Height | Weight | Font & Tracking |
| :--- | :--- | :--- | :--- | :--- |
| Brand Wordmark | `14px` | `1.2` | `700` | Sans, `0.06em` uppercase |
| Modal / Drawer Title | `16px` | `1.3` | `650` | Sans, `-0.01em` |
| Section Kicker / Micro Label | `10px` | `1.2` | `600` | Mono, `0.10em` uppercase |
| Inline KPI Value | `13px` | `1.1` | `650` | Mono, `tabular-nums` |
| Event Summary & Body | `12.5px` | `1.45` | `450` | Sans (commands in Mono `12px`) |
| Controls & Chips | `11.5px` | `1.2` | `550` | Sans / Mono for codes |
| Forensic Code & Timestamps | `11.5px` | `1.5` | `400` | Mono, `tabular-nums` |

- **Tabular Numerals**: Every timestamp, latency reading, risk score, bearing degree, and domain hit counter uses `font-variant-numeric: tabular-nums` to prevent horizontal jitter during live SSE updates.

---

## 4. Spacing Grid & Layout Architecture

Azimane uses a `4px` base spatial unit with a disciplined `8 / 12 / 16 / 20px` rhythm.

- **Shell (`.az-shell`)**: Full-viewport vertical flex frame (`100vh`) with internal scrolling confined strictly to the event ledger (`.az-event-list`) and modal/drawer bodies. No double scrollbars.
- **Header (`.az-header`)**: Single `56px` instrument bar housing:
  1. Left: `.az-brand` (reticle mark, wordmark, `.az-posture-pill`, `.az-mode-pill`)
  2. Center: `.az-kpi-inline` (compact inline telemetry readouts separated by hairlines)
  3. Right: `.az-header-actions` (density switch, theme switch, utility actions)
- **Main Stage (`.az-main`)**: Centered workspace (`max-width: 1560px`, `padding: 14px 20px 16px`, `gap: 12px`) structured vertically into three clear strata:
  1. **Azimuthal Sightline Card (`.az-instrument-card`)**: Calm horizontal precision instrument with `.az-instrument-head` and `.az-sightline-canvas`.
  2. **Telemetry Band (`.az-telemetry-band`)**: Progressive disclosure zone containing the 12-domain OWASP matrix (`.az-domain-grid`) and red-team/probe control strip (`.az-control-strip`).
  3. **Live Event Ledger (`.az-feed-panel`)**: Flex-1 panel combining `.az-filter-bar` (harness chips, severity filter, search input) and `.az-event-list`.
- **Responsive Breakpoints**:
  - `>= 1280px` (1440×900 primary target): Full single-row header, 6×2 domain matrix, spacious inline KPI strip.
  - `1024px–1279px` (1024px+ laptops): Header tightens padding and gap gracefully; KPI labels condense cleanly; 6×2 domain matrix remains legible without truncation clipping.
  - `< 1024px`: Header wraps cleanly into two orderly rows; domain matrix shifts to 4×3 (and 2×6 below `640px`).

---

## 5. Progressive Disclosure & Density Contract

Progressive disclosure is the core ergonomic invariant of Azimane, controlled via `<body data-density="compact">` (default) and `<body data-density="detailed">`.

| Surface / Capability | Compact Density (Default) | Detailed Density (`D` hotkey) |
| :--- | :--- | :--- |
| Top Header | Calm brand, posture, mode, inline KPIs, key controls | Same calm anchor (no layout jump) |
| Sightline Instrument | `96px` horizon ribbon (or collapsed to 1-line strip via `.is-collapsed`) | `156px` expanded bearing & envelope readout |
| Telemetry Band (`.az-telemetry-band`) | Hidden cleanly (`display: none`, zero dead whitespace) | Smoothly revealed (`220ms` ease-out) with 12-domain matrix & simulator/probe controls |
| Event Ledger (`.az-event-list`) | Maximum vertical real estate for calm, scannable rows | Shares workspace proportionally below telemetry band |
| Event Inspection | Click row → smooth inline expansion (`.az-event-detail-inline`) → optional full Forensic Drawer | Same two-stage progressive forensic flow |

---

## 6. Component Specifications

### 6.1 Pills & Status Indicators
- **Posture Pill (`.az-posture-pill`)**: Leading `6px` status dot + crisp label.
  - `.nominal`: Emerald tint, calm resting state.
  - `.elevated`: Amber tint, active warning/taint state.
  - `.intercepted`: Vermilion tint, active block/high-risk state.
- **Mode Pill (`.az-mode-pill`)**:
  - `.enforce`: Optical accent tint—authoritative active guard without false-alarm red noise.
  - `.audit`: Amber tint—clearly signals passive observation mode.
- **Verdict Badge (`.az-verdict-badge`)**: Fixed-width monospace pill (`56px` min) with `.ALLOW` (emerald), `.WARN` (amber), and `.BLOCK` (vermilion).

### 6.2 Controls & Inputs
- **Buttons (`.az-btn`)**: `30px` height, `6px` radius, `1px` hairline border, subtle `140ms` transitions. Variants: `.primary` (optical accent fill), `.subtle` (borderless ghost), `.danger` (vermilion outline/tint), `.active` (selected toggle state).
- **Selects (`.az-select`) & Search (`.az-search-input`)**: Unified `30px` height, `6px` radius, `2px` optical-accent focus ring on `:focus-visible`.

### 6.3 Azimuthal Sightline Instrument
- `.az-instrument-card` houses `.az-instrument-head` and `.az-sightline-canvas`.
- Adding `.is-collapsed` hides the canvas cleanly and collapses the card into a `38px` single-line telemetry bar for distraction-free log monitoring.

### 6.4 12-Domain OWASP Matrix (`.az-domain-grid`)
- `6 × 2` grid of `.az-domain-tile` buttons (`D01`–`D12`).
- Each tile displays domain code, hit count, concise domain title, and a `3px` horizontal meter (`.az-domain-bar` / `.az-domain-bar-fill`).
- `.hot` marks domains with active findings (vermilion fill and subtle border highlight); `.selected` applies an optical accent frame to filter the ledger.

### 6.5 Expandable Event Ledger & Forensic Overlays
- **Event Row (`.az-event-row`)**: `3px` left severity rail (`.sev-SAFE`, `.sev-LOW`, `.sev-MEDIUM`, `.sev-HIGH`, `.sev-CRITICAL`). Clicking `.az-event-summary-line` toggles `.is-expanded`, revealing `.az-event-detail-inline` with OWASP tags, matched rules, target snippet, 1-click Allowlist actions, and the drawer trigger.
- **Forensic Drawer (`.az-drawer-overlay` / `.az-drawer`)**: Right-aligned `520px` slide-over inspector with sticky header, scrollable forensic cards (`.az-finding-card`, `.az-code-box`), and crisp backdrop blur.
- **Modals (`.az-modal-overlay` / `.az-modal` / `.az-wizard-modal` / `.az-auth-modal`)**: Centered precision dialogs with `.az-tabs` / `.az-tab-btn`, `.az-policy-row` allowlist items, `.az-harness-card` onboarding adapters, `.az-handshake-box` live verification panel, and `.az-danger-zone` lossless restore callout.

---

## 7. Motion & Accessibility Guardrails

- **Motion**: Fast, damped mechanical transitions (`140ms–220ms`, `cubic-bezier(0.22, 1, 0.36, 1)`). Respects `@media (prefers-reduced-motion: reduce)`.
- **Focus Visibility**: Every interactive control exposes a crisp `2px` optical-accent `:focus-visible` outline.
- **Scrollbars**: Custom slim `6px` hair-thin scrollbars themed cleanly for both Obsidian Slate and Daylight Paper.
- **Anti-Patterns Prohibited**: No external font CDNs, no neon drop-shadow halos, no decorative scanning animations, no competing multi-view chrome.
