# Deploying Azimane Official Website to Cloudflare Workers (`azimane.dev`)

This folder (`website/`) uses **Cloudflare Workers with Static Assets** (`wrangler.jsonc` + `worker.js` + `static/`).

## 1. Local Preview

```bash
python -m http.server 3000 --directory website/static
```

Open `http://127.0.0.1:3000`.

## 2. Cloudflare Workers Git Integration

1. In Cloudflare Dashboard → **Workers & Pages** → select your `azimane` Worker (connected to `azimane-dev/azimane`).
2. Under **Settings → Build**:
   - **Root directory**: `website`
   - **Build command**: *(empty)*
   - **Deploy command**: `npx wrangler deploy`
3. Push to `main` — Wrangler automatically deploys `worker.js` + `static/`.

## 3. Bind Custom Domain (`azimane.dev`)

1. Open the `azimane` Worker → **Settings → Domains & Routes → + Add → Custom Domain**.
2. Enter `azimane.dev` (and optionally `www.azimane.dev`).
3. Cloudflare automatically configures DNS & SSL.

## 4. Phase 0 Operations: Waitlist Alerts, Funnel Metrics & Email Routing

### 4.1 Real-Time Waitlist Notifications (Discord / Slack)

`WAITLIST_KV` is already bound in `wrangler.jsonc`. To also send instant alerts to Discord or Slack on every waitlist submission:

1. Open Worker **Settings → Variables and Secrets → + Add** (type: **Secret**).
2. Name: `WAITLIST_WEBHOOK_URL`, Value: your Discord/Slack Webhook URL.
3. Save & redeploy.

### 4.2 Private Admin Funnel Summary (`GET /api/admin/summary`)

`worker.js` records zero-cookie, zero-PII daily aggregate counts (`page_view`, `copy_install`, `select_pro`, `select_team`, `waitlist_submit_*`, etc.) inside `WAITLIST_KV`.

To inspect waitlist breakdowns (by plan, harness, UTM `source`) and the last 14 days of funnel metrics:

1. Generate a high-entropy secret token (e.g. `openssl rand -hex 32`).
2. Open Worker **Settings → Variables and Secrets → + Add** (type: **Secret**):
   - Name: `ADMIN_METRICS_TOKEN`
   - Value: your generated secret token
3. Save & redeploy, then query from your terminal:

```bash
curl -s -H "Authorization: Bearer <YOUR_ADMIN_METRICS_TOKEN>" https://azimane.dev/api/admin/summary | jq .
```

> Without `ADMIN_METRICS_TOKEN` configured, `/api/admin/summary` returns `404 Not found`.

### 4.3 Email Routing (`hi@azimane.dev` & `security@azimane.dev`)

1. In Cloudflare Dashboard → `azimane.dev` → **Email → Email Routing**.
2. Create custom addresses `hi@azimane.dev` and `security@azimane.dev` forwarding to your founder inbox.
3. Verify outbound sending (SPF/DKIM) via your mail provider (e.g. Google Workspace, Zoho Mail, or Resend) so you can reply from `hi@azimane.dev`.

### 4.4 Optional Cloudflare Web Analytics (Zero-Cookie)

If you also want aggregate referral/country dashboards in Cloudflare:
- Enable **Cloudflare Web Analytics** (Automatic setup via Cloudflare Proxy on `azimane.dev`, no external `<script>` needed in static HTML, preserving strict `CSP: script-src 'self'`).

## 5. Pre-MoR (Polar.sh / Paddle) Submission Checklist

Before submitting `azimane.dev` for Merchant of Record onboarding:
- [ ] Open `website/static/terms.html` and replace both `<!-- TODO(BEFORE_MOR_SUBMIT): ... -->` comments with your legal entity / sole proprietor name, business address, and governing jurisdiction.
- [ ] Confirm `hi@azimane.dev` and `security@azimane.dev` can both send and receive mail.
- [ ] Confirm `privacy.html`, `terms.html`, and `refund.html` load cleanly at `https://azimane.dev/`.
