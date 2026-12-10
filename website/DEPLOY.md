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

## 4. Enable Waitlist Notifications (Optional)

Without extra configuration, `/api/waitlist` returns `501` and the frontend displays a pre-filled `mailto:hi@azimane.dev` button.
To send signups directly to Discord or Slack:

1. Open Worker **Settings → Variables and Secrets → + Add** (type: **Secret**).
2. Name: `WAITLIST_WEBHOOK_URL`, Value: your Discord/Slack Webhook URL.
3. Save & redeploy.
