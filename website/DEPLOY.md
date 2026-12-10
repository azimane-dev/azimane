# Deploying Azimane Official Website to Cloudflare Pages (`azimane.dev`)

This folder (`website/`) is a **zero-build static site + optional Cloudflare Pages Function** (`functions/api/waitlist.js`).

## 1. Connect GitHub Repo to Cloudflare Pages

1. Push the repository (including `website/`) to `github.com/azimane-dev/azimane`.
2. Open **Cloudflare Dashboard → Workers & Pages → Create → Pages → Connect to Git**.
3. Select `azimane-dev/azimane`.
4. Configure build settings:
   - **Project name**: `azimane-web`
   - **Production branch**: `main`
   - **Root directory (advanced)**: `website`
   - **Build command**: *(leave empty)*
   - **Build output directory**: `.` (because Root directory is already set to `website`, Pages automatically deploys `website/` and activates `website/functions/api/waitlist.js`)
5. Click **Save and Deploy**.

## 2. Bind Custom Domain (`azimane.dev`)

1. In your Pages project, open **Custom domains → Set up a custom domain**.
2. Enter `azimane.dev` (and optionally `www.azimane.dev`).
3. Because `azimane.dev` is already managed on Cloudflare DNS, Cloudflare automatically creates the `CNAME` and provisions TLS/SSL.

## 3. Enable Waitlist Collection (Optional — Zero Cost)

Without any extra setup, the waitlist form automatically provides a pre-filled `mailto:hi@azimane.dev` fallback.
To collect leads seamlessly in one click without opening a mail app:

1. Create a private **Discord / Slack Webhook URL** (or bind a Cloudflare **KV Namespace** named `WAITLIST_KV`).
2. Go to **Pages Project → Settings → Variables and Secrets** and add:
   - `WAITLIST_WEBHOOK_URL` = your webhook URL (mark as **Secret**).
3. Redeploy once — `/api/waitlist` immediately starts forwarding signups directly to your channel.
