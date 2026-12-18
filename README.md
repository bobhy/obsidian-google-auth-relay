# obsidian-google-auth-relay

Stateless Cloudflare Worker OAuth 2.0 relay for the `vault-share` and `vaultshare` Obsidian plugins. It performs server-side Google OAuth token exchange and token refresh so the OAuth `client_secret` stays off client devices.

Modeled on [smart-sync-auth](https://github.com/takezoh/smart-sync-auth).

## Why a relay is needed

- **HTTPS redirect URI**: Google OAuth Web application credentials require `https://` redirect URIs and do not allow custom URL schemes such as `obsidian://`.
- **Client secret protection**: Exchanging an authorization code or refresh token at Google's token endpoint requires `GOOGLE_CLIENT_SECRET`, which cannot be safely embedded in a distributed client plugin.
- **Stateless operation**: The relay does not log, store, or persist any tokens or user data. Every request is handled transiently in memory and passed straight back to Obsidian or the plugin.

## How it works

```mermaid
[Obsidian Plugin]
   │  opens browser to Google OAuth
   │  (scope=drive.file, redirect_uri=<worker-url>/google/callback, state=base64({ app, nonce }))
   ▼
[Google OAuth Consent]
   │  redirects with ?code=...&state=...
   ▼
[Worker: GET /google/callback]
   │  validates state.app against ALLOWED_APPS (src/oauth.ts)
   │  POST https://oauth2.googleapis.com/token (with GOOGLE_CLIENT_SECRET)
   ▼
[HTML Redirect Page]
   │  redirects to obsidian://vault-share-auth?access_token=...&expires_in=...&state=...&refresh_token=...
   ▼
[Obsidian Plugin]
   │  verifies nonce and stores tokens locally in SecretStorage
   │
   └─▶ later, when access token is near expiry:
       POST /google/token/refresh { "refresh_token": "..." }
       ─▶ exchanges with Google using GOOGLE_CLIENT_SECRET
       ◀─ returns { "access_token": "...", "expires_in": ..., "refresh_token"?: "..." }
```

1. The plugin generates a random CSRF `nonce`, encodes `{ "app": "vault-share", "nonce": "..." }` as base64 `state`, and opens Google's OAuth authorization URL with `scope=https://www.googleapis.com/auth/drive.file` and `redirect_uri=<worker-url>/google/callback`.
2. After user consent, Google redirects to `GET /google/callback`. The worker decodes `state`, checks that `state.app` is registered in `ALLOWED_APPS` (`src/oauth.ts`, currently `'vault-share' → 'obsidian://vault-share-auth'`), exchanges `code` + `GOOGLE_CLIENT_SECRET` at `https://oauth2.googleapis.com/token`, and serves an HTML page that redirects to the app's `obsidian://` URI with the tokens and original `state`.
3. When an access token needs renewal, the plugin sends `POST /google/token/refresh` with `{ "refresh_token": "..." }`. The worker adds `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET`, calls Google's token endpoint, and returns `{ access_token, expires_in, refresh_token? }` with CORS headers.

## Endpoints

| Method | Path | Purpose |
| :--- | :--- | :--- |
| `GET` | `/google/callback` | Validates `state`, exchanges `code` for tokens, and serves an HTML redirect to `obsidian://vault-share-auth?...`. |
| `POST` | `/google/token/refresh` | Accepts JSON `{ "refresh_token": "..." }`, exchanges it with Google, and returns JSON `{ access_token, expires_in, refresh_token? }` (CORS enabled). |
| `OPTIONS` | `/google/token/refresh` | CORS preflight (`Access-Control-Allow-Origin: *`, `POST, OPTIONS`, `Content-Type`). |
| `GET` | `/privacy` | Serves the Privacy Policy HTML page required by the Google OAuth consent screen. |
| `GET` | `/terms` | Serves the Terms of Service HTML page required by the Google OAuth consent screen. |

All responses include `Cache-Control: no-store, no-cache`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `Referrer-Policy: no-referrer`. HTML responses also enforce strict `Content-Security-Policy` headers (`src/html.ts`).

## Configuration

### Public variables (`wrangler.toml`)

```toml
name = "vault-share-auth"
main = "src/index.ts"
compatibility_date = "2024-12-01"

[vars]
GOOGLE_CLIENT_ID = "535881224719-5qvscbujq78mpvne1rp3im0cg5cdcu4c.apps.googleusercontent.com"
GOOGLE_REDIRECT_URI = "https://vault-share-auth.bob-hyman.workers.dev/google/callback"
```

- `name` determines the default `<name>.<subdomain>.workers.dev` URL. **Do not change `name`, `GOOGLE_CLIENT_ID`, or `GOOGLE_REDIRECT_URI` without updating the client plugins**, or existing installs will fail to authenticate.
- `GOOGLE_CLIENT_ID` and `GOOGLE_REDIRECT_URI` are public OAuth configuration values and are safe to commit.

### Worker secret (`GOOGLE_CLIENT_SECRET`)

- `GOOGLE_CLIENT_SECRET` is stored only in Cloudflare Workers' encrypted secret store (`npx wrangler secret put GOOGLE_CLIENT_SECRET`) and is never committed to source control.
- For local `wrangler dev` testing, put local overrides in `.dev.vars` (gitignored).

### Allowed client apps (`src/oauth.ts`)

`ALLOWED_APPS` maps the `state.app` identifier to its Obsidian custom protocol redirect base (`'vault-share'` → `'obsidian://vault-share-auth'`). Requests with an unknown `app` are rejected with HTTP 400.

## Google Cloud OAuth2 setup

If you are deploying your own relay instance or rotating credentials:

1. Go to [Google Cloud Console](https://console.cloud.google.com/) and create or select a project.
2. Enable the **Google Drive API** under **APIs & Services → Library**.
3. Configure **APIs & Services → OAuth consent screen**:
   - User type: **External**
   - Fill in **App name**, **User support email**, and **Developer contact email**
   - Under **App domain**, set:
     - **Privacy policy URL**: `https://<your-worker-url>/privacy`
     - **Terms of service URL**: `https://<your-worker-url>/terms`
   - Under **Scopes**, add `https://www.googleapis.com/auth/drive.file`.
   - Add test users while the app is in testing mode.
4. Go to **APIs & Services → Credentials → Create credentials → OAuth client ID**:
   - Application type: **Web application**
   - Under **Authorized redirect URIs**, add:
     ```text
     https://<your-worker-url>/google/callback
     ```
   - Copy the **Client ID** and **Client Secret**.

## Deployment and local development

### Prerequisites

- Node.js (current LTS)
- A Cloudflare account
- Wrangler CLI authenticated with your Cloudflare account:
  ```bash
  npx wrangler login
  ```

### Install and configure

```bash
npm install
```

1. Update `GOOGLE_CLIENT_ID` and `GOOGLE_REDIRECT_URI` in `wrangler.toml` if using your own OAuth client or worker URL.
2. Upload the client secret to Cloudflare:
   ```bash
   npx wrangler secret put GOOGLE_CLIENT_SECRET
   ```
   Paste the Google OAuth Client Secret when prompted.

### Local development

Create a gitignored `.dev.vars` file with `GOOGLE_CLIENT_SECRET=...` for local testing, then run:

```bash
npm run dev
```

### Deploy

```bash
npm run deploy
```

Verify the live deployment:

```bash
curl https://vault-share-auth.bob-hyman.workers.dev/privacy
curl https://vault-share-auth.bob-hyman.workers.dev/terms
```

### Custom domain (optional)

By default the worker is served on `workers.dev`. To attach a custom domain later, uncomment and configure `routes` in `wrangler.toml` and update `GOOGLE_REDIRECT_URI` (plus Google Cloud Console's authorized redirect URI and the plugin's `RELAY_BASE_URL`).

### Rotating OAuth credentials

1. Update `GOOGLE_CLIENT_ID` in `wrangler.toml`.
2. Run `npx wrangler secret put GOOGLE_CLIENT_SECRET` with the new secret.
3. Run `npm run deploy`.
4. Update `GOOGLE_CLIENT_ID` (and `RELAY_BASE_URL` if the worker URL changed) in the client plugin repositories (`vault-share` / `vaultshare`).

## Scripts

| Script | Command | Description |
| :--- | :--- | :--- |
| `npm run dev` | `wrangler dev` | Run the Worker locally with Wrangler. |
| `npm run deploy` | `wrangler deploy` | Deploy the Worker to Cloudflare Workers. |
| `npm run typecheck` | `tsc --noEmit` | Type-check TypeScript sources without emitting files. |
| `npm run docs` | `typedoc` | Generate TypeDoc HTML documentation into `docs/` (gitignored). |

## License

[MIT](LICENSE)
