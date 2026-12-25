# obsidian-google-auth-relay (`vaultshare-auth`)

Stateless Cloudflare Worker OAuth 2.0 relay for the **VaultShare** (`vaultshare`) Obsidian plugin. It performs server-side Google OAuth token exchange and token refresh so the OAuth `client_secret` stays off client devices, and encrypts the returned refresh token to an ephemeral client public key before redirecting back to Obsidian.

Modeled on [smart-sync-auth](https://github.com/takezoh/smart-sync-auth).

## Why a relay is needed

- **HTTPS redirect URI**: Google OAuth Web application credentials require `https://` redirect URIs and do not allow custom URL schemes such as `obsidian://`.
- **Client secret protection**: Exchanging an authorization code or refresh token at Google's token endpoint requires `GOOGLE_CLIENT_SECRET`, which cannot be safely embedded in a distributed client plugin.
- **Encrypted handoff**: Because the `obsidian://vaultshare-auth` callback URI passes through the OS URL dispatcher, the Worker encrypts the Google refresh token using ephemeral ECDH P-256 + HKDF-SHA-256 + AES-GCM before redirecting, so no plaintext refresh token or access token appears in the redirect URI.
- **Stateless operation**: The relay does not log, store, or persist any tokens or user data. Every request is handled transiently in memory and passed straight back to Obsidian or the plugin.

## How it works

```mermaid
[Obsidian Plugin (VaultShare)]
   │  generates ephemeral ECDH P-256 keypair
   │  opens browser to Google OAuth
   │  (scope=drive.file, redirect_uri=<worker-url>/google/callback,
   │   state=base64url(UTF-8 JSON { app: "vaultshare", nonce, pub }))
   ▼
[Google OAuth Consent]
   │  redirects with ?code=...&state=... (or ?error=...&state=...)
   ▼
[Worker: GET /google/callback]
   │  validates state.app against ALLOWED_APPS (src/oauth.ts) & imports client pubkey
   │  POST https://oauth2.googleapis.com/token (with GOOGLE_CLIENT_SECRET)
   │  encrypts refresh_token via ephemeral ECDH P-256 + HKDF-SHA-256 ("vaultshare-oauth-v2") + AES-GCM (AAD=state)
   ▼
[HTML Redirect Page]
   │  redirects to obsidian://vaultshare-auth?state=...&srv_pub=...&iv=...&ct=...
   ▼
[Obsidian Plugin (VaultShare)]
   │  verifies state & TTL, decrypts refresh_token, stores it in SecretStorage
   │
   └─▶ later, when access token is near expiry:
       POST /google/token/refresh { "refresh_token": "..." }
       ─▶ exchanges with Google using GOOGLE_CLIENT_SECRET
       ◀─ returns { "access_token": "...", "expires_in": ..., "refresh_token"?: "..." }
```

1. The plugin generates an ephemeral ECDH P-256 keypair and random CSRF `nonce`, encodes `{ "app": "vaultshare", "nonce": "...", "pub": "<base64url-65B-raw-pubkey>" }` as base64url UTF-8 JSON `state`, persists `{ state, privateKeyJwk, expiresAtMs }` with a 10-minute TTL, and opens Google's OAuth authorization URL with `scope=https://www.googleapis.com/auth/drive.file` and `redirect_uri=<worker-url>/google/callback`.
2. After user consent, Google redirects to `GET /google/callback`. The worker decodes `state`, checks that `state.app` is registered in `ALLOWED_APPS` (`src/oauth.ts`: `'vaultshare' → 'obsidian://vaultshare-auth'`), and imports the client P-256 public key. If Google returned `error`, the worker forwards `error` (and optional `error_description`) plus `state` to the app's `obsidian://` URI. Otherwise it exchanges `code` + `GOOGLE_CLIENT_SECRET` at `https://oauth2.googleapis.com/token`, checks that `refresh_token` is present, encrypts `refresh_token` using a fresh server ECDH P-256 keypair + HKDF-SHA-256 (`info = "vaultshare-oauth-v2"`) + AES-GCM (`additionalData = UTF-8(state)`), and serves an HTML page that redirects to `obsidian://vaultshare-auth?state=...&srv_pub=...&iv=...&ct=...`.
3. When an access token needs renewal, the plugin sends `POST /google/token/refresh` with `{ "refresh_token": "..." }`. The worker adds `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET`, calls Google's token endpoint, and returns `{ access_token, expires_in, refresh_token? }` with CORS headers.

## Endpoints

| Method | Path | Purpose |
| :--- | :--- | :--- |
| `GET` | `/google/callback` | Validates `state`, exchanges `code` for a refresh token, encrypts it with ECDH + AES-GCM, and serves an HTML redirect to `obsidian://vaultshare-auth?...`. |
| `POST` | `/google/token/refresh` | Accepts JSON `{ "refresh_token": "..." }`, exchanges it with Google, and returns JSON `{ access_token, expires_in, refresh_token? }` (CORS enabled). |
| `OPTIONS` | `/google/token/refresh` | CORS preflight (`Access-Control-Allow-Origin: *`, `POST, OPTIONS`, `Content-Type`). |
| `GET` | `/privacy` | Serves the Privacy Policy HTML page required by the Google OAuth consent screen. |
| `GET` | `/terms` | Serves the Terms of Service HTML page required by the Google OAuth consent screen. |

All responses include `Cache-Control: no-store, no-cache`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `Referrer-Policy: no-referrer`. HTML responses also enforce strict `Content-Security-Policy` headers (`src/html.ts`).

## Configuration

### Public variables (`wrangler.toml`)

```toml
name = "vaultshare-auth"
main = "src/index.ts"
compatibility_date = "2024-12-01"

[vars]
GOOGLE_CLIENT_ID = "86246034869-p9f458b5m1h9ni22kmjoorlvjrgpme6r.apps.googleusercontent.com"
GOOGLE_REDIRECT_URI = "https://vaultshare-auth.bob-hyman.workers.dev/google/callback"
```

- `name` determines the default `<name>.<subdomain>.workers.dev` URL. **Do not change `name`, `GOOGLE_CLIENT_ID`, or `GOOGLE_REDIRECT_URI` without updating the client plugin**, or existing installs will fail to authenticate.
- `GOOGLE_CLIENT_ID` and `GOOGLE_REDIRECT_URI` are public OAuth configuration values and are safe to commit.

### Worker secret (`GOOGLE_CLIENT_SECRET`)

- `GOOGLE_CLIENT_SECRET` is stored only in Cloudflare Workers' encrypted secret store (`npx wrangler secret put GOOGLE_CLIENT_SECRET`) and is never committed to source control.
- For local `wrangler dev` testing, put local overrides in `.dev.vars` (gitignored).

### Allowed client apps (`src/oauth.ts`)

`ALLOWED_APPS` maps the `state.app` identifier to its Obsidian custom protocol redirect base (`'vaultshare'` → `'obsidian://vaultshare-auth'`). Requests with an unknown `app` are rejected with HTTP 400.

## Google Cloud OAuth2 setup

If you are deploying your own relay instance or rotating credentials:

1. Go to [Google Cloud Console](https://console.cloud.google.com/) and create or select a project.
2. Enable the **Google Drive API** under **APIs & Services → Library**.
3. Configure **APIs & Services → OAuth consent screen**:
   - User type: **External**
   - Fill in **App name** (`VaultShare`), **User support email**, and **Developer contact email**
   - Under **App domain**, set:
     - **Privacy policy URL**: `https://<your-worker-url>/privacy`
     - **Terms of service URL**: `https://<your-worker-url>/terms`
   - Under **Scopes**, add `https://www.googleapis.com/auth/drive.file`.
   - Publish to Production (or add test users while in Testing mode).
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
curl https://vaultshare-auth.bob-hyman.workers.dev/privacy
curl https://vaultshare-auth.bob-hyman.workers.dev/terms
```

### Custom domain (optional)

By default the worker is served on `workers.dev`. To attach a custom domain later, uncomment and configure `routes` in `wrangler.toml` and update `GOOGLE_REDIRECT_URI` (plus Google Cloud Console's authorized redirect URI and the plugin's `RELAY_BASE_URL`).

### Rotating OAuth credentials

1. Update `GOOGLE_CLIENT_ID` in `wrangler.toml`.
2. Run `npx wrangler secret put GOOGLE_CLIENT_SECRET` with the new secret.
3. Run `npm run deploy`.
4. Update `GOOGLE_CLIENT_ID` (and `RELAY_BASE_URL` if the worker URL changed) in the `vaultshare` plugin repository.

## Scripts

| Script | Command | Description |
| :--- | :--- | :--- |
| `npm run dev` | `wrangler dev` | Run the Worker locally with Wrangler. |
| `npm run deploy` | `wrangler deploy` | Deploy the Worker to Cloudflare Workers. |
| `npm test` | `vitest run` | Run Vitest unit tests (`src/oauth.test.ts`). |
| `npm run typecheck` | `tsc --noEmit` | Type-check TypeScript sources without emitting files. |
| `npm run docs` | `typedoc` | Generate TypeDoc HTML documentation into `docs/` (gitignored). |

## License

[MIT](LICENSE)
