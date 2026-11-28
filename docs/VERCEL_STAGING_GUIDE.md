# Vercel Staging Guide (Frontend)

> **Step-by-step import instructions for the repository owner are in [FRONTEND_DEPLOYMENT_GUIDE.md](FRONTEND_DEPLOYMENT_GUIDE.md).** This page explains the configuration in more depth.

**Status: prepared, NOT deployed.** The staging bundle was built with the release checks and served locally with the exact `vercel.json` headers (see STAGING_SECURITY_TEST_REPORT.md). Nothing has been created on Vercel.

## Project settings
Import the repository as a Vercel project with the **Root Directory left at the repository root**. `vercel.json` provides:

| Setting | Value |
|---|---|
| Install | `npm --prefix frontend ci` (uses `frontend/package-lock.json`) |
| Build | `npm --prefix frontend run build` (Vite) |
| Output | `frontend/dist` |
| Framework preset | none (`"framework": null`) |
| Node.js | Project default (24 or 26). Vite 7 needs Node 20.19+. |

## Environment variables (Vercel → Settings → Environment Variables)
Set them for **Preview** (staging) and, later, Production. They are compiled into public JavaScript, so they must contain no secrets.

| Variable | Staging value |
|---|---|
| `VITE_DEPLOYMENT` | `staging` |
| `VITE_API_BASE_URL` | `https://<render-service>.onrender.com`: https, bare origin, no path |
| `VITE_FIREBASE_TARGET` | `cloud` |
| `VITE_FIREBASE_API_KEY` | the project's **public** web API key (Firebase Console → Project settings → Your apps) |
| `VITE_FIREBASE_AUTH_DOMAIN` | `agentsheild-febd5.firebaseapp.com` |
| `VITE_FIREBASE_PROJECT_ID` | `agentsheild-febd5` |
| `VITE_FIREBASE_APP_ID` | the web app ID (`1:60620246319:web:…`) |
| `VITE_FIREBASE_AUTH_EMULATOR_URL` | leave unset |
| `VITE_DEV_IDENTITY` | leave unset |

## Build-time release checks (the build fails)
Every build on Vercel (`VERCEL=1`), or any build with `VITE_DEPLOYMENT=staging|production`, runs `frontend/src/release.js`. The build fails if:
- `VITE_DEPLOYMENT` is missing;
- `VITE_API_BASE_URL` is missing, not https, local or private (localhost, 127.x, 10.x, 192.168.x, 172.16–31.x, 169.254.x), or has a path;
- `VITE_FIREBASE_TARGET` is not `cloud`, an emulator URL is set, or any Firebase value is a placeholder;
- `VITE_DEV_IDENTITY` is set;
- any `VITE_*` variable looks like server credentials (service-account JSON, private key);
- after bundling, the JavaScript contains `127.0.0.1:8000`, `localhost:8000`, `:5173` or `:9099` development addresses.

Source maps are not emitted. Tested: a misconfigured build (localhost API) and a build with no configuration are both refused; the correct staging build passes.

The remaining `http://localhost` strings in the bundle are internal to the Firebase SDK (popup/redirect helpers). They are not an API address.

## Routing
The dashboard uses hash routes (`/#/events`), so every route is served by `index.html`. The rewrite `/((?!assets/).*) → /index.html` also makes any deep link load the app. Missing files under `/assets/` return a real 404 instead of HTML, so a stale chunk fails loudly.

## Security headers (`vercel.json`)
| Header | Value / purpose |
|---|---|
| `Content-Security-Policy` | `default-src 'self'`; scripts only from the site; `connect-src` limited to the site, the exact staging backend `https://agentshield-api-staging-hquq.onrender.com`, Firebase Auth (`identitytoolkit`, `securetoken`); `frame-src https://*.firebaseapp.com` (Firebase auth helper); `object-src 'none'`; `frame-ancestors 'none'` |
| `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff` | clickjacking and MIME sniffing |
| `Referrer-Policy: strict-origin-when-cross-origin` | no full URLs to other sites |
| `Permissions-Policy` | camera, microphone, geolocation, payment and USB disabled |
| `Strict-Transport-Security: max-age=31536000` | HTTPS only |
| `Cache-Control` | `/assets/*` immutable for a year (hashed names); `index.html` `no-cache` so deploys take effect |

**Exact backend origin (done):** `connect-src` names only `https://agentshield-api-staging-hquq.onrender.com`; the earlier `https://*.onrender.com` wildcard is gone. A release build fails if `VITE_API_BASE_URL` is not allowed by this CSP. If the backend URL changes, update `vercel.json`.

`style-src 'unsafe-inline'` is required because React sets inline `style` attributes; scripts remain strict.

Verified locally: under the exact CSP, the staging bundle loaded, rendered the sign-in screen and fonts, and reached Firebase Auth. A sign-in attempt with a synthetic, non-existent account correctly showed "Invalid email or password", and **0 CSP violations** were reported.

## Authentication state
- The Firebase JS SDK keeps the session in IndexedDB (its default persistence). The app stores **no tokens** itself; the only `localStorage` key is the theme.
- Each API call takes the current ID token from the SDK, which refreshes it automatically before expiry.
- When the backend answers 401 "Invalid or expired" (for example after the laptop slept), or 403 "Email verification is required" (the email was verified in another tab), the client force-refreshes the token **once** and retries. If that fails, it asks the user to sign in again.
- Sign-out clears the Firebase session.

## Production error handling
- API failures are shown as actionable messages:
  - network failure;
  - timeout, with a note that the staging server may be waking up;
  - 401: sign in again;
  - 429 with the `Retry-After` seconds;
  - 503: temporarily unavailable;
  - other 5xx: a generic message plus the **correlation ID**, never server internals.
- A non-JSON success response, for example an API URL pointing at the dashboard itself, gives "Unexpected response… check the dashboard's API address".
- A top-level React error boundary replaces a blank page with a "Reload" screen; details go only to the browser console.

## Firebase console settings for the staging domain (project owner)
- **Authentication → Settings → Authorized domains:** add the Vercel staging domain (`agentshield-staging.vercel.app`, or the generated preview domain). Without it, email-link and verification redirects fail.
- **Authentication → Templates:** check the action URL and sender for verification and password-reset emails.

## Deploy steps (when approved)
1. Vercel → Add New → Project → import the repository (root directory = repository root).
2. Add the variables above for **Preview**.
3. Deploy a preview from the staging branch. If the build log shows "Refusing to build a release bundle", fix the variables it lists.
4. Put the resulting origin into Render's `CORS_ORIGINS` and redeploy the backend.
5. Add the domain to Firebase authorized domains.
6. Open the preview: sign in with a synthetic, verified test account, then check that the browser console has no CSP violations.

Preview deployments are protected by Vercel Authentication by default; keep that on for staging.
