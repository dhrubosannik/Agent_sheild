# Frontend Deployment Guide (for the repository owner)

This guide is for the owner of `dhrubosannik/Agent_sheild`, who deploys the AgentShield dashboard from **their own** Vercel account. The developer prepared and tested the code locally, but **has not deployed anything** and has no access to your GitHub or Vercel accounts. You will not need to share passwords or tokens with anyone.

| Item | Value |
|---|---|
| Repository | `https://github.com/dhrubosannik/Agent_sheild` |
| Branch | `abjoraj` (the repository's default branch) |
| Frontend | React 19 + Vite 7, in `frontend/` (static single-page app) |
| Backend (already running) | `https://agentshield-api-staging-hquq.onrender.com` |
| Firebase project | `agentsheild-febd5` |

## 1. Vercel account
1. Sign in at https://vercel.com with GitHub (**Continue with GitHub**), using the account that owns the repository.
2. If Vercel asks for repository access, either grant the Vercel GitHub App access to **only** `Agent_sheild` (recommended), or grant access to all repositories.

## 2. Import the repository
1. Vercel dashboard → **Add New… → Project**.
2. Find `Agent_sheild` and click **Import**.
3. On the configuration screen, set:

| Field | Set to | Why |
|---|---|---|
| Project Name | your choice, e.g. `agentshield-dashboard`. This becomes `https://<name>.vercel.app`. | |
| Framework Preset | **Other** | `vercel.json` sets `"framework": null` and supplies the commands |
| Root Directory | **`./`** (leave the default, the repository root). **Do not** choose `frontend`. | `vercel.json` sits at the repository root and points into `frontend/`. With `frontend` as the root, the security headers and commands in `vercel.json` would be ignored. |
| Build and Output Settings | **Leave every Override switch off** | They come from `vercel.json` (see the table below) |
| Environment Variables | add all of section 3 **before** clicking Deploy | The build fails without them, on purpose |

What `vercel.json` applies, for reference only (do not type these in):

| Setting | Value |
|---|---|
| Install Command | `npm --prefix frontend ci` |
| Build Command | `npm --prefix frontend run build` |
| Output Directory | `frontend/dist` |
| Rewrites | every path except `/assets/*` → `/index.html` (single-page app) |
| Headers | Content-Security-Policy, HSTS, X-Frame-Options, Referrer-Policy, Permissions-Policy, caching |

**Node.js version:** Project → Settings → **Build and Deployment → Node.js Version**: **22.x or newer** (Vite 7 needs Node 20.19+). The Vercel default is fine.

**Branch:** Vercel builds Production from the repository's default branch, which is `abjoraj`. Check this under Settings → **Git → Production Branch**; it should say `abjoraj`.

## 3. Environment variables
Add these in the import screen (or later in Settings → Environment Variables). Tick both **Production** and **Preview**.

| Name | Value |
|---|---|
| `VITE_DEPLOYMENT` | `staging` |
| `VITE_API_BASE_URL` | `https://agentshield-api-staging-hquq.onrender.com` (no trailing slash) |
| `VITE_FIREBASE_TARGET` | `cloud` |
| `VITE_FIREBASE_API_KEY` | the **Web API Key** (see below) |
| `VITE_FIREBASE_AUTH_DOMAIN` | `agentsheild-febd5.firebaseapp.com` |
| `VITE_FIREBASE_PROJECT_ID` | `agentsheild-febd5` |
| `VITE_FIREBASE_APP_ID` | the **App ID** of the web app (see below) |

Do **not** add `VITE_FIREBASE_AUTH_EMULATOR_URL` or `VITE_DEV_IDENTITY`. The build refuses them.

Where to find the two Firebase values: Firebase Console → project **agentsheild-febd5** → ⚙ **Project settings → General → Your apps → (web app) → SDK setup and configuration → Config**. Copy `apiKey` and `appId`. The developer can also send them to you. They are public web identifiers (they end up in every visitor's browser) and **not** secrets, but they are deliberately kept out of the repository so GitHub's secret scanner does not flag them.

**Never** add anything from a service-account JSON, a private key, or any Render or backend variable to Vercel. Every `VITE_*` value becomes public, and the build refuses values that look like server credentials.

## 4. Deploy
1. Click **Deploy**.
2. In the build log, a successful build ends with `✓ built in …`.
3. If the build fails with **`Refusing to build a release bundle:`**, the lines after it name the variable to fix. For example, "VITE_API_BASE_URL must use https://" or "VITE_FIREBASE_TARGET must be \"cloud\"". Fix the variable, then **Deployments → ⋯ → Redeploy**.
4. If it fails with **`vercel.json Content-Security-Policy connect-src does not allow VITE_API_BASE_URL`**: the backend URL you entered is not the one the dashboard is allowed to call. Use exactly `https://agentshield-api-staging-hquq.onrender.com`. If the backend has really moved, the developer must update `vercel.json`.

## 5. After the first deployment: three things to hand back
1. **Your dashboard origin:** the Production domain shown on the project page, for example `https://agentshield-dashboard.vercel.app`. Send it to the developer **exactly**, with `https://`, **no trailing slash**, and no path.
2. **Backend CORS:** until the origin is added to the backend's `CORS_ORIGINS` on Render, the dashboard loads, but every API call is blocked by the browser. Whoever manages the Render service sets it (see BACKEND_FRONTEND_INTEGRATION.md §4). Saving it restarts the backend, which takes about a minute.
3. **Firebase authorized domain:** someone with Firebase Console access to `agentsheild-febd5` must add the domain without `https://` (e.g. `agentshield-dashboard.vercel.app`) under **Authentication → Settings → Authorized domains**. Without it, sign-in and email-verification links fail on the Vercel domain.

You do **not** need to redeploy the frontend after steps 2 and 3.

## 6. Post-deployment checks
Open your Vercel URL in a private window:

| Check | Expected |
|---|---|
| The page loads | AgentShield sign-in screen |
| Browser console (F12) | no red "Content-Security-Policy" errors |
| `https://<your-domain>/some/unknown/path` | still loads the app (SPA rewrite) |
| Register a test account | "verification email sent"; the email arrives (check spam) |
| Click the verification link, then sign in | dashboard loads with your role shown (new accounts are **VIEWER**) |
| Dashboard data | events, policies and approvals load. "Cannot reach the AgentShield API" or a CORS error in the console means step 5.2 is not done yet. |
| First request after a long idle period | may say "did not respond in time… try again in a minute": the free Render backend is waking up |
| Approvals page | not shown for VIEWER (correct). REVIEWER and ADMIN roles are granted by an ADMIN, never automatically. |

Report any failure to the developer with the time, the page, and the **Reference** ID shown in the error message.

## Preview deployments
- Pushes to branches other than `abjoraj` create Preview deployments with their own URLs.
- Those URLs are **not** in the backend's CORS list, so API calls from them fail unless their origin is added too.
- Vercel protects previews with Vercel Authentication by default; keep that on.

## What the developer did not do
They did not log in to or change your Vercel or GitHub account, did not create a Vercel project, did not deploy, and did not change Render or Firebase settings.
