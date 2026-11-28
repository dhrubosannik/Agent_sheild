# Environment Variables

Full annotated lists: `.env.example`, `.env.emulator.example`, `.env.cloud.example`,
`frontend/.env.example`, `frontend/.env.emulator.example`, `frontend/.env.cloud.example`.
See FIREBASE_DEVELOPMENT_GUIDE.md.

## Frontend (public, shipped to browsers)

- `VITE_API_BASE_URL`
- `VITE_FIREBASE_TARGET` (`none` | `emulator` | `cloud`)
- `VITE_FIREBASE_API_KEY`, `VITE_FIREBASE_AUTH_DOMAIN`, `VITE_FIREBASE_PROJECT_ID`, `VITE_FIREBASE_APP_ID`
- `VITE_FIREBASE_AUTH_EMULATOR_URL` (emulator only)
- `VITE_DEV_IDENTITY` (target `none` only)

Never put a service-account key or any Admin credential in frontend variables;
the build refuses to run if it detects one.

## Backend

- `AGENTSHIELD_ENV_FILE` (which env file to load; default `.env`)
- `FIREBASE_TARGET` (`none` | `emulator` | `cloud`)
- `FIREBASE_PROJECT_ID`, `FIREBASE_CLOUD_PROJECT_CONFIRM` (cloud, non-production)
- `GOOGLE_APPLICATION_CREDENTIALS` (cloud only; outside the repo; or ADC)
- `FIREBASE_AUTH_EMULATOR_HOST`, `FIRESTORE_EMULATOR_HOST` (emulator only)
- `FIREBASE_AUTH_REQUIRED`, `DATABASE_MODE`, `CORS_ORIGINS`, `MAX_REQUEST_BYTES`
- `RATE_LIMIT_BACKEND`, `RATE_LIMIT_SINGLE_INSTANCE`, `TRUSTED_PROXY_COUNT`
- `DEV_AUTH_IDENTITIES` (target `none` only; refused in production)

## Render (staging, Phase 14)

`render.yaml` sets `ENVIRONMENT=staging` and the staging controls. Enter
`FIREBASE_PROJECT_ID`, `FIREBASE_CLOUD_PROJECT_CONFIRM` and `CORS_ORIGINS` in
the dashboard, and upload the service-account JSON as the Secret File
`firebase-admin.json` (`GOOGLE_APPLICATION_CREDENTIALS=/etc/secrets/firebase-admin.json`).
Never commit them. See RENDER_STAGING_GUIDE.md.

| Variable | Meaning |
|---|---|
| `ENVIRONMENT` | `development`, `test`, `staging` or `production`. Staging and production run strict startup validation (`core/deployment.py`); anything else is refused. |
| `ENABLE_API_DOCS` | Unset: `/docs`, `/redoc` and `/openapi.json` are on locally and off in staging and production. `true` or `false` overrides this. |
| `ACCESS_LOG_ENABLED` | Default `true`: one JSON line per request (no tokens, query strings or bodies) |

## Vercel (staging, Phase 14)

| Variable | Meaning |
|---|---|
| `VITE_DEPLOYMENT` | `staging` or `production`. Enables the release-build checks (also always on when `VERCEL=1`). |
| `VITE_API_BASE_URL` | Must be the https Render origin in release builds (no localhost or private hosts, no path) |
| `VITE_FIREBASE_TARGET` | Must be `cloud` in release builds; `VITE_DEV_IDENTITY` and the emulator URL must be empty |

See VERCEL_STAGING_GUIDE.md.
