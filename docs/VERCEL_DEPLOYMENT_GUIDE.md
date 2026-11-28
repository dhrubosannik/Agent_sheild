# Vercel Deployment Guide

> **Superseded (Phase 14):** follow [VERCEL_STAGING_GUIDE.md](VERCEL_STAGING_GUIDE.md). `render.yaml` / `vercel.json` now describe the staging setup, and the build or startup refuses unsafe configurations.

Use `vercel.json`.

Configure Firebase public web variables and `VITE_API_BASE_URL`.

The frontend uses HTTPS to reach the Render FastAPI backend and sends Firebase ID tokens as bearer credentials.

Do not route production API traffic to a local hostname.
