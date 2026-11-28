/**
 * Release (staging / production) build checks. Pure functions, used by
 * vite.config.js and unit-tested without Vite.
 *
 * A build is a release build when it runs on Vercel (VERCEL=1) or when
 * VITE_DEPLOYMENT is "staging" or "production". Release builds must:
 *   - talk to an https:// API that is not local or private;
 *   - use the cloud Firebase project (never the emulator, never "none");
 *   - carry no development identity;
 *   - contain no server credentials (checked separately by findLeakedSecrets).
 * After bundling, the output is scanned for local development addresses.
 */
import { readFirebaseEnv } from "./firebase/config.js";

export const RELEASE_DEPLOYMENTS = ["staging", "production"];

const LOCAL_HOST = /^(localhost|.*\.localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|\[?::1\]?|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+|169\.254\.\d+\.\d+)$/i;

// Development addresses that must never appear in a release bundle.
export const FORBIDDEN_BUNDLE_STRINGS = [
  "127.0.0.1:8000",
  "localhost:8000",
  "127.0.0.1:5173",
  "localhost:5173",
  "127.0.0.1:9099",
  "localhost:9099",
];

export function isReleaseBuild(env = {}, processEnv = {}) {
  const deployment = String(env.VITE_DEPLOYMENT || "").trim().toLowerCase();
  return processEnv.VERCEL === "1" || RELEASE_DEPLOYMENTS.includes(deployment);
}

export function releaseErrors(env = {}) {
  const errors = [];
  const deployment = String(env.VITE_DEPLOYMENT || "").trim().toLowerCase();
  if (!RELEASE_DEPLOYMENTS.includes(deployment)) {
    errors.push(`VITE_DEPLOYMENT must be "staging" or "production" for a release build (got "${deployment}").`);
  }

  const apiBase = String(env.VITE_API_BASE_URL || "").trim();
  if (!apiBase) {
    errors.push("VITE_API_BASE_URL is required (the Render backend URL, e.g. https://agentshield-api-staging.onrender.com).");
  } else {
    let url = null;
    try {
      url = new URL(apiBase);
    } catch {
      errors.push(`VITE_API_BASE_URL is not a valid URL: "${apiBase}".`);
    }
    if (url) {
      if (url.protocol !== "https:") errors.push("VITE_API_BASE_URL must use https://.");
      if (LOCAL_HOST.test(url.hostname)) errors.push(`VITE_API_BASE_URL must not point at a local or private address (${url.hostname}).`);
      if ((url.pathname && url.pathname !== "/") || url.search || url.hash) {
        errors.push("VITE_API_BASE_URL must be the bare origin, without a path.");
      }
    }
  }

  if (String(env.VITE_DEV_IDENTITY || "").trim()) {
    errors.push("VITE_DEV_IDENTITY must be empty in a release build (development identities are refused by the backend).");
  }

  const firebase = readFirebaseEnv(env);
  if (firebase.target !== "cloud") {
    errors.push(`VITE_FIREBASE_TARGET must be "cloud" in a release build (got "${firebase.target}").`);
  }
  errors.push(...firebase.errors);
  return errors;
}

export function findForbiddenStrings(code) {
  return FORBIDDEN_BUNDLE_STRINGS.filter((needle) => code.includes(needle));
}

/**
 * Returns the connect-src sources of a Content-Security-Policy string.
 */
export function connectSources(csp) {
  const directive = String(csp || "")
    .split(";")
    .map((part) => part.trim())
    .find((part) => part.startsWith("connect-src"));
  return directive ? directive.split(/\s+/).slice(1) : [];
}

/**
 * True when the CSP's connect-src lets the dashboard call `url`. Supports
 * exact origins and leading "*." host wildcards, as browsers do.
 */
export function cspAllowsConnect(csp, url) {
  let target;
  try {
    target = new URL(url);
  } catch {
    return false;
  }
  return connectSources(csp).some((source) => {
    if (source === "*") return true;
    let allowed;
    try {
      allowed = new URL(source.replace("://*.", "://wildcard-placeholder."));
    } catch {
      return false;
    }
    if (allowed.protocol !== target.protocol) return false;
    if (allowed.port !== target.port) return false;
    if (source.includes("://*.")) {
      const suffix = allowed.hostname.replace(/^wildcard-placeholder/, "");
      return target.hostname.endsWith(suffix) && target.hostname.length > suffix.length;
    }
    return allowed.hostname === target.hostname;
  });
}

/** The Content-Security-Policy value that vercel.json applies to every page. */
export function cspFromVercelConfig(config) {
  for (const rule of config?.headers || []) {
    for (const header of rule.headers || []) {
      if (String(header.key).toLowerCase() === "content-security-policy") return header.value;
    }
  }
  return "";
}
