import { defineConfig, loadEnv } from "vite";
import react from "@vitejs/plugin-react";
import { findLeakedSecrets } from "./src/firebase/config.js";
import { readFileSync } from "node:fs";
import { cspAllowsConnect, cspFromVercelConfig, findForbiddenStrings, isReleaseBuild, releaseErrors } from "./src/release.js";

/** Fails a release build whose bundle still contains development addresses. */
function releaseBundleScan() {
  return {
    name: "agentshield-release-bundle-scan",
    apply: "build",
    generateBundle(_options, bundle) {
      const problems = [];
      for (const [fileName, chunk] of Object.entries(bundle)) {
        const code = chunk.type === "chunk" ? chunk.code : typeof chunk.source === "string" ? chunk.source : "";
        const found = findForbiddenStrings(code);
        if (found.length) problems.push(`${fileName}: ${found.join(", ")}`);
      }
      if (problems.length) {
        this.error(`Release bundle contains local development addresses:\n  ${problems.join("\n  ")}`);
      }
    },
  };
}

export default defineConfig(({ command, mode }) => {
  // Every VITE_* value is shipped to browsers. Refuse to start or build if
  // anything resembling Firebase Admin / service-account credentials is set.
  // Vercel exposes project variables through process.env, so include them.
  const env = { ...loadEnv(mode, process.cwd(), "VITE_") };
  for (const [name, value] of Object.entries(process.env)) {
    if (name.startsWith("VITE_")) env[name] = value;
  }
  const leaked = findLeakedSecrets(env);
  if (leaked.length) {
    throw new Error(
      `Refusing to build: server credentials found in frontend variables (${leaked.join(", ")}). ` +
        "Firebase Admin credentials belong only to the backend.",
    );
  }
  const release = command === "build" && isReleaseBuild(env, process.env);
  if (release) {
    const errors = releaseErrors(env);
    // The CSP in vercel.json must allow the API the bundle will call;
    // otherwise every API request is blocked in the browser.
    const csp = cspFromVercelConfig(JSON.parse(readFileSync(new URL("../vercel.json", import.meta.url), "utf8")));
    if (env.VITE_API_BASE_URL && !errors.length && !cspAllowsConnect(csp, env.VITE_API_BASE_URL)) {
      errors.push(
        `vercel.json Content-Security-Policy connect-src does not allow VITE_API_BASE_URL (${env.VITE_API_BASE_URL}). ` +
          "Add that exact origin to connect-src in vercel.json.",
      );
    }
    if (errors.length) {
      throw new Error(`Refusing to build a release bundle:\n- ${errors.join("\n- ")}`);
    }
  }
  return {
    plugins: [react(), ...(release ? [releaseBundleScan()] : [])],
    build: {
      // No source maps in deployed builds.
      sourcemap: false,
    },
    test: {
      environment: "node",
      include: ["src/**/*.test.{js,jsx,ts,tsx}"],
    },
    server: {
      port: 5173,
      proxy: {
        "/api": "http://127.0.0.1:8000",
        "/health": "http://127.0.0.1:8000",
      },
    },
  };
});
