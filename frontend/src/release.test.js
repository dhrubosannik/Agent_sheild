import { describe, expect, it } from "vitest";
import { findForbiddenStrings, isReleaseBuild, releaseErrors } from "./release.js";

const good = {
  VITE_DEPLOYMENT: "staging",
  VITE_API_BASE_URL: "https://agentshield-api-staging.onrender.com",
  VITE_FIREBASE_TARGET: "cloud",
  VITE_FIREBASE_API_KEY: "AIzaSyExamplePublicWebKey000000000000",
  VITE_FIREBASE_AUTH_DOMAIN: "agentsheild-febd5.firebaseapp.com",
  VITE_FIREBASE_PROJECT_ID: "agentsheild-febd5",
  VITE_FIREBASE_APP_ID: "1:60620246319:web:f83952a380fda81654e5da",
  VITE_FIREBASE_AUTH_EMULATOR_URL: "",
  VITE_DEV_IDENTITY: "",
};

describe("release build checks", () => {
  it("detects release builds on Vercel or by explicit deployment", () => {
    expect(isReleaseBuild({}, { VERCEL: "1" })).toBe(true);
    expect(isReleaseBuild({ VITE_DEPLOYMENT: "production" }, {})).toBe(true);
    expect(isReleaseBuild({}, {})).toBe(false);
  });

  it("accepts a correct staging configuration", () => {
    expect(releaseErrors(good)).toEqual([]);
  });

  it.each([
    [{ VITE_API_BASE_URL: "" }, "VITE_API_BASE_URL is required"],
    [{ VITE_API_BASE_URL: "http://127.0.0.1:8000" }, "https://"],
    [{ VITE_API_BASE_URL: "https://localhost:8000" }, "local or private"],
    [{ VITE_API_BASE_URL: "https://192.168.1.10" }, "local or private"],
    [{ VITE_API_BASE_URL: "https://api.example.org/v1" }, "bare origin"],
    [{ VITE_API_BASE_URL: "not a url" }, "not a valid URL"],
    [{ VITE_DEV_IDENTITY: "local-admin" }, "VITE_DEV_IDENTITY must be empty"],
    [{ VITE_FIREBASE_TARGET: "emulator", VITE_FIREBASE_AUTH_EMULATOR_URL: "http://127.0.0.1:9099" }, 'must be "cloud"'],
    [{ VITE_FIREBASE_TARGET: "none" }, 'must be "cloud"'],
    [{ VITE_FIREBASE_AUTH_EMULATOR_URL: "http://127.0.0.1:9099" }, "must be empty"],
    [{ VITE_FIREBASE_API_KEY: "<web-api-key>" }, "placeholder"],
    [{ VITE_DEPLOYMENT: "" }, "VITE_DEPLOYMENT must be"],
  ])("rejects %o", (override, message) => {
    const errors = releaseErrors({ ...good, ...override });
    expect(errors.join("\n")).toContain(message);
  });

  it("finds development addresses in bundled code", () => {
    expect(findForbiddenStrings('fetch("http://127.0.0.1:8000/api")')).toEqual(["127.0.0.1:8000"]);
    expect(findForbiddenStrings('fetch("https://agentshield-api-staging.onrender.com")')).toEqual([]);
  });
});
