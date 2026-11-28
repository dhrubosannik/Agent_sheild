import { describe, expect, it, vi } from "vitest";
import { createRequest } from "./client";

function response(status, body) {
  return { ok: status >= 200 && status < 300, status, json: async () => body };
}

describe("API client token handling", () => {
  it("retries once with a force-refreshed token on a stale email-verification 403", async () => {
    const getToken = vi.fn(async (force) => (force ? "fresh-token" : "stale-token"));
    const fetchImpl = vi
      .fn()
      .mockResolvedValueOnce(response(403, { detail: "Email verification is required to access protected operations." }))
      .mockResolvedValueOnce(response(200, { items: [] }));
    const request = createRequest({ fetchImpl, getToken, baseUrl: "" });

    await expect(request("/api/v1/events")).resolves.toEqual({ items: [] });
    expect(getToken.mock.calls).toEqual([[false], [true]]);
    expect(fetchImpl.mock.calls[0][1].headers.Authorization).toBe("Bearer stale-token");
    expect(fetchImpl.mock.calls[1][1].headers.Authorization).toBe("Bearer fresh-token");
  });

  it("does not loop when the refreshed token is still rejected", async () => {
    const getToken = vi.fn(async () => "token");
    const fetchImpl = vi.fn(async () => response(403, { detail: "Email verification is required to access protected operations." }));
    const request = createRequest({ fetchImpl, getToken, baseUrl: "" });
    await expect(request("/x")).rejects.toMatchObject({ status: 403 });
    expect(fetchImpl).toHaveBeenCalledTimes(2);
  });

  it("does not retry other 403 responses", async () => {
    const fetchImpl = vi.fn(async () => response(403, { detail: "Insufficient role permissions." }));
    const request = createRequest({ fetchImpl, getToken: async () => "t", baseUrl: "" });
    await expect(request("/x")).rejects.toThrow("Insufficient role permissions.");
    expect(fetchImpl).toHaveBeenCalledOnce();
  });

  it("sends the development identity header only when there is no Firebase token", async () => {
    const fetchImpl = vi.fn(async () => response(200, {}));
    await createRequest({ fetchImpl, getToken: async () => null, baseUrl: "", devIdentity: "local-admin" })("/x");
    expect(fetchImpl.mock.calls[0][1].headers["X-AgentShield-Dev-User"]).toBe("local-admin");
    await createRequest({ fetchImpl, getToken: async () => "t", baseUrl: "", devIdentity: "local-admin" })("/x");
    expect(fetchImpl.mock.calls[1][1].headers["X-AgentShield-Dev-User"]).toBeUndefined();
  });

  it("decision requests carry no client-supplied reviewer", async () => {
    vi.resetModules();
    const fetchSpy = vi.fn(async () => response(200, {}));
    vi.stubGlobal("fetch", fetchSpy);
    const { api } = await import("./client");
    await api.decideApproval("apr-1", "APPROVED");
    expect(JSON.parse(fetchSpy.mock.calls[0][1].body)).toEqual({ decision: "APPROVED" });
    vi.unstubAllGlobals();
  });

  it("user lifecycle requests carry no client-supplied roles or credentials", async () => {
    vi.resetModules();
    const fetchSpy = vi.fn(async () => response(200, {}));
    vi.stubGlobal("fetch", fetchSpy);
    const { api } = await import("./client");
    await api.registerUser();
    await api.loginUser();
    await api.syncUser();
    await api.getCurrentUser();
    expect(fetchSpy.mock.calls.map((c) => [c[0], c[1].method || "GET"])).toEqual([
      ["/api/v1/users/register", "POST"],
      ["/api/v1/users/login", "POST"],
      ["/api/v1/users/sync", "POST"],
      ["/api/v1/users/me", "GET"],
    ]);
    for (const call of fetchSpy.mock.calls.slice(0, 3)) {
      const body = JSON.parse(call[1].body);
      expect(body).not.toHaveProperty("role");
      expect(body).not.toHaveProperty("status");
      expect(body).not.toHaveProperty("password");
    }
    vi.unstubAllGlobals();
  });
});

function responseWithHeaders(status, body, headers = {}) {
  const lower = Object.fromEntries(Object.entries(headers).map(([k, v]) => [k.toLowerCase(), v]));
  return { ok: status >= 200 && status < 300, status, json: async () => body, headers: { get: (name) => lower[name.toLowerCase()] ?? null } };
}

describe("API client error handling", () => {
  it("retries once with a refreshed token when the token expired", async () => {
    const getToken = vi.fn(async (force) => (force ? "fresh" : "expired"));
    const fetchImpl = vi
      .fn()
      .mockResolvedValueOnce(responseWithHeaders(401, { detail: "Invalid or expired Firebase bearer token." }))
      .mockResolvedValueOnce(responseWithHeaders(200, { ok: true }));
    await expect(createRequest({ fetchImpl, getToken, baseUrl: "" })("/x")).resolves.toEqual({ ok: true });
    expect(getToken.mock.calls).toEqual([[false], [true]]);
  });

  it("asks the user to sign in again when the refreshed token is also rejected", async () => {
    const fetchImpl = vi.fn(async () => responseWithHeaders(401, { detail: "Invalid or expired Firebase bearer token." }));
    await expect(createRequest({ fetchImpl, getToken: async () => "t", baseUrl: "" })("/x")).rejects.toMatchObject({
      status: 401,
      message: expect.stringContaining("Sign in again"),
    });
    expect(fetchImpl).toHaveBeenCalledTimes(2);
  });

  it("explains rate limiting with Retry-After", async () => {
    const fetchImpl = vi.fn(async () => responseWithHeaders(429, { detail: "Rate limit exceeded." }, { "Retry-After": "60" }));
    await expect(createRequest({ fetchImpl, getToken: async () => "t", baseUrl: "" })("/x")).rejects.toMatchObject({
      status: 429,
      retryAfter: "60",
      message: expect.stringContaining("in 60 seconds"),
    });
  });

  it("hides server error details but keeps the correlation ID", async () => {
    const fetchImpl = vi.fn(async () =>
      responseWithHeaders(500, { detail: "Traceback (most recent call last)" }, { "X-Correlation-ID": "req-42" }),
    );
    const error = await createRequest({ fetchImpl, getToken: async () => "t", baseUrl: "" })("/x").catch((e) => e);
    expect(error.message).toContain("Reference: req-42");
    expect(error.message).not.toContain("Traceback");
    expect(error.correlationId).toBe("req-42");
  });

  it("reports network failures and timeouts", async () => {
    const network = vi.fn(async () => {
      throw new TypeError("Failed to fetch");
    });
    await expect(createRequest({ fetchImpl: network, getToken: async () => null, baseUrl: "" })("/x")).rejects.toMatchObject({
      kind: "network",
    });
    const slow = vi.fn(async () => {
      const err = new Error("aborted");
      err.name = "AbortError";
      throw err;
    });
    await expect(createRequest({ fetchImpl: slow, getToken: async () => null, baseUrl: "" })("/x")).rejects.toMatchObject({
      kind: "timeout",
    });
  });

  it("reports a non-JSON success response (API address pointing at the dashboard)", async () => {
    const fetchImpl = vi.fn(async () => ({
      ok: true,
      status: 200,
      headers: { get: () => null },
      json: async () => {
        throw new SyntaxError("Unexpected token <");
      },
    }));
    await expect(createRequest({ fetchImpl, getToken: async () => null, baseUrl: "" })("/x")).rejects.toMatchObject({
      kind: "invalid_response",
    });
  });
});
