import { getCurrentIdToken } from "../firebase/auth";

const API_BASE_URL = (import.meta.env.VITE_API_BASE_URL || "").replace(/\/$/, "");
const DEV_IDENTITY = import.meta.env.VITE_DEV_IDENTITY || "";
const EMAIL_VERIFICATION_DETAIL = "Email verification is required";

const EXPIRED_TOKEN_DETAIL = "Invalid or expired Firebase bearer token";

/** Error with what the dashboard needs to show and support to trace. */
export class ApiError extends Error {
  constructor(message, { status = 0, kind = "http", correlationId = "", retryAfter = null } = {}) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.kind = kind;
    this.correlationId = correlationId;
    this.retryAfter = retryAfter;
  }
}

/**
 * Turns a failed response into a message a user can act on. Server details
 * are shown for 4xx (they are written for users); 5xx shows a generic
 * message plus the correlation ID so the request can be found in the logs.
 */
export function describeHttpError(status, detail, { correlationId = "", retryAfter = null } = {}) {
  const reference = correlationId ? ` Reference: ${correlationId}.` : "";
  if (status === 401) return "Your session has expired or is invalid. Sign in again.";
  if (status === 429) {
    const wait = Number(retryAfter);
    return `Too many requests. Try again${wait > 0 ? ` in ${wait} seconds` : " shortly"}.`;
  }
  if (status === 503) return `The AgentShield API is temporarily unavailable. Try again shortly.${reference}`;
  if (status >= 500) return `The AgentShield API had an internal error (${status}).${reference}`;
  return detail || `Request failed (${status}).${reference}`;
}

/**
 * Builds the API request function.
 *
 * - Sends the current Firebase ID token. Firebase returns its cached token,
 *   which is the force-refreshed one once confirmEmailVerification() ran.
 * - If the backend answers 403 "Email verification is required" (the email
 *   was verified in another tab and this tab's token is stale) or 401
 *   "Invalid or expired" (the token expired, e.g. after the laptop slept),
 *   the token is force-refreshed once and the request retried.
 * - Without Firebase (local development), sends the configured development
 *   identity header instead.
 * - Failures become ApiError with a user-facing message, the HTTP status and
 *   the backend's X-Correlation-ID.
 */
export function createRequest({
  fetchImpl = (...args) => fetch(...args),
  getToken = getCurrentIdToken,
  baseUrl = API_BASE_URL,
  devIdentity = DEV_IDENTITY,
  timeoutMs = 15000,
} = {}) {
  async function request(path, options = {}, attempt = 0) {
    const controller = new AbortController();
    const timeoutId = globalThis.setTimeout(() => controller.abort(), timeoutMs);
    try {
      const idToken = await getToken(attempt > 0);
      const authHeaders = idToken
        ? { Authorization: `Bearer ${idToken}` }
        : devIdentity
          ? { "X-AgentShield-Dev-User": devIdentity }
          : {};
      let response;
      try {
        response = await fetchImpl(`${baseUrl}${path}`, {
          ...options,
          signal: controller.signal,
          headers: {
            "Content-Type": "application/json",
            ...authHeaders,
            ...(options.headers || {}),
          },
        });
      } catch (err) {
        if (err?.name === "AbortError") {
          throw new ApiError(
            "The AgentShield API did not respond in time. A staging server may be starting up; try again in a minute.",
            { kind: "timeout" },
          );
        }
        throw new ApiError("Cannot reach the AgentShield API. Check your connection and try again.", { kind: "network" });
      }
      const correlationId = response.headers?.get?.("x-correlation-id") || "";
      if (!response.ok) {
        let detail = "";
        try {
          const body = await response.json();
          detail = typeof body?.detail === "string" ? body.detail : "";
        } catch {
          // Keep the status-based message.
        }
        const retryable =
          idToken &&
          attempt === 0 &&
          ((response.status === 403 && detail.includes(EMAIL_VERIFICATION_DETAIL)) ||
            (response.status === 401 && detail.includes(EXPIRED_TOKEN_DETAIL)));
        if (retryable) {
          return request(path, options, attempt + 1);
        }
        const retryAfter = response.headers?.get?.("retry-after") || null;
        throw new ApiError(describeHttpError(response.status, detail, { correlationId, retryAfter }), {
          status: response.status,
          correlationId,
          retryAfter,
        });
      }
      try {
        return await response.json();
      } catch {
        // E.g. VITE_API_BASE_URL points at the dashboard itself, which answers with index.html.
        throw new ApiError("Unexpected response from the AgentShield API. Check the dashboard's API address.", {
          status: response.status,
          kind: "invalid_response",
          correlationId,
        });
      }
    } finally {
      globalThis.clearTimeout(timeoutId);
    }
  }
  return request;
}

const request = createRequest();

export const api = {
  getHealth: () => request("/health"),
  getMe: () => request("/api/v1/me"),
  getEvents: (params = {}) => {
    const query = new URLSearchParams(params).toString();
    return request(`/api/v1/events${query ? `?${query}` : ""}`);
  },
  getEvent: (eventId) => request(`/api/v1/events/${encodeURIComponent(eventId)}`),
  getApprovals: (params = {}) => {
    const query = new URLSearchParams(params).toString();
    return request(`/api/v1/approvals${query ? `?${query}` : ""}`);
  },
  // The backend records the authenticated identity as reviewer.
  decideApproval: (approvalId, decision) =>
    request(`/api/v1/approvals/${encodeURIComponent(approvalId)}/decision`, {
      method: "POST",
      body: JSON.stringify({ decision }),
    }),
  getPolicy: () => request("/api/v1/policies/current"),
  runDemo: (scenario) =>
    request(`/api/v1/demo/run/${encodeURIComponent(scenario)}`, { method: "POST" }),
  registerUser: (payload = {}) =>
    request("/api/v1/users/register", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  loginUser: (payload = {}) =>
    request("/api/v1/users/login", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  syncUser: (payload = {}) =>
    request("/api/v1/users/sync", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  getCurrentUser: () => request("/api/v1/users/me"),
};
