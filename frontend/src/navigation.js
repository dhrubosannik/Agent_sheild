/**
 * Dashboard navigation and role-based page visibility.
 *
 * Visibility is a usability feature only: the backend enforces every role
 * requirement on its API routes (require_roles), so a hidden page reached by
 * URL still cannot read or change anything the role is not allowed to.
 */

export const ROLES = ["ADMIN", "REVIEWER", "VIEWER"];

export const NAV_ITEMS = [
  { id: "overview", label: "Dashboard", roles: ROLES },
  { id: "events", label: "Security Events", roles: ROLES },
  { id: "threats", label: "Threats", roles: ROLES },
  { id: "tools", label: "Tool Activity", roles: ROLES },
  { id: "policies", label: "Policies", roles: ROLES },
  { id: "approvals", label: "Approvals", roles: ["ADMIN", "REVIEWER"] },
  { id: "demo", label: "Demo", roles: ROLES },
  { id: "settings", label: "Settings", roles: ["ADMIN"] },
  { id: "profile", label: "Profile", roles: ROLES },
];

export const DEFAULT_PAGE = "overview";

export function visibleNavItems(role) {
  return NAV_ITEMS.filter((item) => role && item.roles.includes(role));
}

export function canView(pageId, role) {
  const item = NAV_ITEMS.find((entry) => entry.id === pageId);
  return Boolean(item && role && item.roles.includes(role));
}

/** "#/approvals" -> "approvals"; unknown or empty -> DEFAULT_PAGE. */
export function pageFromHash(hash) {
  const id = String(hash || "").replace(/^#\/?/, "").split(/[/?]/)[0];
  return NAV_ITEMS.some((item) => item.id === id) ? id : DEFAULT_PAGE;
}

export function hashForPage(pageId) {
  return `#/${pageId}`;
}

/** Resolves what to render: the page, or a "not available for your role" notice. */
export function resolvePage(hash, role) {
  const page = pageFromHash(hash);
  if (!role) return { page, allowed: false, pending: true };
  return { page, allowed: canView(page, role), pending: false };
}
