import { describe, expect, it } from "vitest";
import { canView, pageFromHash, resolvePage, visibleNavItems } from "./navigation";

const ids = (role) => visibleNavItems(role).map((item) => item.id);

describe("navigation", () => {
  it("includes all required pages for ADMIN", () => {
    expect(ids("ADMIN")).toEqual(expect.arrayContaining(["overview", "events", "policies", "approvals", "settings", "profile"]));
  });

  it("applies role-based visibility", () => {
    expect(ids("REVIEWER")).toContain("approvals");
    expect(ids("REVIEWER")).not.toContain("settings");
    expect(ids("VIEWER")).not.toContain("approvals");
    expect(ids("VIEWER")).not.toContain("settings");
    expect(ids("VIEWER")).toEqual(expect.arrayContaining(["overview", "events", "policies", "profile"]));
    expect(ids(undefined)).toEqual([]);
  });

  it("parses hash routes and falls back to the dashboard", () => {
    expect(pageFromHash("#/approvals")).toBe("approvals");
    expect(pageFromHash("#approvals")).toBe("approvals");
    expect(pageFromHash("#/events?decision=BLOCK")).toBe("events");
    expect(pageFromHash("")).toBe("overview");
    expect(pageFromHash("#/does-not-exist")).toBe("overview");
  });

  it("blocks direct navigation to pages outside the role", () => {
    expect(resolvePage("#/settings", "VIEWER")).toEqual({ page: "settings", allowed: false, pending: false });
    expect(resolvePage("#/settings", "ADMIN")).toMatchObject({ allowed: true });
    expect(resolvePage("#/approvals", undefined)).toMatchObject({ pending: true });
    expect(canView("approvals", "REVIEWER")).toBe(true);
  });
});
