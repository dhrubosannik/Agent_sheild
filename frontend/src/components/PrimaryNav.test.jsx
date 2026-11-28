import { describe, expect, it } from "vitest";
import { renderToString } from "react-dom/server";
import PrimaryNav from "./PrimaryNav";

describe("PrimaryNav", () => {
  it("renders links for the role and highlights the active page", () => {
    const html = renderToString(<PrimaryNav activePage="approvals" role="REVIEWER" pendingApprovals={3} identityLabel="r@x · REVIEWER" />);
    expect(html).toContain('href="#/approvals"');
    expect(html).toMatch(/class="active" aria-current="page"[^>]*>|aria-current="page"/);
    expect(html).toMatch(/href="#\/approvals" class="active" aria-current="page"/);
    expect(html).not.toContain('href="#/settings"');
    expect(html).toContain(">3<");
    expect(html).toContain("aria-expanded=\"false\"");
  });

  it("hides approvals and settings for viewers", () => {
    const html = renderToString(<PrimaryNav activePage="overview" role="VIEWER" />);
    expect(html).not.toContain('href="#/approvals"');
    expect(html).not.toContain('href="#/settings"');
    expect(html).toContain('href="#/profile"');
    expect(html).toMatch(/href="#\/overview" class="active"/);
  });
});
