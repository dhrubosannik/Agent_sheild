# Dashboard Navigation Report (Phase 13.3 §1)

**Verdict: PASS**, with one caveat: the role display was exercised with development identities; the Firebase-mode path uses the same `/api/v1/me` dependency but was not clicked through in a browser.

## Problem
The "reference console" theme hid the sidebar (`styles.css`: `.sidebar { display: none !important; }`) and provided no other navigation. The Approvals, Policies, Events, Threats, Tools, Demo and Settings pages existed in `App.jsx` but could not be reached. The top bar also misspelled the product name ("AGENTSHTIELD").

## Implementation
| File | Change |
|---|---|
| `frontend/src/navigation.js` (new) | Navigation model: `NAV_ITEMS` with per-role visibility, `#/page` hash routing (`pageFromHash`, `hashForPage`), and `resolvePage(hash, role)` for direct-URL access |
| `frontend/src/components/PrimaryNav.jsx` (new) | Horizontal navigation bar under the top bar in the console style: icons, active-item highlight (`aria-current="page"` and an accent underline), a pending-approvals count, and the signed-in identity and role. Below 760 px it collapses into a menu button (`aria-expanded`) that closes after a selection. |
| `frontend/src/pages/Profile.jsx` (new) | User profile: uid, email, verification, role, authentication mode, permissions; "Refresh session" (forced token refresh, so new role claims apply) and "Sign out" in Firebase mode |
| `frontend/src/App.jsx` | Uses hash routing instead of in-memory state, so links, reloads and the back button work. Loads `/api/v1/me`. Renders "not available for your role" for pages outside the role. The hidden Sidebar was removed from the render tree. |
| `frontend/src/components/Topbar.jsx` | "AGENTSHTIELD" → "AGENTSHIELD" |
| `frontend/src/styles.css` | Navigation styles built on the theme's CSS variables. Mobile rules (no horizontal overflow; compact top bar). **Light-theme styles for the secondary pages**, which had never been themed because they were unreachable. |
| `backend/app/api/me.py` (new), `backend/app/core/auth.py` | `GET /api/v1/me` returns uid, role, email, `email_verified`, `auth_mode` and the permissions derived from the role, for display only |

### Pages and role visibility
| Page | ADMIN | REVIEWER | VIEWER |
|---|:-:|:-:|:-:|
| Dashboard (with demo scenarios) | ✔ | ✔ | ✔ |
| Security Events | ✔ | ✔ | ✔ |
| Threats, Tool Activity | ✔ | ✔ | ✔ |
| Policies | ✔ | ✔ | ✔ |
| Approvals (approve / reject) | ✔ | ✔ | hidden |
| Demo | ✔ | ✔ | ✔ |
| Settings | ✔ | hidden | hidden |
| Profile | ✔ | ✔ | ✔ |

**The backend remains authoritative.** Hiding a page is a usability feature. Every API route keeps its own `require_roles(...)` check. `test_hidden_ui_page_is_still_enforced_by_backend` confirms that a VIEWER calling the approval-decision API directly still gets 403, and a VIEWER opening `#/settings` by URL sees "not available for your role".

## Tests and results
| Test | Result |
|---|---|
| `src/navigation.test.js` (4): required pages, role visibility, hash parsing and fallback, direct-URL denial | pass |
| `src/components/PrimaryNav.test.jsx` (2): links per role, active highlight, pending count, mobile toggle attributes | pass |
| `backend/tests/test_me_endpoint.py` (5): role and permissions per identity, 401 without auth, VIEWER decision → 403 | pass |
| Headless Chrome, 1440×900, dark: all 9 nav items, Approvals page active, identity shown | pass |
| Chrome DevTools Protocol, true 390×844 mobile viewport: `scrollWidth == innerWidth == 390`; menu hidden → tap → 9 items → tap Approvals → `#/approvals`, menu closes, "Pending approvals" rendered | pass |
| Light theme: `data-theme=light`, light navigation background, Events / Policies / Dashboard rendered light | pass (after adding light styles for the secondary pages) |
| Frontend production build | pass |

## Remaining limitations
- The role shown for Firebase users comes from the token's `role` claim. After a role change, the user must refresh the session (Profile → Refresh session) or sign in again.
- Navigation in Firebase cloud mode was not clicked through in a browser (only development identities). The code path is the same.
