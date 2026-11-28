import { useState } from "react";
import {
  Activity,
  Gauge,
  History,
  KeyRound,
  Menu,
  Settings,
  Siren,
  TerminalSquare,
  UserCheck,
  UserRound,
  X,
} from "lucide-react";
import { hashForPage, visibleNavItems } from "../navigation";

const ICONS = {
  overview: Gauge,
  events: History,
  threats: Siren,
  tools: TerminalSquare,
  policies: KeyRound,
  approvals: UserCheck,
  demo: Activity,
  settings: Settings,
  profile: UserRound,
};

export default function PrimaryNav({ activePage, role, pendingApprovals = 0, identityLabel }) {
  const [open, setOpen] = useState(false);
  const items = visibleNavItems(role);
  const active = items.find((item) => item.id === activePage);

  return (
    <nav className={`primary-nav ${open ? "open" : ""}`} aria-label="Primary navigation">
      <button
        type="button"
        className="primary-nav-toggle"
        aria-expanded={open}
        aria-controls="primary-nav-list"
        onClick={() => setOpen((value) => !value)}
      >
        {open ? <X size={13} /> : <Menu size={13} />}
        <span>{active ? active.label : "Menu"}</span>
      </button>
      <ul id="primary-nav-list" className="primary-nav-list">
        {items.map(({ id, label }) => {
          const Icon = ICONS[id];
          const isActive = id === activePage;
          return (
            <li key={id}>
              <a
                href={hashForPage(id)}
                className={isActive ? "active" : ""}
                aria-current={isActive ? "page" : undefined}
                onClick={() => setOpen(false)}
              >
                {Icon && <Icon size={12} strokeWidth={1.8} />}
                <span>{label}</span>
                {id === "approvals" && pendingApprovals > 0 && <b className="nav-count">{pendingApprovals}</b>}
              </a>
            </li>
          );
        })}
      </ul>
      {identityLabel && <span className="primary-nav-identity" title="Signed-in identity and role">{identityLabel}</span>}
    </nav>
  );
}
