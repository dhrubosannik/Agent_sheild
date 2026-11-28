import { useCallback, useEffect, useState } from "react";
import { X } from "lucide-react";
import { api } from "./api/client";
import PrimaryNav from "./components/PrimaryNav";
import Topbar from "./components/Topbar";
import StatusBadge from "./components/StatusBadge";
import Overview from "./pages/Overview";
import Events from "./pages/Events";
import Threats from "./pages/Threats";
import Tools from "./pages/Tools";
import Approvals from "./pages/Approvals";
import Policies from "./pages/Policies";
import Demo from "./pages/Demo";
import Settings from "./pages/Settings";
import Profile from "./pages/Profile";
import { DEFAULT_PAGE, NAV_ITEMS, hashForPage, resolvePage } from "./navigation";
import AuthScreen from "./components/AuthScreen";
import { firebaseConfigured, firebaseConfigErrors } from "./firebase/firebase";
import { getCurrentIdToken, getFirebaseAuth, logoutFirebase } from "./firebase/auth";
import { onAuthStateChanged } from "firebase/auth";


export default function App() {
  const [firebaseUser, setFirebaseUser] = useState(null);
  // True only after Firebase reports a verified email for this session (on
  // sign-in, or after confirmEmailVerification() refreshed the ID token).
  // Tracked separately because user.reload() mutates the same User object,
  // which React would not see as a state change.
  const [sessionVerified, setSessionVerified] = useState(false);
  const [firebaseLoading, setFirebaseLoading] = useState(firebaseConfigured);
  const [theme, setTheme] = useState(() => localStorage.getItem("agentshield-theme") || "dark");
  const [hash, setHash] = useState(() => window.location.hash);
  const [me, setMe] = useState(null);
  const [sessionBusy, setSessionBusy] = useState(false);
  const [events, setEvents] = useState([]);
  const [approvals, setApprovals] = useState([]);
  const [policy, setPolicy] = useState(null);
  const [health, setHealth] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [selectedEvent, setSelectedEvent] = useState(null);
  const [busyApproval, setBusyApproval] = useState("");
  const [runningDemo, setRunningDemo] = useState(null);
  const [lastRun, setLastRun] = useState(null);

  const refresh = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const [meResult, healthResult, eventResult, approvalResult, policyResult] = await Promise.all([
        api.getMe(),
        api.getHealth(),
        api.getEvents({ limit: 100 }),
        api.getApprovals({ limit: 100 }),
        api.getPolicy(),
      ]);
      setMe(meResult);
      setHealth(healthResult);
      setEvents(eventResult.items || []);
      setApprovals((approvalResult.items || []).filter((item) => item.status === "PENDING"));
      setPolicy(policyResult);
    } catch (err) {
      setHealth(null);
      setError(err.message || "Unable to retrieve dashboard data.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (!firebaseConfigured || (firebaseUser && sessionVerified)) {
      refresh();
    }
  }, [refresh, firebaseUser, sessionVerified]);

  useEffect(() => {
    if (!firebaseConfigured) {
      setFirebaseLoading(false);
      return undefined;
    }
    const auth = getFirebaseAuth();
    if (!auth) {
      setFirebaseLoading(false);
      return undefined;
    }
    return onAuthStateChanged(auth, (user) => {
      setFirebaseUser(user);
      setSessionVerified(user?.emailVerified === true);
      setFirebaseLoading(false);
    });
  }, []);

  useEffect(() => {
    const onHashChange = () => setHash(window.location.hash);
    window.addEventListener("hashchange", onHashChange);
    if (!window.location.hash) window.history.replaceState(null, "", hashForPage(DEFAULT_PAGE));
    return () => window.removeEventListener("hashchange", onHashChange);
  }, []);

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    localStorage.setItem("agentshield-theme", theme);
  }, [theme]);

  useEffect(() => {
    if (!notice) return undefined;
    const timeout = window.setTimeout(() => setNotice(""), 4000);
    return () => window.clearTimeout(timeout);
  }, [notice]);

  const connected = Boolean(health);
  const route = resolvePage(hash, me?.role);
  const activePage = route.page;

  if (firebaseConfigErrors.length) {
    return (
      <div className="error-state">
        <strong>Firebase configuration is incomplete</strong>
        <ul>{firebaseConfigErrors.map((message) => <li key={message}>{message}</li>)}</ul>
        <span>Fix the frontend .env file for the selected VITE_FIREBASE_TARGET and restart the dev server.</span>
      </div>
    );
  }
  if (firebaseLoading) {
    return <div className="loading-state">Loading authentication...</div>;
  }
  if (firebaseConfigured && (!firebaseUser || !sessionVerified)) {
    return (
      <AuthScreen
        user={firebaseUser}
        onVerified={(verifiedUser) => {
          // Called only after verification was confirmed with a refreshed
          // token; no fallback marks an unconfirmed user as verified.
          if (verifiedUser?.emailVerified === true) {
            setFirebaseUser(verifiedUser);
            setSessionVerified(true);
          }
        }}
      />
    );
  }

  const handleApproval = async (approval, decision) => {
    const confirmed = window.confirm(`${decision === "APPROVED" ? "Approve" : "Reject"} ${approval.approval_id}?`);
    if (!confirmed) return;
    setBusyApproval(approval.approval_id);
    try {
      await api.decideApproval(approval.approval_id, decision);
      setNotice(`Approval ${decision.toLowerCase()} successfully.`);
      await refresh();
    } catch (err) {
      setNotice(err.message || "Approval action failed.");
    } finally {
      setBusyApproval("");
    }
  };

  const handleSignOut = async () => {
    setSessionBusy(true);
    try {
      await logoutFirebase();
      window.location.hash = hashForPage(DEFAULT_PAGE);
    } finally {
      setSessionBusy(false);
    }
  };

  const handleRefreshSession = async () => {
    setSessionBusy(true);
    try {
      await getCurrentIdToken(true);
      await refresh();
      setNotice("Session refreshed.");
    } catch (err) {
      setNotice(err.message || "Session refresh failed.");
    } finally {
      setSessionBusy(false);
    }
  };

  const handleDemo = async (scenario) => {
    setRunningDemo(scenario);
    setNotice("");
    try {
      const result = await api.runDemo(scenario);
      setLastRun(result);
      setNotice(`${scenario} scenario completed.`);
      await refresh();
    } catch (err) {
      setNotice(err.message || "Demo scenario failed.");
    } finally {
      setRunningDemo(null);
    }
  };

  // Plain function, not useMemo: this point is reached only after the early
  // returns above (config errors, auth loading, sign-in screen). A hook here
  // runs on some renders and not others, which React rejects (error #310)
  // as soon as a signed-in user reaches the dashboard. Hooks must stay above
  // the first conditional return.
  const renderPage = () => {
    if (loading && !events.length) return <div className="loading-state">Loading security data...</div>;
    if (error) return <div className="error-state"><strong>Dashboard data unavailable</strong><span>{error}</span></div>;
    if (!route.pending && !route.allowed) {
      const label = NAV_ITEMS.find((item) => item.id === activePage)?.label || activePage;
      return (
        <div className="error-state">
          <strong>{label} is not available for your role ({me?.role})</strong>
          <span>The server also refuses these operations for your role.</span>
        </div>
      );
    }

    switch (activePage) {
      case "events":
        return <Events events={events} onSelectEvent={setSelectedEvent} />;
      case "threats":
        return <Threats events={events} onSelectEvent={setSelectedEvent} />;
      case "tools":
        return <Tools events={events} />;
      case "approvals":
        return <Approvals approvals={approvals} onDecision={handleApproval} busyId={busyApproval} />;
      case "policies":
        return <Policies policy={policy} />;
      case "demo":
        return <Demo onRun={handleDemo} running={runningDemo} lastRun={lastRun} />;
      case "settings":
        return <Settings health={health} />;
      case "profile":
        return <Profile me={me} firebaseEnabled={firebaseConfigured} onSignOut={handleSignOut} onRefreshSession={handleRefreshSession} busy={sessionBusy} />;
      default:
        return <Overview events={events} approvals={approvals} onSelectEvent={setSelectedEvent} onRunDemo={handleDemo} runningDemo={runningDemo} />;
    }
  };
  const page = renderPage();

  return (
    <div className="app-shell">
      <main className="main-area">
        <Topbar connected={connected} loading={loading} onRefresh={refresh} theme={theme} onToggleTheme={() => setTheme((current) => current === "light" ? "dark" : "light")} />
        <PrimaryNav
          activePage={activePage}
          role={me?.role}
          pendingApprovals={approvals.length}
          identityLabel={me ? `${me.email || me.uid} · ${me.role}` : null}
        />
        {notice && <div className="toast">{notice}</div>}
        <div className="content">{page}</div>
      </main>

      {selectedEvent && (
        <div className="drawer-backdrop" onMouseDown={() => setSelectedEvent(null)}>
          <aside className="event-drawer" onMouseDown={(event) => event.stopPropagation()}>
            <div className="drawer-heading">
              <div><p>Security inspection</p><h2>Event details</h2></div>
              <button type="button" className="icon-button" onClick={() => setSelectedEvent(null)}><X size={16} /></button>
            </div>
            <div className="drawer-status">
              <StatusBadge decision={selectedEvent.decision} />
              <code>{selectedEvent.event_id}</code>
            </div>
            <dl className="detail-grid">
              <div><dt>Timestamp</dt><dd>{selectedEvent.timestamp}</dd></div>
              <div><dt>Tool name</dt><dd><code>{selectedEvent.tool_name}</code></dd></div>
              <div><dt>Matched policy</dt><dd><code>{selectedEvent.policy_id}</code></dd></div>
              <div><dt>Destination</dt><dd>{selectedEvent.destination_class}</dd></div>
              <div><dt>Execution</dt><dd>{selectedEvent.effective_execution_status || selectedEvent.execution_status}</dd></div>
              <div><dt>Payload fingerprint</dt><dd><code>{selectedEvent.payload_fingerprint || "Not available"}</code></dd></div>
            </dl>
            <section>
              <h3>Reason codes</h3>
              <div className="tag-list">{selectedEvent.reason_codes?.map((reason) => <code key={reason}>{reason}</code>)}</div>
            </section>
            <section>
              <h3>Detected data labels</h3>
              <div className="tag-list">{selectedEvent.data_labels?.length ? selectedEvent.data_labels.map((label) => <code key={label}>{label}</code>) : <span>None detected</span>}</div>
            </section>
            <section>
              <h3>Risk signals</h3>
              {selectedEvent.risk_signals?.length ? selectedEvent.risk_signals.map((signal) => (
                <div className="risk-row" key={typeof signal === "string" ? signal : signal.name}>
                  <code>{typeof signal === "string" ? signal : signal.name}</code>
                  {typeof signal !== "string" && <span>{signal.reason}</span>}
                </div>
              )) : <span className="muted">No heuristic risk signals recorded.</span>}
            </section>
          </aside>
        </div>
      )}
    </div>
  );
}
