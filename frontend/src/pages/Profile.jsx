import { LogOut, RefreshCw } from "lucide-react";

export default function Profile({ me, firebaseEnabled, onSignOut, onRefreshSession, busy }) {
  if (!me) return <article className="panel"><div className="empty-state">Identity unavailable.</div></article>;
  return (
    <article className="panel profile-panel">
      <div className="panel-heading">
        <div><p>Signed-in identity</p><h2>User profile</h2></div>
        <span className="count-pill">{me.role}</span>
      </div>
      <dl className="settings-list">
        <div><dt>User ID</dt><dd><code>{me.uid}</code></dd></div>
        <div><dt>Email</dt><dd>{me.email || "Not provided"}</dd></div>
        <div><dt>Email verified</dt><dd>{me.email_verified ? "Yes" : "No"}</dd></div>
        <div><dt>Role</dt><dd>{me.role}</dd></div>
        <div><dt>Authentication</dt><dd>{me.auth_mode === "development" ? "Local development identity" : "Firebase Authentication"}</dd></div>
        <div><dt>Permissions</dt><dd>{me.permissions.map((p) => <code key={p} className="permission">{p}</code>)}</dd></div>
      </dl>
      <p className="profile-note">
        Role changes take effect after the session token refreshes. Page visibility follows your role, and the server
        checks every request independently.
      </p>
      {firebaseEnabled && (
        <div className="profile-actions">
          <button type="button" className="button" onClick={onRefreshSession} disabled={busy}><RefreshCw size={14} /> Refresh session</button>
          <button type="button" className="button reject" onClick={onSignOut} disabled={busy}><LogOut size={14} /> Sign out</button>
        </div>
      )}
    </article>
  );
}
