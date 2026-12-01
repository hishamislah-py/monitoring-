import { useState } from "react";
import { login, type Session } from "../api/auth";
import { ApiError, NetworkError } from "../api/client";

/** Sign-in screen for the shared demo account. Nothing else renders until it succeeds. */
export function Login({ onSignedIn }: { onSignedIn: (s: Session) => void }) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      onSignedIn(await login(username, password));
    } catch (err) {
      setError(
        err instanceof NetworkError
          ? "Unable to connect to the monitoring API."
          : err instanceof ApiError
            ? err.detail
            : "Sign-in failed. Please try again.",
      );
      setBusy(false);
    }
  };

  return (
    <div className="login-page">
      <form className="login-card card" onSubmit={submit} aria-label="Sign in">
        <div className="login-brand">
          <span className="brand-tile" aria-hidden="true">
            UC3
          </span>
          <div>
            <h1>Alert Triage</h1>
            <p className="sub">Sign in to continue</p>
          </div>
        </div>
        {error ? (
          <div className="err-box" role="alert">
            {error}
          </div>
        ) : null}
        <label className="field">
          <span className="field-label">Username</span>
          <input type="email" autoComplete="username" value={username} required autoFocus
            onChange={(e) => setUsername(e.target.value)} />
        </label>
        <label className="field">
          <span className="field-label">Password</span>
          <input type="password" autoComplete="current-password" value={password} required
            onChange={(e) => setPassword(e.target.value)} />
        </label>
        <button className="btn btn-p login-submit" type="submit" disabled={busy}>
          {busy ? "Signing in…" : "Sign in"}
        </button>
      </form>
    </div>
  );
}
