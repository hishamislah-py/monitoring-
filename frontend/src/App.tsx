import { useEffect, useState } from "react";
import { Navigate, Route, Routes } from "react-router-dom";
import { getSession, logout, type Session } from "./api/auth";
import { UNAUTHORIZED_EVENT } from "./api/client";
import { Login } from "./components/Login";
import { Loading, Shell } from "./components/ui";
import Alerts from "./pages/Alerts";
import AlertDetail from "./pages/AlertDetail";
import Clusters from "./pages/Clusters";

type AuthState = { status: "checking" } | { status: "signed-out" } | { status: "signed-in"; session: Session };

export default function App() {
  const [auth, setAuth] = useState<AuthState>({ status: "checking" });

  useEffect(() => {
    let alive = true;
    getSession()
      .then((session) => alive && setAuth({ status: "signed-in", session }))
      .catch(() => alive && setAuth({ status: "signed-out" }));
    // Any API call refused for a missing or expired session sends the user back to sign-in.
    const onUnauthorized = () => setAuth({ status: "signed-out" });
    window.addEventListener(UNAUTHORIZED_EVENT, onUnauthorized);
    return () => {
      alive = false;
      window.removeEventListener(UNAUTHORIZED_EVENT, onUnauthorized);
    };
  }, []);

  if (auth.status === "checking") return <Loading what="Checking sign-in…" />;
  if (auth.status === "signed-out")
    return <Login onSignedIn={(session) => setAuth({ status: "signed-in", session })} />;

  const signOut = () => {
    logout()
      .catch(() => {})
      .finally(() => setAuth({ status: "signed-out" }));
  };

  return (
    <Shell user={auth.session.username} onSignOut={signOut}>
      <Routes>
        <Route path="/" element={<Navigate to="/alerts" replace />} />
        <Route path="/alerts" element={<Alerts />} />
        <Route path="/alerts/:alertId" element={<AlertDetail />} />
        <Route path="/clusters" element={<Clusters />} />
      </Routes>
    </Shell>
  );
}
