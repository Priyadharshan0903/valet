import { useCallback, useEffect, useState } from "react";
import { api, type Session } from "./api";
import { Shell } from "./components/Shell";
import { StepUpProvider } from "./components/StepUp";
import { ToastProvider } from "./components/Toast";
import { useRoute } from "./lib/router";
import { ApprovalsPage } from "./pages/Approvals";
import { AuditPage } from "./pages/Audit";
import { ClientsPage } from "./pages/Clients";
import { OverviewPage } from "./pages/Overview";
import { Login } from "./pages/Login";
import { SecretsPage } from "./pages/Secrets";

type Auth = { state: "loading" } | { state: "out"; error?: string } | { state: "in"; session: Session };

// Why Valet sent the browser back without a session (internal/login/github.go).
const LOGIN_ERRORS: Record<string, string> = {
  cancelled: "Sign-in was cancelled at GitHub.",
  expired: "That sign-in took too long or was already used. Try again.",
  not_allowed: "This GitHub account is not the owner of this Valet.",
  failed: "Sign-in failed. The Valet logs say why.",
};

/** Reads the reason once and takes it out of the address bar. */
function takeLoginError(): string | undefined {
  const reason = new URLSearchParams(window.location.search).get("login");
  if (reason === null) return undefined;
  window.history.replaceState(null, "", window.location.pathname + window.location.hash);
  return LOGIN_ERRORS[reason] ?? LOGIN_ERRORS.failed;
}

const loginError = takeLoginError();

export function App() {
  const [auth, setAuth] = useState<Auth>({ state: "loading" });
  const { route, canGoBack } = useRoute();

  useEffect(() => {
    api.getSession().then(
      (s) => setAuth(s ? { state: "in", session: s } : { state: "out", error: loginError }),
      () => setAuth({ state: "out", error: "Could not reach the Valet API." }),
    );
  }, []);

  const logout = useCallback(async () => {
    // Without the server's yes the session may still be open, so say so.
    const error = await api.logout().then(() => undefined, () => "Could not sign out of Valet. Try again.");
    setAuth({ state: "out", error });
  }, []);

  if (auth.state === "loading") return null;

  if (auth.state === "out") {
    return (
      <Login
        error={auth.error}
        onLogin={async () => {
          try {
            setAuth({ state: "in", session: await api.login() });
          } catch (e) {
            setAuth({ state: "out", error: e instanceof Error ? e.message : "Sign-in failed." });
          }
        }}
      />
    );
  }

  return (
    <ToastProvider>
      <StepUpProvider>
        <Shell route={route} canGoBack={canGoBack} session={auth.session} onLogout={logout}>
          {route === "overview" && <OverviewPage login={auth.session.github_login} />}
          {route === "secrets" && <SecretsPage />}
          {route === "clients" && <ClientsPage />}
          {route === "approvals" && <ApprovalsPage />}
          {route === "audit" && <AuditPage />}
        </Shell>
      </StepUpProvider>
    </ToastProvider>
  );
}
